// SPDX-License-Identifier: Apache-2.0
//! Optional RTL8370MB QoS control surface.
//! The kernel endpoint is deliberately capability-detected. Older images return
//! `supported: false` and never accept a synthetic configuration.
use super::switch_info::switch_attribute;
use crate::hal::{read_qos, write_qos};
use crate::utils::{install_synced, write_durably};
use actix_web::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

const PERSIST: &str = "/etc/tp2/qos.conf";
const PORTS: [&str; 6] = ["node1", "node2", "node3", "node4", "ge0", "ge1"];
const LOW_UPLINK_RATE: u32 = 10_000; // kbit/s
const MAX_RATE: u32 = 1_000_000; // kbit/s
const MAX_PRIORITY: u8 = 7;
const LOW_UPLINK_REFUSAL: &str =
    "A nonzero ingress or egress limit below 10000 kbit/s on ge0 or ge1 can block remote access. \
     Set allow_low_uplink_rates to true to acknowledge this risk and test the policy.";

/// One port's policy, in the request and in the state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "QosPort")]
pub(crate) struct QosPort {
    #[schemars(extend("enum" = PORTS))]
    pub name: String,
    /// kbit/s into the switch; 0 is no limit.
    #[schemars(range(max = MAX_RATE))]
    pub ingress: u32,
    /// kbit/s out of the switch; 0 is no limit.
    #[schemars(range(max = MAX_RATE))]
    pub egress: u32,
    #[schemars(range(max = MAX_PRIORITY))]
    pub priority: u8,
}
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
#[schemars(rename = "QosState")]
pub(crate) struct QosState {
    supported: bool,
    ports: Vec<QosPort>,
    pending: bool,
    seconds: u32,
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QosRequest {
    pub(crate) action: String,
    #[serde(default)]
    ports: Vec<QosPort>,
    expected_ports: Option<Vec<QosPort>>,
    #[serde(default)]
    id: String,
    #[serde(default)]
    allow_low_uplink_rates: bool,
}

impl QosRequest {
    pub(crate) fn refusal(&self) -> Option<&'static str> {
        if self.action != "test" || self.allow_low_uplink_rates {
            return None;
        }
        // Check the requested rate before rounding it to a hardware step.
        self.ports
            .iter()
            .filter(|port| matches!(port.name.as_str(), "ge0" | "ge1"))
            .any(|port| {
                [port.ingress, port.egress]
                    .into_iter()
                    .any(|rate| (1..LOW_UPLINK_RATE).contains(&rate))
            })
            .then_some(LOW_UPLINK_REFUSAL)
    }
}

fn defaults() -> Vec<QosPort> {
    PORTS
        .iter()
        .map(|name| QosPort {
            name: (*name).into(),
            ingress: 0,
            egress: 0,
            priority: 0,
        })
        .collect()
}
fn valid_request(ports: &[QosPort]) -> bool {
    ports.len() == PORTS.len()
        && ports.iter().enumerate().all(|(i, p)| {
            p.name == PORTS[i]
                && p.ingress <= MAX_RATE
                && p.egress <= MAX_RATE
                && p.priority <= MAX_PRIORITY
        })
}

const RATE_STEP: u32 = 8; // kbit/s

fn trial_ports(mut ports: Vec<QosPort>) -> Option<Vec<QosPort>> {
    if !valid_request(&ports) {
        return None;
    }
    // Round to the nearest hardware step. Only an explicit zero disables a limit.
    let round = |rate: u32| {
        if rate == 0 {
            0
        } else {
            ((rate + RATE_STEP / 2) / RATE_STEP).max(1) * RATE_STEP
        }
    };
    for port in &mut ports {
        port.ingress = round(port.ingress);
        port.egress = round(port.egress);
    }
    Some(ports)
}

fn parse(text: &str) -> Option<(bool, u32, u32, Vec<QosPort>)> {
    let mut lines = text.lines();
    let head = lines.next()?.split_whitespace().collect::<Vec<_>>();
    let (pending, seconds, id) = match head.as_slice() {
        ["idle"] => (false, 0, 0),
        ["pending", s, id] => (
            true,
            s.parse().ok()?,
            id.parse().ok().filter(|id| *id != 0)?,
        ),
        _ => return None,
    };
    let mut ports = Vec::new();
    for line in lines {
        let x = line.split_whitespace().collect::<Vec<_>>();
        if x.len() != 4 {
            return None;
        }
        ports.push(QosPort {
            name: x[0].into(),
            ingress: x[1].parse().ok()?,
            egress: x[2].parse().ok()?,
            priority: x[3].parse().ok()?,
        });
    }
    // Device readback must already be aligned, including before persistence.
    (valid_request(&ports)
        && ports
            .iter()
            .all(|p| p.ingress % RATE_STEP == 0 && p.egress % RATE_STEP == 0))
    .then_some((pending, seconds, id, ports))
}
fn state(dev: &Path) -> Result<QosState, StatusCode> {
    let text = match read_qos(dev) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StatusCode::NOT_IMPLEMENTED)
        }
        Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE),
    };
    let (pending, seconds, id, ports) = parse(&text).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(QosState {
        supported: true,
        ports,
        pending,
        seconds,
        id: if pending {
            id.to_string()
        } else {
            String::new()
        },
    })
}
fn encode(ports: &[QosPort]) -> String {
    ports
        .iter()
        .map(|p| format!("{} {} {} {}\n", p.name, p.ingress, p.egress, p.priority))
        .collect()
}

pub(crate) fn busy() -> bool {
    trial_pending(&switch_attribute("tp2_qos"))
}

fn trial_pending(dev: &Path) -> bool {
    // The header guards concurrent trials even if a port row is malformed.
    // An unavailable QoS extension must not disable VLAN and link recovery.
    match read_qos(dev) {
        Ok(text) => text.split_whitespace().next() == Some("pending"),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!("cannot read {}: {e}", dev.display());
            }
            false
        }
    }
}

pub(crate) fn view() -> Result<QosState, StatusCode> {
    match state(&switch_attribute("tp2_qos")) {
        Err(StatusCode::NOT_IMPLEMENTED) => Ok(QosState {
            supported: false,
            ports: defaults(),
            pending: false,
            seconds: 0,
            id: String::new(),
        }),
        result => result,
    }
}

fn confirm(dev: &Path, persist: &Path, current: &QosState) -> Result<(), StatusCode> {
    // The switch turn serializes confirmations. Stage the complete policy
    // before contacting the driver, but only publish it if the trial is live.
    let staged = persist.with_extension("conf.pending");
    write_durably(&staged, encode(&current.ports).as_bytes())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if write_qos(dev, &format!("confirm {}\n", current.id)).is_err() {
        let _ = fs::remove_file(staged);
        return Err(StatusCode::CONFLICT);
    }
    install_synced(&staged, persist)
        .flatten()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub(crate) fn apply(request: QosRequest) -> Result<QosState, StatusCode> {
    apply_at(
        request,
        &switch_attribute("tp2_qos"),
        &crate::hal::path(PERSIST),
    )
}

fn apply_at(request: QosRequest, dev: &Path, persist: &Path) -> Result<QosState, StatusCode> {
    // The caller holds the switch turn across both the comparison and the write.
    let current = state(dev)?;
    match request.action.as_str() {
        "test" => {
            let ports = trial_ports(request.ports).ok_or(StatusCode::BAD_REQUEST)?;
            let expected = request
                .expected_ports
                .ok_or(StatusCode::PRECONDITION_REQUIRED)?;
            if current.pending {
                return Err(StatusCode::CONFLICT);
            }
            if expected != current.ports {
                return Err(StatusCode::PRECONDITION_FAILED);
            }
            write_qos(dev, &encode(&ports)).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        }
        "confirm" | "revert" if !request.id.is_empty() => {
            if !current.pending || current.id != request.id {
                return Err(StatusCode::GONE);
            }
            if request.action == "confirm" {
                confirm(dev, persist, &current)?;
            } else {
                write_qos(dev, &format!("revert {}\n", current.id))
                    .map_err(|_| StatusCode::CONFLICT)?;
            }
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }
    state(dev)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_or_missing_baseline_cannot_replace_a_confirmed_policy() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("tp2_qos");
        let mut saved = defaults();
        saved[5].egress = 80_000;
        let original = format!("idle\n{}", encode(&saved));
        fs::write(&dev, &original).unwrap();
        let mut body = serde_json::json!({"action": "test", "ports": defaults()});
        let submit = |body: &serde_json::Value| {
            apply_at(
                serde_json::from_value(body.clone()).unwrap(),
                &dev,
                &dir.path().join("qos.conf"),
            )
            .unwrap_err()
        };
        assert_eq!(submit(&body), StatusCode::PRECONDITION_REQUIRED);
        body["expected_ports"] = serde_json::json!(defaults());
        assert_eq!(submit(&body), StatusCode::PRECONDITION_FAILED);
        assert_eq!(fs::read_to_string(&dev).unwrap(), original);

        body["expected_ports"] = serde_json::json!(saved);
        // A regular file records the write but cannot synthesize driver readback.
        assert_eq!(submit(&body), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(fs::read_to_string(&dev).unwrap(), encode(&defaults()));
    }

    #[test]
    fn an_expired_id_cannot_confirm_or_revert_a_different_trial() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("tp2_qos");
        for header in ["idle", "pending 10 42"] {
            let original = format!("{header}\n{}", encode(&defaults()));
            fs::write(&dev, &original).unwrap();
            for action in ["confirm", "revert"] {
                let request = serde_json::from_value(serde_json::json!({
                    "action": action, "id": "41"
                }))
                .unwrap();
                assert_eq!(
                    apply_at(request, &dev, &dir.path().join("qos.conf")).unwrap_err(),
                    StatusCode::GONE
                );
                assert_eq!(fs::read_to_string(&dev).unwrap(), original);
            }
        }
    }

    #[test]
    fn only_a_pending_header_blocks_switch_changes() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("tp2_qos");
        assert!(!trial_pending(&dev));
        assert_eq!(state(&dev).unwrap_err(), StatusCode::NOT_IMPLEMENTED);
        assert!(!trial_pending(dir.path()));
        assert_eq!(
            state(dir.path()).unwrap_err(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        fs::write(&dev, "idle\ntruncated").unwrap();
        assert!(!trial_pending(&dev));
        assert_eq!(state(&dev).unwrap_err(), StatusCode::SERVICE_UNAVAILABLE);
        fs::write(&dev, "pending 12 3\ntruncated").unwrap();
        assert!(trial_pending(&dev));
        for (header, expected) in [("idle", false), ("pending 12 3", true)] {
            fs::write(&dev, format!("{header}\n{}", encode(&defaults()))).unwrap();
            assert_eq!(trial_pending(&dev), expected);
            assert_eq!(state(&dev).unwrap().pending, expected);
        }
    }

    #[test]
    fn publish_only_after_device_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let dev = dir.path().join("tp2_qos");
        let persist = dir.path().join("qos.conf");
        let mut ports = defaults();
        ports[4].ingress = 8_000;
        let policy = encode(&ports);
        fs::write(&dev, format!("pending 10 42\n{policy}")).unwrap();
        let current = state(&dev).unwrap();
        fs::write(&persist, "previous").unwrap();
        assert_eq!(
            confirm(dir.path(), &persist, &current),
            Err(StatusCode::CONFLICT)
        );
        assert_eq!(fs::read_to_string(&persist).unwrap(), "previous");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        confirm(&dev, &persist, &current).unwrap();
        assert_eq!(fs::read_to_string(dev).unwrap(), "confirm 42\n");
        assert_eq!(fs::read_to_string(persist).unwrap(), policy);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn parses_exact_pending_header_and_six_ports() {
        let s = "pending 119 42\nnode1 8 16 1\nnode2 0 0 2\nnode3 0 0 3\nnode4 0 0 4\nge0 1000000 8 5\nge1 0 0 7\n";
        let (p, sec, id, ports) = parse(s).unwrap();
        assert!(p && sec == 119 && id == 42 && ports.len() == 6);
        assert!(parse("pending 119 0\n").is_none());
        assert!(parse("idle\nnode1 0 0 0\n").is_none());
    }
    #[test]
    fn rounds_both_limits_without_disabling_small_positive_rates() {
        let mut ports = defaults();
        ports[0].ingress = 100_004;
        ports[0].egress = 250_003;
        ports[1].ingress = 1;
        ports[1].egress = 0;
        ports[5].ingress = 999_999;
        ports[5].egress = 8;
        assert!(parse(&format!("idle\n{}", encode(&ports))).is_none());
        let rounded = trial_ports(ports).unwrap();
        assert_eq!((rounded[0].ingress, rounded[0].egress), (100_008, 250_000));
        assert_eq!((rounded[1].ingress, rounded[1].egress), (8, 0));
        assert_eq!((rounded[5].ingress, rounded[5].egress), (1_000_000, 8));
        assert_eq!(
            parse(&format!("idle\n{}", encode(&rounded))).unwrap().3,
            rounded
        );
    }

    #[test]
    fn rejects_bad_limits_and_order() {
        let mut ports = defaults();
        ports[0].ingress = 1_000_001;
        assert!(trial_ports(ports).is_none());
        let mut ports = defaults();
        ports[0].egress = u32::MAX;
        assert!(trial_ports(ports).is_none());
        let mut ports = defaults();
        ports[0].priority = 8;
        assert!(trial_ports(ports).is_none());
        assert!(trial_ports(vec![]).is_none());
        assert!(parse(
            "idle\nnode2 0 0 0\nnode1 0 0 0\nnode3 0 0 0\nnode4 0 0 0\nge0 0 0 0\nge1 0 0 0\n"
        )
        .is_none());
    }

    #[test]
    fn low_uplink_rates_require_the_named_override_before_rounding() {
        let refusal = |body: &serde_json::Value| {
            serde_json::from_value::<QosRequest>(body.clone())
                .unwrap()
                .refusal()
        };
        for port in [4, 5] {
            for field in ["ingress", "egress"] {
                let mut body = serde_json::json!({"action": "test", "ports": defaults()});
                body["ports"][port][field] = 9_999.into();
                assert!(refusal(&body).unwrap().contains("allow_low_uplink_rates"));
                body["allow_low_uplink_rates"] = false.into();
                assert_eq!(refusal(&body), Some(LOW_UPLINK_REFUSAL));
                body["allow_low_uplink_rates"] = true.into();
                assert!(refusal(&body).is_none());
            }
        }
    }

    #[test]
    fn node_limits_unlimited_and_ten_mbit_do_not_need_an_override() {
        let mut ports = defaults();
        ports[0].ingress = 8;
        ports[3].egress = 8;
        ports[4].ingress = 10_000;
        ports[5].egress = 10_000;
        let request: QosRequest = serde_json::from_value(serde_json::json!({
            "action": "test", "ports": ports
        }))
        .unwrap();
        assert!(request.refusal().is_none());
    }
}
