// SPDX-License-Identifier: Apache-2.0
//! Optional RTL8370MB QoS control surface.
//! The kernel endpoint is deliberately capability-detected. Older images return
//! `supported: false` and never accept a synthetic configuration.
use actix_web::http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

const DEV: &str = "/sys/bus/platform/devices/switch@smi/tp2_qos";
const PERSIST: &str = "/etc/tp2/qos.conf";
const PORTS: [&str; 6] = ["node1", "node2", "node3", "node4", "ge0", "ge1"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct QosPort {
    pub name: String,
    pub ingress: u32,
    pub egress: u32,
    pub priority: u8,
}
#[derive(Clone, Debug, Serialize)]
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
    #[serde(default)]
    id: String,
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
            p.name == PORTS[i] && p.ingress <= 1_000_000 && p.egress <= 1_000_000 && p.priority <= 7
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
fn state() -> Option<QosState> {
    let dev = Path::new(DEV);
    if !dev.exists() {
        return None;
    }
    let (pending, seconds, id, ports) = parse(&fs::read_to_string(dev).ok()?)?;
    Some(QosState {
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
fn write_device(s: &str) -> io::Result<()> {
    fs::write(DEV, s)
}
fn encode(ports: &[QosPort]) -> String {
    ports
        .iter()
        .map(|p| format!("{} {} {} {}\n", p.name, p.ingress, p.egress, p.priority))
        .collect()
}

pub(crate) fn busy() -> bool {
    Path::new(DEV).exists() && state().is_none_or(|s| s.pending)
}

pub(crate) fn view() -> Result<QosState, StatusCode> {
    if !Path::new(DEV).exists() {
        return Ok(QosState {
            supported: false,
            ports: defaults(),
            pending: false,
            seconds: 0,
            id: String::new(),
        });
    }
    state().ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

pub(crate) fn apply(request: QosRequest) -> Result<QosState, StatusCode> {
    if !Path::new(DEV).exists() {
        return Err(StatusCode::NOT_IMPLEMENTED);
    }
    let current = state().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    match request.action.as_str() {
        "test" => {
            let ports = trial_ports(request.ports).ok_or(StatusCode::BAD_REQUEST)?;
            if current.pending {
                return Err(StatusCode::CONFLICT);
            }
            write_device(&encode(&ports)).map_err(|_| StatusCode::CONFLICT)?;
        }
        "confirm" | "revert" if current.pending && current.id == request.id => {
            let confirm = request.action == "confirm";
            let tmp = format!("{PERSIST}.new-{}", current.id);
            if confirm {
                fs::create_dir_all("/etc/tp2").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                fs::write(&tmp, encode(&current.ports))
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
            if write_device(&format!("{} {}\n", request.action, current.id)).is_err() {
                if confirm {
                    let _ = fs::remove_file(tmp);
                }
                return Err(StatusCode::CONFLICT);
            }
            if confirm && fs::rename(&tmp, PERSIST).is_err() {
                let _ = fs::remove_file(tmp);
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }
    state().ok_or(StatusCode::SERVICE_UNAVAILABLE)
}
#[cfg(test)]
mod tests {
    use super::*;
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
}
