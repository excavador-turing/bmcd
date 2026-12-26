// SPDX-License-Identifier: Apache-2.0
//! Read-only DSA diagnostics. No client-supplied paths or commands.
use crate::app::switch_info::switch_attribute;
use actix_web::{web, HttpResponse};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::{
    collections::{BTreeSet, VecDeque},
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{process::Command, sync::Mutex, time::timeout};

const PORTS: [&str; 6] = ["node1", "node2", "node3", "node4", "ge0", "ge1"];

fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

const STATS: [&str; 10] = [
    "rx_bytes",
    "tx_bytes",
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "tx_errors",
    "rx_crc_errors",
    "rx_dropped",
    "tx_dropped",
    "collisions",
];

type Octets = (u64, [u64; 2]);
fn sample(active: bool) -> Option<(Value, Option<Vec<Octets>>)> {
    let uptime = read("/proc/uptime")
        .split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()?;
    let ports = PORTS.map(|name| {
        let base = Path::new("/sys/class/net").join(name);
        let mut port = json!({"name": name, "carrier_changes": read(base.join("carrier_changes")).parse::<u64>().ok()});
        for key in STATS {
            port[key] = json!(read(base.join("statistics").join(key)).parse::<u64>().ok());
        }
        port
    });
    let dir = Path::new("/sys/class/net/bond0/bonding");
    let members = read(dir.join("slaves"));
    let slaves: Vec<_> = members
        .split_whitespace()
        .filter(|s| matches!(*s, "ge0" | "ge1"))
        .collect();
    let mode = read(dir.join("mode"));
    let mode = if slaves.is_empty() {
        "independent"
    } else {
        mode.split_whitespace().next().unwrap_or("unknown")
    };
    // The DSA stats above are cached by the driver. Only tp2_octets
    // initiates new SMI transactions on pins shared with I2C.
    let octets = if active { octet_sample() } else { None };
    Some((
        json!({"uptime":uptime, "ports":ports, "bond":{
            "mode":mode, "slaves":slaves,
            "active": if mode == "active-backup" { read(dir.join("active_slave")) } else { String::new() }
        }}),
        octets,
    ))
}

fn response(data: &Value) -> HttpResponse {
    HttpResponse::Ok()
        .insert_header(("Cache-Control", "no-store"))
        .json(data)
}

// Linux updates these DSA counters in batches roughly every three seconds.
// Keep six half-second intervals for the rate, and one minute for the graph.
const TICK: Duration = Duration::from_millis(500);
const WINDOW: usize = 6;
const HISTORY: usize = 120;
type Rate = [f64; 2];

#[derive(Default)]
struct Series {
    changes: Option<u64>,
    samples: VecDeque<(f64, [u64; 2])>,
    rates: VecDeque<Rate>,
    octets: Option<Octets>,
}

impl Series {
    fn push(&mut self, time: f64, port: &Value, octets: Option<Octets>) {
        let changes = port["carrier_changes"].as_u64();
        let (Some(rx), Some(tx)) = (port["rx_bytes"].as_u64(), port["tx_bytes"].as_u64()) else {
            *self = Self::default();
            return;
        };
        if changes.is_none()
            || self.changes != changes
            || self.samples.back().is_some_and(|(t, prev)| {
                time <= *t || time - t > 1.0 || rx < prev[0] || tx < prev[1]
            })
        {
            *self = Self::default();
            self.changes = changes;
        }
        if changes.is_none() {
            return;
        }
        let bytes = [rx, tx];
        // Keep the Linux window warm even during live sampling. Use only
        // consecutive hardware readings for fast deltas, never mixed totals.
        self.samples.push_back((time, bytes));
        let baseline = if self.samples.len() > WINDOW {
            self.samples.pop_front()
        } else {
            None
        };
        let previous = std::mem::replace(&mut self.octets, octets);
        let (current, old, dt) = match (previous, octets) {
            (Some((before, old)), Some((stamp, current))) => {
                let ns = stamp.saturating_sub(before);
                if !(1..=1_000_000_000).contains(&ns) || current[0] < old[0] || current[1] < old[1]
                {
                    self.rates.clear();
                    return;
                }
                (current, old, ns as f64 / 1e9)
            }
            _ => match baseline {
                Some((start, old)) => (bytes, old, time - start),
                None => return,
            },
        };
        if self.rates.len() == HISTORY {
            self.rates.pop_front();
        }
        self.rates.push_back(std::array::from_fn(|i| {
            let bits = (current[i] - old[i]) as f64 * 8.0;
            (bits / dt).round() / 1e6
        }));
    }

    fn history(&self) -> Vec<Rate> {
        // Always include the latest half-second sample, even for odd lengths.
        self.rates
            .iter()
            .skip(usize::from(self.rates.len().is_multiple_of(2)))
            .step_by(2)
            .copied()
            .collect()
    }
}

fn octet_sample() -> Option<Vec<Octets>> {
    let text = fs::read_to_string(switch_attribute("tp2_octets")).ok()?;
    let mut result = Vec::with_capacity(PORTS.len());
    if text.lines().count() != PORTS.len() {
        return None;
    }
    for (line, expected) in text.lines().zip(PORTS) {
        let mut fields = line.split_whitespace();
        if fields.next()? != expected {
            return None;
        }
        let stamp = fields.next()?.parse().ok()?;
        let rx = fields.next()?.parse().ok()?;
        let tx = fields.next()?.parse().ok()?;
        if fields.next().is_some() {
            return None;
        }
        result.push((stamp, [rx, tx]));
    }
    (result.len() == PORTS.len()).then_some(result)
}

// One producer per daemon, shared by both HTTP workers and all browsers.
struct Sampler {
    last_request: Option<Instant>,
    snapshot: Option<(Instant, web::Bytes)>,
}

impl Sampler {
    fn active(&self, now: Instant) -> bool {
        // Clients poll every 0.5–1 s. Allow one missed poll.
        self.last_request
            .is_some_and(|at| now.duration_since(at) < Duration::from_secs(2))
    }
}

static SAMPLER: Mutex<Sampler> = Mutex::const_new(Sampler {
    last_request: None,
    snapshot: None,
});

pub(crate) fn start_sampler() {
    tokio::spawn(async {
        let mut series: [Series; PORTS.len()] = std::array::from_fn(|_| Series::default());
        let mut timer = tokio::time::interval(TICK);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let active = SAMPLER.lock().await.active(Instant::now());
            let Ok(Some((mut data, octets))) =
                tokio::task::spawn_blocking(move || sample(active)).await
            else {
                SAMPLER.lock().await.snapshot = None;
                continue;
            };
            let time = data["uptime"].as_f64().unwrap();
            data["sample_ms"] = json!(if octets.is_some() { 500 } else { 3000 });
            let mut history = serde_json::Map::new();
            for (i, port) in PORTS.iter().enumerate() {
                series[i].push(
                    time,
                    &data["ports"][i],
                    octets.as_ref().map(|items| items[i]),
                );
                history.insert((*port).to_owned(), json!(series[i].history()));
            }

            data["history"] = Value::Object(history);
            let bytes = web::Bytes::from(data.to_string());
            SAMPLER.lock().await.snapshot = Some((Instant::now(), bytes));
        }
    });
}

pub(super) async fn counters() -> HttpResponse {
    let mut sampler = SAMPLER.lock().await;
    sampler.last_request = Some(Instant::now());
    match sampler.snapshot.as_ref() {
        Some((at, bytes)) if at.elapsed() < Duration::from_secs(2) => HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .content_type("application/json")
            .body(bytes.clone()),
        _ => HttpResponse::ServiceUnavailable().finish(),
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Debug)]
struct Entry {
    port: String,
    mac: String,
    vlan: Option<u16>,
}

fn learned(raw: &[u8], flat: bool) -> Option<Vec<Entry>> {
    let rows = serde_json::from_slice::<Vec<Value>>(raw).ok()?;
    let mut entries = BTreeSet::new();
    let mut with_vid = BTreeSet::new();
    for row in rows {
        let (Some(port), Some(mac)) = (row["ifname"].as_str(), row["mac"].as_str()) else {
            continue;
        };
        if !(PORTS.contains(&port) || port == "bond0")
            || !matches!(
                row["state"].as_str(),
                Some("" | "dynamic" | "reachable" | "stale")
            )
            || mac.len() != 17
            || mac == "00:00:00:00:00:00"
            || !mac.bytes().enumerate().all(|(i, b)| {
                if i % 3 == 2 {
                    b == b':'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
            || u8::from_str_radix(&mac[..2], 16).ok()? & 1 != 0
        {
            continue;
        }
        let mac = mac.to_ascii_lowercase();
        let vlan = match row["vlan"].as_u64() {
            Some(vid @ 1..=4094) => Some(vid as u16),
            Some(0) | None if flat => Some(1),
            Some(0) | None => None,
            _ => continue,
        };
        if vlan.is_some() {
            with_vid.insert((port.to_string(), mac.clone()));
        }
        entries.insert(Entry {
            port: port.to_string(),
            mac,
            vlan,
        });
    }
    // iproute2 reports the same address via br0 and via the ASIC ("self").
    // Only collapse an unspecified VID if a more precise row exists.
    Some(
        entries
            .into_iter()
            .filter(|entry| {
                entry.vlan.is_some() || !with_vid.contains(&(entry.port.clone(), entry.mac.clone()))
            })
            .collect(),
    )
}

// Each bridge dump scans the ASIC. Coalesce concurrent browser requests.
static FDB: Mutex<Option<(Instant, Value)>> = Mutex::const_new(None);
pub(super) async fn macs() -> HttpResponse {
    let mut cache = FDB.lock().await;
    if let Some((at, data)) = cache.as_ref() {
        if at.elapsed() < Duration::from_secs(3) {
            return response(data);
        }
    }
    let dump = Command::new("/sbin/bridge")
        .args(["-j", "fdb", "show", "br", "br0"])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let Ok(Ok(out)) = timeout(Duration::from_secs(4), dump).await else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    if !out.status.success() {
        return HttpResponse::ServiceUnavailable().finish();
    }
    let flat = read("/sys/class/net/br0/bridge/vlan_filtering") == "0";
    let Some(rows) = learned(&out.stdout, flat) else {
        return HttpResponse::ServiceUnavailable().finish();
    };
    let data = json!({"entries":rows});
    let result = response(&data);
    *cache = Some((Instant::now(), data));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rates_cover_driver_batches_and_expire() {
        let mut series = Series::default();
        for n in 0..=150 {
            let batches = n / 6;
            series.push(n as f64 * 0.5, &json!({"rx_bytes": batches * 375000, "tx_bytes": batches * 750000, "carrier_changes": 1}), None);
            if n < 6 {
                assert!(series.history().is_empty());
            } else {
                assert_eq!(series.history().last(), Some(&[1., 2.]));
            }
        }
        assert_eq!(series.history().len(), 60);
        assert_eq!(series.rates.len(), 120);
        for (t, rx, changes) in [(75.5, 0, 1), (79., 10, 1), (79.5, 20, 2)] {
            series.push(
                t,
                &json!({"rx_bytes":rx,"tx_bytes":0,"carrier_changes":changes}),
                None,
            );
            assert!(series.history().is_empty());
            assert_eq!(series.samples.len(), 1);
        }
        series.push(80., &json!({}), None);
        assert!(series.samples.is_empty());
    }
    #[test]
    fn fast_reads_expire_after_clients_stop_polling() {
        let mut sampler = Sampler {
            last_request: None,
            snapshot: None,
        };
        let now = Instant::now();
        assert!(!sampler.active(now));
        sampler.last_request = Some(now);
        assert!(sampler.active(now + Duration::from_millis(1500)));
        assert!(!sampler.active(now + Duration::from_secs(2)));
    }

    #[test]
    fn a_full_minute_survives_starting_and_stopping_fast_reads() {
        let mut series = Series::default();
        for n in 0..=140 {
            let port = json!({"rx_bytes": n * 62500, "tx_bytes": n * 125000, "carrier_changes": 1});
            let fast = match n {
                130 => Some((1_000_000_000, [0, 0])),
                131 => Some((1_100_000_000, [125_000, 250_000])),
                135 => Some((1_200_000_000, [500_000, 750_000])),
                _ => None,
            };
            series.push(n as f64 * 0.5, &port, fast);
            if n >= 126 {
                let history = series.history();
                assert_eq!(history.len(), 60);
                let expected = if n == 131 { [10., 20.] } else { [1., 2.] };
                assert_eq!(history.last(), Some(&expected));
            }
        }
    }

    #[test]
    fn octets_use_hardware_timestamp_and_reset_on_counter_decrease() {
        let mut series = Series::default();
        let port = json!({"rx_bytes": 1, "tx_bytes": 1, "carrier_changes": 1});
        series.push(1.0, &port, Some((1_000_000_000, [0, 0])));
        series.push(1.5, &port, Some((1_100_000_000, [125_000, 250_000])));
        assert_eq!(series.history().last(), Some(&[10., 20.]));
        series.push(2.0, &port, Some((1_600_000_000, [0, 0])));
        assert!(series.history().is_empty());
    }
    #[test]
    fn learn_only_unicast_and_preserve_distinct_vlan_and_port() {
        let raw = br#"[
            {"mac":"02:00:00:00:00:01","ifname":"node1","state":"","master":"br0"},
            {"mac":"02:00:00:00:00:01","ifname":"node1","state":"","vlan":2,"flags":["self"]},
            {"mac":"02:00:00:00:00:01","ifname":"node1","state":"","vlan":2,"master":"br0"},
            {"mac":"02:00:00:00:00:01","ifname":"node1","state":"","vlan":12},
            {"mac":"02:00:00:00:00:01","ifname":"node2","state":""},
            {"mac":"02:00:00:00:00:08","ifname":"ge0","state":"permanent"},
            {"mac":"01:00:00:00:00:01","ifname":"ge0","state":""},
            {"mac":"02:00:00:00:00:01","ifname":"br0","state":""}
        ]"#;
        let rows = learned(raw, false).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.vlan).collect::<Vec<_>>(),
            [Some(2), Some(12), None]
        );
        assert_eq!(
            learned(
                br#"[{"ifname":"ge0","mac":"06:bb:00:00:00:aa","state":""}]"#,
                true
            )
            .unwrap()[0]
                .vlan,
            Some(1)
        );
        assert!(learned(b"error", false).is_none());
    }
}
