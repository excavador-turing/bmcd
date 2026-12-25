// SPDX-License-Identifier: Apache-2.0
//! Read-only DSA diagnostics. No client-supplied paths or commands.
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
fn sample() -> Option<(Value, Option<Vec<Octets>>)> {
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
    let octets = octet_sample();
    Some((
        json!({"uptime":uptime, "ports":ports, "bond":{
            "mode":mode, "active":read(dir.join("active_slave")), "slaves":slaves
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
const OCTETS: &str = "/sys/bus/platform/devices/switch@smi/tp2_octets";

#[derive(Default)]
struct Series {
    changes: Option<u64>,
    samples: VecDeque<(f64, [u64; 2])>,
    rates: VecDeque<Rate>,
    octets: Option<(u64, [u64; 2])>,
    octet_source: bool,
}

impl Series {
    fn push(&mut self, time: f64, port: &Value, octets: Option<(u64, [u64; 2])>) {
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
        if octets.is_some() != self.octet_source {
            self.samples.clear();
            self.rates.clear();
            self.octets = None;
            self.octet_source = octets.is_some();
        }
        if let Some((stamp, current)) = octets {
            if let Some((old_stamp, old)) = self.octets {
                let dt = stamp.saturating_sub(old_stamp);
                if (1..=1_000_000_000).contains(&dt)
                    && current.iter().zip(old).all(|(now, before)| now >= &before)
                {
                    let seconds = dt as f64 / 1e9;
                    let rate = std::array::from_fn(|i| {
                        ((current[i] - old[i]) as f64 * 8.0 / seconds).round() / 1e6
                    });
                    if self.rates.len() == HISTORY {
                        self.rates.pop_front();
                    }
                    self.rates.push_back(rate);
                } else {
                    self.rates.clear();
                }
            }
            self.octets = Some((stamp, current));
        }
        if self.octet_source {
            return;
        }
        self.samples.push_back((time, bytes));
        if self.samples.len() <= WINDOW {
            return;
        }
        let (start, old) = self.samples.pop_front().unwrap();
        let dt = time - start;
        if self.rates.len() == HISTORY {
            self.rates.pop_front();
        }
        self.rates.push_back(std::array::from_fn(|i| {
            let bits = (bytes[i] - old[i]) as f64 * 8.0;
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

fn octet_sample() -> Option<Vec<(u64, [u64; 2])>> {
    let text = std::fs::read_to_string(OCTETS).ok()?;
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
static SNAPSHOT: Mutex<Option<(Instant, web::Bytes)>> = Mutex::const_new(None);

pub(crate) fn start_sampler() {
    tokio::spawn(async {
        let mut series: [Series; PORTS.len()] = std::array::from_fn(|_| Series::default());
        let mut timer = tokio::time::interval(TICK);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let Ok(Some((mut data, octets))) = tokio::task::spawn_blocking(sample).await else {
                *SNAPSHOT.lock().await = None;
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
            *SNAPSHOT.lock().await = Some((Instant::now(), bytes));
        }
    });
}

pub(super) async fn counters() -> HttpResponse {
    match SNAPSHOT.lock().await.as_ref() {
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
    fn octets_use_hardware_timestamp_and_reset_on_source_change() {
        let mut series = Series::default();
        let port = json!({"rx_bytes": 1, "tx_bytes": 1, "carrier_changes": 1});
        series.push(1.0, &port, Some((1_000_000_000, [0, 0])));
        series.push(1.5, &port, Some((1_100_000_000, [125_000, 250_000])));
        assert_eq!(series.history().last(), Some(&[10., 20.]));
        series.push(2.0, &port, None);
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
