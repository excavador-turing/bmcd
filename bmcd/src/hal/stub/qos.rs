//! The simulated `tp2_qos` attribute of the switch driver.
//!
//! The same text in and out, and the same trial, as the driver in BMC-Firmware
//! (`net-dsa-rtl8365mb-add-TP2-port-QoS-and-octet-sampling.patch`): a policy
//! runs for 120 seconds, and is undone unless it is confirmed by its number.
use super::{path, sim_root};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const LABELS: [&str; 6] = ["node1", "node2", "node3", "node4", "ge0", "ge1"];
const TRIAL: Duration = Duration::from_secs(120);

#[derive(Debug, Serialize, Deserialize)]
struct Qos {
    /// One line for each port, as the driver prints them.
    active: String,
    trial: Option<Trial>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Trial {
    id: u32,
    saved: String,
    ends: SystemTime,
}

static LOCK: Mutex<()> = Mutex::new(());

fn state_file() -> PathBuf {
    sim_root().join("qos.json")
}

/// The policy a boot leaves: the confirmed one, as `S93tp2qos` applies it, or
/// no limits.
pub(super) fn boot() -> io::Result<()> {
    let confirmed = fs::read_to_string(path("/etc/tp2/qos.conf"))
        .ok()
        .filter(|policy| valid(policy));
    let active = confirmed.unwrap_or_else(|| {
        LABELS
            .iter()
            .map(|name| format!("{name} 0 0 0\n"))
            .collect()
    });
    // The image has the directory, and the daemon puts the file there.
    fs::create_dir_all(path("/etc/tp2"))?;
    save(&Qos {
        active,
        trial: None,
    })?;
    // The daemon looks for the attribute before it reads it.
    fs::write(
        path("/sys/bus/platform/devices/ethernet-switch/tp2_qos"),
        "",
    )
}

fn save(qos: &Qos) -> io::Result<()> {
    fs::write(state_file(), serde_json::to_vec(qos)?)
}

/// The state now, with a trial that has run out undone.
fn load() -> io::Result<Qos> {
    let mut qos: Qos = serde_json::from_slice(&fs::read(state_file())?)?;
    if let Some(trial) = qos.trial.take_if(|trial| trial.ends <= SystemTime::now()) {
        qos.active = trial.saved;
        save(&qos)?;
    }
    Ok(qos)
}

/// A unit test hands these functions a file of its own.
fn is_simulated(attribute: &Path) -> bool {
    attribute.starts_with(path("/sys"))
}

pub fn read_qos(attribute: &Path) -> io::Result<String> {
    if !is_simulated(attribute) {
        return fs::read_to_string(attribute);
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let qos = load()?;
    let head = match qos.trial {
        Some(trial) => {
            let left = trial.ends.duration_since(SystemTime::now());
            let seconds = left.unwrap_or_default().as_secs_f64().ceil();
            format!("pending {seconds} {}\n", trial.id)
        }
        None => "idle\n".to_string(),
    };
    Ok(head + &qos.active)
}

pub fn write_qos(attribute: &Path, text: &str) -> io::Result<()> {
    if !is_simulated(attribute) {
        return fs::write(attribute, text);
    }
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut qos = load()?;
    match text.split_once(' ') {
        Some((action @ ("confirm" | "revert"), id)) => {
            let trial = qos
                .trial
                .take_if(|trial| id.trim_end().parse() == Ok(trial.id))
                .ok_or_else(|| io::Error::from_raw_os_error(nix::libc::ESTALE))?;
            if action == "revert" {
                qos.active = trial.saved;
            }
        }
        _ if qos.trial.is_some() => return Err(io::Error::from_raw_os_error(nix::libc::EBUSY)),
        _ if valid(text) => {
            let now = SystemTime::now();
            let id = now
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(1, |since| since.subsec_nanos().max(1));
            qos.trial = Some(Trial {
                id,
                saved: std::mem::replace(&mut qos.active, text.to_string()),
                ends: now + TRIAL,
            });
        }
        _ => return Err(io::Error::from_raw_os_error(nix::libc::EINVAL)),
    }
    save(&qos)
}

/// Six lines, in port order, in the steps the switch has.
fn valid(policy: &str) -> bool {
    let line = |(line, label): (&str, &str)| {
        let words: Vec<&str> = line.split(' ').collect();
        let [name, rates @ .., priority] = words.as_slice() else {
            return false;
        };
        *name == label
            && rates.len() == 2
            && rates.iter().all(|rate| {
                rate.parse::<u32>()
                    .is_ok_and(|rate| rate <= 1_000_000 && rate % 8 == 0)
            })
            && priority.parse::<u32>().is_ok_and(|priority| priority <= 7)
    };
    policy.lines().count() == LABELS.len() && policy.lines().zip(LABELS).all(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rate: u32) -> String {
        LABELS
            .iter()
            .map(|name| format!("{name} {rate} 0 0\n"))
            .collect()
    }

    #[test]
    fn a_trial_is_confirmed_reverted_or_runs_out() {
        let _dir = crate::hal::simulated_board();
        let attribute = path("/sys/bus/platform/devices/ethernet-switch/tp2_qos");
        let id = || {
            let text = read_qos(&attribute).unwrap();
            let head: Vec<&str> = text.lines().next().unwrap().split(' ').collect();
            assert_eq!(head[0], "pending", "{text}");
            head[2].to_string()
        };
        assert_eq!(
            read_qos(&attribute).unwrap(),
            format!("idle\n{}", policy(0))
        );
        assert!(write_qos(&attribute, "node1 7 0 0\n").is_err());

        write_qos(&attribute, &policy(800)).unwrap();
        assert!(read_qos(&attribute).unwrap().starts_with("pending 120 "));
        assert!(
            write_qos(&attribute, &policy(1600)).is_err(),
            "one at a time"
        );
        assert!(write_qos(&attribute, "revert 0\n").is_err(), "stale number");
        write_qos(&attribute, &format!("revert {}\n", id())).unwrap();
        assert_eq!(
            read_qos(&attribute).unwrap(),
            format!("idle\n{}", policy(0))
        );

        write_qos(&attribute, &policy(800)).unwrap();
        write_qos(&attribute, &format!("confirm {}\n", id())).unwrap();
        assert_eq!(
            read_qos(&attribute).unwrap(),
            format!("idle\n{}", policy(800))
        );

        write_qos(&attribute, &policy(1600)).unwrap();
        let mut qos = load().unwrap();
        qos.trial.as_mut().unwrap().ends = SystemTime::now();
        save(&qos).unwrap();
        assert_eq!(
            read_qos(&attribute).unwrap(),
            format!("idle\n{}", policy(800))
        );
    }
}
