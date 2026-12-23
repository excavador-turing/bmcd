// Copyright 2023 Turing Machines
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use board_info::BoardInfoAttribute;
use std::collections::HashMap;
use std::io;
use std::io::BufRead;
use std::path::Path;

use crate::app::address_applier::SystemExec;
use crate::app::network_interfaces::{self, Snapshot};
use crate::app::sdcard_files::SDCARD_ROOT;
use schemars::JsonSchema;
use serde::Serialize;

/// The IPv4 address and MAC `tpi info` and `/api/bmc?opt=info` report: those
/// of the board's primary interface.
///
/// That is the device of the IPv4 default route, or failing that the first up
/// interface with a global IPv4 address -- `br0` on a stock board, and
/// whichever bridge carries the default route on one whose
/// `/etc/network/interfaces` was split by hand. It used to be `br0` only, so
/// a board without one reported "Unknown".
pub fn primary_info(snapshot: &Snapshot) -> (Option<String>, Option<String>) {
    let mac = snapshot
        .primary()
        .map(|i| i.mac.clone())
        .filter(|m| !m.is_empty());
    (snapshot.primary_ipv4(), mac)
}

/// What `tpi info` used to read, for when `ip` has nothing to say: the
/// IPv4 of `br0` -- link-local included, which a board that has not got a
/// lease yet still shows -- else the first other non-loopback IPv4 by name.
pub fn fallback_ipv4(addresses: &[(String, std::net::Ipv4Addr)]) -> Option<(String, String)> {
    let mut sorted: Vec<&(String, std::net::Ipv4Addr)> = addresses.iter().collect();
    sorted.sort_by(|a, b| {
        (a.0 != network_interfaces::MANAGED, &a.0).cmp(&(b.0 != network_interfaces::MANAGED, &b.0))
    });
    sorted
        .first()
        .map(|(name, ip)| (name.clone(), ip.to_string()))
}

/// [`primary_info`] for the board as it is now. When `ip` is missing or the
/// board has no global IPv4 address, the IP is read the way it used to be
/// (through the kernel's address list), so `tpi info` does not turn into
/// "Unknown" on a board that has an address of some kind. The MAC falls back
/// to what the kernel says the interface has.
pub async fn get_primary_info() -> (Option<String>, String) {
    let snapshot = tokio::task::spawn_blocking(|| network_interfaces::snapshot(&SystemExec))
        .await
        .unwrap_or_default();
    let (ip, mac) = primary_info(&snapshot);
    if let (Some(ip), Some(mac)) = (&ip, &mac) {
        return (Some(ip.clone()), mac.clone());
    }
    let mut device = snapshot.primary().map(|i| i.name.clone());
    let ip = match ip {
        Some(ip) => Some(ip),
        None => {
            let addresses: Vec<(String, std::net::Ipv4Addr)> = if_addrs::get_if_addrs()
                .unwrap_or_default()
                .into_iter()
                .filter(|i| !i.is_loopback())
                .filter_map(|i| match i.ip() {
                    std::net::IpAddr::V4(ip) => Some((i.name, ip)),
                    _ => None,
                })
                .collect();
            fallback_ipv4(&addresses).map(|(name, ip)| {
                device = Some(name);
                ip
            })
        }
    };
    let mac = match mac {
        Some(mac) => mac,
        None => get_mac_address(device.as_deref().unwrap_or(network_interfaces::MANAGED)).await,
    };
    (ip, mac)
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct NetInfo {
    device: String,
    ip: String,
    mac: String,
}

pub async fn get_net_interfaces() -> Vec<NetInfo> {
    let mut result = Vec::new();
    let Some(interfaces) = if_addrs::get_if_addrs().ok() else {
        return result;
    };

    for interface in interfaces
        .iter()
        .filter(|i| !i.is_loopback() || i.is_link_local())
    {
        result.push(NetInfo {
            device: interface.name.clone(),
            ip: interface.ip().to_string(),
            mac: get_mac_address(&interface.name).await,
        });
    }

    result
}

pub async fn get_mac_address(interface: &str) -> String {
    tokio::fs::read_to_string(format!("/sys/class/net/{}/address", interface))
        .await
        .unwrap_or("Unknown".to_owned())
        .trim_end_matches(['\0', '\n'])
        .to_string()
}

pub fn get_fs_stat(device: &str) -> anyhow::Result<(u64, u64)> {
    let stat = nix::sys::statvfs::statvfs(device)?;
    let total = stat.blocks() as u64 * stat.fragment_size() as u64;
    let free = stat.blocks_free() as u64 * stat.fragment_size() as u64;

    Ok((total, free))
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct StorageInfo {
    name: String,
    total_bytes: u64,
    bytes_free: u64,
    /// Whether a card is actually mounted at `/mnt/sdcard`. Only the `SD card`
    /// entry carries it; the `BMC` entry has no such question and omits it.
    ///
    /// `total_bytes` and `bytes_free` of the `SD card` entry are NOT a
    /// statement about a card when this is false: `statvfs` on the empty mount
    /// point answers for the volume underneath it, which is the BMC's own, and
    /// they are left as reported so a client that reads only the sizes behaves
    /// as it always did. Read this field instead of comparing sizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mounted: Option<bool>,
}

/// The `SD card` entry. `mounted` is decided by the caller, from the mount
/// table's own test, never from the sizes.
fn sd_card_entry(total: u64, free: u64, mounted: bool) -> StorageInfo {
    StorageInfo {
        name: "SD card".to_string(),
        total_bytes: total,
        bytes_free: free,
        mounted: Some(mounted),
    }
}

pub fn get_storage_info() -> Vec<StorageInfo> {
    let mut info = vec![];

    if let Ok((total, free)) = get_fs_stat("/") {
        info.push(StorageInfo {
            name: "BMC".to_string(),
            total_bytes: total,
            bytes_free: free,
            mounted: None,
        });
    }

    // The entry's presence rule is unchanged: the device exists and statvfs
    // answers. Whether a card is in it is the new, separate fact.
    if crate::app::upgrade_worker::card_inserted() {
        if let Ok((total, free)) = get_fs_stat(SDCARD_ROOT) {
            // An error reads as false (and is logged): the field answers "is a
            // card mounted", and one that cannot be checked is not known to be.
            let mounted = crate::app::upgrade_worker::is_mounted_or_false(Path::new(SDCARD_ROOT));
            info.push(sd_card_entry(total, free, mounted));
        }
    }
    info
}

/// What the running image says about itself, and what the EEPROM says about
/// the board. The API layer asks here; `app` does not ask the API.
pub(crate) async fn read_os_release() -> std::io::Result<HashMap<String, String>> {
    let buffer = tokio::fs::read("/etc/os-release").await?;
    let mut results = HashMap::new();
    for line in buffer.as_slice().lines() {
        let line = line?;
        if let Some((key, value)) = line.split_once('=') {
            results.insert(key.to_string(), value.to_string());
        }
    }
    Ok(results)
}

/// The firmware version of the running image, out of /etc/os-release. Same
/// key `get_about` sends as `version`, with the quotes os-release puts around
/// a value stripped -- `get_about` passes them through, and something may be
/// matching on that, so it is left as it is.
pub(crate) async fn firmware_version() -> Option<String> {
    let os_release = read_os_release().await.ok()?;
    os_release
        .get("VERSION")
        .map(|version| version.trim_matches('"').to_string())
}

/// The Buildroot release the image was built from, out of a parsed
/// /etc/os-release.
///
/// `PRETTY_NAME` carries the Turing Pi firmware release, not the Buildroot
/// one, so a board built on Buildroot 2025.02.17 reported "Turing Pi v2.2.0"
/// as its buildroot release. post_build.sh writes the actual release to
/// `BUILDROOT_VERSION`; images built before that key existed still only have
/// `PRETTY_NAME` to offer.
pub(crate) fn buildroot_release(os_release: &HashMap<String, String>) -> Option<String> {
    os_release
        .get("BUILDROOT_VERSION")
        .or_else(|| os_release.get("PRETTY_NAME"))
        .map(|release| release.trim_matches('"').to_string())
}

/// The kernel release, as `uname -r` reports it -- `6.12.109`.
///
/// `/proc/sys/kernel/osrelease` holds exactly the release, so there is
/// nothing to parse. The
/// alternative, `/proc/version`, wraps the same string in a banner carrying
/// the build host and a build timestamp; an About page needs neither, and
/// `/info` has already been one unauthenticated surface too many.
pub(crate) async fn read_kernel_release() -> io::Result<String> {
    let release = tokio::fs::read_to_string("/proc/sys/kernel/osrelease")
        .await?
        .trim_end_matches(['\0', '\n'])
        .to_string();

    Ok(release)
}

/// Model, hardware revision and factory serial, all three out of the board's
/// 24c02 EEPROM at i2c 0x50. `board_info` already reads and lays out that
/// EEPROM for the first two; the serial is the next field along in the same
/// 50-byte header, so this is one more `value_of` and not a second reader.
pub(crate) async fn read_board_info() -> io::Result<(String, String, Option<String>)> {
    let info = ::board_info::BoardInfo::load()?;
    // The model and the revision are strings in the answer, empty when the
    // EEPROM has nothing readable in them, as for a board that cannot be read
    // at all. The serial can be told apart, so it is `None`.
    let board_model =
        trim_eeprom_field(info.value_of(&BoardInfoAttribute::ProductName)).unwrap_or_default();
    let board_revision = clean_board_revision(info.value_of(&BoardInfoAttribute::HwVersion));
    let board_serial = trim_eeprom_field(info.value_of(&BoardInfoAttribute::FactorySerial));
    Ok((board_model, board_revision, board_serial))
}

/// Strips the padding off a fixed-width EEPROM text field. The factory writes
/// 16 bytes whatever the serial is, padded with NUL, and an erased EEPROM
/// reads back as 0xff, which `from_utf8_lossy` turns into replacement
/// characters. A field with nothing left after that is `None`: a board whose
/// EEPROM was never programmed should say it has no serial, not report a
/// string of padding as one.
///
/// The field is text up to its first NUL, as a C string is. What is left must
/// be printable: bytes that decode to replacement or control characters in the
/// middle of the text mean the field is not text at all (a half-programmed or
/// corrupted EEPROM), and showing them is showing noise.
pub(crate) fn trim_eeprom_field(value: String) -> Option<String> {
    let text = value.split('\0').next().unwrap_or_default();
    let trimmed = text.trim_matches(|c: char| c == '\u{fffd}' || c.is_whitespace());
    let readable =
        !trimmed.is_empty() && !trimmed.chars().any(|c| c == '\u{fffd}' || c.is_control());
    readable.then(|| trimmed.to_string())
}

/// What `board_info` makes of a hardware version that was never written: the
/// version is 16 bits, `v<5 bits>.<5 bits>.<6 bits>`, so an erased EEPROM
/// (all 0xff) reads as the largest version there is and a zeroed one as
/// `v0.0.0`. Neither is a revision a board has.
pub(crate) fn clean_board_revision(revision: String) -> String {
    match revision.as_str() {
        "v31.31.63" | "v0.0.0" => String::new(),
        _ => revision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::network_interfaces::parse_snapshot;
    use crate::app::network_interfaces::tests::{ADDR_SPLIT, ADDR_STOCK, ROUTE_SPLIT, ROUTE_STOCK};

    #[test]
    fn tpi_info_on_a_stock_board_is_br0s_address_and_mac() {
        let (ip, mac) = primary_info(&parse_snapshot(ADDR_STOCK, ROUTE_STOCK));
        assert_eq!(ip.as_deref(), Some("192.168.77.30"));
        assert_eq!(mac.as_deref(), Some("aa:bb:cc:00:00:10"));
    }

    /// The report this exists for: no `br0`, and `tpi info` said "Unknown".
    #[test]
    fn tpi_info_on_a_split_board_is_the_default_routes_bridge() {
        let (ip, mac) = primary_info(&parse_snapshot(ADDR_SPLIT, ROUTE_SPLIT));
        assert_eq!(ip.as_deref(), Some("10.20.0.5"));
        assert_eq!(mac.as_deref(), Some("aa:bb:cc:00:00:30"));
        // Even with no default route there is an address to report.
        let (ip, _) = primary_info(&parse_snapshot(ADDR_SPLIT, "[]"));
        assert_eq!(ip.as_deref(), Some("192.168.1.10"));
    }

    #[test]
    fn the_fallback_prefers_br0_including_link_local_then_the_first_by_name() {
        let a = |n: &str, ip: &str| (n.to_string(), ip.parse().unwrap());
        assert_eq!(
            fallback_ipv4(&[a("usb0", "192.168.8.2"), a("br0", "169.254.7.7")]),
            Some(("br0".to_string(), "169.254.7.7".to_string()))
        );
        assert_eq!(
            fallback_ipv4(&[a("br-wan", "10.0.0.2"), a("br-lan", "169.254.1.1")]),
            Some(("br-lan".to_string(), "169.254.1.1".to_string()))
        );
        assert_eq!(fallback_ipv4(&[]), None);
    }

    /// The SD card entry says whether a card is in; the BMC entry's shape is
    /// what it always was. Sizes are untouched when no card is mounted, so an
    /// older client that compares them with the BMC's keeps working.
    #[test]
    fn the_sd_card_entry_carries_mounted_and_the_bmc_entry_does_not() {
        let card = serde_json::to_value(sd_card_entry(100, 40, true)).unwrap();
        assert_eq!(
            card,
            serde_json::json!({
                "name": "SD card", "total_bytes": 100, "bytes_free": 40, "mounted": true
            })
        );

        let empty = serde_json::to_value(sd_card_entry(100, 40, false)).unwrap();
        assert_eq!(empty["mounted"], false);
        assert_eq!(empty["total_bytes"], 100);

        let bmc = serde_json::to_value(StorageInfo {
            name: "BMC".to_string(),
            total_bytes: 100,
            bytes_free: 40,
            mounted: None,
        })
        .unwrap();
        assert_eq!(
            bmc,
            serde_json::json!({"name": "BMC", "total_bytes": 100, "bytes_free": 40})
        );
    }

    #[test]
    fn a_board_with_no_address_reports_none() {
        assert_eq!(primary_info(&Snapshot::default()), (None, None));
    }
}
