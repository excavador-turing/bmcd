//! What a real Turing Pi 2 supplies besides its GPIO: where its files are and
//! how it says which board it is.
//!
//! A `stubbed` build does not compile this file. `hal/stub/` has the same
//! functions for the simulated board, so the rest of the daemon asks
//! `crate::hal` and does not know which of the two answers.
use crate::app::address_applier::ApplyError;
use crate::hal::NodeId;
use board_info::{BoardInfo, BoardInfoAttribute};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

/// What reboots the BMC.
pub const SHUTDOWN: &str = "shutdown";

/// Called once at start, before anything reads the board.
pub fn start(_arguments: &clap::ArgMatches) -> anyhow::Result<()> {
    Ok(())
}

/// The command line of a board binary has no options of its own.
pub fn add_arguments(command: clap::Command) -> clap::Command {
    command
}

/// Where a file of the board is: where its name says.
pub fn path(name: &str) -> PathBuf {
    name.into()
}

/// True on a Turing Pi 2 v2.4, by the model in its device tree.
pub fn is_legacy_board() -> bool {
    std::fs::read_to_string("/proc/device-tree/model").is_ok_and(|model| model.contains("v2.4"))
}

/// Seconds since the BMC booted, as `/proc/uptime` gives it.
pub fn uptime_seconds() -> Option<f64> {
    let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
    uptime.split_whitespace().next()?.parse().ok()
}

/// Model, hardware revision and factory serial as the EEPROM holds them,
/// padding included.
pub fn eeprom_fields() -> io::Result<[String; 3]> {
    let info = BoardInfo::load()?;
    Ok([
        BoardInfoAttribute::ProductName,
        BoardInfoAttribute::HwVersion,
        BoardInfoAttribute::FactorySerial,
    ]
    .map(|attribute| info.value_of(&attribute)))
}

/// The consoles of node 1 to 4.
///
/// This is a quick and dirty way to detect which serial devices to load. At
/// some point in time the mapping of ttySx devices to the uart ports changed
/// to align them numerically with the nodes.
pub fn serial_devices() -> [String; 4] {
    let device_type = Path::new("/sys/class/tty/ttyS3/device/of_node/device_type");
    if matches!(std::fs::read_to_string(device_type), Ok(str) if str == "uart3") {
        ["/dev/ttyS2", "/dev/ttyS1", "/dev/ttyS4", "/dev/ttyS5"]
    } else {
        ["/dev/ttyS1", "/dev/ttyS2", "/dev/ttyS3", "/dev/ttyS4"]
    }
    .map(String::from)
}

/// Nothing is simulated: the command runs.
pub fn simulated_command(_program: &str, _args: &[&str]) -> Option<Result<String, ApplyError>> {
    None
}

/// Nothing is simulated: the bridge is asked.
pub fn simulated_mac_table() -> Option<Vec<u8>> {
    None
}

/// Nothing is simulated: the file system is asked.
pub fn presents_as_mounted(_directory: &Path) -> bool {
    false
}

/// Nothing is simulated: the node is looked for on the USB port.
pub fn simulated_node(_node: NodeId) -> Option<io::Result<PathBuf>> {
    None
}

/// Every interface but the loopback, with its address.
pub fn interface_addresses() -> Vec<(String, String)> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback() || i.is_link_local())
        .map(|i| (i.name.clone(), i.ip().to_string()))
        .collect()
}

pub fn restart_br0() -> io::Result<()> {
    let status = Command::new("sh")
        .args(["-c", "ifdown br0 && ifup br0"])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(status.to_string()))
    }
}

/// Leaves the word for the boot ROM that makes the next boot enter FEL.
pub async fn enter_fel() -> io::Result<()> {
    let mut mem = tokio::fs::OpenOptions::new()
        .write(true)
        .open("/dev/mem")
        .await?;
    mem.seek(io::SeekFrom::Start(0x0709_0108)).await?;
    mem.write_u32(0x5AA5_A55A).await
}

/// The switch driver's QoS attribute.
pub fn read_qos(attribute: &Path) -> io::Result<String> {
    std::fs::read_to_string(attribute)
}

pub fn write_qos(attribute: &Path, text: &str) -> io::Result<()> {
    std::fs::write(attribute, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The flag exists only on a stubbed build. A board binary treats it as an
    /// unknown option, the same as any other flag it does not have.
    #[test]
    fn a_board_binary_does_not_know_board_revision() {
        assert!(add_arguments(clap::Command::new("bmcd"))
            .try_get_matches_from(["bmcd", "--board-revision", "v2.4"])
            .is_err());
    }
}
