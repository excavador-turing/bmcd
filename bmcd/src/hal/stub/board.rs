//! The simulated board a `stubbed` build presents.
//!
//! Revision is chosen once at start, from `--board-revision` or
//! `BMCD_BOARD_REVISION`. The host device tree is never consulted for that
//! choice. A process that finds a Turing Pi device tree refuses to start:
//! a stub on a real board would report rails that are not the real ones.
//!
//! Everything the simulation writes is under one directory, [`sim_root`], so
//! a stubbed process on a workstation leaves the workstation alone. Passwords
//! and SSH keys are not simulated, so it does not run as root there.

use anyhow::{bail, Context};
use clap::{Arg, ArgMatches, Command};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Where the simulation keeps sysfs and the rest of the fake board, unless
/// `BMCD_SIM_ROOT` names another directory.
const DEFAULT_SIM_ROOT: &str = "/run/bmcd-sim";
/// What the board keeps in flash: everything under `/etc`. It outlives a power
/// cut, which [`DEFAULT_SIM_ROOT`] does not. With `BMCD_SIM_ROOT` it is `state`
/// in that directory.
const DEFAULT_STATE_DIR: &str = "/var/lib/bmcd-sim";

/// What a boot of the simulated board makes anew, as RAM and the kernel do.
const VOLATILE: [&str; 10] = [
    "dev", "net.json", "power", "proc", "qos.json", "reboot", "run", "sys", "usr", "var",
];
/// What else is in the simulation root. A directory with anything beyond the
/// two lists is not one, and `BMCD_SIM_ROOT` must not name it.
const KEPT: [&str; 5] = ["bmcd-sim", "booted", "calls.log", "cmdline", "state"];
/// Written by bmcd once the directory is accepted. A non-empty directory
/// without it is somebody else's, even if the names look familiar.
const MARKER: &str = "bmcd-sim";

/// What reboots the simulated board. The `shutdown` of the computer it runs on
/// is never called.
pub const SHUTDOWN: &str = "/usr/libexec/bmcd-stub/shutdown";

const DEVICE_TREE_MODEL: &str = "/proc/device-tree/model";
/// Set to `1` by a container made for the stub, where root owns nothing but
/// the container.
const CONTAINER_MARK: &str = "BMCD_STUB_CONTAINER";

/// The four revisions the simulation can present. Hardware differences among
/// v2.5, v2.5.1 and v2.5.2 are not visible in the API, so they share one
/// later-board behaviour and differ only in the identity string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revision {
    V24,
    V25,
    V251,
    V252,
}

impl Revision {
    const ALL: [Revision; 4] = [Revision::V24, Revision::V25, Revision::V251, Revision::V252];

    fn parse(value: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|revision| revision.as_str() == value)
            .ok_or_else(|| "expected v2.4, v2.5, v2.5.1 or v2.5.2".to_string())
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Revision::V24 => "v2.4",
            Revision::V25 => "v2.5",
            Revision::V251 => "v2.5.1",
            Revision::V252 => "v2.5.2",
        }
    }

    /// v2.4 is the legacy board: USB multiplexer, not latching, no fan.
    pub fn is_legacy(self) -> bool {
        matches!(self, Revision::V24)
    }
}

static REVISION: Mutex<Revision> = Mutex::new(Revision::V25);
/// The directory `BMCD_SIM_ROOT` names.
#[cfg(not(test))]
static NAMED_ROOT: Mutex<Option<PathBuf>> = Mutex::new(None);
#[cfg(test)]
thread_local! {
    /// A test that has a simulated board does not share it with the others.
    static NAMED_ROOT: Mutex<Option<PathBuf>> = const { Mutex::new(None) };
}

#[cfg(not(test))]
fn with_named_root<T>(f: impl FnOnce(&Mutex<Option<PathBuf>>) -> T) -> T {
    f(&NAMED_ROOT)
}
#[cfg(test)]
fn with_named_root<T>(f: impl FnOnce(&Mutex<Option<PathBuf>>) -> T) -> T {
    NAMED_ROOT.with(f)
}

fn named_root() -> Option<PathBuf> {
    with_named_root(|root| root.lock().expect("sim root").clone())
}

fn name_root(root: PathBuf) {
    with_named_root(|named| *named.lock().expect("sim root") = Some(root));
}

pub fn sim_root() -> PathBuf {
    named_root().unwrap_or_else(|| DEFAULT_SIM_ROOT.into())
}

pub fn state_dir() -> PathBuf {
    named_root().map_or_else(|| DEFAULT_STATE_DIR.into(), |root| root.join("state"))
}

/// Where a file of the simulated board is: the same name under [`sim_root`],
/// or under [`state_dir`] for what the board keeps in flash.
pub fn path(name: &str) -> PathBuf {
    let base = if name.starts_with("/etc/") {
        state_dir()
    } else {
        sim_root()
    };
    base.join(name.trim_start_matches('/'))
}

/// Writes a file of the simulated board, and the directories it needs.
pub(super) fn write_with_parents(name: &str, text: &str) -> io::Result<()> {
    let file = path(name);
    fs::create_dir_all(file.parent().expect("it has a directory"))?;
    fs::write(file, text)
}

/// Notes what the daemon asked the board to do, for a person to read.
pub(super) fn record(what: &str) {
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(sim_root().join("calls.log"));
    if let Ok(mut log) = log {
        let _ = writeln!(log, "{what}");
    }
}

/// The word for the boot ROM. A board that reads it waits for a USB cable; the
/// simulated one boots as usual.
pub async fn enter_fel() -> io::Result<()> {
    record("enter FEL");
    Ok(())
}

fn revision() -> Revision {
    *REVISION.lock().expect("revision")
}

/// True when the simulated board is a v2.4.
pub fn is_legacy_board() -> bool {
    revision().is_legacy()
}

/// Seconds since this simulated boot. Health and the switch metrics share it.
pub fn uptime_seconds() -> Option<f64> {
    ensure_clock().ok()?;
    let text = fs::read_to_string(path(CLOCK)).ok()?;
    let started: f64 = text.lines().nth(1)?.parse().ok()?;
    // Hundredths, as `/proc/uptime` has them.
    Some(((boottime()? - started).max(0.0) * 100.0).floor() / 100.0)
}

/// `CLOCK_BOOTTIME` with its fraction. `utils::get_boottime_secs` has whole
/// seconds only.
fn boottime() -> Option<f64> {
    use nix::time::{clock_gettime, ClockId};
    let now = clock_gettime(ClockId::CLOCK_BOOTTIME).ok()?;
    Some(now.tv_sec() as f64 + now.tv_nsec() as f64 / 1e9)
}

/// Where the simulated clock is kept: the computer's boot id, then the
/// boot time at which this simulated boot started.
const CLOCK: &str = "/proc/bmcd-boot";

/// Starts the clock, or starts it again when the computer has rebooted.
/// A daemon reload leaves it alone.
fn ensure_clock() -> io::Result<()> {
    let id = crate::utils::get_boot_id().ok_or_else(|| io::Error::other("no boot id"))?;
    let now = boottime().ok_or_else(|| io::Error::other("no boot time"))?;
    let file = path(CLOCK);
    if let Ok(text) = fs::read_to_string(&file) {
        let mut lines = text.lines();
        if lines.next() == Some(id.as_str())
            && lines.next().is_some_and(|s| s.parse::<f64>().is_ok())
        {
            return Ok(());
        }
    }
    fs::create_dir_all(file.parent().expect("proc"))?;
    fs::write(file, format!("{id}\n{now}\n"))
}

/// Model and revision, and an empty serial: this is not a factory board.
pub fn eeprom_fields() -> io::Result<[String; 3]> {
    Ok(["Turing Pi 2", revision().as_str(), ""].map(String::from))
}

/// True when `model` names a Turing Pi. Used to refuse a stubbed start on a
/// real board.
fn model_names_turing_pi(model: &str) -> bool {
    model.to_ascii_lowercase().contains("turing pi")
}

fn refuse_if_real_board(model_path: &Path) -> anyhow::Result<()> {
    match fs::read_to_string(model_path) {
        Ok(model) if model_names_turing_pi(&model) => {
            bail!(
                "stubbed bmcd refuses to start on a real Turing Pi ({})",
                model.trim_end_matches(['\0', '\n'])
            )
        }
        _ => Ok(()),
    }
}

/// Only the board is simulated. As root, a password or an SSH key set through
/// the API would be set for root of the computer this runs on.
fn refuse_root_outside_a_container(is_root: bool, mark: Option<&OsStr>) -> anyhow::Result<()> {
    if is_root && mark != Some(OsStr::new("1")) {
        bail!(
            "stubbed bmcd refuses to run as root: it would change the real password and SSH \
             keys of this computer. Run it in a container of its own with {CONTAINER_MARK}=1, \
             or as an ordinary user who may read /etc/shadow, with BMCD_SIM_ROOT"
        )
    }
    Ok(())
}

/// `--board-revision`. Only a stubbed build presents a simulated revision. The
/// firmware never enables that feature, so a board binary does not know it.
pub fn add_arguments(command: Command) -> Command {
    command.arg(
        Arg::new("board-revision")
            .long("board-revision")
            .env("BMCD_BOARD_REVISION")
            .value_parser(Revision::parse)
            .default_value("v2.5")
            .help("Simulated board revision: v2.4, v2.5, v2.5.1 or v2.5.2"),
    )
}

/// Refuse a real board and a computer's root, choose the revision, and lay out
/// the simulated board.
pub fn start(arguments: &ArgMatches) -> anyhow::Result<()> {
    refuse_if_real_board(Path::new(DEVICE_TREE_MODEL))?;
    refuse_root_outside_a_container(
        // SAFETY: geteuid takes nothing, always succeeds and touches no memory.
        unsafe { nix::libc::geteuid() } == 0,
        std::env::var_os(CONTAINER_MARK).as_deref(),
    )?;
    let chosen = *arguments
        .get_one::<Revision>("board-revision")
        .expect("it has a default");
    *REVISION.lock().expect("revision") = chosen;
    if let Some(root) = std::env::var_os("BMCD_SIM_ROOT") {
        name_root(root.into());
    }
    // The consoles are this process's, so every start makes them.
    let laid_out = lay_out(chosen).and_then(|()| super::serial::boot());
    laid_out.with_context(|| {
        format!(
            "cannot lay out the simulated board in {}; BMCD_SIM_ROOT names another directory",
            sim_root().display()
        )
    })?;
    tracing::info!("stubbed board revision {}", chosen.as_str());
    Ok(())
}

/// Brings the simulated board to where the daemon finds a real one. After a
/// plain restart of the daemon that is as it was left. After a reboot, or as
/// another revision, it is as a boot leaves it.
fn lay_out(revision: Revision) -> io::Result<()> {
    let root = sim_root();
    fs::create_dir_all(&root)?;
    refuse_a_foreign_directory(&root)?;
    mark_as_ours(&root)?;
    fs::create_dir_all(state_dir())?;
    let cmdline = path("cmdline");
    if !cmdline.exists() {
        fs::write(cmdline, "")?;
    }

    let booted = root.join("booted");
    let same_board = fs::read_to_string(&booted).is_ok_and(|was| was.trim() == revision.as_str());
    if same_board && !root.join("reboot").exists() {
        ensure_clock()?;
        return super::net::resume();
    }

    // From v2.5 latches hold the rails through a reboot of the BMC. A v2.4 has
    // none, and a board that was not running before has no rail on.
    let rails = if same_board && !revision.is_legacy() {
        super::power_controller::rails()
    } else {
        0
    };
    // The marker goes first and comes back last: a boot that does not get to
    // its end is done again.
    remove(&booted)?;
    for name in VOLATILE {
        remove(&root.join(name))?;
    }
    super::power_controller::set_rails(rails)?;
    populate_sysfs(revision)?;
    super::net::boot()?;
    super::qos::boot()?;
    name_the_board()?;
    ensure_clock()?;
    fs::write(booted, format!("{}\n", revision.as_str()))
}

fn refuse_a_foreign_directory(root: &Path) -> io::Result<()> {
    let mut empty = true;
    let mut marked = false;
    for entry in fs::read_dir(root)? {
        empty = false;
        let name = entry?.file_name();
        if name == MARKER {
            marked = true;
        }
        if !VOLATILE.iter().chain(&KEPT).any(|ours| name == *ours) {
            return Err(io::Error::other(format!(
                "it holds {}, which is not the simulation's",
                name.display()
            )));
        }
    }
    if !empty && !marked {
        return Err(io::Error::other(
            "it is not empty and does not hold the simulation's marker",
        ));
    }
    Ok(())
}

fn mark_as_ours(root: &Path) -> io::Result<()> {
    fs::write(root.join(MARKER), "")
}

/// Removes a file, a link or a directory. That it is not there is fine.
fn remove(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The kernel's name for the board is the one in `/etc/hostname`.
fn name_the_board() -> io::Result<()> {
    let stored = path("/etc/hostname");
    if !stored.exists() {
        write_with_parents("/etc/hostname", "turingpi\n")?;
    }
    write_with_parents("/proc/sys/kernel/hostname", &fs::read_to_string(stored)?)
}

/// A v2.5 for one test, on its own thread.
#[cfg(test)]
pub fn simulated_board() -> tempfile::TempDir {
    let dir = tempfile::TempDir::with_prefix("bmcd-sim").expect("tempdir");
    name_root(dir.path().to_path_buf());
    lay_out(Revision::V25).expect("the simulated board");
    dir
}

/// Empty thermal class on v2.4. One zone and one pwm-fan on later revisions.
fn populate_sysfs(revision: Revision) -> io::Result<()> {
    let sys = path("/sys");
    let thermal = sys.join("class/thermal");
    if thermal.exists() {
        fs::remove_dir_all(&thermal)?;
    }
    fs::create_dir_all(&thermal)?;

    if revision.is_legacy() {
        return Ok(());
    }

    write_later_board_thermal(&sys)
}

fn write_later_board_thermal(sys: &Path) -> io::Result<()> {
    let thermal = sys.join("class/thermal");
    let zone = thermal.join("thermal_zone0");
    fs::create_dir_all(&zone)?;
    fs::write(zone.join("type"), "bmc-thermal\n")?;
    fs::write(zone.join("temp"), "41200\n")?;
    fs::write(zone.join("mode"), "enabled\n")?;
    fs::write(zone.join("trip_point_0_temp"), "45000\n")?;
    fs::write(zone.join("trip_point_0_type"), "active\n")?;

    let cooler = thermal.join("cooling_device0");
    fs::create_dir_all(&cooler)?;
    fs::write(cooler.join("type"), "pwm-fan\n")?;
    fs::write(cooler.join("cur_state"), "0\n")?;
    fs::write(cooler.join("max_state"), "6\n")?;
    symlink(&cooler, zone.join("cdev0"))?;

    let node = sys.join("firmware/devicetree/base/system-fan");
    fs::create_dir_all(&node)?;
    let levels: [u32; 7] = [0, 16, 32, 64, 102, 170, 254];
    let mut bytes = Vec::with_capacity(levels.len() * 4);
    for level in levels {
        bytes.extend_from_slice(&level.to_be_bytes());
    }
    fs::write(node.join("cooling-levels"), bytes)?;

    let device_dir = sys.join("devices/platform/system-fan");
    fs::create_dir_all(&device_dir)?;
    let of_node = device_dir.join("of_node");
    if of_node.exists() {
        fs::remove_file(&of_node)?;
    }
    symlink(&node, &of_node)?;

    let driver_dir = sys.join("bus/platform/drivers/pwm-fan");
    fs::create_dir_all(&driver_dir)?;
    let driver_link = driver_dir.join("system-fan");
    if driver_link.exists() {
        fs::remove_file(&driver_link)?;
    }
    symlink(&device_dir, &driver_link)?;
    for attribute in ["bind", "unbind", "uevent"] {
        fs::write(driver_dir.join(attribute), "")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::cooling_device::{get_cooling_state, set_cooling_state};
    use crate::app::thermal_info::get_thermal_state;
    use crate::hal::{NodeId, PinController, PowerController, UsbArchitecture, UsbMode};

    #[tokio::test]
    async fn the_eeprom_names_each_revision() {
        let _dir = simulated_board();
        for (revision, name) in [
            (Revision::V24, "v2.4"),
            (Revision::V25, "v2.5"),
            (Revision::V251, "v2.5.1"),
            (Revision::V252, "v2.5.2"),
        ] {
            *REVISION.lock().unwrap() = revision;
            let (model, reported, serial) = crate::app::bmc_info::read_board_info()
                .await
                .expect("simulated eeprom");
            assert_eq!(model, "Turing Pi 2");
            assert_eq!(reported, name);
            assert_eq!(revision.as_str(), name);
            assert_eq!(serial, None);
        }
        *REVISION.lock().unwrap() = Revision::V25;
    }

    /// One test, because all of it reads the one environment of the process.
    #[test]
    fn the_flag_beats_the_environment_and_only_four_names_are_known() {
        let chosen = |arguments: &[&str]| {
            add_arguments(Command::new("bmcd"))
                .try_get_matches_from([&["bmcd"], arguments].concat())
                .map(|matches| *matches.get_one::<Revision>("board-revision").unwrap())
        };
        assert_eq!(chosen(&[]).unwrap(), Revision::V25);
        assert_eq!(
            chosen(&["--board-revision", "v2.5.2"]).unwrap(),
            Revision::V252
        );
        assert!(chosen(&["--board-revision", "v2.6"]).is_err());

        std::env::set_var("BMCD_BOARD_REVISION", "v2.5.1");
        let from_environment = chosen(&[]);
        let from_flag = chosen(&["--board-revision", "v2.4"]);
        std::env::remove_var("BMCD_BOARD_REVISION");
        assert_eq!(from_environment.unwrap(), Revision::V251);
        assert_eq!(from_flag.unwrap(), Revision::V24);
    }

    #[test]
    fn v24_is_mux_later_is_hub() {
        assert_eq!(
            PinController::new(Revision::V24.is_legacy())
                .unwrap()
                .usb_bus_type(),
            UsbArchitecture::UsbMux
        );
        for revision in [Revision::V25, Revision::V251, Revision::V252] {
            assert_eq!(
                PinController::new(revision.is_legacy())
                    .unwrap()
                    .usb_bus_type(),
                UsbArchitecture::UsbHub
            );
        }
    }

    #[test]
    fn host_mode_and_usb_node1_follow_the_revision() {
        let mux = PinController::new(true).unwrap();
        assert!(mux.select_usb(NodeId::Node1, UsbMode::Host).is_ok());
        assert!(mux.set_node1_usb_route(true).is_err());

        let hub = PinController::new(false).unwrap();
        assert!(hub.select_usb(NodeId::Node1, UsbMode::Host).is_err());
        assert!(hub.set_node1_usb_route(true).is_ok());
    }

    /// The reboot is the marker the simulated `shutdown` leaves.
    #[tokio::test]
    async fn a_reboot_cuts_the_rails_of_a_v24_only() {
        let _dir = simulated_board();
        let rails = || {
            PowerController::new(false)
                .unwrap()
                .get_power_node()
                .unwrap()
        };
        for (revision, after_a_reboot) in [(Revision::V24, 0), (Revision::V25, 0b0101)] {
            lay_out(revision).unwrap();
            assert_eq!(rails(), 0, "another board has just got power");
            let power = PowerController::new(revision.is_legacy()).unwrap();
            power.set_power_node(0b0101, 0b1111).await.unwrap();

            lay_out(revision).unwrap();
            assert_eq!(rails(), 0b0101, "the daemon restarted, the board did not");

            fs::write(sim_root().join("reboot"), "").unwrap();
            lay_out(revision).unwrap();
            assert_eq!(rails(), after_a_reboot, "{revision:?}");
            assert!(!sim_root().join("reboot").exists());
        }
    }

    #[tokio::test]
    async fn a_directory_that_is_not_the_simulations_is_left_alone() {
        let dir = simulated_board();
        fs::write(dir.path().join("reboot"), "").unwrap();
        fs::create_dir(dir.path().join("Documents")).unwrap();
        let refusal = lay_out(Revision::V25).unwrap_err().to_string();
        assert!(refusal.contains("Documents"), "{refusal}");
        assert!(dir.path().join("sys").exists());
    }

    #[test]
    fn lay_out_writes_the_command_line() {
        let dir = simulated_board();
        assert!(dir.path().join("cmdline").exists());
    }

    #[test]
    fn a_directory_that_holds_only_sys_is_left_alone() {
        let dir = tempfile::TempDir::with_prefix("bmcd-sim").expect("tempdir");
        name_root(dir.path().to_path_buf());
        fs::create_dir(dir.path().join("sys")).unwrap();
        fs::write(dir.path().join("sys/keep"), "mine\n").unwrap();
        let refusal = lay_out(Revision::V25).unwrap_err().to_string();
        assert!(!refusal.is_empty(), "{refusal}");
        assert_eq!(
            fs::read_to_string(dir.path().join("sys/keep")).unwrap(),
            "mine\n"
        );
    }

    #[test]
    fn a_directory_that_holds_only_dev_is_left_alone() {
        let dir = tempfile::TempDir::with_prefix("bmcd-sim").expect("tempdir");
        name_root(dir.path().to_path_buf());
        fs::create_dir(dir.path().join("dev")).unwrap();
        fs::write(dir.path().join("dev/keep"), "mine\n").unwrap();
        let refusal = lay_out(Revision::V25).unwrap_err().to_string();
        assert!(!refusal.is_empty(), "{refusal}");
        assert_eq!(
            fs::read_to_string(dir.path().join("dev/keep")).unwrap(),
            "mine\n"
        );
    }

    #[test]
    fn a_reload_keeps_the_uptime() {
        let _dir = simulated_board();
        let first = uptime_seconds().expect("uptime");
        std::thread::sleep(std::time::Duration::from_secs(1));
        lay_out(Revision::V25).unwrap();
        let second = uptime_seconds().expect("uptime");
        assert!(second >= first, "{second} < {first}");
        assert!(second >= 1.0, "{second}");
    }

    /// Whole seconds cannot grow three times within one.
    #[test]
    fn the_uptime_has_fractions_of_a_second() {
        let _dir = simulated_board();
        let mut last = uptime_seconds().expect("uptime");
        for _ in 0..3 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let now = uptime_seconds().expect("uptime");
            assert!(now > last, "{now} after {last}");
            last = now;
        }
    }

    #[test]
    fn a_new_computer_boot_resets_only_the_clock() {
        let dir = simulated_board();
        fs::write(path("/proc/bmcd-boot"), "not-this-boot\n0\n").unwrap();
        let up = uptime_seconds().expect("uptime");
        assert!(up < 5.0, "{up}");
        assert!(dir.path().join("sys").exists());
        assert!(dir.path().join("bmcd-sim").exists());
    }

    #[tokio::test]
    async fn health_reports_the_simulated_clock() {
        let _dir = simulated_board();
        let clock = uptime_seconds().expect("uptime");
        let health = crate::app::health_info::get_health().await;
        let reported = health.uptime_seconds.expect("health uptime");
        assert!(
            (reported - clock).abs() < 2.0,
            "health {reported} clock {clock}"
        );
        let host = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok());
        if let Some(host) = host {
            assert!(
                (reported - host).abs() > 5.0 || host < 10.0,
                "health followed the host clock {host}"
            );
        }
    }

    #[tokio::test]
    async fn cooling_is_empty_on_v24_and_present_later() {
        let _dir = simulated_board();
        populate_sysfs(Revision::V24).unwrap();
        let empty = get_thermal_state().await;
        assert!(empty.sensors.is_empty());
        assert!(empty.cooling.is_empty());
        assert!(get_cooling_state().await.is_empty());

        populate_sysfs(Revision::V25).unwrap();
        let later = get_thermal_state().await;
        assert_eq!(later.sensors.len(), 1);
        assert_eq!(later.cooling.len(), 1);
        let devices = get_cooling_state().await;
        assert_eq!(devices.len(), 1);
        set_cooling_state(&devices[0].device, &3).await.unwrap();
        let held = get_cooling_state().await;
        assert_eq!(held[0].speed, 3);
    }

    #[test]
    fn refuses_a_device_tree_that_names_a_turing_pi() {
        let dir = tempfile::TempDir::new().unwrap();
        let model = dir.path().join("model");
        fs::write(&model, "Turing Pi 2 (v2.5.1)\n").unwrap();
        let err = refuse_if_real_board(&model).unwrap_err().to_string();
        assert!(err.contains("real Turing Pi"), "{err}");

        fs::write(&model, "Some other board\n").unwrap();
        refuse_if_real_board(&model).unwrap();
        refuse_if_real_board(&dir.path().join("missing")).unwrap();
    }

    #[test]
    fn refuses_root_unless_in_a_container_of_its_own() {
        let refused = |mark: Option<&str>| {
            refuse_root_outside_a_container(true, mark.map(OsStr::new)).is_err()
        };
        assert!(refused(None));
        assert!(refused(Some("")));
        assert!(refused(Some("0")));
        assert!(!refused(Some("1")));
        refuse_root_outside_a_container(false, None).unwrap();
    }
}
