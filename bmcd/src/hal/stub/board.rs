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
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Where the simulation keeps sysfs and the rest of the fake board, unless
/// `BMCD_SIM_ROOT` names another directory.
const DEFAULT_SIM_ROOT: &str = "/run/bmcd-sim";
/// What is in the simulation root. A directory with anything else in it is not
/// one, and `BMCD_SIM_ROOT` must not name it.
const OURS: [&str; 3] = ["bmcd-sim", "cmdline", "sys"];
/// Written by bmcd once the directory is accepted. A non-empty directory
/// without it is somebody else's, even if the names look familiar.
const MARKER: &str = "bmcd-sim";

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

/// Where a file of the simulated board is: the same name under [`sim_root`].
pub fn path(name: &str) -> PathBuf {
    sim_root().join(name.trim_start_matches('/'))
}

fn revision() -> Revision {
    *REVISION.lock().expect("revision")
}

/// True when the simulated board is a v2.4.
pub fn is_legacy_board() -> bool {
    revision().is_legacy()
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
    lay_out(chosen).with_context(|| {
        format!(
            "cannot lay out the simulated board in {}; BMCD_SIM_ROOT names another directory",
            sim_root().display()
        )
    })?;
    tracing::info!("stubbed board revision {}", chosen.as_str());
    Ok(())
}

fn lay_out(revision: Revision) -> io::Result<()> {
    let root = sim_root();
    fs::create_dir_all(&root)?;
    refuse_a_foreign_directory(&root)?;
    mark_as_ours(&root)?;
    let cmdline = path("cmdline");
    if !cmdline.exists() {
        fs::write(cmdline, "")?;
    }
    populate_sysfs(revision)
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
        if !OURS.iter().any(|ours| name == *ours) {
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
    use crate::hal::{NodeId, PinController, UsbArchitecture, UsbMode};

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

    #[test]
    fn a_directory_that_is_not_the_simulations_is_left_alone() {
        let dir = simulated_board();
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
