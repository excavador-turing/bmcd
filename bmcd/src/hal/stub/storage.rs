//! What a board keeps in flash and on its modules: the firmware volumes, the
//! settings volume, the SD card slot, and the storage of the four nodes.
//!
//! All of it is under [`state_dir`], so it outlives a power cut. The board's
//! programs in `stubbed/` change the same files.
use super::{path, sim_root, state_dir, write_with_parents};
use crate::hal::NodeId;
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

/// The size of a released image.
const IMAGE_BYTES: &str = "36974592";
/// 370 eraseblocks.
const SETTINGS_BYTES: &str = "46981120";
const SETTINGS_ID: u32 = 2;

fn ubi() -> PathBuf {
    state_dir().join("ubi")
}

fn volume(id: u32) -> PathBuf {
    ubi().join(format!("ubi0/ubi0_{id}"))
}

/// In the kernel's layout: the volume is in its device, and a link to it
/// beside the device.
fn create_volume(id: u32, name: &str, bytes: &str) -> io::Result<()> {
    let volume = volume(id);
    fs::create_dir_all(&volume)?;
    fs::write(volume.join("name"), format!("{name}\n"))?;
    fs::write(volume.join("data_bytes"), format!("{bytes}\n"))?;
    super::remove(&ubi().join(format!("ubi0_{id}")))?;
    symlink(format!("ubi0/ubi0_{id}"), ubi().join(format!("ubi0_{id}")))
}

fn volume_named(name: &str) -> io::Result<u32> {
    let has_the_name = |id: &u32| {
        fs::read_to_string(volume(*id).join("name")).is_ok_and(|text| text.trim() == name)
    };
    (0..=SETTINGS_ID)
        .find(has_the_name)
        .ok_or_else(|| io::Error::other(format!("there is no volume {name}")))
}

/// `ubirmvol /dev/ubi0 -N <name>`.
pub(super) fn remove_volume(name: &str) -> io::Result<()> {
    let id = volume_named(name)?;
    super::remove(&ubi().join(format!("ubi0_{id}")))?;
    super::remove(&volume(id))
}

/// What U-Boot does: the staged image gets one boot, and only if it is made
/// permanent in that boot does the next one find it under the name `rootfs`.
fn boot_an_image() -> io::Result<()> {
    let nextboot = state_dir().join("nextboot");
    let is_staged = nextboot.exists();
    super::remove(&nextboot)?;
    let (id, mode) = match volume_named("rootfs_new") {
        Ok(id) if is_staged => (id, "postupdate"),
        _ => (volume_named("rootfs")?, "normalboot"),
    };
    write_with_parents(&format!("/sys/class/block/ubiblock0_{id}/dev"), "254:0\n")?;
    write_with_parents(
        "/proc/cmdline",
        &format!("root=/dev/ubiblock0_{id} ro {mode}\n"),
    )?;

    // An image that was installed has a version of its own. The rest of what it
    // says about itself is from the computer this runs on.
    let mut says = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let version = fs::read_to_string(volume(id).join("version")).unwrap_or_default();
    let version = version.trim();
    if !version.is_empty() {
        let others = says.lines().filter(|line| {
            let key = line.split('=').next();
            key != Some("VERSION") && key != Some("PRETTY_NAME")
        });
        says = others
            .chain([
                &*format!("PRETTY_NAME=Turing Pi {version}"),
                &*format!("VERSION={version}"),
            ])
            .map(|line| format!("{line}\n"))
            .collect();
    }
    write_with_parents("/etc/os-release", &says)
}

/// The settings volume cannot be mounted. `BMCD_STORAGE_FAILED=1` makes a new
/// board that way; the repair removes the volume, and the mark with it.
fn failure_mark() -> PathBuf {
    volume(SETTINGS_ID).join("unmountable")
}

/// What a boot finds in flash, and what it mounts of it.
pub(super) fn boot(new_board_has_failed_storage: bool) -> io::Result<()> {
    if !ubi().exists() {
        create_volume(0, "rootfs", IMAGE_BYTES)?;
        create_volume(1, "rootfs_prev", IMAGE_BYTES)?;
        create_volume(SETTINGS_ID, "overlay", SETTINGS_BYTES)?;
        for (attribute, value) in [
            ("total_eraseblocks", "2040"),
            ("avail_eraseblocks", "5"),
            ("bad_peb_count", "0"),
            ("reserved_for_bad", "40"),
            ("eraseblock_size", "126976"),
        ] {
            fs::write(ubi().join("ubi0").join(attribute), format!("{value}\n"))?;
        }
        if new_board_has_failed_storage {
            fs::write(failure_mark(), "")?;
        }
    } else if !volume(SETTINGS_ID).exists() {
        // As the board does after a repair: an empty volume, so the settings
        // start over. These are the simulated ones; `stubbed/new-settings` has
        // cleared the container's.
        create_volume(SETTINGS_ID, "overlay", SETTINGS_BYTES)?;
        for changed in ["hostname", "network", "resolv.conf", "tp2"] {
            super::remove(&path("/etc/").join(changed))?;
        }
    }

    symlink(ubi(), sim_root().join("sys/class/ubi"))?;
    boot_an_image()?;
    write_with_parents("/proc/sys/vm/drop_caches", "")?;
    let (upper, settings) = if failure_mark().exists() {
        write_with_parents(
            "/etc/safemode.reason",
            "reason=mount_failed\nthe simulated settings volume cannot be mounted\n",
        )?;
        ("/tmp/safemode/upper", "")
    } else {
        super::remove(&path("/etc/safemode.reason"))?;
        (
            "/mnt/overlay/upper",
            "ubi0:overlay /mnt/overlay ubifs rw,sync,relatime 0 0\n",
        )
    };
    write_with_parents(
        "/proc/mounts",
        &format!(
            "/dev/ubiblock0_0 /mnt/rom squashfs ro,relatime 0 0\n\
             overlay / overlay rw,relatime,lowerdir=/mnt/rom,upperdir={upper} 0 0\n{settings}"
        ),
    )?;

    // The board's check of a new image reads the EEPROM.
    write_with_parents("/sys/bus/i2c/devices/0-0050/eeprom", "Turing Pi 2\n")?;

    // The card in the slot, and the gadget on the USB port. The kernel makes
    // a function's `lun.0` by itself.
    write_with_parents("/dev/mmcblk0", "")?;
    let gadget = path("/sys/kernel/config/usb_gadget/g1");
    fs::create_dir_all(gadget.join("configs/c.1"))?;
    fs::create_dir_all(gadget.join("functions/mass_storage.0/lun.0"))?;
    fs::write(gadget.join("UDC"), "musb-hdrc.1.auto\n")
}

/// Nothing is mounted in the simulation. These two are on a board, and here
/// they are directories.
pub fn presents_as_mounted(directory: &Path) -> bool {
    match directory.to_str() {
        Some("/mnt/sdcard") => directory.is_dir(),
        Some("/mnt/overlay") => directory.is_dir() && !failure_mark().exists(),
        _ => false,
    }
}

/// The storage of a node that started in USB boot mode: a file that is empty
/// until something is flashed.
pub fn simulated_node(node: NodeId) -> Option<io::Result<PathBuf>> {
    let image = state_dir().join(format!("nodes/node{}.img", node.number()));
    let open = || {
        fs::create_dir_all(state_dir().join("nodes"))?;
        fs::File::options()
            .create(true)
            .append(true)
            .open(&image)
            .map(drop)
    };
    Some(open().map(|()| image))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::storage_status::{State, StorageService};
    use crate::hal::simulated_board;
    use crate::hal::stub::board::{lay_out, Revision};
    use crate::usb_boot::NodeDrivers;
    use std::process::{Command, Output};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;

    fn reboot() {
        // The marker `stubbed/shutdown` leaves for the next start.
        fs::write(sim_root().join("reboot"), "").unwrap();
        lay_out(Revision::V25, true).unwrap();
    }

    #[tokio::test]
    async fn a_flash_writes_the_node_it_names() {
        let _dir = simulated_board();
        let (drivers, cancel) = (NodeDrivers::new(), CancellationToken::new());
        let mut node = drivers
            .load_as_stream(NodeId::Node2, &cancel)
            .await
            .unwrap();
        node.write_all(b"an image").await.unwrap();
        node.flush().await.unwrap();

        let mut read_back = Vec::new();
        let mut again = drivers
            .load_as_stream(NodeId::Node2, &cancel)
            .await
            .unwrap();
        again.read_to_end(&mut read_back).await.unwrap();
        assert_eq!(read_back, b"an image");
        let other = drivers
            .load_as_block_device(NodeId::Node1, &cancel)
            .await
            .unwrap();
        assert_eq!(fs::read(other).unwrap(), b"");

        reboot();
        let node = drivers.load_as_block_device(NodeId::Node2, &cancel).await;
        assert_eq!(fs::read(node.unwrap()).unwrap(), b"an image");
    }

    #[test]
    fn a_staged_image_gets_one_boot() {
        let _dir = simulated_board();
        let booted = || {
            let root = fs::read_to_string(path("/proc/cmdline")).unwrap();
            let release = fs::read_to_string(path("/etc/os-release")).unwrap();
            (root, release.contains("VERSION=v9.9.9\n"))
        };
        let old = ("root=/dev/ubiblock0_0 ro normalboot\n".to_string(), false);
        assert_eq!(booted(), old);

        fs::write(volume(1).join("name"), "rootfs_new\n").unwrap();
        fs::write(volume(1).join("version"), "v9.9.9\n").unwrap();
        fs::write(state_dir().join("nextboot"), "rootfs_new\n").unwrap();
        reboot();
        let new = ("root=/dev/ubiblock0_1 ro postupdate\n".to_string(), true);
        assert_eq!(booted(), new);
        reboot();
        assert_eq!(booted(), old, "nobody made it permanent");
    }

    #[test]
    fn a_repair_makes_the_settings_volume_anew() {
        let _dir = simulated_board();
        let service = StorageService::system();
        assert_eq!(service.status().state, State::Persistent);
        assert!(service.repair().is_err(), "there is nothing to repair");

        fs::write(path("/etc/hostname"), "renamed\n").unwrap();
        fs::write(failure_mark(), "").unwrap();
        reboot();
        let status = service.status();
        assert_eq!(status.state, State::Temporary);
        assert!(status.repairable, "{status:?}");
        assert!(!presents_as_mounted(Path::new("/mnt/overlay")));

        service.repair().unwrap();
        reboot();
        // `true` above is for a new board. This one has been repaired.
        assert_eq!(StorageService::system().status().state, State::Persistent);
        assert_eq!(
            fs::read_to_string(path("/etc/hostname")).unwrap(),
            "turingpi\n"
        );
    }

    /// Runs a program of the board: a fake from `stubbed/`, or a real one from
    /// the BMC-Firmware checkout that `BMCD_FIRMWARE_SBIN` names.
    fn run(program: &str, args: &[&str]) -> Output {
        let real = std::env::var("BMCD_FIRMWARE_SBIN")
            .expect("BMCD_FIRMWARE_SBIN names overlay/sbin of a BMC-Firmware checkout");
        let fakes = concat!(env!("CARGO_MANIFEST_DIR"), "/../stubbed");
        let root = sim_root();
        let settings = root.join("state");
        let directory = if program == "osunstage" { &real } else { fakes };
        Command::new(Path::new(directory).join(program))
            .args(args)
            .env(
                "PATH",
                format!("{fakes}:{}", std::env::var("PATH").unwrap()),
            )
            .env("BMCD_SIM_ROOT", &root)
            .env("PROC_CMDLINE", path("/proc/cmdline"))
            .env("OS_RELEASE", settings.join("os-release"))
            .env("STAGED_NOTE", settings.join("staged-firmware"))
            .env("GATEWAY_NOTE", settings.join("staged-gateway"))
            .env("STAGING_DIRS", &settings)
            .env("VERDICT_MARK", root.join("run/postupdate-verdict"))
            .env("STAGE_LOCK_HELD", "1")
            .env(
                "TPI_SELFUPDATE_LIB_PATH",
                Path::new(&real).join("tpi-selfupdate"),
            )
            .output()
            .unwrap_or_else(|e| panic!("{program}: {e}"))
    }

    fn said(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    fn is_staged() -> bool {
        run("fw_printenv", &["-n", "nextboot"]).status.success()
    }

    #[test]
    #[ignore = "needs BMCD_FIRMWARE_SBIN, the board's own programs"]
    fn board_programs_stage_and_unstage() {
        let _dir = simulated_board();
        fs::write(state_dir().join("os-release"), "VERSION=v2.72.0\n").unwrap();
        let note = || fs::read_to_string(state_dir().join("staged-firmware")).unwrap();
        let install = |args: &[&str]| run("tpi-selfupdate", args);

        let listed = install(&["--list"]);
        let listed = String::from_utf8_lossy(&listed.stdout);
        let tags: Vec<_> = listed.split("\"tag\":\"").skip(1).collect();
        let newest_first = ["v9.10.0-rc.1", "v9.9.9", "v2.72.0", "v2.1.0"];
        assert_eq!(tags.len(), newest_first.len(), "{listed}");
        for (tag, expected) in tags.iter().zip(newest_first) {
            assert!(tag.starts_with(&format!("{expected}\"")), "{listed}");
        }

        assert_eq!(install(&["--tag", "v2.72.0"]).status.code(), Some(2));
        let older = install(&["--tag", "v2.1.0"]);
        assert!(said(&older).contains("is not newer than"), "{older:?}");
        let unknown = install(&["--tag", "v1.2.3"]);
        assert!(said(&unknown).contains("SHA256SUMS"), "{unknown:?}");
        assert!(!is_staged());

        let installed = install(&["--tag", "v9.9.9"]);
        assert!(installed.status.success(), "{installed:?}");
        assert!(is_staged());
        for line in [
            "VERSION=v9.9.9\n",
            "SOURCE=tpi-selfupdate\n",
            "REPLACES=v2.72.0\n",
        ] {
            assert!(note().contains(line), "{}", note());
        }
        let new = fs::read_to_string(path("/sys/class/ubi/ubi0_1/name")).unwrap();
        assert_eq!(new, "rootfs_new\n");
        let second = install(&["--tag", "v9.9.9"]);
        assert!(said(&second).contains("already staged"), "{second:?}");

        // The board is judging the new firmware. Only its verdict ends that.
        fs::write(path("/proc/cmdline"), "ro postupdate\n").unwrap();
        assert_eq!(run("osunstage", &[]).status.code(), Some(4));
        assert!(is_staged());

        fs::write(path("/proc/cmdline"), "ro\n").unwrap();
        let unstaged = run("osunstage", &[]);
        assert!(unstaged.status.success(), "{unstaged:?}");
        assert!(!is_staged());
        assert!(!state_dir().join("staged-firmware").exists());
    }

    #[test]
    #[ignore = "needs BMCD_FIRMWARE_SBIN, the board's own programs"]
    fn board_programs_refuse_an_empty_image() {
        let _dir = simulated_board();
        let image = state_dir().join("image");
        fs::write(&image, "").unwrap();
        let refused = run("osupdate", &[image.to_str().unwrap()]);
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
        assert!(!is_staged());
    }

    /// A locally built image is not a version. The list says so, and does not
    /// invent a `local` release. `--check` still offers a real tag.
    #[test]
    #[ignore = "needs BMCD_FIRMWARE_SBIN, the board's own programs"]
    fn board_programs_local_build_does_not_invent_an_order() {
        let _dir = simulated_board();
        fs::write(state_dir().join("os-release"), "VERSION=local\n").unwrap();
        let listed = run("tpi-selfupdate", &["--list"]);
        assert!(listed.status.success(), "{listed:?}");
        let list = String::from_utf8_lossy(&listed.stdout);
        assert!(list.contains("\"relation\":\"unknown\""), "{list}");
        assert!(!list.contains("\"tag\":\"local\""), "{list}");

        let checked = run("tpi-selfupdate", &["--check", "--json"]);
        assert!(checked.status.success(), "{checked:?}");
        let check = String::from_utf8_lossy(&checked.stdout);
        assert!(check.contains("\"update_available\":true"), "{check}");
        assert!(check.contains("\"running\":\"local\""), "{check}");
    }
}
