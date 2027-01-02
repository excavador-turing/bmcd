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
use crate::app::bmc_application::BmcApplication;
use crate::app::staging_lock::StageLock;
use crate::hal::{NodeId, UsbRoute};
use crate::streaming_data_service::data_transfer::DataTransfer;
use crate::utils::WriteMonitor;
use anyhow::{bail, Context};
use crc::{Crc, CRC_64_REDIS};
use humansize::{format_size, DECIMAL};
use nix::sys::statfs::{statfs, FsType, TMPFS_MAGIC};
use nix::sys::statvfs::{statvfs, FsFlags};
use std::io::{Error, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tokio::fs::OpenOptions;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncSeekExt;
use tokio::io::BufStream;
use tokio::io::{sink, AsyncRead};
use tokio::sync::watch;
use tokio::task::spawn_blocking;
use tokio::{
    fs,
    io::{self, AsyncWrite, AsyncWriteExt},
};
use tokio_util::sync::CancellationToken;

/// Directories an uploaded firmware image can be staged in, most preferred
/// first:
///
/// * `/mnt/sdcard` holds tens of gigabytes when a card is inserted and costs no
///   NAND wear.
/// * `/mnt/overlay` is the UBIFS overlay of about 150MB. It is always mounted,
///   and is what is left when there is no SD card.
/// * `/tmp` is a tmpfs, which is RAM. The BMC has 116MB of it in total and the
///   tmpfs is capped at 58MB, so staging a 38MiB image here got the daemon
///   killed halfway through the copy. It stays last in the list because it is
///   the only writable place left when nothing else is mounted, and it is used
///   only when [`RAM_STAGING_MARGIN`] of memory would be left over.
const UPGRADE_STAGING_DIRS: [&str; 3] = ["/mnt/sdcard", "/mnt/overlay", "/tmp"];
/// Memory that must stay available beyond an image staged in a RAM disk, for
/// the daemon, `osupdate` and the rest of the board. There is no swap.
const RAM_STAGING_MARGIN: u64 = 16 * 1024 * 1024;
/// `statfs` type of a ramfs, which `nix` has no constant for.
const RAMFS_MAGIC: u32 = 0x8584_58f6;

/// Widens a `statvfs` count to `u64`.
///
/// These counts are `u64` on x86-64 and **`u32` on this board's 32-bit ARM**.
/// Multiplying two of them directly builds on a workstation, fails to
/// cross-compile for the board, and would overflow at 4 GB if it did.
///
/// Spelling the widening at the call site does not work either: `u64::from`
/// and `as u64` are both correct for the target and both trip clippy on the
/// host, where the types already match. A generic conversion is right on both
/// platforms and carries the reason with it, which a lint suppression would
/// not.
fn widen<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

/// Whether a node is switched back on when its flash is over: only when it was
/// on before, and only when the flash succeeded.
fn switch_back_on(was_on: bool, flashed: bool) -> bool {
    was_on && flashed
}

/// Where a parked image goes, and where the catalogue's `local` source reads.
/// The two must agree: an image parked anywhere else is invisible.
const PARK_MOUNT: &str = "/mnt/sdcard";
const PARK_DIR: &str = "/mnt/sdcard/firmware";
/// Directory created under the chosen staging location, removed again when
/// `osupdate` returns.
pub(crate) const UPGRADE_DIR_NAME: &str = "os_upgrade";
/// The staged-version note, written into the staging directory and handed to
/// `osupdate`, which installs it before it arms `nextboot`. The name holds a
/// `~`, which an image name cannot (`firmware_image_name`), so the two can
/// never be the same file.
const STAGED_NOTE_FILE: &str = "~staged-firmware";
const BLOCK_WRITE_SIZE: usize = BLOCK_READ_SIZE; // 512Kib
const BLOCK_READ_SIZE: usize = 524288; // 512Kib

// Contains collection of functions that execute some business flow in relation
// to file transfers in the BMC. See `flash_node` and `os_update`.
pub struct UpgradeWorker {
    do_crc_validation: bool,
    data_transfer: DataTransfer,
    cancel: CancellationToken,
    written_sender: watch::Sender<u64>,
}

impl UpgradeWorker {
    pub fn new(
        do_crc_validation: bool,
        data_transfer: DataTransfer,
        cancel: CancellationToken,
        written_sender: watch::Sender<u64>,
    ) -> Self {
        Self {
            do_crc_validation,
            data_transfer,
            cancel,
            written_sender,
        }
    }

    /// Logic to program a given OS image to a node. Uses a [`DataTransfer`]
    /// abstraction as source of the image data. The transfer can be interrupted
    /// at any time when the `CancellationToken` is cancelled.
    ///
    /// The node is switched off to flash it. Whatever happens, the USB mode is
    /// put back as it was. A node that was on before the flash is switched back
    /// on after a successful one, so it boots the new image; a node that was off
    /// stays off. After a failed or cancelled flash the node is left off, so a
    /// half-written image does not boot.
    pub async fn flash_node(
        mut self,
        bmc: Arc<BmcApplication>,
        node: NodeId,
    ) -> anyhow::Result<()> {
        // Before the node is switched off. A URL's content-length is on the
        // response `reader()` consumes, and a short image must not boot.
        let declared = self.data_transfer.size()?;
        // Read before anything switches the node off: afterwards the stored
        // state says what the flash did to it, not what it was doing.
        let was_on = bmc
            .get_node_power(node)
            .await
            .with_context(|| format!("reading the power state of {node} before the flash"))?;

        let device = match bmc.node_in_flash(node, UsbRoute::Bmc, &self.cancel).await {
            Ok(device) => device,
            Err(e) => {
                // The node was powered and routed for flashing before the
                // device failed to show up: put it back, and never let a
                // failure of the cleanup hide why the flash failed.
                tracing::warn!("flashing {node} did not start ({e:#}), leaving it off");
                if let Err(c) = Self::restore(&bmc, node, false).await {
                    tracing::error!("restoring node {node} after a failed start: {c:#}");
                }
                return Err(e);
            }
        };

        let result = async move {
            let reader = self.data_transfer.reader().await?;
            let mut buf_stream =
                BufStream::with_capacity(BLOCK_READ_SIZE, BLOCK_WRITE_SIZE, device);
            let (bytes_written, written_crc) =
                self.try_write_node(node, reader, &mut buf_stream).await?;
            // Before the CRC, and before this result can boot the node. A
            // short image's CRC matches itself when sha256 was not asked for.
            declared_length_was_copied(self.data_transfer.received(), declared)?;

            if self.do_crc_validation {
                buf_stream.seek(std::io::SeekFrom::Start(0)).await?;
                flush_file_caches().await?;
                self.try_validate_crc(node, written_crc, buf_stream.take(bytes_written))
                    .await?;
            } else {
                tracing::info!("user skipped crc check");
            }

            Ok::<(), anyhow::Error>(())
        }
        .await;

        let switch_on = switch_back_on(was_on, result.is_ok());
        match &result {
            Ok(()) => tracing::info!("Flashing {node} successful, restoring USB & power settings."),
            Err(e) => {
                tracing::warn!("flashing {node} failed ({e:#}), restoring USB, leaving it off")
            }
        }

        // disregarding the result, set the BMC in the finalized state.
        let switched_on = Self::restore(&bmc, node, switch_on).await?;
        match (switched_on, switch_on, result.is_ok()) {
            (true, _, _) => tracing::info!("{node} switched back on: it was on before the flash"),
            (false, true, _) => tracing::warn!(
                "{node} left off: its power was set while the flash was being wrapped up"
            ),
            (false, false, true) => tracing::info!("{node} left off: it was off before the flash"),
            (false, false, false) => tracing::warn!("{node} left off: the flash did not succeed"),
        }
        result
    }

    /// Switches the node off and puts USB back the way it was. When
    /// `switch_on`, the node is then held off for the settle time and switched
    /// on again with the USB boot pin released, so it boots from what it was
    /// flashed with; a power request for the node in the meantime is the last
    /// word.
    ///
    /// # Returns
    ///
    /// Whether the node was switched on.
    async fn restore(bmc: &BmcApplication, node: NodeId, switch_on: bool) -> anyhow::Result<bool> {
        let ticket = bmc.power_off_for_cycle(node).await?;
        bmc.usb_boot(node, false).await?;
        let (mode, _) = bmc.get_usb_mode().await?;
        bmc.configure_usb(mode).await?;
        if switch_on {
            return bmc.power_on_after_settle(ticket).await;
        }
        Ok(false)
    }

    async fn try_write_node(
        &mut self,
        node: NodeId,
        source_reader: impl AsyncRead + 'static + Unpin,
        mut node_writer: &mut (impl AsyncWrite + 'static + Unpin),
    ) -> anyhow::Result<(u64, u64)> {
        tracing::info!("started writing to {node}");

        let crc = Crc::<u64>::new(&CRC_64_REDIS);
        let mut write_watcher = WriteMonitor::new(&mut node_writer, &mut self.written_sender, &crc);

        let bytes_written = copy_or_cancel(source_reader, &mut write_watcher, &self.cancel).await?;
        let crc = write_watcher.crc();

        tracing::info!(
            "Wrote {}, crc: {}",
            format_size(bytes_written, DECIMAL),
            crc
        );

        Ok((bytes_written, crc))
    }

    async fn try_validate_crc(
        &mut self,
        node: NodeId,
        expected_crc: u64,
        node_reader: impl AsyncRead + 'static + Unpin,
    ) -> anyhow::Result<()> {
        tracing::info!("Verifying checksum of data on node {node}");

        let crc = Crc::<u64>::new(&CRC_64_REDIS);
        let mut sink = WriteMonitor::new(sink(), &mut self.written_sender, &crc);
        copy_or_cancel(node_reader, &mut sink, &self.cancel).await?;
        let dev_checksum = sink.crc();

        if expected_crc != dev_checksum {
            bail!(
                "crc error. expected {}, calculated {}",
                expected_crc,
                dev_checksum
            );
        }

        Ok(())
    }

    /// Writes an image to the SD card and stops.
    ///
    /// `os_update` stages into a scratch directory, runs `osupdate` on it at
    /// once, and deletes the directory -- so an uploaded image is never a
    /// thing you have, only a thing that happened. That made the browser's
    /// upload control a second way to install, bypassing the catalogue: an
    /// operator could upload one image and install another with the interface
    /// never showing which.
    ///
    /// Parking puts the file where the catalogue's `local` source reads, so
    /// an upload ends in the same list as every other candidate and installing
    /// is a separate, visible choice.
    pub async fn os_park(self) -> anyhow::Result<()> {
        let file_name = self.data_transfer.file_name()?.to_owned();
        require_image_name(&file_name)?;
        let image_size = self.data_transfer.staged_size()?;
        tracing::info!("parking firmware image {}", file_name.to_string_lossy());

        let dir = std::path::Path::new(PARK_DIR);
        // Only the card. The overlay is 138 MB and holds the settings, the
        // metrics token and the promotion log; a 37 MB image parked there
        // twice is how it fills, and the failure would land on the next
        // update rather than here.
        match is_mount_point(std::path::Path::new(PARK_MOUNT)) {
            Ok(true) => {}
            Ok(false) if card_inserted() => bail!(
                "the image was not saved: an SD card is inserted but not mounted (unsupported or damaged filesystem?). Install it straight away with `tpi firmware upload` without `--park` (the web interface's install option does the same)."
            ),
            Ok(false) => bail!(
                "the image was not saved: no SD card is mounted at {PARK_MOUNT}. Insert a card and try again, or install it straight away with `tpi firmware upload` without `--park` (the web interface's install option does the same)."
            ),
            Err(e) => bail!("the image was not saved: cannot tell whether {PARK_MOUNT} is mounted: {e}"),
        }
        match statvfs(std::path::Path::new(PARK_MOUNT)) {
            Ok(stat) => {
                let free = widen(stat.blocks_available()) * widen(stat.fragment_size());
                if free < image_size {
                    bail!(
                        "the card has {} free and the image needs {}",
                        format_size(free, DECIMAL),
                        format_size(image_size, DECIMAL)
                    );
                }
            }
            Err(e) => bail!("cannot check the space on {PARK_MOUNT}: {e}"),
        }

        self.park_in(dir).await?;
        // The catalogue's `local` source was read before this file existed, and
        // would not read it again for up to half an hour.
        crate::app::firmware_catalog::invalidate().await;
        Ok(())
    }

    /// Writes the image beside `dir` and renames it into place only when every
    /// declared byte was copied and the copy was not cancelled.
    pub(crate) async fn park_in(mut self, dir: &Path) -> anyhow::Result<()> {
        let file_name = self.data_transfer.file_name()?.to_owned();
        require_image_name(&file_name)?;
        // The image is written expanded, so it is named for what it then is.
        // An image of that name is replaced, as for an uncompressed upload.
        let parked_name = parked_name(&file_name.to_string_lossy());
        require_image_name(parked_name.as_ref())?;
        let image_size = self.data_transfer.size()?;
        let source = self.data_transfer.reader().await?;

        tokio::fs::create_dir_all(dir).await?;

        // Write beside the target and rename, so a transfer that is cancelled
        // or fails halfway cannot leave a truncated image in the directory the
        // catalogue lists. A partial file there would be offered for install.
        let final_path = dir.join(&parked_name);
        let partial_path = dir.join(format!("{parked_name}.partial"));

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&partial_path)
            .await?;

        let crc = Crc::<u64>::new(&CRC_64_REDIS);
        let mut writer = WriteMonitor::new(&mut file, &mut self.written_sender, &crc);
        if let Err(e) = copy_or_cancel(source, &mut writer, &self.cancel).await {
            // A truncated image left in the directory the catalogue reads
            // would be offered for install.
            let _ = tokio::fs::remove_file(&partial_path).await;
            return Err(e.into());
        }
        // Shorter than declared: a URL that closed early, or a file that
        // shrank, or a copy that finished as the cancel became ready. The
        // prefix must not be renamed into the catalogue. The same check
        // stops `osupdate` and a node boot.
        if let Err(e) = declared_length_was_copied(self.data_transfer.received(), image_size) {
            let _ = tokio::fs::remove_file(&partial_path).await;
            return Err(e);
        }
        file.sync_all().await?;
        drop(file);

        tokio::fs::rename(&partial_path, &final_path).await?;
        tracing::info!("parked {}", final_path.to_string_lossy());
        Ok(())
    }

    /// Writes the uploaded image into the spare volume and arms it.
    ///
    /// `lock` is the staging lock, taken by the request that started this
    /// transfer and held until this function returns: the upload, the write
    /// and the note are one staging, and nothing else may stage meanwhile
    /// (BMC-Firmware#127). It is moved in rather than taken here because the
    /// refusal has to reach the client that asked, as a 409, before any bytes
    /// are sent.
    pub async fn os_update(mut self, lock: StageLock) -> anyhow::Result<()> {
        let file_name = self.data_transfer.file_name()?.to_owned();
        require_image_name(&file_name)?;
        // Read the size before the reader is taken: on a URL transfer it is the
        // content-length of a response that `reader()` consumes.
        let image_size = self.data_transfer.size()?;
        let staged_size = self.data_transfer.staged_size()?;
        let source = self.data_transfer.reader().await?;
        tracing::info!("start firmware upgrade {}", file_name.to_string_lossy());

        // Asked again here: the request checked before any byte was sent, and
        // memory and space can have changed since.
        let staging_dir = select_staging_dir(staged_size)?;
        let mut os_update_img = staging_dir.clone();
        os_update_img.push(&file_name);

        tokio::fs::create_dir_all(&staging_dir).await?;
        // Removed on every exit, including a cancelled copy. The delete used
        // to run only after `spawn_blocking` returned, so a failed copy left
        // the image in the staging directory.
        let _staging = RemoveStagingDir(staging_dir.clone());

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&os_update_img)
            .await?;

        let crc = Crc::<u64>::new(&CRC_64_REDIS);
        let mut writer = WriteMonitor::new(&mut file, &mut self.written_sender, &crc);
        copy_or_cancel(source, &mut writer, &self.cancel).await?;
        // Before the note and before `osupdate`. A short copy is not installed;
        // the staging directory is removed when this function returns.
        declared_length_was_copied(self.data_transfer.received(), image_size)?;

        // Record WHICH image is being staged, so the web interface can name the
        // pending version instead of only reporting that something is pending.
        // `tpi-selfupdate` writes the same note for the path it owns; this is
        // the upload path.
        //
        // Written BEFORE `osupdate` runs and handed to it: `osupdate` installs
        // it, syncs it and only then arms `nextboot`. It used to be written
        // here after `osupdate` returned, and a reboot or a power cut between
        // the two armed an image whose note did not exist, which the promotion
        // gate then judged without its version check (BMC-Firmware#126). Never
        // fatal: without a note `osupdate` writes a minimal one of its own.
        let note = staging_dir.join(STAGED_NOTE_FILE);
        let note = match write_staged_note(&note, &file_name.to_string_lossy()).await {
            Ok(()) => Some(note),
            Err(e) => {
                tracing::warn!("could not record the staged version: {e}");
                None
            }
        };

        let mut command = osupdate_command(&os_update_img, note.as_deref());
        // This process holds the staging lock for the whole of the transfer;
        // `osupdate` must not try to take it from underneath its own parent.
        lock.mark_held(&mut command);
        let result = spawn_blocking(move || command.status()).await?;

        let success = result?;
        if !success.success() {
            bail!("failed firmware upgrade ({})", success);
        }

        // `lock` is a parameter, so it is dropped after every local, the
        // `RemoveStagingDir` guard included: the directory every upload shares
        // is gone before the next stager may create it again. The first
        // transfer to finish used to delete the second's image from under it.
        Ok(())
    }
}

/// Deletes the firmware staging directory when the update ends, however it ends.
struct RemoveStagingDir(PathBuf);

impl Drop for RemoveStagingDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!("could not remove {}: {e}", self.0.display());
            }
        }
    }
}

/// The release filename shape this fork publishes, used to recover a tag from
/// an uploaded file.
const OTA_PREFIX: &str = "tp2-bmc-firmware-ota-";
const OTA_SUFFIX: &str = ".tpu";

/// A firmware image name is one path component of `[A-Za-z0-9._-]`.
///
/// `.` and `..` match that class and still leave the staging directory, so
/// they are refused. Anything else is refused before a file is created:
/// `Path::join` of an absolute name replaces the directory, and a shell
/// metacharacter must never reach `osupdate`.
pub(crate) fn firmware_image_name(name: &str) -> Result<&str, &'static str> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("firmware file name must be one component matching [A-Za-z0-9._-]");
    }
    Ok(name)
}

/// The name a parked image is stored under: `.xz` is taken off, and the `.tpu`
/// under it is written the way the card's list looks for it.
fn parked_name(name: &str) -> String {
    fn without<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
        let at = name.len().checked_sub(suffix.len())?;
        let (stem, end) = (name.get(..at)?, name.get(at..)?);
        end.eq_ignore_ascii_case(suffix).then_some(stem)
    }

    let Some(stem) = without(name, ".xz") else {
        return name.to_string();
    };
    match without(stem, OTA_SUFFIX) {
        Some(base) => format!("{base}{OTA_SUFFIX}"),
        None => stem.to_string(),
    }
}

fn require_image_name(name: &std::ffi::OsStr) -> anyhow::Result<()> {
    let Some(name) = name.to_str() else {
        bail!("firmware file name must be one component matching [A-Za-z0-9._-]");
    };
    firmware_image_name(name).map_err(anyhow::Error::msg)?;
    Ok(())
}

/// `osupdate` takes the image path as an argument, and optionally the note it
/// is to install as the staged-version note. Neither is ever interpolated into
/// a shell command.
fn osupdate_command(image: &Path, note: Option<&Path>) -> Command {
    let mut command = Command::new("osupdate");
    command.arg(image);
    if let Some(note) = note {
        command.arg(note);
    }
    command
}

/// Recovers the release tag from a published OTA filename, when the name
/// follows the shape this fork publishes: `tp2-bmc-firmware-ota-v2.3.0.tpu`.
///
/// Returns `None` for anything else rather than guessing. A hand-built or
/// renamed image genuinely has no tag to report, and a wrong version on the
/// firmware page is worse than an absent one.
pub(crate) fn tag_from_ota_name(file_name: &str) -> Option<&str> {
    let tag = file_name
        .strip_prefix(OTA_PREFIX)?
        .strip_suffix(OTA_SUFFIX)?;
    (!tag.is_empty()).then_some(tag)
}

/// Writes the staged-image note to `path`. `KEY=VALUE`, the same shape the
/// firmware's `tpi-selfupdate` writes and `firmware_info` reads.
///
/// This is only the file `osupdate` is handed; `osupdate` installs it on the
/// overlay (where the gate and `firmware_info` read it) before it arms
/// `nextboot`, and adds the mark that says the gateway note came first.
async fn write_staged_note(path: &Path, file_name: &str) -> std::io::Result<()> {
    let running = crate::app::bmc_info::firmware_version().await;
    tokio::fs::write(path, staged_note(file_name, running.as_deref())).await
}

/// The body of the note. Split from the write so it can be tested without a
/// board.
fn staged_note(file_name: &str, running: Option<&str>) -> String {
    let mut note = String::new();
    if let Some(tag) = tag_from_ota_name(file_name) {
        note.push_str(&format!("VERSION={tag}\n"));
    }
    note.push_str(&format!("FILE={file_name}\n"));
    note.push_str(&format!(
        "STAGED_AT={}\n",
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
    ));
    note.push_str("SOURCE=upload\n");
    // What this image is about to replace.
    //
    // Only the stager knows it: by the time the gate runs it is the *new*
    // image reading `/etc/os-release`, and the volume the old one sits in is
    // not mounted, so its version cannot be read from a running board. That
    // is why the interface said "Rollback: version not readable" -- honest,
    // and useless to somebody deciding whether to press Reboot. Recording it
    // here lets the gate carry it forward on promotion.
    if let Some(running) = running {
        note.push_str(&format!("REPLACES={running}\n"));
    }
    note
}

/// What [`choose_staging_dir`] needs to know about one staging location.
#[derive(Debug, Clone, Copy)]
struct StagingCandidate {
    path: &'static str,
    mounted: bool,
    read_only: bool,
    ram_disk: bool,
    free: u64,
}

/// Why no location can take the image. The text is what the client is told.
#[derive(Debug, PartialEq, thiserror::Error)]
pub(crate) enum StagingRefusal {
    #[error(
        "not enough memory to stage the image: holding it in RAM needs {} and {} is available. \
         Restart the BMC to free memory, or insert an SD card, and try again",
        format_size(*needed, DECIMAL),
        format_size(*available, DECIMAL)
    )]
    Memory { needed: u64, available: u64 },
    #[error(
        "cannot tell how much memory is available, so the image ({}) is not staged in RAM. \
         Restart the BMC, or insert an SD card, and try again",
        format_size(*image_size, DECIMAL)
    )]
    UnknownMemory { image_size: u64 },
    #[error(
        "not enough space to stage the image: it needs {} and the most free in any writable \
         location is {}. Restart the BMC to clear its RAM disk, or insert an SD card with \
         enough free space, and try again",
        format_size(*needed, DECIMAL),
        format_size(*free, DECIMAL)
    )]
    Space { needed: u64, free: u64 },
}

/// The first candidate, in the order given, that is a writable mount with room
/// for the image. A RAM disk also needs the image plus
/// [`RAM_STAGING_MARGIN`] of `available` memory: its free space says nothing
/// about whether the memory behind it is there.
///
/// Memory that cannot be read (`None`) rules a RAM disk out. A refusal costs a
/// retry; a wrong yes gets the daemon killed, and nothing restarts it.
///
/// When none of the candidates is a mount point at all, which does not happen
/// on a board (`/tmp` is always mounted) but does on a developer's machine,
/// the answer is `/tmp` as it always was.
fn choose_staging_dir(
    candidates: &[StagingCandidate],
    image_size: u64,
    available: Option<u64>,
) -> Result<&'static str, StagingRefusal> {
    if candidates.iter().all(|c| !c.mounted) {
        return Ok("/tmp");
    }

    let needed_memory = image_size.saturating_add(RAM_STAGING_MARGIN);
    let mut most_free = 0;
    let mut short_of_memory = false;
    for c in candidates.iter().filter(|c| c.mounted && !c.read_only) {
        most_free = most_free.max(c.free);
        if c.free < image_size {
            continue;
        }
        if c.ram_disk && !available.is_some_and(|available| available >= needed_memory) {
            short_of_memory = true;
            continue;
        }
        return Ok(c.path);
    }

    Err(match (short_of_memory, available) {
        (true, Some(available)) => StagingRefusal::Memory {
            needed: needed_memory,
            available,
        },
        (true, None) => StagingRefusal::UnknownMemory { image_size },
        (false, _) => StagingRefusal::Space {
            needed: image_size,
            free: most_free,
        },
    })
}

/// Reads the facts [`choose_staging_dir`] decides on. A location that cannot
/// be examined is reported as one that cannot be written.
fn staging_candidate(path: &'static str) -> StagingCandidate {
    let mut candidate = StagingCandidate {
        path,
        mounted: is_mounted_or_false(Path::new(path)),
        read_only: true,
        ram_disk: false,
        free: 0,
    };
    if !candidate.mounted {
        return candidate;
    }

    match (statvfs(path), statfs(path)) {
        (Ok(stat), Ok(fs)) => {
            let kind = fs.filesystem_type();
            let ramfs = kind == FsType(RAMFS_MAGIC as _);
            candidate.read_only = stat.flags().contains(FsFlags::ST_RDONLY);
            candidate.ram_disk = ramfs || kind == TMPFS_MAGIC;
            // A ramfs reports no blocks at all; only memory limits it.
            candidate.free = if ramfs {
                u64::MAX
            } else {
                widen(stat.blocks_free()) * widen(stat.fragment_size())
            };
        }
        (Err(e), _) | (_, Err(e)) => tracing::warn!("staging: cannot stat {path}: {e}"),
    }
    candidate
}

/// Selects the directory to stage a firmware image of `image_size` bytes in:
/// see [`choose_staging_dir`] for the rule.
fn select_staging_dir(image_size: u64) -> Result<PathBuf, StagingRefusal> {
    let candidates = UPGRADE_STAGING_DIRS.map(staging_candidate);
    let available = crate::app::health_info::available_memory();
    let chosen = choose_staging_dir(&candidates, image_size, available);
    match &chosen {
        Ok(dir) => tracing::info!(
            "staging firmware image ({}) in {dir}/{UPGRADE_DIR_NAME}",
            format_size(image_size, DECIMAL)
        ),
        Err(e) => tracing::warn!("staging refused: {e} ({candidates:?})"),
    }
    Ok(Path::new(chosen?).join(UPGRADE_DIR_NAME))
}

/// Whether an image of `image_size` bytes can be staged now. Asked before a
/// transfer starts, so the refusal comes before the image is sent.
pub(crate) fn check_staging_room(image_size: u64) -> Result<(), StagingRefusal> {
    select_staging_dir(image_size).map(drop)
}

/// True when `path` is the root of a mount, i.e. its device id differs from the
/// one of the directory it sits in. Both `/mnt/sdcard` and `/mnt/overlay` exist
/// as empty directories when nothing is mounted on them, and writing an image
/// there would land on the small root filesystem instead.
///
/// A path that is not there is not a mount point (`Ok(false)`). Anything else
/// that stops it being read is an `Err`, not a "no": a caller that treated an
/// I/O error as "no card" would tell the operator to insert one.
pub(crate) fn is_mount_point(path: &Path) -> std::io::Result<bool> {
    if crate::hal::presents_as_mounted(path) {
        return Ok(true);
    }
    let Some(parent) = path.parent() else {
        // `/` has no parent and is always a mount point.
        return Ok(true);
    };

    match (path.metadata(), parent.metadata()) {
        (Ok(dir), Ok(parent)) => Ok(dir.dev() != parent.dev()),
        (Err(e), _) | (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// [`is_mount_point`] for a caller that can only act on a yes or a no: an error
/// is logged and counts as "not a mount point".
pub(crate) fn is_mounted_or_false(path: &Path) -> bool {
    is_mount_point(path).unwrap_or_else(|e| {
        tracing::warn!(
            "cannot tell whether {} is a mount point: {e}",
            path.display()
        );
        false
    })
}

/// The SD slot's block device. The kernel creates it when it sees a card, so
/// it is there for a card that nothing has mounted -- an unsupported or damaged
/// filesystem -- and absent for an empty slot.
pub(crate) const CARD_DEVICE: &str = "/dev/mmcblk0";

pub(crate) fn card_inserted() -> bool {
    crate::hal::path(CARD_DEVICE).exists()
}

/// The declared length counts bytes taken from the source, before an `.xz`
/// image is expanded. A short read must not be parked, passed to `osupdate`,
/// or booted: without a sha256 the CRC of a short image matches itself.
fn declared_length_was_copied(received: u64, declared: u64) -> anyhow::Result<()> {
    if received != declared {
        bail!(
            "copied {} bytes, the declared length is {}",
            format_size(received, DECIMAL),
            format_size(declared, DECIMAL)
        );
    }
    Ok(())
}

/// Copies bytes from `reader` to `writer` until the reader is exhausted.
///
/// Returns `io::Error(Interrupted)` when `cancel` is cancelled. When the
/// cancel is already ready and the reader is also at its end, the cancel
/// wins and the writer is not flushed. `select!` would otherwise choose at
/// random and publish a transfer that had been cancelled.
async fn copy_or_cancel<L, W>(
    mut reader: L,
    mut writer: &mut W,
    cancel: &CancellationToken,
) -> std::io::Result<u64>
where
    L: AsyncRead + std::marker::Unpin,
    W: AsyncWrite + std::marker::Unpin,
{
    let copy_task = tokio::io::copy(&mut reader, &mut writer);

    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Error::from(ErrorKind::Interrupted)),
        res = copy_task => {
            let bytes_copied = res?;
            tracing::debug!("copied {} bytes", bytes_copied);
            writer.flush().await?;
            Ok(bytes_copied)
        }
    }
}

async fn flush_file_caches() -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(crate::hal::path("/proc/sys/vm/drop_caches"))
        .await?;

    // Free reclaimable slab objects and page cache
    file.write_u8(b'3').await
}

#[cfg(test)]
mod test {

    use super::*;
    use rand::RngCore;
    use tempfile::TempDir;
    use tokio::io::BufWriter;

    fn random_array<const SIZE: usize>() -> Vec<u8> {
        let mut array = vec![0; SIZE];
        rand::rng().fill_bytes(&mut array);
        array
    }

    #[test]
    fn mount_point_detection() {
        assert!(is_mount_point(Path::new("/")).unwrap());
        // a directory inside a mount shares the device id of its parent.
        let dir = TempDir::with_prefix("staging_test").unwrap();
        assert!(!is_mount_point(dir.path()).unwrap());
        // a directory that is not there cannot be written to either.
        assert_eq!(is_mount_point(&dir.path().join("absent")).ok(), Some(false));
    }

    const MIB: u64 = 1024 * 1024;

    /// SD card, overlay and `/tmp`, all mounted and writable, with the free
    /// space given in MiB.
    fn candidates(sdcard: u64, overlay: u64, tmp: u64) -> [StagingCandidate; 3] {
        let one = |path, ram_disk, free: u64| StagingCandidate {
            path,
            mounted: true,
            read_only: false,
            ram_disk,
            free: free * MIB,
        };
        [
            one("/mnt/sdcard", false, sdcard),
            one("/mnt/overlay", false, overlay),
            one("/tmp", true, tmp),
        ]
    }

    #[test]
    fn the_sd_card_wins_and_needs_no_memory() {
        let all = candidates(1000, 100, 58);
        assert_eq!(choose_staging_dir(&all, 36 * MIB, None), Ok("/mnt/sdcard"));
    }

    #[test]
    fn an_unmounted_or_read_only_location_is_skipped() {
        let mut all = candidates(1000, 100, 58);
        all[0].mounted = false;
        all[1].read_only = true;
        assert_eq!(
            choose_staging_dir(&all, 36 * MIB, Some(80 * MIB)),
            Ok("/tmp")
        );
    }

    #[test]
    fn a_ram_disk_is_used_when_the_memory_is_there() {
        let mut all = candidates(0, 29, 58);
        all[0].mounted = false;
        assert_eq!(
            choose_staging_dir(&all, 36 * MIB, Some(80 * MIB)),
            Ok("/tmp")
        );
    }

    #[test]
    fn a_ram_disk_needs_the_image_and_the_margin_exactly() {
        let all = candidates(0, 0, 58);
        let limit = 36 * MIB + RAM_STAGING_MARGIN;
        assert_eq!(choose_staging_dir(&all, 36 * MIB, Some(limit)), Ok("/tmp"));
        let refused = choose_staging_dir(&all, 36 * MIB, Some(limit - 1)).unwrap_err();
        assert_eq!(
            refused,
            StagingRefusal::Memory {
                needed: limit,
                available: limit - 1
            }
        );
        let message = refused.to_string();
        assert!(message.contains("not enough memory"), "{message}");
        assert!(message.contains("Restart the BMC"), "{message}");
        assert!(message.contains("SD card"), "{message}");
    }

    #[test]
    fn unreadable_memory_rules_out_the_ram_disk() {
        let all = candidates(0, 0, 58);
        assert_eq!(
            choose_staging_dir(&all, 36 * MIB, None),
            Err(StagingRefusal::UnknownMemory {
                image_size: 36 * MIB
            })
        );
    }

    #[test]
    fn no_space_anywhere_names_the_space() {
        let all = candidates(10, 29, 20);
        let refused = choose_staging_dir(&all, 36 * MIB, Some(100 * MIB)).unwrap_err();
        assert_eq!(
            refused,
            StagingRefusal::Space {
                needed: 36 * MIB,
                free: 29 * MIB
            }
        );
        let message = refused.to_string();
        assert!(message.contains("not enough space"), "{message}");
        assert!(message.contains("SD card"), "{message}");
    }

    #[test]
    fn with_nothing_mounted_at_all_tmp_is_used_as_before() {
        let mut all = candidates(0, 0, 0);
        for candidate in &mut all {
            candidate.mounted = false;
        }
        assert_eq!(choose_staging_dir(&all, 36 * MIB, None), Ok("/tmp"));
    }

    #[tokio::test]
    async fn crc_reader_test() {
        let crc = Crc::<u64>::new(&CRC_64_REDIS);
        let buffer = random_array::<{ 10024 * 1024 }>();
        let expected_crc = crc.checksum(&buffer);

        let mut buf_writer = BufWriter::new(Vec::new());
        let cursor = std::io::Cursor::new(&buffer);

        let (mut sender, mut receiver) = watch::channel(0u64);
        let mut write_watcher = WriteMonitor::new(&mut buf_writer, &mut sender, &crc);
        copy_or_cancel(cursor, &mut write_watcher, &CancellationToken::new())
            .await
            .unwrap();

        assert_eq!(expected_crc, write_watcher.crc());
        assert_eq!(&buffer, buf_writer.get_ref());
        assert_eq!(*receiver.borrow_and_update(), buffer.len() as u64);
    }

    /// End of stream and cancel are both ready on the same poll. The cancel
    /// has to win, and the writer must not be flushed: the bytes already
    /// available are a complete body, so a copy that ran would publish them.
    #[tokio::test]
    async fn a_ready_cancel_is_not_published() {
        for _ in 0..32 {
            let cancel = CancellationToken::new();
            cancel.cancel();
            let reader = std::io::Cursor::new(b"abcd".to_vec());
            let mut writer = ReadyWriter { published: false };
            let err = copy_or_cancel(reader, &mut writer, &cancel)
                .await
                .expect_err("cancel is ready");
            assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
            assert!(
                !writer.published,
                "a ready cancel must not publish the bytes"
            );
        }
    }

    /// The reader ends before the declared length and nothing is renamed into
    /// place. No cancel: the length itself is what keeps the prefix out.
    #[tokio::test]
    async fn a_short_copy_is_not_published() {
        let dir = TempDir::with_prefix("park-short").unwrap();
        let err = park_bytes(dir.path(), 8, b"short", false)
            .await
            .expect_err("short of the declared length");
        assert!(format!("{err:#}").contains("declared length"), "{err:#}");
        assert!(!dir.path().join("img.tpu").exists());
        assert!(!dir.path().join("img.tpu.partial").exists());
    }

    /// Every declared byte, and no cancel, is still published.
    #[tokio::test]
    async fn a_complete_copy_is_published() {
        let dir = TempDir::with_prefix("park-full").unwrap();
        park_bytes(dir.path(), 4, b"full", false)
            .await
            .expect("a complete copy is parked");
        assert_eq!(std::fs::read(dir.path().join("img.tpu")).unwrap(), b"full");
        assert!(!dir.path().join("img.tpu.partial").exists());
    }

    async fn xz(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = async_compression::tokio::write::XzEncoder::new(Vec::new());
        encoder.write_all(bytes).await.unwrap();
        encoder.shutdown().await.unwrap();
        encoder.into_inner()
    }

    fn file_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// What is parked from an `.xz` upload is the image inside, and the card's
    /// list shows `.tpu` files only.
    #[tokio::test]
    async fn a_parked_xz_image_is_named_tpu() {
        for (name, parked) in [
            ("img.tpu.xz", "img.tpu"),
            ("img.TPU.XZ", "img.tpu"),
            ("img.tpu.Xz", "img.tpu"),
        ] {
            let dir = TempDir::with_prefix("park-xz").unwrap();
            let packed = xz(b"full").await;
            park_as(dir.path(), name, packed.len() as u64, packed.into(), false)
                .await
                .unwrap();
            assert_eq!(file_names(dir.path()), [parked], "{name}");
            assert_eq!(std::fs::read(dir.path().join(parked)).unwrap(), b"full");
        }
    }

    #[tokio::test]
    async fn a_parked_xz_image_replaces_the_one_of_that_name_only_when_complete() {
        let dir = TempDir::with_prefix("park-xz-again").unwrap();
        std::fs::write(dir.path().join("img.tpu"), b"old").unwrap();
        let packed = xz(b"new").await;
        let declared = packed.len() as u64;
        park_as(
            dir.path(),
            "img.tpu.xz",
            declared + 1,
            packed.clone().into(),
            false,
        )
        .await
        .expect_err("short of the declared length");
        assert_eq!(std::fs::read(dir.path().join("img.tpu")).unwrap(), b"old");
        park_as(dir.path(), "img.tpu.xz", declared, packed.into(), false)
            .await
            .unwrap();
        assert_eq!(file_names(dir.path()), ["img.tpu"]);
        assert_eq!(std::fs::read(dir.path().join("img.tpu")).unwrap(), b"new");
    }

    /// Nothing is left of these names once `.xz` is taken off, or what is left
    /// is not a file name.
    #[tokio::test]
    async fn a_name_that_is_only_xz_is_refused() {
        for name in [".xz", ".XZ", "..xz", "...xz"] {
            let dir = TempDir::with_prefix("park-only-xz").unwrap();
            let err = park_as(dir.path(), name, 4, ::bytes::Bytes::from("full"), false)
                .await
                .expect_err(name);
            assert!(format!("{err:#}").contains("file name"), "{err:#}");
            assert!(file_names(dir.path()).is_empty(), "{name}");
        }
    }

    #[test]
    fn room_is_asked_for_the_expanded_size_of_an_xz_image() {
        let size = |name: &str| {
            DataTransfer::remote(PathBuf::from(name), 30 * MIB, 1, None)
                .staged_size()
                .unwrap()
        };
        assert_eq!(size("img.tpu"), 30 * MIB);
        assert_eq!(size("img.tpu.xz"), 60 * MIB);
        assert_eq!(size("img.tpu.XZ"), 60 * MIB);
        // 30 MiB of `.xz` must not be let into 40 MiB of free space.
        let all = candidates(0, 40, 0);
        assert!(choose_staging_dir(&all, size("img.tpu.xz"), Some(200 * MIB)).is_err());
    }

    async fn park_bytes(
        dir: &Path,
        declared: u64,
        bytes: &'static [u8],
        cancel_first: bool,
    ) -> anyhow::Result<()> {
        let bytes = ::bytes::Bytes::from_static(bytes);
        park_as(dir, "img.tpu", declared, bytes, cancel_first).await
    }

    async fn park_as(
        dir: &Path,
        name: &str,
        declared: u64,
        bytes: ::bytes::Bytes,
        cancel_first: bool,
    ) -> anyhow::Result<()> {
        let mut transfer = DataTransfer::remote(PathBuf::from(name), declared, 4, None);
        let sender = transfer.sender_half().expect("remote sender");
        sender.send(bytes).await.unwrap();
        let cancel = CancellationToken::new();
        if cancel_first {
            cancel.cancel();
        }
        drop(sender);
        let (written, _) = watch::channel(0);
        UpgradeWorker::new(false, transfer, cancel, written)
            .park_in(dir)
            .await
    }

    /// Accepts a write and a flush in the same poll, so a finished copy and a
    /// ready cancel are both ready together.
    struct ReadyWriter {
        published: bool,
    }

    impl AsyncWrite for ReadyWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.get_mut().published = true;
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.get_mut().published = true;
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[test]
    fn only_a_node_that_was_on_is_switched_back_on_and_only_after_a_good_flash() {
        assert!(switch_back_on(true, true));
        assert!(!switch_back_on(true, false), "a failed flash leaves it off");
        assert!(!switch_back_on(false, true), "an idle node stays off");
        assert!(!switch_back_on(false, false));
    }

    /// A short image is not a successful flash, so a node that was on stays off.
    #[test]
    fn a_short_image_is_not_a_reason_to_boot_the_node() {
        assert!(declared_length_was_copied(8, 8).is_ok());
        assert!(declared_length_was_copied(3, 8).is_err());
        assert!(!switch_back_on(
            true,
            declared_length_was_copied(3, 8).is_ok()
        ));
    }

    #[test]
    fn staging_dir_is_removed_when_the_guard_drops() {
        let parent = TempDir::with_prefix("staging_parent").unwrap();
        let dir = parent.path().join("image");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("a.tpu"), b"x").unwrap();
        {
            let _guard = RemoveStagingDir(dir.clone());
            assert!(dir.exists());
        }
        assert!(!dir.exists());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_image_name_is_one_safe_component() {
        assert_eq!(
            firmware_image_name("tp2-bmc-firmware-ota-v2.52.0.tpu"),
            Ok("tp2-bmc-firmware-ota-v2.52.0.tpu")
        );
        for bad in [
            "",
            ".",
            "..",
            "/tmp/bmcd-traversal-test",
            "a$(id)",
            "a;id",
            "dir/img.tpu",
            "a b",
        ] {
            assert!(firmware_image_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn osupdate_is_not_a_shell() {
        let image = PathBuf::from("/tmp/os_upgrade/firmware.tpu");
        let command = osupdate_command(&image, None);
        assert_eq!(command.get_program(), "osupdate");
        assert_eq!(command.get_args().collect::<Vec<_>>(), [image.as_os_str()]);
    }

    /// The note is the second argument, as `osupdate IMAGE [NOTE]` takes it.
    #[test]
    fn osupdate_is_handed_the_note_to_install() {
        let image = PathBuf::from("/tmp/os_upgrade/firmware.tpu");
        let note = PathBuf::from("/tmp/os_upgrade/~staged-firmware");
        let command = osupdate_command(&image, Some(&note));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [image.as_os_str(), note.as_os_str()]
        );
    }

    /// The note file shares a directory with the image, so its name must be one
    /// no image can have.
    #[test]
    fn the_note_file_name_cannot_be_an_image_name() {
        assert!(firmware_image_name(STAGED_NOTE_FILE).is_err());
    }

    #[test]
    fn the_staged_note_names_the_tag_the_file_and_what_it_replaces() {
        let note = staged_note("tp2-bmc-firmware-ota-v2.57.0.tpu", Some("v2.55.0"));
        let lines: Vec<&str> = note.lines().collect();
        assert!(lines.contains(&"VERSION=v2.57.0"), "{note}");
        assert!(
            lines.contains(&"FILE=tp2-bmc-firmware-ota-v2.57.0.tpu"),
            "{note}"
        );
        assert!(lines.contains(&"SOURCE=upload"), "{note}");
        assert!(lines.contains(&"REPLACES=v2.55.0"), "{note}");
        assert!(lines.iter().any(|l| l.starts_with("STAGED_AT=")), "{note}");
    }

    /// An image that is not named like a release has a file and no version,
    /// and saying so beats inventing one.
    #[test]
    fn a_hand_built_image_has_a_file_and_no_version() {
        let note = staged_note("my-build.tpu", None);
        assert!(!note.contains("VERSION="), "{note}");
        assert!(!note.contains("REPLACES="), "{note}");
        assert!(note.contains("FILE=my-build.tpu\n"), "{note}");
    }

    #[test]
    fn a_published_ota_name_yields_its_tag() {
        assert_eq!(
            tag_from_ota_name("tp2-bmc-firmware-ota-v2.3.0.tpu"),
            Some("v2.3.0")
        );
        assert_eq!(
            tag_from_ota_name("tp2-bmc-firmware-ota-v2.2.0-unstable-hive.12.tpu"),
            Some("v2.2.0-unstable-hive.12")
        );
    }

    /// A hand-built or renamed image has no tag to report, and inventing one
    /// would put a wrong version on the firmware page -- worse than none.
    #[test]
    fn anything_else_yields_no_tag() {
        assert_eq!(tag_from_ota_name("firmware.tpu"), None);
        assert_eq!(tag_from_ota_name("tp2-bmc-firmware-ota-v2.3.0.img"), None);
        assert_eq!(tag_from_ota_name("tp2-bmc-firmware-ota-.tpu"), None);
        assert_eq!(tag_from_ota_name(""), None);
    }
}

/// What the end of a flash does to the node, on the simulated board.
#[cfg(all(test, feature = "stubbed"))]
mod restore_tests {
    use super::*;
    use crate::app::bmc_application::UsbConfig;
    use std::time::Duration;
    use tempfile::TempDir;

    const SETTLE: Duration = Duration::from_millis(300);

    /// A board whose node 2 is in the state a flash leaves it in: powered, with
    /// the USB boot pin high, and the USB mode stored from before the flash.
    async fn flashed_board() -> (Arc<BmcApplication>, TempDir) {
        let dir = TempDir::with_prefix("bmcd-restore").unwrap();
        let bmc = Arc::new(BmcApplication::for_test(dir.path(), SETTLE).await);
        bmc.configure_usb(UsbConfig::UsbA(NodeId::Node1))
            .await
            .unwrap();
        bmc.activate_slot(0b1111, 0b1111).await.unwrap();
        bmc.usb_boot(NodeId::Node2, true).await.unwrap();
        (bmc, dir)
    }

    #[tokio::test]
    async fn a_node_that_was_on_is_switched_back_on() {
        let (bmc, _dir) = flashed_board().await;

        let on = UpgradeWorker::restore(&bmc, NodeId::Node2, true)
            .await
            .unwrap();

        assert!(on);
        assert_eq!(bmc.rails(), 0b1111);
        assert!(bmc.get_node_power(NodeId::Node2).await.unwrap());
        assert_eq!(
            bmc.pin_controller.simulated_usb_boot(),
            0,
            "boot pin released"
        );
        assert_eq!(
            bmc.get_usb_mode().await.unwrap().0,
            UsbConfig::UsbA(NodeId::Node1),
            "USB is back the way it was"
        );
    }

    #[tokio::test]
    async fn a_node_that_was_off_or_failed_stays_off_with_usb_restored() {
        let (bmc, _dir) = flashed_board().await;

        let on = UpgradeWorker::restore(&bmc, NodeId::Node2, false)
            .await
            .unwrap();

        assert!(!on);
        assert_eq!(bmc.rails(), 0b1101, "node 2 off, the others untouched");
        assert!(!bmc.get_node_power(NodeId::Node2).await.unwrap());
        assert_eq!(bmc.pin_controller.simulated_usb_boot(), 0);
        assert_eq!(
            bmc.get_usb_mode().await.unwrap().0,
            UsbConfig::UsbA(NodeId::Node1)
        );
    }

    #[tokio::test]
    async fn a_power_off_while_the_flash_is_wrapped_up_wins() {
        let (bmc, _dir) = flashed_board().await;

        let restore = tokio::spawn({
            let bmc = bmc.clone();
            async move { UpgradeWorker::restore(&bmc, NodeId::Node2, true).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        bmc.activate_slot(0b0000, 0b0010).await.unwrap();

        assert!(!restore.await.unwrap().unwrap());
        assert_eq!(bmc.rails(), 0b1101);
        assert!(!bmc.get_node_power(NodeId::Node2).await.unwrap());
    }
}
