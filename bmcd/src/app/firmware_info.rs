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
//! The A/B firmware slots, as UBI knows them.
//!
//! A firmware upgrade writes the new image into the rootfs volume that is not
//! running, boots it once, and only then promotes it. Two volumes therefore
//! hold a firmware at any time and the daemon has never said which is which.
//! Everything here is read; nothing in this module writes, boots or promotes
//! anything.
use nix::fcntl::{Flock, FlockArg};
use schemars::JsonSchema;
use serde::Serialize;
use std::ffi::OsString;
use std::io::SeekFrom;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// Where the kernel exposes UBI devices and their volumes.
const UBI_CLASS: &str = "/sys/class/ubi";
/// Where the kernel exposes block devices, `ubiblock` among them.
const BLOCK_CLASS: &str = "/sys/class/block";
/// The one UBI device on this board. The NAND carries a single UBI device on
/// a single MTD partition; there is no second one to discover.
const UBI_DEVICE: &str = "ubi0";
/// Volumes whose name starts with this are firmware slots. The rest of the
/// device -- `uboot`, `uboot-env`, the overlay -- is not a slot and is not
/// reported here.
const SLOT_PREFIX: &str = "rootfs";
/// The name the promotion script gives the volume it is rolling back to.
const ROLLBACK_VOLUME: &str = "rootfs_prev";
/// The name a staged, not yet promoted image is written under. It is not a
/// rollback target: it is where the board is going, not where it came from.
const STAGING_VOLUME: &str = "rootfs_new";
/// The U-Boot variable that carries a staged update, read through the tool
/// that owns the environment.
const NEXTBOOT_VARIABLE: &str = "nextboot";
const FW_PRINTENV: &str = "fw_printenv";
/// Where the promotion script writes what it did.
const PROMOTION_LOG: &str = "/mnt/overlay/postupdate.log";

/// Where `S99postupdate` records what the image it just replaced was, at the
/// moment it promotes. See `read_rollback_version`.
const ROLLBACK_VERSION: &str = "/mnt/overlay/rollback-version";
/// How much of the tail of that log to read. The file grows by a few lines
/// per upgrade and lives on the overlay, but this daemon runs on a board with
/// 116 MB of RAM in total, so it is read from the end with a bound rather
/// than slurped.
const PROMOTION_LOG_TAIL: u64 = 8192;
/// The marker the promotion script puts between its timestamp and its verdict.
const PROMOTION_MARKER: &str = "postupdate:";
/// Where whatever staged an image records WHICH image it staged.
///
/// The staged image lands in a static UBI volume that is never mounted, so
/// its `/etc/os-release` cannot be read from a running system -- the same
/// reason the rollback slot reports no version. It does not have to be read:
/// the thing doing the staging knows the tag, and writes it here. The
/// overlay is the right home because BOTH images mount it, so the note
/// survives the reboot it describes; `postupdate.log` is next to it for the
/// same reason. The promotion script removes this file once it has decided.
const STAGED_MARKER: &str = "/mnt/overlay/staged-firmware";
/// A staged marker is a handful of short lines. Bound the read anyway: this
/// file is written by a shell script on a 116 MB board, and a truncated or
/// runaway write must not be slurped into memory.
const STAGED_MARKER_MAX: u64 = 4096;

/// One firmware slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Slot {
    /// UBI volume name, as the volume itself spells it.
    pub volume: String,
    /// Volume id within the UBI device, the `N` of `ubi0_N`.
    pub volume_id: u32,
    /// `data_bytes` of the volume: how much firmware is in it, not how much
    /// space it was given.
    pub size_bytes: Option<u64>,
    /// Firmware version, and only ever for the running slot. The rollback
    /// volume is not mounted -- nothing on this board reads a squashfs that
    /// is not the root filesystem -- so its `/etc/os-release` is not
    /// reachable, and a version is not guessed from a volume name.
    pub version: Option<String>,
}

/// What the promotion script last said it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Promotion {
    /// The date the script itself printed, passed through verbatim rather
    /// than reformatted: it is the board's own idea of the time, which on a
    /// BMC that has just come up may be well before the real one.
    pub timestamp: String,
    /// Everything the script said after its marker. Not classified into
    /// success or failure here, because the vocabulary of that log belongs to
    /// the firmware and not to this daemon.
    pub message: String,
}

/// What is waiting in the staging volume, according to whatever put it there.
///
/// Every field is optional because this file is written by something else --
/// `tpi-selfupdate`, or the daemon's own upgrade worker -- and a marker from
/// an older writer should degrade to "less is known", never to no answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct StagedImage {
    /// The release tag, as the stager spelled it: `v2.4.0`.
    pub version: Option<String>,
    /// The checksum the stager verified before writing the volume, so a
    /// caller can tell two builds of one tag apart.
    pub sha256: Option<String>,
    /// When it was staged, in the board's own idea of the time.
    pub staged_at: Option<String>,
    /// What staged it -- `tpi-selfupdate`, `upload`. Useful when a board has
    /// a staged image nobody remembers arming.
    pub source: Option<String>,
    /// The file it came from, when the stager knew a name but not a tag --
    /// an uploaded image whose filename does not follow the release naming
    /// has a file and no version, and saying so beats inventing a version.
    pub file: Option<String>,
}

/// The A/B slot state of the board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FirmwareSlots {
    /// Whether the UBI device is there at all. False on a board that boots
    /// from something else, and on any kernel without UBI: the rest of the
    /// fields are then empty because there is nothing to read, not because
    /// something failed.
    pub present: bool,
    /// The slot the board booted from, identified by which volume has an
    /// attached `ubiblock` device.
    pub running: Option<Slot>,
    /// The slot a rollback would land on, when one can be named without
    /// guessing.
    pub rollback: Option<Slot>,
    /// Whether an update is staged for the next boot. `null` means the
    /// U-Boot environment could not be read at all -- no `fw_printenv` on the
    /// board -- which is not the same as "no update is staged".
    pub update_staged: Option<bool>,
    /// The raw `nextboot` variable when it is set, so a caller can see what
    /// is staged and not merely that something is.
    pub nextboot: Option<String>,
    /// The last line the promotion script wrote, when there is a log.
    pub last_promotion: Option<Promotion>,
    /// How the gate has decided over this board's life. `None` on a board
    /// with no log, which is a board that has never taken an OTA update.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub promotion_history: Option<PromotionHistory>,
    /// Which image is staged, when whatever staged it left a note. `None`
    /// means no note was found -- on a board where `update_staged` is true
    /// that means the image was staged by something that does not write one,
    /// not that nothing is staged.
    pub staged: Option<StagedImage>,
}

/// One UBI volume, before it is decided what part it plays.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Volume {
    id: u32,
    name: String,
    size_bytes: Option<u64>,
    /// Whether this volume has an attached `ubiblock` device, which on this
    /// board means it is the mounted root filesystem.
    running: bool,
}

/// Whether a caller can live with the `nextboot` of a moment ago.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Read it now. For anything a person decides on, or that this daemon
    /// acts on: the firmware page, an install, a cancel.
    Now,
    /// The last answer will do while nothing says it changed. For `/metrics`,
    /// which asks for ever and whether or not anything happened.
    MayBeKept,
}

/// Reads the slot state. Always answers: a board without UBI, without
/// `fw_printenv` and without a promotion log is `present: false` and three
/// nulls, which is an honest description of that board rather than a failure.
///
/// `running_version` is the firmware version of the running slot, read from
/// `/etc/os-release` by the caller -- the one place in this daemon that
/// already parses it.
///
/// `freshness` decides about `nextboot`, the one part that costs a flash read.
/// Everything else is read every time, from sysfs or through the page cache.
pub async fn get_firmware_slots(
    running_version: Option<String>,
    freshness: Freshness,
) -> FirmwareSlots {
    let volumes = read_volumes(
        Path::new(UBI_CLASS),
        Path::new(BLOCK_CLASS),
        UBI_DEVICE,
        SLOT_PREFIX,
    )
    .await;

    let (running, mut rollback) = volumes
        .as_deref()
        .map(|volumes| pick_slots(volumes, running_version))
        .unwrap_or((None, None));

    // The rollback volume is never mounted, so nothing on a running board can
    // read its version. The gate wrote it down at the moment it promoted --
    // the one instant anything knew -- and this is where that becomes an
    // answer instead of "version not readable", which is what somebody sees
    // when deciding whether to press Reboot.
    if let Some(slot) = rollback.as_mut() {
        if slot.version.is_none() {
            slot.version = read_rollback_version(Path::new(ROLLBACK_VERSION)).await;
        }
    }

    let (update_staged, nextboot) = NextbootReader::board().get(freshness).await;

    FirmwareSlots {
        present: volumes.is_some(),
        running,
        rollback,
        update_staged,
        nextboot,
        last_promotion: read_promotion(Path::new(PROMOTION_LOG)).await,
        promotion_history: read_promotion_history(Path::new(PROMOTION_LOG)).await,
        staged: read_staged(Path::new(STAGED_MARKER)).await,
    }
}

/// Reads every volume of `device` whose name starts with `prefix`. `None`
/// when the UBI device is not there at all, which is the difference between
/// "this board has no UBI" and "this board has UBI and no firmware slots in
/// it".
async fn read_volumes(
    ubi_class: &Path,
    block_class: &Path,
    device: &str,
    prefix: &str,
) -> Option<Vec<Volume>> {
    let device_dir = ubi_class.join(device);
    let mut entries = tokio::fs::read_dir(&device_dir).await.ok()?;

    let mut volumes = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let entry_name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = entry_name
            .strip_prefix(&format!("{}_", device))
            .and_then(|id| id.parse::<u32>().ok())
        else {
            continue;
        };

        let volume_dir = device_dir.join(&entry_name);
        let Some(name) = read_attribute_string(&volume_dir, "name").await else {
            continue;
        };
        if !name.starts_with(prefix) {
            continue;
        }

        volumes.push(Volume {
            id,
            name,
            size_bytes: read_attribute(&volume_dir, "data_bytes").await,
            running: is_attached(block_class, device, id).await,
        });
    }

    volumes.sort_by_key(|volume| volume.id);
    Some(volumes)
}

/// Whether a volume has a `ubiblock` device on it. The upgrade machinery
/// attaches one to the volume it is about to boot and the kernel keeps it for
/// the volume it booted from, so this -- not the volume's name -- is what
/// says which slot is running.
///
/// The kernel names that device `ubiblock<device>_<volume>`; an older one
/// names it `ubiblock<volume>`. Both are accepted, because the fork that
/// answers this question has to work on the firmware that is on the boards
/// today as well as the one being built.
async fn is_attached(block_class: &Path, device: &str, id: u32) -> bool {
    let number = device.trim_start_matches("ubi");
    for name in [
        format!("ubiblock{}_{}", number, id),
        format!("ubiblock{}", id),
    ] {
        if tokio::fs::metadata(block_class.join(name)).await.is_ok() {
            return true;
        }
    }
    false
}

/// Decides which of the slot volumes is running and which is the rollback
/// target.
///
/// The running one is the one with a `ubiblock` device. The rollback is the
/// volume the promotion script names for it, or -- when the running slot is
/// known -- the single other slot that is not the staging volume. Anything
/// more ambiguous than that is reported as no rollback at all: a wrong answer
/// here names the volume somebody would boot in a recovery, and no answer is
/// better than a guess.
fn pick_slots(volumes: &[Volume], running_version: Option<String>) -> (Option<Slot>, Option<Slot>) {
    let running = volumes.iter().find(|volume| volume.running);

    let others: Vec<&Volume> = volumes
        .iter()
        .filter(|volume| !volume.running && volume.name != STAGING_VOLUME)
        .collect();

    let rollback = others
        .iter()
        .find(|volume| volume.name == ROLLBACK_VOLUME)
        .or_else(|| (running.is_some() && others.len() == 1).then(|| &others[0]))
        .map(|volume| to_slot(volume, None));

    (
        running.map(|volume| to_slot(volume, running_version)),
        rollback,
    )
}

fn to_slot(volume: &Volume, version: Option<String>) -> Slot {
    Slot {
        volume: volume.name.clone(),
        volume_id: volume.id,
        size_bytes: volume.size_bytes,
        version,
    }
}

/// What `fw_printenv` said: whether an update is staged and, when one is,
/// what for. `(None, None)` is "could not be read".
type Nextboot = (Option<bool>, Option<String>);

/// The `nextboot` U-Boot variable, read through `fw_printenv`, and what it
/// said last.
///
/// This is the one thing here that is not a file read. The U-Boot environment
/// is a CRC-covered region of the NAND, and `fw_printenv` -- which is on the
/// board, and holds the lock that keeps a concurrent `fw_setenv` from tearing
/// the read -- is the tool that owns that format. Re-implementing it to save a
/// fork would be a second parser of a structure this daemon does not otherwise
/// touch.
///
/// It is also the one read here that reaches the flash every time: the
/// environment is a UBI device node, which has no page cache. A scrape every
/// 30 seconds was almost the only flash traffic of an idle board
/// (BMC-Firmware#244), so a scrape is answered from memory for as long as
/// nothing can have changed the variable.
///
/// **What says it may have changed.** Everything that writes it, inside the
/// daemon and outside -- `osupdate`, `osunstage`, `kexec-reboot`, a person in
/// a shell -- goes through `fw_setenv`. libubootenv opens
/// [`FW_ENV_LOCK`] with `O_TRUNC` for every run, before it does anything else,
/// and that moves the file's mtime. `/run` is a tmpfs, so looking costs no
/// flash. Reads move it too, which only means a read by somebody else is
/// followed by one read of ours.
///
/// The stamp is taken after our own run, so a `fw_setenv` that opened the file
/// during that run would be taken for ours. It is then waiting for the lock or
/// writing, and holds it, so an answer obtained while the lock is held is not
/// kept. What is left is a write that both waited for our read and finished
/// before we looked, a few milliseconds later; [`NEXTBOOT_MAX_AGE`] bounds
/// that one.
struct NextbootReader {
    /// `fw_printenv` and its arguments.
    command: Vec<OsString>,
    lock: PathBuf,
    /// Held across a read: scrapes that arrive together share one.
    kept: tokio::sync::Mutex<Option<Kept>>,
}

struct Kept {
    answer: Nextboot,
    /// The lock file as our read left it. `None` on a board whose tool keeps
    /// no such file, where only the age is left to go by.
    stamp: Option<LockStamp>,
    read_at: Instant,
}

/// Where libubootenv, and U-Boot's own tools before it, serialise access to
/// the environment. `/var/lock` is a link to `/run/lock`.
const FW_ENV_LOCK: &str = "/var/lock/fw_printenv.lock";
/// How long an answer is kept while the lock file has not moved.
const NEXTBOOT_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// How long it is kept when there is no lock file to look at.
const NEXTBOOT_MAX_AGE_UNSIGNALLED: Duration = Duration::from_secs(5 * 60);

/// Identity and times of the lock file. The change time is there because no
/// tool can set it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LockStamp {
    inode: (u64, u64),
    modified: (i64, i64),
    changed: (i64, i64),
}

impl LockStamp {
    fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            inode: (meta.dev(), meta.ino()),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

/// Whether another process is inside the U-Boot environment. Opened for
/// reading and never truncated, so looking does not move the stamp.
fn is_locked(path: &Path) -> bool {
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    Flock::lock(file, FlockArg::LockSharedNonblock).is_err()
}

impl NextbootReader {
    fn new(command: Vec<OsString>, lock: PathBuf) -> Self {
        Self {
            command,
            lock,
            kept: tokio::sync::Mutex::new(None),
        }
    }

    /// The board's own.
    fn board() -> &'static Self {
        static BOARD: LazyLock<NextbootReader> = LazyLock::new(|| {
            NextbootReader::new(
                [FW_PRINTENV, "-n", NEXTBOOT_VARIABLE]
                    .map(OsString::from)
                    .to_vec(),
                PathBuf::from(FW_ENV_LOCK),
            )
        });
        &BOARD
    }

    async fn get(&self, freshness: Freshness) -> Nextboot {
        let mut kept = self.kept.lock().await;
        if freshness == Freshness::MayBeKept {
            if let Some(kept) = kept.as_ref() {
                let max_age = match kept.stamp {
                    Some(_) => NEXTBOOT_MAX_AGE,
                    None => NEXTBOOT_MAX_AGE_UNSIGNALLED,
                };
                if kept.read_at.elapsed() < max_age && kept.stamp == LockStamp::of(&self.lock) {
                    return kept.answer.clone();
                }
            }
        }

        // Whatever happens below, the old answer is not used again: not when
        // the read fails, and not when this request is dropped half way.
        *kept = None;
        let answer = read_nextboot(self.command.clone()).await;
        let stamp = LockStamp::of(&self.lock);
        // "Could not be read" is not kept: the next scrape asks again.
        if answer.0.is_some() && !is_locked(&self.lock) {
            *kept = Some(Kept {
                answer: answer.clone(),
                stamp,
                read_at: Instant::now(),
            });
        }
        answer
    }
}

/// Runs `fw_printenv` and says whether an update is staged and, when one is,
/// what for. A board with no `fw_printenv` answers `(None, None)`: not knowing
/// is reported as not knowing.
async fn read_nextboot(command: Vec<OsString>) -> Nextboot {
    let output = tokio::task::spawn_blocking(move || {
        let (program, args) = command.split_first()?;
        Command::new(program).args(args).output().ok()
    })
    .await;

    let Ok(Some(output)) = output else {
        return (None, None);
    };

    if !output.status.success() {
        // `fw_printenv` exits non-zero for a variable that is not set, which
        // is the ordinary state of a board with nothing staged. Any other
        // failure -- an unreadable or corrupt environment -- is not evidence
        // that nothing is staged, so it is reported as not knowing.
        let stderr = String::from_utf8_lossy(&output.stderr);
        return (stderr.contains("not defined").then_some(false), None);
    }

    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if value.is_empty() {
        (Some(false), None)
    } else {
        (Some(true), Some(value))
    }
}

/// How the health gate has decided, over the life of this board.
///
/// The gate's history lived only in `/mnt/overlay/postupdate.log`, so
/// "nineteen consecutive clean promotions" was a number somebody counted by
/// hand and wrote on a website, where it went stale the next day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PromotionHistory {
    /// Boots that ran the gate at all: one per "tentative boot; checking" line.
    pub attempts: u64,
    /// Of those, the ones the gate refused.
    pub rolled_back: u64,
    /// The rest. Derived rather than counted, because the gate has no single
    /// line that means "kept": it can finish through the metrics check, or by
    /// skipping it on a board with no `curl`, or by promoting anyway when
    /// there is no volume to fall back to. Deriving covers all three; the one
    /// inaccuracy is a board cut mid-gate, whose unfinished attempt counts
    /// here. That is rare and errs towards over-reporting success, which is
    /// worth saying out loud in the metric's help text.
    pub promoted: u64,
}

/// The whole log, not the tail: the counts are over the board's life, and a
/// tail would silently start over. Capped so a log that somehow grows without
/// bound cannot be read into memory whole.
const PROMOTION_LOG_MAX: u64 = 1024 * 1024;

/// Marks a boot that ran the gate. The whole phrase, not "tentative boot": the
/// script also says "tentative boot did not complete; staged vX discarded"
/// when a power cut left notes behind, and that line is a housekeeping
/// decision, not an attempt (BMC-Firmware#131).
const ATTEMPT_MARKER: &str = "tentative boot; checking";
/// Marks the gate refusing the image it booted.
const ROLLBACK_MARKER: &str = "rolling back to the volume";

/// Counts what the gate has done.
pub async fn read_promotion_history(path: &Path) -> Option<PromotionHistory> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut buffer = Vec::new();
    file.take(PROMOTION_LOG_MAX)
        .read_to_end(&mut buffer)
        .await
        .ok()?;

    let text = String::from_utf8_lossy(&buffer);
    let mut history = PromotionHistory::default();
    for line in text.lines() {
        if line.contains(ATTEMPT_MARKER) {
            history.attempts += 1;
        } else if line.contains(ROLLBACK_MARKER) {
            history.rolled_back += 1;
        }
    }
    history.promoted = history.attempts.saturating_sub(history.rolled_back);
    Some(history)
}

/// What the gate recorded the rollback volume as holding.
///
/// Absent on a board that has never promoted an image with a stager that
/// records it, which is every board before this feature: `None` then, and the
/// caller renders "not readable" as it always did. Never guessed.
async fn read_rollback_version(path: &Path) -> Option<String> {
    let text = tokio::fs::read_to_string(path).await.ok()?;
    let version = text.lines().next()?.trim();
    (!version.is_empty()).then(|| version.to_string())
}

/// Reads the last thing the promotion script said, from the tail of its log.
async fn read_promotion(path: &Path) -> Option<Promotion> {
    let mut file = tokio::fs::File::open(path).await.ok()?;
    let length = file.metadata().await.ok()?.len();
    let start = length.saturating_sub(PROMOTION_LOG_TAIL);
    if start > 0 {
        file.seek(SeekFrom::Start(start)).await.ok()?;
    }

    let mut buffer = Vec::with_capacity(PROMOTION_LOG_TAIL as usize);
    file.take(PROMOTION_LOG_TAIL)
        .read_to_end(&mut buffer)
        .await
        .ok()?;

    // From the end: the last line that looks like the script's own is the
    // verdict. Reading from an offset can cut the first line in half, and
    // scanning backwards means that half is the last thing considered rather
    // than the first.
    String::from_utf8_lossy(&buffer)
        .lines()
        .rev()
        .find_map(parse_promotion)
}

/// Reads the staged-image note, when one is there.
///
/// `KEY=VALUE` lines, because a shell script writes it and a shell script
/// removes it. Unknown keys are ignored rather than rejected: a future
/// stager may record more than this daemon reads, and that is not an error.
async fn read_staged(path: &Path) -> Option<StagedImage> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let mut buffer = Vec::with_capacity(STAGED_MARKER_MAX as usize);
    file.take(STAGED_MARKER_MAX)
        .read_to_end(&mut buffer)
        .await
        .ok()?;

    let staged = parse_staged(&String::from_utf8_lossy(&buffer));
    // An empty or unparseable file is not a staged image. Reporting one with
    // every field null would say "something is staged but nothing is known
    // about it", which is a different claim and a wrong one.
    (staged != StagedImage::default()).then_some(staged)
}

/// Parses the `KEY=VALUE` body of a staged-image note.
fn parse_staged(body: &str) -> StagedImage {
    let mut staged = StagedImage::default();
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"').to_string();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "VERSION" => staged.version = Some(value),
            "SHA256" => staged.sha256 = Some(value),
            "STAGED_AT" => staged.staged_at = Some(value),
            "SOURCE" => staged.source = Some(value),
            "FILE" => staged.file = Some(value),
            _ => {}
        }
    }
    staged
}

/// Splits one log line into the date the script printed and what it said.
/// A line without the marker is not one of its lines and is skipped.
fn parse_promotion(line: &str) -> Option<Promotion> {
    let (timestamp, message) = line.split_once(PROMOTION_MARKER)?;
    let timestamp = timestamp.trim();
    let message = message.trim();

    (!timestamp.is_empty() && !message.is_empty()).then(|| Promotion {
        timestamp: timestamp.to_string(),
        message: message.to_string(),
    })
}

/// Reads one sysfs attribute as trimmed text. A missing file, an unreadable
/// one and an empty one are all `None`.
async fn read_attribute_string(dir: &Path, attribute: &str) -> Option<String> {
    let value = tokio::fs::read_to_string(dir.join(attribute)).await.ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

async fn read_attribute<T: std::str::FromStr>(dir: &Path, attribute: &str) -> Option<T> {
    read_attribute_string(dir, attribute).await?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// The rollback volume is never mounted, so its version can only come
    /// from what the gate wrote down when it promoted. A board that has never
    /// promoted under a stager that records it has no file, and must still
    /// render "not readable" rather than a guess.
    #[tokio::test]
    async fn the_rollback_version_is_read_or_honestly_absent() {
        let dir = TempDir::with_prefix("rollback").expect("tempdir");
        let path = dir.path().join("rollback-version");

        assert_eq!(read_rollback_version(&path).await, None, "no file");

        tokio::fs::write(&path, "v2.9.2\n").await.expect("write");
        assert_eq!(
            read_rollback_version(&path).await.as_deref(),
            Some("v2.9.2")
        );

        // A file the gate created but could not fill is not a version.
        tokio::fs::write(&path, "\n").await.expect("write");
        assert_eq!(read_rollback_version(&path).await, None, "empty");
    }

    /// The board's own log on 2026-09-09: fifteen boots ran the gate and one
    /// was refused. Worth pinning as a test, because the hand-counted number
    /// on the website said nineteen -- which is the whole reason this metric
    /// exists.
    #[tokio::test]
    async fn the_gates_history_is_counted_from_its_own_log() {
        let dir = TempDir::with_prefix("promotion").expect("tempdir");
        let log = dir.path().join("postupdate.log");

        let mut text = String::new();
        for _ in 0..14 {
            text.push_str("Tue Sep  8 22:00:00 UTC 2026 postupdate: tentative boot; checking this image before making it permanent\n");
            text.push_str("Tue Sep  8 22:00:03 UTC 2026 postupdate: bmcd answered after 3s\n");
            text.push_str(
                "Tue Sep  8 22:00:03 UTC 2026 postupdate: metrics answer, with bmcd_build_info\n",
            );
        }
        text.push_str("Tue Sep  8 23:29:54 UTC 2026 postupdate: tentative boot; checking this image before making it permanent\n");
        text.push_str("Tue Sep  8 23:29:57 UTC 2026 postupdate: FAILED: staged v0.0.1 but this image reports v2.8.1-rc1\n");
        text.push_str("Tue Sep  8 23:29:57 UTC 2026 postupdate: rolling back to the volume named rootfs by rebooting\n");
        tokio::fs::write(&log, text).await.expect("write");

        let history = read_promotion_history(&log).await.expect("read");
        assert_eq!(history.attempts, 15);
        assert_eq!(history.rolled_back, 1);
        assert_eq!(history.promoted, 14);
    }

    /// A board that has never taken an OTA update has no log, and that is not
    /// a failure -- it must not render as zero promotions, which would look
    /// like a board whose every update was refused.
    #[tokio::test]
    async fn no_log_is_no_history_rather_than_zero() {
        let dir = TempDir::with_prefix("promotion").expect("tempdir");
        assert!(read_promotion_history(&dir.path().join("absent.log"))
            .await
            .is_none());
    }

    /// The line the script writes on a normal boot that finds the notes of an
    /// update that never booted. It says "tentative boot" and is not an
    /// attempt: counting it made a board that lost power during a tentative
    /// boot look as if it had run the gate twice.
    #[tokio::test]
    async fn a_discarded_staging_is_not_an_attempt() {
        let dir = TempDir::with_prefix("promotion").expect("tempdir");
        let log = dir.path().join("postupdate.log");
        tokio::fs::write(
            &log,
            "x postupdate: tentative boot; checking this image before making it permanent\n\
             y postupdate: tentative boot did not complete; staged v2.57.0 discarded (nextboot is not armed)\n",
        )
        .await
        .expect("write");
        let history = read_promotion_history(&log).await.expect("read");
        assert_eq!(
            (history.attempts, history.rolled_back, history.promoted),
            (1, 0, 1)
        );
    }

    /// A gate cut off before it decided leaves an attempt with no verdict.
    /// It counts as promoted, which over-reports success by one -- the metric
    /// says so in its help text rather than pretending otherwise.
    #[tokio::test]
    async fn an_unfinished_attempt_counts_as_promoted_and_that_is_documented() {
        let dir = TempDir::with_prefix("promotion").expect("tempdir");
        let log = dir.path().join("postupdate.log");
        tokio::fs::write(
            &log,
            "x postupdate: tentative boot; checking this image before making it permanent\n",
        )
        .await
        .expect("write");
        let history = read_promotion_history(&log).await.expect("read");
        assert_eq!(
            (history.attempts, history.rolled_back, history.promoted),
            (1, 0, 1)
        );
    }

    /// More rollbacks than attempts cannot happen, but a truncated or
    /// hand-edited log could produce it, and a subtraction that wraps would
    /// render an absurd counter.
    #[tokio::test]
    async fn a_nonsensical_log_does_not_wrap_the_counter() {
        let dir = TempDir::with_prefix("promotion").expect("tempdir");
        let log = dir.path().join("postupdate.log");
        tokio::fs::write(
            &log,
            "x postupdate: rolling back to the volume named rootfs\n",
        )
        .await
        .expect("write");
        let history = read_promotion_history(&log).await.expect("read");
        assert_eq!(history.promoted, 0);
    }
    use std::fs;

    /// A `/sys/class/ubi` and a `/sys/class/block` built from what the board
    /// reads today: `rootfs` at volume 1 with a ubiblock device on it, and
    /// `rootfs_prev` at volume 3 without one.
    fn fake_ubi() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::TempDir::with_prefix("ubi").expect("tempdir");
        let ubi_class = dir.path().join("ubi");
        let block_class = dir.path().join("block");

        write_volume(&ubi_class, 0, "uboot", 1048576);
        write_volume(&ubi_class, 1, "rootfs", 37019648);
        write_volume(&ubi_class, 2, "overlay", 157286400);
        write_volume(&ubi_class, 3, "rootfs_prev", 37011456);
        attach(&block_class, "ubiblock0_1");

        (dir, ubi_class, block_class)
    }

    fn write_volume(ubi_class: &Path, id: u32, name: &str, data_bytes: u64) {
        let volume = ubi_class.join(UBI_DEVICE).join(format!("ubi0_{}", id));
        fs::create_dir_all(&volume).expect("create volume dir");
        fs::write(volume.join("name"), format!("{}\n", name)).expect("name");
        fs::write(volume.join("data_bytes"), format!("{}\n", data_bytes)).expect("data_bytes");
    }

    fn attach(block_class: &Path, name: &str) {
        fs::create_dir_all(block_class.join(name)).expect("create block dir");
    }

    async fn slots_of(ubi_class: &Path, block_class: &Path) -> (Option<Slot>, Option<Slot>) {
        let volumes = read_volumes(ubi_class, block_class, UBI_DEVICE, SLOT_PREFIX)
            .await
            .expect("ubi device");
        pick_slots(&volumes, Some("v2.2.0-unstable-hive.5".to_string()))
    }

    #[test]
    fn a_staged_note_is_read_key_by_key() {
        let staged = parse_staged(
            "VERSION=v2.4.0\nSHA256=00707f1f\nSTAGED_AT=2026-09-08T03:03:30Z\nSOURCE=tpi-selfupdate\n",
        );
        assert_eq!(staged.version.as_deref(), Some("v2.4.0"));
        assert_eq!(staged.sha256.as_deref(), Some("00707f1f"));
        assert_eq!(staged.staged_at.as_deref(), Some("2026-09-08T03:03:30Z"));
        assert_eq!(staged.source.as_deref(), Some("tpi-selfupdate"));
    }

    /// A future stager may record more than this daemon reads, and a shell
    /// script may quote what it writes. Neither is an error.
    #[test]
    fn unknown_keys_and_quotes_do_not_derail_the_parse() {
        let staged = parse_staged("VERSION=\"v2.4.0\"\nSIZE_BYTES=36974592\njunk\n\n");
        assert_eq!(staged.version.as_deref(), Some("v2.4.0"));
        assert_eq!(staged.sha256, None);
    }

    /// An empty or blank marker must not be reported as "something is staged
    /// but nothing is known about it" -- that is a different claim.
    #[test]
    fn an_empty_note_carries_nothing() {
        assert_eq!(parse_staged(""), StagedImage::default());
        assert_eq!(parse_staged("VERSION=\n"), StagedImage::default());
    }

    #[tokio::test]
    async fn only_the_rootfs_volumes_are_slots() {
        let (_guard, ubi_class, block_class) = fake_ubi();
        let volumes = read_volumes(&ubi_class, &block_class, UBI_DEVICE, SLOT_PREFIX)
            .await
            .expect("ubi device");

        assert_eq!(
            volumes
                .iter()
                .map(|volume| volume.name.as_str())
                .collect::<Vec<_>>(),
            vec!["rootfs", "rootfs_prev"],
            "uboot and overlay are not firmware slots"
        );
    }

    #[tokio::test]
    async fn the_attached_volume_is_the_running_slot() {
        let (_guard, ubi_class, block_class) = fake_ubi();
        let (running, rollback) = slots_of(&ubi_class, &block_class).await;

        let running = running.expect("a running slot");
        assert_eq!(running.volume, "rootfs");
        assert_eq!(running.volume_id, 1);
        assert_eq!(running.size_bytes, Some(37019648));
        assert_eq!(running.version.as_deref(), Some("v2.2.0-unstable-hive.5"));

        let rollback = rollback.expect("a rollback slot");
        assert_eq!(rollback.volume, "rootfs_prev");
        assert_eq!(rollback.volume_id, 3);
        assert_eq!(rollback.size_bytes, Some(37011456));
        assert_eq!(
            rollback.version, None,
            "the rollback volume is not mounted, so its version is not readable"
        );
    }

    /// The same board after an upgrade has been written but before it has
    /// been promoted: three rootfs volumes, and the new one is not where a
    /// rollback goes.
    #[tokio::test]
    async fn a_staged_volume_is_not_the_rollback_target() {
        let (_guard, ubi_class, block_class) = fake_ubi();
        write_volume(&ubi_class, 4, STAGING_VOLUME, 37020000);

        let (running, rollback) = slots_of(&ubi_class, &block_class).await;

        assert_eq!(running.expect("running").volume, "rootfs");
        assert_eq!(rollback.expect("rollback").volume, "rootfs_prev");
    }

    /// A board that has never been upgraded has one firmware and nowhere to
    /// roll back to. That is a fact about the board, not a missing reading.
    #[tokio::test]
    async fn a_board_with_one_slot_has_no_rollback() {
        let dir = tempfile::TempDir::with_prefix("ubi").expect("tempdir");
        let ubi_class = dir.path().join("ubi");
        let block_class = dir.path().join("block");
        write_volume(&ubi_class, 1, "rootfs", 37019648);
        attach(&block_class, "ubiblock0_1");

        let (running, rollback) = slots_of(&ubi_class, &block_class).await;

        assert_eq!(running.expect("running").volume, "rootfs");
        assert_eq!(rollback, None);
    }

    /// Two slots and no ubiblock device anywhere: the kernel cannot tell us
    /// which one it booted. `rootfs_prev` is still named by the promotion
    /// script, so it is still the rollback target, but nothing claims to know
    /// what is running.
    #[tokio::test]
    async fn without_a_ubiblock_device_nothing_is_called_running() {
        let (_guard, ubi_class, block_class) = fake_ubi();
        let nowhere = block_class.join("empty");
        let (running, rollback) = slots_of(&ubi_class, &nowhere).await;

        assert_eq!(running, None);
        assert_eq!(rollback.expect("rollback").volume, "rootfs_prev");
    }

    /// The older kernel naming, `ubiblock1` rather than `ubiblock0_1`.
    #[tokio::test]
    async fn the_short_ubiblock_name_is_accepted_too() {
        let dir = tempfile::TempDir::with_prefix("ubi").expect("tempdir");
        let ubi_class = dir.path().join("ubi");
        let block_class = dir.path().join("block");
        write_volume(&ubi_class, 1, "rootfs", 37019648);
        write_volume(&ubi_class, 3, "rootfs_prev", 37011456);
        attach(&block_class, "ubiblock1");

        let (running, _) = slots_of(&ubi_class, &block_class).await;
        assert_eq!(running.expect("running").volume, "rootfs");
    }

    /// No UBI at all. Not an error, and not an empty list of slots that could
    /// be read as "UBI is there and has nothing in it".
    #[tokio::test]
    async fn a_board_without_ubi_reads_as_absent() {
        let dir = tempfile::TempDir::with_prefix("ubi").expect("tempdir");
        let volumes = read_volumes(
            &dir.path().join("nothing"),
            &dir.path().join("block"),
            UBI_DEVICE,
            SLOT_PREFIX,
        )
        .await;

        assert_eq!(volumes, None);
    }

    /// A volume whose attributes the kernel will not answer for. The volume
    /// is skipped when it has no name -- there is nothing to call it -- but a
    /// missing size does not take the slot down with it.
    #[tokio::test]
    async fn a_volume_without_a_size_is_still_a_slot() {
        let dir = tempfile::TempDir::with_prefix("ubi").expect("tempdir");
        let ubi_class = dir.path().join("ubi");
        let volume = ubi_class.join(UBI_DEVICE).join("ubi0_1");
        fs::create_dir_all(&volume).expect("create volume dir");
        fs::write(volume.join("name"), "rootfs\n").expect("name");

        let volumes = read_volumes(
            &ubi_class,
            &dir.path().join("block"),
            UBI_DEVICE,
            SLOT_PREFIX,
        )
        .await
        .expect("ubi device");

        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].size_bytes, None);
    }

    /// The line the promotion script wrote on this board, verbatim.
    #[test]
    fn the_last_promotion_line_is_split_into_a_date_and_a_verdict() {
        let promotion = parse_promotion(
            "Mon Sep  7 19:30:22 UTC 2026 postupdate: switch ports present: node1 node2 node3 node4",
        )
        .expect("a promotion line");

        assert_eq!(promotion.timestamp, "Mon Sep  7 19:30:22 UTC 2026");
        assert_eq!(
            promotion.message, "switch ports present: node1 node2 node3 node4",
            "the colons inside the verdict are left alone"
        );
    }

    #[test]
    fn a_line_that_is_not_the_scripts_is_skipped() {
        assert_eq!(parse_promotion("some other daemon said something"), None);
        assert_eq!(parse_promotion("postupdate: no date"), None);
        assert_eq!(
            parse_promotion("Mon Sep  7 19:30:22 UTC 2026 postupdate:"),
            None
        );
    }

    #[tokio::test]
    async fn the_last_line_of_the_log_wins() {
        let dir = tempfile::TempDir::with_prefix("promotion").expect("tempdir");
        let log = dir.path().join("postupdate.log");
        fs::write(
            &log,
            concat!(
                "Sun Sep  6 10:00:00 UTC 2026 postupdate: rollback armed\n",
                "a line from something else\n",
                "Mon Sep  7 19:30:22 UTC 2026 postupdate: switch ports present: node1 node2 node3 node4\n",
            ),
        )
        .expect("write log");

        let promotion = read_promotion(&log).await.expect("a promotion");
        assert_eq!(promotion.timestamp, "Mon Sep  7 19:30:22 UTC 2026");
        assert_eq!(
            promotion.message,
            "switch ports present: node1 node2 node3 node4"
        );
    }

    /// A log longer than the tail we read. The last line still wins, and the
    /// half line the offset cuts through is not mistaken for one.
    #[tokio::test]
    async fn a_long_log_is_read_from_its_end() {
        let dir = tempfile::TempDir::with_prefix("promotion").expect("tempdir");
        let log = dir.path().join("postupdate.log");
        let mut content = "Sun Sep  6 10:00:00 UTC 2026 postupdate: an old one\n".repeat(1024);
        content.push_str("Mon Sep  7 19:30:22 UTC 2026 postupdate: the last one\n");
        fs::write(&log, &content).expect("write log");
        assert!(content.len() as u64 > PROMOTION_LOG_TAIL);

        let promotion = read_promotion(&log).await.expect("a promotion");
        assert_eq!(promotion.message, "the last one");
    }

    /// A board that has never been upgraded has no log.
    #[tokio::test]
    async fn no_log_is_no_promotion() {
        let dir = tempfile::TempDir::with_prefix("promotion").expect("tempdir");
        assert_eq!(read_promotion(&dir.path().join("absent.log")).await, None);
    }

    /// A U-Boot environment that is a directory of files, with the two tools
    /// as shell scripts. Both open the lock as libubootenv does, truncating
    /// it, and `fw_printenv` writes a line per run. They are read by `sh`, not
    /// exec'd: a freshly written executable can be refused with ETXTBSY.
    struct FakeEnv {
        dir: TempDir,
        reader: NextbootReader,
    }

    const FAKE_PRINTENV: &str = r#"
        exec 9>"$1/lock"; flock 9
        echo run >>"$1/runs"
        [ -e "$1/broken" ] && { echo "Cannot read environment" >&2; exit 1; }
        [ -s "$1/nextboot" ] || { echo '"nextboot" not defined' >&2; exit 1; }
        cat "$1/nextboot"
    "#;

    impl FakeEnv {
        fn new() -> Self {
            let dir = TempDir::with_prefix("uboot-env").expect("tempdir");
            let command = [
                "sh".into(),
                "-c".into(),
                FAKE_PRINTENV.into(),
                "fw_printenv".into(),
                dir.path().as_os_str().to_owned(),
            ];
            let reader = NextbootReader::new(command.to_vec(), dir.path().join("lock"));
            Self { dir, reader }
        }

        /// `fw_setenv nextboot VALUE` by something that is not this daemon.
        fn setenv_outside(&self, value: &str) {
            // A kernel without fine-grained file times moves them once a tick.
            std::thread::sleep(Duration::from_millis(20));
            let status = Command::new("sh")
                .args([
                    "-c",
                    r#"exec 9>"$1/lock"; flock 9; printf %s "$2" >"$1/nextboot""#,
                ])
                .args(["fw_setenv".as_ref(), self.dir.path().as_os_str()])
                .arg(value)
                .status()
                .expect("sh");
            assert!(status.success());
        }

        fn runs(&self) -> usize {
            fs::read_to_string(self.dir.path().join("runs"))
                .map(|text| text.lines().count())
                .unwrap_or(0)
        }

        async fn scrape(&self) -> Nextboot {
            self.reader.get(Freshness::MayBeKept).await
        }
    }

    const STAGED: &str = "run bootcmd_staged";

    fn staged() -> Nextboot {
        (Some(true), Some(STAGED.to_string()))
    }

    const NOTHING_STAGED: Nextboot = (Some(false), None);

    /// The environment is on the NAND and has no page cache, so every run is a
    /// flash read (BMC-Firmware#244).
    #[tokio::test]
    async fn two_scrapes_read_the_environment_once() {
        let env = FakeEnv::new();
        assert_eq!(env.scrape().await, NOTHING_STAGED);
        assert_eq!(env.scrape().await, NOTHING_STAGED);
        assert_eq!(env.runs(), 1);

        // Together as well as one after the other.
        let env = FakeEnv::new();
        env.setenv_outside(STAGED);
        let (one, two) = tokio::join!(env.scrape(), env.scrape());
        assert_eq!((one, two), (staged(), staged()));
        assert_eq!(env.runs(), 1);
    }

    /// `osupdate` and `osunstage` run by hand change the variable without this
    /// daemon knowing. The next scrape has to say so.
    #[tokio::test]
    async fn an_update_staged_or_cancelled_outside_the_daemon_is_seen() {
        let env = FakeEnv::new();
        assert_eq!(env.scrape().await, NOTHING_STAGED);

        env.setenv_outside(STAGED);
        assert_eq!(env.scrape().await, staged());
        assert_eq!(env.scrape().await, staged());

        env.setenv_outside("");
        assert_eq!(env.scrape().await, NOTHING_STAGED);
        assert_eq!(env.runs(), 3);
    }

    /// The page and an install read the flash, even where the lock file says
    /// nothing changed.
    #[tokio::test]
    async fn a_caller_that_needs_it_now_always_reads() {
        let env = FakeEnv::new();
        assert_eq!(env.scrape().await, NOTHING_STAGED);
        // Behind the lock's back, which is what a kept answer cannot see.
        fs::write(env.dir.path().join("nextboot"), STAGED).unwrap();
        assert_eq!(env.scrape().await, NOTHING_STAGED);

        assert_eq!(env.reader.get(Freshness::Now).await, staged());
        assert_eq!(env.runs(), 2);
        // And what it read is what the next scrape reports, without a read.
        assert_eq!(env.scrape().await, staged());
        assert_eq!(env.runs(), 2);
    }

    /// "Could not be read" is asked again, and does not leave the answer from
    /// before the failure behind.
    #[tokio::test]
    async fn an_unreadable_environment_is_not_kept() {
        let env = FakeEnv::new();
        env.setenv_outside(STAGED);
        assert_eq!(env.scrape().await, staged());

        fs::write(env.dir.path().join("broken"), "").unwrap();
        env.setenv_outside(STAGED);
        assert_eq!(env.scrape().await, (None, None));
        assert_eq!(env.scrape().await, (None, None));
        assert_eq!(env.runs(), 3);

        fs::remove_file(env.dir.path().join("broken")).unwrap();
        assert_eq!(env.scrape().await, staged());
    }

    /// Somebody holds the lock when our read is done: a `fw_setenv` that
    /// opened it during the read, whose mtime we would take for our own.
    #[tokio::test]
    async fn an_answer_obtained_while_the_lock_is_held_is_not_kept() {
        let env = FakeEnv::new();
        // Without the flock of the real tool, so that the test can hold it.
        let mut command = env.reader.command.clone();
        command[2] = FAKE_PRINTENV.replace("flock 9", ":").into();
        let reader = NextbootReader::new(command, env.reader.lock.clone());

        let file = fs::File::create(&reader.lock).unwrap();
        let held = Flock::lock(file, FlockArg::LockExclusiveNonblock).expect("lock");
        reader.get(Freshness::MayBeKept).await;
        reader.get(Freshness::MayBeKept).await;
        assert_eq!(env.runs(), 2);

        drop(held);
        reader.get(Freshness::MayBeKept).await;
        reader.get(Freshness::MayBeKept).await;
        assert_eq!(env.runs(), 3);
    }

    /// An answer is read again when it is old, sooner where there is no lock
    /// file to tell of a change.
    #[tokio::test]
    async fn a_kept_answer_has_a_maximum_age() {
        let env = FakeEnv::new();
        let age = |by: Duration| {
            let reader = &env.reader;
            async move {
                let mut kept = reader.kept.lock().await;
                let kept = kept.as_mut().expect("kept");
                kept.read_at = kept.read_at.checked_sub(by).expect("uptime");
            }
        };

        env.scrape().await;
        age(NEXTBOOT_MAX_AGE_UNSIGNALLED).await;
        env.scrape().await;
        assert_eq!(env.runs(), 1);
        age(NEXTBOOT_MAX_AGE).await;
        env.scrape().await;
        assert_eq!(env.runs(), 2);

        // A tool that keeps no lock file.
        let mut command = env.reader.command.clone();
        command[2] = FAKE_PRINTENV.replace("/lock", "/other").into();
        let mut env = FakeEnv {
            reader: NextbootReader::new(command, env.dir.path().join("none")),
            dir: env.dir,
        };
        env.scrape().await;
        env.scrape().await;
        assert_eq!(env.runs(), 3);
        let kept = env.reader.kept.get_mut().as_mut().expect("kept");
        kept.read_at = kept
            .read_at
            .checked_sub(NEXTBOOT_MAX_AGE_UNSIGNALLED)
            .expect("uptime");
        env.scrape().await;
        assert_eq!(env.runs(), 4);
    }
}
