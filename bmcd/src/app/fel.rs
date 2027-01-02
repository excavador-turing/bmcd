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
//! Asks the board to start in FEL, the USB recovery mode of the SoC, at the
//! next reset.
//!
//! The request is one word in the RTC block, which survives a reset.
//! Only the boot loader reads it, so the reboot has to be a real reset.

use anyhow::Context;
use std::os::fd::AsRawFd;
use std::path::Path;

const DEV_MEM: &str = "/dev/mem";
/// `kexec-reboot` of the firmware does a real reset when this file exists.
/// Otherwise it starts the kernel again without the boot loader.
const NOKEXEC: &str = "/run/nokexec";
const FEL_ADDR: usize = 0x0709_0108;
const FEL_WORD: u32 = 0x5AA5_A55A;

pub fn request_fel() -> anyhow::Result<()> {
    request_fel_with(Path::new(NOKEXEC), || {
        write_word(Path::new(DEV_MEM), FEL_ADDR, FEL_WORD)
    })
}

/// The file comes first. A word that is left behind by a reboot without a
/// reset sends the board into FEL at some later reset, when nobody expects it.
fn request_fel_with(
    nokexec: &Path,
    write_word: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    std::fs::write(nokexec, "").with_context(|| nokexec.display().to_string())?;
    write_word().inspect_err(|_| {
        // No FEL, so the next reboot is an ordinary one again.
        let _ = std::fs::remove_file(nokexec);
    })
}

/// Writes one word through a mapping of `/dev/mem`.
///
/// Not with `write`: on 32-bit ARM the kernel refuses that with `EFAULT` for
/// every address below the RAM, and the RTC block is below it.
fn write_word(mem: &Path, addr: usize, word: u32) -> anyhow::Result<()> {
    const PAGE: usize = 4096;
    let base = addr & !(PAGE - 1);

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(mem)
        .with_context(|| mem.display().to_string())?;
    // SAFETY: a shared mapping of one page at a page aligned offset, checked
    // for failure, written with one volatile store inside the page at an
    // aligned offset, and unmapped before returning.
    unsafe {
        let map = nix::libc::mmap(
            std::ptr::null_mut(),
            PAGE,
            nix::libc::PROT_READ | nix::libc::PROT_WRITE,
            nix::libc::MAP_SHARED,
            file.as_raw_fd(),
            base as nix::libc::off_t,
        );
        if map == nix::libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap {}", mem.display()));
        }
        map.cast::<u8>()
            .add(addr - base)
            .cast::<u32>()
            .write_volatile(word);
        nix::libc::munmap(map, PAGE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reset_is_forced_before_the_word_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let nokexec = dir.path().join("nokexec");

        let mut forced = false;
        request_fel_with(&nokexec, || {
            forced = nokexec.exists();
            Ok(())
        })
        .unwrap();

        assert!(forced);
        assert!(nokexec.exists());
    }

    #[test]
    fn no_word_is_written_when_the_reset_cannot_be_forced() {
        let dir = tempfile::tempdir().unwrap();

        let result = request_fel_with(&dir.path().join("missing/nokexec"), || {
            panic!("the word was written")
        });

        assert!(result.is_err());
    }

    #[test]
    fn a_failed_write_is_reported_and_forces_no_reset() {
        let dir = tempfile::tempdir().unwrap();
        let nokexec = dir.path().join("nokexec");

        assert!(request_fel_with(&nokexec, || anyhow::bail!("no /dev/mem")).is_err());
        assert!(!nokexec.exists());
    }

    #[test]
    fn only_the_word_at_the_address_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mem = dir.path().join("mem");
        std::fs::write(&mem, [0xff; 4096]).unwrap();

        write_word(&mem, FEL_ADDR & 0xfff, FEL_WORD).unwrap();

        let mut expected = vec![0xff; 4096];
        expected[0x108..0x10c].copy_from_slice(&FEL_WORD.to_ne_bytes());
        assert_eq!(std::fs::read(&mem).unwrap(), expected);
    }
}
