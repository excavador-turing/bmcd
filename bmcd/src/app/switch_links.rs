// SPDX-License-Identifier: Apache-2.0
//! Configure the six copper PHYs via Linux ethtool, also on images without its CLI.
use anyhow::{bail, ensure, Context, Result};
use nix::libc;
use std::{io, net::UdpSocket, os::fd::AsRawFd};

// linux/ethtool.h: struct ethtool_link_settings followed by the supported,
// advertising and link-partner bitmaps. Each length is a positive signed byte.
#[repr(C)]
struct Settings {
    cmd: u32,
    speed: u32,
    duplex: u8,
    port: u8,
    phy_address: u8,
    autoneg: u8,
    mdio_support: u8,
    mdix: u8,
    mdix_ctrl: u8,
    words: i8,
    transceiver: u8,
    master_slave_cfg: u8,
    master_slave_state: u8,
    rate_matching: u8,
    reserved: [u32; 7],
    masks: [u32; 3 * i8::MAX as usize],
}

impl Settings {
    fn request(&mut self, socket: &UdpSocket, name: &str, write: bool) -> io::Result<()> {
        self.cmd = if write { 0x4d } else { 0x4c }; // ETHTOOL_{S,G}LINKSETTINGS
        let mut req = libc::ifreq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_ifru: libc::__c_anonymous_ifr_ifru {
                ifru_data: std::ptr::from_mut(self).cast(),
            },
        };
        for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
            *dst = src as libc::c_char;
        }
        // SAFETY: ifreq points to the live, writable repr(C) buffer above. Both
        // commands fit even the maximum three bitmaps and retain no pointers.
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCETHTOOL as _, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read(socket: &UdpSocket, name: &str) -> Result<Self> {
        // SAFETY: Settings contains only integers. Zero words requests the ABI size.
        let mut settings: Self = unsafe { std::mem::zeroed() };
        settings.request(socket, name, false)?;
        let words = settings
            .words
            .checked_neg()
            .filter(|n| *n > 0)
            .context("invalid ethtool bitmap size")?;
        settings.words = words;
        settings.request(socket, name, false)?;
        ensure!(settings.words == words, "ethtool bitmap size changed");
        Ok(settings)
    }
}

// ETHTOOL_LINK_MODE_*baseT_{Half,Full}_BIT occupy bits 0..5. Keep autoneg
// (required for 1000BASE-T) and unrelated settings such as pause advertising.
const BASE_T: u32 = 0x3f;
const AUTONEG: u32 = 1 << 6;

fn advertisement(supported: u32, current: u32, speed: Option<u16>) -> Result<u32> {
    let allowed = match speed {
        None => BASE_T,
        Some(10) => 0b000011,
        Some(100) => 0b001100,
        Some(1000) => 0b100000,
        _ => bail!("invalid link speed"),
    };
    let modes = supported & allowed;
    ensure!(
        supported & AUTONEG != 0 && modes != 0,
        "unsupported link speed"
    );
    Ok((current & !BASE_T) | modes | AUTONEG)
}

pub(super) fn set_speed(name: &str, speed: Option<u16>) -> Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    let mut settings = Settings::read(&socket, name)?;
    let index = settings.words as usize;
    let current = settings.masks[index];
    let desired = advertisement(settings.masks[0], current, speed)?;
    if settings.autoneg == 1 && current == desired {
        return Ok(());
    }
    settings.autoneg = 1;
    settings.masks[index] = desired;
    // The ioctl rejects nonzero master/slave fields returned by GET.
    settings.master_slave_cfg = 0;
    settings.master_slave_state = 0;
    settings.request(&socket, name, true)?;
    let actual = Settings::read(&socket, name)?;
    ensure!(
        actual.autoneg == 1 && actual.masks[actual.words as usize] & BASE_T == desired & BASE_T,
        "driver did not apply link speed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertise_only_supported_modes_and_preserve_pause() {
        assert_eq!(std::mem::offset_of!(Settings, masks), 48);
        let pause = 1 << 13;
        let supported = AUTONEG | 0x2f | pause;
        for (speed, modes) in [
            (None, 0x2f),
            (Some(10), 3),
            (Some(100), 12),
            (Some(1000), 32),
        ] {
            assert_eq!(
                advertisement(supported, pause | 3, speed).unwrap(),
                pause | AUTONEG | modes
            );
        }
        assert!(advertisement(AUTONEG | 3, 3, Some(100)).is_err());
        assert!(advertisement(0x2f, 3, None).is_err());
    }
}
