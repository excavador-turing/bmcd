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
use crate::hal::helpers::bit_iterator;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;
use tracing::debug;

/// What the rails are is a fact of the board, not of this process: the nodes
/// stay on while the daemon restarts. Only the running board has the file. A
/// controller in a unit test without one is a board of its own.
pub(super) fn rails_file() -> PathBuf {
    super::sim_root().join("power")
}

/// One change of the rails at a time.
static RAILS: Mutex<()> = Mutex::new(());

/// The rails of the simulated board: bit(n) is node n+1.
pub(super) fn rails() -> u8 {
    read_rails(&rails_file())
}

pub(super) fn read_rails(file: &Path) -> u8 {
    fs::read_to_string(file)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

pub(super) fn set_rails(rails: u8) -> std::io::Result<()> {
    fs::write(rails_file(), format!("{rails}\n"))
}

/// Simulated counterpart of [`crate::hal::PowerController`].
///
/// What is simulated, and how faithfully:
///
/// * The four node enable lines are a single `AtomicU8`. `set_power_node()`
///   writes into it and `get_power_node()` reads it back, so the daemon sees
///   exactly what it asked for and nothing more. They are kept in a file, so
///   they survive a restart of the daemon, and a reboot of the BMC on a board
///   with latches (v2.5 and later). `lay_out` decides that at start.
/// * `power_led()` and `status_led()` record the requested state and are
///   readable back through [`PowerController::simulated_leds`]. Nothing is
///   written to `/sys/class/leds`.
///
/// There is no fabricated telemetry anywhere in this file: every value a
/// caller can read back is one this process was told to set.
pub struct PowerController {
    /// Simulated node enable lines: bit(n) is node n+1.
    enable: AtomicU8,
    power_led: AtomicBool,
    status_led: AtomicBool,
}

impl PowerController {
    pub fn new(is_legacy_dts: bool) -> anyhow::Result<Self> {
        debug!(
            "stub: power controller, v2.4 board: {is_legacy_dts}, rails={:#06b}",
            rails()
        );
        Ok(PowerController {
            enable: AtomicU8::new(rails()),
            power_led: AtomicBool::new(false),
            status_led: AtomicBool::new(false),
        })
    }

    /// See [`crate::hal::PowerController::set_power_node`]. Here it only
    /// updates the simulated enable lines.
    pub async fn set_power_node(&self, node_states: u8, node_mask: u8) -> anyhow::Result<()> {
        let updates = bit_iterator(node_states, node_mask);

        for (idx, state) in updates {
            debug!("stub: setting power of node {}. state:{}", idx + 1, state);
            let mask = 1 << idx;
            let value = state << idx;
            self.enable
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                    Some((current & !mask) | value)
                })
                .expect("closure never returns None");
        }

        self.switch_the_board()
    }

    /// The rest of the board sees the change: the links, and the consoles.
    fn switch_the_board(&self) -> anyhow::Result<()> {
        if !rails_file().exists() {
            return Ok(());
        }
        let _guard = RAILS.lock().unwrap_or_else(|e| e.into_inner());
        let (was, now) = (rails(), self.enable.load(Ordering::SeqCst));
        if was != now {
            set_rails(now)?;
            super::net::nodes_changed();
            super::serial::powered(now & !was);
        }
        Ok(())
    }

    /// Read back the simulated enable lines. The real implementation reads the
    /// GPIO lines; this one can only report what the daemon has set.
    pub fn get_power_node(&self) -> anyhow::Result<u8> {
        Ok(self.enable.load(Ordering::SeqCst))
    }

    pub async fn power_led(&self, on: bool) -> anyhow::Result<()> {
        debug!("stub: power led {}", if on { "on" } else { "off" });
        self.power_led.store(on, Ordering::SeqCst);
        Ok(())
    }

    pub async fn status_led(&self, on: bool) -> anyhow::Result<()> {
        debug!("stub: status led {}", if on { "on" } else { "off" });
        self.status_led.store(on, Ordering::SeqCst);
        Ok(())
    }

    /// `(power, status)` as last requested. Has no counterpart on the real
    /// controller, which cannot read the LEDs back either. Test-only, for the
    /// same reason as `PinController::simulated_usb_boot`.
    #[cfg(test)]
    pub fn simulated_leds(&self) -> (bool, bool) {
        (
            self.power_led.load(Ordering::SeqCst),
            self.status_led.load(Ordering::SeqCst),
        )
    }
}

impl std::fmt::Debug for PowerController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PowerController(stub, enable={:#06b})",
            self.enable.load(Ordering::SeqCst)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enable_lines_read_back_what_was_written() {
        let power = PowerController::new(true).unwrap();
        assert_eq!(power.get_power_node().unwrap(), 0);

        power.set_power_node(0b1111, 0b1111).await.unwrap();
        assert_eq!(power.get_power_node().unwrap(), 0b1111);

        // A masked write must leave the nodes outside the mask alone.
        power.set_power_node(0b0000, 0b0010).await.unwrap();
        assert_eq!(power.get_power_node().unwrap(), 0b1101);
    }

    #[tokio::test]
    async fn leds_record_the_last_request() {
        let power = PowerController::new(false).unwrap();
        assert_eq!(power.simulated_leds(), (false, false));

        power.power_led(true).await.unwrap();
        power.status_led(true).await.unwrap();
        assert_eq!(power.simulated_leds(), (true, true));

        power.power_led(false).await.unwrap();
        assert_eq!(power.simulated_leds(), (false, true));
    }
}
