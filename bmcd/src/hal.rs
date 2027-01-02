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
pub mod helpers;
use std::fmt::Display;
use thiserror::Error;

macro_rules! conditional_import {
    ($attribute_condition:meta, $($statement:item)+) => {
        $(
            #[$attribute_condition]
            $statement
        )*
    };
}

conditional_import! {
    cfg(not(feature = "stubbed")),
    mod board;
    mod gpio_definitions;
    mod pin_controller;
    mod power_controller;
    pub use board::*;
    pub use pin_controller::*;
    pub use power_controller::*;
}

conditional_import! {
    cfg(feature = "stubbed"),
    mod stub;
    pub use stub::*;
}

#[repr(C)]
#[derive(Debug, Eq, Hash, PartialEq, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum NodeId {
    Node1,
    Node2,
    Node3,
    Node4,
}

impl TryFrom<u8> for NodeId {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(NodeId::Node1),
            1 => Ok(NodeId::Node2),
            2 => Ok(NodeId::Node3),
            3 => Ok(NodeId::Node4),
            x => Err(format!("node id {} does not exist", x)),
        }
    }
}

impl TryFrom<i32> for NodeId {
    type Error = String;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        // Truncating to u8 first would accept 256 as node 1 and -256 as
        // node 1. The API's range is 0..3; anything else is a refusal.
        u8::try_from(value)
            .map_err(|_| format!("node id {value} does not exist"))?
            .try_into()
    }
}

impl NodeId {
    /// The node's number as a person says it: 1 through 4.
    ///
    /// The enum is zero-based because it indexes bitfields; every message and
    /// every device-tree lookup counts from one, and converting at each site
    /// is how an off-by-one gets in.
    pub fn number(self) -> u8 {
        self as u8 + 1
    }

    pub fn to_bitfield(self) -> u8 {
        1 << self as u8
    }

    /// Every node but this one. The real pin controller uses it; the
    /// simulated one has no USB multiplexer to select, so a `stubbed` build
    /// never calls it.
    #[cfg_attr(feature = "stubbed", allow(dead_code))]
    pub fn to_inverse_bitfield(self) -> u8 {
        0b1111 & !(1 << self as u8)
    }
}

impl Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Node {:?}", (*self as u8) + 1)
    }
}

#[derive(
    Debug, Eq, PartialEq, Clone, Copy, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub enum UsbRoute {
    Bmc,
    AlternativePort,
}

#[derive(
    Debug, Eq, PartialEq, Clone, Copy, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub enum UsbMode {
    Host,
    Device,
    Flash,
}

impl UsbMode {
    /// The mode bits of `POST /usb`'s `mode` parameter: 0 host, 1 device,
    /// 2 flash. Bit 2 (values 4, 5, 6) is the route, read beside this.
    /// 3 and 7 were listed as "flash device" in a comment and hit
    /// `unreachable!()`; they are refused, as is any other leftover.
    pub fn from_api_mode(value: i32) -> Result<Self, String> {
        match value {
            0 | 4 => Ok(UsbMode::Host),
            1 | 5 => Ok(UsbMode::Device),
            2 | 6 => Ok(UsbMode::Flash),
            _ => Err(
                "Parameter `mode` must be 0, 1 or 2 (USB-A) or 4, 5 or 6 (BMC); \
                 0 host, 1 device, 2 flash"
                    .to_string(),
            ),
        }
    }
}

/// How long a node stays unpowered when it is switched off and on again. A CM5
/// that was running holds up on its own supply through a short cut and then
/// does not cold-boot, and only a cold boot reads the USB boot pin: cut for
/// about a tenth of a second it stayed dark or never answered in its ROM; off
/// for five seconds it booted every time. A CM4 does not mind the wait.
/// `BmcApplication` waits this long in a reset, before a flash and after one,
/// without holding the power lock; the `PowerController` enforces the same
/// minimum for any other switch-on that follows a switch-off too closely.
pub const POWER_OFF_SETTLE: std::time::Duration = std::time::Duration::from_secs(5);

/// Which USB topology the board carries. `UsbMux` is the v2.4 multiplexer,
/// `UsbHub` the v2.5+ hub. This lives here, next to `NodeId` and `UsbMode`,
/// rather than in `pin_controller`, because both the real HAL and the stubbed
/// one have to name it and there must not be two of it: the stubbed build was
/// broken for months precisely because its copy of the pin controller drifted
/// away from the real one.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UsbArchitecture {
    UsbHub,
    UsbMux,
}

impl Display for UsbArchitecture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UsbArchitecture::UsbHub => f.write_str("Usb hub"),
            UsbArchitecture::UsbMux => f.write_str("Single bus"),
        }
    }
}

/// Errors raised by the pin and power controllers. Shared with the stubbed
/// HAL for the same reason as [`UsbArchitecture`].
#[derive(Debug, Error)]
pub enum PowerControllerError {
    #[error("This command is only available on v2.5+ boards")]
    Node1UsbNotApplicable,
    #[error(
        "Selecting one of the nodes as USB Host role \
        is not supported by the current hardware"
    )]
    HostModeNotSupported,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
}

#[cfg(test)]
mod tests {
    use super::{NodeId, UsbMode};

    #[test]
    fn node_id_from_i32_does_not_wrap() {
        assert_eq!(NodeId::try_from(0).unwrap(), NodeId::Node1);
        assert_eq!(NodeId::try_from(3).unwrap(), NodeId::Node4);
        assert!(NodeId::try_from(4).is_err());
        assert!(NodeId::try_from(256).is_err());
        assert!(NodeId::try_from(257).is_err());
        assert!(NodeId::try_from(-256).is_err());
        assert!(NodeId::try_from(-1).is_err());
    }

    #[test]
    fn usb_mode_from_api_refuses_three_and_leftovers() {
        assert_eq!(UsbMode::from_api_mode(0).unwrap(), UsbMode::Host);
        assert_eq!(UsbMode::from_api_mode(1).unwrap(), UsbMode::Device);
        assert_eq!(UsbMode::from_api_mode(2).unwrap(), UsbMode::Flash);
        assert_eq!(UsbMode::from_api_mode(4).unwrap(), UsbMode::Host);
        assert_eq!(UsbMode::from_api_mode(5).unwrap(), UsbMode::Device);
        assert_eq!(UsbMode::from_api_mode(6).unwrap(), UsbMode::Flash);
        for bad in [3, 7, 8, -1, 256] {
            assert!(
                UsbMode::from_api_mode(bad).is_err(),
                "mode {bad} must be refused"
            );
        }
    }
}
