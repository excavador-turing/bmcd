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
//! A hardware-free HAL, selected by the `stubbed` feature.
//!
//! Everything under here simulates the board, in memory and in files under the
//! simulation root. Nothing touches `/dev/gpiochip*`, `/sys` or the device
//! tree, so a `stubbed` build runs on a developer's laptop and in CI. What is
//! public here has the signature of its real counterpart; when it changes on
//! one side it has to change on the other, and the compiler says so.
//!
//! `mod serial` and `pub mod usbboot` used to be declared here. Both files
//! were lost long before this fork, and nothing referenced what they exported.
//! The `serial` here is not that one: it only supplies the ports that
//! `crate::serial_service` opens.
mod board;
mod net;
mod pin_controller;
mod power_controller;
mod qos;
mod serial;
mod storage;

pub use board::*;
pub use net::*;
pub use pin_controller::*;
pub use power_controller::*;
pub use qos::*;
pub use serial::*;
pub use storage::*;
