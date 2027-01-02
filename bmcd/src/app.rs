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
pub mod acme;
pub mod address_applier;
pub mod address_change;
pub mod address_document;
pub mod address_service;
pub mod bmc_application;
pub mod bmc_info;
pub mod change_window;
pub mod config_export;
pub mod cooling_device;
pub mod event_application;
mod fel;
pub mod firmware_catalog;
pub mod firmware_info;
pub mod firmware_sources;
pub mod firmware_unstage;
pub mod health_info;
pub mod hostname;
pub mod network_interfaces;
pub mod ntp;
pub mod otlp;
pub mod refusal;
pub mod sdcard_files;
pub mod selfupdate;
pub mod ssh_keys;
pub mod staging_lock;
pub mod storage_status;
pub mod switch_applier;
pub mod switch_change;
pub mod switch_document;
pub mod switch_info;
pub mod switch_interfaces;
mod switch_links;
pub(crate) mod switch_qos;
pub mod switch_service;
pub mod sysfs;
pub mod syslog;
pub mod thermal_info;
pub mod transfer_action;
pub mod update_check;
pub mod upgrade_worker;
pub mod usb_gadget;
pub mod version;
