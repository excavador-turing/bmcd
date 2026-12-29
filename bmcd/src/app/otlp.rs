// Copyright 2026 Oleg Tsarev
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

//! Export of log records over OTLP/HTTP, to an OpenTelemetry collector or
//! anything else that takes it (VictoriaLogs does). Off until it is set up.
//!
//! Two sources: this daemon's own `tracing` events (`layer`) and the kernel's
//! messages (`kmsg`). Both put records into one bounded `queue`; `exporter`
//! sends them in batches, encoded by `encode`. `settings` is what is stored,
//! `service` starts and stops it all.
//!
//! Logging must never wait for the network and never grow without bound, so
//! the queue drops its oldest record when it is full and counts it.
//!
//! Kernel messages arrive at least once: those in a request that is still
//! unanswered when the daemon has to be gone are sent again by the next start.

pub mod encode;
pub mod exporter;
pub mod kmsg;
pub mod layer;
pub mod queue;
pub mod service;
pub mod settings;
#[cfg(test)]
pub mod tests;

pub use layer::layer;
