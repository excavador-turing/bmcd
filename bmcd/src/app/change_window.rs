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
//! The confirm window, once, for the switch and for the address.
//!
//! Apply, then prove it with a request that had to cross the network, or the
//! board puts the previous document back. The two callers differ in when the
//! window starts. The address counts from the apply. The switch counts from
//! the moment its uplink forwards, and a change whose uplink never forwards
//! is put back at `applied_at + window + ceiling`.
//!
//! The sentences a caller shows, and the record it keeps of a revert, stay
//! with that caller. This module decides the transition.

use std::time::{Duration, SystemTime};

/// The default confirm window, and the range an operator may choose from.
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(30);
pub const MIN_WINDOW: Duration = Duration::from_secs(10);
pub const MAX_WINDOW: Duration = Duration::from_secs(300);

/// One change that has been applied and is waiting to be proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot<D> {
    pub token: String,
    pub document: D,
    pub snapshot: D,
    pub applied_at: SystemTime,
    pub window_s: u64,
    /// `None` until the window should run. The address sets this at apply.
    /// The switch sets it when the uplink forwards.
    pub counting_from: Option<SystemTime>,
}

/// Why a transition was refused. The caller turns this into its own sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineError {
    WindowOutOfRange,
    AlreadyPending,
    NothingPending,
    WrongToken,
}

/// Why a pending change went back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevertKind {
    NotConfirmed,
    Requested,
    ApplyFailed,
}

/// What the caller should do. A revert names both the snapshot to put back
/// and the document that did not stick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition<D> {
    Apply(D),
    Persist(D),
    Revert {
        snapshot: D,
        attempted: D,
        kind: RevertKind,
    },
    None,
}

#[derive(Debug, Clone)]
pub struct ChangeState<D> {
    confirmed: Option<D>,
    pending: Option<Slot<D>>,
    /// Used only while `counting_from` is still `None`. The address passes
    /// `None` here and always starts the window at apply.
    ceiling: Option<Duration>,
}

impl<D> Default for ChangeState<D> {
    fn default() -> Self {
        Self {
            confirmed: None,
            pending: None,
            ceiling: None,
        }
    }
}

impl<D: Clone> ChangeState<D> {
    pub fn with_ceiling(ceiling: Duration) -> Self {
        Self {
            ceiling: Some(ceiling),
            ..Self::default()
        }
    }

    pub fn confirmed(&self) -> Option<&D> {
        self.confirmed.as_ref()
    }

    pub fn pending(&self) -> Option<&Slot<D>> {
        self.pending.as_ref()
    }

    pub fn set_confirmed(&mut self, document: Option<D>) {
        self.confirmed = document;
    }

    pub fn apply(
        &mut self,
        document: D,
        running: D,
        window: Duration,
        now: SystemTime,
        token: String,
        start_now: bool,
    ) -> Result<(Slot<D>, Transition<D>), MachineError> {
        if !(MIN_WINDOW..=MAX_WINDOW).contains(&window) {
            return Err(MachineError::WindowOutOfRange);
        }
        if self.pending.is_some() {
            return Err(MachineError::AlreadyPending);
        }
        let slot = Slot {
            token,
            document: document.clone(),
            snapshot: running,
            applied_at: now,
            window_s: window.as_secs(),
            counting_from: start_now.then_some(now),
        };
        self.pending = Some(slot.clone());
        Ok((slot, Transition::Apply(document)))
    }

    /// Start the window the first time the uplink forwards. A later flap
    /// does not restart it.
    pub fn note_forwarding(&mut self, now: SystemTime) {
        if let Some(pending) = self.pending.as_mut() {
            if pending.counting_from.is_none() {
                pending.counting_from = Some(now);
            }
        }
    }

    pub fn check_confirm(&self, token: &str, now: SystemTime) -> Result<D, MachineError> {
        let Some(pending) = self.pending.as_ref() else {
            return Err(MachineError::NothingPending);
        };
        if pending.token != token {
            return Err(MachineError::WrongToken);
        }
        if self.expired(pending, now) {
            return Err(MachineError::NothingPending);
        }
        Ok(pending.document.clone())
    }

    pub fn confirm(&mut self, token: &str, now: SystemTime) -> Result<Transition<D>, MachineError> {
        let document = self.check_confirm(token, now)?;
        self.confirmed = Some(document.clone());
        self.pending = None;
        Ok(Transition::Persist(document))
    }

    pub fn revert(&mut self, _now: SystemTime) -> Result<Transition<D>, MachineError> {
        let Some(pending) = self.pending.take() else {
            return Err(MachineError::NothingPending);
        };
        Ok(Transition::Revert {
            snapshot: pending.snapshot,
            attempted: pending.document,
            kind: RevertKind::Requested,
        })
    }

    pub fn apply_failed(&mut self) -> Transition<D> {
        let Some(pending) = self.pending.take() else {
            return Transition::None;
        };
        Transition::Revert {
            snapshot: pending.snapshot,
            attempted: pending.document,
            kind: RevertKind::ApplyFailed,
        }
    }

    pub fn tick(&mut self, now: SystemTime) -> Transition<D> {
        let Some(pending) = self.pending.as_ref() else {
            return Transition::None;
        };
        if !self.expired(pending, now) {
            return Transition::None;
        }
        let pending = self.pending.take().expect("checked just above");
        Transition::Revert {
            snapshot: pending.snapshot,
            attempted: pending.document,
            kind: RevertKind::NotConfirmed,
        }
    }

    fn expired(&self, slot: &Slot<D>, now: SystemTime) -> bool {
        match slot.counting_from {
            Some(from) => now >= from + Duration::from_secs(slot.window_s),
            None => match self.ceiling {
                Some(ceiling) => {
                    now >= slot.applied_at + Duration::from_secs(slot.window_s) + ceiling
                }
                None => false,
            },
        }
    }
}

/// A token that names one change. Not a credential: the request carrying it
/// is authenticated anyway.
pub fn new_token() -> String {
    use rand::Rng;
    let bytes: [u8; 16] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
