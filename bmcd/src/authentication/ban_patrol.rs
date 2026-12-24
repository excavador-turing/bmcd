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
use super::authentication_errors::AuthenticationError;
use crate::utils::format_duration;
use std::{collections::HashMap, ops::Add, time::Duration};
use tokio::time::Instant;

const BAN_LEVELS: usize = 10;
const BAN_DURATION: Duration = Duration::from_secs(60);
/// One shared budget on top of the per-address counters. Four times the
/// per-address limit: 20 when that limit is the default of 5.
const GLOBAL_ATTEMPT_FACTOR: usize = 4;
const PENALTY_CAP: usize = 1024;

struct Penalty {
    attempts: usize,
    /// `None` until this key has been banned. A ban that has already passed
    /// is dropped rather than kept, so the next failure starts again at one.
    banned_until: Option<Instant>,
    last_attempt: Instant,
}

impl Penalty {
    fn at(now: Instant) -> Self {
        Self {
            attempts: 0,
            banned_until: None,
            last_attempt: now,
        }
    }
}

/// Book-keeps how many consecutive failed attempts a given peer has made to
/// authenticate itself. When a given threshold is exceeded, every consecutive
/// failed attempt exponentially increases the cool down period in which the
/// peer is blocked from authenticate itself up to a limit declared in
/// [`BAN_LEVELS`].
///
/// A second counter, not keyed by address, counts every failure. A new source
/// address does not reset it, and a successful login does not clear it. It
/// expires on the same rules as an address: a ban that has passed is dropped,
/// and a run of failures that never reached a ban is dropped after
/// [`BAN_DURATION`] of quiet.
pub struct BanPatrol {
    penalties: HashMap<String, Penalty>,
    global: Penalty,
    max_authentication_attempts: usize,
}

impl BanPatrol {
    /// construct an instance. `max_authentication_attempts` is not allowed to
    /// be 0.
    pub fn new(max_authentication_attempts: usize) -> Self {
        assert!(
            max_authentication_attempts != 0,
            "chosing a value of 0 for the maximum permitted \
                authentication attempts is not allowed."
        );

        let now = Instant::now();
        Self {
            penalties: HashMap::new(),
            global: Penalty::at(now),
            max_authentication_attempts,
        }
    }

    fn global_limit(&self) -> usize {
        self.max_authentication_attempts
            .saturating_mul(GLOBAL_ATTEMPT_FACTOR)
    }

    /// Forget bans that have passed, and misses that never became a ban and
    /// have been quiet for the base ban.
    fn expire(&mut self, now: Instant) {
        self.penalties.retain(|_, penalty| penalty.live(now));
        if !self.global.live(now) {
            self.global = Penalty::at(now);
        }
    }

    fn standing(label: &str, penalty: &Penalty, now: Instant) -> Option<AuthenticationError> {
        let until = penalty.banned_until?;
        if until <= now {
            return None;
        }
        tracing::info!(
            "{label} banned for: {}. attempts: {}",
            format_duration(until.duration_since(now)),
            penalty.attempts,
        );
        Some(AuthenticationError::ExceededAllowedAttempts(until))
    }

    /// Verifies if a given peer is banned and therefore is denied to authenticate.
    ///
    /// The shared counter is checked first. An address with a clean record is
    /// still refused while that counter is banned.
    pub fn patrole_ban(&mut self, peer: &str) -> Result<(), AuthenticationError> {
        let now = Instant::now();
        self.expire(now);
        if let Some(error) = Self::standing("global", &self.global, now) {
            return Err(error);
        }
        match self.penalties.get(peer) {
            Some(penalty) => Self::standing(peer, penalty, now).map_or(Ok(()), Err),
            None => Ok(()),
        }
    }

    /// Drops this address's counter. The shared counter is left as it is: one
    /// successful login does not hand the remaining budget back.
    pub fn clear_penalties(&mut self, peer: &str) {
        self.penalties.remove(peer);
    }

    pub fn penalize(&mut self, peer: &str) -> Result<(), AuthenticationError> {
        self.penalize_attempt(&[peer])
    }

    /// One failed attempt: the shared counter moves once, then each key does.
    ///
    /// A password change that rejects the current password names the source
    /// address and the actor. Those are two keys and still one guess, so the
    /// shared budget grows by one, not by the number of keys.
    pub fn penalize_attempt(&mut self, keys: &[&str]) -> Result<(), AuthenticationError> {
        let now = Instant::now();
        self.expire(now);
        self.global.bump(now, self.global_limit());
        for key in keys {
            let key = *key;
            self.penalties
                .entry(key.to_string())
                .or_insert_with(|| Penalty::at(now))
                .bump(now, self.max_authentication_attempts);
            self.enforce_cap(key);
        }

        // A key's own ban is what this reports, the first such key in `keys`.
        // The shared ban is the answer only when none of those keys is banned.
        for key in keys {
            let key = *key;
            if let Some(error) = self
                .penalties
                .get(key)
                .and_then(|penalty| Self::standing(key, penalty, now))
            {
                return Err(error);
            }
        }
        if let Some(error) = Self::standing("global", &self.global, now) {
            return Err(error);
        }
        Ok(())
    }

    fn enforce_cap(&mut self, keep: &str) {
        while self.penalties.len() > PENALTY_CAP {
            let oldest = self
                .penalties
                .iter()
                .filter(|(key, _)| key.as_str() != keep)
                .min_by_key(|(_, penalty)| penalty.last_attempt)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    self.penalties.remove(&key);
                }
                None => break,
            }
        }
    }
}

impl Penalty {
    fn live(&self, now: Instant) -> bool {
        match self.banned_until {
            Some(until) => until > now,
            None => now.saturating_duration_since(self.last_attempt) < BAN_DURATION,
        }
    }

    fn bump(&mut self, now: Instant, limit: usize) {
        self.attempts += 1;
        self.last_attempt = now;
        if self.attempts >= limit {
            let over = self.attempts - limit;
            let multiplier = 1u32 << over.min(BAN_LEVELS);
            self.banned_until = Some(now.add(BAN_DURATION * multiplier));
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_parole_consequtive() {
        let mut patrol = BanPatrol::new(1);
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(patrol.patrole_ban("peer2").is_ok());
        assert!(patrol.patrole_ban("peer").is_ok());
    }

    #[test]
    fn test_penalties() {
        let mut patrol = BanPatrol::new(1);
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(patrol.patrole_ban("peer1").is_ok());

        let expected = Instant::now().add(BAN_DURATION);
        let denied = patrol.penalize("peer1").unwrap_err();
        assert!(
            matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected)
        );
        let denied = patrol.patrole_ban("peer1").unwrap_err();
        assert!(
            matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected)
        );
        assert!(patrol.patrole_ban("peer").is_ok());
        let denied = patrol.penalize("peer").unwrap_err();
        assert!(
            matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected)
        );
        let denied = patrol.patrole_ban("peer").unwrap_err();
        assert!(
            matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected)
        );

        // clear peer1
        patrol.clear_penalties("peer1");
        assert!(patrol.patrole_ban("peer1").is_ok());
        let denied = patrol.patrole_ban("peer").unwrap_err();
        assert!(
            matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected)
        );
    }

    #[test]
    fn test_penalty_expiry_cap() {
        let mut patrol = BanPatrol::new(1);
        let mut last_ban = Instant::now();
        (0..BAN_LEVELS).for_each(|i|{
             let expected = Instant::now().add((1 <<i) *BAN_DURATION);
             let upper_limit = expected.add(Duration::from_secs(2));
             let denied = patrol.penalize("peer").unwrap_err();
             assert!(
                 matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected && expiry < upper_limit)
             );
             last_ban = expected;
        });

        let start_time = patrol.penalties.get("peer").unwrap().banned_until.unwrap();
        assert!(patrol.penalize("peer").is_err());
        let denied = patrol.penalize("peer").unwrap_err();
        let expected = start_time.add((1 << (BAN_LEVELS - 1)) * BAN_DURATION);
        let upper_limit = expected.add(Duration::from_secs(2));
        if let AuthenticationError::ExceededAllowedAttempts(expiry) = denied {
            print!(
                "expiry={} expected={}",
                expiry.duration_since(start_time).as_secs(),
                expected.duration_since(start_time).as_secs()
            );
        }
        assert!(
            matches!(denied, AuthenticationError::ExceededAllowedAttempts(expiry) if expiry > expected && expiry < upper_limit)
        );
    }

    /// Both keys move, and the first ban is the one reported. Stopping at the
    /// first `Err` would leave the actor uncounted.
    #[test]
    fn one_attempt_counts_every_key_and_returns_the_first_ban() {
        let mut patrol = BanPatrol::new(2);
        assert!(patrol.penalize_attempt(&["peer", "actor"]).is_ok());
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(patrol.patrole_ban("actor").is_ok());

        let denied = patrol.penalize_attempt(&["peer", "actor"]).unwrap_err();
        assert!(denied.retry_after().is_some());
        assert!(patrol.patrole_ban("peer").is_err());
        assert!(
            patrol.patrole_ban("actor").is_err(),
            "the actor is counted even though the peer was already banned"
        );
        assert!(patrol.patrole_ban("other").is_ok());
    }

    /// Twenty failures, spread across addresses that each stay under their own
    /// limit, ban a brand-new address. Clearing one address does not lift it.
    #[test]
    fn the_global_budget_is_not_reset_by_a_new_address_or_a_cleared_one() {
        let mut patrol = BanPatrol::new(5);
        for i in 0..4 {
            for _ in 0..4 {
                assert!(patrol.penalize(&format!("10.0.0.{i}")).is_ok());
            }
        }
        assert!(patrol.patrole_ban("10.9.9.9").is_ok());
        for _ in 0..3 {
            assert!(patrol.penalize("10.0.0.9").is_ok());
        }
        // The twentieth failure bans the shared counter. This address has
        // only four of its own, under the limit of five.
        assert!(patrol.penalize("10.0.0.9").is_err());
        assert!(patrol.patrole_ban("10.1.1.1").is_err());
        patrol.clear_penalties("10.0.0.1");
        assert!(patrol.patrole_ban("10.1.1.1").is_err());
    }

    /// One wrong password counted against the source address and the actor is
    /// one failure of the shared budget. Calling `penalize` once per key would
    /// add two.
    #[test]
    fn two_keys_in_one_attempt_increment_the_global_counter_once() {
        let mut patrol = BanPatrol::new(5);
        assert!(patrol.penalize_attempt(&["10.0.0.8", "actor:root"]).is_ok());
        assert_eq!(patrol.global.attempts, 1);
        assert_eq!(patrol.penalties["10.0.0.8"].attempts, 1);
        assert_eq!(patrol.penalties["actor:root"].attempts, 1);
    }

    #[test]
    fn an_expired_ban_and_an_idle_miss_are_dropped() {
        let mut patrol = BanPatrol::new(5);
        assert!(patrol.penalize("peer").is_ok());
        {
            let entry = patrol.penalties.get_mut("peer").unwrap();
            entry.attempts = 5;
            entry.banned_until = Instant::now().checked_sub(Duration::from_secs(1));
        }
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(!patrol.penalties.contains_key("peer"));

        assert!(patrol.penalize("idle").is_ok());
        patrol.penalties.get_mut("idle").unwrap().last_attempt = Instant::now()
            .checked_sub(BAN_DURATION + Duration::from_secs(1))
            .unwrap();
        assert!(patrol.patrole_ban("other").is_ok());
        assert!(!patrol.penalties.contains_key("idle"));
    }

    #[test]
    fn the_penalty_map_stops_at_1024_entries() {
        // The shared budget is four times this limit. It has to sit above
        // 1100, or the shared ban trips before the map is full.
        let mut patrol = BanPatrol::new(1000);
        for i in 0..1100 {
            assert!(patrol.penalize(&format!("p{i}")).is_ok());
        }
        assert_eq!(patrol.penalties.len(), PENALTY_CAP);
        assert!(patrol.penalties.contains_key("p1099"));
    }
}
