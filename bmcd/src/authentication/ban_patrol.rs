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
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    ops::Add,
    time::Duration,
};
use tokio::time::Instant;

const BAN_LEVELS: usize = 10;
const BAN_DURATION: Duration = Duration::from_secs(60);
const PENALTY_CAP: usize = 1024;
/// How long a counter outlives its last miss, and how long an address that
/// gave a correct password stays known. Longer than the longest ban (1024
/// minutes), so a count never goes while its ban stands.
const MEMORY: Duration = Duration::from_secs(24 * 60 * 60);

struct Penalty {
    attempts: usize,
    /// The part of `attempts` made against each account, by the keyed hash of
    /// its name. The names are the caller's to choose and can be kilobytes
    /// long, so they are not kept. Bans keep this list short: past the limit
    /// a key adds one entry for each ban it waits out.
    accounts: HashMap<u64, usize>,
    /// `None` until this key has been banned. A ban ends by itself; the count
    /// stays for [`MEMORY`], so the next miss bans for twice as long.
    banned_until: Option<Instant>,
    last_attempt: Instant,
}

impl Penalty {
    fn at(now: Instant) -> Self {
        Self {
            attempts: 0,
            accounts: HashMap::new(),
            banned_until: None,
            last_attempt: now,
        }
    }

    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_attempt) < MEMORY
    }

    fn standing(&self, now: Instant) -> Option<Instant> {
        self.banned_until.filter(|until| *until > now)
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

/// Book-keeps how many consecutive failed attempts a given peer has made to
/// authenticate itself. When a given threshold is exceeded, every consecutive
/// failed attempt exponentially increases the cool down period in which the
/// peer is blocked from authenticate itself up to a limit declared in
/// [`BAN_LEVELS`]. The count is forgotten after a success, or [`MEMORY`] after
/// the last miss, not when a ban ends.
///
/// It also remembers which addresses gave a correct password within
/// [`MEMORY`]. What the others share, so that a new source address does not
/// start with an untouched budget, is in [`super::hash_queue`].
pub struct BanPatrol {
    penalties: HashMap<String, Penalty>,
    /// Addresses that gave a correct password, and when they last did.
    known: HashMap<String, Instant>,
    max_authentication_attempts: usize,
    /// Keys the hash of an account name, so nobody can pick two names that
    /// count as one.
    names: RandomState,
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

        Self {
            penalties: HashMap::new(),
            known: HashMap::new(),
            max_authentication_attempts,
            names: RandomState::new(),
        }
    }

    /// Forget what is older than [`MEMORY`].
    fn expire(&mut self, now: Instant) {
        self.penalties.retain(|_, penalty| penalty.live(now));
        self.known
            .retain(|_, proved| now.saturating_duration_since(*proved) < MEMORY);
    }

    fn refusal(label: &str, penalty: &Penalty, now: Instant) -> Option<AuthenticationError> {
        let until = penalty.standing(now)?;
        tracing::info!(
            "{label} banned for: {}. attempts: {}",
            format_duration(until.duration_since(now)),
            penalty.attempts,
        );
        Some(AuthenticationError::ExceededAllowedAttempts(until))
    }

    /// Whether this key is banned: an address, or a person.
    pub fn patrole_ban(&mut self, key: &str) -> Result<(), AuthenticationError> {
        let now = Instant::now();
        self.expire(now);
        match self.penalties.get(key) {
            Some(penalty) => Self::refusal(key, penalty, now).map_or(Ok(()), Err),
            None => Ok(()),
        }
    }

    /// This address gave a correct password: drops its counter.
    pub fn clear_penalties(&mut self, peer: &str) {
        self.penalties.remove(peer);
    }

    /// Whether this address gave a correct password within [`MEMORY`].
    pub fn is_known(&mut self, peer: &str) -> bool {
        self.expire(Instant::now());
        self.known.contains_key(peer)
    }

    /// This address gave a correct password: it is known for [`MEMORY`].
    pub fn know(&mut self, peer: &str) {
        self.known.insert(peer.to_string(), Instant::now());
        while self.known.len() > PENALTY_CAP {
            let Some(oldest) = self
                .known
                .iter()
                .min_by_key(|(_, proved)| **proved)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.known.remove(&oldest);
        }
    }

    /// This key proved the password of `account`: the misses it made against
    /// that account are forgotten, and nothing else.
    ///
    /// The misses against other accounts stay, with the ban they earned. A
    /// session could otherwise guess somebody else's password for ever, and
    /// change its own each time the limit came near.
    pub fn forgive(&mut self, key: &str, account: &str) {
        let account = self.names.hash_one(account);
        if let Some(penalty) = self.penalties.get_mut(key) {
            penalty.attempts -= penalty.accounts.remove(&account).unwrap_or_default();
            if penalty.attempts == 0 {
                self.penalties.remove(key);
            }
        }
    }

    #[cfg(test)]
    pub fn penalize(&mut self, peer: &str) -> Result<(), AuthenticationError> {
        self.penalize_attempt(&[peer], "root")
    }

    /// One failed attempt, counted for each key: a password change that rejects
    /// the current password names the source address and the person.
    ///
    /// The error is the ban of the first key in `keys` that has one.
    pub fn penalize_attempt(
        &mut self,
        keys: &[&str],
        account: &str,
    ) -> Result<(), AuthenticationError> {
        let now = Instant::now();
        self.expire(now);
        for key in keys {
            self.count(key, account, now);
        }
        keys.iter().try_for_each(|key| self.patrole_ban(key))
    }

    fn count(&mut self, key: &str, account: &str, now: Instant) {
        let penalty = self
            .penalties
            .entry(key.to_string())
            .or_insert_with(|| Penalty::at(now));
        penalty.bump(now, self.max_authentication_attempts);
        *penalty
            .accounts
            .entry(self.names.hash_one(account))
            .or_default() += 1;
        self.enforce_cap(key, now);
    }

    /// Over the cap, the oldest miss goes first, and a key whose ban still
    /// stands goes last: filling the map must not be a way out of a ban.
    fn enforce_cap(&mut self, keep: &str, now: Instant) {
        while self.penalties.len() > PENALTY_CAP {
            let oldest = self
                .penalties
                .iter()
                .filter(|(key, _)| key.as_str() != keep)
                .min_by_key(|(_, penalty)| (penalty.standing(now).is_some(), penalty.last_attempt))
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
        assert!(patrol.penalize_attempt(&["peer", "actor"], "root").is_ok());
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(patrol.patrole_ban("actor").is_ok());

        let denied = patrol
            .penalize_attempt(&["peer", "actor"], "root")
            .unwrap_err();
        assert!(denied.retry_after().is_some());
        assert!(patrol.patrole_ban("peer").is_err());
        assert!(
            patrol.patrole_ban("actor").is_err(),
            "the actor is counted even though the peer was already banned"
        );
        assert!(patrol.patrole_ban("other").is_ok());
    }

    /// Move a key's clock back, as if `by` had passed since its last miss.
    fn age(patrol: &mut BanPatrol, key: &str, by: Duration) {
        let entry = patrol.penalties.get_mut(key).unwrap();
        entry.last_attempt = entry.last_attempt.checked_sub(by).unwrap();
        entry.banned_until = entry
            .banned_until
            .map(|until| until.checked_sub(by).unwrap());
    }

    fn banned_for(result: Result<(), AuthenticationError>) -> Duration {
        match result {
            Err(AuthenticationError::ExceededAllowedAttempts(until)) => {
                until.saturating_duration_since(Instant::now())
            }
            other => panic!("expected a ban, got {other:?}"),
        }
    }

    /// The ban ends on time and the count does not: one more miss bans again,
    /// for twice as long. Dropping the count with the ban gave one address
    /// five guesses a minute for ever.
    #[test]
    fn a_lapsed_ban_is_lifted_and_the_next_miss_doubles_it() {
        let mut patrol = BanPatrol::new(5);
        for _ in 0..4 {
            assert!(patrol.penalize("peer").is_ok());
        }
        assert!(banned_for(patrol.penalize("peer")) <= BAN_DURATION);

        age(&mut patrol, "peer", BAN_DURATION);
        assert!(patrol.patrole_ban("peer").is_ok(), "the ban ends on time");
        let second = banned_for(patrol.penalize("peer"));
        assert!(second > BAN_DURATION && second <= BAN_DURATION * 2);

        age(&mut patrol, "peer", BAN_DURATION * 2);
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(banned_for(patrol.penalize("peer")) > BAN_DURATION * 3);

        age(&mut patrol, "peer", MEMORY);
        assert!(patrol.patrole_ban("peer").is_ok());
        assert!(
            !patrol.penalties.contains_key("peer"),
            "forgotten a day after the last miss"
        );
    }

    /// Two misses against one account and two against another. Proving the
    /// first leaves the other two, and the limit counts on from there.
    #[test]
    fn a_proved_password_forgives_the_misses_against_that_account_only() {
        let mut patrol = BanPatrol::new(5);
        for account in ["ada", "ada", "root", "root"] {
            assert!(patrol.penalize_attempt(&["actor:ada"], account).is_ok());
        }
        patrol.forgive("actor:ada", "ada");
        assert_eq!(patrol.penalties["actor:ada"].attempts, 2);
        assert!(patrol.penalize_attempt(&["actor:ada"], "root").is_ok());
        assert!(patrol.penalize_attempt(&["actor:ada"], "root").is_ok());
        assert!(patrol.penalize_attempt(&["actor:ada"], "root").is_err());

        // A ban for the other account is not lifted either.
        patrol.forgive("actor:ada", "ada");
        assert!(patrol.patrole_ban("actor:ada").is_err());
        patrol.forgive("actor:ada", "root");
        assert!(!patrol.penalties.contains_key("actor:ada"));
        patrol.forgive("nobody", "root");
    }

    /// The longest ban ends before its count is forgotten.
    #[test]
    fn the_memory_outlives_the_longest_ban() {
        assert!(MEMORY > BAN_DURATION * (1 << BAN_LEVELS));
    }

    /// A correct password makes an address known for a day. It is banned for its
    /// own misses all the same.
    #[tokio::test(start_paused = true)]
    async fn an_address_is_known_for_a_day_after_a_correct_password() {
        let mut patrol = BanPatrol::new(2);
        assert!(!patrol.is_known("operator"));
        patrol.know("operator");
        let _ = patrol.penalize("operator");
        assert!(patrol.penalize("operator").is_err());
        assert!(patrol.is_known("operator"));

        tokio::time::advance(MEMORY - Duration::from_secs(1)).await;
        assert!(patrol.is_known("operator"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!patrol.is_known("operator"));
    }

    /// Filling the map does not push out a ban that still stands.
    #[test]
    fn the_cap_keeps_a_standing_ban() {
        let mut patrol = BanPatrol::new(2);
        let _ = patrol.penalize("banned");
        assert!(patrol.penalize("banned").is_err());
        for i in 0..PENALTY_CAP + 50 {
            let _ = patrol.penalize(&format!("p{i}"));
        }
        assert_eq!(patrol.penalties.len(), PENALTY_CAP);
        assert!(patrol.patrole_ban("banned").is_err());
    }

    #[test]
    fn the_penalty_map_stops_at_1024_entries() {
        let mut patrol = BanPatrol::new(1000);
        for i in 0..1100 {
            assert!(patrol.penalize(&format!("p{i}")).is_ok());
        }
        assert_eq!(patrol.penalties.len(), PENALTY_CAP);
        assert!(patrol.penalties.contains_key("p1099"));
    }
}
