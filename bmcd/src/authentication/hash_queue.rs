// Copyright 2026 excavador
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
//! Password hashes, one at a time.
//!
//! A `sha512_crypt` takes a noticeable part of a second on the board's CPU,
//! and anybody who reaches the login page can ask for one. Without a limit a
//! burst of logins ran as many as there are blocking threads, and every other
//! request waited for the CPU.
//!
//! A caller takes a [`Turn`], asks the ban patrol again, runs the hash, records
//! the result, and only then lets the turn go. So a ban that the burst earned
//! is known before its next hash starts, and the hashes a ban already refuses
//! are never run.

use super::authentication_errors::AuthenticationError;
use super::passwd_validator::PasswordValidator;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How many hashes run at the same time.
const PARALLEL: usize = 1;
/// How many checks one address may have, the running one included. A script
/// that sends its password with every request has a few at once; this leaves
/// room for that, and an address cannot fill the queue in front of the others.
const PER_ADDRESS: usize = 8;

#[derive(Clone)]
pub struct HashQueue {
    turns: Arc<Semaphore>,
    places: Arc<Mutex<HashMap<String, usize>>>,
}

impl Default for HashQueue {
    fn default() -> Self {
        Self {
            turns: Arc::new(Semaphore::new(PARALLEL)),
            places: Arc::default(),
        }
    }
}

/// One of the [`PER_ADDRESS`] places of an address, given back when dropped:
/// a client that hangs up while waiting does not keep it.
struct Place {
    places: Arc<Mutex<HashMap<String, usize>>>,
    key: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut places = self.places.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(taken) = places.get_mut(&self.key) {
            *taken -= 1;
            if *taken == 0 {
                places.remove(&self.key);
            }
        }
    }
}

/// The right to run one hash. The next one starts when this is dropped, so
/// keep it until the result is recorded.
pub struct Turn {
    _permit: OwnedSemaphorePermit,
    _place: Place,
}

impl HashQueue {
    fn place(&self, key: &str) -> Result<Place, AuthenticationError> {
        let mut places = self.places.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = places.entry(key.to_string()).or_default();
        if *taken >= PER_ADDRESS {
            return Err(AuthenticationError::TooManyChecks);
        }
        *taken += 1;
        Ok(Place {
            places: self.places.clone(),
            key: key.to_string(),
        })
    }

    /// Wait for a turn. An address with too many checks already is refused at
    /// once.
    pub async fn turn(&self, key: &str) -> Result<Turn, AuthenticationError> {
        let place = self.place(key)?;
        let permit = self
            .turns
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| AuthenticationError::CheckFailed(e.to_string()))?;
        Ok(Turn {
            _permit: permit,
            _place: place,
        })
    }
}

impl Turn {
    /// Run the check on the blocking pool.
    ///
    /// The turn goes with it and comes back with the result. A blocking task
    /// cannot be cancelled, so if the turn stayed here a client that hangs up
    /// would free it while its hash is still running, and could start as many
    /// as it likes that way.
    pub async fn check<P: PasswordValidator + 'static>(
        self,
        hash: String,
        password: String,
    ) -> (Result<(), AuthenticationError>, Option<Turn>) {
        match tokio::task::spawn_blocking(move || (P::validate(&hash, &password), self)).await {
            Ok((outcome, turn)) => (outcome, Some(turn)),
            Err(e) => (Err(AuthenticationError::CheckFailed(e.to_string())), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test]
    async fn an_address_has_a_limited_number_of_places() {
        let queue = HashQueue::default();
        let mut places: Vec<_> = (0..PER_ADDRESS)
            .map(|_| queue.place("busy").expect("a place"))
            .collect();
        assert_eq!(
            queue.turn("busy").await.err(),
            Some(AuthenticationError::TooManyChecks)
        );
        assert!(queue.place("other").is_ok());
        places.pop();
        assert!(queue.place("busy").is_ok(), "a place is given back");
        drop(places);
        assert!(queue.places.lock().unwrap().is_empty(), "nothing is kept");
    }

    static RUNNING: AtomicUsize = AtomicUsize::new(0);
    static MOST: AtomicUsize = AtomicUsize::new(0);

    struct Slow;
    impl PasswordValidator for Slow {
        fn validate(_: &str, _: &str) -> Result<(), AuthenticationError> {
            let now = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
            MOST.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            RUNNING.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Ten addresses at once, and half of the clients hang up while their
    /// hash runs. There is still never more than one hash.
    #[tokio::test]
    async fn one_hash_runs_at_a_time_even_when_clients_hang_up() {
        let queue = HashQueue::default();
        let checks = (0..10).map(|i| {
            let queue = queue.clone();
            async move {
                let turn = queue.turn(&format!("peer-{i}")).await.expect("a turn");
                let check = turn.check::<Slow>(String::new(), String::new());
                if i % 2 == 0 {
                    let _ = tokio::time::timeout(Duration::from_millis(2), check).await;
                } else {
                    assert_eq!(check.await.0, Ok(()));
                }
            }
        });
        futures::future::join_all(checks).await;
        assert_eq!(MOST.load(Ordering::SeqCst), 1);
    }
}
