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
//! Password hashes, one at a time, and slower for strangers under attack.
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
//!
//! There are two lines. An address that gave a correct password within a day
//! is known, and so is somebody who changes a password from an open session.
//! Everybody else is a stranger. The bans count each address alone, and an
//! attacker can have many addresses, so all strangers share one budget: a
//! number of checks at once, and after that one every [`PACE`]. They wait for
//! it and are not refused, because an operator on a new device is a stranger
//! too. When both lines have a check that may run, they alternate, so neither
//! can hold up the other for more than one hash.
//!
//! Within a line the networks take turns, then the addresses of a network,
//! then the checks of an address. When the line is full, a newcomer gets a
//! place from whoever holds at least two more than they do, so the places go
//! round as well as the turns.

use super::authentication_errors::AuthenticationError;
use super::connection::Connection;
use super::passwd_validator::PasswordValidator;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

/// How many checks one address may have, the running one included. A script
/// that sends its password with every request has a few at once; this leaves
/// room for that.
const PER_ADDRESS: usize = 8;
/// How often a stranger's check runs once their shared budget is spent. Also
/// how fast the budget comes back.
const PACE: Duration = Duration::from_secs(3);
/// How many strangers' checks may wait: a minute's worth at [`PACE`], which is
/// about as long as a browser or a proxy waits for an answer.
const STRANGERS_WAITING: usize = 20;
/// How many checks from known addresses may wait.
const KNOWN_WAITING: usize = 64;

/// The part of an address that its owner cannot choose freely. One host can
/// have every address of an IPv6 /64.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Prefix {
    V4([u8; 3]),
    V6([u8; 8]),
    /// Not an address: a person behind a gateway.
    Name(String),
}

impl Prefix {
    fn of(key: &str) -> Self {
        match key.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
            Ok(IpAddr::V4(ip)) => {
                let [a, b, c, _] = ip.octets();
                Self::V4([a, b, c])
            }
            Ok(IpAddr::V6(ip)) => {
                let [a, b, c, d, e, f, g, h, ..] = ip.octets();
                Self::V6([a, b, c, d, e, f, g, h])
            }
            Err(_) => Self::Name(key.to_string()),
        }
    }
}

struct Waiter {
    id: u64,
    answer: oneshot::Sender<Result<Turn, AuthenticationError>>,
}

struct Host {
    key: String,
    waiting: VecDeque<Waiter>,
}

struct Network {
    prefix: Prefix,
    hosts: VecDeque<Host>,
}

impl Network {
    fn waiting(&self) -> usize {
        self.hosts.iter().map(|host| host.waiting.len()).sum()
    }

    /// The newest check of the address with the most of them.
    fn give_up_one(&mut self) -> Option<Waiter> {
        self.hosts
            .iter_mut()
            .max_by_key(|host| host.waiting.len())
            .and_then(|host| host.waiting.pop_back())
    }
}

/// Checks that wait. The front of each list is next, and what has had its turn
/// goes to the back. Nothing empty is kept.
struct Line {
    networks: VecDeque<Network>,
    room: usize,
}

impl Line {
    fn new(room: usize) -> Self {
        Self {
            networks: VecDeque::new(),
            room,
        }
    }

    fn waiting(&self) -> usize {
        self.networks.iter().map(Network::waiting).sum()
    }

    fn waiting_from(&self, key: &str) -> usize {
        self.networks
            .iter()
            .flat_map(|network| &network.hosts)
            .filter(|host| host.key == key)
            .map(|host| host.waiting.len())
            .sum()
    }

    fn push(&mut self, key: &str, waiter: Waiter) {
        let prefix = Prefix::of(key);
        let network = match self.networks.iter().position(|n| n.prefix == prefix) {
            Some(at) => &mut self.networks[at],
            None => {
                self.networks.push_back(Network {
                    prefix,
                    hosts: VecDeque::new(),
                });
                self.networks.back_mut().expect("pushed above")
            }
        };
        match network.hosts.iter_mut().find(|host| host.key == key) {
            Some(host) => host.waiting.push_back(waiter),
            None => network.hosts.push_back(Host {
                key: key.to_string(),
                waiting: VecDeque::from([waiter]),
            }),
        }
    }

    fn pop(&mut self) -> Option<(String, Waiter)> {
        let mut network = self.networks.pop_front()?;
        let mut host = network.hosts.pop_front()?;
        let waiter = host.waiting.pop_front()?;
        let key = host.key.clone();
        if !host.waiting.is_empty() {
            network.hosts.push_back(host);
        }
        if !network.hosts.is_empty() {
            self.networks.push_back(network);
        }
        Some((key, waiter))
    }

    /// Make room for a check from `key` when the line is full: `Ok` with the
    /// check that has to go, if one has to, and `Err` when nobody holds more
    /// than their share. The networks are compared first, then the addresses
    /// in the network of `key`.
    fn make_room(&mut self, key: &str) -> Result<Option<Waiter>, ()> {
        if self.waiting() < self.room {
            return Ok(None);
        }
        let prefix = Prefix::of(key);
        let mine = self
            .networks
            .iter()
            .find(|network| network.prefix == prefix)
            .map_or(0, Network::waiting);
        let largest = self.networks.iter_mut().max_by_key(|n| n.waiting());
        let mut given = match largest {
            Some(network) if network.waiting() >= mine + 2 => network.give_up_one(),
            _ => None,
        };
        if given.is_none() {
            let from_here = self.waiting_from(key);
            given = self
                .networks
                .iter_mut()
                .find(|network| network.prefix == prefix)
                .filter(|network| {
                    let most = network.hosts.iter().map(|host| host.waiting.len()).max();
                    most.unwrap_or(0) >= from_here + 2
                })
                .and_then(Network::give_up_one);
        }
        self.drop_empty();
        given.map(Some).ok_or(())
    }

    fn remove(&mut self, id: u64) {
        for host in self.networks.iter_mut().flat_map(|n| &mut n.hosts) {
            host.waiting.retain(|waiter| waiter.id != id);
        }
        self.drop_empty();
    }

    fn drop_empty(&mut self) {
        for network in &mut self.networks {
            network.hosts.retain(|host| !host.waiting.is_empty());
        }
        self.networks.retain(|network| !network.hosts.is_empty());
    }

    /// Everything that waits from this address.
    fn take_from(&mut self, key: &str) -> VecDeque<Waiter> {
        let mut taken = VecDeque::new();
        for host in self.networks.iter_mut().flat_map(|n| &mut n.hosts) {
            if host.key == key {
                taken.append(&mut host.waiting);
            }
        }
        self.drop_empty();
        taken
    }
}

struct Lines {
    known: Line,
    strangers: Line,
    /// Whose hash is running.
    running: Option<String>,
    /// The last turn went to a stranger, so a known address is next.
    stranger_last: bool,
    next_id: u64,
    /// The log has a line about the budget being spent.
    told: bool,
}

struct Shared {
    lines: Mutex<Lines>,
    /// When the budget of the strangers will be whole again. Each of their
    /// checks moves it by one [`PACE`]. Those who wait watch it.
    whole_at: watch::Sender<Instant>,
    /// How many checks a whole budget is.
    budget: u32,
}

#[derive(Clone)]
pub struct HashQueue(Arc<Shared>);

/// The right to run one hash. The next one starts when this is dropped, so
/// keep it until the result is recorded.
pub struct Turn {
    queue: HashQueue,
    stranger: bool,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.queue.lines().running = None;
        self.queue.advance();
    }
}

/// A place in a line, given back when dropped.
pub struct Waiting {
    queue: HashQueue,
    id: u64,
    answer: oneshot::Receiver<Result<Turn, AuthenticationError>>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut lines = self.queue.lines();
        lines.known.remove(self.id);
        lines.strangers.remove(self.id);
    }
}

impl HashQueue {
    /// `budget` is how many checks the strangers have together before they are
    /// slowed down.
    pub fn new(budget: usize) -> Self {
        Self(Arc::new(Shared {
            lines: Mutex::new(Lines {
                known: Line::new(KNOWN_WAITING),
                strangers: Line::new(STRANGERS_WAITING),
                running: None,
                stranger_last: false,
                next_id: 0,
                told: false,
            }),
            whole_at: watch::Sender::new(Instant::now()),
            budget: u32::try_from(budget).unwrap_or(u32::MAX).max(1),
        }))
    }

    fn lines(&self) -> MutexGuard<'_, Lines> {
        self.0.lines.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When a stranger's check may start, or `None` for now.
    fn next_start(&self) -> Option<Instant> {
        let now = Instant::now();
        let missing = self.0.whole_at.borrow().saturating_duration_since(now);
        let all_but_one = PACE.saturating_mul(self.0.budget - 1);
        missing
            .checked_sub(all_but_one)
            .filter(|wait| !wait.is_zero())
            .map(|wait| now + wait)
    }

    /// Take one check from the strangers' budget.
    fn charge(&self) {
        let now = Instant::now();
        let mut fresh = false;
        self.0.whole_at.send_modify(|whole_at| {
            fresh = *whole_at <= now;
            *whole_at = (*whole_at).max(now) + PACE;
        });
        let spent = self.next_start().is_some();
        let mut lines = self.lines();
        if fresh {
            lines.told = false;
        }
        if spent && !lines.told {
            lines.told = true;
            tracing::warn!(
                "many password checks from addresses that have not logged in \
                    lately; they now run one every {} s",
                PACE.as_secs()
            );
        }
    }

    /// Get in line for a turn. An address with too many checks already is
    /// refused at once, and so is a newcomer to a full line that is fairly
    /// shared.
    pub fn join(&self, key: &str, known: bool) -> Result<Waiting, AuthenticationError> {
        let refused = || {
            let slowed = !known && self.next_start().is_some();
            AuthenticationError::TooManyChecks(if slowed { PACE.as_secs() } else { 1 })
        };
        let (answer, receiver) = oneshot::channel();
        let (id, put_out) = {
            let mut lines = self.lines();
            let running = usize::from(lines.running.as_deref() == Some(key));
            let waiting = lines.known.waiting_from(key) + lines.strangers.waiting_from(key);
            if running + waiting >= PER_ADDRESS {
                return Err(refused());
            }
            let id = lines.next_id;
            lines.next_id += 1;
            let line = if known {
                &mut lines.known
            } else {
                &mut lines.strangers
            };
            let put_out = line.make_room(key).map_err(|()| refused())?;
            line.push(key, Waiter { id, answer });
            (id, put_out)
        };
        if let Some(waiter) = put_out {
            let _ = waiter.answer.send(Err(refused()));
        }
        self.advance();
        Ok(Waiting {
            queue: self.clone(),
            id,
            answer: receiver,
        })
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        let lines = self.lines();
        lines.known.waiting() + lines.strangers.waiting()
    }

    /// This address has just given a correct password. What it still has in
    /// the strangers' line goes to the other one.
    pub fn now_known(&self, key: &str) {
        {
            let mut lines = self.lines();
            for waiter in lines.strangers.take_from(key) {
                lines.known.push(key, waiter);
            }
        }
        self.advance();
    }

    /// Give the turn to the next check, if there is one and it may run.
    fn advance(&self) {
        let (waiter, turn) = {
            let mut lines = self.lines();
            if lines.running.is_some() {
                return;
            }
            let stranger = (!lines.stranger_last || lines.known.waiting() == 0)
                && lines.strangers.waiting() > 0
                && self.next_start().is_none();
            let next = if stranger {
                lines.strangers.pop()
            } else {
                lines.known.pop()
            };
            let Some((key, waiter)) = next else {
                return;
            };
            lines.running = Some(key);
            lines.stranger_last = stranger;
            let queue = self.clone();
            (waiter, Turn { queue, stranger })
        };
        // Outside the lock: if the caller has just gone, the turn comes back
        // here, is dropped, and the next one gets it.
        let _ = waiter.answer.send(Ok(turn));
    }
}

impl Waiting {
    /// Wait for the turn, for as long as the client does.
    pub async fn turn(mut self, client: Option<Connection>) -> Result<Turn, AuthenticationError> {
        let mut whole_at = self.queue.0.whole_at.subscribe();
        let gone = async {
            match client {
                Some(client) => client.closed().await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(gone);
        loop {
            whole_at.mark_unchanged();
            let start = self.queue.next_start();
            if start.is_none() {
                self.queue.advance();
            }
            tokio::select! {
                biased;
                turn = &mut self.answer => {
                    return turn.unwrap_or_else(|e| {
                        Err(AuthenticationError::CheckFailed(e.to_string()))
                    });
                }
                () = &mut gone => return Err(AuthenticationError::TooManyChecks(1)),
                _ = whole_at.changed() => {}
                () = tokio::time::sleep_until(start.unwrap_or_else(Instant::now)),
                    if start.is_some() => {}
            }
        }
    }
}

impl Turn {
    /// Run the check on the blocking pool. A stranger pays for it here, so a
    /// turn that ends in a ban instead of a hash costs the others no time.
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
        if self.stranger {
            self.queue.charge();
        }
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

    struct Refuse;
    impl PasswordValidator for Refuse {
        fn validate(_: &str, _: &str) -> Result<(), AuthenticationError> {
            Err(AuthenticationError::IncorrectCredentials)
        }
    }

    /// Wait for a turn, run a hash, and say when it was done.
    async fn check(waiting: Waiting) -> Result<Duration, AuthenticationError> {
        let started = Instant::now();
        let turn = waiting.turn(None).await?;
        let _ = turn.check::<Refuse>(String::new(), String::new()).await;
        Ok(started.elapsed())
    }

    fn waiting(queue: &HashQueue) -> (usize, usize) {
        let lines = queue.lines();
        (lines.known.waiting(), lines.strangers.waiting())
    }

    /// Run checks from as many addresses as the budget has.
    async fn spend(queue: &HashQueue) {
        for i in 0..queue.0.budget {
            let turn = queue.join(&format!("198.51.{i}.1"), false).expect("room");
            assert_eq!(check(turn).await, Ok(Duration::ZERO));
        }
    }

    #[tokio::test]
    async fn an_address_has_a_limited_number_of_places() {
        let queue = HashQueue::new(20);
        for known in [true, false] {
            let mut places: Vec<_> = (0..PER_ADDRESS)
                .map(|_| queue.join("busy", known).expect("a place"))
                .collect();
            assert_eq!(
                queue.join("busy", known).err(),
                Some(AuthenticationError::TooManyChecks(1))
            );
            assert!(queue.join("other", known).is_ok());
            places.pop();
            assert!(queue.join("busy", known).is_ok(), "a place is given back");
            drop(places);
            assert_eq!(waiting(&queue), (0, 0), "nothing is kept");
            assert!(queue.lines().running.is_none());
        }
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
        let queue = HashQueue::new(20);
        let checks = (0..10).map(|i| {
            let queue = queue.clone();
            async move {
                let place = queue.join(&format!("peer-{i}"), i % 3 == 0);
                let turn = place.expect("a place").turn(None).await.expect("a turn");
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

    /// Once the budget is spent the strangers get one check per pace, whoever
    /// they are, and a known address does not notice. A quiet minute, and the
    /// budget is whole again.
    #[tokio::test(start_paused = true)]
    async fn strangers_are_slowed_down_together_and_known_addresses_are_not() {
        let queue = HashQueue::new(20);
        spend(&queue).await;

        let strangers: Vec<_> = (0..3)
            .map(|i| queue.join(&format!("203.0.{i}.1"), false).expect("room"))
            .collect();
        let known = queue.join("192.0.2.1", true).expect("room");
        let (waited, at_once) = futures::join!(
            futures::future::join_all(strangers.into_iter().map(check)),
            check(known)
        );
        assert_eq!(at_once, Ok(Duration::ZERO));
        for (i, waited) in (1..).zip(waited) {
            let waited = waited.expect("a turn");
            let due = PACE * i;
            assert!(waited >= due && waited < due + PACE / 10, "{waited:?}");
        }

        tokio::time::sleep(PACE * 20).await;
        spend(&queue).await;
    }

    /// The operator is on a new device while one host keeps the line full from
    /// many addresses of its own network. They get a place, and the turn after
    /// that network's.
    #[tokio::test(start_paused = true)]
    async fn a_full_line_makes_room_for_another_network_and_serves_it_soon() {
        let queue = HashQueue::new(20);
        spend(&queue).await;
        let mut attack: Vec<_> = (0..STRANGERS_WAITING)
            .map(|i| {
                queue
                    .join(&format!("2001:db8::{i:x}"), false)
                    .expect("room")
            })
            .collect();
        assert_eq!(
            queue.join("2001:db8::ffff", false).err(),
            Some(AuthenticationError::TooManyChecks(3)),
            "that network has the whole line already"
        );

        let operator = queue.join("192.0.2.7", false).expect("a place");
        assert_eq!(waiting(&queue), (0, STRANGERS_WAITING), "it is still full");
        let newest = attack.pop().expect("twenty").turn(None).await;
        assert_eq!(newest.err(), Some(AuthenticationError::TooManyChecks(3)));

        let attack = futures::future::join_all(attack.into_iter().map(check));
        let (_, waited) = futures::join!(attack, check(operator));
        let waited = waited.expect("a turn");
        assert!(waited < PACE * 2 + PACE / 10, "{waited:?}");
    }

    /// In the same network the addresses share: one with several checks gives
    /// up its newest, and does not run them all first.
    #[tokio::test(start_paused = true)]
    async fn one_address_cannot_keep_the_line_from_its_neighbours() {
        let queue = HashQueue::new(20);
        spend(&queue).await;
        let greedy: Vec<_> = (0..STRANGERS_WAITING)
            .map(|i| {
                let place = queue.join(&format!("10.0.0.{}", i / PER_ADDRESS), false);
                place.expect("room")
            })
            .collect();
        let operator = queue.join("10.0.0.200", false).expect("a place");
        assert_eq!(waiting(&queue), (0, STRANGERS_WAITING));
        let greedy = futures::future::join_all(greedy.into_iter().map(check));
        let (greedy, waited) = futures::join!(greedy, check(operator));
        assert_eq!(greedy.iter().filter(|check| check.is_err()).count(), 1);
        let waited = waited.expect("a turn");
        assert!(waited < PACE * 4 + PACE / 10, "{waited:?}");
    }

    /// The lines do not grow with the number of addresses.
    #[tokio::test]
    async fn the_number_of_waiting_checks_is_bounded() {
        let queue = HashQueue::new(20);
        let _running = queue.join("192.0.2.1", true).expect("the turn");
        let mut places = Vec::new();
        for i in 0..200 {
            for known in [true, false] {
                places.extend(queue.join(&format!("10.0.{i}.1"), known));
            }
        }
        assert_eq!(waiting(&queue), (KNOWN_WAITING, STRANGERS_WAITING));
        assert_eq!(places.len(), KNOWN_WAITING + STRANGERS_WAITING);
        drop(places);
        assert_eq!(waiting(&queue), (0, 0));
    }

    /// Known addresses that never stop asking do not starve the strangers.
    #[tokio::test]
    async fn the_two_lines_alternate() {
        let queue = HashQueue::new(20);
        let running = queue.join("192.0.2.1", true).expect("the turn");
        let places: Vec<_> = [true, true, true, false, false]
            .into_iter()
            .map(|known| (known, queue.join("192.0.2.2", known).expect("room")))
            .collect();
        let order = Mutex::new(Vec::new());
        let order_of = &order;
        let checks = places.into_iter().map(|(known, place)| async move {
            let _turn = place.turn(None).await.expect("a turn");
            order_of.lock().unwrap().push(known);
        });
        futures::join!(futures::future::join_all(checks), async { drop(running) });
        assert_eq!(*order.lock().unwrap(), [false, true, false, true, true]);
    }

    /// The first of several checks from a new address was right. The rest do
    /// not wait as a stranger's any more.
    #[tokio::test(start_paused = true)]
    async fn a_correct_password_moves_what_waits_to_the_other_line() {
        let queue = HashQueue::new(1);
        spend(&queue).await;
        let places: Vec<_> = (0..4)
            .map(|_| queue.join("192.0.2.1", false).expect("room"))
            .collect();
        queue.now_known("192.0.2.1");
        for waited in futures::future::join_all(places.into_iter().map(check)).await {
            assert_eq!(waited, Ok(Duration::ZERO));
        }
    }

    /// A turn that ends in a ban runs no hash, and the next stranger does not
    /// wait for it.
    #[tokio::test(start_paused = true)]
    async fn a_turn_without_a_hash_is_not_charged() {
        let queue = HashQueue::new(1);
        for _ in 0..5 {
            drop(queue.join("192.0.2.1", false).unwrap().turn(None).await);
        }
        let next = queue.join("192.0.2.2", false).expect("room");
        assert_eq!(check(next).await, Ok(Duration::ZERO));
    }
}
