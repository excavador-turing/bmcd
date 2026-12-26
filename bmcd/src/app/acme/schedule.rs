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

//! When to renew, and how long to wait after a failure.

use std::time::Duration;

const FIRST_WAIT: u64 = 60;
const LONGEST_WAIT: u64 = 3600;
const SHORTEST_WAIT: u64 = 30;
/// However long the CA asks for, the board comes back within a day.
const LONGEST_RETRY_AFTER: Duration = Duration::from_secs(24 * 3600);

/// Two thirds into the lifetime, plus up to 5% of it, so boards issued
/// together do not come back together. Unix seconds.
///
/// `seed` spreads the 5%. It comes from the certificate, so the time does not
/// move each time it is computed.
pub fn renew_at(not_before: i64, not_after: i64, seed: u16) -> i64 {
    let lifetime = not_after.saturating_sub(not_before).max(0);
    let jitter = (lifetime / 20).saturating_mul(i64::from(seed)) / i64::from(u16::MAX);
    not_before
        .saturating_add(lifetime / 3 * 2)
        .saturating_add(jitter)
}

/// The wait after `failures` failures in a row: one minute, doubling, at most
/// one hour, and at most a tenth of a short certificate's life. A CA that
/// asked for longer gets it.
///
/// The tenth has a floor, so a short certificate does not mean a request
/// every few seconds: a minute, or a sixth of the life when that is less (a
/// certificate is due a third of its life before it ends, so two tries fit),
/// and never under 30 s.
pub fn wait_after(failures: u32, lifetime: Option<i64>, retry_after: Option<Duration>) -> Duration {
    let doubled = FIRST_WAIT << failures.saturating_sub(1).min(10);
    let cap = lifetime
        .and_then(|l| u64::try_from(l).ok())
        .map_or(LONGEST_WAIT, |l| {
            (l / 10).max((l / 6).clamp(SHORTEST_WAIT, FIRST_WAIT))
        })
        .min(LONGEST_WAIT);
    let ours = Duration::from_secs(doubled.min(cap));
    ours.max(retry_after.unwrap_or_default().min(LONGEST_RETRY_AFTER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_is_at_two_thirds_of_any_lifetime() {
        for lifetime in [600, 24 * 3600, 90 * 24 * 3600] {
            let start = 1_700_000_000;
            let earliest = renew_at(start, start + lifetime, 0);
            let latest = renew_at(start, start + lifetime, u16::MAX);
            assert_eq!(earliest, start + lifetime / 3 * 2);
            assert_eq!(latest, earliest + lifetime / 20);
            assert!(latest < start + lifetime);
        }
        assert_eq!(renew_at(100, 50, u16::MAX), 100);
    }

    #[test]
    fn the_wait_doubles_to_an_hour() {
        let seconds: Vec<u64> = (1..=9)
            .map(|n| wait_after(n, None, None).as_secs())
            .collect();
        assert_eq!(seconds, [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600]);
        assert_eq!(wait_after(u32::MAX, None, None).as_secs(), 3600);
    }

    #[test]
    fn a_short_certificate_caps_the_wait_at_a_tenth_of_its_life() {
        assert_eq!(wait_after(8, Some(600), None).as_secs(), 60);
        assert_eq!(wait_after(1, Some(300), None).as_secs(), 50);
        assert_eq!(wait_after(8, Some(24 * 3600), None).as_secs(), 3600);
    }

    /// However short the certificate, a failing CA is not asked every few
    /// seconds; and one of a few minutes still has time for two tries.
    #[test]
    fn the_wait_has_a_floor() {
        let cap = |lifetime| wait_after(8, Some(lifetime), None).as_secs();
        assert_eq!(wait_after(1, Some(0), None).as_secs(), 30);
        assert_eq!(cap(6), 30);
        assert_eq!(cap(180), 30);
        assert_eq!(cap(360), 60);
    }

    #[test]
    fn a_longer_retry_after_is_honoured_up_to_a_day() {
        let ask = |s| wait_after(1, None, Some(Duration::from_secs(s))).as_secs();
        assert_eq!(ask(7200), 7200);
        assert_eq!(ask(1), 60);
        assert_eq!(ask(u64::MAX), 24 * 3600);
    }
}
