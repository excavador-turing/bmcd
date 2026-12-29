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

//! The records waiting to be sent. Bounded in number and in bytes: when it is
//! full the oldest record goes, and is counted.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tokio::sync::Notify;

pub const MAX_RECORDS: usize = 1000;
pub const MAX_BYTES: usize = 512 * 1024;
pub const MAX_RECORD: usize = 8 * 1024;
pub const BATCH_RECORDS: usize = 100;
pub const BATCH_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
    Double(f64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Daemon,
    Kernel,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub source: Source,
    /// `CLOCK_MONOTONIC`. It becomes wall time when the record is sent, so a
    /// record from before the clock was set still gets the right time.
    pub monotonic_ns: u64,
    /// The OTLP `SeverityNumber`.
    pub severity: u8,
    pub severity_text: &'static str,
    pub body: String,
    pub attributes: Vec<(Cow<'static, str>, Value)>,
    /// Above zero for the record that reports this many dropped records.
    pub drop_report: u64,
}

impl Record {
    /// An audit line. Its target is the first attribute, which `fit` keeps
    /// the longest and no field of an event can precede.
    pub fn is_audit(&self) -> bool {
        self.source == Source::Daemon
            && matches!(
                self.attributes.first(),
                Some((key, Value::Str(target))) if key == "target" && target == "audit"
            )
    }

    /// Roughly the memory that the record holds.
    pub fn size(&self) -> usize {
        let attributes: usize = self
            .attributes
            .iter()
            .map(|(key, value)| {
                std::mem::size_of::<(Cow<'static, str>, Value)>()
                    + key.len()
                    + match value {
                        Value::Str(s) => s.len(),
                        _ => 0,
                    }
            })
            .sum();
        std::mem::size_of::<Record>() + self.body.len() + attributes
    }

    /// Cuts the body, then drops attributes, until the record is small enough.
    fn fit(&mut self, limit: usize) {
        let excess = self.size().saturating_sub(limit);
        if excess > 0 {
            let length = self.body.len().saturating_sub(excess);
            truncate(&mut self.body, length);
        }
        while self.size() > limit && self.attributes.pop().is_some() {}
        self.body.shrink_to_fit();
    }
}

/// Cuts at a character boundary.
fn truncate(text: &mut String, mut length: usize) {
    if length >= text.len() {
        return;
    }
    while !text.is_char_boundary(length) {
        length -= 1;
    }
    text.truncate(length);
}

fn clock_ns(clock: nix::time::ClockId) -> u64 {
    nix::time::clock_gettime(clock).map_or(0, |time| {
        let since = std::time::Duration::from(time);
        u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
    })
}

pub fn monotonic_ns() -> u64 {
    clock_ns(nix::time::ClockId::CLOCK_MONOTONIC)
}

/// What to add to a monotonic time to get the time since 1970.
pub fn wall_offset_ns() -> u64 {
    clock_ns(nix::time::ClockId::CLOCK_REALTIME).saturating_sub(monotonic_ns())
}

#[derive(Default)]
struct Inner {
    records: VecDeque<Record>,
    bytes: usize,
    /// Since the daemon started.
    dropped: u64,
    /// Dropped and not yet reported to the collector.
    unreported: u64,
}

impl Inner {
    fn lose(&mut self, record: &Record) {
        if record.drop_report > 0 {
            self.unreported += record.drop_report;
        } else {
            self.dropped += 1;
            self.unreported += 1;
        }
    }

    /// The oldest goes, and an audit line only when nothing else is left:
    /// lines that a stranger can cause must not push out the audit.
    fn trim(&mut self) {
        while self.records.len() > MAX_RECORDS || self.bytes > MAX_BYTES {
            let victim = self.records.iter().position(|r| !r.is_audit());
            let Some(oldest) = self.records.remove(victim.unwrap_or(0)) else {
                break;
            };
            self.bytes -= oldest.size();
            self.lose(&oldest);
        }
    }
}

/// Holds nothing on the heap while it is off.
#[derive(Default)]
pub struct Queue {
    on: AtomicBool,
    inner: Mutex<Inner>,
    /// A full batch is waiting.
    pub batch_ready: Notify,
    /// Records were taken out.
    pub room: Notify,
}

/// The queue that the daemon's log layer writes to.
pub fn global() -> Arc<Queue> {
    static QUEUE: OnceLock<Arc<Queue>> = OnceLock::new();
    QUEUE.get_or_init(Arc::default).clone()
}

impl Queue {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    pub fn enable(&self) {
        let _inner = self.inner();
        self.on.store(true, Ordering::Relaxed);
    }

    /// Stops taking records and frees the ones held.
    pub fn disable(&self) {
        let mut inner = self.inner();
        self.on.store(false, Ordering::Relaxed);
        inner.records = VecDeque::new();
        inner.bytes = 0;
        inner.unreported = 0;
        drop(inner);
        self.room.notify_one();
    }

    /// More than half of a limit is used. A source that can wait, waits.
    pub fn is_crowded(&self) -> bool {
        let inner = self.inner();
        inner.records.len() > MAX_RECORDS / 2 || inner.bytes > MAX_BYTES / 2
    }

    pub fn push(&self, mut record: Record) {
        if !self.is_on() {
            return;
        }
        record.fit(MAX_RECORD);
        let mut inner = self.inner();
        if !self.is_on() {
            return;
        }
        inner.bytes += record.size();
        inner.records.push_back(record);
        inner.trim();
        let full = inner.records.len() >= BATCH_RECORDS || inner.bytes >= BATCH_BYTES;
        drop(inner);
        if full {
            self.batch_ready.notify_one();
        }
    }

    /// The oldest records, and whether a limit left some behind.
    pub fn take_batch(&self) -> (Vec<Record>, bool) {
        let mut inner = self.inner();
        let mut batch = Vec::new();
        let mut bytes = 0;
        while batch.len() < BATCH_RECORDS {
            let Some(next) = inner.records.front() else {
                break;
            };
            let size = next.size();
            if bytes + size > BATCH_BYTES {
                break;
            }
            bytes += size;
            batch.extend(inner.records.pop_front());
        }
        inner.bytes -= bytes;
        let more = !inner.records.is_empty();
        drop(inner);
        self.room.notify_one();
        (batch, more)
    }

    /// The oldest audit lines, up to one batch: what is sent first when there
    /// is time for little.
    pub fn take_audit(&self) -> Vec<Record> {
        let mut inner = self.inner();
        let mut audit = Vec::new();
        let mut bytes = 0;
        let mut i = 0;
        while i < inner.records.len() && audit.len() < BATCH_RECORDS {
            let record = &inner.records[i];
            if record.is_audit() && bytes + record.size() <= BATCH_BYTES {
                bytes += record.size();
                audit.extend(inner.records.remove(i));
            } else {
                i += 1;
            }
        }
        inner.bytes -= bytes;
        audit
    }

    /// Puts back a batch that could not be sent, as the oldest records.
    pub fn requeue(&self, batch: Vec<Record>) {
        let mut inner = self.inner();
        if !self.is_on() {
            return;
        }
        for record in batch.into_iter().rev() {
            inner.bytes += record.size();
            inner.records.push_front(record);
        }
        inner.trim();
    }

    /// Counts a batch that the collector refused.
    pub fn refused(&self, batch: &[Record]) {
        let mut inner = self.inner();
        for record in batch {
            inner.lose(record);
        }
    }

    /// Counts records that were lost before they got here.
    pub fn lost(&self, count: u64) {
        let mut inner = self.inner();
        inner.dropped += count;
        inner.unreported += count;
    }

    /// Queues one record that says how many were dropped, if any were.
    pub fn report_drops(&self) {
        let count = std::mem::take(&mut self.inner().unreported);
        if count == 0 {
            return;
        }
        self.push(Record {
            source: Source::Daemon,
            monotonic_ns: monotonic_ns(),
            severity: 13,
            severity_text: "WARN",
            body: format!("{count} log records were dropped"),
            attributes: vec![(
                "otlp.dropped".into(),
                Value::Int(i64::try_from(count).unwrap_or(i64::MAX)),
            )],
            drop_report: count,
        });
    }

    pub fn len(&self) -> usize {
        self.inner().records.len()
    }

    pub fn dropped(&self) -> u64 {
        self.inner().dropped
    }

    #[cfg(test)]
    pub fn footprint(&self) -> (usize, usize, usize) {
        let inner = self.inner();
        (inner.records.len(), inner.bytes, inner.records.capacity())
    }
}

#[cfg(test)]
pub(crate) fn record(body: &str) -> Record {
    Record {
        source: Source::Daemon,
        monotonic_ns: 1,
        severity: 9,
        severity_text: "INFO",
        body: body.to_string(),
        attributes: Vec::new(),
        drop_report: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Queue {
        let queue = Queue::default();
        queue.enable();
        queue
    }

    #[test]
    fn off_holds_nothing() {
        let queue = Queue::default();
        queue.push(record("x"));
        assert_eq!(queue.footprint(), (0, 0, 0));
        queue.enable();
        queue.push(record("x"));
        assert_eq!(queue.len(), 1);
        queue.disable();
        assert_eq!(queue.footprint(), (0, 0, 0));
    }

    #[test]
    fn the_oldest_goes_at_the_record_limit() {
        let queue = on();
        for i in 0..MAX_RECORDS + 3 {
            queue.push(record(&i.to_string()));
        }
        assert_eq!(queue.len(), MAX_RECORDS);
        assert_eq!(queue.dropped(), 3);
        let (batch, more) = queue.take_batch();
        assert_eq!(batch.len(), BATCH_RECORDS);
        assert!(more);
        assert_eq!(batch[0].body, "3");
    }

    #[test]
    fn the_byte_limit_holds_and_one_record_is_cut() {
        let queue = on();
        for _ in 0..200 {
            // Two-byte characters: the cut is at a boundary.
            queue.push(record(&"é".repeat(20_000)));
        }
        let (held, bytes, _) = queue.footprint();
        assert!(bytes <= MAX_BYTES, "{bytes}");
        assert!(held < 100, "{held}");
        assert_eq!(queue.dropped() as usize, 200 - held);
        let (batch, more) = queue.take_batch();
        assert!(more);
        assert!(batch.iter().map(Record::size).sum::<usize>() <= BATCH_BYTES);
        assert!(batch[0].size() <= MAX_RECORD);
        assert!(batch[0].body.len() > MAX_RECORD / 2);

        let mut big = record("");
        big.attributes = (0..100)
            .map(|_| ("k".into(), Value::Str("v".repeat(1000))))
            .collect();
        big.fit(MAX_RECORD);
        assert!(big.size() <= MAX_RECORD);
    }

    fn audit(body: &str) -> Record {
        let mut audit = record(body);
        audit.attributes = vec![("target".into(), Value::Str("audit".into()))];
        audit
    }

    #[test]
    fn audit_lines_are_the_last_to_go() {
        let queue = on();
        queue.push(audit("first"));
        for i in 0..MAX_RECORDS * 2 {
            queue.push(record(&i.to_string()));
        }
        queue.push(audit("second"));
        assert_eq!(queue.len(), MAX_RECORDS);
        let taken: Vec<_> = queue.take_audit().into_iter().map(|r| r.body).collect();
        assert_eq!(taken, ["first", "second"]);

        for i in 0..MAX_RECORDS + 1 {
            queue.push(audit(&i.to_string()));
        }
        let (batch, _) = queue.take_batch();
        assert!(batch.iter().all(Record::is_audit));
        assert_eq!(batch[0].body, "1", "among audit lines the oldest goes");
    }

    #[test]
    fn a_batch_put_back_is_the_oldest_again() {
        let queue = on();
        queue.push(record("a"));
        queue.push(record("b"));
        let (batch, _) = queue.take_batch();
        queue.push(record("c"));
        queue.requeue(batch);
        let bodies: Vec<_> = queue.take_batch().0.into_iter().map(|r| r.body).collect();
        assert_eq!(bodies, ["a", "b", "c"]);
        assert_eq!(queue.dropped(), 0);
    }

    #[test]
    fn drops_are_reported_once_and_a_lost_report_keeps_its_count() {
        let queue = on();
        queue.lost(5);
        queue.report_drops();
        queue.report_drops();
        let (batch, _) = queue.take_batch();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].body, "5 log records were dropped");

        queue.refused(&batch);
        assert_eq!(queue.dropped(), 5, "the report itself is not counted");
        queue.report_drops();
        assert_eq!(queue.take_batch().0[0].drop_report, 5);
    }
}
