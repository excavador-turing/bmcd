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

//! The kernel's messages, from `/dev/kmsg`. One read gives one record:
//! `priority,sequence,microseconds,flags;message`, then lines that begin with
//! a space and hold `KEY=value`. See the kernel's
//! `Documentation/ABI/testing/dev-kmsg`.

use super::queue::{Queue, Record, Source, Value};
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::unix::pipe::Receiver;

/// More than the kernel's longest record.
const BUFFER: usize = 16 * 1024;
const MAX_FIELDS: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub struct Line {
    pub facility: u32,
    pub level: u8,
    pub sequence: u64,
    pub microseconds: u64,
    pub message: String,
    pub fields: Vec<(String, String)>,
}

/// The kernel writes a byte that is not printable as `\x0a`.
fn unescape(text: &[u8]) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let escaped = text[i..]
            .strip_prefix(b"\\x")
            .and_then(|rest| rest.get(..2))
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(text[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse(record: &[u8]) -> Option<Line> {
    let mut lines = record.split(|&b| b == b'\n');
    let first = lines.next()?;
    let semicolon = first.iter().position(|&b| b == b';')?;
    let head = std::str::from_utf8(&first[..semicolon]).ok()?;
    let mut head = head.split(',');
    let priority: u32 = head.next()?.parse().ok()?;
    let sequence = head.next()?.parse().ok()?;
    let microseconds = head.next()?.parse().ok()?;
    let fields = lines
        .filter_map(|line| line.strip_prefix(b" "))
        .filter_map(|line| {
            let equals = line.iter().position(|&b| b == b'=')?;
            Some((unescape(&line[..equals]), unescape(&line[equals + 1..])))
        })
        .take(MAX_FIELDS)
        .collect();
    Some(Line {
        facility: priority >> 3,
        level: (priority & 7) as u8,
        sequence,
        microseconds,
        message: unescape(&first[semicolon + 1..]),
        fields,
    })
}

impl Line {
    pub fn into_record(self) -> Record {
        // Syslog levels to OTLP severity numbers, as the OpenTelemetry log
        // data model maps them.
        let (severity, severity_text) = match self.level {
            0 => (21, "emerg"),
            1 => (19, "alert"),
            2 => (18, "crit"),
            3 => (17, "err"),
            4 => (13, "warning"),
            5 => (10, "notice"),
            6 => (9, "info"),
            _ => (5, "debug"),
        };
        let mut attributes = vec![(
            "kmsg.sequence".into(),
            Value::Int(i64::try_from(self.sequence).unwrap_or(i64::MAX)),
        )];
        for (key, value) in self.fields {
            let key = format!("kmsg.{}", key.to_ascii_lowercase());
            attributes.push((key.into(), Value::Str(value)));
        }
        Record {
            source: Source::Kernel,
            monotonic_ns: self.microseconds.saturating_mul(1000),
            severity,
            severity_text,
            body: self.message,
            attributes,
            drop_report: 0,
        }
    }
}

/// The sequence number of a kernel record.
pub fn sequence_of(record: &Record) -> Option<u64> {
    match record.attributes.first() {
        Some((key, Value::Int(n))) if record.source == Source::Kernel && key == "kmsg.sequence" => {
            u64::try_from(*n).ok()
        }
        _ => None,
    }
}

pub fn open(path: &Path) -> std::io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
}

/// Queues the kernel's records until the source ends.
///
/// `next` is one above the last sequence number seen since the daemon started,
/// so that a change of settings does not send the kernel's buffer again.
pub async fn read(file: File, queue: &Queue, next: &AtomicU64) -> std::io::Result<()> {
    // Not a pipe, but read the same way: wait until readable, then read. The
    // file is non-blocking already.
    let source = Receiver::from_file_unchecked(file)?;
    let mut buffer = vec![0; BUFFER];
    // The sequence number that should come now, once one has been read.
    let mut expected = None;
    let mut since_yield = 0;
    loop {
        // The kernel keeps its own ring of records, so there is no hurry:
        // nothing is read that the queue has no comfortable room for. What
        // the kernel overwrites meanwhile shows as a gap and is counted.
        while queue.is_crowded() {
            queue.room.notified().await;
        }
        source.readable().await?;
        let length = match source.try_read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(length) => length,
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            // The kernel overwrote records before they were read. The next
            // sequence number says how many.
            Err(e) if e.kind() == ErrorKind::BrokenPipe => continue,
            // A record longer than the buffer. It is skipped.
            Err(e) if e.kind() == ErrorKind::InvalidInput => continue,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };

        // Records can be ready for a long time; let the other tasks run.
        since_yield += 1;
        if since_yield == 16 {
            since_yield = 0;
            tokio::task::yield_now().await;
        }
        let Some(line) = parse(&buffer[..length]) else {
            continue;
        };
        let seen = next.load(Ordering::Relaxed);
        if let Some(expected) = expected {
            // A gap below `seen` was counted when it was first met.
            let lost = line.sequence.saturating_sub(seen.max(expected));
            if lost > 0 {
                queue.lost(lost);
            }
        }
        expected = Some(line.sequence + 1);
        if line.sequence < seen {
            continue;
        }
        next.store(line.sequence + 1, Ordering::Relaxed);
        // Facility 0 is the kernel; other programs can write here too.
        if line.facility == 0 {
            queue.push(line.into_record());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn real_records_are_read() {
        let line =
            parse(b"6,339,5140900,-;NET: Registered PF_INET6 protocol family\n").expect("a record");
        assert_eq!(
            (line.facility, line.level, line.sequence, line.microseconds),
            (0, 6, 339, 5_140_900)
        );
        assert_eq!(line.message, "NET: Registered PF_INET6 protocol family");
        assert!(line.fields.is_empty());

        // With continuation lines, more header fields and escapes.
        let line = parse(
            b"4,1201,93784000,c,caller=T1;sunxi-mmc 1c0f000.mmc: tab\\x09here; a=b\n \
              SUBSYSTEM=platform\n DEVICE=+platform:1c0f000.mmc\n",
        )
        .expect("a record");
        assert_eq!(line.message, "sunxi-mmc 1c0f000.mmc: tab\there; a=b");
        assert_eq!(
            line.fields,
            [
                ("SUBSYSTEM".to_string(), "platform".to_string()),
                ("DEVICE".to_string(), "+platform:1c0f000.mmc".to_string())
            ]
        );
        let record = line.into_record();
        assert_eq!((record.severity, record.severity_text), (13, "warning"));
        assert_eq!(record.monotonic_ns, 93_784_000_000);
        assert!(record
            .attributes
            .contains(&("kmsg.subsystem".into(), Value::Str("platform".to_string()))));

        // Facility 3, a daemon writing to the kernel's buffer.
        assert_eq!(
            parse(b"30,7,1,-;init: hello").expect("a record").facility,
            3
        );
        for bad in [&b""[..], b"no semicolon", b"x,1,2,-;m", b"6;m", b"\\x"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(unescape(b"a\\x"), "a\\x");
    }

    /// A buffer far larger than the queue is read through without a loss, at
    /// the pace at which the queue is emptied.
    #[tokio::test]
    async fn the_reader_waits_for_room_and_drops_nothing() {
        use crate::app::otlp::queue::MAX_RECORDS;
        const COUNT: u64 = 3000;
        let queue = std::sync::Arc::new(Queue::default());
        queue.enable();
        let (to, from) = UnixDatagram::pair().expect("sockets");
        from.set_nonblocking(true).expect("nonblocking");
        std::thread::spawn(move || {
            for sequence in 0..COUNT {
                to.send(format!("6,{sequence},1,-;m{sequence}").as_bytes())
                    .expect("send");
            }
            to.send(b"").expect("end");
        });
        let reader = tokio::spawn({
            let queue = queue.clone();
            async move {
                let file = File::from(std::os::fd::OwnedFd::from(from));
                read(file, &queue, &AtomicU64::new(0)).await
            }
        });
        // The consumer starts late, as a slow server would.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(queue.len(), MAX_RECORDS / 2 + 1);
        let mut got = Vec::new();
        while got.len() < COUNT as usize {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            assert!(queue.len() <= MAX_RECORDS / 2 + 1);
            got.extend(queue.take_batch().0.into_iter().map(|r| r.body));
        }
        reader.await.expect("joined").expect("read");
        assert!(got.iter().enumerate().all(|(i, m)| *m == format!("m{i}")));
        assert_eq!(queue.dropped(), 0);
    }

    /// A datagram socket gives one record per read, as `/dev/kmsg` does.
    #[tokio::test]
    async fn gaps_are_counted_and_nothing_is_read_twice() {
        let queue = Queue::default();
        queue.enable();
        let next = AtomicU64::new(0);
        for round in [&[10u64, 11, 15][..], &[11, 15, 16]] {
            let (to, from) = UnixDatagram::pair().expect("sockets");
            from.set_nonblocking(true).expect("nonblocking");
            for sequence in round {
                to.send(format!("6,{sequence},1,-;m{sequence}").as_bytes())
                    .expect("send");
            }
            to.send(b"").expect("end");
            let file = File::from(std::os::fd::OwnedFd::from(from));
            read(file, &queue, &next).await.expect("read");
        }
        let bodies: Vec<_> = queue.take_batch().0.into_iter().map(|r| r.body).collect();
        assert_eq!(bodies, ["m10", "m11", "m15", "m16"]);
        // 12, 13 and 14, once.
        assert_eq!(queue.dropped(), 3);
    }
}
