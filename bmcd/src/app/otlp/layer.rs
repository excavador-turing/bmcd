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

//! The daemon's own `tracing` events, into the queue.
//!
//! Sending logs must not make logs to send. Nothing from this module or from
//! the HTTP and TLS stack is queued, and nothing at all that is logged while
//! the exporter's own code runs.

use super::queue::{monotonic_ns, Queue, Record, Source, Value};
use std::borrow::Cow;
use std::fmt::Write;
use std::future::Future;
use std::sync::Arc;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{layer::Context, EnvFilter, Layer};

/// The body and the attributes together fit in one record.
const MAX_BODY: usize = 6 * 1024;
const MAX_ATTRIBUTE_BYTES: usize = 1536;
const MAX_ATTRIBUTES: usize = 24;

/// Targets that never enter the queue, each with what is below it.
const EXCLUDED: &[&str] = &[
    "bmcd::app::otlp",
    "reqwest",
    "hyper",
    "hyper_util",
    "hyper_tls",
    "h2",
    "native_tls",
    "openssl",
    "tokio_native_tls",
    "mio",
    "want",
];

tokio::task_local! {
    static SENDING: ();
}

/// Runs `future` with nothing that it logs going into the queue.
pub fn quietly<F: Future>(future: F) -> impl Future<Output = F::Output> {
    SENDING.scope((), future)
}

fn excluded(target: &str) -> bool {
    EXCLUDED.iter().any(|prefix| {
        target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
    })
}

/// The layer for the daemon's logger: what `directive` lets through, and the
/// audit lines whatever it says.
pub fn layer<S>(directive: &str) -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    QueueLayer(super::queue::global())
        .with_filter(EnvFilter::builder().parse_lossy(format!("{directive},audit=info")))
}

pub struct QueueLayer(pub Arc<Queue>);

impl<S: Subscriber> Layer<S> for QueueLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if !self.0.is_on() || SENDING.try_with(|_| ()).is_ok() {
            return;
        }
        let metadata = event.metadata();
        if excluded(metadata.target()) {
            return;
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        // A record of the `log` crate carries its target as a field.
        let target = fields
            .log_target
            .take()
            .unwrap_or_else(|| metadata.target().to_string());
        if excluded(&target) {
            return;
        }
        let (severity, severity_text) = match *metadata.level() {
            Level::TRACE => (1, "TRACE"),
            Level::DEBUG => (5, "DEBUG"),
            Level::INFO => (9, "INFO"),
            Level::WARN => (13, "WARN"),
            Level::ERROR => (17, "ERROR"),
        };
        let mut attributes = fields.attributes;
        // First: see `Record::is_audit`.
        attributes.insert(0, ("target".into(), Value::Str(target)));
        self.0.push(Record {
            source: Source::Daemon,
            monotonic_ns: monotonic_ns(),
            severity,
            severity_text,
            body: fields.body,
            attributes,
            drop_report: 0,
        });
    }
}

#[derive(Default)]
struct Fields {
    body: String,
    attributes: Vec<(Cow<'static, str>, Value)>,
    attribute_bytes: usize,
    log_target: Option<String>,
}

/// Stops formatting at the limit, so a huge value is never built.
struct Bounded {
    text: String,
    limit: usize,
}

impl Write for Bounded {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = self.limit - self.text.len();
        if s.len() <= room {
            self.text.push_str(s);
            return Ok(());
        }
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&s[..end]);
        self.limit = self.text.len();
        Err(std::fmt::Error)
    }
}

impl Fields {
    fn room(&self) -> usize {
        if self.attributes.len() >= MAX_ATTRIBUTES {
            0
        } else {
            MAX_ATTRIBUTE_BYTES.saturating_sub(self.attribute_bytes)
        }
    }

    fn add(&mut self, field: &Field, value: Value) {
        let name = field.name();
        if name.starts_with("log.") || self.room() <= name.len() {
            return;
        }
        self.attribute_bytes += name.len()
            + match &value {
                Value::Str(s) => s.len(),
                _ => 8,
            };
        self.attributes.push((name.into(), value));
    }

    fn text(&mut self, field: &Field, value: std::fmt::Arguments<'_>) {
        let limit = match field.name() {
            "message" => MAX_BODY,
            "log.target" => 128,
            name => self.room().saturating_sub(name.len()),
        };
        let mut out = Bounded {
            text: String::new(),
            limit,
        };
        // An error only says that the limit cut it.
        let _ = out.write_fmt(value);
        match field.name() {
            "message" => self.body = out.text,
            "log.target" => self.log_target = Some(out.text),
            _ => self.add(field, Value::Str(out.text)),
        }
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.text(field, format_args!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.text(field, format_args!("{value}"));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.add(field, Value::Bool(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.add(field, Value::Int(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match i64::try_from(value) {
            Ok(value) => self.add(field, Value::Int(value)),
            Err(_) => self.text(field, format_args!("{value}")),
        }
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.add(field, Value::Double(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    fn captured(events: impl FnOnce()) -> Vec<Record> {
        let queue = Arc::new(Queue::default());
        queue.enable();
        let subscriber = tracing_subscriber::registry().with(QueueLayer(queue.clone()));
        // A second dispatcher keeps callsites from being cached as unused.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        tracing::subscriber::with_default(subscriber, events);
        queue.take_batch().0
    }

    #[test]
    fn an_event_becomes_a_record() {
        let records = captured(|| {
            tracing::warn!(target: "bmcd::hal", node = 2, on = true, why = "heat", "node went off");
            tracing::info!(target: "audit", actor = "root", "power by root");
        });
        assert_eq!(records.len(), 2);
        let first = &records[0];
        assert_eq!((first.severity, first.severity_text), (13, "WARN"));
        assert_eq!(first.body, "node went off");
        for expected in [
            ("node".into(), Value::Int(2)),
            ("on".into(), Value::Bool(true)),
            ("why".into(), Value::Str("heat".into())),
            ("target".into(), Value::Str("bmcd::hal".into())),
        ] {
            assert!(first.attributes.contains(&expected), "{expected:?}");
        }
        assert_eq!(records[1].body, "power by root");
        assert!(records[1].is_audit() && !first.is_audit());
        let audit = ("target".into(), Value::Str("audit".into()));
        assert!(records[1].attributes.contains(&audit));
    }

    /// The HTTP stack and this module never feed the queue, nor does anything
    /// logged while the exporter runs.
    #[test]
    fn no_feedback_loop() {
        let records = captured(|| {
            tracing::error!("from this module");
            tracing::error!(target: "bmcd::app::otlp::exporter", "from the exporter");
            tracing::error!(target: "reqwest::connect", "connect");
            tracing::error!(target: "hyper::proto::h1", "parse");
            tracing::error!(target: "hyper_util::client", "pool");
            tracing::error!(target: "h2::codec", "frame");
            tracing::error!(target: "native_tls", "tls");
            tracing::error!(target: "openssl::ssl", "ssl");
            futures::executor::block_on(quietly(async {
                tracing::error!(target: "bmcd::utils", "while sending");
            }));
            tracing::error!(target: "h2load", "not h2");
        });
        let bodies: Vec<_> = records.iter().map(|r| r.body.as_str()).collect();
        assert_eq!(bodies, ["not h2"]);
    }

    #[test]
    fn a_huge_event_is_cut_while_it_is_formatted() {
        let huge = "x".repeat(100_000);
        let records = captured(|| {
            tracing::info!(target: "test", a = %huge, b = %huge, c = 1, "{huge}");
        });
        assert_eq!(records[0].body.len(), MAX_BODY);
        assert!(records[0].size() <= super::super::queue::MAX_RECORD);
    }
}
