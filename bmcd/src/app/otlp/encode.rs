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

//! The few protobuf messages of an OTLP log export, written by hand so that no
//! protobuf or OpenTelemetry crate is in the binary.
//!
//! Field numbers are those of
//! <https://github.com/open-telemetry/opentelemetry-proto>, directory
//! `opentelemetry/proto`: `collector/logs/v1/logs_service.proto`,
//! `logs/v1/logs.proto`, `resource/v1/resource.proto` and
//! `common/v1/common.proto`.

use super::queue::{Record, Source, Value};

/// What is said once about where the records of one source come from.
pub struct Resource {
    pub attributes: Vec<(&'static str, String)>,
    pub scope: &'static str,
}

const VARINT: u64 = 0;
const FIXED64: u64 = 1;
const LENGTH: u64 = 2;

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn tag(out: &mut Vec<u8>, field: u64, wire: u64) {
    varint(out, (field << 3) | wire);
}

fn bytes(out: &mut Vec<u8>, field: u64, value: &[u8]) {
    tag(out, field, LENGTH);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn fixed64(out: &mut Vec<u8>, field: u64, value: u64) {
    tag(out, field, FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn message(out: &mut Vec<u8>, field: u64, write: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    write(&mut inner);
    bytes(out, field, &inner);
}

/// `AnyValue`. It is a `oneof`, so a zero or an empty string is written too.
fn any_string(out: &mut Vec<u8>, value: &str) {
    bytes(out, 1, value.as_bytes());
}

fn any(out: &mut Vec<u8>, value: &Value) {
    match value {
        Value::Str(s) => any_string(out, s),
        Value::Bool(b) => {
            tag(out, 2, VARINT);
            varint(out, u64::from(*b));
        }
        Value::Int(i) => {
            tag(out, 3, VARINT);
            varint(out, *i as u64);
        }
        Value::Double(d) => fixed64(out, 4, d.to_bits()),
    }
}

/// `LogRecord`.
fn log_record(out: &mut Vec<u8>, record: &Record, wall_offset_ns: u64) {
    let time = record.monotonic_ns.saturating_add(wall_offset_ns);
    fixed64(out, 1, time);
    tag(out, 2, VARINT);
    varint(out, u64::from(record.severity));
    bytes(out, 3, record.severity_text.as_bytes());
    message(out, 5, |body| any_string(body, &record.body));
    for (key, value) in &record.attributes {
        message(out, 6, |kv| {
            bytes(kv, 1, key.as_bytes());
            message(kv, 2, |v| any(v, value));
        });
    }
    fixed64(out, 11, time);
}

/// `ExportLogsServiceRequest`: one `ResourceLogs` for each source that has
/// records.
pub fn request(
    records: &[Record],
    wall_offset_ns: u64,
    resource: impl Fn(Source) -> Resource,
) -> Vec<u8> {
    let mut out = Vec::new();
    for source in [Source::Daemon, Source::Kernel] {
        let mut records = records.iter().filter(|r| r.source == source).peekable();
        if records.peek().is_none() {
            continue;
        }
        let resource = resource(source);
        message(&mut out, 1, |resource_logs| {
            message(resource_logs, 1, |r| {
                for (key, value) in &resource.attributes {
                    message(r, 1, |kv| {
                        bytes(kv, 1, key.as_bytes());
                        message(kv, 2, |v| any_string(v, value));
                    });
                }
            });
            message(resource_logs, 2, |scope_logs| {
                message(scope_logs, 1, |scope| {
                    bytes(scope, 1, resource.scope.as_bytes());
                    bytes(scope, 2, env!("CARGO_PKG_VERSION").as_bytes());
                });
                for record in records {
                    message(scope_logs, 2, |r| log_record(r, record, wall_offset_ns));
                }
            });
        });
    }
    out
}

/// Reads back what `request` wrote, for the tests.
#[cfg(test)]
pub mod decode {
    #[derive(Debug, Clone, PartialEq)]
    pub enum Field {
        Varint(u64),
        Fixed64(u64),
        Bytes(Vec<u8>),
    }

    fn varint(input: &mut &[u8]) -> u64 {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = input.split_first().expect("a whole varint");
            *input = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                break;
            }
        }
        value
    }

    pub fn fields(mut input: &[u8]) -> Vec<(u64, Field)> {
        let mut out = Vec::new();
        while !input.is_empty() {
            let tag = varint(&mut input);
            let field = match tag & 7 {
                0 => Field::Varint(varint(&mut input)),
                1 => {
                    let (value, rest) = input.split_at(8);
                    input = rest;
                    Field::Fixed64(u64::from_le_bytes(value.try_into().expect("8 bytes")))
                }
                2 => {
                    let length = varint(&mut input) as usize;
                    let (value, rest) = input.split_at(length);
                    input = rest;
                    Field::Bytes(value.to_vec())
                }
                wire => panic!("wire type {wire}"),
            };
            out.push((tag >> 3, field));
        }
        out
    }

    pub fn all(input: &[u8], number: u64) -> Vec<Vec<u8>> {
        fields(input)
            .into_iter()
            .filter(|(n, _)| *n == number)
            .map(|(_, field)| match field {
                Field::Bytes(b) => b,
                other => panic!("field {number} is {other:?}"),
            })
            .collect()
    }

    pub fn one(input: &[u8], number: u64) -> Vec<u8> {
        let mut found = all(input, number);
        assert_eq!(found.len(), 1, "field {number}");
        found.remove(0)
    }

    pub fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).expect("UTF-8")
    }

    /// `KeyValue`s as `key=value`.
    pub fn key_values(input: &[u8], number: u64) -> Vec<String> {
        all(input, number)
            .iter()
            .map(|kv| {
                let value = fields(&one(kv, 2)).remove(0);
                let value = match value {
                    (1, Field::Bytes(b)) => text(b),
                    (2, Field::Varint(v)) => (v != 0).to_string(),
                    (3, Field::Varint(v)) => (v as i64).to_string(),
                    (4, Field::Fixed64(v)) => f64::from_bits(v).to_string(),
                    other => panic!("{other:?}"),
                };
                format!("{}={value}", text(one(kv, 1)))
            })
            .collect()
    }

    /// The bodies of every record of a request.
    pub fn bodies(request: &[u8]) -> Vec<String> {
        all(request, 1)
            .iter()
            .flat_map(|resource_logs| all(resource_logs, 2))
            .flat_map(|scope_logs| all(&scope_logs, 2))
            .map(|record| text(one(&one(&record, 5), 1)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::decode::*;
    use super::*;
    use crate::app::otlp::queue::record;

    fn resource(source: Source) -> Resource {
        let name = match source {
            Source::Daemon => "bmcd",
            Source::Kernel => "kernel",
        };
        Resource {
            attributes: vec![("service.name", name.to_string())],
            scope: name,
        }
    }

    #[test]
    fn a_request_reads_back() {
        let mut daemon = record("hello");
        daemon.monotonic_ns = 5;
        daemon.attributes = vec![
            ("text".into(), Value::Str(String::new())),
            ("flag".into(), Value::Bool(false)),
            ("count".into(), Value::Int(-1)),
            ("ratio".into(), Value::Double(0.5)),
        ];
        let mut kernel = record(&"k".repeat(300));
        kernel.source = Source::Kernel;
        kernel.severity = 17;
        kernel.severity_text = "err";

        let out = request(&[daemon, kernel], 1_000, resource);
        let resources = all(&out, 1);
        assert_eq!(resources.len(), 2);
        assert_eq!(key_values(&one(&resources[0], 1), 1), ["service.name=bmcd"]);
        assert_eq!(
            key_values(&one(&resources[1], 1), 1),
            ["service.name=kernel"]
        );

        let scope_logs = one(&resources[0], 2);
        assert_eq!(text(one(&one(&scope_logs, 1), 1)), "bmcd");
        let first = one(&scope_logs, 2);
        let numbers = fields(&first);
        assert_eq!(numbers[0], (1, Field::Fixed64(1_005)));
        assert_eq!(numbers[1], (2, Field::Varint(9)));
        assert_eq!(numbers.last(), Some(&(11, Field::Fixed64(1_005))));
        assert_eq!(text(one(&first, 3)), "INFO");
        assert_eq!(text(one(&one(&first, 5), 1)), "hello");
        assert_eq!(
            key_values(&first, 6),
            ["text=", "flag=false", "count=-1", "ratio=0.5"]
        );
        assert_eq!(bodies(&out), ["hello".to_string(), "k".repeat(300)]);
    }

    #[test]
    fn nothing_is_nothing() {
        assert!(request(&[], 0, resource).is_empty());
    }
}
