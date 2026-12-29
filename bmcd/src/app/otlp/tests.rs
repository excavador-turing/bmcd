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

//! The service against a collector on the loopback interface.

use super::encode::decode;
use super::queue::{record, Queue};
use super::service::{Change, OtlpService, Timing};
use super::settings::Paths;
use crate::app::acme::service::Refusal;
use openssl::asn1::Asn1Time;
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslMethod};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One request that the collector got.
#[derive(Clone)]
pub struct Request {
    pub head: String,
    pub body: Vec<u8>,
}

/// Answers with the statuses it was given, then with 200. One connection per
/// request.
pub struct Collector {
    pub url: String,
    pub requests: Arc<Mutex<Vec<Request>>>,
    pub answers: Arc<Mutex<VecDeque<&'static str>>>,
}

fn serve<S: Read + Write>(
    mut stream: S,
    requests: &Mutex<Vec<Request>>,
    answers: &Mutex<VecDeque<&'static str>>,
    delay: Duration,
) -> Option<()> {
    let mut read = Vec::new();
    let mut chunk = [0; 4096];
    let (head, length, start) = loop {
        let n = stream.read(&mut chunk).ok().filter(|&n| n > 0)?;
        read.extend_from_slice(&chunk[..n]);
        if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&read[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            break (head, length, end + 4);
        }
    };
    while read.len() < start + length {
        let n = stream.read(&mut chunk).ok().filter(|&n| n > 0)?;
        read.extend_from_slice(&chunk[..n]);
    }
    requests.lock().expect("requests").push(Request {
        head,
        body: read.split_off(start),
    });
    std::thread::sleep(delay);
    let status = answers
        .lock()
        .expect("answers")
        .pop_front()
        .unwrap_or("200 OK");
    write!(
        stream,
        "HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )
    .ok()?;
    stream.flush().ok()
}

impl Collector {
    pub fn start(answers: &[&'static str]) -> Self {
        Self::listen(answers, None, Duration::ZERO)
    }

    /// Answers each request only after `delay`.
    pub fn slow(delay: Duration) -> Self {
        Self::listen(&[], None, delay)
    }

    fn listen(answers: &[&'static str], tls: Option<SslAcceptor>, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let scheme = if tls.is_some() { "https" } else { "http" };
        let url = format!(
            "{scheme}://{}/v1/logs",
            listener.local_addr().expect("address")
        );
        let collector = Collector {
            url,
            requests: Arc::default(),
            answers: Arc::new(Mutex::new(answers.iter().copied().collect())),
        };
        let (requests, answers) = (collector.requests.clone(), collector.answers.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream): Result<TcpStream, _> = stream else {
                    continue;
                };
                match &tls {
                    Some(tls) => {
                        if let Ok(stream) = tls.accept(stream) {
                            serve(stream, &requests, &answers, delay);
                        }
                    }
                    None => {
                        serve(stream, &requests, &answers, delay);
                    }
                }
            }
        });
        collector
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().expect("requests").clone()
    }
}

/// A service in a directory of its own, with short waits.
pub struct Board {
    pub dir: tempfile::TempDir,
    pub queue: Arc<Queue>,
}

impl Board {
    pub fn new() -> Self {
        Board {
            dir: tempfile::tempdir().expect("dir"),
            queue: Arc::default(),
        }
    }

    pub fn paths(&self) -> Paths {
        Paths {
            settings: self.dir.path().join("otlp.json"),
            headers: self.dir.path().join("otlp_headers_key.pem"),
            kernel_cursor: self.dir.path().join("otlp_kmsg.json"),
        }
    }

    pub fn with(&self, timing: Timing) -> OtlpService {
        OtlpService::new(
            self.paths(),
            self.dir.path().join("no-kmsg"),
            self.queue.clone(),
            timing,
        )
    }

    pub fn service(&self) -> OtlpService {
        self.with(Timing {
            flush: Duration::from_millis(20),
            backoff_first: Duration::from_millis(20),
            backoff_max: Duration::from_millis(80),
            request: Duration::from_secs(5),
            ..Timing::default()
        })
    }

    /// Sends nothing by itself while a test runs.
    pub fn patient_service(&self) -> OtlpService {
        self.with(Timing {
            flush: Duration::from_secs(600),
            ..Timing::default()
        })
    }
}

/// A change that nobody needs to hear of.
async fn set(service: &OtlpService, change: Change) -> Result<(), Refusal> {
    service.configure(change, || {}).await
}

pub fn on(endpoint: &str) -> Change {
    Change {
        enabled: true,
        endpoint: Some(endpoint.to_string()),
        ca_certificate: None,
        headers: None,
        include_kernel: Some(false),
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

#[tokio::test]
async fn off_runs_nothing_and_on_sends_protobuf() {
    let collector = Collector::start(&[]);
    let board = Board::new();
    let service = board.service();
    assert_eq!(service.running(), (false, false));
    board.queue.push(record("before it is on"));
    assert_eq!(board.queue.footprint(), (0, 0, 0));

    let mut change = on(&collector.url);
    change.headers = Some([("Authorization".to_string(), "Bearer s3cret".to_string())].into());
    set(&service, change).await.expect("on");
    assert_eq!(service.running(), (true, false));
    board.queue.push(record("hello"));
    until("sent", || service.view().status.sent == 1).await;

    let request = collector.requests().remove(0);
    assert!(
        request.head.starts_with("post /v1/logs "),
        "{}",
        request.head
    );
    assert!(request
        .head
        .contains("content-type: application/x-protobuf"));
    assert!(request.head.contains("authorization: bearer s3cret"));
    assert_eq!(decode::bodies(&request.body), ["hello"]);
    let resource = decode::one(&decode::one(&request.body, 1), 1);
    let attributes = decode::key_values(&resource, 1);
    assert!(attributes.contains(&"service.name=bmcd".to_string()));
    let view = service.view();
    assert!(view.status.last_success.is_some());
    assert_eq!(view.header_names, ["authorization"]);
    assert!(!serde_json::to_string(&view).unwrap().contains("s3cret"));
    assert!(!format!("{view:?}").contains("s3cret"));

    let mut change = on(&collector.url);
    change.enabled = false;
    set(&service, change).await.expect("off");
    assert_eq!(service.running(), (false, false));
    assert_eq!(board.queue.footprint(), (0, 0, 0));
}

#[tokio::test]
async fn a_busy_or_absent_server_gets_the_batch_again() {
    let collector = Collector::start(&[
        "503 Service Unavailable",
        "429 Too Many Requests\r\nretry-after: 1",
    ]);
    let board = Board::new();
    let service = board.service();
    set(&service, on(&collector.url)).await.expect("on");
    board.queue.push(record("kept"));
    let started = std::time::Instant::now();
    until("sent", || service.view().status.sent >= 1).await;
    assert!(started.elapsed() >= Duration::from_secs(1), "Retry-After");
    let requests = collector.requests();
    assert!(requests.len() >= 3);
    for request in &requests[..3] {
        assert_eq!(decode::bodies(&request.body), ["kept"]);
    }
    assert_eq!(service.view().status.dropped, 0);
}

#[tokio::test]
async fn a_refused_batch_is_dropped_counted_and_reported() {
    let collector = Collector::start(&["400 Bad Request"]);
    let board = Board::new();
    let service = board.service();
    set(&service, on(&collector.url)).await.expect("on");
    board.queue.push(record("refused"));
    until("refused", || service.view().status.dropped == 1).await;
    assert_eq!(
        service.view().status.last_error.as_deref(),
        Some("the server refused the request (4xx)")
    );
    board.queue.push(record("accepted"));
    until("reported", || collector.requests().len() == 3).await;
    let bodies: Vec<_> = collector
        .requests()
        .iter()
        .map(|r| decode::bodies(&r.body))
        .collect();
    assert_eq!(
        bodies,
        [
            vec!["refused"],
            vec!["accepted"],
            vec!["1 log records were dropped"]
        ]
    );
}

#[tokio::test]
async fn the_test_record_says_what_happened() {
    let collector = Collector::start(&["401 Unauthorized", "307 Temporary Redirect"]);
    let board = Board::new();
    let service = board.service();
    assert!(service.test().await.is_err(), "no endpoint");
    let mut change = on(&collector.url);
    change.enabled = false;
    set(&service, change).await.expect("stored");

    let refused = service.test().await.expect("tried");
    assert_eq!((refused.ok, refused.status), (false, Some(401)));
    let redirected = service.test().await.expect("tried");
    assert_eq!(
        redirected.error,
        Some("the server redirects, which is not followed")
    );
    let accepted = service.test().await.expect("tried");
    assert_eq!((accepted.ok, accepted.status), (true, Some(200)));
    assert_eq!(service.running(), (false, false), "a test starts nothing");
    assert_eq!(
        decode::bodies(&collector.requests()[2].body),
        ["test record from bmcd"]
    );
}

#[tokio::test]
async fn stored_headers_do_not_follow_to_another_server() {
    let board = Board::new();
    let service = board.service();
    let change = |endpoint: &str| {
        let mut change = on(endpoint);
        change.enabled = false;
        change
    };
    let secret = || Some([("x-key".to_string(), "s3cret".to_string())].into());
    let mut first = change("https://logs.example.com/v1/logs");
    first.headers = secret();
    set(&service, first).await.expect("stored");

    // Another path on the same server, and the default port spelt out.
    set(&service, change("https://logs.example.com:443/other"))
        .await
        .expect("stored");
    assert_eq!(service.view().header_names, ["x-key"]);

    // Another CA, on the same server.
    let mut other_ca = change("https://logs.example.com/other");
    other_ca.ca_certificate = Some(Some(tls().1));
    set(&service, other_ca).await.expect("stored");
    assert!(service.view().header_names.is_empty());

    for other in [
        "http://logs.example.com/v1/logs",
        "https://other.example.com/v1/logs",
        "https://logs.example.com:4318/v1/logs",
    ] {
        let mut first = change("https://logs.example.com/v1/logs");
        first.headers = secret();
        set(&service, first).await.expect("stored");
        set(&service, change(other)).await.expect("stored");
        assert!(service.view().header_names.is_empty(), "{other}");
        assert!(!board.paths().headers.exists(), "{other}");
    }
}

#[tokio::test]
async fn broken_settings_mean_off_and_a_put_mends_them() {
    let board = Board::new();
    std::fs::write(board.paths().settings, "{").expect("write");
    let service = board.service();
    assert_eq!(service.running(), (false, false));
    let view = service.view();
    assert!(!view.enabled);
    assert_eq!(
        view.status.last_error.as_deref(),
        Some("the stored settings cannot be read")
    );
    assert!(set(&service, on("")).await.is_err());
    set(&service, on("http://192.0.2.1/v1/logs"))
        .await
        .expect("on");
    assert_eq!(service.view().status.last_error, None);
    // And it is read back at the next start.
    assert_eq!(board.service().running(), (true, false));
}

#[tokio::test]
async fn stopping_sends_what_is_queued() {
    let collector = Collector::start(&[]);
    let board = Board::new();
    let service = board.patient_service();
    set(&service, on(&collector.url)).await.expect("on");
    board.queue.push(record("last words"));
    service.shutdown().await;
    assert_eq!(
        decode::bodies(&collector.requests()[0].body),
        ["last words"]
    );
    assert_eq!(service.running(), (false, false));
}

/// Takes connections and never answers.
fn silent() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let url = format!("http://{}/", listener.local_addr().expect("address"));
    (listener, url)
}

/// What the daemon may add to its stop: the last flush and some room for a
/// busy test machine.
const STOPPED_WITHIN: Duration = Duration::from_millis(900);

#[tokio::test]
async fn stopping_is_quick_with_a_request_and_a_test_waiting() {
    let (_listener, url) = silent();
    let board = Board::new();
    let service = Arc::new(board.service());
    set(&service, on(&url)).await.expect("on");
    board.queue.push(record("x"));
    let test = tokio::spawn({
        let service = service.clone();
        async move { service.test().await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;

    // One test at a time, and it does not wait for the export in flight.
    let second = service.test().await.expect_err("busy");
    assert_eq!(
        second,
        Refusal::Conflict("a test is already running".to_string())
    );

    let started = std::time::Instant::now();
    service.shutdown().await;
    let outcome = test.await.expect("joined").expect("tried");
    assert!(
        started.elapsed() < STOPPED_WITHIN,
        "{:?}",
        started.elapsed()
    );
    assert_eq!(outcome.error, Some("the daemon is stopping"));
}

/// The servers wait for their requests before the service is told to stop, so
/// a waiting test ends on the signal itself. A signal of its own here, which
/// the other tests do not listen for.
#[tokio::test]
async fn a_waiting_test_ends_on_the_stop_signal() {
    let (_listener, url) = silent();
    let board = Board::new();
    let service = board.with(Timing {
        stop_signals: &[nix::libc::SIGUSR2],
        ..Timing::default()
    });
    let mut change = on(&url);
    change.enabled = false;
    set(&service, change).await.expect("stored");
    let started = std::time::Instant::now();
    let (outcome, ()) = tokio::join!(service.test(), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGUSR2).expect("raise");
    });
    assert_eq!(
        outcome.expect("tried").error,
        Some("the daemon is stopping")
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn a_request_under_way_at_the_stop_is_not_sent_twice() {
    let collector = Collector::slow(Duration::from_millis(200));
    let board = Board::new();
    let service = board.service();
    set(&service, on(&collector.url)).await.expect("on");
    board.queue.push(record("under way"));
    until("asked", || collector.requests().len() == 1).await;
    board.queue.push(record("queued"));
    service.shutdown().await;
    let bodies: Vec<_> = collector
        .requests()
        .iter()
        .map(|r| decode::bodies(&r.body))
        .collect();
    assert_eq!(bodies, [vec!["under way"], vec!["queued"]]);
    assert_eq!(service.view().status.sent, 2);
}

/// The servers stop between the signal and `shutdown`. The last send runs
/// beside them, so nothing is added once they are gone, not even by the export
/// that a change made after the signal starts. A signal of its own here.
#[tokio::test]
async fn the_time_to_stop_runs_from_the_signal() {
    let collector = Collector::start(&[]);
    let (_listener, url) = silent();
    let board = Board::new();
    let service = board.with(Timing {
        flush: Duration::from_secs(600),
        stop_signals: &[nix::libc::SIGURG],
        ..Timing::default()
    });
    set(&service, on(&collector.url)).await.expect("on");
    board.queue.push(record("before the signal"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    nix::sys::signal::raise(nix::sys::signal::Signal::SIGURG).expect("raise");
    until("sent", || service.view().status.sent == 1).await;
    board.queue.push(record("while the servers stop"));
    until("sent", || service.view().status.sent == 2).await;

    set(&service, on(&url)).await.expect("moved");
    board.queue.push(record("never answered"));
    tokio::time::sleep(Duration::from_millis(700)).await;
    let started = std::time::Instant::now();
    service.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "{:?}",
        started.elapsed()
    );
}

/// The runtime waits for its blocking pool when it is dropped, so a lookup
/// that hangs must not be on it.
#[test]
fn stopping_does_not_wait_for_a_name_lookup() {
    fn hangs(_: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
        std::thread::sleep(Duration::from_secs(30));
        Ok(Vec::new())
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let board = Board::new();
    let started = runtime.block_on(async {
        let service = board.with(Timing {
            flush: Duration::from_millis(20),
            lookup: hangs,
            ..Timing::default()
        });
        set(&service, on("http://logs.example.com/v1/logs"))
            .await
            .expect("on");
        board.queue.push(record("x"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        service.shutdown().await;
        started
    });
    drop(runtime);
    assert!(
        started.elapsed() < STOPPED_WITHIN,
        "{:?}",
        started.elapsed()
    );
}

/// A PUT that leaves a server that does not answer waits for it only shortly.
#[tokio::test]
async fn leaving_a_silent_server_is_bounded() {
    let (_listener, url) = silent();
    let board = Board::new();
    let service = board.patient_service();
    set(&service, on(&url)).await.expect("on");
    board.queue.push(record("x"));
    let mut off = on(&url);
    off.enabled = false;
    let mut announced = false;
    let started = std::time::Instant::now();
    service
        .configure(off, || announced = true)
        .await
        .expect("off");
    assert!(announced);
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(service.running(), (false, false));
}

/// Kernel records that were sent are not sent again by the next daemon, unless
/// the board was restarted.
#[tokio::test]
async fn the_sent_kernel_sequence_is_kept_for_the_next_start() {
    use super::kmsg::Line;
    let collector = Collector::start(&[]);
    let board = Board::new();
    let service = board.service();
    set(&service, on(&collector.url)).await.expect("on");
    let line = super::kmsg::parse(b"6,41,1,-;m").map(Line::into_record);
    board.queue.push(line.expect("a record"));
    until("sent", || service.view().status.sent == 1).await;

    let cursor = board.paths().kernel_cursor;
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cursor).expect("cursor")).expect("json");
    assert_eq!(stored["next"], 42);
    assert_eq!(stored["boot_id"], crate::utils::get_boot_id().unwrap());
    assert_eq!(board.service().kernel_next(), 42);

    for broken in [r#"{"boot_id":"another","next":42}"#, "{"] {
        std::fs::write(&cursor, broken).expect("write");
        assert_eq!(board.service().kernel_next(), 0, "{broken}");
    }
}

/// A self-signed certificate for 127.0.0.1.
fn tls() -> (SslAcceptor, String) {
    use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use openssl::x509::{X509NameBuilder, X509};
    let group =
        openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).expect("curve");
    let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).expect("key")).expect("key");
    let mut name = X509NameBuilder::new().expect("name");
    name.append_entry_by_text("CN", "collector.example.com")
        .expect("name");
    let name = name.build();
    let mut cert = X509::builder().expect("builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&name).expect("subject");
    cert.set_issuer_name(&name).expect("issuer");
    cert.set_pubkey(&key).expect("key");
    cert.set_not_before(&Asn1Time::days_from_now(0).expect("time"))
        .expect("time");
    cert.set_not_after(&Asn1Time::days_from_now(1).expect("time"))
        .expect("time");
    cert.append_extension(BasicConstraints::new().critical().ca().build().expect("ca"))
        .expect("ca");
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&cert.x509v3_context(None, None))
        .expect("san");
    cert.append_extension(san).expect("san");
    cert.sign(&key, openssl::hash::MessageDigest::sha256())
        .expect("sign");
    let cert = cert.build();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).expect("key");
    acceptor.set_certificate(&cert).expect("certificate");
    let pem = String::from_utf8(cert.to_pem().expect("pem")).expect("text");
    (acceptor.build(), pem)
}

#[tokio::test]
async fn tls_is_checked_against_the_given_ca() {
    let (acceptor, ca) = tls();
    let collector = Collector::listen(&[], Some(acceptor), Duration::ZERO);
    let board = Board::new();
    let service = board.service();
    let mut change = on(&collector.url);
    change.enabled = false;
    set(&service, change).await.expect("stored");
    let refused = service.test().await.expect("tried");
    assert_eq!((refused.ok, refused.status), (false, None));
    assert!(collector.requests().is_empty());

    let mut change = on(&collector.url);
    change.enabled = false;
    change.ca_certificate = Some(Some(ca));
    set(&service, change).await.expect("stored");
    assert!(service.test().await.expect("tried").ok);
}
