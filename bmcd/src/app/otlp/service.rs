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

//! Starts, changes and stops the export. While it is off there is no task,
//! `/dev/kmsg` is not open and the queue holds nothing.

use super::encode::{self, Resource};
use super::exporter::{backoff, system_lookup, Failure, Lookup, Sender, TIMEOUT};
use super::kmsg;
use super::layer::quietly;
use super::queue::{self, monotonic_ns, wall_offset_ns, Queue, Record, Source, Value};
use super::settings::{self, load, origin, parse_ca, parse_endpoint, save, Config, Headers, Paths};
use crate::app::acme::service::Refusal;
use crate::app::acme::{read_json, write_json};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::Poll;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// How long after the daemon is told to stop the last records may be sent. The
/// init script starts the new daemon one second after it asked this one to
/// stop, and this one still holds the hardware. The servers stop beside it, so
/// this is counted from the signal and adds nothing after them.
const LAST_FLUSH: Duration = Duration::from_millis(600);
/// How long the server that is being left gets for what is queued, the audit
/// line of the change first.
const FAREWELL: Duration = Duration::from_secs(2);
/// How often the queue is looked at while the daemon stops.
const LAST_LOOK: Duration = Duration::from_millis(20);

/// The waits, and what the tests put in place of the system.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// The longest that a record waits for a batch to fill.
    pub flush: Duration,
    pub backoff_first: Duration,
    pub backoff_max: Duration,
    pub request: Duration,
    pub lookup: Lookup,
    /// The signals that stop the daemon.
    pub stop_signals: &'static [i32],
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            flush: Duration::from_secs(5),
            backoff_first: Duration::from_secs(5),
            backoff_max: Duration::from_secs(60),
            request: TIMEOUT,
            lookup: system_lookup,
            stop_signals: &[nix::libc::SIGTERM, nix::libc::SIGINT, nix::libc::SIGQUIT],
        }
    }
}

/// How far the kernel's messages of one boot were sent.
#[derive(Serialize, Deserialize)]
struct Cursor {
    boot_id: String,
    next: u64,
}

/// What a PUT asks for. A field that is absent keeps what is stored. No
/// `Debug`: the header values are secrets.
pub struct Change {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub ca_certificate: Option<Option<String>>,
    pub headers: Option<BTreeMap<String, String>>,
    pub include_kernel: Option<bool>,
}

/// `GET /api/bmc/otlp`. No header value is a field of this.
#[derive(Debug, Serialize)]
pub struct View {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub ca_certificate: Option<String>,
    pub header_names: Vec<String>,
    pub include_kernel: bool,
    pub status: Status,
}

/// Counted since the daemon started.
#[derive(Debug, Serialize)]
pub struct Status {
    pub queued: usize,
    pub sent: u64,
    pub dropped: u64,
    pub last_success: Option<String>,
    pub last_error: Option<String>,
}

/// `POST /api/bmc/otlp/test`.
#[derive(Debug, Serialize)]
pub struct TestOutcome {
    pub ok: bool,
    pub status: Option<u16>,
    pub error: Option<&'static str>,
}

#[derive(Default)]
struct Counters {
    sent: u64,
    last_success: Option<i64>,
    last_error: Option<&'static str>,
}

/// What the tasks share with the service.
struct Shared {
    queue: Arc<Queue>,
    counters: Mutex<Counters>,
    /// One above the last kernel record read.
    kernel_next: AtomicU64,
    /// One above the last kernel record sent, also kept in `cursor`.
    kernel_sent: AtomicU64,
    cursor: PathBuf,
    boot_id: Option<String>,
    timing: Timing,
    /// Once the daemon is being stopped: when sending ends.
    stop_by: OnceLock<Instant>,
}

impl Shared {
    /// Said by whoever learns first that the daemon is being stopped.
    fn daemon_stops(&self) -> Instant {
        *self.stop_by.get_or_init(|| Instant::now() + LAST_FLUSH)
    }

    fn counters(&self) -> MutexGuard<'_, Counters> {
        self.counters.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn succeeded(&self, batch: &[Record]) {
        let mut counters = self.counters();
        counters.sent += batch.len() as u64;
        counters.last_success = Some(chrono::Utc::now().timestamp());
        counters.last_error = None;
        drop(counters);
        self.remember(batch);
    }

    /// Keeps how far the kernel's messages were sent, so that a restart of
    /// the daemon does not send them again.
    fn remember(&self, batch: &[Record]) {
        let Some(last) = batch.iter().filter_map(kmsg::sequence_of).max() else {
            return;
        };
        let next = last + 1;
        if self.kernel_sent.fetch_max(next, Ordering::Relaxed) >= next {
            return;
        }
        let Some(boot_id) = self.boot_id.clone() else {
            return;
        };
        // Without it the next start only sends the buffer again.
        if let Err(e) = write_json(&self.cursor, &Cursor { boot_id, next }, 0o644) {
            tracing::debug!("{e}");
        }
    }
}

/// What the service tells the exporter.
#[derive(Clone, Copy)]
enum Order {
    Run,
    /// End now. A batch being sent goes back to the queue.
    Abort,
    /// Send what is queued and end, at this time at the latest.
    Finish(Instant),
}

struct Running {
    order: watch::Sender<Order>,
    exporter: JoinHandle<()>,
    kernel: Option<JoinHandle<()>>,
}

impl Running {
    /// Stops the reading and tells the exporter how to end.
    fn end(&self, order: Order) {
        if let Some(kernel) = &self.kernel {
            kernel.abort();
        }
        self.order.send_replace(order);
    }
}

/// Completes at the first of the signals `numbers`, listened for from this
/// call on.
fn stop_signal(numbers: &[i32]) -> impl Future<Output = ()> + Send {
    let mut signals: Vec<_> = numbers
        .iter()
        .filter_map(|&number| signal(SignalKind::from_raw(number)).ok())
        .collect();
    std::future::poll_fn(move |cx| {
        if signals.iter_mut().any(|s| s.poll_recv(cx).is_ready()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
}

/// What ends the exporter: an order, or the daemon being stopped.
struct Orders {
    order: watch::Receiver<Order>,
    signal: Pin<Box<dyn Future<Output = ()> + Send>>,
    signalled: bool,
    shared: Arc<Shared>,
}

impl Orders {
    fn new(shared: Arc<Shared>, order: watch::Receiver<Order>) -> Self {
        Orders {
            order,
            signal: Box::pin(stop_signal(shared.timing.stop_signals)),
            signalled: false,
            shared,
        }
    }

    /// Also when the service let go of the exporter.
    fn aborted(&self) -> bool {
        matches!(*self.order.borrow(), Order::Abort) || self.order.has_changed().is_err()
    }

    /// Ordered to finish: nothing more is to be waited for.
    fn finishing(&self) -> bool {
        matches!(*self.order.borrow(), Order::Finish(_))
    }

    /// When sending ends, once it is to end.
    fn by(&self) -> Option<Instant> {
        let ordered = match *self.order.borrow() {
            Order::Finish(by) => Some(by),
            _ => None,
        };
        ordered
            .into_iter()
            .chain(self.shared.stop_by.get().copied())
            .min()
    }

    /// Returns when there is a new order, or at the stop signal.
    async fn changed(&mut self) {
        tokio::select! {
            _ = self.order.changed() => {}
            _ = &mut self.signal, if !self.signalled => {
                self.signalled = true;
                self.shared.daemon_stops();
            }
        }
    }
}

#[derive(Default)]
struct State {
    config: Config,
    /// Why the stored settings are not in use.
    broken: Option<&'static str>,
    running: Option<Running>,
}

pub struct OtlpService {
    paths: Paths,
    kmsg: PathBuf,
    /// The daemon's main runtime. A request handler runs on a worker's, which
    /// is not where a task that outlives it belongs.
    runtime: Handle,
    shared: Arc<Shared>,
    state: Mutex<State>,
    /// One change at a time. Nothing that logs waits for it.
    changing: tokio::sync::Mutex<()>,
    /// One test at a time.
    testing: tokio::sync::Mutex<()>,
    stopping: watch::Sender<bool>,
}

/// The name and version of what the records of `source` come from.
fn resource(source: Source, os_version: Option<&str>) -> Resource {
    let read = |path: PathBuf| {
        std::fs::read_to_string(path)
            .map(|s| s.trim_end_matches(['\0', '\n']).to_string())
            .ok()
    };
    let (name, version, scope) = match source {
        Source::Daemon => ("bmcd", Some(env!("CARGO_PKG_VERSION").to_string()), "bmcd"),
        Source::Kernel => ("kernel", read("/proc/sys/kernel/osrelease".into()), "kmsg"),
    };
    let mut attributes = vec![("service.name", name.to_string())];
    // Read at each send: the board can be renamed.
    if let Some(host) = read(crate::hal::path("/proc/sys/kernel/hostname")) {
        attributes.push(("host.name", host));
    }
    if let Some(version) = version {
        attributes.push(("service.version", version));
    }
    if let Some(os) = os_version {
        attributes.push(("os.version", os.to_string()));
    }
    Resource { attributes, scope }
}

fn body(records: &[Record], os_version: Option<&str>) -> Bytes {
    encode::request(records, wall_offset_ns(), |source| {
        resource(source, os_version)
    })
    .into()
}

/// The answer to one request, or `None` when it is not to be waited for. A
/// request that is under way when the daemon is told to stop is not cut off
/// and sent again: it has the time that is left.
async fn deliver(
    sender: &Sender,
    body: Bytes,
    orders: &mut Orders,
) -> Option<Result<u16, Failure>> {
    let post = sender.post(body);
    tokio::pin!(post);
    loop {
        if orders.aborted() {
            return None;
        }
        let by = orders.by();
        tokio::select! {
            biased;
            sent = &mut post => return Some(sent),
            _ = orders.changed() => {}
            _ = tokio::time::sleep_until(by.unwrap_or_else(Instant::now)), if by.is_some() => {
                return None;
            }
        }
    }
}

/// Sends batches until ordered to end. A change of state is logged, once.
///
/// From the stop signal on it sends what is queued, the audit lines first, and
/// stays for what is logged while the servers stop.
async fn export(shared: Arc<Shared>, sender: Sender, order: watch::Receiver<Order>) {
    let mut orders = Orders::new(shared.clone(), order);
    let os_version = crate::app::bmc_info::firmware_version().await;
    let queue = shared.queue.clone();
    let timing = shared.timing;
    let mut failures = 0;
    let mut wait = Some(timing.flush);
    loop {
        if orders.aborted() {
            return;
        }
        match (orders.by(), wait) {
            (Some(by), _) if Instant::now() >= by => return,
            // While backing off, a full batch does not cut the wait short.
            (None, Some(wait)) => tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = queue.batch_ready.notified(), if failures == 0 => {}
                _ = orders.changed() => continue,
            },
            _ => {}
        }
        let mut batch = match orders.by() {
            Some(_) => queue.take_audit(),
            None => Vec::new(),
        };
        let mut more = true;
        if batch.is_empty() {
            (batch, more) = queue.take_batch();
        }
        if batch.is_empty() {
            match orders.by() {
                None => wait = Some(timing.flush),
                Some(_) if orders.finishing() => return,
                Some(by) => tokio::select! {
                    _ = tokio::time::sleep_until(by.min(Instant::now() + LAST_LOOK)) => {}
                    _ = orders.changed() => {}
                },
            }
            continue;
        }
        let body = body(&batch, os_version.as_deref());
        let Some(sent) = deliver(&sender, body, &mut orders).await else {
            queue.requeue(batch);
            return;
        };
        match sent {
            Ok(_) => {
                if failures > 0 {
                    tracing::info!("log export works again");
                }
                failures = 0;
                shared.succeeded(&batch);
                queue.report_drops();
                wait = (!more).then_some(timing.flush);
            }
            Err(failure) => {
                if failures == 0 {
                    tracing::warn!("log export fails: {}", failure.text);
                }
                failures += 1;
                shared.counters().last_error = Some(failure.text);
                if failure.retry {
                    queue.requeue(batch);
                    // There is no time to back off while ending.
                    if orders.by().is_some() {
                        return;
                    }
                } else {
                    queue.refused(&batch);
                }
                wait = Some(backoff(
                    timing.backoff_first,
                    timing.backoff_max,
                    failures,
                    failure.retry_after,
                ));
            }
        }
    }
}

/// Makes what runs match the settings when it goes out of scope, so that a
/// change that fails or is abandoned half way leaves the export running.
struct Reapply<'a>(&'a OtlpService);

impl Drop for Reapply<'_> {
    fn drop(&mut self) {
        self.0.apply(&mut self.0.state());
    }
}

impl OtlpService {
    /// The service of the board, feeding from the daemon's logger.
    pub fn system() -> Self {
        Self::new(
            Paths::default(),
            crate::hal::path("/dev/kmsg"),
            queue::global(),
            Timing::default(),
        )
    }

    /// Reads the settings and, when they say so, starts. Called on the runtime
    /// that the tasks are to run on. Never fails: bad settings mean off.
    pub fn new(paths: Paths, kmsg: PathBuf, queue: Arc<Queue>, timing: Timing) -> Self {
        let mut state = State::default();
        match load(&paths) {
            Ok(config) => state.config = config.unwrap_or_default(),
            Err(e) => {
                tracing::warn!("log export stays off: {e}");
                state.broken = Some("the stored settings cannot be read");
            }
        }
        let boot_id = crate::utils::get_boot_id();
        // Missing or damaged: from the start of the kernel's buffer.
        let next = read_json::<Cursor>(&paths.kernel_cursor)
            .ok()
            .flatten()
            .filter(|cursor| Some(&cursor.boot_id) == boot_id.as_ref())
            .map_or(0, |cursor| cursor.next);
        let service = OtlpService {
            shared: Arc::new(Shared {
                queue,
                counters: Mutex::default(),
                kernel_next: AtomicU64::new(next),
                kernel_sent: AtomicU64::new(next),
                cursor: paths.kernel_cursor.clone(),
                boot_id,
                timing,
                stop_by: OnceLock::new(),
            }),
            paths,
            kmsg,
            runtime: Handle::current(),
            state: Mutex::new(state),
            changing: tokio::sync::Mutex::default(),
            testing: tokio::sync::Mutex::default(),
            stopping: watch::Sender::new(false),
        };
        service.apply(&mut service.state());
        service
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes what runs match `state.config`.
    fn apply(&self, state: &mut State) {
        if let Some(running) = state.running.take() {
            running.end(Order::Abort);
        }
        let sender = if state.config.settings.enabled {
            self.sender(&state.config)
                .map_err(|e| {
                    tracing::warn!("log export stays off: {e}");
                    state.broken = Some(e);
                })
                .ok()
        } else {
            None
        };
        let Some(sender) = sender else {
            self.shared.queue.disable();
            return;
        };
        self.shared.queue.enable();
        let (order, ordered) = watch::channel(Order::Run);
        let exporter = self
            .runtime
            .spawn(quietly(export(self.shared.clone(), sender, ordered)));
        let kernel = state.config.settings.include_kernel.then(|| {
            let shared = self.shared.clone();
            let path = self.kmsg.clone();
            self.runtime.spawn(async move {
                let ended = match kmsg::open(&path) {
                    Ok(file) => kmsg::read(file, &shared.queue, &shared.kernel_next).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = ended {
                    tracing::warn!("kernel messages are not exported: {e}");
                }
            })
        });
        state.running = Some(Running {
            order,
            exporter,
            kernel,
        });
    }

    pub fn view(&self) -> View {
        let state = self.state();
        let settings = &state.config.settings;
        let counters = self.shared.counters();
        View {
            enabled: state.running.is_some(),
            endpoint: Some(settings.endpoint.clone()).filter(|e| !e.is_empty()),
            ca_certificate: settings.ca_certificate.clone(),
            header_names: state.config.headers.names(),
            include_kernel: settings.include_kernel,
            status: Status {
                queued: self.shared.queue.len(),
                sent: counters.sent,
                dropped: self.shared.queue.dropped(),
                last_success: counters
                    .last_success
                    .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
                    .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                last_error: state.broken.or(counters.last_error).map(str::to_string),
            },
        }
    }

    /// The host of the stored endpoint, for an audit line.
    pub fn endpoint_host(&self) -> Option<String> {
        let endpoint = self.state().config.settings.endpoint.clone();
        parse_endpoint(&endpoint)
            .ok()?
            .host_str()
            .map(str::to_string)
    }

    fn sender(&self, config: &Config) -> Result<Sender, &'static str> {
        let timing = self.shared.timing;
        Sender::new(config, timing.request, timing.lookup)
    }

    /// Returns when the daemon is being stopped. The servers wait for their
    /// requests before `shutdown` is called, so a request that waits for the
    /// network listens for the signal itself.
    async fn stopped(&self) {
        let mut stopping = self.stopping.subscribe();
        let signalled = stop_signal(self.shared.timing.stop_signals);
        // A signal that came before this call is not heard again.
        if self.shared.stop_by.get().is_none() {
            tokio::select! {
                _ = stopping.wait_for(|&stopping| stopping) => {}
                _ = signalled => {}
            }
        }
        self.shared.daemon_stops();
    }

    /// Stops the export and gives the server that is being left a short time
    /// for what is queued.
    async fn farewell(&self) {
        let Some(running) = self.state().running.take() else {
            return;
        };
        running.end(Order::Finish(Instant::now() + FAREWELL));
        let mut exporter = running.exporter;
        tokio::select! {
            _ = &mut exporter => {}
            // The change is stored before the servers have stopped.
            _ = self.stopped() => {
                running.order.send_replace(Order::Abort);
                let _ = exporter.await;
            }
        }
    }

    /// Checks and stores the settings, then applies them.
    ///
    /// When export is about to be switched off or sent elsewhere, `announce`
    /// is called first and the server being left gets what it logs.
    pub async fn configure(&self, change: Change, announce: impl FnOnce()) -> Result<(), Refusal> {
        let _one = self.changing.lock().await;
        let (config, leaving) = self.check(change)?;
        let _reapply = Reapply(self);
        if leaving {
            announce();
            self.farewell().await;
        }
        save(&self.paths, &config).map_err(Refusal::Failed)?;
        let mut state = self.state();
        state.config = config;
        state.broken = None;
        self.shared.counters().last_error = None;
        Ok(())
    }

    /// What a change would store, and whether it leaves a server that records
    /// are going to.
    fn check(&self, change: Change) -> Result<(Config, bool), Refusal> {
        let state = self.state();
        let old = &state.config;
        let mut settings: settings::Settings = old.settings.clone();
        settings.enabled = change.enabled;
        if let Some(endpoint) = change.endpoint {
            settings.endpoint = if endpoint.is_empty() {
                endpoint
            } else {
                parse_endpoint(&endpoint)
                    .map_err(Refusal::Invalid)?
                    .to_string()
            };
        }
        if let Some(ca) = change.ca_certificate {
            if let Some(pem) = &ca {
                parse_ca(pem).map_err(Refusal::Invalid)?;
            }
            settings.ca_certificate = ca;
        }
        if let Some(include_kernel) = change.include_kernel {
            settings.include_kernel = include_kernel;
        }
        if settings.enabled && settings.endpoint.is_empty() {
            return Err(Refusal::Invalid(
                "give the `endpoint` to send log records to".to_string(),
            ));
        }
        let server = |url: &str| parse_endpoint(url).ok().map(|u| origin(&u));
        let same_server = server(&old.settings.endpoint) == server(&settings.endpoint)
            && old.settings.ca_certificate == settings.ca_certificate;
        let headers = match change.headers {
            Some(given) => Headers::parse(given).map_err(Refusal::Invalid)?,
            // A stored secret is never sent to a server it was not given for,
            // or to one that another CA vouches for.
            None if same_server => old.headers.clone(),
            None => Headers::default(),
        };
        if !headers.is_empty() && settings.endpoint.is_empty() {
            return Err(Refusal::Invalid(
                "headers need the `endpoint` they are for".to_string(),
            ));
        }
        let config = Config { settings, headers };
        // Refused now rather than found when the daemon next starts.
        if config.settings.enabled {
            self.sender(&config)
                .map_err(|e| Refusal::Invalid(e.to_string()))?;
        }
        let leaving = state.running.is_some()
            && (!config.settings.enabled || config.settings.endpoint != old.settings.endpoint);
        Ok((config, leaving))
    }

    /// Sends one record now, past the queue and beside the export, with the
    /// stored settings.
    pub async fn test(&self) -> Result<TestOutcome, Refusal> {
        let _one = self
            .testing
            .try_lock()
            .map_err(|_| Refusal::Conflict("a test is already running".to_string()))?;
        let config = self.state().config.clone();
        if config.settings.endpoint.is_empty() {
            return Err(Refusal::Conflict("no endpoint is set".to_string()));
        }
        let sender = self
            .sender(&config)
            .map_err(|e| Refusal::Conflict(e.to_string()))?;
        let record = Record {
            source: Source::Daemon,
            monotonic_ns: monotonic_ns(),
            severity: 9,
            severity_text: "INFO",
            body: "test record from bmcd".to_string(),
            attributes: vec![("otlp.test".into(), Value::Bool(true))],
            drop_report: 0,
        };
        let send = tokio::time::timeout(
            self.shared.timing.request,
            quietly(async {
                let os_version = crate::app::bmc_info::firmware_version().await;
                sender.post(body(&[record], os_version.as_deref())).await
            }),
        );
        let gave_up = |text| Failure {
            status: None,
            text,
            retry: false,
            retry_after: None,
        };
        let sent = tokio::select! {
            sent = send => sent.unwrap_or_else(|_| Err(gave_up("the server did not answer in time"))),
            _ = self.stopped() => Err(gave_up("the daemon is stopping")),
        };
        Ok(match sent {
            Ok(status) => TestOutcome {
                ok: true,
                status: Some(status),
                error: None,
            },
            Err(Failure { status, text, .. }) => TestOutcome {
                ok: false,
                status,
                error: Some(text),
            },
        })
    }

    /// Stops, once what is queued was sent. The time for that runs from the
    /// stop signal, so after the servers have stopped little or none is left.
    pub async fn shutdown(&self) {
        let by = self.shared.daemon_stops();
        self.stopping.send_replace(true);
        let running = self.state().running.take();
        let Some(running) = running else {
            return;
        };
        running.end(Order::Finish(by));
        let _ = tokio::time::timeout_at(by, running.exporter).await;
        self.shared.queue.disable();
    }

    #[cfg(test)]
    pub fn kernel_next(&self) -> u64 {
        self.shared.kernel_next.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn running(&self) -> (bool, bool) {
        let state = self.state();
        let running = state.running.as_ref();
        (
            running.is_some(),
            running.is_some_and(|r| r.kernel.is_some()),
        )
    }
}
