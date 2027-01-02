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
#![deny(clippy::mod_module_files)]
mod api;
mod app;
mod authentication;
mod config;
mod hal;
mod persistency;
mod serial_service;
mod streaming_data_service;
mod tls_store;
mod usb_boot;
mod utils;
mod web_ui;

use crate::api::paths;
use crate::config::Config;
use crate::serial_service::{serial::SerialConnections, serial_config};
use crate::{
    api::legacy, api::metrics, authentication::linux_authenticator::LinuxAuthenticator,
    streaming_data_service::StreamingDataService,
};
use actix_http::HttpService;
use actix_service::map_config;
use actix_tls::accept::openssl::TlsStream;
use actix_web::dev::Extensions;
use actix_web::rt::net::TcpStream;
use actix_web::{
    dev::{AppConfig, Server},
    http::{self, KeepAlive},
    web::{self, Data},
    App, HttpRequest, HttpResponse, HttpServer,
};
use anyhow::Context;
use app::acme::service::{AcmeService, Environment};
use app::acme::Paths;
use app::{bmc_application::BmcApplication, event_application::run_event_listener};
use authentication::connection::Connection;
use authentication::verified_proxy::VerifiedProxy;
use clap::{command, value_parser, Arg, ArgAction};
use config::Log;
use futures::future::join_all;
use openssl::{
    asn1::Asn1Time,
    nid::Nid,
    pkey::{Id, PKey, Private},
    ssl::{select_next_proto, AlpnError, SniError, SslAcceptor, SslVerifyMode},
    x509::{X509VerifyResult, X509},
};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::signal::unix::{signal, SignalKind};
use tracing::Metadata;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter, Layer};

const HTTP_PORT: u16 = 80;

#[actix_web::main]
async fn main() -> anyhow::Result<()> {
    let arguments = arguments();

    // Printing the API document needs neither a config file nor a board, and
    // that is the point: the docs site has to render this spec, and the only
    // other place it exists is a running BMC. Handled before anything is
    // loaded so it works on a build machine.
    if arguments.get_flag("openapi") {
        println!(
            "{}",
            serde_json::to_string_pretty(&api::openapi::document())?
        );
        return Ok(());
    }

    // Run by an init script before the network starts, so before the daemon:
    // it reads two files and may write one. Nothing else is set up for it, no
    // log, no listener, no hardware.
    if arguments.get_flag("rewrite-interfaces") {
        if let Some(line) = app::switch_interfaces::rewrite_before_network(
            Path::new(app::address_service::INTERFACES_FILE),
            Path::new(app::switch_service::SWITCH_CONFIG),
            app::switch_interfaces::bond_executor_present(),
        ) {
            println!("bmcd: {line}");
        }
        return Ok(());
    }

    let config_path: PathBuf = arguments
        .get_one::<PathBuf>("config")
        .expect("clap requires `config` to run the daemon")
        .into();
    let config = Config::load(&config_path).context("Error parsing config file")?;
    init_logger(&config.log);
    // Before anything reads the board. Nothing to do on a real one.
    hal::start(&arguments)?;
    // Log export over OTLP, off unless it is set up. Started first, so that
    // what follows is in it.
    let otlp = Data::new(app::otlp::service::OtlpService::system());
    tracing::info!("Turing Pi 2 BMC Daemon v{}", env!("CARGO_PKG_VERSION"));
    let otlp_api = otlp.clone();

    let (tls, served_certificate) = load_tls_config(&config.tls)?;
    // Resolved ONCE, here, so the authenticator and the /access page cannot
    // disagree about which header names the operator. config.yaml wins; the
    // interface's sidecar fills in only where it said nothing.
    let (identity_header, identity_header_source) = config
        .tls
        .effective_identity_header(&config::AccessOverrides::load());
    tracing::info!("proxied identity is read from {identity_header} ({identity_header_source})");
    // The STORE, not a snapshot of it. `/metrics` must describe the
    // certificate being served now, and after an install that is no longer
    // the one read at startup.
    let certificate = Data::new(served_certificate.clone());
    // Renews that certificate from a private CA, when one is configured. It
    // runs beside the listeners: nothing here waits for the CA.
    let acme = Arc::new(AcmeService::new(
        Paths::default(),
        &config.tls,
        config.redirect_http,
        served_certificate.clone(),
        Environment::default(),
    ));
    tokio::spawn(acme.clone().run());
    let acme = Data::from(acme);
    // The switch configuration, read from the overlay and put on the switch
    // before anything is served -- so a board comes up on the network its
    // operator confirmed rather than on the one it boots with. Safe mode skips
    // the applying, not the reading, so the daemon can still say what the
    // configuration is while deliberately not running it.
    let switch = Data::new(crate::app::switch_service::SwitchService::load(
        crate::app::switch_service::SWITCH_CONFIG,
    ));
    crate::api::network::start_sampler();
    if let Err(e) = switch.boot_apply().await {
        // Not fatal. A board that refuses to start because its switch
        // configuration would not apply is a board nobody can log in to and
        // fix, which is the failure this whole feature exists to avoid.
        tracing::error!("could not apply the stored switch configuration: {e}");
    }

    // The window is only a promise if something is counting. One task, one
    // second, for the whole daemon.
    let ticker = switch.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(crate::app::switch_service::TICK);
        loop {
            interval.tick().await;
            ticker.tick().await;
        }
    });

    // The board's own address: what /etc/network/interfaces says, which the
    // boot path already applied. Nothing to apply here; its window has the
    // same one-second clock as the switch's.
    let address = Data::new(crate::app::address_service::AddressService::load(
        crate::app::address_service::INTERFACES_FILE,
    ));
    // Except for what an earlier version of this daemon got wrong: a hook
    // ifupdown-ng could not run, and the resolvers it should have written.
    address
        .repair(std::path::Path::new(
            crate::app::address_applier::RESOLV_CONF,
        ))
        .await;
    let address_ticker = address.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(crate::app::address_service::TICK);
        loop {
            interval.tick().await;
            address_ticker.tick().await;
        }
    });

    // Whether the settings survive a reboot. A board that could not mount its
    // settings volume boots anyway, on a layer in RAM, and says nothing; the
    // log is where that is first written down.
    let storage = Data::new(crate::app::storage_status::StorageService::system());
    let collector = Data::new(crate::app::syslog::Collector::board());
    storage.log_startup().await;

    let bmc = Data::new(BmcApplication::new(config.store.write_timeout).await?);
    // Each port opens at the speed stored for its node, 115200 when there is
    // none, and follows the setting from then on.
    let serial_service = Data::new(SerialConnections::new(bmc.node_bauds().await));
    bmc.attach_serial(serial_service.clone().into_inner());
    let streaming_data_service = Data::new(StreamingDataService::new());
    let authentication = Arc::new(
        LinuxAuthenticator::new(
            "/api/bmc/authenticate",
            "Access to Baseboard Management Controller",
            config.authentication.token_expires,
            config.authentication.authentication_attempts,
            &identity_header,
        )
        .await?,
    );

    // The front-panel keys are read from /dev/input/event0, which exists only
    // on the board. Under `stubbed` -- the hardware-less build, which the
    // firmware never enables -- there is no such device and opening it is a
    // hard error, so the daemon cannot start at all on a workstation. Log it
    // and carry on rather than skipping silently: a build that quietly has no
    // power button would be worse than one that says so.
    #[cfg(feature = "stubbed")]
    if let Err(e) = run_event_listener(bmc.clone().into_inner()) {
        tracing::warn!("stubbed build: no front-panel input device ({e})");
    }
    #[cfg(not(feature = "stubbed"))]
    run_event_listener(bmc.clone().into_inner())?;

    // Ask the firmware sources what they offer before anyone asks us. The
    // fan-out reaches GitHub and an HTTP mirror and takes seconds; whoever
    // opens the firmware page first would otherwise pay for it, and that is
    // the person watching a board come back from an update.
    crate::app::firmware_catalog::prime();
    crate::app::ntp::ensure_source_dir().await;
    if let Err(e) = tokio::task::spawn_blocking(crate::app::syslog::import_at_start).await {
        tracing::warn!("the collector import did not complete: {e}");
    }

    // The HTTPS listener is assembled by hand rather than with
    // `HttpServer::bind_openssl()`. That method takes an `SslAcceptorBuilder`
    // and then overwrites its ALPN configuration unconditionally -- see
    // `openssl_acceptor()` in actix-web's `server.rs`, which installs its own
    // `h2`-preferring select callback over whatever the caller configured --
    // so an ALPN policy set in `load_tls_config()` would be silently
    // discarded. What follows is what `bind_openssl()` does internally, minus
    // that overwrite, and with `.h1()` in place of `.finish()` so that the
    // HTTP/2 dispatcher is never constructed at all.
    //
    // Every default `HttpServer` would have applied is applied here, because
    // `HttpServiceBuilder`'s own defaults are not quite the same:
    // `client_request_timeout` (5 s) and `h1_allow_half_closed` (true) already
    // agree, but `client_disconnect_timeout` is zero here and one second
    // there, and zero means no shutdown deadline at all rather than a short
    // one. `local_addr` is the one thing not carried over -- it is per-socket
    // and this factory serves every address the host resolves to -- and it is
    // inert: actix-http stores it and no dispatcher reads it.
    //
    // `AppConfig::default()` stands in for the `AppConfig::new(true, host,
    // addr)` that `HttpServer` would have built. It is only ever read through
    // `ConnectionInfo`, as the fallback for `host()` and `scheme()` when a
    // request carries no `Host` header. Nothing in bmcd reads either; the peer
    // address the authenticator makes its loopback decision on comes from the
    // socket, not from here.
    // Cloned before the server factory takes ownership of them.
    // The TLS settings travel with the app so `/api/bmc/access` can report
    // what this board trusts, and refuse to change what config.yaml pinned.
    let tls_facts = Data::new(config::Tls {
        private_key: config.tls.private_key.clone(),
        certificate: config.tls.certificate.clone(),
        client_ca: config.tls.client_ca.clone(),
        identity_header: config.tls.identity_header.clone(),
    });
    let metrics_bmc = bmc.clone();
    let store_bmc = bmc.clone();
    let metrics_certificate = certificate.clone();
    let metrics_acme = acme.clone();
    let port_80_acme = acme.clone();
    let metrics_host = config.host.clone();
    let metrics_port = config.metrics_port;
    // One Audit for the daemon. Creating it inside the App factory gave
    // each of the two workers its own "once per boot" flag.
    let audit = crate::api::audit::Audit::new();
    audit.flush_in_background();

    let run_server = Server::build()
        .workers(2)
        .bind("bmcd", (config.host.clone(), config.port), move || {
            let app = App::new()
                .service(
                    web::scope("/api/bmc")
                        // Last wrap is outermost. Audit sits outside
                        // authentication so login, logout and every refusal
                        // are seen after they are answered.
                        .wrap(authentication.clone())
                        .wrap(audit.clone())
                        .app_data(bmc.clone())
                        .app_data(streaming_data_service.clone())
                        .app_data(serial_service.clone())
                        .app_data(tls_facts.clone())
                        .app_data(certificate.clone())
                        .app_data(acme.clone())
                        .app_data(switch.clone())
                        .app_data(address.clone())
                        .app_data(storage.clone())
                        .app_data(otlp_api.clone())
                        .app_data(collector.clone())
                        // `Data::from` the Arc, not `Data::new`: the handlers extract
                        // `Data<LinuxAuthenticator>`, and `Data::new(arc)` would register a
                        // `Data<Arc<LinuxAuthenticator>>`, which actix answers with a bare 500.
                        .app_data(actix_web::web::Data::from(authentication.clone()))
                        .configure(serial_config)
                        // Legacy API: `GET /api/bmc?opt=&type=`
                        .configure(legacy::config)
                        // The same operations, one path each, for clients
                        // that read the specification. Same authenticator,
                        // same app data, same dispatcher.
                        .configure(paths::config)
                        // Who may get in: the local password and the trust
                        // anchor for proxied identity (SQU-209). Its own
                        // module because a password must not travel through
                        // the legacy dispatcher.
                        .configure(crate::api::access::config)
                        .configure(crate::api::tls::config)
                        .configure(crate::api::network::config)
                        .configure(crate::api::address::config)
                        .configure(crate::api::storage::config)
                        .configure(crate::api::otlp::config)
                        .configure(crate::api::syslog::config),
                )
                // The web UI. Must be the last item; see `web_ui` for what the
                // browser may cache.
                .configure(web_ui::config(&config.www));

            HttpService::build()
                .keep_alive(KeepAlive::Os)
                .client_disconnect_timeout(Duration::from_secs(1))
                // Carry the TLS handshake's verdict on the client certificate
                // into the request, where the authentication service can read
                // it. This runs once per CONNECTION, which is the point: a
                // request cannot acquire a certificate by claiming one, and
                // no header can reach this data.
                //
                // `verify_result` is OK on a connection that presented
                // nothing at all -- there was nothing to fail -- so the peer
                // certificate has to be checked for as well. Trusting the
                // verdict alone would admit every anonymous client on the
                // management LAN as a trusted proxy, which is the whole of
                // the authentication bypass this must not have.
                //
                // The connection itself goes first, for the password checks
                // that wait: see `authentication::connection`.
                .on_connect_ext(|stream: &TlsStream<TcpStream>, ext: &mut Extensions| {
                    ext.insert(Connection::of(stream.get_ref()));
                    let ssl = stream.ssl();
                    if ssl.verify_result() != X509VerifyResult::OK {
                        return;
                    }
                    let Some(certificate) = ssl.peer_certificate() else {
                        return;
                    };
                    ext.insert(VerifiedProxy::new(format!(
                        "{:?}",
                        certificate.subject_name()
                    )));
                })
                .h1(map_config(app, |_| AppConfig::default()))
                .openssl(tls.clone())
        })?
        .run();

    // `/metrics` on its own listener: plain HTTP, no credential.
    //
    // It used to be a scope on this same TLS port behind a bespoke token. The
    // token existed for exactly one reason -- so that a credential in a scrape
    // config could not also reach `/api/bmc` and power a node off -- and on a
    // listener that serves nothing but `/metrics` there is nothing else to
    // reach. The property is kept; the mechanism is a port instead of a
    // secret, which is one fewer thing to mint, store, rotate and leak.
    //
    // Plain HTTP because the TLS it sat behind was scraped with verification
    // skipped: the board's certificate is expired and carries no SAN, so
    // nothing could verify it. Unverified TLS is a handshake per scrape on a
    // Cortex-A7 in exchange for nothing, and saying "plain, on a management
    // network" is more honest than implying a protection that was not there.
    //
    // What protects it is the network. This binds the same `host` as the API,
    // so binding the daemon to a management address later covers both.
    let metrics_server = HttpServer::new(move || {
        App::new()
            .app_data(metrics_bmc.clone())
            .app_data(metrics_certificate.clone())
            .app_data(metrics_acme.clone())
            .service(web::scope("/metrics").configure(metrics::config))
    })
    .workers(1)
    .bind((metrics_host, metrics_port))?
    .run();

    let mut futures = vec![run_server, metrics_server];
    if config.redirect_http {
        // redirect requests to 'HTTPS'
        futures.push(
            HttpServer::new(move || {
                // Nothing but the redirect. `/info` used to be served here,
                // unauthenticated and in the clear: firmware version, build
                // time, IPv4 and the br0 MAC to anyone who could reach port 80,
                // and readable passively by anything on the segment. It was the
                // only registration of that handler, so there was no
                // authenticated equivalent to fall back to -- which is why this
                // is a removal rather than a move.
                App::new()
                    .app_data(Data::new(config.port))
                    .app_data(port_80_acme.clone())
                    .default_service(web::route().to(redirect))
            })
            .bind((config.host, HTTP_PORT))?
            .run(),
        );
    }

    // At the signal already: a restart reads the store a second later, and an
    // open connection may keep this process for longer than that.
    let mut terminated = signal(SignalKind::terminate())?;
    let stopping = store_bmc.clone();
    tokio::spawn(async move {
        terminated.recv().await;
        stopping.save_store().await;
    });

    // run server(s)
    join_all(futures).await;
    // What the last requests changed after the signal.
    let saved = store_bmc.save_store().await;
    tracing::info!("exiting {}", env!("CARGO_PKG_NAME"));
    otlp.shutdown().await;
    if !saved {
        // Returning would wait for a write that hangs, however long it does.
        std::process::exit(1);
    }
    Ok(())
}

/// Where an ACME CA asks for the http-01 answer.
const ACME_CHALLENGE: &str = "/.well-known/acme-challenge/";

/// Everything on port 80 is sent to HTTPS, but for a `GET` of a challenge that
/// is being answered now. The path is compared as sent, not decoded, and
/// nothing is read from a file.
async fn redirect(
    request: HttpRequest,
    port: web::Data<u16>,
    acme: web::Data<AcmeService>,
) -> HttpResponse {
    if request.method() == http::Method::GET {
        let answer = request
            .uri()
            .path()
            .strip_prefix(ACME_CHALLENGE)
            .and_then(|token| acme.answer(token));
        if let Some(answer) = answer {
            return HttpResponse::Ok()
                .content_type("application/octet-stream")
                .body(answer);
        }
    }
    let host = request.connection_info().host().to_string();
    let path = request.uri().to_string();
    let redirect_url = format!("https://{}:{}{}", host, port.get_ref(), path);
    HttpResponse::PermanentRedirect()
        .append_header((http::header::LOCATION, redirect_url))
        .finish()
}

fn init_logger(log_config: &Log) {
    let filter = EnvFilter::builder().parse_lossy(log_config.directive.clone());
    let stdout_layer = log_config.stdout.then_some(
        tracing_subscriber::fmt::layer()
            .without_time()
            .with_ansi(log_config.coloring)
            .with_writer(std::io::stdout)
            .compact()
            .with_filter(filter.clone()),
    );

    // Every event at info and above goes to /dev/log. Debug and trace stay
    // on stdout. A missing socket is not fatal: the sink reconnects when
    // rsyslog appears. Audit lines keep their own filter: a `warn` directive
    // must not hide an audit info line, which is how hive already treated
    // `target == "audit"`.
    let sink = SyslogSink::new();
    let audit_layer = tracing_subscriber::fmt::layer()
        .with_writer(sink.clone())
        .with_ansi(false)
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target() == "audit" && *meta.level() <= tracing::Level::INFO
        }));
    let syslog_layer = tracing_subscriber::fmt::layer()
        .with_writer(sink)
        .with_ansi(false)
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_filter(filter)
        .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target() != "audit" && *meta.level() <= tracing::Level::INFO
        }));

    tracing_subscriber::registry()
        .with(stdout_layer)
        .with(audit_layer)
        .with(syslog_layer)
        .with(app::otlp::layer(&log_config.directive))
        .init();
}

const SYSLOG_PATH: &str = "/dev/log";

/// Writes each formatted line to the system log as one datagram.
///
/// rsyslog listens on `/dev/log`. No syslog crate: the wire format for a
/// local datagram is a priority in angle brackets and then the text.
#[derive(Clone)]
struct SyslogSink {
    path: Arc<PathBuf>,
    socket: Arc<std::sync::Mutex<Option<UnixDatagram>>>,
    dropped: Arc<AtomicU64>,
}

impl SyslogSink {
    /// Always present. A missing `/dev/log` is not an error: tests, and a
    /// board whose rsyslog has not started, reconnect on the next line.
    fn new() -> Self {
        Self::open_at(Path::new(SYSLOG_PATH))
    }

    fn open_at(path: &Path) -> Self {
        SyslogSink {
            path: Arc::new(path.to_path_buf()),
            socket: Arc::new(std::sync::Mutex::new(connect_log(path))),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    fn make_writer_for_pri(&self, pri: u8) -> SyslogLine {
        SyslogLine {
            path: self.path.clone(),
            socket: self.socket.clone(),
            dropped: self.dropped.clone(),
            pri,
            line: Vec::new(),
        }
    }
}

fn connect_log(path: &Path) -> Option<UnixDatagram> {
    let socket = UnixDatagram::unbound().ok()?;
    // A full receiver must drop the line rather than stall the daemon.
    socket.set_nonblocking(true).ok()?;
    socket.connect(path).ok()?;
    Some(socket)
}

fn syslog_priority(meta: &Metadata<'_>) -> u8 {
    let facility = if meta.target() == "audit" { 10 } else { 16 };
    let severity = match *meta.level() {
        tracing::Level::ERROR => 3,
        tracing::Level::WARN => 4,
        _ => 6,
    };
    facility * 8 + severity
}

/// Control characters would split a datagram or hide bytes from a reader.
/// Newlines become spaces so the event stays one line; other controls,
/// including NUL, are written as `\xHH`.
fn escape_syslog_text(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &byte in input {
        match byte {
            b'\n' | b'\r' => out.push(b' '),
            0x00..=0x1f | 0x7f => {
                out.extend_from_slice(format!("\\x{byte:02x}").as_bytes());
            }
            _ => out.push(byte),
        }
    }
    out
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SyslogSink {
    type Writer = SyslogLine;

    fn make_writer(&'a self) -> Self::Writer {
        self.make_writer_for_pri(6 + 16 * 8)
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        self.make_writer_for_pri(syslog_priority(meta))
    }
}

/// One event, accumulated and sent when the formatter is done with it.
struct SyslogLine {
    path: Arc<PathBuf>,
    socket: Arc<std::sync::Mutex<Option<UnixDatagram>>>,
    dropped: Arc<AtomicU64>,
    pri: u8,
    line: Vec<u8>,
}

impl SyslogLine {
    fn send(&self, datagram: &[u8]) {
        let Ok(mut slot) = self.socket.lock() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if slot.is_none() {
            *slot = connect_log(&self.path);
        }
        let sent = slot
            .as_ref()
            .is_some_and(|socket| socket.send(datagram).is_ok());
        if !sent {
            *slot = connect_log(&self.path);
            let resent = slot
                .as_ref()
                .is_some_and(|socket| socket.send(datagram).is_ok());
            if !resent {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        self.report_drops(&mut slot);
    }

    /// A drop is counted, then named on the next line that does arrive.
    /// The report is written straight to the socket so it cannot recurse.
    fn report_drops(&self, slot: &mut Option<UnixDatagram>) {
        let n = self.dropped.swap(0, Ordering::Relaxed);
        if n == 0 {
            return;
        }
        let report = format!("<132>bmcd[{}]: {n} log lines dropped", std::process::id());
        let sent = slot
            .as_ref()
            .is_some_and(|socket| socket.send(report.as_bytes()).is_ok());
        if !sent {
            self.dropped.fetch_add(n, Ordering::Relaxed);
        }
    }
}

impl std::io::Write for SyslogLine {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.line.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.line.is_empty() {
            return Ok(());
        }

        let mut datagram = format!("<{}>bmcd[{}]: ", self.pri, std::process::id()).into_bytes();
        datagram.extend_from_slice(&escape_syslog_text(self.line.trim_ascii_end()));
        self.line.clear();

        // A full or absent socket must never take the daemon down, and must
        // never turn into a log line of its own.
        self.send(&datagram);
        Ok(())
    }
}

impl Drop for SyslogLine {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = self.flush();
    }
}

/// `--config` is required to run the daemon. `--openapi` and
/// `--rewrite-interfaces` do one thing and exit, so it is required-unless
/// rather than required.
fn arguments() -> clap::ArgMatches {
    command_line().get_matches()
}

fn command_line() -> clap::Command {
    let command = command!()
        .arg(
            Arg::new("config")
                .long("config")
                .value_parser(value_parser!(PathBuf))
                .required_unless_present_any(["openapi", "rewrite-interfaces"]),
        )
        .arg(
            Arg::new("openapi")
                .long("openapi")
                .action(ArgAction::SetTrue)
                .help("Print this daemon's OpenAPI 3.1 document and exit"),
        )
        .arg(
            Arg::new("rewrite-interfaces")
                .long("rewrite-interfaces")
                .action(ArgAction::SetTrue)
                .help(
                    "Before the network starts: bring an /etc/network/interfaces that bmcd \
                     wrote up to date, and exit",
                ),
        );
    hal::add_arguments(command)
}

/// Reads a key and its certificate file: the leaf, then any intermediates
/// after it, the same layout `PUT /api/bmc/tls/certificate` accepts and
/// writes. Returns the key, the leaf and the intermediates (leaf excluded).
///
/// The intermediates have to come back too. The install handler serves the
/// chain it was given straight away, but at startup this is the only reader
/// of the file: if it kept just the first certificate, every restart would
/// quietly drop the chain, and a client that does not fetch intermediates
/// itself (curl, tpi, most libraries) would stop trusting the board after a
/// reboot that changed nothing about its certificate.
fn load_keys_from_pem<P: AsRef<Path>>(
    private_key: P,
    certificate: P,
) -> anyhow::Result<(PKey<Private>, X509, Vec<X509>)> {
    let mut pkey = Vec::new();
    let mut cert = Vec::new();
    OpenOptions::new()
        .read(true)
        .open(private_key)
        .context("could not open private key file")?
        .read_to_end(&mut pkey)?;
    OpenOptions::new()
        .read(true)
        .open(certificate)
        .context("could not open cert file")?
        .read_to_end(&mut cert)?;

    let rsa_key = PKey::private_key_from_pem(&pkey)?;
    let mut chain = X509::stack_from_pem(&cert)?;
    if chain.is_empty() {
        anyhow::bail!("no certificate in the cert file");
    }
    let leaf = chain.remove(0);
    Ok((rsa_key, leaf, chain))
}

/// The only protocol this daemon offers over ALPN, in OpenSSL's
/// length-prefixed wire form.
const ALPN_HTTP11: &[u8] = b"\x08http/1.1";

/// ASN.1 times are not unix times. OpenSSL will not hand one over directly,
/// so the distance from the epoch is measured and added up; a certificate
/// whose date cannot be read reports nothing rather than 1970, which would
/// fire every expiry alert ever written.
fn certificate_expiry_unix(cert: &X509) -> Option<i64> {
    let epoch = Asn1Time::from_unix(0).ok()?;
    let diff = epoch.diff(cert.not_after()).ok()?;
    Some(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
}

/// `ecdsa-p384`, `ed25519`, `rsa-4096`. The first question anyone asks when a
/// client will not negotiate, and a label rather than prose so a dashboard can
/// group by it.
fn describe_key(key: &PKey<openssl::pkey::Public>) -> String {
    match key.id() {
        Id::RSA => format!("rsa-{}", key.bits()),
        Id::ED25519 => "ed25519".to_string(),
        Id::ED448 => "ed448".to_string(),
        Id::EC => match key.ec_key().ok().and_then(|ec| ec.group().curve_name()) {
            Some(Nid::X9_62_PRIME256V1) => "ecdsa-p256".to_string(),
            Some(Nid::SECP384R1) => "ecdsa-p384".to_string(),
            Some(Nid::SECP521R1) => "ecdsa-p521".to_string(),
            // A curve this build has no name for is still worth reporting:
            // "some EC key" beats an absent series when someone is working
            // out why a handshake fails.
            _ => "ecdsa".to_string(),
        },
        _ => "other".to_string(),
    }
}

/// Returns the acceptor and a description of what it will serve. Both come
/// from one read of the certificate, so `/metrics` cannot disagree with the
/// listener about which certificate is in use.
fn load_tls_config(
    tls_config: &config::Tls,
) -> anyhow::Result<(SslAcceptor, tls_store::ServedCertificate)> {
    let (private_key, cert, chain) =
        load_keys_from_pem(&tls_config.private_key, &tls_config.certificate)?;
    // TLS 1.3 only. Dropping TLS 1.2 is a policy choice: `mozilla_modern_v5`
    // is Mozilla's modern profile and has no 1.2 fallback. The previous
    // profile, `mozilla_intermediate_v5`, already offers 1.3, so this drop
    // is not what creates the 1.3 path.
    //
    // That path has to keep working. A client with Envoy's default curves
    // (`X25519:P-256`) can use a P-384 certificate only on TLS 1.3. Under
    // TLS 1.2 the client's `supported_groups` also constrains the curve of
    // the server certificate (RFC 4492 section 5.1), so that client cannot
    // complete a handshake. Under TLS 1.3 the certificate curve is governed
    // by `signature_algorithms`. See
    // `a_client_with_envoys_default_curves_can_reach_a_p384_certificate`.
    //
    // The pair is NOT set on the builder. It lives in the store, and every
    // new connection is handed whatever is in there at the time -- which is
    // what makes installing a certificate something other than a restart.
    //
    // OpenSSL still wants a certificate on the context at build time for some
    // internal checks, so the current pair is set here as well; the callback
    // below overrides it per connection. Both come from the same read, so a
    // board that never installs anything behaves exactly as before.
    let mut tls = tls_store::acceptor_builder(&private_key, &cert)?;

    let store = tls_store::ServedCertificate::new(tls_store::Served {
        key: private_key,
        leaf: cert.clone(),
        chain,
        source: tls_store::Source::of(&cert),
    });

    // Hand out the current pair, once per handshake.
    //
    // This is SNI's callback and the board has no use for SNI, but OpenSSL
    // runs it for every handshake, including the ones where the client sent
    // no server name -- it is the final handler for that extension, and final
    // handlers run whether or not the extension was present. A BMC is usually
    // reached by address, and an address sends no SNI, so that detail is the
    // difference between this working and this working only in a browser
    // typed a hostname into.
    //
    // A failure here is fatal to the handshake, which is correct: the
    // alternative is serving whatever stale pair the context happens to hold
    // and leaving the operator to wonder why the certificate they installed
    // is not the one being served.
    let for_callback = store.clone();
    tls.set_servername_callback(move |ssl, _alert| {
        let served = for_callback.current();
        ssl.set_certificate(&served.leaf)
            .and_then(|()| ssl.set_private_key(&served.key))
            .map_err(|e| {
                tracing::error!("could not serve the current certificate: {e}");
                SniError::ALERT_FATAL
            })?;
        for issuer in &served.chain {
            // A chain that will not attach is worth a line but not a refused
            // connection: the leaf is what authenticates the board, and a
            // client that already trusts the issuer needs no intermediates.
            if let Err(e) = ssl.add_chain_cert(issuer.clone()) {
                tracing::warn!("could not attach a chain certificate: {e}");
            }
        }
        Ok(())
    });

    // Offer `http/1.1` and nothing else.
    //
    // Advertising `h2` puts HTTP/2 frame parsing in front of the
    // authentication middleware: the connection is handed to the h2 codec the
    // moment ALPN settles, so an unauthenticated caller reaches that parser
    // just by connecting. The h2 release this tree resolves to, 0.3.27, has a
    // known defect, there is no fixed 0.3.x to move to, and the newest
    // actix-http still depends on that line -- so the dependency cannot be
    // updated out of the problem. actix-web 5 is the framework answer and is
    // not something to take on in a security fix.
    //
    // Nothing here needs HTTP/2. A browser talking to a BMC and a Prometheus
    // scrape are both perfectly served by HTTP/1.1, so the cheapest correct
    // answer is to stop offering the protocol whose parser is the problem.
    //
    // A client that offers only `h2` gets `NOACK`: the handshake completes
    // with no ALPN protocol agreed, which is the same fallback actix-web gives
    // a client offering something it does not recognise.
    tls.set_alpn_select_callback(|_ssl, client_protocols| select_alpn(client_protocols));

    // Client certificates, when a CA to judge them by is configured.
    //
    // `PEER` without `FAIL_IF_NO_PEER_CERT` on purpose: this asks every client
    // for a certificate and refuses the handshake if one is offered and does
    // not verify, while letting a client that offers none through to the login
    // page. A browser on the management LAN has no certificate and must still
    // be able to log in -- that is the break-glass path, and it is the whole
    // reason the board keeps its own interface.
    //
    // So a verified certificate is a statement ("a proxy holding our CA's
    // certificate is calling") and its absence is not a denial. What the
    // statement BUYS is decided in the authentication service, not here.
    if let Some(ca) = tls_config.effective_client_ca().as_ref() {
        tls.set_ca_file(ca)
            .with_context(|| format!("loading client CA from {}", ca.display()))?;
        tls.set_verify(SslVerifyMode::PEER);
        tracing::info!("client certificates from {} will be trusted", ca.display());
    }

    // Name this context, so the sessions it hands out are sessions it will
    // take back.
    //
    // OpenSSL refuses to resume a session on a server that asks for client
    // certificates unless the context carries a session id context, and the
    // refusal is not a quiet cache miss -- it is `internal_error`, fatal, sent
    // before a byte of HTTP. The error is `session id context uninitialized`
    // and it is raised on the SERVER, which never logs it, so the only trace
    // is an alert the client cannot explain.
    //
    // That is the intermittent fleet console failure: Envoy keeps one session
    // per upstream cluster and offers it on the next connection it opens, so a
    // third of all new connections to the boards died -- 8 of 28 to one, 19 of
    // 45 to the other -- while every pooled connection was fine. From a
    // browser it looked like a board that randomly stopped answering.
    //
    // The value is derived from the client CA rather than fixed, so a board
    // whose trust anchor is replaced will not resume a session that was
    // authenticated under the old one. The daemon restarts on that change
    // today, which drops every session anyway; this makes it true without
    // depending on the restart.
    let sid_ctx = match tls_config.effective_client_ca().as_ref() {
        Some(ca) => {
            let bytes = std::fs::read(ca)
                .with_context(|| format!("reading client CA from {}", ca.display()))?;
            openssl::hash::hash(openssl::hash::MessageDigest::sha256(), &bytes)?.to_vec()
        }
        None => openssl::hash::hash(openssl::hash::MessageDigest::sha256(), b"bmcd:no-client-ca")?
            .to_vec(),
    };
    // SHA-256 is 32 bytes, which is exactly OpenSSL's maximum.
    tls.set_session_id_context(&sid_ctx)
        .context("setting the session id context")?;

    let facts = store.current().facts();
    if let Some(key) = facts.key.as_deref() {
        tracing::info!(
            "serving a {key} certificate ({})",
            facts.source.as_deref().unwrap_or("unknown origin")
        );
    }
    Ok((tls.build(), store))
}

/// Pick a protocol from the client's ALPN list. `client_protocols` is
/// OpenSSL's wire form: a sequence of length-prefixed names.
fn select_alpn(client_protocols: &[u8]) -> Result<&[u8], AlpnError> {
    select_next_proto(ALPN_HTTP11, client_protocols).ok_or(AlpnError::NOACK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
    use openssl::x509::X509Builder;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};

    /// Port 80 answers the one token that is being asked for, exactly, and
    /// redirects everything else as it always did.
    #[actix_web::test]
    async fn port_80_answers_only_an_active_challenge() {
        use actix_web::test::{call_service, init_service, read_body, TestRequest};

        let board = app::acme::service::tests::Board::new("x");
        let service = board.service(true);
        let tokens = service.tokens();
        let published = tokens
            .publish("tok_en-1", "tok_en-1.thumb")
            .expect("publish");
        let app = init_service(
            App::new()
                .app_data(Data::new(443u16))
                .app_data(Data::from(service.clone()))
                .default_service(web::route().to(redirect)),
        )
        .await;
        let url = |path: &str| format!("http://bmc.lan{path}");

        let request = TestRequest::get().uri(&url("/.well-known/acme-challenge/tok_en-1"));
        let response = call_service(&app, request.to_request()).await;
        assert_eq!(response.status(), 200);
        assert_eq!(read_body(response).await, "tok_en-1.thumb");

        for path in [
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/tok_en-",
            "/.well-known/acme-challenge/tok_en-1x",
            "/.well-known/acme-challenge/TOK_EN-1",
            "/.well-known/acme-challenge/tok_en-1/",
            "/.well-known/acme-challenge/x/../tok_en-1",
            "/.well-known/acme-challenge/../acme-challenge/tok_en-1",
            "/.well-known/acme-challenge/%74ok_en-1",
            "/.well-known//acme-challenge/tok_en-1",
            "/.well-known/acme-challenge/..%2f..%2fetc%2fpasswd",
            "/info",
        ] {
            let request = TestRequest::get().uri(&url(path));
            let response = call_service(&app, request.to_request()).await;
            assert_eq!(response.status(), 308, "{path}");
        }
        for request in [
            TestRequest::post(),
            TestRequest::put(),
            TestRequest::delete(),
        ] {
            let request = request.uri(&url("/.well-known/acme-challenge/tok_en-1"));
            let response = call_service(&app, request.to_request()).await;
            assert_eq!(response.status(), 308);
        }

        drop(published);
        let request = TestRequest::get().uri(&url("/.well-known/acme-challenge/tok_en-1"));
        let response = call_service(&app, request.to_request()).await;
        assert_eq!(response.status(), 308, "no longer active");
    }

    /// `select_alpn` is the whole ALPN policy: `http/1.1` when the client will
    /// take it, and no agreement otherwise. It must never answer `h2`.
    #[test]
    fn alpn_never_selects_h2() {
        // What a browser sends, h2 first.
        assert_eq!(select_alpn(b"\x02h2\x08http/1.1"), Ok(&b"http/1.1"[..]));
        // The same list the other way round.
        assert_eq!(select_alpn(b"\x08http/1.1\x02h2"), Ok(&b"http/1.1"[..]));
        // A client that will only speak HTTP/1.1.
        assert_eq!(select_alpn(b"\x08http/1.1"), Ok(&b"http/1.1"[..]));
        // A client that will only speak HTTP/2 gets no agreement rather than
        // an agreement this daemon does not want to honour.
        assert!(matches!(select_alpn(b"\x02h2"), Err(AlpnError::NOACK)));
        // Anything else, likewise.
        assert!(matches!(
            select_alpn(b"\x08http/3.0"),
            Err(AlpnError::NOACK)
        ));
        assert!(matches!(select_alpn(b""), Err(AlpnError::NOACK)));
    }

    /// The policy above is worth nothing unless it survives into the acceptor
    /// that actually terminates TLS -- which is the failure mode this whole
    /// change exists to avoid, because `HttpServer::bind_openssl()` discards
    /// exactly this configuration without saying so. So run a real handshake
    /// against the real acceptor and read back what was negotiated.
    #[test]
    fn the_acceptor_negotiates_http11_and_never_h2() {
        let dir = tempfile::TempDir::with_prefix("bmcd-alpn").expect("temp dir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        write_self_signed_pair(&key_path, &cert_path);

        let tls = config::Tls {
            private_key: key_path,
            certificate: cert_path,
            client_ca: None,
            identity_header: "x-forwarded-email".to_string(),
        };

        // A browser's list: the acceptor must come back with http/1.1.
        assert_eq!(
            handshake_and_report_alpn(&tls, b"\x02h2\x08http/1.1"),
            Some(b"http/1.1".to_vec())
        );

        // h2 and nothing else: no protocol agreed, and the connection still
        // completes -- the same fallback a client offering something unknown
        // would have got from actix-web.
        assert_eq!(handshake_and_report_alpn(&tls, b"\x02h2"), None);
    }

    /// An unconstrained client gets TLS 1.3. A client pinned to TLS 1.2 gets
    /// no handshake: this daemon does not offer 1.2.
    #[test]
    fn the_acceptor_offers_tls13_and_refuses_tls12() {
        let (_dir, tls) = throwaway_tls_config("bmcd-version");

        assert_eq!(
            handshake_version(&tls, None, None),
            Some("TLSv1.3".to_string()),
            "a client with no constraints should get TLS 1.3"
        );
        assert_eq!(
            handshake_version(&tls, Some(SslVersion::TLS1_2), None),
            None,
            "a client pinned to TLS 1.2 must not complete a handshake"
        );
    }

    /// The regression this is here to prevent, in one assertion.
    ///
    /// The certificate is P-384, because every certificate in this estate is.
    /// Under TLS 1.2 the client's `supported_groups` also constrains the curve
    /// of the server's certificate, so a client offering only X25519 and P-256
    /// -- Envoy's default list -- cannot use it and the handshake fails. Under
    /// TLS 1.3 that list governs the key exchange alone and the connection
    /// succeeds.
    ///
    /// So this test passes only while 1.3 is on offer, and it is exactly the
    /// failure that made two boards look dead behind a working login.
    #[test]
    fn a_client_with_envoys_default_curves_can_reach_a_p384_certificate() {
        let (_dir, tls) = throwaway_tls_config("bmcd-curves");

        assert_eq!(
            handshake_version(&tls, None, Some("X25519:P-256")),
            Some("TLSv1.3".to_string()),
            "a narrow curve list must still reach a P-384 certificate, over 1.3"
        );

        // And the proof that the narrowness is real: pin the same client to
        // TLS 1.2 and it cannot get in at all. If this ever starts passing,
        // the premise above is wrong and the test above proves nothing.
        assert_eq!(
            handshake_version(&tls, Some(SslVersion::TLS1_2), Some("X25519:P-256")),
            None,
            "under TLS 1.2 a P-256-only client cannot use a P-384 certificate"
        );
    }

    /// Whatever certificate an operator installs, the daemon has to serve it.
    ///
    /// The estate rule is EC P-384, cert-manager will mint Ed25519 on request,
    /// a certificate from a public CA is usually still RSA, and P-256 is what
    /// most of the world defaults to. A daemon that quietly serves only some
    /// of these is a daemon that fails at certificate-renewal time, which is
    /// the worst moment to find out.
    ///
    /// Each case is a real handshake against the real acceptor, so it covers
    /// the cipher list and the signature algorithms as well as loading the
    /// PEM.
    #[test]
    fn the_acceptor_serves_every_key_an_operator_might_install() {
        for kind in [
            KeyKind::Rsa2048,
            KeyKind::P256,
            KeyKind::P384,
            KeyKind::P521,
            KeyKind::Ed25519,
        ] {
            let (_dir, tls) = throwaway_tls_config_of(kind, "bmcd-keykind");
            assert_eq!(
                handshake_version(&tls, None, None),
                Some("TLSv1.3".to_string()),
                "a {kind:?} certificate should be served over TLS 1.3"
            );
            assert_eq!(
                handshake_version(&tls, Some(SslVersion::TLS1_2), None),
                None,
                "a {kind:?} certificate must not be served to a TLS 1.2 client"
            );
        }
    }

    /// What `/metrics` will say about each kind of certificate. The expiry is
    /// what SQU-115 needed and did not have; the key label is what anyone
    /// debugging a refused handshake reaches for first.
    #[test]
    fn the_daemon_can_describe_the_certificate_it_serves() {
        let cases = [
            (KeyKind::Rsa2048, "rsa-2048"),
            (KeyKind::P256, "ecdsa-p256"),
            (KeyKind::P384, "ecdsa-p384"),
            (KeyKind::P521, "ecdsa-p521"),
            (KeyKind::Ed25519, "ed25519"),
        ];

        for (kind, expected) in cases {
            let (_dir, tls) = throwaway_tls_config_of(kind, "bmcd-describe");
            let (_acceptor, store) = load_tls_config(&tls).expect("acceptor");
            let facts = store.current().facts();

            assert_eq!(facts.key.as_deref(), Some(expected));

            // The helper writes a certificate valid for one day, so the expiry
            // must land in the next 24 hours. Asserted as a window rather than
            // a value: the point is that an ASN.1 date became a usable unix
            // time at all, which is the step that silently produces 1970 when
            // it goes wrong.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs() as i64;
            let expires = facts.expires_unix.expect("an expiry");
            assert!(
                expires > now && expires <= now + 86_400 + 60,
                "{kind:?}: expiry {expires} is not within the next day of {now}"
            );
        }
    }

    /// A temp dir plus the `config::Tls` pointing into it. The dir is returned
    /// because dropping it deletes the files the acceptor needs.
    fn throwaway_tls_config(name: &str) -> (tempfile::TempDir, config::Tls) {
        throwaway_tls_config_of(KeyKind::P384, name)
    }

    /// The same, on a chosen key type.
    fn throwaway_tls_config_of(kind: KeyKind, name: &str) -> (tempfile::TempDir, config::Tls) {
        let dir = tempfile::TempDir::with_prefix(name).expect("temp dir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        write_self_signed_pair_of(kind, &key_path, &cert_path);
        let tls = config::Tls {
            private_key: key_path,
            certificate: cert_path,
            client_ca: None,
            identity_header: "x-forwarded-email".to_string(),
        };
        (dir, tls)
    }

    /// One handshake against the real acceptor, with the client optionally
    /// capped to a protocol version and optionally restricted to a curve list.
    /// `None` means the handshake did not complete.
    fn handshake_version(
        tls: &config::Tls,
        client_max: Option<SslVersion>,
        client_groups: Option<&str>,
    ) -> Option<String> {
        let (acceptor, _) = load_tls_config(tls).expect("acceptor");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");

        // The server end is allowed to fail: half of what this measures is a
        // handshake that does not happen.
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            acceptor
                .accept(socket)
                .ok()
                .map(|stream| stream.ssl().version_str().to_string())
        });

        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        connector
            .set_max_proto_version(client_max)
            .expect("client max version");
        if let Some(groups) = client_groups {
            connector.set_groups_list(groups).expect("client groups");
        }

        let socket = TcpStream::connect(addr).expect("connect");
        let client_view = connector
            .build()
            .configure()
            .expect("configure")
            .verify_hostname(false)
            .use_server_name_indication(false)
            .connect("localhost", socket)
            .ok()
            .map(|stream| stream.ssl().version_str().to_string());

        let server_view = server.join().expect("server thread");
        assert_eq!(
            client_view, server_view,
            "the two ends disagree about what happened"
        );
        client_view
    }

    /// Runs one TLS handshake against the acceptor `load_tls_config` builds,
    /// with the client offering `client_alpn`, and returns what the client
    /// sees as the negotiated protocol.
    fn handshake_and_report_alpn(tls: &config::Tls, client_alpn: &[u8]) -> Option<Vec<u8>> {
        let (acceptor, _) = load_tls_config(tls).expect("acceptor");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");

        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            let stream = acceptor.accept(socket).expect("server handshake");
            stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec)
        });

        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        connector
            .set_alpn_protos(client_alpn)
            .expect("client alpn list");

        let socket = TcpStream::connect(addr).expect("connect");
        let stream = connector
            .build()
            .configure()
            .expect("configure")
            .verify_hostname(false)
            .use_server_name_indication(false)
            .connect("localhost", socket)
            .expect("client handshake");

        let client_view = stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
        let server_view = server.join().expect("server thread");

        // Both ends have to agree, or the assertion above would be testing the
        // client's opinion of a handshake the server saw differently.
        assert_eq!(client_view, server_view);
        client_view
    }

    /// What happened when a client offered back a session this acceptor gave
    /// it: did the second handshake complete, was it actually a resumption,
    /// and what did the server say if it refused.
    #[derive(Debug)]
    struct Resumption {
        completed: bool,
        reused: bool,
        // Read through `Debug` in the assertion messages, which is where it
        // earns its place: it is the only thing that names the fault.
        #[allow(dead_code)]
        server_error: Option<String>,
    }

    /// Two connections to the real acceptor. The first keeps whatever session
    /// the server hands out; the second offers it back.
    ///
    /// The read after each handshake is load-bearing. Under TLS 1.3 the
    /// session does not exist when the handshake finishes -- the server sends
    /// `NewSessionTicket` afterwards, and the client only learns of it when it
    /// next reads. Grabbing `ssl().session()` straight after connecting finds
    /// nothing, which looks exactly like a server that offered no session.
    fn resumption_report(tls: &config::Tls) -> Resumption {
        use openssl::ssl::{SslSession, SslSessionCacheMode, SslStream};
        use std::io::Read;
        use std::sync::{Arc, Mutex};

        let (acceptor, _) = load_tls_config(tls).expect("acceptor");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");

        // Serve exactly two connections, reporting the first refusal. The
        // server end is where the interesting failure lives: a client only
        // ever sees the alert.
        let server = std::thread::spawn(move || {
            let mut failure: Option<String> = None;
            for _ in 0..2 {
                let (socket, _) = listener.accept().expect("accept");
                match acceptor.accept(socket) {
                    Ok(mut stream) => {
                        let _ = stream.write_all(b"ok");
                        let _ = stream.flush();
                        // Hold the connection open long enough for the client
                        // to read, and with it the session ticket.
                        let mut sink = [0u8; 1];
                        let _ = stream.read(&mut sink);
                    }
                    Err(e) => {
                        if failure.is_none() {
                            failure = Some(e.to_string());
                        }
                    }
                }
            }
            failure
        });

        let kept: Arc<Mutex<Option<SslSession>>> = Arc::new(Mutex::new(None));
        let sink = kept.clone();

        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        // A client context caches nothing by default, and the callback that
        // hands us the ticket never fires without this.
        connector.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        connector.set_new_session_callback(move |_ssl, session| {
            let mut slot = sink.lock().expect("session slot");
            if slot.is_none() {
                *slot = Some(session);
            }
        });
        let connector = connector.build();

        // First connection: take whatever session is offered.
        {
            let socket = TcpStream::connect(addr).expect("connect");
            let mut stream = connector
                .configure()
                .expect("configure")
                .verify_hostname(false)
                .use_server_name_indication(false)
                .connect("localhost", socket)
                .expect("first handshake");
            let mut buf = [0u8; 2];
            let _ = stream.read(&mut buf);
        }

        let session = kept.lock().expect("session slot").take();
        let Some(session) = session else {
            // No session on offer at all is a different failure from a session
            // that is refused, and the caller needs to be able to tell them
            // apart.
            let server_error = server.join().expect("server thread");
            return Resumption {
                completed: false,
                reused: false,
                server_error: server_error.or(Some("no session was issued".to_string())),
            };
        };

        // Second connection: offer it back.
        let socket = TcpStream::connect(addr).expect("connect");
        let mut ssl = connector
            .configure()
            .expect("configure")
            .verify_hostname(false)
            .use_server_name_indication(false)
            .into_ssl("localhost")
            .expect("ssl");
        // Safe here: the session came from this same client context moments
        // ago and outlives the handshake below.
        unsafe { ssl.set_session(&session).expect("offer the session back") };

        let mut stream = SslStream::new(ssl, socket).expect("stream");
        let completed = stream.connect().is_ok();
        let reused = completed && stream.ssl().session_reused();
        if completed {
            let mut buf = [0u8; 2];
            let _ = stream.read(&mut buf);
        }
        drop(stream);

        let server_error = server.join().expect("server thread");
        Resumption {
            completed,
            reused,
            server_error,
        }
    }

    /// A session this daemon hands out has to be one it will take back.
    ///
    /// This is the fault behind the intermittent console failures on the
    /// fleet. Envoy keeps one upstream session per cluster and offers it on
    /// the next connection it opens; the board answered `internal_error` and
    /// the connection died before a byte of HTTP. Measured on the gateway, a
    /// third of all new upstream connections to the two boards failed this way
    /// -- 8 of 28 to one, 19 of 45 to the other -- while every pooled
    /// connection was fine, which is why it looked random from a browser.
    ///
    /// OpenSSL will not resume a session on a server that asks for client
    /// certificates unless the context carries a session id context, and
    /// refusing is not a cache miss: it is a fatal alert. So the fault
    /// appeared the day client certificates were switched on, in 2.30.0, and
    /// nothing about it is visible from the daemon's own side.
    #[test]
    fn a_session_this_daemon_issues_can_be_resumed() {
        let (_dir, tls) = throwaway_tls_config("bmcd-resume");
        let plain = resumption_report(&tls);
        assert!(
            plain.completed && plain.reused,
            "a board with no client CA should resume: {plain:?}"
        );

        // The same acceptor, with a client CA configured -- which is what
        // turns on `SslVerifyMode::PEER`, and is how every board in the fleet
        // is set up.
        let (_ca_dir, mut with_ca) = throwaway_tls_config("bmcd-resume-mtls");
        with_ca.client_ca = Some(with_ca.certificate.clone());
        let mtls = resumption_report(&with_ca);
        assert!(
            mtls.completed,
            "asking for client certificates must not make a session unresumable: {mtls:?}"
        );
        assert!(
            mtls.reused,
            "the second handshake completed but started a new session: {mtls:?}"
        );
    }

    /// Which kind of key a throwaway certificate is built on. An operator can
    /// install any of these -- the estate rule is P-384, cert-manager will
    /// happily mint Ed25519, and a certificate bought from a public CA is
    /// still usually RSA -- so all of them have to work.
    #[derive(Clone, Copy, Debug)]
    enum KeyKind {
        Rsa2048,
        P256,
        P384,
        P521,
        Ed25519,
    }

    impl KeyKind {
        fn generate(self) -> PKey<Private> {
            match self {
                // 2048 rather than 4096: this runs in a unit test on every
                // developer's machine and in CI, and the bit count is not what
                // is under test.
                KeyKind::Rsa2048 => {
                    PKey::from_rsa(Rsa::generate(2048).expect("rsa key")).expect("pkey")
                }
                KeyKind::P256 => Self::ec(Nid::X9_62_PRIME256V1),
                KeyKind::P384 => Self::ec(Nid::SECP384R1),
                KeyKind::P521 => Self::ec(Nid::SECP521R1),
                KeyKind::Ed25519 => PKey::generate_ed25519().expect("ed25519 key"),
            }
        }

        fn ec(nid: Nid) -> PKey<Private> {
            let group = EcGroup::from_curve_name(nid).expect("curve");
            PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey")
        }

        /// Ed25519 carries its own hash and REFUSES a digest: passing one to
        /// `X509Builder::sign` fails. Everything else needs one named.
        fn digest(self) -> MessageDigest {
            match self {
                KeyKind::Ed25519 => MessageDigest::null(),
                KeyKind::P521 => MessageDigest::sha512(),
                KeyKind::P384 => MessageDigest::sha384(),
                _ => MessageDigest::sha256(),
            }
        }
    }

    /// A throwaway self-signed certificate on `kind`, written out as the PEM
    /// pair `load_keys_from_pem` expects.
    fn write_self_signed_pair_of(kind: KeyKind, key_path: &Path, cert_path: &Path) {
        let pkey = kind.generate();

        let mut builder = X509Builder::new().expect("x509 builder");
        builder.set_version(2).expect("version");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
            .expect("not after");
        builder.set_pubkey(&pkey).expect("pubkey");
        builder.sign(&pkey, kind.digest()).expect("self-sign");
        let cert = builder.build();

        std::fs::File::create(key_path)
            .expect("key file")
            .write_all(&pkey.private_key_to_pem_pkcs8().expect("key pem"))
            .expect("write key");
        std::fs::File::create(cert_path)
            .expect("cert file")
            .write_all(&cert.to_pem().expect("cert pem"))
            .expect("write cert");
    }

    /// The estate's own key type, for the tests that do not care which.
    fn write_self_signed_pair(key_path: &Path, cert_path: &Path) {
        write_self_signed_pair_of(KeyKind::P384, key_path, cert_path);
    }

    /// A pair in memory, with `cn` as its subject, so two of them can be told
    /// apart from the client end of a handshake.
    fn pair_named(cn: &str) -> (PKey<Private>, X509) {
        let pkey = KeyKind::P384.generate();

        let mut name = openssl::x509::X509NameBuilder::new().expect("name builder");
        name.append_entry_by_nid(Nid::COMMONNAME, cn).expect("cn");
        let name = name.build();

        let mut builder = X509Builder::new().expect("x509 builder");
        builder.set_version(2).expect("version");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
            .expect("not after");
        builder.set_pubkey(&pkey).expect("pubkey");
        builder
            .sign(&pkey, KeyKind::P384.digest())
            .expect("self-sign");
        (pkey, builder.build())
    }

    /// One handshake against `acceptor`, from a client that sends NO server
    /// name, returning the subject of the certificate it was offered.
    fn subject_offered_without_sni(acceptor: &SslAcceptor) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = acceptor.clone();

        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            let _ = acceptor.accept(socket);
        });

        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        let socket = TcpStream::connect(addr).expect("connect");
        let stream = connector
            .build()
            .configure()
            .expect("configure")
            .verify_hostname(false)
            // The whole point. A client reaching a BMC by address sends no
            // SNI, and this is the callback's hardest case.
            .use_server_name_indication(false)
            .connect("localhost", socket)
            .expect("handshake");

        let subject = stream
            .ssl()
            .peer_certificate()
            .expect("the server sent a certificate")
            .subject_name()
            .entries()
            .map(|e| e.data().to_string().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(",");

        drop(stream);
        server.join().expect("server thread");
        subject
    }

    /// Installing a certificate must change what the next connection is
    /// served, without the listener being rebuilt -- that is the whole reason
    /// the pair lives in a store rather than on the acceptor.
    ///
    /// And it must do so for a client that sent no server name. The mechanism
    /// is OpenSSL's SNI callback, which reads as though it only fires when a
    /// name was sent; it does not, and a BMC is reached by address far more
    /// often than by name. If that ever changes, every board would keep
    /// serving its startup certificate while the API reported the new one.
    #[test]
    fn serves_the_current_pair_to_a_client_without_sni() {
        let (_dir, tls) = throwaway_tls_config("bmcd-hot-swap");
        let (acceptor, store) = load_tls_config(&tls).expect("acceptor");

        let before = subject_offered_without_sni(&acceptor);

        let (key, leaf) = pair_named("installed-by-the-operator");
        store.replace(tls_store::Served {
            key,
            leaf,
            chain: Vec::new(),
            source: tls_store::Source::Installed,
        });

        let after = subject_offered_without_sni(&acceptor);
        assert_ne!(
            before, after,
            "the same certificate was served after a replace"
        );
        assert!(
            after.contains("installed-by-the-operator"),
            "expected the installed certificate, got {after}"
        );
    }

    /// A certificate installed with its chain must still be served with that
    /// chain after the daemon restarts. The install handler writes leaf and
    /// intermediates to one file and serves both at once; startup reads that
    /// file again, and it once kept only the leaf -- so a BMC that rebooted
    /// went on serving its CA-issued certificate with no intermediate, and
    /// every client that does not fetch intermediates itself refused it.
    #[test]
    fn serves_the_chain_from_the_file_after_a_restart() {
        let (ca_key, ca) = pair_named("bmcd-test-intermediate");

        let leaf_key = KeyKind::P384.generate();
        let mut name = openssl::x509::X509NameBuilder::new().expect("name builder");
        name.append_entry_by_nid(Nid::COMMONNAME, "bmcd-test-leaf")
            .expect("cn");
        let name = name.build();
        let mut builder = X509Builder::new().expect("x509 builder");
        builder.set_version(2).expect("version");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(ca.subject_name()).expect("issuer");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
            .expect("not before");
        builder
            .set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
            .expect("not after");
        builder.set_pubkey(&leaf_key).expect("pubkey");
        builder
            .sign(&ca_key, KeyKind::P384.digest())
            .expect("sign by the intermediate");
        let leaf = builder.build();

        // The file as the install handler leaves it: leaf first, then chain.
        let dir = tempfile::TempDir::with_prefix("bmcd-chain").expect("temp dir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        std::fs::write(
            &key_path,
            leaf_key.private_key_to_pem_pkcs8().expect("key pem"),
        )
        .expect("write key");
        let mut bundle = leaf.to_pem().expect("leaf pem");
        bundle.extend(ca.to_pem().expect("intermediate pem"));
        std::fs::write(&cert_path, bundle).expect("write cert");
        let tls = config::Tls {
            private_key: key_path,
            certificate: cert_path,
            client_ca: None,
            identity_header: "x-forwarded-email".to_string(),
        };

        // What a freshly started daemon builds from that file.
        let (acceptor, store) = load_tls_config(&tls).expect("acceptor");
        assert_eq!(store.current().chain.len(), 1, "the chain was not loaded");

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            let _ = acceptor.accept(socket);
        });
        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        let socket = TcpStream::connect(addr).expect("connect");
        let stream = connector
            .build()
            .configure()
            .expect("configure")
            .verify_hostname(false)
            .use_server_name_indication(false)
            .connect("localhost", socket)
            .expect("handshake");

        let offered: Vec<String> = stream
            .ssl()
            .peer_cert_chain()
            .expect("the server sent a chain")
            .iter()
            .map(|c| {
                c.subject_name()
                    .entries()
                    .map(|e| e.data().to_string().unwrap_or_default())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect();
        drop(stream);
        server.join().expect("server thread");

        assert_eq!(
            offered,
            vec![
                "bmcd-test-leaf".to_string(),
                "bmcd-test-intermediate".to_string()
            ],
            "a restarted daemon must send the leaf and its intermediate"
        );
    }

    /// `/metrics` reads through the same store, so it cannot report the
    /// startup certificate while the listener serves another one.
    #[test]
    fn the_reported_facts_follow_the_swap() {
        let (_dir, tls) = throwaway_tls_config("bmcd-swap-facts");
        let (_acceptor, store) = load_tls_config(&tls).expect("acceptor");
        assert_eq!(
            store.current().facts().source.as_deref(),
            Some("installed"),
            "a throwaway certificate is not the board's own generator's"
        );

        let (key, leaf) = pair_named(tls_store::SELF_SIGNED_ISSUER);
        store.replace(tls_store::Served {
            key,
            leaf,
            chain: Vec::new(),
            source: tls_store::Source::SelfSigned,
        });
        assert_eq!(
            store.current().facts().source.as_deref(),
            Some("self-signed")
        );
    }

    /// The init script runs it with no config file, and nothing else must
    /// start: an option this build does not know is an error, not a daemon.
    #[test]
    fn rewrite_interfaces_needs_no_config_and_unknown_options_are_refused() {
        let arguments = command_line()
            .try_get_matches_from(["bmcd", "--rewrite-interfaces"])
            .expect("no --config needed");
        assert!(arguments.get_flag("rewrite-interfaces"));
        assert!(command_line()
            .try_get_matches_from(["bmcd", "--not-an-option"])
            .is_err());
        assert!(command_line().try_get_matches_from(["bmcd"]).is_err());
    }

    fn syslog_meta(target: &'static str, level: tracing::Level) -> tracing::Metadata<'static> {
        tracing::Metadata::new(
            "event",
            target,
            level,
            None,
            None,
            None,
            tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&Dummy)),
            tracing::metadata::Kind::EVENT,
        )
    }

    struct Dummy;
    impl tracing::callsite::Callsite for Dummy {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            unreachable!()
        }
    }

    #[test]
    fn syslog_priority_follows_level_and_facility() {
        assert_eq!(
            syslog_priority(&syslog_meta("audit", tracing::Level::ERROR)),
            83
        );
        assert_eq!(
            syslog_priority(&syslog_meta("audit", tracing::Level::WARN)),
            84
        );
        assert_eq!(
            syslog_priority(&syslog_meta("audit", tracing::Level::INFO)),
            86
        );
        assert_eq!(
            syslog_priority(&syslog_meta("bmcd", tracing::Level::ERROR)),
            131
        );
        assert_eq!(
            syslog_priority(&syslog_meta("bmcd", tracing::Level::WARN)),
            132
        );
        assert_eq!(
            syslog_priority(&syslog_meta("bmcd", tracing::Level::INFO)),
            134
        );
    }

    fn bind_log(dir: &tempfile::TempDir) -> (PathBuf, UnixDatagram) {
        let path = dir.path().join("log");
        let socket = UnixDatagram::bind(&path).expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        (path, socket)
    }

    fn recv_line(socket: &UnixDatagram) -> String {
        let mut buf = [0u8; 2048];
        let n = socket.recv(&mut buf).expect("datagram");
        String::from_utf8(buf[..n].to_vec()).expect("utf8")
    }

    fn with_syslog(path: &Path, directive: &str, emit: impl FnOnce()) {
        let sink = SyslogSink::open_at(path);
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(sink.clone())
                    .with_ansi(false)
                    .without_time()
                    .with_level(false)
                    .with_target(false)
                    .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
                        meta.target() == "audit" && *meta.level() <= tracing::Level::INFO
                    })),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(sink)
                    .with_ansi(false)
                    .without_time()
                    .with_level(false)
                    .with_target(false)
                    .with_filter(EnvFilter::builder().parse_lossy(directive))
                    .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
                        meta.target() != "audit" && *meta.level() <= tracing::Level::INFO
                    })),
            );
        tracing::subscriber::with_default(subscriber, emit);
    }

    #[test]
    fn a_datagram_carries_priority_facility_and_the_wire_prefix() {
        let dir = tempfile::TempDir::with_prefix("bmcd-syslog-pri").expect("temp dir");
        let (path, socket) = bind_log(&dir);
        with_syslog(&path, "info", || {
            tracing::info!(target: "audit", "audit-info");
            tracing::warn!("plain-warn");
            tracing::error!("plain-error");
        });

        let audit = recv_line(&socket);
        assert!(
            audit.starts_with(&format!("<86>bmcd[{}]: ", std::process::id())),
            "{audit}"
        );
        assert!(audit.contains("audit-info"), "{audit}");
        assert!(!audit.contains('\n'), "{audit}");

        let warn = recv_line(&socket);
        assert!(
            warn.starts_with(&format!("<132>bmcd[{}]: ", std::process::id())),
            "{warn}"
        );
        assert!(warn.contains("plain-warn"), "{warn}");

        let error = recv_line(&socket);
        assert!(
            error.starts_with(&format!("<131>bmcd[{}]: ", std::process::id())),
            "{error}"
        );
        assert!(error.contains("plain-error"), "{error}");
    }

    #[test]
    fn a_warn_directive_still_sends_audit_info() {
        let dir = tempfile::TempDir::with_prefix("bmcd-syslog-audit-warn").expect("temp dir");
        let (path, socket) = bind_log(&dir);
        socket.set_nonblocking(true).expect("nonblocking receiver");
        with_syslog(&path, "warn", || {
            tracing::info!(target: "audit", "audit-must-still-reach-the-log");
            tracing::info!("plain-info-must-stay-off-the-log");
        });

        let line = recv_line(&socket);
        assert!(line.contains("audit-must-still-reach-the-log"), "{line}");
        let mut buf = [0u8; 2048];
        assert!(
            socket.recv(&mut buf).is_err(),
            "plain info reached the system log under a warn directive"
        );
    }

    #[test]
    fn a_debug_event_is_not_sent() {
        let dir = tempfile::TempDir::with_prefix("bmcd-syslog-debug").expect("temp dir");
        let (path, socket) = bind_log(&dir);
        socket.set_nonblocking(true).expect("nonblocking receiver");
        with_syslog(&path, "debug", || {
            tracing::debug!("debug-must-stay-on-stdout");
            tracing::info!("info-must-reach-the-log");
        });

        let line = recv_line(&socket);
        assert!(line.contains("info-must-reach-the-log"), "{line}");
        let mut buf = [0u8; 2048];
        assert!(
            socket.recv(&mut buf).is_err(),
            "debug reached the system log"
        );
    }

    #[test]
    fn a_missing_dev_log_is_not_an_error() {
        let sink = SyslogSink::open_at(Path::new("/no/such/bmcd-dev-log"));
        use tracing_subscriber::fmt::MakeWriter;
        let mut writer = sink.make_writer_for(&syslog_meta("bmcd", tracing::Level::INFO));
        writer.write_all(b"no-logger\n").expect("write");
    }

    #[test]
    fn the_sink_reconnects_after_the_logger_restarts() {
        let dir = tempfile::TempDir::with_prefix("bmcd-syslog-reconnect").expect("temp dir");
        let (path, first) = bind_log(&dir);
        let sink = SyslogSink::open_at(&path);

        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut writer = sink.make_writer_for(&syslog_meta("bmcd", tracing::Level::INFO));
            writer.write_all(b"before-restart\n").expect("write");
        }
        let before = recv_line(&first);
        assert!(before.contains("before-restart"), "{before}");

        drop(first);
        std::fs::remove_file(&path).ok();

        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut writer = sink.make_writer_for(&syslog_meta("bmcd", tracing::Level::INFO));
            writer.write_all(b"during-restart\n").expect("write");
        }

        let second = UnixDatagram::bind(&path).expect("rebind");
        second
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut writer = sink.make_writer_for(&syslog_meta("bmcd", tracing::Level::INFO));
            writer.write_all(b"after-restart\n").expect("write");
        }
        let after = recv_line(&second);
        assert!(after.contains("after-restart"), "{after}");
        assert!(
            after.starts_with(&format!("<134>bmcd[{}]: ", std::process::id())),
            "{after}"
        );
    }

    #[test]
    fn a_full_socket_does_not_block() {
        let dir = tempfile::TempDir::with_prefix("bmcd-syslog-full").expect("temp dir");
        let (path, socket) = bind_log(&dir);
        let sink = SyslogSink::open_at(&path);
        let started = std::time::Instant::now();
        let mut i = 0;
        while sink.dropped.load(Ordering::Relaxed) == 0 && i < 50_000 {
            use tracing_subscriber::fmt::MakeWriter;
            let mut writer = sink.make_writer_for(&syslog_meta("bmcd", tracing::Level::INFO));
            let line = format!("fill-{i}-{}\n", "x".repeat(512));
            writer.write_all(line.as_bytes()).expect("write");
            i += 1;
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a full log socket blocked the sender"
        );
        assert!(
            sink.dropped.load(Ordering::Relaxed) > 0,
            "the socket never filled, so nothing was dropped"
        );
        // Drain what arrived, then the next line names the drops.
        socket.set_nonblocking(true).expect("nonblocking");
        let mut buf = [0u8; 2048];
        while socket.recv(&mut buf).is_ok() {}
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut writer = sink.make_writer_for(&syslog_meta("bmcd", tracing::Level::INFO));
            writer.write_all(b"after-full\n").expect("write");
        }
        let after = recv_line(&socket);
        assert!(after.contains("after-full"), "{after}");
        let report = recv_line(&socket);
        assert!(report.contains("log lines dropped"), "{report}");
        drop(socket);
    }

    #[test]
    fn nul_and_line_breaks_are_escaped_onto_one_line() {
        assert_eq!(escape_syslog_text(b"ab\0c\nd\re\x7f"), b"ab\\x00c d e\\x7f");

        let dir = tempfile::TempDir::with_prefix("bmcd-syslog-escape").expect("temp dir");
        let (path, socket) = bind_log(&dir);
        with_syslog(&path, "info", || {
            tracing::info!("typed {}", "root\0\nadmin");
        });
        let line = recv_line(&socket);
        assert!(!line.contains('\0'), "{line:?}");
        assert!(!line.contains('\n'), "{line:?}");
        assert!(line.contains("root\\x00 admin"), "{line}");
    }
}
