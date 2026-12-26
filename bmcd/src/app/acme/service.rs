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

//! The one task that keeps the certificate current, and what the API asks of
//! it.
//!
//! Nothing here is on the path of a request: the daemon starts and serves
//! without the CA, and a failure of any kind leaves the served certificate as
//! it was. One lock covers the settings and every write of the certificate, so
//! an attempt that was overtaken (switched off, settings changed) writes
//! nothing.

use super::order::{self, Failure, Tokens};
use super::{
    fingerprint, identifier, parse_ca_bundle, parse_directory_url, parse_eab, parse_name,
    parse_names, read_eab, read_json, remove, remove_secret, schedule, write_eab, write_json, Eab,
    Issued, Paths, Settings, StoredAccount,
};
use crate::tls_store::{Served, ServedCertificate, Source};
use crate::utils::write_durably_with_mode;
use futures::future::BoxFuture;
use instant_acme::{AccountCredentials, Identifier};
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

/// How often the plan is looked at again. A step of the clock and a new host
/// name are seen within this.
const TICK: Duration = Duration::from_secs(5);
/// Between a certificate and the next order, whatever its dates say.
const MIN_GAP: Duration = Duration::from_secs(30);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(300);
/// How far ahead of the board's clock the CA's may be.
const CLOCK_LEEWAY_SECS: i64 = 300;
const MAX_CHAIN: usize = 8;
/// Names a CA may add to those asked for, say the common name again.
const EXTRA_NAMES: usize = 3;

pub type Probe<T> = Arc<dyn Fn() -> BoxFuture<'static, T> + Send + Sync>;

/// What the service asks of the board.
#[derive(Clone)]
pub struct Environment {
    pub clock_synchronised: Probe<bool>,
    pub hostname: Probe<Option<String>>,
    /// Unix seconds.
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Default for Environment {
    fn default() -> Self {
        Environment {
            clock_synchronised: Arc::new(
                || Box::pin(crate::app::health_info::clock_synchronised()),
            ),
            hostname: Arc::new(|| {
                Box::pin(async {
                    let raw = crate::app::hostname::current().await?;
                    let name =
                        crate::app::hostname::trimmed(&crate::app::hostname::normalize(&raw));
                    (!name.is_empty()).then_some(name)
                })
            }),
            now: Arc::new(unix_now),
        }
    }
}

/// What the API was asked to store.
pub struct Change {
    pub directory_url: String,
    pub ca_bundle: String,
    pub names: Vec<String>,
    pub eab: EabChange,
    pub replace_installed: bool,
}

pub enum EabChange {
    /// Not mentioned: kept, if the CA is the same.
    Keep,
    Remove,
    Set {
        key_id: String,
        hmac_key: String,
    },
}

#[derive(Debug, PartialEq)]
pub enum Refusal {
    Invalid(String),
    Conflict(String),
    Failed(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Invalid(m) | Refusal::Conflict(m) | Refusal::Failed(m) => f.write_str(m),
        }
    }
}

/// `GET /api/bmc/tls/acme`. No secret is a field of this.
#[derive(Debug, Serialize)]
pub struct View {
    pub enabled: bool,
    pub directory_url: Option<String>,
    pub ca_bundle: Option<String>,
    pub names: Vec<String>,
    pub eab_key_id: Option<String>,
    pub last_success: Option<String>,
    pub last_attempt: Option<String>,
    pub last_error: Option<String>,
    pub next_attempt: Option<String>,
    pub waiting_for_clock: bool,
    /// The number of the last PUT or renew since the daemon started.
    pub requested: u64,
    /// The highest of those whose attempt has ended.
    pub finished: u64,
    /// An attempt is under way.
    pub running: bool,
}

/// For `/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metrics {
    pub enabled: bool,
    pub last_success_unix: Option<i64>,
    /// Failed attempts since the daemon started.
    pub failures: u64,
}

#[derive(Default)]
struct State {
    settings: Option<Settings>,
    issued: Issued,
    last_success: Option<i64>,
    last_attempt: Option<i64>,
    last_error: Option<String>,
    next_attempt: Option<i64>,
    waiting_for_clock: bool,
    /// In a row, for the back-off.
    failures: u32,
    failures_total: u64,
    retry_at: Option<Instant>,
    succeeded_at: Option<Instant>,
    /// Somebody asked for an attempt now.
    forced: bool,
    /// Requests, counted so that a client knows when its own is over.
    requested: u64,
    finished: u64,
    running: bool,
}

impl State {
    /// Ends the requests up to `request`, with what became of them.
    fn end(&mut self, request: u64, error: Option<String>) {
        self.finished = self.finished.max(request);
        self.last_error = error;
    }
}

pub struct AcmeService {
    paths: Paths,
    key_file: PathBuf,
    certificate_file: PathBuf,
    served: ServedCertificate,
    /// Port 80 is listening. Without it the CA cannot check the board.
    port_80: bool,
    environment: Environment,
    tokens: Tokens,
    state: Mutex<State>,
    /// Changes with the settings: an attempt under way is dropped.
    generation: watch::Sender<u64>,
    wake: Notify,
}

enum Plan {
    Wait(Duration),
    Attempt,
    /// Nothing can be done until somebody changes something.
    Blocked(&'static str),
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn unix(time: &Asn1TimeRef) -> Option<i64> {
    let diff = Asn1Time::from_unix(0).ok()?.diff(time).ok()?;
    Some(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
}

fn rfc3339(seconds: i64) -> Option<String> {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn lifetime(certificate: &X509) -> Option<i64> {
    Some(unix(certificate.not_after())? - unix(certificate.not_before())?)
}

/// Seconds until the certificate is due.
fn until_renewal(certificate: &X509, now: i64) -> u64 {
    let seed = certificate
        .digest(openssl::hash::MessageDigest::sha256())
        .ok()
        .and_then(|d| Some(u16::from_le_bytes([*d.first()?, *d.get(1)?])))
        .unwrap_or_default();
    match (
        unix(certificate.not_before()),
        unix(certificate.not_after()),
    ) {
        (Some(from), Some(to)) => {
            u64::try_from(schedule::renew_at(from, to, seed).saturating_sub(now)).unwrap_or(0)
        }
        // Dates that cannot be read are not worth waiting on.
        _ => 0,
    }
}

fn same_names(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|name| b.contains(name))
}

/// Every name asked for is in the certificate.
fn covers(certificate: &X509, names: &[String]) -> bool {
    let asserted = crate::api::tls::names_in(certificate);
    names.iter().all(|name| {
        asserted.iter().any(|have| match identifier(name) {
            Identifier::Ip(wanted) => have.parse() == Ok(wanted),
            _ => have.eq_ignore_ascii_case(name),
        })
    })
}

impl AcmeService {
    pub fn new(
        paths: Paths,
        tls: &crate::config::Tls,
        port_80: bool,
        served: ServedCertificate,
        environment: Environment,
    ) -> Self {
        let mut state = State::default();
        match read_json::<Settings>(&paths.settings) {
            Ok(settings) => state.settings = settings,
            Err(e) => {
                tracing::error!("ACME stays off: {e}");
                state.last_error = Some(e);
            }
        }
        match read_json::<Issued>(&paths.issued) {
            Ok(issued) => state.issued = issued.unwrap_or_default(),
            Err(e) => tracing::warn!("{e}"),
        }

        // The pair was read at start-up and its issuer says `installed`.
        let current = served.current();
        if current.source == Source::Installed && state.issued.knows(&current.leaf) {
            state.last_success = Some(state.issued.issued_at);
            served.replace(Served {
                key: current.key.clone(),
                leaf: current.leaf.clone(),
                chain: current.chain.clone(),
                source: Source::Acme,
            });
        }

        AcmeService {
            paths,
            key_file: tls.private_key.clone(),
            certificate_file: tls.certificate.clone(),
            served,
            port_80,
            environment,
            tokens: Tokens::default(),
            state: Mutex::new(state),
            generation: watch::Sender::new(0),
            wake: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The http-01 answer for `token`, when one is being asked for.
    pub fn answer(&self, token: &str) -> Option<String> {
        self.tokens.answer(token)
    }

    #[cfg(test)]
    pub(crate) fn tokens(&self) -> Tokens {
        self.tokens.clone()
    }

    /// Runs `write`, unless ACME owns the certificate. Held over the write, so
    /// an attempt cannot slip in between.
    pub fn unless_enabled<T>(&self, write: impl FnOnce() -> T) -> Option<T> {
        let state = self.state();
        state.settings.is_none().then(write)
    }

    pub fn view(&self) -> View {
        let state = self.state();
        let settings = state.settings.as_ref();
        View {
            enabled: settings.is_some(),
            directory_url: settings.map(|s| s.directory_url.clone()),
            ca_bundle: settings.map(|s| s.ca_bundle.clone()),
            names: settings.map(|s| s.names.clone()).unwrap_or_default(),
            eab_key_id: settings.and_then(|s| s.eab_key_id.clone()),
            last_success: state.last_success.and_then(rfc3339),
            last_attempt: state.last_attempt.and_then(rfc3339),
            last_error: state.last_error.clone(),
            next_attempt: state.next_attempt.and_then(rfc3339),
            waiting_for_clock: state.waiting_for_clock,
            requested: state.requested,
            finished: state.finished,
            running: state.running,
        }
    }

    pub fn metrics(&self) -> Metrics {
        let state = self.state();
        Metrics {
            enabled: state.settings.is_some(),
            last_success_unix: state.last_success,
            failures: state.failures_total,
        }
    }

    /// Checks and stores the settings, then asks for a certificate.
    pub fn configure(&self, change: Change) -> Result<(), Refusal> {
        if !self.port_80 {
            return Err(Refusal::Conflict(
                "the CA checks the board on port 80, which is closed; turn the redirect from HTTP \
                 on first (`redirect_http: true` in config.yaml)"
                    .to_string(),
            ));
        }
        let directory_url = parse_directory_url(&change.directory_url).map_err(Refusal::Invalid)?;
        parse_ca_bundle(&change.ca_bundle).map_err(Refusal::Invalid)?;
        let names = parse_names(&change.names).map_err(Refusal::Invalid)?;
        let new_eab: Option<Eab> = match &change.eab {
            EabChange::Set { key_id, hmac_key } => {
                Some(parse_eab(key_id, hmac_key).map_err(Refusal::Invalid)?)
            }
            _ => None,
        };

        let mut state = self.state();
        let served = self.served.current();
        let installed = served.source == Source::Installed;
        if installed && !change.replace_installed {
            return Err(Refusal::Conflict(
                "a certificate that you installed is being served; say that ACME may replace it \
                 (`\"replace_installed\": true`)"
                    .to_string(),
            ));
        }

        let old = state.settings.as_ref();
        let same_ca = old.is_some_and(|o| o.directory_url == directory_url);
        let eab_key_id = match &change.eab {
            EabChange::Set { key_id, .. } => Some(key_id.clone()),
            EabChange::Remove => None,
            EabChange::Keep if same_ca => old.and_then(|o| o.eab_key_id.clone()),
            EabChange::Keep => None,
        };
        // An account belongs to one CA and one EAB key.
        let new_account =
            !same_ca || old.and_then(|o| o.eab_key_id.as_ref()) != eab_key_id.as_ref();

        let settings = Settings {
            directory_url,
            ca_bundle: change.ca_bundle,
            names,
            eab_key_id,
            replace_fingerprint: installed.then(|| fingerprint(&served.leaf)).flatten(),
        };
        if new_account {
            remove_secret(&self.paths.account).map_err(Refusal::Failed)?;
        }
        match &new_eab {
            Some(eab) => write_eab(&self.paths.eab, eab).map_err(Refusal::Failed)?,
            None if settings.eab_key_id.is_none() => {
                remove_secret(&self.paths.eab).map_err(Refusal::Failed)?
            }
            None => {}
        }
        // What was done for other settings says nothing about these.
        let changed = state.settings.as_ref().is_none_or(|old| {
            old.directory_url != settings.directory_url || !same_names(&old.names, &settings.names)
        });
        // Last: this is what switches it on.
        write_json(&self.paths.settings, &settings, 0o644).map_err(Refusal::Failed)?;

        if changed {
            state.last_success = None;
            state.next_attempt = None;
        }
        state.settings = Some(settings);
        state.requested += 1;
        state.forced = true;
        state.failures = 0;
        state.retry_at = None;
        state.last_error = None;
        self.generation.send_modify(|g| *g += 1);
        drop(state);
        self.wake.notify_one();
        Ok(())
    }

    /// Switches ACME off and forgets the account and the secrets. The
    /// certificate stays.
    pub fn disable(&self) -> Result<(), Refusal> {
        let mut state = self.state();
        remove(&self.paths.settings).map_err(Refusal::Failed)?;
        state.settings = None;
        state.forced = false;
        state.failures = 0;
        state.retry_at = None;
        // Whoever waits for an attempt is told that none will come.
        let waited_for = state.requested > state.finished;
        let requested = state.requested;
        state.end(
            requested,
            waited_for.then(|| "ACME was turned off before the attempt ended".to_string()),
        );
        state.last_attempt = None;
        state.next_attempt = None;
        state.waiting_for_clock = false;
        self.generation.send_modify(|g| *g += 1);
        let account = remove_secret(&self.paths.account);
        let eab = remove_secret(&self.paths.eab);
        drop(state);
        self.wake.notify_one();
        account.and(eab).map_err(Refusal::Failed)
    }

    pub fn renew_now(&self) -> Result<(), Refusal> {
        let mut state = self.state();
        if state.settings.is_none() {
            return Err(Refusal::Conflict("ACME is off".to_string()));
        }
        state.requested += 1;
        state.forced = true;
        state.retry_at = None;
        drop(state);
        self.wake.notify_one();
        Ok(())
    }

    /// The names to ask for now: those set, or the board's host name.
    async fn wanted_names(&self, settings: &Settings) -> Result<Vec<String>, String> {
        if !settings.names.is_empty() {
            return Ok(settings.names.clone());
        }
        let name = (self.environment.hostname)()
            .await
            .ok_or_else(|| "the board's host name cannot be read".to_string())?;
        parse_name(&name).map(|name| vec![name]).map_err(|e| {
            format!("the host name cannot be used, give the names yourself (`names`): {e}")
        })
    }

    fn plan(&self, settings: &Settings, names: &[String]) -> Plan {
        let served = self.served.current();
        if served.source == Source::Installed
            && settings.replace_fingerprint != fingerprint(&served.leaf)
        {
            return Plan::Blocked(
                "a certificate that somebody installed is being served; send the settings again \
                 and say that ACME may replace it (`replace_installed`)",
            );
        }
        if !self.port_80 {
            return Plan::Blocked(
                "port 80 is closed, so the CA cannot check the board (`redirect_http: false`)",
            );
        }
        let state = self.state();
        if state.forced {
            return Plan::Attempt;
        }
        let wait = match state.retry_at {
            Some(at) => at.saturating_duration_since(Instant::now()),
            None => {
                let current = served.source == Source::Acme
                    && state.issued.directory_url == settings.directory_url
                    && same_names(&state.issued.names, names);
                let due = if current {
                    Duration::from_secs(until_renewal(&served.leaf, (self.environment.now)()))
                } else {
                    Duration::ZERO
                };
                let gap = state
                    .succeeded_at
                    .map_or(Duration::ZERO, |t| MIN_GAP.saturating_sub(t.elapsed()));
                due.max(gap)
            }
        };
        if wait.is_zero() {
            Plan::Attempt
        } else {
            Plan::Wait(wait)
        }
    }

    /// One look at what is due, and the attempt when something is. Returns how
    /// long to sleep.
    pub async fn step(self: &Arc<Self>) -> Duration {
        // `asked`: what a look that cannot lead to an attempt ends. A later
        // request is for the next look.
        let (settings, generation, asked) = {
            let state = self.state();
            (
                state.settings.clone(),
                *self.generation.borrow(),
                state.requested,
            )
        };
        let Some(settings) = settings else {
            return TICK;
        };
        let names = match self.wanted_names(&settings).await {
            Ok(names) => names,
            Err(e) => {
                self.blocked(generation, asked, order::clean(&e));
                return TICK;
            }
        };
        match self.plan(&settings, &names) {
            Plan::Attempt => {}
            Plan::Wait(wait) => {
                let mut state = self.state();
                state.waiting_for_clock = false;
                state.next_attempt = i64::try_from(wait.as_secs())
                    .ok()
                    .map(|s| (self.environment.now)().saturating_add(s));
                return wait.min(TICK);
            }
            Plan::Blocked(why) => {
                self.blocked(generation, asked, why.to_string());
                return TICK;
            }
        }
        // Dates mean nothing before the clock is right.
        if !(self.environment.clock_synchronised)().await {
            let mut state = self.state();
            state.waiting_for_clock = true;
            state.next_attempt = None;
            return TICK;
        }
        // Every request made by now is served by this attempt, which starts
        // after it. Not if the settings changed while this was looked at.
        let serving = {
            let mut state = self.state();
            if *self.generation.borrow() != generation {
                return Duration::ZERO;
            }
            state.forced = false;
            state.running = true;
            state.waiting_for_clock = false;
            state.next_attempt = None;
            state.last_attempt = Some((self.environment.now)());
            state.requested
        };

        // In a task of its own: a panic in it ends the attempt, not the loop.
        let service = self.clone();
        let mut attempt =
            tokio::spawn(async move { service.attempt(generation, settings, names).await });
        let mut changed = self.generation.subscribe();
        let overtaken = async move {
            let _ = changed.wait_for(|g| *g != generation).await;
        };
        tokio::select! {
            result = &mut attempt => {
                let result = result.unwrap_or_else(|e| {
                    Err(Failure::from(format!("the attempt did not complete: {e}")))
                });
                self.finish(generation, serving, result);
            }
            () = overtaken => attempt.abort(),
        }
        self.state().running = false;
        Duration::ZERO
    }

    /// Nothing can be attempted: whoever asked is told why.
    fn blocked(&self, generation: u64, asked: u64, why: String) {
        let mut state = self.state();
        if *self.generation.borrow() != generation {
            return;
        }
        state.end(asked, Some(why));
        state.forced = state.requested > asked;
        state.waiting_for_clock = false;
        state.next_attempt = None;
    }

    async fn attempt(
        self: Arc<Self>,
        generation: u64,
        settings: Settings,
        names: Vec<String>,
    ) -> Result<(), Failure> {
        let key = self.served.current().key.clone();
        // A damaged account is replaced by a new one, not kept for ever.
        let account = read_json::<StoredAccount>(&self.paths.account).unwrap_or_else(|e| {
            tracing::warn!("ACME: {e}");
            None
        });
        let eab = match settings.eab_key_id {
            Some(_) => read_eab(&self.paths.eab)?,
            None => None,
        };
        let service = self.clone();
        let save = Box::new(move |url: &str, credentials: AccountCredentials| {
            service.save_account(generation, url, credentials)
        });
        let request = order::Request {
            settings: settings.clone(),
            names: names.clone(),
            key: key.clone(),
            account,
            eab,
        };
        // Everything that waits is under one limit. Storing is not: once the
        // files are being written, nothing interrupts it.
        let vetted = tokio::time::timeout(ATTEMPT_TIMEOUT, async {
            let chain = order::issue(request, self.tokens.clone(), save).await?;
            Ok::<_, Failure>(self.vet(&names, &key, &chain).await?)
        })
        .await
        .map_err(|_| Failure::from("the CA did not answer in time".to_string()))??;
        self.store(generation, &settings, names, &key, vetted)?;
        Ok(())
    }

    fn save_account(
        &self,
        generation: u64,
        directory_url: &str,
        credentials: AccountCredentials,
    ) -> Result<(), String> {
        let _state = self.state();
        if *self.generation.borrow() != generation {
            return Err("the settings changed".to_string());
        }
        let account = StoredAccount {
            directory_url: directory_url.to_string(),
            credentials,
        };
        write_json(&self.paths.account, &account, 0o600)
    }

    /// Checks what the CA sent. The leaf comes back first, its chain after.
    async fn vet(
        &self,
        names: &[String],
        key: &PKey<Private>,
        pem: &str,
    ) -> Result<(X509, Vec<X509>), String> {
        let mut chain = X509::stack_from_pem(pem.as_bytes())
            .map_err(|_| "the CA's certificate cannot be read".to_string())?;
        if chain.is_empty() || chain.len() > MAX_CHAIN {
            return Err(format!("the CA sent {} certificates", chain.len()));
        }
        let leaf = chain.remove(0);
        // Under this issuer the board's generator would take it for its own.
        if Source::of(&leaf) == Source::SelfSigned {
            return Err("the CA uses the name of the board's own issuer".to_string());
        }
        // Before the check below, which may look every name of the leaf up.
        let named = crate::api::tls::names_in(&leaf).len();
        if named > names.len() + EXTRA_NAMES {
            return Err(format!(
                "the certificate has {named} names; {} were asked for",
                names.len()
            ));
        }
        if !covers(&leaf, names) {
            return Err(format!("the certificate does not name all of {names:?}"));
        }
        crate::api::tls::check_certificate(&leaf, key, &chain, CLOCK_LEEWAY_SECS).await?;
        Ok((leaf, chain))
    }

    /// Stores a checked certificate and serves it. On any refusal or failure
    /// the served certificate is as it was, but for the one case below.
    ///
    /// A certificate that is already due would be ordered again at once, so it
    /// is a failed attempt. It is stored only over an expired certificate,
    /// which it is better than.
    fn store(
        &self,
        generation: u64,
        settings: &Settings,
        names: Vec<String>,
        key: &PKey<Private>,
        (leaf, chain): (X509, Vec<X509>),
    ) -> Result<(), String> {
        let now = (self.environment.now)();
        let due = until_renewal(&leaf, now) == 0;
        let expired = unix(self.served.current().leaf.not_after()).is_some_and(|end| end < now);
        if due && !expired {
            return Err(
                "the certificate from the CA is already due for renewal: not installed".to_string(),
            );
        }

        // Written from what was parsed, so the file reads back at start-up.
        let mut file = Vec::new();
        for certificate in std::iter::once(&leaf).chain(&chain) {
            file.extend(
                certificate
                    .to_pem()
                    .map_err(|e| format!("cannot encode the certificate: {e}"))?,
            );
        }
        let print = fingerprint(&leaf).ok_or_else(|| "cannot digest".to_string())?;

        let mut state = self.state();
        if *self.generation.borrow() != generation {
            return Err("the settings changed".to_string());
        }
        // Only the certificate is written, so the key beside it must already
        // be the right one: a pair that does not match stops the next start.
        let on_disk = std::fs::read(&self.key_file)
            .ok()
            .and_then(|pem| PKey::private_key_from_pem(&pem).ok());
        if !on_disk.is_some_and(|k| k.public_eq(key)) || !self.served.current().key.public_eq(key) {
            return Err("the key file is not the key being served: restart the daemon".to_string());
        }

        // The record first: a certificate it does not know would be taken for
        // an installed one after a power cut.
        let mut issued = state.issued.clone();
        issued.remember(print);
        issued.names = names;
        issued.directory_url.clone_from(&settings.directory_url);
        issued.issued_at = now;
        write_json(&self.paths.issued, &issued, 0o644)?;
        if let Err(e) = write_durably_with_mode(&self.certificate_file, &file, Some(0o644)) {
            if let Err(undo) = write_json(&self.paths.issued, &state.issued, 0o644) {
                tracing::warn!("ACME: {undo}");
            }
            return Err(format!("could not store the certificate: {e}"));
        }

        tracing::info!(
            target: "audit",
            "ACME certificate installed, valid until {}",
            leaf.not_after()
        );
        state.issued = issued;
        self.served.replace(Served {
            key: key.clone(),
            leaf,
            chain,
            source: Source::Acme,
        });
        if due {
            return Err(
                "the certificate from the CA is already due for renewal: installed, as the one \
                 before it had expired"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn finish(&self, generation: u64, serving: u64, result: Result<(), Failure>) {
        let served = self.served.current();
        let mut state = self.state();
        if *self.generation.borrow() != generation {
            return;
        }
        match result {
            Ok(()) => {
                state.failures = 0;
                state.retry_at = None;
                state.end(serving, None);
                state.last_success = Some(state.issued.issued_at);
                state.succeeded_at = Some(Instant::now());
            }
            Err(failure) => {
                state.failures = state.failures.saturating_add(1);
                state.failures_total = state.failures_total.saturating_add(1);
                let life = (served.source == Source::Acme)
                    .then(|| lifetime(&served.leaf))
                    .flatten();
                let wait = schedule::wait_after(state.failures, life, failure.retry_after);
                state.retry_at = Instant::now().checked_add(wait);
                tracing::warn!(
                    "ACME: {}; trying again in {} s",
                    failure.message,
                    wait.as_secs()
                );
                state.end(serving, Some(failure.message));
                if failure.forget_account {
                    if let Err(e) = remove_secret(&self.paths.account) {
                        tracing::warn!("ACME: {e}");
                    }
                }
            }
        }
    }

    /// For the life of the daemon.
    pub async fn run(self: Arc<Self>) {
        loop {
            let wait = self.step().await;
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = self.wake.notified() => {}
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509Builder, X509NameBuilder};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    pub(crate) const HMAC: &str = "c2VjcmV0LWVhYi1obWFjLWtleS12YWx1ZQ";

    fn new_key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("curve");
        PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey")
    }

    /// A certificate for `key`, valid from `from` to `to` seconds from now.
    fn certificate(key: &PKey<Private>, issuer: &str, names: &[&str], from: i64, to: i64) -> X509 {
        signed(key, issuer, names, (from, to), MessageDigest::sha384())
    }

    fn signed(
        key: &PKey<Private>,
        issuer: &str,
        names: &[&str],
        (from, to): (i64, i64),
        digest: MessageDigest,
    ) -> X509 {
        let name = |cn: &str| {
            let mut name = X509NameBuilder::new().expect("name");
            name.append_entry_by_nid(Nid::COMMONNAME, cn).expect("cn");
            name.build()
        };
        // As text: `Asn1Time::from_unix` takes a `time_t`, which is 32 bits
        // on the board and 64 here.
        let time = |offset: i64| {
            let text = chrono::DateTime::from_timestamp(unix_now() + offset, 0)
                .expect("time")
                .format("%Y%m%d%H%M%SZ")
                .to_string();
            Asn1Time::from_str(&text).expect("asn1")
        };
        let mut builder = X509Builder::new().expect("builder");
        builder.set_version(2).expect("version");
        builder.set_subject_name(&name("bmc")).expect("subject");
        builder.set_issuer_name(&name(issuer)).expect("issuer");
        builder.set_pubkey(key).expect("pubkey");
        builder.set_not_before(&time(from)).expect("from");
        builder.set_not_after(&time(to)).expect("to");
        let mut alternative = SubjectAlternativeName::new();
        for entry in names {
            if entry.parse::<std::net::IpAddr>().is_ok() {
                alternative.ip(entry);
            } else {
                alternative.dns(entry);
            }
        }
        let extension = alternative
            .build(&builder.x509v3_context(None, None))
            .expect("san");
        builder.append_extension(extension).expect("san");
        builder.sign(&new_key(), digest).expect("sign");
        builder.build()
    }

    fn pem(certificate: &X509) -> String {
        String::from_utf8(certificate.to_pem().expect("pem")).expect("utf8")
    }

    pub(crate) struct Board {
        pub dir: tempfile::TempDir,
        pub tls: crate::config::Tls,
        pub served: ServedCertificate,
        pub key: PKey<Private>,
        pub clock: Arc<AtomicBool>,
        pub host: Arc<Mutex<String>>,
        /// What a step of the board's clock adds to the real time.
        pub skew: Arc<AtomicI64>,
    }

    impl Board {
        pub fn new(issuer: &str) -> Board {
            let dir = tempfile::TempDir::with_prefix("acme").expect("temp dir");
            let key = new_key();
            let leaf = certificate(&key, issuer, &["localhost"], -60, 86_400);
            let tls = crate::config::Tls {
                private_key: dir.path().join("key.pem"),
                certificate: dir.path().join("cert.pem"),
                client_ca: None,
                identity_header: "x".into(),
            };
            std::fs::write(
                &tls.private_key,
                key.private_key_to_pem_pkcs8().expect("pem"),
            )
            .expect("key");
            std::fs::write(&tls.certificate, pem(&leaf)).expect("cert");
            let served = ServedCertificate::new(Served {
                key: key.clone(),
                source: Source::of(&leaf),
                leaf,
                chain: Vec::new(),
            });
            Board {
                dir,
                tls,
                served,
                key,
                clock: Arc::new(AtomicBool::new(true)),
                host: Arc::new(Mutex::new("localhost".to_string())),
                skew: Arc::default(),
            }
        }

        pub fn paths(&self) -> Paths {
            let at = |name: &str| self.dir.path().join(name);
            Paths {
                settings: at("acme.json"),
                issued: at("acme_issued.json"),
                account: at("account_key.pem"),
                eab: at("eab_key.pem"),
            }
        }

        pub fn service(&self, port_80: bool) -> Arc<AcmeService> {
            let (clock, host) = (self.clock.clone(), self.host.clone());
            let skew = self.skew.clone();
            let environment = Environment {
                clock_synchronised: Arc::new(move || {
                    let synchronised = clock.load(Ordering::SeqCst);
                    Box::pin(async move { synchronised })
                }),
                hostname: Arc::new(move || {
                    let name = host.lock().expect("host").clone();
                    Box::pin(async move { Some(name) })
                }),
                now: Arc::new(move || unix_now() + skew.load(Ordering::SeqCst)),
            };
            Arc::new(AcmeService::new(
                self.paths(),
                &self.tls,
                port_80,
                self.served.clone(),
                environment,
            ))
        }

        /// The chain a CA would send for this board.
        fn issued(&self, names: &[&str], from: i64, to: i64) -> String {
            pem(&certificate(&self.key, "a private CA", names, from, to))
        }

        fn certificate_file(&self) -> String {
            std::fs::read_to_string(&self.tls.certificate).expect("cert")
        }
    }

    pub(crate) fn change(directory_url: &str) -> Change {
        let ca = certificate(&new_key(), "a private CA", &["ca"], -60, 3600);
        Change {
            directory_url: directory_url.to_string(),
            ca_bundle: pem(&ca),
            names: Vec::new(),
            eab: EabChange::Keep,
            replace_installed: false,
        }
    }

    const URL: &str = "https://127.0.0.1:1/directory";

    async fn activate(service: &AcmeService, board: &Board, chain: &str) -> Result<(), String> {
        let (settings, generation) = {
            let state = service.state();
            (state.settings.clone(), *service.generation.borrow())
        };
        let settings = settings.expect("enabled");
        let names = service.wanted_names(&settings).await.expect("names");
        let vetted = service.vet(&names, &board.key, chain).await?;
        service.store(generation, &settings, names, &board.key, vetted)
    }

    fn own() -> Board {
        Board::new(crate::tls_store::SELF_SIGNED_ISSUER)
    }

    #[tokio::test]
    async fn an_issued_certificate_is_served_and_known_after_a_restart() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let key_file = std::fs::read(&board.tls.private_key).expect("key");

        let chain = board.issued(&["localhost"], -60, 3600);
        activate(&service, &board, &chain).await.expect("activate");

        assert_eq!(board.served.current().source, Source::Acme);
        assert_eq!(board.certificate_file(), chain);
        assert_eq!(
            std::fs::read(&board.tls.private_key).expect("key"),
            key_file
        );

        // As at start-up: the issuer alone says "installed".
        let now = board.served.current();
        board.served.replace(Served {
            key: now.key.clone(),
            leaf: now.leaf.clone(),
            chain: Vec::new(),
            source: Source::of(&now.leaf),
        });
        let again = board.service(true);
        assert_eq!(board.served.current().source, Source::Acme);
        assert!(again.view().last_success.is_some());
    }

    #[tokio::test]
    async fn what_the_ca_sends_is_checked_before_it_is_served() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let before = board.certificate_file();
        let other = pem(&certificate(
            &new_key(),
            "a private CA",
            &["localhost"],
            -60,
            3600,
        ));
        let mimic = pem(&certificate(
            &board.key,
            crate::tls_store::SELF_SIGNED_ISSUER,
            &["localhost"],
            -60,
            3600,
        ));
        for (chain, why) in [
            (other, "does not belong"),
            (
                board.issued(&["elsewhere.example"], -60, 3600),
                "does not name",
            ),
            (board.issued(&["localhost"], -3600, -60), "expired"),
            (board.issued(&["localhost"], 900, 3600), "not valid until"),
            (mimic, "own issuer"),
            (board.issued(&["localhost"], -60, 3600).repeat(9), "sent 9"),
            ("<html>".to_string(), "sent 0"),
        ] {
            let error = activate(&service, &board, &chain).await.expect_err(why);
            assert!(error.contains(why), "{why}: {error}");
        }
        assert_eq!(board.certificate_file(), before);
        assert_eq!(board.served.current().source, Source::SelfSigned);

        // A CA whose clock is a little ahead is fine.
        let early = board.issued(&["localhost"], 120, 3600);
        activate(&service, &board, &early).await.expect("leeway");
    }

    /// A pair that the listener cannot load would end every handshake, and
    /// the daemon would not start with it.
    #[tokio::test]
    async fn a_certificate_that_openssl_will_not_serve_is_refused() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let before = board.certificate_file();
        let weak = |key: &PKey<Private>, names: &[&str]| {
            pem(&signed(
                key,
                "a private CA",
                names,
                (-60, 3600),
                MessageDigest::sha1(),
            ))
        };

        let leaf = weak(&board.key, &["localhost"]);
        let intermediate =
            board.issued(&["localhost"], -60, 3600) + &weak(&new_key(), &["intermediate"]);
        for chain in [leaf, intermediate] {
            let error = activate(&service, &board, &chain).await.expect_err("sha1");
            assert!(error.contains("cannot be served"), "{error}");
        }
        assert_eq!(board.certificate_file(), before);
        assert_eq!(board.served.current().source, Source::SelfSigned);
    }

    /// Installed, it would be ordered again at once, for ever.
    #[tokio::test]
    async fn a_certificate_that_is_already_due_is_a_failed_attempt() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let before = board.certificate_file();
        let due = board.issued(&["localhost"], -600, 100);

        let error = activate(&service, &board, &due).await.expect_err("due");
        assert!(error.contains("already due"), "{error}");
        assert_eq!(board.certificate_file(), before);

        // Over an expired certificate it is still the better one.
        let current = board.served.current();
        board.served.replace(Served {
            key: current.key.clone(),
            leaf: certificate(
                &board.key,
                crate::tls_store::SELF_SIGNED_ISSUER,
                &["localhost"],
                -7200,
                -3600,
            ),
            chain: Vec::new(),
            source: Source::SelfSigned,
        });
        let error = activate(&service, &board, &due).await.expect_err("due");
        assert!(error.contains("already due"), "{error}");
        assert_eq!(board.certificate_file(), due);
        assert_eq!(board.served.current().source, Source::Acme);
    }

    #[tokio::test]
    async fn a_certificate_with_many_more_names_than_asked_for_is_refused() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let extra: Vec<String> = (0..20).map(|n| format!("n{n}.invalid")).collect();
        let mut names = vec!["localhost"];
        names.extend(extra.iter().map(String::as_str));

        let chain = board.issued(&names, -60, 3600);
        let error = activate(&service, &board, &chain).await.expect_err("names");
        assert!(error.contains("21 names"), "{error}");
    }

    #[tokio::test]
    async fn removing_a_secret_removes_what_an_interrupted_write_left() {
        let board = own();
        let service = board.service(true);
        let paths = board.paths();
        let left = [
            board.dir.path().join("account_key.pem.tmp"),
            board.dir.path().join("eab_key.pem.tmp"),
        ];
        let leave = || {
            for path in left.iter().chain([&paths.account, &paths.eab]) {
                std::fs::write(path, "secret").expect("write");
            }
        };

        service.configure(with_eab(URL)).expect("configure");
        leave();
        service.disable().expect("disable");
        for path in &left {
            assert!(!path.exists(), "{}", path.display());
        }

        service.configure(with_eab(URL)).expect("configure");
        leave();
        let mut without = change(URL);
        without.eab = EabChange::Remove;
        service.configure(without).expect("without");
        for path in &left {
            assert!(!path.exists(), "{}", path.display());
        }
    }

    #[tokio::test]
    async fn a_certificate_that_cannot_be_stored_is_not_served() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        // A rename onto a directory fails, for root too.
        std::fs::remove_file(&board.tls.certificate).expect("remove");
        std::fs::create_dir_all(board.tls.certificate.join("full")).expect("dir");

        let chain = board.issued(&["localhost"], -60, 3600);
        let error = activate(&service, &board, &chain)
            .await
            .expect_err("cannot store");

        assert!(error.contains("could not store"), "{error}");
        assert_eq!(board.served.current().source, Source::SelfSigned);
        assert!(service.state().issued.fingerprints.is_empty());
        let record: Issued = read_json(&board.paths().issued)
            .expect("read")
            .expect("written back");
        assert!(record.fingerprints.is_empty());
    }

    #[tokio::test]
    async fn a_key_file_that_is_not_the_served_key_is_left_alone() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let other = new_key().private_key_to_pem_pkcs8().expect("pem");
        std::fs::write(&board.tls.private_key, other).expect("write");
        let chain = board.issued(&["localhost"], -60, 3600);
        let error = activate(&service, &board, &chain).await.expect_err("key");
        assert!(error.contains("restart"), "{error}");
    }

    #[tokio::test]
    async fn an_overtaken_attempt_writes_nothing() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let settings = service.state().settings.clone().expect("on");
        let generation = *service.generation.borrow();
        service.disable().expect("disable");

        let chain = board.issued(&["localhost"], -60, 3600);
        let names = vec!["localhost".to_string()];
        let vetted = service.vet(&names, &board.key, &chain).await.expect("good");
        let error = service
            .store(generation, &settings, names, &board.key, vetted)
            .expect_err("overtaken");
        assert!(error.contains("changed"), "{error}");
        assert_eq!(board.served.current().source, Source::SelfSigned);
    }

    #[tokio::test]
    async fn an_installed_certificate_is_replaced_only_on_request() {
        let board = Board::new("somebody's CA");
        let service = board.service(true);
        let refused = service.configure(change(URL)).expect_err("conflict");
        assert!(matches!(refused, Refusal::Conflict(_)), "{refused}");
        assert!(!service.view().enabled);
        assert!(!board.paths().settings.exists());

        let mut agreed = change(URL);
        agreed.replace_installed = true;
        service.configure(agreed).expect("agreed");
        let settings = service.state().settings.clone().expect("on");
        assert!(matches!(
            service.plan(&settings, &["localhost".into()]),
            Plan::Attempt
        ));

        // Another one put there by hand is not covered by that agreement.
        let current = board.served.current();
        board.served.replace(Served {
            key: current.key.clone(),
            leaf: certificate(&board.key, "somebody else", &["localhost"], -60, 3600),
            chain: Vec::new(),
            source: Source::Installed,
        });
        assert!(matches!(
            service.plan(&settings, &["localhost".into()]),
            Plan::Blocked(_)
        ));
    }

    #[tokio::test]
    async fn it_needs_port_80() {
        let board = own();
        let service = board.service(false);
        let refused = service.configure(change(URL)).expect_err("closed");
        assert!(refused.to_string().contains("redirect_http"), "{refused}");
        assert!(!service.view().enabled);
    }

    #[tokio::test]
    async fn bad_settings_are_refused_and_nothing_is_stored() {
        let board = own();
        let service = board.service(true);
        let url = change("http://ca.lan/directory");
        let mut bundle = change(URL);
        bundle.ca_bundle = "nothing".into();
        let mut name = change(URL);
        name.names = vec!["*.lan".into()];
        let mut eab = change(URL);
        eab.eab = EabChange::Set {
            key_id: "kid".into(),
            hmac_key: "!!".into(),
        };
        for bad in [url, bundle, name, eab] {
            assert!(matches!(service.configure(bad), Err(Refusal::Invalid(_))));
        }
        assert!(!board.paths().settings.exists());
        assert!(!board.paths().eab.exists());
    }

    fn with_eab(url: &str) -> Change {
        let mut change = change(url);
        change.eab = EabChange::Set {
            key_id: "key-1".into(),
            hmac_key: HMAC.into(),
        };
        change
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The EAB key: in a file for its owner only, and nowhere else.
    #[test]
    fn a_secret_is_in_its_file_and_in_nothing_that_is_read() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let board = own();
        tracing::subscriber::with_default(subscriber, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let service = board.service(true);
                service.configure(with_eab(URL)).expect("configure");
                // Nothing listens there, so this is a failed attempt.
                service.step().await;

                let view = serde_json::to_string(&service.view()).expect("json");
                assert!(view.contains("\"eab_key_id\":\"key-1\""), "{view}");
                assert!(view.contains("cannot create the account"), "{view}");
                assert!(!view.contains(HMAC), "{view}");
                let stored = std::fs::read_to_string(board.paths().settings).expect("settings");
                assert!(!stored.contains(HMAC), "{stored}");

                let mode = std::fs::metadata(board.paths().eab)
                    .expect("eab")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600);
                service.disable().expect("disable");
                assert!(!board.paths().eab.exists());
                assert!(!board.paths().settings.exists());
            });
        });
        let log = String::from_utf8(captured.0.lock().expect("log").clone()).expect("utf8");
        assert!(log.contains("trying again in"), "{log}");
        assert!(!log.contains(HMAC), "{log}");
        assert!(!log.contains("secret-eab"), "{log}");
    }

    #[tokio::test]
    async fn the_eab_key_is_kept_for_the_same_ca_only() {
        let board = own();
        let service = board.service(true);
        service.configure(with_eab(URL)).expect("configure");
        service.configure(change(URL)).expect("again");
        assert_eq!(service.view().eab_key_id.as_deref(), Some("key-1"));
        assert!(board.paths().eab.exists());

        service
            .configure(change("https://other.example/directory"))
            .expect("other CA");
        assert_eq!(service.view().eab_key_id, None);
        assert!(!board.paths().eab.exists());
    }

    #[tokio::test]
    async fn the_ca_is_not_called_before_the_clock_is_right() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!(
            "https://127.0.0.1:{}/d",
            listener.local_addr().expect("addr").port()
        );
        let board = own();
        board.clock.store(false, Ordering::SeqCst);
        let service = board.service(true);
        service.configure(change(&url)).expect("configure");

        service.step().await;

        let view = service.view();
        assert!(view.waiting_for_clock);
        assert_eq!(view.last_attempt, None);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "the CA was called"
        );

        board.clock.store(true, Ordering::SeqCst);
        let accept = tokio::spawn(async move { listener.accept().await.map(drop) });
        service.step().await;
        assert!(!service.view().waiting_for_clock);
        assert!(service.view().last_attempt.is_some());
        accept.await.expect("join").expect("the CA was called");
    }

    #[tokio::test]
    async fn the_next_attempt_follows_the_certificate_the_name_and_the_failures() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        activate(&service, &board, &board.issued(&["localhost"], 0, 3000))
            .await
            .expect("activate");
        let generation = *service.generation.borrow();
        service.state().forced = false;
        service.finish(generation, 1, Ok(()));

        service.step().await;
        let settings = service.state().settings.clone().expect("on");
        let localhost = ["localhost".to_string()];
        let Plan::Wait(wait) = service.plan(&settings, &localhost) else {
            panic!("not due yet");
        };
        // Two thirds of 3000 s, and up to 5% more.
        assert!((1990..=2150).contains(&wait.as_secs()), "{wait:?}");
        assert!(service.view().next_attempt.is_some());

        // A new host name is due now, but not at once after a certificate.
        let renamed = ["bmc-2".to_string()];
        let Plan::Wait(wait) = service.plan(&settings, &renamed) else {
            panic!("the gap");
        };
        assert!(wait <= MIN_GAP, "{wait:?}");
        service.state().succeeded_at = None;
        assert!(matches!(service.plan(&settings, &renamed), Plan::Attempt));

        // A tenth of the lifetime caps the back-off.
        for failures in 1..=5 {
            service.finish(generation, 1, Err(Failure::from("no".to_string())));
            let Plan::Wait(wait) = service.plan(&settings, &renamed) else {
                panic!("backing off");
            };
            let expected = (60u64 << (failures - 1)).min(300);
            assert!(wait.as_secs().abs_diff(expected) <= 1, "{wait:?}");
        }
        assert_eq!(service.metrics().failures, 5);
        assert_eq!(service.view().last_error.as_deref(), Some("no"));
        service.renew_now().expect("renew");
        assert!(matches!(service.plan(&settings, &renamed), Plan::Attempt));
    }

    #[tokio::test]
    async fn a_step_of_the_clock_moves_the_next_attempt() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        activate(&service, &board, &board.issued(&["localhost"], 0, 3000))
            .await
            .expect("activate");
        service.state().forced = false;
        let settings = service.state().settings.clone().expect("on");
        let localhost = ["localhost".to_string()];
        let wait = || match service.plan(&settings, &localhost) {
            Plan::Wait(wait) => wait.as_secs(),
            Plan::Attempt => 0,
            Plan::Blocked(why) => panic!("{why}"),
        };
        assert!((1990..=2150).contains(&wait()));

        // Forward, past the renewal time.
        board.skew.store(2200, Ordering::SeqCst);
        assert_eq!(wait(), 0);

        // Back by a day: planned again from the dates, and looked at again
        // within a tick, so a step forward after it is seen.
        board.skew.store(-86_400, Ordering::SeqCst);
        assert!(wait() > 86_400);
        assert_eq!(service.step().await, TICK);
        board.skew.store(2200, Ordering::SeqCst);
        assert_eq!(wait(), 0);
    }

    /// A CA that takes a connection and says nothing until it is dropped, so
    /// that an attempt stays under way for as long as a test wants.
    async fn silent_ca() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        (listener, format!("https://127.0.0.1:{port}/d"))
    }

    /// Starts the next step and waits for it to call the CA.
    async fn under_way(
        service: &Arc<AcmeService>,
        ca: &tokio::net::TcpListener,
    ) -> (tokio::task::JoinHandle<Duration>, tokio::net::TcpStream) {
        let service = service.clone();
        let step = tokio::spawn(async move { service.step().await });
        let (stream, _) = tokio::time::timeout(Duration::from_secs(10), ca.accept())
            .await
            .expect("no attempt")
            .expect("accept");
        (step, stream)
    }

    fn counts(service: &AcmeService) -> (u64, u64, bool) {
        let view = service.view();
        (view.requested, view.finished, view.running)
    }

    #[tokio::test]
    async fn a_renew_during_an_attempt_is_not_finished_by_that_attempt() {
        let (ca, url) = silent_ca().await;
        let board = own();
        let service = board.service(true);
        assert_eq!(counts(&service), (0, 0, false));
        service.configure(change(&url)).expect("configure");
        assert_eq!(counts(&service), (1, 0, false));

        let (step, connection) = under_way(&service, &ca).await;
        assert_eq!(counts(&service), (1, 0, true));
        service.renew_now().expect("renew");
        assert_eq!(counts(&service), (2, 0, true));

        drop(connection);
        step.await.expect("step");
        assert_eq!(counts(&service), (2, 1, false));
        assert!(service.view().last_error.is_some());

        // The back-off of that failure does not hold the request back.
        let (step, connection) = under_way(&service, &ca).await;
        drop(connection);
        step.await.expect("step");
        assert_eq!(counts(&service), (2, 2, false));
    }

    #[tokio::test]
    async fn an_attempt_that_a_put_overtook_never_counts() {
        let (ca, url) = silent_ca().await;
        let board = own();
        let service = board.service(true);
        service.configure(change(&url)).expect("configure");
        let (step, old) = under_way(&service, &ca).await;

        let mut other = change(&url);
        other.names = vec!["localhost".into()];
        service.configure(other).expect("again");
        step.await.expect("step");
        assert_eq!(counts(&service), (2, 0, false));
        assert_eq!(service.view().last_error, None);

        let (step, new) = under_way(&service, &ca).await;
        drop(old);
        assert_eq!(counts(&service), (2, 0, true));
        drop(new);
        step.await.expect("step");
        assert_eq!(counts(&service), (2, 2, false));
    }

    #[tokio::test]
    async fn a_scheduled_attempt_finishes_the_current_number_and_success_has_no_error() {
        let (ca, url) = silent_ca().await;
        let board = own();
        let service = board.service(true);
        service.configure(change(&url)).expect("configure");
        // As when the schedule, not the request, starts it.
        service.state().forced = false;
        let (step, connection) = under_way(&service, &ca).await;
        drop(connection);
        step.await.expect("step");
        assert_eq!(counts(&service), (1, 1, false));
        assert!(service.view().last_error.is_some());

        service.renew_now().expect("renew");
        let generation = *service.generation.borrow();
        service.finish(generation, 2, Ok(()));
        assert_eq!(counts(&service), (2, 2, false));
        assert_eq!(service.view().last_error, None);
    }

    #[tokio::test]
    async fn a_blocked_request_is_finished_with_the_reason() {
        // A certificate installed by hand, after ACME was switched on.
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        let current = board.served.current();
        board.served.replace(Served {
            key: current.key.clone(),
            leaf: certificate(&board.key, "somebody else", &["localhost"], -60, 3600),
            chain: Vec::new(),
            source: Source::Installed,
        });
        service.step().await;
        assert_eq!(counts(&service), (1, 1, false));
        let why = service.view().last_error.expect("why");
        assert!(why.contains("installed"), "{why}");

        // The same settings on a board that no longer listens on port 80.
        let board = own();
        board
            .service(true)
            .configure(change(URL))
            .expect("configure");
        let closed = board.service(false);
        closed.renew_now().expect("renew");
        closed.step().await;
        assert_eq!(counts(&closed), (1, 1, false));
        let why = closed.view().last_error.expect("why");
        assert!(why.contains("port 80"), "{why}");
    }

    #[tokio::test]
    async fn a_request_that_waits_for_the_clock_stays_open_and_off_ends_it() {
        let board = own();
        board.clock.store(false, Ordering::SeqCst);
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        service.step().await;
        assert_eq!(counts(&service), (1, 0, false));
        assert!(service.view().waiting_for_clock);

        service.disable().expect("disable");
        assert_eq!(counts(&service), (1, 1, false));
        let why = service.view().last_error.expect("why");
        assert!(why.contains("turned off"), "{why}");

        // With nothing waiting, switching off leaves no error.
        service.configure(change(URL)).expect("configure");
        let generation = *service.generation.borrow();
        service.finish(generation, 2, Ok(()));
        service.disable().expect("disable");
        assert_eq!(service.view().last_error, None);
    }

    #[tokio::test]
    async fn new_settings_forget_the_success_of_the_old() {
        let board = own();
        let service = board.service(true);
        service.configure(change(URL)).expect("configure");
        activate(&service, &board, &board.issued(&["localhost"], 0, 3000))
            .await
            .expect("activate");
        let generation = *service.generation.borrow();
        service.finish(generation, 1, Ok(()));
        service.state().forced = false;
        service.step().await;
        assert!(service.view().next_attempt.is_some());

        service.configure(change(URL)).expect("the same");
        assert!(service.view().last_success.is_some());
        assert!(service.view().next_attempt.is_some());

        let mut renamed = change(URL);
        renamed.names = vec!["bmc.lan".into()];
        service.configure(renamed).expect("other names");
        assert_eq!(service.view().last_success, None);
        assert_eq!(service.view().next_attempt, None);
        assert_eq!(service.metrics().last_success_unix, None);

        let generation = *service.generation.borrow();
        service.finish(generation, 3, Ok(()));
        service
            .configure(change("https://other.example/directory"))
            .expect("other CA");
        assert_eq!(service.view().last_success, None);
    }

    #[test]
    fn renew_is_refused_while_off() {
        let board = own();
        let service = board.service(true);
        assert!(matches!(service.renew_now(), Err(Refusal::Conflict(_))));
        assert_eq!(service.unless_enabled(|| 1), Some(1));
        service.configure(change(URL)).expect("configure");
        assert_eq!(service.unless_enabled(|| 1), None);
    }
}
