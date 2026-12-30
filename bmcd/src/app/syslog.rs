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
//!
//! Where this board ships its logs.
//!
//! `/var/log` is RAM, so a reboot erases the record of what preceded it. The
//! overlay is NAND, and a log file is the one workload guaranteed to keep
//! growing. The fix is a collector: another machine that keeps the lines.
//!
//! Settings live in `/etc/bmcd/syslog.json`. rsyslog reads a drop-in at
//! `/etc/rsyslog.d/50-collector.conf`. Both are written with [`write_durably`].
//! The forwarding action queues in memory, capped, and retries without limit.
//! Nothing is written to NAND.
//!
//! A `-R` somebody set by hand in `/etc/default/syslogd` is imported as UDP
//! the first time the settings are read, if `syslog.json` is absent. That
//! defaults file is left untouched: rsyslog does not read it, and rewriting
//! it would hide what the operator wrote.

use crate::utils::write_durably;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

/// Settings the daemon owns. On the overlay, so a collector survives an update.
pub const SETTINGS_FILE: &str = "/etc/bmcd/syslog.json";
/// The rsyslog drop-in. `rsyslog.conf` includes `/etc/rsyslog.d/*.conf`.
pub const CONF_FILE: &str = "/etc/rsyslog.d/50-collector.conf";
/// Written by the firmware on first start from a hand-set `-R`. Once bmcd
/// owns the collector, this file must go: rsyslog would otherwise forward
/// twice, and a disable would leave the old action in place.
pub const HAND_SET_FILE: &str = "/etc/rsyslog.d/50-hand-set.conf";
/// BusyBox used this. rsyslog does not. Read once, never written.
pub const SYSLOGD_DEFAULTS: &str = "/etc/default/syslogd";
const RSYSLOGD: &str = "/usr/sbin/rsyslogd";
const RSYSLOG_INIT: &str = "/etc/init.d/S01rsyslogd";
/// `/etc/rsyslog.conf` names this. `/run` is a tmpfs, so it is gone after
/// every boot until something creates it. `rsyslogd -N1` refuses a
/// missing work directory, and that refusal is not a bad collector file.
const WORK_DIR: &str = "/run/rsyslog";

/// How long the answer has to leave before rsyslog is restarted.
pub const RESTART_DELAY: Duration = Duration::from_secs(1);

/// In-memory queue, in messages. The same cap the firmware import uses.
/// 10000 kept a minute of lines when the collector was away, for about 5 MB.
const QUEUE_SIZE: u32 = 10000;

/// How long rsyslog waits before it tries a lost collector again, in seconds.
/// The wait grows with each failure. rsyslog's own limits, 30 seconds and half
/// an hour, would keep a returned collector without lines for too long.
const RESUME_INTERVAL: u32 = 10;
const RESUME_INTERVAL_MAX: u32 = 60;

const DEFAULT_PORT: u16 = 514;
const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// UDP or TCP. Anything else is refused: it is written into a config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Udp,
    Tcp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
        }
    }
}

/// What `GET` and `PUT /api/bmc/syslog` carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Settings {
    /// Whether lines are forwarded. `false` keeps the last host, port and protocol.
    pub enable: bool,
    /// Hostname, IPv4, or `[IPv6]`. Empty when none has been set.
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            host: String::new(),
            port: DEFAULT_PORT,
            protocol: Protocol::Udp,
        }
    }
}

/// A `PUT` body. Omitted host, port and protocol keep the last values.
#[derive(Debug, Clone, Deserialize)]
pub struct Proposal {
    pub enable: bool,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<Protocol>,
}

/// Why a change was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Invalid(String),
    CheckFailed(String),
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Invalid(m) | Error::CheckFailed(m) | Error::Io(m) => f.write_str(m),
        }
    }
}

type Check = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;
type Restart = Arc<dyn Fn() + Send + Sync>;

/// The files and the two commands that apply them.
#[derive(Clone)]
pub struct Collector {
    settings_file: PathBuf,
    conf_file: PathBuf,
    hand_set_file: PathBuf,
    syslogd_defaults: PathBuf,
    check: Check,
    restart: Restart,
    restart_delay: Duration,
}

impl Collector {
    /// The paths and commands on a board.
    pub fn board() -> Self {
        Self {
            settings_file: PathBuf::from(SETTINGS_FILE),
            conf_file: PathBuf::from(CONF_FILE),
            hand_set_file: PathBuf::from(HAND_SET_FILE),
            syslogd_defaults: PathBuf::from(SYSLOGD_DEFAULTS),
            check: Arc::new(check_rsyslog),
            restart: Arc::new(restart_rsyslog),
            restart_delay: RESTART_DELAY,
        }
    }

    /// A collector on files of the caller's choosing, for tests.
    #[cfg(test)]
    pub fn for_test(dir: &Path, check: Check) -> Self {
        Self {
            settings_file: dir.join("syslog.json"),
            conf_file: dir.join("50-collector.conf"),
            hand_set_file: dir.join("50-hand-set.conf"),
            syslogd_defaults: dir.join("syslogd"),
            check,
            restart: Arc::new(|| {}),
            restart_delay: Duration::from_millis(0),
        }
    }

    #[cfg(test)]
    pub fn with_restart(mut self, restart: Restart) -> Self {
        self.restart = restart;
        self
    }

    pub fn restart_delay(&self) -> Duration {
        self.restart_delay
    }

    pub fn restart(&self) {
        (self.restart)();
    }

    /// Current settings. The first read imports a hand-set `-R` when
    /// `syslog.json` is absent, and leaves `/etc/default/syslogd` as it is.
    pub fn load(&self) -> Result<Settings, Error> {
        match fs::read_to_string(&self.settings_file) {
            Ok(contents) => parse_settings(&contents),
            Err(e) if e.kind() == io::ErrorKind::NotFound => self.import_hand_set(),
            Err(e) => Err(Error::Io(format!(
                "cannot read {}: {e}",
                self.settings_file.display()
            ))),
        }
    }

    /// Apply a proposal: validate, write the drop-in, check it, then write
    /// the settings. A drop-in rsyslog refuses is put back, and the settings
    /// file is left as it was.
    pub fn store(&self, proposal: Proposal) -> Result<Settings, Error> {
        let current = self.load()?;
        let next = merge(&current, proposal)?;
        self.persist(&next)?;
        Ok(next)
    }

    fn import_hand_set(&self) -> Result<Settings, Error> {
        let imported = match read_hand_set(&self.syslogd_defaults) {
            Ok(Some(imported)) => imported,
            Ok(None) => return Ok(Settings::default()),
            Err(e) => {
                // A -R this API refuses must not lock GET and PUT for ever.
                tracing::warn!(
                    "cannot import a collector from {}: {e}",
                    self.syslogd_defaults.display()
                );
                return Ok(Settings::default());
            }
        };
        // Persist so the next read does not depend on the old defaults file,
        // and so rsyslog has a drop-in. The defaults file is not written.
        if let Err(e) = self.persist(&imported) {
            tracing::warn!("cannot keep a hand-set collector: {e}");
            return Ok(Settings::default());
        }
        Ok(imported)
    }

    fn persist(&self, settings: &Settings) -> Result<(), Error> {
        let rendered = render(settings);
        let previous = match fs::read(&self.conf_file) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(Error::Io(format!(
                    "cannot read {}: {e}",
                    self.conf_file.display()
                )))
            }
        };

        write_durably(&self.conf_file, rendered.as_bytes())
            .map_err(|e| Error::Io(format!("cannot write {}: {e}", self.conf_file.display())))?;

        if let Err(detail) = (self.check)() {
            restore_conf(&self.conf_file, previous.as_deref())?;
            return Err(Error::CheckFailed(format!(
                "rsyslog refused the collector file: {detail}"
            )));
        }

        let body = serde_json::to_vec_pretty(settings)
            .map_err(|e| Error::Io(format!("cannot serialise collector settings: {e}")))?;
        if let Err(e) = write_durably(&self.settings_file, &body) {
            restore_conf(&self.conf_file, previous.as_deref())?;
            return Err(Error::Io(format!(
                "cannot write {}: {e}",
                self.settings_file.display()
            )));
        }
        self.drop_hand_set()?;
        Ok(())
    }

    /// The firmware drop-in and this one would both match `*.conf`.
    fn drop_hand_set(&self) -> Result<(), Error> {
        match fs::remove_file(&self.hand_set_file) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io(format!(
                "cannot remove {}: {e}",
                self.hand_set_file.display()
            ))),
        }
    }
}

fn parse_settings(contents: &str) -> Result<Settings, Error> {
    let mut settings: Settings = serde_json::from_str(contents)
        .map_err(|e| Error::Io(format!("{SETTINGS_FILE} is not collector settings: {e}")))?;
    if settings.port == 0 {
        settings.port = DEFAULT_PORT;
    }
    Ok(settings)
}

fn merge(current: &Settings, proposal: Proposal) -> Result<Settings, Error> {
    let host = match proposal.host {
        Some(host) => host,
        None => current.host.clone(),
    };
    let port = proposal.port.unwrap_or(current.port);
    let protocol = proposal.protocol.unwrap_or(current.protocol);

    if port == 0 {
        return Err(Error::Invalid("a collector port is 1 to 65535".into()));
    }

    if !host.is_empty() {
        validate_host(&host).map_err(Error::Invalid)?;
    }

    if proposal.enable && host.is_empty() {
        return Err(Error::Invalid(
            "enable is true, so a collector host is required".into(),
        ));
    }

    Ok(Settings {
        enable: proposal.enable,
        host,
        port,
        protocol,
    })
}

/// A hostname, an IPv4 address, or `[IPv6]`. Anything else is refused
/// because the value is written into a config file.
pub fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("a collector host cannot be empty".into());
    }
    if host.len() > MAX_HOST_LEN + 2 {
        return Err(format!("{host:?} is longer than a hostname can be"));
    }
    if host.starts_with('[') {
        return validate_bracketed_ipv6(host);
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.parse::<Ipv6Addr>().is_ok() {
        return Err(format!(
            "{host:?} is an IPv6 address; write it in brackets, as [IPv6]"
        ));
    }
    validate_hostname(host)
}

fn validate_bracketed_ipv6(host: &str) -> Result<(), String> {
    let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(format!(
            "{host:?} is not a collector host; an IPv6 address is written as [IPv6]"
        ));
    };
    if inner.parse::<Ipv6Addr>().is_ok() {
        Ok(())
    } else {
        Err(format!("{host:?} is not an IPv6 address in brackets"))
    }
}

fn validate_hostname(host: &str) -> Result<(), String> {
    if host.len() > MAX_HOST_LEN {
        return Err(format!("{host:?} is longer than a hostname can be"));
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("{host:?} is not a hostname"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(format!("{host:?} is not a hostname"));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!(
                "{host:?} is not a hostname, an IPv4 address or [IPv6]; \
                 it is written into a config file, so anything else is refused"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "{host:?} has a label that starts or ends with a hyphen"
            ));
        }
    }
    Ok(())
}

/// The host as rsyslog's `omfwd` wants it: `[IPv6]` without the brackets.
fn omfwd_target(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// The drop-in rsyslog reads. Disabled settings write a comment and no action.
pub fn render(settings: &Settings) -> String {
    let mut out = String::from(
        "# Written by bmcd. Edit through the API; this file is replaced whole\n\
         # on every change.\n",
    );
    if !settings.enable {
        out.push_str("# Forwarding is off. The last host, port and protocol are kept.\n");
        return out;
    }
    let target = omfwd_target(&settings.host);
    out.push_str(&format!(
        "action(\n\
         \ttype=\"omfwd\"\n\
         \ttarget=\"{target}\"\n\
         \tport=\"{}\"\n\
         \tprotocol=\"{}\"\n\
         \ttemplate=\"RSYSLOG_SyslogProtocol23Format\"\n\
         \tqueue.type=\"linkedList\"\n\
         \tqueue.size=\"{QUEUE_SIZE}\"\n\
         \tqueue.timeoutEnqueue=\"0\"\n\
         \taction.resumeRetryCount=\"-1\"\n\
         \taction.resumeInterval=\"{RESUME_INTERVAL}\"\n\
         \taction.resumeIntervalMax=\"{RESUME_INTERVAL_MAX}\"\n\
         )\n",
        settings.port,
        settings.protocol.as_str()
    ));
    out
}

fn restore_conf(path: &Path, previous: Option<&[u8]>) -> Result<(), Error> {
    match previous {
        Some(bytes) => write_durably(path, bytes).map_err(|e| {
            Error::Io(format!(
                "rsyslog refused the collector file, and the old one could not be restored: {e}"
            ))
        }),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io(format!(
                "rsyslog refused the collector file, and it could not be removed: {e}"
            ))),
        },
    }
}

fn ensure_work_dir(work: &Path) -> Result<(), String> {
    fs::create_dir_all(work).map_err(|e| format!("cannot create {}: {e}", work.display()))?;
    Ok(())
}

fn check_rsyslog() -> Result<(), String> {
    ensure_work_dir(Path::new(WORK_DIR))?;
    let output = Command::new(RSYSLOGD)
        .arg("-N1")
        .output()
        .map_err(|e| format!("cannot run {RSYSLOGD} -N1: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = [stderr.trim(), stdout.trim()]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("rsyslogd -N1 failed");
    Err(detail.to_string())
}

fn restart_rsyslog() {
    match Command::new(RSYSLOG_INIT).arg("restart").status() {
        Ok(status) if status.success() => {}
        Ok(status) => tracing::warn!("rsyslog did not restart ({status})"),
        Err(e) => tracing::warn!("could not restart rsyslog: {e}"),
    }
}

/// rsyslog reads the hostname at start. `S01rsyslogd reload` is a restart:
/// SIGHUP only closes files and does not pick up a new name.
pub fn restart_after_hostname_change() {
    restart_rsyslog();
}

/// A `-R` in `/etc/default/syslogd`, as UDP. `None` when the file is absent
/// or has no `-R`. The file is only read.
fn read_hand_set(path: &Path) -> Result<Option<Settings>, Error> {
    let contents = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io(format!("cannot read {}: {e}", path.display()))),
    };
    let Some(hostport) = parse_syslogd_r(&contents) else {
        return Ok(None);
    };
    let (host, port) = split_host_port(&hostport)?;
    validate_host(&host).map_err(Error::Invalid)?;
    Ok(Some(Settings {
        enable: true,
        host,
        port,
        protocol: Protocol::Udp,
    }))
}

/// Last `SYSLOGD_ARGS=` line wins. Comments are ignored. The file is not sourced.
pub fn parse_syslogd_r(contents: &str) -> Option<String> {
    let mut args = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("SYSLOGD_ARGS=") else {
            continue;
        };
        args = Some(unquote(rest.trim()).to_string());
    }
    let args = args?;
    parse_r_from_args(&args)
}

fn unquote(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn parse_r_from_args(args: &str) -> Option<String> {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let mut i = 0;
    let mut found = None;
    while i < tokens.len() {
        let token = tokens[i];
        if token == "-R" {
            found = tokens.get(i + 1).map(|s| s.to_string());
            i += 2;
            continue;
        }
        if let Some(rest) = token.strip_prefix("-R") {
            if !rest.is_empty() {
                found = Some(rest.to_string());
            }
        }
        i += 1;
    }
    found.filter(|s| !s.is_empty())
}

fn split_host_port(hostport: &str) -> Result<(String, u16), Error> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return Err(Error::Invalid(format!(
                "{hostport:?} is not a collector host"
            )));
        };
        let host = format!("[{inner}]");
        if after.is_empty() {
            return Ok((host, DEFAULT_PORT));
        }
        let Some(port) = after.strip_prefix(':') else {
            return Err(Error::Invalid(format!(
                "{hostport:?} is not a collector host"
            )));
        };
        return Ok((host, parse_port(port)?));
    }

    // One colon: host:port. More than one, and no brackets: a bare IPv6,
    // which this API writes as [IPv6]. BusyBox -R rarely carried one.
    let colons = hostport.bytes().filter(|b| *b == b':').count();
    if colons == 1 {
        let (host, port) = hostport.split_once(':').unwrap();
        return Ok((host.to_string(), parse_port(port)?));
    }
    if colons > 1 {
        let host = format!("[{hostport}]");
        validate_host(&host).map_err(Error::Invalid)?;
        return Ok((host, DEFAULT_PORT));
    }
    Ok((hostport.to_string(), DEFAULT_PORT))
}

fn parse_port(port: &str) -> Result<u16, Error> {
    let port: u16 = port
        .parse()
        .map_err(|_| Error::Invalid(format!("{port:?} is not a collector port")))?;
    if port == 0 {
        return Err(Error::Invalid("a collector port is 1 to 65535".into()));
    }
    Ok(port)
}

/// Take over a hand-set `-R` at start-up, so a board that never opens the
/// API still forwards after this daemon has read the old defaults file.
pub fn import_at_start() {
    let collector = Collector::board();
    if collector.settings_file.exists() {
        // The API settings win. A leftover firmware drop-in would still
        // forward, including after the collector was turned off.
        if collector.hand_set_file.exists() {
            if let Err(e) = collector.drop_hand_set() {
                tracing::warn!("{e}");
                return;
            }
            collector.restart();
        }
        return;
    }
    match collector.load() {
        Ok(settings) if settings.enable => {
            tracing::info!(
                "imported a collector from {SYSLOGD_DEFAULTS}: {}:{}",
                settings.host,
                settings.port
            );
            // rsyslog started before this daemon, with the firmware drop-in.
            collector.restart();
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("cannot import a collector from {SYSLOGD_DEFAULTS}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn always_ok() -> Check {
        Arc::new(|| Ok(()))
    }

    fn collector(dir: &Path) -> Collector {
        Collector::for_test(dir, always_ok())
    }

    #[test]
    fn ordinary_hosts_are_accepted() {
        for good in [
            "logs.example",
            "logs.example.com",
            "192.168.77.1",
            "[2001:db8::1]",
            "[::1]",
            "collector-1.lan",
        ] {
            assert!(
                validate_host(good).is_ok(),
                "{good:?} should have been accepted"
            );
        }
    }

    #[test]
    fn a_host_that_would_land_in_the_config_file_is_refused() {
        for bad in [
            "",
            "logs.example:514",
            "2001:db8::1",
            "[not-an-address]",
            "logs example",
            "logs.example\naction(type=\"omfile\" file=\"/tmp/x\")",
            "logs.example\"",
            "$(id)",
            "; rm -rf /",
            "logs/example",
            "-leading.example",
            "trailing-.example",
        ] {
            assert!(
                validate_host(bad).is_err(),
                "{bad:?} should have been refused"
            );
        }
    }

    #[test]
    fn enable_without_a_host_is_refused() {
        let err = merge(
            &Settings::default(),
            Proposal {
                enable: true,
                host: None,
                port: None,
                protocol: None,
            },
        )
        .expect_err("enable needs a host");
        assert!(err.to_string().contains("host"), "{err}");
    }

    #[test]
    fn rendering_an_enabled_collector_is_an_in_memory_queue() {
        let rendered = render(&Settings {
            enable: true,
            host: "logs.example".into(),
            port: 1514,
            protocol: Protocol::Tcp,
        });
        assert!(rendered.contains("type=\"omfwd\""), "{rendered}");
        assert!(rendered.contains("target=\"logs.example\""), "{rendered}");
        assert!(rendered.contains("port=\"1514\""), "{rendered}");
        assert!(rendered.contains("protocol=\"tcp\""), "{rendered}");
        assert!(rendered.contains("queue.type=\"linkedList\""), "{rendered}");
        assert!(rendered.contains("queue.size=\"10000\""), "{rendered}");
        assert!(
            rendered.contains("template=\"RSYSLOG_SyslogProtocol23Format\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("queue.timeoutEnqueue=\"0\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("action.resumeRetryCount=\"-1\"")
                && rendered.contains("action.resumeInterval=\"10\"")
                && rendered.contains("action.resumeIntervalMax=\"60\""),
            "{rendered}"
        );
        assert!(!rendered.contains("queue.filename"), "{rendered}");
        assert!(!rendered.contains("disk"), "{rendered}");
    }

    #[test]
    fn rendering_ipv6_writes_the_address_without_brackets() {
        let rendered = render(&Settings {
            enable: true,
            host: "[2001:db8::1]".into(),
            port: 514,
            protocol: Protocol::Udp,
        });
        assert!(rendered.contains("target=\"2001:db8::1\""), "{rendered}");
        assert!(!rendered.contains("target=\"[2001:db8::1]\""), "{rendered}");
    }

    #[test]
    fn rendering_disabled_writes_no_action() {
        let rendered = render(&Settings {
            enable: false,
            host: "logs.example".into(),
            port: 514,
            protocol: Protocol::Udp,
        });
        assert!(!rendered.contains("omfwd"), "{rendered}");
        assert!(!rendered.contains("logs.example"), "{rendered}");
    }

    #[test]
    fn a_hand_set_r_is_imported_as_udp() {
        let dir = tempfile::TempDir::with_prefix("collector-import").unwrap();
        let collector = collector(dir.path());
        fs::write(
            &collector.syslogd_defaults,
            "# SYSLOGD_ARGS=\"-R commented.example:514\"\n\
             SYSLOGD_ARGS=\"-R logs.example:1514 -L\"\n",
        )
        .unwrap();

        let settings = collector.load().expect("imports");
        assert!(settings.enable);
        assert_eq!(settings.host, "logs.example");
        assert_eq!(settings.port, 1514);
        assert_eq!(settings.protocol, Protocol::Udp);

        let defaults = fs::read_to_string(&collector.syslogd_defaults).unwrap();
        assert!(defaults.contains("SYSLOGD_ARGS=\"-R logs.example:1514 -L\""));
        assert!(collector.settings_file.exists());
        let conf = fs::read_to_string(&collector.conf_file).unwrap();
        assert!(conf.contains("target=\"logs.example\""), "{conf}");
        assert!(conf.contains("protocol=\"udp\""), "{conf}");
    }

    #[test]
    fn taking_over_the_collector_removes_the_firmware_drop_in() {
        let dir = tempfile::TempDir::with_prefix("collector-hand-set").unwrap();
        let collector = collector(dir.path());
        fs::write(&collector.hand_set_file, "action(type=\"omfwd\")\n").unwrap();
        collector
            .store(Proposal {
                enable: false,
                host: Some("logs.example".into()),
                port: None,
                protocol: None,
            })
            .unwrap();
        assert!(!collector.hand_set_file.exists());
        let conf = fs::read_to_string(&collector.conf_file).unwrap();
        assert!(!conf.contains("omfwd"), "{conf}");
    }

    #[test]
    fn a_commented_r_is_not_imported() {
        assert!(parse_syslogd_r("# SYSLOGD_ARGS=\"-R logs.example:514\"\n").is_none());
        assert_eq!(
            parse_syslogd_r("SYSLOGD_ARGS=\"-n -R logs.example\"\n").as_deref(),
            Some("logs.example")
        );
        assert_eq!(
            parse_syslogd_r("SYSLOGD_ARGS=-Rlogs.example:514\n").as_deref(),
            Some("logs.example:514")
        );
    }

    #[test]
    fn disable_keeps_the_last_host_port_and_protocol() {
        let dir = tempfile::TempDir::with_prefix("collector-disable").unwrap();
        let collector = collector(dir.path());
        collector
            .store(Proposal {
                enable: true,
                host: Some("logs.example".into()),
                port: Some(1514),
                protocol: Some(Protocol::Tcp),
            })
            .unwrap();

        let disabled = collector
            .store(Proposal {
                enable: false,
                host: None,
                port: None,
                protocol: None,
            })
            .unwrap();
        assert!(!disabled.enable);
        assert_eq!(disabled.host, "logs.example");
        assert_eq!(disabled.port, 1514);
        assert_eq!(disabled.protocol, Protocol::Tcp);

        let loaded = collector.load().unwrap();
        assert_eq!(loaded, disabled);
        let conf = fs::read_to_string(&collector.conf_file).unwrap();
        assert!(!conf.contains("omfwd"), "{conf}");
    }

    #[test]
    fn a_bad_file_is_rolled_back() {
        let dir = tempfile::TempDir::with_prefix("collector-rollback").unwrap();
        let fail = Arc::new(AtomicBool::new(false));
        let flag = fail.clone();
        let collector = Collector::for_test(
            dir.path(),
            Arc::new(move || {
                if flag.load(Ordering::SeqCst) {
                    Err("syntax error".into())
                } else {
                    Ok(())
                }
            }),
        );

        collector
            .store(Proposal {
                enable: true,
                host: Some("logs.example".into()),
                port: Some(514),
                protocol: Some(Protocol::Udp),
            })
            .unwrap();
        let old_conf = fs::read_to_string(&collector.conf_file).unwrap();
        let old_json = fs::read_to_string(&collector.settings_file).unwrap();

        fail.store(true, Ordering::SeqCst);
        let err = collector
            .store(Proposal {
                enable: true,
                host: Some("other.example".into()),
                port: Some(1514),
                protocol: Some(Protocol::Tcp),
            })
            .expect_err("a refused file is not kept");
        assert!(err.to_string().contains("refused"), "{err}");
        assert_eq!(fs::read_to_string(&collector.conf_file).unwrap(), old_conf);
        assert_eq!(
            fs::read_to_string(&collector.settings_file).unwrap(),
            old_json
        );
    }

    #[test]
    fn the_work_directory_is_created_when_it_is_missing() {
        let dir = tempfile::TempDir::with_prefix("collector-workdir").unwrap();
        let work = dir.path().join("rsyslog");
        assert!(!work.exists());
        ensure_work_dir(&work).unwrap();
        assert!(work.is_dir(), "{}", work.display());
        // A second call leaves the directory in place.
        ensure_work_dir(&work).unwrap();
        assert!(work.is_dir());
    }

    #[test]
    fn a_refused_hand_set_r_falls_back_to_the_defaults() {
        let dir = tempfile::TempDir::with_prefix("collector-bad-import").unwrap();
        let collector = collector(dir.path());
        fs::write(
            &collector.syslogd_defaults,
            "SYSLOGD_ARGS=\"-R log_server:514\"\n",
        )
        .unwrap();

        let settings = collector.load().expect("defaults");
        assert_eq!(settings, Settings::default());
        collector
            .store(Proposal {
                enable: true,
                host: Some("logs.example".into()),
                port: None,
                protocol: None,
            })
            .expect("store after a refused -R");
        let stored = collector.load().expect("stored");
        assert_eq!(stored.host, "logs.example");
        let defaults = fs::read_to_string(&collector.syslogd_defaults).unwrap();
        assert!(defaults.contains("log_server"), "{defaults}");
    }

    #[test]
    fn json_already_there_is_not_replaced_by_a_hand_set_r() {
        let dir = tempfile::TempDir::with_prefix("collector-no-reimport").unwrap();
        let collector = collector(dir.path());
        collector
            .store(Proposal {
                enable: true,
                host: Some("api.example".into()),
                port: None,
                protocol: None,
            })
            .unwrap();
        fs::write(
            &collector.syslogd_defaults,
            "SYSLOGD_ARGS=\"-R hand.example:514\"\n",
        )
        .unwrap();
        let settings = collector.load().unwrap();
        assert_eq!(settings.host, "api.example");
    }
}
