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
//! Everything a person has configured, as one document.
//!
//! Board B is a named milestone, and the first thing anyone will want is "make
//! it like board A". Today that is five settings re-entered by hand.
//!
//! ## An allow-list, never "everything on the overlay"
//!
//! The overlay also carries `htoprc` and a zero-byte `crond.reboot`, residue
//! of tools that were removed. Copying the overlay wholesale would clone that
//! junk to a board that never had those tools. Every field below is named.
//!
//! ## Nothing here is a credential
//!
//! It used to carry the metrics token, which made an export a secret and gave
//! the document a `secrets` tier and a `contains_secrets` flag. `/metrics`
//! needs no credential any more, so there is no secret left to carry and the
//! whole tier is gone. An export from an older board still imports; the
//! `secrets` it carries are simply ignored.
//!
//! ## The node store is read through its own API
//!
//! `bmcd.bin` is the daemon's key/value store -- a bincode database with its
//! own header and magic, not a settings file. Nothing here decodes it: the
//! values are read through `get_node_infos()`, which is the one place that
//! already knows those types.

use crate::app::bmc_application::{BmcApplication, NodeInfoUpdate};
use crate::app::syslog::{Collector, Proposal, Settings};
use crate::authentication::authentication_context::Actor;
use crate::hal::NodeId;
use actix_web::{HttpMessage, HttpRequest};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Bumped when a field changes meaning, not when one is added: an importer
/// ignores what it does not know and reports what it could not apply.
pub const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NodeSettings {
    pub id: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uart_baud: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigExport {
    pub format_version: u32,
    /// When and from what. Not read back on import; it is what makes a file
    /// found on a workstation six months later identifiable.
    pub exported_at: String,
    pub exported_from: ExportOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntp_servers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_sources: Option<crate::app::firmware_sources::Sources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syslog: Option<crate::app::syslog::Settings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<NodeSettings>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExportOrigin {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub board_serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<String>,
}

/// What can be applied, and what could not.
#[derive(Debug, Default, Serialize, JsonSchema)]
pub struct ImportReport {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: Vec<String>,
}

/// Reads the board's settings.
///
/// Nothing here fails the whole export. A board with no overlay still has a
/// hostname; a daemon that cannot read one setting should still hand over the
/// other four, because the alternative is an operator with nothing at all in
/// front of a board B.
pub async fn export(bmc: &BmcApplication) -> ConfigExport {
    let hostname = crate::app::hostname::current()
        .await
        .map(|raw| crate::app::hostname::trimmed(&raw));
    let ntp = crate::app::ntp::load().await;
    let sources = crate::app::firmware_sources::load().await;
    // The first read can write the collector file and run `rsyslogd -N1`.
    let syslog = tokio::task::spawn_blocking(|| Collector::board().load())
        .await
        .ok()
        .and_then(Result::ok);

    let nodes = match bmc.get_node_infos().await {
        Ok(infos) => Some(
            infos
                .iter()
                .enumerate()
                .map(|(index, info)| NodeSettings {
                    id: index as u8 + 1,
                    name: info.name.clone(),
                    module_name: info.module_name.clone(),
                    uart_baud: info.uart_baud,
                })
                .collect(),
        ),
        Err(e) => {
            tracing::warn!("config export: cannot read the node settings: {e}");
            None
        }
    };

    ConfigExport {
        format_version: FORMAT_VERSION,
        exported_at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        exported_from: ExportOrigin {
            hostname: hostname.clone(),
            board_serial: crate::app::bmc_info::read_board_info()
                .await
                .ok()
                .and_then(|(_, _, serial)| serial),
            firmware: crate::app::bmc_info::firmware_version().await,
        },
        hostname,
        // An empty list is the shipped default, and exporting it as "no NTP
        // configuration" is right: an import should then leave the target's
        // own default alone rather than clear it.
        ntp_servers: (!ntp.servers.is_empty()).then_some(ntp.servers),
        firmware_sources: Some(sources),
        // An empty host is the shipped default. Exporting it would turn the
        // collector off on the board that restores this file.
        syslog: syslog.filter(|settings| !settings.host.is_empty()),
        nodes,
    }
}

/// Applies a document, field by field, and says what happened to each.
///
/// Deliberately not transactional. There is no way to roll back a hostname and
/// a set of firmware sources together, and pretending otherwise would mean
/// reporting a partial apply as a failure — leaving an operator unsure which
/// half took. Each field reports its own outcome instead.
///
/// The network configuration is not here and never will be: it is per-board by
/// definition, and it already has its own reset path.
pub async fn import(
    bmc: &BmcApplication,
    document: &ConfigExport,
    requester: &Requester,
) -> Result<ImportReport, String> {
    if document.format_version != FORMAT_VERSION {
        return Err(format!(
            "this export is format {} and this daemon reads format {FORMAT_VERSION}",
            document.format_version
        ));
    }

    let mut report = ImportReport::default();

    if let Some(name) = &document.hostname {
        match crate::app::hostname::set(name).await {
            Ok(()) => report.applied.push(format!("hostname {name}")),
            Err(e) => report.failed.push(format!("hostname: {e}")),
        }
    } else {
        report.skipped.push("hostname: not in the export".into());
    }

    if let Some(servers) = &document.ntp_servers {
        match crate::app::ntp::store(servers).await {
            Ok(()) => report
                .applied
                .push(format!("{} time server(s)", servers.len())),
            Err(e) => report.failed.push(format!("time servers: {e}")),
        }
    } else {
        report
            .skipped
            .push("time servers: not in the export, so the board keeps its own".into());
    }

    if let Some(sources) = &document.firmware_sources {
        match crate::app::firmware_sources::validate(sources) {
            Ok(()) => match crate::app::firmware_sources::store(sources).await {
                Ok(()) => report
                    .applied
                    .push(format!("{} firmware source(s)", sources.sources.len())),
                Err(e) => report.failed.push(format!("firmware sources: {e}")),
            },
            Err(e) => report.failed.push(format!("firmware sources: {e}")),
        }
    } else {
        report
            .skipped
            .push("firmware sources: not in the export".into());
    }

    if let Some(syslog) = &document.syslog {
        match import_collector(Collector::board(), syslog, requester).await {
            Ok(()) => report.applied.push("collector".into()),
            Err(e) => report.failed.push(format!("collector: {e}")),
        }
    } else {
        report
            .skipped
            .push("collector: not in the export, so the board keeps its own".into());
    }

    if let Some(nodes) = &document.nodes {
        let mut infos: HashMap<NodeId, NodeInfoUpdate> = HashMap::new();
        let mut rejected = Vec::new();
        for node in nodes {
            let Some(id) = node_id(node.id) else {
                rejected.push(node.id);
                continue;
            };
            infos.insert(
                id,
                NodeInfoUpdate {
                    name: node.name.clone(),
                    module_name: node.module_name.clone(),
                    // An export without a speed keeps the one on this board,
                    // as before: only a speed in the file is applied.
                    uart_baud: node.uart_baud.map(Some),
                },
            );
        }
        if !rejected.is_empty() {
            report
                .failed
                .push(format!("node id(s) {rejected:?} are not 1-4"));
        }
        if !infos.is_empty() {
            let count = infos.len();
            match bmc.set_node_info(infos).await {
                Ok(()) => report.applied.push(format!("{count} node name(s)")),
                Err(e) => report.failed.push(format!("node names: {e}")),
            }
        }
    } else {
        report.skipped.push("node names: not in the export".into());
    }

    Ok(report)
}

fn node_id(id: u8) -> Option<NodeId> {
    match id {
        1 => Some(NodeId::Node1),
        2 => Some(NodeId::Node2),
        3 => Some(NodeId::Node3),
        4 => Some(NodeId::Node4),
        _ => None,
    }
}

/// Who sent an import, for the audit line of the collector.
pub struct Requester {
    user: String,
    peer: String,
}

impl From<&HttpRequest> for Requester {
    fn from(request: &HttpRequest) -> Self {
        Self {
            user: request
                .extensions()
                .get::<Actor>()
                .map_or_else(|| "unattributed".to_string(), ToString::to_string),
            peer: request
                .connection_info()
                .peer_addr()
                .unwrap_or("-")
                .to_string(),
        }
    }
}

/// Stores the collector of a document, and restarts rsyslog when it changed.
/// The restart waits as after a `PUT`: the old collector then still receives
/// the audit line that names the new one.
async fn import_collector(
    collector: Collector,
    wanted: &Settings,
    requester: &Requester,
) -> Result<(), String> {
    let proposal = Proposal {
        enable: wanted.enable,
        host: Some(wanted.host.clone()),
        port: Some(wanted.port),
        protocol: Some(wanted.protocol),
    };
    let store = collector.clone();
    let stored = tokio::task::spawn_blocking(move || {
        let before = store.load().ok();
        let after = store.store(proposal)?;
        Ok::<_, crate::app::syslog::Error>((before.as_ref() != Some(&after), after))
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|stored| stored.map_err(|e| e.to_string()));

    match stored {
        Ok((false, _)) => Ok(()),
        Ok((true, settings)) => {
            audit_imported_collector(&settings, requester, true);
            tokio::spawn(async move {
                tokio::time::sleep(collector.restart_delay()).await;
                let _ = tokio::task::spawn_blocking(move || collector.restart()).await;
            });
            Ok(())
        }
        Err(e) => {
            audit_imported_collector(wanted, requester, false);
            Err(e)
        }
    }
}

/// A config import never logs the document. A collector change still names
/// the new host, the same line `PUT /api/bmc/syslog` writes.
fn audit_imported_collector(settings: &Settings, requester: &Requester, ok: bool) {
    let value = format!(
        "enable={},host={},port={},protocol={}",
        settings.enable,
        escape_audit(&settings.host),
        settings.port,
        settings.protocol.as_str()
    );
    let (result, error) = if ok { ("ok", "-") } else { ("error", "failed") };
    tracing::info!(
        target: "audit",
        "action=syslog value={value} user={} peer={} result={result} method=- path=config-import error={error}",
        escape_audit(&requester.user),
        escape_audit(&requester.peer),
    );
}

fn escape_audit(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars().take(128) {
        match ch {
            '\\' => out.push_str("\\\\"),
            ' ' => out.push_str("\\s"),
            '"' => out.push_str("\\\""),
            '=' => out.push_str("\\="),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    if out.is_empty() {
        "-".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> ConfigExport {
        ConfigExport {
            format_version: FORMAT_VERSION,
            exported_at: "2026-09-09T00:00:00Z".into(),
            exported_from: ExportOrigin {
                hostname: Some("my-board-a".into()),
                board_serial: Some("XZCT250200139".into()),
                firmware: Some("v2.8.1".into()),
            },
            hostname: Some("my-board-a".into()),
            ntp_servers: Some(vec!["192.0.2.1".into()]),
            firmware_sources: None,
            syslog: None,
            nodes: Some(vec![NodeSettings {
                id: 1,
                name: Some("worker-1".into()),
                module_name: Some("RK1".into()),
                uart_baud: None,
            }]),
        }
    }

    /// The document carries no credential at all any more, so a `secrets`
    /// key must never appear. Asserted on the serialised form rather than the
    /// type, because the risk is a field a later version adds back silently.
    #[test]
    fn an_export_carries_no_secrets_key() {
        let json = serde_json::to_string(&document()).expect("serialises");
        assert!(!json.contains("secret"), "{json}");
    }

    /// A file written by a board that still had a metrics token must still
    /// import. Its `secrets` and `contains_secrets` are unknown fields now,
    /// and serde ignores unknown fields -- so the settings still apply and
    /// the credential is simply dropped, which is what should happen to a
    /// credential nothing takes.
    #[test]
    fn a_document_from_an_older_board_still_parses() {
        let legacy = serde_json::json!({
            "format_version": FORMAT_VERSION,
            "exported_at": "2026-09-09T00:00:00Z",
            "exported_from": {"hostname": "my-board-a"},
            "contains_secrets": true,
            "hostname": "my-board-a",
            "secrets": {"metrics_token": "deadbeef"},
        });

        let parsed: ConfigExport =
            serde_json::from_value(legacy).expect("an older export still parses");
        assert_eq!(parsed.hostname.as_deref(), Some("my-board-a"));
    }

    #[test]
    fn a_document_round_trips() {
        let original = document();
        let json = serde_json::to_string(&original).expect("serialises");
        let parsed: ConfigExport = serde_json::from_str(&json).expect("parses");
        assert_eq!(parsed.hostname.as_deref(), Some("my-board-a"));
        assert_eq!(parsed.ntp_servers, Some(vec!["192.0.2.1".to_string()]));
        assert_eq!(
            parsed.nodes.expect("nodes")[0].name.as_deref(),
            Some("worker-1")
        );
    }

    /// A field this daemon has never heard of must not fail the import: an
    /// export from a newer board should still restore the four settings both
    /// versions understand.
    #[test]
    fn an_unknown_field_is_ignored_rather_than_fatal() {
        let json = r#"{
            "format_version": 1,
            "exported_at": "2026-09-09T00:00:00Z",
            "exported_from": {},
            "contains_secrets": false,
            "hostname": "my-board-a",
            "something_from_the_future": {"a": 1}
        }"#;
        let parsed: ConfigExport = serde_json::from_str(json).expect("parses");
        assert_eq!(parsed.hostname.as_deref(), Some("my-board-a"));
        assert!(parsed.ntp_servers.is_none());
    }

    #[test]
    fn only_nodes_one_to_four_exist() {
        assert!(node_id(1).is_some());
        assert!(node_id(4).is_some());
        assert!(node_id(0).is_none());
        assert!(node_id(5).is_none());
    }

    #[test]
    fn an_empty_collector_is_left_out_of_the_export() {
        let settings = crate::app::syslog::Settings::default();
        assert!(settings.host.is_empty());
        let exported = Some(settings).filter(|s| !s.host.is_empty());
        assert!(exported.is_none());

        let json = serde_json::to_value(ConfigExport {
            format_version: FORMAT_VERSION,
            exported_at: "2026-12-29T00:00:00Z".into(),
            exported_from: ExportOrigin {
                hostname: None,
                board_serial: None,
                firmware: None,
            },
            hostname: None,
            ntp_servers: None,
            firmware_sources: None,
            syslog: exported,
            nodes: None,
        })
        .unwrap();
        assert!(json.get("syslog").is_none(), "{json}");
    }

    #[test]
    fn an_imported_collector_line_names_enable_and_the_host() {
        let settings = crate::app::syslog::Settings {
            enable: true,
            host: "logs.example".into(),
            port: 514,
            protocol: crate::app::syslog::Protocol::Udp,
        };
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        audit_imported_collector(&settings, &ada(), true);
        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("action=syslog"), "{log}");
        assert!(
            log.contains("value=enable=true,host=logs.example,port=514,protocol=udp"),
            "{log}"
        );
        assert!(!log.contains("value=changed"), "{log}");
        assert!(log.contains("user=ada\\s(bearer) peer=192.0.2.8 "), "{log}");
    }

    fn ada() -> Requester {
        Requester {
            user: "ada (bearer)".into(),
            peer: "192.0.2.8".into(),
        }
    }

    /// Importing what the board already has is not a change.
    #[tokio::test]
    async fn an_unchanged_collector_writes_no_line_and_restarts_nothing() {
        let dir = tempfile::TempDir::with_prefix("import-collector").unwrap();
        let restarts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = restarts.clone();
        let collector = Collector::for_test(dir.path(), std::sync::Arc::new(|| Ok(())))
            .with_restart(std::sync::Arc::new(move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }));
        let settings = Settings {
            enable: true,
            host: "logs.example".into(),
            port: 514,
            protocol: crate::app::syslog::Protocol::Udp,
        };
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        for _ in 0..3 {
            import_collector(collector.clone(), &settings, &ada())
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!(log.matches("action=syslog").count(), 1, "{log}");
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
