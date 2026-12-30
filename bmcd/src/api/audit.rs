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

//! One audit line for each state change, and one error line for a failed read.
//!
//! The middleware sits on `/api/bmc`, outside authentication, so login,
//! logout and every refusal are seen. `paths.rs` calls the same dispatcher
//! as the legacy form, so both spellings write the same line. The raw query
//! string is never logged. A value is logged only when the action names it
//! on the allowlist; anything else is `changed`. Password, certificate,
//! client CA, backup, config import and uart command text never log a value.

use crate::api::audit_value::AuditValue;
use crate::api::paths::ALIASES;
use crate::authentication::authentication_context::{Actor, FactoryGate, LoginName};
use crate::authentication::request_policy;
use actix_web::body::{EitherBody, MessageBody};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::{header, Method, StatusCode};
use actix_web::{web, Error, HttpMessage, HttpRequest, HttpResponse};
use futures::future::LocalBoxFuture;
use futures::StreamExt;
use std::collections::HashMap;
use std::future::{ready, Ready};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// How long a collapsed refusal or uart burst is held before the count line.
const COLLAPSE_WINDOW: Duration = Duration::from_secs(60);
/// How often the counts that are due are written when nothing else happens.
const FLUSH_EVERY: Duration = Duration::from_secs(5);
/// How many collapse keys are kept. A flood of distinct peers cannot grow
/// this without bound.
const COLLAPSE_CAP: usize = 256;
/// Bodies larger than this are not read for a value. Uploads are skipped
/// before this is asked.
const BODY_CAP: usize = 64 * 1024;
/// Login already refuses a body over 4 KiB. The audit read sits in front of
/// that check, so it has to use the same cap.
const LOGIN_BODY_CAP: usize = 4 * 1024;
/// Login already waits at most 5 seconds for its body. Every other buffered
/// body gets the same wait, or a caller without a password can hold memory
/// by stopping in the middle of a request.
const BODY_WAIT: Duration = Duration::from_secs(5);
/// Longest value written on a line, after escaping.
const VALUE_CAP: usize = 128;

/// Shared collapse, uart and factory-gate state for one daemon.
#[derive(Clone, Default)]
pub struct Audit {
    state: Arc<Mutex<AuditState>>,
}

/// Fingerprint of a key the add handler accepted. The middleware logs this,
/// never the key itself.
#[derive(Clone, Debug)]
pub struct SshFingerprint(pub String);

#[derive(Default)]
struct AuditState {
    factory_logged: bool,
    refusals: HashMap<String, Collapse>,
    uart: HashMap<String, Collapse>,
    reads: HashMap<String, Collapse>,
}

struct Collapse {
    first: Instant,
    extra: u32,
    line: String,
}

impl Audit {
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes the counts that are due. Without it, a burst that is followed
    /// by silence would keep its count until the next request. The task ends
    /// with the last `Audit`.
    pub fn flush_in_background(&self) {
        let state = Arc::downgrade(&self.state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(FLUSH_EVERY);
            loop {
                tick.tick().await;
                let Some(state) = state.upgrade() else {
                    return;
                };
                flush_due(&mut state.lock().expect("audit state"), Instant::now());
            }
        });
    }
}

/// Front-panel power or reset. `user=front-panel`.
pub fn record_front_panel(action: &str, value: &str, ok: bool) {
    let result = if ok {
        "ok".to_string()
    } else {
        "error".to_string()
    };
    let error = if ok { "-" } else { "failed" };
    write_audit(&format_line(
        action,
        value,
        "front-panel",
        "-",
        &result,
        "-",
        "-",
        error,
    ));
}

/// Automatic revert of an unconfirmed switch or address change. `user=timer`.
pub fn record_timer_revert(action: &str, ok: bool) {
    let result = if ok {
        "ok".to_string()
    } else {
        "error".to_string()
    };
    let error = if ok { "-" } else { "failed" };
    write_audit(&format_line(
        action, "-", "timer", "-", &result, "-", "-", error,
    ));
}

/// Serial console opened or closed.
pub fn record_console(open: bool, node: &str, user: &str, peer: &str) {
    let action = if open {
        "console_open"
    } else {
        "console_close"
    };
    write_audit(&format_line(
        action,
        &format!("node={}", escape(node)),
        user,
        peer,
        "ok",
        "-",
        "/api/bmc/serial/ws",
        "-",
    ));
}

/// Actor when the request has one, otherwise `unattributed`.
pub fn user_of(request: &HttpRequest) -> String {
    request
        .extensions()
        .get::<Actor>()
        .map(ToString::to_string)
        .unwrap_or_else(|| "unattributed".to_string())
}

pub fn peer_of(request: &HttpRequest) -> String {
    request
        .connection_info()
        .peer_addr()
        .unwrap_or("unknown")
        .to_string()
}

fn write_audit(line: &str) {
    tracing::info!(target: "audit", "{line}");
}

fn write_error(line: &str) {
    tracing::error!(target: "error", "{line}");
}

/// The only place that escapes the fields of an audit line. `value` is a list
/// of `key=value` pairs, and each of its values is escaped by its writer.
#[allow(clippy::too_many_arguments)]
fn format_line(
    action: &str,
    value: &str,
    user: &str,
    peer: &str,
    result: &str,
    method: &str,
    path: &str,
    error: &str,
) -> String {
    format!(
        "action={} value={} user={} peer={} result={} method={} path={} error={}",
        escape(empty_dash(action)),
        empty_dash(value),
        escape(empty_dash(user)),
        escape(empty_dash(peer)),
        empty_dash(result),
        empty_dash(method),
        escape(empty_dash(path)),
        empty_dash(error),
    )
}

fn empty_dash(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

/// Control characters, spaces and quotes escaped; length capped.
pub fn escape(value: &str) -> String {
    let mut out = String::new();
    for (i, ch) in value.chars().enumerate() {
        if i >= VALUE_CAP {
            out.push('…');
            break;
        }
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

fn is_mutating(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// A `POST` that only reads: the document is in the body, or the web page
/// asks again every few seconds. The cross-site check still treats these as
/// a state change (`request_policy::is_state_change`).
fn is_read_only_post(path: &str) -> bool {
    matches!(
        path,
        "/api/bmc/serial/status"
            | "/api/bmc/network/switch/validate"
            | "/api/bmc/network/address/validate"
    )
}

fn should_buffer(method: &Method, path: &str, headers: &header::HeaderMap) -> bool {
    if !is_mutating(method) || is_read_only_post(path) {
        return false;
    }
    if path.contains("/upload/") {
        return false;
    }
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if mime.starts_with("multipart/") || mime == "application/octet-stream" {
        return false;
    }
    if let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > BODY_CAP {
            return false;
        }
    }
    true
}

fn action_of(method: &Method, path: &str, query: &str) -> String {
    if path == "/api/bmc/authenticate" {
        return "login".to_string();
    }
    if path == "/api/bmc/logout" {
        return "logout".to_string();
    }
    if path == "/api/bmc/backup" {
        return "backup".to_string();
    }
    if path == "/api/bmc/access/password" {
        return "password".to_string();
    }
    if path == "/api/bmc/access/client-ca" {
        return "client_ca".to_string();
    }
    if path == "/api/bmc/tls/certificate" {
        return "certificate".to_string();
    }
    if path == "/api/bmc/tls/acme" {
        return if *method == Method::DELETE {
            "acme_off".to_string()
        } else {
            "acme_set".to_string()
        };
    }
    if path == "/api/bmc/tls/acme/renew" {
        return "acme_renew".to_string();
    }
    if path == "/api/bmc/access/ssh-keys" {
        return if *method == Method::DELETE {
            "ssh_key_remove".to_string()
        } else {
            "ssh_key_add".to_string()
        };
    }
    if path == "/api/bmc/storage/repair" {
        return "storage_repair".to_string();
    }
    if path == "/api/bmc/network/switch" {
        return "switch".to_string();
    }
    if path == "/api/bmc/network/switch/confirm" {
        return "switch_confirm".to_string();
    }
    if path == "/api/bmc/network/switch/revert" {
        return "switch_revert".to_string();
    }
    if path == "/api/bmc/network/address" {
        return "address".to_string();
    }
    if path == "/api/bmc/network/address/confirm" {
        return "address_confirm".to_string();
    }
    if path == "/api/bmc/network/address/revert" {
        return "address_revert".to_string();
    }
    if path.starts_with("/api/bmc/upload/") {
        return if path.ends_with("/cancel") {
            "upload_cancel".to_string()
        } else {
            "upload".to_string()
        };
    }
    if path == "/api/bmc/serial/status" {
        return "serial_status".to_string();
    }
    if path == "/api/bmc/syslog" {
        return "syslog".to_string();
    }
    if let Some(rest) = path.strip_prefix("/api/bmc") {
        if rest.is_empty() || rest == "/" {
            if let Ok(params) = web::Query::<HashMap<String, String>>::from_query(query) {
                if let Some(ty) = params.get("type") {
                    return ty.clone();
                }
            }
            return "legacy".to_string();
        }
        for alias in ALIASES {
            if rest == alias.path {
                return alias.ty.to_string();
            }
        }
        return rest.trim_start_matches('/').replace('/', "_");
    }
    path.to_string()
}

/// Collapse refusals by a known action. A raw `type=` from the request
/// would otherwise give every made-up name its own line.
fn collapse_action(action: &str) -> &str {
    if known_action(action) {
        action
    } else {
        "other"
    }
}

fn known_action(action: &str) -> bool {
    ALIASES.iter().any(|alias| alias.ty == action)
        || matches!(
            action,
            "login"
                | "logout"
                | "backup"
                | "password"
                | "client_ca"
                | "certificate"
                | "acme_set"
                | "acme_off"
                | "acme_renew"
                | "ssh_key_add"
                | "ssh_key_remove"
                | "storage_repair"
                | "switch"
                | "switch_confirm"
                | "switch_revert"
                | "network_switch_qos"
                | "address"
                | "address_confirm"
                | "address_revert"
                | "upload"
                | "upload_cancel"
                | "serial_ws"
                | "syslog"
                | "legacy"
                | "nodeinfo"
                | "firmware"
                | "flash"
                | "uart"
        )
}

/// The node of a uart line, for the collapse key. The API counts from 0. The
/// text of the request is never the key.
fn uart_node(params: &HashMap<String, String>) -> &'static str {
    let node = params.get("node").and_then(|node| node.parse::<i32>().ok());
    match node {
        Some(0) => "0",
        Some(1) => "1",
        Some(2) => "2",
        Some(3) => "3",
        _ => "other",
    }
}

fn never_logs_value(action: &str) -> bool {
    matches!(
        action,
        "password"
            | "certificate"
            | "client_ca"
            | "backup"
            | "config"
            | "uart"
            | "login"
            | "logout"
            | "ssh_key_add"
    )
}

fn node_setting_action(action: &str) -> bool {
    matches!(
        action,
        "power" | "reset" | "usb" | "usb_node1" | "usb_boot" | "node_to_msd"
    )
}

fn allowlist(action: &str) -> &'static [&'static str] {
    match action {
        "power" => &["node1", "node2", "node3", "node4"],
        "reset" | "usb_boot" | "node_to_msd" => &["node"],
        "usb" => &["node", "mode"],
        "usb_node1" => &["alternative_port"],
        "hostname" => &["name"],
        "cooling" => &["device", "speed", "mode"],
        "ssh_key_remove" => &["fingerprint"],
        "storage_repair" => &["confirm"],
        "firmware_install" => &["version", "source"],
        "syslog" => &["enable", "host", "port", "protocol"],
        _ => &[],
    }
}

fn params_from(query: &str, body: Option<&[u8]>, content_type: &str) -> HashMap<String, String> {
    let mut params = web::Query::<HashMap<String, String>>::from_query(query)
        .map(|q| q.into_inner())
        .unwrap_or_default();
    let Some(body) = body.filter(|b| !b.is_empty()) else {
        return params;
    };
    let mime = content_type.split(';').next().unwrap_or("").trim();
    match mime {
        "application/x-www-form-urlencoded" => {
            if let Ok(text) = std::str::from_utf8(body) {
                if let Ok(form) = web::Query::<HashMap<String, String>>::from_query(text) {
                    for (k, v) in form.into_inner() {
                        params.entry(k).or_insert(v);
                    }
                }
            }
        }
        "application/json" | "" => {
            if let Ok(serde_json::Value::Object(members)) = serde_json::from_slice(body) {
                for (k, v) in members {
                    let text = match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    params.entry(k).or_insert(text);
                }
            }
        }
        _ => {}
    }
    params
}

fn value_of(action: &str, path: &str, params: &HashMap<String, String>) -> String {
    if never_logs_value(action) {
        return "-".to_string();
    }
    let legacy = path == "/api/bmc" || path == "/api/bmc/";
    if legacy && !node_setting_action(action) {
        return "-".to_string();
    }
    let allowed = allowlist(action);
    if allowed.is_empty() {
        if params.is_empty()
            || params
                .keys()
                .all(|k| matches!(k.as_str(), "opt" | "type" | "token"))
        {
            return "-".to_string();
        }
        return "changed".to_string();
    }
    if params
        .keys()
        .any(|k| !allowed.contains(&k.as_str()) && !matches!(k.as_str(), "opt" | "type"))
    {
        return "changed".to_string();
    }
    let mut parts = Vec::new();
    for key in allowed {
        if let Some(value) = params.get(*key) {
            parts.push(format!("{}={}", key, escape(value)));
        }
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(",")
    }
}

fn reason_of(status: StatusCode, factory: bool) -> &'static str {
    if factory {
        return "factory_password";
    }
    match status.as_u16() {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "timeout",
        409 => "conflict",
        413 => "too_large",
        429 => "banned",
        500 => "internal",
        507 => "insufficient_storage",
        _ => "refused",
    }
}

fn success(status: StatusCode) -> bool {
    status.is_success() || status.as_u16() == 101
}

impl<S, B> Transform<S, ServiceRequest> for Audit
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = AuditMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuditMiddleware {
            service: Rc::new(service),
            state: self.state.clone(),
        }))
    }
}

pub struct AuditMiddleware<S> {
    service: Rc<S>,
    state: Arc<Mutex<AuditState>>,
}

impl<S, B> Service<ServiceRequest> for AuditMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, request: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let state = self.state.clone();
        Box::pin(async move {
            // The client can cut the connection while the handler is still
            // running. The change, the audit line and a collector restart
            // then still have to happen, so they run in a task of their own.
            let handle = actix_web::rt::spawn(handle_request(service, state, request));
            match handle.await {
                Ok(result) => result,
                Err(_) => Err(actix_web::error::ErrorInternalServerError(
                    "the request did not complete",
                )),
            }
        })
    }
}

async fn handle_request<S, B>(
    service: Rc<S>,
    state: Arc<Mutex<AuditState>>,
    mut request: ServiceRequest,
) -> Result<ServiceResponse<EitherBody<B>>, Error>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    let method = request.method().clone();
    let path = request.path().to_string();
    let query = request.query_string().to_string();
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let body = if should_buffer(&method, &path, request.headers()) {
        match buffer_payload(&mut request, body_cap(&path)).await {
            Ok(body) => body,
            Err(BufferError::TooLarge) => {
                observe(
                    &state,
                    request.request(),
                    &method,
                    &path,
                    &query,
                    None,
                    &content_type,
                    StatusCode::PAYLOAD_TOO_LARGE,
                );
                return Ok(request
                    .into_response(HttpResponse::PayloadTooLarge().body("the request is too large"))
                    .map_into_right_body());
            }
            Err(BufferError::Timeout) => {
                observe(
                    &state,
                    request.request(),
                    &method,
                    &path,
                    &query,
                    None,
                    &content_type,
                    StatusCode::REQUEST_TIMEOUT,
                );
                return Ok(request
                    .into_response(HttpResponse::RequestTimeout().body("the request timed out"))
                    .map_into_right_body());
            }
            Err(BufferError::Read(err)) => {
                observe(
                    &state,
                    request.request(),
                    &method,
                    &path,
                    &query,
                    None,
                    &content_type,
                    StatusCode::BAD_REQUEST,
                );
                return Err(err);
            }
        }
    } else {
        None
    };

    let response = service.call(request).await?;
    observe(
        &state,
        response.request(),
        &method,
        &path,
        &query,
        body.as_deref(),
        &content_type,
        response.status(),
    );
    Ok(response.map_into_left_body())
}

enum BufferError {
    TooLarge,
    Timeout,
    Read(Error),
}

fn body_cap(path: &str) -> usize {
    if path == "/api/bmc/authenticate" {
        LOGIN_BODY_CAP
    } else {
        BODY_CAP
    }
}

async fn buffer_payload(
    request: &mut ServiceRequest,
    cap: usize,
) -> Result<Option<Vec<u8>>, BufferError> {
    match tokio::time::timeout(BODY_WAIT, read_payload(request, cap)).await {
        Ok(result) => result,
        Err(_) => {
            request.set_payload(bytes::Bytes::new().into());
            Err(BufferError::Timeout)
        }
    }
}

async fn read_payload(
    request: &mut ServiceRequest,
    cap: usize,
) -> Result<Option<Vec<u8>>, BufferError> {
    let mut payload = request.take_payload();
    let mut buf = Vec::new();
    while let Some(chunk) = payload.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            Err(err) => {
                // Give the handler the error, not the bytes that arrived.
                request.set_payload(bytes::Bytes::new().into());
                return Err(BufferError::Read(err.into()));
            }
        };
        if buf.len().saturating_add(chunk.len()) > cap {
            // Stop at the cap. Do not keep the body, and do not pass a
            // truncated body to the handler.
            buf.clear();
            request.set_payload(bytes::Bytes::new().into());
            return Err(BufferError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    request.set_payload(bytes::Bytes::from(buf.clone()).into());
    Ok(Some(buf))
}

#[allow(clippy::too_many_arguments)]
fn observe(
    state: &Arc<Mutex<AuditState>>,
    request: &HttpRequest,
    method: &Method,
    path: &str,
    query: &str,
    body: Option<&[u8]>,
    content_type: &str,
    status: StatusCode,
) {
    let factory = request.extensions().get::<FactoryGate>().is_some();
    let mutating = (is_mutating(method) && !is_read_only_post(path))
        || request_policy::is_get_state_change(path, query)
        || (path == "/api/bmc/serial/ws");

    if factory {
        let mut guard = state.lock().expect("audit state");
        if guard.factory_logged {
            flush_due(&mut guard, Instant::now());
            return;
        }
        guard.factory_logged = true;
        drop(guard);
        let user = identity(request);
        let peer = peer_of(request);
        write_audit(&format_line(
            &action_of(method, path, query),
            "-",
            &user,
            &peer,
            "403",
            method.as_str(),
            path,
            "factory_password",
        ));
        return;
    }

    if !mutating {
        if !success(status) && status.as_u16() >= 400 {
            let user = identity(request);
            let peer = peer_of(request);
            let line = format!(
                "method={} path={} status={} user={} peer={} error={}",
                method.as_str(),
                escape(path),
                status.as_u16(),
                escape(&user),
                escape(&peer),
                reason_of(status, false),
            );
            emit_collapsed(
                state,
                CollapseKind::Read,
                &format!("{peer}|{user}|{}", status.as_u16()),
                line,
            );
        }
        return;
    }

    let action = action_of(method, path, query);
    let params = params_from(query, body, content_type);
    let mut value = value_of(&action, path, &params);
    if action == "ssh_key_add" {
        if let Some(SshFingerprint(fingerprint)) = request.extensions().get::<SshFingerprint>() {
            value = format!("fingerprint={}", escape(fingerprint));
        }
    }
    if !never_logs_value(&action) {
        if let Some(AuditValue(pairs)) = request.extensions().get::<AuditValue>() {
            value = pairs
                .iter()
                .map(|(key, value)| format!("{key}={}", escape(value)))
                .collect::<Vec<_>>()
                .join(",");
        }
    }
    let user = identity(request);
    let peer = peer_of(request);
    let (result, error) = if success(status) {
        ("ok".to_string(), "-")
    } else {
        (status.as_u16().to_string(), reason_of(status, false))
    };

    let line = format_line(
        &action,
        &value,
        &user,
        &peer,
        &result,
        method.as_str(),
        path,
        error,
    );

    // Refusals first, whatever the action: a caller without a login must not
    // reach a key that holds text from the request.
    if !success(status) {
        let key = if action == "login" {
            format!("login|{peer}|{}", status.as_u16())
        } else {
            format!(
                "{peer}|{user}|{}|{}",
                status.as_u16(),
                collapse_action(&action)
            )
        };
        emit_collapsed(state, CollapseKind::Refusal, &key, line);
        return;
    }

    // `record_console` writes the line of an opened console.
    if path == "/api/bmc/serial/ws" {
        return;
    }

    if action == "uart" {
        let key = format!("{peer}|{user}|{}", uart_node(&params));
        emit_uart(state, &key, line);
        return;
    }

    write_audit(&line);
}

fn identity(request: &HttpRequest) -> String {
    if let Some(actor) = request.extensions().get::<Actor>() {
        return actor.to_string();
    }
    if let Some(LoginName(name)) = request.extensions().get::<LoginName>() {
        // `format_line` escapes the name, with every other field.
        return name.clone();
    }
    "unattributed".to_string()
}

enum CollapseKind {
    Refusal,
    Read,
}

fn emit_uart(state: &Arc<Mutex<AuditState>>, key: &str, line: String) {
    let mut guard = state.lock().expect("audit state");
    let now = Instant::now();
    flush_due(&mut guard, now);
    match guard.uart.get_mut(key) {
        Some(slot) if now.duration_since(slot.first) < COLLAPSE_WINDOW => {
            slot.extra = slot.extra.saturating_add(1);
        }
        _ => {
            let evicted = cap_insert(
                &mut guard.uart,
                key.to_string(),
                Collapse {
                    first: now,
                    extra: 0,
                    line: line.clone(),
                },
            );
            drop(guard);
            write_evicted(evicted, false);
            write_audit(&line);
        }
    }
}

fn emit_collapsed(state: &Arc<Mutex<AuditState>>, kind: CollapseKind, key: &str, line: String) {
    let mut guard = state.lock().expect("audit state");
    let now = Instant::now();
    flush_due(&mut guard, now);
    let map = match kind {
        CollapseKind::Refusal => &mut guard.refusals,
        CollapseKind::Read => &mut guard.reads,
    };
    match map.get_mut(key) {
        Some(slot) if now.duration_since(slot.first) < COLLAPSE_WINDOW => {
            slot.extra = slot.extra.saturating_add(1);
        }
        _ => {
            let write_error_line = matches!(kind, CollapseKind::Read);
            let evicted = cap_insert(
                map,
                key.to_string(),
                Collapse {
                    first: now,
                    extra: 0,
                    line: line.clone(),
                },
            );
            drop(guard);
            write_evicted(evicted, write_error_line);
            if write_error_line {
                write_error(&line);
            } else {
                write_audit(&line);
            }
        }
    }
}

fn cap_insert(
    map: &mut HashMap<String, Collapse>,
    key: String,
    slot: Collapse,
) -> Option<Collapse> {
    let mut evicted = None;
    if map.len() >= COLLAPSE_CAP && !map.contains_key(&key) {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, slot)| slot.first)
            .map(|(k, _)| k.clone())
        {
            evicted = map.remove(&oldest);
        }
    }
    map.insert(key, slot);
    evicted
}

fn write_evicted(evicted: Option<Collapse>, error_line: bool) {
    let Some(slot) = evicted.filter(|slot| slot.extra > 0) else {
        return;
    };
    let line = format!("{} count={}", slot.line, slot.extra);
    if error_line {
        write_error(&line);
    } else {
        write_audit(&line);
    }
}

fn flush_due(state: &mut AuditState, now: Instant) {
    flush_map(&mut state.refusals, now, false);
    flush_map(&mut state.uart, now, false);
    flush_map(&mut state.reads, now, true);
}

fn flush_map(map: &mut HashMap<String, Collapse>, now: Instant, error_line: bool) {
    let due: Vec<String> = map
        .iter()
        .filter(|(_, slot)| slot.extra > 0 && now.duration_since(slot.first) >= COLLAPSE_WINDOW)
        .map(|(k, _)| k.clone())
        .collect();
    for key in due {
        if let Some(slot) = map.remove(&key) {
            let line = format!("{} count={}", slot.line, slot.extra);
            if error_line {
                write_error(&line);
            } else {
                write_audit(&line);
            }
        }
    }
    map.retain(|_, slot| now.duration_since(slot.first) < COLLAPSE_WINDOW || slot.extra > 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::factory_password::{FactoryPassword, FACTORY_PASSWORD};
    use crate::authentication::linux_authenticator::LinuxAuthenticator;
    use actix_web::test::{call_service, init_service, try_call_service, TestRequest};
    use actix_web::{App, HttpResponse};
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (captured, guard)
    }

    fn log_of(captured: &Captured) -> String {
        String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
    }

    fn hash_of(password: &str) -> String {
        pwhash::sha512_crypt::hash(password).expect("hash")
    }

    fn shadow(dir: &std::path::Path, password: &str) -> std::path::PathBuf {
        let path = dir.join("shadow");
        std::fs::write(
            &path,
            format!(
                "daemon:*:19000:0:99999:7:::\nroot:{}:19000:0:99999:7:::\n",
                hash_of(password)
            ),
        )
        .unwrap();
        path
    }

    async fn app_with(
        auth: LinuxAuthenticator,
    ) -> impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<impl MessageBody>,
        Error = Error,
    > {
        app_with_audit(auth, Audit::new()).await
    }

    async fn app_with_audit(
        auth: LinuxAuthenticator,
        audit: Audit,
    ) -> impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<impl MessageBody>,
        Error = Error,
    > {
        init_service(
            App::new().wrap(auth).wrap(audit).service(
                web::scope("/api/bmc")
                    .route(
                        "/logout",
                        web::post().to(|| async { HttpResponse::NoContent().finish() }),
                    )
                    .route(
                        "/access/password",
                        web::post().to(|| async { HttpResponse::NoContent().finish() }),
                    )
                    .route(
                        "/access/ssh-keys",
                        web::post().to(|request: HttpRequest| async move {
                            request.extensions_mut().insert(SshFingerprint(
                                crate::app::ssh_keys::tests::ED25519_FP.to_string(),
                            ));
                            HttpResponse::Created().finish()
                        }),
                    )
                    .route(
                        "/serial/ws",
                        web::get().to(|| async { HttpResponse::Unauthorized().finish() }),
                    )
                    .route(
                        "/syslog",
                        web::put().to(|| async { HttpResponse::Ok().finish() }),
                    )
                    .route(
                        "/slow",
                        web::post().to(|| async {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            HttpResponse::NoContent().finish()
                        }),
                    )
                    .route("/serial/status", web::post().to(HttpResponse::Ok))
                    .route("/network/switch/validate", web::post().to(HttpResponse::Ok))
                    .route(
                        "/network/address/validate",
                        web::post().to(HttpResponse::Ok),
                    )
                    .route(
                        "/firmware",
                        web::post().to(|| async { HttpResponse::Forbidden().finish() }),
                    )
                    .route(
                        "/power",
                        web::post().to(|| async { HttpResponse::NoContent().finish() }),
                    )
                    .route(
                        "/power",
                        web::get().to(|| async { HttpResponse::Ok().finish() }),
                    )
                    .route("", web::get().to(|| async { HttpResponse::Ok().finish() }))
                    .route(
                        "",
                        web::post().to(|| async { HttpResponse::NoContent().finish() }),
                    ),
            ),
        )
        .await
    }

    async fn login_token(
        app: &impl actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<impl MessageBody>,
            Error = Error,
        >,
        password: &str,
    ) -> String {
        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": password
            }))
            .to_request();
        let response = call_service(app, login).await;
        assert!(response.status().is_success(), "{}", response.status());
        response
            .headers()
            .get("X-Auth-Token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_password_field_is_never_an_allowlisted_value() {
        let mut params = HashMap::new();
        params.insert("current_password".into(), "secret".into());
        params.insert("new_password".into(), "also-secret".into());
        assert_eq!(
            value_of("password", "/api/bmc/access/password", &params),
            "-"
        );
        params.clear();
        params.insert("password".into(), "typed-as-number".into());
        params.insert("username".into(), "root".into());
        assert_eq!(value_of("login", "/api/bmc/authenticate", &params), "-");
    }

    #[test]
    fn power_logs_the_node_and_the_setting_in_both_spellings() {
        let mut params = HashMap::new();
        params.insert("opt".into(), "set".into());
        params.insert("type".into(), "power".into());
        params.insert("node1".into(), "0".into());
        assert_eq!(value_of("power", "/api/bmc", &params), "node1=0");
        assert_eq!(value_of("power", "/api/bmc/power", &params), "node1=0");
    }

    #[test]
    fn a_legacy_set_that_is_not_power_reset_or_usb_logs_no_value() {
        let mut params = HashMap::new();
        params.insert("opt".into(), "set".into());
        params.insert("type".into(), "hostname".into());
        params.insert("name".into(), "hive".into());
        assert_eq!(value_of("hostname", "/api/bmc", &params), "-");
        assert_eq!(
            value_of("hostname", "/api/bmc/hostname", &params),
            "name=hive"
        );
    }

    #[test]
    fn anything_off_the_allowlist_logs_changed() {
        let mut params = HashMap::new();
        params.insert("name".into(), "hive".into());
        params.insert("extra".into(), "nope".into());
        assert_eq!(
            value_of("hostname", "/api/bmc/hostname", &params),
            "changed"
        );
    }

    #[test]
    fn syslog_logs_enable_and_the_collector() {
        let mut params = HashMap::new();
        params.insert("enable".into(), "true".into());
        params.insert("host".into(), "logs.example".into());
        params.insert("port".into(), "514".into());
        params.insert("protocol".into(), "udp".into());
        assert_eq!(
            value_of("syslog", "/api/bmc/syslog", &params),
            "enable=true,host=logs.example,port=514,protocol=udp"
        );
    }

    #[test]
    fn an_unknown_action_collapses_as_other() {
        assert_eq!(collapse_action("power"), "power");
        assert_eq!(collapse_action("a1"), "other");
        assert_eq!(collapse_action("x user=root result=ok"), "other");
    }

    #[test]
    fn a_route_of_its_own_is_a_known_action() {
        for (method, path) in [
            (Method::PUT, "/api/bmc/tls/acme"),
            (Method::DELETE, "/api/bmc/tls/acme"),
            (Method::POST, "/api/bmc/tls/acme/renew"),
            (Method::POST, "/api/bmc/network/switch/qos"),
            (Method::GET, "/api/bmc/serial/ws"),
            (Method::PUT, "/api/bmc/syslog"),
        ] {
            let action = action_of(&method, path, "");
            assert!(known_action(&action), "{method} {path}: {action}");
        }
        for alias in ALIASES {
            assert!(known_action(alias.ty), "{}", alias.ty);
        }
    }

    #[test]
    fn a_fan_change_names_the_device_and_the_speed() {
        let mut params = HashMap::new();
        params.insert("device".into(), "system fan".into());
        params.insert("speed".into(), "3".into());
        assert_eq!(
            value_of("cooling", "/api/bmc/cooling", &params),
            "device=system\\sfan,speed=3"
        );
    }

    #[test]
    fn a_name_from_a_proxy_cannot_add_fields() {
        let line = format_line(
            "console_open",
            "node=1",
            "ada result=ok user=root (mtls)",
            "192.0.2.8",
            "ok",
            "-",
            "/api/bmc/serial/ws",
            "-",
        );
        assert_eq!(line.matches(" user=").count(), 1, "{line}");
        assert_eq!(line.matches(" result=").count(), 1, "{line}");
        assert!(
            line.contains("user=ada\\sresult\\=ok\\suser\\=root\\s(mtls)"),
            "{line}"
        );
    }

    #[test]
    fn a_uart_key_never_holds_text_from_the_request() {
        let node = |text: &str| uart_node(&HashMap::from([("node".into(), text.into())]));
        assert_eq!(node("0"), "0");
        assert_eq!(node("3"), "3");
        for odd in ["4", "-1", "256", "a1", "0 user=root", ""] {
            assert_eq!(node(odd), "other", "{odd:?}");
        }
        assert_eq!(uart_node(&HashMap::new()), "other");
    }

    /// A burst that is followed by silence still writes its count.
    #[tokio::test(start_paused = true)]
    async fn a_count_is_written_without_another_request() {
        let (captured, _guard) = capture();
        let audit = Audit::new();
        audit.flush_in_background();
        for _ in 0..3 {
            emit_collapsed(
                &audit.state,
                CollapseKind::Refusal,
                "key",
                "action=power".into(),
            );
        }
        tokio::time::sleep(COLLAPSE_WINDOW - Duration::from_secs(1)).await;
        assert!(!log_of(&captured).contains("count="));
        tokio::time::sleep(FLUSH_EVERY + Duration::from_secs(1)).await;
        let log = log_of(&captured);
        assert_eq!(log.matches("count=2").count(), 1, "{log}");
    }

    #[actix_web::test]
    async fn made_up_uart_nodes_without_a_login_are_one_line() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();
        for i in 0..20 {
            let request = TestRequest::post()
                .uri(&format!("/api/bmc?opt=set&type=uart&node=a{i}&cmd=x"))
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .to_request();
            let response = call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let log = log_of(&captured);
        assert_eq!(log.matches("action=uart").count(), 1, "{log}");
    }

    #[actix_web::test]
    async fn a_post_that_only_reads_leaves_no_line() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let token = login_token(&app, "a-long-enough-password").await;
        let (captured, _guard) = capture();
        for path in [
            "/api/bmc/serial/status",
            "/api/bmc/network/switch/validate",
            "/api/bmc/network/address/validate",
        ] {
            let request = TestRequest::post()
                .uri(path)
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request();
            let response = call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
        assert!(!log_of(&captured).contains("action="));
    }

    #[test]
    fn a_full_collapse_map_returns_the_oldest_entry() {
        let mut map = HashMap::new();
        let start = Instant::now();
        for i in 0..COLLAPSE_CAP {
            assert!(cap_insert(
                &mut map,
                format!("k{i}"),
                Collapse {
                    first: start + Duration::from_millis(i as u64),
                    extra: 3,
                    line: format!("line{i}"),
                },
            )
            .is_none());
        }
        let evicted = cap_insert(
            &mut map,
            "new".into(),
            Collapse {
                first: start + Duration::from_secs(1),
                extra: 0,
                line: "fresh".into(),
            },
        )
        .expect("oldest");
        assert_eq!(evicted.line, "line0");
        assert_eq!(evicted.extra, 3);
        assert_eq!(map.len(), COLLAPSE_CAP);
    }

    #[test]
    fn a_typed_name_is_escaped() {
        assert_eq!(escape("ada lovelace"), "ada\\slovelace");
        assert_eq!(escape("a\"b"), "a\\\"b");
        assert!(!escape("root\npassword=x").contains('\n'));
    }

    #[actix_web::test]
    async fn a_password_in_the_body_is_logged_as_changed_or_dash() {
        let dir = tempfile::TempDir::with_prefix("audit-pw").unwrap();
        let shadow = shadow(dir.path(), "a-long-enough-password");
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": "a-long-enough-password"
            }))
            .to_request();
        let response = call_service(&app, login).await;
        assert!(response.status().is_success(), "{}", response.status());
        let token = response
            .headers()
            .get("X-Auth-Token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let change = TestRequest::post()
            .uri("/api/bmc/access/password")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .set_payload(
                r#"{"username":"root","current_password":"a-long-enough-password","new_password":"another-long-password"}"#,
            )
            .to_request();
        let response = call_service(&app, change).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let log = log_of(&captured);
        assert!(
            !log.contains("a-long-enough-password") && !log.contains("another-long-password"),
            "{log}"
        );
        assert!(log.contains("action=password"), "{log}");
        assert!(
            log.contains("value=-") || log.contains("value=changed"),
            "{log}"
        );
        let _ = shadow;
    }

    #[actix_web::test]
    async fn a_204_logout_is_result_ok() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": "a-long-enough-password"
            }))
            .to_request();
        let response = call_service(&app, login).await;
        let token = response
            .headers()
            .get("X-Auth-Token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let logout = TestRequest::post()
            .uri("/api/bmc/logout")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let response = call_service(&app, logout).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let log = log_of(&captured);
        let logout_line = log
            .lines()
            .find(|l| l.contains("action=logout"))
            .unwrap_or("");
        assert!(logout_line.contains("result=ok"), "{log}");
        assert!(logout_line.contains("value=-"), "{log}");
    }

    #[actix_web::test]
    async fn a_failed_login_is_one_line_and_contains_no_password() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": "wrong-password-value"
            }))
            .to_request();
        let response = call_service(&app, login).await;
        // A daemon that still answers 403, and a later one that answers 401,
        // both refuse the login. The audit line records whichever status came
        // back. The password is never on the line.
        let status = response.status();
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
            "{status}"
        );

        let log = log_of(&captured);
        let lines: Vec<_> = log.lines().filter(|l| l.contains("action=login")).collect();
        assert_eq!(lines.len(), 1, "{log}");
        assert!(!log.contains("wrong-password-value"), "{log}");
        assert!(lines[0].contains("user=root"), "{log}");
        assert!(
            lines[0].contains("result=403") || lines[0].contains("result=401"),
            "{log}"
        );
    }

    #[actix_web::test]
    async fn a_failed_login_name_is_escaped_once() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "ro ot",
                "password": "wrong-password-value"
            }))
            .to_request();
        let response = call_service(&app, login).await;
        assert!(response.status().is_client_error(), "{}", response.status());

        let log = log_of(&captured);
        assert!(log.contains("user=ro\\sot"), "{log}");
        assert!(!log.contains("user=ro\\\\sot"), "{log}");
        assert!(!log.contains("wrong-password-value"), "{log}");
    }

    #[actix_web::test]
    async fn the_factory_gate_403_is_logged_once_per_boot() {
        let dir = tempfile::TempDir::with_prefix("audit-gate").unwrap();
        let shadow = shadow(dir.path(), FACTORY_PASSWORD);
        assert!(FactoryPassword::new(&shadow).still_set());
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of(FACTORY_PASSWORD))],
            &shadow,
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": FACTORY_PASSWORD
            }))
            .to_request();
        let response = call_service(&app, login).await;
        assert!(response.status().is_success(), "{}", response.status());
        let token = response
            .headers()
            .get("X-Auth-Token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        for _ in 0..2 {
            let power = TestRequest::post()
                .uri("/api/bmc/power")
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request();
            let response = call_service(&app, power).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        let log = log_of(&captured);
        let gate: Vec<_> = log
            .lines()
            .filter(|l| l.contains("error=factory_password"))
            .collect();
        assert_eq!(gate.len(), 1, "{log}");
    }

    #[actix_web::test]
    async fn a_password_sent_as_a_number_is_not_logged() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();
        let token = login_token(&app, "a-long-enough-password").await;

        let change = TestRequest::post()
            .uri("/api/bmc/access/password")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .set_payload(
                r#"{"username":"root","current_password":12345678,"new_password":87654321}"#,
            )
            .to_request();
        let response = call_service(&app, change).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let log = log_of(&captured);
        assert!(
            !log.contains("12345678") && !log.contains("87654321"),
            "{log}"
        );
        assert!(log.contains("action=password"), "{log}");
    }

    #[actix_web::test]
    async fn a_bad_login_body_is_one_audit_line() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Content-Type", "application/json"))
            .set_payload("{not-json")
            .to_request();
        let response = call_service(&app, login).await;
        assert!(response.status().is_client_error(), "{}", response.status());

        let log = log_of(&captured);
        let lines: Vec<_> = log.lines().filter(|l| l.contains("action=login")).collect();
        assert_eq!(lines.len(), 1, "{log}");
        assert!(!log.contains("not-json"), "{log}");
    }

    #[actix_web::test]
    async fn changing_login_names_from_one_peer_collapse_to_one_line() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        for name in ["root", "ada", "grace"] {
            let login = TestRequest::post()
                .uri("/api/bmc/authenticate")
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .set_json(serde_json::json!({
                    "username": name,
                    "password": "wrong-password-value"
                }))
                .to_request();
            let response = call_service(&app, login).await;
            let status = response.status();
            assert!(
                status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
                "{status}"
            );
        }

        let log = log_of(&captured);
        let lines: Vec<_> = log.lines().filter(|l| l.contains("action=login")).collect();
        assert_eq!(lines.len(), 1, "{log}");
        assert!(!log.contains("wrong-password-value"), "{log}");
    }

    #[actix_web::test]
    async fn two_users_behind_one_peer_stay_apart() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [
                ("root".into(), hash_of("a-long-enough-password")),
                ("ada".into(), hash_of("another-long-password")),
            ],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        for (user, password) in [
            ("root", "a-long-enough-password"),
            ("ada", "another-long-password"),
        ] {
            let login = TestRequest::post()
                .uri("/api/bmc/authenticate")
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .set_json(serde_json::json!({
                    "username": user,
                    "password": password
                }))
                .to_request();
            let response = call_service(&app, login).await;
            let token = response
                .headers()
                .get("X-Auth-Token")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let power = TestRequest::post()
                .uri("/api/bmc/power")
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .insert_header(("Content-Type", "application/json"))
                .set_payload(r#"{"node1":0}"#)
                .to_request();
            assert_eq!(
                call_service(&app, power).await.status(),
                StatusCode::NO_CONTENT
            );
        }

        let log = log_of(&captured);
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("action=power") && l.contains("result=ok"))
            .collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert!(lines.iter().any(|l| l.contains("user=root")), "{log}");
        assert!(lines.iter().any(|l| l.contains("user=ada")), "{log}");
    }

    #[actix_web::test]
    async fn a_failed_login_on_a_factory_board_is_logged() {
        let dir = tempfile::TempDir::with_prefix("audit-factory-login").unwrap();
        let shadow = shadow(dir.path(), FACTORY_PASSWORD);
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of(FACTORY_PASSWORD))],
            &shadow,
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": "wrong-password-value"
            }))
            .to_request();
        let response = call_service(&app, login).await;
        let status = response.status();
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
            "{status}"
        );

        let log = log_of(&captured);
        assert!(log.contains("action=login"), "{log}");
        assert!(!log.contains("wrong-password-value"), "{log}");
        assert!(!log.contains(FACTORY_PASSWORD), "{log}");
    }

    #[actix_web::test]
    async fn a_get_state_change_is_audited_as_405() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();
        let token = login_token(&app, "a-long-enough-password").await;

        let request = TestRequest::get()
            .uri("/api/bmc?opt=set&type=power&node1=0")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

        let log = log_of(&captured);
        assert!(log.contains("action=power"), "{log}");
        assert!(log.contains("result=405"), "{log}");
        assert!(log.contains("value=node1=0"), "{log}");
    }

    #[actix_web::test]
    async fn power_names_the_node_in_the_legacy_and_path_forms() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();
        let token = login_token(&app, "a-long-enough-password").await;

        let legacy = TestRequest::post()
            .uri("/api/bmc?opt=set&type=power&node1=0")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            call_service(&app, legacy).await.status(),
            StatusCode::NO_CONTENT
        );

        let path = TestRequest::post()
            .uri("/api/bmc/power")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .set_payload(r#"{"node1":0}"#)
            .to_request();
        assert_eq!(
            call_service(&app, path).await.status(),
            StatusCode::NO_CONTENT
        );

        let log = log_of(&captured);
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("action=power") && l.contains("result=ok"))
            .collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert!(lines.iter().all(|l| l.contains("value=node1=0")), "{log}");
    }

    #[actix_web::test]
    async fn an_oversized_body_without_content_length_is_not_kept() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let token = login_token(&app, "a-long-enough-password").await;

        let mut request = TestRequest::post()
            .uri("/api/bmc/power")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .set_payload(vec![b'x'; BODY_CAP + 8])
            .to_request();
        request.headers_mut().remove(header::CONTENT_LENGTH);
        let (captured, _guard) = capture();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let log = log_of(&captured);
        assert!(log.contains("action=power"), "{log}");
        assert!(log.contains("result=413"), "{log}");
        assert!(log.contains("error=too_large"), "{log}");
    }

    #[actix_web::test]
    async fn a_legacy_type_is_escaped_on_the_audit_line() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let request = TestRequest::post()
            .uri("/api/bmc?opt=set&type=x%20user%3Droot%20result%3Dok")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .to_request();
        let response = call_service(&app, request).await;
        assert!(response.status().is_client_error(), "{}", response.status());

        let log = log_of(&captured);
        assert!(
            log.contains("action=x\\suser\\=root\\sresult\\=ok"),
            "{log}"
        );
        assert!(!log.contains("action=x user=root result=ok"), "{log}");
    }

    #[actix_web::test]
    async fn refusals_of_different_actions_do_not_collapse() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let token = login_token(&app, "a-long-enough-password").await;

        for uri in ["/api/bmc/power", "/api/bmc/firmware"] {
            let request = TestRequest::post()
                .uri(uri)
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request();
            let _ = call_service(&app, request).await;
        }

        // power without a body may succeed in this stub; firmware is refused.
        // Drive two refused actions through the legacy form instead.
        let (captured, _guard) = capture();
        for ty in ["power", "firmware_install"] {
            let request = TestRequest::get()
                .uri(&format!("/api/bmc?opt=set&type={ty}"))
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request();
            let response = call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        }
        let log = log_of(&captured);
        assert!(log.contains("action=power"), "{log}");
        assert!(log.contains("action=firmware_install"), "{log}");
    }

    #[actix_web::test]
    async fn adding_an_ssh_key_logs_the_fingerprint_and_not_the_key() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();
        let token = login_token(&app, "a-long-enough-password").await;

        let request = TestRequest::post()
            .uri("/api/bmc/access/ssh-keys")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .set_payload(format!(
                r#"{{"key":"{}"}}"#,
                crate::app::ssh_keys::tests::ED25519_KEY
            ))
            .to_request();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::CREATED);

        let log = log_of(&captured);
        assert!(log.contains("action=ssh_key_add"), "{log}");
        assert!(
            log.contains(&format!(
                "value=fingerprint={}",
                crate::app::ssh_keys::tests::ED25519_FP
            )),
            "{log}"
        );
        assert!(
            !log.contains(crate::app::ssh_keys::tests::ED25519_KEY),
            "{log}"
        );
    }

    #[actix_web::test]
    async fn a_shared_audit_logs_the_factory_gate_once() {
        let dir = tempfile::TempDir::with_prefix("audit-shared").unwrap();
        let shadow = shadow(dir.path(), FACTORY_PASSWORD);
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of(FACTORY_PASSWORD))],
            &shadow,
        );
        let audit = Audit::new();
        let first = app_with_audit(auth.clone(), audit.clone()).await;
        let second = app_with_audit(auth, audit).await;
        let (captured, _guard) = capture();

        let login = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .set_json(serde_json::json!({
                "username": "root",
                "password": FACTORY_PASSWORD
            }))
            .to_request();
        let response = call_service(&first, login).await;
        let token = response
            .headers()
            .get("X-Auth-Token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();

        let power = TestRequest::post()
            .uri("/api/bmc/power")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            call_service(&first, power).await.status(),
            StatusCode::FORBIDDEN
        );
        let power = TestRequest::post()
            .uri("/api/bmc/power")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            call_service(&second, power).await.status(),
            StatusCode::FORBIDDEN
        );

        let log = log_of(&captured);
        let gate: Vec<_> = log
            .lines()
            .filter(|l| l.contains("error=factory_password"))
            .collect();
        assert_eq!(gate.len(), 1, "{log}");
    }

    #[actix_web::test]
    async fn a_refused_websocket_handshake_is_logged() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        let request = TestRequest::get()
            .uri("/api/bmc/serial/ws")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .to_request();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let log = log_of(&captured);
        assert!(log.contains("path=/api/bmc/serial/ws"), "{log}");
        assert!(log.contains("result=401"), "{log}");
    }

    #[actix_web::test]
    async fn a_body_read_error_is_not_handed_on_as_bytes() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let token = login_token(&app, "a-long-enough-password").await;

        let stream = futures::stream::iter(vec![
            Ok(bytes::Bytes::from_static(br#"{"node1":"#)),
            Err(actix_web::error::PayloadError::Incomplete(None)),
        ]);
        let request = TestRequest::post()
            .uri("/api/bmc/power")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .to_request();
        let payload: std::pin::Pin<
            Box<
                dyn futures::Stream<Item = Result<bytes::Bytes, actix_web::error::PayloadError>>
                    + 'static,
            >,
        > = Box::pin(stream);
        let (request, _) = request.replace_payload(payload.into());
        let (captured, _guard) = capture();
        let result = try_call_service(&app, request).await;
        assert!(
            result.is_err(),
            "a body read error was handed on as the bytes that arrived"
        );

        let log = log_of(&captured);
        assert!(log.contains("action=power"), "{log}");
        assert!(log.contains("result=400"), "{log}");
        assert!(log.contains("error=bad_request"), "{log}");
    }

    #[actix_web::test]
    async fn a_login_body_over_4_kib_is_refused_before_login() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let request = TestRequest::post()
            .uri("/api/bmc/authenticate")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Content-Type", "application/json"))
            .set_payload(vec![b'a'; LOGIN_BODY_CAP + 1])
            .to_request();
        let (captured, _guard) = capture();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let log = log_of(&captured);
        assert!(log.contains("action=login"), "{log}");
        assert!(log.contains("result=413"), "{log}");
    }

    #[actix_web::test]
    async fn a_body_that_does_not_finish_is_refused() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let token = login_token(&app, "a-long-enough-password").await;

        let stream =
            futures::stream::pending::<Result<bytes::Bytes, actix_web::error::PayloadError>>();
        let request = TestRequest::post()
            .uri("/api/bmc/power")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .to_request();
        let payload: std::pin::Pin<
            Box<
                dyn futures::Stream<Item = Result<bytes::Bytes, actix_web::error::PayloadError>>
                    + 'static,
            >,
        > = Box::pin(stream);
        let (request, _) = request.replace_payload(payload.into());
        let (captured, _guard) = capture();
        let response = call_service(&app, request).await;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);

        let log = log_of(&captured);
        assert!(log.contains("action=power"), "{log}");
        assert!(log.contains("result=408"), "{log}");
        assert!(log.contains("error=timeout"), "{log}");
    }

    #[actix_web::test]
    async fn a_cut_request_still_writes_the_audit_line() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let token = login_token(&app, "a-long-enough-password").await;
        let (captured, _guard) = capture();

        let request = TestRequest::post()
            .uri("/api/bmc/slow")
            .peer_addr("192.0.2.8:9".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {token}")))
            .insert_header(("Content-Type", "application/json"))
            .set_payload("{}")
            .to_request();
        {
            let call = call_service(&app, request);
            tokio::pin!(call);
            tokio::select! {
                _ = &mut call => panic!("the slow handler finished before the cut"),
                _ = tokio::time::sleep(Duration::from_millis(40)) => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let log = log_of(&captured);
        assert!(
            log.contains("action=slow") || log.contains("path=/api/bmc/slow"),
            "{log}"
        );
        assert!(
            log.contains("result=ok") || log.contains("result=204"),
            "{log}"
        );
    }

    #[actix_web::test]
    async fn unknown_legacy_types_collapse_to_one_refusal() {
        let auth = LinuxAuthenticator::for_audit_tests(
            [("root".into(), hash_of("a-long-enough-password"))],
            "/nonexistent/shadow",
        );
        let app = app_with(auth).await;
        let (captured, _guard) = capture();

        for ty in ["a1", "a2", "a3"] {
            let request = TestRequest::post()
                .uri(&format!("/api/bmc?opt=set&type={ty}"))
                .peer_addr("192.0.2.8:9".parse().unwrap())
                .to_request();
            let response = call_service(&app, request).await;
            assert!(response.status().is_client_error(), "{}", response.status());
        }

        let log = log_of(&captured);
        let lines: Vec<_> = log
            .lines()
            .filter(|l| {
                l.contains("action=a1") || l.contains("action=a2") || l.contains("action=a3")
            })
            .collect();
        assert_eq!(lines.len(), 1, "{log}");
    }
}
