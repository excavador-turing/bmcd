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
//! Routes for legacy API present in versions <= 2.0.0 of the firmware.
use crate::api::into_legacy_response::LegacyResponse;
use crate::api::into_legacy_response::{LegacyResult, Null};
use crate::api::paths;
use crate::app::bmc_application::NodeInfoUpdate;
use crate::app::bmc_application::{BmcApplication, UsbConfig};
use crate::app::bmc_info::{
    firmware_version, get_fs_stat, get_net_interfaces, get_primary_info, get_storage_info,
};
use crate::app::firmware_catalog;
use crate::app::firmware_info::{get_firmware_slots, FirmwareSlots, Freshness};
use crate::app::firmware_sources;
use crate::app::firmware_unstage;
use crate::app::health_info::get_health;
use crate::app::selfupdate;
use crate::app::staging_lock::{StageLock, StageLockError};
use crate::app::switch_info::get_switch_ports;
use crate::app::thermal_info::get_thermal_state;
use crate::app::transfer_action::InitializeTransfer;
use crate::app::transfer_action::UpgradeCommand;
use crate::app::update_check;
use crate::app::upgrade_worker::{check_staging_room, StagingRefusal};
use crate::hal::{NodeId, UsbMode, UsbRoute};
use crate::serial_service::serial::SerialConnections;
use crate::serial_service::{legacy_serial_get_handler, legacy_serial_set_handler};
use crate::streaming_data_service::data_transfer::DataTransfer;
use crate::streaming_data_service::StreamingDataService;
use actix_files::file_extension_to_mime;
use actix_multipart::Multipart;
use actix_web::guard::{fn_guard, GuardContext};
use actix_web::http::{header, StatusCode};
use actix_web::{post, web, HttpMessage, HttpRequest, HttpResponse, Responder};
use anyhow::Context;
use async_compression::Level;
use humansize::{format_size, DECIMAL};
use serde_json::json;
use std::collections::HashMap;
use std::ffi::c_ulong;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::str::FromStr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio_stream::StreamExt;
use tokio_util::io::ReaderStream;

use super::get_node_param;
pub(crate) type Query = web::Query<std::collections::HashMap<String, String>>;

/// version 1:
///
/// * get requests with type&opt queries
///
/// version 1.1:
///
/// * enabled HTTPS
/// * chunked upload of flash images
const API_VERSION: &str = "1.1";

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource("")
            .route(
                web::get()
                    .guard(fn_guard(flash_status_guard))
                    .to(handle_flash_status),
            )
            // The transfer is a state change like any other `opt=set`: POST
            // only. The middleware refuses its GET form (`request_policy`).
            .route(
                web::post()
                    .guard(fn_guard(flash_guard))
                    .to(handle_transfer_request),
            )
            .route(
                web::post()
                    .guard(fn_guard(set_node_info_guard))
                    .to(set_node_aux_info),
            )
            .route(web::get().to(api_entry))
            .route(web::post().to(api_entry)),
    )
    .service(handle_file_upload)
    .service(cancel_file_upload)
    .service(backup_handler)
    .service(logout)
    .service(web::resource("/transfer").route(web::get().to(handle_flash_status)))
    .service(web::resource("/flash").route(web::post().to(handle_flash_node_path)))
    .service(web::resource("/firmware/image").route(web::post().to(handle_firmware_image_path)));
}

async fn handle_flash_node_path(
    ss: web::Data<StreamingDataService>,
    bmc: web::Data<BmcApplication>,
    query: Query,
    body: web::Bytes,
    request: HttpRequest,
) -> HttpResponse {
    transfer_on_path(ss, bmc, query, &body, &request, "flash").await
}

async fn handle_firmware_image_path(
    ss: web::Data<StreamingDataService>,
    bmc: web::Data<BmcApplication>,
    query: Query,
    body: web::Bytes,
    request: HttpRequest,
) -> HttpResponse {
    transfer_on_path(ss, bmc, query, &body, &request, "firmware").await
}

/// The transfer on a path of its own. It behaves like every other path: the
/// parameters may be in a form or JSON body, and a refusal is a problem
/// document. `kind` is set last, so a request cannot name another `type`.
async fn transfer_on_path(
    ss: web::Data<StreamingDataService>,
    bmc: web::Data<BmcApplication>,
    query: Query,
    body: &[u8],
    request: &HttpRequest,
    kind: &str,
) -> HttpResponse {
    let mut params = query.into_inner();
    if let Err(detail) = paths::merge_body(&mut params, body, request.content_type(), None) {
        return paths::unwrap(LegacyResponse::bad_request(detail));
    }
    params.insert("type".to_string(), kind.to_string());
    match handle_transfer_request(ss, bmc, web::Query(params)).await {
        Ok(answer) => answer,
        Err(refusal) => paths::unwrap(refusal),
    }
}

/// The value of one query parameter. A `GuardContext` hands out the raw query
/// string and nothing else, so the guards below did their matching with
/// `contains`, which reads a value as a prefix: `type=firmware_slots`
/// contains `type=firmware`, and would be routed to the transfer machinery
/// before `api_entry` ever saw it. This compares the whole value.
fn query_param<'q>(query: &'q str, key: &str) -> Option<&'q str> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

/// Whether this request is the `flash`/`firmware` transfer machinery rather
/// than an `api_entry` type, for the given `opt`.
fn is_transfer_request(context: &GuardContext<'_>, opt: &str) -> bool {
    let Some(query) = context.head().uri.query() else {
        return false;
    };
    query_param(query, "opt") == Some(opt)
        && matches!(query_param(query, "type"), Some("flash" | "firmware"))
}

fn flash_status_guard(context: &GuardContext<'_>) -> bool {
    is_transfer_request(context, "get")
}

fn flash_guard(context: &GuardContext<'_>) -> bool {
    is_transfer_request(context, "set")
}

fn set_node_info_guard(context: &GuardContext<'_>) -> bool {
    let Some(query) = context.head().uri.query() else {
        return false;
    };
    query_param(query, "opt") == Some("set") && query_param(query, "type") == Some("node_info")
}

const OVERLAY_UPPER: &str = "/mnt/overlay/upper";

/// Paths a backup must not contain. Relative to the overlay upper directory.
///
/// The account hashes (`etc/shadow`, its `-` backup, `etc/gshadow*`),
/// anything under `etc/ssl` that is a `.pem` or has `key` in its name (the
/// daemon's private key and any other), and the SSH host keys:
/// `etc/ssh/ssh_host_*` (OpenSSH) and everything under `etc/dropbear/`.
///
/// An operator's own keys are a `.ssh` component, in any case, immediately
/// followed by a name with the prefix `id_` (`id_ed25519`, `ID_ed25519.pub`).
/// Shell history is a final component `.ash_history`, `.bash_history` or
/// `.zsh_history`, in any case, including the `.bak` and `~` copies a shell
/// writes beside those names. `authorized_keys`, `config` and `known_hosts`
/// are not on this list.
///
/// The decision uses the path components as stored. It does not resolve
/// symlinks: an earlier component that was archived as a link still leaves a
/// following `.ssh`/`id_` pair secret. Resolving the path first would drop a
/// `.ssh` symlink and the key would no longer match.
///
/// A restore only writes what the archive holds, so the board it is restored
/// onto keeps the keys it has; a backup is not a way to clone a board's
/// identity onto another.
pub(crate) fn is_backup_secret(rel: &Path) -> bool {
    let parts: Vec<String> = rel
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let joined = parts.join("/");
    if joined == "etc/shadow" || joined == "etc/shadow-" || joined.starts_with("etc/gshadow") {
        return true;
    }
    if parts.len() > 2 && parts[0] == "etc" && parts[1] == "ssl" {
        let name = parts
            .last()
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        return name.ends_with(".pem") || name.contains("key");
    }
    if parts.len() > 2 && parts[0] == "etc" && parts[1] == "dropbear" {
        return true;
    }
    if parts.len() > 2 && parts[0] == "etc" && parts[1] == "ssh" {
        return parts
            .last()
            .is_some_and(|name| name.starts_with("ssh_host_"));
    }
    // `root/.ssh/id_ed25519` and `root/.SSH/ID_ed25519`. The public half
    // travels with the private one. Not the host keys above, and not
    // `authorized_keys`, `config` or `known_hosts`.
    if parts
        .windows(2)
        .any(|pair| pair[0].eq_ignore_ascii_case(".ssh") && has_id_prefix(&pair[1]))
    {
        return true;
    }
    if parts.last().is_some_and(|name| is_shell_history(name)) {
        return true;
    }
    false
}

fn has_id_prefix(name: &str) -> bool {
    name.get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("id_"))
}

/// `.ash_history`, `.bash_history`, `.zsh_history`, in any case, plus the
/// `.bak` and `~` copies. Not a substring: `history` and `.bash_history.old`
/// stay.
fn is_shell_history(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [".ash_history", ".bash_history", ".zsh_history"]
        .into_iter()
        .any(|stem| matches!(name.strip_prefix(stem), Some("" | ".bak" | "~")))
}

/// Everything under `root` except [`is_backup_secret`], as the overlay holds
/// it: symlinks stay symlinks (never followed, so a link cannot pull a file
/// from outside the overlay into the archive), and the overlay's whiteouts
/// (character devices 0:0, which record a deleted file) are kept so a
/// restore deletes what was deleted.
///
/// A symlink whose name is `.ssh` (any case) is left out and not descended
/// into. Leaving that link out is not enough when the directory it points at
/// is also in the tree: the walk would archive `id_*` there under the other
/// name. Those names are omitted too, and so is the file an `id_*` link in a
/// `.ssh` directory ends at: see [`SshKeys`].
fn append_tree<W: io::Write>(builder: &mut tar::Builder<W>, root: &Path) -> io::Result<()> {
    builder.follow_symlinks(false);
    let keys = SshKeys::find(root)?;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let mut entries = std::fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let ft = entry.file_type()?;
            if ft.is_symlink() && is_dot_ssh(&entry.file_name()) {
                continue;
            }
            if is_backup_secret(rel) || keys.contains(rel) {
                continue;
            }
            if ft.is_dir() {
                builder.append_dir(rel, &path)?;
                dirs.push(path);
            } else {
                append_entry(builder, &path, rel)?;
            }
        }
    }
    Ok(())
}

/// Store one non-directory under `rel`.
///
/// `tar`'s `append_path_with_name` honours the archive name for a file, a
/// directory and a symlink, and then ignores it for a fifo, a socket or a
/// device: those go through `append_special`, which writes the path it was
/// given. The walk passes the absolute path, the tar crate refuses an
/// absolute name, and the gzip stream stops after its header. The board's
/// overlay has `/run/initctl`, a fifo, so every backup ended that way.
/// Whiteouts are character devices and have to stay, under the relative name,
/// or a restore would not delete what was deleted.
fn append_entry<W: io::Write>(
    builder: &mut tar::Builder<W>,
    path: &Path,
    rel: &Path,
) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_file() || ft.is_symlink() {
        return builder.append_path_with_name(path, rel);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if ft.is_socket() {
            // A socket cannot be archived, and a settings restore does not
            // need the runtime one that happened to be in the overlay.
            return Ok(());
        }
        let entry_type = if ft.is_fifo() {
            tar::EntryType::Fifo
        } else if ft.is_char_device() {
            tar::EntryType::Char
        } else if ft.is_block_device() {
            tar::EntryType::Block
        } else {
            return Err(io::Error::other(format!(
                "{} has a file type a backup cannot store",
                rel.display()
            )));
        };
        let mut header = tar::Header::new_gnu();
        header.set_metadata_in_mode(&meta, tar::HeaderMode::Deterministic);
        header.set_entry_type(entry_type);
        header.set_size(0);
        let dev = meta.rdev();
        header.set_device_major((((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)) as u32)?;
        header.set_device_minor(((dev & 0xff) | ((dev >> 12) & 0xfffff00)) as u32)?;
        // `append_data` writes `rel`. The tar crate's own special-file path
        // writes the filesystem path, which is absolute here.
        builder.append_data(&mut header, rel, io::empty())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        builder.append_path_with_name(path, rel)
    }
}

fn is_dot_ssh(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|value| value.eq_ignore_ascii_case(".ssh"))
}

/// Where SSH private keys are, apart from the names [`is_backup_secret`]
/// knows. Paths are relative to the root of the archive.
#[derive(Default)]
struct SshKeys {
    /// Directories that are some account's `.ssh`, under whatever name.
    dirs: Vec<PathBuf>,
    /// Files an `id_*` link in one of those directories ends at, or a `.ssh`
    /// link itself. They can have any name.
    files: Vec<PathBuf>,
}

impl SshKeys {
    /// Looks at every `.ssh` under `root`, a directory or a link, and then at
    /// the `id_*` links in each. The archive walk follows neither.
    fn find(root: &Path) -> io::Result<Self> {
        let mut found = Self::default();
        let mut dirs = vec![PathBuf::new()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(root.join(&dir))? {
                let entry = entry?;
                let ft = entry.file_type()?;
                let rel = dir.join(entry.file_name());
                if ft.is_dir() {
                    if is_dot_ssh(&entry.file_name()) {
                        found.dirs.push(rel.clone());
                    }
                    dirs.push(rel);
                } else if ft.is_symlink() && is_dot_ssh(&entry.file_name()) {
                    match resolve_link(root, &rel)? {
                        Some((target, true)) => found.dirs.push(target),
                        Some((target, false)) if is_id_file(&target) => found.files.push(target),
                        _ => {}
                    }
                }
            }
        }
        for dir in &found.dirs {
            for entry in std::fs::read_dir(root.join(dir))? {
                let entry = entry?;
                let rel = dir.join(entry.file_name());
                if entry.file_type()?.is_symlink() && is_id_file(&rel) {
                    if let Some((target, false)) = resolve_link(root, &rel)? {
                        found.files.push(target);
                    }
                }
            }
        }
        Ok(found)
    }

    fn contains(&self, rel: &Path) -> bool {
        let parent = rel.parent().unwrap_or(Path::new(""));
        self.files.iter().any(|file| file == rel)
            || (is_id_file(rel) && self.dirs.iter().any(|dir| dir == parent))
    }
}

fn is_id_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(has_id_prefix)
}

/// Where the symlink `link` ends, and whether that is a directory. `None` when
/// nothing in `root` is there, or the links go round in a circle. A component
/// that `root` does not have may be a directory of the image underneath, so it
/// is passed through; a link in the image cannot be seen from here.
///
/// On the board `root` is mounted over `/`, so this walks the target as the
/// kernel would with `root` as its root directory: one component at a time, a
/// link in the middle is followed before the next component, `..` is the
/// parent of the directory reached so far, and at the root it stays there.
/// Cutting the path up as text gets each of those wrong. The one addition is
/// an absolute target already spelled under `root`, which stays there.
fn resolve_link(root: &Path, link: &Path) -> io::Result<Option<(PathBuf, bool)>> {
    /// The kernel's own limit.
    const MAX_LINKS: usize = 40;

    let mut at = link.parent().unwrap_or(Path::new("")).to_path_buf();
    let mut links = 0;
    let mut todo: Vec<std::ffi::OsString> = link.file_name().map(Into::into).into_iter().collect();
    while let Some(name) = todo.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        let next = at.join(&name);
        if !file_type_in(root, &next)?.is_some_and(|ft| ft.is_symlink()) {
            at = next;
            continue;
        }
        links += 1;
        if links > MAX_LINKS {
            return Ok(None);
        }
        let target = std::fs::read_link(root.join(&next))?;
        let target = match target.strip_prefix(root) {
            Ok(inside) => {
                at = PathBuf::new();
                inside
            }
            Err(_) => {
                if target.is_absolute() {
                    at = PathBuf::new();
                }
                &target
            }
        };
        todo.extend(
            target
                .components()
                .rev()
                .filter_map(|component| match component {
                    std::path::Component::Normal(name) => Some(name.to_os_string()),
                    std::path::Component::ParentDir => Some("..".into()),
                    _ => None,
                }),
        );
    }
    Ok(file_type_in(root, &at)?.map(|ft| (at, ft.is_dir())))
}

/// `None` when `root` has nothing at `rel`. A parent that is a file or a
/// whiteout says the same.
fn file_type_in(root: &Path, rel: &Path) -> io::Result<Option<std::fs::FileType>> {
    match std::fs::symlink_metadata(root.join(rel)) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Write the gzip'd archive of `root` to `out`. On an error the gzip stream
/// is left unfinished and the error returned: the archive must not look
/// complete when it is not.
fn write_backup<W: tokio::io::AsyncWrite + Unpin>(out: W, root: &Path) -> io::Result<()> {
    let encoder = async_compression::tokio::write::GzipEncoder::with_quality(out, Level::Fastest);
    let mut builder = tar::Builder::new(tokio_util::io::SyncIoBridge::new(encoder));
    builder.mode(tar::HeaderMode::Deterministic);
    append_tree(&mut builder, root)?;
    let mut encoder = builder.into_inner()?.into_inner();
    futures::executor::block_on(encoder.shutdown())
}

/// The archive as a body stream. A failure part-way ends the stream with an
/// error, so the server aborts the response and the client sees a failed
/// download, not a short archive behind a 200.
fn backup_stream(root: PathBuf) -> impl futures::Stream<Item = io::Result<bytes::Bytes>> + 'static {
    let (read, write) = tokio::io::duplex(64 * 1024);
    let (done, outcome) = tokio::sync::oneshot::channel::<io::Result<()>>();
    tokio::task::spawn_blocking(move || {
        let result = write_backup(write, &root);
        if let Err(e) = &result {
            tracing::error!("backup of {} failed: {e}", root.display());
        }
        let _ = done.send(result);
    });
    let tail = futures::stream::once(async move {
        match outcome.await {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(Err(e)),
            Err(_) => Some(Err(io::Error::other("the backup task stopped"))),
        }
    });
    futures::StreamExt::chain(
        ReaderStream::new(read),
        futures::StreamExt::filter_map(tail, std::future::ready),
    )
}

/// `POST /api/bmc/backup`: the overlay, streamed, without the account hashes,
/// the TLS keys, the SSH host keys, an operator's `id_*` keys or shell history.
#[post("/backup")]
async fn backup_handler() -> HttpResponse {
    let now = chrono::Local::now();
    let content_disposition = format!(
        r#"attachment; filename="tp2-backup-{}.tar.gz""#,
        now.format("%d-%m-%Y")
    );
    HttpResponse::Ok()
        .insert_header(header::ContentType(file_extension_to_mime("gz")))
        .insert_header((header::CONTENT_DISPOSITION, content_disposition))
        .streaming(backup_stream(PathBuf::from(OVERLAY_UPPER)))
}

/// Revokes the bearer token on this request.
#[post("/logout")]
async fn logout(
    request: HttpRequest,
    auth: web::Data<crate::authentication::linux_authenticator::LinuxAuthenticator>,
) -> HttpResponse {
    let Some(token) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(crate::authentication::request_policy::bearer_token)
    else {
        return HttpResponse::BadRequest()
            .content_type("text/plain; charset=utf-8")
            .body("logout revokes a bearer token");
    };
    auth.revoke_bearer(token).await;
    HttpResponse::NoContent().finish()
}

async fn api_entry(
    request: HttpRequest,
    bmc: web::Data<BmcApplication>,
    serial: web::Data<SerialConnections>,
    query: Query,
) -> impl Responder {
    let is_set = match query.get("opt").map(String::as_str) {
        Some("set") => true,
        Some("get") => false,
        _ => return LegacyResponse::bad_request("Missing `opt` parameter"),
    };

    let Some(ty) = query.get("type").cloned() else {
        return LegacyResponse::bad_request("Missing `type` parameter");
    };

    // The middleware already answers 405 to this. It is asked again here,
    // where only a routed request arrives and the query is decoded, so that a
    // spelling the middleware did not recognise (BMC-Firmware#132) still
    // cannot change state over GET.
    if is_set && crate::authentication::request_policy::is_safe_method(request.method()) {
        return LegacyResponse::Error(
            StatusCode::METHOD_NOT_ALLOWED,
            "this request changes state: send it as POST".into(),
        );
    }

    dispatch(bmc.as_ref(), serial, &ty, is_set, query, &request).await
}

/// Routes one `(type, opt=set)` pair to its handler.
///
/// Split out of `api_entry` so it has two callers: the legacy
/// `?opt=&type=` form above, and the path-per-operation form in
/// `api::paths`, which maps `GET /api/bmc/thermal` to exactly the arm
/// `?opt=get&type=thermal` reaches. One table of handlers, two spellings --
/// the point being that a documented path can never drift from what the
/// query form does, because there is nothing else it could do.
pub(crate) async fn dispatch(
    bmc: &BmcApplication,
    serial: web::Data<SerialConnections>,
    ty: &str,
    is_set: bool,
    query: Query,
    request: &HttpRequest,
) -> LegacyResponse {
    dispatch_inner(bmc, serial, ty, is_set, query, request).await
}

async fn dispatch_inner(
    bmc: &BmcApplication,
    serial: web::Data<SerialConnections>,
    ty: &str,
    is_set: bool,
    query: Query,
    request: &HttpRequest,
) -> LegacyResponse {
    match (ty, is_set) {
        ("usb_boot", true) => usb_boot(bmc, query).await.into(),
        ("clear_usb_boot", true) => clear_usb_boot(bmc).into(),
        ("firmware_slots", false) => get_firmware_slot_info().await.into(),
        ("health", false) => get_health_info().await.into(),
        ("network", false) => get_network_info().await.into(),
        ("network", true) => reset_network(bmc).await,
        ("nodeinfo", true) => set_node_info().into(),
        ("nodeinfo", false) => get_node_info(bmc).into(),
        ("node_info", false) => get_node_aux_info(bmc).await.into(),
        ("node_to_msd", true) => set_node_to_msd(bmc, query).await.into(),
        ("other", false) => get_system_information().await.into(),
        ("power", true) => set_node_power(bmc, query).await,
        ("power", false) => get_node_power(bmc).await.into(),
        ("reboot", true) => reboot(bmc, query).await.into(),
        ("reload", true) => reload_self().into(),
        ("reset", true) => reset_node(bmc, query).await.into(),
        ("sdcard", true) => format_sdcard().into(),
        ("sdcard", false) => get_sdcard_info(),
        ("sdcard_files", false) => list_sdcard_files(query).await,
        ("uart", false) => legacy_serial_get_handler(serial, query).await.into(),
        ("uart", true) => legacy_serial_set_handler(serial, query).await.into(),
        ("usb", true) => set_usb_mode(bmc, query).await.into(),
        ("usb", false) => get_usb_mode(bmc).await.into(),
        ("usb_node1", true) => set_node1_usb_mode(bmc, query).await.into(),
        ("usb_node1", false) => get_node1_usb_mode(bmc).await,
        ("info", false) => get_info().await.into(),
        ("cooling", false) => get_cooling_info().await.into(),
        ("cooling", true) => set_cooling_info(bmc, query).await.into(),
        ("thermal", false) => get_thermal_info().await.into(),
        ("about", false) => get_about().await.into(),
        ("update_check", false) => get_update_check().await.into(),
        ("firmware_sources", false) => get_firmware_sources().await.into(),
        ("firmware_sources", true) => set_firmware_sources(query).await,
        ("firmware_available", false) => get_firmware_available(query).await,
        ("firmware_install", true) => install_firmware(query).await,
        ("firmware_unstage", true) => unstage_firmware().await,
        ("ntp", false) => get_ntp().await.into(),
        ("ntp", true) => set_ntp(query).await,
        ("hostname", false) => get_hostname().await.into(),
        ("hostname", true) => set_hostname(query).await,
        ("config", false) => get_config(bmc).await.into(),
        ("config", true) => set_config(bmc, query, request).await,
        _ => (
            StatusCode::BAD_REQUEST,
            format!("Invalid `type` parameter {}", ty),
        )
            .into(),
    }
}

#[allow(clippy::unused_unit)]
fn reload_self() -> impl Into<LegacyResponse> {
    // Detached on purpose. A restart that starts stops this process, so this
    // process cannot wait for the script and still answer. The child is
    // spawned and dropped without waiting: the script's exit is not read and
    // not logged. A failure to spawn the restart, or a panic in the task that
    // spawns it, is the outcome that can be reported, and only to the log.
    // The HTTP answer is already success, because a started restart never
    // gets to send a failure.
    tokio::spawn(async {
        let started = tokio::task::spawn_blocking(|| spawn_restart(daemon_restart_command())).await;
        if let Some(error) = daemon_restart_start_error(started) {
            tracing::error!("{error}");
        }
    });

    ()
}

/// `sh -c /etc/init.d/S94bmcd restart`, unrun, so a test can read it.
fn daemon_restart_command() -> Command {
    let mut command = Command::new("sh");
    command.arg("-c").arg("/etc/init.d/S94bmcd restart");
    command
}

/// Starts `command` and returns the child. Does not wait for it to exit.
fn spawn_restart(mut command: Command) -> io::Result<Child> {
    command.spawn()
}

/// The log line when the restart never started.
///
/// `Ok(Ok(_))` is a child that is already running. Dropping it does not wait,
/// and its exit is not this process's to report.
fn daemon_restart_start_error(
    started: Result<io::Result<Child>, tokio::task::JoinError>,
) -> Option<String> {
    match started {
        Err(error) => Some(format!("could not start the daemon restart: {error}")),
        Ok(Err(error)) => Some(format!("could not start the daemon restart: {error}")),
        Ok(Ok(_child)) => None,
    }
}

/// Everything a person has configured, as one document.
///
/// Nothing in the document is a credential. It used to carry the metrics
/// token behind `secrets=1`, which made the file a secret and gave it a
/// `contains_secrets` flag; `/metrics` needs no credential now, so there is
/// nothing left to gate and the parameter is gone.
async fn get_config(bmc: &BmcApplication) -> impl Into<LegacyResponse> {
    json!(crate::app::config_export::export(bmc).await)
}

/// Applies an exported document.
///
/// Reports per field rather than as one verdict. There is no way to roll a
/// hostname and a set of firmware sources back together, so a partial apply
/// reported as a failure would leave an operator unsure which half took.
async fn set_config(bmc: &BmcApplication, query: Query, request: &HttpRequest) -> LegacyResponse {
    let Some(body) = query.get("config") else {
        return LegacyResponse::bad_request("Missing `config` parameter");
    };

    let document: crate::app::config_export::ConfigExport = match serde_json::from_str(body) {
        Ok(parsed) => parsed,
        Err(e) => return LegacyResponse::bad_request(format!("`config` is not valid: {e}")),
    };

    match crate::app::config_export::import(bmc, &document, &request.into()).await {
        Ok(report) => LegacyResponse::Success(Some(json!(report))),
        Err(e) => LegacyResponse::bad_request(e),
    }
}

/// What the board calls itself, live and after the next reboot.
///
/// Both, because they differ when someone has run `hostname` by hand, and a
/// page that shows only one of them cannot explain why the board answers to a
/// name the settings do not show.
async fn get_hostname() -> impl Into<LegacyResponse> {
    let live = crate::app::hostname::current()
        .await
        .map(|raw| crate::app::hostname::trimmed(&raw));
    let persisted =
        tokio::fs::read_to_string(crate::hal::path(crate::app::hostname::HOSTNAME_FILE))
            .await
            .ok()
            .map(|s| s.trim().to_string());
    json!(crate::api::responses::Hostname {
        hostname: live,
        on_next_boot: persisted,
    })
}

/// Renames the board.
///
/// The name is not only a label: it is what `about` reports, what the
/// interface puts in its header, what mdnsd advertises as `<name>.local`, and
/// the `instance` label on every metrics series. The last of those breaks the
/// continuity of a Prometheus series, which is why this is a deliberate act
/// with a confirmation in front of it rather than an editable field.
async fn set_hostname(query: Query) -> LegacyResponse {
    let Some(name) = query.get("name") else {
        return LegacyResponse::bad_request("Missing `name` parameter");
    };

    match crate::app::hostname::set(name).await {
        Ok(()) => LegacyResponse::Success(None),
        Err(e) => LegacyResponse::bad_request(e),
    }
}

/// Which time sources the board uses, and how its clock is doing on them.
///
/// Both in one answer because they are read together: a server list with no
/// sync state is a setting nobody can tell the effect of, and the effect is
/// the only reason to change it.
async fn get_ntp() -> impl Into<LegacyResponse> {
    let config = crate::app::ntp::load().await;
    let health = crate::app::health_info::get_health().await;
    let sources = crate::app::ntp::sources(&config.servers).await;
    json!(crate::api::responses::Ntp {
        sources,
        servers: config.servers,
        // False on an image whose chrony.conf predates the `sourcedir` line.
        // Without it a saved list is written and silently never read, and the
        // page should say so rather than show a setting that does nothing.
        configurable: crate::app::ntp::sourcedir_configured(),
        clock: health.clock,
    })
}

/// Replaces the time sources and reloads chrony.
///
/// Validated before writing, like the firmware sources and for a sharper
/// reason: these lines go into another daemon's config file, so a value
/// carrying a newline would append directives of its own.
async fn set_ntp(query: Query) -> LegacyResponse {
    let Some(body) = query.get("servers") else {
        return LegacyResponse::bad_request(
            "Missing `servers` parameter: a comma-separated list, or empty for the image default",
        );
    };

    let servers: Vec<String> = body
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    if let Err(e) = crate::app::ntp::validate_all(&servers) {
        return LegacyResponse::bad_request(e);
    }

    match crate::app::ntp::store(&servers).await {
        Ok(()) => LegacyResponse::Success(None),
        // A reload that failed after a successful write is not a failed
        // write, and reporting it as one invites the caller to try again
        // against a board that is already correct.
        Err(e) => LegacyResponse::Error(StatusCode::INTERNAL_SERVER_ERROR, e.into()),
    }
}

/// The configured firmware sources.
async fn get_firmware_sources() -> impl Into<LegacyResponse> {
    json!(firmware_sources::load().await)
}

/// Replaces the configured sources.
///
/// Validated before it is written, not at install time: a list that saves and
/// then fails on use is much harder to understand than one refused as it is
/// written. The commonest mistake -- an http source pointed at a `.tpu` rather
/// than the directory holding version folders -- would otherwise list nothing,
/// and an empty list is indistinguishable from a source with no new versions.
async fn set_firmware_sources(query: Query) -> LegacyResponse {
    if !firmware_sources::storage_available() {
        return LegacyResponse::Error(
            StatusCode::SERVICE_UNAVAILABLE,
            "no overlay mounted, so sources cannot be stored".into(),
        );
    }

    let Some(body) = query.get("sources") else {
        return LegacyResponse::bad_request("Missing `sources` parameter");
    };

    let parsed: firmware_sources::Sources = match serde_json::from_str(body) {
        Ok(parsed) => parsed,
        Err(e) => return LegacyResponse::bad_request(format!("`sources` is not valid: {e}")),
    };

    if let Err(e) = firmware_sources::validate(&parsed) {
        return LegacyResponse::bad_request(e);
    }

    match firmware_sources::store(&parsed).await {
        Ok(()) => LegacyResponse::ok(json!(parsed)),
        Err(e) => LegacyResponse::Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("could not store the sources: {e}").into(),
        ),
    }
}

/// What every enabled source is offering.
///
/// `refresh=1` (also `true`, `yes`, `on`, or a bare `refresh`) starts a
/// re-poll behind this answer. The body is still the cached catalogue;
/// `refreshing` says whether that poll is running. `refresh=0`, `false`,
/// `no` and `off` do not start one. Omitting `refresh` does not either.
async fn get_firmware_available(query: Query) -> LegacyResponse {
    let force = match flag(&query, "refresh") {
        Ok(force) => force,
        Err(error) => return error,
    };
    json!(firmware_catalog::get(force).await).into()
}

/// Stages a chosen version from a configured source.
///
/// Delegates to `tpi-selfupdate`, which downloads, verifies against the
/// publisher's `SHA256SUMS` where one exists, checks the image fits the UBI
/// slot, and arms `nextboot`. Reimplementing that here would give the
/// interface a second install path free to disagree with the command line --
/// and the command line is what a person falls back to when the interface is
/// the thing that broke.
///
/// One stager at a time: the staging lock is taken first, shared with the
/// upload path and the scripts, and a second request is a 409 "an update is
/// being staged" (BMC-Firmware#127). `tpi-selfupdate` is told the lock is held
/// and does not take it again.
///
/// `force=1` means what it says on the upload path: cancel what is staged,
/// then stage this (see [`unstage_for_force`]). It used to skip bmcd's own
/// check and run `tpi-selfupdate`, which has no force option and refused, so
/// the 409 offered something the daemon then declined (BMC-Firmware#128).
///
/// `force` and `allow_downgrade` are read before that cancel. An unknown
/// value is a 400, and the staged update stays.
///
/// Local candidates do NOT come through here: those are a file that already
/// exists, and the existing transfer endpoint installs them without a
/// download.
async fn install_firmware(query: Query) -> LegacyResponse {
    let Some(source_id) = query.get("source") else {
        return LegacyResponse::bad_request("Missing `source` parameter");
    };
    let Some(version) = query.get("version") else {
        return LegacyResponse::bad_request("Missing `version` parameter");
    };

    let sources = firmware_sources::load().await;
    let Some(source) = sources.sources.iter().find(|s| &s.id == source_id) else {
        return LegacyResponse::bad_request(format!("no source called {source_id:?}"));
    };

    // Taken before the question "is something staged", which is only a true
    // answer while no other stager is between "started" and "armed". Held
    // until this function returns, `tpi-selfupdate` included.
    let lock = match StageLock::try_acquire() {
        Ok(lock) => lock,
        Err(e) => return stage_lock_refusal(e),
    };

    // A local source is a 400 that does not depend on the board. Refuse it
    // before cancelling, or `force=1` would drop the staged update and then
    // reject the request.
    let Some(source_flag) = selfupdate::location_flag(&source.kind) else {
        return LegacyResponse::bad_request(
            "a local image is installed through opt=set&type=firmware with local=1",
        );
    };

    // The same refusal the transfer endpoint makes, for the same reason:
    // osupdate writes into the volume nextboot points at. Flags first: an
    // unknown `allow_downgrade` must not cancel and then return 400.
    let slots = get_firmware_slots(firmware_version().await, Freshness::Now).await;
    let allow_downgrade = match install_flags_then_unstage(&query, &slots, async {
        firmware_unstage::unstage(&lock)
            .await
            .map_err(|refusal| LegacyResponse::Error(refusal.status, refusal.message.into()))
    })
    .await
    {
        Ok(allow) => allow,
        Err(error) => return error,
    };

    let mut args: Vec<String> = vec!["--tag".into(), version.clone()];
    args.push(source_flag.into());
    args.push(source.location.clone());
    // Installing a version that is not newer is a deliberate act the caller
    // has already been warned about; the updater refuses it otherwise.
    if allow_downgrade {
        args.push("--allow-downgrade".into());
    }

    let mut command = std::process::Command::new(selfupdate::SELFUPDATE);
    command.args(&args);
    lock.mark_held(&mut command);
    let result = selfupdate::run_task(command, None).await;

    match result {
        Ok(Some(output)) => {
            match selfupdate::classify(
                &output,
                selfupdate::ExitRule::StatusOnly,
                selfupdate::StderrReason::Trailing {
                    when_empty: "no output",
                },
            ) {
                // The updater logs to stderr; its last line is the reason it
                // stopped, and is far more useful than an exit code.
                selfupdate::Classified::Succeeded => {
                    LegacyResponse::ok(json!(crate::api::responses::FirmwareStaged {
                        staged: version.clone(),
                        source: source_id.clone(),
                    }))
                }
                selfupdate::Classified::Failed(detail) => {
                    LegacyResponse::Error(StatusCode::BAD_REQUEST, detail.into())
                }
                selfupdate::Classified::Json(_) => {
                    unreachable!("the install path does not read stdout")
                }
            }
        }
        Ok(None) => unreachable!("the install path has no deadline"),
        Err(selfupdate::TaskError::Spawn(e)) => LegacyResponse::Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("cannot run the updater: {e}").into(),
        ),
        Err(selfupdate::TaskError::Join(e)) => LegacyResponse::Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("install task failed: {e}").into(),
        ),
    }
}

/// What a client is told when something is staged and it asked for another
/// image. The three ways out, in the order a person wants them.
fn already_staged_message(slots: &FirmwareSlots) -> String {
    let staged = slots
        .staged
        .as_ref()
        .and_then(|s| s.version.clone())
        .unwrap_or_else(|| "an image".to_string());
    format!(
        "{staged} is already staged for the next boot; reboot to take it, cancel it with \
         type=firmware_unstage, or pass force=1 to cancel it and stage this one"
    )
}

/// A refused lock as a response: 409 when somebody else is staging, 500 when
/// the lock itself cannot be taken.
fn stage_lock_refusal(error: StageLockError) -> LegacyResponse {
    match error {
        StageLockError::Busy => {
            LegacyResponse::Error(StatusCode::CONFLICT, error.to_string().into())
        }
        StageLockError::Io { .. } => {
            LegacyResponse::Error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string().into())
        }
    }
}

/// The "already staged" rule, for both ways of staging, under the staging
/// lock the caller holds.
///
/// Nothing staged: nothing to do. Something staged: refuse with a 409 that
/// names the three ways out -- or, with `force`, cancel it first and let the
/// caller go on to stage the new image.
///
/// `force=1` is "unstage, then install", on both paths. They agree because
/// [`apply_staged_force`] is the one place that decides it: this function for
/// the upload, [`install_flags_then_unstage`] for `firmware_install`. The
/// alternative -- skip
/// the check and write over the staged volume -- is what the upload path used
/// to do: `osupdate` then removed `rootfs_new` while `nextboot` still pointed
/// at it, the one moment of the design with nothing sound to boot. If the
/// install that follows fails, nothing is staged: that is the price of
/// "replace", and it leaves the board booting what it runs, never an image
/// that was half written.
///
/// Callers read every flag they can before calling this. An unknown value is
/// a 400, and this function must not have run: a refusal leaves the staged
/// update in place.
async fn unstage_for_force(lock: &StageLock, force: bool) -> Result<(), LegacyResponse> {
    let slots = get_firmware_slots(firmware_version().await, Freshness::Now).await;
    apply_staged_force(&slots, force, async {
        firmware_unstage::unstage(lock)
            .await
            .map_err(|refusal| LegacyResponse::Error(refusal.status, refusal.message.into()))
    })
    .await
}

/// What [`unstage_for_force`] decides, with the slots and the cancel supplied
/// by the caller so a test can see whether the cancel ran.
///
/// Nothing staged: the cancel is not polled. Something staged and no `force`:
/// 409, and the cancel is not polled. `force` with something staged: poll it.
async fn apply_staged_force(
    slots: &FirmwareSlots,
    force: bool,
    unstage: impl std::future::Future<Output = Result<(), LegacyResponse>>,
) -> Result<(), LegacyResponse> {
    if slots.update_staged != Some(true) {
        return Ok(());
    }
    if !force {
        return Err(LegacyResponse::Error(
            StatusCode::CONFLICT,
            already_staged_message(slots).into(),
        ));
    }
    unstage.await
}

/// `firmware_install`'s flags, then the cancel [`apply_staged_force`] performs.
///
/// An unknown `force` or `allow_downgrade` is a 400 and `unstage` is not
/// polled, including when `force` itself would have cancelled. A 400 leaves
/// the staged update in place.
async fn install_flags_then_unstage(
    query: &Query,
    slots: &FirmwareSlots,
    unstage: impl std::future::Future<Output = Result<(), LegacyResponse>>,
) -> Result<bool, LegacyResponse> {
    let force = flag(query, "force")?;
    let allow_downgrade = flag(query, "allow_downgrade")?;
    apply_staged_force(slots, force, unstage).await?;
    Ok(allow_downgrade)
}

/// Cancels a staged update: the next boot starts the firmware that is
/// running, and `firmware_slots` reports nothing staged (BMC-Firmware#124).
///
/// POST only, like every state change (`request_policy` refuses the GET
/// form). It takes the staging lock first, so an install that is still
/// writing is a 409 instead of being cancelled under its own feet, and
/// `osunstage` clears `nextboot` before it removes the notes. Idempotent:
/// with nothing staged it answers 200 with the same document.
///
/// Answers like `firmware_slots`, so a client sees the result without a
/// second request.
async fn unstage_firmware() -> LegacyResponse {
    let lock = match StageLock::try_acquire() {
        Ok(lock) => lock,
        Err(e) => return stage_lock_refusal(e),
    };
    if let Err(refusal) = firmware_unstage::unstage(&lock).await {
        return LegacyResponse::Error(refusal.status, refusal.message.into());
    }
    drop(lock);
    json!(get_firmware_slots(firmware_version().await, Freshness::Now).await).into()
}

/// Whether a newer firmware release exists on either channel.
///
/// Answered by `tpi-selfupdate --check --json`, which already owns release
/// resolution, rather than by a second implementation here that would be
/// free to disagree with the updater that actually performs the upgrade.
/// Cached, because unauthenticated GitHub allows 60 requests an hour and a
/// browser left on the firmware page would spend them.
async fn get_update_check() -> impl Into<LegacyResponse> {
    json!(update_check::get().await)
}

async fn get_about() -> impl Into<LegacyResponse> {
    let bmcd_version = env!("CARGO_PKG_VERSION");
    let build_time = build_time::build_time_utc!("%Y-%m-%d %H:%M:%S-00:00");

    let mut buildroot = "unknown".to_string();
    let mut version = "unknown".to_string();

    if let Ok(os_release) = crate::app::bmc_info::read_os_release().await {
        if let Some(release) = crate::app::bmc_info::buildroot_release(&os_release) {
            buildroot = release;
        }
        if let Some(ver) = os_release.get("VERSION") {
            version = ver.to_string();
        }
    }

    let hostname = crate::app::hostname::current()
        .await
        .map(|raw| crate::app::hostname::normalize(&raw))
        .unwrap_or_default();
    // A board that cannot read this still has an About page worth rendering,
    // so an unreadable kernel is "unknown" rather than a failed request.
    let kernel = crate::app::bmc_info::read_kernel_release()
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let (board_model, board_revision, board_serial) = crate::app::bmc_info::read_board_info()
        .await
        .unwrap_or_default();

    json!(crate::api::responses::About {
        board_model,
        board_revision,
        board_serial,
        hostname,
        api: API_VERSION.to_string(),
        version,
        bmcd_version: bmcd_version.to_string(),
        // Feeds the "Build version" field of the web UI's About page, which
        // renders "vundefined" without it.
        build_version: bmcd_version.to_string(),
        buildtime: build_time.to_string(),
        buildroot,
        // The one field an operator wants after a kernel bump, and the only
        // way to answer it before this was `uname -r` over SSH.
        kernel,
    })
}

async fn get_info() -> impl Into<LegacyResponse> {
    let storage = get_storage_info();
    let ips = get_net_interfaces().await;
    json!(crate::api::responses::BoardInfo { ip: ips, storage })
}

/// The A/B firmware slots: which UBI volume the board booted from, which one
/// a rollback would land on, whether an update is staged for the next boot,
/// and what the promotion script last said.
///
/// Not `type=firmware`. That name has been taken since before this fork by
/// the transfer machinery -- `opt=get&type=firmware` is the status of a
/// running firmware upload -- and a client polling an upgrade it started must
/// keep getting that answer.
async fn get_firmware_slot_info() -> impl Into<LegacyResponse> {
    json!(get_firmware_slots(firmware_version().await, Freshness::Now).await)
}

/// The condition of the BMC itself: uptime, load, memory, what is left of
/// the NAND, and whether the board knows what time it is. Always a 200 -- a
/// board that can answer none of it says so field by field.
async fn get_health_info() -> impl Into<LegacyResponse> {
    json!(get_health().await)
}

/// Link state of the on-board Ethernet switch. Read-only, and read straight
/// from `/sys/class/net`: the switch driver registers a netdev per port, so
/// the kernel already has all of this and the daemon simply never passed it
/// on.
///
/// Every port is always listed, absent ones included. A kernel where the
/// switch driver does not probe leaves the BMC perfectly reachable over its
/// own interface while all four compute modules are cut off, and the only
/// visible difference is that these six netdevs are not there.
async fn get_network_info() -> impl Into<LegacyResponse> {
    json!({ "ports": get_switch_ports().await })
}

/// Every temperature the kernel can read and every cooling device it can
/// drive. Always a 200: a board with neither answers with two empty lists,
/// which is a fact about the board and not a failure of the request.
async fn get_thermal_info() -> impl Into<LegacyResponse> {
    json!(get_thermal_state().await)
}

async fn reboot(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    bmc.reboot(flag(&query, "fel")?).await.map_err(Into::into)
}

async fn reset_node(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    let node = get_node_param(&query)?;
    Ok(bmc.reset_node(node).await?)
}

async fn usb_boot(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    let node = get_node_param(&query)?;
    bmc.usb_boot(node, true).await.map_err(Into::into)
}

fn clear_usb_boot(bmc: &BmcApplication) -> impl Into<LegacyResponse> {
    bmc.clear_usb_boot().context("clear USB boot mode")
}

async fn reset_network(bmc: &BmcApplication) -> LegacyResponse {
    // Restarting br0 on a board that has none would run `ifdown` on nothing
    // and report a failure nobody can act on. Say what is wrong instead.
    let applier = crate::app::address_applier::Applier::system();
    if let Some(message) = applier.missing_message(
        "The network restart brings br0 down and up; there is nothing to restart here. Edit \
         /etc/network/interfaces over SSH, or restore the default layout.",
    ) {
        return LegacyResponse::Error(StatusCode::CONFLICT, message.into());
    }
    bmc.rtl_reset().await.context("reset network switch").into()
}

fn set_node_info() -> impl Into<LegacyResponse> {
    // In previous versions of the firmware this was dead code
    LegacyResponse::not_implemented("Method type `set` on parameter `nodeinfo` is deprecated")
}

fn get_node_info(_bmc: &BmcApplication) -> impl Into<LegacyResponse> {
    // TODO: implement serial listening in BmcApplication
    let (n1, n2, n3, n4) = (0, 0, 0, 0);

    json! {
       [{
            "node1": n1,
            "node2": n2,
            "node3": n3,
            "node4": n4,
       }]
    }
}
async fn set_node_aux_info(
    bmc: web::Data<BmcApplication>,
    payload: web::Json<HashMap<NodeId, NodeInfoUpdate>>,
) -> impl Responder {
    bmc.set_node_info(payload.into_inner()).await?;
    Ok::<Null, LegacyResponse>(Null)
}

async fn get_node_aux_info(bmc: &BmcApplication) -> LegacyResult<serde_json::Value> {
    let infos = bmc.get_node_infos().await?;
    Ok(serde_json::to_value(infos)?)
}

async fn set_node_to_msd(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    let node = get_node_param(&query)?;
    bmc.node_in_msd(node).await?;
    Ok(())
}

/// function is here for backwards compliance. Data is mostly a duplication of [`get_about`]
async fn get_system_information() -> impl Into<LegacyResponse> {
    let build_time = build_time::build_time_utc!("%Y-%m-%d %H:%M:%S-00:00");
    let (ipv4, mac) = get_primary_info().await;
    let ipv4 = ipv4.unwrap_or("Unknown".to_owned());

    let mut info = json!(
        {
            "api": API_VERSION,
            "buildtime": build_time,
            "ip": ipv4,
            "mac": mac,
        }
    );

    if let Ok(os_release) = crate::app::bmc_info::read_os_release().await {
        let obj = info.as_object_mut().unwrap();
        if let Some(release) = crate::app::bmc_info::buildroot_release(&os_release) {
            obj.insert(
                "buildroot".to_string(),
                serde_json::value::to_value(release).unwrap(),
            );
        }
        if let Some(build_version) = os_release.get("VERSION") {
            obj.insert(
                "version".to_string(),
                serde_json::value::to_value(build_version).unwrap(),
            );
        }
    }

    json!([info])
}

async fn set_node_power(bmc: &BmcApplication, query: Query) -> LegacyResponse {
    let mut mask = 0;
    let mut states = 0;

    for idx in 0..4 {
        let param = format!("node{}", idx + 1);
        let req_status = match query.get(&param).map(String::as_str) {
            Some("0") => false,
            Some("1") => true,
            Some(x) => {
                let msg = format!("Invalid value `{}` for parameter `{}`", x, param);
                return (StatusCode::BAD_REQUEST, msg).into();
            }
            None => continue,
        };
        let bit = 1 << idx;

        mask |= bit;

        if req_status {
            states |= bit;
        }
    }

    bmc.activate_slot(states, mask)
        .await
        .context("set power state")
        .into()
}

async fn get_node_power(bmc: &BmcApplication) -> impl Into<LegacyResponse> {
    let n1 = get_node_power_status(bmc, NodeId::Node1).await;
    let n2 = get_node_power_status(bmc, NodeId::Node2).await;
    let n3 = get_node_power_status(bmc, NodeId::Node3).await;
    let n4 = get_node_power_status(bmc, NodeId::Node4).await;

    // A one-element array, which is upstream's shape for this endpoint.
    json!([crate::api::responses::NodePower {
        node1: n1,
        node2: n2,
        node3: n3,
        node4: n4,
    }])
}

async fn get_node_power_status(bmc: &BmcApplication, node: NodeId) -> String {
    let Ok(status) = bmc.get_node_power(node).await else {
        return "Unknown".to_owned();
    };

    u8::from(status).to_string()
}

/// `opt=get&type=sdcard_files[&path=<relative>]` -- what is on the card.
///
/// `path` is relative to the card and confined to it; see
/// [`crate::app::sdcard_files`] for why that is one function with its own
/// tests rather than a check written at each call site.
async fn list_sdcard_files(query: Query) -> LegacyResponse {
    use crate::app::sdcard_files::{self, SdCardError};

    let relative = query.get("path").map(String::as_str).unwrap_or("");
    match sdcard_files::list(Path::new(sdcard_files::SDCARD_ROOT), relative).await {
        Ok(entries) => LegacyResponse::ok(json!(entries)),
        // A refusal says only that the path is not on the card. It does not
        // say whether the thing asked for exists, because that would answer a
        // question about the filesystem that the request had no business
        // asking.
        Err(err @ SdCardError::OutsideRoot) => (StatusCode::FORBIDDEN, err.to_string()).into(),
        Err(err @ (SdCardError::NotFound | SdCardError::NotADirectory)) => {
            (StatusCode::NOT_FOUND, err.to_string()).into()
        }
        Err(err @ SdCardError::NotMounted) => {
            (StatusCode::SERVICE_UNAVAILABLE, err.to_string()).into()
        }
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into(),
    }
}

fn format_sdcard() -> impl Into<LegacyResponse> {
    LegacyResponse::not_implemented("microSD card formatting is not implemented")
}

/// function is here for backwards compliance. Data is mostly a duplication of [`get_info`]
fn get_sdcard_info() -> LegacyResponse {
    match get_fs_stat("/mnt/sdcard") {
        Ok((total, free)) => {
            let used = total - free;
            // A one-element array, which is upstream's shape here.
            json!([crate::api::responses::SdCard { total, used, free }]).into()
        }
        Err(_) => (
            StatusCode::BAD_REQUEST,
            "Failed to get microSD card info: {}",
        )
            .into(),
    }
}

async fn set_node1_usb_mode(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    bmc.set_node1_usb_route(flag(&query, "alternative_port")?)
        .await
        .map_err(Into::into)
}

async fn get_node1_usb_mode(bmc: &BmcApplication) -> LegacyResponse {
    match bmc.get_node1_usb_route().await {
        Ok(route) => LegacyResponse::ok(route.into()),
        Err(e) => e.into(),
    }
}

/// switches the USB configuration.
/// API values are mapped to the `UsbConfig` as followed:
///
/// | i32 | Mode  | Route |
/// |-----|-------|-------|
/// | 0   | Host  | USB-A |
/// | 1   | Device| USB-A |
/// | 2   | Flash | USB-A |
/// | 4   | Host  | BMC   |
/// | 5   | Device| BMC   |
/// | 6   | Flash | BMC   |
///
/// 3 and 7 are refused: there is no "flash device" mode, and they used to panic.
///
async fn set_usb_mode(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    let node = get_node_param(&query)?;
    let mode_str = query
        .get("mode")
        .ok_or(LegacyResponse::bad_request("Missing `mode` parameter"))?;

    let mode_num = i32::from_str(mode_str)
        .map_err(|_| LegacyResponse::bad_request("Parameter `mode` is not a number"))?;

    let mode = UsbMode::from_api_mode(mode_num).map_err(LegacyResponse::bad_request)?;

    let route = if (mode_num >> 2) & 0x1 == 1 {
        UsbRoute::Bmc
    } else {
        UsbRoute::AlternativePort
    };

    let cfg = match (mode, route) {
        (UsbMode::Device, UsbRoute::AlternativePort) => UsbConfig::UsbA(node),
        (UsbMode::Device, UsbRoute::Bmc) => UsbConfig::Bmc(node),
        (UsbMode::Host, route) => UsbConfig::Node(node, route),
        (UsbMode::Flash, route) => UsbConfig::Flashing(node, route),
    };

    bmc.configure_usb(cfg)
        .await
        .context("set USB mode")
        .map_err(Into::into)
}

/// gets the USB configuration from the POV of the configured node.
async fn get_usb_mode(bmc: &BmcApplication) -> LegacyResult<serde_json::Value> {
    let (config, bus_type) = bmc.get_usb_mode().await?;

    // The same mapping the metrics exposition uses, so the two cannot drift.
    let (node, mode, route) = config.parts();

    // A one-element array, which is upstream's shape for this endpoint.
    Ok(json!([crate::api::responses::UsbState {
        mode,
        node: node.to_string(),
        route,
        bus_type: bus_type.to_string(),
    }]))
}

/// `opt=set&type=cooling&device=<name>&speed=<step>[&mode=auto|manual]`
///
/// `mode` decides whether the step is a request or a hold, and it is optional
/// so that a client written before holds existed keeps its old meaning:
///
/// * **absent** -- write the step and leave the governor running. The kernel
///   takes the fan back within a poll. This is what the control has always
///   done, and it is why the fan slider had to be put behind a switch.
/// * **`manual`** -- pause the zone's governor, then hold the step until
///   something clears it. Requires `speed`.
/// * **`auto`** -- hand the fan back to the governor. `speed` is not read,
///   because the governor is about to choose one.
async fn set_cooling_info(bmc: &BmcApplication, query: Query) -> LegacyResult<()> {
    let device = query
        .get("device")
        .ok_or(LegacyResponse::bad_request("Missing `device` parameter"))?;

    let mode = query.get("mode").map(String::as_str);

    if mode == Some("auto") {
        return bmc
            .set_cooling_override(device, None)
            .await
            .context("return fan to governor")
            .map_err(Into::into);
    }

    let speed_str = query
        .get("speed")
        .ok_or(LegacyResponse::bad_request("Missing `speed` parameter"))?;

    // check if the speed is a valid number within the range of the device
    let speed = c_ulong::from_str(speed_str)
        .map_err(|_| LegacyResponse::bad_request("`speed` parameter is not a number"))?;

    match mode {
        Some("manual") => bmc
            .set_cooling_override(device, Some(speed))
            .await
            .context("hold fan at step"),
        None => bmc
            .set_cooling_speed(device, speed)
            .await
            .context("set Cooling state"),
        Some(other) => {
            return Err(LegacyResponse::bad_request(format!(
                "`mode` is `{other}`; expected `auto` or `manual`"
            )))
        }
    }
    .map_err(Into::into)
}

async fn get_cooling_info() -> LegacyResult<serde_json::Value> {
    let info = BmcApplication::get_cooling_devices().await?;
    Ok(json!(info))
}

async fn handle_flash_status(flash: web::Data<StreamingDataService>) -> LegacyResult<String> {
    Ok(serde_json::to_string(flash.status().await.deref())?)
}

async fn handle_transfer_request(
    ss: web::Data<StreamingDataService>,
    bmc: web::Data<BmcApplication>,
    query: Query,
) -> Result<HttpResponse, LegacyResponse> {
    let park = flag(&query, "park")?;
    let (process_name, upgrade_command) = match query.get("type").map(|c| c.as_str()) {
        // Park the image instead of installing it: write it to the card and
        // stop. Nothing is staged, so none of the refusals below apply -- a
        // board with an image already armed can still be given another to
        // choose from later.
        Some("firmware") if park => ("firmware park service".to_string(), UpgradeCommand::OsPark),
        Some("firmware") => {
            // One stager at a time (BMC-Firmware#127): taken here, before a
            // byte is sent, and held by the transfer's worker until the image
            // is armed. A second request is a 409, not a second writer.
            let lock = StageLock::try_acquire().map_err(stage_lock_refusal)?;
            // The transfer service holds one transfer. Replacing a running one
            // cancels its copy but not an `osupdate` already writing, so a
            // firmware transfer is refused while any other is running.
            if ss.is_transferring().await {
                return Err(LegacyResponse::Error(
                    StatusCode::CONFLICT,
                    "a transfer is already running; wait for it to finish or cancel it first"
                        .into(),
                ));
            }
            // Refuse to stage a second image over one that is already armed.
            //
            // `osupdate` writes into the volume `nextboot` points at, so
            // starting a second upgrade destroys the image the board is about
            // to boot while leaving the environment pointing at it -- the one
            // state in this whole design with nothing to fall back to.
            // `tpi-selfupdate` has always refused it; the API had not, so the
            // web interface could do what the command line would not.
            //
            // `force` exists because the refusal must not become a trap: a
            // board whose staged image is known bad needs a way forward that
            // is not a reboot onto it. It cancels the staged update first
            // (`firmware_unstage`), then stages this one: the same meaning
            // on `firmware_install`.
            //
            // Every flag this request can refuse is read first. `force=1`
            // with an unknown `skip_crc`, `local` or `sdcard` must be a 400
            // that leaves the staged update in place, not a cancel followed
            // by the refusal.
            flag(&query, "force")?;
            flag(&query, "skip_crc")?;
            local_and_sdcard(&query)?;
            // The cancel itself comes below, once the new image is known to
            // have somewhere to go.
            (
                "firmware upgrade service".to_string(),
                UpgradeCommand::OsUpgrade(lock),
            )
        }
        Some("flash") => {
            let node = get_node_param(&query)?;
            (
                format!("{node} os install service"),
                UpgradeCommand::Module(node, bmc.clone().into_inner()),
            )
        }
        _ => {
            return Err(LegacyResponse::bad_request(
                "`type` should equal 'firmware' or 'flash'",
            ))
        }
    };

    let data_transfer = create_data_transfer(&query).await?;
    if let UpgradeCommand::OsUpgrade(lock) = &upgrade_command {
        // Refused here, before the image is sent, and before `force` cancels
        // a staged update that could then not be replaced.
        check_staging_room(data_transfer.staged_size()?).map_err(staging_refusal)?;
        unstage_for_force(lock, flag(&query, "force")?).await?;
    }
    let do_crc = !flag(&query, "skip_crc")?;
    let transfer_request =
        InitializeTransfer::new(process_name, upgrade_command, data_transfer, do_crc);

    // A firmware transfer never replaces a running one; a node flash keeps
    // doing so, as it always has.
    let firmware = matches!(query.get("type").map(String::as_str), Some("firmware"));
    let handle = if firmware {
        ss.request_exclusive_transfer(transfer_request.try_into()?)
            .await?
    } else {
        ss.request_transfer(transfer_request.try_into()?).await?
    };
    Ok(HttpResponse::Ok().json(json!({"handle": handle})))
}

/// An image with nowhere to be staged is a 507: the request is well formed,
/// and the board has to be given room first.
fn staging_refusal(refusal: StagingRefusal) -> LegacyResponse {
    LegacyResponse::Error(StatusCode::INSUFFICIENT_STORAGE, refusal.to_string().into())
}

/// `local` and `sdcard` as [`flag`] reads them. Both set is the same 400
/// either caller already returned; nothing has been cancelled yet.
fn local_and_sdcard(query: &Query) -> LegacyResult<(bool, bool)> {
    let local = flag(query, "local")?;
    let sdcard = flag(query, "sdcard")?;
    if local && sdcard {
        return Err(LegacyResponse::bad_request(
            "`sdcard` and `local` cannot be combined",
        ));
    }
    Ok((local, sdcard))
}

/// Read a switch-like query parameter.
///
/// Absent is `false`. Present with an empty value, `1`, `true`, `yes` or `on`
/// (any case) is `true`, so a key-only `?skip_crc` -- which is how `tpi` sends
/// it -- keeps meaning what it always did. `0`, `false`, `no` and `off` are
/// `false`. Anything else is refused rather than guessed at: the web interface
/// sent `skip_crc=false` on every flash and was read as "skip", because the
/// old check only asked whether the key was there.
fn flag(query: &Query, name: &str) -> LegacyResult<bool> {
    let Some(value) = query.get(name) else {
        return Ok(false);
    };
    match value.to_ascii_lowercase().as_str() {
        "" | "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(LegacyResponse::bad_request(format!(
            "Invalid `{name}` value"
        ))),
    }
}

async fn create_data_transfer(query: &Query) -> LegacyResult<DataTransfer> {
    let root = Path::new(crate::app::sdcard_files::SDCARD_ROOT);
    let mounted = crate::app::upgrade_worker::is_mounted_or_false(root);
    create_data_transfer_in(query, root, mounted).await
}

/// A url the BMC should download: `http://` or `https://`, any case. Not just
/// a name starting with "http" -- `httpd.img` is a file.
fn is_url(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// Resolve `file` on the microSD card mounted at `root`, for `sdcard=1`.
///
/// `file` is the card-relative `path` that `GET /sdcard/files` hands out, and
/// goes through the same [`sdcard_files::resolve`] as the listing, so `..`
/// and symlinks leading out of the card are refused by the same rule. An
/// absolute path is refused here, because `resolve` would strip the slash and
/// read it as relative to the card, which is not what the caller wrote.
fn resolve_sdcard_file(root: &Path, mounted: bool, file: &str) -> LegacyResult<PathBuf> {
    use crate::app::sdcard_files::{self, SdCardError};

    // `/mnt/sdcard` exists as an empty directory when nothing is mounted on
    // it, so "the directory is there" does not mean the card is.
    if !mounted {
        return Err(LegacyResponse::bad_request(
            "the microSD card is not mounted",
        ));
    }
    if file.starts_with('/') {
        return Err(LegacyResponse::bad_request(
            "`file` must be a path relative to the microSD card, not an absolute path",
        ));
    }
    let resolved = sdcard_files::resolve(root, file).map_err(|err| match err {
        SdCardError::NotMounted => LegacyResponse::bad_request("the microSD card is not mounted"),
        SdCardError::OutsideRoot => {
            LegacyResponse::bad_request("`file` is outside the microSD card")
        }
        SdCardError::NotFound => {
            LegacyResponse::bad_request("`file` does not exist on the microSD card")
        }
        other => LegacyResponse::bad_request(format!("`file` could not be read: {other}")),
    })?;
    if !resolved.is_file() {
        return Err(LegacyResponse::bad_request(
            "`file` is not a file on the microSD card",
        ));
    }
    // A firmware upgrade stages its image under this directory on the card
    // and clears it first, which would truncate its own source.
    let staging = root
        .canonicalize()
        .map(|r| r.join(crate::app::upgrade_worker::UPGRADE_DIR_NAME));
    if staging
        .map(|dir| resolved.starts_with(dir))
        .unwrap_or(false)
    {
        return Err(LegacyResponse::bad_request(
            "`file` is in the firmware upgrade staging directory of the microSD card, \
             which an upgrade empties; copy it elsewhere on the card first",
        ));
    }
    Ok(resolved)
}

/// Where the image comes from. In order:
///
/// * `sdcard` -- `file` is a path on the microSD card, relative to it, as
///   listed by `GET /sdcard/files`. Confined to the card. Cannot be combined
///   with `local` or with a URL.
/// * `local` (key alone, or `1|true|yes|on`) -- `file` is an absolute path on the BMC. NOT confined: it reads
///   anything the daemon can. `tpi flash --local` uses it. `sdcard` is the
///   confined form for a client that is not a trusted operator's shell.
/// * `file` starting with `http://` or `https://` -- the BMC downloads it.
/// * otherwise the image is uploaded by the client, and `length` is required.
///
/// `sha256`, when given, is verified for every source as the bytes are read.
///
/// For `type=firmware`, an uploaded or downloaded image's name must be one
/// component of `[A-Za-z0-9._-]` ([`firmware_image_name`]): the upgrade worker
/// stages the image under that name and hands its path to `osupdate`. It is
/// checked here, before anything is written. A node flash streams the image
/// to the node and never uses the name as a path, so a name like
/// `image (1).img` stays accepted there.
///
/// [`firmware_image_name`]: crate::app::upgrade_worker::firmware_image_name
async fn create_data_transfer_in(
    query: &Query,
    sdcard_root: &Path,
    sdcard_mounted: bool,
) -> LegacyResult<DataTransfer> {
    let file = query.get("file").ok_or(LegacyResponse::bad_request(
        "Invalid `file` query parameter",
    ))?;

    let sha256 = try_map_sha256(query.get("sha256"))?;
    let (local, sdcard) = local_and_sdcard(query)?;
    let firmware = query.get("type").map(String::as_str) == Some("firmware");
    let check_name = |name: &str| -> LegacyResult<()> {
        if firmware {
            crate::app::upgrade_worker::firmware_image_name(name)
                .map_err(LegacyResponse::bad_request)?;
        }
        Ok(())
    };

    if sdcard {
        if is_url(file) {
            return Err(LegacyResponse::bad_request(
                "`sdcard` takes a path on the microSD card, not a url",
            ));
        }
        return Ok(DataTransfer::local(
            resolve_sdcard_file(sdcard_root, sdcard_mounted, file)?,
            sha256,
        ));
    }

    if local {
        return Ok(DataTransfer::local(PathBuf::from(file), sha256));
    }

    if is_url(file) {
        let url = reqwest::Url::parse(file).map_err(|e| {
            LegacyResponse::bad_request(format!(
                "{file} could not be parsed to a url object: {:#}",
                e
            ))
        })?;
        if firmware {
            let segment = url
                .path_segments()
                .and_then(|mut segments| segments.next_back())
                .filter(|segment| !segment.is_empty())
                .ok_or_else(|| LegacyResponse::bad_request("`file` url has no file name"))?;
            check_name(segment)?;
        }
        return Ok(DataTransfer::url(url, sha256).await?);
    }

    let size = query.get("length").ok_or((
        StatusCode::LENGTH_REQUIRED,
        "Invalid `length` query parameter",
    ))?;

    let size = u64::from_str(size)
        .map_err(|_| LegacyResponse::bad_request("`length` parameter is not a number"))?;

    check_name(file)?;

    Ok(DataTransfer::remote(PathBuf::from(file), size, 16, sha256))
}

pub fn try_map_sha256(value: Option<&String>) -> LegacyResult<Option<bytes::Bytes>> {
    let sha = if let Some(sha256) = value {
        let bytes = hex::decode(sha256)
            .map_err(|e| {
                LegacyResponse::bad_request(format!(
                    "`sha256` parameter contains invalid hex values: {}",
                    e
                ))
            })?
            .into();
        Some(bytes)
    } else {
        None
    };

    Ok(sha)
}

#[post("/upload/{handle}/cancel")]
async fn cancel_file_upload(ss: web::Data<StreamingDataService>) -> impl Responder {
    ss.cancel_all().await;
    HttpResponse::Ok().finish()
}

#[post("/upload/{handle}")]
async fn handle_file_upload(
    handle: web::Path<u32>,
    ss: web::Data<StreamingDataService>,
    mut payload: Multipart,
) -> impl Responder {
    let (sender, size) = ss.take_sender(*handle).await?;
    let Some(Ok(field)) = payload.next().await else {
        return Err(LegacyResponse::bad_request("Multipart form invalid"));
    };

    forward_upload(&ss, sender, size, field).await?;
    Ok(Null)
}

/// Forwards upload chunks until `size` bytes have been sent.
///
/// A chunk that would pass `size` is refused before it is sent, and the
/// transfer is cancelled. A body that ends short of `size` is cancelled too.
async fn forward_upload<S, E>(
    ss: &web::Data<StreamingDataService>,
    sender: tokio::sync::mpsc::Sender<bytes::Bytes>,
    size: u64,
    mut chunks: S,
) -> LegacyResult<()>
where
    S: futures::Stream<Item = Result<bytes::Bytes, E>> + Unpin,
{
    let mut bytes_send: u64 = 0;
    while let Some(Ok(chunk)) = chunks.next().await {
        let length = chunk.len() as u64;
        if bytes_send.saturating_add(length) > size {
            ss.cancel_all().await;
            return Err(LegacyResponse::bad_request(
                "the upload is longer than its declared length",
            ));
        }
        if sender.send(chunk).await.is_err() {
            return Err(return_transfer_error(ss.clone()).await.into());
        }

        bytes_send += length;
    }

    if bytes_send != size {
        ss.cancel_all().await;
        return Err(LegacyResponse::bad_request(format!(
            "missing {} bytes",
            format_size(size.saturating_sub(bytes_send), DECIMAL)
        )));
    }

    Ok(())
}

/// When the channel gets dropped, give the worker some time to shutdown so that the
/// actual error message can be bubbled up.
async fn return_transfer_error(ss: web::Data<StreamingDataService>) -> impl Into<LegacyResponse> {
    let msg = ss.try_get_error(Duration::from_secs(5)).await;
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        msg.unwrap_or("transfer canceled".to_string()),
    )
}

#[cfg(test)]
mod test {

    use super::*;

    fn archive_names(bytes: Vec<u8>) -> Vec<(String, tar::EntryType)> {
        let mut archive = tar::Archive::new(std::io::Cursor::new(bytes));
        archive
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.path().unwrap().to_string_lossy().into_owned(),
                    entry.header().entry_type(),
                )
            })
            .collect()
    }

    #[test]
    fn a_backup_omits_hashes_and_keys_and_keeps_links() {
        let root = tempfile::TempDir::with_prefix("overlay").unwrap();
        let etc = root.path().join("etc");
        let certs = etc.join("ssl/certs");
        let private = etc.join("ssl/private");
        let ssh = etc.join("ssh");
        let dropbear = etc.join("dropbear");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::create_dir_all(&private).unwrap();
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(&dropbear).unwrap();
        for secret in ["shadow", "shadow-", "gshadow", "gshadow-"] {
            std::fs::write(etc.join(secret), "secret").unwrap();
        }
        std::fs::write(certs.join("bmcd_key.pem"), "key").unwrap();
        std::fs::write(certs.join("bmcd_cert.pem"), "cert").unwrap();
        std::fs::write(private.join("server.key"), "key").unwrap();
        std::fs::write(etc.join("hostname"), "bmc").unwrap();
        // The host keys stay on the board; the rest of their directories goes.
        for host in [
            "ssh_host_ed25519_key",
            "ssh_host_ed25519_key.pub",
            "ssh_host_rsa_key",
        ] {
            std::fs::write(ssh.join(host), "host").unwrap();
        }
        std::fs::write(ssh.join("sshd_config"), "Port 22").unwrap();
        let home_ssh = root.path().join("root/.ssh");
        std::fs::create_dir_all(&home_ssh).unwrap();
        std::fs::write(home_ssh.join("id_ed25519"), "private").unwrap();
        std::fs::write(home_ssh.join("id_ed25519.pub"), "public").unwrap();
        std::fs::write(home_ssh.join("config"), "Host *").unwrap();
        std::fs::write(home_ssh.join("authorized_keys"), "ssh-ed25519 A").unwrap();
        std::fs::write(home_ssh.join("known_hosts"), "host").unwrap();
        std::fs::write(root.path().join("root/.ash_history"), "history").unwrap();
        std::fs::write(root.path().join("root/.bash_history"), "history").unwrap();
        std::fs::write(root.path().join("root/.zsh_history"), "history").unwrap();
        // Case and the backup names a shell actually writes. A file that only
        // contains the substring stays.
        let hist = root.path().join("home/hist");
        std::fs::create_dir_all(&hist).unwrap();
        std::fs::write(hist.join(".Bash_history"), "history").unwrap();
        for name in [
            ".ash_history.bak",
            ".ash_history~",
            ".bash_history.bak",
            ".bash_history~",
            ".zsh_history.bak",
            ".zsh_history~",
        ] {
            std::fs::write(hist.join(name), "history").unwrap();
        }
        std::fs::write(hist.join("history"), "notes").unwrap();
        std::fs::write(hist.join(".bash_history.old"), "notes").unwrap();
        let id_case = root.path().join("home/idcase/.ssh");
        let dir_case = root.path().join("home/dircase/.SSH");
        std::fs::create_dir_all(&id_case).unwrap();
        std::fs::create_dir_all(&dir_case).unwrap();
        std::fs::write(id_case.join("ID_ed25519"), "private").unwrap();
        std::fs::write(id_case.join("known_hosts"), "host").unwrap();
        std::fs::write(dir_case.join("id_ed25519"), "private").unwrap();
        std::fs::write(dir_case.join("config"), "Host *").unwrap();
        // `.ssh` is a symlink at a directory that is also in the tree. The
        // keys there must not be archived under that other name; config stays.
        let operator = root.path().join("home/operator");
        std::fs::create_dir_all(&operator).unwrap();
        std::fs::write(operator.join("id_ed25519"), "private").unwrap();
        std::fs::write(operator.join("id_ed25519.pub"), "public").unwrap();
        std::fs::write(operator.join("config"), "Host *").unwrap();
        std::fs::write(operator.join("authorized_keys"), "ssh-ed25519 A").unwrap();
        std::fs::write(operator.join("known_hosts"), "host").unwrap();
        std::fs::create_dir_all(root.path().join("home/user")).unwrap();
        std::os::unix::fs::symlink("../operator", root.path().join("home/user/.ssh")).unwrap();
        // The same with an absolute target, which on the board is a path from
        // the overlay's own root.
        let absolute = root.path().join("home/absolute");
        std::fs::create_dir_all(&absolute).unwrap();
        std::fs::write(absolute.join("id_ed25519"), "private").unwrap();
        std::fs::write(absolute.join("config"), "Host *").unwrap();
        std::fs::create_dir_all(root.path().join("home/linked")).unwrap();
        std::os::unix::fs::symlink("/home/absolute", root.path().join("home/linked/.ssh")).unwrap();
        // A target below something that is not a directory is not an error.
        std::fs::create_dir_all(root.path().join("home/broken")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname/x", root.path().join("home/broken/.ssh"))
            .unwrap();
        // And a link straight at a key file, not a directory.
        std::fs::write(root.path().join("home/id_ed25519"), "private").unwrap();
        std::fs::create_dir_all(root.path().join("home/loose")).unwrap();
        std::os::unix::fs::symlink("../id_ed25519", root.path().join("home/loose/.ssh")).unwrap();
        std::fs::write(dropbear.join("dropbear_ed25519_host_key"), "host").unwrap();
        std::fs::write(dropbear.join("dropbear.conf"), "conf").unwrap();
        // A link to a secret outside the overlay is stored as a link, not
        // followed into the archive. A `.ssh` link to the outside is omitted
        // rather than followed.
        std::os::unix::fs::symlink("/etc/passwd", etc.join("localtime")).unwrap();
        let outside = tempfile::TempDir::with_prefix("overlay-outside").unwrap();
        std::fs::write(outside.path().join("id_ed25519"), "outside").unwrap();
        std::fs::create_dir_all(root.path().join("home/escape")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("home/escape/.ssh")).unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        append_tree(&mut builder, root.path()).unwrap();
        let names = archive_names(builder.into_inner().unwrap());

        for kept in [
            "etc/hostname",
            "etc/ssh/sshd_config",
            "root/.ssh/config",
            "root/.ssh/authorized_keys",
            "root/.ssh/known_hosts",
            "home/dircase/.SSH/config",
            "home/idcase/.ssh/known_hosts",
            "home/operator/config",
            "home/absolute/config",
            "home/operator/authorized_keys",
            "home/operator/known_hosts",
            "home/hist/history",
            "home/hist/.bash_history.old",
        ] {
            assert!(
                names.iter().any(|(name, _)| name == kept),
                "{kept} should stay, archive was {names:?}"
            );
        }
        assert!(names
            .iter()
            .any(|(n, t)| n == "etc/localtime" && *t == tar::EntryType::Symlink));
        for secret in [
            "root/.ssh/id_ed25519",
            "root/.ssh/id_ed25519.pub",
            "home/idcase/.ssh/ID_ed25519",
            "home/dircase/.SSH/id_ed25519",
            "root/.ash_history",
            "root/.bash_history",
            "root/.zsh_history",
            "home/hist/.Bash_history",
            "home/hist/.ash_history.bak",
            "home/hist/.ash_history~",
            "home/hist/.bash_history.bak",
            "home/hist/.bash_history~",
            "home/hist/.zsh_history.bak",
            "home/hist/.zsh_history~",
            "home/user/.ssh",
            "home/operator/id_ed25519",
            "home/operator/id_ed25519.pub",
            "home/absolute/id_ed25519",
            "home/linked/.ssh",
            "home/id_ed25519",
            "home/loose/.ssh",
            "home/escape/.ssh",
            "home/escape/.ssh/id_ed25519",
        ] {
            assert!(
                !names.iter().any(|(name, _)| name == secret),
                "{secret} was archived"
            );
        }
        for (name, _) in &names {
            assert!(!name.contains("shadow"), "{name}");
            assert!(!name.ends_with(".pem"), "{name}");
            assert!(
                !name.contains("key") || name.ends_with("/authorized_keys"),
                "{name}"
            );
            assert!(!name.contains("ssh_host_"), "{name}");
            assert!(!name.starts_with("etc/dropbear/"), "{name}");
            let lower = name.to_ascii_lowercase();
            let bits: Vec<&str> = lower.split('/').collect();
            assert!(
                !bits
                    .windows(2)
                    .any(|pair| pair[0] == ".ssh" && pair[1].starts_with("id_")),
                "{name}"
            );
            if let Some(base) = bits.last() {
                for stem in [".ash_history", ".bash_history", ".zsh_history"] {
                    if let Some(rest) = base.strip_prefix(stem) {
                        assert!(!rest.is_empty() && rest != ".bak" && rest != "~", "{name}");
                    }
                }
            }
        }
    }

    /// Keys that are reached through links a person can make by hand, and that
    /// cutting the path up as text does not find.
    #[test]
    fn a_backup_finds_keys_behind_links() {
        use std::os::unix::fs::symlink;
        type Links = &'static [(&'static str, &'static str)];
        let cases: &[(&str, Links, &str)] = &[
            (
                "a link in the middle of the target",
                &[("root/.ssh", "/data/keys"), ("data", "/home/operator")],
                "home/operator/keys/id_ed25519",
            ),
            (
                "more .. than there are directories",
                &[("root/.ssh", "../../home/operator")],
                "home/operator/id_ed25519",
            ),
            (
                ".. after a link is the parent of where the link goes",
                &[("root/.ssh", "/data/../operator"), ("data", "/home/other")],
                "home/operator/id_ed25519",
            ),
            (
                "through a directory that only the image has",
                &[("root/.ssh", "/usr/../home/operator")],
                "home/operator/id_ed25519",
            ),
            (
                "an id_ link in a real .ssh",
                &[("root/.ssh/id_ed25519", "/data/board-key")],
                "data/board-key",
            ),
            (
                "an id_ link in a linked .ssh, through another link",
                &[
                    ("root/.ssh", "/home/operator"),
                    ("home/operator/id_ed25519", "../../data/current"),
                    ("data/current", "board-key"),
                ],
                "data/board-key",
            ),
        ];
        for (what, links, key) in cases {
            let root = tempfile::TempDir::with_prefix("overlay-links").unwrap();
            let make_parent = |path: &str| {
                let path = root.path().join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                path
            };
            std::fs::create_dir_all(root.path().join("home/other")).unwrap();
            std::fs::write(make_parent(key), "private").unwrap();
            std::fs::write(make_parent(key).with_file_name("config"), "Host *").unwrap();
            for (link, target) in *links {
                symlink(target, make_parent(link)).unwrap();
            }
            // A circle and a dangling link are not an error.
            symlink("loop-b", make_parent("home/other/loop-a")).unwrap();
            symlink("loop-a", make_parent("home/other/loop-b")).unwrap();
            symlink("loop-a", make_parent("home/other/.ssh")).unwrap();
            symlink("nowhere/keys", make_parent("home/dangling/.ssh")).unwrap();

            let mut builder = tar::Builder::new(Vec::new());
            append_tree(&mut builder, root.path()).unwrap();
            let names = archive_names(builder.into_inner().unwrap());
            assert!(
                !names.iter().any(|(name, _)| name == key),
                "{what}: {key} was archived"
            );
            let beside = Path::new(key).with_file_name("config");
            assert!(
                names.iter().any(|(name, _)| Path::new(name) == beside),
                "{what}: {beside:?} should stay"
            );
        }
    }

    #[test]
    fn backup_secrets_match_case_and_history_suffixes_only() {
        assert!(is_backup_secret(Path::new("root/.SSH/id_ed25519")));
        assert!(is_backup_secret(Path::new("root/.ssh/ID_ed25519")));
        assert!(is_backup_secret(Path::new("root/.ssh/ID_ed25519.pub")));
        assert!(is_backup_secret(Path::new(".Bash_history")));
        assert!(is_backup_secret(Path::new("root/.ash_history.bak")));
        assert!(is_backup_secret(Path::new("root/.bash_history~")));
        assert!(is_backup_secret(Path::new("root/.ZSH_HISTORY.BAK")));
        assert!(is_backup_secret(Path::new("link/.ssh/id_ed25519")));
        assert!(!is_backup_secret(Path::new("root/history")));
        assert!(!is_backup_secret(Path::new("root/.bash_history.old")));
        assert!(!is_backup_secret(Path::new("root/my.bash_history")));
        assert!(!is_backup_secret(Path::new("root/.ssh/authorized_keys")));
        assert!(!is_backup_secret(Path::new("root/.ssh/config")));
        assert!(!is_backup_secret(Path::new("root/.ssh/known_hosts")));
        assert!(!is_backup_secret(Path::new("root/.SSH/config")));
        assert!(!is_backup_secret(Path::new("id_ed25519")));
    }

    /// A link is resolved inside the overlay only, however many `..` it has:
    /// the machine this runs on has an `/etc`, and it is not looked at.
    #[test]
    fn a_backup_link_never_leaves_the_overlay() {
        let root = tempfile::TempDir::with_prefix("overlay-root").unwrap();
        std::fs::create_dir_all(root.path().join("home")).unwrap();
        let link = Path::new("home/.ssh");
        std::os::unix::fs::symlink("../../../../../../../../etc", root.path().join(link)).unwrap();
        assert_eq!(resolve_link(root.path(), link).unwrap(), None);
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        assert_eq!(
            resolve_link(root.path(), link).unwrap(),
            Some((PathBuf::from("etc"), true))
        );
    }

    #[tokio::test]
    async fn a_backup_that_fails_ends_the_stream_with_an_error() {
        let stream = backup_stream(PathBuf::from("/nonexistent/overlay/upper"));
        let items: Vec<_> = stream.collect().await;
        assert!(
            matches!(items.last(), Some(Err(_))),
            "a failed backup must not end like a complete one"
        );
    }

    #[tokio::test]
    async fn a_backup_that_succeeds_is_a_complete_gzip() {
        let root = tempfile::TempDir::with_prefix("overlay-ok").unwrap();
        std::fs::write(root.path().join("hostname"), "bmc").unwrap();
        let items: Vec<_> = backup_stream(root.path().to_path_buf()).collect().await;
        let mut gz = Vec::new();
        for item in items {
            gz.extend_from_slice(&item.expect("no error in a good backup"));
        }
        let mut tar_bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(
            &mut async_compression::tokio::bufread::GzipDecoder::new(&gz[..]),
            &mut tar_bytes,
        )
        .await
        .expect("a finished gzip stream");
        let names = archive_names(tar_bytes);
        assert!(names.iter().any(|(n, _)| n == "hostname"));
    }

    /// The overlay holds `/run/initctl`, a fifo. The tar crate writes a fifo
    /// under the path it is given, not under the archive name, and an absolute
    /// path makes it refuse. The backup then stops after the gzip header.
    #[cfg(unix)]
    #[test]
    fn a_backup_stores_a_fifo_under_its_relative_name() {
        let root = tempfile::TempDir::with_prefix("overlay-fifo").unwrap();
        std::fs::create_dir(root.path().join("run")).unwrap();
        nix::unistd::mkfifo(
            &root.path().join("run/initctl"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        std::fs::write(root.path().join("hostname"), "bmc").unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        append_tree(&mut builder, root.path()).unwrap();
        let names = archive_names(builder.into_inner().unwrap());
        assert!(
            names
                .iter()
                .any(|(n, t)| n == "run/initctl" && *t == tar::EntryType::Fifo),
            "{names:?}"
        );
        assert!(names.iter().any(|(n, _)| n == "hostname"));
        assert!(names.iter().all(|(n, _)| !n.starts_with('/')), "{names:?}");
    }

    fn q(pairs: &[(&str, &str)]) -> Query {
        web::Query(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    fn err_status(result: LegacyResult<DataTransfer>) -> (StatusCode, String) {
        match result {
            Err(LegacyResponse::Error(status, msg)) => (status, msg.into_owned()),
            Err(_) => panic!("expected an error response"),
            Ok(t) => panic!("expected a refusal, got {t:?}"),
        }
    }

    /// A card laid out in a fresh directory: `images/os.img`, `images/dir/`,
    /// and `escape` -> a file outside the card.
    fn card(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("bmcd-sdflash-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("card");
        std::fs::create_dir_all(root.join("images/dir")).unwrap();
        std::fs::write(root.join("images/os.img"), b"image").unwrap();
        std::fs::write(root.join("httpd.img"), b"image").unwrap();
        std::fs::create_dir_all(root.join("os_upgrade")).unwrap();
        std::fs::write(root.join("os_upgrade/staged.img"), b"image").unwrap();
        std::fs::write(base.join("secret"), b"secret").unwrap();
        std::os::unix::fs::symlink(base.join("secret"), root.join("escape")).unwrap();
        (base, root)
    }

    #[tokio::test]
    async fn sdcard_flash_resolves_under_the_card_root() {
        let (base, root) = card("ok");
        let query = q(&[("file", "images/os.img"), ("sdcard", "1")]);
        match create_data_transfer_in(&query, &root, true).await {
            Ok(DataTransfer::Local { path, .. }) => {
                assert_eq!(path, root.canonicalize().unwrap().join("images/os.img"));
            }
            other => panic!("expected a local transfer, got {other:?}"),
        }
        // the key alone, empty value, means the same
        let query = q(&[("file", "images/os.img"), ("sdcard", "")]);
        assert!(matches!(
            create_data_transfer_in(&query, &root, true).await,
            Ok(DataTransfer::Local { .. })
        ));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn sdcard_flash_refuses_what_is_not_a_file_on_the_card() {
        let (base, root) = card("refuse");
        for file in [
            "../secret",
            "images/../../secret",
            "/etc/passwd",
            "escape",
            "images/dir",
            "images",
            "",
            "missing.img",
        ] {
            let query = q(&[("file", file), ("sdcard", "1")]);
            let (status, msg) = err_status(create_data_transfer_in(&query, &root, true).await);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{file:?}: {msg}");
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn sdcard_flash_with_no_card_is_refused() {
        let missing = std::env::temp_dir().join("bmcd-sdflash-no-such-card");
        let query = q(&[("file", "os.img"), ("sdcard", "1")]);
        let (status, msg) = err_status(create_data_transfer_in(&query, &missing, false).await);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.contains("not mounted"), "{msg}");
    }

    #[tokio::test]
    async fn sdcard_cannot_be_combined_with_local_or_a_url() {
        let (base, root) = card("combine");
        for pairs in [
            vec![("file", "images/os.img"), ("sdcard", "1"), ("local", "")],
            vec![("file", "http://example.com/os.img"), ("sdcard", "1")],
        ] {
            let (status, _) = err_status(create_data_transfer_in(&q(&pairs), &root, true).await);
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn a_file_named_like_http_is_a_file_and_the_staging_dir_is_refused() {
        let (base, root) = card("names");
        let query = q(&[("file", "httpd.img"), ("sdcard", "1")]);
        assert!(matches!(
            create_data_transfer_in(&query, &root, true).await,
            Ok(DataTransfer::Local { .. })
        ));
        for url in ["http://x/os.img", "HTTPS://x/os.img"] {
            let query = q(&[("file", url), ("sdcard", "1")]);
            let (status, _) = err_status(create_data_transfer_in(&query, &root, true).await);
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let query = q(&[("file", "os_upgrade/staged.img"), ("sdcard", "1")]);
        let (status, msg) = err_status(create_data_transfer_in(&query, &root, true).await);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.contains("staging"), "{msg}");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn an_existing_but_unmounted_card_is_refused() {
        let (base, root) = card("unmounted");
        let query = q(&[("file", "images/os.img"), ("sdcard", "1")]);
        let (status, msg) = err_status(create_data_transfer_in(&query, &root, false).await);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(msg.contains("not mounted"), "{msg}");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn local_zero_is_not_local() {
        let (base, root) = card("local0");
        // sdcard with local=0 is not a combination
        let query = q(&[("file", "images/os.img"), ("sdcard", "1"), ("local", "0")]);
        assert!(matches!(
            create_data_transfer_in(&query, &root, true).await,
            Ok(DataTransfer::Local { .. })
        ));
        // without sdcard, local=0 falls through to the upload branch: no length
        let query = q(&[("file", "/etc/passwd"), ("local", "0")]);
        let (status, _) = err_status(create_data_transfer_in(&query, &root, true).await);
        assert_eq!(status, StatusCode::LENGTH_REQUIRED);
        std::fs::remove_dir_all(base).unwrap();
    }

    async fn read_all(mut t: DataTransfer) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut reader = t.reader().await.unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await?;
        Ok(out)
    }

    #[tokio::test]
    async fn sha256_is_verified_for_sdcard_and_local() {
        use sha2::{Digest, Sha256};
        let (base, root) = card("sha");
        let good = hex::encode(Sha256::digest(b"image"));
        let bad = hex::encode(Sha256::digest(b"other"));
        let local_path = root.join("images/os.img").to_string_lossy().into_owned();
        let sdcard = |sha: &str| q(&[("file", "images/os.img"), ("sdcard", "1"), ("sha256", sha)]);
        let local = |sha: &str| {
            q(&[
                ("file", local_path.as_str()),
                ("local", ""),
                ("sha256", sha),
            ])
        };

        for (query, label) in [(sdcard(&good), "sdcard"), (local(&good), "local")] {
            let t = create_data_transfer_in(&query, &root, true).await.unwrap();
            assert_eq!(read_all(t).await.unwrap(), b"image", "{label}");
        }
        for (query, label) in [(sdcard(&bad), "sdcard"), (local(&bad), "local")] {
            let t = create_data_transfer_in(&query, &root, true).await.unwrap();
            assert!(
                read_all(t).await.is_err(),
                "{label}: wrong digest must fail"
            );
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn an_upload_file_name_must_be_one_safe_component() {
        let root = Path::new("/nonexistent");
        for file in [
            "/tmp/bmcd-traversal-test",
            "a$(id)",
            "a;id",
            "..",
            "dir/img.tpu",
            "",
        ] {
            let query = q(&[("type", "firmware"), ("file", file), ("length", "1")]);
            let (status, _) = err_status(create_data_transfer_in(&query, root, false).await);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{file}");
        }
        let query = q(&[
            ("type", "firmware"),
            ("file", "tp2-bmc-firmware-ota-v2.52.0.tpu"),
            ("length", "1"),
        ]);
        match create_data_transfer_in(&query, root, false).await {
            Ok(transfer) => assert_eq!(
                transfer.file_name().unwrap(),
                "tp2-bmc-firmware-ota-v2.52.0.tpu"
            ),
            other => panic!("expected a remote transfer, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_url_file_name_with_shell_characters_is_refused_before_fetch() {
        let query = q(&[
            ("type", "firmware"),
            ("file", "https://example.invalid/a$(id)"),
        ]);
        let (status, _) =
            err_status(create_data_transfer_in(&query, Path::new("/nonexistent"), false).await);
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_node_flash_name_is_not_held_to_the_firmware_rule() {
        let root = Path::new("/nonexistent");
        let query = q(&[
            ("type", "flash"),
            ("node", "1"),
            ("file", "image (1).img"),
            ("length", "1"),
        ]);
        match create_data_transfer_in(&query, root, false).await {
            Ok(transfer) => assert_eq!(transfer.file_name().unwrap(), "image (1).img"),
            other => panic!("expected a remote transfer, got {other:?}"),
        }
        for file in ["dir/img.tpu", "a$(id).tpu"] {
            let query = q(&[("type", "firmware"), ("file", file), ("length", "1")]);
            let (status, _) = err_status(create_data_transfer_in(&query, root, false).await);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{file}");
        }
    }

    #[tokio::test]
    async fn local_stays_unconfined() {
        let query = q(&[("file", "/etc/passwd"), ("local", "")]);
        match create_data_transfer_in(&query, Path::new("/nonexistent"), false).await {
            Ok(DataTransfer::Local { path, .. }) => assert_eq!(path, PathBuf::from("/etc/passwd")),
            other => panic!("expected a local transfer, got {other:?}"),
        }
    }

    #[test]
    fn skip_crc_is_read_by_value_not_by_presence() {
        for pairs in [vec![], vec![("skip_crc", "false")], vec![("skip_crc", "0")]] {
            assert!(!flag(&q(&pairs), "skip_crc").unwrap(), "{pairs:?}");
        }
        for v in ["", "true", "1", "TRUE", "yes", "On"] {
            assert!(flag(&q(&[("skip_crc", v)]), "skip_crc").unwrap(), "{v:?}");
        }
        for v in ["no", "OFF", "False"] {
            assert!(!flag(&q(&[("skip_crc", v)]), "skip_crc").unwrap(), "{v:?}");
        }
        match flag(&q(&[("skip_crc", "maybe")]), "skip_crc") {
            Err(LegacyResponse::Error(status, msg)) => {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(msg, "Invalid `skip_crc` value");
            }
            _ => panic!("expected a refusal"),
        }
    }
    use crate::app::thermal_info::{Cooler, Thermal, ThermalSensor, Trip};

    #[test]
    fn buildroot_release_prefers_the_buildroot_key() {
        let os_release = HashMap::from([
            (
                "PRETTY_NAME".to_string(),
                "\"Turing Pi v2.2.0\"".to_string(),
            ),
            (
                "BUILDROOT_VERSION".to_string(),
                "\"2025.02.17\"".to_string(),
            ),
        ]);
        assert_eq!(
            crate::app::bmc_info::buildroot_release(&os_release),
            Some("2025.02.17".to_string())
        );
    }

    #[test]
    fn buildroot_release_falls_back_to_the_pretty_name() {
        let os_release = HashMap::from([(
            "PRETTY_NAME".to_string(),
            "\"Turing Pi v2.2.0\"".to_string(),
        )]);
        assert_eq!(
            crate::app::bmc_info::buildroot_release(&os_release),
            Some("Turing Pi v2.2.0".to_string())
        );
        assert_eq!(
            crate::app::bmc_info::buildroot_release(&HashMap::new()),
            None
        );
    }

    #[test]
    fn eeprom_fields_lose_their_padding() {
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("XZCT250200139\0\0\0".to_string()),
            Some("XZCT250200139".to_string())
        );
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("TuringPi2\0\0\0\0\0\0\0".to_string()),
            Some("TuringPi2".to_string())
        );
        // never programmed: all NUL, or an erased EEPROM read as 0xff
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("\0".repeat(16)),
            None
        );
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("\u{fffd}".repeat(16)),
            None
        );
    }

    #[test]
    fn an_unprogrammed_eeprom_has_no_model_and_no_revision() {
        // 16 bytes of 0xff, as `from_utf8_lossy` hands them over: what
        // `tpi about` showed as `board ����`.
        let erased = String::from_utf8_lossy(&[0xffu8; 16]).to_string();
        assert_eq!(crate::app::bmc_info::trim_eeprom_field(erased), None);
        // 0xffff in the version field
        assert_eq!(
            crate::app::bmc_info::clean_board_revision("v31.31.63".to_string()),
            ""
        );
        assert_eq!(
            crate::app::bmc_info::clean_board_revision("v0.0.0".to_string()),
            ""
        );
        assert_eq!(
            crate::app::bmc_info::clean_board_revision("v2.5.2".to_string()),
            "v2.5.2"
        );
    }

    #[test]
    fn a_model_is_text_up_to_its_first_nul() {
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("Turing Pi 2\0\0\0\0\0".to_string()),
            Some("Turing Pi 2".to_string())
        );
        // padding that is not NUL is trimmed too
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("  TuringPi2 \u{fffd}\u{fffd}".to_string()),
            Some("TuringPi2".to_string())
        );
        // bytes left behind after the text are not part of it
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("TuringPi2\0\u{fffd}\u{fffd}".to_string()),
            Some("TuringPi2".to_string())
        );
        // noise inside the text: not a name
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("Tur\u{fffd}ng".to_string()),
            None
        );
        assert_eq!(
            crate::app::bmc_info::trim_eeprom_field("Tur\x07ng".to_string()),
            None
        );
    }

    use crate::app::firmware_info::{FirmwareSlots, Promotion, Slot, StagedImage};

    /// The exact bytes `opt=get&type=firmware_slots` puts on the wire for the
    /// board as it reads today: `rootfs` running out of volume 1 with an
    /// image of 37019648 bytes, `rootfs_prev` waiting in volume 3, nothing
    /// staged. `firmware_info`'s own tests cover the read that produces this
    /// value; this one pins the shape a client sees.
    ///
    /// The keys are sorted rather than declaration-ordered because
    /// `LegacyResponse` carries its body as a `serde_json::Value` and
    /// serde_json's `preserve_order` feature is off, so every endpoint in
    /// this daemon answers with sorted keys.
    #[actix_web::test]
    async fn firmware_slots_answer_with_both_volumes() {
        let slots = FirmwareSlots {
            present: true,
            running: Some(Slot {
                volume: "rootfs".to_string(),
                volume_id: 1,
                size_bytes: Some(37019648),
                version: Some("v2.2.0-unstable-hive.5".to_string()),
            }),
            rollback: Some(Slot {
                volume: "rootfs_prev".to_string(),
                volume_id: 3,
                size_bytes: Some(37011456),
                version: None,
            }),
            update_staged: Some(false),
            nextboot: None,
            last_promotion: Some(Promotion {
                timestamp: "Mon Sep  7 19:30:22 UTC 2026".to_string(),
                message: "switch ports present: node1 node2 node3 node4".to_string(),
            }),
            promotion_history: None,
            staged: Some(StagedImage {
                version: Some("v2.4.0".to_string()),
                sha256: Some("00707f1f".to_string()),
                staged_at: Some("2026-09-08T03:03:30Z".to_string()),
                source: Some("tpi-selfupdate".to_string()),
                file: None,
            }),
        };

        let response = HttpResponse::from(LegacyResponse::from(json!(slots)));
        assert_eq!(response.status(), StatusCode::OK);

        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            concat!(
                r#"{"response":[{"result":{"#,
                r#""last_promotion":{"message":"switch ports present: node1 node2 node3 node4","#,
                r#""timestamp":"Mon Sep  7 19:30:22 UTC 2026"},"#,
                r#""nextboot":null,"present":true,"#,
                r#""rollback":{"size_bytes":37011456,"version":null,"volume":"rootfs_prev","volume_id":3},"#,
                r#""running":{"size_bytes":37019648,"version":"v2.2.0-unstable-hive.5","volume":"rootfs","volume_id":1},"#,
                r#""staged":{"file":null,"sha256":"00707f1f","source":"tpi-selfupdate","#,
                r#""staged_at":"2026-09-08T03:03:30Z","version":"v2.4.0"},"#,
                r#""update_staged":false"#,
                r#"}}]}"#,
            )
        );
    }

    /// A board with no UBI, no `fw_printenv` and no promotion log -- an older
    /// firmware, or a board that boots from something else entirely. 200 and
    /// nulls, never a 500, and never an invented slot: `update_staged` is
    /// null rather than false because "no update is staged" and "the U-Boot
    /// environment could not be read" are different answers.
    #[actix_web::test]
    async fn firmware_slots_answer_200_when_there_is_no_ubi() {
        let slots = FirmwareSlots {
            present: false,
            running: None,
            rollback: None,
            update_staged: None,
            nextboot: None,
            last_promotion: None,
            promotion_history: None,
            staged: None,
        };

        let response = HttpResponse::from(LegacyResponse::from(json!(slots)));
        assert_eq!(response.status(), StatusCode::OK);

        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            concat!(
                r#"{"response":[{"result":{"last_promotion":null,"nextboot":null,"#,
                r#""present":false,"rollback":null,"running":null,"staged":null,"#,
                r#""update_staged":null}}]}"#,
            )
        );
    }

    use crate::app::health_info::{Clock, Health, Load, Memory, Nand, Rtc};

    /// The exact bytes `opt=get&type=health` puts on the wire. The uptime,
    /// the memory total and the four NAND counts are the board's own numbers;
    /// the rest is shaped like it. `health_info`'s tests cover the reads that
    /// produce this value.
    ///
    /// Worth seeing before writing a client: a microsecond offset comes out
    /// as `-3.077e-6`. serde_json prints the shortest round-trip form of an
    /// `f64`, which for small magnitudes is scientific notation -- valid
    /// JSON, and not what a hand-written parser always expects.
    #[actix_web::test]
    async fn health_answers_with_the_boards_condition() {
        let health = Health {
            uptime_seconds: Some(172.43),
            load: Load {
                present: true,
                one_minute: Some(0.08),
                five_minutes: Some(0.03),
                fifteen_minutes: Some(0.01),
            },
            memory: Memory {
                present: true,
                total_bytes: Some(121634816),
                free_bytes: Some(20971520),
                available_bytes: Some(62914560),
                self_resident_bytes: Some(9_437_184),
                self_threads: Some(9),
            },
            nand: Nand {
                present: true,
                total_eraseblocks: Some(2040),
                available_eraseblocks: Some(5),
                bad_eraseblocks: Some(0),
                reserved_eraseblocks: Some(40),
                eraseblock_size_bytes: Some(126976),
                available_bytes: Some(634880),
            },
            clock: Clock {
                rtc: vec![
                    Rtc {
                        device: "rtc0".to_string(),
                        name: Some("sun6i-rtc".to_string()),
                    },
                    Rtc {
                        device: "rtc1".to_string(),
                        name: Some("pcf8563".to_string()),
                    },
                ],
                synchronised: Some(true),
                source: Some("192.0.2.1".to_string()),
                stratum: Some(3),
                offset_seconds: Some(-0.000003077),
                measured_by: Some("chronyc tracking".to_string()),
            },
        };

        let response = HttpResponse::from(LegacyResponse::from(json!(health)));
        assert_eq!(response.status(), StatusCode::OK);

        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            concat!(
                r#"{"response":[{"result":{"#,
                r#""clock":{"measured_by":"chronyc tracking","offset_seconds":-3.077e-6,"#,
                r#""rtc":[{"device":"rtc0","name":"sun6i-rtc"},{"device":"rtc1","name":"pcf8563"}],"#,
                r#""source":"192.0.2.1","stratum":3,"synchronised":true},"#,
                r#""load":{"fifteen_minutes":0.01,"five_minutes":0.03,"one_minute":0.08,"present":true},"#,
                r#""memory":{"available_bytes":62914560,"free_bytes":20971520,"present":true,"self_resident_bytes":9437184,"self_threads":9,"total_bytes":121634816},"#,
                r#""nand":{"available_bytes":634880,"available_eraseblocks":5,"bad_eraseblocks":0,"#,
                r#""eraseblock_size_bytes":126976,"present":true,"reserved_eraseblocks":40,"total_eraseblocks":2040},"#,
                r#""uptime_seconds":172.43"#,
                r#"}}]}"#,
            )
        );
    }

    /// A board that can answer none of it: no `/proc` readings, no UBI, no
    /// RTC, no chrony. 200 and a field-by-field "not there", never a 500 and
    /// never a zero that would read as a measurement.
    #[actix_web::test]
    async fn health_answers_200_when_nothing_can_be_read() {
        let health = Health {
            uptime_seconds: None,
            load: Load {
                present: false,
                one_minute: None,
                five_minutes: None,
                fifteen_minutes: None,
            },
            memory: Memory {
                present: false,
                total_bytes: None,
                free_bytes: None,
                available_bytes: None,
                self_resident_bytes: None,
                self_threads: Some(9),
            },
            nand: Nand {
                present: false,
                total_eraseblocks: None,
                available_eraseblocks: None,
                bad_eraseblocks: None,
                reserved_eraseblocks: None,
                eraseblock_size_bytes: None,
                available_bytes: None,
            },
            clock: Clock {
                rtc: Vec::new(),
                synchronised: None,
                source: None,
                stratum: None,
                offset_seconds: None,
                measured_by: None,
            },
        };

        let response = HttpResponse::from(LegacyResponse::from(json!(health)));
        assert_eq!(response.status(), StatusCode::OK);

        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            concat!(
                r#"{"response":[{"result":{"clock":{"measured_by":null,"offset_seconds":null,"rtc":[],"#,
                r#""source":null,"stratum":null,"synchronised":null},"#,
                r#""load":{"fifteen_minutes":null,"five_minutes":null,"one_minute":null,"present":false},"#,
                r#""memory":{"available_bytes":null,"free_bytes":null,"present":false,"self_resident_bytes":null,"self_threads":9,"total_bytes":null},"#,
                r#""nand":{"available_bytes":null,"available_eraseblocks":null,"bad_eraseblocks":null,"#,
                r#""eraseblock_size_bytes":null,"present":false,"reserved_eraseblocks":null,"total_eraseblocks":null},"#,
                r#""uptime_seconds":null}}]}"#,
            )
        );
    }

    #[actix_web::test]
    async fn test_node_info() {
        let json = serde_json::json! {
            {
                "Node1": {
                    "module_name": "Raspberry Pi CM4"
                },
                "Node2": {
                    "uart_baud": 1500000
                },
                "Node3": {
                    "name": "New jeston"
                }
            }
        };
        let infos: HashMap<NodeId, NodeInfoUpdate> = serde_json::from_value(json).unwrap();
        assert_eq!(infos[&NodeId::Node2].uart_baud, Some(Some(1_500_000)));
        assert_eq!(infos[&NodeId::Node1].uart_baud, None);
    }

    /// The exact bytes `opt=get&type=thermal` puts on the wire, for the board
    /// as it reads today: the SoC sensor at 52539 millidegrees, and the fan
    /// the kernel drives from it on step 4 of 6 with the duty behind each of
    /// those steps out of the board's device tree. `thermal_info`'s own tests
    /// assert that sysfs and that device tree read back as this `Thermal`, so
    /// between them the chain from the files to the response body is covered.
    ///
    /// The keys come out sorted rather than in the order the structs declare
    /// them. That is not this endpoint's doing: `LegacyResponse` carries its
    /// body as a `serde_json::Value`, whose map is a `BTreeMap` unless
    /// serde_json's `preserve_order` feature is on, and it is not -- so every
    /// endpoint in this daemon has always answered with sorted keys. It is
    /// asserted literally here so that anyone writing a client against this
    /// shape is reading what the daemon actually sends.
    #[actix_web::test]
    async fn thermal_answers_with_sensors_and_cooling() {
        let thermal = Thermal {
            sensors: vec![ThermalSensor {
                name: "bmc-thermal".to_string(),
                temperature_c: Some(52.5),
                present: true,
                trips: vec![Trip {
                    index: 1,
                    kind: Some("active".to_string()),
                    temperature_c: Some(45.0),
                }],
            }],
            cooling: vec![Cooler {
                name: "pwm-fan".to_string(),
                cur_state: Some(4),
                max_state: Some(6),
                present: true,
                levels: Some(vec![0, 16, 32, 64, 102, 170, 254]),
                max_level: Some(254),
            }],
        };

        let response = HttpResponse::from(LegacyResponse::from(json!(thermal)));
        assert_eq!(response.status(), StatusCode::OK);

        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            concat!(
                r#"{"response":[{"result":{"#,
                r#""cooling":[{"cur_state":4,"levels":[0,16,32,64,102,170,254],"#,
                r#""max_level":254,"max_state":6,"name":"pwm-fan","present":true}],"#,
                r#""sensors":[{"name":"bmc-thermal","present":true,"temperature_c":52.5,"#,
                r#""trips":[{"index":1,"kind":"active","temperature_c":45.0}]}]"#,
                r#"}}]}"#,
            )
        );
    }

    /// A board that cannot measure anything -- any image older than the one
    /// that describes the sensor in the device tree, or a v2.4 board with no
    /// fan. Two empty lists and a 200. Never a 500, and never a temperature
    /// that would read as a real zero degrees.
    #[actix_web::test]
    async fn thermal_answers_200_with_empty_lists_when_there_is_nothing_to_read() {
        let thermal = Thermal {
            sensors: Vec::new(),
            cooling: Vec::new(),
        };

        let response = HttpResponse::from(LegacyResponse::from(json!(thermal)));
        assert_eq!(response.status(), StatusCode::OK);

        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("body");
        assert_eq!(
            std::str::from_utf8(&body).expect("utf8"),
            r#"{"response":[{"result":{"cooling":[],"sensors":[]}}]}"#
        );
    }

    fn slots_with_staged(version: Option<&str>) -> FirmwareSlots {
        FirmwareSlots {
            present: true,
            running: None,
            rollback: None,
            update_staged: Some(true),
            nextboot: Some("bootmode=postupdate".to_string()),
            last_promotion: None,
            promotion_history: None,
            staged: version.map(|v| StagedImage {
                version: Some(v.to_string()),
                ..StagedImage::default()
            }),
        }
    }

    /// `firmware_install` used to say "pass force=1 to replace it" and then
    /// refuse force=1 (BMC-Firmware#128). The refusal now names all three ways
    /// out, and each of them exists on both paths.
    #[test]
    fn the_already_staged_refusal_names_every_way_out() {
        let message = already_staged_message(&slots_with_staged(Some("v2.57.0")));
        assert!(
            message.starts_with("v2.57.0 is already staged"),
            "{message}"
        );
        assert!(message.contains("reboot to take it"), "{message}");
        assert!(message.contains("type=firmware_unstage"), "{message}");
        assert!(message.contains("force=1"), "{message}");
        // And never the advice that was wrong.
        assert!(!message.to_lowercase().contains("power"), "{message}");
    }

    #[test]
    fn an_unnamed_staged_image_is_still_named_something() {
        let message = already_staged_message(&slots_with_staged(None));
        assert!(
            message.starts_with("an image is already staged"),
            "{message}"
        );
    }

    #[test]
    fn a_busy_lock_is_a_409_and_any_other_lock_failure_is_a_500() {
        assert_eq!(
            stage_lock_refusal(StageLockError::Busy),
            LegacyResponse::Error(
                StatusCode::CONFLICT,
                "an update is being staged; try again when it has finished".into()
            )
        );
        let io = stage_lock_refusal(StageLockError::Io {
            path: PathBuf::from("/run/firmware-stage.lock"),
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        });
        assert!(
            matches!(&io, LegacyResponse::Error(status, message)
                if *status == StatusCode::INTERNAL_SERVER_ERROR
                    && message.contains("/run/firmware-stage.lock")),
            "{io:?}"
        );
    }

    /// The first chunk fills the declared length. The next chunk is refused
    /// before it is sent, and the bytes already accepted are not parked.
    #[tokio::test]
    async fn an_oversize_chunk_is_refused_and_leaves_nothing() {
        let dir = tempfile::TempDir::with_prefix("upload-oversize").unwrap();
        let root = dir.path().to_path_buf();
        let image = root.join("img.tpu");
        let partial = root.join("img.tpu.partial");

        let mut transfer = DataTransfer::remote(PathBuf::from("img.tpu"), 4, 8, None);
        let sender = transfer.sender_half().expect("remote sender");
        let cancel = tokio_util::sync::CancellationToken::new();
        let worker_cancel = cancel.child_token();
        let (written_sender, progress_watcher) = tokio::sync::watch::channel(0u64);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let service = web::Data::new(StreamingDataService::new());
        let handle = service
            .request_transfer(crate::streaming_data_service::TransferRequest {
                process_name: "upload test".to_string(),
                size: 4,
                sender: Some(sender),
                progress_watcher,
                cancel,
                worker: Box::pin(async move {
                    let result = crate::app::upgrade_worker::UpgradeWorker::new(
                        false,
                        transfer,
                        worker_cancel,
                        written_sender,
                    )
                    .park_in(&root)
                    .await;
                    let _ = done_tx.send(());
                    result
                }),
            })
            .await
            .expect("transfer starts");

        let (upload_sender, size) = service.take_sender(handle).await.expect("the sender");
        let chunks = futures::stream::iter([
            Ok::<_, ()>(bytes::Bytes::from_static(b"abcd")),
            Ok(bytes::Bytes::from_static(b"X")),
        ]);
        let refused = forward_upload(&service, upload_sender, size, chunks).await;

        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("the copy finishes")
            .expect("the copy task stays alive");

        match refused {
            Err(LegacyResponse::Error(status, message)) => {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert!(
                    message.contains("longer than its declared length"),
                    "{message}"
                );
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!image.exists(), "a cancelled prefix was parked");
        assert!(!partial.exists(), "a partial was left behind");
    }

    /// `firmware_unstage` is a state change like any `opt=set`: it must not be
    /// routed to the transfer machinery, which claims every `type` that starts
    /// with `firmware` unless the whole value is compared.
    #[test]
    fn firmware_unstage_is_not_the_transfer_machinery() {
        let query = "opt=set&type=firmware_unstage";
        assert_eq!(query_param(query, "type"), Some("firmware_unstage"));
        assert!(!matches!(
            query_param(query, "type"),
            Some("flash" | "firmware")
        ));
    }

    fn query_of(pairs: &[(&str, &str)]) -> Query {
        // `Query` is a type alias, so it cannot be used as the constructor.
        web::Query(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
        )
    }

    /// `0` and `false` used to mean true, because the handler only asked
    /// whether the key was present.
    #[test]
    fn zero_and_false_turn_each_legacy_flag_off() {
        for name in [
            "refresh",
            "force",
            "allow_downgrade",
            "fel",
            "alternative_port",
            "park",
        ] {
            assert!(!flag(&query_of(&[]), name).unwrap(), "{name} absent");
            for value in ["0", "false", "no", "off", "FALSE"] {
                assert!(
                    !flag(&query_of(&[(name, value)]), name).unwrap(),
                    "{name}={value}"
                );
            }
            for value in ["", "1", "true", "yes", "on", "TRUE"] {
                assert!(
                    flag(&query_of(&[(name, value)]), name).unwrap(),
                    "{name}={value}"
                );
            }
            assert!(flag(&query_of(&[(name, "maybe")]), name).is_err(), "{name}");
        }
    }

    /// `merge_body` turns a JSON `false` into the string `false` and leaves
    /// the key present. `flag` must still read that as false.
    #[test]
    fn a_json_false_is_false_after_the_body_is_merged() {
        let mut params = std::collections::HashMap::new();
        crate::api::paths::merge_body(
            &mut params,
            br#"{"force":false,"allow_downgrade":false,"refresh":false,"fel":false,"alternative_port":false,"park":false}"#,
            "application/json",
            None,
        )
        .unwrap();
        let query = web::Query(params);
        for name in [
            "force",
            "allow_downgrade",
            "refresh",
            "fel",
            "alternative_port",
            "park",
        ] {
            assert_eq!(query.get(name).map(String::as_str), Some("false"), "{name}");
            assert!(!flag(&query, name).unwrap(), "{name}");
        }
    }

    /// `force=1` used to cancel the staged update and only then read
    /// `allow_downgrade`, so an unknown value was a 400 that had already
    /// dropped the image. The refusal comes first.
    #[tokio::test]
    async fn an_invalid_allow_downgrade_does_not_unstage_when_force_is_set() {
        let slots = slots_with_staged(Some("v2.57.0"));
        let unstaged = std::sync::atomic::AtomicBool::new(false);
        let refused = install_flags_then_unstage(
            &query_of(&[("force", "1"), ("allow_downgrade", "maybe")]),
            &slots,
            async {
                unstaged.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await;

        match refused {
            Err(LegacyResponse::Error(status, message)) => {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(message, "Invalid `allow_downgrade` value");
            }
            other => panic!("expected a 400, got {other:?}"),
        }
        assert!(
            !unstaged.load(std::sync::atomic::Ordering::SeqCst),
            "a 400 cancelled the staged update"
        );

        // A value `flag` accepts still cancels. Without this, the assertion
        // above would pass even if unstage were never called.
        let unstaged = std::sync::atomic::AtomicBool::new(false);
        let allowed = install_flags_then_unstage(
            &query_of(&[("force", "1"), ("allow_downgrade", "0")]),
            &slots,
            async {
                unstaged.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert_eq!(allowed, Ok(false));
        assert!(unstaged.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn the_restart_command_is_the_init_script() {
        let command = daemon_restart_command();
        let args: Vec<_> = command.get_args().map(|arg| arg.to_owned()).collect();
        assert_eq!(command.get_program(), "sh");
        assert_eq!(args, ["-c", "/etc/init.d/S94bmcd restart"]);
    }

    /// `spawn` returns while the child is still running. `status` would not.
    #[test]
    fn a_spawned_restart_is_not_waited_for() {
        struct Reap(Child);
        impl Drop for Reap {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut command = Command::new("/bin/sleep");
        command.arg("30");
        let started = std::time::Instant::now();
        let mut child = Reap(spawn_restart(command).expect("sleep can be spawned"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "spawn waited for the process"
        );
        assert!(
            child.0.try_wait().expect("try_wait").is_none(),
            "the child had already exited"
        );
    }

    #[test]
    fn a_restart_that_cannot_be_spawned_is_logged() {
        let error = spawn_restart(Command::new("/no/such/bmcd-restart"))
            .expect_err("a missing program does not start");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let message = daemon_restart_start_error(Ok(Err(error))).expect("logged");
        assert!(
            message.starts_with("could not start the daemon restart: "),
            "{message}"
        );
    }

    #[test]
    fn a_restart_that_exits_is_not_logged() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 7"]);
        let mut child = spawn_restart(command).expect("sh starts");
        let status = child.wait().expect("reap");
        assert!(!status.success());
        assert!(daemon_restart_start_error(Ok(Ok(child))).is_none());
    }

    #[tokio::test]
    async fn a_panic_while_starting_the_restart_is_logged() {
        let started = tokio::task::spawn_blocking(|| -> io::Result<Child> {
            panic!("blocking task");
        })
        .await;
        let message = daemon_restart_start_error(started).expect("logged");
        assert!(
            message.starts_with("could not start the daemon restart: "),
            "{message}"
        );
        assert!(message.contains("panicked"), "{message}");
    }

    /// The transfer paths over HTTP, on the simulated board.
    #[cfg(feature = "stubbed")]
    mod transfer_paths {
        use super::*;
        use actix_web::test::{call_service, init_service, read_body_json, TestRequest};
        use actix_web::App;

        async fn answer(request: TestRequest) -> (StatusCode, String, serde_json::Value) {
            let dir = tempfile::TempDir::with_prefix("transfer-paths").unwrap();
            let bmc = BmcApplication::for_test(dir.path(), Duration::ZERO).await;
            let service = web::Data::new(StreamingDataService::new());
            let app = init_service(
                App::new()
                    .app_data(web::Data::new(bmc))
                    .app_data(service.clone())
                    .service(web::scope("/api/bmc").configure(config)),
            )
            .await;
            let response = call_service(&app, request.to_request()).await;
            let status = response.status();
            let content_type = response
                .headers()
                .get(header::CONTENT_TYPE)
                .map(|value| value.to_str().unwrap().to_string())
                .unwrap_or_default();
            let body = read_body_json(response).await;
            service.cancel_all().await;
            (status, content_type, body)
        }

        #[actix_web::test]
        async fn a_refusal_is_a_problem_document() {
            for (uri, status, detail) in [
                ("/api/bmc/flash?file=x.img", 400, "Missing `node`"),
                ("/api/bmc/flash?node=0&file=x.img", 411, "`length`"),
                ("/api/bmc/firmware/image?park=1", 400, "`file`"),
                ("/api/bmc/firmware/image?park=1&file=x.tpu", 411, "`length`"),
            ] {
                let (code, content_type, body) = answer(TestRequest::post().uri(uri)).await;
                assert_eq!(code.as_u16(), status, "{uri}");
                assert_eq!(content_type, "application/problem+json", "{uri}");
                assert_eq!(body["status"], status, "{uri}");
                assert!(body["detail"].as_str().unwrap().contains(detail), "{body}");
            }
        }

        /// The legacy form keeps the envelope its clients parse.
        #[actix_web::test]
        async fn the_legacy_form_keeps_its_envelope() {
            let (code, content_type, body) =
                answer(TestRequest::post().uri("/api/bmc?opt=set&type=flash&file=x.img")).await;
            assert_eq!(code, StatusCode::BAD_REQUEST);
            assert_eq!(content_type, "application/json");
            assert_eq!(body["response"][0]["result"], "Missing `node` parameter");
        }

        /// The same body as before; it used to be labelled `text/plain`.
        #[actix_web::test]
        async fn the_legacy_form_answers_the_handle_as_json() {
            let (code, content_type, body) = answer(
                TestRequest::post().uri("/api/bmc?opt=set&type=flash&node=0&file=x.img&length=4"),
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{body}");
            assert_eq!(content_type, "application/json");
            assert!(body["handle"].is_u64(), "{body}");
            assert_eq!(body.as_object().unwrap().len(), 1, "{body}");
        }

        #[actix_web::test]
        async fn parameters_are_taken_from_a_json_or_form_body() {
            let json = TestRequest::post()
                .uri("/api/bmc/flash")
                .set_json(json!({"node": 0, "file": "x.img", "length": 4}));
            let form = TestRequest::post()
                .uri("/api/bmc/flash?node=0")
                .set_form([("file", "x.img"), ("length", "4")]);
            for request in [json, form] {
                let (code, content_type, body) = answer(request).await;
                assert_eq!(code, StatusCode::OK, "{body}");
                assert_eq!(content_type, "application/json");
                assert!(body["handle"].is_u64(), "{body}");
            }
        }

        /// `type` belongs to the path: a request cannot turn a node flash
        /// into a firmware upgrade.
        #[actix_web::test]
        async fn the_path_decides_the_type() {
            let (code, _, body) = answer(
                TestRequest::post()
                    .uri("/api/bmc/flash?type=firmware")
                    .set_json(json!({"type": "firmware", "file": "x.tpu"})),
            )
            .await;
            assert_eq!(code, StatusCode::BAD_REQUEST);
            assert_eq!(body["detail"], "Missing `node` parameter");
        }
    }
}
