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
use super::{
    authentication_context::{AuthenticationContext, Guesser},
    authentication_service::AuthenticationService,
    connection::Connection,
    hash_queue::Turn,
    passwd_validator::UnixValidator,
};
use actix_web::{
    body::{EitherBody, MessageBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    Error,
};
use futures::StreamExt;
use inotify::WatchMask;
use inotify::{EventMask, Inotify};
use std::{
    future::{ready, Ready},
    io,
    path::{Path, PathBuf},
    time::Duration,
};
use std::{rc::Rc, sync::Arc};
use tokio::{
    fs::OpenOptions,
    io::{AsyncBufReadExt, BufReader},
    sync::Mutex,
};

// One name for this file, in `factory_password`, because three copies of a
// path are three chances to change two of them.
use super::factory_password::SHADOW_FILE;

type LinuxContext = AuthenticationContext<UnixValidator>;

#[derive(Clone)]
pub struct LinuxAuthenticator {
    context: Arc<Mutex<LinuxContext>>,
    /// The board's own shadow file, asked on every request whether `root` is
    /// still `turing`. Built once and shared, because it caches on the file's
    /// modification time.
    factory: Arc<crate::authentication::factory_password::FactoryPassword>,
    authentication_path: &'static str,
    realm: &'static str,
    /// Which header names the human, when a verified client certificate
    /// makes it worth believing. Configured, because the proxy in front
    /// decides what it sets and that is not ours to hard-code.
    identity_header: std::sync::Arc<str>,
    /// The shadow file a password change reads. [`Self::new`] sets it to
    /// [`SHADOW_FILE`]. Tests point a detached authenticator at a scratch
    /// copy so the handler can run without the board's file.
    shadow_file: PathBuf,
}

impl LinuxAuthenticator {
    pub async fn new(
        authentication_path: &'static str,
        realm: &'static str,
        authentication_token_duration: Duration,
        authentication_attemps: usize,
        identity_header: impl AsRef<str>,
    ) -> io::Result<Self> {
        let password_entries = Self::parse_shadow_file().await?;

        let mut context = LinuxContext::with_unix_validator(
            password_entries,
            authentication_token_duration,
            authentication_attemps,
        );
        // A new local token on every start. If it cannot be written the
        // on-board `tpi` falls back to logging in; nothing else depends on it.
        let local_token = super::local_token::generate();
        match super::local_token::write(
            std::path::Path::new(super::local_token::LOCAL_TOKEN_DIR),
            &local_token,
        ) {
            Ok(path) => tracing::info!("local token written to {}", path.display()),
            Err(e) => tracing::warn!(
                "could not write the local token to {}: {e}",
                super::local_token::LOCAL_TOKEN_DIR
            ),
        }
        context.set_local_token(local_token);

        let instance = Self {
            context: Arc::new(Mutex::new(context)),
            factory: Arc::new(
                crate::authentication::factory_password::FactoryPassword::new(SHADOW_FILE),
            ),
            authentication_path,
            realm,
            identity_header: identity_header.as_ref().into(),
            shadow_file: PathBuf::from(SHADOW_FILE),
        };

        if let Err(e) = instance.auto_reload().await {
            tracing::warn!("auto reloading of password-cache disabled: {}", e);
        }

        Ok(instance)
    }

    pub async fn revoke_bearer(&self, token: &str) {
        self.context.lock().await.revoke_bearer(token);
    }

    /// Whether a password change may check a current password for this caller.
    pub async fn password_guess_allowed(
        &self,
        guesser: &Guesser,
    ) -> Result<(), crate::authentication::authentication_errors::AuthenticationError> {
        self.context.lock().await.password_guess_allowed(guesser)
    }

    /// Wait for a turn to check this caller's current password. The ban is
    /// asked before the wait and again after it, as for a login.
    pub async fn password_turn(
        &self,
        guesser: &Guesser,
        client: Option<Connection>,
    ) -> Result<Turn, crate::authentication::authentication_errors::AuthenticationError> {
        let waiting = self.context.lock().await.password_change_turn(guesser)?;
        let turn = waiting.turn(client).await?;
        self.password_guess_allowed(guesser).await?;
        Ok(turn)
    }

    /// Record a wrong current password for `account` against this caller.
    pub async fn note_wrong_password(
        &self,
        guesser: &Guesser,
        account: &str,
    ) -> Result<(), crate::authentication::authentication_errors::AuthenticationError> {
        self.context
            .lock()
            .await
            .note_wrong_password(guesser, account)
    }

    /// A password change went through.
    ///
    /// The new hash is read here rather than left to the shadow watcher, so
    /// that a login which is still checking the old password finds, when it
    /// is done, that the hash is another one. Every session is dropped, the
    /// caller's own too, and this caller's misses against `account` are
    /// forgotten.
    pub async fn password_change_succeeded(&self, guesser: &Guesser, account: &str) {
        reload(&self.shadow_file, &self.context).await;
        let mut context = self.context.lock().await;
        context.clear_sessions();
        context.password_change_succeeded(guesser, account);
    }

    /// The shadow file a password change reads.
    pub fn shadow_file(&self) -> &Path {
        &self.shadow_file
    }

    /// An authenticator that does not read `/etc/shadow` and does not watch it.
    ///
    /// Password-change tests point `shadow_file` at a scratch copy and call
    /// the handler directly. There is no password cache and no watcher.
    #[cfg(test)]
    pub fn detached(attempts: usize, shadow_file: impl Into<PathBuf>) -> Self {
        Self {
            context: Arc::new(Mutex::new(LinuxContext::with_unix_validator(
                std::iter::empty(),
                Duration::from_secs(3600),
                attempts,
            ))),
            factory: Arc::new(
                crate::authentication::factory_password::FactoryPassword::new(
                    "/nonexistent/shadow",
                ),
            ),
            authentication_path: "/api/bmc/authenticate",
            realm: "bmcd",
            identity_header: std::sync::Arc::<str>::from("unused"),
            shadow_file: shadow_file.into(),
        }
    }

    /// An authenticator with a password cache and a factory-password file of
    /// the caller's choosing, for the audit middleware tests.
    #[cfg(test)]
    pub fn for_audit_tests(
        passwords: impl IntoIterator<Item = (String, String)>,
        factory_shadow: impl Into<PathBuf>,
    ) -> Self {
        Self {
            context: Arc::new(Mutex::new(LinuxContext::with_unix_validator(
                passwords.into_iter(),
                Duration::from_secs(3600),
                10,
            ))),
            factory: Arc::new(
                crate::authentication::factory_password::FactoryPassword::new(factory_shadow),
            ),
            authentication_path: "/api/bmc/authenticate",
            realm: "bmcd",
            identity_header: std::sync::Arc::<str>::from("unused"),
            shadow_file: PathBuf::from("/nonexistent/shadow"),
        }
    }
}

impl LinuxAuthenticator {
    /// Watches for any changes in the shadow file and reloads the password
    /// cache when a change is detected.
    async fn auto_reload(&self) -> std::io::Result<()> {
        spawn_shadow_watcher(
            std::path::PathBuf::from(SHADOW_FILE),
            self.context.clone(),
            WATCH_RETRY_FIRST,
        );
        Ok(())
    }

    async fn parse_shadow_file() -> io::Result<impl Iterator<Item = (String, String)>> {
        parse_shadow_file_at(Path::new(SHADOW_FILE)).await
    }
}

/// First wait before a watch that could not be set up is tried again. It
/// doubles on each failure up to [`WATCH_RETRY_MAX`].
const WATCH_RETRY_FIRST: Duration = Duration::from_millis(200);
const WATCH_RETRY_MAX: Duration = Duration::from_secs(30);

/// Keep the password cache in step with `path` for as long as the daemon runs.
///
/// `passwd` replaces the shadow file by renaming a new one over it, which
/// ends a watch on the old inode (`DELETE_SELF`, then `IGNORED`). The watcher
/// is then built again on whatever is at `path` now, and the cache reloaded
/// from it, because that new file is the change. If the file is not there yet,
/// or inotify fails, it retries with backoff instead of giving up: a watcher
/// that stops leaves password changes unnoticed until the daemon restarts.
fn spawn_shadow_watcher(
    path: std::path::PathBuf,
    context: Arc<Mutex<LinuxContext>>,
    first_retry: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut retry = first_retry;
        let mut failing = false;
        loop {
            let mut events = match watch(&path) {
                Ok(events) => events,
                Err(e) => {
                    if failing {
                        tracing::debug!("{} still cannot be watched: {e}", path.display());
                    } else {
                        tracing::warn!("{} cannot be watched, retrying: {e}", path.display());
                        failing = true;
                    }
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(WATCH_RETRY_MAX);
                    continue;
                }
            };
            if failing {
                tracing::info!("watching {} again", path.display());
                failing = false;
            }
            retry = first_retry;
            // Whatever changed while there was no watch is picked up here.
            reload(&path, &context).await;

            while let Some(event) = events.next().await {
                match event {
                    Ok(event)
                        if event
                            .mask
                            .intersects(EventMask::DELETE_SELF | EventMask::IGNORED) =>
                    {
                        break;
                    }
                    Ok(_) => reload(&path, &context).await,
                    Err(e) => {
                        tracing::warn!("{} watcher failed: {e}", path.display());
                        break;
                    }
                }
            }
        }
    })
}

fn watch(path: &Path) -> io::Result<inotify::EventStream<[u8; 256]>> {
    let inotify = Inotify::init()?;
    inotify
        .watches()
        .add(path, WatchMask::DELETE_SELF | WatchMask::CLOSE_WRITE)?;
    inotify.into_event_stream([0; 256])
}

async fn reload(path: &Path, context: &Mutex<LinuxContext>) {
    match parse_shadow_file_at(path).await {
        Ok(entries) => {
            context.lock().await.reload_password_cache(entries);
            tracing::info!("reloaded user cache");
        }
        Err(e) => tracing::error!("error parsing {}: {e}", path.display()),
    }
}

async fn parse_shadow_file_at(path: &Path) -> io::Result<impl Iterator<Item = (String, String)>> {
    let file = OpenOptions::new().read(true).open(path).await?;

    let mut password_hashes: Vec<(String, String)> = Vec::new();
    let mut read_buffer = BufReader::new(file);

    loop {
        let mut line = String::new();
        let bytes_read = read_buffer.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }

        let mut items = line.splitn(3, ':');
        let username = items.next();
        let password = items.next();
        let (Some(user), Some(pass)) = (username, password) else {
            break;
        };

        if !pass.starts_with('*') {
            password_hashes.push((user.to_string(), pass.to_string()));
            tracing::debug!("loaded user {user}");
        }
    }
    Ok(password_hashes.into_iter())
}

impl<S, B> Transform<S, ServiceRequest> for LinuxAuthenticator
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = AuthenticationService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuthenticationService::new(
            Rc::new(service),
            self.context.clone(),
            self.authentication_path,
            self.realm,
            self.identity_header.clone(),
            self.factory.clone(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::authentication_context::tests::build_test_context;

    fn shadow_line(user: &str, password: &str) -> String {
        let hash = pwhash::sha512_crypt::hash_with("$6$saltsalt$", password).unwrap();
        format!("{user}:{hash}:19000:0:99999:7:::\n")
    }

    /// `passwd`'s way: write a new file and rename it over the old one.
    fn replace(path: &Path, contents: &str) {
        let tmp = path.with_extension("new");
        std::fs::write(&tmp, contents).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    /// A fresh peer for every try, so the misses while waiting never add up
    /// to a ban.
    async fn logs_in(context: &Mutex<LinuxContext>, user: &str, password: &str) -> bool {
        static PEER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let peer = format!(
            "peer-{}",
            PEER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let body = format!(r#"{{"username":"{user}","password":"{password}"}}"#);
        context
            .lock()
            .await
            .authenticate_request(&peer, body.as_bytes())
            .await
            .is_ok()
    }

    async fn eventually(context: &Mutex<LinuxContext>, user: &str, password: &str) -> bool {
        for _ in 0..200 {
            if logs_in(context, user, password).await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("bmcd-shadow-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A password change that waited while its caller earned a ban is told so
    /// instead of getting its turn.
    #[tokio::test]
    async fn a_ban_earned_while_waiting_ends_the_wait_with_a_refusal() {
        let auth = LinuxAuthenticator::detached(1, "/nonexistent/shadow");
        let guesser = Guesser::direct("10.0.0.1", "ada");
        let other = Guesser::direct("10.0.0.2", "bea");
        let running = auth
            .password_turn(&other, None)
            .await
            .expect("the first turn");
        let waiting = auth.password_turn(&guesser, None);
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());

        assert!(auth.note_wrong_password(&guesser, "root").await.is_err());
        drop(running);
        assert!(waiting.await.err().and_then(|e| e.retry_after()).is_some());
    }

    /// The strangers have spent their budget. Somebody signed in changes their
    /// password from an address that never logged in, and does not wait.
    #[tokio::test(start_paused = true)]
    async fn a_password_change_does_not_wait_with_the_strangers() {
        let auth = LinuxAuthenticator::detached(1, "/nonexistent/shadow");
        for i in 0..4 {
            let peer = format!("198.51.100.{i}");
            LinuxContext::check_password(&auth.context, &peer, "root", "x".into(), None)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let started = tokio::time::Instant::now();
        let guesser = Guesser::direct("192.0.2.1", "ada");
        drop(auth.password_turn(&guesser, None).await.expect("a turn"));
        assert_eq!(started.elapsed(), Duration::ZERO);

        let login =
            LinuxContext::check_password(&auth.context, "192.0.2.1", "root", "x".into(), None);
        assert!(login.await.is_ok());
        assert!(started.elapsed() >= Duration::from_secs(3), "a login does");
    }

    /// Over a real connection, because actix keeps the handler of a client that
    /// has gone: only the socket says that nobody waits for the answer.
    #[actix_web::test]
    async fn a_client_that_hangs_up_gives_its_place_back() {
        use std::io::Write;

        let auth = LinuxAuthenticator::detached(5, "/nonexistent/shadow");
        let app = auth.clone();
        let server = actix_web::HttpServer::new(move || {
            actix_web::App::new().service(actix_web::web::scope("/api").wrap(app.clone()))
        })
        .workers(1)
        .on_connect(|socket, data| {
            let socket = socket.downcast_ref::<actix_web::rt::net::TcpStream>();
            data.insert(Connection::of(socket.expect("plain HTTP")));
        })
        .bind("127.0.0.1:0")
        .unwrap();
        let address = server.addrs()[0];
        let server = server.run();
        let stop = server.handle();
        actix_web::rt::spawn(server);

        let waiting = |count| {
            let auth = auth.clone();
            async move {
                for _ in 0..500 {
                    if auth.context.lock().await.checks_waiting() == count {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                false
            }
        };
        let running = auth
            .password_turn(&Guesser::direct("10.0.0.1", "ada"), None)
            .await;
        let clients: Vec<_> = (0..3)
            .map(|_| {
                let mut client = std::net::TcpStream::connect(address).unwrap();
                client
                    .write_all(b"GET /api HTTP/1.1\r\nHost: b\r\nAuthorization: Basic YTpi\r\n\r\n")
                    .unwrap();
                client
            })
            .collect();
        assert!(waiting(3).await, "all three are in line");
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(waiting(3).await, "and stay there while they are connected");
        drop(clients);
        assert!(waiting(0).await, "nobody waits any more");
        drop(running);
        stop.stop(false).await;
    }

    /// The old password was right when it was checked and is not any more when
    /// the result is recorded. Neither a login nor a Basic request may go on
    /// with it, and the owner's own new password is not held up by it.
    #[tokio::test]
    async fn a_login_in_progress_does_not_survive_a_password_change() {
        let dir = scratch("in-progress");
        let shadow = dir.join("shadow");
        std::fs::write(&shadow, shadow_line("root", "old")).unwrap();
        let auth = LinuxAuthenticator::detached(1, &shadow);
        reload(&shadow, &auth.context).await;

        let mut checks = Vec::new();
        for _ in 0..2 {
            let check =
                LinuxContext::check_password(&auth.context, "peer", "root", "old".into(), None)
                    .await;
            checks.push(check.unwrap_or_else(|e| panic!("{e}")).0);
        }
        replace(&shadow, &shadow_line("root", "new"));
        auth.password_change_succeeded(&Guesser::direct("owner", "root"), "root")
            .await;

        let mut context = auth.context.lock().await;
        let login = context
            .establish_session("peer", "root".into(), checks.pop().unwrap())
            .await;
        assert_eq!(
            login.err(),
            Some(crate::authentication::authentication_errors::AuthenticationError::IncorrectCredentials)
        );
        assert!(context
            .finish_basic("peer", "root".into(), checks.pop().unwrap())
            .is_err());
        drop(context);
        assert!(logs_in(&auth.context, "root", "new").await);
        // With a limit of one miss, a counted one would be a ban here.
        let body = br#"{"username":"root","password":"new"}"#;
        assert!(auth
            .context
            .lock()
            .await
            .authenticate_request("peer", body)
            .await
            .is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Two renames in a row: the watch on the first replaced inode ends, and
    /// the second change is still noticed.
    #[tokio::test]
    async fn password_changes_keep_being_noticed_after_a_rename() {
        let dir = scratch("rename");
        let shadow = dir.join("shadow");
        std::fs::write(&shadow, shadow_line("root", "one")).unwrap();
        let context = Arc::new(Mutex::new(build_test_context([], [])));
        let watcher =
            spawn_shadow_watcher(shadow.clone(), context.clone(), Duration::from_millis(10));

        assert!(eventually(&context, "root", "one").await);
        replace(&shadow, &shadow_line("root", "two"));
        assert!(eventually(&context, "root", "two").await);
        replace(&shadow, &shadow_line("root", "three"));
        assert!(eventually(&context, "root", "three").await);
        assert!(!logs_in(&context, "root", "two").await);

        watcher.abort();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The file is gone for a while. The watcher keeps trying and reloads
    /// once it is back.
    #[tokio::test]
    async fn a_missing_shadow_file_is_watched_once_it_returns() {
        let dir = scratch("missing");
        let shadow = dir.join("shadow");
        let context = Arc::new(Mutex::new(build_test_context([], [])));
        let watcher =
            spawn_shadow_watcher(shadow.clone(), context.clone(), Duration::from_millis(10));

        tokio::time::sleep(Duration::from_millis(50)).await;
        replace(&shadow, &shadow_line("root", "back"));
        assert!(eventually(&context, "root", "back").await);

        watcher.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
