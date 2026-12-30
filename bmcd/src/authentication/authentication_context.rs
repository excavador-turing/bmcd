// Copyright 2023 Turing Machines
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
use super::authentication_errors::AuthenticationError;
use super::authentication_errors::SchemedAuthError;
use super::ban_patrol::BanPatrol;
use super::connection::Connection;
use super::hash_queue::{HashQueue, Turn, Waiting};
use super::passwd_validator::PasswordValidator;
use super::passwd_validator::UnixValidator;
use super::passwd_validator::UNKNOWN_USER_HASH;
use base64::{engine::general_purpose, Engine as _};
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashMap;
use std::marker::PhantomData;
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};

/// How many password checks all addresses without a recent login have together
/// before they are slowed down, as a multiple of the attempts one address has
/// before its ban: 20 when that is the default of 5.
const STRANGERS_BUDGET_FACTOR: usize = 4;

pub struct AuthenticationContext<P>
where
    P: PasswordValidator + 'static,
{
    /// Token to the user it was issued for, and when it was last used.
    ///
    /// The username is carried so that a request authenticated by a bearer
    /// token can still say who is acting. Without it every audit line for
    /// every logged-in operator reads the same, which is the gap this store
    /// existed on the wrong side of.
    token_store: HashMap<String, (String, Instant)>,
    passwds: HashMap<String, String>,
    password_validator: PhantomData<P>,
    expire_timeout: Duration,
    ban_patrol: BanPatrol,
    hashes: HashQueue,
    /// The on-board local token ([`super::local_token`]). Accepted from a
    /// loopback peer only, never expires, and is not dropped by a password
    /// change: the token store above is, this is not.
    local_token: Option<String>,
}

impl<P> AuthenticationContext<P>
where
    P: PasswordValidator + 'static,
{
    pub fn with_unix_validator(
        password_entries: impl Iterator<Item = (String, String)>,
        expire_timeout: Duration,
        authentication_attempts: usize,
    ) -> AuthenticationContext<UnixValidator> {
        AuthenticationContext::<UnixValidator> {
            token_store: HashMap::new(),
            passwds: HashMap::from_iter(password_entries),
            password_validator: PhantomData::<UnixValidator>,
            expire_timeout,
            ban_patrol: BanPatrol::new(authentication_attempts),
            hashes: HashQueue::new(authentication_attempts.saturating_mul(STRANGERS_BUDGET_FACTOR)),
            local_token: None,
        }
    }

    /// Install the token written for the on-board `tpi`.
    pub fn set_local_token(&mut self, token: String) {
        self.local_token = Some(token);
    }

    /// Whether `candidate` is the local token. The caller has checked the
    /// peer is loopback; this never looks at the address.
    pub fn is_local_token(&self, candidate: &str) -> bool {
        self.local_token
            .as_deref()
            .is_some_and(|token| super::local_token::matches(token, candidate))
    }

    pub fn reload_password_cache(
        &mut self,
        password_entries: impl Iterator<Item = (String, String)>,
    ) {
        let next = HashMap::from_iter(password_entries);
        // A changed hash is a password change, including one made with
        // `passwd` on the board. Tokens minted from the old password stop.
        if next != self.passwds {
            self.token_store.clear();
        }
        self.passwds = next;
    }

    /// Drops one bearer token. Unknown tokens are already gone.
    pub fn revoke_bearer(&mut self, token: &str) {
        self.token_store.remove(token);
    }

    /// Drops every session. Used when this daemon itself changes the password,
    /// before the shadow watcher has run.
    pub fn clear_sessions(&mut self) {
        self.token_store.clear();
    }

    /// This function piggy-backs removes of expired tokens on an authentication
    /// request. This imposes a small penalty on each request. Its deemed not
    /// significant enough to justify optimization given the expected volume
    /// of incoming authentication requests.
    async fn new_and_remove_expired_tokens(&mut self, key: String, username: String) {
        self.token_store.retain(|_, (_, last_access)| {
            let duration = Instant::now().saturating_duration_since(*last_access);
            duration <= self.expire_timeout
        });

        self.token_store.insert(key, (username, Instant::now()));
    }

    async fn authorize_bearer(
        &mut self,
        peer: &str,
        token: &str,
    ) -> Result<String, AuthenticationError> {
        // The token first, the ban after. A ban is about the address, and the
        // people behind one address (a NAT, a VPN, a jump host) share it: a
        // session that is open is not a password guess, so somebody else's
        // misses must not end it. For the same reason a session request says
        // nothing about those misses. It does not clear the count and it does
        // not make the address a known one: only a correct password does.
        //
        // An unknown token is refused but not penalised. The store is in
        // memory, so a restart forgets every session, and an expired token is
        // removed from it below -- a client still holding either is not
        // guessing, and a page sends several requests at once. Counting those
        // banned the operator's address, and their correct password with it.
        // A token is 64 random alphanumerics; the ban buys nothing against
        // guessing one. A ban that already stands is still the answer.
        let Some((username, last_access)) = self.token_store.get_mut(token) else {
            self.ban_patrol.patrole_ban(peer)?;
            return Err(AuthenticationError::NoMatch(token.to_string()));
        };

        let instant = *last_access;
        let duration = Instant::now().saturating_duration_since(instant);
        if duration < self.expire_timeout {
            let username = username.clone();
            *last_access = Instant::now();
            return Ok(username);
        }

        self.token_store.remove(token);
        self.ban_patrol.patrole_ban(peer)?;
        Err(AuthenticationError::TokenExpired(instant))
    }

    /// The Basic credential's user and password, under the lock.
    ///
    /// The password is not checked here: `sha512_crypt` takes long enough on
    /// the board that running it under the only authentication mutex stalls
    /// every other request. [`Self::check_password`] runs it after the lock
    /// is released, and [`Self::finish_basic`] records the result.
    fn basic_credential(
        &mut self,
        peer: &str,
        credentials: &str,
    ) -> Result<PendingAuthorization, AuthenticationError> {
        let decoded = general_purpose::STANDARD.decode(credentials)?;
        let utf8 = std::str::from_utf8(&decoded)?;
        let Some((user, pass)) = utf8.split_once(':') else {
            return Err(AuthenticationError::ParseError(
                "basic authentication formatted wrong".to_string(),
            ));
        };
        self.ban_patrol.patrole_ban(peer)?;
        Ok(PendingAuthorization::Password {
            username: user.to_string(),
            password: pass.to_string(),
        })
    }

    /// Authorise a request as far as the map can, under the lock.
    ///
    /// A bearer token is decided here. A Basic credential comes back as
    /// [`PendingAuthorization::Password`]: the caller releases the lock, runs
    /// [`Self::check_password`], and takes the lock again for
    /// [`Self::finish_basic`].
    pub async fn begin_authorization(
        &mut self,
        peer: &str,
        http_authorization_line: &str,
    ) -> Result<PendingAuthorization, SchemedAuthError> {
        match http_authorization_line.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => self
                .authorize_bearer(peer, token)
                .await
                .map(|name| {
                    PendingAuthorization::Decided(Actor::User {
                        name,
                        scheme: "bearer",
                    })
                })
                .map_err(AuthenticationError::into_bearer_error),
            Some((scheme, credentials)) if scheme.eq_ignore_ascii_case("basic") => self
                .basic_credential(peer, credentials)
                .map_err(AuthenticationError::into_basic_error),
            Some((auth, _)) => {
                Err(AuthenticationError::SchemeNotSupported(auth.to_string()).into_unknown_error())
            }
            None => Err(
                AuthenticationError::HttpParseError(http_authorization_line.to_string())
                    .into_basic_error(),
            ),
        }
    }

    /// Record a Basic password check, under the lock again.
    pub fn finish_basic(
        &mut self,
        peer: &str,
        username: String,
        checked: CheckedPassword,
    ) -> Result<Actor, SchemedAuthError> {
        self.record_checked(peer, &username, checked)
            .map(|()| Actor::User {
                name: username,
                scheme: "basic",
            })
            .map_err(AuthenticationError::into_basic_error)
    }

    /// Wait for a turn and run the password check, without holding the lock.
    ///
    /// The ban is asked twice. Before the wait, so a banned address does not
    /// queue; and once the turn has come, because the checks that ran in the
    /// meantime may have earned one. The hash is read then too, so it is the
    /// one that is stored now.
    ///
    /// An address without a recent login may have to wait longer: see
    /// [`super::hash_queue`]. The wait ends when `client` has gone.
    ///
    /// The caller keeps the [`Turn`] until it has recorded the outcome: the
    /// next check starts when that is dropped.
    pub async fn check_password(
        context: &Mutex<Self>,
        peer: &str,
        username: &str,
        password: String,
        client: Option<Connection>,
    ) -> Result<(CheckedPassword, Option<Turn>), AuthenticationError> {
        let waiting = {
            let mut context = context.lock().await;
            context.ban_patrol.patrole_ban(peer)?;
            let known = context.ban_patrol.is_known(peer);
            context.hashes.join(peer, known)?
        };
        let turn = waiting.turn(client).await?;
        let lookup = context.lock().await.password_hash(peer, username)?;
        let (outcome, turn) = turn.check::<P>(lookup.hash.clone(), password).await;
        let checked = CheckedPassword {
            outcome,
            hash: lookup.hash,
            known: lookup.known,
        };
        Ok((checked, turn))
    }

    /// Get in line to check a current password for a password change.
    ///
    /// Never with the strangers: the caller is signed in, and their count
    /// follows them to whatever address they come from.
    pub fn password_change_turn(
        &mut self,
        guesser: &Guesser,
    ) -> Result<Waiting, AuthenticationError> {
        self.password_guess_allowed(guesser)?;
        self.hashes.join(guesser.queue_key(), true)
    }

    /// How many password checks wait for their turn.
    #[cfg(test)]
    pub fn checks_waiting(&self) -> usize {
        self.hashes.waiting()
    }

    /// Whether this caller may offer a current password.
    ///
    /// Checked before the hash, so a ban that is already standing is not
    /// extended by another guess.
    pub fn password_guess_allowed(&mut self, guesser: &Guesser) -> Result<(), AuthenticationError> {
        if let Some(peer) = &guesser.peer {
            self.ban_patrol.patrole_ban(peer)?;
        }
        self.ban_patrol.patrole_ban(&guesser.actor)
    }

    /// Count a wrong current password against the peer and against the actor,
    /// or against the actor alone when the peer is a gateway.
    ///
    /// Both are counted even when the first one has just crossed into a ban,
    /// so the actor cannot continue from a fresh address on the next try.
    /// `Ok` means the guess was counted and neither key is banned yet.
    ///
    /// The bans are read again first. The hash runs with the lock released, so
    /// a burst of parallel changes all pass the first check; counting each of
    /// them would double the ban once per request, up to 17 hours. A guess
    /// that finishes under a standing ban hears the ban and nothing else.
    pub fn note_wrong_password(
        &mut self,
        guesser: &Guesser,
        account: &str,
    ) -> Result<(), AuthenticationError> {
        self.password_guess_allowed(guesser)?;
        let peer = guesser.peer.as_deref();
        let keys: Vec<_> = peer.into_iter().chain([guesser.actor.as_str()]).collect();
        self.ban_patrol.penalize_attempt(&keys, account)
    }

    /// The password of `account` was changed: what this caller mistyped for
    /// that account on the way is forgiven, for the address and for the actor.
    /// Their misses against other accounts stay.
    ///
    /// The address gave a correct password, so it is a known one as after a
    /// login: the caller has to sign in again now.
    pub fn password_change_succeeded(&mut self, guesser: &Guesser, account: &str) {
        for key in guesser.peer.iter().chain([&guesser.actor]) {
            self.ban_patrol.forgive(key, account);
        }
        if let Some(peer) = &guesser.peer {
            self.know(peer);
        }
    }

    /// This address gave a correct password. What it still has waiting among
    /// the strangers does not have to wait there any more.
    fn know(&mut self, peer: &str) {
        self.ban_patrol.know(peer);
        self.hashes.now_known(peer);
    }

    /// What a finished check means now that the lock is held again.
    fn record_checked(
        &mut self,
        peer: &str,
        username: &str,
        checked: CheckedPassword,
    ) -> Result<(), AuthenticationError> {
        // An unknown name was hashed against a fixed dummy so the check takes
        // as long as a real one. The dummy's result is discarded: matching it
        // does not make the name real.
        if !checked.known {
            return self.record_password_check(
                peer,
                username,
                Err(AuthenticationError::IncorrectCredentials),
            );
        }
        // The lock was free while the hash ran, and the password may have been
        // changed since. The change dropped the sessions that were open; one
        // made from the old password now would outlive it. It was the right
        // password a moment ago, so it is no miss either.
        if checked.outcome.is_ok() && self.passwds.get(username) != Some(&checked.hash) {
            tracing::info!("refused {username}: the password was changed during the check");
            self.ban_patrol.patrole_ban(peer)?;
            return Err(AuthenticationError::IncorrectCredentials);
        }
        self.record_password_check(peer, username, checked.outcome)
    }

    /// The ban and penalty bookkeeping for a finished password check.
    ///
    /// Only a wrong password is a penalty. A check that could not run
    /// ([`AuthenticationError::CheckFailed`]) says nothing about the password
    /// offered and is passed back unchanged, neither counted nor cleared.
    fn record_password_check(
        &mut self,
        peer: &str,
        account: &str,
        outcome: Result<(), AuthenticationError>,
    ) -> Result<(), AuthenticationError> {
        self.ban_patrol.patrole_ban(peer)?;
        match outcome {
            Ok(()) => {
                self.ban_patrol.forgive(peer, account);
                self.know(peer);
                Ok(())
            }
            Err(AuthenticationError::IncorrectCredentials) => Err(self
                .ban_patrol
                .penalize_attempt(&[peer], account)
                .err()
                .unwrap_or(AuthenticationError::IncorrectCredentials)),
            Err(other) => Err(other),
        }
    }

    /// Authorise a request and say who it is, all under one borrow.
    ///
    /// The handler runs [`Self::begin_authorization`] and
    /// [`Self::finish_basic`] itself, with the password check between them
    /// outside the lock. Only the tests use this.
    #[cfg(test)]
    pub async fn authorize_request(
        &mut self,
        peer: &str,
        http_authorization_line: &str,
    ) -> Result<Actor, SchemedAuthError> {
        match self
            .begin_authorization(peer, http_authorization_line)
            .await?
        {
            PendingAuthorization::Decided(actor) => Ok(actor),
            PendingAuthorization::Password { username, password } => {
                let lookup = self
                    .password_hash(peer, &username)
                    .map_err(AuthenticationError::into_basic_error)?;
                let checked = lookup.check::<P>(&password);
                self.finish_basic(peer, username, checked)
            }
        }
    }

    pub fn credentials_from_body(body: &[u8]) -> Result<(String, String), AuthenticationError> {
        let credentials = serde_json::from_slice::<Login>(body)?;
        Ok((credentials.username, credentials.password))
    }

    /// The stored hash for `username`, after the ban check.
    ///
    /// An unknown name comes back as [`PasswordLookup::known`] `false` with
    /// [`UNKNOWN_USER_HASH`], and is not penalised here. The caller runs
    /// `crypt` against that hash outside this mutex and then records a wrong
    /// password, so the refusal is not faster than a real account.
    pub fn password_hash(
        &mut self,
        peer: &str,
        username: &str,
    ) -> Result<PasswordLookup, AuthenticationError> {
        self.ban_patrol.patrole_ban(peer)?;
        match self.passwds.get(username) {
            Some(hash) => Ok(PasswordLookup {
                hash: hash.clone(),
                known: true,
            }),
            None => Ok(PasswordLookup {
                hash: UNKNOWN_USER_HASH.to_string(),
                known: false,
            }),
        }
    }

    /// Records the password result and, on success, inserts the session.
    ///
    /// Called again under the mutex after the password check has finished.
    /// A check that could not run is reported and not counted as a guess.
    pub async fn establish_session(
        &mut self,
        peer: &str,
        username: String,
        checked: CheckedPassword,
    ) -> Result<Session, AuthenticationError> {
        self.record_checked(peer, &username, checked)?;

        let token = super::secret::alphanumeric(64);
        self.new_and_remove_expired_tokens(token.clone(), username.clone())
            .await;

        Ok(Session {
            id: token, // according Redfish spec, id refers to the session id.
            // which is not equal to the access-token. for now use
            // the token.
            name: "User Session".to_string(),
            description: "User Session".to_string(),
            username,
        })
    }

    /// The three login steps in one call, without the lock release between
    /// them. Only the tests use it; the handler runs the steps itself.
    #[cfg(test)]
    pub async fn authenticate_request(
        &mut self,
        peer: &str,
        body: &[u8],
    ) -> Result<Session, AuthenticationError> {
        let (username, password) = Self::credentials_from_body(body)?;
        let lookup = self.password_hash(peer, &username)?;
        let checked = lookup.check::<P>(&password);
        self.establish_session(peer, username, checked).await
    }
}

/// What [`AuthenticationContext::begin_authorization`] left to do.
pub enum PendingAuthorization {
    /// Decided under the lock (a bearer token).
    Decided(Actor),
    /// A Basic credential whose password is still to be checked, outside the
    /// lock.
    Password { username: String, password: String },
}

/// A password check that has run and is not recorded yet.
pub struct CheckedPassword {
    outcome: Result<(), AuthenticationError>,
    /// The hash it was checked against, to see that it is still the stored one.
    hash: String,
    /// False when the name has no shadow entry and [`UNKNOWN_USER_HASH`] was
    /// checked in its place. The outcome then says nothing.
    known: bool,
}

/// Who a password offered inside an authenticated request counts against.
///
/// The person asking has a count of their own, as distinct from their source
/// address: a password change is already authenticated, so rotating the source
/// address would otherwise start the count over.
#[derive(Clone, Debug)]
pub struct Guesser {
    /// The source address, when it says something about the caller.
    peer: Option<String>,
    /// The person. The prefix keeps this key from colliding with an address
    /// of the same spelling, and a local account from a gateway's user.
    actor: String,
}

impl Guesser {
    /// Whose place in the queue of password checks this caller takes.
    pub fn queue_key(&self) -> &str {
        self.peer.as_deref().unwrap_or(&self.actor)
    }

    /// Somebody who signed in to this board from `peer`.
    pub fn direct(peer: &str, actor: &str) -> Self {
        Self {
            peer: Some(peer.to_string()),
            actor: format!("actor:{actor}"),
        }
    }

    /// Somebody a gateway with a verified certificate vouches for.
    ///
    /// Every user of the gateway comes from the gateway's address. Counting
    /// that address would let one of them lock out the others, so only the
    /// person is counted.
    pub fn behind_gateway(actor: &str) -> Self {
        Self {
            peer: None,
            actor: format!("gateway:{actor}"),
        }
    }
}

/// What [`AuthenticationContext::password_hash`] found.
pub struct PasswordLookup {
    pub hash: String,
    /// `false` for a name that is not in the shadow cache.
    pub known: bool,
}

#[cfg(test)]
impl PasswordLookup {
    /// The check in place, for the tests that do not need the queue.
    fn check<P: PasswordValidator>(self, password: &str) -> CheckedPassword {
        CheckedPassword {
            outcome: P::validate(&self.hash, password),
            hash: self.hash,
            known: self.known,
        }
    }
}

/// Username typed at login, for the audit line. The password is never placed
/// here: the middleware cannot read the body after the login handler has run.
#[derive(Clone, Debug)]
pub struct LoginName(pub String);

/// The factory-password gate refused this request. Matched on the gate
/// itself, not on status 403, so another 403 is still logged as itself.
#[derive(Clone, Copy, Debug)]
pub struct FactoryGate;

/// Who a request is, for the audit line.
///
/// `Loopback` is named rather than folded into "authenticated": it is the
/// board acting on itself (the on-board `tpi` with the local token from
/// [`super::local_token`]), and a confirmation of a network change from there
/// proves nothing about whether the new address is reachable. Loopback without
/// that token gets a 401 like any other peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    /// The board itself: a loopback peer with the on-board local token.
    Loopback,
    User {
        name: String,
        scheme: &'static str,
    },
}

impl std::fmt::Display for Actor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Actor::Loopback => write!(f, "loopback (local token)"),
            Actor::User { name, scheme } => write!(f, "{} ({})", name, scheme),
        }
    }
}

/// The short name an audit line uses. A request that carries no actor is
/// `unattributed`. Display stays the longer form; this is the one the
/// confirm and TLS handlers share.
pub fn actor_label(actor: Option<&Actor>) -> String {
    match actor {
        Some(Actor::User { name, .. }) => name.clone(),
        Some(Actor::Loopback) => "loopback".to_string(),
        None => "unattributed".to_string(),
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Session {
    pub id: String,
    name: String,
    description: String,
    username: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct Login {
    username: String,
    password: String,
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::ops::Sub;

    /// Every token in a test context belongs to this user, so a test can
    /// assert that authorising by token still names who is acting.
    pub const TEST_TOKEN_OWNER: &str = "token_owner";

    pub fn build_test_context(
        token_data: impl IntoIterator<Item = (String, Instant)>,
        user_data: impl IntoIterator<Item = (String, String)>,
    ) -> AuthenticationContext<UnixValidator> {
        let token_data = token_data
            .into_iter()
            .map(|(token, seen)| (token, (TEST_TOKEN_OWNER.to_string(), seen)));

        AuthenticationContext {
            token_store: HashMap::from_iter(token_data),
            passwds: HashMap::from_iter(user_data),
            password_validator: PhantomData::<UnixValidator>,
            expire_timeout: Duration::from_secs(20),
            ban_patrol: BanPatrol::new(10),
            hashes: HashQueue::new(20),
            local_token: None,
        }
    }

    #[actix_web::test]
    async fn a_changed_password_hash_drops_existing_tokens() {
        let mut context = build_test_context(
            [("123".to_string(), Instant::now())],
            [("root".to_string(), "old-hash".to_string())],
        );
        context.reload_password_cache([("root".to_string(), "old-hash".to_string())].into_iter());
        assert!(context
            .authorize_request("peer", "Bearer 123")
            .await
            .is_ok());

        context.reload_password_cache([("root".to_string(), "new-hash".to_string())].into_iter());
        assert!(context
            .authorize_request("peer", "Bearer 123")
            .await
            .is_err());
    }

    #[actix_web::test]
    async fn logout_drops_only_that_token() {
        let mut context = build_test_context(
            [
                ("keep".to_string(), Instant::now()),
                ("drop".to_string(), Instant::now()),
            ],
            Vec::<(String, String)>::new(),
        );
        context.revoke_bearer("drop");
        assert!(context
            .authorize_request("peer", "Bearer keep")
            .await
            .is_ok());
        assert!(context
            .authorize_request("peer", "Bearer drop")
            .await
            .is_err());
    }

    #[actix_web::test]
    async fn test_token_failures() {
        let now = Instant::now();
        let twenty_sec_ago = now.sub(Duration::from_secs(20));
        let mut context = build_test_context(
            [("123".to_string(), now), ("2".to_string(), twenty_sec_ago)],
            Vec::new(),
        );

        assert_eq!(
            context
                .authorize_request("peer", "Bearer 1234")
                .await
                .unwrap_err()
                .1,
            AuthenticationError::NoMatch("1234".to_string())
        );

        assert_eq!(
            context
                .authorize_request("peer", "Bearer 2")
                .await
                .unwrap_err()
                .1,
            AuthenticationError::TokenExpired(twenty_sec_ago)
        );

        // After expired error, the token gets removed. Subsequent calls for that token will
        // therefore return "NoMatch"
        assert_eq!(
            context
                .authorize_request("peer", "Bearer 2")
                .await
                .unwrap_err()
                .1,
            AuthenticationError::NoMatch("2".to_string())
        );
    }

    #[actix_web::test]
    async fn test_happy_flow() {
        let mut context = build_test_context(
            [
                ("123".to_string(), Instant::now()),
                ("2".to_string(), Instant::now().sub(Duration::from_secs(20))),
            ],
            Vec::new(),
        );
        // Not merely `Ok`: a bearer token has to come back naming its user,
        // or every audit line written for a logged-in operator reads the same
        // and the trail cannot answer who did it.
        assert_eq!(
            Ok(Actor::User {
                name: TEST_TOKEN_OWNER.to_string(),
                scheme: "bearer",
            }),
            context.authorize_request("peer1", "Bearer 123").await
        );
    }

    #[actix_web::test]
    async fn authentication_errors() {
        let mut context = build_test_context(
            Vec::new(),
            [("test_user".to_string(), "password".to_string())],
        );

        assert!(matches!(
            context
                .authenticate_request("peer1", b"{not a valid json")
                .await
                .unwrap_err(),
            AuthenticationError::ParseError(_)
        ));

        let json = serde_json::to_vec(&Login {
            username: "John".to_string(),
            password: "1234".to_string(),
        })
        .unwrap();

        assert_eq!(
            context
                .authenticate_request("peer", &json)
                .await
                .unwrap_err(),
            AuthenticationError::IncorrectCredentials
        );
        let json = serde_json::to_vec(&Login {
            username: "test_user".to_string(),
            password: "1234".to_string(),
        })
        .unwrap();

        assert_eq!(
            context
                .authenticate_request("peer", &json)
                .await
                .unwrap_err(),
            AuthenticationError::IncorrectCredentials
        );
    }

    #[actix_web::test]
    async fn pass_authentication() {
        let mut context = build_test_context(
            Vec::new(),
            [("test_user".to_string(), "password".to_string())],
        );
        let json = serde_json::to_vec(&Login {
            username: "test_user".to_string(),
            password: "password".to_string(),
        })
        .unwrap();

        assert_eq!(
            context
                .authenticate_request("peer", &json)
                .await
                .unwrap_err(),
            AuthenticationError::IncorrectCredentials
        );
    }

    fn context_with_attempts(attempts: usize) -> AuthenticationContext<UnixValidator> {
        AuthenticationContext {
            token_store: HashMap::new(),
            passwds: HashMap::new(),
            password_validator: PhantomData,
            expire_timeout: Duration::from_secs(20),
            ban_patrol: BanPatrol::new(attempts),
            hashes: HashQueue::new(20),
            local_token: None,
        }
    }

    /// Two wrong current passwords ban the address and the actor. A new
    /// address does not reset the actor, and a different actor does not
    /// reset the address.
    #[test]
    fn a_wrong_password_change_counts_against_the_peer_and_the_actor() {
        let mut context = context_with_attempts(2);
        assert!(context
            .password_guess_allowed(&Guesser::direct("10.0.0.1:1", "root"))
            .is_ok());
        assert!(context
            .note_wrong_password(&Guesser::direct("10.0.0.1:1", "root"), "root")
            .is_ok());
        assert!(context
            .note_wrong_password(&Guesser::direct("10.0.0.1:1", "root"), "root")
            .unwrap_err()
            .retry_after()
            .is_some());
        assert!(context
            .password_guess_allowed(&Guesser::direct("10.0.0.2:1", "root"))
            .is_err());
        assert!(context
            .password_guess_allowed(&Guesser::direct("10.0.0.2:1", "other"))
            .is_ok());
        assert!(context
            .password_guess_allowed(&Guesser::direct("10.0.0.1:1", "other"))
            .is_err());
    }

    /// Misses that finish under a ban are refused, not counted, and a change
    /// that succeeds forgives the address and the actor.
    #[test]
    fn a_miss_under_a_ban_does_not_extend_it_and_a_success_clears_both_keys() {
        let mut context = context_with_attempts(2);
        for _ in 0..30 {
            let _ = context.note_wrong_password(&Guesser::direct("10.0.0.1", "ada"), "root");
        }
        for actor in ["ada", "bea"] {
            let wait = context
                .password_guess_allowed(&Guesser::direct("10.0.0.1", actor))
                .unwrap_err()
                .retry_after()
                .unwrap();
            assert!(wait <= 60, "{wait}");
        }

        context.password_change_succeeded(&Guesser::direct("10.0.0.1", "ada"), "root");
        assert!(context
            .password_guess_allowed(&Guesser::direct("10.0.0.1", "ada"))
            .is_ok());
        assert!(
            context
                .note_wrong_password(&Guesser::direct("10.0.0.1", "ada"), "root")
                .is_ok(),
            "both counts start again"
        );
    }

    static HASHES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Refuses everything, and counts how often it had to work.
    struct Counting;
    impl PasswordValidator for Counting {
        fn validate(_: &str, _: &str) -> Result<(), AuthenticationError> {
            HASHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(AuthenticationError::IncorrectCredentials)
        }
    }

    /// A burst that passed the first ban check together. The third miss is the
    /// ban, and nothing that waited behind it is hashed.
    #[tokio::test]
    async fn a_ban_earned_in_the_queue_stops_the_hashes_behind_it() {
        let context = Mutex::new(AuthenticationContext {
            token_store: HashMap::new(),
            passwds: HashMap::from([("root".to_string(), "hash".to_string())]),
            password_validator: PhantomData::<Counting>,
            expire_timeout: Duration::from_secs(20),
            ban_patrol: BanPatrol::new(3),
            hashes: HashQueue::new(20),
            local_token: None,
        });
        let burst = (0..8).map(|_| async {
            let checked =
                AuthenticationContext::check_password(&context, "peer", "root", "x".into(), None)
                    .await;
            match checked {
                Ok((checked, _turn)) => context
                    .lock()
                    .await
                    .establish_session("peer", "root".into(), checked)
                    .await
                    .map(|_| ()),
                Err(e) => Err(e),
            }
        });
        let refused = futures::future::join_all(burst).await;
        assert!(refused.iter().all(Result::is_err));
        assert_eq!(HASHES.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// Three misses against root, then a change of the caller's own password,
    /// again and again. The own change must not make the count start over.
    #[test]
    fn changing_your_own_password_keeps_the_misses_against_another_account() {
        for guesser in [
            Guesser::direct("10.0.0.1", "ada"),
            Guesser::behind_gateway("ada"),
        ] {
            let mut context = context_with_attempts(5);
            for _ in 0..3 {
                assert!(context.note_wrong_password(&guesser, "root").is_ok());
            }
            assert!(context.note_wrong_password(&guesser, "ada").is_ok());
            context.password_change_succeeded(&guesser, "ada");
            assert!(context.note_wrong_password(&guesser, "root").is_ok());
            assert!(context.note_wrong_password(&guesser, "root").is_err());
        }
    }

    /// Guess root's password, log in to an account of one's own before the
    /// limit, and again. The login takes back only its own misses.
    #[tokio::test]
    async fn a_login_keeps_the_misses_against_another_account() {
        let own = pwhash::sha512_crypt::hash("own").unwrap();
        for scheme in ["login", "basic"] {
            let mut context = context_with_attempts(5);
            context.passwds.insert("ada".into(), own.clone());
            let mut offer = async |user: &str, password: &str| {
                if scheme == "login" {
                    let body = format!(r#"{{"username":"{user}","password":"{password}"}}"#);
                    let session = context.authenticate_request("peer", body.as_bytes()).await;
                    session.map(|_| ())
                } else {
                    let line = general_purpose::STANDARD.encode(format!("{user}:{password}"));
                    let actor = context
                        .authorize_request("peer", &format!("Basic {line}"))
                        .await;
                    actor.map(|_| ()).map_err(|e| e.1)
                }
            };
            let miss = Err(AuthenticationError::IncorrectCredentials);
            for _ in 0..3 {
                assert_eq!(offer("root", "guess").await, miss, "{scheme}");
                assert_eq!(offer("ada", "own").await, Ok(()), "{scheme}");
                assert_eq!(offer("ada", "typo").await, miss, "{scheme}");
                assert_eq!(offer("ada", "own").await, Ok(()), "{scheme}");
            }
            assert_eq!(offer("root", "guess").await, miss, "{scheme}");
            let fifth = offer("root", "guess").await.unwrap_err();
            assert!(fifth.retry_after().is_some(), "{scheme}: {fifth}");
        }
    }

    #[test]
    fn an_unknown_name_is_given_the_dummy_hash() {
        let mut context = build_test_context(Vec::new(), Vec::new());
        let lookup = context.password_hash("peer", "nobody").unwrap();
        assert!(!lookup.known);
        assert_eq!(lookup.hash, UNKNOWN_USER_HASH);
    }

    /// The dummy is a real `$6$` SHA-512 crypt, so `crypt` does the same work
    /// it does for a shadow entry. A password that matches that crypt is still
    /// refused, and the miss counts.
    #[test]
    fn the_dummy_hash_is_run_and_a_match_is_discarded_and_counted() {
        let mut context = build_test_context(Vec::new(), Vec::new());
        // One counted miss is enough to observe: it crosses straight into a ban.
        context.ban_patrol = BanPatrol::new(1);

        let lookup = context.password_hash("peer", "nobody").unwrap();
        assert!(!lookup.known);
        assert!(lookup.hash.starts_with("$6$"));
        assert_eq!(lookup.hash, UNKNOWN_USER_HASH);
        // `Ok` means `crypt` read the hash and the password matched it. A
        // weakened stand-in (`!`, `*`, or a string crypt cannot read) cannot
        // produce this.
        assert_eq!(
            UnixValidator::validate(&lookup.hash, "not-a-real-password"),
            Ok(())
        );

        let checked = lookup.check::<UnixValidator>("not-a-real-password");
        let refused = context.finish_basic("peer", "nobody".to_string(), checked);
        assert!(matches!(
            refused.unwrap_err().1,
            AuthenticationError::ExceededAllowedAttempts(_)
        ));
        assert!(matches!(
            context.password_hash("peer", "nobody"),
            Err(AuthenticationError::ExceededAllowedAttempts(_))
        ));
    }
}
