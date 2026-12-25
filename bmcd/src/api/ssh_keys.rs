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

//! `/api/bmc/access/ssh-keys`: list, add and remove root's SSH public keys.
//!
//! Like the rest of `/access` and unlike the legacy dispatcher, these take a
//! JSON body and write their own audit line: the action, the fingerprint, the
//! actor and the peer. The key is not logged, and nothing that was sent is
//! repeated in a refusal, because it may be a private key pasted by mistake.
//!
//! Who may call them is decided by the authentication middleware, as for
//! every route under `/api/bmc`. They are deliberately not among the calls a
//! board on its factory password answers: a stranger who knows that password
//! must not be able to leave a key behind that outlives the password change.

use crate::api::into_legacy_response::LegacyResponse;
use crate::app::ssh_keys::{
    is_fingerprint, Added, AuthorizedKeys, KeyError, NewKey, Removed, StoreError,
};
use crate::authentication::authentication_context::{actor_label, Actor};
use actix_web::error::JsonPayloadError;
use actix_web::http::StatusCode;
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use serde::Deserialize;

/// A request holds one key line or one fingerprint.
const MAX_REQUEST_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
struct AddKey {
    /// One public key line, as in a `.pub` file.
    key: String,
}

#[derive(Deserialize)]
struct RemoveKey {
    fingerprint: String,
}

/// The `ssh-keys` resource, on the file it manages.
pub fn resource(store: AuthorizedKeys) -> actix_web::Resource {
    web::resource("/ssh-keys")
        .app_data(web::Data::new(store))
        .app_data(
            web::JsonConfig::default()
                .limit(MAX_REQUEST_BYTES)
                .error_handler(|error, request| bad_body(error, request).into()),
        )
        .route(web::get().to(list))
        .route(web::post().to(add))
        .route(web::delete().to(remove))
}

/// A body that is not the JSON asked for. The parser's own message can quote
/// what was sent, so it is not used.
fn bad_body(error: JsonPayloadError, request: &HttpRequest) -> LegacyResponse {
    let status = error.status_code();
    let message = match status {
        StatusCode::PAYLOAD_TOO_LARGE => "the request is too large",
        _ if request.method() == actix_web::http::Method::DELETE => {
            "send JSON: {\"fingerprint\": \"SHA256:...\"}"
        }
        _ => "send JSON: {\"key\": \"ssh-ed25519 AAAA... comment\"}",
    };
    LegacyResponse::Error(status, message.into())
}

fn who(request: &HttpRequest) -> (String, String) {
    let actor = actor_label(request.extensions().get::<Actor>());
    let peer = request
        .connection_info()
        .peer_addr()
        .unwrap_or_default()
        .to_string();
    (actor, peer)
}

/// The file work, off the server's own threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, LegacyResponse> {
    let done = web::block(work).await.map_err(|e| {
        LegacyResponse::Error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("the request did not complete: {e}").into(),
        )
    })?;
    done.map_err(|error| {
        let status = match error {
            StoreError::NotFound => StatusCode::NOT_FOUND,
            StoreError::Io { .. } | StoreError::NotDurable { .. } => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            StoreError::Full => StatusCode::INSUFFICIENT_STORAGE,
            StoreError::Symlink(_)
            | StoreError::WrongKind(_)
            | StoreError::TooLarge(_)
            | StoreError::TooMany
            | StoreError::Restricted => StatusCode::CONFLICT,
        };
        if status != StatusCode::NOT_FOUND {
            tracing::warn!("SSH keys: {error}");
        }
        LegacyResponse::Error(status, error.to_string().into())
    })
}

/// The audit line: what goes to the system log as well (see `main.rs`).
fn audit(action: &str, fingerprint: &str, actor: &str, peer: &str, outcome: &str) {
    tracing::info!(
        target: "audit",
        action,
        fingerprint,
        actor,
        peer,
        outcome,
        "{action} {fingerprint} by {actor} from {peer}: {outcome}"
    );
}

/// The change and its audit line in one piece of blocking work: it runs to the
/// end also when the client has gone and the request is dropped, so there is
/// no change without a line.
fn add_and_audit(
    store: &AuthorizedKeys,
    new: NewKey,
    actor: &str,
    peer: &str,
) -> Result<Added, StoreError> {
    let fingerprint = new.fingerprint().to_string();
    let added = store.add(new);
    let outcome = match &added {
        Ok(added) if added.added => "added".to_string(),
        Ok(_) => "already there, nothing changed".to_string(),
        Err(error) => error.to_string(),
    };
    audit("ssh_key_add", &fingerprint, actor, peer, &outcome);
    added
}

/// See [`add_and_audit`].
fn remove_and_audit(
    store: &AuthorizedKeys,
    fingerprint: &str,
    actor: &str,
    peer: &str,
) -> Result<Removed, StoreError> {
    let removed = store.remove(fingerprint);
    let outcome = match &removed {
        Ok(removed) => format!("removed, {} left", removed.keys),
        Err(error) => error.to_string(),
    };
    audit("ssh_key_remove", fingerprint, actor, peer, &outcome);
    removed
}

async fn list(store: web::Data<AuthorizedKeys>) -> Result<HttpResponse, LegacyResponse> {
    let listing = blocking(move || store.list()).await?;
    Ok(HttpResponse::Ok().json(listing))
}

async fn add(
    request: HttpRequest,
    store: web::Data<AuthorizedKeys>,
    body: web::Json<AddKey>,
) -> Result<HttpResponse, LegacyResponse> {
    let (actor, peer) = who(&request);
    let new = NewKey::parse(&body.key).map_err(|error: KeyError| {
        audit("ssh_key_add", "-", &actor, &peer, &error.to_string());
        LegacyResponse::bad_request(error.to_string())
    })?;
    let added = blocking(move || add_and_audit(&store, new, &actor, &peer)).await?;
    let status = if added.added {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(HttpResponse::build(status).json(added))
}

async fn remove(
    request: HttpRequest,
    store: web::Data<AuthorizedKeys>,
    body: web::Json<RemoveKey>,
) -> Result<HttpResponse, LegacyResponse> {
    let fingerprint = body.into_inner().fingerprint;
    if !is_fingerprint(&fingerprint) {
        return Err(LegacyResponse::bad_request(
            "`fingerprint` is SHA256: and 43 characters, as the list shows it",
        ));
    }
    let (actor, peer) = who(&request);
    let removed = blocking(move || remove_and_audit(&store, &fingerprint, &actor, &peer)).await?;
    Ok(HttpResponse::Ok().json(removed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ssh_keys::tests::{ED25519_FP, ED25519_KEY, OTHER_KEY};
    use actix_web::test::{call_service, init_service, read_body_json, TestRequest};
    use actix_web::App;
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};

    async fn answer<S, B>(app: &S, request: TestRequest) -> (StatusCode, Value)
    where
        S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
        B: actix_web::body::MessageBody,
    {
        let response = call_service(app, request.to_request()).await;
        (response.status(), read_body_json(response).await)
    }

    macro_rules! app {
        ($dir:expr) => {
            init_service(App::new().service(web::scope("/access").service(resource(
                AuthorizedKeys::new($dir.path().join(".ssh/authorized_keys")),
            ))))
            .await
        };
    }

    const URI: &str = "/access/ssh-keys";

    #[actix_web::test]
    async fn a_key_is_added_listed_and_removed() {
        let dir = tempfile::TempDir::with_prefix("ssh-api").unwrap();
        let app = app!(dir);
        let post = |key: &str| TestRequest::post().uri(URI).set_json(json!({ "key": key }));

        let (status, body) = answer(&app, TestRequest::get().uri(URI)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "keys": [], "unreadable_lines": [] }));

        let key = json!({
            "fingerprint": ED25519_FP, "type": "ssh-ed25519",
            "comment": "ed25519@test", "bits": 256, "options": false,
            "cert_authority": false
        });
        let (status, body) = answer(&app, post(ED25519_KEY)).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(body, json!({ "added": true, "key": key, "keys": 1 }));
        let (status, body) = answer(&app, post(ED25519_KEY)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "added": false, "key": key, "keys": 1 }));
        assert_eq!(answer(&app, post(OTHER_KEY)).await.0, StatusCode::CREATED);

        let delete = || {
            TestRequest::delete()
                .uri(URI)
                .set_json(json!({ "fingerprint": ED25519_FP }))
        };
        let (status, body) = answer(&app, delete()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "removed": 1, "keys": 1 }));
        let (status, body) = answer(&app, delete()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            body,
            json!({ "response": [{ "result": "no key with that fingerprint" }] })
        );
    }

    #[actix_web::test]
    async fn a_refusal_repeats_nothing_that_was_sent() {
        let dir = tempfile::TempDir::with_prefix("ssh-api-bad").unwrap();
        let app = app!(dir);
        const SECRET: &str = "c2VjcmV0c2VjcmV0";
        let private = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n");
        let json_type = ("content-type", "application/json");
        for (request, expected) in [
            (
                TestRequest::post()
                    .uri(URI)
                    .set_json(json!({ "key": private })),
                StatusCode::BAD_REQUEST,
            ),
            // A bare string: serde's own message would quote it.
            (
                TestRequest::post().uri(URI).set_json(json!(SECRET)),
                StatusCode::BAD_REQUEST,
            ),
            (
                TestRequest::post()
                    .uri(URI)
                    .insert_header(json_type)
                    .set_payload(private.clone()),
                StatusCode::BAD_REQUEST,
            ),
            (
                TestRequest::post()
                    .uri(URI)
                    .set_json(json!({ "key": SECRET.repeat(2000) })),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                TestRequest::delete()
                    .uri(URI)
                    .set_json(json!({ "fingerprint": SECRET })),
                StatusCode::BAD_REQUEST,
            ),
            (
                TestRequest::delete().uri(URI).set_json(json!(SECRET)),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, body) = answer(&app, request).await;
            assert_eq!(status, expected, "{body}");
            assert!(body["response"][0]["result"].is_string(), "{body}");
            assert!(!body.to_string().contains(SECRET), "{body}");
        }
        assert!(!dir.path().join(".ssh").exists(), "nothing was written");
    }

    /// A page on another site can send text/plain without asking first, so
    /// JSON under that name is not accepted.
    #[actix_web::test]
    async fn a_text_plain_post_is_refused() {
        let dir = tempfile::TempDir::with_prefix("ssh-api-text").unwrap();
        let app = app!(dir);
        let request = TestRequest::post()
            .uri(URI)
            .insert_header(("content-type", "text/plain"))
            .set_payload(json!({ "key": ED25519_KEY }).to_string());
        let (status, body) = answer(&app, request).await;
        assert!(status.is_client_error(), "{status} {body}");
        assert!(!dir.path().join(".ssh").exists(), "nothing was written");
    }

    #[actix_web::test]
    async fn a_restricted_line_is_a_conflict_that_says_so() {
        let dir = tempfile::TempDir::with_prefix("ssh-api-restricted").unwrap();
        std::fs::create_dir(dir.path().join(".ssh")).unwrap();
        let file = dir.path().join(".ssh/authorized_keys");
        std::fs::write(&file, format!("cert-authority {ED25519_KEY}\n")).unwrap();
        let app = app!(dir);
        let post = TestRequest::post()
            .uri(URI)
            .set_json(json!({ "key": ED25519_KEY }));
        let (status, body) = answer(&app, post).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let result = body["response"][0]["result"].as_str().unwrap();
        assert!(result.contains("Nothing was changed"), "{result}");
        let (_, body) = answer(&app, TestRequest::get().uri(URI)).await;
        assert_eq!(body["keys"][0]["cert_authority"], true);
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// `main.rs` sends only the `audit` target to the system log. The line is
    /// written by the same call that makes the change.
    #[test]
    fn every_change_writes_a_line_with_the_audit_target() {
        let dir = tempfile::TempDir::with_prefix("ssh-api-audit").unwrap();
        let store = AuthorizedKeys::new(dir.path().join(".ssh/authorized_keys"));
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        // A second dispatcher alive makes tracing ask all of them whether a
        // line is wanted, not only whatever another test's thread has.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        tracing::subscriber::with_default(subscriber, || {
            let new = NewKey::parse(ED25519_KEY).unwrap();
            add_and_audit(&store, new, "ada", "10.0.0.1").unwrap();
            remove_and_audit(&store, ED25519_FP, "ada", "10.0.0.1").unwrap();
            remove_and_audit(&store, ED25519_FP, "ada", "10.0.0.1").unwrap_err();
        });
        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = log.lines().filter(|l| l.contains(" audit: ")).collect();
        assert_eq!(lines.len(), 3, "{log}");
        for (line, expected) in lines.iter().zip([
            "ssh_key_add",
            "removed, 0 left",
            "no key with that fingerprint",
        ]) {
            assert!(line.contains(expected), "{line}");
            assert!(line.contains(ED25519_FP), "{line}");
            assert!(line.contains("by ada from 10.0.0.1"), "{line}");
        }
        assert!(!log.contains("AAAAC3"), "the key is not logged: {log}");
    }

    #[actix_web::test]
    async fn a_symlink_is_a_conflict() {
        let dir = tempfile::TempDir::with_prefix("ssh-api-link").unwrap();
        std::fs::create_dir(dir.path().join(".ssh")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.path().join(".ssh/authorized_keys")).unwrap();
        let app = app!(dir);
        let (status, _) = answer(&app, TestRequest::get().uri(URI)).await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
}
