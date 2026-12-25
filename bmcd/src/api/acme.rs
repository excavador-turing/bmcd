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

//! `/api/bmc/tls/acme`: the board's own certificate from a private CA.
//!
//! Like the certificate beside it, a JSON body and not the legacy query
//! string, because the EAB key is a secret. The changes write an audit line.
//! Nothing that was sent is repeated in a refusal of a malformed body.
//!
//! Who may call them is decided by the authentication middleware. They are
//! not among the calls a board on its factory password answers.

use crate::api::into_legacy_response::LegacyResponse;
use crate::app::acme::service::{AcmeService, Change, EabChange, Refusal};
use crate::authentication::authentication_context::{actor_label, Actor};
use actix_web::error::JsonPayloadError;
use actix_web::http::StatusCode;
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use serde::{Deserialize, Deserializer};

/// Room for a CA bundle.
const MAX_REQUEST_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    directory_url: String,
    ca_bundle: String,
    #[serde(default)]
    names: Vec<String>,
    /// Absent keeps the stored key, `null` removes it.
    #[serde(default, deserialize_with = "present")]
    eab: Option<Option<EabKey>>,
    #[serde(default)]
    replace_installed: bool,
}

#[derive(Deserialize)]
struct EabKey {
    key_id: String,
    hmac_key: String,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<EabKey>>, D::Error> {
    Option::deserialize(d).map(Some)
}

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource("/acme")
            .app_data(
                web::JsonConfig::default()
                    .limit(MAX_REQUEST_BYTES)
                    .error_handler(|error, _| bad_body(error).into()),
            )
            .route(web::get().to(get))
            .route(web::put().to(put))
            .route(web::delete().to(delete)),
    )
    .service(web::resource("/acme/renew").route(web::post().to(renew)));
}

/// The parser's own message can quote what was sent, so it is not used.
fn bad_body(error: JsonPayloadError) -> LegacyResponse {
    let status = error.status_code();
    let message = match status {
        StatusCode::PAYLOAD_TOO_LARGE => "the request is too large",
        _ => {
            "send JSON: {\"directory_url\": \"https://...\", \"ca_bundle\": \"PEM\", \
             \"names\": [], \"eab\": {\"key_id\": \"...\", \"hmac_key\": \"...\"}, \
             \"replace_installed\": false}"
        }
    };
    LegacyResponse::Error(status, message.into())
}

fn refused(refusal: Refusal) -> LegacyResponse {
    let status = match refusal {
        Refusal::Invalid(_) => StatusCode::BAD_REQUEST,
        Refusal::Conflict(_) => StatusCode::CONFLICT,
        Refusal::Failed(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    LegacyResponse::Error(status, refusal.to_string().into())
}

/// The audit line: what goes to the system log as well (see `main.rs`).
fn audit(request: &HttpRequest, action: &str, outcome: &Result<(), Refusal>) {
    let actor = actor_label(request.extensions().get::<Actor>());
    let peer = request
        .connection_info()
        .peer_addr()
        .unwrap_or_default()
        .to_string();
    let outcome = match outcome {
        Ok(()) => "done".to_string(),
        Err(refusal) => refusal.to_string(),
    };
    tracing::info!(
        target: "audit",
        action,
        actor,
        peer,
        outcome,
        "{action} by {actor} from {peer}: {outcome}"
    );
}

async fn get(service: web::Data<AcmeService>) -> HttpResponse {
    HttpResponse::Ok().json(service.view())
}

async fn put(
    request: HttpRequest,
    service: web::Data<AcmeService>,
    body: web::Json<Settings>,
) -> Result<HttpResponse, LegacyResponse> {
    let body = body.into_inner();
    let change = Change {
        directory_url: body.directory_url,
        ca_bundle: body.ca_bundle,
        names: body.names,
        eab: match body.eab {
            None => EabChange::Keep,
            Some(None) => EabChange::Remove,
            Some(Some(key)) => EabChange::Set {
                key_id: key.key_id,
                hmac_key: key.hmac_key,
            },
        },
        replace_installed: body.replace_installed,
    };
    let outcome = service.configure(change);
    audit(&request, "acme_set", &outcome);
    outcome.map_err(refused)?;
    Ok(HttpResponse::Accepted().json(service.view()))
}

async fn delete(
    request: HttpRequest,
    service: web::Data<AcmeService>,
) -> Result<HttpResponse, LegacyResponse> {
    let outcome = service.disable();
    audit(&request, "acme_off", &outcome);
    outcome.map_err(refused)?;
    Ok(HttpResponse::Ok().json(service.view()))
}

async fn renew(
    request: HttpRequest,
    service: web::Data<AcmeService>,
) -> Result<HttpResponse, LegacyResponse> {
    let outcome = service.renew_now();
    audit(&request, "acme_renew", &outcome);
    outcome.map_err(refused)?;
    Ok(HttpResponse::Accepted().json(service.view()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::acme::service::tests::{change, Board, HMAC};
    use crate::tls_store::SELF_SIGNED_ISSUER;
    use actix_web::test::{call_service, init_service, read_body_json, TestRequest};
    use actix_web::App;
    use serde_json::{json, Value};

    const URI: &str = "/tls/acme";

    macro_rules! app {
        ($service:expr) => {
            init_service(
                App::new().service(
                    web::scope("/tls")
                        .app_data(web::Data::from($service.clone()))
                        .configure(config),
                ),
            )
            .await
        };
    }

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

    #[actix_web::test]
    async fn set_read_renew_and_off() {
        let board = Board::new(SELF_SIGNED_ISSUER);
        let service = board.service(true);
        let app = app!(service);
        let get = || TestRequest::get().uri(URI);
        let renew = || TestRequest::post().uri("/tls/acme/renew");

        let (status, body) = answer(&app, get()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], false);
        assert_eq!(answer(&app, renew()).await.0, StatusCode::CONFLICT);

        let ca = change("https://ca.lan/d").ca_bundle;
        let put = |body: Value| TestRequest::put().uri(URI).set_json(body);
        let settings = json!({
            "directory_url": "https://ca.lan/d", "ca_bundle": ca, "names": ["BMC.lan"],
            "eab": { "key_id": "key-1", "hmac_key": HMAC }
        });
        let (status, body) = answer(&app, put(settings)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["names"], json!(["bmc.lan"]));
        let (_, body) = answer(&app, get()).await;
        assert_eq!(body["eab_key_id"], "key-1");
        assert!(!body.to_string().contains(HMAC), "{body}");
        assert_eq!(answer(&app, renew()).await.0, StatusCode::ACCEPTED);

        // `null` removes the key; leaving it out would keep it.
        let without = json!({ "directory_url": "https://ca.lan/d", "ca_bundle": ca, "eab": null });
        let (_, body) = answer(&app, put(without)).await;
        assert_eq!(body["eab_key_id"], Value::Null);

        let (status, body) = answer(&app, TestRequest::delete().uri(URI)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], false);
    }

    #[actix_web::test]
    async fn a_malformed_body_is_not_repeated() {
        let board = Board::new(SELF_SIGNED_ISSUER);
        let service = board.service(true);
        let app = app!(service);
        for body in [
            json!(HMAC),
            json!({ "eab": { "hmac_key": HMAC } }),
            json!({ "directory_url": "x", "ca_bundle": "y", "replaceInstalled": true }),
        ] {
            let request = TestRequest::put().uri(URI).set_json(body);
            let (status, answer) = answer(&app, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!answer.to_string().contains(HMAC), "{answer}");
        }
    }

    #[actix_web::test]
    async fn an_installed_certificate_and_a_closed_port_are_conflicts() {
        for (issuer, port_80) in [("somebody's CA", true), (SELF_SIGNED_ISSUER, false)] {
            let board = Board::new(issuer);
            let service = board.service(port_80);
            let app = app!(service);
            let ca = change("https://ca.lan/d").ca_bundle;
            let request = TestRequest::put()
                .uri(URI)
                .set_json(json!({ "directory_url": "https://ca.lan/d", "ca_bundle": ca }));
            let (status, body) = answer(&app, request).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert!(body["response"][0]["result"].is_string(), "{body}");
        }
    }
}
