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

//! `/api/bmc/otlp`: export of log records over OTLP/HTTP.
//!
//! A JSON body, because header values are secrets. A change writes an audit
//! line with the endpoint's host and nothing of the headers, and nothing that
//! was sent is repeated in a refusal of a malformed body.
//!
//! Who may call these is decided by the authentication middleware. They are
//! not among the calls a board on its factory password answers.

use crate::api::into_legacy_response::LegacyResponse;
use crate::app::acme::order::clean;
use crate::app::acme::service::Refusal;
use crate::app::otlp::service::{Change, OtlpService};
use crate::app::otlp::settings::parse_endpoint;
use crate::authentication::authentication_context::{actor_label, Actor};
use actix_web::error::JsonPayloadError;
use actix_web::http::StatusCode;
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;

/// Room for a CA certificate and the headers.
const MAX_REQUEST_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    enabled: bool,
    #[serde(default)]
    endpoint: Option<String>,
    /// Absent keeps the stored one, `null` removes it.
    #[serde(default, deserialize_with = "present")]
    ca_certificate: Option<Option<String>>,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    include_kernel: Option<bool>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource("/otlp")
            .app_data(
                web::JsonConfig::default()
                    .limit(MAX_REQUEST_BYTES)
                    .error_handler(|error, _| bad_body(error).into()),
            )
            .route(web::get().to(get))
            .route(web::put().to(put)),
    )
    .service(web::resource("/otlp/test").route(web::post().to(test)));
}

/// The parser's own message can quote what was sent, so it is not used.
fn bad_body(error: JsonPayloadError) -> LegacyResponse {
    let status = error.status_code();
    let message = match status {
        StatusCode::PAYLOAD_TOO_LARGE => "the request is too large",
        _ => {
            "send JSON: {\"enabled\": true, \"endpoint\": \"http://...\", \
             \"ca_certificate\": \"PEM\", \"headers\": {\"name\": \"value\"}, \
             \"include_kernel\": true}"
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
fn audit(request: &HttpRequest, asked: &str, outcome: &str) {
    let action = "otlp_set";
    let actor = actor_label(request.extensions().get::<Actor>());
    let peer = request
        .connection_info()
        .peer_addr()
        .unwrap_or_default()
        .to_string();
    tracing::info!(
        target: "audit",
        action,
        actor,
        peer,
        asked,
        outcome,
        "{action} by {actor} from {peer}:{asked} {outcome}"
    );
}

async fn get(service: web::Data<OtlpService>) -> HttpResponse {
    HttpResponse::Ok().json(service.view())
}

async fn put(
    request: HttpRequest,
    service: web::Data<OtlpService>,
    body: web::Json<Settings>,
) -> Result<HttpResponse, LegacyResponse> {
    let body = body.into_inner();
    let host = match body.endpoint.as_deref() {
        Some("") => None,
        Some(url) => Some(
            parse_endpoint(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| "(not a URL)".to_string()),
        ),
        None => service.endpoint_host(),
    };
    let asked = clean(&format!(
        " endpoint_host={} enabled={}",
        host.as_deref().unwrap_or("(none)"),
        body.enabled
    ));
    let change = Change {
        enabled: body.enabled,
        endpoint: body.endpoint,
        ca_certificate: body.ca_certificate,
        headers: body.headers,
        include_kernel: body.include_kernel,
    };
    // Also before the change is applied, when it takes the server away that
    // would have been told of it.
    let outcome = service
        .configure(change, || audit(&request, &asked, "requested"))
        .await;
    let said = match &outcome {
        Ok(()) => "done".to_string(),
        Err(refusal) => refusal.to_string(),
    };
    audit(&request, &asked, &said);
    outcome.map_err(refused)?;
    Ok(HttpResponse::Ok().json(service.view()))
}

async fn test(service: web::Data<OtlpService>) -> Result<HttpResponse, LegacyResponse> {
    let outcome = service.test().await.map_err(refused)?;
    Ok(HttpResponse::Ok().json(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::otlp::encode::decode;
    use crate::app::otlp::layer::QueueLayer;
    use crate::app::otlp::tests::{Board, Collector};
    use actix_web::test::{call_service, init_service, read_body_json, TestRequest};
    use actix_web::App;
    use serde_json::{json, Value};
    use tracing_subscriber::layer::SubscriberExt;

    const URI: &str = "/bmc/otlp";

    macro_rules! app {
        ($service:expr) => {
            init_service(
                App::new().service(
                    web::scope("/bmc")
                        .app_data($service.clone())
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
    async fn set_read_test_and_off() {
        let collector = Collector::start(&[]);
        let board = Board::new();
        let service = web::Data::new(board.service());
        let app = app!(service);
        let get = || TestRequest::get().uri(URI);
        let put = |body: Value| TestRequest::put().uri(URI).set_json(body);
        let test = || TestRequest::post().uri("/bmc/otlp/test");

        let (status, body) = answer(&app, get()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], false);
        assert_eq!(body["include_kernel"], true);
        assert_eq!(body["endpoint"], Value::Null);
        assert_eq!(answer(&app, test()).await.0, StatusCode::CONFLICT);

        let settings = json!({
            "enabled": true, "endpoint": collector.url, "include_kernel": false,
            "headers": { "Authorization": "Bearer s3cret" }
        });
        let (status, body) = answer(&app, put(settings)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["header_names"], json!(["authorization"]));
        for (_, body) in [(status, body), answer(&app, get()).await] {
            assert!(!body.to_string().contains("s3cret"), "{body}");
        }
        let (status, body) = answer(&app, test()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "ok": true, "status": 200, "error": null }));

        let (status, body) = answer(&app, put(json!({ "enabled": false }))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["enabled"], false);
        assert_eq!(body["endpoint"], collector.url);
        assert_eq!(body["header_names"], json!(["authorization"]));
    }

    #[actix_web::test]
    async fn refusals_repeat_nothing_that_was_sent() {
        let board = Board::new();
        let service = web::Data::new(board.service());
        let app = app!(service);
        for body in [
            json!("s3cret"),
            json!({ "enabled": true, "headers": "s3cret" }),
            json!({ "enabled": true, "header": { "a": "s3cret" } }),
            json!({ "enabled": true, "endpoint": "https://a:s3cret@example.com/" }),
            json!({ "enabled": true, "endpoint": "http://192.0.2.1/", "headers": { "s3cret key": "s3cret" } }),
            json!({ "enabled": true, "endpoint": "http://192.0.2.1/", "ca_certificate": "s3cret" }),
            json!({ "enabled": true }),
        ] {
            let request = TestRequest::put().uri(URI).set_json(&body);
            let (status, answer) = answer(&app, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(!answer.to_string().contains("s3cret"), "{answer}");
            assert!(answer["response"][0]["result"].is_string(), "{answer}");
        }
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The server that export is taken away from is told so.
    #[test]
    fn the_server_being_left_gets_the_audit_line() {
        let old = Collector::start(&[]);
        let new = Collector::start(&[]);
        let board = Board::new();
        let subscriber = tracing_subscriber::registry().with(QueueLayer(board.queue.clone()));
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        tracing::subscriber::with_default(subscriber, || {
            actix_web::rt::System::new().block_on(async {
                // Nothing is sent by itself during the test.
                let service = web::Data::new(board.patient_service());
                let app = app!(service);
                for body in [
                    json!({ "enabled": true, "endpoint": old.url, "include_kernel": false }),
                    json!({ "enabled": true, "endpoint": new.url }),
                    json!({ "enabled": false }),
                ] {
                    let request = TestRequest::put().uri(URI).set_json(body);
                    let response = call_service(&app, request.to_request()).await;
                    assert_eq!(response.status(), StatusCode::OK);
                }
            });
        });
        for (server, enabled) in [(&old, "true"), (&new, "false")] {
            let said: Vec<_> = server
                .requests()
                .iter()
                .flat_map(|r| decode::bodies(&r.body))
                .collect();
            let expected = format!("enabled={enabled} requested");
            assert!(said.iter().any(|l| l.ends_with(&expected)), "{said:?}");
        }
    }

    /// Everything logged, at any level, while settings with a secret are set,
    /// used and refused.
    #[test]
    fn no_header_value_is_logged_and_the_audit_line_names_the_host() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let collector = Collector::start(&["401 Unauthorized"]);
        let board = Board::new();
        tracing::subscriber::with_default(subscriber, || {
            actix_web::rt::System::new().block_on(async {
                let service = web::Data::new(board.service());
                let app = app!(service);
                for body in [
                    json!({ "enabled": true, "endpoint": collector.url, "include_kernel": false,
                        "headers": { "x-key": "s3cret" } }),
                    json!({ "enabled": true, "endpoint": "https://ada:hunter2@logs.example.com/?t=q9z" }),
                ] {
                    let request = TestRequest::put().uri(URI).set_json(body);
                    call_service(&app, request.to_request()).await;
                }
                let request = TestRequest::post().uri("/bmc/otlp/test");
                call_service(&app, request.to_request()).await;
                service.shutdown().await;
            });
        });
        let log = String::from_utf8(captured.0.lock().expect("log").clone()).expect("utf8");
        let lines: Vec<_> = log.lines().filter(|l| l.contains(" audit: ")).collect();
        // The second PUT is refused, so it leaves no server and says one line.
        assert_eq!(lines.len(), 2, "{log}");
        assert!(lines[0].contains("endpoint_host=127.0.0.1 enabled=true done"));
        for secret in ["s3cret", "hunter2", "q9z"] {
            assert!(!log.contains(secret), "{secret}: {log}");
        }
    }
}
