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

//! `GET` and `PUT /api/bmc/syslog`: the collector this board ships logs to.
//!
//! Path form only. There is no legacy `opt=`/`type=` spelling. The factory-
//! password gate refuses both verbs: a stranger who knows `turing` must not
//! be able to point the board's logs at a collector of their choosing.
//!
//! A successful `PUT` answers first. rsyslog is restarted about one second
//! later, so the answer can leave before the daemon that would have carried
//! it is bounced.

use crate::api::audit_value::AuditValue;
use crate::app::syslog::{Collector, Error, Proposal};
use actix_web::error::{InternalError, JsonPayloadError};
use actix_web::http::{header, StatusCode};
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use serde_json::json;

const JSON_REQUIRED: &str =
    "Send the request as JSON: {\"enable\": true, \"host\": \"logs.example\", \"port\": 514, \"protocol\": \"udp\"}.";

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource("/syslog")
            .app_data(
                web::JsonConfig::default()
                    .limit(4 * 1024)
                    .error_handler(|error, _| bad_body(error)),
            )
            .route(web::get().to(get_syslog))
            .route(web::put().to(put_syslog)),
    );
}

fn bad_body(error: JsonPayloadError) -> actix_web::Error {
    let status = error.status_code();
    let detail = match status {
        StatusCode::PAYLOAD_TOO_LARGE => "the request is too large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => JSON_REQUIRED,
        _ => JSON_REQUIRED,
    };
    InternalError::from_response(error, problem_response(status, detail)).into()
}

fn problem_response(status: StatusCode, detail: &str) -> HttpResponse {
    HttpResponse::build(status)
        .insert_header((header::CONTENT_TYPE, "application/problem+json"))
        .json(json!({
            "type": "about:blank",
            "title": status.canonical_reason().unwrap_or("Error"),
            "status": status.as_u16(),
            "detail": detail,
        }))
}

fn refuse(error: Error) -> HttpResponse {
    let status = match error {
        Error::Invalid(_) | Error::CheckFailed(_) => StatusCode::BAD_REQUEST,
        Error::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    problem_response(status, &error.to_string())
}

async fn get_syslog(collector: web::Data<Collector>) -> HttpResponse {
    let collector = collector.get_ref().clone();
    match web::block(move || collector.load()).await {
        Ok(Ok(settings)) => HttpResponse::Ok().json(settings),
        Ok(Err(e)) => refuse(e),
        Err(e) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("the request did not complete: {e}"),
        ),
    }
}

async fn put_syslog(
    request: HttpRequest,
    collector: web::Data<Collector>,
    body: web::Json<Proposal>,
) -> HttpResponse {
    let collector_for_store = collector.get_ref().clone();
    let proposal = body.into_inner();
    let stored = web::block(move || collector_for_store.store(proposal)).await;
    let settings = match stored {
        Ok(Ok(settings)) => settings,
        Ok(Err(e)) => return refuse(e),
        Err(e) => {
            return problem_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("the request did not complete: {e}"),
            )
        }
    };

    // What is in force now: `{"enable": true}` alone names no host.
    request.extensions_mut().insert(AuditValue(vec![
        ("enable", settings.enable.to_string()),
        ("host", settings.host.clone()),
        ("port", settings.port.to_string()),
        ("protocol", settings.protocol.as_str().to_string()),
    ]));

    let collector = collector.get_ref().clone();
    let delay = collector.restart_delay();
    // Arm the restart before the answer leaves. If the client cuts the
    // connection after the store, Drop still starts it.
    let mut restart = RestartAfterStore {
        collector: Some(collector),
        delay,
    };
    restart.schedule();

    HttpResponse::Ok().json(settings)
}

struct RestartAfterStore {
    collector: Option<Collector>,
    delay: std::time::Duration,
}

impl RestartAfterStore {
    fn schedule(&mut self) {
        let Some(collector) = self.collector.take() else {
            return;
        };
        let delay = self.delay;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = web::block(move || collector.restart()).await;
        });
    }
}

impl Drop for RestartAfterStore {
    fn drop(&mut self) {
        self.schedule();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::syslog::{Protocol, Settings};
    use actix_web::test::{call_service, init_service, TestRequest};
    use actix_web::App;
    use std::sync::Arc;

    async fn app(
        dir: &std::path::Path,
    ) -> impl actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    > {
        let collector = Collector::for_test(dir, Arc::new(|| Ok(())));
        init_service(
            App::new()
                .app_data(web::Data::new(collector))
                .configure(config),
        )
        .await
    }

    #[actix_web::test]
    async fn get_returns_the_defaults_when_nothing_is_configured() {
        let dir = tempfile::TempDir::with_prefix("syslog-api-get").unwrap();
        let app = app(dir.path()).await;
        let response = call_service(&app, TestRequest::get().uri("/syslog").to_request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Settings = actix_web::test::read_body_json(response).await;
        assert!(!body.enable);
        assert_eq!(body.host, "");
        assert_eq!(body.port, 514);
        assert_eq!(body.protocol, Protocol::Udp);
    }

    #[actix_web::test]
    async fn put_refuses_a_host_that_is_not_written_into_the_file() {
        let dir = tempfile::TempDir::with_prefix("syslog-api-host").unwrap();
        let app = app(dir.path()).await;
        let response = call_service(
            &app,
            TestRequest::put()
                .uri("/syslog")
                .set_json(json!({"enable": true, "host": "logs.example\nfoo"}))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
    }

    #[actix_web::test]
    async fn put_then_disable_keeps_the_last_values() {
        let dir = tempfile::TempDir::with_prefix("syslog-api-disable").unwrap();
        let app = app(dir.path()).await;
        let response = call_service(
            &app,
            TestRequest::put()
                .uri("/syslog")
                .set_json(json!({
                    "enable": true,
                    "host": "logs.example",
                    "port": 1514,
                    "protocol": "tcp"
                }))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let response = call_service(
            &app,
            TestRequest::put()
                .uri("/syslog")
                .set_json(json!({"enable": false}))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Settings = actix_web::test::read_body_json(response).await;
        assert!(!body.enable);
        assert_eq!(body.host, "logs.example");
        assert_eq!(body.port, 1514);
        assert_eq!(body.protocol, Protocol::Tcp);
    }
}
