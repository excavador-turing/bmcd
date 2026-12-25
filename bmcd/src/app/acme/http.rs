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

//! The HTTPS client the ACME library talks through: reqwest on the system's
//! OpenSSL. It trusts the configured CA bundle and nothing else, follows no
//! redirect, and reads no more than a limit from a server it does not trust.

use bytes::Bytes;
use http_body_util::BodyExt;
use instant_acme::{BodyWrapper, BytesResponse, Error, HttpClient};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// A directory, an order or a chain is a few kilobytes.
const MAX_RESPONSE: usize = 512 * 1024;
/// Everything one attempt reads. A real one is well under 100 KiB; a CA can
/// ask for the same answer again and again.
const MAX_ATTEMPT: usize = 2 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the CA last asked to be left alone, on any refusal. The library
/// passes this on for rate limits only.
#[derive(Clone, Default)]
pub struct RetryAfter(Arc<Mutex<Option<Duration>>>);

impl RetryAfter {
    pub fn get(&self) -> Option<Duration> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, wait: Duration) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(wait);
    }
}

pub struct Https {
    client: reqwest::Client,
    retry_after: RetryAfter,
    /// Bytes of answers so far. A client is made for each attempt.
    read: Arc<AtomicUsize>,
}

impl Https {
    pub fn new(ca_bundle: &str, retry_after: RetryAfter) -> Result<Self, String> {
        let roots = reqwest::Certificate::from_pem_bundle(ca_bundle.as_bytes())
            .map_err(|_| "the CA bundle cannot be read".to_string())?;
        if roots.is_empty() {
            return Err("the CA bundle holds no certificate".to_string());
        }
        let mut builder = reqwest::Client::builder()
            .use_native_tls()
            .tls_built_in_root_certs(false)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
        let client = builder
            .build()
            .map_err(|e| format!("cannot set up the HTTPS client: {e}"))?;
        Ok(Https {
            client,
            retry_after,
            read: Arc::default(),
        })
    }
}

/// `Retry-After`: seconds, or an HTTP date.
fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    SystemTime::from(date).duration_since(now).ok()
}

fn other(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::Other(message.into())
}

impl HttpClient for Https {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let client = self.client.clone();
        let retry_after = self.retry_after.clone();
        let total = self.read.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            // The library's body cannot fail to collect.
            let body = match body.collect().await {
                Ok(body) => body.to_bytes(),
                Err(never) => match never {},
            };
            let mut response = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(|e| Error::Other(Box::new(e)))?;

            let status = response.status();
            if status.is_client_error() || status.is_server_error() {
                if let Some(wait) = response
                    .headers()
                    .get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| parse_retry_after(v, SystemTime::now()))
                {
                    retry_after.set(wait);
                }
            }

            let mut out = http::Response::new(());
            *out.status_mut() = status;
            *out.headers_mut() = std::mem::take(response.headers_mut());

            let mut read = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| Error::Other(Box::new(e)))?
            {
                if read.len() + chunk.len() > MAX_RESPONSE {
                    return Err(other("the CA's answer is too large"));
                }
                if total.fetch_add(chunk.len(), Ordering::Relaxed) + chunk.len() > MAX_ATTEMPT {
                    return Err(other("the CA sent too much in one attempt"));
                }
                read.extend_from_slice(&chunk);
            }

            Ok(BytesResponse {
                parts: out.into_parts().0,
                body: Box::new(Bytes::from(read)),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_is_seconds_or_a_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(
            parse_retry_after("120", now),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:50:37 GMT", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("-1", now), None);
    }
}
