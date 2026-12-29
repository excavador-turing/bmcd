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

//! One `POST` of an export request, and what its answer means. Like the ACME
//! client it is reqwest on the system's OpenSSL and follows no redirect.

use super::settings::{parse_endpoint, Config};
use bytes::Bytes;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, RETRY_AFTER};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub const TIMEOUT: Duration = Duration::from_secs(10);
/// A longer wait that a server asks for is cut to this.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);
/// Of an answer, so that the connection can be used again.
const MAX_ANSWER: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    /// The server's status, when it answered.
    pub status: Option<u16>,
    /// A fixed text: nothing of the URL, the headers or the answer.
    pub text: &'static str,
    /// The batch is kept and sent again.
    pub retry: bool,
    pub retry_after: Option<Duration>,
}

/// Looks a host name up, blocking.
pub type Lookup = fn(&str) -> std::io::Result<Vec<SocketAddr>>;

pub fn system_lookup(host: &str) -> std::io::Result<Vec<SocketAddr>> {
    Ok((host, 0).to_socket_addrs()?.collect())
}

/// Name lookups on threads of their own. The runtime waits for its blocking
/// pool when the daemon exits, and a lookup can hang for long; nothing waits
/// for these threads.
struct Detached(Lookup);

/// Threads that may be looking up at once.
const MAX_LOOKUPS: usize = 4;
static LOOKUPS: AtomicUsize = AtomicUsize::new(0);

impl Resolve for Detached {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = self.0;
        Box::pin(async move {
            if LOOKUPS.fetch_add(1, Ordering::Relaxed) >= MAX_LOOKUPS {
                LOOKUPS.fetch_sub(1, Ordering::Relaxed);
                return Err("too many name lookups are waiting".into());
            }
            let (answer, answered) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("otlp-lookup".to_string())
                .spawn(move || {
                    let found = lookup(name.as_str());
                    LOOKUPS.fetch_sub(1, Ordering::Relaxed);
                    let _ = answer.send(found);
                })
                .inspect_err(|_| {
                    LOOKUPS.fetch_sub(1, Ordering::Relaxed);
                })?;
            let addresses: Addrs = Box::new(answered.await??.into_iter());
            Ok(addresses)
        })
    }
}

pub struct Sender {
    client: reqwest::Client,
    url: reqwest::Url,
    headers: HeaderMap,
}

impl Sender {
    pub fn new(config: &Config, timeout: Duration, lookup: Lookup) -> Result<Self, &'static str> {
        let url = parse_endpoint(&config.settings.endpoint).map_err(|_| "no usable endpoint")?;
        let mut builder = reqwest::Client::builder()
            .use_native_tls()
            .dns_resolver(Arc::new(Detached(lookup)))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeout)
            .timeout(timeout);
        if let Some(pem) = &config.settings.ca_certificate {
            let roots = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| "the CA certificate cannot be used")?;
            builder = builder.tls_built_in_root_certs(false);
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        let client = builder
            .build()
            .map_err(|_| "cannot set up the HTTP client")?;
        let mut headers = HeaderMap::new();
        for (name, value) in config.headers.iter() {
            let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| "a header is bad")?;
            let mut value = HeaderValue::from_str(value).map_err(|_| "a header is bad")?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        Ok(Sender {
            client,
            url,
            headers,
        })
    }

    /// Returns the status of an accepted request.
    pub async fn post(&self, body: Bytes) -> Result<u16, Failure> {
        let sent = self
            .client
            .post(self.url.clone())
            .headers(self.headers.clone())
            .body(body)
            .send()
            .await;
        let mut response = match sent {
            Ok(response) => response,
            Err(error) => {
                let text = if error.is_timeout() {
                    "the server did not answer in time"
                } else {
                    "cannot connect to the server, or its certificate was refused"
                };
                return Err(Failure {
                    status: None,
                    text,
                    retry: true,
                    retry_after: None,
                });
            }
        };
        let status = response.status();
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| parse_retry_after(v, SystemTime::now()));
        let mut read = 0;
        while read < MAX_ANSWER {
            match response.chunk().await {
                Ok(Some(chunk)) => read += chunk.len(),
                _ => break,
            }
        }
        if status.is_success() {
            return Ok(status.as_u16());
        }
        // The retryable statuses of the OTLP/HTTP specification.
        let (text, retry) = match status.as_u16() {
            429 => ("the server is busy (429)", true),
            502..=504 => ("the server is not available (502, 503 or 504)", true),
            300..=399 => ("the server redirects, which is not followed", false),
            401 | 403 => ("the server refused the credentials (401 or 403)", false),
            404 => ("the server has nothing at this path (404)", false),
            400..=499 => ("the server refused the request (4xx)", false),
            _ => ("the server failed (5xx)", false),
        };
        Err(Failure {
            status: Some(status.as_u16()),
            text,
            retry,
            retry_after: retry_after.filter(|_| retry),
        })
    }
}

/// `Retry-After`: seconds, or an HTTP date.
fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    let wait = match value.parse() {
        Ok(seconds) => Duration::from_secs(seconds),
        Err(_) => {
            let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
            SystemTime::from(date).duration_since(now).ok()?
        }
    };
    Some(wait.min(MAX_RETRY_AFTER))
}

/// Doubles from `first` to `max`, takes a random part off so that boards do
/// not come back together, and waits longer when the server asks for it.
pub fn backoff(
    first: Duration,
    max: Duration,
    failures: u32,
    retry_after: Option<Duration>,
) -> Duration {
    let full = first
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(max);
    let half = full / 2;
    let jitter = rand::random_range(0..=half.as_millis() as u64);
    (half + Duration::from_millis(jitter)).max(retry_after.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_grows_to_one_minute_and_obeys_retry_after() {
        let timing = crate::app::otlp::service::Timing::default();
        let (first, max) = (timing.backoff_first, timing.backoff_max);
        for (failures, full) in [(1, 5), (2, 10), (4, 40), (5, 60), (1000, 60)] {
            let wait = backoff(first, max, failures, None);
            let full = Duration::from_secs(full);
            assert!(wait >= full / 2 && wait <= full, "{failures}: {wait:?}");
        }
        let asked = Duration::from_secs(900);
        assert_eq!(backoff(first, max, 1, Some(asked)), asked);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:50:37 GMT", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(parse_retry_after("999999", now), Some(MAX_RETRY_AFTER));
        assert_eq!(parse_retry_after("soon", now), None);
    }
}
