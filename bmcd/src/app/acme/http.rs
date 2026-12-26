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
use openssl::ssl::{HandshakeError, SslConnector, SslMethod};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::X509;
use std::future::Future;
use std::net::TcpStream;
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
    /// For finding out why a connection failed.
    ca_bundle: Arc<str>,
}

/// A failure said in plain words, with the technical text after them.
#[derive(Debug)]
pub struct Explained(String);

impl std::fmt::Display for Explained {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Explained {}

/// Why there is no HTTPS connection to the CA, when it is one of the usual
/// reasons. reqwest does not hand over OpenSSL's verdict, so the connection is
/// made once more, step by step: the step that fails and the verify code say
/// it, not the words of a message.
async fn why_no_connection(url: &http::Uri, ca_bundle: &str) -> Option<&'static str> {
    const NOT_FOUND: &str = "the name in the CA's directory address cannot be looked up";
    const UNREACHABLE: &str = "the CA's address cannot be reached";

    // An IPv6 address is in brackets in a URL.
    let host = url.host()?.trim_matches(['[', ']']).to_string();
    let port = url.port_u16().unwrap_or(443);
    let Ok(Ok(addresses)) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    else {
        return Some(NOT_FOUND);
    };
    let addresses: Vec<_> = addresses.collect();
    if addresses.is_empty() {
        return Some(NOT_FOUND);
    }
    let Ok(Ok(stream)) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(addresses.as_slice()),
    )
    .await
    else {
        return Some(UNREACHABLE);
    };
    let stream = stream.into_std().ok()?;
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(CONNECT_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT)).ok()?;
    let ca_bundle = ca_bundle.to_string();
    tokio::task::spawn_blocking(move || handshake_verdict(&host, stream, &ca_bundle))
        .await
        .ok()?
}

/// What OpenSSL says of the CA's certificate, with the bundle as the only
/// roots.
fn handshake_verdict(host: &str, stream: TcpStream, ca_bundle: &str) -> Option<&'static str> {
    let mut roots = X509StoreBuilder::new().ok()?;
    for root in X509::stack_from_pem(ca_bundle.as_bytes()).ok()? {
        roots.add_cert(root).ok()?;
    }
    let mut tls = SslConnector::builder(SslMethod::tls()).ok()?;
    tls.set_cert_store(roots.build());
    let failed = tls.build().connect(host, stream).err()?;
    let HandshakeError::Failure(half_way) = failed else {
        return None;
    };
    verdict(half_way.ssl().verify_result().as_raw())
}

/// The `X509_V_ERR_*` codes that have a plain meaning here.
fn verdict(code: i32) -> Option<&'static str> {
    match code {
        // Signature failure; no issuer; self-signed, alone or in the chain.
        7 | 18 | 19 | 20 | 21 => {
            Some("the CA's HTTPS certificate does not match the root certificate you gave")
        }
        // Host name or IP address mismatch.
        62 | 64 => Some(
            "the name or address in the CA's directory address is not in the CA's HTTPS \
             certificate",
        ),
        _ => None,
    }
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
            ca_bundle: ca_bundle.into(),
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
        let ca_bundle = self.ca_bundle.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            // The library's body cannot fail to collect.
            let body = match body.collect().await {
                Ok(body) => body.to_bytes(),
                Err(never) => match never {},
            };
            let sent = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await;
            let mut response = match sent {
                Ok(response) => response,
                Err(error) if error.is_connect() => {
                    let technical = super::order::describe(&error);
                    return Err(match why_no_connection(&parts.uri, &ca_bundle).await {
                        Some(plain) => other(Explained(format!("{plain} ({technical})"))),
                        None => Error::Other(Box::new(error)),
                    });
                }
                Err(error) => return Err(Error::Other(Box::new(error))),
            };

            let status = response.status();
            // Not followed: the address and its root are what was agreed. A CA
            // of several servers does this while they choose a new leader.
            if status.is_redirection() {
                return Err(other("the CA sent the board to another address"));
            }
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
