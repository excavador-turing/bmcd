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

//! One certificate from the CA: account, order, http-01, CSR, download.
//!
//! Everything the CA answers is untrusted. What comes back is checked by the
//! caller before it is served.

use super::http::{Explained, Https, RetryAfter};
use super::provider::PROVIDER;
use super::{identifier, Eab, Settings, StoredAccount};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Error, ExternalAccountKey,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, Problem, RetryPolicy,
};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::stack::Stack;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::X509ReqBuilder;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A token is 128 bits or more of base64url.
const MAX_TOKEN: usize = 256;
/// A CA's message is kept for the state and the log, cut to this.
const MAX_MESSAGE: usize = 600;

/// The challenge answers that port 80 gives out now.
#[derive(Clone, Default)]
pub struct Tokens(Arc<Mutex<HashMap<String, String>>>);

impl Tokens {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The token must be the whole of what was asked for, byte for byte.
    pub fn answer(&self, token: &str) -> Option<String> {
        self.lock().get(token).cloned()
    }

    /// Answered until the returned guard is dropped.
    pub fn publish(&self, token: &str, key_authorization: &str) -> Result<Published, String> {
        let plain = !token.is_empty()
            && token.len() <= MAX_TOKEN
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !plain {
            return Err("the CA sent a challenge token that is not base64url".to_string());
        }
        self.lock()
            .insert(token.to_string(), key_authorization.to_string());
        Ok(Published {
            tokens: self.clone(),
            token: token.to_string(),
        })
    }
}

pub struct Published {
    tokens: Tokens,
    token: String,
}

impl Drop for Published {
    fn drop(&mut self) {
        self.tokens.lock().remove(&self.token);
    }
}

pub struct Request {
    pub settings: Settings,
    pub names: Vec<String>,
    /// The key being served: the certificate is for it.
    pub key: PKey<Private>,
    pub account: Option<StoredAccount>,
    pub eab: Option<Eab>,
}

#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub retry_after: Option<Duration>,
    /// The CA does not know the account: make a new one next time.
    pub forget_account: bool,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure {
            message: clean(&message),
            retry_after: None,
            forget_account: false,
        }
    }
}

/// Text from the CA goes to the log and the API: no control characters.
pub fn clean(message: &str) -> String {
    message
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_MESSAGE)
        .collect()
}

/// An error with what caused it: "error sending request" alone does not say
/// that the CA's certificate was refused.
pub(super) fn describe(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(next) = cause {
        let text = next.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        cause = next.source();
    }
    message
}

fn acme_failure(what: &str, error: Error) -> Failure {
    let forget_account = matches!(&error, Error::Api(problem)
        if problem.r#type.as_deref().is_some_and(|t| t.ends_with(":accountDoesNotExist")));
    // Plain words come first, not what was being done when it failed.
    let message = match &error {
        Error::Other(cause) if cause.is::<Explained>() => cause.to_string(),
        Error::Api(problem) => match on_port_80(problem) {
            Some(plain) => format!("{plain} ({})", describe(&error)),
            None => format!("{what}: {}", describe(&error)),
        },
        _ => format!("{what}: {}", describe(&error)),
    };
    Failure {
        message: clean(&message),
        retry_after: None,
        forget_account,
    }
}

/// The CA's own word for a check of the board that could not be made. The
/// types are those of RFC 8555.
fn on_port_80(problem: &Problem) -> Option<&'static str> {
    let kind = problem.r#type.as_deref()?;
    if kind.ends_with(":error:connection") {
        Some("the CA could not reach the board on port 80")
    } else if kind.ends_with(":error:dns") {
        Some("the CA could not look up a name of the board")
    } else {
        None
    }
}

async fn account(
    request: &Request,
    retry_after: &RetryAfter,
    save: &SaveAccount,
) -> Result<Account, Failure> {
    let url = &request.settings.directory_url;
    let http = Https::new(&request.settings.ca_bundle, retry_after.clone())?;
    let builder =
        Account::builder(Box::new(http), &PROVIDER).map_err(|e| acme_failure("cannot start", e))?;

    if let Some(stored) = request.account.as_ref().filter(|a| &a.directory_url == url) {
        // `AccountCredentials` cannot be cloned.
        let credentials = serde_json::to_value(&stored.credentials)
            .and_then(serde_json::from_value)
            .map_err(|_| "the stored account cannot be read".to_string())?;
        return builder
            .from_credentials(credentials)
            .await
            .map_err(|e| acme_failure("cannot reach the CA", e));
    }

    let eab = match (&request.settings.eab_key_id, &request.eab) {
        (None, _) => None,
        (Some(id), Some(eab)) if &eab.key_id == id => Some(ExternalAccountKey::new(
            eab.key_id.clone(),
            PROVIDER.hmac.load_key(&eab.hmac_key),
        )),
        _ => return Err("the EAB key is missing: set it again".to_string().into()),
    };
    let new = NewAccount {
        contact: &[],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = builder
        .create(&new, url.clone(), eab.as_ref())
        .await
        .map_err(|e| {
            // Some CAs answer a wrong key with an internal error, so the kind
            // of the error does not tell.
            let what = match (&e, &eab) {
                (Error::Api(_), Some(_)) => {
                    "the CA did not accept the account, check the EAB key ID and the EAB key"
                }
                _ => "cannot create the account",
            };
            acme_failure(what, e)
        })?;
    save(url, credentials)?;
    Ok(account)
}

/// Why the CA refused: the error it put on a challenge.
async fn refusal(order: &mut Order) -> String {
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authorization)) = authorizations.next().await {
        let Ok(state) = authorization.refresh().await else {
            continue;
        };
        for challenge in &state.challenges {
            if let Some(problem) = &challenge.error {
                return match on_port_80(problem) {
                    Some(plain) => format!("{plain} ({problem})"),
                    None => format!("the CA refused the challenge: {problem}"),
                };
            }
        }
    }
    "the CA refused the order".to_string()
}

/// A CSR for the key in use, with the names as its only content.
fn signing_request(key: &PKey<Private>, names: &[String]) -> Result<Vec<u8>, ErrorStack> {
    let mut request = X509ReqBuilder::new()?;
    request.set_pubkey(key)?;
    let mut alternative = SubjectAlternativeName::new();
    for name in names {
        match identifier(name) {
            Identifier::Ip(address) => alternative.ip(&address.to_string()),
            _ => alternative.dns(name),
        };
    }
    let extension = alternative.build(&request.x509v3_context(None))?;
    let mut extensions = Stack::new()?;
    extensions.push(extension)?;
    request.add_extensions(&extensions)?;
    let digest = match key.id() {
        Id::ED25519 | Id::ED448 => MessageDigest::null(),
        Id::EC if key.bits() > 256 => MessageDigest::sha384(),
        _ => MessageDigest::sha256(),
    };
    request.sign(key, digest)?;
    request.build().to_der()
}

/// Stores a new account: the directory it belongs to, and its key.
pub type SaveAccount = dyn Fn(&str, AccountCredentials) -> Result<(), String> + Send + Sync;

/// The chain as PEM, the leaf first.
pub async fn issue(
    request: Request,
    tokens: Tokens,
    save: Box<SaveAccount>,
) -> Result<String, Failure> {
    let retry_after = RetryAfter::default();
    run(&request, &tokens, &retry_after, save.as_ref())
        .await
        .map_err(|failure| Failure {
            retry_after: retry_after.get(),
            ..failure
        })
}

async fn run(
    request: &Request,
    tokens: &Tokens,
    retry_after: &RetryAfter,
    save: &SaveAccount,
) -> Result<String, Failure> {
    let account = account(request, retry_after, save).await?;
    let identifiers: Vec<Identifier> = request.names.iter().map(|n| identifier(n)).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|e| acme_failure("the CA refused the order", e))?;
    // One for each name; each is a request and a challenge to hold.
    let asked = order.state().authorizations.len();
    if asked > request.names.len() {
        return Err(format!(
            "the order has {asked} authorizations for {} names",
            request.names.len()
        )
        .into());
    }

    let mut published = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization =
            authorization.map_err(|e| acme_failure("cannot read an authorization", e))?;
        match authorization.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err("an authorization is not usable".to_string().into()),
        }
        let mut challenge = authorization
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| "the CA offers no http-01 challenge".to_string())?;
        let answer = challenge
            .key_authorization()
            .map_err(|e| acme_failure("cannot answer the challenge", e))?;
        published.push(tokens.publish(&challenge.token, answer.as_str())?);
        challenge
            .set_ready()
            .await
            .map_err(|e| acme_failure("the CA refused the challenge", e))?;
    }

    let policy = RetryPolicy::new()
        .initial_delay(Duration::from_millis(500))
        .backoff(1.5)
        .timeout(Duration::from_secs(90));
    let status = order
        .poll_ready(&policy)
        .await
        .map_err(|e| acme_failure("waiting for the CA to check the board on port 80", e))?;
    if status != OrderStatus::Ready {
        return Err(refusal(&mut order).await.into());
    }

    let csr = signing_request(&request.key, &request.names)
        .map_err(|e| format!("cannot make the signing request: {e}"))?;
    order
        .finalize_csr(&csr)
        .await
        .map_err(|e| acme_failure("the CA refused the signing request", e))?;
    let chain = order
        .poll_certificate(&policy)
        .await
        .map_err(|e| acme_failure("cannot get the certificate", e))?;
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::ssl::{SslAcceptor, SslMethod};
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509NameBuilder, X509Req, X509};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A CA that means harm: it names as many authorizations as it likes, and
    /// each one is large. Returns the directory, its root and the count of
    /// authorizations that were fetched.
    fn hostile_ca(authorizations: usize) -> (String, String, Arc<AtomicUsize>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("curve");
        let key = PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey");
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_nid(Nid::COMMONNAME, "hostile")
            .expect("cn");
        let name = name.build();
        let mut certificate = X509::builder().expect("builder");
        certificate.set_version(2).expect("version");
        certificate.set_subject_name(&name).expect("subject");
        certificate.set_issuer_name(&name).expect("issuer");
        certificate.set_pubkey(&key).expect("pubkey");
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).expect("now"))
            .expect("from");
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).expect("then"))
            .expect("to");
        let alternative = SubjectAlternativeName::new()
            .ip("127.0.0.1")
            .build(&certificate.x509v3_context(None, None))
            .expect("san");
        certificate.append_extension(alternative).expect("san");
        certificate
            .sign(&key, MessageDigest::sha256())
            .expect("sign");
        let certificate = certificate.build();
        let root = String::from_utf8(certificate.to_pem().expect("pem")).expect("utf8");

        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("tls");
        tls.set_private_key(&key).expect("key");
        tls.set_certificate(&certificate).expect("certificate");
        let tls = tls.build();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("https://{}", listener.local_addr().expect("addr"));
        let fetched = Arc::new(AtomicUsize::new(0));
        let (url, count) = (base.clone(), fetched.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let Ok(mut stream) = tls.accept(stream) else {
                    continue;
                };
                let Some(path) = request_path(&mut stream) else {
                    continue;
                };
                let (status, location, body) = match path.as_str() {
                    "/dir" => (
                        "200 OK",
                        "",
                        format!(
                            r#"{{"newNonce":"{url}/nonce","newAccount":"{url}/account","newOrder":"{url}/order"}}"#
                        ),
                    ),
                    "/moved" => ("307 Temporary Redirect", "/dir", String::new()),
                    "/nonce" => ("200 OK", "", String::new()),
                    "/account" => ("201 Created", "/account/1", r#"{"status":"valid"}"#.into()),
                    "/order" => {
                        let list = vec![format!(r#""{url}/authz""#); authorizations].join(",");
                        (
                            "201 Created",
                            "/order/1",
                            format!(
                                r#"{{"status":"pending","authorizations":[{list}],"finalize":"{url}/f"}}"#
                            ),
                        )
                    }
                    "/authz" => {
                        count.fetch_add(1, Ordering::SeqCst);
                        let padding = "a".repeat(500_000);
                        (
                            "200 OK",
                            "",
                            format!(
                                r#"{{"status":"valid","identifier":{{"type":"dns","value":"bmc.lan"}},"challenges":[],"pad":"{padding}"}}"#
                            ),
                        )
                    }
                    _ => ("403 Forbidden", "", r#"{"detail":"stop here"}"#.into()),
                };
                let location = match location {
                    "" => String::new(),
                    path => format!("Location: {url}{path}\r\n"),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\n{location}Replay-Nonce: n\r\nConnection: close\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                // The client may hang up in the middle: that is the point.
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                let _ = stream.shutdown();
            }
        });
        (format!("{base}/dir"), root, fetched)
    }

    /// The path of one request, its body read and dropped.
    fn request_path(stream: &mut impl Read) -> Option<String> {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let path = line.split(' ').nth(1)?.to_string();
        let mut length = 0;
        loop {
            line.clear();
            reader.read_line(&mut line).ok()?;
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().ok()?;
                }
            }
        }
        std::io::copy(&mut reader.take(length), &mut std::io::sink()).ok()?;
        Some(path)
    }

    /// The failure of an order for `names` names from that CA, and how many
    /// authorizations were fetched.
    async fn order_from_hostile_ca(
        directory: &str,
        names: usize,
        authorizations: usize,
    ) -> (String, usize) {
        let (directory_url, ca_bundle, fetched) = hostile_ca(authorizations);
        let directory_url = directory_url.replace("/dir", directory);
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("curve");
        let request = Request {
            settings: Settings {
                directory_url,
                ca_bundle,
                names: Vec::new(),
                eab_key_id: None,
                replace_fingerprint: None,
            },
            names: (0..names).map(|n| format!("bmc{n}.lan")).collect(),
            key: PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey"),
            account: None,
            eab: None,
        };
        let failure = issue(request, Tokens::default(), Box::new(|_, _| Ok(())))
            .await
            .expect_err("a hostile CA");
        (failure.message, fetched.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn more_authorizations_than_names_are_refused() {
        let (message, fetched) = order_from_hostile_ca("/dir", 1, 50).await;
        assert!(message.contains("50 authorizations"), "{message}");
        assert_eq!(fetched, 0);
    }

    #[tokio::test]
    async fn a_redirect_is_named_and_not_followed() {
        let (message, fetched) = order_from_hostile_ca("/moved", 1, 1).await;
        assert!(message.contains("to another address"), "{message}");
        assert_eq!(fetched, 0);
    }

    #[tokio::test]
    async fn one_attempt_reads_a_limited_amount() {
        let (message, fetched) = order_from_hostile_ca("/dir", 10, 10).await;
        assert!(message.contains("sent too much"), "{message}");
        assert!(fetched <= 5, "{fetched}");
    }

    /// The message of an attempt at `directory_url`, trusting `ca_bundle`.
    async fn attempt_at(directory_url: String, ca_bundle: String) -> String {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("curve");
        let request = Request {
            settings: Settings {
                directory_url,
                ca_bundle,
                names: Vec::new(),
                eab_key_id: None,
                replace_fingerprint: None,
            },
            names: vec!["bmc.lan".into()],
            key: PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey"),
            account: None,
            eab: None,
        };
        issue(request, Tokens::default(), Box::new(|_, _| Ok(())))
            .await
            .expect_err("no certificate")
            .message
    }

    #[tokio::test]
    async fn the_usual_mistakes_are_said_in_plain_words_first() {
        let (url, root, _) = hostile_ca(0);
        let (_, another_root, _) = hostile_ca(0);
        let by_another_name = url.replace("127.0.0.1", "localhost");
        // A port that was free a moment ago, with nothing on it now.
        let closed = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port");
        for (url, bundle, plain) in [
            (
                url.clone(),
                another_root,
                "the CA's HTTPS certificate does not match the root certificate you gave (",
            ),
            (
                by_another_name,
                root.clone(),
                "the name or address in the CA's directory address is not in the CA's HTTPS \
                 certificate (",
            ),
            (
                format!("https://{closed}/dir"),
                root.clone(),
                "the CA's address cannot be reached (",
            ),
            (
                "https://no-such-host.invalid/dir".to_string(),
                root.clone(),
                "the name in the CA's directory address cannot be looked up (",
            ),
        ] {
            let message = attempt_at(url, bundle).await;
            assert!(message.starts_with(plain), "{plain}: {message}");
            assert!(message.len() > plain.len() + 10, "{message}");
        }
    }

    #[test]
    fn a_check_of_port_80_that_failed_is_said_in_plain_words() {
        let problem = |kind: &str| -> Problem {
            serde_json::from_value(serde_json::json!({
                "type": format!("urn:ietf:params:acme:error:{kind}"),
                "detail": "as the CA says it",
            }))
            .expect("problem")
        };
        let failure = acme_failure("waiting", Error::Api(problem("connection")));
        assert!(
            failure
                .message
                .starts_with("the CA could not reach the board on port 80 ("),
            "{}",
            failure.message
        );
        assert!(failure.message.contains("as the CA says it"));
        assert_eq!(on_port_80(&problem("unauthorized")), None);
    }

    #[test]
    fn a_token_is_answered_only_while_it_is_published() {
        let tokens = Tokens::default();
        let published = tokens.publish("abc-DEF_1", "abc-DEF_1.thumb").expect("ok");
        assert_eq!(
            tokens.answer("abc-DEF_1").as_deref(),
            Some("abc-DEF_1.thumb")
        );
        for other in ["abc-DEF_", "abc-DEF_1 ", "ABC-DEF_1", "", "abc-DEF_1/"] {
            assert_eq!(tokens.answer(other), None, "{other:?}");
        }
        drop(published);
        assert_eq!(tokens.answer("abc-DEF_1"), None);
    }

    #[test]
    fn a_token_that_is_not_base64url_is_refused() {
        let tokens = Tokens::default();
        for bad in ["", "../etc/passwd", "a/b", "a%2f", "a b", &"a".repeat(257)] {
            assert!(tokens.publish(bad, "x").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_a_ca_says_is_cleaned_and_cut() {
        let cleaned = clean(&format!("a\nb\x1b[31m{}", "x".repeat(2000)));
        assert!(!cleaned.contains(['\n', '\x1b']));
        assert_eq!(cleaned.chars().count(), MAX_MESSAGE);
    }

    #[test]
    fn the_signing_request_is_for_the_key_in_use() {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).expect("curve");
        let key = PKey::from_ec_key(EcKey::generate(&group).expect("key")).expect("pkey");
        let der = signing_request(&key, &["bmc.lan".into(), "192.0.2.7".into()]).expect("csr");
        let csr = X509Req::from_der(&der).expect("der");
        assert!(csr.public_key().expect("key").public_eq(&key));
        assert!(csr.verify(&key).expect("verify"));
    }
}
