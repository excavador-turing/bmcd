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

use super::http::{Https, RetryAfter};
use super::provider::PROVIDER;
use super::{identifier, Eab, Settings, StoredAccount};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Error, ExternalAccountKey,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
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
fn describe(error: &dyn std::error::Error) -> String {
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
    Failure {
        message: clean(&format!("{what}: {}", describe(&error))),
        retry_after: None,
        forget_account,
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
        .map_err(|e| acme_failure("cannot create the account", e))?;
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
                return format!("the CA refused the challenge: {problem}");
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
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::x509::X509Req;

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
