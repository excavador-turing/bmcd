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

//! The board renews its own certificate from a private CA, by ACME (RFC 8555).
//!
//! Off until somebody gives it a directory URL and the CA's root. Only the
//! http-01 challenge, and the board keeps its key at every renewal, so a
//! client that pinned the key (`tpi --pin`) goes on working.
//!
//! This file holds what is stored: the settings, the two secrets and the
//! record of what was issued. `service` decides when to ask, `order` asks.

pub mod http;
pub mod order;
pub mod provider;
pub mod schedule;
pub mod service;

use crate::utils::write_durably_with_mode;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use instant_acme::{AccountCredentials, Identifier};
use openssl::x509::X509;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const MAX_URL: usize = 2048;
const MAX_CA_BUNDLE: usize = 64 * 1024;
const MAX_NAMES: usize = 10;
const MAX_EAB: usize = 1024;
/// How many certificates the record remembers. The one before the last is
/// there for a power cut between the record and the certificate.
const REMEMBERED: usize = 2;

/// The settings that are not secret, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub directory_url: String,
    /// PEM. The only roots the CA's HTTPS certificate is checked against.
    pub ca_bundle: String,
    /// Empty means the board's host name, read at each attempt.
    #[serde(default)]
    pub names: Vec<String>,
    /// Which EAB key was given. The key itself is in a file of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab_key_id: Option<String>,
    /// The installed certificate that the caller agreed to replace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_fingerprint: Option<String>,
}

/// An External Account Binding key. No `Debug`, so it cannot be logged.
#[derive(Clone)]
pub struct Eab {
    pub key_id: String,
    pub hmac_key: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct StoredEab {
    key_id: String,
    hmac_key: String,
}

/// The ACME account: which CA it belongs to, and its key.
#[derive(Serialize, Deserialize)]
pub struct StoredAccount {
    pub directory_url: String,
    pub credentials: AccountCredentials,
}

/// What this daemon issued. The issuer of an ACME certificate looks like any
/// other, so this is what tells it apart from one somebody installed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Issued {
    /// SHA-256 of the certificates, newest first.
    pub fingerprints: Vec<String>,
    /// The names asked for, and the CA they were asked from.
    pub names: Vec<String>,
    pub directory_url: String,
    /// Unix seconds.
    pub issued_at: i64,
}

impl Issued {
    pub fn knows(&self, certificate: &X509) -> bool {
        fingerprint(certificate).is_some_and(|f| self.fingerprints.contains(&f))
    }

    pub fn remember(&mut self, fingerprint: String) {
        self.fingerprints.retain(|f| f != &fingerprint);
        self.fingerprints.insert(0, fingerprint);
        self.fingerprints.truncate(REMEMBERED);
    }
}

/// Where everything is. A field each, so a test can use a directory of its own.
#[derive(Debug, Clone)]
pub struct Paths {
    pub settings: PathBuf,
    pub issued: PathBuf,
    /// Secrets: under `/etc/ssl/`, named `*key.pem`, so a settings backup
    /// leaves them out, and a temporary file beside them too.
    pub account: PathBuf,
    pub eab: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Paths {
            settings: "/etc/bmcd/acme.json".into(),
            issued: "/etc/bmcd/acme_issued.json".into(),
            account: "/etc/ssl/certs/bmcd_acme_account_key.pem".into(),
            eab: "/etc/ssl/certs/bmcd_acme_eab_key.pem".into(),
        }
    }
}

pub fn fingerprint(certificate: &X509) -> Option<String> {
    let digest = certificate
        .digest(openssl::hash::MessageDigest::sha256())
        .ok()?;
    Some(hex::encode(digest))
}

/// `None` when there is no file. The message never quotes the contents.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| format!("{} is damaged", path.display()))
}

pub fn write_json<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("cannot encode {}: {e}", path.display()))?;
    write_durably_with_mode(path, &bytes, Some(mode))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

pub fn remove(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("cannot remove {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// A secret goes with the temporary file that a write cut short by a power
/// loss leaves beside it.
pub fn remove_secret(path: &Path) -> Result<(), String> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let file = remove(path);
    file.and(remove(Path::new(&temporary)))
}

pub fn write_eab(path: &Path, eab: &Eab) -> Result<(), String> {
    let stored = StoredEab {
        key_id: eab.key_id.clone(),
        hmac_key: URL_SAFE_NO_PAD.encode(&eab.hmac_key),
    };
    write_json(path, &stored, 0o600)
}

pub fn read_eab(path: &Path) -> Result<Option<Eab>, String> {
    let Some(stored) = read_json::<StoredEab>(path)? else {
        return Ok(None);
    };
    parse_eab(&stored.key_id, &stored.hmac_key).map(Some)
}

/// CAs print the key as base64url or as plain base64, padded or not.
pub fn parse_eab(key_id: &str, hmac_key: &str) -> Result<Eab, String> {
    if key_id.is_empty() || key_id.len() > MAX_EAB || key_id.chars().any(char::is_control) {
        return Err("`eab.key_id` is the key ID that the CA gave".to_string());
    }
    let text = hmac_key.trim().trim_end_matches('=');
    let decoded = URL_SAFE_NO_PAD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text));
    match decoded {
        Ok(key) if !key.is_empty() && hmac_key.len() <= MAX_EAB => Ok(Eab {
            key_id: key_id.to_string(),
            hmac_key: key,
        }),
        // The value is a secret, so it is not repeated.
        _ => Err("`eab.hmac_key` is the base64url key that the CA gave".to_string()),
    }
}

pub fn parse_directory_url(url: &str) -> Result<String, String> {
    let refusal = || "`directory_url` is the https:// URL of the CA's ACME directory".to_string();
    if url.len() > MAX_URL {
        return Err(refusal());
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| refusal())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(refusal());
    }
    // A password in the URL would be stored and shown with the other settings.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("`directory_url` must not hold a user name or a password".to_string());
    }
    Ok(parsed.to_string())
}

pub fn parse_ca_bundle(pem: &str) -> Result<(), String> {
    let refusal = || "`ca_bundle` is the CA's root certificate, PEM".to_string();
    if pem.len() > MAX_CA_BUNDLE || pem.contains("PRIVATE KEY") {
        return Err(refusal());
    }
    match X509::stack_from_pem(pem.as_bytes()) {
        Ok(certificates) if !certificates.is_empty() => Ok(()),
        _ => Err(refusal()),
    }
}

/// An address, or a DNS name in lower case. No wildcard: http-01 cannot
/// prove one.
pub fn parse_name(name: &str) -> Result<String, String> {
    if let Ok(address) = name.parse::<IpAddr>() {
        return Ok(address.to_string());
    }
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    // All digits in the last label is a mistyped address, not a name.
    let numeric = name
        .rsplit('.')
        .next()
        .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
    if name.len() > 253 || numeric || !name.split('.').all(label) {
        return Err(format!(
            "{:?} is not a DNS name or an IP address",
            name.chars().take(80).collect::<String>()
        ));
    }
    Ok(name.to_ascii_lowercase())
}

pub fn parse_names(names: &[String]) -> Result<Vec<String>, String> {
    if names.len() > MAX_NAMES {
        return Err(format!("at most {MAX_NAMES} names"));
    }
    let mut parsed = Vec::with_capacity(names.len());
    for name in names {
        let name = parse_name(name)?;
        if !parsed.contains(&name) {
            parsed.push(name);
        }
    }
    Ok(parsed)
}

pub fn identifier(name: &str) -> Identifier {
    match name.parse() {
        Ok(address) => Identifier::Ip(address),
        Err(_) => Identifier::Dns(name.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_addresses_or_dns_names() {
        for (given, stored) in [
            ("BMC.lan", "bmc.lan"),
            ("turingpi", "turingpi"),
            ("192.0.2.7", "192.0.2.7"),
            ("2001:DB8::0001", "2001:db8::1"),
        ] {
            assert_eq!(parse_name(given).as_deref(), Ok(stored), "{given}");
        }
        for bad in [
            "",
            "*.lan",
            "a b",
            "bmc.lan.",
            "-a",
            "a/b",
            "bmc:443",
            "300.1.1.1",
            "a_b",
            "x\ny",
        ] {
            assert!(parse_name(bad).is_err(), "{bad:?}");
        }
        assert!(parse_names(&vec!["a".to_string(); 11]).is_err());
        assert_eq!(
            parse_names(&["a".into(), "A".into()]),
            Ok(vec!["a".to_string()])
        );
    }

    #[test]
    fn only_an_https_url_without_a_password_is_a_directory() {
        assert!(parse_directory_url("https://ca.lan:9000/acme/acme/directory").is_ok());
        for bad in [
            "http://ca.lan/directory",
            "ca.lan/directory",
            "file:///etc/shadow",
            "https://user:secret@ca.lan/directory",
            "https://",
        ] {
            assert!(parse_directory_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_ca_bundle_is_certificates_and_no_key() {
        for bad in [
            "",
            "hello",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            assert!(parse_ca_bundle(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_eab_key_is_read_in_either_base64_and_never_quoted() {
        for text in ["-_8", "+/8=", "-_8="] {
            let eab = parse_eab("kid", text).expect("decodes");
            assert_eq!(eab.hmac_key, [0xfb, 0xff], "{text}");
        }
        let secret = "not base64 !";
        let Err(error) = parse_eab("kid", secret) else {
            panic!("refused");
        };
        assert!(!error.contains(secret), "{error}");
        assert!(parse_eab("", "AAAA").is_err());
        assert!(parse_eab("kid", "").is_err());
    }

    /// The two secrets must not travel in a settings backup, and neither must
    /// what an interrupted write leaves beside them.
    #[test]
    fn the_secrets_are_left_out_of_a_backup() {
        let paths = Paths::default();
        for path in [paths.account, paths.eab] {
            let relative = path.strip_prefix("/").expect("absolute");
            let mut temporary = relative.as_os_str().to_os_string();
            temporary.push(".tmp");
            for file in [relative, Path::new(&temporary)] {
                assert!(crate::api::legacy::is_backup_secret(file), "{file:?}");
            }
        }
    }
}
