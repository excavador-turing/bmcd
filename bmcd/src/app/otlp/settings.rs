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

//! What is stored: the settings, and apart from them the header values.
//!
//! The headers are secrets, so they are under `/etc/ssl/` in a file named
//! `*key.pem`, like the ACME keys, and a settings backup leaves them out. The
//! file records the server they were given for, and they are sent nowhere
//! else.

use crate::app::acme::{read_json, remove_secret, write_json};
use crate::utils::write_durably_with_mode;
use openssl::x509::X509;
use reqwest::header::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

const VERSION: u32 = 1;
const MAX_URL: usize = 2048;
const MAX_CA: usize = 64 * 1024;
const MAX_HEADERS: usize = 8;
const MAX_HEADER_NAME: usize = 128;
const MAX_HEADER_VALUE: usize = 4096;
/// Headers that the exporter or HTTP itself decides.
const OWN_HEADERS: &[&str] = &[
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "host",
    "transfer-encoding",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub enabled: bool,
    /// The full URL that records are sent to. Empty until one is given.
    #[serde(default)]
    pub endpoint: String,
    /// PEM. When given, the only roots the server is checked against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<String>,
    #[serde(default = "yes")]
    pub include_kernel: bool,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: false,
            endpoint: String::new(),
            ca_certificate: None,
            include_kernel: true,
        }
    }
}

/// Header names and values. `Debug` shows the names only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Headers(BTreeMap<String, String>);

impl std::fmt::Debug for Headers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

impl Headers {
    pub fn names(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.0.iter()
    }

    /// No refusal repeats what was sent: a secret can be in the wrong field.
    pub fn parse(given: BTreeMap<String, String>) -> Result<Self, String> {
        if given.len() > MAX_HEADERS {
            return Err(format!("at most {MAX_HEADERS} headers"));
        }
        let mut headers = BTreeMap::new();
        for (name, value) in given {
            let name = HeaderName::from_bytes(name.as_bytes())
                .ok()
                .filter(|n| n.as_str().len() <= MAX_HEADER_NAME)
                .filter(|n| !OWN_HEADERS.contains(&n.as_str()))
                .ok_or_else(|| {
                    "a header name is not valid, or is one the board sets".to_string()
                })?;
            if value.len() > MAX_HEADER_VALUE || HeaderValue::from_str(&value).is_err() {
                return Err(
                    "a header value is too long or has characters that HTTP does not allow"
                        .to_string(),
                );
            }
            if headers.insert(name.as_str().to_string(), value).is_some() {
                return Err("a header is named twice".to_string());
            }
        }
        Ok(Headers(headers))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub settings: Settings,
    pub headers: Headers,
}

#[derive(Serialize, Deserialize)]
struct Document {
    version: u32,
    #[serde(flatten)]
    settings: Settings,
}

#[derive(Serialize, Deserialize)]
struct HeaderDocument {
    version: u32,
    origin: String,
    /// SHA-256 of `ca_certificate`, or empty without one.
    ca: String,
    headers: BTreeMap<String, String>,
}

/// What a stored secret is bound to besides the server.
fn ca_digest(ca: Option<&str>) -> String {
    ca.map(|pem| hex::encode(openssl::sha::sha256(pem.as_bytes())))
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub settings: PathBuf,
    pub headers: PathBuf,
    /// Not settings: how far the kernel's messages were sent, on tmpfs.
    pub kernel_cursor: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Paths {
            settings: "/etc/bmcd/otlp.json".into(),
            headers: "/etc/ssl/certs/bmcd_otlp_headers_key.pem".into(),
            kernel_cursor: "/run/bmcd/otlp_kmsg.json".into(),
        }
    }
}

/// `None` when nothing was ever set. An error never quotes a file.
pub fn load(paths: &Paths) -> Result<Option<Config>, String> {
    let Some(document) = read_json::<Document>(&paths.settings)? else {
        return Ok(None);
    };
    if document.version != VERSION {
        return Err(format!(
            "{} has version {}, which this daemon does not know",
            paths.settings.display(),
            document.version
        ));
    }
    let settings = document.settings;
    let damaged = || format!("{} is damaged", paths.settings.display());
    let endpoint = match settings.endpoint.as_str() {
        "" if !settings.enabled => None,
        url => Some(parse_endpoint(url).map_err(|_| damaged())?),
    };
    if let Some(pem) = &settings.ca_certificate {
        parse_ca(pem).map_err(|_| damaged())?;
    }
    let mut headers = Headers::default();
    if let Some(stored) = read_json::<HeaderDocument>(&paths.headers)? {
        let damaged = || format!("{} is damaged", paths.headers.display());
        if stored.version != VERSION {
            return Err(damaged());
        }
        if endpoint.is_some_and(|url| origin(&url) == stored.origin)
            && ca_digest(settings.ca_certificate.as_deref()) == stored.ca
        {
            headers = Headers::parse(stored.headers).map_err(|_| damaged())?;
        } else {
            tracing::warn!("the stored headers are for another server or CA and are not used");
        }
    }
    Ok(Some(Config { settings, headers }))
}

/// Both files, or neither: when the settings cannot be written, the headers
/// file is put back as it was.
pub fn save(paths: &Paths, config: &Config) -> Result<(), String> {
    let before = match std::fs::read(&paths.headers) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read {}: {e}", paths.headers.display())),
    };
    write_both(paths, config).inspect_err(|_| {
        let restored = match &before {
            Some(bytes) => write_durably_with_mode(&paths.headers, bytes, Some(0o600))
                .map_err(|e| e.to_string()),
            None => remove_secret(&paths.headers),
        };
        if let Err(e) = restored {
            tracing::error!("the stored headers could not be put back: {e}");
        }
    })
}

fn write_both(paths: &Paths, config: &Config) -> Result<(), String> {
    // The headers first: should the power go between the two, they name the
    // new server and are not sent to the old one.
    if config.headers.is_empty() {
        remove_secret(&paths.headers)?;
    } else {
        let url = parse_endpoint(&config.settings.endpoint)?;
        let document = HeaderDocument {
            version: VERSION,
            origin: origin(&url),
            ca: ca_digest(config.settings.ca_certificate.as_deref()),
            headers: config.headers.0.clone(),
        };
        write_json(&paths.headers, &document, 0o600)?;
    }
    let document = Document {
        version: VERSION,
        settings: config.settings.clone(),
    };
    write_json(&paths.settings, &document, 0o600)
}

/// Scheme, host and port.
pub fn origin(url: &reqwest::Url) -> String {
    url.origin().ascii_serialization()
}

pub fn parse_endpoint(url: &str) -> Result<reqwest::Url, String> {
    let refusal = || "`endpoint` is the full http:// or https:// URL for log records".to_string();
    if url.len() > MAX_URL {
        return Err(refusal());
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| refusal())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(refusal());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "`endpoint` must not hold a user name or a password; send a header".to_string(),
        );
    }
    Ok(parsed)
}

pub fn parse_ca(pem: &str) -> Result<(), String> {
    let refusal = || "`ca_certificate` is a CA certificate, PEM".to_string();
    if pem.len() > MAX_CA || pem.contains("PRIVATE KEY") {
        return Err(refusal());
    }
    match X509::stack_from_pem(pem.as_bytes()) {
        Ok(certificates) if !certificates.is_empty() => Ok(()),
        _ => Err(refusal()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn paths(dir: &Path) -> Paths {
        Paths {
            settings: dir.join("otlp.json"),
            headers: dir.join("otlp_headers_key.pem"),
            kernel_cursor: dir.join("otlp_kmsg.json"),
        }
    }

    fn config(endpoint: &str) -> Config {
        Config {
            settings: Settings {
                enabled: true,
                endpoint: endpoint.to_string(),
                ca_certificate: None,
                include_kernel: false,
            },
            headers: Headers::parse([("Authorization".to_string(), "s3cret".to_string())].into())
                .expect("headers"),
        }
    }

    #[test]
    fn stored_and_read_back_privately() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let paths = paths(dir.path());
        assert_eq!(load(&paths), Ok(None));
        let config = config("https://logs.example.com/v1/logs");
        save(&paths, &config).expect("save");
        assert_eq!(load(&paths), Ok(Some(config.clone())));
        for path in [&paths.settings, &paths.headers] {
            let mode = std::fs::metadata(path).expect("file").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let settings = std::fs::read_to_string(&paths.settings).expect("settings");
        assert!(!settings.contains("s3cret"), "{settings}");
        assert!(!format!("{config:?}").contains("s3cret"));
        assert_eq!(config.headers.names(), ["authorization"]);
    }

    #[test]
    fn headers_are_not_sent_to_another_server() {
        let dir = tempfile::tempdir().expect("dir");
        let paths = paths(dir.path());
        save(&paths, &config("https://logs.example.com/v1/logs")).expect("save");
        // As after a restored backup: other settings, the same secret file.
        let other = serde_json::json!({
            "version": 1, "enabled": true, "endpoint": "https://other.example.com/v1/logs"
        });
        std::fs::write(&paths.settings, other.to_string()).expect("write");
        let loaded = load(&paths).expect("loads").expect("set");
        assert!(loaded.headers.is_empty());
    }

    #[test]
    fn headers_are_not_used_with_another_ca() {
        let dir = tempfile::tempdir().expect("dir");
        let paths = paths(dir.path());
        save(&paths, &config("https://logs.example.com/v1/logs")).expect("save");
        let stored = std::fs::read_to_string(&paths.headers).expect("headers");
        let mut stored: serde_json::Value = serde_json::from_str(&stored).expect("json");
        stored["ca"] = ca_digest(Some("another")).into();
        std::fs::write(&paths.headers, stored.to_string()).expect("write");
        let loaded = load(&paths).expect("loads").expect("set");
        assert!(loaded.headers.is_empty());
    }

    #[test]
    fn a_failed_write_of_the_settings_puts_the_headers_back() {
        let dir = tempfile::tempdir().expect("dir");
        let mut paths = paths(dir.path());
        save(&paths, &config("https://logs.example.com/v1/logs")).expect("save");
        let before = std::fs::read(&paths.headers).expect("headers");
        // A directory with something in it cannot be replaced by a file.
        paths.settings = dir.path().join("taken");
        std::fs::create_dir_all(paths.settings.join("x")).expect("dir");

        let mut other = config("https://other.example.com/v1/logs");
        assert!(save(&paths, &other).is_err());
        assert_eq!(std::fs::read(&paths.headers).expect("headers"), before);
        other.headers = Headers::default();
        assert!(save(&paths, &other).is_err());
        assert_eq!(std::fs::read(&paths.headers).expect("headers"), before);
        std::fs::remove_file(&paths.headers).expect("remove");
        assert!(save(&paths, &config("https://logs.example.com/")).is_err());
        assert!(!paths.headers.exists());
    }

    #[test]
    fn a_broken_or_unknown_file_is_an_error_that_quotes_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let paths = paths(dir.path());
        for text in [
            "s3cret {",
            r#"{"version":2,"enabled":true,"endpoint":"http://192.0.2.1/"}"#,
            r#"{"enabled":true}"#,
            r#"{"version":1,"enabled":true,"endpoint":"ftp://s3cret/"}"#,
        ] {
            std::fs::write(&paths.settings, text).expect("write");
            let error = load(&paths).expect_err(text);
            assert!(!error.contains("s3cret"), "{error}");
        }
        save(&paths, &config("http://192.0.2.1/v1/logs")).expect("save");
        std::fs::write(&paths.headers, "s3cret").expect("write");
        assert!(!load(&paths).expect_err("damaged").contains("s3cret"));
    }

    #[test]
    fn endpoints_and_headers_are_checked() {
        for good in [
            "http://192.0.2.1:9428/insert/opentelemetry/v1/logs",
            "https://collector.example.com:4318/v1/logs",
        ] {
            assert!(parse_endpoint(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "collector.example.com/v1/logs",
            "ftp://example.com/",
            "file:///etc/shadow",
            "https://user:pw@example.com/",
            "https://user@example.com/",
        ] {
            assert!(parse_endpoint(bad).is_err(), "{bad}");
        }
        let one = |n: &str, v: &str| Headers::parse([(n.to_string(), v.to_string())].into());
        assert!(one("X-Scope", "a b").is_ok());
        for (name, value) in [("a b", "x"), ("Host", "x"), ("x", "s3cret\r\ny: z")] {
            let error = one(name, value).expect_err(name);
            assert!(!error.contains("s3cret"));
        }
        let nine = (0..9).map(|i| (format!("h{i}"), String::new())).collect();
        assert!(Headers::parse(nine).is_err());
        assert!(parse_ca("hello").is_err());
    }

    #[test]
    fn the_headers_are_left_out_of_a_backup() {
        let path = Paths::default().headers;
        let relative = path.strip_prefix("/").expect("absolute");
        let mut temporary = relative.as_os_str().to_os_string();
        temporary.push(".tmp");
        for file in [relative, Path::new(&temporary)] {
            assert!(crate::api::legacy::is_backup_secret(file), "{file:?}");
        }
    }
}
