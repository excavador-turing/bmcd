//! Walk the stubbed container's API.
//!
//! Ignored unless asked: `cargo test --test stubbed_api -- --ignored`.
//! Needs `BMCD_STUB_URL` (for example `https://127.0.0.1:8443`) and a freshly
//! created container: the walk changes it.
//! `BMCD_STUB_REVISION` is the revision the container was started with
//! (default `v2.5`). `BMCD_STUB_PASSWORD` is the root password.

use reqwest::{Method, Response, StatusCode};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Duration;

/// Operations the walk does not call, and why. Every other operation of the
/// OpenAPI document has to be called, so a passing walk hides none.
const NOT_YET: &[(&str, &[&str])] = &[
    (
        "PR 4: firmware, flash and storage",
        &[
            "post /api/bmc",
            "get /api/bmc/firmware/available",
            "get /api/bmc/firmware/check",
            "post /api/bmc/firmware/image",
            "post /api/bmc/firmware/install",
            "get /api/bmc/firmware/slots",
            "get /api/bmc/firmware/sources",
            "post /api/bmc/firmware/sources",
            "post /api/bmc/firmware/unstage",
            "post /api/bmc/flash",
            "post /api/bmc/node-to-msd",
            "get /api/bmc/sdcard",
            "get /api/bmc/sdcard/files",
            "post /api/bmc/sdcard/format",
            "get /api/bmc/storage",
            "post /api/bmc/storage/repair",
            "get /api/bmc/transfer",
            "post /api/bmc/upload/{handle}",
            "post /api/bmc/upload/{handle}/cancel",
            "post /api/bmc/usb-boot",
            "post /api/bmc/usb-boot/clear",
        ],
    ),
    (
        "PR 3: consoles, network and settings",
        &[
            "get /api/bmc/access",
            "delete /api/bmc/access/client-ca",
            "put /api/bmc/access/client-ca",
            "post /api/bmc/access/password",
            "delete /api/bmc/access/ssh-keys",
            "get /api/bmc/access/ssh-keys",
            "post /api/bmc/access/ssh-keys",
            "post /api/bmc/backup",
            "get /api/bmc/config",
            "post /api/bmc/config",
            "get /api/bmc/health",
            "get /api/bmc/hostname",
            "post /api/bmc/hostname",
            "get /api/bmc/info",
            "post /api/bmc/logout",
            "get /api/bmc/network",
            "get /api/bmc/network/address",
            "put /api/bmc/network/address",
            "post /api/bmc/network/address/confirm",
            "get /api/bmc/network/address/limits",
            "post /api/bmc/network/address/revert",
            "post /api/bmc/network/address/validate",
            "post /api/bmc/network/reset",
            "get /api/bmc/network/switch",
            "put /api/bmc/network/switch",
            "post /api/bmc/network/switch/confirm",
            "get /api/bmc/network/switch/macs",
            "get /api/bmc/network/switch/metrics",
            "get /api/bmc/network/switch/presets",
            "get /api/bmc/network/switch/qos",
            "post /api/bmc/network/switch/qos",
            "post /api/bmc/network/switch/revert",
            "post /api/bmc/network/switch/validate",
            "get /api/bmc/nodes",
            "get /api/bmc/ntp",
            "post /api/bmc/ntp",
            "get /api/bmc/otlp",
            "put /api/bmc/otlp",
            "post /api/bmc/reboot",
            "post /api/bmc/reload",
            "post /api/bmc/reset",
            "get /api/bmc/syslog",
            "put /api/bmc/syslog",
            "get /api/bmc/thermal",
            "delete /api/bmc/tls/acme",
            "get /api/bmc/tls/acme",
            "put /api/bmc/tls/acme",
            "delete /api/bmc/tls/certificate",
            "get /api/bmc/tls/certificate",
            "put /api/bmc/tls/certificate",
            "get /api/bmc/uart",
            "post /api/bmc/uart",
        ],
    ),
    ("the image runs no collector", &["post /api/bmc/otlp/test"]),
    ("the image runs no CA", &["post /api/bmc/tls/acme/renew"]),
];

/// A client that is signed in. It notes every operation it calls.
struct Bmc {
    base: String,
    client: reqwest::Client,
    token: RefCell<String>,
    called: RefCell<BTreeSet<(Method, String)>>,
}

impl Bmc {
    /// Waits for the container and signs in.
    async fn connect(password: &str) -> Self {
        let bmc = Bmc {
            base: std::env::var("BMCD_STUB_URL").expect("the walk needs BMCD_STUB_URL"),
            client: reqwest::Client::builder()
                .danger_accept_invalid_certs(true)
                .timeout(Duration::from_secs(30))
                .build()
                .expect("client"),
            token: RefCell::default(),
            called: RefCell::default(),
        };
        for _ in 0..60 {
            if bmc.is_up().await {
                bmc.sign_in(password).await;
                return bmc;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("nothing answers at {}", bmc.base);
    }

    /// A daemon that serves answers this one with 401.
    async fn is_up(&self) -> bool {
        let url = format!("{}/api/bmc/about", self.base);
        self.client.get(url).send().await.is_ok()
    }

    async fn sign_in(&self, password: &str) {
        let who = json!({"username": "root", "password": password});
        let answer = self
            .send(Method::POST, "/api/bmc/authenticate", Some(who))
            .await;
        assert_eq!(answer.status(), StatusCode::OK, "sign in");
        let token = answer.headers()["X-Auth-Token"].to_str().expect("token");
        self.token.replace(token.to_string());
    }

    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Response {
        let operation = path.split('?').next().unwrap_or(path).to_string();
        self.called.borrow_mut().insert((method.clone(), operation));
        let token = self.token.borrow().clone();
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.expect("an answer")
    }

    /// The answer to a request that has to succeed. `Null` if it has no body.
    async fn ok(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let what = format!("{method} {path}");
        let answer = self.send(method, path, body).await;
        let status = answer.status();
        let text = answer.text().await.expect("a body");
        assert!(status.is_success(), "{what}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    async fn get(&self, path: &str) -> Value {
        self.ok(Method::GET, path, None).await
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        self.ok(Method::POST, path, Some(body)).await
    }

    /// A request this board has to refuse, with this status.
    async fn refused(&self, method: Method, path: &str, body: Option<Value>, status: u16) {
        let what = format!("{method} {path}");
        let answer = self.send(method, path, body).await;
        assert_eq!(answer.status().as_u16(), status, "{what}");
    }

    /// Every operation of the document was called, or is in [`NOT_YET`].
    async fn assert_coverage(&self) {
        let document = self.get("/api/bmc/openapi.json").await;
        let paths = document["paths"].as_object().expect("paths");
        let mut left: BTreeSet<&str> = NOT_YET.iter().flat_map(|(_, ops)| *ops).copied().collect();
        let mut forgotten = Vec::new();
        for (path, operations) in paths {
            for method in operations.as_object().expect("operations").keys() {
                let Ok(verb @ (Method::GET | Method::POST | Method::PUT | Method::DELETE)) =
                    method.to_uppercase().parse()
                else {
                    continue;
                };
                let called = self
                    .called
                    .borrow()
                    .iter()
                    .any(|(by, at)| *by == verb && matches_template(path, at));
                let listed = left.remove(format!("{method} {path}").as_str());
                if called == listed {
                    forgotten.push(format!("{method} {path}"));
                }
            }
        }
        assert!(
            forgotten.is_empty(),
            "neither called nor in NOT_YET, or both: {forgotten:#?}"
        );
        assert!(
            left.is_empty(),
            "NOT_YET names unknown operations: {left:#?}"
        );
    }
}

/// Whether `path` is one of `template`, such as `/api/bmc/upload/{handle}`.
fn matches_template(template: &str, path: &str) -> bool {
    template.split('/').count() == path.split('/').count()
        && template
            .split('/')
            .zip(path.split('/'))
            .all(|(t, p)| t.starts_with('{') || t == p)
}

fn password() -> String {
    std::env::var("BMCD_STUB_PASSWORD").unwrap_or_else(|_| "turingpi-stub-root".to_string())
}

fn revision() -> String {
    std::env::var("BMCD_STUB_REVISION").unwrap_or_else(|_| "v2.5".to_string())
}

/// v2.4 has the USB multiplexer, no latches and no fan.
fn is_legacy() -> bool {
    revision() == "v2.4"
}

#[tokio::test]
#[ignore]
async fn stubbed_api_walk() {
    let bmc = Bmc::connect(&password()).await;
    walk_board(&bmc).await;
    bmc.assert_coverage().await;
}

/// What differs between the revisions.
async fn walk_board(bmc: &Bmc) {
    let about = bmc.get("/api/bmc/about").await;
    assert_eq!(about["board_revision"], revision());
    assert_eq!(about["board_model"], "Turing Pi 2");

    assert_eq!(bmc.get("/api/bmc/power").await[0]["node1"], "0");
    bmc.post("/api/bmc/power", json!({"node1": "1"})).await;
    assert_eq!(bmc.get("/api/bmc/power").await[0]["node1"], "1");

    // The daemon answers 500 to what the board's hardware cannot do.
    let host_mode = json!({"node": "1", "mode": "0"});
    let other_port = json!({"alternative_port": "1"});
    let bus = &bmc.get("/api/bmc/usb").await[0]["bus_type"];
    if is_legacy() {
        assert_eq!(*bus, "Single bus");
        bmc.post("/api/bmc/usb", host_mode).await;
        bmc.refused(Method::POST, "/api/bmc/usb/node1", Some(other_port), 500)
            .await;
    } else {
        assert_eq!(*bus, "Usb hub");
        bmc.refused(Method::POST, "/api/bmc/usb", Some(host_mode), 500)
            .await;
        bmc.post("/api/bmc/usb/node1", other_port).await;
    }
    assert_eq!(bmc.get("/api/bmc/usb/node1").await, json!(!is_legacy()));

    let cooling = bmc.get("/api/bmc/cooling").await;
    let fans = cooling.as_array().expect("a list");
    let speed = |device: &Value| json!({"device": device, "speed": "3", "mode": "manual"});
    if is_legacy() {
        assert!(fans.is_empty(), "{cooling}");
        let none = speed(&json!("cooling_device0"));
        bmc.refused(Method::POST, "/api/bmc/cooling", Some(none), 400)
            .await;
    } else {
        assert_eq!(fans.len(), 1, "{cooling}");
        bmc.post("/api/bmc/cooling", speed(&fans[0]["device"]))
            .await;
        assert_eq!(bmc.get("/api/bmc/cooling").await[0]["speed"], 3);
    }
}

/// For a container started with `BMCD_FACTORY_PASSWORD=1`.
#[tokio::test]
#[ignore]
async fn stubbed_factory_walk() {
    let bmc = Bmc::connect("turing").await;
    bmc.refused(Method::GET, "/api/bmc/about", None, 403).await;
    bmc.get("/api/bmc/access").await;
    let change = json!({
        "username": "root",
        "current_password": "turing",
        "new_password": "twelve-chars!",
    });
    bmc.post("/api/bmc/access/password", change).await;
    bmc.sign_in("twelve-chars!").await;
    bmc.get("/api/bmc/about").await;
}
