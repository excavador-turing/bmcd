//! Walk the stubbed container's API.
//!
//! Ignored unless asked: `cargo test --test stubbed_api -- --ignored`.
//! Needs `BMCD_STUB_URL` (for example `https://127.0.0.1:8443`) and a freshly
//! created container: the walk changes it.
//! `BMCD_STUB_REVISION` is the revision the container was started with
//! (default `v2.5`). `BMCD_STUB_PASSWORD` is the root password.

use reqwest::{Method, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

/// Operations the walk does not call, and why. Every other operation of the
/// OpenAPI document has to be called, so a passing walk hides none.
const NOT_YET: &[(&str, &[&str])] = &[(
    "they need a server; `stubbed_servers_walk` calls them",
    &["post /api/bmc/otlp/test", "post /api/bmc/tls/acme/renew"],
)];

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

    /// After a request that ends the daemon: until it is gone and back.
    async fn wait_restart(&self) {
        self.wait_restart_as(&password()).await;
    }

    async fn wait_restart_as(&self, password: &str) {
        let started = Instant::now();
        let mut was_down = false;
        while started.elapsed() < Duration::from_secs(30) {
            let up = self.is_up().await;
            if up && was_down {
                return self.sign_in(password).await;
            }
            was_down |= !up;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the daemon did not restart");
    }

    /// Waits until the board is up, says `verdict` about the last update, and
    /// runs from the volume it will start from again.
    async fn decided(&self, verdict: &str) -> Value {
        let mut last = Value::Null;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(40) {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if !self.is_up().await {
                continue;
            }
            self.sign_in(&password()).await;
            let answer = self.request(Method::GET, "/api/bmc/firmware/slots");
            let Ok(answer) = answer.send().await else {
                continue;
            };
            last = answer.json().await.unwrap_or_default();
            let said = last["last_promotion"]["message"].as_str().unwrap_or("");
            if said.contains(verdict) && last["running"]["volume"] == "rootfs" {
                return last;
            }
        }
        panic!("no {verdict:?} in {last}");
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

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let operation = path.split('?').next().unwrap_or(path).to_string();
        self.called.borrow_mut().insert((method.clone(), operation));
        self.client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(self.token.borrow())
    }

    async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Response {
        let mut request = self.request(method, path);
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

    /// Starts a transfer with `start`, and sends an image or cancels it.
    async fn upload(&self, start: &str, send: bool) {
        self.upload_image(start, b"a simulated image", send).await;
    }

    async fn upload_image(&self, start: &str, image: &[u8], send: bool) {
        let start = format!("{start}&length={}", image.len());
        let handle = self.ok(Method::POST, &start, None).await["handle"].clone();
        let path = format!("/api/bmc/upload/{handle}");
        if !send {
            let cancel = format!("{path}/cancel");
            self.ok(Method::POST, &cancel, None).await;
            return self.transfer_ends(&start, "Error").await;
        }
        let mut body = b"--image\r\n\
            Content-Disposition: form-data; name=\"file\"; filename=\"image\"\r\n\r\n"
            .to_vec();
        body.extend_from_slice(image);
        body.extend_from_slice(b"\r\n--image--\r\n");
        let answer = self
            .request(Method::POST, &path)
            .header("Content-Type", "multipart/form-data; boundary=image")
            .body(body)
            .send()
            .await
            .expect("an answer");
        assert_eq!(answer.status(), StatusCode::OK, "{start}");
        self.transfer_ends(&start, "Done").await;
    }

    /// Waits for the CA's answer to the last request for a certificate.
    async fn issued(&self) {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(60) {
            let acme = self.get("/api/bmc/tls/acme").await;
            if acme["finished"] == acme["requested"] && acme["running"] == false {
                assert_eq!(acme["last_error"], Value::Null, "{acme}");
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("the CA does not answer");
    }

    async fn transfer_ends(&self, what: &str, how: &str) {
        // A flash keeps the node off for five seconds first.
        for _ in 0..200 {
            let transfer = self.get("/api/bmc/transfer").await;
            if transfer.get(how).is_some() {
                return;
            }
            let ended = ["Done", "Error"]
                .iter()
                .any(|end| transfer.get(end).is_some());
            assert!(!ended, "{what}: {transfer}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what} does not end");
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
    walk_consoles(&bmc).await;
    walk_switch(&bmc).await;
    walk_address(&bmc).await;
    walk_settings(&bmc).await;
    walk_access(&bmc).await;
    walk_tls(&bmc).await;
    walk_firmware(&bmc).await;
    walk_flash(&bmc).await;
    walk_storage(&bmc).await;
    walk_restarts(&bmc).await;
    walk_updates(&bmc).await;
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

/// Node 1 has power since [`walk_board`]: it has said so, and it sends back
/// what it receives.
async fn walk_consoles(bmc: &Bmc) {
    let heard = |node: u8, wanted: &'static str| async move {
        let path = format!("/api/bmc/uart?node={node}");
        for _ in 0..50 {
            let text = bmc.send(Method::GET, &path, None).await.text().await;
            if text.as_ref().is_ok_and(|text| text.contains(wanted)) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("node {node} did not say {wanted}");
    };
    heard(0, "stub node 1 ready").await;
    bmc.post("/api/bmc/uart", json!({"node": 0, "cmd": "over the API"}))
        .await;
    heard(0, "over the API").await;
    let silent = bmc.send(Method::GET, "/api/bmc/uart?node=1", None).await;
    assert_eq!(silent.text().await.expect("text"), "", "node 2 is off");

    use futures::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let url = bmc.base.replacen("https", "wss", 1) + "/api/bmc/serial/ws?node=0";
    let mut request = url.into_client_request().expect("a request");
    let token = format!("Bearer {}", bmc.token.borrow());
    request
        .headers_mut()
        .insert("Authorization", token.parse().expect("a header"));
    let tls = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("tls");
    let tls = tokio_tungstenite::Connector::NativeTls(tls);
    let (mut socket, _) =
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(tls))
            .await
            .expect("the console's websocket");
    socket
        .send(Message::binary("over the websocket"))
        .await
        .expect("send");
    let mut seen = Vec::new();
    let answer = async {
        while !String::from_utf8_lossy(&seen).contains("over the websocket") {
            let message = socket.next().await.expect("an open socket").expect("data");
            seen.extend_from_slice(&message.into_data());
        }
    };
    tokio::time::timeout(Duration::from_secs(5), answer)
        .await
        .expect("the node answers on the websocket");
}

/// The link of a port, as `GET /network` reports it.
async fn link(bmc: &Bmc, port: &str) -> Value {
    let network = bmc.get("/api/bmc/network").await;
    let ports = network["ports"].as_array().expect("ports");
    let port = ports.iter().find(|entry| entry["name"] == port);
    port.expect("the port")["link"].clone()
}

async fn walk_switch(bmc: &Bmc) {
    const SWITCH: &str = "/api/bmc/network/switch";
    const CONFIRM: &str = "/api/bmc/network/switch/confirm";
    for (port, up) in [
        ("node1", true),
        ("node2", false),
        ("ge0", true),
        ("ge1", false),
    ] {
        assert_eq!(link(bmc, port).await, up, "{port}");
    }

    let presets = bmc.get("/api/bmc/network/switch/presets").await;
    assert_eq!(presets["presets"][0]["name"], "flat");
    // Node 2 in a VLAN of its own, which both uplinks carry. They are a loop
    // without spanning tree.
    let mut document = presets["presets"][0]["document"].clone();
    document["vlan_filtering"] = json!(true);
    document["stp"] = json!(true);
    document["ports"]["node2"] = json!({"untagged": 20, "tagged": []});
    for uplink in ["ge0", "ge1"] {
        document["ports"][uplink]["tagged"] = json!([20]);
    }
    let mut proposal = document.clone();
    bmc.post("/api/bmc/network/switch/validate", proposal.clone())
        .await;
    proposal["window_s"] = json!(30);

    bmc.ok(Method::PUT, SWITCH, Some(proposal.clone())).await;
    assert_eq!(bmc.get(SWITCH).await["running"], document);
    bmc.post("/api/bmc/network/switch/revert", json!({})).await;
    assert_eq!(bmc.get(SWITCH).await["running"]["vlan_filtering"], false);

    for (proposal, mode) in [
        (json!({"preset": "flat", "second_uplink": "lag"}), "lag"),
        (proposal, "redundant"),
    ] {
        let pending = bmc.ok(Method::PUT, SWITCH, Some(proposal)).await;
        bmc.post(CONFIRM, json!({"token": pending["token"]})).await;
        assert_eq!(bmc.get(SWITCH).await["confirmed"]["second_uplink"], mode);
    }

    // A sample is taken every three seconds. Node 1 came up once.
    let metrics = "/api/bmc/network/switch/metrics";
    let started = Instant::now();
    loop {
        let answer = bmc.send(Method::GET, metrics, None).await;
        let sample: Value = answer.json().await.unwrap_or_default();
        if sample["ports"][0]["carrier_changes"] == 1 {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "{sample}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let macs = bmc.get("/api/bmc/network/switch/macs").await;
    assert_eq!(macs["entries"], json!([]));

    let qos = "/api/bmc/network/switch/qos";
    let before = bmc.get(qos).await["ports"].clone();
    let mut limited = before.clone();
    limited[0]["ingress"] = json!(8000);
    let test = json!({"action": "test", "ports": limited, "expected_ports": before});
    let trial = bmc.post(qos, test.clone()).await;
    assert_eq!(trial["pending"], true);
    assert_eq!(trial["ports"], limited);
    bmc.refused(Method::POST, qos, Some(test.clone()), 409)
        .await;
    let reverted = bmc
        .post(qos, json!({"action": "revert", "id": trial["id"]}))
        .await;
    assert_eq!(reverted["ports"], before);
    let trial = bmc.post(qos, test).await;
    let confirmed = bmc
        .post(qos, json!({"action": "confirm", "id": trial["id"]}))
        .await;
    assert_eq!(confirmed["pending"], false);
    assert_eq!(confirmed["ports"], limited);
}

const STATIC_ADDRESS: &str = "192.168.0.8/24";

async fn walk_address(bmc: &Bmc) {
    const ADDRESS: &str = "/api/bmc/network/address";
    bmc.get("/api/bmc/network/address/limits").await;
    let dhcp = json!({"mode": "dhcp"});
    bmc.post("/api/bmc/network/address/validate", dhcp.clone())
        .await;
    let before = bmc.get(ADDRESS).await;
    assert_eq!(before["live"]["address"], "192.168.0.2/24");

    let fixed = json!({
        "mode": "static",
        "address": "192.168.0.8",
        "prefix": 24,
        "gateway": "192.168.0.1",
        "dns": ["192.168.0.1"],
        "window_s": 30,
    });
    let pending = bmc.ok(Method::PUT, ADDRESS, Some(fixed)).await;
    let token = json!({"token": pending["token"]});
    bmc.post("/api/bmc/network/address/confirm", token).await;
    assert_eq!(bmc.get(ADDRESS).await["live"]["address"], STATIC_ADDRESS);

    bmc.ok(Method::PUT, ADDRESS, Some(dhcp)).await;
    assert_eq!(bmc.get(ADDRESS).await["live"]["address"], "192.168.0.2/24");
    bmc.post("/api/bmc/network/address/revert", json!({})).await;
    assert_eq!(bmc.get(ADDRESS).await["live"]["address"], STATIC_ADDRESS);

    bmc.post("/api/bmc/network/reset", json!({})).await;
}

async fn walk_settings(bmc: &Bmc) {
    const HOSTNAME: &str = "/api/bmc/hostname";
    assert_eq!(bmc.get(HOSTNAME).await["hostname"], "turingpi");
    bmc.post(HOSTNAME, json!({"name": "stub-bmc"})).await;
    assert_eq!(bmc.get(HOSTNAME).await["hostname"], "stub-bmc");

    bmc.post("/api/bmc/ntp", json!({"servers": "192.0.2.1"}))
        .await;
    let source = &bmc.get("/api/bmc/ntp").await["sources"][0];
    assert_eq!(source["name"], "192.0.2.1");
    assert_eq!(source["configured"], true);
    assert_eq!(source["state"], "selected");
    let clock = &bmc.get("/api/bmc/health").await["clock"];
    assert_eq!(clock["synchronised"], true);

    let thermal = bmc.get("/api/bmc/thermal").await;
    let sensors = thermal["sensors"].as_array().expect("sensors");
    assert_eq!(sensors.is_empty(), is_legacy(), "{thermal}");
    bmc.get("/api/bmc/nodes").await;
    let info = bmc.get("/api/bmc/info").await;
    assert_eq!(info["ip"][0]["ip"], "192.168.0.8");

    let exported = bmc.get("/api/bmc/config").await;
    assert_eq!(exported["hostname"], "stub-bmc");
    bmc.post("/api/bmc/config", exported).await;
    walk_backup(bmc).await;

    let off = json!({"enabled": false, "include_kernel": false});
    bmc.ok(Method::PUT, "/api/bmc/otlp", Some(off)).await;
    assert_eq!(bmc.get("/api/bmc/otlp").await["include_kernel"], false);
    let collector = json!({
        "enable": true,
        "host": "192.0.2.10",
        "port": 514,
        "protocol": "udp",
    });
    bmc.ok(Method::PUT, "/api/bmc/syslog", Some(collector.clone()))
        .await;
    assert_eq!(bmc.get("/api/bmc/syslog").await, collector);
}

/// The archive has what was changed on the simulated board, and no secret.
async fn walk_backup(bmc: &Bmc) {
    use std::process::{Command, Stdio};
    let answer = bmc.send(Method::POST, "/api/bmc/backup", None).await;
    assert_eq!(answer.status(), StatusCode::OK);
    let archive = tempfile::NamedTempFile::new().expect("a file");
    std::fs::write(&archive, answer.bytes().await.expect("an archive")).expect("write");
    let list = Command::new("tar")
        .args(["-tzf"])
        .arg(archive.path())
        .stderr(Stdio::inherit())
        .output()
        .expect("tar");
    assert!(list.status.success());
    let names = String::from_utf8_lossy(&list.stdout);
    let has = |name: &str| names.lines().any(|line| line == name);
    for changed in [
        "etc/hostname",
        "etc/network/interfaces",
        "etc/bmcd/switch.json",
        "var/lib/bmcd/bmcd.bin",
    ] {
        assert!(has(changed), "{changed} is not in\n{names}");
    }
    assert!(
        !names.contains("shadow") && !names.contains(".pem"),
        "{names}"
    );
}

async fn walk_access(bmc: &Bmc) {
    const KEYS: &str = "/api/bmc/access/ssh-keys";
    const KEY: &str = "ssh-ed25519 \
        AAAAC3NzaC1lZDI1NTE5AAAAIPH7KwYfaifKfl7N/mmX4kw2Fra3juKxoHidpH34Ws6q stub-walk";
    bmc.get("/api/bmc/access").await;
    let added = bmc.post(KEYS, json!({"key": KEY})).await;
    let fingerprint = &added["key"]["fingerprint"];
    assert_eq!(bmc.get(KEYS).await["keys"][0]["fingerprint"], *fingerprint);
    bmc.ok(
        Method::DELETE,
        KEYS,
        Some(json!({"fingerprint": fingerprint})),
    )
    .await;
    assert_eq!(bmc.get(KEYS).await["keys"], json!([]));

    const CLIENT_CA: &str = "/api/bmc/access/client-ca";
    let (authority, _) = certificate();
    bmc.ok(Method::PUT, CLIENT_CA, Some(json!({"pem": authority})))
        .await;
    bmc.ok(Method::DELETE, CLIENT_CA, None).await;

    for (from, to) in [
        (password(), "twelve-chars!".into()),
        ("twelve-chars!".into(), password()),
    ] {
        let change = json!({
            "username": "root",
            "current_password": from,
            "new_password": to,
        });
        bmc.post("/api/bmc/access/password", change).await;
        bmc.sign_in(&to).await;
    }
    bmc.post("/api/bmc/logout", json!({})).await;
    bmc.refused(Method::GET, "/api/bmc/about", None, 401).await;
    bmc.sign_in(&password()).await;
}

async fn walk_tls(bmc: &Bmc) {
    const ACME: &str = "/api/bmc/tls/acme";
    const CERTIFICATE: &str = "/api/bmc/tls/certificate";
    let (certificate, private_key) = certificate();
    let directory = json!({
        "directory_url": "https://127.0.0.1:9/dir",
        "ca_bundle": certificate,
    });
    bmc.ok(Method::PUT, ACME, Some(directory)).await;
    assert_eq!(bmc.get(ACME).await["enabled"], true);
    bmc.ok(Method::DELETE, ACME, None).await;
    assert_eq!(bmc.get(ACME).await["enabled"], false);

    assert_eq!(bmc.get(CERTIFICATE).await["source"], "self-signed");
    let ours = json!({"certificate": certificate, "private_key": private_key});
    let installed = bmc.ok(Method::PUT, CERTIFICATE, Some(ours)).await;
    assert_eq!(installed["source"], "installed");
    // The board's own generator makes the next one.
    let restored = bmc.ok(Method::DELETE, CERTIFICATE, None).await;
    assert_eq!(restored["source"], "self-signed");
    let names = restored["names"].as_array().expect("names");
    assert!(names.contains(&json!("stub-bmc.local")), "{restored}");
}

/// A self-signed certificate for `localhost` and its key.
fn certificate() -> (String, String) {
    let dir = tempfile::tempdir().expect("a directory");
    let [key, certificate] = ["key.pem", "cert.pem"].map(|name| dir.path().join(name));
    let made = std::process::Command::new("openssl")
        .args("req -x509 -newkey rsa:2048 -days 2 -nodes -subj /CN=localhost".split(' '))
        .args(["-addext", "subjectAltName=DNS:localhost"])
        .args(["-addext", "extendedKeyUsage=serverAuth"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .expect("openssl");
    assert!(made.status.success(), "{made:?}");
    let read = |path| std::fs::read_to_string(path).expect("a PEM file");
    (read(certificate), read(key))
}

async fn walk_firmware(bmc: &Bmc) {
    const SLOTS: &str = "/api/bmc/firmware/slots";
    const INSTALL: &str = "/api/bmc/firmware/install";
    const UNSTAGE: &str = "/api/bmc/firmware/unstage";
    let slots = bmc.get(SLOTS).await;
    assert_eq!(slots["running"]["volume"], "rootfs");
    assert_eq!(slots["rollback"]["volume"], "rootfs_prev");
    assert_eq!(slots["update_staged"], false);
    let running = bmc.get("/api/bmc/about").await["version"].clone();
    assert_eq!(slots["running"]["version"], running);

    let sources = bmc.get("/api/bmc/firmware/sources").await;
    assert_eq!(
        bmc.post("/api/bmc/firmware/sources", sources.clone()).await,
        sources
    );
    let available = bmc.get("/api/bmc/firmware/available").await;
    assert_eq!(available["running"], running);
    let offered = available["sources"][0]["candidates"]
        .as_array()
        .expect("candidates");
    let relation = |version: &Value| {
        let offer = offered.iter().find(|offer| offer["version"] == *version);
        offer.expect("an offer")["relation"].clone()
    };
    assert_eq!(relation(&json!("v9.9.9")), "newer");
    assert_eq!(relation(&running), "current");
    let check = bmc.get("/api/bmc/firmware/check").await;
    assert_eq!(check["stable"]["target"], "v9.9.9");
    assert_eq!(check["stable"]["update_available"], true);

    let fork = |version: &str| json!({"source": "fork", "version": version});
    bmc.refused(Method::POST, INSTALL, Some(fork("v2.1.0")), 400)
        .await;
    bmc.post(INSTALL, fork("v9.9.9")).await;
    let slots = bmc.get(SLOTS).await;
    assert_eq!(slots["update_staged"], true);
    assert_eq!(slots["staged"]["version"], "v9.9.9");
    bmc.refused(Method::POST, INSTALL, Some(fork("v9.9.9")), 409)
        .await;
    assert_eq!(bmc.post(UNSTAGE, json!({})).await["staged"], Value::Null);

    // An image of our own, sent in both forms the API has.
    for form in [
        "/api/bmc/firmware/image?",
        "/api/bmc?opt=set&type=firmware&",
    ] {
        bmc.upload(&format!("{form}file=tp2-bmc-firmware-ota-v9.9.9.tpu"), true)
            .await;
        let slots = bmc.get(SLOTS).await;
        assert_eq!(slots["update_staged"], true, "{form}");
        bmc.post(UNSTAGE, json!({})).await;
    }
    bmc.upload("/api/bmc/firmware/image?park=1&file=parked.tpu", true)
        .await;
    let files = bmc.get("/api/bmc/sdcard/files?path=firmware").await;
    assert!(files.to_string().contains("parked.tpu"), "{files}");
}

/// The daemon reads the node's storage back and compares it, so a transfer
/// that is done has been written.
async fn walk_flash(bmc: &Bmc) {
    bmc.upload("/api/bmc/flash?node=1&file=node.img", true)
        .await;
    bmc.upload("/api/bmc/flash?node=1&file=node.img", false)
        .await;

    let node = json!({"node": 0});
    bmc.post("/api/bmc/usb-boot", node.clone()).await;
    bmc.post("/api/bmc/usb-boot/clear", json!({})).await;
    bmc.post("/api/bmc/node-to-msd", node).await;
}

async fn walk_storage(bmc: &Bmc) {
    let card = bmc.get("/api/bmc/sdcard").await;
    assert!(card[0]["total"].as_u64() > Some(0), "{card}");
    // No board formats its card.
    bmc.refused(Method::POST, "/api/bmc/sdcard/format", Some(json!({})), 501)
        .await;

    let storage = bmc.get("/api/bmc/storage").await;
    assert_eq!(storage["state"], "persistent");
    let confirm = Some(json!({"confirm": true}));
    bmc.refused(Method::POST, "/api/bmc/storage/repair", confirm, 409)
        .await;
}

/// What a reload and a reboot of the BMC keep.
async fn walk_restarts(bmc: &Bmc) {
    bmc.post("/api/bmc/reset", json!({"node": 0})).await;

    // A change right before the daemon stops is kept too.
    let usb = bmc.get("/api/bmc/usb").await;
    bmc.post("/api/bmc/usb", json!({"node": "2", "mode": "1"}))
        .await;
    let changed = bmc.get("/api/bmc/usb").await;
    assert_ne!(changed, usb);
    let before_reload = uptimes(bmc).await;
    bmc.post("/api/bmc/reload", json!({})).await;
    bmc.wait_restart().await;
    assert_eq!(bmc.get("/api/bmc/usb").await, changed);
    assert_state_is_kept(bmc).await;
    assert!(!has_booted(bmc).await, "a reload leaves the nodes alone");
    let after_reload = uptimes(bmc).await;
    assert!(
        after_reload.0 >= before_reload.0,
        "reload health {} < {}",
        after_reload.0,
        before_reload.0
    );
    assert!(
        after_reload.1 >= before_reload.1,
        "reload metrics {} < {}",
        after_reload.1,
        before_reload.1
    );

    for reboot in [json!({}), json!({"fel": true})] {
        let started = Instant::now();
        bmc.post("/api/bmc/reboot", reboot).await;
        bmc.wait_restart().await;
        assert_state_is_kept(bmc).await;
        // v2.4 has no latches: the node lost its power with the BMC, and the
        // daemon switched it on again.
        assert_eq!(has_booted(bmc).await, is_legacy());
        let health = bmc.get("/api/bmc/health").await["uptime_seconds"]
            .as_f64()
            .expect("health uptime");
        let elapsed = started.elapsed().as_secs_f64();
        assert!(
            health <= elapsed + 1.0,
            "reboot health {health} > {elapsed}"
        );
        loop {
            let metrics = bmc.get("/api/bmc/network/switch/metrics").await["uptime"]
                .as_f64()
                .expect("metrics uptime");
            let elapsed = started.elapsed().as_secs_f64();
            if metrics <= elapsed + 1.0 {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "reboot metrics {metrics} > {elapsed}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

/// A reboot starts the staged image, and the board's own S99postupdate decides
/// about it.
async fn walk_updates(bmc: &Bmc) {
    let first = bmc.get("/api/bmc/about").await["version"].clone();
    let install = json!({"source": "fork", "version": "v9.9.9"});
    bmc.post("/api/bmc/firmware/install", install).await;
    bmc.post("/api/bmc/reboot", json!({})).await;
    let slots = bmc.decided("recorded the running image").await;
    assert_eq!(slots["running"]["volume"], "rootfs");
    assert_eq!(slots["running"]["version"], "v9.9.9");
    assert_eq!(slots["rollback"]["version"], first);
    assert_eq!(slots["update_staged"], false);
    assert_eq!(bmc.get("/api/bmc/about").await["version"], "v9.9.9");

    // An image that is not what it was staged as.
    let name = "/api/bmc/firmware/image?file=tp2-bmc-firmware-ota-v9.9.10.tpu";
    bmc.upload_image(name, b"VERSION=v1.0.0\n", true).await;
    bmc.post("/api/bmc/reboot", json!({})).await;
    let slots = bmc.decided("rolling back").await;
    assert_eq!(slots["running"]["volume"], "rootfs");
    assert_eq!(slots["running"]["version"], "v9.9.9");
    assert_eq!(slots["update_staged"], false);
    assert_state_is_kept(bmc).await;
}

/// Health and the switch metrics, which have to share one clock.
async fn uptimes(bmc: &Bmc) -> (f64, f64) {
    let health = bmc.get("/api/bmc/health").await["uptime_seconds"]
        .as_f64()
        .expect("health uptime");
    let metrics = bmc.get("/api/bmc/network/switch/metrics").await["uptime"]
        .as_f64()
        .expect("metrics uptime");
    (health, metrics)
}

/// Whether node 1 has got power since the daemon started.
async fn has_booted(bmc: &Bmc) -> bool {
    tokio::time::sleep(Duration::from_millis(500)).await;
    let console = bmc.send(Method::GET, "/api/bmc/uart?node=0", None).await;
    console.text().await.expect("text").contains("ready")
}

async fn assert_state_is_kept(bmc: &Bmc) {
    assert_eq!(bmc.get("/api/bmc/power").await[0]["node1"], "1");
    assert_eq!(link(bmc, "node1").await, true);
    let names = bmc.get("/api/bmc/hostname").await;
    assert_eq!(names["hostname"], "stub-bmc");
    let address = bmc.get("/api/bmc/network/address").await;
    assert_eq!(address["live"]["address"], STATIC_ADDRESS);
    let switch = bmc.get("/api/bmc/network/switch").await;
    assert_eq!(switch["running"]["ports"]["node2"]["untagged"], 20);
    let qos = bmc.get("/api/bmc/network/switch/qos").await;
    assert_eq!(qos["ports"][0]["ingress"], 8000);
}

/// For a container started with `BMCD_STORAGE_FAILED=1`.
#[tokio::test]
#[ignore]
async fn stubbed_storage_repair_walk() {
    let bmc = Bmc::connect(&password()).await;
    let storage = bmc.get("/api/bmc/storage").await;
    assert_eq!(storage["state"], "temporary");
    assert_eq!(storage["repairable"], true);
    bmc.post("/api/bmc/hostname", json!({"name": "stub-bmc"}))
        .await;
    bmc.post("/api/bmc/ntp", json!({"servers": "192.0.2.1"}))
        .await;
    let switch = "/api/bmc/network/switch";
    let lag = json!({"preset": "flat", "second_uplink": "lag"});
    let pending = bmc.ok(Method::PUT, switch, Some(lag)).await;
    let token = json!({"token": pending["token"]});
    bmc.post("/api/bmc/network/switch/confirm", token).await;
    bmc.post("/api/bmc/power", json!({"node1": "1"})).await;

    bmc.post("/api/bmc/storage/repair", json!({"confirm": true}))
        .await;
    // Nothing is left of the settings, and the password is one of them.
    bmc.wait_restart_as("turing").await;
    assert_eq!(bmc.get("/api/bmc/storage").await["state"], "persistent");
    leave_the_factory_password(&bmc).await;
    let names = bmc.get("/api/bmc/hostname").await;
    assert_eq!(names["hostname"], "turingpi");
    assert_eq!(bmc.get("/api/bmc/ntp").await["servers"], json!([]));
    let switch = bmc.get(switch).await;
    assert_ne!(switch["running"]["second_uplink"], "lag", "{switch}");
}

/// For a container started with `BMCD_FACTORY_PASSWORD=1`.
#[tokio::test]
#[ignore]
async fn stubbed_factory_walk() {
    let bmc = Bmc::connect("turing").await;
    leave_the_factory_password(&bmc).await;
}

/// While the factory password stands, only what changes it is allowed.
async fn leave_the_factory_password(bmc: &Bmc) {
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

/// For the containers of `stubbed/compose.yaml`. `BMCD_STUB_CA` is a copy of
/// the CA's root certificate.
#[tokio::test]
#[ignore]
async fn stubbed_servers_walk() {
    const ACME: &str = "/api/bmc/tls/acme";
    const CERTIFICATE: &str = "/api/bmc/tls/certificate";
    let bmc = Bmc::connect(&password()).await;

    // The name is the board's own. The CA asks for it on port 80.
    let root = std::env::var("BMCD_STUB_CA").expect("the walk needs BMCD_STUB_CA");
    let authority = json!({
        "directory_url": "https://pebble:14000/dir",
        "ca_bundle": std::fs::read_to_string(root).expect("the CA's certificate"),
    });
    bmc.ok(Method::PUT, ACME, Some(authority)).await;
    bmc.issued().await;
    let first = bmc.get(CERTIFICATE).await;
    assert_eq!(first["source"], "acme", "{first}");
    bmc.post("/api/bmc/tls/acme/renew", json!({})).await;
    bmc.issued().await;
    let second = bmc.get(CERTIFICATE).await;
    assert_eq!(second["source"], "acme");
    assert_ne!(second, first, "a renewal is a new certificate");

    let export = json!({"enabled": true, "endpoint": "http://collector:4318/v1/logs"});
    bmc.ok(Method::PUT, "/api/bmc/otlp", Some(export)).await;
    let outcome = bmc.post("/api/bmc/otlp/test", json!({})).await;
    assert_eq!(outcome["ok"], true, "{outcome}");
}
