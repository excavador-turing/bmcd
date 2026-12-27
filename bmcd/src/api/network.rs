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

//! The on-board switch, as something a client can read and check.
//!
//! Two endpoints, and neither changes anything. They exist before the ones
//! that do, on purpose.
//!
//! `presets` is the daemon expanding its own presets. An interface that
//! expanded `Split` itself would eventually disagree with the board about
//! what `Split` means, and the way that disagreement shows up is a board
//! nobody can reach. So the board is the only thing that decides, and every
//! client previews the same table.
//!
//! `validate` is the same rules the apply path will run, offered before
//! anything is applied, so an interface can grey out a button and say why
//! instead of letting somebody press it and be refused. The rules live in
//! [`crate::app::switch_document`]; this is the way to ask them a question.

mod diagnostics;

pub(crate) use crate::app::switch_document::SwitchProposal as Proposal;
pub(crate) use diagnostics::start_sampler;

use crate::api::address::from_the_board_itself;
use crate::api::into_legacy_response::LegacyResponse;
use crate::app::address_service::AddressService;
use crate::app::switch_change::{DEFAULT_WINDOW, MAX_WINDOW, MIN_WINDOW};
use crate::app::switch_document::{
    Preset, Refusal, SecondUplink, SwitchDocument, Warning, SPLIT_MANAGEMENT_VID, SPLIT_NODE_VID,
    VID_MAX, VID_MIN,
};
use crate::app::switch_qos;
use crate::app::switch_service::{SwitchError, SwitchService};
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/network/switch")
            .route("", web::get().to(get_switch))
            .route("", web::put().to(put_switch))
            .route("/confirm", web::post().to(post_confirm))
            .route("/revert", web::post().to(post_revert))
            .route("/presets", web::get().to(get_presets))
            .route("/validate", web::post().to(post_validate))
            .route("/metrics", web::get().to(diagnostics::counters))
            .route("/macs", web::get().to(diagnostics::macs))
            .route("/qos", web::get().to(get_qos))
            .route("/qos", web::post().to(post_qos)),
    );
}

/// A preset, expanded, with whatever the board would say about it.
#[derive(Debug, Serialize)]
struct PresetView {
    /// `flat`, `flat-lag`, `split`, `trunk`, `trunk-lag`. A label for the
    /// list, not a value to send back: `preset` is that.
    name: &'static str,
    /// One sentence for the person choosing.
    summary: &'static str,
    /// What to send as the proposal to choose this preset, for example
    /// `{"preset":"flat","second_uplink":"lag"}` for `flat-lag`.
    preset: Preset,
    /// The document this preset means, port by port.
    document: SwitchDocument,
    warnings: Vec<Warning>,
}

#[derive(Debug, Serialize)]
struct Verdict {
    /// The document as the board reads it, whether it came as a preset or
    /// whole. Returned so a client can show what it is actually asking for.
    document: SwitchDocument,
    /// `None` means the board would apply this.
    refusal: Option<Refusal>,
    warnings: Vec<Warning>,
}

/// The VLAN identifiers a preset needs from the operator, and the range they
/// must fall in. Sent so an interface does not hard-code 1 and 4094.
#[derive(Debug, Serialize)]
struct Limits {
    vid_min: u16,
    vid_max: u16,
    /// The confirm window: what you get if you say nothing, and the range you
    /// may choose from.
    window_default_s: u64,
    window_min_s: u64,
    window_max_s: u64,
    /// What `Split` uses internally. Shown so a client can explain that these
    /// exist without inviting anyone to change them: under `Split` no tag
    /// leaves the board, so the numbers are invisible everywhere else.
    split_internal_vids: [u16; 2],
}

#[derive(Debug, Serialize)]
struct PresetsView {
    limits: Limits,
    presets: Vec<PresetView>,
}

/// The identifiers used when expanding `Trunk` for the preview.
///
/// `Trunk` needs two numbers that only the operator knows, because the router
/// has to match them. For a preview any pair does, and 10/20 read as examples
/// rather than as defaults somebody should keep.
const EXAMPLE_MANAGEMENT_VID: u16 = 10;
const EXAMPLE_NODE_VID: u16 = 20;

async fn get_presets(switch: web::Data<SwitchService>) -> HttpResponse {
    let mut presets = vec![
        (
            "flat",
            "One network. Every module, the BMC and both uplinks share it, and the switch does \
             not look at VLANs at all. This is how a board ships.",
            Preset::flat(),
        ),
        (
            "flat-lag",
            "Same single network as flat, with ge0 and ge1 bonded as bond0 (802.3ad LACP) for \
             the uplink.",
            Preset::Flat {
                second_uplink: SecondUplink::Lag,
            },
        ),
        (
            "split",
            "Two networks that never meet: the BMC out of ge0, the modules out of ge1. Nothing \
             is tagged, so the other end needs no VLAN configuration at all.",
            Preset::Split,
        ),
        (
            "trunk",
            "One cable carrying both networks, tagged, for a router that knows the VLANs. The \
             identifiers are yours, because the router has to match them.",
            Preset::Trunk {
                management_vid: EXAMPLE_MANAGEMENT_VID,
                node_vid: EXAMPLE_NODE_VID,
                second_uplink: SecondUplink::Redundant,
            },
        ),
        (
            "trunk-lag",
            "Same tagged trunk as trunk, with the uplink on bond0 (ge0+ge1 LACP) instead of \
             independent cables.",
            Preset::Trunk {
                management_vid: EXAMPLE_MANAGEMENT_VID,
                node_vid: EXAMPLE_NODE_VID,
                second_uplink: SecondUplink::Lag,
            },
        ),
    ];

    if switch.supports_active_backup() {
        presets.push((
            "flat-active-backup",
            "One network with ge0 preferred at startup and hardware failover to ge1.",
            Preset::Flat {
                second_uplink: SecondUplink::ActiveBackup,
            },
        ));
    }
    let view = PresetsView {
        limits: Limits {
            vid_min: VID_MIN,
            vid_max: VID_MAX,
            window_default_s: DEFAULT_WINDOW.as_secs(),
            window_min_s: MIN_WINDOW.as_secs(),
            window_max_s: MAX_WINDOW.as_secs(),
            split_internal_vids: [SPLIT_MANAGEMENT_VID, SPLIT_NODE_VID],
        },
        presets: presets
            .into_iter()
            .map(|(name, summary, preset)| {
                let document = preset.expand();
                let warnings = document.warnings();
                PresetView {
                    name,
                    summary,
                    preset,
                    document,
                    warnings,
                }
            })
            .collect(),
    };

    HttpResponse::Ok().json(view)
}

/// Ask the board what it thinks of a configuration, without applying it.
///
/// A refusal here is a **200 with a refusal in it**, not a 400. The caller
/// asked a question and got an answer; it did not make a bad request. The
/// apply path is where the same refusal becomes a rejection.
async fn post_validate(
    switch: web::Data<SwitchService>,
    body: web::Json<Proposal>,
) -> Result<HttpResponse, LegacyResponse> {
    switch.bridge_check().map_err(refuse)?;
    let document = body.into_inner().resolve(&switch.view().await.running);

    let refusal = switch.refusal(&document);
    let warnings = document.warnings();

    Ok(HttpResponse::Ok().json(Verdict {
        document,
        refusal,
        warnings,
    }))
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApplyRequest {
    #[serde(flatten)]
    proposal: Proposal,
    /// Seconds to wait for a confirmation. Absent means the board's default.
    #[serde(default)]
    window_s: Option<u64>,
    /// Say yes to replacing an `interfaces` file somebody wrote by hand. Asked
    /// for only when the change uses bonding, which needs `bond0` declared in that
    /// file; every other change leaves a hand-written file alone and never
    /// needs this. The confirmed change keeps a copy of the file first.
    #[serde(default)]
    replace_hand_written: bool,
}

#[derive(Debug, Deserialize)]
struct ConfirmRequest {
    token: String,
}

fn actor_name(request: &HttpRequest) -> String {
    use crate::authentication::authentication_context::{actor_label, Actor};
    actor_label(request.extensions().get::<Actor>())
}

/// What the board says to a confirmation that came from its own shell.
///
/// Written out here, once, because the same words belong in the interface and
/// in the guide, and three copies of this sentence would diverge.
const CONFIRM_FROM_THE_BOARD: &str =
    "A confirmation has to arrive over the network you just changed; that is what it proves. \
     This one came from the board itself, which proves nothing. Confirm from the interface, or \
     from `tpi` on another machine.";

fn refuse(e: SwitchError) -> LegacyResponse {
    match e {
        SwitchError::Invalid(_) | SwitchError::Change(_) | SwitchError::MissingBondExecutor(_) => {
            LegacyResponse::bad_request(e.to_string())
        }
        SwitchError::QosPending
        | SwitchError::NoBridge(_)
        | SwitchError::HandWritten(_)
        | SwitchError::BondExists(_) => {
            LegacyResponse::Error(actix_web::http::StatusCode::CONFLICT, e.to_string().into())
        }
        SwitchError::Command { .. } | SwitchError::Io(_) => LegacyResponse::Error(
            actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
            e.to_string().into(),
        ),
    }
}

async fn get_qos() -> HttpResponse {
    match web::block(switch_qos::view).await {
        Ok(Ok(state)) => HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(state),
        Ok(Err(status)) => HttpResponse::build(status).finish(),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

async fn post_qos(
    request: HttpRequest,
    switch: web::Data<SwitchService>,
    address: web::Data<AddressService>,
    body: web::Json<switch_qos::QosRequest>,
) -> Result<HttpResponse, LegacyResponse> {
    let body = body.into_inner();
    if body.action == "confirm" && from_the_board_itself(&request) {
        return Err(LegacyResponse::forbidden(CONFIRM_FROM_THE_BOARD));
    }
    let action = body.action.clone();
    match switch.change_qos(&address, body).await.map_err(refuse)? {
        Ok(state) => {
            tracing::info!("switch QoS {action} by {}", actor_name(&request));
            Ok(HttpResponse::Ok()
                .insert_header(("Cache-Control", "no-store"))
                .json(state))
        }
        Err(status) => {
            use actix_web::http::StatusCode;
            let reason = match status {
                StatusCode::PRECONDITION_REQUIRED => {
                    "Include expected_ports from the QoS state at the start of the edit."
                }
                StatusCode::PRECONDITION_FAILED => {
                    "The QoS policy changed. Reload the current ports before editing."
                }
                StatusCode::GONE => "This QoS trial expired or was replaced.",
                StatusCode::CONFLICT => {
                    "Another network change is pending or the trial changed during the request."
                }
                StatusCode::UNPROCESSABLE_ENTITY => "The switch driver rejected the QoS policy.",
                StatusCode::BAD_REQUEST => "Invalid QoS policy, action or trial ID.",
                _ => return Ok(HttpResponse::build(status).finish()),
            };
            Err(LegacyResponse::Error(status, reason.into()))
        }
    }
}

async fn get_switch(switch: web::Data<SwitchService>) -> HttpResponse {
    HttpResponse::Ok().json(switch.view().await)
}

/// Apply a configuration, and start waiting to be proved right.
///
/// The answer is `202`, not `200`: the change is on the switch but it is not
/// yours to keep yet. Confirm within the window or the board puts the previous
/// one back by itself.
async fn put_switch(
    request: HttpRequest,
    switch: web::Data<SwitchService>,
    body: web::Json<ApplyRequest>,
) -> Result<HttpResponse, LegacyResponse> {
    let body = body.into_inner();
    let window = body
        .window_s
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_WINDOW);

    let pending = switch
        .apply(body.proposal, window, body.replace_hand_written)
        .await
        .map_err(refuse)?;

    tracing::info!(
        "switch configuration applied by {}, awaiting confirmation within {}s",
        actor_name(&request),
        pending.window_s
    );

    Ok(HttpResponse::Accepted().json(pending))
}

/// Keep the change.
///
/// This must arrive on a NEW connection, and that is the whole proof. After an
/// apply the old path no longer exists, so any authenticated request that
/// reaches this daemon came through the new configuration. Nothing else needs
/// checking, and nothing else could be checked as cheaply.
///
/// ## Which is why a confirmation from the board itself is refused
///
/// The proof is the arrival, not the request. A confirmation sent over
/// loopback -- from `tpi` on the board, from a shell, from a script running
/// there -- crossed no switch port, so it says nothing whatever about whether
/// the configuration that was just applied works. It persists it anyway.
///
/// This is not theoretical. On 2026-09-20 a document reasoned to be equivalent
/// to Flat was applied to bmc-2 and confirmed from the board's own ssh
/// session. The owner lost the interface; the window that exists for exactly
/// that case never got to run, because the confirmation had already arrived.
/// The reasoning being sound was not the point -- a proof from loopback is
/// empty regardless of what it is proving.
///
/// Apply and revert stay open to loopback. Applying is how you would recover a
/// board from its console, and reverting is the safe direction: it puts back
/// the configuration that was already proved once. Only the step that makes a
/// change permanent needs to have come from somewhere.
async fn post_confirm(
    request: HttpRequest,
    switch: web::Data<SwitchService>,
    body: web::Json<ConfirmRequest>,
) -> Result<HttpResponse, LegacyResponse> {
    if from_the_board_itself(&request) {
        tracing::warn!(
            "a switch confirmation arrived over loopback and was refused; it would have proved \
             nothing"
        );
        return Err(LegacyResponse::forbidden(CONFIRM_FROM_THE_BOARD));
    }

    switch
        .confirm(&body.into_inner().token)
        .await
        .map_err(refuse)?;
    tracing::info!("switch configuration confirmed by {}", actor_name(&request));
    Ok(HttpResponse::Ok().json(switch.view().await))
}

/// Put a pending change back now, rather than waiting out its window.
///
/// Open to loopback, unlike confirm: this is the direction that cannot strand
/// anybody, and a console is where you would reach for it.
async fn post_revert(
    request: HttpRequest,
    switch: web::Data<SwitchService>,
) -> Result<HttpResponse, LegacyResponse> {
    switch.revert().await.map_err(refuse)?;
    tracing::info!("switch change reverted by {}", actor_name(&request));
    Ok(HttpResponse::Ok().json(switch.view().await))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authentication::authentication_context::Actor;
    use actix_web::http::StatusCode;
    use actix_web::test::TestRequest;

    /// BMC-Firmware#59: a document with one VLAN name was refused by
    /// `validate` and by `PUT` as "did not match any variant of untagged
    /// enum Proposal", while the same document with `names: {}` passed.
    /// `Proposal` is `untagged`, so serde buffers the body, and in the
    /// buffered form a map key `"1"` does not become a `u16`. The names are
    /// now parsed from their wire form, so this reads the same by either
    /// path. Against the old code this test fails with exactly the
    /// reporter's message.
    #[test]
    fn a_named_vlan_reads_through_the_untagged_proposal() {
        let json = r#"{
            "vlan_filtering": true, "stp": false,
            "ports": {
                "node1": {"untagged": 1, "tagged": []},
                "node2": {"untagged": 50, "tagged": []},
                "node3": {"untagged": 50, "tagged": []},
                "node4": {"untagged": 1, "tagged": []},
                "bmc":   {"untagged": 1, "tagged": []},
                "ge0":   {"untagged": 1, "tagged": [50]},
                "ge1":   {"untagged": 1, "tagged": []}
            },
            "names": {"1": "test", "50": "lab"}
        }"#;
        let proposal: Proposal =
            serde_json::from_str(json).expect("a named document is a Document");
        let document = proposal.resolve(&Preset::flat().expand());
        assert_eq!(document.names.get(&1).map(String::as_str), Some("test"));
        assert_eq!(document.names.get(&50).map(String::as_str), Some("lab"));
        // The rules ran over a parsed document. Whatever they say about the
        // layout, none of it is about the names, which are all well-formed.
        if let Some(refusal) = document.refusal() {
            assert!(!refusal.reason.contains("name"), "{}", refusal.reason);
        }

        // And through the apply body: the same enum, flattened, so the
        // document's own fields sit beside `window_s` at the top level.
        let wrapped = format!(
            r#"{}, "window_s": 30}}"#,
            json.trim_end().trim_end_matches('}')
        );
        let apply: ApplyRequest = serde_json::from_str(&wrapped).expect("PUT reads it too");
        let document = apply.proposal.resolve(&Preset::flat().expand());
        assert_eq!(document.names.len(), 2);
    }

    #[test]
    fn validate_and_put_distinguish_omitted_speeds_from_an_explicit_reset() {
        use crate::app::switch_document::PortId;
        let mut running = Preset::flat().expand();
        running.link_speeds.insert(PortId::Node1, 100);
        for mut body in [
            serde_json::json!({"preset": "flat"}),
            serde_json::to_value(Preset::flat().expand()).unwrap(),
        ] {
            for expected in [Some(100), Some(10), None] {
                match expected {
                    Some(100) => {}
                    Some(speed) => body["link_speeds"] = serde_json::json!({"node1":speed}),
                    None => body["link_speeds"] = serde_json::json!({}),
                }
                let validate: Proposal = serde_json::from_value(body.clone()).unwrap();
                let put: ApplyRequest = serde_json::from_value(body.clone()).unwrap();
                let document = validate.resolve(&running);
                assert_eq!(document, put.proposal.resolve(&running));
                assert_eq!(document.link_speeds.get(&PortId::Node1).copied(), expected);
            }
            body["link_speeds"] = serde_json::Value::Null;
            assert!(serde_json::from_value::<ApplyRequest>(body).is_err());
        }
    }

    #[test]
    fn mismatched_legacy_uplinks_can_be_corrected_in_the_lacp_request() {
        use crate::app::switch_document::PortId;
        let mut running = Preset::flat().expand();
        running
            .link_speeds
            .extend([(PortId::Ge0, 100), (PortId::Ge1, 1000), (PortId::Node1, 10)]);
        let mut body = serde_json::json!({"preset": "flat", "second_uplink": "lag"});
        let proposal: Proposal = serde_json::from_value(body.clone()).unwrap();
        let reason = proposal.resolve(&running).refusal().unwrap().reason;
        assert!(reason.contains("link_speeds"));
        for speeds in [
            serde_json::json!({"ge0": 100, "ge1": 100, "node1": 10}),
            serde_json::json!({"node1": 10}),
        ] {
            body["link_speeds"] = speeds;
            let put: ApplyRequest = serde_json::from_value(body.clone()).unwrap();
            let document = put.proposal.resolve(&running);
            assert!(document.refusal().is_none());
            assert_eq!(document.link_speeds[&PortId::Node1], 10);
        }
    }

    /// A key that is not a VLAN id is named for what it is, not hidden
    /// behind "did not match any variant".
    #[test]
    fn a_name_keyed_by_a_word_is_refused_by_name() {
        let json = r#"{"vlan_filtering": false, "stp": false, "ports": {}, "names": {"lab": "x"}}"#;
        let err = serde_json::from_str::<SwitchDocument>(json).expect_err("not a VLAN id");
        assert!(err.to_string().contains("keyed by VLAN id"), "{err}");
    }

    fn request_from(actor: Option<Actor>) -> HttpRequest {
        let request = TestRequest::default().to_http_request();
        if let Some(actor) = actor {
            request.extensions_mut().insert(actor);
        }
        request
    }

    fn service() -> web::Data<SwitchService> {
        let dir = tempfile::TempDir::with_prefix("switch-confirm").expect("temp dir");
        web::Data::new(SwitchService::load(dir.path().join("switch.json")))
    }

    fn confirm_body() -> web::Json<ConfirmRequest> {
        web::Json(ConfirmRequest {
            token: "whatever".to_string(),
        })
    }

    #[actix_web::test]
    async fn low_uplink_limit_returns_bad_request_naming_the_override() {
        let dir = tempfile::tempdir().unwrap();
        let address = web::Data::new(AddressService::load(dir.path().join("interfaces")));
        let ports = ["node1", "node2", "node3", "node4", "ge0", "ge1"].map(|name| {
            serde_json::json!({
                "name": name, "ingress": 0, "egress": if name == "ge1" { 8000 } else { 0 },
                "priority": 0
            })
        });
        let body = serde_json::from_value(serde_json::json!({
            "action": "test", "ports": ports
        }))
        .unwrap();
        let error = post_qos(request_from(None), service(), address, web::Json(body))
            .await
            .expect_err("a low uplink rate needs explicit acknowledgement");
        let LegacyResponse::Error(status, message) = error else {
            panic!("expected a refusal");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(message.contains("allow_low_uplink_rates"), "{message}");
    }

    /// The refusal this endpoint exists to make.
    ///
    /// Nothing is pending, so a confirmation that got past the gate would fail
    /// with "no change is waiting" -- a 400. Getting a 403 instead is the
    /// proof that it never got that far, and that the gate is ahead of the
    /// state machine rather than tangled in it.
    #[actix_web::test]
    async fn a_confirmation_from_the_board_itself_is_refused() {
        let error = post_confirm(
            request_from(Some(Actor::Loopback)),
            service(),
            confirm_body(),
        )
        .await
        .expect_err("loopback proves nothing");

        let LegacyResponse::Error(status, message) = error else {
            panic!("a refusal, not a success");
        };
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            message.contains("came from the board itself"),
            "the message has to say what to do instead: {message}"
        );
        assert!(message.contains("another machine"), "{message}");
    }

    /// The control. Without it the test above would pass just as well if
    /// confirm were refused to everybody.
    #[actix_web::test]
    async fn a_confirmation_over_the_network_reaches_the_state_machine() {
        let user = Actor::User {
            name: "root".to_string(),
            scheme: "bearer",
        };
        let error = post_confirm(request_from(Some(user)), service(), confirm_body())
            .await
            .expect_err("nothing is pending on a fresh board");

        let LegacyResponse::Error(status, message) = error else {
            panic!("a refusal, not a success");
        };
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "it reached the state machine and was turned down there: {message}"
        );
        assert!(message.contains("no change is waiting"), "{message}");
    }

    /// An unauthenticated request is not loopback, and must not be treated as
    /// though it were: the gate is about where the request came from, and
    /// "nobody said" is not "from the board".
    #[actix_web::test]
    async fn a_request_with_no_actor_is_not_mistaken_for_loopback() {
        let error = post_confirm(request_from(None), service(), confirm_body())
            .await
            .expect_err("nothing is pending on a fresh board");

        let LegacyResponse::Error(status, _) = error else {
            panic!("a refusal, not a success");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// Reverting from a console is how somebody digs themselves out, so the
    /// gate must not have been put on the whole module.
    #[actix_web::test]
    async fn a_revert_from_the_board_itself_is_allowed_through() {
        let error = post_revert(request_from(Some(Actor::Loopback)), service())
            .await
            .expect_err("nothing is pending on a fresh board");

        let LegacyResponse::Error(status, message) = error else {
            panic!("a refusal, not a success");
        };
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "loopback may revert; it simply had nothing to revert: {message}"
        );
    }
}
