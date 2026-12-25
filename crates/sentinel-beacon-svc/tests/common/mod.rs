//! Shared by `tests/signer.rs` and `tests/hsm.rs`: run the three things an institution's key
//! signs (beacon, enrollment link, Sender Pass) through the service with a given signer, and
//! check each the way a member's phone does, against a registry listing that signer's key.

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::{router, AppState, Scope, System};
use sentinel_core::beacon::{verify_enrollment_link, SignedBeacon};
use sentinel_core::demo;
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::registry::{
    Agent, Institution, InstitutionKind, Registry, RegistryBody, SafeRoute, SignedRegistry,
};
use sentinel_trust::sig::{KeySigner, PublicKey};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

pub const INST: &str = "harbor-financial";

pub fn clock() -> u64 {
    demo::T0
}

pub const AGENT: &str = "harbor-assistant";

/// A registry listing `key` for the institution, as phones receive it.
pub fn registry(key: &PublicKey) -> Registry {
    registry_with_agent(key, None)
}

/// As [`registry`], also listing the assistant [`AGENT`] with `agent_key` (email only).
pub fn registry_with_agent(key: &PublicKey, agent_key: Option<&PublicKey>) -> Registry {
    let root = HybridKeyPair::generate();
    let body = RegistryBody {
        format: 1,
        serial: 1,
        issued_at: 0,
        expires_at: u64::MAX,
        institutions: vec![Institution {
            id: INST.into(),
            name: "Harbor Financial".into(),
            aliases: vec![],
            kind: InstitutionKind::Bank,
            numbers: vec!["+18005550142".into()],
            short_codes: vec![],
            domains: vec!["harborfinancial.example".into()],
            safe_route: SafeRoute { phone: "+18005550142".into(), url: "https://harborfinancial.example".into() },
            keys: vec![key.clone()],
            beacon_url: Some("https://beacon.harborfinancial.example".into()),
            emergency_keys: vec![],
            agents: agent_key
                .map(|k| Agent {
                    id: AGENT.into(),
                    label: "Harbor Assistant".into(),
                    key: k.clone(),
                    channels: vec!["email".into()],
                    may_ask: vec![],
                })
                .into_iter()
                .collect(),
        }],
        revoked: vec![],
        advisory_keys: vec![],
        min_app_versions: vec![],
        billing_keys: vec![],
        emergency_keys: vec![],
        remote_access: vec![],
    };
    SignedRegistry::sign(&root, body).verify(&root.public(), 1, None).unwrap()
}

pub fn service(signer: Arc<dyn KeySigner>, security_log: Option<std::path::PathBuf>) -> axum::Router {
    router(state(signer, security_log))
}

/// As [`service`], with an automated assistant whose pass key is `agent`.
pub fn service_with_agent(
    signer: Arc<dyn KeySigner>,
    id: &str,
    agent: Arc<dyn KeySigner>,
    security_log: Option<std::path::PathBuf>,
) -> axum::Router {
    router(state(signer, security_log).with_agent_signer(id, agent))
}

fn state(signer: Arc<dyn KeySigner>, security_log: Option<std::path::PathBuf>) -> AppState {
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 100_000,
    };
    let mut st = AppState::with_signer(INST, signer, "unused", clock).with_systems(vec![
        sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll]),
        sys("dialer", "dialer-key", vec![Scope::Contacts, Scope::Pass]),
    ]);
    if let Some(f) = security_log {
        st = st.with_security_log(f);
    }
    st
}

pub async fn call(app: &axum::Router, method: &str, path: &str, key: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(k) = key {
        r = r.header("authorization", format!("Bearer {k}"));
    }
    let b = if method == "GET" { Body::empty() } else { Body::from(body.to_string()) };
    let resp = app.clone().oneshot(r.body(b).unwrap()).await.unwrap();
    let st = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Ask the service for a Sender Pass from the assistant [`AGENT`] to an address; the status,
/// and whether the phone at that address accepts the pass against `reg`.
pub async fn agent_pass(app: &axum::Router, reg: &Registry) -> (StatusCode, bool) {
    let addr = "pat@example.com";
    let (s, p) =
        call(app, "POST", "/v1/pass", Some("dialer-key"), json!({"address": addr, "channel": "email", "agent": AGENT}))
            .await;
    if s != StatusCode::OK {
        return (s, false);
    }
    let pass: SenderPass = serde_json::from_value(p).unwrap();
    assert_eq!(pass.body.agent.as_deref(), Some(AGENT));
    let mut seen = std::collections::HashSet::new();
    (s, pass.verify(reg, &[RecipientBinding::Address(addr)], "email", clock(), &mut seen).is_ok())
}

/// Enroll a member, fetch the beacon, issue a Sender Pass; check all three on the "phone"
/// against `reg`. Returns how many of the three the phone accepted.
pub async fn accepted_on_phone(app: &axum::Router, reg: &Registry) -> usize {
    let mut ok = 0;
    let (s, e) = call(app, "POST", "/v1/enroll", Some("desk-key"), json!({"customer_ref": "m-1"})).await;
    assert_eq!(s, StatusCode::OK, "{e}");
    let uri = e["enrollment_uri"].as_str().unwrap().to_string();
    let secret = match verify_enrollment_link(&uri, reg, clock()) {
        Ok((inst, secret)) => {
            assert_eq!(inst, INST);
            ok += 1;
            secret
        }
        Err(_) => sentinel_beacon_svc::parse_enrollment_uri(&uri).unwrap().1,
    };

    let (s, b) = call(app, "GET", "/v1/beacon", None, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    let beacon: SignedBeacon = serde_json::from_value(b).unwrap();
    if beacon.verify(reg).is_ok() {
        ok += 1;
    }

    let (s, p) =
        call(app, "POST", "/v1/pass", Some("dialer-key"), json!({"customer_ref": "m-1", "channel": "email"})).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let pass: SenderPass = serde_json::from_value(p).unwrap();
    let mut seen = std::collections::HashSet::new();
    if pass.verify(reg, &[RecipientBinding::Enrolled(&secret)], "email", clock(), &mut seen).is_ok() {
        ok += 1;
    }
    ok
}
