//! Caller verification end to end at the institution's service (docs/CALLER-VERIFICATION.md):
//! the real member passes, and a caller who has the member's details, password and phone
//! number (SIM swap) but not the enrolled device does not, whatever they try.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::member_verify::Policy;
use sentinel_beacon_svc::{parse_enrollment_uri, router, AppState, Scope, System};
use sentinel_core::demo;
use sentinel_core::member_verify::{self as mv, Decision};
use sentinel_trust::sig::KeyPair;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const INST: &str = "harbor-financial";
static NOW: AtomicU64 = AtomicU64::new(demo::T0);
/// The tests share the clock, so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}

fn advance(secs: u64) {
    NOW.fetch_add(secs, Ordering::SeqCst);
}

fn app(dir: &std::path::Path) -> axum::Router {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 1_000,
    };
    router(
        AppState::new(INST, key, "unused", clock)
            .with_systems(vec![
                sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll]),
                sys("agent", "agent-key", vec![Scope::MemberVerify]),
                sys("dialer", "dialer-key", vec![Scope::Contacts]),
            ])
            .with_security_log(dir.join("security.jsonl"))
            .with_member_verify_policy(Policy::default()),
    )
}

async fn send(app: &axum::Router, method: &str, path: &str, key: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(k) = key {
        r = r.header("authorization", format!("Bearer {k}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

/// A phone that scanned the member's enrollment link and made a device key.
struct Phone {
    secret: [u8; 32],
    key: KeyPair,
}

async fn enroll(app: &axum::Router, member: &str) -> [u8; 32] {
    let (st, e) = send(app, "POST", "/v1/enroll", Some("desk-key"), json!({"customer_ref": member})).await;
    assert_eq!(st, StatusCode::OK);
    let (inst, secret) = parse_enrollment_uri(e["enrollment_uri"].as_str().unwrap()).unwrap();
    assert_eq!(inst, INST);
    secret
}

async fn phone(app: &axum::Router, member: &str) -> Phone {
    let secret = enroll(app, member).await;
    let p = Phone { secret, key: KeyPair::generate() };
    register(app, &p).await;
    p
}

async fn register(app: &axum::Router, p: &Phone) -> Value {
    let r = mv::register(&p.secret, INST, &p.key.public, true, clock());
    let (st, v) = send(app, "POST", "/v1/member-key", None, serde_json::to_value(r).unwrap()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

async fn challenge(app: &axum::Router, member: &str) -> Value {
    let (st, c) = send(app, "POST", "/v1/member-verify", Some("agent-key"), json!({"customer_ref": member})).await;
    assert_eq!(st, StatusCode::OK, "{c}");
    c
}

async fn answer(app: &axum::Router, p: &Phone, code: &str, d: Decision) -> StatusCode {
    let a = mv::answer(&p.secret, &p.key, INST, code, d, clock());
    send(app, "POST", "/v1/member-verify/answer", None, serde_json::to_value(a).unwrap()).await.0
}

async fn result(app: &axum::Router, c: &Value) -> (String, Option<String>) {
    let (st, r) =
        send(app, "GET", &format!("/v1/member-verify/{}", c["id"].as_str().unwrap()), Some("agent-key"), Value::Null)
            .await;
    assert_eq!(st, StatusCode::OK);
    (r["status"].as_str().unwrap().to_string(), r["reason"].as_str().map(String::from))
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-mv-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn the_real_member_passes_quickly() {
    let _s = SERIAL.lock().await;
    let dir = tempdir("real");
    let app = app(&dir);
    let member = phone(&app, "m-100").await;
    advance(mv::DEFAULT_COOLING_SECS + 60);

    let started = std::time::Instant::now();
    let c = challenge(&app, "m-100").await;
    assert_eq!(c["status"], "pending");
    let code = c["code"].as_str().unwrap().to_string();
    // the member hears the code, types it, approves with the biometric
    advance(8);
    assert_eq!(answer(&app, &member, &code, Decision::Approve).await, StatusCode::OK);
    let (status, reason) = result(&app, &c).await;
    let machine = started.elapsed();
    assert_eq!((status.as_str(), reason), ("verified", None));
    let (_, r) =
        send(&app, "GET", &format!("/v1/member-verify/{}", c["id"].as_str().unwrap()), Some("agent-key"), Value::Null)
            .await;
    assert_eq!(r["answered_after_secs"], 8);
    assert!(r.get("code").is_none(), "the code is not shown once answered");
    // service and crypto time for the whole exchange (the member's own seconds are on top)
    eprintln!("caller verification, service and signing time: {} ms", machine.as_millis());
    assert!(machine.as_secs() < 2, "{machine:?}");
    // the same answer again changes nothing
    assert_eq!(answer(&app, &member, &code, Decision::Approve).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn details_password_and_sim_swap_do_not_pass() {
    let _s = SERIAL.lock().await;
    let dir = tempdir("attack");
    let app = app(&dir);
    let victim = phone(&app, "m-200").await;
    let attacker = phone(&app, "m-666").await; // the attacker is a member too, with their own phone
    advance(mv::DEFAULT_COOLING_SECS + 60);

    // 1. Voice only: correct details and password, no device. Nobody answers the code.
    let c = challenge(&app, "m-200").await;
    advance(mv::CODE_TTL_SECS);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("no-answer".into())));

    // 2. The attacker enters the code on their own enrolled phone.
    let c = challenge(&app, "m-200").await;
    assert_eq!(answer(&app, &attacker, c["code"].as_str().unwrap(), Decision::Approve).await, StatusCode::OK);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("wrong-member".into())));

    // 3. The attacker copies the victim's enrollment secret (a backup) but not the device key.
    let thief = Phone { secret: victim.secret, key: KeyPair::generate() };
    let c = challenge(&app, "m-200").await;
    assert_eq!(answer(&app, &thief, c["code"].as_str().unwrap(), Decision::Approve).await, StatusCode::OK);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("bad-signature".into())));

    // 4. Relay: the attacker calls the victim posing as Harbor and asks them to enter the code.
    let c = challenge(&app, "m-200").await;
    assert_eq!(answer(&app, &victim, c["code"].as_str().unwrap(), Decision::TheyCalledMe).await, StatusCode::OK);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("member-reports-inbound-call".into())));
    let c = challenge(&app, "m-200").await;
    assert_eq!(answer(&app, &victim, c["code"].as_str().unwrap(), Decision::Deny).await, StatusCode::OK);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("member-denied".into())));

    // 5. SIM swap: the attacker gets the victim re-enrolled (link texted to the swapped number)
    //    and registers a fresh phone. The old key is gone and the new one is in its cooling period.
    let swapped = Phone { secret: enroll(&app, "m-200").await, key: KeyPair::generate() };
    let reg = register(&app, &swapped).await;
    assert_eq!(reg["usable_from"].as_u64().unwrap(), clock() + mv::DEFAULT_COOLING_SECS);
    let c = challenge(&app, "m-200").await;
    assert_eq!(answer(&app, &swapped, c["code"].as_str().unwrap(), Decision::Approve).await, StatusCode::OK);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("device-too-new".into())));
    // the victim's old phone no longer answers for the account (its secret was replaced)
    let c = challenge(&app, "m-200").await;
    assert_eq!(answer(&app, &victim, c["code"].as_str().unwrap(), Decision::Approve).await, StatusCode::FORBIDDEN);

    // 6. Guessing codes from the attacker's phone stops after a few tries.
    let mut last = StatusCode::OK;
    for g in 0..10 {
        last = answer(&app, &attacker, &format!("{:06}", 999_000 + g), Decision::Approve).await;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

    // 7. A member with no registered key: NOT VERIFIED at once, no code to read out.
    let _ = enroll(&app, "m-300").await;
    let c = challenge(&app, "m-300").await;
    assert_eq!(
        (c["status"].as_str(), c["reason"].as_str(), c.get("code")),
        (Some("not-verified"), Some("no-device"), None)
    );

    // forged or unenrolled answers and registrations are refused; the agent needs the scope
    let stranger = Phone { secret: [3; 32], key: KeyPair::generate() };
    assert_eq!(answer(&app, &stranger, "123456", Decision::Approve).await, StatusCode::FORBIDDEN);
    let r = mv::register(&stranger.secret, INST, &stranger.key.public, true, clock());
    assert_eq!(
        send(&app, "POST", "/v1/member-key", None, serde_json::to_value(r).unwrap()).await.0,
        StatusCode::FORBIDDEN
    );
    let (st, _) = send(&app, "POST", "/v1/member-verify", Some("dialer-key"), json!({"customer_ref": "m-200"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // the security log names no member
    let log = std::fs::read_to_string(dir.join("security.jsonl")).unwrap_or_default();
    assert!(log.contains("member_verify_wrong_member") && log.contains("member_verify_relay_reported"), "{log}");
    for line in log.lines() {
        assert!(!line.contains("m-200") && !line.contains("m-666"), "{line}");
    }
}

#[tokio::test]
async fn software_keys_are_refused_when_hardware_is_required() {
    let _s = SERIAL.lock().await;
    let dir = tempdir("hw");
    let app = app(&dir);
    let secret = enroll(&app, "m-400").await;
    let p = Phone { secret, key: KeyPair::generate() };
    let r = mv::register(&p.secret, INST, &p.key.public, false, clock());
    assert_eq!(send(&app, "POST", "/v1/member-key", None, serde_json::to_value(r).unwrap()).await.0, StatusCode::OK);
    advance(mv::DEFAULT_COOLING_SECS + 60);
    let c = challenge(&app, "m-400").await;
    assert_eq!(answer(&app, &p, c["code"].as_str().unwrap(), Decision::Approve).await, StatusCode::OK);
    assert_eq!(result(&app, &c).await, ("not-verified".into(), Some("key-not-hardware".into())));
}

/// A member's device key is on disk before the phone is told it is registered, so a restart
/// right after does not leave the member unable to pass caller verification.
#[tokio::test]
async fn a_registered_device_key_is_saved_before_the_phone_is_answered() {
    let _one = SERIAL.lock().await;
    let d = tempdir("saved");
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sk = || sentinel_beacon_svc::sealed_state::StateKey::from_bytes([5u8; 32]);
    let state = d.join("state.json");
    let st = AppState::new(INST, key, "unused", clock).with_systems(vec![System {
        name: "desk".into(),
        key_sha256: hex::encode(sentinel_trust::sha256("desk-key")),
        scopes: vec![Scope::Enroll, Scope::Unenroll],
        per_minute: 1_000,
    }]);
    let (st, _) = st.with_state_store(state.clone(), Some(sk())).unwrap();
    let app = router(st);
    let p = phone(&app, "member-saved").await;

    let text = std::fs::read_to_string(&state).unwrap();
    let plain = sentinel_beacon_svc::sealed_state::open(&sk(), INST, &text).unwrap();
    let v: Value = serde_json::from_slice(&plain).unwrap();
    let saved = &v["device_keys"]["member-saved"];
    assert!(saved.is_object(), "device key not saved: {v}");
    assert_eq!(saved["key"], serde_json::to_value(&p.key.public).unwrap());
}
