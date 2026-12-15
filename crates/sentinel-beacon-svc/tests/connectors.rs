//! Connectors end to end: a credit union's Twilio account and a call-centre platform record
//! contacts through their own webhook settings, and the member's phone confirms the call.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::connectors::twilio_signature;
use sentinel_beacon_svc::{parse_enrollment_uri, router, AppState, EnrollResp, Scope, System};
use sentinel_core::beacon::{BeaconResult, SignedBeacon};
use sentinel_core::{demo, Channel};
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "+1 800 555 0142";
const HOOK_URL: &str = "https://beacon.harbor.example/v1/hooks/twilio";
const TOKEN: &str = "twilio-auth-token-for-tests";

fn clock() -> u64 {
    demo::T0 + 9 * 60
}

fn hash(k: &str) -> String {
    hex::encode(sentinel_trust::sha256(k))
}

/// A service for Harbor with a desk key, a call-centre key and both connectors.
fn service(dir: &std::path::Path, f: &demo::Fixture) -> (axum::Router, AppState) {
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hash(key),
        scopes,
        per_minute: 600,
    };
    std::fs::write(dir.join("twilio-token.txt"), TOKEN).unwrap();
    std::fs::write(
        dir.join("connectors.json"),
        serde_json::json!([
            {"name": "twilio", "kind": "twilio", "secret_file": "twilio-token.txt", "public_url": HOOK_URL},
            {"name": "callcentre", "kind": "generic", "system": "callcentre", "channel": "call",
             "member_ref_field": "contact.member_id", "origin_field": "caller_id",
             "when_field": "event", "when_in": ["dialing"]}
        ])
        .to_string(),
    )
    .unwrap();
    let st = AppState::new("harbor-financial", key, "unused", clock)
        .with_systems(vec![
            sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll]),
            sys("callcentre", "cc-key", vec![Scope::Contacts]),
        ])
        .with_connectors(&dir.join("connectors.json"))
        .unwrap();
    (router(st.clone()), st)
}

async fn send(
    app: &axum::Router,
    path: &str,
    headers: &[(&str, String)],
    body: String,
) -> (StatusCode, serde_json::Value) {
    let mut r = Request::builder().method("POST").uri(path);
    for (k, v) in headers {
        r = r.header(*k, v);
    }
    let resp = app.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null))
}

async fn enroll(app: &axum::Router, member: &str, phones: &[&str]) -> [u8; 32] {
    let (st, v) = send(
        app,
        "/v1/enroll",
        &[("authorization", "Bearer desk-key".into()), ("content-type", "application/json".into())],
        serde_json::json!({"customer_ref": member, "phones": phones}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let e: EnrollResp = serde_json::from_value(v).unwrap();
    parse_enrollment_uri(&e.enrollment_uri).unwrap().1
}

fn form(p: &[(&str, &str)]) -> String {
    p.iter().map(|(k, v)| format!("{k}={}", v.replace('+', "%2B").replace(' ', "+"))).collect::<Vec<_>>().join("&")
}

/// A Twilio status callback, signed the way Twilio signs it.
async fn twilio(app: &axum::Router, params: &[(&str, &str)], token: &str) -> (StatusCode, serde_json::Value) {
    let owned: Vec<(String, String)> = params.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    let sig = twilio_signature(token.as_bytes(), HOOK_URL, &owned, false);
    send(
        app,
        "/v1/hooks/twilio",
        &[("x-twilio-signature", sig), ("content-type", "application/x-www-form-urlencoded".into())],
        form(params),
    )
    .await
}

async fn beacon(app: &axum::Router, f: &demo::Fixture) -> sentinel_core::beacon::Beacon {
    let resp = app.clone().oneshot(Request::get("/v1/beacon").body(Body::empty()).unwrap()).await.unwrap();
    let sb: SignedBeacon = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    sb.verify(&f.registry.verify(&f.root.public(), demo::T0, None).unwrap()).unwrap()
}

#[tokio::test]
async fn twilio_call_and_text_status_callbacks_confirm_on_the_members_phone() {
    let dir = tempdir("twilio");
    let f = demo::fixture(demo::T0);
    let (app, st) = service(&dir, &f);
    let alice = enroll(&app, "m-alice", &["(415) 555-0100"]).await;
    let bob = enroll(&app, "m-bob", &["+1 415 555 0199"]).await;

    // an outbound call to Alice starts: Twilio sends "initiated"
    let call = [
        ("AccountSid", "AC0001"),
        ("CallSid", "CA0001"),
        ("CallStatus", "initiated"),
        ("Direction", "outbound-api"),
        ("From", "+18005550142"),
        ("To", "+14155550100"),
    ];
    let (s, v) = twilio(&app, &call, TOKEN).await;
    assert_eq!((s, v["recorded"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
    let b = beacon(&app, &f).await;
    assert_eq!(b.check(&alice, Channel::Call, HARBOR, clock() + 20), BeaconResult::Confirmed);
    assert_eq!(b.check(&bob, Channel::Call, HARBOR, clock() + 20), BeaconResult::NotConfirmed);

    // a text to Bob, recorded when Twilio reports it sent
    let text = [("MessageSid", "SM0001"), ("MessageStatus", "sent"), ("From", "+18005550142"), ("To", "+14155550199")];
    let (_, v) = twilio(&app, &text, TOKEN).await;
    assert_eq!(v["recorded"], true);
    assert_eq!(beacon(&app, &f).await.check(&bob, Channel::Sms, HARBOR, clock() + 20), BeaconResult::Confirmed);

    // later events, inbound calls and unknown numbers are answered and not recorded
    for p in [
        vec![
            ("CallSid", "CA0001"),
            ("CallStatus", "completed"),
            ("Direction", "outbound-api"),
            ("From", "+18005550142"),
            ("To", "+14155550100"),
        ],
        vec![
            ("CallSid", "CA0002"),
            ("CallStatus", "ringing"),
            ("Direction", "inbound"),
            ("From", "+14155550100"),
            ("To", "+18005550142"),
        ],
        vec![
            ("CallSid", "CA0003"),
            ("CallStatus", "ringing"),
            ("Direction", "outbound-api"),
            ("From", "+18005550142"),
            ("To", "+12125550123"),
        ],
    ] {
        let (s, v) = twilio(&app, &p, TOKEN).await;
        assert_eq!((s, v["recorded"].as_bool()), (StatusCode::OK, Some(false)), "{p:?}");
    }

    // a forged or altered callback is refused
    let (s, _) = twilio(&app, &call, "wrong-token").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let owned: Vec<(String, String)> = call.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    let sig = twilio_signature(TOKEN.as_bytes(), HOOK_URL, &owned, false);
    let mut changed = call;
    changed[5] = ("To", "+14155550199");
    let (s, _) = send(&app, "/v1/hooks/twilio", &[("x-twilio-signature", sig)], form(&changed)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = send(&app, "/v1/hooks/nope", &[], String::new()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // unenroll forgets the number: a new call to it records nothing
    let (s, _) = send(
        &app,
        "/v1/unenroll",
        &[("authorization", "Bearer desk-key".into())],
        serde_json::json!({"customer_ref": "m-alice"}).to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = twilio(&app, &call, TOKEN).await;
    assert_eq!(v["recorded"], false);

    // the saved state holds keyed hashes, never a member's number
    let saved = st.export_state().to_string();
    assert!(!saved.contains("4155550199") && !saved.contains("4155550100"), "{saved}");
    assert!(saved.contains("m-bob"));
}

#[tokio::test]
async fn a_household_number_and_a_restart() {
    let dir = tempdir("household");
    let f = demo::fixture(demo::T0);
    let (app, st) = service(&dir, &f);
    let a = enroll(&app, "m-parent", &["4155550111"]).await;
    let b = enroll(&app, "m-child", &["+1 (415) 555-0111"]).await;
    let call = [
        ("CallSid", "CA9"),
        ("CallStatus", "ringing"),
        ("Direction", "outbound-api"),
        ("From", "+18005550142"),
        ("To", "+14155550111"),
    ];
    assert_eq!(twilio(&app, &call, TOKEN).await.1["recorded"], true);
    let bc = beacon(&app, &f).await;
    assert_eq!(bc.check(&a, Channel::Call, HARBOR, clock() + 5), BeaconResult::Confirmed);
    assert_eq!(bc.check(&b, Channel::Call, HARBOR, clock() + 5), BeaconResult::Confirmed);

    // a restart from the saved state still finds the members by number
    let (app2, st2) = service(&dir, &f);
    st2.import_state(st.export_state());
    assert_eq!(twilio(&app2, &call, TOKEN).await.1["recorded"], true);
    assert_eq!(beacon(&app2, &f).await.check(&a, Channel::Call, HARBOR, clock() + 5), BeaconResult::Confirmed);

    // a bad number at enrollment is refused
    let (s, _) = send(
        &app,
        "/v1/enroll",
        &[("authorization", "Bearer desk-key".into())],
        serde_json::json!({"customer_ref": "m-x", "phones": ["12"]}).to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_call_centre_platform_with_field_mapping() {
    let dir = tempdir("generic");
    let f = demo::fixture(demo::T0);
    let (app, _) = service(&dir, &f);
    let m = enroll(&app, "m-carol", &[]).await;
    let h = |k: &str| vec![("authorization", format!("Bearer {k}")), ("content-type", "application/json".to_string())];
    let ev = |event: &str| {
        serde_json::json!({"event": event, "caller_id": "+18005550142", "contact": {"member_id": "m-carol"}})
            .to_string()
    };

    // "dialing" is the contact start; other events are ignored
    let (s, v) = send(&app, "/v1/hooks/callcentre", &h("cc-key"), ev("wrapup")).await;
    assert_eq!((s, v["recorded"].as_bool()), (StatusCode::OK, Some(false)));
    let (s, v) = send(&app, "/v1/hooks/callcentre", &h("cc-key"), ev("dialing")).await;
    assert_eq!((s, v["recorded"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
    assert_eq!(beacon(&app, &f).await.check(&m, Channel::Call, HARBOR, clock() + 5), BeaconResult::Confirmed);

    // only the named system's key; a missing field is a bad request
    assert_eq!(send(&app, "/v1/hooks/callcentre", &h("desk-key"), ev("dialing")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "/v1/hooks/callcentre", &h("nope"), ev("dialing")).await.0, StatusCode::UNAUTHORIZED);
    let missing = serde_json::json!({"event": "dialing", "contact": {"member_id": "m-carol"}}).to_string();
    assert_eq!(send(&app, "/v1/hooks/callcentre", &h("cc-key"), missing).await.0, StatusCode::BAD_REQUEST);
}

#[test]
fn bad_connector_files_are_refused_at_start() {
    let dir = tempdir("bad");
    std::fs::write(dir.join("t.txt"), "x").unwrap();
    for (bad, why) in [
        (
            serde_json::json!([{"name": "Twilio", "kind": "twilio", "secret_file": "t.txt", "public_url": HOOK_URL}]),
            "name",
        ),
        (
            serde_json::json!([{"name": "t", "kind": "twilio", "secret_file": "t.txt", "public_url": "http://x/h"}]),
            "https",
        ),
        (
            serde_json::json!([{"name": "t", "kind": "twilio", "secret_file": "missing.txt", "public_url": HOOK_URL}]),
            "secret file",
        ),
        (
            serde_json::json!([{"name": "g", "kind": "generic", "system": "s", "channel": "call", "origin": "+1", "member_ref_field": "a", "member_phone_field": "b"}]),
            "exactly one",
        ),
        (
            serde_json::json!([{"name": "g", "kind": "generic", "system": "nobody", "channel": "call", "origin": "+1", "member_ref_field": "a"}]),
            "contacts scope",
        ),
        (serde_json::json!([{"name": "x", "kind": "fax"}]), "kind"),
        (serde_json::json!([{"name": "x", "kind": "twilio", "colour": "red"}]), "unknown field"),
    ] {
        std::fs::write(dir.join("c.json"), bad.to_string()).unwrap();
        let f = demo::fixture(demo::T0);
        let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
        let e =
            AppState::new("harbor-financial", key, "k", clock).with_connectors(&dir.join("c.json")).err().expect(why);
        assert!(e.contains(why), "{why}: {e}");
    }
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-connectors-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}
