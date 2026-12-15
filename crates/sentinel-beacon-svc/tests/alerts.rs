//! Member alerts end to end at the institution's service: the member's phone (enrolled from
//! the service's own link) sends "is this really you?" and "I think I've been scammed"; the
//! fraud desk reads them with the member's reference. Forged, replayed and excess alerts are
//! refused or ignored, and no member data reaches the security log.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::{parse_enrollment_uri, router, AppState, Scope, System};
use sentinel_core::ask::{self, AskKind};
use sentinel_core::{demo, Mode, Sentinel};
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn clock() -> u64 {
    demo::T0 + 900
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-alerts-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn state(dir: &std::path::Path, f: &demo::Fixture) -> AppState {
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 1_000,
    };
    AppState::new("harbor-financial", key, "unused", clock)
        .with_systems(vec![
            sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll]),
            sys("fraud-desk", "fraud-key", vec![Scope::Alerts]),
            sys("dialer", "dialer-key", vec![Scope::Contacts]),
        ])
        .with_security_log(dir.join("security.jsonl"))
        .with_alerts_file(dir.join("alerts.jsonl"))
        .unwrap()
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: String,
) -> (StatusCode, serde_json::Value) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(k) = key {
        r = r.header("authorization", format!("Bearer {k}"));
    }
    let resp = app.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null))
}

async fn enrolled_phone(app: &axum::Router, f: &demo::Fixture, member: &str) -> Sentinel {
    let (st, e) =
        send(app, "POST", "/v1/enroll", Some("desk-key"), serde_json::json!({"customer_ref": member}).to_string())
            .await;
    assert_eq!(st, StatusCode::OK);
    let (inst, secret) = parse_enrollment_uri(e["enrollment_uri"].as_str().unwrap()).unwrap();
    let mut phone = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    phone.enroll(&inst, secret).unwrap();
    phone
}

fn alert(phone: &Sentinel, kind: AskKind) -> String {
    serde_json::to_string(&phone.ask_request("harbor-financial", kind, clock()).unwrap()).unwrap()
}

#[tokio::test]
async fn the_fraud_desk_learns_which_member_asked_and_nothing_else_does() {
    let dir = tempdir("e2e");
    let f = demo::fixture(demo::T0);
    let app = router(state(&dir, &f));
    let alice = enrolled_phone(&app, &f, "m-alice").await;
    let _bob = enrolled_phone(&app, &f, "m-bob").await;

    let a1 = alert(&alice, AskKind::IsThisYou);
    let (st, v) = send(&app, "POST", "/v1/ask", None, a1.clone()).await;
    assert_eq!((st, v["received"].as_bool()), (StatusCode::OK, Some(true)));
    // a retry or replay of the same alert is accepted once
    assert_eq!(send(&app, "POST", "/v1/ask", None, a1.clone()).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", "/v1/ask", None, alert(&alice, AskKind::ThinkScammed)).await.0, StatusCode::OK);

    let (st, feed) = send(&app, "GET", "/v1/alerts", Some("fraud-key"), String::new()).await;
    assert_eq!(st, StatusCode::OK);
    let list = feed["alerts"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{feed}");
    assert_eq!((list[0]["customer_ref"].as_str(), list[0]["kind"].as_str()), (Some("m-alice"), Some("is-this-you")));
    assert_eq!(list[1]["kind"], "think-scammed");
    // the feed continues from where the desk left off
    let last = feed["last"].as_u64().unwrap();
    let (_, more) = send(&app, "GET", &format!("/v1/alerts?after={last}"), Some("fraud-key"), String::new()).await;
    assert!(more["alerts"].as_array().unwrap().is_empty());
    // only the fraud desk's key reads the feed
    assert_eq!(send(&app, "GET", "/v1/alerts", Some("dialer-key"), String::new()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "GET", "/v1/alerts", None, String::new()).await.0, StatusCode::UNAUTHORIZED);

    // the alert itself names nobody: no member reference, no secret
    assert!(!a1.contains("m-alice"));
}

#[tokio::test]
async fn forged_and_excess_alerts_are_refused_and_logged_without_member_data() {
    let dir = tempdir("refuse");
    let f = demo::fixture(demo::T0);
    let app = router(state(&dir, &f));
    let alice = enrolled_phone(&app, &f, "m-alice").await;

    // a stranger's key, a changed kind, an old alert, and junk
    let stranger =
        serde_json::to_string(&ask::make(&[9; 32], "harbor-financial", AskKind::IsThisYou, clock())).unwrap();
    assert_eq!(send(&app, "POST", "/v1/ask", None, stranger).await.0, StatusCode::FORBIDDEN);
    let mut changed: serde_json::Value = serde_json::from_str(&alert(&alice, AskKind::IsThisYou)).unwrap();
    changed["kind"] = "think-scammed".into();
    assert_eq!(send(&app, "POST", "/v1/ask", None, changed.to_string()).await.0, StatusCode::FORBIDDEN);
    let old = serde_json::to_string(&alice.ask_request("harbor-financial", AskKind::IsThisYou, clock() - 600).unwrap())
        .unwrap();
    assert_eq!(send(&app, "POST", "/v1/ask", None, old).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", "/v1/ask", None, "{}".into()).await.0, StatusCode::BAD_REQUEST);

    // five an hour from one member, then 429
    for _ in 0..5 {
        assert_eq!(send(&app, "POST", "/v1/ask", None, alert(&alice, AskKind::ThinkScammed)).await.0, StatusCode::OK);
    }
    assert_eq!(
        send(&app, "POST", "/v1/ask", None, alert(&alice, AskKind::ThinkScammed)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let events = std::fs::read_to_string(dir.join("security.jsonl")).unwrap();
    assert!(events.contains("alert_unproved") && events.contains("alert_limit"), "{events}");
    assert!(!events.contains("m-alice"), "{events}");
}

#[tokio::test]
async fn alerts_survive_a_restart_and_unenrolled_members_cannot_send() {
    let dir = tempdir("restart");
    let f = demo::fixture(demo::T0);
    let app = router(state(&dir, &f));
    let alice = enrolled_phone(&app, &f, "m-alice").await;
    assert_eq!(send(&app, "POST", "/v1/ask", None, alert(&alice, AskKind::IsThisYou)).await.0, StatusCode::OK);

    // the member leaves: their phone's alerts no longer match anyone
    let un = serde_json::json!({"customer_ref": "m-alice"}).to_string();
    assert_eq!(send(&app, "POST", "/v1/unenroll", Some("desk-key"), un).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", "/v1/ask", None, alert(&alice, AskKind::IsThisYou)).await.0, StatusCode::FORBIDDEN);

    // a new service process reading the same alerts file still has the first alert
    let again = router(state(&dir, &f));
    let (_, feed) = send(&again, "GET", "/v1/alerts", Some("fraud-key"), String::new()).await;
    assert_eq!(feed["alerts"].as_array().map(Vec::len), Some(1), "{feed}");
}
