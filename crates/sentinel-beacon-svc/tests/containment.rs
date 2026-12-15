//! Breach containment at the institution's service: the per-member limit, the spike pause,
//! the kill switch (no resume route; only the host resumes), the security event feed (no
//! member data in it), the separate phone lookup key and the Twilio account pin.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::connectors::twilio_signature;
use sentinel_beacon_svc::guard::GuardConfig;
use sentinel_beacon_svc::{router, AppState, Scope, System};
use sentinel_core::demo;
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HOOK_URL: &str = "https://beacon.harbor.example/v1/hooks/twilio";

fn clock() -> u64 {
    demo::T0
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-contain-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn service(dir: &std::path::Path, cfg: GuardConfig) -> (axum::Router, AppState) {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 100_000,
    };
    std::fs::write(dir.join("token.txt"), "tok").unwrap();
    std::fs::write(
        dir.join("connectors.json"),
        serde_json::json!([{"name": "twilio", "kind": "twilio", "secret_file": "token.txt",
                            "public_url": HOOK_URL, "account_sid": "AC-ours"}])
        .to_string(),
    )
    .unwrap();
    let st = AppState::new("harbor-financial", key, "unused", clock)
        .with_systems(vec![
            sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll]),
            sys("dialer", "dialer-key", vec![Scope::Contacts]),
            sys("soc", "soc-key", vec![Scope::Emergency]),
        ])
        .with_guard(cfg)
        .with_pause_file(dir.join("PAUSED"))
        .with_security_log(dir.join("security.jsonl"))
        .with_lookup_key_file(&dir.join("lookup.key"))
        .unwrap()
        .with_connectors(&dir.join("connectors.json"))
        .unwrap();
    (router(st.clone()), st)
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

async fn enroll(app: &axum::Router, member: &str, phones: &[&str]) {
    let body = serde_json::json!({"customer_ref": member, "phones": phones}).to_string();
    assert_eq!(send(app, "POST", "/v1/enroll", Some("desk-key"), body).await.0, StatusCode::OK);
}

async fn contact(app: &axum::Router, member: &str) -> bool {
    let body = serde_json::json!({"customer_ref": member, "channel": "call", "origin": "+1 800 555 0142"}).to_string();
    let (st, v) = send(app, "POST", "/v1/contacts", Some("dialer-key"), body).await;
    assert_eq!(st, StatusCode::OK);
    v["recorded"].as_bool().unwrap()
}

fn events(dir: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("security.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Every event has exactly these keys, and no string in it is a member reference or holds
/// a member's phone digits.
fn assert_no_member_data(dir: &std::path::Path, members: &[&str], digits: &[&str]) {
    for e in events(dir) {
        let mut keys: Vec<&str> = e.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["event", "institution", "route", "status", "system", "time"], "{e}");
        for (_, v) in e.as_object().unwrap() {
            if let Some(s) = v.as_str() {
                let only_digits: String = s.chars().filter(char::is_ascii_digit).collect();
                assert!(!members.iter().any(|m| s.contains(m)), "{e}");
                assert!(!digits.iter().any(|d| only_digits.contains(d)), "{e}");
            }
        }
    }
}

#[tokio::test]
async fn a_member_gets_a_limited_number_of_confirmations_per_hour() {
    let dir = tempdir("member");
    let (app, _) = service(&dir, GuardConfig { member_contacts_per_hour: 3, max_contacts_per_minute: 1_000 });
    enroll(&app, "m-dana", &[]).await;
    enroll(&app, "m-eli", &[]).await;
    for _ in 0..3 {
        assert!(contact(&app, "m-dana").await);
    }
    assert!(!contact(&app, "m-dana").await, "the fourth in an hour is refused");
    assert!(contact(&app, "m-eli").await, "other members are not affected");
    let ev = events(&dir);
    assert_eq!(ev.iter().filter(|e| e["event"] == "member_limit").count(), 1);
    assert_eq!(ev.iter().find(|e| e["event"] == "member_limit").unwrap()["system"], "dialer");
    assert_no_member_data(&dir, &["m-dana", "m-eli"], &[]);
}

#[tokio::test]
async fn a_spike_pauses_the_beacon_until_the_host_resumes_it() {
    let dir = tempdir("spike");
    let (app, _) = service(&dir, GuardConfig { member_contacts_per_hour: 100, max_contacts_per_minute: 5 });
    for i in 0..6 {
        enroll(&app, &format!("m-{i}"), &[]).await;
    }
    assert_eq!(send(&app, "GET", "/v1/beacon", None, String::new()).await.0, StatusCode::OK, "control");
    for i in 0..6 {
        contact(&app, &format!("m-{i}")).await;
    }
    assert_eq!(send(&app, "GET", "/v1/beacon", None, String::new()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(dir.join("PAUSED").exists());
    assert_eq!(events(&dir).iter().filter(|e| e["event"] == "spike_pause").count(), 1);
    std::fs::remove_file(dir.join("PAUSED")).unwrap();
    assert_eq!(send(&app, "GET", "/v1/beacon", None, String::new()).await.0, StatusCode::OK);
    assert_eq!(events(&dir).iter().filter(|e| e["event"] == "resumed").count(), 1);
}

#[tokio::test]
async fn the_kill_switch_pauses_and_no_api_key_can_resume() {
    let dir = tempdir("kill");
    let (app, st) = service(&dir, GuardConfig::default());
    // only the emergency scope may pause; a refusal is a security event
    assert_eq!(send(&app, "POST", "/v1/pause", Some("dialer-key"), String::new()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, "POST", "/v1/pause", Some("nope"), String::new()).await.0, StatusCode::UNAUTHORIZED);
    assert!(!st.paused());
    let (s, v) = send(&app, "POST", "/v1/pause", Some("soc-key"), String::new()).await;
    assert_eq!((s, v["held_by_file"].as_bool()), (StatusCode::OK, Some(true)));
    assert_eq!(send(&app, "GET", "/v1/beacon", None, String::new()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    // there is no resume route, whatever the key
    for k in ["soc-key", "desk-key", "dialer-key"] {
        let (s, _) = send(&app, "POST", "/v1/resume", Some(k), String::new()).await;
        assert!(s == StatusCode::NOT_FOUND || s == StatusCode::METHOD_NOT_ALLOWED, "{s}");
    }
    // a restart does not resume either: the pause file holds it
    let (app2, _) = service(&dir, GuardConfig::default());
    assert_eq!(send(&app2, "GET", "/v1/beacon", None, String::new()).await.0, StatusCode::SERVICE_UNAVAILABLE);
    std::fs::remove_file(dir.join("PAUSED")).unwrap();
    assert_eq!(send(&app2, "GET", "/v1/beacon", None, String::new()).await.0, StatusCode::OK);
    let names: Vec<String> = events(&dir).iter().map(|e| e["event"].as_str().unwrap().to_string()).collect();
    for want in ["key_not_allowed", "unknown_key", "paused", "resumed"] {
        assert!(names.iter().any(|n| n == want), "{want} missing from {names:?}");
    }
}

#[tokio::test]
async fn the_phone_lookup_key_stays_out_of_the_state_file_and_twilio_accounts_are_pinned() {
    let dir = tempdir("lookup");
    let (app, st) = service(&dir, GuardConfig::default());
    enroll(&app, "m-fay", &["+1 415 555 0177"]).await;
    let saved = st.export_state();
    assert!(saved.get("lookup_key").is_none(), "{saved}");
    assert!(!saved.to_string().contains("4155550177"));

    let twilio = |app: axum::Router, account: &'static str, token: &'static str| async move {
        let p: Vec<(String, String)> = [
            ("AccountSid", account),
            ("CallSid", "CA1"),
            ("CallStatus", "ringing"),
            ("Direction", "outbound-api"),
            ("From", "+18005550142"),
            ("To", "+14155550177"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let sig = twilio_signature(token.as_bytes(), HOOK_URL, &p, false);
        let body = p.iter().map(|(k, v)| format!("{k}={}", v.replace('+', "%2B"))).collect::<Vec<_>>().join("&");
        let r = Request::post("/v1/hooks/twilio").header("x-twilio-signature", sig).body(Body::from(body)).unwrap();
        let resp = app.oneshot(r).await.unwrap();
        let st = resp.status();
        let v: serde_json::Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap_or_default();
        (st, v)
    };
    let (s, v) = twilio(app.clone(), "AC-ours", "tok").await;
    assert_eq!((s, v["recorded"].as_bool()), (StatusCode::OK, Some(true)), "control");
    assert_eq!(twilio(app.clone(), "AC-other", "tok").await.0, StatusCode::UNAUTHORIZED, "signed, wrong account");
    assert_eq!(twilio(app.clone(), "AC-ours", "bad").await.0, StatusCode::UNAUTHORIZED, "bad signature");

    // a restart with the same key file and the saved state still finds the member by phone
    let (app2, st2) = service(&dir, GuardConfig::default());
    st2.import_state(saved.clone());
    assert_eq!(twilio(app2, "AC-ours", "tok").await.1["recorded"], true);
    // without the key file, the saved hashes are useless: a fresh key finds nobody
    let other = tempdir("lookup-other");
    let (app3, st3) = service(&other, GuardConfig::default());
    st3.import_state(saved);
    assert_eq!(twilio(app3, "AC-ours", "tok").await.1["recorded"], false);

    let names: Vec<String> = events(&dir).iter().map(|e| e["event"].as_str().unwrap().to_string()).collect();
    assert!(
        names.contains(&"webhook_wrong_account".to_string())
            && names.contains(&"webhook_signature_invalid".to_string()),
        "{names:?}"
    );
    assert_no_member_data(&dir, &["m-fay"], &["4155550177"]);
}
