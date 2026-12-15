//! Two-way safe code end to end: the agent's screen asks the institution's service for a
//! member's code, the agent reads it out, and the member's phone (enrolled from the link the
//! same service issued) says it matches. Codes are held to the member's contact limit, refused
//! while paused, audited, and logged as security events with no member data.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::guard::GuardConfig;
use sentinel_beacon_svc::{parse_enrollment_uri, router, AppState, Scope, System};
use sentinel_core::engine::SafeCodeCheck;
use sentinel_core::{demo, Mode, Sentinel};
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn clock() -> u64 {
    demo::T0 + 600
}

fn tempdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-safecode-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn service(dir: &std::path::Path, f: &demo::Fixture) -> axum::Router {
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 1_000,
    };
    let st = AppState::new("harbor-financial", key, "unused", clock)
        .with_systems(vec![
            sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll]),
            sys("agent-desktop", "agent-key", vec![Scope::SafeCode]),
            sys("dialer", "dialer-key", vec![Scope::Contacts]),
            sys("soc", "soc-key", vec![Scope::Emergency]),
        ])
        .with_guard(GuardConfig { member_contacts_per_hour: 3, max_contacts_per_minute: 1_000 })
        .with_pause_file(dir.join("PAUSED"))
        .with_security_log(dir.join("security.jsonl"))
        .with_audit(sentinel_beacon_svc::audit::AuditLog::open(&dir.join("audit.jsonl"), [9; 32]).unwrap());
    router(st)
}

async fn send(app: &axum::Router, path: &str, key: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let r = Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {key}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(r).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null))
}

async fn code_for(app: &axum::Router, member: &str) -> (StatusCode, serde_json::Value) {
    send(app, "/v1/safe-code", "agent-key", serde_json::json!({"customer_ref": member})).await
}

#[tokio::test]
async fn the_code_an_agent_reads_out_matches_on_the_members_phone() {
    let dir = tempdir("e2e");
    let f = demo::fixture(demo::T0);
    let app = service(&dir, &f);

    // enrollment at the branch: the phone scans the link the service made
    let (st, e) = send(&app, "/v1/enroll", "desk-key", serde_json::json!({"customer_ref": "m-001"})).await;
    assert_eq!(st, StatusCode::OK);
    let (inst, secret) = parse_enrollment_uri(e["enrollment_uri"].as_str().unwrap()).unwrap();
    let mut phone = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    phone.enroll(&inst, secret).unwrap();

    // a live call: the agent's screen gets the code, the member types what they hear
    let (st, c) = code_for(&app, "m-001").await;
    assert_eq!(st, StatusCode::OK);
    let code = c["code"].as_str().unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(c["institution"], "harbor-financial");
    assert!(c["valid_until"].as_u64().unwrap() > clock());
    assert_eq!(phone.check_safe_code(&inst, code, clock() + 15), SafeCodeCheck::Match);
    // a scammer's guess on another phone, and the right code too late
    let wrong = if code == "000000" { "000001" } else { "000000" };
    assert_eq!(phone.check_safe_code(&inst, wrong, clock()), SafeCodeCheck::NoMatch);
    assert_eq!(phone.check_safe_code(&inst, code, c["valid_until"].as_u64().unwrap()), SafeCodeCheck::NoMatch);

    // only systems with the safe_code scope get codes; unknown members get 404
    assert_eq!(
        send(&app, "/v1/safe-code", "dialer-key", serde_json::json!({"customer_ref": "m-001"})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(code_for(&app, "m-404").await.0, StatusCode::NOT_FOUND);
    // the audit log has the calls, with the member as a keyed hash only
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("safe_code") && !audit.contains("m-001"), "{audit}");
}

#[tokio::test]
async fn codes_count_against_the_member_limit_and_stop_while_paused() {
    let dir = tempdir("limits");
    let f = demo::fixture(demo::T0);
    let app = service(&dir, &f);
    for m in ["m-001", "m-002"] {
        assert_eq!(
            send(&app, "/v1/enroll", "desk-key", serde_json::json!({"customer_ref": m})).await.0,
            StatusCode::OK
        );
    }
    // a stolen agent key can vouch for one member only within the hourly limit (3 here)
    for _ in 0..3 {
        assert_eq!(code_for(&app, "m-001").await.0, StatusCode::OK);
    }
    assert_eq!(code_for(&app, "m-001").await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code_for(&app, "m-002").await.0, StatusCode::OK, "other members are not affected");

    // the kill switch stops codes as well as the beacon; no route resumes
    assert_eq!(send(&app, "/v1/pause", "soc-key", serde_json::json!({})).await.0, StatusCode::OK);
    assert_eq!(code_for(&app, "m-002").await.0, StatusCode::SERVICE_UNAVAILABLE);
    std::fs::remove_file(dir.join("PAUSED")).unwrap();
    assert_eq!(code_for(&app, "m-002").await.0, StatusCode::OK, "resumed on the host");

    // security events: the refusal is there, with no member reference in any line
    let events = std::fs::read_to_string(dir.join("security.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = events.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines.iter().any(|e| e["event"] == "member_limit" && e["route"] == "safe_code"), "{events}");
    assert!(!events.contains("m-001") && !events.contains("m-002"), "{events}");
}
