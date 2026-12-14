//! The institution service and the device engine together: enroll, contact, beacon, check.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::{parse_enrollment_uri, router, AppState, ContactResp, EnrollResp};
use sentinel_core::beacon::{BeaconResult, SignedBeacon};
use sentinel_core::{demo, Channel, Mode, Sentinel};
use sentinel_trust::pass::SenderPass;
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn clock() -> u64 {
    demo::T0 + 9 * 60
}

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, Vec<u8>) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(a) = auth {
        r = r.header("authorization", format!("Bearer {a}"));
    }
    let req = r.body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) }).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, bytes)
}

#[tokio::test]
async fn enroll_contact_publish_and_check_on_the_device() {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let svc = AppState::new("harbor-financial", key, "test-api-key", clock);
    let app = router(svc);

    // wrong or missing API key
    let (st, _) =
        call(&app, "POST", "/v1/enroll", Some("nope"), serde_json::json!({"customer_ref": "cust-alpha"})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&app, "POST", "/v1/contacts", None, serde_json::json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // enroll two customers; the device scans the link
    let (st, b) =
        call(&app, "POST", "/v1/enroll", Some("test-api-key"), serde_json::json!({"customer_ref": "cust-alpha"})).await;
    assert_eq!(st, StatusCode::OK);
    let e: EnrollResp = serde_json::from_slice(&b).unwrap();
    let (inst, secret) = parse_enrollment_uri(&e.enrollment_uri).unwrap();
    assert_eq!(inst, "harbor-financial");
    let (_, b2) =
        call(&app, "POST", "/v1/enroll", Some("test-api-key"), serde_json::json!({"customer_ref": "cust-beta"})).await;
    let (_, other) = parse_enrollment_uri(&serde_json::from_slice::<EnrollResp>(&b2).unwrap().enrollment_uri).unwrap();

    // the dialer records a call to customer cust-alpha only
    let (_, b) = call(
        &app,
        "POST",
        "/v1/contacts",
        Some("test-api-key"),
        serde_json::json!({"customer_ref": "cust-alpha", "channel": "call", "origin": "+1 800 555 0142"}),
    )
    .await;
    assert!(serde_json::from_slice::<ContactResp>(&b).unwrap().recorded);
    let (_, b) = call(
        &app,
        "POST",
        "/v1/contacts",
        Some("test-api-key"),
        serde_json::json!({"customer_ref": "unknown", "channel": "call", "origin": "+18005550142"}),
    )
    .await;
    assert!(!serde_json::from_slice::<ContactResp>(&b).unwrap().recorded);

    // anyone can fetch the beacon; the device verifies it against the registry
    let (st, b) = call(&app, "GET", "/v1/beacon", None, serde_json::json!(null)).await;
    assert_eq!(st, StatusCode::OK);
    let sb: SignedBeacon = serde_json::from_slice(&b).unwrap();
    assert!(
        !String::from_utf8_lossy(&b).contains("cust-"),
        "the beacon names no customer (needle cannot occur in hex)"
    );
    let reg = f.registry.verify(&f.root.public(), demo::T0, None).unwrap();
    let beacon = sb.verify(&reg).unwrap();
    assert_eq!(beacon.check(&secret, Channel::Call, "+18005550142", clock() + 30), BeaconResult::Confirmed);
    assert_eq!(beacon.check(&other, Channel::Call, "+18005550142", clock() + 30), BeaconResult::NotConfirmed);

    // the full engine on the device: enrolled customer, real call is verified
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    s.enroll(&inst, secret).unwrap();
    s.add_beacon(&sb).unwrap();
    let call_item = serde_json::json!({"channel": "call", "from": "+18005550142"}).to_string().into_bytes();
    let o = s.receive(call_item, clock() + 30).unwrap();
    assert_eq!(o.decision, sentinel_core::Decision::DeliverVerified);

    // Verify caller on the same service's beacon: this customer CONFIRMED, another NOT CONFIRMED
    use sentinel_core::verify::CallerResult;
    let (v, _) = s.verify_caller("+18005550142", "", clock() + 40).unwrap();
    assert_eq!(v.result, CallerResult::Confirmed, "{}", v.headline);
    let mut other_device = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    other_device.enroll(&inst, other).unwrap();
    other_device.add_beacon(&sb).unwrap();
    let (v, _) = other_device.verify_caller("+18005550142", "", clock() + 40).unwrap();
    assert_eq!(v.result, CallerResult::NotConfirmed, "{}", v.headline);
    assert!(v.headline.contains("Hang up"));

    // Sender Pass for an enrolled customer verifies on that customer's device only
    let (st, b) = call(
        &app,
        "POST",
        "/v1/pass",
        Some("test-api-key"),
        serde_json::json!({"customer_ref": "cust-alpha", "channel": "email"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let p: SenderPass = serde_json::from_slice(&b).unwrap();
    let mut seen = Default::default();
    use sentinel_trust::pass::RecipientBinding;
    assert!(p.verify(&reg, &[RecipientBinding::Enrolled(&secret)], "email", clock(), &mut seen).is_ok());
    assert!(p.verify(&reg, &[RecipientBinding::Enrolled(&other)], "email", clock(), &mut Default::default()).is_err());
    let (st, _) = call(
        &app,
        "POST",
        "/v1/pass",
        Some("test-api-key"),
        serde_json::json!({"customer_ref": "nobody", "channel": "email"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[test]
fn enrollment_links_are_strict() {
    let s = [7u8; 32];
    let u = sentinel_beacon_svc::enrollment_uri("harbor-financial", &s);
    assert_eq!(parse_enrollment_uri(&u), Some(("harbor-financial".into(), s)));
    assert!(parse_enrollment_uri(&u.replace("v=1", "v=2")).is_none());
    assert!(parse_enrollment_uri(&u[..u.len() - 2]).is_none());
    assert!(parse_enrollment_uri("https://evil.example/enroll").is_none());
}

#[tokio::test]
async fn each_system_gets_only_its_routes_its_rate_and_an_audit_trail() {
    use sentinel_beacon_svc::{audit, Scope, System};
    let f = demo::fixture(demo::T0);
    let sys = |name: &str, key: &str, scopes: Vec<Scope>, per_minute| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute,
    };
    let s = AppState::new(
        "harbor-financial",
        KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap(),
        "unused",
        clock,
    )
    .with_systems(vec![
        sys("enrollment-desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll], 600),
        sys("dialer", "dialer-key", vec![Scope::Contacts], 2),
    ])
    .with_audit(audit::AuditLog::memory([9; 32]));
    let app = router(s.clone());
    let who = serde_json::json!({"customer_ref": "cust-77"});
    // the old shared key no longer works
    assert_eq!(call(&app, "POST", "/v1/enroll", Some("unused"), who.clone()).await.0, StatusCode::UNAUTHORIZED);
    // the dialer cannot enroll or issue passes
    assert_eq!(call(&app, "POST", "/v1/enroll", Some("dialer-key"), who.clone()).await.0, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, "POST", "/v1/enroll", Some("desk-key"), who.clone()).await;
    assert_eq!(st, StatusCode::OK);
    let contact = serde_json::json!({"customer_ref": "cust-77", "channel": "call", "origin": "+1 800 555 0142"});
    for _ in 0..2 {
        let (st, b) = call(&app, "POST", "/v1/contacts", Some("dialer-key"), contact.clone()).await;
        assert_eq!(st, StatusCode::OK);
        assert!(serde_json::from_slice::<ContactResp>(&b).unwrap().recorded);
    }
    // its limit is 2 a minute
    assert_eq!(
        call(&app, "POST", "/v1/contacts", Some("dialer-key"), contact.clone()).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // unenroll: the customer is forgotten
    let (st, b) = call(&app, "POST", "/v1/unenroll", Some("desk-key"), who.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&b).unwrap()["removed"], true);
    let (_, b) = call(&app, "POST", "/v1/contacts", Some("desk-key"), contact.clone()).await;
    assert!(b.is_empty() || !String::from_utf8_lossy(&b).contains("true"));
    // the audit trail: every authenticated call, intact, with no customer reference or number
    let lines = s.0.lock().unwrap().audit_lines();
    let text = lines.join("\n");
    assert!(!text.contains("cust-77") && !text.contains("555"), "{text}");
    assert_eq!(audit::verify_lines(lines.iter().map(|l| l.as_str())), Ok(lines.len()));
    let statuses: Vec<u64> = lines
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["status"].as_u64().unwrap())
        .collect();
    // the first entry is the old shared key, refused as unknown (logged since review SR-14)
    assert_eq!(statuses, vec![401, 403, 200, 200, 200, 429, 200, 403]);
}

/// Review finding SR-10: the audit log recorded 200 for a pass request answered 404, and
/// did not record requests whose body did not parse. It now records what the caller got.
#[tokio::test]
async fn the_audit_log_records_the_status_the_caller_got() {
    use sentinel_beacon_svc::{audit, Scope, System};
    let f = demo::fixture(demo::T0);
    let s = AppState::new(
        "harbor-financial",
        KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap(),
        "unused",
        clock,
    )
    .with_systems(vec![System {
        name: "mailer".into(),
        key_sha256: hex::encode(sentinel_trust::sha256("mail-key")),
        scopes: vec![Scope::Pass, Scope::Enroll],
        per_minute: 600,
    }])
    .with_audit(audit::AuditLog::memory([3; 32]));
    let app = router(s.clone());
    let unknown = serde_json::json!({"customer_ref": "nobody", "channel": "email"});
    assert_eq!(call(&app, "POST", "/v1/pass", Some("mail-key"), unknown).await.0, StatusCode::NOT_FOUND);
    let neither = serde_json::json!({"channel": "email"});
    assert_eq!(call(&app, "POST", "/v1/pass", Some("mail-key"), neither).await.0, StatusCode::BAD_REQUEST);
    let by_address = serde_json::json!({"address": "pat@example.com", "channel": "email"});
    assert_eq!(call(&app, "POST", "/v1/pass", Some("mail-key"), by_address).await.0, StatusCode::OK);
    assert_eq!(
        call(&app, "POST", "/v1/enroll", Some("mail-key"), serde_json::json!("not an object")).await.0,
        StatusCode::BAD_REQUEST
    );
    let lines = s.0.lock().unwrap().audit_lines();
    let statuses: Vec<u64> = lines
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["status"].as_u64().unwrap())
        .collect();
    assert_eq!(statuses, vec![404, 400, 200, 400]);
    assert_eq!(audit::verify_lines(lines.iter().map(|l| l.as_str())), Ok(4));
}
