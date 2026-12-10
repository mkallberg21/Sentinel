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
