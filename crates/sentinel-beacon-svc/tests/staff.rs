//! Workforce staff routes end to end (docs/workforce/PHASE0-DESIGN.md 6.2, 6.3, 9.3): the
//! help desk verifies a caller claiming to be an employee, and every acceptance case of the
//! design is refused or passed for the stated reason.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::staff::Config;
use sentinel_beacon_svc::{router, AppState, Scope, System};
use sentinel_core::demo;
use sentinel_trust::devicekey::{
    signing_bytes, ApprovalDecision, AttachmentRef, DeviceState, Envelope, KeyStore, PaymentResult, ReportCategory,
    ReportVerdict, RiskCategory, RiskLevel, Signed, Statement, FORMAT,
};
use sentinel_trust::sig::KeyPair;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const TENANT: &str = "harbor-cu-staff";
const AUD: &str = "harbor-cu-staff-service";
static NOW: AtomicU64 = AtomicU64::new(demo::T0);
static NONCE: AtomicU8 = AtomicU8::new(1);
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}

fn advance(s: u64) {
    NOW.fetch_add(s, Ordering::SeqCst);
}

fn state(staff: bool) -> AppState {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 1_000,
    };
    let s = AppState::new("harbor-cu", key, "unused", clock).with_systems(vec![
        sys("helpdesk", "hd-key", vec![Scope::Helpdesk]),
        sys("finance", "fin-key", vec![Scope::Payments]),
        sys("soc", "soc-key", vec![Scope::Risk]),
        sys("siem", "siem-key", vec![Scope::Report]),
        sys("dialer", "dialer-key", vec![Scope::Contacts]),
    ]);
    if staff {
        s.with_staff(Config {
            tenant: TENANT.into(),
            audience: AUD.into(),
            hardware_only: true,
            report_period: sentinel_beacon_svc::staff_report::Period::Monthly,
            staff_count: 40,
        })
    } else {
        s
    }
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

fn env(kp: &KeyPair, user: &str) -> Envelope {
    let n = NONCE.fetch_add(1, Ordering::SeqCst);
    Envelope {
        format: FORMAT,
        tenant: TENANT.into(),
        user: user.into(),
        device_key: kp.public.id.clone(),
        issued_at: clock(),
        expires_at: clock() + 120,
        nonce: hex::encode([n; 16]),
        audience: AUD.into(),
    }
}

fn signed(kp: &KeyPair, s: Statement) -> Value {
    let sig = kp.sign(signing_bytes(&s));
    serde_json::to_value(Signed { statement: s, sig }).unwrap()
}

/// IT issues a code; the employee's device registers its key with it.
async fn enroll(app: &axum::Router, user: &str, store: KeyStore) -> (StatusCode, KeyPair) {
    let (st, c) = send(app, "POST", "/v1/staff/it-code", Some("hd-key"), json!({"user": user})).await;
    assert_eq!(st, StatusCode::OK);
    let kp = KeyPair::generate();
    let reg = Statement::Registration {
        env: env(&kp, user),
        public_sec1: kp.public.sec1.clone(),
        store,
        attestation: vec![],
        it_code: Some(c["code"].as_str().unwrap().into()),
    };
    let (st, _) = send(app, "POST", "/v1/staff/register", None, signed(&kp, reg)).await;
    (st, kp)
}

async fn challenge(app: &axum::Router, user: &str) -> Value {
    let (st, c) = send(app, "POST", "/v1/staff/challenge", Some("hd-key"), json!({"user": user})).await;
    assert_eq!(st, StatusCode::OK);
    c
}

async fn answer(
    app: &axum::Router,
    kp: &KeyPair,
    user: &str,
    c: &Value,
    code: &str,
    d: ApprovalDecision,
    ds: DeviceState,
) -> StatusCode {
    let a = Statement::Approval {
        env: env(kp, user),
        challenge: c["id"].as_str().unwrap().into(),
        code: code.into(),
        decision: d,
        device_state: ds,
    };
    send(app, "POST", "/v1/staff/approve", None, signed(kp, a)).await.0
}

async fn result(app: &axum::Router, c: &Value) -> Value {
    let (st, r) =
        send(app, "GET", &format!("/v1/staff/challenge/{}", c["id"].as_str().unwrap()), Some("hd-key"), Value::Null)
            .await;
    assert_eq!(st, StatusCode::OK);
    r
}

#[tokio::test]
async fn help_desk_verification_acceptance_cases() {
    let _g = SERIAL.lock().await;
    let app = router(state(true));
    let (st, pat) = enroll(&app, "00u1pat", KeyStore::Strongbox).await;
    assert_eq!(st, StatusCode::OK);

    // control: the genuine employee approves on the enrolled device
    let c = challenge(&app, "00u1pat").await;
    assert_eq!(c["status"], "pending");
    let code = c["code"].as_str().unwrap().to_string();
    assert_eq!(
        answer(&app, &pat, "00u1pat", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::OK
    );
    assert_eq!(result(&app, &c).await["status"], "verified");

    // a caller with no enrolled device: refused at once, no code issued
    let c = challenge(&app, "00u7nobody").await;
    assert_eq!(
        (c["status"].as_str(), c["reason"].as_str(), c.get("code")),
        (Some("not-verified"), Some("no-enrolled-device"), None)
    );

    // stolen password plus SIM swap: a fresh device with no registered key is refused
    let c = challenge(&app, "00u1pat").await;
    let thief = KeyPair::generate();
    let code = c["code"].as_str().unwrap().to_string();
    assert_eq!(
        answer(&app, &thief, "00u1pat", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::FORBIDDEN
    );
    // ... and registering that device needs an IT code it does not have
    let reg = Statement::Registration {
        env: env(&thief, "00u1pat"),
        public_sec1: thief.public.sec1.clone(),
        store: KeyStore::Strongbox,
        attestation: vec![],
        it_code: Some("12345678".into()),
    };
    assert_eq!(send(&app, "POST", "/v1/staff/register", None, signed(&thief, reg)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(result(&app, &c).await["status"], "pending");

    // the right device with a wrong code
    assert_eq!(
        answer(&app, &pat, "00u1pat", &c, "000000", ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::OK
    );
    assert_eq!(result(&app, &c).await["reason"], "wrong-code");

    // an expired code
    let c = challenge(&app, "00u1pat").await;
    advance(121);
    let code = c["code"].as_str().unwrap().to_string();
    assert_eq!(
        answer(&app, &pat, "00u1pat", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::CONFLICT
    );
    assert_eq!(result(&app, &c).await["reason"], "no-answer");

    // "someone called me" declines and is a security event
    let c = challenge(&app, "00u1pat").await;
    let code = c["code"].as_str().unwrap().to_string();
    answer(&app, &pat, "00u1pat", &c, &code, ApprovalDecision::SomeoneCalledMe, DeviceState::Ok).await;
    assert_eq!(result(&app, &c).await["reason"], "someone-called-me");

    // a replayed approval is refused
    let c = challenge(&app, "00u1pat").await;
    let a = Statement::Approval {
        env: env(&pat, "00u1pat"),
        challenge: c["id"].as_str().unwrap().into(),
        code: c["code"].as_str().unwrap().into(),
        decision: ApprovalDecision::Approve,
        device_state: DeviceState::Ok,
    };
    let body = signed(&pat, a);
    assert_eq!(send(&app, "POST", "/v1/staff/approve", None, body.clone()).await.0, StatusCode::OK);
    assert_eq!(send(&app, "POST", "/v1/staff/approve", None, body).await.0, StatusCode::FORBIDDEN);

    // remote access active on the device: device-at-risk
    let c = challenge(&app, "00u1pat").await;
    let code = c["code"].as_str().unwrap().to_string();
    answer(&app, &pat, "00u1pat", &c, &code, ApprovalDecision::Approve, DeviceState::RemoteAccessActive).await;
    assert_eq!(result(&app, &c).await["reason"], "device-at-risk");

    // another employee's enrolled device answers Pat's code: wrong-employee
    let (_, sam) = enroll(&app, "00u9sam", KeyStore::SecureEnclave).await;
    let c = challenge(&app, "00u1pat").await;
    let code = c["code"].as_str().unwrap().to_string();
    answer(&app, &sam, "00u9sam", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await;
    assert_eq!(result(&app, &c).await["reason"], "wrong-employee");

    // a revoked device key is refused
    let (st, _) = send(&app, "POST", "/v1/staff/revoke", Some("hd-key"), json!({"device_key": pat.public.id})).await;
    assert_eq!(st, StatusCode::OK);
    let c = challenge(&app, "00u1pat").await;
    assert_eq!(c["reason"], "no-enrolled-device");
    let c2 = challenge(&app, "00u9sam").await;
    let code = c2["code"].as_str().unwrap().to_string();
    assert_eq!(
        answer(&app, &pat, "00u1pat", &c2, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn enrollment_rules() {
    let _g = SERIAL.lock().await;
    let app = router(state(true));
    // policy refuses software keys
    let (st, _) = enroll(&app, "00u2lee", KeyStore::SoftwareKey).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // an IT code is single use and bound to its employee
    let (st, c) = send(&app, "POST", "/v1/staff/it-code", Some("hd-key"), json!({"user": "00u2lee"})).await;
    assert_eq!(st, StatusCode::OK);
    let code = c["code"].as_str().unwrap().to_string();
    let kp = KeyPair::generate();
    let reg = |user: &str| Statement::Registration {
        env: env(&kp, user),
        public_sec1: kp.public.sec1.clone(),
        store: KeyStore::Tee,
        attestation: vec![],
        it_code: Some(code.clone()),
    };
    assert_eq!(
        send(&app, "POST", "/v1/staff/register", None, signed(&kp, reg("00u9sam"))).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(send(&app, "POST", "/v1/staff/register", None, signed(&kp, reg("00u2lee"))).await.0, StatusCode::OK);
    assert_eq!(
        send(&app, "POST", "/v1/staff/register", None, signed(&kp, reg("00u2lee"))).await.0,
        StatusCode::FORBIDDEN
    );
    // a new device for the same employee retires the old key
    let (st, newer) = enroll(&app, "00u2lee", KeyStore::Strongbox).await;
    assert_eq!(st, StatusCode::OK);
    let c = challenge(&app, "00u2lee").await;
    let code = c["code"].as_str().unwrap().to_string();
    assert_eq!(
        answer(&app, &kp, "00u2lee", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        answer(&app, &newer, "00u2lee", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::OK
    );
    // scopes: finance cannot start help-desk checks
    let (st, _) = send(&app, "POST", "/v1/staff/challenge", Some("fin-key"), json!({"user": "00u2lee"})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn payment_checks_and_risk_claims() {
    let _g = SERIAL.lock().await;
    let app = router(state(true));
    let (_, a) = enroll(&app, "00u3ana", KeyStore::Strongbox).await;
    let (_, b) = enroll(&app, "00u4ben", KeyStore::Tee).await;
    let pay = |kp: &KeyPair, user: &str, result| Statement::Payment {
        env: env(kp, user),
        case: "WIRE-2027-0042".into(),
        entry: format!("{TENANT}/vendor-acme"),
        result,
    };
    assert_eq!(
        send(&app, "POST", "/v1/staff/payment", None, signed(&a, pay(&a, "00u3ana", PaymentResult::Verified))).await.0,
        StatusCode::OK
    );
    let (st, v) =
        send(&app, "POST", "/v1/staff/payment", None, signed(&b, pay(&b, "00u4ben", PaymentResult::Verified))).await;
    assert_eq!(
        (st, v["verified_by"].as_u64(), v["any_not_verified"].as_bool()),
        (StatusCode::OK, Some(2), Some(false))
    );
    let (st, v) = send(&app, "GET", "/v1/staff/payment/WIRE-2027-0042", Some("fin-key"), Value::Null).await;
    assert_eq!((st, v["checks"].as_array().map(|c| c.len())), (StatusCode::OK, Some(2)));
    // the security team cannot read payments
    assert_eq!(
        send(&app, "GET", "/v1/staff/payment/WIRE-2027-0042", Some("soc-key"), Value::Null).await.0,
        StatusCode::FORBIDDEN
    );

    // risk: no claim yet is not "no risk" (WT-6), high while it lives, expired after
    let (_, r) = send(&app, "GET", "/v1/staff/risk/00u3ana", Some("soc-key"), Value::Null).await;
    assert_eq!((r["claim"].as_str(), r.get("level")), (Some("no-claim"), None));
    let claim = Statement::Risk {
        env: env(&a, "00u3ana"),
        level: RiskLevel::High,
        category: RiskCategory::RemoteAccessDuringCall,
    };
    assert_eq!(send(&app, "POST", "/v1/staff/risk", None, signed(&a, claim)).await.0, StatusCode::OK);
    let (_, r) = send(&app, "GET", "/v1/staff/risk/00u3ana", Some("soc-key"), Value::Null).await;
    assert_eq!(
        (r["claim"].as_str(), r["level"].as_str(), r["category"].as_str()),
        (Some("live"), Some("high"), Some("remote-access-during-call"))
    );
    // Ben's device cannot send a claim about Ana
    let forged = Statement::Risk { env: env(&b, "00u3ana"), level: RiskLevel::None, category: RiskCategory::None };
    assert_eq!(send(&app, "POST", "/v1/staff/risk", None, signed(&b, forged)).await.0, StatusCode::FORBIDDEN);
    advance(121);
    let (_, r) = send(&app, "GET", "/v1/staff/risk/00u3ana", Some("soc-key"), Value::Null).await;
    assert_eq!((r["claim"].as_str(), r.get("level")), (Some("expired"), None));
}

#[tokio::test]
async fn off_unless_configured_and_keys_survive_a_restart() {
    let _g = SERIAL.lock().await;
    let off = router(state(false));
    assert_eq!(
        send(&off, "POST", "/v1/staff/challenge", Some("hd-key"), json!({"user": "00u1pat"})).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(send(&off, "POST", "/v1/staff/approve", None, json!({})).await.0, StatusCode::NOT_FOUND);

    let s = state(true);
    let app = router(s.clone());
    let (_, kp) = enroll(&app, "00u5kim", KeyStore::Strongbox).await;
    let saved = s.export_state();
    assert!(saved["staff_keys"].as_object().unwrap().contains_key(&kp.public.id));
    let s2 = state(true);
    s2.import_state(saved.clone());
    let app2 = router(s2);
    let c = challenge(&app2, "00u5kim").await;
    let code = c["code"].as_str().unwrap().to_string();
    assert_eq!(
        answer(&app2, &kp, "00u5kim", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await,
        StatusCode::OK
    );
    assert_eq!(result(&app2, &c).await["status"], "verified");
}

#[tokio::test]
async fn help_desk_page_is_served_locked_down() {
    let _g = SERIAL.lock().await;
    let app = router(state(true));
    for (path, kind) in [
        ("/v1/staff/console", "text/html"),
        ("/v1/staff/console.js", "text/javascript"),
        ("/v1/staff/console.css", "text/css"),
    ] {
        let r = app.clone().oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        let h = r.headers();
        assert!(h["content-type"].to_str().unwrap().starts_with(kind), "{path}");
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'") && !csp.contains("unsafe"),
            "{csp}"
        );
        assert_eq!(h["x-content-type-options"], "nosniff");
        let body = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        // no inline script or style, nothing loaded from elsewhere
        assert!(!body.contains("http://") && !body.contains("https://"), "{path} loads from elsewhere");
        if kind == "text/html" {
            assert!(
                !body.contains("<script>") && !body.contains("style=") && !body.contains("onclick"),
                "inline code in the page"
            );
        }
    }
    // the page never stores the key beyond the tab
    let js = include_str!("../src/console/console.js");
    assert!(js.contains("sessionStorage") && !js.contains("localStorage") && !js.contains("document.cookie"));
    // off unless the service is a staff tenant
    let off = router(state(false));
    let r = off.oneshot(Request::builder().uri("/v1/staff/console").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn monthly_report_counts_without_people() {
    let _g = SERIAL.lock().await;
    let app = router(state(true));
    let (_, pat) = enroll(&app, "00u6ivy", KeyStore::Strongbox).await;
    for i in 0..6 {
        let c = challenge(&app, "00u6ivy").await;
        let code = c["code"].as_str().unwrap().to_string();
        let d = if i < 5 { ApprovalDecision::Approve } else { ApprovalDecision::SomeoneCalledMe };
        answer(&app, &pat, "00u6ivy", &c, &code, d, DeviceState::Ok).await;
    }
    // the current month is not reported; move to the next month
    advance(32 * 86_400);
    let (st, r) = send(&app, "GET", "/v1/staff/report?periods=2", Some("siem-key"), Value::Null).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!((r["tenant"].as_str(), r["period"].as_str()), (Some(TENANT), Some("monthly")));
    let periods = r["periods"].as_array().unwrap();
    let busy = periods
        .iter()
        .find(|p| p["counts"]["helpdesk_checks_started"].as_u64() == Some(6))
        .expect("the month with the checks");
    assert_eq!(busy["counts"]["helpdesk_verified"], 5);
    // one someone-called-me and one enrollment are below the floor of 5
    assert_eq!(busy["counts"]["helpdesk_someone_called_me"], 0);
    let sup: Vec<&str> = busy["suppressed"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert!(sup.contains(&"helpdesk_someone_called_me") && sup.contains(&"devices_registered"), "{sup:?}");
    // no employee id, device key or code anywhere in the report
    let text = r.to_string();
    assert!(!text.contains("00u6ivy") && !text.contains(&pat.public.id), "{text}");
    // scopes and bounds
    assert_eq!(send(&app, "GET", "/v1/staff/report", Some("hd-key"), Value::Null).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&app, "GET", "/v1/staff/report?periods=99", Some("siem-key"), Value::Null).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&app, "GET", "/v1/staff/report?who=00u6ivy", Some("siem-key"), Value::Null).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn weekly_reports_need_200_staff() {
    use sentinel_beacon_svc::staff_report::Period;
    let c = |n| Config {
        tenant: TENANT.into(),
        audience: AUD.into(),
        hardware_only: true,
        report_period: Period::Weekly,
        staff_count: n,
    };
    assert!(c(40).check().unwrap_err().contains("200 staff"));
    assert!(c(250).check().is_ok());
}

#[tokio::test]
async fn report_to_security_with_and_without_an_attachment() {
    use base64::Engine as _;
    let _g = SERIAL.lock().await;
    let app = router(state(true));
    let (_, pat) = enroll(&app, "00u7ray", KeyStore::Strongbox).await;
    let minute = clock() / 60 * 60;
    let rep = |kp: &KeyPair, user: &str, attachment: Option<AttachmentRef>| Statement::Report {
        env: env(kp, user),
        category: ReportCategory::ImpersonationCall,
        verdict: ReportVerdict::Contradicted,
        seen_at: minute - 120,
        claimed: Some(format!("{TENANT}/it-help-desk")),
        attachment,
    };
    // without an attachment
    let (st, r) = send(
        &app,
        "POST",
        "/v1/staff/security-report",
        None,
        json!({"report": signed(&pat, rep(&pat, "00u7ray", None))}),
    )
    .await;
    assert_eq!((st, r["received"].as_bool()), (StatusCode::OK, Some(true)));
    // with one the employee confirmed: the bytes must match the hash the signed report names
    let content = b"Caller: this is IT, read me the code on your screen".to_vec();
    let att = AttachmentRef { sha256: sentinel_trust::h256(&content), bytes: content.len() as u32 };
    let b64 = base64::engine::general_purpose::STANDARD.encode(&content);
    let (st, r2) = send(
        &app,
        "POST",
        "/v1/staff/security-report",
        None,
        json!({"report": signed(&pat, rep(&pat, "00u7ray", Some(att.clone()))), "attachment_b64": b64}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // swapped content, content without a named attachment, a named attachment without content
    let other = base64::engine::general_purpose::STANDARD.encode(b"something else entirely, same idea");
    assert_eq!(
        send(
            &app,
            "POST",
            "/v1/staff/security-report",
            None,
            json!({"report": signed(&pat, rep(&pat, "00u7ray", Some(att.clone()))), "attachment_b64": other})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &app,
            "POST",
            "/v1/staff/security-report",
            None,
            json!({"report": signed(&pat, rep(&pat, "00u7ray", None)), "attachment_b64": b64})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &app,
            "POST",
            "/v1/staff/security-report",
            None,
            json!({"report": signed(&pat, rep(&pat, "00u7ray", Some(att)))})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // another device cannot report as Ray; a free-text field is refused
    let thief = KeyPair::generate();
    assert_eq!(
        send(
            &app,
            "POST",
            "/v1/staff/security-report",
            None,
            json!({"report": signed(&thief, rep(&thief, "00u7ray", None))})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &app,
            "POST",
            "/v1/staff/security-report",
            None,
            json!({"report": signed(&pat, rep(&pat, "00u7ray", None)), "note": "hi"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // the security team's queue: two reports, the attachment only on request
    let (st, q) = send(&app, "GET", "/v1/staff/security-reports", Some("soc-key"), Value::Null).await;
    assert_eq!(st, StatusCode::OK);
    let list = q["reports"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(
        (list[0]["category"].as_str(), list[0]["verdict"].as_str()),
        (Some("impersonation-call"), Some("contradicted"))
    );
    assert!(list[0].get("attachment_bytes").is_none() && list[1]["attachment_bytes"] == content.len());
    assert!(!q.to_string().contains("read me the code"), "attachment content in the queue");
    let path = format!("/v1/staff/security-reports/{}/attachment", r2["id"]);
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(&path).header("authorization", "Bearer soc-key").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect().await.unwrap().to_bytes().to_vec(), content);
    let (st, q2) =
        send(&app, "GET", &format!("/v1/staff/security-reports?after={}", r["id"]), Some("soc-key"), Value::Null).await;
    assert_eq!((st, q2["reports"].as_array().map(|a| a.len())), (StatusCode::OK, Some(1)));
    // the help desk and finance cannot read reports
    assert_eq!(
        send(&app, "GET", "/v1/staff/security-reports", Some("hd-key"), Value::Null).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(send(&app, "GET", &path, Some("fin-key"), Value::Null).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn risk_level_changes_reach_a_shared_signals_receiver() {
    use base64::Engine as _;
    use p256::ecdsa::signature::Verifier;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let _g = SERIAL.lock().await;
    // without a transmitter the routes do not exist
    let plain = router(state(true));
    assert_eq!(send(&plain, "GET", "/.well-known/ssf-configuration", None, Value::Null).await.0, StatusCode::NOT_FOUND);
    let tx = sentinel_beacon_svc::ssf::Transmitter {
        issuer: "https://staff.harbor.example".into(),
        audience: "https://idp.harbor.example".into(),
        subject_issuer: "https://harbor.okta.example".into(),
        key: std::sync::Arc::new(KeyPair::generate()),
    };
    let app = router(state(true).with_ssf(tx));
    let (st, meta) = send(&app, "GET", "/.well-known/ssf-configuration", None, Value::Null).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(meta["delivery_methods_supported"], json!(["urn:ietf:rfc:8936"]));
    let (_, jwks) = send(&app, "GET", "/v1/staff/ssf/jwks", None, Value::Null).await;
    let k = &jwks["keys"][0];
    let mut sec1 = vec![4u8];
    sec1.extend(b64.decode(k["x"].as_str().unwrap()).unwrap());
    sec1.extend(b64.decode(k["y"].as_str().unwrap()).unwrap());
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();

    let (_, pat) = enroll(&app, "00u8sam", KeyStore::Strongbox).await;
    let risk = |level, category| Statement::Risk { env: env(&pat, "00u8sam"), level, category };
    // a first "none" is not a change; high is; the same high again is not; back to none is
    for (lv, cat) in [
        (RiskLevel::None, RiskCategory::None),
        (RiskLevel::High, RiskCategory::RemoteAccessDuringCall),
        (RiskLevel::High, RiskCategory::RemoteAccessDuringCall),
        (RiskLevel::None, RiskCategory::None),
    ] {
        assert_eq!(send(&app, "POST", "/v1/staff/risk", None, signed(&pat, risk(lv, cat))).await.0, StatusCode::OK);
    }
    // the reference receiver: poll, verify each token with the published key, read it
    let (st, r) =
        send(&app, "POST", "/v1/staff/ssf/poll", Some("soc-key"), json!({"maxEvents": 10, "returnImmediately": true}))
            .await;
    assert_eq!(st, StatusCode::OK);
    let sets = r["sets"].as_object().unwrap();
    assert_eq!(sets.len(), 2, "{r}");
    let mut seen = vec![];
    for (jti, set) in sets {
        let set = set.as_str().unwrap();
        let parts: Vec<&str> = set.split('.').collect();
        assert_eq!(parts.len(), 3);
        let sig = p256::ecdsa::Signature::from_slice(&b64.decode(parts[2]).unwrap()).unwrap();
        vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).expect("ES256 signature");
        let header: Value = serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
        assert_eq!((header["alg"].as_str(), header["typ"].as_str()), (Some("ES256"), Some("secevent+jwt")));
        let body: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(body["jti"].as_str(), Some(jti.as_str()));
        assert_eq!(
            (body["iss"].as_str(), body["aud"].as_str()),
            (Some("https://staff.harbor.example"), Some("https://idp.harbor.example"))
        );
        assert_eq!(
            body["sub_id"],
            json!({"format": "iss_sub", "iss": "https://harbor.okta.example", "sub": "00u8sam"})
        );
        let ev = &body["events"]["https://schemas.openid.net/secevent/caep/event-type/risk-level-change"];
        seen.push((
            ev["current_level"].as_str().unwrap().to_string(),
            ev["previous_level"].as_str().map(str::to_string),
            ev["risk_reason"].as_str().unwrap().to_string(),
        ));
        // nothing about the device, a call or a message
        assert!(!set.contains(&pat.public.id));
        assert!(body
            .as_object()
            .unwrap()
            .keys()
            .all(|k| ["iss", "aud", "jti", "iat", "sub_id", "events"].contains(&k.as_str())));
    }
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("HIGH".to_string(), Some("LOW".to_string()), "remote-access-during-call".to_string()),
            ("LOW".to_string(), Some("HIGH".to_string()), "none".to_string()),
        ]
    );
    // acknowledged tokens are gone; others stay until acknowledged
    let acks: Vec<String> = sets.keys().take(1).cloned().collect();
    let (_, r2) = send(&app, "POST", "/v1/staff/ssf/poll", Some("soc-key"), json!({"ack": acks})).await;
    assert_eq!(r2["sets"].as_object().unwrap().len(), 1);
    // scope, and malformed acks
    assert_eq!(send(&app, "POST", "/v1/staff/ssf/poll", Some("hd-key"), json!({})).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        send(&app, "POST", "/v1/staff/ssf/poll", Some("soc-key"), json!({"ack": ["not-a-jti"]})).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&app, "POST", "/v1/staff/ssf/poll", Some("soc-key"), json!({"subscribe": true})).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn an_appeal_goes_to_the_help_desk_and_a_verified_check_clears_the_risk() {
    use sentinel_trust::devicekey::AppealReason;
    let _g = SERIAL.lock().await;
    let tx = sentinel_beacon_svc::ssf::Transmitter {
        issuer: "https://staff.harbor.example".into(),
        audience: "https://idp.harbor.example".into(),
        subject_issuer: "https://harbor.okta.example".into(),
        key: std::sync::Arc::new(KeyPair::generate()),
    };
    let app = router(state(true).with_ssf(tx));
    let (_, pat) = enroll(&app, "00u9lee", KeyStore::Strongbox).await;
    let high = Statement::Risk {
        env: env(&pat, "00u9lee"),
        level: RiskLevel::High,
        category: RiskCategory::RemoteAccessDuringCall,
    };
    let issued = match &high {
        Statement::Risk { env, .. } => env.issued_at,
        _ => unreachable!(),
    };
    assert_eq!(send(&app, "POST", "/v1/staff/risk", None, signed(&pat, high)).await.0, StatusCode::OK);
    // "this was a mistake": the help desk sees it, with no content
    let appeal = Statement::Appeal {
        env: env(&pat, "00u9lee"),
        about_issued_at: issued,
        category: RiskCategory::RemoteAccessDuringCall,
        reason: AppealReason::MyOwnAction,
    };
    let (st, r) = send(&app, "POST", "/v1/staff/appeal", None, signed(&pat, appeal)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(r["next"].as_str().unwrap().contains("approve it on this device"));
    let (_, q) = send(&app, "GET", "/v1/staff/appeals", Some("hd-key"), Value::Null).await;
    assert_eq!(
        (q["appeals"][0]["state"].as_str(), q["appeals"][0]["reason"].as_str()),
        (Some("open"), Some("my-own-action"))
    );
    assert_eq!(send(&app, "GET", "/v1/staff/appeals", Some("soc-key"), Value::Null).await.0, StatusCode::FORBIDDEN);
    // another device cannot appeal for Lee
    let thief = KeyPair::generate();
    let fake = Statement::Appeal {
        env: env(&thief, "00u9lee"),
        about_issued_at: issued,
        category: RiskCategory::ScamLink,
        reason: AppealReason::Other,
    };
    assert_eq!(send(&app, "POST", "/v1/staff/appeal", None, signed(&thief, fake)).await.0, StatusCode::FORBIDDEN);
    // a declined check does not clear; a verified one does
    let c = challenge(&app, "00u9lee").await;
    let code = c["code"].as_str().unwrap().to_string();
    answer(&app, &pat, "00u9lee", &c, &code, ApprovalDecision::Decline, DeviceState::Ok).await;
    let (_, r) = send(&app, "GET", "/v1/staff/risk/00u9lee", Some("soc-key"), Value::Null).await;
    assert_eq!(r["level"].as_str(), Some("high"));
    let c = challenge(&app, "00u9lee").await;
    let code = c["code"].as_str().unwrap().to_string();
    answer(&app, &pat, "00u9lee", &c, &code, ApprovalDecision::Approve, DeviceState::Ok).await;
    let (_, r) = send(&app, "GET", "/v1/staff/risk/00u9lee", Some("soc-key"), Value::Null).await;
    assert_eq!((r["claim"].as_str(), r["level"].as_str()), (Some("cleared-by-help-desk"), Some("none")));
    let (_, q) = send(&app, "GET", "/v1/staff/appeals", Some("hd-key"), Value::Null).await;
    assert_eq!(q["appeals"][0]["state"].as_str(), Some("resolved"));
    // the sign-in system hears HIGH then LOW
    let (_, p) = send(&app, "POST", "/v1/staff/ssf/poll", Some("soc-key"), json!({})).await;
    assert_eq!(p["sets"].as_object().unwrap().len(), 2);
    // and the clear lasts only until the device's next claim (at most 5 minutes)
    advance(301);
    let (_, r) = send(&app, "GET", "/v1/staff/risk/00u9lee", Some("soc-key"), Value::Null).await;
    assert_eq!(r["claim"].as_str(), Some("expired"));
}
