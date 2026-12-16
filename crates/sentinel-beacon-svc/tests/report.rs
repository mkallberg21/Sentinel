//! The aggregate export (`GET /v1/report`, docs/INSTITUTION-EXPORT.md) carries nothing about any
//! member: two services whose different members did the same number of things on a day give
//! byte-identical exports in every format, and planted member data never appears.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::{parse_enrollment_uri, router, AppState, Scope, System};
use sentinel_core::ask::AskKind;
use sentinel_core::{demo, Mode, Sentinel};
use sentinel_trust::sig::KeyPair;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

/// Midnight UTC at the start of the test day, then moved through it.
const DAY0: u64 = (demo::T0 / 86_400 + 1) * 86_400;
static NOW: AtomicU64 = AtomicU64::new(DAY0);
fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}
fn fixed() -> u64 {
    DAY0 + 5 * 86_400
}

fn state(f: &demo::Fixture, c: fn() -> u64) -> AppState {
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let sys = |name: &str, key: &str, scopes: Vec<Scope>| System {
        name: name.into(),
        key_sha256: hex::encode(sentinel_trust::sha256(key)),
        scopes,
        per_minute: 1_000,
    };
    AppState::new("harbor-financial", key, "unused", c).with_systems(vec![
        sys("desk", "desk-key", vec![Scope::Enroll, Scope::Unenroll, Scope::Pass, Scope::SafeCode]),
        sys("dialer", "dialer-key", vec![Scope::Contacts]),
        sys("siem", "siem-key", vec![Scope::Report]),
    ])
}

async fn send(app: &axum::Router, method: &str, path: &str, key: Option<&str>, body: String) -> (StatusCode, String) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(k) = key {
        r = r.header("authorization", format!("Bearer {k}"));
    }
    let body = if method == "GET" { Body::empty() } else { Body::from(body) };
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, String::from_utf8_lossy(&b).into_owned())
}

/// One member's day: enroll, two calls and a text recorded, a pass, a safe code, and an
/// "I think I've been scammed" alert from their phone, at member-specific times.
async fn members_day(app: &axum::Router, f: &demo::Fixture, member: &str, phone_no: &str, offset: u64) -> String {
    NOW.store(DAY0 + 3_600 + offset, Ordering::SeqCst);
    let (st, e) = send(
        app,
        "POST",
        "/v1/enroll",
        Some("desk-key"),
        serde_json::json!({"customer_ref": member, "phones": [phone_no]}).to_string(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{e}");
    let link = serde_json::from_str::<serde_json::Value>(&e).unwrap()["enrollment_uri"].as_str().unwrap().to_string();
    let (inst, secret) = parse_enrollment_uri(&link).unwrap();
    for ch in ["call", "call", "sms"] {
        let body = serde_json::json!({"customer_ref": member, "channel": ch, "origin": "+1 800 555 0142"}).to_string();
        assert_eq!(send(app, "POST", "/v1/contacts", Some("dialer-key"), body).await.0, StatusCode::OK);
    }
    let pass = serde_json::json!({"customer_ref": member, "channel": "email"}).to_string();
    assert_eq!(send(app, "POST", "/v1/pass", Some("desk-key"), pass).await.0, StatusCode::OK);
    let sc = serde_json::json!({"customer_ref": member}).to_string();
    assert_eq!(send(app, "POST", "/v1/safe-code", Some("desk-key"), sc).await.0, StatusCode::OK);
    let mut phone = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    phone.enroll(&inst, secret).unwrap();
    let ask = serde_json::to_string(&phone.ask_request(&inst, AskKind::ThinkScammed, clock()).unwrap()).unwrap();
    assert_eq!(send(app, "POST", "/v1/ask", None, ask).await.0, StatusCode::OK);
    // a wrong key, as a security event
    assert_eq!(send(app, "GET", "/v1/report", Some("guess"), String::new()).await.0, StatusCode::UNAUTHORIZED);
    hex::encode(secret)
}

#[tokio::test]
async fn the_export_holds_counts_only_and_cannot_tell_members_apart() {
    let f = demo::fixture(demo::T0);
    // service A: five members; service B: five different members at different times of day
    let a = router(state(&f, clock));
    let b = router(state(&f, clock));
    let mut planted = vec![];
    for i in 0..5u64 {
        let (ra, pa) = (format!("cust-PLANTED-{i}-4411"), format!("+1 555 017{i}"));
        let (rb, pb) = (format!("other-member-{i}"), format!("+1 555 020{i}"));
        planted.push(members_day(&a, &f, &ra, &pa, i * 600).await);
        planted.push(members_day(&b, &f, &rb, &pb, 20_000 + i * 900).await);
        planted.extend([ra, rb, pa, pb]);
    }
    // one more member at A alone, later the same day
    let lone = members_day(&a, &f, "cust-LONE-9001", "+1 555 0199", 40_000).await;
    planted.extend([lone, "cust-LONE-9001".into(), "+1 555 0199".into()]);
    // something happening "today" (the next day) must not appear
    let _ = members_day(&b, &f, "today-member", "+1 555 0300", 86_400 + 60 - 3_600).await;

    for fmt in ["json", "ndjson", "cef", "hec"] {
        let path = format!("/v1/report?days=2&format={fmt}");
        let (sa, ea) = send(&a, "GET", &path, Some("siem-key"), String::new()).await;
        let (sb, eb) = send(&b, "GET", &path, Some("siem-key"), String::new()).await;
        assert_eq!((sa, sb), (StatusCode::OK, StatusCode::OK));
        // planted values: references, secrets and phone numbers as written, and each phone
        // number's digits as a whole token (never a substring search over digits, which
        // timestamps could match by chance)
        let tokens = |out: &str| -> std::collections::HashSet<String> {
            out.split(|c: char| !c.is_ascii_alphanumeric()).map(str::to_string).collect()
        };
        let (ta, tb) = (tokens(&ea), tokens(&eb));
        for p in &planted {
            assert!(!ea.contains(p.as_str()) && !eb.contains(p.as_str()), "{fmt}: planted value {p} leaked");
            if p.starts_with('+') {
                let digits: String = p.chars().filter(char::is_ascii_digit).collect();
                assert!(!ta.contains(&digits) && !tb.contains(&digits), "{fmt}: digits of {p} leaked");
            }
        }
        assert!(!ea.contains("today-member") && !eb.contains("today"), "{fmt}");
        if fmt == "json" {
            let v: serde_json::Value = serde_json::from_str(&ea).unwrap();
            let day = &v["days"][1];
            assert_eq!(day["counts"]["contacts_call"], 12, "{ea}");
            assert_eq!(day["counts"]["alerts_think_scammed"], 6);
            assert_eq!(day["counts"]["enrollments"], 6);
            assert_eq!(v["days"][0]["counts"]["enrollments"], 0, "the day before is empty");
            let vb: serde_json::Value = serde_json::from_str(&eb).unwrap();
            assert_eq!(vb["days"][1]["counts"]["contacts_call"], 10);
            assert_eq!(vb["days"][1]["counts"]["enrollments"], 5);
        }
    }
    // A minus its lone member equals B: compare after removing the lone member's counts is not
    // possible from the export, so compare two services with the same activity directly
    let c = router(state(&f, clock));
    let d = router(state(&f, clock));
    NOW.store(DAY0 + 2 * 86_400, Ordering::SeqCst);
    let base = DAY0 + 2 * 86_400 - DAY0 - 3_600;
    for i in 0..6u64 {
        members_day(&c, &f, &format!("c-{i}"), &format!("+1 555 03{i:02}"), base + i * 60).await;
        members_day(&d, &f, &format!("zz-other-{i}-ref"), &format!("+1 555 04{i:02}"), base + 50_000 + i * 7).await;
    }
    NOW.store(DAY0 + 3 * 86_400 + 1, Ordering::SeqCst);
    for fmt in ["json", "ndjson", "cef", "hec"] {
        let path = format!("/v1/report?days=1&format={fmt}");
        let (_, ec) = send(&c, "GET", &path, Some("siem-key"), String::new()).await;
        let (_, ed) = send(&d, "GET", &path, Some("siem-key"), String::new()).await;
        assert_eq!(ec, ed, "{fmt}: different members with the same activity must give the same export");
    }
}

#[tokio::test]
async fn only_known_parameters_and_the_report_scope_are_accepted() {
    let f = demo::fixture(demo::T0);
    let app = router(state(&f, fixed));
    for bad in ["days=0", "days=36", "days=x", "format=xml", "who=me", "days=7&member=1"] {
        let (st, _) = send(&app, "GET", &format!("/v1/report?{bad}"), Some("siem-key"), String::new()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(send(&app, "GET", "/v1/report", Some("dialer-key"), String::new()).await.0, StatusCode::FORBIDDEN);
    let (st, body) = send(&app, "GET", "/v1/report?days=35&format=cef", Some("siem-key"), String::new()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.lines().count(), 35 * sentinel_beacon_svc::stats::COUNTERS.len());
}
