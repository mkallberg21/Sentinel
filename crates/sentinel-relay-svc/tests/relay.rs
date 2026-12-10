//! Guardian end to end: pair, run the worked example on the protected device, post the
//! sealed alerts to the relay, collect them on the guardian's device.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::guardian::{describe, AlertKind, Envelope, GuardianInbox, GuardianLink};
use sentinel_core::{demo, Action, ActionKind, Channel, Communication, Evidence, Mode, Sentinel};
use sentinel_relay_svc::{router, Relay, MAX_QUEUED};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn clock() -> u64 {
    demo::T0 + 30 * 60
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    (st, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

async fn post(app: &axum::Router, mailbox: &str, body: String) -> StatusCode {
    let req = Request::post(format!("/v1/guardian/{mailbox}"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    call(app, req).await.0
}

async fn collect(app: &axum::Router, token: &str) -> (StatusCode, Vec<Envelope>) {
    let req =
        Request::get("/v1/guardian").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap();
    let (st, b) = call(app, req).await;
    (st, if st == StatusCode::OK { serde_json::from_slice(&b).unwrap() } else { vec![] })
}

fn sms(from: &str, body: &str) -> Vec<u8> {
    serde_json::to_vec(&Communication {
        channel: Channel::Sms,
        from: from.into(),
        to: "+1 555 0123".into(),
        display_name: String::new(),
        subject: String::new(),
        body: body.into(),
        evidence: Evidence::default(),
    })
    .unwrap()
}

#[tokio::test]
async fn pair_alert_relay_collect() {
    let app = router(Relay::new(clock));
    let mut guardian = GuardianInbox::generate();
    let mut link = GuardianLink::from_uri(&guardian.pairing_uri()).unwrap();
    let mut out = vec![link.paired(demo::T0)];

    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    let t = demo::T0 + 120;
    let o =
        s.receive(sms("+1 555 0199", "Harbor Financial: unusual activity, reply YES or call 555-0100."), t).unwrap();
    out.extend(link.on_item(&o, t));
    let t = demo::T0 + 600;
    let o = s
        .receive(
            sms(
                "+1 555 0199",
                "Harbor Financial: act now, pay the $500 unlock fee at https://harbor-unlock.example/pay today.",
            ),
            t,
        )
        .unwrap();
    out.extend(link.on_item(&o, t));
    let t = demo::T0 + 840;
    let a = s
        .check_action(&Action { kind: ActionKind::OpenLink, target: "https://harbor-unlock.example/pay".into() }, t)
        .unwrap();
    out.extend(link.on_action(ActionKind::OpenLink, &a, t));
    out.push(link.summary_now(t + 60));

    for e in &out {
        assert_eq!(post(&app, &e.mailbox, serde_json::to_string(e).unwrap()).await, StatusCode::ACCEPTED);
    }

    // what the relay can see: same-size blobs under one random id
    for e in &out {
        let v = serde_json::to_value(e).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["ct", "eph", "format", "mailbox"]);
        assert!([&e.ct, &e.eph, &e.mailbox].iter().all(|h| h.bytes().all(|c| c.is_ascii_hexdigit())));
        assert_eq!(e.mailbox, out[0].mailbox);
        assert_eq!(e.ct.len(), out[0].ct.len());
    }

    // only the read token collects; a mailbox id is not a token
    assert_eq!(collect(&app, &guardian.mailbox()).await.1.len(), 0);
    assert_eq!(collect(&app, "nope").await.0, StatusCode::UNAUTHORIZED);
    let token = guardian.read_token().to_string();
    let (st, got) = collect(&app, &token).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got.len(), out.len());
    assert!(collect(&app, &token).await.1.is_empty(), "collected alerts are deleted");

    let alerts: Vec<_> = got.iter().map(|e| guardian.open(e).unwrap()).collect();
    assert_eq!(guardian.pairing_code(), Some(link.pairing_code()));
    let kinds: Vec<AlertKind> = alerts.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&AlertKind::ActionHeld), "{kinds:?}");
    let shown: Vec<String> = alerts.iter().map(describe).collect();
    for line in &shown {
        println!("guardian sees: {line}");
        assert!(!line.contains("Harbor") && !line.contains("555") && !line.contains("unlock"));
    }
    assert!(shown.iter().any(|l| l.contains("before opening a link")), "{shown:?}");
}

#[tokio::test]
async fn relay_refuses_malformed_and_floods() {
    let app = router(Relay::new(clock));
    let g = GuardianInbox::generate();
    let mut link = GuardianLink::from_uri(&g.pairing_uri()).unwrap();
    let e = link.paired(demo::T0);
    // path and envelope disagree
    let other = "0".repeat(32);
    assert_eq!(post(&app, &other, serde_json::to_string(&e).unwrap()).await, StatusCode::BAD_REQUEST);
    // wrong size: a relay never stores something that is not a sealed alert
    let mut short = e.clone();
    short.ct.truncate(20);
    assert_eq!(post(&app, &e.mailbox, serde_json::to_string(&short).unwrap()).await, StatusCode::BAD_REQUEST);
    // extra fields are refused
    let mut v = serde_json::to_value(&e).unwrap();
    v["note"] = "hello".into();
    assert!(post(&app, &e.mailbox, v.to_string()).await.is_client_error());
    // oversized body
    assert!(post(&app, &e.mailbox, "x".repeat(10_000)).await.is_client_error());
    // queue cap
    for _ in 0..MAX_QUEUED {
        assert_eq!(post(&app, &e.mailbox, serde_json::to_string(&e).unwrap()).await, StatusCode::ACCEPTED);
    }
    assert_eq!(post(&app, &e.mailbox, serde_json::to_string(&e).unwrap()).await, StatusCode::TOO_MANY_REQUESTS);
}
