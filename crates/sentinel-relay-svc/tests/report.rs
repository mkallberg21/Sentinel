//! Weekly report end to end: a device tallies real engine outcomes (texts, a chat-app
//! message, a link, a call), subscribes, confirms, sends the finished week through the
//! oblivious gateway, and the subscriber receives one email built from counts only.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::report::{Finished, Tally, WEEK_SECS};
use sentinel_core::{demo, Channel, Communication, Evidence, Mode, Sentinel};
use sentinel_relay_svc::report::{with_reports, Email, Mailer, Reports, SubscribeResp};
use sentinel_relay_svc::{router, Relay};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

static NOW: AtomicU64 = AtomicU64::new(0);
fn clock() -> u64 {
    NOW.load(Ordering::SeqCst)
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    (st, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

async fn post(app: &axum::Router, path: &str, body: serde_json::Value) -> (StatusCode, Vec<u8>) {
    call(
        app,
        Request::post(path).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
    )
    .await
}

async fn oblivious(app: &axum::Router, keys: &[u8], path: &str, body: &str) -> (u16, Vec<u8>) {
    let (enc, pending) = sentinel_oblivious::request(keys, "POST", path, "application/json", body.as_bytes()).unwrap();
    let req = Request::post("/ohttp").header("content-type", sentinel_oblivious::REQUEST_TYPE);
    let (st, b) = call(app, req.body(Body::from(enc)).unwrap()).await;
    assert_eq!(st, StatusCode::OK, "gateway answered");
    pending.response(&b).unwrap()
}

fn outbox(dir: &std::path::Path) -> Vec<Email> {
    let mut files: Vec<_> = std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    files.sort();
    files.iter().map(|f| serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap()).collect()
}

fn item(channel: Channel, from: &str, body: &str) -> Vec<u8> {
    serde_json::to_vec(&Communication {
        channel,
        from: from.into(),
        to: "+1 555 0123".into(),
        display_name: String::new(),
        subject: String::new(),
        body: body.into(),
        evidence: Evidence::default(),
    })
    .unwrap()
}

/// One week of real engine outcomes on a device.
fn device_week(t0: u64) -> Finished {
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    let mut tally = Tally::new(t0);
    let inputs = [
        (
            Channel::Sms,
            "+1 202 555 0101",
            "Harbor Financial: your account is locked. Verify now at harbor-unlock.example/login",
        ),
        (Channel::Sms, "+1 202 555 0102", "Running 10 min late, see you at the cafe"),
        (
            Channel::Chat,
            "+44 7700 900123",
            "Harbor Financial security: card frozen, verify within 1 hour at harbor-card.example",
        ),
        (Channel::Chat, "Sam", "Happy birthday!! Dinner Friday?"),
        (Channel::Email, "news@shop.example", "Our winter sale starts today"),
    ];
    for (i, (ch, from, body)) in inputs.iter().enumerate() {
        let o = s.receive(item(*ch, from, body), demo::T0 + 60 * i as u64).unwrap();
        tally.on_item(&o, *ch, s.registry(), t0 + 60 * i as u64);
    }
    tally.on_voice_call(true, t0 + 3600);
    tally.roll(t0 + WEEK_SECS).expect("week finished")
}

#[tokio::test]
async fn subscribe_confirm_and_receive_a_counts_only_report() {
    let monday = 1_796_601_600; // Monday 7 December 2026
    NOW.store(monday + 3600, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("sentinel-report-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = dir.join("subs.json");
    let mail = dir.join("outbox");
    let reports = Reports::new(Mailer::Outbox(mail.clone()), "https://svc.example", Some(state.clone()), 8, clock);
    let app = with_reports(router(Relay::new(clock)), reports);
    let gw = std::sync::Arc::new(sentinel_oblivious::Gateway::from_seed(1, &[9u8; 32]).unwrap());
    let app = sentinel_relay_svc::gateway::with_gateway(app, gw, None);
    let (_, keys) = call(&app, Request::get("/ohttp-keys").body(Body::empty()).unwrap()).await;

    // subscribe through the oblivious gateway; bad addresses and floods are refused
    assert_eq!(post(&app, "/v1/report/subscribe", serde_json::json!({"email": "not an address"})).await.0, 400);
    let (st, b) = oblivious(&app, &keys, "/v1/report/subscribe", r#"{"email":"Ana@Example.com"}"#).await;
    assert_eq!(st, 200);
    let sub: SubscribeResp = serde_json::from_slice(&b).unwrap();
    let (st, _) = post(&app, "/v1/report/subscribe", serde_json::json!({"email": "ana@example.com"})).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "one confirmation per address per day");
    let mails = outbox(&mail);
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].to, "ana@example.com");
    let confirm = mails[0].text.split_whitespace().find(|w| w.contains("/v1/report/confirm/")).unwrap().to_string();
    assert!(confirm.starts_with("https://svc.example/v1/report/confirm/"));

    let week = device_week(monday);
    let send = |w: &Finished, token: &str| {
        serde_json::json!({"subscription": sub.subscription, "token": token, "report": w}).to_string()
    };
    // not before confirmation
    NOW.store(monday + WEEK_SECS + 600, Ordering::SeqCst);
    assert_eq!(oblivious(&app, &keys, "/v1/report/week", &send(&week, &sub.token)).await.0, 409);
    let path = confirm.trim_start_matches("https://svc.example");
    let (st, page) = call(&app, Request::get(path).body(Body::empty()).unwrap()).await;
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&page).contains("You are subscribed"));

    // refused: wrong token, inconsistent counts, an extra field, a week not yet over
    assert_eq!(oblivious(&app, &keys, "/v1/report/week", &send(&week, &"0".repeat(64))).await.0, 401);
    let mut bad = week;
    bad.week.texts.warned = bad.week.texts.checked + 1;
    assert_eq!(oblivious(&app, &keys, "/v1/report/week", &send(&bad, &sub.token)).await.0, 400);
    let mut extra: serde_json::Value = serde_json::from_str(&send(&week, &sub.token)).unwrap();
    extra["report"]["week"]["note"] = serde_json::json!("Harbor Financial called");
    assert_eq!(oblivious(&app, &keys, "/v1/report/week", &extra.to_string()).await.0, 422);
    let mut future = week;
    future.week.week += 1;
    assert_eq!(oblivious(&app, &keys, "/v1/report/week", &send(&future, &sub.token)).await.0, 400);

    // the real week goes out once
    let (st, b) = oblivious(&app, &keys, "/v1/report/week", &send(&week, &sub.token)).await;
    assert_eq!((st, String::from_utf8_lossy(&b).to_string()), (200, r#"{"sent":true}"#.to_string()));
    let (st, b) = oblivious(&app, &keys, "/v1/report/week", &send(&week, &sub.token)).await;
    assert_eq!((st, String::from_utf8_lossy(&b).to_string()), (200, r#"{"sent":false}"#.to_string()));
    let mails = outbox(&mail);
    assert_eq!(mails.len(), 2);
    let r = &mails[1];
    assert_eq!(r.to, "ana@example.com");
    let w = week.week;
    assert_eq!((w.texts.flagged(), w.chats.flagged(), w.voice.flagged(), w.posed_as.bank), (1, 1, 1, 2));
    assert_eq!(r.subject, format!("Sentinel stopped {} scams aimed at you this week", w.flagged()));
    // one text ($1,000) + one chat ($409) + one cloned voice ($1,500)
    assert!(r.html.contains("$2,909") && r.text.contains("$2,909"), "{}", r.text);
    assert!(r.text.contains("Chat apps and social media") && r.text.contains("AI-cloned voices"));
    assert!(r.text.contains("free trial has 7 weeks left"), "{}", r.text);
    assert!(r.text.contains("Stop these reports: https://svc.example/v1/report/stop/"));
    for leak in ["Harbor", "202 555", "7700", "Sam", "locked", "frozen", "cafe", "winter", "shop.example"] {
        assert!(!r.text.contains(leak) && !r.html.contains(leak), "{leak} leaked into the email");
    }
    // the subscription file holds the address and token hash, never the token or a report
    let saved = std::fs::read_to_string(&state).unwrap();
    assert!(saved.contains("ana@example.com") && !saved.contains(&sub.token) && !saved.contains("texts"));

    // the stop link forgets the address; the device's token stops working
    let stop = r.text.split_whitespace().find(|w| w.contains("/v1/report/stop/")).unwrap().to_string();
    let (st, page) =
        call(&app, Request::get(stop.trim_start_matches("https://svc.example")).body(Body::empty()).unwrap()).await;
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&page).contains("deleted"));
    assert!(!std::fs::read_to_string(&state).unwrap().contains("ana@example.com"));
    assert_eq!(oblivious(&app, &keys, "/v1/report/week", &send(&week, &sub.token)).await.0, 401);
    let _ = std::fs::remove_dir_all(&dir);
}
