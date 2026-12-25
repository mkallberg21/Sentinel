//! Threshold intel for senders that are not phone numbers: an email address, a text short
//! code and a text sender ID. The same rule as the milestone 5 threshold test
//! (`intel_threshold.rs`): fewer than k devices never publish; the k-th does. Also: reports
//! of the three kinds have the same shape as a store report, so the relay cannot tell them
//! apart. Its own file because the tests share a settable clock.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::demo;
use sentinel_core::shop::{
    email_sender_fingerprint, intel_fingerprint, sms_sender_fingerprint, IntelList, IntelReport, ReporterRegistration,
};
use sentinel_relay_svc::{router, Relay};
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const K: usize = 3;
const DAY: u64 = 86_400;

static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn now() -> u64 {
    NOW.load(std::sync::atomic::Ordering::SeqCst)
}
fn set(t: u64) {
    NOW.store(t, std::sync::atomic::Ordering::SeqCst);
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    (st, resp.into_body().collect().await.unwrap().to_bytes().to_vec())
}

async fn post(app: &axum::Router, path: &str, body: String, ip: [u8; 4]) -> StatusCode {
    let mut req = Request::post(path).header("content-type", "application/json").body(Body::from(body)).unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((ip, 40000))));
    call(app, req).await.0
}

async fn published(app: &axum::Router) -> IntelList {
    let (st, b) = call(app, Request::get("/v1/intel/shops").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);
    serde_json::from_slice(&b).unwrap()
}

async fn device(app: &axum::Router, n: u8) -> (KeyPair, [u8; 4]) {
    let k = KeyPair::generate();
    let ip = [172, 40 + n, 1, 9];
    let reg = serde_json::to_string(&ReporterRegistration::create(&k, 10)).unwrap();
    assert_eq!(post(app, "/v1/intel/register", reg, ip).await, StatusCode::CREATED);
    (k, ip)
}

#[tokio::test]
async fn sender_fingerprints_follow_the_same_threshold_and_look_like_store_reports() {
    set(demo::T0);
    let mut relay = Relay::with_intel(now, [9u8; 32], K);
    relay.intel.pow_bits = 10;
    let app = router(relay);
    let l = published(&app).await;
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&l.key[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let senders = [
        ("email address", email_sender_fingerprint(&key, "Refund Desk <refunds.desk@mailbox.example>").unwrap()),
        ("short code", sms_sender_fingerprint(&key, "72345").unwrap()),
        ("sender ID", sms_sender_fingerprint(&key, "USPS-Alert").unwrap()),
    ];
    let report = |k: &KeyPair, fp: &str| serde_json::to_string(&IntelReport::sign(k, fp, now())).unwrap();

    // same shape as a store report: same keys, same fingerprint length
    let probe = KeyPair::generate();
    let shape = |s: &str| {
        let v: serde_json::Value = serde_json::from_str(s).unwrap();
        let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        (keys, v["fingerprint"].as_str().unwrap().len())
    };
    let store = shape(&report(&probe, &intel_fingerprint(&key, "cozyvalley-boutique.shop")));
    for (what, fp) in &senders {
        assert_eq!(shape(&report(&probe, fp)), store, "{what} report differs in shape from a store report");
    }

    let mut devices = Vec::new();
    for n in 0..(K - 1) as u8 {
        devices.push(device(&app, n).await);
    }
    set(demo::T0 + 2 * DAY);
    for (k, ip) in &devices {
        for (_, fp) in &senders {
            assert_eq!(post(&app, "/v1/intel/report", report(k, fp), *ip).await, StatusCode::ACCEPTED);
        }
    }
    for days in [0, 1, 7, 30] {
        set(demo::T0 + (2 + days) * DAY + 60);
        let l = published(&app).await;
        for (what, fp) in &senders {
            assert!(!l.fingerprints.contains(fp), "{what} published with {} devices after {days} days", K - 1);
        }
        println!(
            "k = {K}: {} devices reported 3 senders, {days} days later: published {}",
            K - 1,
            l.fingerprints.len()
        );
    }
    let (k, ip) = device(&app, (K - 1) as u8).await;
    set(now() + 2 * DAY);
    for (_, fp) in &senders {
        assert_eq!(post(&app, "/v1/intel/report", report(&k, fp), ip).await, StatusCode::ACCEPTED);
    }
    let l = published(&app).await;
    for (what, fp) in &senders {
        assert!(l.fingerprints.contains(fp), "{what} not published at k");
    }
    println!(
        "k = {K}: {K} devices reported: published {} (email address, short code, sender ID)",
        l.fingerprints.len()
    );
}
