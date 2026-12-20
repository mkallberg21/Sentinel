//! Milestone 5 sign-off item 2: "A fingerprint reported by fewer than k test devices is never
//! published; at k it is." Threshold k = 3, for a scam store's fingerprint and a scam phone
//! number's fingerprint (the same reports and threshold; the relay cannot tell them apart).
//! Each test device is its own registered reporter key on its own network, a day old, as the
//! relay requires (docs/SHOP-CHECK.md). With k - 1 devices the fingerprint stays unpublished
//! however long the relay keeps running; the k-th device publishes it.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::demo;
use sentinel_core::shop::{intel_fingerprint, number_fingerprint, IntelList, IntelReport, ReporterRegistration};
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

/// One test device: its own reporter key, registered from its own network.
async fn device(app: &axum::Router, n: u8) -> (KeyPair, [u8; 4]) {
    let k = KeyPair::generate();
    let ip = [172, 20 + n, 1, 9];
    let reg = serde_json::to_string(&ReporterRegistration::create(&k, 10)).unwrap();
    assert_eq!(post(app, "/v1/intel/register", reg, ip).await, StatusCode::CREATED);
    (k, ip)
}

#[tokio::test]
async fn fewer_than_k_devices_never_publish_and_the_kth_does() {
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
    let store = intel_fingerprint(&key, "cozyvalley-boutique.shop");
    let number = number_fingerprint(&key, "+1 202 555 0177").unwrap();
    let report = |k: &KeyPair, fp: &str| serde_json::to_string(&IntelReport::sign(k, fp, now())).unwrap();

    // k - 1 test devices, each its own key and network, all mature
    let mut devices = Vec::new();
    for n in 0..(K - 1) as u8 {
        devices.push(device(&app, n).await);
    }
    set(demo::T0 + 2 * DAY);
    for (k, ip) in &devices {
        assert_eq!(post(&app, "/v1/intel/report", report(k, &store), *ip).await, StatusCode::ACCEPTED);
        assert_eq!(post(&app, "/v1/intel/report", report(k, &number), *ip).await, StatusCode::ACCEPTED);
    }
    // never published while fewer than k devices reported it, however long it waits
    for days in [0, 1, 7, 30] {
        set(demo::T0 + (2 + days) * DAY + 60);
        let l = published(&app).await;
        assert!(!l.fingerprints.contains(&store), "store published with {} devices after {days} days", K - 1);
        assert!(!l.fingerprints.contains(&number), "number published with {} devices after {days} days", K - 1);
        println!("k = {K}: {} devices reported, {days} days later: published {}", K - 1, l.fingerprints.len());
    }
    // the same devices reporting again do not count twice
    for (k, ip) in &devices {
        post(&app, "/v1/intel/report", report(k, &store), *ip).await;
    }
    assert!(!published(&app).await.fingerprints.contains(&store), "a repeat report from the same device counted");

    // the k-th device
    let (k, ip) = device(&app, (K - 1) as u8).await;
    set(now() + 2 * DAY);
    assert_eq!(post(&app, "/v1/intel/report", report(&k, &store), ip).await, StatusCode::ACCEPTED);
    assert_eq!(post(&app, "/v1/intel/report", report(&k, &number), ip).await, StatusCode::ACCEPTED);
    let l = published(&app).await;
    println!(
        "k = {K}: {K} devices reported: published {} ({})",
        l.fingerprints.len(),
        if l.fingerprints.contains(&store) && l.fingerprints.contains(&number) {
            "store and number"
        } else {
            "missing"
        }
    );
    assert!(l.fingerprints.contains(&store), "store not published at k");
    assert!(l.fingerprints.contains(&number), "number not published at k");
}
