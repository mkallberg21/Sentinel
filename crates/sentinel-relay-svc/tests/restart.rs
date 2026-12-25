//! The relay's state across a restart (docs/OPERATIONS.md, Backups): a queued guardian alert
//! is still collected, scam-store reports from before the restart still count toward the
//! threshold, and the intel key stays the same. A file that does not open stops the service.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::demo;
use sentinel_core::guardian::{Envelope, GuardianInbox, GuardianLink};
use sentinel_core::shop::{intel_fingerprint, IntelList, IntelReport, ReporterRegistration};
use sentinel_relay_svc::persist::Store;
use sentinel_relay_svc::{router, Relay};
use sentinel_trust::sig::KeyPair;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const DAY: u64 = 86_400;
static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn now() -> u64 {
    NOW.load(std::sync::atomic::Ordering::SeqCst)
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

async fn list(app: &axum::Router) -> IntelList {
    serde_json::from_slice(&call(app, Request::get("/v1/intel/shops").body(Body::empty()).unwrap()).await.1).unwrap()
}

fn relay(store: &Store) -> Relay {
    let mut r = Relay::new(now);
    r.intel.threshold = 3;
    r.intel.pow_bits = 10;
    if let Some(s) = store.load().unwrap() {
        r.restore(s).unwrap();
    }
    r.store = Some(store.clone());
    r
}

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-relay-state-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn alerts_and_intel_survive_a_restart() {
    NOW.store(demo::T0, std::sync::atomic::Ordering::SeqCst);
    let d = dir("restart");
    let (file, keyf) = (d.join("relay-state.json"), d.join("relay-state.key"));
    let store = Store::new(file.clone(), &keyf).unwrap();

    // before the restart: a guardian alert queued, two of three reports for a scam store
    let r1 = relay(&store);
    let app = router(r1.clone());
    let key1 = list(&app).await.key;
    let g = GuardianInbox::generate();
    let mut link = GuardianLink::from_uri(&g.pairing_uri()).unwrap();
    let env = link.paired(demo::T0);
    let mailbox = env.mailbox.clone();
    assert_eq!(
        post(&app, &format!("/v1/guardian/{mailbox}"), serde_json::to_string(&env).unwrap(), [10, 0, 0, 1]).await,
        StatusCode::ACCEPTED
    );
    let kb: [u8; 32] = hex::decode(&key1).unwrap().try_into().unwrap();
    let fp = intel_fingerprint(&kb, "cozyvalley-boutique.shop");
    let mut keys = vec![];
    for n in 0..3u8 {
        let k = KeyPair::generate();
        let ip = [172, 20 + n, 1, 9];
        assert_eq!(
            post(&app, "/v1/intel/register", serde_json::to_string(&ReporterRegistration::create(&k, 10)).unwrap(), ip)
                .await,
            StatusCode::CREATED
        );
        keys.push((k, ip));
    }
    NOW.store(demo::T0 + 2 * DAY, std::sync::atomic::Ordering::SeqCst);
    for (k, ip) in &keys[..2] {
        let rep = serde_json::to_string(&IntelReport::sign(k, &fp, now())).unwrap();
        assert_eq!(post(&app, "/v1/intel/report", rep, *ip).await, StatusCode::ACCEPTED);
    }
    assert!(list(&app).await.fingerprints.is_empty());
    assert!(store.flush(&r1).unwrap(), "changes were marked");
    assert!(!store.flush(&r1).unwrap(), "nothing new to write");
    drop(app);

    // the file is sealed: neither the alert nor the intel key appears in it
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("sentinel-relay-state/sealed-v1"));
    assert!(!text.contains(&mailbox) && !text.contains(&key1) && !text.contains(&env.ct[..40]));

    // after the restart: same intel key, the third report publishes, the alert is collected
    let store2 = Store::new(file.clone(), &keyf).unwrap();
    let app2 = router(relay(&store2));
    assert_eq!(list(&app2).await.key, key1, "intel key kept");
    let (k, ip) = &keys[2];
    let rep = serde_json::to_string(&IntelReport::sign(k, &fp, now())).unwrap();
    assert_eq!(post(&app2, "/v1/intel/report", rep, *ip).await, StatusCode::ACCEPTED);
    assert_eq!(list(&app2).await.fingerprints, vec![fp.clone()]);
    let (st, b) = call(
        &app2,
        Request::get("/v1/guardian")
            .header("authorization", format!("Bearer {}", g.read_token()))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let got: Vec<Envelope> = serde_json::from_slice(&b).unwrap();
    assert_eq!(got, vec![env]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_file_that_does_not_open_stops_the_service() {
    NOW.store(demo::T0, std::sync::atomic::Ordering::SeqCst);
    let d = dir("refuse");
    let (file, keyf) = (d.join("relay-state.json"), d.join("relay-state.key"));
    let store = Store::new(file.clone(), &keyf).unwrap();
    let r = relay(&store);
    r.changed();
    store.flush(&r).unwrap();
    let good = std::fs::read_to_string(&file).unwrap();

    // another key
    let other = d.join("other.key");
    std::fs::write(&other, hex::encode([7u8; 32])).unwrap();
    assert!(Store::new(file.clone(), &other).unwrap().load().unwrap_err().contains("does not open"));
    // altered bytes
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    let ct = v["ct"].as_str().unwrap().to_string();
    let flipped = format!("{}{}", if ct.starts_with('0') { '1' } else { '0' }, &ct[1..]);
    v["ct"] = flipped.into();
    std::fs::write(&file, v.to_string()).unwrap();
    assert!(Store::new(file.clone(), &keyf).unwrap().load().is_err());
    // a state file whose key file is gone: refused rather than a new key over old state
    std::fs::write(&file, &good).unwrap();
    std::fs::remove_file(&keyf).unwrap();
    assert!(Store::new(file.clone(), &keyf).err().unwrap().contains("key file is missing"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), good, "left as it was");
    let _ = std::fs::remove_dir_all(&d);
}
