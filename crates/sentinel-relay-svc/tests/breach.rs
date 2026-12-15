//! Breach drill, end to end: an attacker who has stolen an institution's beacon signing key
//! and a member's secret makes a scam call show CONFIRMED; the institution's security team
//! posts an emergency stop signed with its offline key; the member's phone, on its next
//! routine beacon download, revokes the stolen key for good.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::beacon::{BeaconPublisher, BeaconResult, SignedBeacon};
use sentinel_core::verify::CallerResult;
use sentinel_core::{demo, Channel, Mode, Sentinel};
use sentinel_relay_svc::{router, Relay};
use sentinel_trust::registry::SignedRegistry;
use sentinel_trust::sig::KeyPair;
use sentinel_trust::stop::SignedStop;
use sentinel_trust::Reason;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-financial";
const NUMBER: &str = "+1 800 555 0142";

fn clock() -> u64 {
    demo::T0
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, String) {
    let r = app.clone().oneshot(req).await.unwrap();
    let st = r.status();
    (st, String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned())
}

fn post_stop(body: String) -> Request<Body> {
    Request::post("/v1/stop").header("content-type", "application/json").body(Body::from(body)).unwrap()
}

/// The demo registry, re-released with Harbor's offline emergency key and the operator's.
fn registry_with_emergency_keys(f: &demo::Fixture, inst: &KeyPair, operator: &KeyPair) -> SignedRegistry {
    let mut body = f.registry.body.clone();
    body.serial += 1;
    body.emergency_keys = vec![operator.public.clone()];
    body.institutions.iter_mut().find(|i| i.id == HARBOR).unwrap().emergency_keys = vec![inst.public.clone()];
    SignedRegistry::sign(&f.root, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stolen_beacon_key_is_revoked_on_the_phone_within_one_download() {
    let f = demo::fixture(demo::T0);
    let (inst_emergency, operator) = (KeyPair::generate(), KeyPair::generate());
    let reg = registry_with_emergency_keys(&f, &inst_emergency, &operator);
    let dir = std::env::temp_dir().join(format!("sentinel-breach-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("registry.json"), serde_json::to_string(&reg).unwrap()).unwrap();

    // the attacker's beacon server stands in for the institution's (breached) one
    let member = [7u8; 32];
    let stolen = || KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let mut forger = BeaconPublisher::new(HARBOR, stolen());
    forger.record(&member, Channel::Call, NUMBER, clock());
    let forged = serde_json::to_string(&forger.publish(clock())).unwrap();
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (fb, asked2) = (forged.clone(), asked.clone());
    let inst = axum::Router::new().route(
        "/v1/beacon",
        axum::routing::get(move || {
            let (b, n) = (fb.clone(), asked2.clone());
            async move {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                b
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, inst).await.unwrap() });

    let service = |stops_file: std::path::PathBuf| {
        let app = router(Relay::new(clock));
        let app = sentinel_relay_svc::with_registry(app, dir.join("registry.json"));
        let (app, stops) = sentinel_relay_svc::with_stops(app, dir.join("registry.json"), Some(stops_file));
        let mut sources = std::collections::HashMap::new();
        sources.insert(HARBOR.to_string(), format!("http://{addr}/v1/beacon"));
        sentinel_relay_svc::with_beacon_proxy_and_stops(app, sources, Some(stops))
    };
    let app = service(dir.join("stops.json"));

    // the member's phone, enrolled with Harbor
    let mut phone = Sentinel::new(f.root.public(), &reg, demo::T0, Mode::Balanced).unwrap();
    phone.enroll(HARBOR, member).unwrap();
    let fetch = |app: axum::Router| async move {
        call(&app, Request::get(format!("/v1/beacon/{HARBOR}")).body(Body::empty()).unwrap()).await
    };
    let deliver = |phone: &mut Sentinel, body: &str| -> Result<(), Reason> {
        // what the apps do through the FFI: a stop notice if it is one, else a beacon
        match serde_json::from_str::<SignedStop>(body) {
            Ok(s) => phone.apply_stop(&s).map(|_| ()),
            Err(_) => phone.add_beacon(&serde_json::from_str::<SignedBeacon>(body).unwrap()),
        }
    };

    // before: the scam call shows CONFIRMED. This is the breach the stop exists for.
    let (st, body) = fetch(app.clone()).await;
    assert_eq!(st, StatusCode::OK);
    deliver(&mut phone, &body).unwrap();
    assert_eq!(phone.verify_caller(NUMBER, "", clock() + 10).unwrap().0.result, CallerResult::Confirmed);

    // the stolen signing key cannot sign a stop, nor can an unknown key; garbage is refused
    let sid = vec![f.harbor_key.public.id.clone()];
    for bad in [
        SignedStop::sign(&stolen(), HARBOR, &sid, clock()),
        SignedStop::sign(&KeyPair::generate(), HARBOR, &sid, clock()),
    ] {
        assert_eq!(call(&app, post_stop(serde_json::to_string(&bad).unwrap())).await.0, StatusCode::FORBIDDEN);
    }
    assert_eq!(call(&app, post_stop("{}".into())).await.0, StatusCode::BAD_REQUEST);

    // the security team posts the stop signed with its offline emergency key
    let stop = SignedStop::sign(&inst_emergency, HARBOR, &sid, clock() + 30);
    let (st, said) = call(&app, post_stop(serde_json::to_string(&stop).unwrap())).await;
    assert_eq!(st, StatusCode::OK, "{said}");
    let asked_before = asked.load(std::sync::atomic::Ordering::SeqCst);

    // next routine download: the notice, and the breached server is not even asked
    let (st, body) = fetch(app.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), asked_before);
    deliver(&mut phone, &body).unwrap();
    let check = phone.verify_caller(NUMBER, "", clock() + 60).unwrap().0;
    assert_eq!(check.result, CallerResult::CannotConfirm);
    assert_eq!(check.beacon, Some(BeaconResult::Unavailable));
    // the headline is neutral: no breach wording, nothing to alarm or mislead
    let h = check.headline.to_lowercase();
    assert!(!h.contains("breach") && !h.contains("hack") && !h.contains("confirmed:"), "{}", check.headline);

    // the forged beacon is now refused outright, and so is anything else that key signs
    assert_eq!(deliver(&mut phone, &forged), Err(Reason::RevokedKey));
    assert_eq!(phone.registry().active_key(HARBOR, &sid[0]).unwrap_err(), Reason::RevokedKey);

    // the revocation survives an app restart and a re-download of the same registry release
    let saved = phone.durable();
    assert_eq!(saved.stopped_keys, sid);
    let mut restarted = Sentinel::resume(f.root.public(), &reg, &saved, demo::T0, Mode::Balanced).unwrap();
    restarted.update_registry(&reg, demo::T0).unwrap();
    assert_eq!(restarted.registry().active_key(HARBOR, &sid[0]).unwrap_err(), Reason::RevokedKey);
    // and an older saved state (no stopped keys) still loads
    let old: sentinel_core::engine::Durable = serde_json::from_str(
        &serde_json::to_string(&saved).unwrap().replace(&format!(",\"stopped_keys\":[\"{}\"]", sid[0]), ""),
    )
    .unwrap();
    assert!(old.stopped_keys.is_empty());

    // the service keeps the stop across its own restart
    let app2 = service(dir.join("stops.json"));
    let (_, body) = fetch(app2).await;
    assert!(serde_json::from_str::<SignedStop>(&body).is_ok(), "{body}");

    // the operator's emergency key works too, for another phone that never saw the first
    let mut other = Sentinel::new(f.root.public(), &reg, demo::T0, Mode::Balanced).unwrap();
    other.apply_stop(&SignedStop::sign(&operator, HARBOR, &sid, clock())).unwrap();
    assert_eq!(other.registry().active_key(HARBOR, &sid[0]).unwrap_err(), Reason::RevokedKey);
    let _ = std::fs::remove_dir_all(&dir);
}
