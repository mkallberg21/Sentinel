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

static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn moving() -> u64 {
    NOW.load(std::sync::atomic::Ordering::SeqCst)
}

async fn intel_post(app: &axum::Router, path: &str, body: String, ip: [u8; 4]) -> StatusCode {
    let mut req = Request::post(path).header("content-type", "application/json").body(Body::from(body)).unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((ip, 40000))));
    call(app, req).await.0
}

#[tokio::test]
async fn shop_reports_need_mature_keys_on_different_networks() {
    use sentinel_core::shop::{intel_fingerprint, IntelList, IntelReport, ReporterRegistration};
    use sentinel_trust::sig::KeyPair;
    NOW.store(demo::T0, std::sync::atomic::Ordering::SeqCst);
    let mut relay = Relay::with_intel(moving, [7u8; 32], 3);
    relay.intel.pow_bits = 10;
    relay.intel.rdap = |d| (d == "brand-new-store.com").then_some(demo::T0 - 5 * 86_400);
    let app = router(relay);
    async fn list(app: &axum::Router) -> IntelList {
        let (st, b) = call(app, Request::get("/v1/intel/shops").body(Body::empty()).unwrap()).await;
        assert_eq!(st, StatusCode::OK);
        serde_json::from_slice(&b).unwrap()
    }
    let l = list(&app).await;
    assert_eq!(l.pow_bits, 10);
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&l.key[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let fp = intel_fingerprint(&key, "cozyvalley-boutique.shop");
    let report = |k: &KeyPair| serde_json::to_string(&IntelReport::sign(k, &fp, moving())).unwrap();
    let reg = |k: &KeyPair, bits| serde_json::to_string(&ReporterRegistration::create(k, bits)).unwrap();

    // unregistered keys are refused; registration needs the proof of work
    let a = KeyPair::generate();
    assert_eq!(intel_post(&app, "/v1/intel/report", report(&a), [10, 0, 1, 5]).await, StatusCode::FORBIDDEN);
    let weak = ReporterRegistration::create(&a, 0);
    if sentinel_core::shop::pow_bits(&a.public.id, weak.nonce) < 10 {
        assert_eq!(
            intel_post(&app, "/v1/intel/register", serde_json::to_string(&weak).unwrap(), [10, 0, 1, 5]).await,
            StatusCode::BAD_REQUEST
        );
    }

    // three keys on ONE network: registered, mature, still not published
    let same: Vec<KeyPair> = (0..3).map(|_| KeyPair::generate()).collect();
    for k in &same {
        assert_eq!(intel_post(&app, "/v1/intel/register", reg(k, 10), [10, 0, 1, 5]).await, StatusCode::CREATED);
        assert_eq!(
            intel_post(&app, "/v1/intel/report", report(k), [10, 0, 1, (5 + same.len()) as u8]).await,
            StatusCode::ACCEPTED
        );
    }
    NOW.store(demo::T0 + 2 * 86_400, std::sync::atomic::Ordering::SeqCst);
    assert!(list(&app).await.fingerprints.is_empty(), "one network counts once");

    // fresh keys on other networks: accepted, but they count only once a day old
    let others: Vec<KeyPair> = (0..2).map(|_| KeyPair::generate()).collect();
    for (i, k) in others.iter().enumerate() {
        let ip = [172, 16 + i as u8, 3, 9];
        assert_eq!(intel_post(&app, "/v1/intel/register", reg(k, 10), ip).await, StatusCode::CREATED);
        assert_eq!(intel_post(&app, "/v1/intel/report", report(k), ip).await, StatusCode::ACCEPTED);
    }
    assert!(list(&app).await.fingerprints.is_empty(), "new keys do not count yet");
    NOW.store(demo::T0 + 3 * 86_400 + 60, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(list(&app).await.fingerprints, vec![fp.clone()], "three mature keys on three networks");

    // forged and flooding reports
    let mut bad = IntelReport::sign(&others[0], &fp, moving());
    bad.fingerprint = "0".repeat(32);
    assert_eq!(
        intel_post(&app, "/v1/intel/report", serde_json::to_string(&bad).unwrap(), [1, 2, 3, 4]).await,
        StatusCode::BAD_REQUEST
    );
    let flood = KeyPair::generate();
    intel_post(&app, "/v1/intel/register", reg(&flood, 10), [9, 9, 9, 9]).await;
    let mut last = StatusCode::ACCEPTED;
    for i in 0..25u8 {
        let r =
            serde_json::to_string(&IntelReport::sign(&flood, &intel_fingerprint(&key, &format!("s{i}.com")), moving()))
                .unwrap();
        last = intel_post(&app, "/v1/intel/report", r, [9, 9, 9, 9]).await;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

    // domain age (lookup replaced in this test; the real one asks RDAP)
    let (st, b) = call(&app, Request::get("/v1/domain-age/brand-new-store.com").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["registered"], demo::T0 - 5 * 86_400);
    for bad in ["shop.brand-new-store.com", "nodot", "a..b"] {
        let (st, _) = call(&app, Request::get(format!("/v1/domain-age/{bad}")).body(Body::empty()).unwrap()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }

    // the device side: the published list and the watch list turn into danger verdicts
    let watch = r#"{"entries": [{"domain": "yetii-home.com", "brand": "YETI"}]}"#;
    let relay2 = Relay::with_intel(moving, key, 3);
    assert_eq!(relay2.intel.load_watch(watch), Ok(1));
    let app2 = router(relay2);
    let l2 = list(&app2).await;
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    s.set_shop_lists(key, list(&app).await.fingerprints, l2.watch);
    for url in ["https://cozyvalley-boutique.shop/item/3", "https://yetii-home.com/"] {
        let page = serde_json::json!({ "url": url });
        let v = s.check_shop(page.to_string().into_bytes(), demo::T0).unwrap().verdict;
        assert_eq!(v.level, sentinel_core::shop::ShopLevel::Danger, "{url}");
    }
}

static NOW2: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn moving2() -> u64 {
    NOW2.load(std::sync::atomic::Ordering::SeqCst)
}

/// One request through the gateway, as the oblivious relay would deliver it.
async fn oblivious(
    app: &axum::Router,
    keys: &[u8],
    method: &str,
    path: &str,
    body: &str,
    relay: Option<(&str, &str)>,
) -> (u16, Vec<u8>) {
    let ct = if body.is_empty() { "" } else { "application/json" };
    let (enc, pending) = sentinel_oblivious::request(keys, method, path, ct, body.as_bytes()).unwrap();
    let mut req = Request::post("/ohttp").header("content-type", sentinel_oblivious::REQUEST_TYPE);
    if let Some((tag, secret)) = relay {
        req = req.header("sentinel-network", tag).header("sentinel-relay-auth", secret);
    }
    let (st, b) = call(app, req.body(Body::from(enc)).unwrap()).await;
    assert_eq!(st, StatusCode::OK, "gateway answered");
    pending.response(&b).unwrap()
}

#[tokio::test]
async fn oblivious_gateway_serves_the_same_routes_and_keeps_network_counting() {
    use sentinel_core::shop::{intel_fingerprint, IntelReport, ReporterRegistration};
    use sentinel_trust::sig::KeyPair;
    NOW2.store(demo::T0, std::sync::atomic::Ordering::SeqCst);
    let mut relay = Relay::with_intel(moving2, [5u8; 32], 3);
    relay.intel.pow_bits = 8;
    relay.intel.maturity_secs = 0;
    let gw = std::sync::Arc::new(sentinel_oblivious::Gateway::from_seed(1, &[3u8; 32]).unwrap());
    let secret = "a-secret-shared-with-the-oblivious-relay-0123456789";
    let app = sentinel_relay_svc::gateway::with_gateway(router(relay), gw, Some(secret));
    let (st, keys) = call(&app, Request::get("/ohttp-keys").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);

    let (st, b) = oblivious(&app, &keys, "GET", "/v1/intel/shops", "", None).await;
    assert_eq!(st, 200);
    let l: sentinel_core::shop::IntelList = serde_json::from_slice(&b).unwrap();
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&l.key[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let fp = intel_fingerprint(&key, "fake-store.top");

    // two reporters behind the relay on ONE network, plus one with a forged tag: not enough
    let send = |k: KeyPair| {
        (
            serde_json::to_string(&ReporterRegistration::create(&k, 8)).unwrap(),
            serde_json::to_string(&IntelReport::sign(&k, &fp, moving2())).unwrap(),
        )
    };
    for _ in 0..2 {
        let (reg, rep) = send(KeyPair::generate());
        assert_eq!(oblivious(&app, &keys, "POST", "/v1/intel/register", &reg, Some(("aaaa", secret))).await.0, 201);
        assert_eq!(oblivious(&app, &keys, "POST", "/v1/intel/report", &rep, Some(("aaaa", secret))).await.0, 202);
    }
    // forged tags (wrong relay secret) all count as one shared "unattributed" network
    for t in ["bbbb", "dddd", "eeee"] {
        let (reg, rep) = send(KeyPair::generate());
        oblivious(&app, &keys, "POST", "/v1/intel/register", &reg, Some((t, "wrong-secret"))).await;
        oblivious(&app, &keys, "POST", "/v1/intel/report", &rep, Some((t, "wrong-secret"))).await;
    }
    let (_, b) = oblivious(&app, &keys, "GET", "/v1/intel/shops", "", None).await;
    let l: sentinel_core::shop::IntelList = serde_json::from_slice(&b).unwrap();
    assert!(l.fingerprints.is_empty(), "5 keys, but only 2 networks count: forged tags are not trusted");
    // a reporter on a third real network publishes it
    let (reg, rep) = send(KeyPair::generate());
    oblivious(&app, &keys, "POST", "/v1/intel/register", &reg, Some(("cccc", secret))).await;
    oblivious(&app, &keys, "POST", "/v1/intel/report", &rep, Some(("cccc", secret))).await;
    let (_, b) = oblivious(&app, &keys, "GET", "/v1/intel/shops", "", None).await;
    let l: sentinel_core::shop::IntelList = serde_json::from_slice(&b).unwrap();
    assert_eq!(l.fingerprints, vec![fp]);

    // routes outside /v1 are refused, garbage is refused
    let (enc, _) = sentinel_oblivious::request(&keys, "GET", "/healthz", "", b"").unwrap();
    let (st, _) = call(&app, Request::post("/ohttp").body(Body::from(enc)).unwrap()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, Request::post("/ohttp").body(Body::from(vec![1u8, 2, 3])).unwrap()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn advisories_are_served_as_published() {
    let dir = std::env::temp_dir().join(format!("sentinel-adv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("advisories.json");
    let app = sentinel_relay_svc::with_advisories(router(Relay::new(moving2)), file.clone());
    let (st, _) = call(&app, Request::get("/v1/advisories").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "nothing published yet");
    std::fs::write(&file, r#"{"body":{"format":1},"sig":"ab"}"#).unwrap();
    let (st, b) = call(&app, Request::get("/v1/advisories").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b, br#"{"body":{"format":1},"sig":"ab"}"#.to_vec());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Beacon downloads through the oblivious gateway: the institution's server sees only the
/// service asking (no device address, no device header), and the device gets the signed
/// beacon it can verify.
#[tokio::test(flavor = "multi_thread")]
async fn beacons_and_registry_through_the_oblivious_gateway() {
    use sentinel_core::beacon::{BeaconPublisher, SignedBeacon};
    let f = demo::fixture(demo::T0);
    let mut publisher = BeaconPublisher::new(
        "harbor-financial",
        sentinel_trust::sig::KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap(),
    );
    publisher.record(&[1u8; 32], Channel::Call, "+1 800 555 0142", demo::T0);
    let beacon = serde_json::to_string(&publisher.publish(demo::T0)).unwrap();
    // the institution's beacon server, recording what each request carried
    let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let (b2, seen2) = (beacon.clone(), seen.clone());
    let inst = axum::Router::new().route(
        "/v1/beacon",
        axum::routing::get(move |h: axum::http::HeaderMap| {
            let (b, seen) = (b2.clone(), seen2.clone());
            async move {
                seen.lock().unwrap().push(format!("{:?}", h.keys().collect::<Vec<_>>()));
                b
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, inst).await.unwrap() });

    let dir = std::env::temp_dir().join(format!("sentinel-reg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("registry.json"), serde_json::to_string(&f.registry).unwrap()).unwrap();
    let mut sources = std::collections::HashMap::new();
    sources.insert("harbor-financial".to_string(), format!("http://{addr}/v1/beacon"));
    let app = sentinel_relay_svc::with_beacon_proxy(router(Relay::new(moving2)), sources);
    let app = sentinel_relay_svc::with_registry(app, dir.join("registry.json"));
    let gw = std::sync::Arc::new(sentinel_oblivious::Gateway::from_seed(1, &[4u8; 32]).unwrap());
    let app = sentinel_relay_svc::gateway::with_gateway(app, gw, None);
    let (_, keys) = call(&app, Request::get("/ohttp-keys").body(Body::empty()).unwrap()).await;

    let (st, b) = oblivious(&app, &keys, "GET", "/v1/beacon/harbor-financial", "", None).await;
    assert_eq!(st, 200);
    let got: SignedBeacon = serde_json::from_slice(&b).unwrap();
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    s.add_beacon(&got).expect("device verifies the beacon");
    // second request within 20 s is served from the cache: the institution saw one request
    let _ = oblivious(&app, &keys, "GET", "/v1/beacon/harbor-financial", "", None).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
    let headers = seen.lock().unwrap()[0].to_lowercase();
    assert!(
        !headers.contains("sentinel-network") && !headers.contains("forwarded") && !headers.contains("cookie"),
        "{headers}"
    );
    assert_eq!(oblivious(&app, &keys, "GET", "/v1/beacon/nobody", "", None).await.0, 404);

    let (st, b) = oblivious(&app, &keys, "GET", "/v1/registry", "", None).await;
    assert_eq!(st, 200);
    let reg: sentinel_trust::registry::SignedRegistry = serde_json::from_slice(&b).unwrap();
    s.update_registry(&reg, demo::T0).expect("same serial accepted");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Password breach check through the oblivious gateway: the device sends 5 hash characters,
/// the breach service sees only this service (no device header) and is asked once per prefix
/// per hour, padding is requested, and the device matches the full hash itself.
#[tokio::test(flavor = "multi_thread")]
async fn breach_ranges_through_the_oblivious_gateway() {
    use axum::extract::Path;
    use sentinel_shield::breach::PasswordQuery;
    let seen: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>> = Default::default();
    let seen2 = seen.clone();
    let upstream = axum::Router::new().route(
        "/range/{prefix}",
        axum::routing::get(move |Path(p): Path<String>, h: axum::http::HeaderMap| {
            let seen = seen2.clone();
            async move {
                let keys = format!("{:?} padding={:?}", h.keys().collect::<Vec<_>>(), h.get("add-padding"));
                seen.lock().unwrap().push((p, keys));
                "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD9:0"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, upstream).await.unwrap() });

    let app = sentinel_relay_svc::with_breach_proxy(router(Relay::new(moving2)), format!("http://{addr}/"));
    let gw = std::sync::Arc::new(sentinel_oblivious::Gateway::from_seed(1, &[4u8; 32]).unwrap());
    let app = sentinel_relay_svc::gateway::with_gateway(app, gw, None);
    let (_, keys) = call(&app, Request::get("/ohttp-keys").body(Body::empty()).unwrap()).await;

    let q = PasswordQuery::new("password");
    let path = format!("/v1/breach/range/{}", q.prefix);
    let (st, b) = oblivious(&app, &keys, "GET", &path, "", None).await;
    assert_eq!(st, 200);
    assert_eq!(q.times_seen(std::str::from_utf8(&b).unwrap()), 52_256_179);
    let _ = oblivious(&app, &keys, "GET", &path, "", None).await;
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "cached: the breach service is asked once per prefix");
        assert_eq!(seen[0].0, "5BAA6");
        let h = seen[0].1.to_lowercase();
        assert!(h.contains("padding=some(\"true\")"), "{h}");
        assert!(!h.contains("sentinel-network") && !h.contains("forwarded") && !h.contains("cookie"), "{h}");
    }
    for bad in ["5baa6", "5BAA", "5BAA61", "ZZZZZ"] {
        assert_eq!(oblivious(&app, &keys, "GET", &format!("/v1/breach/range/{bad}"), "", None).await.0, 400, "{bad}");
    }
}

fn fixed3() -> u64 {
    demo::T0
}

/// Behind a TLS proxy every connection comes from the proxy. Without `--trusted-proxy` the
/// reports then count as one network and a store can never be published; with it, the
/// address the proxy saw counts, and a client that talks to the service directly cannot
/// choose its network by sending the header (docs/OPERATIONS.md).
#[tokio::test]
async fn reports_through_a_tls_proxy_count_per_device_network_only_when_trusted() {
    use sentinel_core::shop::{intel_fingerprint, IntelList, IntelReport, ReporterRegistration};
    use sentinel_trust::sig::KeyPair;
    async fn via(app: &axum::Router, path: &str, body: String, peer: [u8; 4], xff: &str) -> StatusCode {
        let mut req = Request::post(path)
            .header("content-type", "application/json")
            .header("x-forwarded-for", xff)
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((peer, 40000))));
        call(app, req).await.0
    }
    async fn published(app: &axum::Router) -> usize {
        let (_, b) = call(app, Request::get("/v1/intel/shops").body(Body::empty()).unwrap()).await;
        serde_json::from_slice::<IntelList>(&b).unwrap().fingerprints.len()
    }
    let proxy = [172, 30, 0, 5];
    for (trusted, peer, expect, why) in [
        ("", proxy, 0, "proxy not trusted: three devices look like one network"),
        ("172.30.0.0/24", proxy, 1, "trusted proxy: three networks"),
        ("172.30.0.0/24", [198, 51, 100, 7], 0, "direct client cannot choose its network"),
    ] {
        let mut relay = Relay::with_intel(fixed3, [9u8; 32], 3);
        relay.intel.pow_bits = 8;
        relay.intel.maturity_secs = 0;
        relay.intel.proxies = sentinel_relay_svc::proxy::TrustedProxies::parse(trusted).unwrap();
        let key = relay.intel.key;
        let app = router(relay);
        let fp = intel_fingerprint(&key, "fake-boutique.shop");
        for n in 0..3u8 {
            let k = KeyPair::generate();
            let xff = format!("192.0.2.1, 203.0.{n}.9");
            let reg = serde_json::to_string(&ReporterRegistration::create(&k, 8)).unwrap();
            assert_eq!(via(&app, "/v1/intel/register", reg, peer, &xff).await, StatusCode::CREATED);
            let rep = serde_json::to_string(&IntelReport::sign(&k, &fp, fixed3())).unwrap();
            assert_eq!(via(&app, "/v1/intel/report", rep, peer, &xff).await, StatusCode::ACCEPTED);
        }
        assert_eq!(published(&app).await, expect, "{why}");
    }
}
