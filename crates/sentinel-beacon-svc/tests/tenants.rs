//! Several institutions in one service: isolation and branding, on the sandbox tenants
//! (`sandbox/`: Harbor Financial with white label off, Lakeside Credit Union with it on).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::{parse_enrollment_uri, tenants};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-sandbox-key";
const LAKESIDE: &str = "lakeside-sandbox-key";

fn clock() -> u64 {
    1_796_000_000
}

/// A fresh copy of the sandbox, so keys and logs are created in a scratch folder.
fn sandbox(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-tenants-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for e in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("sandbox")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            std::fs::copy(&p, d.join(p.file_name().unwrap())).unwrap();
        }
    }
    d
}

async fn call(app: &axum::Router, method: &str, path: &str, auth: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(a) = auth {
        r = r.header("authorization", format!("Bearer {a}"));
    }
    let req = r.body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) }).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn tenants_are_kept_apart() {
    let d = sandbox("apart");
    let ts = tenants::load(&d.join("tenants.json"), clock).unwrap();
    let app = tenants::router(&ts);
    let (h, l) = ("/t/harbor-financial", "/t/lakeside-cu");

    // each key works on its own tenant only
    let who = json!({"customer_ref": "member-1"});
    let (s, harbor) = call(&app, "POST", &format!("{h}/v1/enroll"), Some(HARBOR), who.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        call(&app, "POST", &format!("{l}/v1/enroll"), Some(HARBOR), who.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("{h}/v1/contacts"),
            Some(LAKESIDE),
            json!({"customer_ref": "member-1", "channel": "call", "origin": "+18005550100"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // the same member reference in both tenants gets unrelated secrets and institutions
    let (_, lake) = call(&app, "POST", &format!("{l}/v1/enroll"), Some(LAKESIDE), who.clone()).await;
    let (hi, hs) = parse_enrollment_uri(harbor["enrollment_uri"].as_str().unwrap()).unwrap();
    let (li, ls) = parse_enrollment_uri(lake["enrollment_uri"].as_str().unwrap()).unwrap();
    assert_eq!((hi.as_str(), li.as_str()), ("harbor-financial", "lakeside-cu"));
    assert_ne!(hs, ls);

    // a contact recorded by one tenant reaches only that tenant's beacon, signed by its own key
    let (s, r) = call(
        &app,
        "POST",
        &format!("{h}/v1/contacts"),
        Some(HARBOR),
        json!({"customer_ref": "member-1", "channel": "call", "origin": "+18005550100"}),
    )
    .await;
    assert_eq!((s, r["recorded"].as_bool()), (StatusCode::OK, Some(true)));
    let (_, hb) = call(&app, "GET", &format!("{h}/v1/beacon"), None, Value::Null).await;
    let (_, lb) = call(&app, "GET", &format!("{l}/v1/beacon"), None, Value::Null).await;
    assert_eq!(hb["body"]["fingerprints"].as_str().unwrap().len(), 8, "one fingerprint");
    assert_eq!(lb["body"]["fingerprints"].as_str().unwrap(), "", "nothing leaked into the other beacon");
    assert_ne!(hb["body"]["key_id"], lb["body"]["key_id"], "each tenant signs with its own key");

    // each audit log holds only its own tenant's calls, refusals included
    let read = |f: &str| std::fs::read_to_string(d.join(f)).unwrap();
    let (ha, la) = (read("harbor-audit.log"), read("lakeside-audit.log"));
    assert_eq!(
        (ha.lines().count(), la.lines().count()),
        (3, 2),
        "harbor: enroll + the other tenant's key refused + contact; lakeside: its refusal + enroll\n{ha}\n{la}"
    );
    // the other tenant's key shows only as an unknown key in the log of the tenant it was
    // tried on: neither tenant's log names the other's systems
    for log in [&ha, &la] {
        let refused =
            log.lines().filter(|l| l.contains("\"system\":\"(unknown key)\"") && l.contains("\"status\":401"));
        assert_eq!(refused.count(), 1, "{log}");
    }
    assert!(!ha.contains("member-1") && !la.contains("member-1"), "member references are keyed hashes");
    for f in ["harbor-audit.log", "lakeside-audit.log"] {
        assert!(sentinel_beacon_svc::audit::verify(&d.join(f)).is_ok(), "{f} chain intact");
    }

    // an unknown tenant is not found
    assert_eq!(call(&app, "GET", "/t/nobody/v1/beacon", None, Value::Null).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn branding_follows_each_tenants_configuration() {
    let d = sandbox("brand");
    let ts = tenants::load(&d.join("tenants.json"), clock).unwrap();
    let app = tenants::router(&ts);

    let (_, harbor) = call(&app, "GET", "/t/harbor-financial/v1/branding", None, Value::Null).await;
    assert_eq!(harbor["white_label"], false);
    assert_eq!(harbor["display_name"], "Sentinel by K6 Labs");
    assert_eq!(harbor["offered_by"], "Harbor Financial");

    let (_, lake) = call(&app, "GET", "/t/lakeside-cu/v1/branding", None, Value::Null).await;
    assert_eq!(lake["white_label"], true);
    assert_eq!(lake["display_name"], "Lakeside Shield");
    let shown = lake.to_string();
    assert!(!shown.contains("Sentinel") && !shown.contains("K6"), "white label replaces Sentinel completely: {shown}");

    // switching white label off is a configuration change: no restart, no release
    let f = d.join("lakeside-branding.json");
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
    cfg["white_label_enabled"] = json!(false);
    std::fs::write(&f, cfg.to_string()).unwrap();
    let (_, lake) = call(&app, "GET", "/t/lakeside-cu/v1/branding", None, Value::Null).await;
    assert_eq!(
        (lake["white_label"].as_bool(), lake["display_name"].as_str()),
        (Some(false), Some("Sentinel by K6 Labs"))
    );

    // white label back on, then a broken edit, an empty file and a missing file: the last
    // valid branding stays, never Sentinel's (review SR-06: this used to fail open)
    cfg["white_label_enabled"] = json!(true);
    std::fs::write(&f, cfg.to_string()).unwrap();
    assert_eq!(
        call(&app, "GET", "/t/lakeside-cu/v1/branding", None, Value::Null).await.1["display_name"],
        "Lakeside Shield"
    );
    for broken in [Some(r#"{"white_label_enabled": true}"#), Some(""), None] {
        match broken {
            Some(t) => std::fs::write(&f, t).unwrap(),
            None => std::fs::remove_file(&f).unwrap(),
        }
        let (s, lake) = call(&app, "GET", "/t/lakeside-cu/v1/branding", None, Value::Null).await;
        assert_eq!(
            (s, lake["white_label"].as_bool(), lake["display_name"].as_str()),
            (StatusCode::OK, Some(true), Some("Lakeside Shield")),
            "{broken:?}"
        );
        assert!(!lake.to_string().contains("Sentinel"), "{lake}");
    }
}

#[test]
fn loading_refuses_shared_keys_and_bad_branding() {
    let d = sandbox("refuse");
    let t = d.join("tenants.json");
    let cfg: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&t).unwrap()).unwrap();

    // one API key in two tenants
    std::fs::copy(d.join("harbor-systems.json"), d.join("shared-systems.json")).unwrap();
    let mut c = cfg.clone();
    c[1]["systems_file"] = json!("shared-systems.json");
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("lakeside-cu") && e.contains("also used elsewhere"), "{e}");

    // one audit log in two tenants
    let mut c = cfg.clone();
    c[1]["audit_log"] = json!("harbor-audit.log");
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    assert!(tenants::load(&t, clock).err().unwrap().contains("used by another tenant"));

    // first start: two tenants name one key file, audit log and audit key that do not
    // exist yet, spelled differently (review SR-05)
    let mut c = cfg.clone();
    c[0]["key_file"] = json!("new-key.hex");
    c[1]["key_file"] = json!("sub/../new-key.hex");
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("lakeside-cu") && e.contains("used by another tenant"), "{e}");
    assert!(!d.join("new-key.hex").exists() || std::fs::remove_file(d.join("new-key.hex")).is_ok());

    // two key files holding one key (a copy or a link)
    let mut c = cfg.clone();
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    tenants::load(&t, clock).unwrap(); // creates both tenants' key files
    let harbor_key = d.join(c[0]["key_file"].as_str().unwrap());
    std::fs::copy(&harbor_key, d.join("copied-key.hex")).unwrap();
    c[1]["key_file"] = json!("copied-key.hex");
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("same as another tenant"), "{e}");

    // another tenant's branding file, or the same institution twice (review SR-11, SR-12)
    let mut c = cfg.clone();
    c[0]["branding_file"] = c[1]["branding_file"].clone();
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    assert!(tenants::load(&t, clock).err().unwrap().contains("used by another tenant"));
    let mut c = cfg.clone();
    c[1]["institution"] = c[0]["institution"].clone();
    std::fs::write(&t, serde_json::to_string(&c).unwrap()).unwrap();
    assert!(tenants::load(&t, clock).err().unwrap().contains("already served by another tenant"));

    // unreadable white-label colours
    let mut b: Value =
        serde_json::from_str(&std::fs::read_to_string(d.join("lakeside-branding.json")).unwrap()).unwrap();
    b["branding"]["colors"]["text"] = json!("#f0f0f0");
    std::fs::write(d.join("lakeside-branding.json"), b.to_string()).unwrap();
    std::fs::write(&t, serde_json::to_string(&cfg).unwrap()).unwrap();
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("lakeside-cu") && e.contains("contrast"), "{e}");
}

/// Review finding SR-14: unknown keys were never limited or audited (2,000 guesses, all
/// 401, no audit line). Now guessing is capped per tenant per minute and shows in the log,
/// while the tenant's real key keeps working.
#[tokio::test]
async fn guessing_api_keys_is_limited_and_audited() {
    let d = sandbox("guess");
    let ts = tenants::load(&d.join("tenants.json"), clock).unwrap();
    let app = tenants::router(&ts);
    let who = json!({"customer_ref": "cust-1"});
    let mut codes = std::collections::BTreeMap::new();
    for i in 0..200 {
        let (s, _) =
            call(&app, "POST", "/t/harbor-financial/v1/enroll", Some(&format!("guess-{i}")), who.clone()).await;
        *codes.entry(s.as_u16()).or_insert(0) += 1;
    }
    let limit = sentinel_beacon_svc::FAILED_KEYS_PER_MINUTE as usize;
    assert_eq!(codes.get(&401).copied(), Some(limit), "{codes:?}");
    assert_eq!(codes.get(&429).copied(), Some(200 - limit), "{codes:?}");
    // the real key still works during the guessing
    assert_eq!(call(&app, "POST", "/t/harbor-financial/v1/enroll", Some(HARBOR), who.clone()).await.0, StatusCode::OK);
    // two audit lines for the guessing (first refusal, limit reached), then the real call
    let lines = ts[0].state.0.lock().unwrap().audit_lines();
    let unknown: Vec<&String> = lines.iter().filter(|l| l.contains("(unknown key)")).collect();
    assert_eq!(unknown.len(), 2, "{lines:?}");
    assert!(unknown[0].contains("\"status\":401") && unknown[1].contains("\"status\":429"), "{unknown:?}");
    // the other tenant is not affected by guessing against this one
    assert_eq!(
        call(&app, "POST", "/t/lakeside-cu/v1/enroll", Some("guess-x"), who.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
}
