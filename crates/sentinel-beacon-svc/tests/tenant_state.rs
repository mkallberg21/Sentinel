//! Member secrets in the multi-institution service, and saving after every change
//! (docs/BREACH-CONTAINMENT.md section 3.3): each tenant's state is sealed under its own key,
//! survives a restart, is on disk before the institution is answered, and a tenant whose
//! file does not open stops the service.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::sealed_state::{self, StateKey};
use sentinel_beacon_svc::{router, tenants, AppState, Scope, System};
use sentinel_core::demo;
use sentinel_trust::sig::KeyPair;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-sandbox-key";
const LAKESIDE: &str = "lakeside-sandbox-key";
const H: &str = "/t/harbor-financial";
const L: &str = "/t/lakeside-cu";

fn clock() -> u64 {
    1_796_000_000
}

/// A fresh copy of the sandbox tenants, each given a state file and its own state key.
fn sandbox(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-tstate-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for e in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("sandbox")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            std::fs::copy(&p, d.join(p.file_name().unwrap())).unwrap();
        }
    }
    let mut cfg: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(d.join("tenants.json")).unwrap()).unwrap();
    for c in cfg.iter_mut() {
        let id = c["id"].as_str().unwrap().to_string();
        c["state_file"] = json!(format!("{id}-state.json"));
        c["state_key_file"] = json!(format!("{id}-state.key"));
    }
    write_cfg(&d, &cfg);
    d
}

fn write_cfg(d: &Path, cfg: &[Value]) {
    std::fs::write(d.join("tenants.json"), serde_json::to_string(cfg).unwrap()).unwrap();
}

fn cfg(d: &Path) -> Vec<Value> {
    serde_json::from_str(&std::fs::read_to_string(d.join("tenants.json")).unwrap()).unwrap()
}

async fn call(app: &axum::Router, path: &str, key: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {key}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Customer references in a tenant's sealed state file, opened with that tenant's key.
fn on_disk(d: &Path, id: &str, institution: &str) -> Vec<String> {
    let key = StateKey::from_file(&d.join(format!("{id}-state.key"))).unwrap();
    let text = std::fs::read_to_string(d.join(format!("{id}-state.json"))).unwrap();
    assert!(sealed_state::is_sealed(&text), "{id}: state file is not sealed");
    let plain = sealed_state::open(&key, institution, &text).unwrap();
    let v: Value = serde_json::from_slice(&plain).unwrap();
    let mut refs: Vec<String> = v["customers"].as_object().unwrap().keys().cloned().collect();
    refs.sort();
    refs
}

#[tokio::test]
async fn each_tenant_is_saved_at_once_sealed_under_its_own_key_and_survives_a_restart() {
    let d = sandbox("restart");
    let ts = tenants::load(&d.join("tenants.json"), clock).unwrap();
    let app = tenants::router(&ts);
    for (path, key, r) in [(H, HARBOR, "h-1"), (H, HARBOR, "h-2"), (L, LAKESIDE, "l-1")] {
        let (s, _) = call(&app, &format!("{path}/v1/enroll"), key, json!({"customer_ref": r})).await;
        assert_eq!(s, StatusCode::OK);
    }
    // on disk the moment the institution was answered: no timer, no shutdown needed
    assert_eq!(on_disk(&d, "harbor-financial", "harbor-financial"), ["h-1", "h-2"]);
    assert_eq!(on_disk(&d, "lakeside-cu", "lakeside-cu"), ["l-1"]);
    let (h_key, l_key) = (ts[0].state.state_key_id().unwrap(), ts[1].state.state_key_id().unwrap());
    assert_ne!(h_key, l_key, "tenants must not share a state key");
    for f in ["harbor-financial-state.json", "lakeside-cu-state.json"] {
        let text = std::fs::read_to_string(d.join(f)).unwrap();
        assert!(!text.contains("h-1") && !text.contains("l-1"), "{f}: a member reference is readable");
    }

    // unenroll: the secret leaves the disk before the answer
    let (s, v) = call(&app, &format!("{H}/v1/unenroll"), HARBOR, json!({"customer_ref": "h-1"})).await;
    assert_eq!((s, v["removed"].clone()), (StatusCode::OK, json!(true)));
    assert_eq!(on_disk(&d, "harbor-financial", "harbor-financial"), ["h-2"]);

    // restart: every tenant gets its own members back, and only its own
    let before: Vec<_> = ts.iter().map(|t| t.state.export_customers()).collect();
    drop(app);
    drop(ts);
    let back = tenants::load(&d.join("tenants.json"), clock).unwrap();
    for (t, b) in back.iter().zip(&before) {
        assert_eq!(&t.state.export_customers(), b, "{}", t.id);
    }
    assert!(back[1].state.export_customers().keys().all(|r| r.starts_with("l-")));
}

#[test]
fn loading_refuses_unsealed_shared_or_swapped_state() {
    let d = sandbox("refuse");
    let t = d.join("tenants.json");
    let base = cfg(&d);

    // a state file with no key: hosted member secrets are never plain
    let mut c = base.clone();
    c[0].as_object_mut().unwrap().remove("state_key_file");
    write_cfg(&d, &c);
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("harbor-financial") && e.contains("needs state_key_file"), "{e}");

    // a key with no state file
    let mut c = base.clone();
    c[0].as_object_mut().unwrap().remove("state_file");
    write_cfg(&d, &c);
    assert!(tenants::load(&t, clock).err().unwrap().contains("without state_file"));

    // one state file, or one state key file, named by two tenants
    for field in ["state_file", "state_key_file"] {
        let mut c = base.clone();
        c[1][field] = c[0][field].clone();
        write_cfg(&d, &c);
        let e = tenants::load(&t, clock).err().unwrap();
        assert!(e.contains("lakeside-cu") && e.contains("used by another tenant"), "{field}: {e}");
    }

    // two key files holding the same key
    std::fs::write(d.join("harbor-financial-state.key"), hex::encode([7u8; 32])).unwrap();
    std::fs::write(d.join("lakeside-cu-state.key"), hex::encode([7u8; 32])).unwrap();
    write_cfg(&d, &base);
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("state key is the same as another tenant's"), "{e}");
    std::fs::remove_file(d.join("lakeside-cu-state.key")).unwrap();

    // a good first start writes both files; then the two state files are swapped
    let ts = tenants::load(&t, clock).unwrap();
    ts[0].state.persist().unwrap();
    ts[1].state.persist().unwrap();
    drop(ts);
    let (h, l) = (d.join("harbor-financial-state.json"), d.join("lakeside-cu-state.json"));
    std::fs::rename(&h, d.join("swap.json")).unwrap();
    std::fs::rename(&l, &h).unwrap();
    std::fs::rename(d.join("swap.json"), &l).unwrap();
    let (h_before, l_before) = (std::fs::read_to_string(&h).unwrap(), std::fs::read_to_string(&l).unwrap());
    let e = tenants::load(&t, clock).err().unwrap();
    assert!(e.contains("harbor-financial") && e.contains("sealed for institution"), "{e}");
    assert_eq!(std::fs::read_to_string(&h).unwrap(), h_before, "a refused file must be left as it was");
    assert_eq!(std::fs::read_to_string(&l).unwrap(), l_before);
}

#[tokio::test]
async fn a_change_that_cannot_be_saved_is_refused_and_reported() {
    let d = std::env::temp_dir().join(format!("sentinel-tstate-fail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let st = AppState::new("harbor-financial", key, "unused", || demo::T0)
        .with_systems(vec![System {
            name: "desk".into(),
            key_sha256: hex::encode(sentinel_trust::sha256("desk-key")),
            scopes: vec![Scope::Enroll, Scope::Unenroll],
            per_minute: 100_000,
        }])
        .with_security_log(d.join("security.jsonl"));
    let path = d.join("state.json");
    let (st, _) = st.with_state_store(path.clone(), Some(StateKey::from_bytes([3u8; 32]))).unwrap();
    let app = router(st.clone());
    let (s, v) = call(&app, "/v1/enroll", "desk-key", json!({"customer_ref": "m-1"})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["enrollment_uri"].is_string());

    // the state file's place is taken by a folder: every save now fails
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let (s, v) = call(&app, "/v1/enroll", "desk-key", json!({"customer_ref": "m-2"})).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "an enrollment link whose secret is not saved must not be given");
    assert!(v.get("enrollment_uri").is_none());
    let (s, _) = call(&app, "/v1/unenroll", "desk-key", json!({"customer_ref": "m-1"})).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "the institution must not be told a secret is gone while it is on disk"
    );
    let log = std::fs::read_to_string(d.join("security.jsonl")).unwrap();
    let events: Vec<Value> = log.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let failed: Vec<&Value> = events.iter().filter(|e| e["event"] == "state_not_saved").collect();
    assert_eq!(failed.len(), 2, "{log}");
    assert_eq!(failed[0]["system"], "desk");
    assert!(!log.contains("m-1") && !log.contains("m-2"), "security events carry no member data");

    // once the disk is back, a retry succeeds and the file holds the outcome
    std::fs::remove_dir(&path).unwrap();
    let (s, v) = call(&app, "/v1/unenroll", "desk-key", json!({"customer_ref": "m-1"})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["removed"], json!(false), "removed from memory on the first try");
    let text = std::fs::read_to_string(&path).unwrap();
    let plain = sealed_state::open(&StateKey::from_bytes([3u8; 32]), "harbor-financial", &text).unwrap();
    let v: Value = serde_json::from_slice(&plain).unwrap();
    let refs: Vec<&String> = v["customers"].as_object().unwrap().keys().collect();
    assert_eq!(refs, ["m-2"], "m-2's secret, never handed out, is replaced when the desk retries");
}
