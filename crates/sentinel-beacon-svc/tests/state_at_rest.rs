//! Member secrets at rest (docs/BREACH-CONTAINMENT.md, "Member secrets sealed at rest"): the
//! state file is sealed under a key kept in its own file, bound to the institution, refused
//! when altered, and never overwritten when it does not open.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use sentinel_beacon_svc::sealed_state::{self, StateKey};
use sentinel_beacon_svc::{router, AppState, Scope, StateFile, System};
use sentinel_core::demo;
use sentinel_trust::sig::KeyPair;
use std::path::{Path, PathBuf};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const MEMBER: &str = "member-ref-7f3a19";
const PHONE: &str = "+15550104477";

fn clock() -> u64 {
    demo::T0
}

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-sealed-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn service(institution: &str) -> AppState {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    AppState::new(institution, key, "unused", clock).with_systems(vec![System {
        name: "desk".into(),
        key_sha256: hex::encode(sentinel_trust::sha256("desk-key")),
        scopes: vec![Scope::Enroll, Scope::Unenroll],
        per_minute: 100_000,
    }])
}

/// Enroll two members through the real route, so the state holds what production holds.
async fn enrolled(institution: &str) -> AppState {
    let st = service(institution);
    let app = router(st.clone());
    for (r, phones) in [(MEMBER, vec![PHONE]), ("member-ref-22c0", vec![])] {
        let body = serde_json::json!({"customer_ref": r, "phones": phones}).to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/v1/enroll")
            .header("content-type", "application/json")
            .header("authorization", "Bearer desk-key")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), StatusCode::OK);
    }
    assert_eq!(st.export_customers().len(), 2);
    st
}

fn key(b: u8) -> StateKey {
    StateKey::from_bytes([b; 32])
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

#[tokio::test]
async fn the_sealed_file_holds_no_secret_reference_or_phone_hash() {
    let d = tempdir("nothing");
    let st = enrolled("harbor-financial").await;
    let p = d.join("state.json");
    st.save_state(&p, Some(&key(1))).unwrap();
    let text = read(&p);
    assert!(sealed_state::is_sealed(&text));
    for secret in st.export_customers().values() {
        assert!(!text.contains(secret.as_str()), "a member secret is readable");
    }
    let plain = st.export_state();
    for h in plain["phones"].as_object().unwrap().keys() {
        assert!(!text.contains(h.as_str()), "a phone hash is readable");
    }
    assert!(!text.contains(MEMBER), "a member reference is readable");
    assert!(!text.contains("5550104477"));
    // control: the plain form does show them, so the checks above can fail
    let p2 = d.join("plain.json");
    st.save_state(&p2, None).unwrap();
    let plain_text = read(&p2);
    assert!(plain_text.contains(MEMBER));
    assert!(st.export_customers().values().all(|s| plain_text.contains(s.as_str())));
    // only the expected fields, in clear: format, institution, key id, nonce, ciphertext
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort();
    assert_eq!(keys, ["ciphertext", "format", "institution", "key_id", "nonce"]);
    assert!(!d.join("state.json.tmp").exists(), "temporary file left behind");
}

#[tokio::test]
async fn a_restart_with_the_key_restores_every_member() {
    let d = tempdir("restart");
    let st = enrolled("harbor-financial").await;
    let p = d.join("state.json");
    st.save_state(&p, Some(&key(1))).unwrap();
    let back = service("harbor-financial");
    assert_eq!(back.load_state(&p, Some(&key(1))).unwrap(), StateFile::Sealed);
    assert_eq!(back.export_customers(), st.export_customers());
    assert_eq!(back.export_state()["phones"], st.export_state()["phones"]);
    // two saves of the same state differ (fresh nonce every write)
    let first = read(&p);
    st.save_state(&p, Some(&key(1))).unwrap();
    assert_ne!(first, read(&p));
}

#[tokio::test]
async fn a_wrong_key_another_institution_or_an_altered_file_is_refused_and_nothing_loads() {
    let d = tempdir("refuse");
    let st = enrolled("harbor-financial").await;
    let p = d.join("state.json");
    st.save_state(&p, Some(&key(1))).unwrap();
    let before = read(&p);

    let fresh = service("harbor-financial");
    let e = fresh.load_state(&p, Some(&key(2))).unwrap_err();
    assert!(e.contains("sealed under key"), "{e}");
    let e = fresh.load_state(&p, None).unwrap_err();
    assert!(e.contains("--state-key-file"), "{e}");
    let other = service("lakeside-credit-union");
    let e = other.load_state(&p, Some(&key(1))).unwrap_err();
    assert!(e.contains("harbor-financial"), "{e}");

    // the institution name rewritten in clear: the associated data no longer matches
    let moved = before.replace("\"harbor-financial\"", "\"lakeside-credit-union\"");
    std::fs::write(d.join("moved.json"), &moved).unwrap();
    let e = other.load_state(&d.join("moved.json"), Some(&key(1))).unwrap_err();
    assert!(e.contains("does not open"), "{e}");

    // one changed ciphertext character
    let mut v: serde_json::Value = serde_json::from_str(&before).unwrap();
    let ct = v["ciphertext"].as_str().unwrap().to_string();
    let flip = if ct.starts_with('A') { "B" } else { "A" };
    v["ciphertext"] = format!("{flip}{}", &ct[1..]).into();
    std::fs::write(d.join("altered.json"), v.to_string()).unwrap();
    let e = fresh.load_state(&d.join("altered.json"), Some(&key(1))).unwrap_err();
    assert!(e.contains("does not open"), "{e}");

    assert!(fresh.export_customers().is_empty(), "a refused file must load nothing");
    assert!(other.export_customers().is_empty());
    assert_eq!(read(&p), before, "a refused file must be left as it was");
}

#[tokio::test]
async fn a_plain_file_from_an_older_build_is_read_and_then_saved_sealed() {
    let d = tempdir("migrate");
    let st = enrolled("harbor-financial").await;
    let p = d.join("state.json");
    st.save_state(&p, None).unwrap();
    let back = service("harbor-financial");
    assert_eq!(back.load_state(&p, Some(&key(1))).unwrap(), StateFile::Plain);
    assert_eq!(back.export_customers(), st.export_customers());
    back.save_state(&p, Some(&key(1))).unwrap();
    let text = read(&p);
    assert!(sealed_state::is_sealed(&text));
    assert!(!text.contains(MEMBER));
    // the oldest format (customer secrets only) still loads
    std::fs::write(&p, serde_json::to_string(&st.export_customers()).unwrap()).unwrap();
    let oldest = service("harbor-financial");
    assert_eq!(oldest.load_state(&p, Some(&key(1))).unwrap(), StateFile::Plain);
    assert_eq!(oldest.export_customers(), st.export_customers());
    assert_eq!(service("x").load_state(&d.join("none.json"), None).unwrap(), StateFile::Missing);
}

#[test]
fn the_key_file_is_created_once_and_read_back() {
    let d = tempdir("keyfile");
    let f = d.join("state.key");
    let k = StateKey::from_file(&f).unwrap();
    let text = read(&f);
    assert_eq!(text.len(), 64);
    assert_eq!(StateKey::from_file(&f).unwrap().id(), k.id());
    assert_eq!(read(&f), text, "an existing key must never be replaced");
    std::fs::write(&f, "not hex").unwrap();
    assert!(StateKey::from_file(&f).is_err());
    // the key id names the key without revealing it
    assert_eq!(k.id().len(), 16);
    assert!(!text.contains(&k.id()));
}

/// The real binary: a sealed state that does not open stops the service before it listens,
/// and the file is left as it was (the minute's save would otherwise empty it).
#[tokio::test]
async fn the_service_will_not_start_on_a_state_file_it_cannot_open() {
    let d = tempdir("bin");
    let st = enrolled("harbor-financial").await;
    let p = d.join("state.json");
    st.save_state(&p, Some(&key(1))).unwrap();
    let before = read(&p);
    std::fs::write(d.join("wrong.key"), hex::encode([2u8; 32])).unwrap();
    std::fs::write(d.join("right.key"), hex::encode([1u8; 32])).unwrap();
    std::fs::write(d.join("api.key"), "dev-key").unwrap();
    let f = demo::fixture(demo::T0);
    std::fs::write(d.join("signing.key"), f.harbor_key.secret_hex_dev_only()).unwrap();
    let cmd = |key_file: &str| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sentinel-beacon-svc"));
        c.args(["--institution", "harbor-financial", "--key-file"])
            .arg(d.join("signing.key"))
            .arg("--api-key-file")
            .arg(d.join("api.key"))
            .arg("--state")
            .arg(&p)
            .arg("--state-key-file")
            .arg(d.join(key_file))
            .args(["--listen", "127.0.0.1:0"]);
        c
    };
    let out = cmd("wrong.key").output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("sealed under key"), "{err}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("listening"));
    assert_eq!(read(&p), before);

    // control: with the right key the same file opens and the service starts listening
    let mut child = cmd("right.key").stdout(std::process::Stdio::piped()).spawn().unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut stdout, &mut line).unwrap() == 0 || line.starts_with("listening on") {
            seen.push_str(&line);
            break;
        }
        seen.push_str(&line);
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(seen.contains("listening on"), "{seen}");
}
