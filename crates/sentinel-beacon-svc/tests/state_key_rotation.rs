//! Changing the key that seals the institution service's state file
//! (docs/BREACH-CONTAINMENT.md section 3.3): start once with the new key and the previous
//! one; the file is opened with the previous key and saved under the new one at once.

use sentinel_beacon_svc::sealed_state::{self, StateKey};
use sentinel_beacon_svc::{tenants, AppState, StateFile};
use sentinel_core::demo;
use sentinel_trust::sig::KeyPair;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn tempdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-rotate-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn service() -> AppState {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    AppState::new("harbor-financial", key, "unused", || demo::T0)
}

fn k(b: u8) -> StateKey {
    StateKey::from_bytes([b; 32])
}

/// A sealed state file under key `b` holding two members.
fn sealed_under(d: &Path, b: u8) -> (PathBuf, std::collections::HashMap<String, String>) {
    let st = service();
    st.import_customers(
        [("m-1".to_string(), hex::encode([0x11u8; 32])), ("m-2".to_string(), hex::encode([0x22u8; 32]))].into(),
    );
    let p = d.join("state.json");
    st.save_state(&p, Some(&k(b))).unwrap();
    (p, st.export_customers())
}

#[test]
fn rotating_reseals_under_the_new_key_and_the_old_key_no_longer_opens_it() {
    let d = tempdir("rotate");
    let (p, members) = sealed_under(&d, 1);
    let (st, found) = service().with_state_store_rotating(p.clone(), Some(k(2)), Some(k(1))).unwrap();
    assert_eq!(found, StateFile::Rotated);
    assert_eq!(st.export_customers(), members);
    let text = std::fs::read_to_string(&p).unwrap();
    assert_eq!(sealed_state::key_id_of(&text), Some(k(2).id()), "saved under the new key at once");
    assert!(sealed_state::open(&k(1), "harbor-financial", &text).is_err(), "the old key must not open it");
    // the next start needs only the new key; giving the previous one again is harmless
    assert_eq!(service().load_state(&p, Some(&k(2))).unwrap(), StateFile::Sealed);
    let (again, found) = service().with_state_store_rotating(p.clone(), Some(k(2)), Some(k(1))).unwrap();
    assert_eq!(found, StateFile::Sealed);
    assert_eq!(again.export_customers(), members);
}

#[test]
fn a_rotation_with_the_wrong_keys_is_refused_and_the_file_is_left_alone() {
    let d = tempdir("wrong");
    let (p, _) = sealed_under(&d, 1);
    let before = std::fs::read_to_string(&p).unwrap();
    // the file is under neither key
    let e = service().with_state_store_rotating(p.clone(), Some(k(2)), Some(k(3))).err().unwrap();
    assert!(e.contains("sealed under key"), "{e}");
    // previous and new are the same key
    let e = service().with_state_store_rotating(p.clone(), Some(k(1)), Some(k(1))).err().unwrap();
    assert!(e.contains("same as the state key"), "{e}");
    // a previous key with nothing to rotate to
    let e = service().with_state_store_rotating(p.clone(), None, Some(k(1))).err().unwrap();
    assert!(e.contains("needs a state key"), "{e}");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), before);
    // a previous key file that does not exist is never created
    let missing = d.join("old.key");
    assert!(StateKey::from_existing_file(&missing).is_err());
    assert!(!missing.exists());
}

/// The real binary: one start with both keys reseals and serves; then the new key alone.
#[test]
fn the_service_rotates_the_key_at_start() {
    let d = tempdir("bin");
    let (p, _) = sealed_under(&d, 1);
    std::fs::write(d.join("old.key"), hex::encode([1u8; 32])).unwrap();
    std::fs::write(d.join("new.key"), hex::encode([2u8; 32])).unwrap();
    std::fs::write(d.join("api.key"), "dev-key").unwrap();
    std::fs::write(d.join("signing.key"), demo::fixture(demo::T0).harbor_key.secret_hex_dev_only()).unwrap();
    let start = |extra: &[&str]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sentinel-beacon-svc"));
        c.args(["--institution", "harbor-financial", "--key-file"])
            .arg(d.join("signing.key"))
            .arg("--api-key-file")
            .arg(d.join("api.key"))
            .arg("--state")
            .arg(&p)
            .arg("--state-key-file")
            .arg(d.join("new.key"));
        for a in extra {
            c.arg(a);
        }
        c.args(["--listen", "127.0.0.1:0"]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut seen = String::new();
        loop {
            let mut line = String::new();
            let n = std::io::BufRead::read_line(&mut out, &mut line).unwrap();
            seen.push_str(&line);
            if n == 0 || line.starts_with("listening on") {
                break;
            }
        }
        let _ = child.kill();
        let o = child.wait_with_output().unwrap();
        (seen, String::from_utf8_lossy(&o.stderr).to_string())
    };
    let old = d.join("old.key").to_string_lossy().to_string();
    let (out, err) = start(&["--previous-state-key-file", &old]);
    assert!(out.contains("listening on"), "{out}{err}");
    assert!(err.contains("resealed under key") && err.contains("can now be destroyed"), "{err}");
    assert_eq!(sealed_state::key_id_of(&std::fs::read_to_string(&p).unwrap()), Some(k(2).id()));
    let (out, err) = start(&[]);
    assert!(out.contains("listening on"), "new key alone: {out}{err}");
}

#[test]
fn a_tenant_rotates_its_own_key() {
    let d = tempdir("tenant");
    for e in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("sandbox")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            std::fs::copy(&p, d.join(p.file_name().unwrap())).unwrap();
        }
    }
    let t = d.join("tenants.json");
    let mut cfg: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&t).unwrap()).unwrap();
    for c in cfg.iter_mut() {
        let id = c["id"].as_str().unwrap().to_string();
        c["state_file"] = json!(format!("{id}-state.json"));
        c["state_key_file"] = json!(format!("{id}-state.key"));
    }
    std::fs::write(&t, serde_json::to_string(&cfg).unwrap()).unwrap();
    let ts = tenants::load(&t, || 1_796_000_000).unwrap();
    ts[0].state.import_customers([("h-1".to_string(), hex::encode([9u8; 32]))].into());
    ts[0].state.persist().unwrap();
    drop(ts);

    // harbor moves its current key to old-state.key and gets a new one
    std::fs::rename(d.join("harbor-financial-state.key"), d.join("harbor-old-state.key")).unwrap();
    cfg[0]["previous_state_key_file"] = json!("harbor-old-state.key");
    std::fs::write(&t, serde_json::to_string(&cfg).unwrap()).unwrap();
    let ts = tenants::load(&t, || 1_796_000_000).unwrap();
    assert!(ts[0].state.export_customers().contains_key("h-1"));
    let new_id = StateKey::from_file(&d.join("harbor-financial-state.key")).unwrap().id();
    let text = std::fs::read_to_string(d.join("harbor-financial-state.json")).unwrap();
    assert_eq!(sealed_state::key_id_of(&text), Some(new_id));
    drop(ts);

    // a previous key that is another tenant's current key is refused
    cfg[0]["previous_state_key_file"] = json!("lakeside-cu-state.key");
    std::fs::write(&t, serde_json::to_string(&cfg).unwrap()).unwrap();
    let e = tenants::load(&t, || 1_796_000_000).err().unwrap();
    assert!(e.contains("used by another tenant"), "{e}");
    // a previous key without a state file
    cfg[0]["previous_state_key_file"] = json!("harbor-old-state.key");
    cfg[0].as_object_mut().unwrap().remove("state_file");
    cfg[0].as_object_mut().unwrap().remove("state_key_file");
    std::fs::write(&t, serde_json::to_string(&cfg).unwrap()).unwrap();
    let e = tenants::load(&t, || 1_796_000_000).err().unwrap();
    assert!(e.contains("previous_state_key_file without state_file"), "{e}");
}
