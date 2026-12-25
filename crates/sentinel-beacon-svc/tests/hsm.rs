//! The institution's signing key in SoftHSM over PKCS#11 (Linux; needs softhsm2 and a token).
//! Run with:
//!   softhsm2-util --init-token --free --label sentinel-test --so-pin 0000 --pin 1234
//!   SENTINEL_TEST_SOFTHSM=1 cargo test -p sentinel-beacon-svc --features pkcs11 --test hsm
//! Skipped (passes with a note) unless SENTINEL_TEST_SOFTHSM=1. SoftHSM is a program, so
//! these tests show the code is right, not that any device protects a key.

#![cfg(feature = "pkcs11")]

mod common;

use common::{accepted_on_phone, agent_pass, registry, registry_with_agent, service, service_with_agent, AGENT};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use cryptoki::session::Session;
use sentinel_beacon_svc::hsm::{self, Pkcs11Config, Pkcs11Signer};
use sentinel_trust::sig::KeySigner;
use std::sync::Arc;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

/// The tests share one token in one process and take turns on it: SoftHSM 2.6 has been seen
/// to answer CKR_GENERAL_ERROR when several threads create token objects at once.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// For the tests that are not async (outside a runtime, so blocking is allowed).
fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    TURN.blocking_lock()
}

const P256_PARAMS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

fn module() -> Option<String> {
    if std::env::var("SENTINEL_TEST_SOFTHSM").as_deref() != Ok("1") {
        eprintln!("skipped: set SENTINEL_TEST_SOFTHSM=1 with a SoftHSM token 'sentinel-test' (PIN 1234)");
        return None;
    }
    let m = std::env::var("SENTINEL_PKCS11_MODULE").ok().or_else(|| {
        [
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/local/lib/softhsm/libsofthsm2.so",
        ]
        .iter()
        .find(|p| std::path::Path::new(p).exists())
        .map(|p| p.to_string())
    });
    Some(m.expect("libsofthsm2.so not found"))
}

fn cfg(module: &str) -> Pkcs11Config {
    Pkcs11Config { module: module.into(), token_label: "sentinel-test".into(), pin: "1234".into() }
}

/// A unique label per test run, so runs on one token do not collide.
fn label(tag: &str) -> String {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    format!("{tag}-{}-{n}", std::process::id())
}

/// A session of the test's own, to make keys the signer must refuse and to try reading one.
/// Through the signer's shared context: loading the module a second time in one process
/// breaks both users (seen as CKR_CRYPTOKI_NOT_INITIALIZED and a crash at exit).
fn raw_session(module: &str) -> Session {
    hsm::session(&cfg(module)).unwrap().1
}

#[tokio::test]
async fn beacons_links_and_passes_signed_in_the_hsm_are_accepted_on_the_phone() {
    let _turn = TURN.lock().await;
    let Some(m) = module() else { return };
    let l = label("inst");
    Pkcs11Signer::provision(&cfg(&m), &l).unwrap();
    let signer = Pkcs11Signer::open(&cfg(&m), &l).unwrap();
    let public = signer.public().clone();
    let reg = registry(&public);
    let app = service(Arc::new(signer), None);
    assert_eq!(accepted_on_phone(&app, &reg).await, 3, "beacon, enrollment link and Sender Pass");

    // an automated assistant whose pass key is in the HSM too
    let la = label("assistant");
    Pkcs11Signer::provision(&cfg(&m), &la).unwrap();
    let agent = Pkcs11Signer::open(&cfg(&m), &la).unwrap();
    let reg = registry_with_agent(&public, Some(agent.public()));
    let inst = Arc::new(Pkcs11Signer::open(&cfg(&m), &l).unwrap());
    let app = service_with_agent(inst, AGENT, Arc::new(agent), None);
    assert_eq!(agent_pass(&app, &reg).await, (axum::http::StatusCode::OK, true), "assistant pass signed in the HSM");
    // reopening the same label gives the same key
    assert_eq!(Pkcs11Signer::open(&cfg(&m), &l).unwrap().public().id, public.id);
    // a second provision of the label is refused, so a key is never silently replaced
    assert!(Pkcs11Signer::provision(&cfg(&m), &l).unwrap_err().contains("already exists"));
}

#[test]
fn the_private_key_cannot_be_read_out_of_the_token() {
    let _turn = turn();
    let Some(m) = module() else { return };
    let l = label("noread");
    Pkcs11Signer::provision(&cfg(&m), &l).unwrap();
    let s = raw_session(&m);
    let key = s
        .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Label(l.as_bytes().to_vec())])
        .unwrap()[0];
    let r = s.get_attributes(key, &[AttributeType::Value]);
    let leaked = matches!(&r, Ok(v) if v.iter().any(|a| matches!(a, Attribute::Value(b) if !b.is_empty())));
    assert!(!leaked, "the token gave out the private key: {r:?}");
}

#[test]
fn keys_that_could_leave_the_token_are_refused() {
    let _turn = turn();
    let Some(m) = module() else { return };
    let s = raw_session(&m);

    // made in the token but extractable
    let l = label("extractable");
    let public = [
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::EcParams(P256_PARAMS.to_vec()),
        Attribute::Label(l.as_bytes().to_vec()),
    ];
    let private = [
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(true),
        Attribute::Sign(true),
        Attribute::Label(l.as_bytes().to_vec()),
    ];
    s.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &private).unwrap();
    let e = Pkcs11Signer::open(&cfg(&m), &l).err().unwrap();
    assert!(e.contains("is extractable") && e.contains("refusing"), "{e}");

    // made outside and imported: sensitive and not extractable now, but not always
    let l = label("imported");
    let k = sentinel_trust::sig::KeyPair::generate();
    let scalar = hex::decode(k.secret_hex_dev_only()).unwrap();
    let point = {
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&hex::decode(&k.public.sec1).unwrap()).unwrap();
        let mut der = vec![0x04, 65];
        der.extend_from_slice(vk.to_sec1_point(false).as_bytes());
        der
    };
    s.create_object(&[
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(KeyType::EC),
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::EcParams(P256_PARAMS.to_vec()),
        Attribute::Value(scalar),
        Attribute::Label(l.as_bytes().to_vec()),
    ])
    .unwrap();
    s.create_object(&[
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(KeyType::EC),
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::EcParams(P256_PARAMS.to_vec()),
        Attribute::EcPoint(point),
        Attribute::Label(l.as_bytes().to_vec()),
    ])
    .unwrap();
    let e = Pkcs11Signer::open(&cfg(&m), &l).err().unwrap();
    assert!(e.contains("refusing") && (e.contains("once") || e.contains("always")), "{e}");

    // a label with no key (a wrong PIN is in the service test below)
    assert!(Pkcs11Signer::open(&cfg(&m), "no-such-key").err().unwrap().contains("no signing key"));
}

#[test]
fn the_service_provisions_and_signs_with_the_hsm_key() {
    let _turn = turn();
    let Some(m) = module() else { return };
    let l = label("bin");
    let d = std::env::temp_dir().join(format!("sentinel-hsm-bin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("api.key"), "dev-key").unwrap();
    std::fs::write(d.join("pin"), "1234\n").unwrap();
    let run = |extra: &[&str]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sentinel-beacon-svc"));
        c.args(["--institution", "harbor-financial", "--pkcs11-key", &l, "--api-key-file"])
            .arg(d.join("api.key"))
            .args(extra)
            .env("SENTINEL_PKCS11_MODULE", &m)
            .env("SENTINEL_PKCS11_TOKEN", "sentinel-test")
            .env("SENTINEL_PKCS11_PIN_FILE", d.join("pin"))
            .env_remove("SENTINEL_PKCS11_PIN");
        c
    };
    let la = format!("{l}-assistant");
    let agent_opt = format!("{AGENT}={la}");
    let out = run(&["--pkcs11-provision", "--agent-pkcs11-key", &agent_opt]).output().unwrap();
    let (so, se) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{so}{se}");
    assert!(so.contains("public key (list it in the registry)") && se.contains("created signing key"), "{so}{se}");
    assert!(
        so.contains(&format!("agent {AGENT} key")) && se.contains(&format!("created signing key '{la}'")),
        "{so}{se}"
    );
    // the key id as the provisioning run printed it; this process's view of the token may
    // not show a key another process just made, so the serving run below must match it
    let id = so
        .lines()
        .find_map(|l| l.split("signing key id ").nth(1))
        .map(|s| s.trim().to_string())
        .expect("key id printed");

    // serving: starts with the HSM key, and the key file option cannot be given as well
    let mut child = run(&["--listen", "127.0.0.1:0", "--agent-pkcs11-key", &agent_opt])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut r = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut r, &mut line).unwrap() == 0 || line.starts_with("listening on") {
            seen.push_str(&line);
            break;
        }
        seen.push_str(&line);
    }
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    assert!(seen.contains("listening on") && seen.contains(&id), "{seen}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("never extractable"));
    assert!(seen.contains(&format!("agent {AGENT} key")), "{seen}");
    let both = run(&["--key-file", "x.key"]).output().unwrap();
    assert!(!both.status.success());
    // the institution's own HSM key named as the assistant's is refused before listening
    let same = run(&["--listen", "127.0.0.1:0", "--agent-pkcs11-key", &format!("{AGENT}={l}")]).output().unwrap();
    assert!(!same.status.success());
    assert!(String::from_utf8_lossy(&same.stderr).contains("already the institution's"));

    // a wrong PIN stops the service before it listens
    std::fs::write(d.join("pin"), "9999").unwrap();
    let bad = run(&["--listen", "127.0.0.1:0"]).output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("C_Login"), "{}", String::from_utf8_lossy(&bad.stderr));
}
