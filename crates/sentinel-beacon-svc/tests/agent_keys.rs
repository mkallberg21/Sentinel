//! Automated assistants' pass keys at start-up (docs/BREACH-CONTAINMENT.md, section 3.4):
//! the service refuses an assistant key that is also the institution's or another
//! assistant's, a repeated assistant id and a malformed option, before it listens.

use std::io::BufRead;
use std::path::Path;
use std::process::{Command, Stdio};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sentinel-agent-keys-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("api.key"), "dev-key").unwrap();
    d
}

fn svc(d: &Path, extra: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sentinel-beacon-svc"));
    c.args(["--institution", "harbor-financial", "--listen", "127.0.0.1:0", "--key-file"])
        .arg(d.join("inst.key"))
        .arg("--api-key-file")
        .arg(d.join("api.key"))
        .args(extra)
        .current_dir(d);
    c
}

/// Starts, reads stdout up to "listening on", stops it; returns what it printed.
fn starts(d: &Path, extra: &[&str]) -> String {
    let mut child = svc(d, extra).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut r = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap() == 0 {
            break;
        }
        seen.push_str(&line);
        if line.starts_with("listening on") {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(seen.contains("listening on"), "did not start: {seen}");
    seen
}

/// Runs to exit; it must fail before listening, with `why` on stderr.
fn refused(d: &Path, extra: &[&str], why: &str) {
    // a service that wrongly starts never exits: give it 20 s, then stop it and fail
    let mut child = svc(d, extra).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let t0 = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if t0.elapsed() > std::time::Duration::from_secs(20) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    let (so, se) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(t0.elapsed() < std::time::Duration::from_secs(20), "started and kept running: {so}{se}");
    assert!(!out.status.success(), "started: {so}{se}");
    assert!(!so.contains("listening on"), "{so}");
    assert!(se.contains(why), "wanted {why:?}, got {se}");
}

#[test]
fn assistant_keys_must_be_their_own() {
    let d = dir("own");
    // control: two assistants, each with a key of its own
    let out = starts(&d, &["--agent-key", "harbor-assistant=a1.key", "--agent-key", "harbor-bills=a2.key"]);
    assert!(out.contains("agent harbor-assistant key") && out.contains("agent harbor-bills key"), "{out}");
    let inst = std::fs::read(d.join("inst.key")).unwrap();
    assert_ne!(inst, std::fs::read(d.join("a1.key")).unwrap());

    // the institution's own key as an assistant's
    std::fs::write(d.join("same.key"), &inst).unwrap();
    refused(&d, &["--agent-key", "harbor-assistant=same.key"], "already the institution's or another agent's");
    // one key for two assistants
    refused(
        &d,
        &["--agent-key", "harbor-assistant=a1.key", "--agent-key", "harbor-bills=a1.key"],
        "already the institution's or another agent's",
    );
    // one assistant twice
    refused(
        &d,
        &["--agent-key", "harbor-assistant=a1.key", "--agent-key", "harbor-assistant=a2.key"],
        "more than once",
    );
    // malformed
    refused(&d, &["--agent-key", "harbor-assistant"], "wants AGENT_ID=FILE");
    refused(&d, &["--agent-key", "=a1.key"], "wants AGENT_ID=FILE");
}

#[cfg(not(feature = "pkcs11"))]
#[test]
fn an_hsm_assistant_key_needs_the_pkcs11_build() {
    let d = dir("nohsm");
    refused(&d, &["--agent-pkcs11-key", "harbor-assistant=assistant-key"], "pkcs11 feature");
    refused(&d, &["--pkcs11-provision"], "--pkcs11-provision needs");
}
