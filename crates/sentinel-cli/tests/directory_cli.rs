//! A company directory signed and checked with the CLI, the way an IT team would: key, sign,
//! verify against the public registry; an entry posing as a public institution is left out;
//! a directory for another tenant or signed by another key is refused.

use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sentinel")).args(args).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

#[test]
fn directory_cycle() {
    let d = std::env::temp_dir().join(format!("sentinel-directory-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = |n: &str| d.join(n).to_string_lossy().to_string();
    let ok = |args: &[&str]| {
        let (ok, out) = run(args);
        assert!(ok, "{args:?}: {out}");
        out
    };
    let starter = concat!(env!("CARGO_MANIFEST_DIR"), "/../../registry/us-starter.json");
    ok(&["registry", "keygen", "--out", &p("root.key")]);
    ok(&[
        "registry",
        "sign",
        "--root-key",
        &p("root.key"),
        "--source",
        starter,
        "--serial",
        "1",
        "--out",
        &p("registry.json"),
    ]);
    ok(&["directory", "keygen", "--out", &p("acme.key")]);
    ok(&["directory", "keygen", "--out", &p("other.key")]);
    let route = r#"{"phone": "+1 555 0100", "url": "https://intranet.acme.example/help"}"#;
    let src = format!(
        r#"{{"tenant": "acme", "company": "Acme",
            "entries": [
              {{"id": "it-help-desk", "name": "IT Help Desk", "role": "help-desk", "numbers": ["+1 555 0100"], "safe_route": {route}}},
              {{"id": "jane-doe", "name": "Jane Doe", "role": "executive", "addresses": ["jane.doe@acme.example"], "safe_route": {route}}},
              {{"id": "fake-bank", "name": "Chase", "role": "vendor", "domains": ["vendor.example"], "safe_route": {route}}}
            ],
            "policy": {{"payment_threshold_cents": 500000, "hardware_key_required": true, "fresh_claim_at_sign_in": false, "report_period": "monthly"}}}}"#
    );
    std::fs::write(p("source.json"), src).unwrap();
    ok(&[
        "directory",
        "sign",
        "--key",
        &p("acme.key"),
        "--source",
        &p("source.json"),
        "--serial",
        "1",
        "--out",
        &p("acme.json"),
    ]);
    let verify = |key: &str, tenant: &str| {
        run(&[
            "directory",
            "verify",
            "--key",
            &p(key),
            "--tenant",
            tenant,
            "--root",
            &p("root.key.pub.json"),
            "--registry",
            &p("registry.json"),
            &p("acme.json"),
        ])
    };
    let (good, out) = verify("acme.key.pub.json", "acme");
    assert!(good && out.contains("valid: acme serial 1, 2 entries"), "{out}");
    assert!(out.contains("left out: fake-bank (claims-institution-name)"), "{out}");
    let (wrong_key, out) = verify("other.key.pub.json", "acme");
    assert!(!wrong_key && out.contains("BadSignature"), "{out}");
    let (wrong_tenant, out) = verify("acme.key.pub.json", "globex");
    assert!(!wrong_tenant && out.contains("WrongRecipient"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn directory_admin_add_remove_and_emergency_stop() {
    let d = std::env::temp_dir().join(format!("sentinel-directory-admin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = |n: &str| d.join(n).to_string_lossy().to_string();
    let ok = |args: &[&str]| {
        let (ok, out) = run(args);
        assert!(ok, "{args:?}: {out}");
        out
    };
    let starter = concat!(env!("CARGO_MANIFEST_DIR"), "/../../registry/us-starter.json");
    ok(&["registry", "keygen", "--out", &p("root.key")]);
    ok(&[
        "registry",
        "sign",
        "--root-key",
        &p("root.key"),
        "--source",
        starter,
        "--serial",
        "1",
        "--out",
        &p("registry.json"),
    ]);
    ok(&["directory", "keygen", "--out", &p("acme.key")]);
    ok(&["directory", "emergency-keygen", "--out", &p("stop.key")]);
    let (again, out) = run(&["directory", "emergency-keygen", "--out", &p("stop.key")]);
    assert!(!again && out.contains("not overwriting"), "{out}");
    let emergency = std::fs::read_to_string(p("stop.key.pub.json")).unwrap();
    let route = r#"{"phone": "+1 555 0100", "url": "https://intranet.acme.example/help"}"#;
    std::fs::write(
        p("source.json"),
        format!(r#"{{"tenant": "acme", "company": "Acme", "entries": [], "emergency_keys": [{emergency}]}}"#),
    )
    .unwrap();

    // add, refuse a duplicate, replace, refuse a malformed entry, remove
    let help = format!(
        r#"{{"id": "it-help-desk", "name": "IT Help Desk", "role": "help-desk", "numbers": ["+1 555 0100"], "safe_route": {route}}}"#
    );
    let out = ok(&["directory", "add", "--source", &p("source.json"), "--entry", &help]);
    assert!(out.contains("added it-help-desk") && out.contains("1 entries"), "{out}");
    let (dup, out) = run(&["directory", "add", "--source", &p("source.json"), "--entry", &help]);
    assert!(!dup && out.contains("--replace"), "{out}");
    let help2 = help.replace("IT Help Desk", "IT Service Desk");
    ok(&["directory", "add", "--source", &p("source.json"), "--entry", &help2, "--replace"]);
    let (bad, out) = run(&[
        "directory",
        "add",
        "--source",
        &p("source.json"),
        "--entry",
        r#"{"id": "x", "name": "X", "role": "wizard"}"#,
    ]);
    assert!(!bad && out.contains("entry:"), "{out}");
    let cfo = format!(
        r#"{{"id": "jane-doe", "name": "Jane Doe", "role": "executive", "addresses": ["jane.doe@acme.example"], "safe_route": {route}}}"#
    );
    ok(&["directory", "add", "--source", &p("source.json"), "--entry", &cfo]);
    let out = ok(&["directory", "remove", "--source", &p("source.json"), "--id", "jane-doe"]);
    assert!(out.contains("removed jane-doe") && out.contains("1 entries"), "{out}");
    let (gone, _) = run(&["directory", "remove", "--source", &p("source.json"), "--id", "jane-doe"]);
    assert!(!gone);
    let src = std::fs::read_to_string(p("source.json")).unwrap();
    assert!(src.contains("IT Service Desk") && !src.contains("jane-doe"), "{src}");

    // sign, then stop a key: verify shows the stop applied; a stop by another key is refused
    ok(&[
        "directory",
        "sign",
        "--key",
        &p("acme.key"),
        "--source",
        &p("source.json"),
        "--serial",
        "1",
        "--out",
        &p("acme.json"),
    ]);
    let device_key = "ab".repeat(32);
    let out = ok(&[
        "directory",
        "stop",
        "--emergency-key",
        &p("stop.key"),
        "--tenant",
        "acme",
        "--revoke",
        &device_key,
        "--out",
        &p("stop.json"),
    ]);
    assert!(out.contains("revoking 1 key(s)"), "{out}");
    let verify = |stop: &str| {
        run(&[
            "directory",
            "verify",
            "--key",
            &p("acme.key.pub.json"),
            "--tenant",
            "acme",
            "--root",
            &p("root.key.pub.json"),
            "--registry",
            &p("registry.json"),
            &p("acme.json"),
            "--stop",
            stop,
        ])
    };
    let (good, out) = verify(&p("stop.json"));
    assert!(
        good && out.contains("valid: acme serial 1, 1 entries") && out.contains("stop applied: 1 key(s) revoked"),
        "{out}"
    );
    ok(&["directory", "emergency-keygen", "--out", &p("rogue.key")]);
    ok(&[
        "directory",
        "stop",
        "--emergency-key",
        &p("rogue.key"),
        "--tenant",
        "acme",
        "--revoke",
        &device_key,
        "--out",
        &p("rogue.json"),
    ]);
    let (rogue, out) = verify(&p("rogue.json"));
    assert!(!rogue && out.contains("refused: UnknownSigner"), "{out}");
    let (badid, out) = run(&[
        "directory",
        "stop",
        "--emergency-key",
        &p("stop.key"),
        "--tenant",
        "acme",
        "--revoke",
        "not-a-key",
        "--out",
        &p("x.json"),
    ]);
    assert!(!badid && out.contains("64 lower-case hex"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
