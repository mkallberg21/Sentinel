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
