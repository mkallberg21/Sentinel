//! A federated registry release cycle with the CLI, the way three operators would run it:
//! signer keys, a log key, witnesses, a policy; two signers sign, the log publishes a bundle,
//! a device-style check accepts it; one signature is not enough; a later release is checked
//! against the earlier bundle's checkpoint.

use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sentinel")).args(args).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

#[test]
fn federated_release_cycle() {
    let d = std::env::temp_dir().join(format!("sentinel-federated-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = |n: &str| d.join(n).to_string_lossy().to_string();
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../../registry/us-starter.json");
    let ok = |args: &[&str]| {
        let (ok, out) = run(args);
        assert!(ok, "{args:?}: {out}");
        out
    };
    for s in ["k6", "operator", "council"] {
        ok(&["registry", "keygen", "--out", &p(&format!("{s}.key"))]);
    }
    for k in ["log", "w1", "w2", "w3"] {
        ok(&["registry", "log-keygen", "--out", &p(&format!("{k}.key"))]);
    }
    let origin = "registry.sentinel.example/log";
    ok(&[
        "registry",
        "policy",
        "--signer",
        &p("k6.key.pub.json"),
        "--signer",
        &p("operator.key.pub.json"),
        "--signer",
        &p("council.key.pub.json"),
        "--log-key",
        &p("log.key.pub.json"),
        "--origin",
        origin,
        "--witness",
        &p("w1.key.pub.json"),
        "--witness",
        &p("w2.key.pub.json"),
        "--witness",
        &p("w3.key.pub.json"),
        "--out",
        &p("policy.json"),
    ]);
    // a policy where one signer decides is refused
    let (bad, out) = run(&[
        "registry",
        "policy",
        "--signer",
        &p("k6.key.pub.json"),
        "--threshold",
        "1",
        "--log-key",
        &p("log.key.pub.json"),
        "--origin",
        origin,
        "--witness",
        &p("w1.key.pub.json"),
        "--out",
        &p("weak.json"),
    ]);
    assert!(!bad && out.contains("refused"), "{out}");

    let publish = |release: &str, out: &str| {
        ok(&[
            "registry",
            "publish",
            "--log",
            &p("log.jsonl"),
            "--log-key",
            &p("log.key"),
            "--origin",
            origin,
            "--witness-key",
            &p("w1.key"),
            "--witness-key",
            &p("w2.key"),
            "--release",
            &p(release),
            "--out",
            &p(out),
        ])
    };
    ok(&["registry", "quorum-start", "--source", src, "--serial", "10", "--out", &p("r10.json")]);
    ok(&["registry", "quorum-sign", "--key", &p("k6.key"), "--release", &p("r10.json")]);
    // one signature: logged, but a device refuses it
    publish("r10.json", "lone.json");
    let (refused, out) = run(&["registry", "verify-federated", "--policy", &p("policy.json"), &p("lone.json")]);
    assert!(!refused && out.contains("Quorum"), "{out}");
    // the same signer twice is refused at signing
    let (twice, out) = run(&["registry", "quorum-sign", "--key", &p("k6.key"), "--release", &p("r10.json")]);
    assert!(!twice && out.contains("already"), "{out}");
    ok(&["registry", "quorum-sign", "--key", &p("council.key"), "--release", &p("r10.json")]);
    publish("r10.json", "b10.json");
    let out = ok(&["registry", "verify-federated", "--policy", &p("policy.json"), &p("b10.json")]);
    assert!(out.contains("valid: serial 10") && out.contains("2 signers") && out.contains("log size 2"), "{out}");

    // the next release, checked against the checkpoint a device kept from b10
    ok(&["registry", "quorum-start", "--source", src, "--serial", "11", "--out", &p("r11.json")]);
    ok(&["registry", "quorum-sign", "--key", &p("operator.key"), "--release", &p("r11.json")]);
    ok(&["registry", "quorum-sign", "--key", &p("council.key"), "--release", &p("r11.json")]);
    publish("r11.json", "b11.json");
    let out =
        ok(&["registry", "verify-federated", "--policy", &p("policy.json"), "--since", &p("b10.json"), &p("b11.json")]);
    assert!(out.contains("valid: serial 11") && out.contains("log size 3"), "{out}");
    // and the older one is refused against the newer checkpoint
    let (back, out) = run(&[
        "registry",
        "verify-federated",
        "--policy",
        &p("policy.json"),
        "--since",
        &p("b11.json"),
        &p("b10.json"),
    ]);
    assert!(!back, "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
