//! Signed registry releases with the CLI: keygen, sign the real US starter list, verify as
//! a device would, refuse an edited release, refuse to overwrite a root key.

use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sentinel")).args(args).output().unwrap();
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

#[test]
fn release_cycle() {
    let d = std::env::temp_dir().join(format!("sentinel-release-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = |n: &str| d.join(n).to_string_lossy().to_string();
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../../registry/us-starter.json");
    assert!(run(&["registry", "keygen", "--out", &p("root.key")]).0);
    let (ok, out) = run(&[
        "registry",
        "sign",
        "--root-key",
        &p("root.key"),
        "--source",
        src,
        "--serial",
        "3",
        "--out",
        &p("reg.json"),
    ]);
    assert!(ok, "{out}");
    let (ok, out) = run(&["registry", "verify", "--root", &p("root.key.pub.json"), &p("reg.json")]);
    let n = serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(src).unwrap()).unwrap()["institutions"]
        .as_array()
        .unwrap()
        .len();
    assert!(ok && out.contains(&format!("serial 3, {n} institutions")), "{out}");
    let edited = std::fs::read_to_string(p("reg.json")).unwrap().replace("\"name\": \"Chase\"", "\"name\": \"Chaze\"");
    std::fs::write(p("edited.json"), edited).unwrap();
    let (ok, out) = run(&["registry", "verify", "--root", &p("root.key.pub.json"), &p("edited.json")]);
    assert!(!ok && out.contains("BadSignature"), "{out}");
    assert!(!run(&["registry", "keygen", "--out", &p("root.key")]).0, "root key not overwritten");

    // a release can add remote-access tools for device safety; a badly formed one is refused
    let mut s: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(src).unwrap()).unwrap();
    s["remote_access"] =
        serde_json::json!([{"name": "NewDesk", "android": ["com.newdesk.host"], "desktop": ["newdesk-agent"]}]);
    std::fs::write(p("src-ra.json"), s.to_string()).unwrap();
    let sign = |source: &str, out: &str| {
        run(&["registry", "sign", "--root-key", &p("root.key"), "--source", source, "--serial", "4", "--out", out])
    };
    let (ok, out) = sign(&p("src-ra.json"), &p("reg-ra.json"));
    assert!(ok && out.contains("and 1 added remote-access tools"), "{out}");
    assert!(run(&["registry", "verify", "--root", &p("root.key.pub.json"), &p("reg-ra.json")]).0);
    s["remote_access"] = serde_json::json!([{"name": "Bad", "desktop": ["Bad Tool.exe"]}]);
    std::fs::write(p("src-bad.json"), s.to_string()).unwrap();
    let (ok, out) = sign(&p("src-bad.json"), &p("reg-bad.json"));
    assert!(!ok && out.contains("Malformed"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}
