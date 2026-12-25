//! Device safety picks up remote-access tools from a signed registry release, through the
//! same engine object the apps use: a new tool is caught on desktop and listed for Android,
//! and a release signed by anyone else changes nothing.

use sentinel_ffi::SentinelEngine;
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{RegistryBody, RemoteTool, SignedRegistry, FORMAT};

fn release(root: &HybridKeyPair, serial: u64, now: u64, tools: Vec<RemoteTool>) -> String {
    let body = RegistryBody {
        format: FORMAT,
        serial,
        issued_at: now - 10,
        expires_at: now + 86_400,
        institutions: vec![],
        revoked: vec![],
        advisory_keys: vec![],
        min_app_versions: vec![],
        billing_keys: vec![],
        emergency_keys: vec![],
        remote_access: tools,
    };
    serde_json::to_string(&SignedRegistry::sign(root, body)).unwrap()
}

#[test]
fn registry_release_adds_remote_access_tools() {
    let now = 1_800_000_000;
    let root = HybridKeyPair::generate();
    let root_json = serde_json::to_string(&root.public()).unwrap();
    let newdesk = RemoteTool {
        name: "NewDesk".into(),
        android: vec!["com.newdesk.host".into()],
        desktop: vec!["newdesk-agent".into()],
    };
    let call = r#"{"platform":"windows","call_active":true,"processes":["newdesk-agent.exe"]}"#;
    let scam = |e: &SentinelEngine| {
        let r: serde_json::Value = serde_json::from_str(&e.shield_scan(call.into()).unwrap()).unwrap();
        r["scam_in_progress"] == true
    };

    let e = SentinelEngine::new(root_json.clone(), release(&root, 1, now, vec![]), "balanced".into(), now).unwrap();
    assert!(!scam(&e), "not known to the built-in list");
    assert!(!e.remote_access_android_ids().contains(&"com.newdesk.host".to_string()));
    // the built-in ids are always there
    assert!(e.remote_access_android_ids().contains(&"com.anydesk.anydeskandroid".to_string()));

    e.update_registry(release(&root, 2, now, vec![newdesk.clone()]), now).unwrap();
    assert!(scam(&e), "added by the signed release");
    assert!(e.remote_access_android_ids().contains(&"com.newdesk.host".to_string()));

    // a release signed by anyone else changes nothing
    let other = HybridKeyPair::generate();
    assert!(e.update_registry(release(&other, 3, now, vec![]), now).is_err());
    assert!(scam(&e));
}
