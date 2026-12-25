//! Minimum app versions reach the apps through the engine object they already hold: a
//! signed release naming a minimum makes older builds of that platform ask for an update,
//! the minimum itself and newer builds do not, other platforms are untouched, and a release
//! without a minimum (or one nobody trusted signed) asks nothing.

use sentinel_ffi::SentinelEngine;
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{MinAppVersion, RegistryBody, SignedRegistry, FORMAT};

fn release(root: &HybridKeyPair, now: u64, mins: Vec<MinAppVersion>) -> String {
    let body = RegistryBody {
        format: FORMAT,
        serial: 1,
        issued_at: now - 10,
        expires_at: now + 86_400,
        institutions: vec![],
        revoked: vec![],
        advisory_keys: vec![],
        min_app_versions: mins,
        billing_keys: vec![],
        emergency_keys: vec![],
        remote_access: vec![],
    };
    serde_json::to_string(&SignedRegistry::sign(root, body)).unwrap()
}

#[test]
fn a_signed_minimum_asks_older_builds_to_update() {
    let now = 1_800_000_000;
    let root = HybridKeyPair::generate();
    let root_json = serde_json::to_string(&root.public()).unwrap();
    let mins = vec![
        MinAppVersion { platform: "android".into(), build: 12 },
        MinAppVersion { platform: "desktop".into(), build: 3 },
    ];
    let e = SentinelEngine::new(root_json.clone(), release(&root, now, mins.clone()), "balanced".into(), now).unwrap();
    assert!(e.update_required("android".into(), 11));
    assert!(!e.update_required("android".into(), 12));
    assert!(!e.update_required("android".into(), 13));
    assert!(e.update_required("desktop".into(), 2));
    assert!(!e.update_required("ios".into(), 0), "no minimum for iPhone in this release");

    let none = SentinelEngine::new(root_json.clone(), release(&root, now, vec![]), "balanced".into(), now).unwrap();
    assert!(!none.update_required("android".into(), 0));

    // a release signed by anyone else is refused outright, so it cannot force updates
    let other = HybridKeyPair::generate();
    assert!(SentinelEngine::new(root_json, release(&other, now, mins), "balanced".into(), now).is_err());
}
