//! The service signs through any [`KeySigner`], not only a key in memory, and fails closed
//! when the signer fails (docs/BREACH-CONTAINMENT.md, "Signing key in an HSM").

mod common;

use axum::http::StatusCode;
use common::{accepted_on_phone, call, registry, service};
use sentinel_trust::sig::{KeyPair, KeySigner, PublicKey};
use serde_json::{json, Value};
use std::sync::Arc;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

/// A signer that is not a [`KeyPair`] (as an HSM is not): it holds one and signs through it.
struct Remote(KeyPair);
impl KeySigner for Remote {
    fn public(&self) -> &PublicKey {
        &self.0.public
    }
    fn try_sign(&self, msg: &[u8]) -> Result<String, String> {
        Ok(self.0.sign(msg))
    }
}

/// An HSM that has stopped answering.
struct Unreachable(PublicKey);
impl KeySigner for Unreachable {
    fn public(&self) -> &PublicKey {
        &self.0
    }
    fn try_sign(&self, _msg: &[u8]) -> Result<String, String> {
        Err("C_Sign: CKR_DEVICE_ERROR".into())
    }
}

#[tokio::test]
async fn beacon_link_and_pass_signed_through_another_signer_are_accepted_on_the_phone() {
    let k = Remote(KeyPair::generate());
    let reg = registry(&k.0.public);
    let app = service(Arc::new(k), None);
    assert_eq!(accepted_on_phone(&app, &reg).await, 3);
    // control: a registry listing another key accepts none of them
    let k2 = Remote(KeyPair::generate());
    let other = registry(&KeyPair::generate().public);
    assert_eq!(accepted_on_phone(&service(Arc::new(k2), None), &other).await, 0);
}

#[tokio::test]
async fn when_the_signer_fails_nothing_is_signed_nothing_is_stored_and_it_is_reported() {
    let d = std::env::temp_dir().join(format!("sentinel-signer-fail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let app = service(Arc::new(Unreachable(KeyPair::generate().public)), Some(d.join("security.jsonl")));

    let (s, _) = call(&app, "GET", "/v1/beacon", None, Value::Null).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "phones must get no beacon, so they show cannot confirm");
    let (s, v) = call(&app, "POST", "/v1/enroll", Some("desk-key"), json!({"customer_ref": "m-1"})).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(v.get("enrollment_uri").is_none());
    let (s, _) =
        call(&app, "POST", "/v1/pass", Some("dialer-key"), json!({"address": "m@example.com", "channel": "email"}))
            .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    // the failed enrollment stored no secret: unenroll finds nothing
    let (s, v) = call(&app, "POST", "/v1/unenroll", Some("desk-key"), json!({"customer_ref": "m-1"})).await;
    assert_eq!((s, v["removed"].clone()), (StatusCode::OK, json!(false)));

    let log = std::fs::read_to_string(d.join("security.jsonl")).unwrap();
    let events: Vec<Value> = log.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let failed: Vec<&str> =
        events.iter().filter(|e| e["event"] == "signing_failed").map(|e| e["route"].as_str().unwrap()).collect();
    assert_eq!(failed, ["contacts", "enroll", "pass"], "{log}");
    assert!(!log.contains("m-1") && !log.contains("m@example.com"), "no member data in security events");
}
