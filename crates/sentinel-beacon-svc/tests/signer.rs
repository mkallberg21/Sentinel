//! The service signs through any [`KeySigner`], not only a key in memory, and fails closed
//! when the signer fails (docs/BREACH-CONTAINMENT.md, "Signing key in an HSM").

mod common;

use axum::http::StatusCode;
use common::{accepted_on_phone, agent_pass, call, registry, registry_with_agent, service, service_with_agent, AGENT};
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

#[tokio::test]
async fn an_assistants_pass_signed_through_another_signer_is_accepted_and_a_failure_is_closed() {
    let agent = Remote(KeyPair::generate());
    let reg = registry_with_agent(&KeyPair::generate().public, Some(&agent.0.public));
    let inst = || -> Arc<dyn KeySigner> { Arc::new(Remote(KeyPair::generate())) };

    // no assistant configured: not found
    assert_eq!(agent_pass(&service(inst(), None), &reg).await, (StatusCode::NOT_FOUND, false));
    // the assistant's key in a signer of its own: accepted on the phone
    assert_eq!(
        agent_pass(&service_with_agent(inst(), AGENT, Arc::new(agent), None), &reg).await,
        (StatusCode::OK, true)
    );
    // control: an assistant key the registry does not list is refused on the phone
    let stranger = service_with_agent(inst(), AGENT, Arc::new(Remote(KeyPair::generate())), None);
    assert_eq!(agent_pass(&stranger, &reg).await, (StatusCode::OK, false));

    // the assistant's signer fails: 503, reported with no member data, nothing signed another way
    let d = std::env::temp_dir().join(format!("sentinel-agent-signer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let failing = service_with_agent(
        inst(),
        AGENT,
        Arc::new(Unreachable(KeyPair::generate().public)),
        Some(d.join("security.jsonl")),
    );
    assert_eq!(agent_pass(&failing, &reg).await, (StatusCode::SERVICE_UNAVAILABLE, false));
    let log = std::fs::read_to_string(d.join("security.jsonl")).unwrap();
    assert!(log.contains("signing_failed") && !log.contains("pat@example.com"), "{log}");
}
