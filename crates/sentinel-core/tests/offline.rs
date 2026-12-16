//! Independent resilience (docs/RESILIENCE.md): with the Sentinel service, the relay and any
//! enterprise security vendor unreachable, every protection keeps working, and anything that
//! cannot be checked fails toward a warning, never toward "verified".
//!
//! Nothing in these tests opens a network connection: the engine never makes one. What the
//! network would bring (a newer registry, beacons, advisories, intel) is simply absent.

use sentinel_core::beacon::{BeaconPublisher, BeaconResult};
use sentinel_core::engine::{Decision, EngineError};
use sentinel_core::origin::Tier;
use sentinel_core::verify::CallerResult;
use sentinel_core::{demo, Channel, Communication, Mode, Sentinel};
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::registry::SignedRegistry;
use sentinel_trust::sig::KeyPair;
use sentinel_trust::Reason;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-financial";
const MEMBER: [u8; 32] = [7; 32];
const HARBOR_NUMBER: &str = "+1 800 555 0142";

fn item(channel: Channel, from: &str, body: &str) -> Communication {
    serde_json::from_value(serde_json::json!({"channel": channel, "from": from, "body": body})).unwrap()
}

fn send(s: &mut Sentinel, c: &Communication, t: u64) -> sentinel_core::engine::Outcome {
    s.receive(serde_json::to_vec(c).unwrap(), t).expect("checked")
}

fn genuine_email() -> Communication {
    let mut e = item(Channel::Email, "alerts@harborfinancial.example", "Your statement is ready in the app.");
    e.subject = "Harbor Financial statement".into();
    e.evidence.dkim_domain = Some("harborfinancial.example".into());
    e.evidence.dmarc_pass = true;
    e
}

/// A day after the registry expired, with no way to fetch a newer one.
fn expired_phone(f: &demo::Fixture) -> (Sentinel, u64) {
    let after = f.registry.body.expires_at + 86_400;
    let mut s = Sentinel::new(f.root.public(), &f.registry, after, Mode::Balanced).expect("starts while expired");
    s.enroll(HARBOR, MEMBER).unwrap();
    (s, after)
}

#[test]
fn with_no_service_at_all_on_device_protection_is_unchanged() {
    // a fresh engine that has never reached any service: no beacons, advisories or intel
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    s.enroll(HARBOR, MEMBER).unwrap();
    let t = demo::T0 + 60;
    let spoof =
        item(Channel::Sms, "+1 555 0199", "Harbor Financial: card locked, verify at https://harbor-unlock.example/pay");
    assert_eq!(send(&mut s, &spoof, t).decision, Decision::Quarantine, "claim versus proof needs no network");
    let o = send(&mut s, &genuine_email(), t + 1);
    assert_eq!(o.decision, Decision::DeliverVerified, "DKIM proof comes with the message, not from a service");
    // a call claiming Harbor with no beacon: cannot confirm, never confirmed
    let (check, o) = s.verify_caller(HARBOR_NUMBER, "Harbor", t + 2).unwrap();
    assert_eq!(o.beacon, Some(BeaconResult::Unavailable));
    assert_eq!(check.result, CallerResult::CannotConfirm);
    assert!(check.headline.contains("could not get their latest call record"), "{}", check.headline);
    // a spoof from another number is still named as not theirs without any beacon
    let (check, _) = s.verify_caller("+1 555 0123", "Harbor Financial", t + 3).unwrap();
    assert_ne!(check.result, CallerResult::Confirmed);
}

#[test]
fn an_expired_registry_still_protects_and_never_vouches() {
    let f = demo::fixture(demo::T0);
    let (mut s, now) = expired_phone(&f);
    assert!(s.registry_expired(now));

    // proof from the message itself (DKIM) is not trusted against a stale list
    let o = send(&mut s, &genuine_email(), now);
    assert_eq!((o.tier, o.decision), (Tier::Unproven, Decision::Warn));
    assert!(o.proofs.is_empty());

    // a genuine Sender Pass is not trusted either: its key may have been revoked since
    let mut passed =
        item(Channel::Email, "notices@harbor-mail.example", "Harbor Financial: your new card has shipped.");
    passed.to = "pat@example.com".into();
    passed.evidence.sender_pass =
        Some(SenderPass::issue(&f.harbor_key, HARBOR, &RecipientBinding::Enrolled(&MEMBER), "email", now));
    let o = send(&mut s, &passed, now + 1);
    assert_ne!(o.decision, Decision::DeliverVerified);
    assert!(o.proofs.is_empty());

    // a beacon that would confirm the call: cannot confirm instead
    let mut harbor =
        BeaconPublisher::new(HARBOR, KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap());
    harbor.record(&MEMBER, Channel::Call, HARBOR_NUMBER, now + 2);
    s.add_beacon(&harbor.publish(now + 2)).unwrap();
    let (check, o) = s.verify_caller(HARBOR_NUMBER, "Harbor", now + 3).unwrap();
    assert_eq!(o.beacon, Some(BeaconResult::Unavailable));
    assert_eq!(check.result, CallerResult::CannotConfirm);

    // scams are stopped exactly as on a current registry
    let spoof =
        item(Channel::Sms, "+1 555 0199", "Harbor Financial: card locked, verify at https://harbor-unlock.example/pay");
    assert_eq!(send(&mut s, &spoof, now + 4).decision, Decision::Quarantine);
    let plain = item(Channel::Sms, "+1 555 0178", "Practice moved to 6, bring water");
    assert_eq!(send(&mut s, &plain, now + 5).decision, Decision::Deliver, "control: a personal text is untouched");
}

#[test]
fn the_same_items_on_a_current_registry_are_verified() {
    // control for the test above: the difference is only the registry's expiry
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    s.enroll(HARBOR, MEMBER).unwrap();
    assert!(!s.registry_expired(demo::T0));
    let t = demo::T0 + 60;
    assert_eq!(send(&mut s, &genuine_email(), t).decision, Decision::DeliverVerified);
    let mut harbor =
        BeaconPublisher::new(HARBOR, KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap());
    harbor.record(&MEMBER, Channel::Call, HARBOR_NUMBER, t);
    s.add_beacon(&harbor.publish(t)).unwrap();
    let (check, _) = s.verify_caller(HARBOR_NUMBER, "Harbor", t + 1).unwrap();
    assert_eq!(check.result, CallerResult::Confirmed);
}

#[test]
fn only_expiry_is_tolerated_at_start_up() {
    let f = demo::fixture(demo::T0);
    let after = f.registry.body.expires_at + 86_400;
    // a tampered registry is refused whether or not it has expired
    let mut tampered = f.registry.clone();
    tampered.body.institutions[0].numbers.push("+1 555 0100".into());
    let err = |r: Result<Sentinel, EngineError>| match r {
        Err(EngineError::Registry(reason)) => reason,
        Err(e) => panic!("unexpected {e:?}"),
        Ok(_) => panic!("accepted"),
    };
    assert_eq!(err(Sentinel::new(f.root.public(), &tampered, after, Mode::Balanced)), Reason::BadSignature);
    // a registry signed by another root
    let other = demo::fixture(demo::T0);
    assert_eq!(err(Sentinel::new(f.root.public(), &other.registry, after, Mode::Balanced)), Reason::BadSignature);
    // a rollback to an older release is refused at restart even when everything has expired
    let mut newer_body = f.registry.body.clone();
    newer_body.serial = 5;
    let newer = SignedRegistry::sign(&f.root, newer_body);
    let s = Sentinel::new(f.root.public(), &newer, demo::T0, Mode::Balanced).unwrap();
    let saved = s.durable();
    drop(s);
    assert_eq!(err(Sentinel::resume(f.root.public(), &f.registry, &saved, after, Mode::Balanced)), Reason::Stale);
    // and the newer one resumes, expired, in fail-safe mode
    let s = Sentinel::resume(f.root.public(), &newer, &saved, after, Mode::Balanced).unwrap();
    assert!(s.registry_expired(after));
    // not yet valid is still refused (a clock far in the past)
    assert_eq!(err(Sentinel::new(f.root.public(), &f.registry, 0, Mode::Balanced)), Reason::NotYetValid);
}

#[test]
fn a_newer_registry_ends_fail_safe_mode_and_an_expired_one_does_not_replace_it() {
    let f = demo::fixture(demo::T0);
    let (mut s, now) = expired_phone(&f);
    // an equally expired newer release is refused as an update (it would not help)
    let mut stale_body = f.registry.body.clone();
    stale_body.serial = 2;
    assert_eq!(s.update_registry(&SignedRegistry::sign(&f.root, stale_body), now).unwrap_err(), Reason::Expired);
    // a current release, once the service is reachable again, restores verification
    let mut fresh = f.registry.body.clone();
    fresh.serial = 3;
    fresh.issued_at = now - 60;
    fresh.expires_at = now + 90 * 86_400;
    s.update_registry(&SignedRegistry::sign(&f.root, fresh), now).unwrap();
    assert!(!s.registry_expired(now));
    assert_eq!(send(&mut s, &genuine_email(), now + 1).decision, Decision::DeliverVerified);
}
