//! Two-way safe code through the engine: matches, refusals, and the emergency stop turning
//! the check off on the phone for good (docs/SAFE-CODE.md).

use sentinel_core::engine::SafeCodeCheck as C;
use sentinel_core::safecode::issue;
use sentinel_core::{demo, Mode, Sentinel};
use sentinel_trust::registry::SignedRegistry;
use sentinel_trust::sig::KeyPair;
use sentinel_trust::stop::SignedStop;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const HARBOR: &str = "harbor-financial";
const MEMBER: [u8; 32] = [0x42; 32];

fn registry_with_emergency_key(f: &demo::Fixture, emergency: &KeyPair) -> SignedRegistry {
    let mut body = f.registry.body.clone();
    body.serial += 1;
    body.institutions.iter_mut().find(|i| i.id == HARBOR).unwrap().emergency_keys = vec![emergency.public.clone()];
    SignedRegistry::sign(&f.root, body)
}

#[test]
fn a_code_from_the_institution_matches_and_nothing_else_does() {
    let f = demo::fixture(demo::T0);
    let mut phone = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    let t = demo::T0 + 600;
    let (code, _) = issue(&MEMBER, HARBOR, t);
    assert_eq!(phone.check_safe_code(HARBOR, &code, t), C::NotEnrolled);
    phone.enroll(HARBOR, MEMBER).unwrap();
    assert_eq!(phone.check_safe_code(HARBOR, &code, t + 5), C::Match);
    assert_eq!(phone.check_safe_code(HARBOR, &format!("{} {}", &code[..3], &code[3..]), t + 5), C::Match);
    assert_eq!(phone.check_safe_code(HARBOR, "12 34", t), C::NotACode);
    assert_eq!(phone.check_safe_code("no-such-bank", &code, t), C::UnknownInstitution);
    // the institution id is part of the code: Harbor's code vouches for no other institution
    let other = phone.panic_routes().into_iter().find(|r| r.id != HARBOR).expect("a second institution").id;
    phone.enroll(&other, MEMBER).unwrap();
    assert_eq!(phone.check_safe_code(&other, &code, t), C::NoMatch);
    // panic help: enrolled first, each with the registry's own number
    let p = phone.panic_routes();
    assert!(p.iter().take(2).all(|r| r.enrolled) && p.iter().skip(2).all(|r| !r.enrolled), "{p:?}");
    assert!(p.iter().all(|r| !r.phone.is_empty()));
    // forgetting the enrollment forgets the codes
    phone.unenroll(HARBOR);
    assert_eq!(phone.check_safe_code(HARBOR, &code, t), C::NotEnrolled);
}

#[test]
fn after_an_emergency_stop_the_phone_cannot_confirm_even_a_correct_code() {
    let f = demo::fixture(demo::T0);
    let emergency = KeyPair::generate();
    let reg = registry_with_emergency_key(&f, &emergency);
    let mut phone = Sentinel::new(f.root.public(), &reg, demo::T0, Mode::Balanced).unwrap();
    phone.enroll(HARBOR, MEMBER).unwrap();
    let t = demo::T0 + 600;
    // the attacker holds a copy of the member secrets, so their codes are "correct"
    let (code, _) = issue(&MEMBER, HARBOR, t);
    assert_eq!(phone.check_safe_code(HARBOR, &code, t), C::Match);

    // the institution's security team posts the stop; the phone gets it on its next download
    let stop = SignedStop::sign(&emergency, HARBOR, std::slice::from_ref(&f.harbor_key.public.id), t);
    phone.apply_stop(&stop).unwrap();
    assert_eq!(phone.check_safe_code(HARBOR, &code, t + 1), C::Stopped);

    // and it stays off after the phone restarts from its saved state
    let saved = phone.durable();
    let mut again = Sentinel::resume(f.root.public(), &reg, &saved, demo::T0, Mode::Balanced).unwrap();
    again.enroll(HARBOR, MEMBER).unwrap();
    assert_eq!(again.check_safe_code(HARBOR, &code, t + 2), C::Stopped);

    // recovery: a new registry release lists a new key and drops the stolen one. The old
    // (possibly copied) secret still never vouches for anyone; enrolling again does.
    let mut body = reg.body.clone();
    body.serial += 1;
    let fresh_key = KeyPair::generate();
    body.institutions.iter_mut().find(|i| i.id == HARBOR).unwrap().keys = vec![fresh_key.public.clone()];
    again.update_registry(&SignedRegistry::sign(&f.root, body), demo::T0).unwrap();
    assert_eq!(again.check_safe_code(HARBOR, &code, t + 3), C::Stopped, "old secret, new key: still stopped");
    let new_secret = [0x99; 32];
    again.enroll(HARBOR, new_secret).unwrap();
    let (new_code, _) = issue(&new_secret, HARBOR, t + 3);
    assert_eq!(again.check_safe_code(HARBOR, &new_code, t + 3), C::Match, "re-enrolled after the breach");
    // the saved state carries tags of stopped secrets, never the secrets
    let json = serde_json::to_string(&again.durable()).unwrap();
    assert!(!json.contains(&hex::encode(MEMBER)) && json.contains("stopped_secrets"), "{json}");
}
