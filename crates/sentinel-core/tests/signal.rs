//! Sentinel Signal through the engine (docs/SENTINEL-SIGNAL.md): a scam seen on the phone
//! raises the signal its institution receives with a payment request, genuine contacts do
//! not, and the rates on the held-out scam library (synthetic) are printed for the docs.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::eval::{Case, HOLDOUT, HOLDOUT2};
use sentinel_core::signal::{self, Category, Level};
use sentinel_core::{demo, Mode, Sentinel};
use serde_json::json;

const NONCE: &str = "00112233445566778899aabbccddeeff";

fn engine(now: u64) -> (Sentinel, demo::Fixture) {
    let f = demo::fixture(now);
    let s = Sentinel::new(f.root.public(), &f.registry, now, Mode::Balanced).unwrap();
    (s, f)
}

#[test]
fn a_scam_on_the_phone_reaches_the_fraud_engine_as_high() {
    let now = demo::T0;
    let (mut s, _f) = engine(now);
    let k = [6u8; 32];
    s.enroll("harbor-financial", k).unwrap();
    // nothing seen yet
    let sig = s.signal("harbor-financial", NONCE, now).unwrap();
    assert_eq!(signal::check(&k, "harbor-financial", NONCE, &sig, now), Ok((Level::None, None)));
    // a spoofed "Harbor" text with pressure and an ask
    let item = json!({"channel": "sms", "from": "+1 555 0199",
        "body": "Harbor Financial: your account is locked. Reply with the code we sent to avoid closure today."});
    s.receive(serde_json::to_vec(&item).unwrap(), now + 10).unwrap();
    let sig = s.signal("harbor-financial", NONCE, now + 60).unwrap();
    let (level, cat) = signal::check(&k, "harbor-financial", NONCE, &sig, now + 61).unwrap();
    assert!(level >= Level::Elevated, "{level:?}");
    assert_eq!(cat, Some(Category::ImpersonationContact));
    // a proven Harbor call does not raise it on a fresh phone
    let (mut clean, _) = engine(now);
    clean.enroll("harbor-financial", k).unwrap();
    let call = json!({"channel": "call", "from": "+1 800 555 0142", "body": "", "evidence": {"stir": "A"}});
    clean.receive(serde_json::to_vec(&call).unwrap(), now).unwrap();
    assert_eq!(clean.signal_level(now + 1), (Level::None, None));
    // not enrolled with the audience: no signal at all
    assert!(s.signal("summit-card", NONCE, now).is_none());
    // the platform's yes or no for remote access during a call
    clean.note_remote_access_during_call(now + 5);
    assert_eq!(clean.signal_level(now + 6), (Level::High, Some(Category::RemoteAccessDuringCall)));
}

#[test]
fn rates_on_the_held_out_library() {
    let now = demo::T0;
    for (name, file) in [("holdout", HOLDOUT), ("holdout2", HOLDOUT2)] {
        let (mut scams, mut scams_raised, mut legit, mut legit_raised, mut legit_high) = (0, 0, 0, 0, 0);
        for line in file.lines().filter(|l| !l.trim().is_empty()) {
            let c: Case = serde_json::from_str(line).unwrap();
            let (mut s, _) = engine(now);
            s.receive(serde_json::to_vec(&c.item).unwrap(), now).unwrap();
            let (level, _) = s.signal_level(now + 1);
            if c.label == "scam" {
                scams += 1;
                scams_raised += (level >= Level::Elevated) as usize;
            } else {
                legit += 1;
                legit_raised += (level >= Level::Elevated) as usize;
                legit_high += (level == Level::High) as usize;
            }
        }
        eprintln!(
            "signal {name} (synthetic): scams raised {scams_raised}/{scams}, genuine raised {legit_raised}/{legit}, genuine high {legit_high}/{legit}"
        );
        assert!(scams > 0 && legit > 0);
    }
}
