//! Every crash the fuzzers ever found, replayed on the stable compiler (docs/ASSURANCE.md).
//!
//! `fuzz/regressions/<target>/<signature>` holds the minimized input for each distinct crash
//! (the triage step writes it). Each must now run without a panic. The fixture objects are
//! also replayed, as a smoke test that every target still accepts what it was built for.

use sentinel_fuzz::targets;
use std::path::Path;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

type Target = fn(&[u8]);

const TARGETS: &[(&str, Target)] = &[
    ("engine_item", targets::engine_item),
    ("engine_text", targets::engine_text),
    ("engine_surfaces", targets::engine_surfaces),
    ("mail_raw", targets::mail_raw),
    ("imap_server", targets::imap_server),
    ("links", targets::links),
    ("qr_image", targets::qr_image),
    ("registry", targets::registry),
    ("beacon_stop", targets::beacon_stop),
    ("sender_pass", targets::sender_pass),
    ("advisories", targets::advisories),
    ("guardian", targets::guardian),
    ("range_proof", targets::range_proof),
    ("ohttp", targets::ohttp),
];

#[test]
fn stored_crash_inputs_no_longer_crash() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions");
    let mut n = 0;
    for (name, f) in TARGETS {
        let Ok(dir) = std::fs::read_dir(root.join(name)) else { continue };
        for e in dir.flatten() {
            let data = std::fs::read(e.path()).unwrap();
            println!("replaying {name}/{}", e.file_name().to_string_lossy());
            f(&data);
            n += 1;
        }
    }
    println!("{n} stored crash inputs replayed");
}

#[test]
fn every_target_runs_its_fixture_objects() {
    let w = sentinel_fuzz::World::get();
    let j = |v: &dyn erased::Ser| v.bytes();
    targets::registry(&j(&w.fx.registry));
    targets::sender_pass(&j(&w.fx.pass));
    targets::advisories(&j(&w.fx.advisories));
    targets::range_proof(&j(&w.fx.proof));
    for e in &w.fx.envelopes {
        targets::guardian(&j(e));
    }
    let mut b = vec![0u8];
    b.extend(j(&w.fx.beacon));
    targets::beacon_stop(&b);
    let mut s = vec![1u8];
    s.extend(j(&w.fx.stop));
    targets::beacon_stop(&s);
    targets::links(w.fx.enroll_link.as_bytes());
    targets::engine_text(b"\x00+1 555 0199\x00Harbor Financial: card locked, call 555-0100");
    targets::engine_item(br#"{"channel":"sms","from":"+1 555 0199","body":"hi"}"#);
}

/// The fixture objects verify (a stale fixture would make every signed target shallow).
#[test]
fn fixture_objects_verify() {
    use sentinel_trust::pass::RecipientBinding;
    let w = sentinel_fuzz::World::get();
    let now = sentinel_fuzz::NOW;
    assert!(w.fx.beacon.verify(&w.registry).is_ok(), "beacon");
    assert!(w.fx.stop.verify(&w.registry).is_ok(), "stop notice");
    assert!(w.fx.advisories.verify(&w.registry, now, None).is_ok(), "advisories");
    let mut seen = std::collections::HashSet::new();
    let member = RecipientBinding::Enrolled(&sentinel_fuzz::MEMBER);
    assert!(w.fx.pass.verify(&w.registry, &[member], "email", now, &mut seen).is_ok(), "pass");
    assert!(sentinel_core::beacon::verify_enrollment_link(&w.fx.enroll_link, &w.registry, now).is_ok(), "link");
    assert!(sentinel_zk::verify(&sentinel_fuzz::zk_circuit(), &w.fx.proof, sentinel_fuzz::ZK_CONTEXT).is_ok(), "proof");
    let mut inbox = w.inbox();
    for e in &w.fx.envelopes {
        assert!(inbox.open(e).is_ok(), "guardian envelope");
    }
}

mod erased {
    pub trait Ser {
        fn bytes(&self) -> Vec<u8>;
    }
    impl<T: serde::Serialize> Ser for T {
        fn bytes(&self) -> Vec<u8> {
            serde_json::to_vec(self).unwrap()
        }
    }
}
