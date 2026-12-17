//! The stored conformance suite (crates/sentinel-core/testdata/conformance.json) gives the same answers on this
//! implementation, and covers every kind and the refusal codes it claims to.

use sentinel_core::conformance::{generate, mismatches, Kind, Suite};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn stored() -> Suite {
    serde_json::from_str(include_str!("../testdata/conformance.json")).unwrap()
}

#[test]
fn the_stored_suite_conforms() {
    let s = stored();
    assert_eq!(mismatches(&s), vec![]);
    for k in [Kind::Registry, Kind::Pass, Kind::Beacon, Kind::Stop] {
        let n = s.cases.iter().filter(|c| c.kind == k).count();
        assert!(n >= 5, "{k:?}: {n} cases");
        assert!(s.cases.iter().any(|c| c.kind == k && c.expect == "ok"), "{k:?} has no accepted control");
    }
    let mut ids: Vec<_> = s.cases.iter().map(|c| &c.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), s.cases.len(), "case ids are unique");
    for code in [
        "bad-signature",
        "stale",
        "expired",
        "not-yet-valid",
        "malformed",
        "replayed",
        "wrong-recipient",
        "unknown-signer",
        "revoked-key",
        "unknown-institution",
    ] {
        assert!(s.cases.iter().any(|c| c.expect == code), "no case for {code}");
    }
}

#[test]
fn a_fresh_suite_conforms_too() {
    // the generator and the checker agree with fresh keys, so the stored file is not a fluke
    assert_eq!(mismatches(&generate()), vec![]);
}

#[test]
fn a_wrong_answer_is_reported() {
    let mut s = stored();
    let c = s.cases.iter_mut().find(|c| c.id == "pass-replayed").unwrap();
    c.seen.clear();
    let m = mismatches(&s);
    assert_eq!(m, vec![("pass-replayed".into(), "replayed".into(), "ok".into())]);
}
