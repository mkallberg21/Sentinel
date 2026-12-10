//! The watchtower on a real excerpt of the public breach list (2026-12-10), plus one
//! synthetic breach at a registry institution (clearly not real) to exercise that path.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_trust::registry::Institution;
use sentinel_trust::sig::KeyPair;
use sentinel_watchtower::{run, Breach};

const EXCERPT: &str = include_str!("../testdata/hibp-2026-12-10-excerpt.json");
const STARTER: &str = include_str!("../../../registry/us-starter.json");
const NOW: u64 = 1_796_860_800; // 2026-12-10

fn institutions() -> Vec<Institution> {
    let v: serde_json::Value = serde_json::from_str(STARTER).unwrap();
    v["institutions"].as_array().unwrap().iter().map(|i| serde_json::from_value(i.clone()).unwrap()).collect()
}

#[test]
fn real_breach_list_gives_a_scam_text_wave_advisory_that_passes_the_gate() {
    let breaches: Vec<Breach> = serde_json::from_str(EXCERPT).unwrap();
    let key = KeyPair::generate();
    let (signed, report) = run(&breaches, &institutions(), &key, NOW, 30);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    // DoorDash (Dec 2026, 273M records with phone numbers) is the largest recent leak
    let wave = report.candidates.iter().find(|c| c.advisory.scope == "all").expect("wave advisory");
    assert_eq!(wave.breach, "DoorDash2026");
    assert!(wave.passed, "{:?}", wave.gate);
    assert!(
        report.candidates.iter().all(|c| !c.advisory.scope.starts_with("institution:")),
        "no registry institution was breached"
    );
    let s = signed.expect("published");
    assert_eq!(s.body.advisories.len(), report.published);
}

#[test]
fn a_breach_at_a_registry_institution_is_gated_and_published() {
    let synthetic = r#"[{"Name":"SyntheticChaseTest","Title":"Synthetic test entry (not a real breach)","Domain":"chase.com",
            "AddedDate":"2026-12-05T00:00:00Z","PwnCount":1000,"DataClasses":["Email addresses"],"IsVerified":true}]"#;
    let breaches: Vec<Breach> = serde_json::from_str(synthetic).unwrap();
    let (signed, report) = run(&breaches, &institutions(), &KeyPair::generate(), NOW, 30);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    let c = &report.candidates[0];
    assert_eq!(c.advisory.scope, "institution:chase");
    assert!(c.passed, "{:?}", c.gate);
    assert_eq!(signed.unwrap().body.advisories[0].scope, "institution:chase");
}

#[test]
fn old_unverified_and_fabricated_breaches_are_ignored() {
    let b = r#"[{"Name":"Old","Domain":"chase.com","AddedDate":"2025-01-01T00:00:00Z","IsVerified":true},
               {"Name":"Unverified","Domain":"chase.com","AddedDate":"2026-12-05T00:00:00Z","IsVerified":false},
               {"Name":"Fake","Domain":"chase.com","AddedDate":"2026-12-05T00:00:00Z","IsVerified":true,"IsFabricated":true}]"#;
    let breaches: Vec<Breach> = serde_json::from_str(b).unwrap();
    let (signed, report) = run(&breaches, &institutions(), &KeyPair::generate(), NOW, 30);
    assert!(signed.is_none() && report.candidates.is_empty());
}
