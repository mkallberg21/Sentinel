//! Threat desk cases (docs/THREAT-DESK.md): every file in `testdata/threat-desk/` is a set of
//! scam-library cases written for one new public threat, with legitimate controls. They are
//! regression tests from the day they are merged:
//!
//! * a legitimate control is never held (quarantined, blocked or held);
//! * a scam is flagged (warned about or held), unless its id starts with `gap-`, which marks
//!   a case the engine is known not to catch yet (listed in the file's draft PR).

use sentinel_core::eval;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

#[test]
fn every_threat_desk_case_holds() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/threat-desk");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("testdata/threat-desk")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no threat desk cases");
    let mut problems = vec![];
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let r = eval::run(&text);
        let name = f.file_name().unwrap().to_string_lossy();
        assert!(r.scams > 0 && r.legit > 0, "{name}: needs at least one scam and one legitimate control");
        for id in &r.legit_held_ids {
            problems.push(format!("{name}: legitimate control {id} is held"));
        }
        for id in r.missed_ids.iter().filter(|id| !id.starts_with("gap-")) {
            problems.push(format!("{name}: scam {id} is not flagged"));
        }
        eprintln!(
            "{name}: {} of {} scams flagged ({} held), {} of {} controls flagged",
            r.caught, r.scams, r.scams_held, r.false_alarms, r.legit
        );
    }
    assert!(problems.is_empty(), "{problems:#?}");
}
