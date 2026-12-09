//! The worked example from the solution design, end to end.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

#[test]
fn worked_example_and_controls() {
    let checks = sentinel_core::demo::run();
    let failed: Vec<_> = checks.iter().filter(|c| !c.pass).collect();
    for c in &failed {
        eprintln!("FAIL {} {}: expected {} got {}", c.id, c.what, c.expected, c.actual);
    }
    assert!(failed.is_empty(), "{} of {} checks failed", failed.len(), checks.len());
    assert!(checks.len() >= 25);
}

#[test]
fn scam_library_rates() {
    // The main library was used to tune the rules, so these are regression floors, not
    // accuracy claims. The held-out set is reported, not asserted.
    let r = sentinel_core::eval::run(sentinel_core::eval::LIBRARY);
    eprintln!("library: {}", serde_json::to_string(&r).unwrap());
    assert!(r.catch_rate >= 0.95, "catch rate fell to {} (missed {:?})", r.catch_rate, r.missed_ids);
    assert!(r.false_alarm_rate <= 0.05, "false alarms rose to {} ({:?})", r.false_alarm_rate, r.false_alarm_ids);
    let h = sentinel_core::eval::run(sentinel_core::eval::HOLDOUT);
    eprintln!("holdout: {}", serde_json::to_string(&h).unwrap());
}
