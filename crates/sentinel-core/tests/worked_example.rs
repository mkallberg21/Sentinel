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
    let h2 = sentinel_core::eval::run(sentinel_core::eval::HOLDOUT2);
    eprintln!("holdout2: {}", serde_json::to_string(&h2).unwrap());
}

#[test]
fn inspection_memory_high_water() {
    // how much locked memory one inspection really uses (sizes the phone arena)
    let now = sentinel_core::demo::T0;
    let f = sentinel_core::demo::fixture(now);
    let mut s = sentinel_core::Sentinel::new(f.root.public(), &f.registry, now, sentinel_core::Mode::Balanced).unwrap();
    let mut max = 0u64;
    for line in sentinel_core::eval::LIBRARY.lines().chain(sentinel_core::eval::HOLDOUT.lines()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let o = s.receive(serde_json::to_vec(&v["item"]).unwrap(), now).unwrap();
        max = max.max(o.receipt.report.high_water);
    }
    eprintln!("max inspection high water: {max} bytes");
    assert!(max < 4 << 20);
}
