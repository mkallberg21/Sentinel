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
