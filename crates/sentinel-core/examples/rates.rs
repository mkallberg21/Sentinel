//! Prints scam-library rates: caught, held, legitimate warned and held, per set.
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;
fn main() {
    for (n, lib) in [
        ("library", sentinel_core::eval::LIBRARY),
        ("holdout", sentinel_core::eval::HOLDOUT),
        ("holdout2", sentinel_core::eval::HOLDOUT2),
    ] {
        let r = sentinel_core::eval::run(lib);
        let v = serde_json::to_value(&r).unwrap();
        println!(
            "{n}: scams {} caught {} held {}; legitimate {} warned-or-held {} held {:?}",
            v["scams"], r.caught, r.scams_held, v["legit"], r.false_alarms, r.legit_held_ids
        );
        println!("  scams warned, not held: {:?}; missed: {:?}", r.scam_warned_ids, r.missed_ids);
    }
}
