//! How the engine handles one threat desk case file (docs/THREAT-DESK.md):
//! `cargo run -p sentinel-core --example threat_cases -- crates/sentinel-core/testdata/threat-desk/<file>.jsonl`
//! prints each case's decision and reasons, then the catch and false-alarm counts.

use sentinel_core::eval::{self, Case};
use sentinel_core::{demo, Mode, Sentinel};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn main() {
    let path = std::env::args().nth(1).expect("usage: threat_cases <file.jsonl>");
    let text = std::fs::read_to_string(&path).expect("read the case file");
    let now = demo::T0;
    let f = demo::fixture(now);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let c: Case = serde_json::from_str(line).expect("case");
        let mut s = Sentinel::new(f.root.public(), &f.registry, now, Mode::Balanced).expect("engine");
        let o = s.receive(serde_json::to_vec(&c.item).unwrap(), now).expect("settled");
        println!(
            "{:<6} {:<28} {:?} contradictions {:?} cautions {:?}",
            c.label, c.id, o.decision, o.contradictions, o.cautions
        );
    }
    let r = eval::run(&text);
    println!(
        "scams flagged {} of {} (held {}); legitimate flagged {} of {}, held {}",
        r.caught,
        r.scams,
        r.scams_held,
        r.false_alarms,
        r.legit,
        r.legit_held_ids.len()
    );
}
