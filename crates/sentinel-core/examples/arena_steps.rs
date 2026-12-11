//! Cumulative locked-arena use of the inspection steps for one 2 KB text, in the order
//! `engine::analyze` runs them (finding F-9).
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;
use sentinel_core::{demo, item::Communication};
use sentinel_erasure::Gate;

fn main() {
    let unit = std::env::args().nth(1).unwrap_or("Harbor Financial: your statement is ready. ".into());
    let body: String = if unit == "UNIQUE_HOSTS" {
        (0..400).map(|i| format!("x{i}.co ")).collect::<String>().chars().take(2048).collect()
    } else {
        unit.repeat(2048 / unit.len() + 1).chars().take(2048).collect()
    };
    let raw =
        serde_json::to_vec(&serde_json::json!({"channel": "sms", "from": "+1 202 555 0100", "body": body})).unwrap();
    let f = demo::fixture(demo::T0);
    let reg = f.registry.verify(&f.root.public(), demo::T0, None).unwrap();
    let g = Gate::shared();
    for upto in 0..=5 {
        let reg = &reg;
        let r = g
            .inspect(raw.clone(), move |bytes| {
                let c: Communication = serde_json::from_slice(bytes).unwrap();
                if upto >= 1 {
                    std::hint::black_box(sentinel_core::stage::stages(&c));
                }
                if upto >= 2 {
                    std::hint::black_box(sentinel_core::model::score(&c.text()));
                }
                if upto >= 3 {
                    let enrolled = |_: &str| None;
                    let seen = std::collections::HashSet::new();
                    std::hint::black_box(sentinel_core::origin::proven_identity(reg, &c, &enrolled, demo::T0, &seen));
                }
                if upto >= 4 {
                    std::hint::black_box(sentinel_core::origin::asserted_identity(reg, &c));
                }
                if upto >= 5 {
                    std::hint::black_box(sentinel_core::item::link_hosts(&c.body));
                    std::hint::black_box(sentinel_core::item::phone_numbers(&c.body));
                }
            })
            .unwrap();
        let step =
            ["parse", "+stages", "+model score", "+proven identity", "+asserted identity", "+links and numbers"][upto];
        println!("{step:>20}: high water {:>6} B, allocations {}", r.report.high_water, r.report.allocations);
    }
}
