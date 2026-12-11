//! Locked-arena bytes used per text size (high-water mark from the erasure receipt).
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;
fn main() {
    let f = sentinel_core::demo::fixture(sentinel_core::demo::T0);
    let mut s = sentinel_core::Sentinel::new(
        f.root.public(),
        &f.registry,
        sentinel_core::demo::T0,
        sentinel_core::Mode::Balanced,
    )
    .unwrap();
    for kb in [0usize, 1, 2, 4, 8, 16, 32] {
        let body: String = "Harbor Financial: your statement is ready. "
            .repeat(kb * 1024 / 43 + 1)
            .chars()
            .take(kb.max(1) * 1024 / if kb == 0 { 8 } else { 1 })
            .collect();
        let item = serde_json::json!({"channel": "sms", "from": "+1 202 555 0100", "body": body});
        let o = s.receive(serde_json::to_vec(&item).unwrap(), sentinel_core::demo::T0 + 60).unwrap();
        println!(
            "text {:>6} B: arena high water {:>8} B, allocations {}",
            body.len(),
            o.receipt.report.high_water,
            o.receipt.report.allocations
        );
    }
}
