//! Finding F-9: an item too big for the locked arena is held without inspection, and the
//! gate keeps working for the next item (it used to overflow and poison the gate).

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::engine::{max_item_bytes, EngineError};
use sentinel_core::{demo, Mode, Sentinel};

#[test]
fn an_oversized_item_is_held_and_the_gate_stays_usable() {
    // phone arena: 56 KB
    assert_eq!(max_item_bytes(56 << 10), ((56 << 10) - 4096) / 32);
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    let limit = s.max_item_bytes();
    let big = serde_json::json!({"channel": "sms", "from": "+1 202 555 0100", "body": "x".repeat(limit + 10)});
    match s.receive(serde_json::to_vec(&big).unwrap(), demo::T0 + 60) {
        Err(EngineError::TooLarge { bytes, limit: l }) => assert!(bytes > l && l == limit),
        other => panic!("expected TooLarge, got {other:?}"),
    }
    let small = serde_json::json!({"channel": "sms", "from": "+1 202 555 0100", "body": "See you at six"});
    let o = s.receive(serde_json::to_vec(&small).unwrap(), demo::T0 + 61).expect("gate still usable");
    assert!(o.receipt.report.verified);
    // the largest allowed item really fits: inspected and erased with read-back
    let body_len = limit - 80;
    let edge = serde_json::json!({"channel": "sms", "from": "+1 202 555 0100", "body": "Harbor Financial: statement ready. ".repeat(body_len / 35 + 1).chars().take(body_len).collect::<String>()});
    let raw = serde_json::to_vec(&edge).unwrap();
    assert!(raw.len() <= limit);
    let o = s.receive(raw, demo::T0 + 62).expect("fits");
    assert!(
        o.receipt.report.verified && (o.receipt.report.high_water as usize) < (o.receipt.report.arena_bytes as usize)
    );
}
