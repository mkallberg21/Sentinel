#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;
use sentinel_erasure::Gate;
fn main() {
    let body: String = "Harbor Financial: your statement is ready. ".repeat(48).chars().take(2048).collect();
    let c: sentinel_core::Communication =
        serde_json::from_value(serde_json::json!({"channel": "sms", "from": "+1 202 555 0100", "body": body})).unwrap();
    let g = Gate::shared();
    let run = |name: &str, f: &dyn Fn()| {
        let r = g
            .inspect(vec![1u8], |_| {
                f();
            })
            .unwrap();
        println!("{name:>20}: high water {:>7} B, allocations {}", r.report.high_water, r.report.allocations);
    };
    let c2 = c.clone();
    run("parse json", &|| {
        let _x: sentinel_core::Communication = serde_json::from_slice(&serde_json::to_vec(&c2).unwrap()).unwrap();
    });
    run("text()", &|| {
        let _ = c.text();
    });
    run("model::score", &|| {
        let _ = sentinel_core::model::score(&c.text());
    });
    run("model::tokens", &|| {
        let _ = sentinel_core::model::tokens(&c.text());
    });
    run("stage::stages", &|| {
        let _ = sentinel_core::stage::stages(&c);
    });
}
