//! Worst-case locked-arena use per input byte over many sizes and kinds of text; sets
//! `engine::ARENA_PER_INPUT_BYTE` (finding F-9).
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;
use sentinel_core::{demo, Mode, Sentinel};

fn main() {
    let f = demo::fixture(demo::T0);
    let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
    let kinds = [
        "Harbor Financial: your statement is ready. ",
        "URGENT call 1-800-555-0142 now or visit http://harbor-financial-secure.top/login?id=99 $450 ",
        "hi mom its me, new phone, can u send $200 via zelle asap, gift card ok too. ",
        "Ünïcödé façade naïve café résumé, Straße 12, 東京 ",
        "a b c d e f g h i j k l m n o p q r s t u v w x y z 1 2 3 ",
        "5551234567 2025550143 8005550199 3125550111 ",
        "a.co b.io c.me d.to x.ly ",
        "http://a.top/ http://b.top/ http://c.top/ ",
        "a@b.co c@d.io e@f.me ",
        "$1 $2 $3 $4 $5 ",
        "a1.co 5551234567 b@c.io $9 Harbor: x ",
        "UNIQUE_HOSTS",
        "UNIQUE_NUMBERS",
        "UNIQUE_WORDS",
    ];
    let unique = |kind: &str, n: usize| -> String {
        let mut out = String::new();
        let mut i = 0u64;
        while out.len() < n {
            match kind {
                "UNIQUE_HOSTS" => out.push_str(&format!("x{i}.co ")),
                "UNIQUE_NUMBERS" => out.push_str(&format!("{} ", 2_000_000_000u64 + i * 7919)),
                _ => out.push_str(&format!("w{i} ")),
            }
            i += 1;
        }
        out.truncate(n);
        out
    };
    let mut worst = (0.0f64, 0usize, 0usize);
    let mut per_kind = vec![0.0f64; kinds.len()];
    for (k, unit) in kinds.iter().enumerate() {
        let mut n = 16;
        while n <= 40_000 {
            let body: String = if unit.starts_with("UNIQUE") {
                unique(unit, n)
            } else {
                unit.repeat(n / unit.len() + 1).chars().take(n).collect()
            };
            for channel in ["sms", "email"] {
                let item = serde_json::json!({"channel": channel, "from": "+1 202 555 0100", "subject": if channel == "email" { "Account notice" } else { "" }, "body": body});
                let raw = serde_json::to_vec(&item).unwrap();
                let len = raw.len();
                match s.receive(raw, demo::T0 + 60) {
                    Ok(o) => {
                        let hw = o.receipt.report.high_water as usize;
                        let per = hw.saturating_sub(4096) as f64 / len as f64;
                        per_kind[k] = per_kind[k].max(per);
                        if per > worst.0 {
                            worst = (per, len, k);
                        }
                    }
                    Err(e) => println!("{len} B: {e}"),
                }
            }
            n = n * 9 / 8 + 7;
        }
    }
    for (k, w) in per_kind.iter().enumerate() {
        println!("kind {k}: {w:.2}");
    }
    println!(
        "worst: {:.2} locked bytes per input byte beyond 4096 (item of {} B, text kind {})",
        worst.0, worst.1, worst.2
    );
}
