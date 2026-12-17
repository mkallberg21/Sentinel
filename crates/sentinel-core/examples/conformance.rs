//! `cargo run -p sentinel-core --example conformance -- check crates/sentinel-core/testdata/conformance.json`
//! checks every case and prints a line per case; `generate <file>` writes a new suite (fresh
//! keys) and refuses to overwrite.

use sentinel_core::conformance::{answer, generate, Suite};

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["generate", out] => {
            if std::path::Path::new(out).exists() {
                eprintln!("{out} exists; the stored suite is a fixed vector and is not regenerated");
                std::process::exit(2);
            }
            let s = generate();
            std::fs::write(out, serde_json::to_string_pretty(&s).unwrap() + "\n").unwrap();
            println!("{} cases written to {out}", s.cases.len());
        }
        ["check", file] => {
            let s: Suite = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
            let mut bad = 0;
            for c in &s.cases {
                let got = answer(&s, c);
                let ok = got == c.expect;
                bad += usize::from(!ok);
                println!("{} {:<24} expect {:<20} got {}", if ok { "PASS" } else { "FAIL" }, c.id, c.expect, got);
            }
            println!("{} of {} cases conform", s.cases.len() - bad, s.cases.len());
            std::process::exit(i32::from(bad > 0));
        }
        _ => {
            eprintln!("usage: conformance generate <file> | check <file>");
            std::process::exit(2);
        }
    }
}
