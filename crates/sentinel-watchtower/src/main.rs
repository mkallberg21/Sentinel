//! sentinel-watchtower --breaches https://haveibeenpwned.com/api/v3/breaches \
//!   --registry registry/us-starter.json --key-file advisory.key --out advisories.json --report report.json
//!
//! Exit 0: ran (published or nothing to publish). Exit 3: some candidates failed the gate
//! and need a person (see the report).

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use clap::Parser;
use sentinel_trust::registry::Institution;
use sentinel_trust::sig::KeyPair;
use sentinel_watchtower::Breach;
use std::io::Read;

#[derive(Parser)]
#[command(name = "sentinel-watchtower")]
struct Args {
    /// Breach list: a URL or a file (Have I Been Pwned's /api/v3/breaches format).
    #[arg(long)]
    breaches: String,
    /// Registry source with an `institutions` list (registry/us-starter.json).
    #[arg(long)]
    registry: String,
    /// Advisory signing key (hex secret). Created when missing with --create-key.
    #[arg(long)]
    key_file: String,
    #[arg(long)]
    create_key: bool,
    #[arg(long)]
    out: String,
    #[arg(long)]
    report: String,
    #[arg(long, default_value_t = 30)]
    window_days: u64,
    /// Run as of this time (seconds since 1970) instead of now, for tests.
    #[arg(long)]
    now: Option<u64>,
}

fn main() {
    let a = Args::parse();
    let raw = if a.breaches.starts_with("https://") {
        let r = ureq::get(&a.breaches).set("user-agent", "Sentinel-Watchtower").call().expect("fetch breach list");
        let mut s = String::new();
        r.into_reader().take(50 << 20).read_to_string(&mut s).expect("read breach list");
        s
    } else {
        std::fs::read_to_string(&a.breaches).expect("read breach file")
    };
    let breaches: Vec<Breach> = serde_json::from_str(&raw).expect("breach list JSON");
    let reg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&a.registry).expect("read registry")).expect("registry JSON");
    let institutions: Vec<Institution> = reg["institutions"]
        .as_array()
        .expect("institutions")
        .iter()
        .map(|i| serde_json::from_value(i.clone()).expect("institution"))
        .collect();
    let key = match std::fs::read_to_string(&a.key_file) {
        Ok(h) => KeyPair::from_secret_hex(h.trim()).expect("key file"),
        Err(_) if a.create_key => {
            let k = KeyPair::generate();
            std::fs::write(&a.key_file, k.secret_hex_dev_only()).expect("write key file");
            k
        }
        Err(e) => panic!("key file: {e}"),
    };
    let now = a.now.unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    });
    let (signed, report) = sentinel_watchtower::run(&breaches, &institutions, &key, now, a.window_days);
    std::fs::write(&a.report, serde_json::to_string_pretty(&report).unwrap()).expect("write report");
    match &signed {
        Some(s) => std::fs::write(&a.out, serde_json::to_string_pretty(s).unwrap()).expect("write advisories"),
        None => {
            let _ = std::fs::remove_file(&a.out);
        }
    }
    println!(
        "{} breaches, {} recent, {} candidate advisories, {} published (key {})",
        report.checked_breaches,
        report.recent_breaches.len(),
        report.candidates.len(),
        report.published,
        key.public.id
    );
    for c in &report.candidates {
        println!(
            "  {} {} ({}): {}",
            if c.passed { "PUBLISH" } else { "REVIEW " },
            c.advisory.scope,
            c.breach,
            c.gate.join("; ")
        );
    }
    if report.candidates.iter().any(|c| !c.passed) {
        std::process::exit(3);
    }
}
