//! Lookalike watch: finds newly registered web addresses that copy a brand's name, before
//! scam ads send anyone there.
//!
//! Sources:
//! - newly registered domains: the free daily list published by whoisds.com (a sample of
//!   each day's registrations, not all of them);
//! - certificate transparency: every HTTPS certificate is logged publicly, and a scam store
//!   needs one; crt.sh is searched for each brand name (`--crtsh`).
//!
//! Each address goes through the same lookalike rule the devices use; only strong matches
//! are listed (the brand's name next to a shop word, on a throwaway domain, or one typo
//! away), because a listed site is stopped even from a plain link. The output file is
//! loaded by `sentinel-relay-svc --watch-file` and published to devices as fingerprints; it
//! is also the list to send to the brands' takedown teams.
//!
//!   sentinel-watch --days 3 --crtsh --out watch.json
//!
//! An entry stays listed for 90 days after it was first seen.

use clap::Parser;
use sentinel_core::shop::{brand_lookalike, host_of, registrable, BRANDS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "sentinel-watch", about = "Find newly registered brand lookalike addresses")]
struct Args {
    /// Days of newly registered domain lists to read (0 to skip).
    #[arg(long, default_value_t = 2)]
    days: u32,
    /// Also search certificate transparency (crt.sh) for each brand name.
    #[arg(long)]
    crtsh: bool,
    /// Read domains from a local file (one per line) instead of downloading.
    #[arg(long)]
    domains_file: Option<String>,
    /// Output file; existing entries are kept and merged.
    #[arg(long, default_value = "watch.json")]
    out: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    domain: String,
    brand: String,
    source: String,
    first_seen: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct WatchFile {
    generated_at: u64,
    entries: Vec<Entry>,
}

const KEEP_SECS: u64 = 90 * 86_400;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(90)).build()
}

fn date(days_ago: u32) -> String {
    let t = now() - days_ago as u64 * 86_400;
    let z = (t / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn b64(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                o.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

/// One day's newly registered domains from whoisds (a zip holding domain-names.txt).
fn nrd(days_ago: u32) -> Result<Vec<String>, String> {
    let url = format!(
        "https://www.whoisds.com/whois-database/newly-registered-domains/{}/nrd",
        b64(&format!("{}.zip", date(days_ago)))
    );
    let mut buf = vec![];
    agent()
        .get(&url)
        .call()
        .map_err(|e| e.to_string())?
        .into_reader()
        .take(50_000_000)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(buf)).map_err(|e| e.to_string())?;
    let mut f = z.by_index(0).map_err(|e| e.to_string())?;
    let mut t = String::new();
    f.read_to_string(&mut t).map_err(|e| e.to_string())?;
    Ok(t.split_whitespace().map(str::to_string).collect())
}

/// Names on certificates matching a brand token, from crt.sh.
fn crtsh(token: &str) -> Result<Vec<String>, String> {
    let url = format!("https://crt.sh/?q=%25{token}%25&output=json&exclude=expired");
    let body = agent().get(&url).call().map_err(|e| e.to_string())?.into_string().map_err(|e| e.to_string())?;
    let v: Vec<serde_json::Value> = serde_json::from_str(&body).map_err(|e| e.to_string())?;
    Ok(v.iter()
        .filter_map(|c| c["name_value"].as_str())
        .flat_map(|n| n.lines().map(|l| l.trim().trim_start_matches("*.").to_ascii_lowercase()).collect::<Vec<_>>())
        .collect())
}

fn main() {
    let a = Args::parse();
    let t = now();
    let mut file: WatchFile =
        std::fs::read_to_string(&a.out).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut by: BTreeMap<String, Entry> =
        file.entries.drain(..).filter(|e| e.first_seen + KEEP_SECS > t).map(|e| (e.domain.clone(), e)).collect();
    let before = by.len();
    let mut scanned = 0usize;
    let mut consider = |d: &str, source: &str, by: &mut BTreeMap<String, Entry>| {
        scanned += 1;
        let Some(host) = host_of(d) else { return };
        if let Some(b) = brand_lookalike(&host) {
            let site = registrable(&host);
            by.entry(site.clone()).or_insert(Entry {
                domain: site,
                brand: b.name.into(),
                source: source.into(),
                first_seen: t,
            });
        }
    };
    if let Some(p) = &a.domains_file {
        let text = std::fs::read_to_string(p).expect("domains file");
        for d in text.split_whitespace() {
            consider(d, "file", &mut by);
        }
    }
    for day in 1..=a.days {
        match nrd(day) {
            Ok(list) => {
                eprintln!("newly registered {}: {} domains", date(day), list.len());
                for d in &list {
                    consider(d, "new-registration", &mut by);
                }
            }
            Err(e) => eprintln!("newly registered {}: not available ({e})", date(day)),
        }
    }
    if a.crtsh {
        for b in BRANDS {
            for tok in b.tokens {
                match crtsh(tok) {
                    Ok(names) => {
                        for n in &names {
                            consider(n, "certificate", &mut by);
                        }
                    }
                    Err(e) => eprintln!("crt.sh {tok}: {e}"),
                }
                std::thread::sleep(Duration::from_secs(2)); // be polite to a free service
            }
        }
    }
    file.generated_at = t;
    file.entries = by.into_values().collect();
    std::fs::write(&a.out, serde_json::to_string_pretty(&file).unwrap()).expect("write output");
    println!(
        "scanned {scanned} addresses; {} lookalikes listed ({} new)",
        file.entries.len(),
        file.entries.len().saturating_sub(before)
    );
    for e in file.entries.iter().filter(|e| e.first_seen == t) {
        println!("  {} copies {} ({})", e.domain, e.brand, e.source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helpers() {
        assert_eq!(b64("2026-12-08.zip"), "MjAyNi0xMi0wOC56aXA=");
        assert_eq!(date(0).len(), 10);
    }
}
