//! Real reported scam texts that impersonate institutions in the US starter registry, through
//! the engine with that registry, as a phone would see them from an unknown number.
//!
//! cargo run --release -p sentinel-core --example real_impersonation -- us-registry.tsv registry/us-starter.json [published|restored] [dev|held-out|all]
//!
//! Data: IMC 2025 smishing dataset (Agarwal, Papasavva, Suarez-Tangil and Vasek, "Fishing for
//! Smishing", ACM IMC 2025, doi:10.1145/3730567.3764431; CC BY 4.0), selected by
//! scripts/model/prepare_imc25.py (institution<TAB>text). Never used to train or tune.
//!
//! The researchers replaced links, numbers and other details with placeholders such as
//! `<URL>` and `<PHONE_NUMBER>`. Two readings:
//! - `published` (default): the text exactly as published, placeholders left in. Link and
//!   number signals are lost, so this is the lower bound.
//! - `restored`: every `<URL>` becomes a link on a neutral host that is not the institution's
//!   (`https://l<n>.net/a`, no look-alike wording), `<PHONE_NUMBER>` an unregistered US number,
//!   `<DATE_TIME>` "today", other placeholders removed. Closer to what a phone receives, but the
//!   link and number are ours, not the scammer's: label it modeled.
//!
//! Split: a hash of each text puts it in a development half or a held-out half. Rule changes
//! may be made only by looking at the development half; the held-out half is reported and
//! never looked into, so its rate is the estimate.
//!
//! With SENTINEL_TRACE set, prints one line per text to stderr (line, decision, claim, stages;
//! never the text). Prints one JSON report: per institution, how many were recognised as a claim to be that
//! institution, flagged (warned or held) and held.
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::eval::{flagged, held};
use sentinel_core::{Mode, Sentinel};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{Institution, RegistryBody, SignedRegistry};
use std::collections::BTreeMap;

#[derive(Default, serde::Serialize)]
struct Row {
    texts: usize,
    recognised_as_this_institution: usize,
    flagged: usize,
    held: usize,
    missed_lines: Vec<usize>,
}

fn restore(t: &str, i: usize) -> String {
    let mut out = String::new();
    let mut rest = t;
    let mut n = 0;
    while let Some(a) = rest.find('<') {
        let Some(b) = rest[a..].find('>') else { break };
        let tag = &rest[a + 1..a + b];
        if !tag.chars().all(|c| c.is_ascii_uppercase() || c == '_') || tag.is_empty() {
            out.push_str(&rest[..a + 1]);
            rest = &rest[a + 1..];
            continue;
        }
        out.push_str(&rest[..a]);
        n += 1;
        match tag {
            "URL" => out.push_str(&format!("https://l{i}x{n}.net/a")),
            "PHONE_NUMBER" => out.push_str(&format!("(213) 555-0{:03}", (i * 7 + n) % 1000)),
            "DATE_TIME" => out.push_str("today"),
            _ => {}
        }
        rest = &rest[a + b + 1..];
    }
    out.push_str(rest);
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let data = args.next().expect("path to the prepared TSV");
    let reg_path = args.next().unwrap_or("registry/us-starter.json".into());
    let reading = args.next().unwrap_or("published".into());
    assert!(reading == "published" || reading == "restored", "reading is published or restored");
    let part = args.next().unwrap_or("all".into());
    assert!(["dev", "held-out", "all"].contains(&part.as_str()), "part is dev, held-out or all");
    // Who the text is from. `number` (default): an ordinary US number for every text, as in
    // earlier reports. `dataset`: the sender type the dataset records (an email address for
    // "email", a sender name for "alphanumeric", a US number for "phone number"); texts with
    // no recorded type get a US number. `dataset-low`: the same, but texts with no recorded
    // type get a sender name, which no sender-number rule can contradict (a lower bound).
    let senders = args.next().unwrap_or("number".into());
    assert!(
        ["number", "dataset", "dataset-low"].contains(&senders.as_str()),
        "senders is number, dataset or dataset-low"
    );
    let src: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&reg_path).expect("registry")).unwrap();
    let institutions: Vec<Institution> = src["institutions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| serde_json::from_value(i.clone()).expect("institution"))
        .collect();
    // the engine reports the claimed institution by its display name
    let names: BTreeMap<String, String> = institutions.iter().map(|i| (i.id.clone(), i.name.clone())).collect();
    let now = sentinel_core::demo::T0;
    let root = HybridKeyPair::generate();
    let registry = SignedRegistry::sign(
        &root,
        RegistryBody {
            format: sentinel_trust::registry::FORMAT,
            serial: 1,
            issued_at: now - 86_400,
            expires_at: now + 30 * 86_400,
            institutions,
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        },
    );
    let text = std::fs::read_to_string(&data).expect("data");
    let mut rows: BTreeMap<String, Row> = BTreeMap::new();
    let mut decisions: BTreeMap<String, usize> = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let mut cols = line.splitn(3, '\t');
        let (Some(inst), Some(body)) = (cols.next(), cols.next()) else { continue };
        let kind = cols.next().unwrap_or("").trim();
        let dev = fnv1a32(body.as_bytes()).is_multiple_of(2);
        if (part == "dev" && !dev) || (part == "held-out" && dev) {
            continue;
        }
        let body = if reading == "restored" { restore(body, i) } else { body.to_string() };
        let mut s = Sentinel::new(root.public(), &registry, now, Mode::Balanced).expect("engine");
        let number = format!("+1 213 555 {:04}", i % 10_000);
        let from = match (senders.as_str(), kind) {
            ("number", _) | (_, "phone number") => number,
            (_, "email") => format!("msg{i}@mail.example"),
            (_, "alphanumeric") => "INFO".to_string(),
            ("dataset", _) => number,
            _ => "INFO".to_string(),
        };
        let item = serde_json::json!({"channel": "sms", "from": from, "body": body});
        let row = rows.entry(inst.to_string()).or_default();
        row.texts += 1;
        match s.receive(serde_json::to_vec(&item).unwrap(), now) {
            Ok(o) => {
                if std::env::var_os("SENTINEL_TRACE").is_some() {
                    eprintln!(
                        "{}	{inst}	{:?}	{:?}	{:?}	stages {:?}",
                        i + 1,
                        o.decision,
                        o.institution,
                        o.claim_basis,
                        o.stages
                    );
                }
                if o.institution.is_some() && o.institution.as_ref() == names.get(inst) {
                    row.recognised_as_this_institution += 1;
                }
                *decisions.entry(format!("{:?}", o.decision)).or_default() += 1;
                if flagged(o.decision) {
                    row.flagged += 1;
                } else {
                    row.missed_lines.push(i + 1);
                }
                if held(o.decision) {
                    row.held += 1;
                }
            }
            Err(e) => {
                // the engine holds what it cannot check (for example an item too large)
                *decisions.entry(format!("error {e:?}")).or_default() += 1;
                row.flagged += 1;
                row.held += 1;
            }
        }
    }
    let total = |f: fn(&Row) -> usize| rows.values().map(f).sum::<usize>();
    let n = total(|r| r.texts);
    let pct = |a: usize| (a as f64 * 1000.0 / n.max(1) as f64).round() / 10.0;
    let report = serde_json::json!({
        "data": "IMC 2025 smishing dataset (Agarwal et al., doi:10.1145/3730567.3764431, CC BY 4.0), English texts the researchers labelled with a registry institution, exact repeats once",
        "registry": reg_path,
        "mode": "balanced",
        "reading": reading,
        "part": part,
        "sender": match senders.as_str() {
            "number" => "an unknown US number for every text",
            "dataset" => "the dataset's sender type; unrecorded types as a US number",
            _ => "the dataset's sender type; unrecorded types as a sender name",
        },
        "texts": n,
        "recognised_as_the_impersonated_institution_percent": pct(total(|r| r.recognised_as_this_institution)),
        "flagged_percent": pct(total(|r| r.flagged)),
        "held_percent": pct(total(|r| r.held)),
        "decisions": decisions,
        "by_institution": rows,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}

fn fnv1a32(b: &[u8]) -> u32 {
    let mut h: u32 = 0x811C9DC5;
    for &x in b {
        h = (h ^ x as u32).wrapping_mul(0x01000193);
    }
    h
}
