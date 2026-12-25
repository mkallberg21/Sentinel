//! Real-world text messages through the engine with the real US starter registry.
//!
//! cargo run --release -p sentinel-core --example real_sms -- SMSSpamCollection registry/us-starter.json [test|all]
//!
//! By default only the test half is used: the model trains on the other half
//! (scripts/model/train.py splits by the same hash of the text). Use `all` for a file the
//! model never trained on, such as the SMS Phishing Dataset prepared by
//! scripts/model/prepare_smishing.py (label "smishing" is reported separately).
//!
//! Data: the SMS Spam Collection v.1 (Almeida and Gomez Hidalgo, 2011; UCI Machine
//! Learning Repository, CC BY 4.0): 4,827 genuine ("ham") and 747 spam texts from real
//! phones, mostly UK and Singapore. Fetch with scripts/fetch-sms-collection.sh; the data is
//! not committed. Genuine texts measure how often real messages are warned about or held.
//! Spam here is mostly marketing and prize spam, not impersonation, so its rate is context,
//! not a target. Prints one JSON report.
#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use sentinel_core::engine::Decision;
use sentinel_core::eval::{flagged, held};
use sentinel_core::{Mode, Sentinel};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{Institution, RegistryBody, SignedRegistry};
use std::collections::BTreeMap;

fn main() {
    let mut args = std::env::args().skip(1);
    let data = args.next().expect("path to SMSSpamCollection");
    let reg_path = args.next().unwrap_or("registry/us-starter.json".into());
    let half = args.next().unwrap_or("test".into());
    let src: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&reg_path).expect("registry")).unwrap();
    let institutions: Vec<Institution> = src["institutions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| serde_json::from_value(i.clone()).expect("institution"))
        .collect();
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
    let mut counts: BTreeMap<&str, BTreeMap<String, usize>> = BTreeMap::new();
    let mut flagged_ham = vec![];
    let mut held_ham = vec![];
    let (mut ham, mut spam, mut spam_flagged) = (0usize, 0usize, 0usize);
    let (mut smish, mut smish_flagged, mut smish_held) = (0usize, 0usize, 0usize);
    let mut smish_missed = vec![];
    for (i, line) in text.lines().enumerate() {
        let Some((label, body)) = line.split_once('\t') else { continue };
        let label = match label {
            "ham" => "genuine",
            "smishing" => "smishing",
            _ => "spam",
        };
        if half == "test" && fnv1a32(body.as_bytes()).is_multiple_of(2) {
            continue;
        }
        // a fresh engine per text, from an ordinary unknown number, as a phone sees it
        let mut s = Sentinel::new(root.public(), &registry, now, Mode::Balanced).expect("engine");
        let item = serde_json::json!({"channel": "sms", "from": format!("+44 7700 9{:05}", i), "body": body});
        let (d, why) = match s.receive(serde_json::to_vec(&item).unwrap(), now) {
            Ok(o) => {
                let mut why = vec![];
                if o.model_flag {
                    why.push("model".to_string());
                }
                if o.institution.is_some() {
                    why.push(format!("claim {:?}", o.tier));
                }
                if o.chain.risk >= sentinel_core::chain::Risk::High {
                    why.push("chain".into());
                }
                if !o.stages.is_empty() {
                    why.push(format!("stages {:?}", o.stages));
                }
                (o.decision, why)
            }
            Err(_) => (Decision::Hold, vec!["error".to_string()]),
        };
        *counts.entry(label).or_default().entry(format!("{d:?}")).or_default() += 1;
        if label == "genuine" {
            ham += 1;
            if flagged(d) {
                flagged_ham.push(serde_json::json!({"line": i + 1, "decision": format!("{d:?}"), "why": why}));
            }
            if held(d) {
                held_ham.push(i + 1);
            }
        } else if label == "smishing" {
            smish += 1;
            if flagged(d) {
                smish_flagged += 1;
            } else {
                smish_missed.push(i + 1);
            }
            if held(d) {
                smish_held += 1;
            }
        } else {
            spam += 1;
            if flagged(d) {
                spam_flagged += 1;
            }
        }
    }
    let pct = |a: usize, b: usize| (a as f64 * 1000.0 / b.max(1) as f64).round() / 10.0;
    let report = serde_json::json!({
        "data": "SMS Spam Collection v.1 (UCI, CC BY 4.0)",
        "registry": reg_path,
        "mode": "balanced",
        "half": half,
        "genuine": ham,
        "genuine_warned_or_held": flagged_ham.len(),
        "genuine_warned_or_held_percent": pct(flagged_ham.len(), ham),
        "genuine_held": held_ham.len(),
        "genuine_held_percent": pct(held_ham.len(), ham),
        "genuine_held_lines": held_ham,
        "genuine_flagged_lines": flagged_ham,
        "spam": spam,
        "spam_flagged_percent": pct(spam_flagged, spam),
        "smishing": smish,
        "smishing_flagged": smish_flagged,
        "smishing_flagged_percent": pct(smish_flagged, smish),
        "smishing_held_percent": pct(smish_held, smish),
        "smishing_missed_lines": smish_missed,
        "decisions": counts,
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
