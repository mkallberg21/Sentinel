//! The scam test library: labelled scam and legitimate items, run through the engine one
//! at a time on a fresh engine, with catch and false-alarm rates. All institutions,
//! numbers and domains are fictional. Regenerate the file with
//! `scripts/gen-scam-library.py`.

use crate::demo;
use crate::engine::{Decision, Mode, Sentinel};
use crate::item::Communication;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LIBRARY: &str = include_str!("../testdata/scam-library.jsonl");
/// Never used for tuning; its rates are the honest estimate.
pub const HOLDOUT: &str = include_str!("../testdata/scam-library-holdout.jsonl");
/// Second held-out set, written before the model's training corpus; never trained on.
pub const HOLDOUT2: &str = include_str!("../testdata/scam-library-holdout2.jsonl");

#[derive(Clone, Debug, Deserialize)]
pub struct Case {
    pub id: String,
    pub label: String,
    pub category: String,
    pub item: Communication,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CategoryResult {
    pub label: String,
    pub total: usize,
    pub flagged: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub scams: usize,
    pub legit: usize,
    pub caught: usize,
    pub false_alarms: usize,
    /// Share of scams flagged (warn, quarantine, block or hold).
    pub catch_rate: f64,
    /// Share of legitimate items flagged.
    pub false_alarm_rate: f64,
    pub missed_ids: Vec<String>,
    pub false_alarm_ids: Vec<String>,
    pub by_category: BTreeMap<String, CategoryResult>,
}

pub fn flagged(d: Decision) -> bool {
    matches!(d, Decision::Warn | Decision::Quarantine | Decision::Block | Decision::Hold)
}

pub fn run(library: &str) -> Report {
    let now = demo::T0;
    let f = demo::fixture(now);
    let cases: Vec<Case> =
        library.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).expect("case")).collect();
    let mut r = Report {
        scams: 0,
        legit: 0,
        caught: 0,
        false_alarms: 0,
        catch_rate: 0.0,
        false_alarm_rate: 0.0,
        missed_ids: vec![],
        false_alarm_ids: vec![],
        by_category: BTreeMap::new(),
    };
    for c in cases {
        // a fresh engine per item, so one item's chain does not help the next
        let mut s = Sentinel::new(f.root.public(), &f.registry, now, Mode::Balanced).expect("engine");
        let o = s.receive(serde_json::to_vec(&c.item).unwrap(), now).expect("settled");
        let hit = flagged(o.decision);
        let cat = r.by_category.entry(c.category.clone()).or_default();
        cat.label = c.label.clone();
        cat.total += 1;
        if hit {
            cat.flagged += 1;
        }
        if c.label == "scam" {
            r.scams += 1;
            if hit {
                r.caught += 1;
            } else {
                r.missed_ids.push(c.id);
            }
        } else {
            r.legit += 1;
            if hit {
                r.false_alarms += 1;
                r.false_alarm_ids.push(c.id);
            }
        }
    }
    r.catch_rate = r.caught as f64 / r.scams.max(1) as f64;
    r.false_alarm_rate = r.false_alarms as f64 / r.legit.max(1) as f64;
    r
}
