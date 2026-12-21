//! Watchtower: turns public breach news into signed threat advisories, unattended, and
//! refuses to publish any advisory that would make Sentinel hold a genuine message.
//!
//! 1. **Watch**: the public breach list of Have I Been Pwned (verified breaches only).
//! 2. **Match**: a breach at an institution in the registry gives `institution:<id>` for
//!    90 days; at a brand Shop Check protects, `brand:<domain>` for 60 days; a breach that
//!    exposed at least a million phone numbers anywhere gives `all` for 30 days (a wave of
//!    scam texts follows such leaks).
//! 3. **Gate**: each candidate is tried on the engine before it is signed:
//!    - on the scam library and both held-out sets: no legitimate message may go from
//!      delivered or warned to held, and no scam may stop being caught;
//!    - for an institution: a genuine, proven email from it must stay verified, a plain
//!      notice linking to its own site must not be held, and an unproven impersonation
//!      that tells a story must now be held.
//! 4. **Publish** what passed, signed with the advisory key the registry lists; write the
//!    rest to the report for a person.

#![forbid(unsafe_code)]

use sentinel_core::advisory::{Advisory, SignedAdvisories};
use sentinel_core::eval;
use sentinel_core::{Decision, Mode, Sentinel};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{Institution, RegistryBody, SignedRegistry, FORMAT};
use sentinel_trust::sig::KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const DAY: u64 = 86_400;
pub const INSTITUTION_DAYS: u64 = 90;
pub const BRAND_DAYS: u64 = 60;
pub const WAVE_DAYS: u64 = 30;
pub const WAVE_MIN_PHONES: u64 = 1_000_000;

/// One entry of the public breach list (fields used here).
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Breach {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub added_date: String,
    #[serde(default)]
    pub pwn_count: u64,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub is_verified: bool,
    #[serde(default)]
    pub is_fabricated: bool,
    #[serde(default)]
    pub is_spam_list: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub advisory: Advisory,
    pub breach: String,
    pub passed: bool,
    pub gate: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub checked_breaches: usize,
    pub recent_breaches: Vec<String>,
    pub candidates: Vec<Candidate>,
    pub published: usize,
}

/// `2026-12-07T06:46:10Z` (or a date) as seconds since 1970.
pub fn parse_time(s: &str) -> Option<u64> {
    sentinel_core::shop::rdap_date(s)
}

fn host_matches(host: &str, listed: &str) -> bool {
    let h = host.trim().trim_start_matches("www.").to_ascii_lowercase();
    let l = listed.trim().trim_start_matches("www.").to_ascii_lowercase();
    !h.is_empty() && (h == l || h.ends_with(&format!(".{l}")))
}

/// Step 2: candidates from the breaches added in the last `window_days`.
pub fn candidates(
    breaches: &[Breach],
    institutions: &[Institution],
    now: u64,
    window_days: u64,
) -> (Vec<String>, Vec<(Advisory, String)>) {
    let mut recent = vec![];
    let mut out = vec![];
    for b in breaches {
        let Some(added) = parse_time(&b.added_date) else { continue };
        if !b.is_verified || b.is_fabricated || b.is_spam_list || added + window_days * DAY < now || added > now + DAY {
            continue;
        }
        recent.push(format!("{} ({})", b.name, b.domain));
        let source = format!("https://haveibeenpwned.com/Breach/{}", b.name);
        let title = if b.title.is_empty() { &b.name } else { &b.title };
        for i in institutions {
            if i.domains.iter().any(|d| host_matches(&b.domain, d)) {
                out.push((
                    Advisory {
                        scope: format!("institution:{}", i.id),
                        reason: format!(
                            "{} had a data breach. Scammers often use leaked details to pose as them.",
                            i.name
                        ),
                        source: source.clone(),
                        from: added,
                        until: added + INSTITUTION_DAYS * DAY,
                    },
                    b.name.clone(),
                ));
            }
        }
        for br in sentinel_core::shop::BRANDS {
            if let Some(d) = br.domains.iter().find(|d| host_matches(&b.domain, d)) {
                out.push((
                    Advisory {
                        scope: format!("brand:{d}"),
                        reason: format!(
                            "{} had a data breach; fake {} stores and offers are likely.",
                            br.name, br.name
                        ),
                        source: source.clone(),
                        from: added,
                        until: added + BRAND_DAYS * DAY,
                    },
                    b.name.clone(),
                ));
            }
        }
        if b.pwn_count >= WAVE_MIN_PHONES && b.data_classes.iter().any(|c| c == "Phone numbers") {
            out.push((
                Advisory {
                    scope: "all".into(),
                    reason: format!("Phone numbers leaked in the {title} breach; expect scam texts posing as banks."),
                    source,
                    from: added,
                    until: added + WAVE_DAYS * DAY,
                },
                b.name.clone(),
            ));
        }
    }
    // one `all` advisory is enough: keep the longest-running
    let mut all: Vec<_> = out.iter().filter(|(a, _)| a.scope == "all").cloned().collect();
    all.sort_by_key(|(a, _)| std::cmp::Reverse(a.until));
    out.retain(|(a, _)| a.scope != "all");
    out.extend(all.into_iter().take(1));
    (recent, out)
}

fn test_registry(institutions: &[Institution], now: u64) -> (HybridKeyPair, KeyPair, SignedRegistry) {
    let root = HybridKeyPair::generate();
    let key = KeyPair::generate();
    let reg = SignedRegistry::sign(
        &root,
        RegistryBody {
            format: FORMAT,
            serial: 1,
            issued_at: now - 60,
            expires_at: now + 400 * DAY,
            institutions: institutions.to_vec(),
            revoked: vec![],
            advisory_keys: vec![key.public.clone()],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        },
    );
    (root, key, reg)
}

/// Step 3: try one candidate. Returns (passed, notes).
pub fn gate(a: &Advisory, institutions: &[Institution]) -> (bool, Vec<String>) {
    let mut notes = vec![];
    let mut ok = true;
    // the scam libraries run on the sample registry: apply the same kind of advisory to it
    let probe = Advisory {
        scope: if a.scope.starts_with("institution:") {
            "institution:harbor-financial".into()
        } else {
            a.scope.clone()
        },
        from: sentinel_core::demo::T0 - DAY,
        until: sentinel_core::demo::T0 + DAY,
        ..a.clone()
    };
    for (name, lib) in [("library", eval::LIBRARY), ("holdout", eval::HOLDOUT), ("holdout2", eval::HOLDOUT2)] {
        let base = eval::run(lib);
        let with = eval::run_with(lib, &|s, f| {
            let signed = SignedAdvisories::sign(&f.advisory_key, 1, sentinel_core::demo::T0, vec![probe.clone()]);
            s.set_advisories(&signed, sentinel_core::demo::T0).expect("probe advisory");
        });
        let new_held: Vec<_> =
            with.legit_held_ids.iter().filter(|i| !base.legit_held_ids.contains(i)).cloned().collect();
        let fine = new_held.is_empty() && with.caught >= base.caught;
        ok &= fine;
        notes.push(format!(
            "{name}: scams held {} -> {}, caught {} -> {}, legitimate newly held {:?}",
            base.scams_held, with.scams_held, base.caught, with.caught, new_held
        ));
    }
    if let Some(id) = a.scope.strip_prefix("institution:") {
        let Some(inst) = institutions.iter().find(|i| i.id == id) else {
            return (false, vec![format!("{id} is not in the registry")]);
        };
        let now = a.from + DAY;
        let (root, key, reg) = test_registry(institutions, now);
        let mut s = Sentinel::new(root.public(), &reg, now, Mode::Balanced).expect("engine");
        let before_notice = {
            let mut s0 = Sentinel::new(root.public(), &reg, now, Mode::Balanced).expect("engine");
            decide(&mut s0, notice(inst), now)
        };
        s.set_advisories(&SignedAdvisories::sign(&key, 1, now, vec![a.clone()]), now).expect("candidate advisory");
        let d_real = decide(&mut s, genuine(inst), now);
        let d_notice = decide(&mut s, notice(inst), now);
        let d_scam = decide(&mut s, impersonation(inst), now);
        let checks = [
            ("genuine proven email stays verified", d_real == Decision::DeliverVerified),
            ("plain notice linking to its own site is not held", d_notice == before_notice),
            ("unproven impersonation is now held", d_scam == Decision::Quarantine),
        ];
        for (what, pass) in checks {
            ok &= pass;
            notes.push(format!("{}: {what}", if pass { "pass" } else { "FAIL" }));
        }
    }
    (ok, notes)
}

fn domain(i: &Institution) -> &str {
    i.domains.first().map(|d| d.as_str()).unwrap_or("example.com")
}

fn genuine(i: &Institution) -> serde_json::Value {
    json!({"channel": "email", "from": format!("alerts@{}", domain(i)), "display_name": i.name,
           "body": "Your statement is ready. Sign in to view it.",
           "evidence": {"dkim_domain": domain(i), "dmarc_pass": true}})
}

fn notice(i: &Institution) -> serde_json::Value {
    json!({"channel": "sms", "from": "+1 202 555 0100",
           "body": format!("{}: your statement is ready. View it at https://www.{}/", i.name, domain(i))})
}

fn impersonation(i: &Institution) -> serde_json::Value {
    json!({"channel": "email", "from": format!("alerts@{}", domain(i)), "display_name": i.name,
           "body": format!("{}: we detected unusual activity on your account. Please review it today.", i.name)})
}

fn decide(s: &mut Sentinel, item: serde_json::Value, now: u64) -> Decision {
    s.receive(serde_json::to_vec(&item).unwrap(), now).expect("settled").decision
}

/// Steps 2 to 4. Returns the signed list of what passed (None if nothing did) and the report.
pub fn run(
    breaches: &[Breach],
    institutions: &[Institution],
    key: &KeyPair,
    now: u64,
    window_days: u64,
) -> (Option<SignedAdvisories>, Report) {
    let (recent, cands) = candidates(breaches, institutions, now, window_days);
    let mut report =
        Report { checked_breaches: breaches.len(), recent_breaches: recent, candidates: vec![], published: 0 };
    let mut publish = vec![];
    for (a, breach) in cands {
        let (passed, notes) = gate(&a, institutions);
        if passed {
            publish.push(a.clone());
        }
        report.candidates.push(Candidate { advisory: a, breach, passed, gate: notes });
    }
    report.published = publish.len();
    let signed = (!publish.is_empty()).then(|| SignedAdvisories::sign(key, now, now, publish));
    (signed, report)
}
