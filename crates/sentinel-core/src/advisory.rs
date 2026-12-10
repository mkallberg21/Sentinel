//! Threat advisories: Sentinel reacting to events outside the device, such as a data
//! breach at an institution or a wave of scam texts.
//!
//! An advisory says "for this scope, until this time, be stricter". It is signed by an
//! advisory key that the registry root lists (`RegistryBody::advisory_keys`), so the
//! service that watches breach feeds can publish without the offline root, and the root
//! can revoke it. Advisories carry no customer data and never weaken a check:
//!
//! - `institution:<id>`: a text or email that claims that institution without proof and
//!   tells a story, presses or asks (pretext, pressure or a request) is held rather than
//!   only warned about. A plain notice that links only to the institution's own site is
//!   not. Calls still ring with a warning.
//! - `all`: an unproven institution claim that asks for something (code, payment,
//!   password) is held.
//! - `brand:<domain>`: Shop Check treats a lookalike of that brand as dangerous rather
//!   than doubtful.
//!
//! A proven sender is never affected.

use crate::engine::Decision;
use crate::origin::Tier;
use crate::stage::Stage;
use sentinel_trust::registry::Registry;
use sentinel_trust::sig::{self, KeyPair};
use sentinel_trust::Reason;
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// The longest an advisory may last; a stale advisory must not tighten checks forever.
pub const MAX_DAYS: u64 = 120;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    /// `institution:<registry id>`, `brand:<domain>` or `all`.
    pub scope: String,
    /// Why, for the person: for example "reported a data breach on 2026-12-01".
    pub reason: String,
    /// Where the event came from (a public URL), for audit.
    pub source: String,
    pub from: u64,
    pub until: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryBody {
    pub format: u32,
    /// Only moves forward; a device refuses an older list (no rollback to fewer warnings).
    pub serial: u64,
    pub issued_at: u64,
    pub key_id: String,
    pub advisories: Vec<Advisory>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAdvisories {
    pub body: AdvisoryBody,
    pub sig: String,
}

fn message(b: &AdvisoryBody) -> String {
    format!("sentinel-advisory/v1|{}", sentinel_trust::canon(b))
}

impl SignedAdvisories {
    pub fn sign(key: &KeyPair, serial: u64, issued_at: u64, advisories: Vec<Advisory>) -> Self {
        let body = AdvisoryBody { format: FORMAT, serial, issued_at, key_id: key.public.id.clone(), advisories };
        let sig = key.sign(message(&body));
        Self { body, sig }
    }

    /// Check the signature against the registry's advisory keys and the contents.
    pub fn verify(&self, reg: &Registry, now: u64, last_serial: Option<u64>) -> Result<Vec<Advisory>, Reason> {
        let b = &self.body;
        if b.format != FORMAT {
            return Err(Reason::Malformed);
        }
        let key = reg.advisory_key(&b.key_id)?;
        if !sig::verify(key, message(b), &self.sig) {
            return Err(Reason::BadSignature);
        }
        if last_serial.is_some_and(|s| b.serial < s) {
            return Err(Reason::Stale);
        }
        if b.issued_at > now + 600 {
            return Err(Reason::Malformed);
        }
        for a in &b.advisories {
            let scope_ok = a.scope == "all"
                || a.scope.strip_prefix("institution:").is_some_and(|i| reg.get(i).is_some())
                || a.scope.strip_prefix("brand:").is_some_and(|d| d.contains('.') && !d.contains('/'));
            if !scope_ok || a.until <= a.from || a.until - a.from > MAX_DAYS * 86_400 || a.reason.len() > 200 {
                return Err(Reason::Malformed);
            }
        }
        Ok(b.advisories.clone())
    }
}

/// The advisory in force for an institution at `now`, if any (institution-specific first).
pub fn for_institution<'a>(list: &'a [Advisory], institution: &str, now: u64) -> Option<&'a Advisory> {
    let active = |a: &&Advisory| a.from <= now && now < a.until;
    let scope = format!("institution:{institution}");
    list.iter()
        .filter(active)
        .find(|a| a.scope == scope)
        .or_else(|| list.iter().filter(active).find(|a| a.scope == "all"))
}

/// A brand advisory in force for a Shop Check brand site (`nike.com`), if any.
pub fn for_brand<'a>(list: &'a [Advisory], brand_site: &str, now: u64) -> Option<&'a Advisory> {
    let host = brand_site.trim_start_matches("https://").trim_start_matches("www.").trim_end_matches('/');
    list.iter().find(|a| a.from <= now && now < a.until && a.scope.strip_prefix("brand:") == Some(host))
}

/// The stricter decision an advisory calls for. Only unproven claims of a non-call item
/// change; a proven sender and a contradicted one (already held) are left alone.
pub fn tighten(d: Decision, a: &Advisory, tier: Tier, call: bool, stages: u8) -> Decision {
    if tier != Tier::Unproven || call || d != Decision::Warn {
        return d;
    }
    let bit = |s: Stage| stages & s.bit() != 0;
    let acts =
        if a.scope == "all" { bit(Stage::Ask) } else { bit(Stage::Pretext) || bit(Stage::Pressure) || bit(Stage::Ask) };
    if acts {
        Decision::Quarantine
    } else {
        d
    }
}
