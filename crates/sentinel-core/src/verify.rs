//! Verify caller: the user asks "was that really my bank?" for a call they are on or just
//! had. The number (and, if the caller gave one, the institution they said they were) goes
//! through the same S2 to S5 checks as a screened call, including the contact beacon, and
//! the call joins the scam chain like any other contact.
//!
//! Results, in the design's words: CONFIRMED (the institution's beacon says it contacted
//! this user), NOT CONFIRMED (it says it did not), plus the cases where Sentinel cannot
//! say: the number is not the institution's, the user is not enrolled, there is no fresh
//! beacon, or the number belongs to no institution Sentinel knows.

use crate::beacon::BeaconResult;
use crate::engine::{EngineError, Outcome, Sentinel};
use crate::item::{Channel, Communication, Evidence};
use crate::origin::{Contradiction, Tier};
use sentinel_trust::registry::SafeRoute;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallerResult {
    /// The institution's beacon says it contacted this user just now.
    Confirmed,
    /// The institution's beacon says it did not.
    NotConfirmed,
    /// The number is not one the institution lists.
    NotTheirNumber,
    /// The institution is known, but Sentinel cannot confirm (see `beacon`).
    CannotConfirm,
    /// No institution Sentinel knows is involved.
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallerCheck {
    pub result: CallerResult,
    pub institution: Option<String>,
    pub beacon: Option<BeaconResult>,
    /// The institution's real number and site, to call back on.
    pub safe_route: Option<SafeRoute>,
    /// What to show. Built only from the result, the registry name and its safe route.
    pub headline: String,
}

impl CallerCheck {
    pub fn from_outcome(o: &Outcome) -> Self {
        let name = o.institution.clone();
        let phone = o.safe_route.as_ref().map(|r| r.phone.clone());
        let call_back = |n: &str| match &phone {
            Some(p) => format!("Hang up and call {n} on {p}."),
            None => format!("Hang up and call {n} on the number on your card or statement."),
        };
        let result = match (&name, o.beacon, o.tier) {
            (None, _, _) => CallerResult::Unknown,
            (Some(_), Some(BeaconResult::Confirmed), Tier::Proven) => CallerResult::Confirmed,
            (Some(_), Some(BeaconResult::NotConfirmed), _) => CallerResult::NotConfirmed,
            (Some(_), _, _) if o.contradictions.contains(&Contradiction::SenderNumberNotTheirs) => {
                CallerResult::NotTheirNumber
            }
            (Some(_), _, _) => CallerResult::CannotConfirm,
        };
        let headline = match (&name, result) {
            (Some(n), CallerResult::Confirmed) => match &o.agent {
                Some(a) => format!("{n} confirms its automated assistant, {a}, called you."),
                None => format!("{n} confirms it called you."),
            },
            (Some(n), CallerResult::NotConfirmed) => {
                format!("{n} has no record of calling you. This is likely a scam. {}", call_back(n))
            }
            (Some(n), CallerResult::NotTheirNumber) => {
                format!("That is not a number {n} uses. {}", call_back(n))
            }
            (Some(n), _) => {
                let why = match o.beacon {
                    Some(BeaconResult::NotEnrolled) => "this device is not enrolled with them",
                    Some(BeaconResult::Stale) => "their latest record is too old",
                    Some(BeaconResult::Unavailable) => "Sentinel could not get their latest call record",
                    _ => "they do not publish call records yet",
                };
                format!("Sentinel cannot confirm this call: {why}. To be safe, {}", call_back(n).to_lowercase_first())
            }
            (None, _) => "Sentinel does not know this number. If the caller said they were from your bank, hang up and call the number on your card.".into(),
        };
        Self { result, institution: name, beacon: o.beacon, safe_route: o.safe_route.clone(), headline }
    }
}

trait LowerFirst {
    fn to_lowercase_first(&self) -> String;
}
impl LowerFirst for String {
    fn to_lowercase_first(&self) -> String {
        let mut c = self.chars();
        match c.next() {
            Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
            None => String::new(),
        }
    }
}

impl Sentinel {
    /// Check a caller's number, optionally with the institution the caller named. The call
    /// is added to the scam chain like a screened call.
    pub fn verify_caller(
        &mut self,
        number: &str,
        claimed: &str,
        now: u64,
    ) -> Result<(CallerCheck, Outcome), EngineError> {
        let mut c = Communication {
            channel: Channel::Call,
            from: number.trim().into(),
            to: String::new(),
            display_name: claimed.trim().chars().take(100).collect(),
            subject: String::new(),
            body: String::new(),
            evidence: Evidence::default(),
        };
        let raw = crate::engine::to_json_unmoved(&c, c.from.len() + c.display_name.len());
        // the number and the name the caller gave: overwrite them (review SR-08)
        zeroize::Zeroize::zeroize(&mut c.from);
        zeroize::Zeroize::zeroize(&mut c.display_name);
        let o = self.receive(raw, now)?;
        Ok((CallerCheck::from_outcome(&o), o))
    }
}
