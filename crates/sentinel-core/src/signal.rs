//! Sentinel Signal (docs/SENTINEL-SIGNAL.md): a short, signed statement from the member's
//! phone to their institution's fraud engine that the member is, or is not, under active
//! scam pressure right now.
//!
//! The phone keeps a short in-memory list of what Sentinel itself saw in the last
//! [`WINDOW_SECS`] ([`Tracker`]): fixed rules over the engine's own outcomes, no model on call
//! data, no content. When the institution's app is about to send a payment it asks for a
//! signal bound to that payment request's nonce ([`make`]); the institution's service checks
//! it ([`check`]).
//!
//! A signal carries the level (none, elevated, high), at most one category from a closed
//! list, the times, the audience, the request nonce and a member tag that changes every
//! minute. It carries no message, number, name, link, other institution or score. It is
//! proved with the member's enrollment secret, valid for at most [`MAX_AGE_SECS`], and
//! accepted once. A missing, expired or unproved signal is never "none": the institution
//! treats it as unknown.
//!
//! Limits: the list lives in memory, so an app restart forgets it (the signal then says none
//! until Sentinel sees something new); a phone with malware that holds the enrollment secret
//! can forge "none".

use crate::chain::Risk;
use crate::engine::{ActionOutcome, Decision, Intervention, Outcome};
use crate::origin::Tier;
use crate::stage::Stage;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const FORMAT: u32 = 1;
/// How long something Sentinel saw keeps the level raised.
pub const WINDOW_SECS: u64 = 30 * 60;
/// A signal is valid for at most this long after it is made.
pub const MAX_AGE_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    None,
    Elevated,
    High,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// A contact that claimed an institution and was contradicted or unproven.
    ImpersonationContact,
    /// A contact flagged as a scam with no institution claimed.
    ScamContact,
    /// The member was about to pay, call, open a link or share a code that continues a scam.
    ActionContinuesScam,
    /// A remote-access tool was running during a call (reported by the platform).
    RemoteAccessDuringCall,
    /// The member told their institution "is this really you?" or "I think I've been scammed".
    MemberAlert,
}

/// What Sentinel saw recently, in memory only.
#[derive(Clone, Debug, Default)]
pub struct Tracker {
    seen: VecDeque<(u64, Level, Category)>,
}

/// Most entries kept (older ones drop out first).
const KEPT: usize = 64;

impl Tracker {
    fn note(&mut self, now: u64, level: Level, category: Category) {
        if level == Level::None {
            return;
        }
        self.seen.push_back((now, level, category));
        while self.seen.len() > KEPT {
            self.seen.pop_front();
        }
    }

    /// After every checked item.
    pub fn on_item(&mut self, o: &Outcome, now: u64) {
        let flagged = !matches!(o.decision, Decision::Deliver | Decision::DeliverVerified | Decision::Hold);
        if !flagged || o.tier == Tier::Proven {
            return;
        }
        let pressing = o.stages.contains(&Stage::Ask) || o.stages.contains(&Stage::Pressure);
        let level = if o.chain.risk == Risk::High
            || matches!(o.decision, Decision::Quarantine | Decision::Block)
            || (o.tier == Tier::Contradicted && pressing)
        {
            Level::High
        } else {
            Level::Elevated
        };
        let category = if o.institution.is_some() { Category::ImpersonationContact } else { Category::ScamContact };
        self.note(now, level, category);
    }

    /// After every checked action.
    pub fn on_action(&mut self, o: &ActionOutcome, now: u64) {
        let level = match o.intervention {
            Intervention::Hold => Level::High,
            Intervention::Warn => Level::Elevated,
            Intervention::Allow => Level::None,
        };
        self.note(now, level, Category::ActionContinuesScam);
    }

    /// The member sent a member alert to their institution.
    pub fn on_member_alert(&mut self, now: u64) {
        self.note(now, Level::High, Category::MemberAlert);
    }

    /// The platform saw a remote-access tool running during a call (a yes or no from the
    /// platform; nothing about the call is read).
    pub fn on_remote_access_during_call(&mut self, now: u64) {
        self.note(now, Level::High, Category::RemoteAccessDuringCall);
    }

    /// The level now and the category of the most recent entry at that level.
    pub fn current(&self, now: u64) -> (Level, Option<Category>) {
        let live = self.seen.iter().filter(|(t, _, _)| *t <= now && *t + WINDOW_SECS > now);
        let level = live.clone().map(|(_, l, _)| *l).max().unwrap_or(Level::None);
        let category = live.rev().find(|(_, l, _)| *l == level).map(|(_, _, c)| *c);
        (level, category)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalBody {
    pub format: u32,
    /// The institution the signal is for.
    pub audience: String,
    pub level: Level,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Hex: the nonce from the institution's payment request this signal answers.
    pub request_nonce: String,
    /// [`crate::ask::tag`] for the minute of `issued_at`.
    pub tag: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    pub body: SignalBody,
    /// Hex, 32 bytes: `HMAC(K, "sentinel-signal/v1", canonical body)`.
    pub proof: String,
}

fn proof(k: &[u8; 32], b: &SignalBody) -> [u8; 32] {
    sentinel_trust::hmac256(k, &[b"sentinel-signal/v1", sentinel_trust::canon(b).as_bytes()])
}

fn nonce_ok(n: &str) -> bool {
    (16..=128).contains(&n.len()) && sentinel_trust::canonical_hex(n)
}

/// The phone: a signal for `audience`, answering `request_nonce`, from what `t` saw.
pub fn make(k: &[u8; 32], audience: &str, request_nonce: &str, t: &Tracker, now: u64) -> Option<Signal> {
    if !nonce_ok(request_nonce) {
        return None;
    }
    let (level, category) = t.current(now);
    let body = SignalBody {
        format: FORMAT,
        audience: audience.into(),
        level,
        category,
        issued_at: now,
        expires_at: now + MAX_AGE_SECS,
        request_nonce: request_nonce.into(),
        tag: crate::ask::tag(k, audience, now / 60),
    };
    let p = proof(k, &body);
    Some(Signal { body, proof: hex::encode(p) })
}

/// Why a signal was not accepted. The institution then treats the member's state as unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    Malformed,
    WrongAudience,
    WrongRequest,
    Expired,
    NotYetValid,
    BadProof,
    Replayed,
}

/// The institution: check a signal from the member whose secret is `k`, for the payment
/// request with `request_nonce`. Replay is the caller's job (keep accepted nonces until
/// they expire).
pub fn check(
    k: &[u8; 32],
    audience: &str,
    request_nonce: &str,
    s: &Signal,
    now: u64,
) -> Result<(Level, Option<Category>), Refusal> {
    let b = &s.body;
    if b.format != FORMAT || !nonce_ok(&b.request_nonce) || b.expires_at != b.issued_at + MAX_AGE_SECS {
        return Err(Refusal::Malformed);
    }
    if b.audience != audience {
        return Err(Refusal::WrongAudience);
    }
    if b.request_nonce != request_nonce {
        return Err(Refusal::WrongRequest);
    }
    if now >= b.expires_at {
        return Err(Refusal::Expired);
    }
    if b.issued_at > now + 60 {
        return Err(Refusal::NotYetValid);
    }
    let Ok(p) = hex::decode(&s.proof) else { return Err(Refusal::Malformed) };
    let want = proof(k, b);
    if p.len() != 32
        || want.iter().zip(&p).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0
        || crate::ask::tag(k, audience, b.issued_at / 60) != b.tag
    {
        return Err(Refusal::BadProof);
    }
    if b.level == Level::None && b.category.is_some() {
        return Err(Refusal::Malformed);
    }
    Ok((b.level, b.category))
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: [u8; 32] = [4; 32];
    const NOW: u64 = 1_800_000_000;
    const NONCE: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn levels_follow_what_was_seen_and_fade() {
        let mut t = Tracker::default();
        assert_eq!(t.current(NOW), (Level::None, None));
        t.on_remote_access_during_call(NOW);
        assert_eq!(t.current(NOW + 10), (Level::High, Some(Category::RemoteAccessDuringCall)));
        assert_eq!(t.current(NOW + WINDOW_SECS), (Level::None, None), "fades after the window");
        t.on_member_alert(NOW + 100);
        assert_eq!(t.current(NOW + 101).1, Some(Category::MemberAlert));
    }

    #[test]
    fn signals_are_bound_to_audience_request_time_and_secret() {
        let mut t = Tracker::default();
        t.on_member_alert(NOW);
        let s = make(&K, "harbor-financial", NONCE, &t, NOW + 5).unwrap();
        assert_eq!(check(&K, "harbor-financial", NONCE, &s, NOW + 6), Ok((Level::High, Some(Category::MemberAlert))));
        assert_eq!(check(&K, "summit-card", NONCE, &s, NOW + 6), Err(Refusal::WrongAudience));
        assert_eq!(
            check(&K, "harbor-financial", "ffeeddccbbaa99887766554433221100", &s, NOW + 6),
            Err(Refusal::WrongRequest)
        );
        assert_eq!(check(&K, "harbor-financial", NONCE, &s, NOW + 5 + MAX_AGE_SECS), Err(Refusal::Expired));
        assert_eq!(check(&[5; 32], "harbor-financial", NONCE, &s, NOW + 6), Err(Refusal::BadProof));
        // turning "high" into "none" in transit breaks the proof
        let mut quiet = s.clone();
        quiet.body.level = Level::None;
        quiet.body.category = None;
        assert_eq!(check(&K, "harbor-financial", NONCE, &quiet, NOW + 6), Err(Refusal::BadProof));
        assert!(make(&K, "harbor-financial", "short", &t, NOW).is_none());
    }

    #[test]
    fn only_closed_fields_leave_the_phone() {
        let mut t = Tracker::default();
        t.on_remote_access_during_call(NOW);
        let s = make(&K, "harbor-financial", NONCE, &t, NOW).unwrap();
        let v = serde_json::to_value(&s).unwrap();
        let body = v["body"].as_object().unwrap();
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(
            keys,
            ["audience", "category", "expires_at", "format", "issued_at", "level", "request_nonce", "tag"]
        );
        // every string is the audience, a closed word, or hex
        for (k, x) in body {
            if let Some(st) = x.as_str() {
                let closed = ["none", "elevated", "high", "remote-access-during-call"].contains(&st);
                assert!(closed || k == "audience" || sentinel_trust::canonical_hex(st), "{k}: {st}");
            }
        }
        assert_eq!(v.as_object().unwrap().len(), 2);
    }
}
