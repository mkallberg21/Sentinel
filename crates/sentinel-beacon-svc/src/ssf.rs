//! Shared Signals transmitter for the workforce edition (Phase 1 item W12; design
//! docs/workforce/PHASE0-DESIGN.md 9.4). Verified employee risk claims become Security Event
//! Tokens (RFC 8417) that any Shared Signals receiver (an identity provider, a SIEM) can
//! collect by polling (RFC 8936), signed ES256 with this service's transmitter key.
//!
//! * One event type: CAEP risk level change, emitted only when an employee's verified level
//!   changes. It carries the level, the previous level and the category from the closed list,
//!   and the employee's identity-provider subject; nothing from a device, call or message.
//! * Poll only (RFC 8936): the receiver asks, this service answers at once. No push to the
//!   receiver, no long-held connections, nothing sent to a phone.
//! * At most [`QUEUE_MAX`] undelivered tokens, each kept [`KEEP_SECS`]; acknowledged ones
//!   are dropped.
//!
//! VERIFY before a production receiver relies on it: the event type URI, the field names and
//! the level values (`LOW`, `MEDIUM`, `HIGH`) follow the CAEP 1.0 risk-level-change event as
//! drafted; check them against the final published CAEP and SSF specifications. Tested here
//! against this module's own reference receiver only (tests/staff.rs), not against Okta,
//! Microsoft Entra or any other product.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use sentinel_trust::devicekey::{RiskCategory, RiskLevel};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;

pub const RISK_LEVEL_CHANGE: &str = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change";
/// RFC 8936 delivery method id.
pub const POLL_METHOD: &str = "urn:ietf:rfc:8936";
pub const QUEUE_MAX: usize = 10_000;
pub const KEEP_SECS: u64 = 7 * 86_400;
pub const MAX_EVENTS_PER_POLL: usize = 100;

/// The transmitter's settings and signing key.
#[derive(Clone)]
pub struct Transmitter {
    /// `iss` of every token: this service's public URL.
    pub issuer: String,
    /// `aud` of every token: the receiver.
    pub audience: String,
    /// The identity provider that issued the employees' subject ids (`iss_sub` subjects).
    pub subject_issuer: String,
    pub key: Arc<sentinel_trust::sig::KeyPair>,
}

#[derive(Default)]
pub struct Queue {
    sets: VecDeque<(String, String, u64)>,
}

fn level_word(l: RiskLevel) -> &'static str {
    match l {
        RiskLevel::None => "LOW",
        RiskLevel::Elevated => "MEDIUM",
        RiskLevel::High => "HIGH",
    }
}

fn kid(t: &Transmitter) -> String {
    t.key.public.id[..16].to_string()
}

impl Transmitter {
    /// The public key as a JWK set (`x`, `y` from the SEC1 point).
    pub fn jwks(&self) -> serde_json::Value {
        let sec1 = hex::decode(&self.key.public.sec1).expect("hex");
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("valid key");
        // uncompressed SEC1: 0x04, then 32 bytes of x and 32 of y
        let pt = vk.to_sec1_point(false);
        let b = pt.as_bytes();
        serde_json::json!({"keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid(self),
            "x": B64.encode(&b[1..33]), "y": B64.encode(&b[33..65]),
        }]})
    }

    /// Transmitter configuration metadata (`/.well-known/ssf-configuration`).
    pub fn metadata(&self, jwks_uri: &str, poll_uri: &str) -> serde_json::Value {
        serde_json::json!({
            "spec_version": "1_0",
            "issuer": self.issuer,
            "jwks_uri": jwks_uri,
            "delivery_methods_supported": [POLL_METHOD],
            "events_supported": [RISK_LEVEL_CHANGE],
            "critical_subject_members": ["user"],
            "default_subjects": "ALL",
            "poll_endpoint": poll_uri,
        })
    }

    /// One signed Security Event Token for a level change.
    pub fn risk_level_change(
        &self,
        user: &str,
        previous: Option<RiskLevel>,
        current: RiskLevel,
        category: RiskCategory,
        jti: &str,
        now: u64,
    ) -> String {
        let header = serde_json::json!({"alg": "ES256", "typ": "secevent+jwt", "kid": kid(self)});
        let mut event = serde_json::json!({
            "principal": "USER",
            "current_level": level_word(current),
            "risk_reason": category,
            "event_timestamp": now,
        });
        if let Some(p) = previous {
            event["previous_level"] = level_word(p).into();
        }
        let payload = serde_json::json!({
            "iss": self.issuer,
            "aud": self.audience,
            "jti": jti,
            "iat": now,
            "sub_id": {"format": "iss_sub", "iss": self.subject_issuer, "sub": user},
            "events": {RISK_LEVEL_CHANGE: event},
        });
        let input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&header).expect("json")),
            B64.encode(serde_json::to_vec(&payload).expect("json"))
        );
        let sig = hex::decode(self.key.sign(input.as_bytes())).expect("hex");
        format!("{input}.{}", B64.encode(sig))
    }
}

impl Queue {
    pub fn push(&mut self, jti: String, set: String, now: u64) {
        self.sets.retain(|(_, _, at)| at + KEEP_SECS > now);
        while self.sets.len() >= QUEUE_MAX {
            self.sets.pop_front();
        }
        self.sets.push_back((jti, set, now));
    }

    /// RFC 8936: drop acknowledged tokens, then return up to `max` of the rest.
    pub fn poll(&mut self, ack: &[String], max: usize, now: u64) -> (Vec<(String, String)>, bool) {
        self.sets.retain(|(j, _, at)| !ack.contains(j) && at + KEEP_SECS > now);
        let n = max.min(MAX_EVENTS_PER_POLL);
        let out = self.sets.iter().take(n).map(|(j, s, _)| (j.clone(), s.clone())).collect();
        (out, self.sets.len() > n)
    }

    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}

/// RFC 8936 poll request. Unknown members are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollRequest {
    #[serde(default)]
    pub ack: Vec<String>,
    #[serde(default, rename = "maxEvents")]
    pub max_events: Option<usize>,
    /// Accepted for compatibility; this service always answers at once.
    #[serde(default, rename = "returnImmediately")]
    pub return_immediately: Option<bool>,
    /// Errors the receiver reports for tokens it could not process (logged as a count).
    #[serde(default, rename = "setErrs")]
    pub set_errs: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Serialize)]
pub struct PollResponse {
    pub sets: serde_json::Map<String, serde_json::Value>,
    #[serde(rename = "moreAvailable")]
    pub more_available: bool,
}
