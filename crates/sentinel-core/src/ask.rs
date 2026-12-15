//! Member alerts to the institution's fraud team: "is this really you?" during a call, and
//! "I think I've been scammed" (docs/MEMBER-ALERTS.md).
//!
//! The phone proves which enrolled member is asking without naming them to anyone else:
//!
//! * `tag = HMAC(K, "sentinel-ask-id/v1", institution, minute)`, first 16 bytes. Only the
//!   institution, which holds every member's `K`, can find the member; it builds an index of
//!   the current minute's tags once a minute when an alert arrives. Tags change every minute,
//!   so the Sentinel service carrying them cannot link two alerts from the same member.
//! * `proof = HMAC(K, "sentinel-ask/v1", institution, minute, kind, nonce)`: only the holder of
//!   `K` can make it; the random nonce stops replays.
//!
//! An alert carries no message, number or name: only the kind and the time. It never changes
//! what the phone shows about a call, so a forged alert can at worst bother the fraud team,
//! within the per-member limit.

use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// Minutes either side of the institution's clock an alert is accepted.
pub const SKEW_MINUTES: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AskKind {
    /// During a call: "someone says they are you; is this really you?"
    IsThisYou,
    /// "I think I've been scammed": the member wants the fraud team to reach them.
    ThinkScammed,
}

impl AskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AskKind::IsThisYou => "is-this-you",
            AskKind::ThinkScammed => "think-scammed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "is-this-you" => Some(AskKind::IsThisYou),
            "think-scammed" => Some(AskKind::ThinkScammed),
            _ => None,
        }
    }
}

/// What the phone sends (through the Sentinel service) to the institution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskRequest {
    pub format: u32,
    pub institution: String,
    pub kind: AskKind,
    pub minute: u64,
    /// Hex, 16 bytes.
    pub tag: String,
    /// Hex, 16 bytes.
    pub nonce: String,
    /// Hex, 32 bytes.
    pub proof: String,
}

pub fn tag(k: &[u8; 32], institution: &str, minute: u64) -> String {
    let h = sentinel_trust::hmac256(k, &[b"sentinel-ask-id/v1", institution.as_bytes(), &minute.to_be_bytes()]);
    hex::encode(&h[..16])
}

fn proof(k: &[u8; 32], institution: &str, minute: u64, kind: AskKind, nonce: &[u8]) -> [u8; 32] {
    sentinel_trust::hmac256(
        k,
        &[b"sentinel-ask/v1", institution.as_bytes(), &minute.to_be_bytes(), kind.as_str().as_bytes(), nonce],
    )
}

/// Make an alert for `institution` with the member's secret.
pub fn make(k: &[u8; 32], institution: &str, kind: AskKind, now: u64) -> AskRequest {
    let mut nonce = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
    let minute = now / 60;
    AskRequest {
        format: FORMAT,
        institution: institution.into(),
        kind,
        minute,
        tag: tag(k, institution, minute),
        nonce: hex::encode(nonce),
        proof: hex::encode(proof(k, institution, minute, kind, &nonce)),
    }
}

/// Institution side: is `r` well formed, recent, and proved by `k`? (The caller found `k` by
/// the tag.) Constant-time comparison of the proof.
pub fn verify(k: &[u8; 32], institution: &str, r: &AskRequest, now: u64) -> bool {
    let m = now / 60;
    if r.format != FORMAT || r.institution != institution || r.minute + SKEW_MINUTES < m || r.minute > m + SKEW_MINUTES
    {
        return false;
    }
    let (Ok(nonce), Ok(p)) = (hex::decode(&r.nonce), hex::decode(&r.proof)) else { return false };
    if nonce.len() != 16 || p.len() != 32 || tag(k, institution, r.minute) != r.tag {
        return false;
    }
    let want = proof(k, institution, r.minute, r.kind, &nonce);
    want.iter().zip(&p).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: [u8; 32] = [5; 32];
    const T: u64 = 1_796_000_000;

    #[test]
    fn an_alert_verifies_only_with_its_key_institution_and_time() {
        let r = make(&K, "harbor-financial", AskKind::IsThisYou, T);
        assert!(verify(&K, "harbor-financial", &r, T));
        assert!(verify(&K, "harbor-financial", &r, T + 60), "a minute of skew");
        assert!(!verify(&K, "harbor-financial", &r, T + 180), "too old");
        assert!(!verify(&[6; 32], "harbor-financial", &r, T), "another member");
        assert!(!verify(&K, "summit-card", &r, T), "another institution");
        let mut changed = r.clone();
        changed.kind = AskKind::ThinkScammed;
        assert!(!verify(&K, "harbor-financial", &changed, T), "kind is proved");
        let mut junk = r.clone();
        junk.proof = "00".into();
        assert!(!verify(&K, "harbor-financial", &junk, T));
    }

    #[test]
    fn tags_change_every_minute_and_alerts_carry_no_identity() {
        let a = make(&K, "harbor-financial", AskKind::IsThisYou, T);
        let b = make(&K, "harbor-financial", AskKind::IsThisYou, T + 60);
        assert_ne!(a.tag, b.tag);
        assert_ne!(a.nonce, make(&K, "harbor-financial", AskKind::IsThisYou, T).nonce);
        let j = serde_json::to_string(&a).unwrap();
        assert!(!j.contains(&hex::encode(K)));
        assert_eq!(AskKind::parse("think-scammed"), Some(AskKind::ThinkScammed));
        assert!(j.contains("\"kind\":\"is-this-you\""));
    }
}
