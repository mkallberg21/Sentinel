//! Caller verification for contact centers (docs/CALLER-VERIFICATION.md): proof that the
//! person on the phone claiming to be a member holds the member's enrolled device.
//!
//! The reverse of the safe code: there the institution proves itself to the member; here the
//! member proves themselves to the institution, so a caller with the member's personal
//! details, a stolen password and a SIM-swapped number still fails.
//!
//! 1. Once, after enrollment, the app makes a device-bound signing key (Android Keystore or
//!    the Secure Enclave; non-exportable, use gated by the device's biometric or PIN) and
//!    registers the public half with the institution, proved with the enrollment secret `K`
//!    ([`register`]). The member is found by the per-minute tag of [`crate::ask::tag`], so the
//!    Sentinel service carrying it cannot link it to anyone.
//! 2. On a call, the agent's screen asks the institution's service for a challenge and reads
//!    its six digits to the caller.
//! 3. The caller types them into Sentinel, which asks: "Did YOU call Harbor Financial just
//!    now?" and offers Approve, Deny and "Harbor called me" (someone who calls the member and
//!    asks them to approve is relaying a takeover). Approve needs the biometric or PIN.
//! 4. The app signs the answer with the device key and proves it with `K` ([`answer`]). The
//!    service checks both against the member the challenge was issued for, and the agent's
//!    screen shows VERIFIED or NOT VERIFIED with a reason code ([`Reason`]).
//!
//! Pull only: nothing is pushed to the phone, nothing runs in the background, and the code
//! only travels from the institution to the caller.
//!
//! Limits, stated plainly: a member who is talked into approving a code read to them by a
//! scammer passes (the approval screen and the "called me" answer are the defence, and the
//! institution should give codes only on calls the member placed); a phone that is unlocked
//! and in the attacker's hands passes; key attestation (proof the key is in hardware) is
//! recorded as the app's claim and not yet checked against Google's or Apple's attestation
//! service.

use crate::ask;
use sentinel_trust::sig::{self, KeyPair, PublicKey};
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// How long a challenge code can be answered.
pub const CODE_TTL_SECS: u64 = 120;
/// A device key younger than this does not verify (a SIM-swapper who gets a fresh enrollment
/// link registers a fresh key). Institutions may shorten it for keys registered in a branch.
pub const DEFAULT_COOLING_SECS: u64 = 72 * 3600;

const ANSWER_LABEL: &[u8] = b"sentinel-member-verify/v1|";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// "Yes, I called and I am the one on the line."
    Approve,
    /// "No, this is not me."
    Deny,
    /// "The institution called me and asked me to enter this": a relayed takeover.
    TheyCalledMe,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Approve => "approve",
            Decision::Deny => "deny",
            Decision::TheyCalledMe => "they-called-me",
        }
    }
}

/// What the agent sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Pending,
    Verified,
    NotVerified,
}

/// Why a challenge did not verify. Every NOT VERIFIED carries exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// The member has no registered device key: verify another way.
    NoDevice,
    /// No answer from the member's device before the code expired.
    NoAnswer,
    /// The member's device said "this is not me".
    MemberDenied,
    /// The member's device said the institution called them: treat the caller as an attacker.
    MemberReportsInboundCall,
    /// The code was entered on a different member's enrolled device (an attacker's own).
    WrongMember,
    /// The answer was not signed by the member's registered device key.
    BadSignature,
    /// The member's device key was registered too recently (re-enrollment, possible SIM swap).
    DeviceTooNew,
    /// The institution requires a hardware-backed key and this one is not.
    KeyNotHardware,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::NoDevice => "no-device",
            Reason::NoAnswer => "no-answer",
            Reason::MemberDenied => "member-denied",
            Reason::MemberReportsInboundCall => "member-reports-inbound-call",
            Reason::WrongMember => "wrong-member",
            Reason::BadSignature => "bad-signature",
            Reason::DeviceTooNew => "device-too-new",
            Reason::KeyNotHardware => "key-not-hardware",
        }
    }
}

/// Registration of the device key, sent once through the Sentinel service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRegistration {
    pub format: u32,
    pub institution: String,
    pub minute: u64,
    /// [`crate::ask::tag`]: finds the member at the institution only.
    pub tag: String,
    /// Hex, 16 bytes.
    pub nonce: String,
    pub key: PublicKey,
    /// The app's claim that the key is hardware-backed and use-gated by biometric or PIN.
    pub hardware: bool,
    /// Hex, 32 bytes: `HMAC(K, "sentinel-member-key/v1", institution, minute, key id, hardware, nonce)`.
    pub proof: String,
}

/// The signed part of an answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerBody {
    pub format: u32,
    pub institution: String,
    /// The six digits the agent read out.
    pub code: String,
    pub decision: Decision,
    pub minute: u64,
    pub tag: String,
    /// Hex, 16 bytes.
    pub nonce: String,
    /// The registered device key that signs.
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub body: AnswerBody,
    /// Hex, 32 bytes: `HMAC(K, "sentinel-member-answer/v1", signing bytes)`.
    pub proof: String,
    /// The device key's P-256 signature over [`signing_bytes`].
    pub sig: String,
}

fn nonce() -> [u8; 16] {
    let mut n = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut n);
    n
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

fn minute_ok(minute: u64, now: u64) -> bool {
    let m = now / 60;
    minute + ask::SKEW_MINUTES >= m && minute <= m + ask::SKEW_MINUTES
}

fn reg_proof(k: &[u8; 32], institution: &str, minute: u64, key_id: &str, hardware: bool, nonce: &[u8]) -> [u8; 32] {
    sentinel_trust::hmac256(
        k,
        &[
            b"sentinel-member-key/v1",
            institution.as_bytes(),
            &minute.to_be_bytes(),
            key_id.as_bytes(),
            &[hardware as u8],
            nonce,
        ],
    )
}

/// The app: register `key` (whose secret half stays in the device's key store).
pub fn register(k: &[u8; 32], institution: &str, key: &PublicKey, hardware: bool, now: u64) -> KeyRegistration {
    let n = nonce();
    let minute = now / 60;
    KeyRegistration {
        format: FORMAT,
        institution: institution.into(),
        minute,
        tag: ask::tag(k, institution, minute),
        nonce: hex::encode(n),
        key: key.clone(),
        hardware,
        proof: hex::encode(reg_proof(k, institution, minute, &key.id, hardware, &n)),
    }
}

/// The institution: is `r` recent and proved with `k` (found by the tag)?
pub fn check_registration(k: &[u8; 32], institution: &str, r: &KeyRegistration, now: u64) -> bool {
    if r.format != FORMAT || r.institution != institution || !minute_ok(r.minute, now) {
        return false;
    }
    let (Ok(n), Ok(p)) = (hex::decode(&r.nonce), hex::decode(&r.proof)) else { return false };
    if n.len() != 16 || p.len() != 32 || ask::tag(k, institution, r.minute) != r.tag {
        return false;
    }
    // the key must be a well-formed P-256 key whose id is its hash
    if !sentinel_trust::canonical_hex(&r.key.sec1)
        || hex::decode(&r.key.sec1).ok().map(|b| sentinel_trust::h256(&b)) != Some(r.key.id.clone())
    {
        return false;
    }
    ct_eq(&reg_proof(k, institution, r.minute, &r.key.id, r.hardware, &n), &p)
}

/// The bytes the device key signs (the phone passes these to its key store).
pub fn signing_bytes(b: &AnswerBody) -> Vec<u8> {
    let mut v = ANSWER_LABEL.to_vec();
    v.extend_from_slice(sentinel_trust::canon(b).as_bytes());
    v
}

/// Six ASCII digits, nothing else.
pub fn six_digits(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// The body of an answer, before signing (phones sign [`signing_bytes`] in their key store,
/// then call [`seal`]).
pub fn body(k: &[u8; 32], institution: &str, code: &str, decision: Decision, key_id: &str, now: u64) -> AnswerBody {
    let minute = now / 60;
    AnswerBody {
        format: FORMAT,
        institution: institution.into(),
        code: code.into(),
        decision,
        minute,
        tag: ask::tag(k, institution, minute),
        nonce: hex::encode(nonce()),
        key_id: key_id.into(),
    }
}

/// Add the enrollment-secret proof to a body the device key has signed.
pub fn seal(k: &[u8; 32], body: AnswerBody, sig: String) -> Answer {
    let proof = hex::encode(sentinel_trust::hmac256(k, &[b"sentinel-member-answer/v1", &signing_bytes(&body)]));
    Answer { body, proof, sig }
}

/// Make a complete answer with a software key (desktop app and tests).
pub fn answer(k: &[u8; 32], key: &KeyPair, institution: &str, code: &str, decision: Decision, now: u64) -> Answer {
    let b = body(k, institution, code, decision, key.id(), now);
    let sig = key.sign(signing_bytes(&b));
    seal(k, b, sig)
}

/// The institution: is the answer recent, for this institution, proved with `k` and signed by
/// `key`? Returns the failing reason (only [`Reason::BadSignature`] is possible here; a bad
/// proof means the member was not found and the caller answers 403).
pub fn check_answer(
    k: &[u8; 32],
    institution: &str,
    key: &PublicKey,
    a: &Answer,
    now: u64,
) -> Result<(), Option<Reason>> {
    let b = &a.body;
    if b.format != FORMAT || b.institution != institution || !minute_ok(b.minute, now) || !six_digits(&b.code) {
        return Err(None);
    }
    let Ok(p) = hex::decode(&a.proof) else { return Err(None) };
    let n = hex::decode(&b.nonce).unwrap_or_default();
    if n.len() != 16 || ask::tag(k, institution, b.minute) != b.tag {
        return Err(None);
    }
    let want = sentinel_trust::hmac256(k, &[b"sentinel-member-answer/v1", &signing_bytes(b)]);
    if !ct_eq(&want, &p) {
        return Err(None);
    }
    if b.key_id != key.id || !sig::verify(key, signing_bytes(b), &a.sig) {
        return Err(Some(Reason::BadSignature));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const K: [u8; 32] = [7; 32];
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn registration_is_proved_with_the_enrollment_secret() {
        let dev = KeyPair::generate();
        let r = register(&K, "harbor-financial", &dev.public, true, NOW);
        assert!(check_registration(&K, "harbor-financial", &r, NOW + 30));
        assert!(!check_registration(&[8; 32], "harbor-financial", &r, NOW), "another member's secret");
        assert!(!check_registration(&K, "summit-card", &r, NOW), "another institution");
        assert!(!check_registration(&K, "harbor-financial", &r, NOW + 600), "too old");
        let mut swapped = r.clone();
        swapped.key = KeyPair::generate().public;
        assert!(!check_registration(&K, "harbor-financial", &swapped, NOW), "key swapped in transit");
        let mut soft = r.clone();
        soft.hardware = false;
        assert!(!check_registration(&K, "harbor-financial", &soft, NOW), "hardware claim is proved too");
        let mut bad_id = r;
        bad_id.key.id = "00".repeat(32);
        assert!(!check_registration(&K, "harbor-financial", &bad_id, NOW));
    }

    #[test]
    fn answers_need_both_the_secret_and_the_device_key() {
        let dev = KeyPair::generate();
        let a = answer(&K, &dev, "harbor-financial", "123456", Decision::Approve, NOW);
        assert_eq!(check_answer(&K, "harbor-financial", &dev.public, &a, NOW), Ok(()));
        // the enrollment secret alone (copied from a backup) is not enough
        let thief = KeyPair::generate();
        let forged = answer(&K, &thief, "harbor-financial", "123456", Decision::Approve, NOW);
        assert_eq!(check_answer(&K, "harbor-financial", &dev.public, &forged, NOW), Err(Some(Reason::BadSignature)));
        // the device key with another secret does not find this member
        let other = answer(&[9; 32], &dev, "harbor-financial", "123456", Decision::Approve, NOW);
        assert_eq!(check_answer(&K, "harbor-financial", &dev.public, &other, NOW), Err(None));
        // the decision is signed: Deny cannot be turned into Approve in transit
        let mut flipped = answer(&K, &dev, "harbor-financial", "123456", Decision::Deny, NOW);
        flipped.body.decision = Decision::Approve;
        assert_eq!(check_answer(&K, "harbor-financial", &dev.public, &flipped, NOW), Err(None));
        assert_eq!(check_answer(&K, "harbor-financial", &dev.public, &a, NOW + 600), Err(None), "stale");
        let bad = answer(&K, &dev, "harbor-financial", "12345x", Decision::Approve, NOW);
        assert_eq!(check_answer(&K, "harbor-financial", &dev.public, &bad, NOW), Err(None));
        assert_eq!(Reason::MemberReportsInboundCall.as_str(), "member-reports-inbound-call");
        assert_eq!(serde_json::to_value(Reason::DeviceTooNew).unwrap(), "device-too-new");
    }
}
