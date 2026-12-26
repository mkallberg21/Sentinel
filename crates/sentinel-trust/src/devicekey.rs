//! Device-bound key statements for the workforce edition (docs/workforce/PHASE0-DESIGN.md D3,
//! Phase 1 item W3): what an enrolled employee device signs, and how the company's staff
//! service checks it.
//!
//! The key is made by the platform key store (Android Keystore or StrongBox, the Secure
//! Enclave, a TPM), never leaves the hardware and needs the employee's biometric or device PIN
//! for each use. This module holds no secret: phones sign [`signing_bytes`] in their key store
//! and the service verifies with [`verify`].
//!
//! Four statements, each `deny_unknown_fields` with no free-text field, so no message, call,
//! link, app name or contact can ride along (D5):
//!
//! * [`Statement::Registration`]: the device key's public half, bound to the employee's
//!   identity-provider subject id after their sign-in or an IT code (proof of possession).
//! * [`Statement::Approval`]: the employee's answer to a help-desk check they started (design
//!   6.2; pull only, D4): the challenge id, the code the agent read, and approve, decline or
//!   "someone called me".
//! * [`Statement::Payment`]: a payment or bank-detail change verification (6.3): case id, the
//!   directory entry it was checked against, and the result.
//! * [`Statement::Risk`]: the short-lived risk claim (9.3): level and one coarse category.
//!
//! Every statement names the tenant, the employee and the device key, carries `issued_at`,
//! `expires_at` (at most 5 minutes later), a 16-byte nonce and the audience it is for, so it
//! cannot be replayed to another receiver or after it expires. The caller keeps a
//! [`NonceLog`] to refuse replays within the window.
//!
//! Limits, stated plainly: key attestation (proof the key is in hardware) is carried as the
//! platform's certificate chain and recorded, not yet checked against Google's, Apple's or
//! the TPM maker's roots (GAP); an unlocked phone in an attacker's hands passes.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::sig::{self, PublicKey};

pub const FORMAT: u32 = 1;
/// The longest a statement may live.
pub const MAX_LIFETIME_SECS: u64 = 300;
/// Clock skew tolerated for `issued_at` in the future.
pub const SKEW_SECS: u64 = 30;

const LABEL: &[u8] = b"sentinel-staff-device/v1\n";

/// Where the device key lives, as the platform reports it. `SoftwareKey` may enroll; company
/// policy can refuse it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStore {
    Strongbox,
    Tee,
    SecureEnclave,
    Tpm,
    SoftwareKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalDecision {
    Approve,
    Decline,
    /// "Someone called me": the help desk did not start this, someone is relaying a takeover.
    SomeoneCalledMe,
}

/// The device's own state when it answered, from the shield: never an app name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceState {
    Ok,
    RemoteAccessActive,
    ScreenShared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PaymentResult {
    /// The request matched the directory entry's verified route.
    Verified,
    /// It did not: hold the payment.
    NotVerified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    None,
    Elevated,
    High,
}

/// The closed category list of design section 9.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskCategory {
    None,
    UnverifiedContact,
    RemoteAccessDuringCall,
    ScreenShareDuringCall,
    ScamLink,
    Posture,
    HelpdeskCheckFailed,
}

/// What an employee reports to security (design 6.7): one category from a closed list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportCategory {
    ImpersonationCall,
    ImpersonationText,
    ImpersonationEmail,
    ImpersonationChat,
    ScamLink,
    RemoteAccessRequest,
    PaymentRequest,
    CodeRequest,
    Other,
}

/// Sentinel's verdict on the item the employee is reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportVerdict {
    /// It claimed a directory contact or institution and the proof said otherwise.
    Contradicted,
    /// Nothing could be confirmed either way.
    Unverified,
    /// It was verified, and the employee is reporting it anyway.
    Verified,
}

/// The employee's optional attachment, bound by hash: the content itself travels next to
/// the statement only after a separate confirmation, and never inside it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRef {
    /// SHA-256 of the attachment bytes, hex.
    pub sha256: String,
    pub bytes: u32,
}

/// Largest attachment an employee may send with a report.
pub const MAX_ATTACHMENT_BYTES: u32 = 64 * 1024;
/// How far back a reported item may be.
pub const MAX_REPORT_AGE_SECS: u64 = 7 * 86_400;

/// Why an employee disputes a risk alert (design 9.6): a closed list, no free text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppealReason {
    /// The call or message was genuine.
    RealCall,
    /// The employee started the remote-access session or link themselves (for example with IT).
    MyOwnAction,
    Other,
}

/// How far back an appealed alert may be.
pub const MAX_APPEAL_AGE_SECS: u64 = 7 * 86_400;

/// Fields every statement carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: u32,
    pub tenant: String,
    /// The identity provider's subject id for the employee (opaque, not a name).
    pub user: String,
    /// SHA-256 of the device key (as [`PublicKey::id`]).
    pub device_key: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// 16 random bytes, hex.
    pub nonce: String,
    /// The receiver: the staff service id or the identity provider.
    pub audience: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Statement {
    Registration {
        #[serde(flatten)]
        env: Envelope,
        /// The device key's compressed SEC1 point, hex (must hash to `device_key`).
        public_sec1: String,
        store: KeyStore,
        /// The platform's attestation certificate chain, base64 DER, leaf first. Recorded;
        /// not yet verified (GAP).
        #[serde(default)]
        attestation: Vec<String>,
        /// The one-time code IT issued, when enrollment is not through an IdP sign-in.
        #[serde(default)]
        it_code: Option<String>,
    },
    Approval {
        #[serde(flatten)]
        env: Envelope,
        /// The staff service's challenge id, hex.
        challenge: String,
        /// The digits the help-desk agent read out.
        code: String,
        decision: ApprovalDecision,
        device_state: DeviceState,
    },
    Payment {
        #[serde(flatten)]
        env: Envelope,
        /// The finance workflow's case id.
        case: String,
        /// The directory entry checked against (`<tenant>/<entry>`).
        entry: String,
        result: PaymentResult,
    },
    Risk {
        #[serde(flatten)]
        env: Envelope,
        level: RiskLevel,
        category: RiskCategory,
    },
    /// "This was a mistake" on a risk alert (design 9.6): goes to the help desk, which verifies
    /// the employee; a verified check then clears the risk at the staff service.
    Appeal {
        #[serde(flatten)]
        env: Envelope,
        /// `issued_at` of the risk claim being disputed.
        about_issued_at: u64,
        category: RiskCategory,
        reason: AppealReason,
    },
    /// "Report this to security" (design 6.7), sent only when the employee taps it after
    /// seeing [`report_preview`].
    Report {
        #[serde(flatten)]
        env: Envelope,
        category: ReportCategory,
        verdict: ReportVerdict,
        /// When the item arrived, to the minute (Unix seconds, a multiple of 60).
        seen_at: u64,
        /// The directory contact it claimed to be (`<tenant>/<entry>`), if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        claimed: Option<String>,
        /// The attachment the employee chose to add, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment: Option<AttachmentRef>,
    },
}

impl Statement {
    pub fn envelope(&self) -> &Envelope {
        match self {
            Statement::Registration { env, .. }
            | Statement::Approval { env, .. }
            | Statement::Payment { env, .. }
            | Statement::Risk { env, .. }
            | Statement::Report { env, .. }
            | Statement::Appeal { env, .. } => env,
        }
    }
}

/// A statement and the device key's signature over [`signing_bytes`] (raw `r || s`, hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub statement: Statement,
    pub sig: String,
}

/// What the device key signs: a fixed label, then the canonical JSON of the statement.
pub fn signing_bytes(s: &Statement) -> Vec<u8> {
    let mut v = LABEL.to_vec();
    v.extend_from_slice(crate::canon(s).as_bytes());
    v
}

/// Seal a statement with the platform key store's DER signature.
pub fn seal(statement: Statement, der_sig: &[u8]) -> Option<Signed> {
    let raw = sig::der_to_raw(der_sig)?;
    Some(Signed { statement, sig: hex::encode(raw) })
}

/// Why a statement was refused. Every refusal carries exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    /// Format, ids, nonce, code or chain malformed, or a field outside its closed form.
    Malformed,
    WrongTenant,
    WrongAudience,
    /// No registered key with this id for this tenant.
    UnknownDevice,
    /// The key is registered to a different employee.
    WrongUser,
    RevokedDevice,
    /// Expired, issued in the future, or living longer than 5 minutes.
    Expired,
    Replayed,
    BadSignature,
    /// A registration whose public key does not hash to its key id.
    KeyMismatch,
    /// Company policy requires a hardware-backed key.
    SoftwareKeyRefused,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::WrongTenant => "wrong-tenant",
            Refusal::WrongAudience => "wrong-audience",
            Refusal::UnknownDevice => "unknown-device",
            Refusal::WrongUser => "wrong-user",
            Refusal::RevokedDevice => "revoked-device",
            Refusal::Expired => "expired",
            Refusal::Replayed => "replayed",
            Refusal::BadSignature => "bad-signature",
            Refusal::KeyMismatch => "key-mismatch",
            Refusal::SoftwareKeyRefused => "software-key-refused",
        }
    }
}

/// A registered device key, as the staff service keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registered {
    pub key: PublicKey,
    pub user: String,
    pub store: KeyStore,
    pub revoked: bool,
}

/// Nonces seen within the lifetime window, so a statement is accepted once.
#[derive(Default, Debug)]
pub struct NonceLog {
    seen: HashMap<String, u64>,
}

impl NonceLog {
    /// Record `nonce` until `until`; false if it was already seen and is still live.
    fn first_use(&mut self, nonce: &str, until: u64, now: u64) -> bool {
        self.seen.retain(|_, t| *t >= now);
        if self.seen.contains_key(nonce) {
            return false;
        }
        self.seen.insert(nonce.to_string(), until);
        true
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// What the receiver expects.
pub struct Expect<'a> {
    pub tenant: &'a str,
    pub audience: &'a str,
    /// Refuse [`KeyStore::SoftwareKey`] registrations.
    pub hardware_only: bool,
}

fn id_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@:/-".contains(&b))
}

fn hex_len(s: &str, n: usize) -> bool {
    s.len() == n && crate::canonical_hex(s)
}

fn well_formed(s: &Statement) -> bool {
    let e = s.envelope();
    let base = e.format == FORMAT
        && id_ok(&e.tenant, 64)
        && id_ok(&e.user, 128)
        && id_ok(&e.audience, 128)
        && hex_len(&e.device_key, 64)
        && hex_len(&e.nonce, 32);
    base && match s {
        Statement::Registration { public_sec1, attestation, it_code, .. } => {
            hex_len(public_sec1, 66)
                && attestation.len() <= 8
                && attestation
                    .iter()
                    .all(|c| c.len() <= 8192 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)))
                && it_code
                    .as_deref()
                    .is_none_or(|c| (6..=12).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_digit()))
        }
        Statement::Approval { challenge, code, .. } => {
            hex_len(challenge, 32) && (6..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_digit())
        }
        Statement::Payment { case, entry, .. } => {
            id_ok(case, 64) && entry.split_once('/').is_some_and(|(t, id)| t == e.tenant && id_ok(id, 64))
        }
        Statement::Risk { level, category, .. } => (*level == RiskLevel::None) == (*category == RiskCategory::None),
        Statement::Appeal { about_issued_at, category, .. } => {
            *category != RiskCategory::None
                && *about_issued_at <= e.issued_at
                && e.issued_at - about_issued_at <= MAX_APPEAL_AGE_SECS
        }
        Statement::Report { seen_at, claimed, attachment, .. } => {
            seen_at % 60 == 0
                && *seen_at <= e.issued_at
                && e.issued_at - seen_at <= MAX_REPORT_AGE_SECS
                && claimed
                    .as_deref()
                    .is_none_or(|c| c.split_once('/').is_some_and(|(t, id)| t == e.tenant && id_ok(id, 64)))
                && attachment
                    .as_ref()
                    .is_none_or(|a| hex_len(&a.sha256, 64) && a.bytes > 0 && a.bytes <= MAX_ATTACHMENT_BYTES)
        }
    }
}

/// Exactly what a report will send, one line per field, for the screen the employee sees
/// before tapping Send. Every field of the statement is listed (a test checks no field is
/// left out), so nothing travels that the employee was not shown.
pub fn report_preview(s: &Statement) -> Option<Vec<String>> {
    let Statement::Report { env, category, verdict, seen_at, claimed, attachment } = s else {
        return None;
    };
    let word = |v: &dyn erased::Named| v.name();
    let mut v = vec![
        format!("To: your company's security team ({})", env.tenant),
        format!("From: you ({}), on this work phone", env.user),
        format!("What: {}", word(category)),
        format!("Sentinel's verdict: {}", word(verdict)),
        format!("When it arrived: {} (to the minute, UTC)", crate::devicekey::utc_minute(*seen_at)),
    ];
    if let Some(c) = claimed {
        v.push(format!("It claimed to be: {c}"));
    }
    v.push(match attachment {
        Some(a) => format!("Attachment you chose to add: {} bytes", a.bytes),
        None => "No message content, number, link or contact is sent".into(),
    });
    v.push("Also sent so the report cannot be forged or replayed: this phone's key id, a one-time number, the time and the receiver".into());
    Some(v)
}

mod erased {
    pub trait Named {
        fn name(&self) -> String;
    }
    impl<T: serde::Serialize> Named for T {
        fn name(&self) -> String {
            serde_json::to_value(self).ok().and_then(|v| v.as_str().map(|s| s.replace('-', " "))).unwrap_or_default()
        }
    }
}

/// `YYYY-MM-DD HH:MM` for Unix seconds.
pub fn utc_minute(t: u64) -> String {
    let days = t / 86_400;
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let sec = t % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", sec / 3600, sec % 3600 / 60)
}

/// Check a signed statement. `lookup` finds a registered key by id (for a registration it is
/// not consulted: the key comes in the statement and is checked against its id). On success
/// the nonce is recorded and the statement returned.
pub fn verify(
    signed: &Signed,
    expect: &Expect,
    lookup: &dyn Fn(&str) -> Option<Registered>,
    nonces: &mut NonceLog,
    now: u64,
) -> Result<Statement, Refusal> {
    let s = &signed.statement;
    if !well_formed(s) || !hex_len(&signed.sig, 128) {
        return Err(Refusal::Malformed);
    }
    let e = s.envelope();
    if e.tenant != expect.tenant {
        return Err(Refusal::WrongTenant);
    }
    if e.audience != expect.audience {
        return Err(Refusal::WrongAudience);
    }
    if e.expires_at <= e.issued_at
        || e.expires_at - e.issued_at > MAX_LIFETIME_SECS
        || now >= e.expires_at
        || e.issued_at > now + SKEW_SECS
    {
        return Err(Refusal::Expired);
    }
    let key = match s {
        Statement::Registration { public_sec1, store, .. } => {
            let b = hex::decode(public_sec1).map_err(|_| Refusal::Malformed)?;
            let k = PublicKey::parse_sec1(&b).ok_or(Refusal::Malformed)?;
            if k.id != e.device_key {
                return Err(Refusal::KeyMismatch);
            }
            if expect.hardware_only && *store == KeyStore::SoftwareKey {
                return Err(Refusal::SoftwareKeyRefused);
            }
            k
        }
        _ => {
            let r = lookup(&e.device_key).ok_or(Refusal::UnknownDevice)?;
            if r.revoked {
                return Err(Refusal::RevokedDevice);
            }
            if r.user != e.user {
                return Err(Refusal::WrongUser);
            }
            r.key
        }
    };
    if !sig::verify(&key, signing_bytes(s), &signed.sig) {
        return Err(Refusal::BadSignature);
    }
    if !nonces.first_use(&e.nonce, e.expires_at, now) {
        return Err(Refusal::Replayed);
    }
    Ok(s.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::KeyPair;

    const NOW: u64 = 1_781_546_520;

    fn env(kp: &KeyPair, user: &str, nonce: u8) -> Envelope {
        Envelope {
            format: FORMAT,
            tenant: "harbor-cu-staff".into(),
            user: user.into(),
            device_key: kp.public.id.clone(),
            issued_at: NOW,
            expires_at: NOW + 120,
            nonce: hex::encode([nonce; 16]),
            audience: "harbor-cu-staff-service".into(),
        }
    }

    fn sign(kp: &KeyPair, s: Statement) -> Signed {
        let sig = kp.sign(signing_bytes(&s));
        Signed { statement: s, sig }
    }

    fn expect() -> Expect<'static> {
        Expect { tenant: "harbor-cu-staff", audience: "harbor-cu-staff-service", hardware_only: true }
    }

    fn approval(kp: &KeyPair, user: &str, nonce: u8, state: DeviceState) -> Statement {
        Statement::Approval {
            env: env(kp, user, nonce),
            challenge: "ab".repeat(16),
            code: "482913".into(),
            decision: ApprovalDecision::Approve,
            device_state: state,
        }
    }

    fn registered(kp: &KeyPair, user: &str, revoked: bool) -> Registered {
        Registered { key: kp.public.clone(), user: user.into(), store: KeyStore::Strongbox, revoked }
    }

    #[test]
    fn registration_proves_possession_and_policy_applies() {
        let kp = KeyPair::generate();
        let reg = |store, sec1: String| Statement::Registration {
            env: env(&kp, "00u1pat", 1),
            public_sec1: sec1,
            store,
            attestation: vec!["MIIBszCCAVmgAwIBAgIUQ0==".into()],
            it_code: None,
        };
        let mut n = NonceLog::default();
        let none = |_: &str| None;
        let ok = sign(&kp, reg(KeyStore::Strongbox, kp.public.sec1.clone()));
        assert!(matches!(verify(&ok, &expect(), &none, &mut n, NOW), Ok(Statement::Registration { .. })));
        // a software key is refused when policy needs hardware
        let soft = sign(
            &kp,
            Statement::Registration {
                env: env(&kp, "00u1pat", 2),
                public_sec1: kp.public.sec1.clone(),
                store: KeyStore::SoftwareKey,
                attestation: vec![],
                it_code: None,
            },
        );
        assert_eq!(verify(&soft, &expect(), &none, &mut n, NOW), Err(Refusal::SoftwareKeyRefused));
        // another key's public half under this key id
        let other = KeyPair::generate();
        let swapped = sign(
            &other,
            Statement::Registration {
                env: env(&kp, "00u1pat", 3),
                public_sec1: other.public.sec1.clone(),
                store: KeyStore::Strongbox,
                attestation: vec![],
                it_code: None,
            },
        );
        assert_eq!(verify(&swapped, &expect(), &none, &mut n, NOW), Err(Refusal::KeyMismatch));
        // signed by someone else
        let forged = Signed { statement: reg(KeyStore::Strongbox, kp.public.sec1.clone()), sig: other.sign(b"x") };
        let mut fresh = NonceLog::default();
        assert_eq!(verify(&forged, &expect(), &none, &mut fresh, NOW), Err(Refusal::BadSignature));
    }

    #[test]
    fn help_desk_approval_acceptance_cases() {
        // design 6.2 acceptance tests at the format level
        let kp = KeyPair::generate();
        let pat = |id: &str| (id == kp.public.id).then(|| registered(&kp, "00u1pat", false));
        let mut n = NonceLog::default();
        let good = sign(&kp, approval(&kp, "00u1pat", 1, DeviceState::Ok));
        let st = verify(&good, &expect(), &pat, &mut n, NOW + 10).unwrap();
        assert!(matches!(
            st,
            Statement::Approval { decision: ApprovalDecision::Approve, device_state: DeviceState::Ok, .. }
        ));
        // replayed
        assert_eq!(verify(&good, &expect(), &pat, &mut n, NOW + 11), Err(Refusal::Replayed));
        // a fresh device with the user's number and no registered key (SIM swap)
        let thief = KeyPair::generate();
        let sim = sign(&thief, approval(&thief, "00u1pat", 2, DeviceState::Ok));
        assert_eq!(verify(&sim, &expect(), &pat, &mut n, NOW), Err(Refusal::UnknownDevice));
        // revoked
        let revoked = |id: &str| (id == kp.public.id).then(|| registered(&kp, "00u1pat", true));
        let a = sign(&kp, approval(&kp, "00u1pat", 3, DeviceState::Ok));
        assert_eq!(verify(&a, &expect(), &revoked, &mut n, NOW), Err(Refusal::RevokedDevice));
        // the key belongs to another employee
        let b = sign(&kp, approval(&kp, "00u9sam", 4, DeviceState::Ok));
        assert_eq!(verify(&b, &expect(), &pat, &mut n, NOW), Err(Refusal::WrongUser));
        // expired, and one that tries to live longer than 5 minutes
        let c = sign(&kp, approval(&kp, "00u1pat", 5, DeviceState::Ok));
        assert_eq!(verify(&c, &expect(), &pat, &mut n, NOW + 120), Err(Refusal::Expired));
        let mut long = approval(&kp, "00u1pat", 6, DeviceState::Ok);
        if let Statement::Approval { env, .. } = &mut long {
            env.expires_at = NOW + MAX_LIFETIME_SECS + 1;
        }
        assert_eq!(verify(&sign(&kp, long), &expect(), &pat, &mut n, NOW), Err(Refusal::Expired));
        // sent to another receiver
        let d = sign(&kp, approval(&kp, "00u1pat", 7, DeviceState::Ok));
        let other = Expect { audience: "login.microsoftonline.example", ..expect() };
        assert_eq!(verify(&d, &other, &pat, &mut n, NOW), Err(Refusal::WrongAudience));
        // a changed code after signing
        let mut e = sign(&kp, approval(&kp, "00u1pat", 8, DeviceState::Ok));
        if let Statement::Approval { code, .. } = &mut e.statement {
            *code = "000000".into();
        }
        assert_eq!(verify(&e, &expect(), &pat, &mut n, NOW), Err(Refusal::BadSignature));
        // remote access active is carried for the service to answer device-at-risk
        let f = sign(&kp, approval(&kp, "00u1pat", 9, DeviceState::RemoteAccessActive));
        assert!(matches!(
            verify(&f, &expect(), &pat, &mut n, NOW),
            Ok(Statement::Approval { device_state: DeviceState::RemoteAccessActive, .. })
        ));
    }

    #[test]
    fn payment_and_risk_statements_have_closed_forms() {
        let kp = KeyPair::generate();
        let pat = |id: &str| (id == kp.public.id).then(|| registered(&kp, "00u1pat", false));
        let mut n = NonceLog::default();
        let pay = |entry: &str, nonce| Statement::Payment {
            env: env(&kp, "00u1pat", nonce),
            case: "WIRE-2027-0042".into(),
            entry: entry.into(),
            result: PaymentResult::NotVerified,
        };
        assert!(verify(&sign(&kp, pay("harbor-cu-staff/vendor-acme", 1)), &expect(), &pat, &mut n, NOW).is_ok());
        // an entry of another tenant
        assert_eq!(
            verify(&sign(&kp, pay("other-co/vendor-acme", 2)), &expect(), &pat, &mut n, NOW),
            Err(Refusal::Malformed)
        );
        let risk = |level, category, nonce| Statement::Risk { env: env(&kp, "00u1pat", nonce), level, category };
        assert!(verify(
            &sign(&kp, risk(RiskLevel::High, RiskCategory::RemoteAccessDuringCall, 3)),
            &expect(),
            &pat,
            &mut n,
            NOW
        )
        .is_ok());
        assert!(verify(&sign(&kp, risk(RiskLevel::None, RiskCategory::None, 4)), &expect(), &pat, &mut n, NOW).is_ok());
        // a level without a category, or a category with level none
        assert_eq!(
            verify(&sign(&kp, risk(RiskLevel::High, RiskCategory::None, 5)), &expect(), &pat, &mut n, NOW),
            Err(Refusal::Malformed)
        );
        assert_eq!(
            verify(&sign(&kp, risk(RiskLevel::None, RiskCategory::ScamLink, 6)), &expect(), &pat, &mut n, NOW),
            Err(Refusal::Malformed)
        );
    }

    #[test]
    fn no_field_can_carry_content() {
        // unknown fields are refused at parse time, so a note, a number or a URL cannot ride along
        let kp = KeyPair::generate();
        let s = sign(
            &kp,
            Statement::Risk { env: env(&kp, "00u1pat", 1), level: RiskLevel::High, category: RiskCategory::ScamLink },
        );
        let mut v = serde_json::to_value(&s).unwrap();
        v["statement"]["url"] = "https://harbor-cu-login.example".into();
        assert!(serde_json::from_value::<Signed>(v).is_err());
        let mut v = serde_json::to_value(&s).unwrap();
        v["statement"]["category"] = "called-by-+18005550100".into();
        assert!(serde_json::from_value::<Signed>(v).is_err());
        // the same for every statement kind (flatten plus deny_unknown_fields is checked, not assumed)
        let all = [
            approval(&kp, "00u1pat", 2, DeviceState::Ok),
            Statement::Payment {
                env: env(&kp, "00u1pat", 3),
                case: "C1".into(),
                entry: "harbor-cu-staff/v".into(),
                result: PaymentResult::Verified,
            },
            Statement::Registration {
                env: env(&kp, "00u1pat", 4),
                public_sec1: kp.public.sec1.clone(),
                store: KeyStore::Tee,
                attestation: vec![],
                it_code: None,
            },
            Statement::Appeal {
                env: env(&kp, "00u1pat", 5),
                about_issued_at: NOW - 600,
                category: RiskCategory::RemoteAccessDuringCall,
                reason: AppealReason::MyOwnAction,
            },
        ];
        for st in all {
            let ok = serde_json::to_value(sign(&kp, st)).unwrap();
            assert!(serde_json::from_value::<Signed>(ok.clone()).is_ok());
            for extra in ["note", "number", "subject"] {
                let mut v = ok.clone();
                v["statement"][extra] = "free text".into();
                assert!(serde_json::from_value::<Signed>(v).is_err(), "{extra} accepted");
            }
        }
        // ids are a closed character set: no spaces or free text
        let mut st = s.statement.clone();
        if let Statement::Risk { env, .. } = &mut st {
            env.user = "Pat called the bank about a loan".into();
        }
        let mut n = NonceLog::default();
        assert_eq!(verify(&sign(&kp, st), &expect(), &|_| None, &mut n, NOW), Err(Refusal::Malformed));
    }

    fn report(kp: &KeyPair, nonce: u8, attachment: Option<AttachmentRef>) -> Statement {
        Statement::Report {
            env: env(kp, "00u1pat", nonce),
            category: ReportCategory::ImpersonationCall,
            verdict: ReportVerdict::Contradicted,
            seen_at: NOW - 180,
            claimed: Some("harbor-cu-staff/it-help-desk".into()),
            attachment,
        }
    }

    #[test]
    fn report_to_security_is_closed_and_previewed_in_full() {
        let kp = KeyPair::generate();
        let pat = |id: &str| (id == kp.public.id).then(|| registered(&kp, "00u1pat", false));
        let mut n = NonceLog::default();
        assert!(verify(&sign(&kp, report(&kp, 1, None)), &expect(), &pat, &mut n, NOW).is_ok());
        let att = AttachmentRef { sha256: "cd".repeat(32), bytes: 2_000 };
        assert!(verify(&sign(&kp, report(&kp, 2, Some(att.clone()))), &expect(), &pat, &mut n, NOW).is_ok());
        // refused forms: not on a minute, in the future, too old, another tenant's contact,
        // an attachment too big
        let bad = |f: &dyn Fn(&mut Statement)| {
            let mut s = report(&kp, 9, None);
            f(&mut s);
            s
        };
        let cases: Vec<Statement> = vec![
            bad(&|s| {
                if let Statement::Report { seen_at, .. } = s {
                    *seen_at += 7
                }
            }),
            bad(&|s| {
                if let Statement::Report { seen_at, .. } = s {
                    *seen_at = NOW + 60
                }
            }),
            bad(&|s| {
                if let Statement::Report { seen_at, .. } = s {
                    *seen_at = NOW - MAX_REPORT_AGE_SECS - 60
                }
            }),
            bad(&|s| {
                if let Statement::Report { claimed, .. } = s {
                    *claimed = Some("other-co/ceo".into())
                }
            }),
            bad(&|s| {
                if let Statement::Report { attachment, .. } = s {
                    *attachment = Some(AttachmentRef { sha256: "cd".repeat(32), bytes: MAX_ATTACHMENT_BYTES + 1 })
                }
            }),
        ];
        for (i, st) in cases.into_iter().enumerate() {
            let mut fresh = NonceLog::default();
            assert_eq!(verify(&sign(&kp, st), &expect(), &pat, &mut fresh, NOW), Err(Refusal::Malformed), "case {i}");
        }
        // no free text rides along
        let mut v = serde_json::to_value(sign(&kp, report(&kp, 3, None))).unwrap();
        v["statement"]["note"] = "the caller said his name was Dave".into();
        assert!(serde_json::from_value::<Signed>(v).is_err());
        // the preview names every field the statement carries
        let st = report(&kp, 4, Some(att));
        let lines = report_preview(&st).unwrap();
        let text = lines.join("\n");
        assert!(
            text.contains("impersonation call")
                && text.contains("contradicted")
                && text.contains("harbor-cu-staff/it-help-desk"),
            "{text}"
        );
        assert!(text.contains("2000 bytes") && text.contains("00u1pat") && text.contains("key id"), "{text}");
        let fields: Vec<String> = serde_json::to_value(&st).unwrap().as_object().unwrap().keys().cloned().collect();
        let shown = [
            "kind",
            "category",
            "verdict",
            "seen_at",
            "claimed",
            "attachment",
            "tenant",
            "user",
            "device_key",
            "nonce",
            "issued_at",
            "expires_at",
            "audience",
            "format",
        ];
        for f in &fields {
            assert!(shown.contains(&f.as_str()), "field {f} is sent but not in the preview's list");
        }
        let plain = report_preview(&report(&kp, 5, None)).unwrap().join("\n");
        assert!(plain.contains("No message content"), "{plain}");
        assert!(report_preview(&approval(&kp, "00u1pat", 6, DeviceState::Ok)).is_none());
    }

    #[test]
    fn a_platform_der_signature_seals() {
        // phone key stores return DER; seal() turns it into the raw form verify() reads
        let kp = KeyPair::generate();
        let st = Statement::Risk {
            env: env(&kp, "00u1pat", 1),
            level: RiskLevel::Elevated,
            category: RiskCategory::UnverifiedContact,
        };
        let raw = hex::decode(kp.sign(signing_bytes(&st))).unwrap();
        let der = p256::ecdsa::Signature::from_slice(&raw).unwrap().to_der();
        let signed = seal(st, der.as_bytes()).unwrap();
        assert_eq!(hex::decode(&signed.sig).unwrap(), raw);
        let reg = |_: &str| {
            Some(Registered { key: kp.public.clone(), user: "00u1pat".into(), store: KeyStore::Tee, revoked: false })
        };
        let mut n = NonceLog::default();
        assert!(verify(&signed, &expect(), &reg, &mut n, NOW).is_ok());
        assert_eq!(n.len(), 1);
        assert!(seal(signed.statement.clone(), b"not der").is_none());
    }
}
