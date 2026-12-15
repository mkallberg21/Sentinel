//! S9 Guardian signal: a family member's device learns that a high-risk chain reached a
//! harm point, and when, and nothing else.
//!
//! What a guardian can ever receive is fixed by [`AlertBody`]: enums, small integers and a
//! time rounded to the minute. There is no string field, so content, phone numbers, names,
//! links and institution names cannot be put in an alert by mistake, and the guardian's
//! side refuses any field it does not know (`deny_unknown_fields`).
//!
//! Pairing happens in person: the guardian's device shows a link (as a QR code) holding its
//! public key and a mailbox id; the protected device opens it. Both screens then show the
//! same six-digit code, which the two people compare, so a substituted key is noticed.
//!
//! Every alert is signed by the protected device and sealed to the guardian (P-256 ECDH,
//! HMAC-SHA-256 key derivation, AES-256-GCM), padded to one fixed size, and posted to a
//! relay mailbox. The relay sees fixed-size ciphertext under a random mailbox id; it cannot
//! read alerts, tell their kinds apart, or post as the device, and only the guardian
//! (who holds the read secret behind the mailbox id) can collect them.
//!
//! The daily summary is tier-only. The device keeps exact counts to itself and sends a
//! band ([`Band`]: none, 1 to 4, 5 to 19, 20 or more) of scam attempts it stopped or paused,
//! with a zero-knowledge proof (Pedersen commitments and Bulletproofs range proofs, the ROBZ
//! proof engine copied into `sentinel-zk`) that two hidden whole counts, stopped and paused,
//! each below 65,536, add up to a number inside that band. The proof is bound to the mailbox,
//! sequence number and minute, and its digest is covered by the device's signature, so it
//! cannot be moved to another alert. The guardian refuses a summary whose proof fails.
//!
//! What the proof does not do: show that the counts are true. The protected device does the
//! counting and is trusted to count honestly; the proof keeps the exact numbers from the
//! guardian and makes the band provably consistent with committed counts.

use crate::chain::Risk;
use crate::engine::{ActionKind, ActionOutcome, Decision, Intervention, Outcome};
use crate::stage::Stage;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use p256::elliptic_curve::ecdh::diffie_hellman;
use rand::rngs::OsRng;
use rand::RngCore;
use sentinel_trust::sig::{self, KeyPair, PublicKey};
use sentinel_trust::Reason;
use sentinel_zk::{Circuit, Lin, Witness};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// 2: summaries carry a proven band instead of exact counts.
pub const FORMAT: u32 = 2;
pub const URI_PREFIX: &str = "sentinel-guardian:1?";
/// Every sealed alert has exactly this many plaintext bytes, so its size reveals nothing.
pub const PADDED: usize = 4096;
const SIG_DOMAIN: &str = "sentinel-guardian-alert/v1|";
const KDF_INFO: &str = "sentinel-guardian-seal/v1|";
const PROOF_DOMAIN: &str = "sentinel-guardian-count/v1|";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertKind {
    /// First message after pairing; carries the device key the guardian pins.
    Paired,
    /// A linked chain of contacts reached the ask stage at high risk.
    HighRiskChain,
    /// The user was about to act (open a link, call, pay, share a code) and Sentinel held it.
    ActionHeld,
    /// A band of scam attempts stopped or paused in the past day, with a proof.
    DailySummary,
    /// They asked their institution's fraud team whether a caller was really from it
    /// (docs/MEMBER-ALERTS.md). Which institution is not said.
    AskedIsThisYou,
    /// They told their institution's fraud team they think they have been scammed.
    ReportedScam,
}

/// How many scam attempts were stopped or paused in a day, as a band.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Band {
    None,
    /// 1 to 4.
    Few,
    /// 5 to 19.
    Several,
    /// 20 or more.
    Many,
}

/// Largest count a proof covers (16-bit range proofs); larger counts are capped.
const COUNT_MAX: u64 = u16::MAX as u64;

impl Band {
    pub fn of(blocked: u64) -> Self {
        match blocked {
            0 => Band::None,
            1..=4 => Band::Few,
            5..=19 => Band::Several,
            _ => Band::Many,
        }
    }

    fn bounds(self) -> (i64, i64) {
        match self {
            Band::None => (0, 0),
            Band::Few => (1, 4),
            Band::Several => (5, 19),
            Band::Many => (20, 2 * COUNT_MAX as i64),
        }
    }
}

/// The public statement: hidden `stopped` and `held`, each in [0, 2^16), with
/// `lo <= stopped + held <= hi` for the band.
fn count_circuit(band: Band) -> Circuit {
    let mut c = Circuit::default();
    let s = c.var("stopped");
    let h = c.var("held");
    c.range("stopped<2^16", Lin::var(s), 16);
    c.range("held<2^16", Lin::var(h), 16);
    let (lo, hi) = band.bounds();
    c.range(format!("blocked>={lo}"), Lin::new(vec![(s, 1), (h, 1)], -lo), 32);
    c.range(format!("blocked<={hi}"), Lin::new(vec![(s, -1), (h, -1)], hi), 32);
    c
}

fn proof_context(mailbox: &str, b: &AlertBody) -> Vec<u8> {
    format!("{PROOF_DOMAIN}{mailbox}|{}|{}", b.seq, b.minute).into_bytes()
}

/// Per-day counts, kept on the protected device. Only a proven band leaves it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub checked: u32,
    pub warned: u32,
    pub stopped: u32,
    pub held: u32,
}

/// Everything a guardian can learn about one event. No strings, by design.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBody {
    pub format: u32,
    /// Increases by one per alert; the guardian refuses repeats and old ones.
    pub seq: u64,
    pub kind: AlertKind,
    /// Unix time rounded down to the minute.
    pub minute: u64,
    pub risk: Option<Risk>,
    /// The furthest stage the chain reached.
    pub stage: Option<Stage>,
    pub action: Option<ActionKind>,
    /// How many channels (call, text, email) the chain spans.
    pub channels: u8,
    /// Daily summaries only: the band of attempts stopped or paused.
    pub blocked: Option<Band>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    body: AlertBody,
    /// Present only in `Paired`; later alerts are checked against the pinned key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<PublicKey>,
    /// Daily summaries only: the zero-knowledge proof for the band.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof: Option<sentinel_zk::Proof>,
    sig: String,
}

/// What travels through the relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: u32,
    pub mailbox: String,
    /// Ephemeral P-256 public key, SEC1 hex.
    pub eph: String,
    pub ct: String,
}

fn random32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(b.as_mut());
    b
}

fn secret_key() -> (Zeroizing<[u8; 32]>, p256::SecretKey) {
    loop {
        let b = random32();
        if let Ok(k) = p256::SecretKey::from_slice(b.as_ref()) {
            return (b, k);
        }
    }
}

fn sec1(k: &p256::PublicKey) -> Vec<u8> {
    k.to_sec1_bytes().to_vec()
}

fn mailbox_of(read_secret: &[u8; 32]) -> String {
    let h = sentinel_trust::sha256([b"sentinel-guardian-mailbox/v1|".as_slice(), read_secret].concat());
    hex::encode(&h[..16])
}

/// The mailbox id for a guardian's read token (what the relay computes on collection).
pub fn mailbox_for_token(token_hex: &str) -> Option<String> {
    if !sentinel_trust::canonical_hex(token_hex) {
        return None;
    }
    let r: [u8; 32] = hex::decode(token_hex).ok()?.try_into().ok()?;
    Some(mailbox_of(&r))
}

fn seal_key(shared: &[u8], eph: &[u8], guardian: &[u8], mailbox: &str) -> Zeroizing<[u8; 32]> {
    let salt = sentinel_trust::sha256([eph, guardian].concat());
    let prk = Zeroizing::new(sentinel_trust::hmac256(&salt, &[shared]));
    Zeroizing::new(sentinel_trust::hmac256(prk.as_ref(), &[KDF_INFO.as_bytes(), mailbox.as_bytes(), &[1]]))
}

/// The six-digit code both people compare after pairing.
pub fn pairing_code(device: &PublicKey, guardian_sec1_hex: &str) -> String {
    let h = sentinel_trust::sha256(format!("sentinel-guardian-code/v1|{}|{}", device.sec1, guardian_sec1_hex));
    format!("{:06}", u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000)
}

fn seal(guardian_pk: &p256::PublicKey, mailbox: &str, sealed: &Sealed) -> Envelope {
    let mut plain = Zeroizing::new(serde_json::to_vec(sealed).expect("serializable"));
    assert!(plain.len() <= PADDED, "alert larger than the padded size");
    plain.resize(PADDED, b' ');
    let (_b, eph) = secret_key();
    let eph_pub = sec1(&eph.public_key());
    let shared = diffie_hellman(eph.to_nonzero_scalar(), guardian_pk.as_affine());
    let key = seal_key(shared.raw_secret_bytes().as_slice(), &eph_pub, &sec1(guardian_pk), mailbox);
    // a fresh key per message, so a fixed nonce is safe
    let ct = Aes256Gcm::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .encrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: &plain, aad: mailbox.as_bytes() })
        .expect("encrypt");
    Envelope { format: FORMAT, mailbox: mailbox.into(), eph: hex::encode(eph_pub), ct: hex::encode(ct) }
}

fn body_message(b: &AlertBody, proof: Option<&sentinel_zk::Proof>) -> String {
    let mut m = format!("{SIG_DOMAIN}{}", sentinel_trust::canon(b));
    if let Some(p) = proof {
        m.push_str("|proof=");
        m.push_str(&hex::encode(sentinel_trust::sha256(sentinel_trust::canon(p))));
    }
    m
}

// ------------------------------------------------------------------ guardian side

/// The guardian's device: decrypts and checks alerts from one paired device.
#[derive(Serialize, Deserialize)]
pub struct GuardianInbox {
    secret: String,
    read_secret: String,
    /// The protected device's key, pinned from its `Paired` message.
    pub device: Option<PublicKey>,
    pub last_seq: Option<u64>,
}

impl Drop for GuardianInbox {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
        self.read_secret.zeroize();
    }
}

impl GuardianInbox {
    pub fn generate() -> Self {
        let (b, _) = secret_key();
        Self {
            secret: hex::encode(b.as_ref()),
            read_secret: hex::encode(random32().as_ref()),
            device: None,
            last_seq: None,
        }
    }

    fn key(&self) -> p256::SecretKey {
        let b = Zeroizing::new(hex::decode(&self.secret).expect("hex"));
        p256::SecretKey::from_slice(&b).expect("valid scalar")
    }

    pub fn public_sec1(&self) -> String {
        hex::encode(sec1(&self.key().public_key()))
    }

    pub fn mailbox(&self) -> String {
        let r: [u8; 32] = hex::decode(&self.read_secret).expect("hex").try_into().expect("32 bytes");
        mailbox_of(&r)
    }

    /// Bearer token for collecting this mailbox from the relay. The relay stores only the
    /// mailbox id, which is a hash of this token.
    pub fn read_token(&self) -> &str {
        &self.read_secret
    }

    /// Shown as a QR code for the protected person's device to open.
    pub fn pairing_uri(&self) -> String {
        format!("{URI_PREFIX}k={}&m={}", self.public_sec1(), self.mailbox())
    }

    /// The comparison code, once the device's `Paired` message has arrived.
    pub fn pairing_code(&self) -> Option<String> {
        self.device.as_ref().map(|d| pairing_code(d, &self.public_sec1()))
    }

    /// Decrypt, check the signature and order, and return the alert.
    pub fn open(&mut self, env: &Envelope) -> Result<AlertBody, Reason> {
        if env.format != FORMAT || env.mailbox != self.mailbox() {
            return Err(Reason::WrongRecipient);
        }
        let eph_b = hex::decode(&env.eph).map_err(|_| Reason::Malformed)?;
        let eph = p256::PublicKey::from_sec1_bytes(&eph_b).map_err(|_| Reason::Malformed)?;
        let ct = hex::decode(&env.ct).map_err(|_| Reason::Malformed)?;
        let sk = self.key();
        let shared = diffie_hellman(sk.to_nonzero_scalar(), eph.as_affine());
        let key = seal_key(shared.raw_secret_bytes().as_slice(), &eph_b, &sec1(&sk.public_key()), &env.mailbox);
        let plain = Zeroizing::new(
            Aes256Gcm::new_from_slice(key.as_ref())
                .expect("32-byte key")
                .decrypt(Nonce::from_slice(&[0u8; 12]), Payload { msg: &ct, aad: env.mailbox.as_bytes() })
                .map_err(|_| Reason::BadSignature)?,
        );
        if plain.len() != PADDED {
            return Err(Reason::Malformed);
        }
        let sealed: Sealed = serde_json::from_slice(&plain).map_err(|_| Reason::Malformed)?;
        if sealed.body.format != FORMAT {
            return Err(Reason::Malformed);
        }
        let key = match (&self.device, sealed.body.kind, &sealed.device) {
            (None, AlertKind::Paired, Some(d)) => d.clone(),
            (Some(pinned), _, None) => pinned.clone(),
            (Some(pinned), AlertKind::Paired, Some(d)) if d == pinned => pinned.clone(),
            _ => return Err(Reason::UnknownSigner),
        };
        if !sig::verify(&key, body_message(&sealed.body, sealed.proof.as_ref()), &sealed.sig) {
            return Err(Reason::BadSignature);
        }
        // a summary must carry a band and a proof that verifies; nothing else may carry either
        match (sealed.body.kind, sealed.body.blocked, &sealed.proof) {
            (AlertKind::DailySummary, Some(band), Some(p)) => {
                sentinel_zk::verify(&count_circuit(band), p, &proof_context(&env.mailbox, &sealed.body))
                    .map_err(|_| Reason::BadSignature)?;
            }
            (AlertKind::DailySummary, _, _) | (_, Some(_), _) | (_, _, Some(_)) => return Err(Reason::Malformed),
            _ => {}
        }
        if self.last_seq.is_some_and(|s| sealed.body.seq <= s) {
            return Err(Reason::Replayed);
        }
        self.device = Some(key);
        self.last_seq = Some(sealed.body.seq);
        Ok(sealed.body)
    }
}

/// The guardian's notification text. Built only from the alert's fixed fields.
pub fn describe(a: &AlertBody) -> String {
    let at = clock(a.minute);
    match a.kind {
        AlertKind::Paired => "Paired. You will be told when a high-risk scam attempt reaches them.".into(),
        AlertKind::HighRiskChain => format!(
            "At {at}, a high-risk scam attempt across {} {} reached the {} stage. Consider calling them.",
            a.channels,
            if a.channels == 1 { "channel" } else { "channels" },
            stage_word(a.stage)
        ),
        AlertKind::ActionHeld => format!(
            "At {at}, Sentinel paused them before {} during a high-risk scam attempt. Consider calling them.",
            match a.action {
                Some(ActionKind::OpenLink) => "opening a link",
                Some(ActionKind::CallNumber) => "calling a number",
                Some(ActionKind::Payment) => "a payment",
                Some(ActionKind::ShareCode) => "sharing a code",
                None => "an action",
            }
        ),
        AlertKind::DailySummary => match a.blocked {
            Some(Band::None) | None => "Today: no scam attempts needed stopping.".into(),
            Some(Band::Few) => "Today: Sentinel stopped or paused 1 to 4 scam attempts.".into(),
            Some(Band::Several) => "Today: Sentinel stopped or paused 5 to 19 scam attempts.".into(),
            Some(Band::Many) => "Today: Sentinel stopped or paused 20 or more scam attempts.".into(),
        },
        AlertKind::AskedIsThisYou => format!(
            "At {at}, they asked the fraud team at their bank or credit union whether a caller was really from it. Consider calling them."
        ),
        AlertKind::ReportedScam => format!(
            "At {at}, they told the fraud team at their bank or credit union they think they have been scammed. Call them now."
        ),
    }
}

fn stage_word(s: Option<Stage>) -> &'static str {
    match s {
        Some(Stage::Ask) => "payment or code request",
        Some(Stage::Pressure) => "pressure",
        Some(Stage::Contact) => "contact",
        Some(Stage::Pretext) | None => "first contact",
    }
}

/// UTC clock time; apps show the guardian's local time from `minute` themselves.
fn clock(minute: u64) -> String {
    let m = (minute / 60) % (24 * 60);
    format!("{:02}:{:02} UTC", m / 60, m % 60)
}

// ------------------------------------------------------------------ protected side

/// The protected person's device: turns engine outcomes into sealed alerts.
#[derive(Serialize, Deserialize)]
pub struct GuardianLink {
    guardian: String,
    pub mailbox: String,
    device_secret: String,
    pub seq: u64,
    pub day: u64,
    pub counts: Counts,
}

impl Drop for GuardianLink {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_secret.zeroize();
    }
}

impl GuardianLink {
    /// Accept the guardian's pairing link and create this device's signing key.
    pub fn from_uri(uri: &str) -> Result<Self, Reason> {
        let q = uri.strip_prefix(URI_PREFIX).ok_or(Reason::Malformed)?;
        let (mut k, mut m) = (None, None);
        for part in q.split('&') {
            match part.split_once('=') {
                Some(("k", v)) => k = Some(v.to_string()),
                Some(("m", v)) => m = Some(v.to_string()),
                _ => return Err(Reason::Malformed),
            }
        }
        let (k, m) = (k.ok_or(Reason::Malformed)?, m.ok_or(Reason::Malformed)?);
        if !sentinel_trust::canonical_hex(&k) || !sentinel_trust::canonical_hex(&m) || m.len() != 32 {
            return Err(Reason::Malformed);
        }
        p256::PublicKey::from_sec1_bytes(&hex::decode(&k).map_err(|_| Reason::Malformed)?)
            .map_err(|_| Reason::Malformed)?;
        Ok(Self {
            guardian: k,
            mailbox: m,
            device_secret: KeyPair::generate().secret_hex_dev_only(),
            seq: 0,
            day: 0,
            counts: Counts::default(),
        })
    }

    fn device(&self) -> KeyPair {
        KeyPair::from_secret_hex(&self.device_secret).expect("valid key")
    }

    /// The comparison code to show on this device.
    pub fn pairing_code(&self) -> String {
        pairing_code(&self.device().public, &self.guardian)
    }

    fn send(&mut self, body: AlertBody, with_key: bool) -> Envelope {
        self.send_proven(body, with_key, None)
    }

    /// Send, attaching a band proof for `counts` when given.
    fn send_proven(&mut self, mut body: AlertBody, with_key: bool, counts: Option<Counts>) -> Envelope {
        self.seq += 1;
        body.seq = self.seq;
        let proof = counts.map(|c| {
            let (s, h) = ((c.stopped as u64).min(COUNT_MAX), (c.held as u64).min(COUNT_MAX));
            let band = Band::of(s + h);
            body.blocked = Some(band);
            let w = Witness { values: vec![s, h] };
            sentinel_zk::prove(&count_circuit(band), &w, &proof_context(&self.mailbox, &body))
                .expect("counts fit the band")
        });
        let dev = self.device();
        let sealed = Sealed {
            sig: dev.sign(body_message(&body, proof.as_ref())),
            device: with_key.then(|| dev.public.clone()),
            proof,
            body,
        };
        let gk = p256::PublicKey::from_sec1_bytes(&hex::decode(&self.guardian).expect("hex")).expect("checked");
        seal(&gk, &self.mailbox, &sealed)
    }

    fn body(kind: AlertKind, now: u64) -> AlertBody {
        AlertBody {
            format: FORMAT,
            seq: 0,
            kind,
            minute: now - now % 60,
            risk: None,
            stage: None,
            action: None,
            channels: 0,
            blocked: None,
        }
    }

    /// The first message: lets the guardian pin this device's key.
    pub fn paired(&mut self, now: u64) -> Envelope {
        self.send(Self::body(AlertKind::Paired, now), true)
    }

    fn roll_day(&mut self, now: u64) -> Option<Envelope> {
        let day = now / 86_400;
        if self.day == 0 {
            self.day = day;
        }
        if day == self.day {
            return None;
        }
        let summary = (self.counts != Counts::default())
            .then(|| (Self::body(AlertKind::DailySummary, self.day * 86_400 + 86_340), self.counts));
        self.day = day;
        self.counts = Counts::default();
        summary.map(|(b, c)| self.send_proven(b, false, Some(c)))
    }

    /// Record an incoming item. Returns the envelopes to post: yesterday's summary when the
    /// day has changed, and an alert when the engine asked for one.
    pub fn on_item(&mut self, o: &Outcome, now: u64) -> Vec<Envelope> {
        let mut out: Vec<Envelope> = self.roll_day(now).into_iter().collect();
        self.counts.checked += 1;
        match o.decision {
            Decision::Warn => self.counts.warned += 1,
            Decision::Silence | Decision::Quarantine | Decision::Block | Decision::Hold => self.counts.stopped += 1,
            Decision::DeliverVerified | Decision::Deliver => {}
        }
        if o.guardian_alert {
            let mut b = Self::body(AlertKind::HighRiskChain, now);
            b.risk = Some(o.chain.risk);
            b.stage = o.chain.stages.iter().max().copied();
            b.channels = o.chain.channels.min(u8::MAX as usize) as u8;
            out.push(self.send(b, false));
        }
        out
    }

    /// Record a checked action (S7). Returns the envelopes to post.
    pub fn on_action(&mut self, kind: ActionKind, a: &ActionOutcome, now: u64) -> Vec<Envelope> {
        let mut out: Vec<Envelope> = self.roll_day(now).into_iter().collect();
        if a.intervention == Intervention::Hold {
            self.counts.held += 1;
        }
        if a.guardian_alert {
            let mut b = Self::body(AlertKind::ActionHeld, now);
            b.risk = Some(a.chain.risk);
            b.stage = a.chain.stages.iter().max().copied();
            b.action = Some(kind);
            b.channels = a.chain.channels.min(u8::MAX as usize) as u8;
            out.push(self.send(b, false));
        }
        out
    }

    /// The person sent a member alert to their institution's fraud team ([`crate::ask`]): tell
    /// the guardian too (caregiver mode). Only the kind and the minute; never which
    /// institution. Returns the envelopes to post.
    pub fn on_member_alert(&mut self, kind: crate::ask::AskKind, now: u64) -> Vec<Envelope> {
        let mut out: Vec<Envelope> = self.roll_day(now).into_iter().collect();
        let k = match kind {
            crate::ask::AskKind::IsThisYou => AlertKind::AskedIsThisYou,
            crate::ask::AskKind::ThinkScammed => AlertKind::ReportedScam,
        };
        out.push(self.send(Self::body(k, now), false));
        out
    }

    /// Send the summary for the day so far (for a "send now" button or end of day).
    pub fn summary_now(&mut self, now: u64) -> Envelope {
        let c = self.counts;
        self.send_proven(Self::body(AlertKind::DailySummary, now), false, Some(c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (GuardianInbox, GuardianLink) {
        let mut g = GuardianInbox::generate();
        let mut d = GuardianLink::from_uri(&g.pairing_uri()).unwrap();
        let e = d.paired(1_000_000);
        assert_eq!(g.open(&e).unwrap().kind, AlertKind::Paired);
        assert_eq!(g.pairing_code().unwrap(), d.pairing_code());
        (g, d)
    }

    #[test]
    fn pairing_and_summary() {
        let (mut g, mut d) = pair();
        d.counts = Counts { checked: 9, warned: 2, stopped: 3, held: 1 };
        let a = g.open(&d.summary_now(1_000_090)).unwrap();
        assert_eq!(a.blocked, Some(Band::Few), "3 stopped + 1 paused is in 1 to 4");
        assert_eq!(a.minute, 1_000_080);
        assert_eq!(describe(&a), "Today: Sentinel stopped or paused 1 to 4 scam attempts.");
    }

    /// Sign and seal a hand-made summary, as a misbehaving device could.
    fn forge(d: &mut GuardianLink, mut body: AlertBody, proof: Option<sentinel_zk::Proof>) -> Envelope {
        d.seq += 1;
        body.seq = d.seq;
        let dev = d.device();
        let sealed = Sealed { sig: dev.sign(body_message(&body, proof.as_ref())), device: None, proof, body };
        let gk = p256::PublicKey::from_sec1_bytes(&hex::decode(&d.guardian).unwrap()).unwrap();
        seal(&gk, &d.mailbox, &sealed)
    }

    fn summary_body(d: &GuardianLink, band: Band, now: u64) -> AlertBody {
        let mut b = GuardianLink::body(AlertKind::DailySummary, now);
        b.seq = d.seq + 1;
        b.blocked = Some(band);
        b
    }

    #[test]
    fn summaries_carry_only_a_proven_band() {
        let (mut g, mut d) = pair();
        for (stopped, held, band) in [
            (0, 0, Band::None),
            (1, 0, Band::Few),
            (3, 1, Band::Few),
            (4, 1, Band::Several),
            (19, 0, Band::Several),
            (15, 5, Band::Many),
            (70_000, 70_000, Band::Many),
        ] {
            d.counts = Counts { checked: 500, warned: 7, stopped, held };
            let a = g.open(&d.summary_now(2_000_000)).unwrap();
            assert_eq!(a.blocked, Some(band), "{stopped}+{held}");
            let json = serde_json::to_string(&a).unwrap();
            for leak in ["500", "checked", "warned", "\"counts\""] {
                assert!(!json.contains(leak), "the guardian sees {leak}: {json}");
            }
        }
    }

    #[test]
    fn a_band_the_counts_do_not_fit_is_refused() {
        let (mut g, mut d) = pair();
        // 10 attempts cannot be proven to be in 1 to 4
        let body = summary_body(&d, Band::Few, 3_000_000);
        let ten = Witness { values: vec![10, 0] };
        assert!(sentinel_zk::prove(&count_circuit(Band::Few), &ten, &proof_context(&d.mailbox, &body)).is_err());
        // a true proof for 5 to 19, relabelled as 1 to 4 and signed, still fails
        let p = sentinel_zk::prove(&count_circuit(Band::Several), &ten, &proof_context(&d.mailbox, &body)).unwrap();
        assert_eq!(g.open(&forge(&mut d, body, Some(p))), Err(Reason::BadSignature));
    }

    #[test]
    fn a_proof_cannot_be_moved_to_another_alert() {
        let (mut g, mut d) = pair();
        let first = summary_body(&d, Band::Few, 4_000_000);
        let w = Witness { values: vec![2, 0] };
        let p = sentinel_zk::prove(&count_circuit(Band::Few), &w, &proof_context(&d.mailbox, &first)).unwrap();
        assert!(g.open(&forge(&mut d, first, Some(p.clone()))).is_ok());
        let later = summary_body(&d, Band::Few, 4_086_400);
        assert_eq!(g.open(&forge(&mut d, later, Some(p))), Err(Reason::BadSignature));
    }

    #[test]
    fn proofs_appear_only_on_summaries() {
        let (mut g, mut d) = pair();
        let no_proof = summary_body(&d, Band::None, 5_000_000);
        assert_eq!(g.open(&forge(&mut d, no_proof, None)), Err(Reason::Malformed));
        let mut chain = GuardianLink::body(AlertKind::HighRiskChain, 5_000_060);
        chain.blocked = Some(Band::Few);
        assert_eq!(g.open(&forge(&mut d, chain, None)), Err(Reason::Malformed));
    }

    #[test]
    fn every_envelope_has_the_same_size() {
        // the largest alert (a summary with its proof) leaves room in the padded size
        let (_, mut d) = pair();
        d.counts = Counts { checked: u32::MAX, warned: u32::MAX, stopped: u32::MAX, held: u32::MAX };
        let mut body = GuardianLink::body(AlertKind::DailySummary, u64::MAX / 2);
        body.seq = u64::MAX;
        body.blocked = Some(Band::Many);
        let w = Witness { values: vec![COUNT_MAX, COUNT_MAX] };
        let t = std::time::Instant::now();
        let proof = sentinel_zk::prove(&count_circuit(Band::Many), &w, &proof_context(&d.mailbox, &body)).unwrap();
        let proved = t.elapsed();
        let t = std::time::Instant::now();
        sentinel_zk::verify(&count_circuit(Band::Many), &proof, &proof_context(&d.mailbox, &body)).unwrap();
        let verified = t.elapsed();
        let sealed = Sealed { sig: d.device().sign("x"), device: Some(d.device().public), proof: Some(proof), body };
        let len = serde_json::to_vec(&sealed).unwrap().len();
        eprintln!("largest alert {len} of {PADDED} bytes; proof made in {proved:?}, checked in {verified:?}");
        assert!(len + 512 <= PADDED, "{len}");
        let (_, mut d) = pair();
        let a = d.paired(1);
        let b = d.summary_now(2);
        assert_eq!(a.ct.len(), b.ct.len());
        assert_eq!(a.ct.len(), (PADDED + 16) * 2);
    }

    #[test]
    fn refusals() {
        let (mut g, mut d) = pair();
        let e = d.summary_now(5);
        assert!(g.open(&e).is_ok());
        assert_eq!(g.open(&e), Err(Reason::Replayed), "a repeated alert is refused");
        let mut t = d.summary_now(6);
        let mut ct = hex::decode(&t.ct).unwrap();
        ct[3] ^= 1;
        t.ct = hex::encode(ct);
        assert_eq!(g.open(&t), Err(Reason::BadSignature), "tampered ciphertext");
        // another device paired with the same link cannot post as the pinned one
        let mut other = GuardianLink::from_uri(&g.pairing_uri()).unwrap();
        other.seq = 100;
        assert_eq!(g.open(&other.paired(7)), Err(Reason::UnknownSigner));
        assert_eq!(g.open(&other.summary_now(8)), Err(Reason::BadSignature));
        // a different guardian cannot read it
        let mut g2 = GuardianInbox::generate();
        assert_eq!(g2.open(&d.summary_now(9)), Err(Reason::WrongRecipient));
        // a mailbox id is a hash of the read token, not the token
        assert_ne!(g.mailbox(), g.read_token());
    }

    #[test]
    fn member_alerts_reach_the_guardian_without_naming_the_institution() {
        let (mut g, mut d) = pair();
        let envs = d.on_member_alert(crate::ask::AskKind::ThinkScammed, 1_000_200);
        assert_eq!(envs.len(), 1);
        let a = g.open(&envs[0]).unwrap();
        assert_eq!(a.kind, AlertKind::ReportedScam);
        assert_eq!(describe(&a), "At 13:50 UTC, they told the fraud team at their bank or credit union they think they have been scammed. Call them now.");
        let b = g.open(&d.on_member_alert(crate::ask::AskKind::IsThisYou, 1_000_260)[0]).unwrap();
        assert_eq!(b.kind, AlertKind::AskedIsThisYou);
        let json = serde_json::to_string(&b).unwrap();
        assert!(json.contains("\"kind\":\"asked-is-this-you\"") && !json.contains("harbor"), "{json}");
        // the same size as every other alert
        assert_eq!(envs[0].ct.len(), d.summary_now(1_000_300).ct.len());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let s = r#"{"format":2,"seq":1,"kind":"daily-summary","minute":0,"risk":null,"stage":null,"action":null,"channels":0,"blocked":null,"note":"hi"}"#;
        assert!(serde_json::from_str::<AlertBody>(s).is_err());
    }

    #[test]
    fn bad_pairing_links() {
        for u in [
            "sentinel-guardian:1?k=zz&m=00000000000000000000000000000000",
            "sentinel-guardian:1?k=02aa&m=00",
            "https://example.com/?k=1&m=2",
            "sentinel-guardian:1?k=02&m=00000000000000000000000000000000&x=1",
        ] {
            assert!(GuardianLink::from_uri(u).is_err(), "{u}");
        }
    }
}
