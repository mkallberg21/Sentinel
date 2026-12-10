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
//! Not built yet (milestone 5): zero-knowledge proofs of the weekly counts using the ROBZ
//! proof engine. Counts in a summary are signed by the device, not proven.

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
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const FORMAT: u32 = 1;
pub const URI_PREFIX: &str = "sentinel-guardian:1?";
/// Every sealed alert has exactly this many plaintext bytes, so its size reveals nothing.
pub const PADDED: usize = 640;
const SIG_DOMAIN: &str = "sentinel-guardian-alert/v1|";
const KDF_INFO: &str = "sentinel-guardian-seal/v1|";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlertKind {
    /// First message after pairing; carries the device key the guardian pins.
    Paired,
    /// A linked chain of contacts reached the ask stage at high risk.
    HighRiskChain,
    /// The user was about to act (open a link, call, pay, share a code) and Sentinel held it.
    ActionHeld,
    /// Counts for the past day.
    DailySummary,
}

/// Per-day counts. Signed by the device, not proven (see module notes).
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
    pub counts: Option<Counts>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    body: AlertBody,
    /// Present only in `Paired`; later alerts are checked against the pinned key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<PublicKey>,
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

fn body_message(b: &AlertBody) -> String {
    format!("{SIG_DOMAIN}{}", sentinel_trust::canon(b))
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
        if !sig::verify(&key, body_message(&sealed.body), &sealed.sig) {
            return Err(Reason::BadSignature);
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
        AlertKind::DailySummary => {
            let c = a.counts.unwrap_or_default();
            format!(
                "Today: {} checked, {} warned, {} stopped, {} paused before acting.",
                c.checked, c.warned, c.stopped, c.held
            )
        }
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

    fn send(&mut self, mut body: AlertBody, with_key: bool) -> Envelope {
        self.seq += 1;
        body.seq = self.seq;
        let dev = self.device();
        let sealed = Sealed { sig: dev.sign(body_message(&body)), device: with_key.then(|| dev.public.clone()), body };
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
            counts: None,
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
        let summary = (self.counts != Counts::default()).then(|| {
            let mut b = Self::body(AlertKind::DailySummary, self.day * 86_400 + 86_340);
            b.counts = Some(self.counts);
            b
        });
        self.day = day;
        self.counts = Counts::default();
        summary.map(|b| self.send(b, false))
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

    /// Send the summary for the day so far (for a "send now" button or end of day).
    pub fn summary_now(&mut self, now: u64) -> Envelope {
        let mut b = Self::body(AlertKind::DailySummary, now);
        b.counts = Some(self.counts);
        self.send(b, false)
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
        assert_eq!(a.counts, Some(Counts { checked: 9, warned: 2, stopped: 3, held: 1 }));
        assert_eq!(a.minute, 1_000_080);
        assert!(describe(&a).contains("9 checked"));
    }

    #[test]
    fn every_envelope_has_the_same_size() {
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
    fn unknown_fields_are_refused() {
        let s = r#"{"format":1,"seq":1,"kind":"daily-summary","minute":0,"risk":null,"stage":null,"action":null,"channels":0,"counts":null,"note":"hi"}"#;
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
