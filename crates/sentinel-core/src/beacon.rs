//! Step S5: the contact beacon, an out-of-band check that an institution really
//! contacted this customer just now.
//!
//! * At enrollment the device and the institution share a pairwise secret `K`.
//! * Each time the institution calls, texts or emails the customer, it records the token
//!   `T = HMAC(K, minute, channel, origin)`.
//! * Every minute it publishes a signed filter: the first 32 bits of every token made in
//!   the last few minutes, sorted. A filter of 100,000 contacts is 400 KB of fingerprints.
//! * The device downloads the filter through an oblivious relay (so nobody learns which
//!   customer checked), computes `T` itself for the last few minutes and tests membership.
//!
//! A false match needs a 32-bit collision: about n / 2^32 per check, or 1 in 43,000 for a
//! filter of 100,000 contacts, and the attacker cannot aim for one without `K`.

use crate::item::Channel;
use sentinel_trust::registry::{normalize_domain, normalize_number, Registry};
use sentinel_trust::sig::{self, KeyPair};
use sentinel_trust::Reason;
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// How far back a contact counts, in minutes (covers ringing time and publication delay).
pub const LOOKBACK_MINUTES: u64 = 5;
/// A filter older than this many minutes is stale.
pub const MAX_AGE_MINUTES: u64 = 3;

pub fn minute(t: u64) -> u64 {
    t / 60
}

fn origin_norm(channel: Channel, origin: &str) -> String {
    match channel {
        Channel::Email => normalize_domain(origin.rsplit_once('@').map(|x| x.1).unwrap_or(origin)),
        _ => normalize_number(origin),
    }
}

pub fn token(k: &[u8; 32], minute: u64, channel: Channel, origin: &str) -> u32 {
    let o = origin_norm(channel, origin);
    let h = sentinel_trust::hmac256(
        k,
        &[b"sentinel-beacon/v1", &minute.to_be_bytes(), channel.as_str().as_bytes(), o.as_bytes()],
    );
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBody {
    pub format: u32,
    pub institution: String,
    pub key_id: String,
    pub from_minute: u64,
    pub to_minute: u64,
    /// Sorted, unique 32-bit fingerprints as one lower-case hex string, 8 characters each.
    pub fingerprints: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBeacon {
    pub body: BeaconBody,
    pub sig: String,
}

fn message(b: &BeaconBody) -> String {
    format!("sentinel-beacon/v1|{}", sentinel_trust::canon(b))
}

/// The institution side: records each outbound contact and publishes the filter.
pub struct BeaconPublisher {
    institution: String,
    key: KeyPair,
    contacts: Vec<(u64, u32)>,
}

impl BeaconPublisher {
    pub fn new(institution: &str, key: KeyPair) -> Self {
        Self { institution: institution.into(), key, contacts: Vec::new() }
    }
    pub fn key_id(&self) -> &str {
        self.key.id()
    }
    /// Called by the institution's dialer, texting platform or mail system.
    pub fn record(&mut self, customer_secret: &[u8; 32], channel: Channel, origin: &str, now: u64) {
        let m = minute(now);
        self.contacts.push((m, token(customer_secret, m, channel, origin)));
    }
    pub fn publish(&mut self, now: u64) -> SignedBeacon {
        let to = minute(now);
        let from = to.saturating_sub(LOOKBACK_MINUTES);
        self.contacts.retain(|(m, _)| *m >= from);
        let mut fps: Vec<u32> = self.contacts.iter().map(|(_, f)| *f).collect();
        fps.sort_unstable();
        fps.dedup();
        let fingerprints = fps.iter().map(|f| format!("{f:08x}")).collect();
        let body = BeaconBody {
            format: FORMAT,
            institution: self.institution.clone(),
            key_id: self.key.public.id.clone(),
            from_minute: from,
            to_minute: to,
            fingerprints,
        };
        let sig = self.key.sign(message(&body));
        SignedBeacon { body, sig }
    }
}

/// A beacon that passed verification on this device.
#[derive(Clone, Debug)]
pub struct Beacon {
    pub institution: String,
    pub from_minute: u64,
    pub to_minute: u64,
    fps: Vec<u32>,
}

impl SignedBeacon {
    pub fn verify(&self, reg: &Registry) -> Result<Beacon, Reason> {
        let b = &self.body;
        if b.format != FORMAT || b.from_minute > b.to_minute {
            return Err(Reason::Malformed);
        }
        let key = reg.active_key(&b.institution, &b.key_id)?;
        if !sig::verify(key, message(b), &self.sig) {
            return Err(Reason::BadSignature);
        }
        if !b.fingerprints.len().is_multiple_of(8) || !sentinel_trust::canonical_hex(&b.fingerprints) {
            return Err(Reason::Malformed);
        }
        let mut fps = Vec::with_capacity(b.fingerprints.len() / 8);
        for i in (0..b.fingerprints.len()).step_by(8) {
            fps.push(u32::from_str_radix(&b.fingerprints[i..i + 8], 16).map_err(|_| Reason::Malformed)?);
        }
        if !fps.windows(2).all(|w| w[0] < w[1]) {
            return Err(Reason::Malformed);
        }
        Ok(Beacon { institution: b.institution.clone(), from_minute: b.from_minute, to_minute: b.to_minute, fps })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BeaconResult {
    Confirmed,
    NotConfirmed,
    /// This device has no pairwise secret with the institution.
    NotEnrolled,
    /// The institution does not publish a beacon, or none has been fetched.
    Unavailable,
    /// The newest filter is too old to judge.
    Stale,
}

impl Beacon {
    pub fn check(&self, k: &[u8; 32], channel: Channel, origin: &str, now: u64) -> BeaconResult {
        let m = minute(now);
        if self.to_minute + MAX_AGE_MINUTES < m {
            return BeaconResult::Stale;
        }
        let lo = m.saturating_sub(LOOKBACK_MINUTES).max(self.from_minute);
        let hi = m.min(self.to_minute);
        for mm in lo..=hi {
            if self.fps.binary_search(&token(k, mm, channel, origin)).is_ok() {
                return BeaconResult::Confirmed;
            }
        }
        BeaconResult::NotConfirmed
    }
    pub fn len(&self) -> usize {
        self.fps.len()
    }
    pub fn is_empty(&self) -> bool {
        self.fps.is_empty()
    }
}

/// The link an institution shows (QR code or deep link) so the customer's app can enroll:
/// `sentinel://enroll?v=1&i=<institution>&k=<pairwise secret, 64 hex>`.
pub fn enrollment_uri(institution: &str, secret: &[u8; 32]) -> String {
    format!("sentinel://enroll?v=1&i={institution}&k={}", hex::encode(secret))
}

/// Parse an enrollment link on the device: (institution, secret). Strict: version 1 only.
pub fn parse_enrollment_uri(u: &str) -> Option<(String, [u8; 32])> {
    let q = u.trim().strip_prefix("sentinel://enroll?")?;
    let (mut v, mut i, mut k) = (None, None, None);
    for part in q.split('&') {
        let (a, b) = part.split_once('=')?;
        match a {
            "v" => v = Some(b),
            "i" => i = Some(b.to_string()),
            "k" => k = hex::decode(b).ok().and_then(|x| <[u8; 32]>::try_from(x).ok()),
            _ => {}
        }
    }
    (v == Some("1")).then_some(())?;
    Some((i?, k?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_trust::hybrid::HybridKeyPair;
    use sentinel_trust::registry::{Institution, InstitutionKind, RegistryBody, SafeRoute, SignedRegistry};

    fn reg(key: &KeyPair) -> Registry {
        let root = HybridKeyPair::generate();
        let body = RegistryBody {
            format: 1,
            serial: 1,
            issued_at: 0,
            expires_at: u64::MAX,
            institutions: vec![Institution {
                id: "harbor-financial".into(),
                name: "Harbor Financial".into(),
                aliases: vec![],
                kind: InstitutionKind::Bank,
                numbers: vec!["+18005550142".into()],
                short_codes: vec![],
                domains: vec!["harborfinancial.example".into()],
                safe_route: SafeRoute { phone: "+18005550142".into(), url: "https://harborfinancial.example".into() },
                keys: vec![key.public.clone()],
                beacon_url: Some("https://beacon.harborfinancial.example".into()),
            }],
            revoked: vec![],
        };
        SignedRegistry::sign(&root, body).verify(&root.public(), 1, None).unwrap()
    }

    #[test]
    fn confirms_real_contact_and_denies_spoof() {
        let k = KeyPair::generate();
        let r = reg(&k);
        let mut p =
            BeaconPublisher::new("harbor-financial", KeyPair::from_secret_hex(&k.secret_hex_dev_only()).unwrap());
        let alice = [1u8; 32];
        let bob = [2u8; 32];
        let now = 1_000_000;
        p.record(&alice, Channel::Call, "+1 (800) 555-0142", now);
        for i in 0..1000u32 {
            let mut s = [0u8; 32];
            s[..4].copy_from_slice(&i.to_be_bytes());
            s[31] = 9;
            p.record(&s, Channel::Sms, "+18005550142", now - 30);
        }
        let b = p.publish(now + 20).verify(&r).unwrap();
        assert!(b.len() >= 1000);
        assert_eq!(b.check(&alice, Channel::Call, "+18005550142", now + 40), BeaconResult::Confirmed);
        assert_eq!(
            b.check(&bob, Channel::Call, "+18005550142", now + 40),
            BeaconResult::NotConfirmed,
            "another customer"
        );
        assert_eq!(
            b.check(&alice, Channel::Sms, "+18005550142", now + 40),
            BeaconResult::NotConfirmed,
            "other channel"
        );
        assert_eq!(b.check(&alice, Channel::Call, "+18005550142", now + 60 * 10), BeaconResult::Stale);
    }

    #[test]
    fn tampering_and_unknown_keys_are_refused() {
        let k = KeyPair::generate();
        let r = reg(&k);
        let mut p =
            BeaconPublisher::new("harbor-financial", KeyPair::from_secret_hex(&k.secret_hex_dev_only()).unwrap());
        p.record(&[1u8; 32], Channel::Call, "+18005550142", 600);
        let s = p.publish(600);
        let mut t = s.clone();
        t.body.fingerprints.push_str("ffffffff");
        assert_eq!(t.verify(&r).unwrap_err(), Reason::BadSignature);
        let mut rogue = BeaconPublisher::new("harbor-financial", KeyPair::generate());
        assert_eq!(rogue.publish(600).verify(&r).unwrap_err(), Reason::UnknownSigner);
    }
}
