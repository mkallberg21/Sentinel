//! Step S5: the contact beacon, an out-of-band check that an institution really
//! contacted this customer just now.
//!
//! * At enrollment the device and the institution share a pairwise secret `K`.
//! * Each time the institution calls, texts or emails the customer, it records the token
//!   `T = HMAC(K, minute, channel, origin)`.
//! * Every minute it publishes a signed filter: the first 32 bits of every token made in
//!   the last few minutes, sorted. A filter of 100,000 contacts is 400 KB of fingerprints
//!   as bytes, 800 KB as the hex string the JSON carries.
//! * The device downloads the filter through an oblivious relay (so nobody learns which
//!   customer checked), computes `T` itself for the last few minutes and tests membership.
//!
//! A false confirmation needs a 32-bit collision. The device tests up to six minutes' tokens
//! against every fingerprint, so the chance is about 6n / 2^32 per check: 1 in 7,000 for a
//! filter of 100,000 contacts, 1 in 72,000 for 10,000. The attacker cannot aim for one without
//! `K`. See docs/FINDINGS.md F-4.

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
/// Most fingerprints a device accepts in one filter. A stolen signing key could otherwise
/// sign a filter so full that nearly any call matches by chance (millions of fingerprints
/// make a 32-bit collision likely). At this cap a filter can do no worse than the honest
/// worst case in the module notes: about 1 false confirmation in 7,000 checks, not aimable.
/// The publisher keeps the newest contacts when it has more (about 20,000 a minute).
pub const MAX_FINGERPRINTS: usize = 100_000;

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

/// The token of a contact made by one of the institution's agents (docs/AGENT-CONTACT.md):
/// its own label and the agent id, so a human contact and an agent contact never share one.
pub fn agent_token(k: &[u8; 32], minute: u64, channel: Channel, origin: &str, agent: &str) -> u32 {
    let o = origin_norm(channel, origin);
    let h = sentinel_trust::hmac256(
        k,
        &[
            b"sentinel-beacon-agent/v1",
            &minute.to_be_bytes(),
            channel.as_str().as_bytes(),
            o.as_bytes(),
            agent.as_bytes(),
        ],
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
    key: std::sync::Arc<dyn sentinel_trust::sig::KeySigner>,
    contacts: Vec<(u64, u32)>,
}

impl BeaconPublisher {
    pub fn new(institution: &str, key: KeyPair) -> Self {
        Self::with_signer(institution, std::sync::Arc::new(key))
    }
    /// A publisher whose key may be in an HSM ([`sentinel_trust::sig::KeySigner`]).
    pub fn with_signer(institution: &str, key: std::sync::Arc<dyn sentinel_trust::sig::KeySigner>) -> Self {
        Self { institution: institution.into(), key, contacts: Vec::new() }
    }
    pub fn key_id(&self) -> &str {
        self.key.key_id()
    }
    /// Called by the institution's dialer, texting platform or mail system.
    pub fn record(&mut self, customer_secret: &[u8; 32], channel: Channel, origin: &str, now: u64) {
        let m = minute(now);
        self.contacts.push((m, token(customer_secret, m, channel, origin)));
    }
    /// A contact made by one of the institution's agents.
    pub fn record_agent(&mut self, customer_secret: &[u8; 32], channel: Channel, origin: &str, agent: &str, now: u64) {
        let m = minute(now);
        self.contacts.push((m, agent_token(customer_secret, m, channel, origin, agent)));
    }
    /// Sign the beacon for this minute. Panics if the signer fails, which a key in memory
    /// never does; a service with a key in an HSM uses [`Self::try_publish`].
    pub fn publish(&mut self, now: u64) -> SignedBeacon {
        self.try_publish(now).expect("signing the beacon failed")
    }

    /// [`Self::publish`], with the signer's failure returned instead of a panic.
    pub fn try_publish(&mut self, now: u64) -> Result<SignedBeacon, String> {
        let to = minute(now);
        let from = to.saturating_sub(LOOKBACK_MINUTES);
        self.contacts.retain(|(m, _)| *m >= from);
        // never publish more than devices accept: drop the oldest contacts first
        if self.contacts.len() > MAX_FINGERPRINTS {
            let extra = self.contacts.len() - MAX_FINGERPRINTS;
            self.contacts.drain(..extra);
        }
        let mut fps: Vec<u32> = self.contacts.iter().map(|(_, f)| *f).collect();
        fps.sort_unstable();
        fps.dedup();
        let fingerprints = fps.iter().map(|f| format!("{f:08x}")).collect();
        let body = BeaconBody {
            format: FORMAT,
            institution: self.institution.clone(),
            key_id: self.key.key_id().to_string(),
            from_minute: from,
            to_minute: to,
            fingerprints,
        };
        let sig = self.key.try_sign(message(&body).as_bytes())?;
        Ok(SignedBeacon { body, sig })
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
        // a filter spans at most the lookback window and holds at most the cap
        if b.format != FORMAT
            || b.from_minute > b.to_minute
            || b.to_minute - b.from_minute > LOOKBACK_MINUTES
            || b.fingerprints.len() > MAX_FINGERPRINTS * 8
        {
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
    /// Whether the institution's agent `agent` made this contact.
    pub fn check_agent(&self, k: &[u8; 32], channel: Channel, origin: &str, agent: &str, now: u64) -> BeaconResult {
        let m = minute(now);
        if self.to_minute + MAX_AGE_MINUTES < m {
            return BeaconResult::Stale;
        }
        let lo = m.saturating_sub(LOOKBACK_MINUTES).max(self.from_minute);
        let hi = m.min(self.to_minute);
        if (lo..=hi).any(|mm| self.fps.binary_search(&agent_token(k, mm, channel, origin, agent)).is_ok()) {
            BeaconResult::Confirmed
        } else {
            BeaconResult::NotConfirmed
        }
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

/// How long a signed enrollment link stays usable after the institution issues it.
pub const ENROLL_LINK_SECS: u64 = 24 * 3600;
const ENROLL_LABEL: &str = "sentinel-enroll/v2|";

fn enroll_message(institution: &str, key_id: &str, expires_at: u64, secret: &[u8; 32]) -> String {
    let body = serde_json::json!({
        "expires_at": expires_at,
        "format": 2,
        "institution": institution,
        "k": sentinel_trust::h256(secret),
        "key_id": key_id,
    });
    format!("{ENROLL_LABEL}{}", sentinel_trust::canon(&body))
}

/// The signed link an institution's service issues (version 2, finding F-19):
/// `sentinel://enroll?v=2&i=<institution>&k=<secret>&x=<expires_at>&key=<key id>&s=<signature>`.
/// The signature, by one of the institution's registry-listed keys, covers the institution,
/// the key id, the expiry and a hash of the secret, so nobody else can make a link a phone
/// accepts from outside the app.
pub fn signed_enrollment_uri(institution: &str, secret: &[u8; 32], key: &KeyPair, now: u64) -> String {
    try_signed_enrollment_uri(institution, secret, key, now).expect("a key in memory always signs")
}

/// [`signed_enrollment_uri`] with any signer, including a key in an HSM.
pub fn try_signed_enrollment_uri(
    institution: &str,
    secret: &[u8; 32],
    key: &dyn sentinel_trust::sig::KeySigner,
    now: u64,
) -> Result<String, String> {
    let x = now + ENROLL_LINK_SECS;
    let id = key.key_id();
    let s = key.try_sign(enroll_message(institution, id, x, secret).as_bytes())?;
    Ok(format!("sentinel://enroll?v=2&i={institution}&k={}&x={x}&key={id}&s={s}", hex::encode(secret)))
}

struct Link<'a> {
    v: &'a str,
    i: String,
    k: [u8; 32],
    x: Option<u64>,
    key: Option<&'a str>,
    s: Option<&'a str>,
}

fn parse_link(u: &str) -> Option<Link<'_>> {
    let q = u.trim().strip_prefix("sentinel://enroll?")?;
    let (mut v, mut i, mut k, mut x, mut key, mut s) = (None, None, None, None, None, None);
    for part in q.split('&') {
        let (a, b) = part.split_once('=')?;
        let slot_taken = match a {
            "v" => v.replace(b).is_some(),
            "i" => i.replace(b.to_string()).is_some(),
            "k" => k.replace(hex::decode(b).ok().and_then(|x| <[u8; 32]>::try_from(x).ok())?).is_some(),
            "x" => x.replace(b.parse::<u64>().ok()?).is_some(),
            "key" => key.replace(b).is_some(),
            "s" => s.replace(b).is_some(),
            _ => false,
        };
        if slot_taken {
            return None; // a repeated field could mean two different things to two readers
        }
    }
    let l = Link { v: v?, i: i?, k: k?, x, key, s };
    match l.v {
        "1" => Some(l),
        "2" if l.x.is_some() && l.key.is_some() && l.s.is_some() => Some(l),
        _ => None,
    }
}

/// Parse an enrollment link without checking who made it: (institution, secret). For links
/// the app saved itself and the institution's own tools; never for a link from outside the
/// app, which must go through [`verify_enrollment_link`].
pub fn parse_enrollment_uri(u: &str) -> Option<(String, [u8; 32])> {
    parse_link(u).map(|l| (l.i, l.k))
}

/// Check a link that reached the device from outside the app (tapped, scanned or pasted):
/// version 2, signed by a key the registry lists for that institution and has not revoked,
/// and not expired. An unsigned version 1 link is refused (`malformed`), because anyone can
/// make one and its secret would let the maker produce safe codes this phone accepts.
pub fn verify_enrollment_link(u: &str, reg: &Registry, now: u64) -> Result<(String, [u8; 32]), Reason> {
    let l = parse_link(u).ok_or(Reason::Malformed)?;
    let (Some(x), Some(key_id), Some(s)) = (l.x, l.key, l.s) else {
        return Err(Reason::Malformed);
    };
    if !sentinel_trust::canonical_hex(s) || x > now + ENROLL_LINK_SECS + 600 {
        return Err(Reason::Malformed);
    }
    let key = reg.active_key(&l.i, key_id)?;
    if !sig::verify(key, enroll_message(&l.i, key_id, x, &l.k), s) {
        return Err(Reason::BadSignature);
    }
    if now >= x {
        return Err(Reason::Expired);
    }
    Ok((l.i, l.k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_trust::hybrid::HybridKeyPair;

    #[test]
    fn only_signed_current_links_from_a_listed_key_enroll() {
        let k = KeyPair::generate();
        let r = reg(&k);
        let inst = r.institutions()[0].id.clone();
        let secret = [3u8; 32];
        let now = 10_000;
        let good = signed_enrollment_uri(&inst, &secret, &k, now);
        assert_eq!(verify_enrollment_link(&good, &r, now + 60), Ok((inst.clone(), secret)));
        assert_eq!(parse_enrollment_uri(&good), Some((inst.clone(), secret)), "the app can restore its saved link");
        // an unsigned link of the old form is refused from outside the app
        assert_eq!(verify_enrollment_link(&enrollment_uri(&inst, &secret), &r, now), Err(Reason::Malformed));
        // a scammer's own key, a changed secret, a changed expiry, another institution
        let scammer = signed_enrollment_uri(&inst, &secret, &KeyPair::generate(), now);
        assert_eq!(verify_enrollment_link(&scammer, &r, now), Err(Reason::UnknownSigner));
        let swapped = good.replace(&hex::encode(secret), &hex::encode([4u8; 32]));
        assert_eq!(verify_enrollment_link(&swapped, &r, now), Err(Reason::BadSignature));
        let later =
            good.replace(&format!("x={}", now + ENROLL_LINK_SECS), &format!("x={}", now + ENROLL_LINK_SECS - 1));
        assert_eq!(verify_enrollment_link(&later, &r, now), Err(Reason::BadSignature));
        let elsewhere = good.replace(&format!("i={inst}"), "i=nobody");
        assert_eq!(verify_enrollment_link(&elsewhere, &r, now), Err(Reason::UnknownInstitution));
        // expired, too far in the future, repeated fields
        assert_eq!(verify_enrollment_link(&good, &r, now + ENROLL_LINK_SECS), Err(Reason::Expired));
        let far = signed_enrollment_uri(&inst, &secret, &k, now + 10 * ENROLL_LINK_SECS);
        assert_eq!(verify_enrollment_link(&far, &r, now), Err(Reason::Malformed));
        assert_eq!(verify_enrollment_link(&format!("{good}&i=nobody"), &r, now), Err(Reason::Malformed));
        assert!(parse_enrollment_uri(&format!("{good}&k={}", hex::encode([5u8; 32]))).is_none());
    }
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
                emergency_keys: vec![],
                agents: vec![],
            }],
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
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
    fn false_confirmation_rate_is_about_six_minutes_times_the_filter() {
        // F-4: the device tests one token per minute in the window against every fingerprint,
        // so an unrelated customer is confirmed about 6n / 2^32 of the time, not n / 2^32.
        // Inputs are fixed, so the count is the same on every run.
        let k = KeyPair::generate();
        let r = reg(&k);
        let mut p =
            BeaconPublisher::new("harbor-financial", KeyPair::from_secret_hex(&k.secret_hex_dev_only()).unwrap());
        let now = 6_000_000;
        let n = 100_000u32;
        for i in 0..n {
            let mut s = [0u8; 32];
            s[..4].copy_from_slice(&i.to_be_bytes());
            s[31] = 1;
            p.record(&s, Channel::Sms, "+180****0142", now - 60 * (i as u64 % 6));
        }
        let b = p.publish(now).verify(&r).unwrap();
        let checks = 100_000u32;
        let hits = (0..checks)
            .filter(|i| {
                let mut s = [0u8; 32];
                s[..4].copy_from_slice(&i.to_be_bytes());
                s[31] = 2;
                b.check(&s, Channel::Call, "+180****0142", now) == BeaconResult::Confirmed
            })
            .count() as f64;
        let per_minute = b.len() as f64 / 4_294_967_296.0 * checks as f64;
        eprintln!("{hits} false confirmations in {checks} checks; one minute's rate predicts {per_minute:.1}, six minutes' {:.1}", 6.0 * per_minute);
        assert!(hits > 3.0 * per_minute && hits < 9.0 * per_minute, "{hits} not near 6 x {per_minute:.1}");
    }

    /// Breach containment: a stolen signing key cannot sign a filter that confirms most calls
    /// (millions of fingerprints) or one that spans hours; the publisher never exceeds the cap.
    #[test]
    fn a_stolen_key_cannot_sign_an_oversized_or_long_filter() {
        let k = KeyPair::generate();
        let r = reg(&k);
        let sign = |from: u64, to: u64, n: u32| {
            let fingerprints: String = (0..n).map(|i| format!("{:08x}", i.wrapping_mul(40_503))).collect();
            let mut v: Vec<&str> = (0..n as usize).map(|i| &fingerprints[i * 8..i * 8 + 8]).collect();
            v.sort_unstable();
            v.dedup();
            let body = BeaconBody {
                format: FORMAT,
                institution: "harbor-financial".into(),
                key_id: k.public.id.clone(),
                from_minute: from,
                to_minute: to,
                fingerprints: v.concat(),
            };
            let sig = k.sign(message(&body));
            SignedBeacon { body, sig }
        };
        assert!(sign(100, 105, 1_000).verify(&r).is_ok(), "control: an honest filter");
        assert!(sign(100, 105, MAX_FINGERPRINTS as u32).verify(&r).is_ok(), "control: at the cap");
        assert_eq!(sign(100, 105, MAX_FINGERPRINTS as u32 + 1).verify(&r).unwrap_err(), Reason::Malformed);
        assert_eq!(sign(100, 106, 10).verify(&r).unwrap_err(), Reason::Malformed, "longer than the lookback");

        let mut p =
            BeaconPublisher::new("harbor-financial", KeyPair::from_secret_hex(&k.secret_hex_dev_only()).unwrap());
        for i in 0..(MAX_FINGERPRINTS as u32 + 500) {
            let mut s = [0u8; 32];
            s[..4].copy_from_slice(&i.to_be_bytes());
            p.record(&s, Channel::Sms, "+1 800 555 0142", 6_000);
        }
        let b = p.publish(6_000).verify(&r).expect("the publisher stays within the cap");
        assert!(b.len() <= MAX_FINGERPRINTS);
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
