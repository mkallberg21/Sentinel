//! Subscription tokens for the desktop app (docs/BILLING.md).
//!
//! Phones use Google Play Billing and Apple's StoreKit, checked on the phone. The desktop
//! app is paid through Stripe; after checkout the Sentinel service hands the app a token
//! signed by a billing key that the registry root lists (`RegistryBody::billing_keys`), and
//! the app checks it offline, as it checks advisories.
//!
//! What the token may say is fixed here: a plan name, when it was issued, when it ends, a
//! random token id and the signing key. It has no field for an email address, a name, a
//! payment detail, a Stripe id or a device id, and unknown fields are refused, so no later
//! change can slip one in without changing this format.
//!
//! The app proves it paid with a claim secret it made before checkout. Only
//! [`claim_hash`] of that secret goes to Stripe (as the checkout's reference) and to the
//! service, so neither can recover the secret, and the token says nothing that links it to
//! the payer.

use sentinel_trust::registry::Registry;
use sentinel_trust::sig::{self, KeyPair};
use sentinel_trust::Reason;
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// The longest a token may last: an annual plan plus its grace period, with margin.
pub const MAX_SECS: u64 = 400 * 86_400;
/// Added to a paid period, so a renewal that Stripe retries for a few days does not cut
/// the app off.
pub const GRACE_SECS: u64 = 3 * 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionBody {
    pub format: u32,
    /// The plan, as configured on the service (for example `sentinel-monthly`).
    pub plan: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Random per token (32 hex), so two tokens for the same subscription do not match.
    pub token_id: String,
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSubscription {
    pub body: SubscriptionBody,
    pub sig: String,
}

/// What a valid token means at a given time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum Status {
    Active { plan: String, until: u64 },
    Expired { plan: String, ended: u64 },
}

fn message(b: &SubscriptionBody) -> String {
    format!("sentinel-subscription/v1|{}", sentinel_trust::canon(b))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn valid_plan(p: &str) -> bool {
    !p.is_empty() && p.len() <= 40 && p.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn valid_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The value sent to Stripe and the service in place of the app's claim secret.
pub fn claim_hash(secret: &str) -> String {
    hex(&sentinel_trust::hmac256(b"sentinel-billing-claim/v1", &[secret.as_bytes()]))
}

/// A fresh claim secret (64 hex), made by the app before checkout and kept in the OS key store.
pub fn new_claim_secret() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex(&b)
}

impl SignedSubscription {
    /// Issue a token (the service does this after Stripe reports the subscription paid).
    pub fn issue(key: &KeyPair, plan: &str, issued_at: u64, expires_at: u64) -> Result<Self, Reason> {
        if !valid_plan(plan) || expires_at <= issued_at || expires_at - issued_at > MAX_SECS {
            return Err(Reason::Malformed);
        }
        use rand::RngCore;
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let body = SubscriptionBody {
            format: FORMAT,
            plan: plan.into(),
            issued_at,
            expires_at,
            token_id: hex(&id),
            key_id: key.public.id.clone(),
        };
        let sig = key.sign(message(&body));
        Ok(Self { body, sig })
    }

    /// Check the token as the app does: a billing key the registry lists and has not
    /// revoked, a good signature, sane times. A valid but ended token is `Expired`, not an
    /// error, so the app can say "your subscription ended" rather than "invalid".
    pub fn verify(&self, reg: &Registry, now: u64) -> Result<Status, Reason> {
        let b = &self.body;
        if b.format != FORMAT {
            return Err(Reason::Malformed);
        }
        let key = reg.billing_key(&b.key_id)?;
        if !sig::verify(key, message(b), &self.sig) {
            return Err(Reason::BadSignature);
        }
        if !valid_plan(&b.plan)
            || !valid_hex(&b.token_id, 32)
            || b.expires_at <= b.issued_at
            || b.expires_at - b.issued_at > MAX_SECS
        {
            return Err(Reason::Malformed);
        }
        if b.issued_at > now + 600 {
            return Err(Reason::NotYetValid);
        }
        Ok(if now < b.expires_at {
            Status::Active { plan: b.plan.clone(), until: b.expires_at }
        } else {
            Status::Expired { plan: b.plan.clone(), ended: b.expires_at }
        })
    }

    pub fn from_json(s: &str) -> Result<Self, Reason> {
        serde_json::from_str(s).map_err(|_| Reason::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_trust::hybrid::HybridKeyPair;
    use sentinel_trust::registry::{RegistryBody, SignedRegistry, FORMAT as REG_FORMAT};

    const T: u64 = 1_800_000_000;

    fn registry(billing: &[&KeyPair], revoked: &[&KeyPair]) -> Registry {
        let root = HybridKeyPair::generate();
        let mut revoked: Vec<String> = revoked.iter().map(|k| k.public.id.clone()).collect();
        revoked.sort();
        let body = RegistryBody {
            format: REG_FORMAT,
            serial: 1,
            issued_at: T - 10,
            expires_at: T + 400 * 86_400,
            institutions: vec![],
            revoked,
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: billing.iter().map(|k| k.public.clone()).collect(),
            emergency_keys: vec![],
            remote_access: vec![],
        };
        SignedRegistry::sign(&root, body).verify(&root.public(), T, None).unwrap()
    }

    #[test]
    fn issued_token_verifies_offline_and_expires() {
        let k = KeyPair::generate();
        let reg = registry(&[&k], &[]);
        let t = SignedSubscription::issue(&k, "sentinel-monthly", T, T + 30 * 86_400).unwrap();
        let back = SignedSubscription::from_json(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(
            back.verify(&reg, T + 86_400),
            Ok(Status::Active { plan: "sentinel-monthly".into(), until: T + 30 * 86_400 })
        );
        assert_eq!(
            back.verify(&reg, T + 31 * 86_400),
            Ok(Status::Expired { plan: "sentinel-monthly".into(), ended: T + 30 * 86_400 })
        );
        // fresh random id per token
        let t2 = SignedSubscription::issue(&k, "sentinel-monthly", T, T + 30 * 86_400).unwrap();
        assert_ne!(t.body.token_id, t2.body.token_id);
    }

    #[test]
    fn forged_unlisted_revoked_and_stretched_tokens_are_refused() {
        let k = KeyPair::generate();
        let other = KeyPair::generate();
        let reg = registry(&[&k], &[]);
        let mut t = SignedSubscription::issue(&k, "sentinel-monthly", T, T + 30 * 86_400).unwrap();
        // a key the registry does not list
        let stranger = SignedSubscription::issue(&other, "sentinel-monthly", T, T + 30 * 86_400).unwrap();
        assert_eq!(stranger.verify(&reg, T), Err(Reason::UnknownSigner));
        // a revoked billing key
        let revoked = registry(&[&k], &[&k]);
        assert_eq!(t.verify(&revoked, T), Err(Reason::RevokedKey));
        // editing the end date breaks the signature
        t.body.expires_at += 365 * 86_400;
        assert_eq!(t.verify(&reg, T), Err(Reason::BadSignature));
        // the service refuses to issue silly tokens
        assert!(SignedSubscription::issue(&k, "Sentinel Monthly", T, T + 86_400).is_err());
        assert!(SignedSubscription::issue(&k, "sentinel-monthly", T, T + MAX_SECS + 1).is_err());
        assert!(SignedSubscription::issue(&k, "sentinel-monthly", T, T).is_err());
        // a token from the future
        let early = SignedSubscription::issue(&k, "sentinel-monthly", T + 86_400, T + 2 * 86_400).unwrap();
        assert_eq!(early.verify(&reg, T), Err(Reason::NotYetValid));
    }

    #[test]
    fn the_token_carries_nothing_about_the_payer() {
        let k = KeyPair::generate();
        let t = SignedSubscription::issue(&k, "sentinel-monthly", T, T + 30 * 86_400).unwrap();
        let v = serde_json::to_value(&t.body).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["expires_at", "format", "issued_at", "key_id", "plan", "token_id"]);
        // an extra field (an email, a customer id) is refused, not ignored
        let mut j = serde_json::to_value(&t).unwrap();
        j["body"]["email"] = "someone@example.com".into();
        assert_eq!(SignedSubscription::from_json(&j.to_string()), Err(Reason::Malformed));
    }

    #[test]
    fn claim_hash_hides_the_secret() {
        let s = new_claim_secret();
        assert!(valid_hex(&s, 64));
        let h = claim_hash(&s);
        assert!(valid_hex(&h, 64));
        assert_ne!(h, s);
        assert_eq!(h, claim_hash(&s));
        assert_ne!(h, claim_hash(&new_claim_secret()));
    }
}
