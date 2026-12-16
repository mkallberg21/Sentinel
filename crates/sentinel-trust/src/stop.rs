//! Emergency stop: revoke an institution's stolen or misused signing key on every device
//! within about a minute, without waiting for a registry release.
//!
//! A registry release reaches a phone only when the app fetches it, and releases are valid
//! for weeks, so a key stolen in a breach could keep signing beacons ("your bank really
//! called") and Sender Passes for days. A stop notice closes that window:
//!
//! * It is signed by an **emergency key**, never by a signing key: one the institution's
//!   security team keeps offline (listed in its registry entry, `emergency_keys`) or one the
//!   Sentinel operator keeps offline (listed in the registry body, `emergency_keys`). A
//!   breach that steals the signing keys does not reach these.
//! * It names key ids of that institution to revoke. A stop can only take trust away: the
//!   worst a stolen emergency key can do is switch verification off (the safe direction).
//! * The Sentinel service serves it in place of the institution's beacon, on the request
//!   devices already make every minute, so no new background work is added. A device that
//!   reads it revokes the keys for good (kept with its saved state); an older app that cannot
//!   read it treats the answer as a bad beacon and confirms nothing.

use crate::registry::{Registry, RegistryBody};
use crate::sig::{self, KeyPair};
use crate::Reason;
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
/// Key ids one notice may revoke.
pub const MAX_REVOKE: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopBody {
    pub format: u32,
    pub institution: String,
    /// The institution's key ids to revoke, sorted and unique.
    pub revoke: Vec<String>,
    pub issued_at: u64,
    /// The emergency key that signed.
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStop {
    pub stop: StopBody,
    pub sig: String,
}

fn message(b: &StopBody) -> String {
    format!("sentinel-stop/v1|{}", crate::canon(b))
}

impl SignedStop {
    pub fn sign(emergency: &KeyPair, institution: &str, revoke: &[String], now: u64) -> Self {
        let mut revoke = revoke.to_vec();
        revoke.sort();
        revoke.dedup();
        let stop = StopBody {
            format: FORMAT,
            institution: institution.into(),
            revoke,
            issued_at: now,
            key_id: emergency.public.id.clone(),
        };
        let sig = emergency.sign(message(&stop));
        Self { stop, sig }
    }

    /// Check against a verified registry (devices).
    pub fn verify(&self, reg: &Registry) -> Result<&[String], Reason> {
        self.verify_body(reg.body(), |id| reg.is_revoked(id))
    }

    /// Check against a registry body the caller already trusts (the Sentinel service, which
    /// serves that release; devices check again with [`Self::verify`]).
    pub fn verify_against(&self, body: &RegistryBody) -> Result<&[String], Reason> {
        self.verify_body(body, |id| body.revoked.iter().any(|r| r == id))
    }

    fn verify_body(&self, body: &RegistryBody, revoked: impl Fn(&str) -> bool) -> Result<&[String], Reason> {
        let s = &self.stop;
        let sorted = s.revoke.windows(2).all(|w| w[0] < w[1]);
        if s.format != FORMAT || s.revoke.is_empty() || s.revoke.len() > MAX_REVOKE || !sorted {
            return Err(Reason::Malformed);
        }
        let inst = body.institutions.iter().find(|i| i.id == s.institution).ok_or(Reason::UnknownInstitution)?;
        // only an emergency key, and never one that also signs beacons or passes
        if inst.keys.iter().chain(inst.agents.iter().map(|a| &a.key)).any(|k| k.id == s.key_id) {
            return Err(Reason::UnknownSigner);
        }
        let key = inst
            .emergency_keys
            .iter()
            .chain(body.emergency_keys.iter())
            .find(|k| k.id == s.key_id)
            .ok_or(Reason::UnknownSigner)?;
        if revoked(&s.key_id) {
            return Err(Reason::RevokedKey);
        }
        if !sig::verify(key, message(s), &self.sig) {
            return Err(Reason::BadSignature);
        }
        // a notice can only revoke this institution's own signing keys, its agents' included
        let own = |id: &String| inst.keys.iter().any(|k| &k.id == id) || inst.agents.iter().any(|a| &a.key.id == id);
        if !s.revoke.iter().all(own) {
            return Err(Reason::Malformed);
        }
        Ok(&s.revoke)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::tests::sample;
    use crate::registry::SignedRegistry;

    #[test]
    fn only_an_emergency_key_can_stop_and_only_its_institutions_keys() {
        let root = crate::hybrid::HybridKeyPair::generate();
        let signing = KeyPair::generate();
        let inst_emergency = KeyPair::generate();
        let operator = KeyPair::generate();
        let mut body = sample(&signing, 1);
        body.institutions[0].emergency_keys = vec![inst_emergency.public.clone()];
        body.emergency_keys = vec![operator.public.clone()];
        let reg = SignedRegistry::sign(&root, body).verify(&root.public(), 2_000, None).unwrap();
        let id = reg.institutions()[0].id.clone();
        let sid = vec![signing.public.id.clone()];

        assert_eq!(SignedStop::sign(&inst_emergency, &id, &sid, 5).verify(&reg).unwrap(), &sid[..]);
        assert_eq!(SignedStop::sign(&operator, &id, &sid, 5).verify(&reg).unwrap(), &sid[..]);
        // the stolen signing key cannot sign a stop (nor block one by signing its own)
        assert_eq!(SignedStop::sign(&signing, &id, &sid, 5).verify(&reg), Err(Reason::UnknownSigner));
        // an unknown key, an edited notice, another institution's key, an empty list
        assert_eq!(SignedStop::sign(&KeyPair::generate(), &id, &sid, 5).verify(&reg), Err(Reason::UnknownSigner));
        let mut edited = SignedStop::sign(&operator, &id, &sid, 5);
        edited.stop.issued_at = 6;
        assert_eq!(edited.verify(&reg), Err(Reason::BadSignature));
        let other = vec![KeyPair::generate().public.id.clone()];
        assert_eq!(SignedStop::sign(&operator, &id, &other, 5).verify(&reg), Err(Reason::Malformed));
        assert_eq!(SignedStop::sign(&operator, &id, &[], 5).verify(&reg), Err(Reason::Malformed));
        assert_eq!(SignedStop::sign(&operator, "nobody", &sid, 5).verify(&reg), Err(Reason::UnknownInstitution));
        // the service-side check agrees
        assert!(SignedStop::sign(&inst_emergency, &id, &sid, 5).verify_against(reg.body()).is_ok());
        // a notice is not a beacon or registry: other JSON is refused when parsed
        assert!(serde_json::from_str::<SignedStop>(r#"{"body":{},"sig":""}"#).is_err());
    }

    #[test]
    fn a_revoked_emergency_key_is_refused() {
        let root = crate::hybrid::HybridKeyPair::generate();
        let signing = KeyPair::generate();
        let e = KeyPair::generate();
        let mut body = sample(&signing, 1);
        body.institutions[0].emergency_keys = vec![e.public.clone()];
        body.revoked = vec![e.public.id.clone()];
        let reg = SignedRegistry::sign(&root, body).verify(&root.public(), 2_000, None).unwrap();
        let id = reg.institutions()[0].id.clone();
        let stop = SignedStop::sign(&e, &id, std::slice::from_ref(&signing.public.id), 5);
        assert_eq!(stop.verify(&reg), Err(Reason::RevokedKey));
    }
}
