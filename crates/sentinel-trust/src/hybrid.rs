//! Hybrid signatures: ECDSA P-256 and ML-DSA-65 over the same body. A verifier accepts
//! only when both verify, so a forgery needs both schemes broken. Used where a signature
//! must stay trustworthy for years (the registry root); per-message objects (Sender
//! Passes, beacons) use P-256 alone to stay small.

use crate::pq::{self, PqKeyPair, PqPublic, PqSig};
use crate::sig::{self, KeyPair, PublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublic {
    pub ec: PublicKey,
    pub pq: PqPublic,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSig {
    pub ec: String,
    pub pq: PqSig,
}

pub struct HybridKeyPair {
    pub ec: KeyPair,
    pub pq: PqKeyPair,
}

/// The only object kinds a hybrid key signs. The classical half's message,
/// `sentinel-{kind}/v1|{body}`, shares its form with the single-key objects (`pass`, `beacon`,
/// `erasure-receipt`), so an open set of kinds would let a hybrid key's signature be shown as
/// one of those if the same P-256 key were ever used for both. Signing or verifying any other
/// kind is refused (docs/FORMATS.md, docs/FINDINGS.md F-5).
/// `registry-quorum` is a federated release's per-signer signature (`transparency.rs`), kept
/// apart from the single-root `registry` kind so one can never count as the other.
pub const KINDS: &[&str] = &["registry", "registry-quorum", "directory"];

fn ec_message(kind: &str, body: &str) -> String {
    format!("sentinel-{kind}/v1|{body}")
}

impl HybridKeyPair {
    pub fn generate() -> Self {
        Self { ec: KeyPair::generate(), pq: PqKeyPair::generate() }
    }
    pub fn public(&self) -> HybridPublic {
        HybridPublic { ec: self.ec.public.clone(), pq: self.pq.public.clone() }
    }
    /// `kind` separates object types, so a registry signature can never be presented as
    /// any other object's signature.
    pub fn sign(&self, kind: &str, body: &str) -> HybridSig {
        assert!(KINDS.contains(&kind), "hybrid keys sign only {KINDS:?}, not {kind:?}");
        HybridSig {
            ec: self.ec.sign(ec_message(kind, body)),
            pq: self.pq.sign(pq::receipt_message(kind, &self.ec.public.id, body)),
        }
    }
    /// Development key files only.
    pub fn to_dev_string(&self) -> String {
        format!("{}:{}", self.ec.secret_hex_dev_only(), self.pq.seed_hex_dev_only())
    }
    pub fn from_dev_string(s: &str) -> Option<Self> {
        let (a, b) = s.trim().split_once(':')?;
        Some(Self { ec: KeyPair::from_secret_hex(a)?, pq: PqKeyPair::from_seed_hex(b)? })
    }
}

pub fn verify(public: &HybridPublic, kind: &str, body: &str, s: &HybridSig) -> bool {
    KINDS.contains(&kind)
        && s.pq.key == public.pq
        && sig::verify(&public.ec, ec_message(kind, body), &s.ec)
        && pq::verify(&s.pq, pq::receipt_message(kind, &public.ec.id, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_halves_are_required() {
        let k = HybridKeyPair::generate();
        let s = k.sign("registry", "body");
        assert!(verify(&k.public(), "registry", "body", &s));
        assert!(!verify(&k.public(), "beacon", "body", &s), "kind is bound");
        // a kind outside the list is refused even with signatures made for exactly that message
        let pass_msg = ec_message("pass", "body");
        let forged =
            HybridSig { ec: k.ec.sign(&pass_msg), pq: k.pq.sign(pq::receipt_message("pass", &k.ec.public.id, "body")) };
        assert!(sig::verify(&k.ec.public, &pass_msg, &forged.ec), "control: the halves themselves are valid");
        assert!(!verify(&k.public(), "pass", "body", &forged), "a kind outside KINDS");
        assert!(!verify(&k.public(), "registry", "bodx", &s));
        let other = HybridKeyPair::generate();
        let mut mixed = s.clone();
        mixed.pq = other.sign("registry", "body").pq;
        assert!(!verify(&k.public(), "registry", "body", &mixed), "a valid PQ half from another key");
        let mut mixed = s.clone();
        mixed.ec = other.sign("registry", "body").ec;
        assert!(!verify(&k.public(), "registry", "body", &mixed), "a valid EC half from another key");
    }
    #[test]
    #[should_panic(expected = "hybrid keys sign only")]
    fn signing_another_kind_is_refused() {
        HybridKeyPair::generate().sign("pass", "body");
    }
    #[test]
    fn dev_string_roundtrip() {
        let k = HybridKeyPair::generate();
        let k2 = HybridKeyPair::from_dev_string(&k.to_dev_string()).unwrap();
        assert_eq!(k.public(), k2.public());
    }
}
