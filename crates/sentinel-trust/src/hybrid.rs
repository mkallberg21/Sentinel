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
    s.pq.key == public.pq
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
    fn dev_string_roundtrip() {
        let k = HybridKeyPair::generate();
        let k2 = HybridKeyPair::from_dev_string(&k.to_dev_string()).unwrap();
        assert_eq!(k.public(), k2.public());
    }
}
