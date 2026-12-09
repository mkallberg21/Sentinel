//! ECDSA P-256 keys and signatures (registry root, institution keys, device receipt key).
//!
//! Adapted from Project ROBZ `robz-core::sig` and `robz-stmt::sig`. ROBZ verifies on p256
//! 0.13 for its zkVM; Sentinel has no zkVM, so signing and verification both use 0.14
//! (constant-time crypto-bigint 0.7, RUSTSEC-2026-0387 fixed).

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey {
    /// SEC1 compressed point, lower-case hex.
    pub sec1: String,
    /// SHA-256 of the SEC1 bytes, hex. The key identifier used in the registry and the
    /// revocation list.
    pub id: String,
}

impl PublicKey {
    pub fn from_sec1(bytes: &[u8]) -> Self {
        Self { sec1: hex::encode(bytes), id: crate::h256(bytes) }
    }
}

/// Strict verification: canonical hex everywhere, the identifier must be the hash of the
/// key, and any parse failure is a refusal.
pub fn verify(public: &PublicKey, msg: impl AsRef<[u8]>, sig_hex: &str) -> bool {
    if !crate::canonical_hex(&public.sec1) || !crate::canonical_hex(&public.id) || !crate::canonical_hex(sig_hex) {
        return false;
    }
    let Ok(pb) = hex::decode(&public.sec1) else { return false };
    if crate::h256(&pb) != public.id {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&pb) else { return false };
    let Ok(sb) = hex::decode(sig_hex) else { return false };
    let Ok(sig) = Signature::from_slice(&sb) else { return false };
    vk.verify(msg.as_ref(), &sig).is_ok()
}

/// 32 random bytes that form a valid P-256 secret scalar.
fn random_scalar_bytes() -> Zeroizing<[u8; 32]> {
    loop {
        let mut b = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(b.as_mut());
        if p256::SecretKey::from_slice(b.as_ref()).is_ok() {
            return b;
        }
    }
}

/// A signing key. In production the registry root and institution keys live in an HSM;
/// the device receipt key lives in the platform key store.
pub struct KeyPair {
    sk: SigningKey,
    pub public: PublicKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let b = random_scalar_bytes();
        Self::from_signing_key(SigningKey::from_slice(b.as_ref()).expect("valid scalar"))
    }
    fn from_signing_key(sk: SigningKey) -> Self {
        let vk = VerifyingKey::from(&sk);
        let sec1 = vk.to_sec1_point(true);
        let public = PublicKey::from_sec1(sec1.as_bytes());
        Self { sk, public }
    }
    /// Restore from a 32-byte secret scalar (development key files only).
    pub fn from_secret_hex(h: &str) -> Option<Self> {
        let b = Zeroizing::new(hex::decode(h).ok()?);
        SigningKey::from_slice(&b).ok().map(Self::from_signing_key)
    }
    /// Development key store only; production keys are non-exportable.
    pub fn secret_hex_dev_only(&self) -> String {
        hex::encode(self.sk.to_bytes())
    }
    pub fn sign(&self, msg: impl AsRef<[u8]>) -> String {
        let s: Signature = self.sk.sign(msg.as_ref());
        hex::encode(s.to_bytes())
    }
    pub fn id(&self) -> &str {
        &self.public.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sign_verify_and_reject() {
        let k = KeyPair::generate();
        let s = k.sign("hello");
        assert!(verify(&k.public, "hello", &s));
        assert!(!verify(&k.public, "hellp", &s));
        assert!(!verify(&KeyPair::generate().public, "hello", &s));
    }
    #[test]
    fn strict_encodings_are_refused() {
        let k = KeyPair::generate();
        let s = k.sign("m");
        assert!(!verify(&k.public, "m", &s.to_uppercase()));
        let mut p = k.public.clone();
        p.id = crate::h256(b"other");
        assert!(!verify(&p, "m", &s), "identifier must be the hash of the key");
        let raw = hex::decode(&s).unwrap();
        for i in 0..raw.len() {
            let mut r = raw.clone();
            r[i] ^= 1;
            assert!(!verify(&k.public, "m", &hex::encode(r)), "flip at byte {i} accepted");
        }
    }
    #[test]
    fn secret_roundtrip() {
        let k = KeyPair::generate();
        assert_eq!(KeyPair::from_secret_hex(&k.secret_hex_dev_only()).unwrap().public, k.public);
    }
}
