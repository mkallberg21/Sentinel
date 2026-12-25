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

    /// A P-256 key from SEC1 bytes made elsewhere (a phone's key store): `None` unless the
    /// bytes are a valid compressed point (33 bytes).
    pub fn parse_sec1(bytes: &[u8]) -> Option<Self> {
        (bytes.len() == 33 && VerifyingKey::from_sec1_bytes(bytes).is_ok()).then(|| Self::from_sec1(bytes))
    }
}

/// An ECDSA signature in the DER form phone key stores produce, as the 64-byte `r || s`
/// that [`verify`] reads. `None` for anything that is not a canonical two-integer sequence.
pub fn der_to_raw(der: &[u8]) -> Option<[u8; 64]> {
    fn int(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&tag, rest) = b.split_first()?;
        let (&len, rest) = rest.split_first()?;
        let len = len as usize;
        if tag != 0x02 || len == 0 || len > 33 || rest.len() < len {
            return None;
        }
        let (v, rest) = rest.split_at(len);
        // minimal encoding: a leading zero only before a high bit
        if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
            return None;
        }
        let v = if v[0] == 0 { &v[1..] } else { v };
        (v.len() <= 32).then_some((v, rest))
    }
    let (&tag, rest) = der.split_first()?;
    let (&len, body) = rest.split_first()?;
    if tag != 0x30 || len as usize != body.len() {
        return None;
    }
    let (r, rest) = int(body)?;
    let (s, rest) = int(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 64];
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    Some(out)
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

/// Something that signs with an institution's P-256 key: a key in memory ([`KeyPair`]) or a
/// key that never leaves a hardware security module. Signatures are ECDSA P-256 over
/// SHA-256 of the message, as hex r || s with low s, exactly as [`KeyPair::sign`] makes them.
pub trait KeySigner: Send + Sync {
    fn public(&self) -> &PublicKey;
    /// Fails only when the device holding the key does (an HSM that is unreachable or
    /// refuses); a [`KeyPair`] never fails.
    fn try_sign(&self, msg: &[u8]) -> Result<String, String>;
    fn key_id(&self) -> &str {
        &self.public().id
    }
}

impl KeySigner for KeyPair {
    fn public(&self) -> &PublicKey {
        &self.public
    }
    fn try_sign(&self, msg: &[u8]) -> Result<String, String> {
        Ok(self.sign(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// DER as Android Keystore and Apple's Security framework write it.
    fn to_der(raw: &[u8]) -> Vec<u8> {
        let int = |v: &[u8]| {
            let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
            if v.is_empty() || v[0] & 0x80 != 0 {
                v.insert(0, 0);
            }
            let mut out = vec![0x02, v.len() as u8];
            out.extend(v);
            out
        };
        let (r, s) = (int(&raw[..32]), int(&raw[32..]));
        let mut out = vec![0x30, (r.len() + s.len()) as u8];
        out.extend(r);
        out.extend(s);
        out
    }

    #[test]
    fn der_signatures_from_phone_key_stores_are_read() {
        let k = KeyPair::generate();
        for i in 0..40u8 {
            let msg = [i; 7];
            let raw = hex::decode(k.sign(msg)).unwrap();
            let back = der_to_raw(&to_der(&raw)).expect("valid DER");
            assert_eq!(back.as_slice(), raw.as_slice());
            assert!(verify(&k.public, msg, &hex::encode(back)));
        }
        assert!(der_to_raw(&[0x30, 0x00]).is_none());
        assert!(der_to_raw(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]).is_none(), "trailing byte");
        assert!(der_to_raw(&[0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]).is_none(), "non-minimal");
        let sec1 = hex::decode(&k.public.sec1).unwrap();
        assert_eq!(PublicKey::parse_sec1(&sec1), Some(k.public.clone()));
        assert!(PublicKey::parse_sec1(&sec1[..32]).is_none());
        assert!(PublicKey::parse_sec1(&[0x04; 33]).is_none());
    }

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
