//! Post-quantum signatures (ML-DSA-65, FIPS 204), used next to ECDSA P-256, never instead of it.
//!
//! Copied from Project ROBZ `robz-core::pq` (see docs/PROVENANCE.md); only the domain
//! separation strings changed.
//!
//! A hybrid signature is two independent signatures over related messages. A verifier that
//! requires hybrid accepts only when both verify, so forging one requires breaking both
//! ECDSA and ML-DSA. This module is the post-quantum half: keys, signing and strict
//! verification. Where it is attached (ledger co-signatures first) decides what it protects.
//!
//! Every parser here is strict: lower-case hex only, exact lengths, and a key identifier
//! that must equal the hash of the key bytes, so one value cannot appear under two encodings.

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_65, ml_dsa_87};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// ML-DSA-65 (FIPS 204 category 3): the default level.
pub const ALG: &str = "mldsa65";
/// ML-DSA-87 (FIPS 204 category 5): the level the CNSA 2.0 profile requires.
pub const ALG_87: &str = "mldsa87";
/// Domain-separation context passed to ML-DSA (FIPS 204 context string).
const CTX: &[u8] = b"sentinel-pq-sig/v1";
const PK_LEN: usize = 1952;
const SIG_LEN: usize = 3309;
const PK_LEN_87: usize = 2592;
const SIG_LEN_87: usize = 4627;

/// The message a post-quantum signature covers on a receipt, attestation or registry head:
/// a kind label and the classical signer's key id are bound in, so one object's signature
/// cannot be presented as another kind's and one signer's cannot be presented under another
/// name. `body` is the same canonical text the classical signature covers.
pub fn receipt_message(kind: &str, classical_key_id: &str, body: &str) -> String {
    format!("sentinel-pq-{kind}/v1|{classical_key_id}|{body}")
}

/// True for the parameter set the CNSA 2.0 profile accepts.
pub fn is_cnsa_alg(alg: &str) -> bool {
    alg == ALG_87
}

/// An ML-DSA public key as it travels in records.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PqPublic {
    /// `mldsa65` or `mldsa87`. A label so the parameter set is never guessed from a length.
    pub alg: String,
    /// Public key bytes, lower-case hex (1,952 bytes for ML-DSA-65, 2,592 for ML-DSA-87).
    pub key: String,
    /// SHA-256 of the key bytes, hex.
    pub id: String,
}

/// True when the key is strictly encoded and well formed (label, hex, length, identifier).
pub fn is_valid_public(p: &PqPublic) -> bool {
    p.parse().is_some()
}

/// A post-quantum signature with the key that made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSig {
    pub key: PqPublic,
    /// Signature bytes, lower-case hex (3,309 bytes for ML-DSA-65, 4,627 for ML-DSA-87).
    pub sig: String,
}

#[allow(clippy::large_enum_variant)] // two or three of these exist per process; boxing would only add an allocation around key material
enum ParsedKey {
    D65(ml_dsa_65::PublicKey),
    D87(ml_dsa_87::PublicKey),
}

impl PqPublic {
    fn from_bytes(alg: &str, b: &[u8]) -> Self {
        Self { alg: alg.into(), key: hex::encode(b), id: crate::h256(b) }
    }
    /// Parse and validate. Returns the key only if the label, encoding, length, identifier and
    /// the key bytes themselves are all acceptable.
    fn parse(&self) -> Option<ParsedKey> {
        if !crate::canonical_hex(&self.key) || !crate::canonical_hex(&self.id) {
            return None;
        }
        let b = hex::decode(&self.key).ok()?;
        if crate::h256(&b) != self.id {
            return None;
        }
        match self.alg.as_str() {
            ALG if b.len() == PK_LEN => {
                ml_dsa_65::PublicKey::try_from_bytes(b.try_into().ok()?).ok().map(ParsedKey::D65)
            }
            ALG_87 if b.len() == PK_LEN_87 => {
                ml_dsa_87::PublicKey::try_from_bytes(b.try_into().ok()?).ok().map(ParsedKey::D87)
            }
            _ => None,
        }
    }
}

#[allow(clippy::large_enum_variant)] // two or three of these exist per process; boxing would only add an allocation around key material
enum SecretKey {
    D65(ml_dsa_65::PrivateKey),
    D87(ml_dsa_87::PrivateKey),
}

/// A post-quantum signing key. Held as its 32-byte seed so it can be stored and restored in
/// development; production keys belong in an HSM that supports ML-DSA and are not exported.
pub struct PqKeyPair {
    sk: SecretKey,
    seed: Zeroizing<[u8; 32]>,
    pub public: PqPublic,
}

impl PqKeyPair {
    /// ML-DSA-65 (the default level).
    pub fn generate() -> Self {
        Self::from_seed(fresh_seed(), ALG)
    }
    /// ML-DSA-87, the parameter set the CNSA 2.0 profile requires.
    pub fn generate_cnsa() -> Self {
        Self::from_seed(fresh_seed(), ALG_87)
    }
    fn from_seed(seed: Zeroizing<[u8; 32]>, alg: &str) -> Self {
        if alg == ALG_87 {
            let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&seed);
            Self { sk: SecretKey::D87(sk), public: PqPublic::from_bytes(ALG_87, &pk.into_bytes()), seed }
        } else {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            Self { sk: SecretKey::D65(sk), public: PqPublic::from_bytes(ALG, &pk.into_bytes()), seed }
        }
    }
    /// Restore from a seed (development key files only). Bare hex is ML-DSA-65, as written by
    /// every earlier version; `mldsa87:` before the hex selects ML-DSA-87.
    pub fn from_seed_hex(h: &str) -> Option<Self> {
        let (alg, hexs) = match h.strip_prefix("mldsa87:") {
            Some(rest) => (ALG_87, rest),
            None => (ALG, h),
        };
        let b: [u8; 32] = hex::decode(hexs).ok()?.try_into().ok()?;
        Some(Self::from_seed(Zeroizing::new(b), alg))
    }
    /// Export the seed. Development key store only; production keys are non-exportable.
    pub fn seed_hex_dev_only(&self) -> String {
        match self.sk {
            SecretKey::D65(_) => hex::encode(self.seed.as_ref()),
            SecretKey::D87(_) => format!("mldsa87:{}", hex::encode(self.seed.as_ref())),
        }
    }
    pub fn sign(&self, msg: impl AsRef<[u8]>) -> PqSig {
        let m = msg.as_ref();
        let sig = match &self.sk {
            SecretKey::D65(k) => {
                hex::encode(k.try_sign(m, CTX).expect("ml-dsa signing with the operating system's randomness"))
            }
            SecretKey::D87(k) => {
                hex::encode(k.try_sign(m, CTX).expect("ml-dsa signing with the operating system's randomness"))
            }
        };
        PqSig { key: self.public.clone(), sig }
    }
    pub fn id(&self) -> &str {
        &self.public.id
    }
}

fn fresh_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    seed
}

/// Verify a post-quantum signature over `msg`. False for anything malformed.
pub fn verify(sig: &PqSig, msg: impl AsRef<[u8]>) -> bool {
    let Some(pk) = sig.key.parse() else { return false };
    if !crate::canonical_hex(&sig.sig) {
        return false;
    }
    let Ok(sb) = hex::decode(&sig.sig) else { return false };
    match pk {
        ParsedKey::D65(pk) => <[u8; SIG_LEN]>::try_from(sb).is_ok_and(|sb| pk.verify(msg.as_ref(), &sb, CTX)),
        ParsedKey::D87(pk) => <[u8; SIG_LEN_87]>::try_from(sb).is_ok_and(|sb| pk.verify(msg.as_ref(), &sb, CTX)),
    }
}

/// Development persistence for an optional post-quantum key, as its seed. Older files without
/// the field still load (the key is simply absent) and an absent key is not written.
pub mod dev_serde_opt {
    use super::PqKeyPair;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(k: &Option<PqKeyPair>, s: S) -> Result<S::Ok, S::Error> {
        match k {
            Some(k) => s.serialize_some(&k.seed_hex_dev_only()),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PqKeyPair>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(h) => {
                PqKeyPair::from_seed_hex(&h).map(Some).ok_or_else(|| serde::de::Error::custom("bad post-quantum key"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        let k = PqKeyPair::generate();
        let s = k.sign("hello");
        assert!(verify(&s, "hello"));
        assert!(!verify(&s, "hellp"));
        assert!(!verify(&PqSig { key: PqKeyPair::generate().public, sig: s.sig.clone() }, "hello"), "wrong key");
        assert_eq!(s.key.alg, ALG);
        assert_eq!(s.key.key.len(), 2 * PK_LEN);
        assert_eq!(s.sig.len(), 2 * SIG_LEN);
    }

    #[test]
    fn strict_encoding_and_lengths() {
        let k = PqKeyPair::generate();
        let s = k.sign("m");
        // upper-case hex is a second encoding of the same bytes: refused
        assert!(!verify(&PqSig { key: s.key.clone(), sig: s.sig.to_uppercase() }, "m"));
        let mut up = s.clone();
        up.key.key = up.key.key.to_uppercase();
        assert!(!verify(&up, "m"));
        // truncated, extended, empty, and odd-length signatures
        for bad in [String::new(), "0".into(), s.sig[..s.sig.len() - 2].to_string(), format!("{}00", s.sig)] {
            assert!(!verify(&PqSig { key: s.key.clone(), sig: bad }, "m"));
        }
        // label, identifier and key-length tampering
        let mut a = s.clone();
        a.key.alg = "mldsa44".into();
        assert!(!verify(&a, "m"));
        let mut i = s.clone();
        i.key.id = crate::h256(b"other");
        assert!(!verify(&i, "m"));
        let mut l = s.clone();
        l.key.key.truncate(l.key.key.len() - 2);
        assert!(!verify(&l, "m"));
    }

    #[test]
    fn every_sampled_bit_flip_is_refused() {
        let k = PqKeyPair::generate();
        let s = k.sign("m");
        let raw = hex::decode(&s.sig).unwrap();
        for i in (0..raw.len()).step_by(61) {
            let mut r = raw.clone();
            r[i] ^= 0x01;
            assert!(
                !verify(&PqSig { key: s.key.clone(), sig: hex::encode(r) }, "m"),
                "signature flip at byte {i} accepted"
            );
        }
        let pk = hex::decode(&s.key.key).unwrap();
        for i in (0..pk.len()).step_by(97) {
            let mut r = pk.clone();
            r[i] ^= 0x01;
            let key = PqPublic { alg: ALG.into(), key: hex::encode(&r), id: crate::h256(&r) };
            assert!(!verify(&PqSig { key, sig: s.sig.clone() }, "m"), "public key flip at byte {i} accepted");
        }
    }

    #[test]
    fn seed_round_trip_is_deterministic() {
        let k = PqKeyPair::generate();
        let k2 = PqKeyPair::from_seed_hex(&k.seed_hex_dev_only()).unwrap();
        assert_eq!(k.public, k2.public);
        assert!(verify(&k2.sign("x"), "x") && verify(&PqSig { key: k.public.clone(), sig: k2.sign("x").sig }, "x"));
        assert!(PqKeyPair::from_seed_hex("00").is_none() && PqKeyPair::from_seed_hex("zz").is_none());
    }

    #[test]
    fn secret_material_is_zeroized_on_drop() {
        fn needs_zod<T: zeroize::ZeroizeOnDrop>() {}
        needs_zod::<ml_dsa_65::PrivateKey>();
        needs_zod::<ml_dsa_87::PrivateKey>();
    }

    #[test]
    fn ml_dsa_87_signs_verifies_and_has_the_published_sizes() {
        let k = PqKeyPair::generate_cnsa();
        let s = k.sign("hello");
        assert!(verify(&s, "hello") && !verify(&s, "hellp"));
        assert_eq!(s.key.alg, ALG_87);
        assert_eq!(s.key.key.len(), 2 * PK_LEN_87);
        assert_eq!(s.sig.len(), 2 * SIG_LEN_87);
        assert!(is_cnsa_alg(&s.key.alg) && !is_cnsa_alg(ALG));
        // a signature never verifies under the other parameter set or another key
        assert!(!verify(&PqSig { key: PqKeyPair::generate().public, sig: s.sig.clone() }, "hello"));
        assert!(!verify(&PqSig { key: PqKeyPair::generate_cnsa().public, sig: s.sig.clone() }, "hello"));
    }

    #[test]
    fn a_label_cannot_move_a_key_between_parameter_sets() {
        let k87 = PqKeyPair::generate_cnsa();
        let s = k87.sign("m");
        let mut relabeled = s.clone();
        relabeled.key.alg = ALG.into();
        assert!(!verify(&relabeled, "m"), "an 87 key labeled 65 must not parse");
        let k65 = PqKeyPair::generate();
        let mut relabeled = k65.sign("m");
        relabeled.key.alg = ALG_87.into();
        assert!(!verify(&relabeled, "m"));
    }

    #[test]
    fn ml_dsa_87_seed_round_trip_keeps_the_level_and_old_files_stay_65() {
        let k = PqKeyPair::generate_cnsa();
        let text = k.seed_hex_dev_only();
        assert!(text.starts_with("mldsa87:"));
        let k2 = PqKeyPair::from_seed_hex(&text).unwrap();
        assert_eq!(k.public, k2.public);
        let old = PqKeyPair::generate();
        assert!(!old.seed_hex_dev_only().contains(':'), "the 65 file format is unchanged");
        assert_eq!(PqKeyPair::from_seed_hex(&old.seed_hex_dev_only()).unwrap().public, old.public);
        assert!(PqKeyPair::from_seed_hex("mldsa87:00").is_none());
    }

    #[test]
    fn ml_dsa_87_bit_flips_are_refused() {
        let k = PqKeyPair::generate_cnsa();
        let s = k.sign("m");
        let raw = hex::decode(&s.sig).unwrap();
        for i in (0..raw.len()).step_by(211) {
            let mut r = raw.clone();
            r[i] ^= 0x01;
            assert!(!verify(&PqSig { key: s.key.clone(), sig: hex::encode(r) }, "m"), "flip at {i} accepted");
        }
    }
}
