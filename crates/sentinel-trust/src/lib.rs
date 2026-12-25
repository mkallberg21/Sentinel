//! Trust layer shared by the device engine, the institution tools and the registry tools.
//!
//! * [`sig`]: ECDSA P-256 keys and strict verification (from Project ROBZ `robz-core::sig`
//!   and `robz-stmt::sig`, see docs/PROVENANCE.md).
//! * [`pq`]: ML-DSA-65 (FIPS 204) post-quantum signatures (from `robz-core::pq`).
//! * [`hybrid`]: a signature that needs both halves to verify.
//! * [`registry`]: the signed institution registry (S2, S3) with key revocation.
//! * [`pass`]: the Trusted Sender Pass (S3), bound to an epoch and a recipient commitment.
//! * [`stop`]: emergency stop notices that revoke a stolen institution key within a minute.
//! * [`transparency`]: federated registry releases: k-of-n signers, an RFC 9162 transparency
//!   log with witness cosigning, checked offline.

#![forbid(unsafe_code)]

pub mod devicekey;
pub mod directory;
pub mod hybrid;
pub mod pass;
pub mod pq;
pub mod registry;
pub mod sig;
pub mod stop;
pub mod transparency;

use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Canonical JSON: object keys sorted at every level, no whitespace. Everything that is
/// signed or hashed goes through this, so two parties always hash the same bytes.
pub fn canon<T: Serialize + ?Sized>(v: &T) -> String {
    fn sort(v: Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<_> = m.into_iter().collect();
                keys.sort_by(|a, b| a.0.cmp(&b.0));
                let mut out = serde_json::Map::new();
                for (k, v) in keys {
                    out.insert(k, sort(v));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.into_iter().map(sort).collect()),
            x => x,
        }
    }
    serde_json::to_string(&sort(serde_json::to_value(v).expect("serializable"))).expect("json")
}

pub fn sha256(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data.as_ref()).into()
}

pub fn h256(data: impl AsRef<[u8]>) -> String {
    hex::encode(sha256(data))
}

/// Hash of the canonical form of a value.
pub fn hcanon<T: Serialize + ?Sized>(v: &T) -> String {
    h256(canon(v))
}

/// HMAC-SHA-256 over the parts, each length-prefixed so `("ab","c")` and `("a","bc")` differ.
pub fn hmac256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(&(p.len() as u64).to_be_bytes());
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Plain HMAC-SHA-256 of one message, for formats defined by others (Stripe's webhook
/// signature is HMAC over `{timestamp}.{body}` with no length prefixes). Use `hmac256` for
/// anything Sentinel defines itself.
pub fn hmac256_plain(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(message);
    m.finalize().into_bytes().into()
}

/// Lower-case hex only. Accepting `E` for `e` would let one value appear under two
/// encodings inside a signed structure.
pub fn canonical_hex(h: &str) -> bool {
    h.len().is_multiple_of(2) && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Every refusal carries one of these codes, and tests assert the code, not only failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    BadSignature,
    UnknownSigner,
    RevokedKey,
    Expired,
    NotYetValid,
    WrongRecipient,
    Replayed,
    Malformed,
    UnknownInstitution,
    Stale,
    /// A federated registry release is not in the transparency log, its checkpoint lacks
    /// enough witness cosignatures, or it does not extend the history this device saw.
    NotLogged,
    /// Fewer distinct pinned signers than the policy's threshold signed the release.
    Quorum,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", serde_json::to_value(self).unwrap().as_str().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canon_sorts_keys_at_every_level() {
        let a = serde_json::json!({"b": 1, "a": {"d": 2, "c": [ {"z": 1, "y": 2} ]}});
        assert_eq!(canon(&a), r#"{"a":{"c":[{"y":2,"z":1}],"d":2},"b":1}"#);
    }
    #[test]
    fn hmac_parts_are_length_prefixed() {
        assert_ne!(hmac256(b"k", &[b"ab", b"c"]), hmac256(b"k", &[b"a", b"bc"]));
        assert_eq!(hmac256(b"k", &[b"a"]), hmac256(b"k", &[b"a"]));
    }
    #[test]
    fn hex_must_be_lower_case_and_even() {
        assert!(canonical_hex("00ff"));
        assert!(!canonical_hex("00FF") && !canonical_hex("0") && !canonical_hex("zz"));
    }
}
