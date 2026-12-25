//! Member secrets at rest: the state file sealed under a key kept in its own file.
//!
//! The state file holds every enrolled member's pairwise secret, the device keys used for
//! caller verification and the keyed phone hashes. Written plain, a copy of the file (a
//! backup, a disk image, a mis-set share) is enough to make the institution's contacts
//! look CONFIRMED to chosen members once the signing key is also taken
//! (docs/BREACH-CONTAINMENT.md). Sealed, the file alone gives nothing.
//!
//! Sealing: AES-256-GCM with a fresh random 96-bit nonce on every write. The associated
//! data is the format name and the institution id, so a file cannot be moved to another
//! institution's service, and any change to the file is refused. The key is 32 random
//! bytes in hex, in a file of its own (created if missing), which belongs on different
//! storage from the state file: a secrets mount, or the institution's key management.
//!
//! Fail closed: a sealed file that does not open (wrong key, another institution's file,
//! altered bytes) stops the service at start, and the file is left as it was, so nothing
//! overwrites the members' secrets with an empty state.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Format name, written into the file and bound into the associated data.
pub const FORMAT: &str = "sentinel-beacon-state/sealed-v1";

/// The key that seals the state file.
pub struct StateKey(Zeroizing<[u8; 32]>);

impl StateKey {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }

    /// Read the key from its file (64 hex characters), or create the file with a random key
    /// if it does not exist.
    pub fn from_file(f: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(f) {
            Ok(h) => {
                let h = Zeroizing::new(h);
                let b = Zeroizing::new(
                    hex::decode(h.trim()).map_err(|_| format!("{}: not a 32-byte hex key", f.display()))?,
                );
                let k = <[u8; 32]>::try_from(b.as_slice())
                    .map_err(|_| format!("{}: not a 32-byte hex key", f.display()))?;
                Ok(Self::from_bytes(k))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut k = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
                let key = Self::from_bytes(k);
                k.zeroize();
                let h = Zeroizing::new(hex::encode(key.0.as_ref()));
                std::fs::write(f, h.as_bytes()).map_err(|e| format!("{}: {e}", f.display()))?;
                Ok(key)
            }
            Err(e) => Err(format!("{}: {e}", f.display())),
        }
    }

    /// Read a key that must already exist (a previous key is never created).
    pub fn from_existing_file(f: &Path) -> Result<Self, String> {
        if !f.exists() {
            return Err(format!("{}: no such key file", f.display()));
        }
        Self::from_file(f)
    }

    /// A short public name for the key (keyed hash, 8 bytes in hex), written beside the
    /// ciphertext so an operator can tell which key a file needs. It reveals nothing of the
    /// key.
    pub fn id(&self) -> String {
        hex::encode(&sentinel_trust::hmac256(self.0.as_ref(), &[b"sentinel-beacon-state/key-id/v1"])[..8])
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.0.as_ref()).expect("32-byte key")
    }
}

fn aad(institution: &str) -> Vec<u8> {
    let mut a = Vec::with_capacity(FORMAT.len() + 1 + institution.len());
    a.extend_from_slice(FORMAT.as_bytes());
    a.push(0);
    a.extend_from_slice(institution.as_bytes());
    a
}

/// Seal the state (its JSON bytes) for this institution. Returns the file's text.
pub fn seal(key: &StateKey, institution: &str, plain: &[u8]) -> String {
    let mut n = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut n);
    let ct = key
        .cipher()
        .encrypt(Nonce::from_slice(&n), Payload { msg: plain, aad: &aad(institution) })
        .expect("AES-GCM encryption does not fail for this size");
    serde_json::json!({
        "format": FORMAT,
        "institution": institution,
        "key_id": key.id(),
        "nonce": hex::encode(n),
        "ciphertext": base64::engine::general_purpose::STANDARD.encode(ct),
    })
    .to_string()
}

/// The key id a sealed file names (it says which key it needs; it is not a secret).
pub fn key_id_of(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    if v.get("format").and_then(|f| f.as_str()) != Some(FORMAT) {
        return None;
    }
    v.get("key_id").and_then(|k| k.as_str()).map(String::from)
}

/// True if the file text is a sealed state file (of any institution or key).
pub fn is_sealed(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .map(|v| v.get("format").and_then(|f| f.as_str()) == Some(FORMAT))
        .unwrap_or(false)
}

/// Open a sealed state file. Refuses a file sealed under another key, for another
/// institution, or changed in any byte.
pub fn open(key: &StateKey, institution: &str, text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "state file is not JSON".to_string())?;
    if v.get("format").and_then(|f| f.as_str()) != Some(FORMAT) {
        return Err("state file is not sealed".into());
    }
    let field = |k: &str| v.get(k).and_then(|x| x.as_str()).ok_or_else(|| format!("sealed state file has no {k}"));
    let named = field("institution")?;
    if named != institution {
        return Err(format!("state file is sealed for institution {named:?}, not {institution:?}"));
    }
    let id = field("key_id")?;
    if id != key.id() {
        return Err(format!("state file is sealed under key {id}, not under this key ({})", key.id()));
    }
    let n = hex::decode(field("nonce")?).ok().filter(|n| n.len() == 12).ok_or("sealed state file has a bad nonce")?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(field("ciphertext")?)
        .map_err(|_| "sealed state file has a bad ciphertext".to_string())?;
    key.cipher()
        .decrypt(Nonce::from_slice(&n), Payload { msg: &ct, aad: &aad(institution) })
        .map(Zeroizing::new)
        .map_err(|_| "state file does not open: it was changed, or sealed under another key".to_string())
}

/// Write a file by writing a temporary file beside it and renaming it into place, so a crash
/// or full disk mid-write never leaves a half-written state file (which would lose every
/// member's enrollment).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// Overwrite every string in a JSON value (the state holds secrets as hex strings) before
/// it is dropped.
pub fn wipe(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(a) => a.iter_mut().for_each(wipe),
        serde_json::Value::Object(o) => {
            let keys: Vec<String> = o.keys().cloned().collect();
            for (_, x) in o.iter_mut() {
                wipe(x);
            }
            o.clear();
            for mut k in keys {
                k.zeroize();
            }
        }
        _ => {}
    }
}

/// Serialise a JSON value into a buffer sized exactly once (a growing buffer would leave
/// freed partial copies of the secrets on the heap).
pub fn to_bytes_exact(v: &serde_json::Value) -> Zeroizing<Vec<u8>> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    serde_json::to_writer(&mut c, v).expect("JSON value serialises");
    let mut out = Zeroizing::new(Vec::with_capacity(c.0));
    serde_json::to_writer(&mut *out, v).expect("JSON value serialises");
    debug_assert_eq!(out.len(), out.capacity());
    out
}

/// Where a service saves its state, and the key that seals it. Saves are serialised by
/// the store's own lock, so two changes saved at once never race on the temporary file.
pub struct StateStore {
    pub path: std::path::PathBuf,
    pub key: Option<StateKey>,
    pub(crate) writing: std::sync::Mutex<()>,
}

impl StateStore {
    pub fn new(path: std::path::PathBuf, key: Option<StateKey>) -> Self {
        Self { path, key, writing: std::sync::Mutex::new(()) }
    }
}
