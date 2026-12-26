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
//! The key file can instead hold the key wrapped by an HSM (`pkcs11` feature,
//! [`crate::hsm::Pkcs11Wrapper`]): AES-256-GCM inside the token, under a key that never
//! leaves it ([`WRAPPED_FORMAT`]). The service asks the token to unwrap it at start, so a
//! copy of the key file and the state file together still gives nothing without the HSM.
//! Any key file is read either way: a wrapped one is recognised by its format.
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

    /// Read the key from its file (64 hex characters, or wrapped by an HSM), or create the
    /// file with a random key if it does not exist.
    pub fn from_file(f: &Path) -> Result<Self, String> {
        Self::from_file_with(f, None)
    }

    /// As [`StateKey::from_file`], with the key wrapped by the HSM key labelled `wrap`
    /// (token from SENTINEL_PKCS11_MODULE, SENTINEL_PKCS11_TOKEN and the PIN, as for the
    /// signing key): a missing file is created wrapped, a plain file is wrapped in place
    /// (and read back through the HSM before it replaces the plain one), and a wrapped file
    /// must name that label.
    pub fn from_file_with(f: &Path, wrap: Option<&str>) -> Result<Self, String> {
        let needs_hsm = wrap.is_some()
            || std::fs::read_to_string(f).map(|t| Zeroizing::new(t).trim_start().starts_with('{')).unwrap_or(false);
        if needs_hsm {
            #[cfg(feature = "pkcs11")]
            {
                let cfg = crate::hsm::Pkcs11Config::from_env()?;
                return Self::from_file_in(f, &cfg, wrap);
            }
            #[cfg(not(feature = "pkcs11"))]
            return Err(format!(
                "{}: a state key wrapped by an HSM needs a build with the pkcs11 feature",
                f.display()
            ));
        }
        Self::from_plain_file(f)
    }

    /// As [`StateKey::from_file_with`], with the token given (for tests and tools).
    #[cfg(feature = "pkcs11")]
    pub fn from_file_in(f: &Path, cfg: &crate::hsm::Pkcs11Config, wrap: Option<&str>) -> Result<Self, String> {
        let text = match std::fs::read_to_string(f) {
            Ok(t) => Some(Zeroizing::new(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", f.display())),
        };
        match (text, wrap) {
            (Some(t), _) if t.trim_start().starts_with('{') => unwrap_file(f, &t, cfg, wrap),
            (Some(_), None) => Self::from_plain_file(f),
            (Some(_), Some(label)) => {
                let key = Self::from_plain_file(f)?;
                write_wrapped(f, &key, cfg, label)?;
                Ok(key)
            }
            (None, None) => Self::from_plain_file(f),
            (None, Some(label)) => {
                let mut k = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
                let key = Self::from_bytes(k);
                k.zeroize();
                write_wrapped(f, &key, cfg, label)?;
                Ok(key)
            }
        }
    }

    fn from_plain_file(f: &Path) -> Result<Self, String> {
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

/// Format of a key file that holds the state key wrapped by an HSM.
pub const WRAPPED_FORMAT: &str = "sentinel-beacon-state-key/pkcs11-wrapped-v1";

/// Associated data for wrapping: the format and the wrapping key's label, so a wrapped key
/// cannot be presented as wrapped by another key.
#[cfg(feature = "pkcs11")]
fn wrap_aad(label: &str) -> Vec<u8> {
    let mut a = Vec::with_capacity(WRAPPED_FORMAT.len() + 1 + label.len());
    a.extend_from_slice(WRAPPED_FORMAT.as_bytes());
    a.push(0);
    a.extend_from_slice(label.as_bytes());
    a
}

/// Wrap `key` with the HSM key `label` and write the key file atomically, then read it back
/// through the HSM: the file is only left in place if it opens to the same key.
#[cfg(feature = "pkcs11")]
fn write_wrapped(f: &Path, key: &StateKey, cfg: &crate::hsm::Pkcs11Config, label: &str) -> Result<(), String> {
    let w = crate::hsm::Pkcs11Wrapper::open(cfg, label)?;
    let (iv, ct) = w.wrap(key.0.as_ref(), &wrap_aad(label))?;
    let text = serde_json::json!({
        "format": WRAPPED_FORMAT,
        "wrapping_key": label,
        "key_id": key.id(),
        "iv": hex::encode(iv),
        "ciphertext": hex::encode(ct),
    })
    .to_string();
    let back = Zeroizing::new(text.clone());
    let again = unwrap_file(f, &back, cfg, Some(label))?;
    if again.id() != key.id() {
        return Err(format!("{}: the HSM did not give back the same key; nothing written", f.display()));
    }
    write_atomic(f, text.as_bytes())
}

#[cfg(feature = "pkcs11")]
fn unwrap_file(f: &Path, text: &str, cfg: &crate::hsm::Pkcs11Config, wrap: Option<&str>) -> Result<StateKey, String> {
    let bad = |what: &str| format!("{}: {what}", f.display());
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| bad("not a key file"))?;
    if v.get("format").and_then(|x| x.as_str()) != Some(WRAPPED_FORMAT) {
        return Err(bad("not a wrapped state key file"));
    }
    let field = |k: &str| v.get(k).and_then(|x| x.as_str()).ok_or_else(|| bad(&format!("wrapped key file has no {k}")));
    let label = field("wrapping_key")?;
    if let Some(want) = wrap {
        if want != label {
            return Err(bad(&format!("the key is wrapped by HSM key '{label}', not '{want}'")));
        }
    }
    let iv = hex::decode(field("iv")?).ok().filter(|n| n.len() == 12).ok_or_else(|| bad("bad iv"))?;
    let ct = hex::decode(field("ciphertext")?).map_err(|_| bad("bad ciphertext"))?;
    let w = crate::hsm::Pkcs11Wrapper::open(cfg, label)?;
    let plain = w.unwrap(&iv, &ct, &wrap_aad(label)).map_err(|e| bad(&e))?;
    let k = <[u8; 32]>::try_from(plain.as_slice()).map_err(|_| bad("the wrapped key is not 32 bytes"))?;
    let key = StateKey::from_bytes(k);
    if field("key_id")? != key.id() {
        return Err(bad("the unwrapped key does not match the key id in the file"));
    }
    Ok(key)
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
