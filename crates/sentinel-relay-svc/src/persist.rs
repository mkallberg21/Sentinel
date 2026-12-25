//! The relay's state kept across restarts (docs/OPERATIONS.md, Backups): queued guardian
//! alerts, the threshold intel reports, the intel fingerprint key and the network salt.
//!
//! Without it a restart (a deploy, a crash, a host reboot) dropped every queued guardian
//! alert, reset every scam-store and scam-number count to zero, and changed the intel key,
//! so phones' cached fingerprints stopped matching until they fetched the list again.
//!
//! What the file holds is already minimal: guardian alerts are sealed to the guardian and
//! padded (the relay cannot read them), mailbox ids are hashes of the guardians' tokens,
//! reporter ids are public keys, networks are keyed hashes, and fingerprints are keyed. The
//! file is still sealed (AES-256-GCM, fresh 96-bit nonce per write, the format name as
//! associated data) under a key in its own file, because the intel key and network salt are
//! what keep fingerprints and networks unlinkable, and should not sit next to them in a
//! backup.
//!
//! Fail closed: a file that does not open (wrong key, altered bytes, unknown format) stops
//! the service at start and is left as it was. Writes are atomic (temporary file, then
//! rename). Changes are written at most every [`FLUSH_SECS`] seconds and at shutdown, so a
//! crash loses at most that much.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const FORMAT: &str = "sentinel-relay-state/sealed-v1";
/// Most seconds of changes a crash can lose.
pub const FLUSH_SECS: u64 = 5;

/// The plain contents, before sealing.
#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub intel: crate::intel::IntelSnapshot,
    /// mailbox id -> queued (arrival time, sealed alert)
    pub mailboxes: Vec<(String, Vec<(u64, sentinel_core::guardian::Envelope)>)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    format: String,
    nonce: String,
    ct: String,
}

/// Where the state lives and the key that seals it.
#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    key: Arc<Zeroizing<[u8; 32]>>,
    pub dirty: Arc<AtomicBool>,
}

impl Store {
    /// Open the store: read the key file (64 hex characters) or create it with a random key.
    pub fn new(path: PathBuf, key_file: &Path) -> Result<Self, String> {
        let key = match std::fs::read_to_string(key_file) {
            Ok(h) => {
                let b = Zeroizing::new(hex::decode(h.trim()).map_err(|_| "relay state key: not hex")?);
                let k: [u8; 32] = b.as_slice().try_into().map_err(|_| "relay state key: not 32 bytes")?;
                k
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if path.exists() {
                    return Err("relay state file exists but its key file is missing; refusing to start".into());
                }
                let k = crate::rand_key();
                write_atomic(key_file, hex::encode(k).as_bytes())?;
                k
            }
            Err(e) => return Err(format!("relay state key: {e}")),
        };
        Ok(Self { path, key: Arc::new(Zeroizing::new(key)), dirty: Arc::default() })
    }

    /// The saved state, `None` when there is no file yet.
    pub fn load(&self) -> Result<Option<Snapshot>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("relay state: {e}")),
        };
        let s: Sealed = serde_json::from_str(&text).map_err(|_| "relay state: not a sealed state file")?;
        if s.format != FORMAT {
            return Err(format!("relay state: unknown format {}", s.format));
        }
        let nonce = hex::decode(&s.nonce).map_err(|_| "relay state: bad nonce")?;
        if nonce.len() != 12 {
            return Err("relay state: bad nonce".into());
        }
        let ct = hex::decode(&s.ct).map_err(|_| "relay state: bad ciphertext")?;
        let plain = Zeroizing::new(
            Aes256Gcm::new_from_slice(self.key.as_slice())
                .expect("32-byte key")
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: FORMAT.as_bytes() })
                .map_err(|_| "relay state: does not open with this key (wrong key or altered file)")?,
        );
        serde_json::from_slice(&plain).map(Some).map_err(|e| format!("relay state: {e}"))
    }

    pub fn save(&self, s: &Snapshot) -> Result<(), String> {
        let plain = Zeroizing::new(serde_json::to_vec(s).map_err(|e| e.to_string())?);
        let nonce: [u8; 12] = crate::rand_key()[..12].try_into().expect("12 bytes");
        let ct = Aes256Gcm::new_from_slice(self.key.as_slice())
            .expect("32-byte key")
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: FORMAT.as_bytes() })
            .map_err(|_| "seal failed")?;
        let out = serde_json::to_vec(&Sealed { format: FORMAT.into(), nonce: hex::encode(nonce), ct: hex::encode(ct) })
            .map_err(|e| e.to_string())?;
        write_atomic(&self.path, &out)
    }

    pub fn mark(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Write if anything changed since the last write.
    pub fn flush(&self, r: &crate::Relay) -> Result<bool, String> {
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return Ok(false);
        }
        if let Err(e) = self.save(&r.snapshot()) {
            self.dirty.store(true, Ordering::Release);
            return Err(e);
        }
        Ok(true)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
}
