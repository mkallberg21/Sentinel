//! The institution's signing key in a hardware security module, over PKCS#11
//! (docs/BREACH-CONTAINMENT.md, "Signing key in an HSM"). Built with the `pkcs11` feature.
//!
//! The key is an EC P-256 private key created inside the token and marked sensitive and
//! not extractable. Beacons, Sender Passes and enrollment links are signed with CKM_ECDSA
//! inside the token over SHA-256 of the message; the private key never reaches this
//! process, so a copy of the host's disk or memory does not give it away. Someone in
//! control of the host can still ask the HSM to sign while they are there: the emergency
//! stop (section 3.1) and the HSM's own audit log are what limit that.
//!
//! [`Pkcs11Signer::open`] refuses a key the token does not report as sensitive, not
//! extractable, always sensitive and never extractable (so a key generated outside the
//! token and imported, or one that was once exportable, is refused).
//!
//! Configuration: `SENTINEL_PKCS11_MODULE` (the vendor's PKCS#11 library), and
//! `SENTINEL_PKCS11_TOKEN`, `SENTINEL_PKCS11_PIN` or `SENTINEL_PKCS11_PIN_FILE`.
//! The key is chosen by its label.
//!
//! Ported from Project ROBZ's `robz-node` signer (the same token handling, one context per
//! module for the whole process); tested against SoftHSM (`tests/hsm.rs`).
//!
//! The key that seals the state file can be kept wrapped by the HSM as well
//! ([`Pkcs11Wrapper`]): an AES-256 key made inside the token encrypts it with AES-256-GCM,
//! and the service asks the token to decrypt it at start. The key file on disk is then of
//! no use without the HSM (docs/BREACH-CONTAINMENT.md section 3.3).

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use sentinel_trust::sig::{KeySigner, PublicKey};
use std::sync::Mutex;

pub struct Pkcs11Config {
    pub module: String,
    pub token_label: String,
    pub pin: String,
}

impl Pkcs11Config {
    /// SENTINEL_PKCS11_MODULE, SENTINEL_PKCS11_TOKEN, and SENTINEL_PKCS11_PIN or
    /// SENTINEL_PKCS11_PIN_FILE (a file is better: the environment of a process can be read
    /// by others on some hosts).
    pub fn from_env() -> Result<Self, String> {
        let v = |k: &str| std::env::var(k).map_err(|_| format!("{k} not set"));
        let pin = match std::env::var("SENTINEL_PKCS11_PIN_FILE") {
            Ok(f) => std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?.trim().to_string(),
            Err(_) => v("SENTINEL_PKCS11_PIN")?,
        };
        Ok(Self { module: v("SENTINEL_PKCS11_MODULE")?, token_label: v("SENTINEL_PKCS11_TOKEN")?, pin })
    }
}

fn e<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> String + '_ {
    move |err| format!("{what}: {err}")
}

/// One PKCS#11 context per module for the whole process. Dropping a context calls
/// C_Finalize, which tears the library down for every other user in the process (several
/// tenants' keys on one module would break each other), so contexts are shared and never
/// finalized.
fn context(module: &str) -> Result<Pkcs11, String> {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static CTX: OnceLock<Mutex<HashMap<String, Pkcs11>>> = OnceLock::new();
    let mut m = CTX.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = m.get(module) {
        return Ok(c.clone());
    }
    let ctx = Pkcs11::new(module).map_err(e("load PKCS#11 module"))?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) => {}
        Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::CryptokiAlreadyInitialized, _)) => {}
        Err(err) => return Err(format!("C_Initialize: {err}")),
    }
    m.insert(module.to_string(), ctx.clone());
    Ok(ctx)
}

/// A logged-in session on the configured token, through the process's one context for the
/// module. Anything else in the process that talks to the token (an operator tool, a test)
/// must use this rather than load the module a second time.
pub fn session(cfg: &Pkcs11Config) -> Result<(Pkcs11, Session), String> {
    let ctx = context(&cfg.module)?;
    let slot = ctx
        .get_slots_with_token()
        .map_err(e("C_GetSlotList"))?
        .into_iter()
        .find(|s| ctx.get_token_info(*s).map(|t| t.label().trim() == cfg.token_label).unwrap_or(false))
        .ok_or_else(|| format!("no token labelled '{}'", cfg.token_label))?;
    let s = ctx.open_rw_session(slot).map_err(e("C_OpenSession"))?;
    // login state is per token and application, so a second session is already logged in
    match s.login(UserType::User, Some(&AuthPin::new(cfg.pin.clone().into()))) {
        Ok(()) => {}
        Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)) => {}
        Err(err) => return Err(format!("C_Login: {err}")),
    }
    Ok((ctx, s))
}

fn find(s: &Session, class: ObjectClass, label: &str) -> Result<Option<ObjectHandle>, String> {
    let t = [Attribute::Class(class), Attribute::Label(label.as_bytes().to_vec())];
    Ok(s.find_objects(&t).map_err(e("C_FindObjects"))?.into_iter().next())
}

/// DER OID for prime256v1 (secp256r1), the CKA_EC_PARAMS value for P-256.
const P256_PARAMS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

pub struct Pkcs11Signer {
    _ctx: Pkcs11,
    session: Mutex<Session>,
    key: ObjectHandle,
    public: PublicKey,
    label: String,
}

impl Pkcs11Signer {
    /// Create a P-256 signing key labelled `label` inside the token, sensitive and not
    /// extractable (operator action, once per institution). Refuses if the label is taken.
    pub fn provision(cfg: &Pkcs11Config, label: &str) -> Result<(), String> {
        let (_ctx, s) = session(cfg)?;
        if find(&s, ObjectClass::PRIVATE_KEY, label)?.is_some() || find(&s, ObjectClass::PUBLIC_KEY, label)?.is_some() {
            return Err(format!("a key labelled '{label}' already exists"));
        }
        let public = [
            Attribute::Token(true),
            Attribute::Verify(true),
            Attribute::EcParams(P256_PARAMS.to_vec()),
            Attribute::Label(label.as_bytes().to_vec()),
        ];
        let private = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
            Attribute::Label(label.as_bytes().to_vec()),
        ];
        s.generate_key_pair(&Mechanism::EccKeyPairGen, &public, &private).map_err(e("C_GenerateKeyPair"))?;
        Ok(())
    }

    /// Use the key labelled `label`. Refuses one that could leave the token, or ever could.
    pub fn open(cfg: &Pkcs11Config, label: &str) -> Result<Self, String> {
        let (ctx, s) = session(cfg)?;
        let key = find(&s, ObjectClass::PRIVATE_KEY, label)?
            .ok_or_else(|| format!("no signing key labelled '{label}' on token '{}'", cfg.token_label))?;
        let (mut sensitive, mut extractable, mut always, mut never) = (None, None, None, None);
        for a in s
            .get_attributes(
                key,
                &[
                    AttributeType::Sensitive,
                    AttributeType::Extractable,
                    AttributeType::AlwaysSensitive,
                    AttributeType::NeverExtractable,
                ],
            )
            .map_err(e("C_GetAttributeValue"))?
        {
            match a {
                Attribute::Sensitive(v) => sensitive = Some(v),
                Attribute::Extractable(v) => extractable = Some(v),
                Attribute::AlwaysSensitive(v) => always = Some(v),
                Attribute::NeverExtractable(v) => never = Some(v),
                _ => {}
            }
        }
        if let Some(why) = weak_key(sensitive, extractable, always, never) {
            return Err(format!("signing key '{label}' {why}; refusing to use it"));
        }
        let pubh = find(&s, ObjectClass::PUBLIC_KEY, label)?
            .ok_or_else(|| format!("no public key labelled '{label}' on the token"))?;
        let mut point = None;
        for a in s.get_attributes(pubh, &[AttributeType::EcPoint]).map_err(e("C_GetAttributeValue"))? {
            if let Attribute::EcPoint(p) = a {
                point = Some(p);
            }
        }
        let p = point.ok_or("public key has no EC point")?;
        // CKA_EC_POINT is a DER OCTET STRING around the uncompressed SEC1 point
        let raw = if p.len() == 67 && p[0] == 0x04 && p[1] == 65 { &p[2..] } else { &p[..] };
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(raw).map_err(|_| "EC point is not a P-256 public key")?;
        let public = PublicKey::from_sec1(vk.to_sec1_point(true).as_bytes());
        Ok(Self { _ctx: ctx, session: Mutex::new(s), key, public, label: label.into() })
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

/// An AES-256 key inside the token that wraps the state-sealing key with AES-256-GCM.
/// Like the signing key it is sensitive and never extractable, and it can only encrypt and
/// decrypt; [`Pkcs11Wrapper::open`] refuses one that is not.
pub struct Pkcs11Wrapper {
    _ctx: Pkcs11,
    session: Mutex<Session>,
    key: ObjectHandle,
}

impl Pkcs11Wrapper {
    /// Create the wrapping key labelled `label` inside the token (operator action, once).
    /// Refuses if a secret key with that label exists.
    pub fn provision(cfg: &Pkcs11Config, label: &str) -> Result<(), String> {
        let (_ctx, s) = session(cfg)?;
        if find(&s, ObjectClass::SECRET_KEY, label)?.is_some() {
            return Err(format!("a wrapping key labelled '{label}' already exists"));
        }
        let t = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::ValueLen(32.into()),
            Attribute::Label(label.as_bytes().to_vec()),
        ];
        s.generate_key(&Mechanism::AesKeyGen, &t).map_err(e("C_GenerateKey"))?;
        Ok(())
    }

    /// Use the wrapping key labelled `label`. Refuses one that could leave the token, or
    /// ever could, and one that is not a 256-bit AES key.
    pub fn open(cfg: &Pkcs11Config, label: &str) -> Result<Self, String> {
        let (ctx, s) = session(cfg)?;
        let key = find(&s, ObjectClass::SECRET_KEY, label)?
            .ok_or_else(|| format!("no wrapping key labelled '{label}' on token '{}'", cfg.token_label))?;
        let (mut sensitive, mut extractable, mut always, mut never) = (None, None, None, None);
        let (mut aes, mut len) = (false, None);
        for a in s
            .get_attributes(
                key,
                &[
                    AttributeType::Sensitive,
                    AttributeType::Extractable,
                    AttributeType::AlwaysSensitive,
                    AttributeType::NeverExtractable,
                    AttributeType::KeyType,
                    AttributeType::ValueLen,
                ],
            )
            .map_err(e("C_GetAttributeValue"))?
        {
            match a {
                Attribute::Sensitive(v) => sensitive = Some(v),
                Attribute::Extractable(v) => extractable = Some(v),
                Attribute::AlwaysSensitive(v) => always = Some(v),
                Attribute::NeverExtractable(v) => never = Some(v),
                Attribute::KeyType(k) => aes = k == cryptoki::object::KeyType::AES,
                Attribute::ValueLen(n) => len = Some(usize::from(n)),
                _ => {}
            }
        }
        if let Some(why) = weak_key(sensitive, extractable, always, never) {
            return Err(format!("wrapping key '{label}' {why}; refusing to use it"));
        }
        if !aes || len != Some(32) {
            return Err(format!("wrapping key '{label}' is not a 256-bit AES key; refusing to use it"));
        }
        Ok(Self { _ctx: ctx, session: Mutex::new(s), key })
    }

    /// Encrypt `plain` inside the token (AES-256-GCM, 128-bit tag, a fresh random 96-bit
    /// IV, `aad` bound in). Returns the IV and the ciphertext with its tag.
    pub fn wrap(&self, plain: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut iv = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut iv);
        let out = {
            let mut iv_buf = iv;
            let params =
                cryptoki::mechanism::aead::GcmParams::new(&mut iv_buf, aad, 128.into()).map_err(e("GCM parameters"))?;
            self.session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .encrypt(&Mechanism::AesGcm(params), self.key, plain)
                .map_err(e("C_Encrypt"))?
        };
        Ok((iv.to_vec(), out))
    }

    /// Decrypt inside the token what [`Pkcs11Wrapper::wrap`] made. Fails on any change to
    /// the IV, ciphertext or `aad`, or under another key.
    pub fn unwrap(&self, iv: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let mut iv_buf = iv.to_vec();
        let params =
            cryptoki::mechanism::aead::GcmParams::new(&mut iv_buf, aad, 128.into()).map_err(e("GCM parameters"))?;
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decrypt(&Mechanism::AesGcm(params), self.key, ciphertext)
            .map(zeroize::Zeroizing::new)
            .map_err(|_| "the wrapped state key does not open: it was changed, or wrapped by another key".to_string())
    }
}

/// Why a key's flags make it unfit, or None. A flag the token does not report counts
/// against it.
pub fn weak_key(
    sensitive: Option<bool>,
    extractable: Option<bool>,
    always_sensitive: Option<bool>,
    never_extractable: Option<bool>,
) -> Option<&'static str> {
    if extractable != Some(false) {
        Some("is extractable")
    } else if sensitive != Some(true) {
        Some("is not sensitive")
    } else if never_extractable != Some(true) {
        Some("was extractable once (imported, or its flags were changed)")
    } else if always_sensitive != Some(true) {
        Some("was not always sensitive (imported, or its flags were changed)")
    } else {
        None
    }
}

impl KeySigner for Pkcs11Signer {
    fn public(&self) -> &PublicKey {
        &self.public
    }
    fn try_sign(&self, msg: &[u8]) -> Result<String, String> {
        // CKM_ECDSA signs a digest; devices verify ECDSA with SHA-256 over the message
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(msg);
        let sig = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sign(&Mechanism::Ecdsa, self.key, &digest)
            .map_err(e("C_Sign"))?;
        if sig.len() != 64 {
            return Err(format!("unexpected signature length {}", sig.len()));
        }
        // low s, as the in-memory key signs
        let s = p256::ecdsa::Signature::from_slice(&sig).map_err(|_| "malformed signature")?;
        Ok(hex::encode(s.normalize_s().to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::weak_key;

    #[test]
    fn only_a_key_that_never_could_leave_the_token_is_accepted() {
        let t = Some(true);
        let f = Some(false);
        assert_eq!(weak_key(t, f, t, t), None);
        assert_eq!(weak_key(t, t, t, f), Some("is extractable"));
        assert_eq!(weak_key(f, f, f, t), Some("is not sensitive"));
        assert!(weak_key(t, f, t, f).unwrap().contains("extractable once"));
        assert!(weak_key(t, f, f, t).unwrap().contains("not always sensitive"));
        // a token that does not report a flag is not trusted on it
        assert!(weak_key(None, f, t, t).is_some());
        assert!(weak_key(t, None, t, t).is_some());
        assert!(weak_key(t, f, None, t).is_some());
        assert!(weak_key(t, f, t, None).is_some());
    }
}
