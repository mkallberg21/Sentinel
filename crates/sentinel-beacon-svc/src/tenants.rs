//! Several institutions in one service, kept apart.
//!
//! A tenants file lists each institution with its own signing key file, systems file (API
//! keys, routes, rates), audit log and key, and branding file. Each tenant gets its own
//! [`AppState`] and is served under `/t/{tenant}/` with the same routes as a
//! single-institution service. Isolation is by construction:
//!
//! - an API key is checked only against its own tenant's systems, so a key from one
//!   institution is unknown (401) on another's routes and is logged in that tenant's
//!   audit log only;
//! - customer secrets, contacts, beacons and rate counters live in the tenant's state;
//!   with `state_file` and `state_key_file` the secrets are saved after every change,
//!   sealed under the tenant's own key ([`crate::sealed_state`]), and a tenant whose file
//!   does not open stops the whole service at start;
//! - loading refuses an API key, signing key, signing key file, audit log, audit key,
//!   systems file or branding file shared by two tenants, two tenants claiming one
//!   institution, and invalid branding, before anything is served. Files are compared by
//!   their normalised path even before they exist (first start), and keys are compared after
//!   loading, so links or two spellings of one path cannot share them (review SR-05, SR-11,
//!   SR-12).
//!
//! Paths in the tenants file are relative to the file's folder.

use crate::{audit, AppState, System};
use axum::Router;
use sentinel_trust::sig::{KeyPair, KeySigner};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantConfig {
    /// Used in the path (`/t/{id}/`): lower-case letters, digits and hyphens.
    pub id: String,
    /// Registry id of the institution, for example harbor-financial.
    pub institution: String,
    /// Signing key as hex (development; created if missing). Give this or `pkcs11_key`.
    pub key_file: Option<String>,
    /// Label of the tenant's signing key in the HSM (build with the `pkcs11` feature; the
    /// token comes from SENTINEL_PKCS11_* as for one institution). Give this or `key_file`.
    pub pkcs11_key: Option<String>,
    pub systems_file: String,
    pub audit_log: Option<String>,
    pub audit_key_file: Option<String>,
    pub branding_file: Option<String>,
    /// Vendor webhooks for this tenant ([`crate::connectors`]).
    pub connectors_file: Option<String>,
    /// Breach containment ([`crate::guard`]): kill-switch pause file, security event log,
    /// member phone lookup key file, and contact limits.
    pub pause_file: Option<String>,
    pub security_log: Option<String>,
    pub lookup_key_file: Option<String>,
    pub member_contacts_per_hour: Option<u32>,
    pub max_contacts_per_minute: Option<u32>,
    /// Member alerts for the fraud desk ([`crate::alerts`]).
    pub alerts_file: Option<String>,
    /// State file for this tenant's member secrets, device keys and keyed phone hashes,
    /// saved after every change. Without it the tenant's state is in memory only and a
    /// restart forgets every enrollment.
    pub state_file: Option<String>,
    /// Key sealing the state file (hex; created if missing). Required with `state_file`:
    /// a hosted service never keeps member secrets in plain form. One key per tenant.
    pub state_key_file: Option<String>,
    /// Key rotation: the tenant's previous state key; a file sealed under it is saved under
    /// `state_key_file` at start. Remove it from the file once the service has started.
    pub previous_state_key_file: Option<String>,
    /// Keep this tenant's state key wrapped by the AES key with this label inside the HSM
    /// (`pkcs11` feature; token from the environment, as for `pkcs11_key`). Create the AES key
    /// first (`--pkcs11-provision --state-key-pkcs11 <label>` on the single-institution
    /// command). A plain key file is wrapped in place.
    #[serde(default)]
    pub state_key_pkcs11: Option<String>,
}

pub struct Tenant {
    pub id: String,
    pub institution: String,
    pub state: AppState,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 63 && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A path normalised without needing the file to exist: absolute, `.` and `..` resolved,
/// the existing parent folder canonicalised (links resolved), and lower-cased on Windows,
/// where file names are case-insensitive.
fn normalise(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let out = match (out.parent(), out.file_name()) {
        (Some(dir), Some(name)) => std::fs::canonicalize(dir).map(|d| d.join(name)).unwrap_or(out.clone()),
        _ => out,
    };
    if cfg!(windows) {
        PathBuf::from(out.to_string_lossy().to_lowercase())
    } else {
        out
    }
}

fn random32() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
    k
}

/// Load and check every tenant. Any problem stops the whole load, naming the tenant.
pub fn load(file: &Path, clock: fn() -> u64) -> Result<Vec<Tenant>, String> {
    let dir = file.parent().unwrap_or(Path::new("."));
    let at = |p: &str| -> PathBuf { dir.join(p) };
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let configs: Vec<TenantConfig> = serde_json::from_str(&text).map_err(|e| format!("tenants file: {e}"))?;
    if configs.is_empty() {
        return Err("tenants file lists no tenants".into());
    }
    let (mut ids, mut api_keys, mut files) = (HashSet::new(), HashSet::new(), HashSet::new());
    let (mut institutions, mut key_ids, mut audit_keys) = (HashSet::new(), HashSet::new(), HashSet::new());
    let mut state_keys = HashSet::new();
    let mut out = Vec::new();
    for c in configs {
        let fail = |m: String| format!("tenant {}: {m}", c.id);
        if !valid_id(&c.id) || !ids.insert(c.id.clone()) {
            return Err(fail("id must be unique, lower-case letters, digits and hyphens".into()));
        }
        if !institutions.insert(c.institution.clone()) {
            return Err(fail(format!("institution {} is already served by another tenant", c.institution)));
        }
        let shared = [
            c.key_file.as_ref(),
            Some(&c.systems_file),
            c.audit_log.as_ref(),
            c.audit_key_file.as_ref(),
            c.branding_file.as_ref(),
            c.connectors_file.as_ref(),
            c.pause_file.as_ref(),
            c.security_log.as_ref(),
            c.lookup_key_file.as_ref(),
            c.alerts_file.as_ref(),
            c.state_file.as_ref(),
            c.state_key_file.as_ref(),
            c.previous_state_key_file.as_ref(),
        ];
        for f in shared.into_iter().flatten() {
            if !files.insert(normalise(&at(f))) {
                return Err(fail(format!("{f} is used by another tenant")));
            }
        }
        let key: std::sync::Arc<dyn KeySigner> = match (&c.key_file, &c.pkcs11_key) {
            (Some(kf), None) => std::sync::Arc::new(match std::fs::read_to_string(at(kf)) {
                Ok(h) => KeyPair::from_secret_hex(h.trim())
                    .ok_or_else(|| fail("key file does not hold a valid key".into()))?,
                Err(_) => {
                    let k = KeyPair::generate();
                    std::fs::write(at(kf), k.secret_hex_dev_only()).map_err(|e| fail(e.to_string()))?;
                    k
                }
            }),
            (None, Some(label)) => hsm_key(label).map_err(fail)?,
            _ => return Err(fail("give exactly one of key_file and pkcs11_key".into())),
        };
        let systems: Vec<System> = serde_json::from_str(
            &std::fs::read_to_string(at(&c.systems_file)).map_err(|e| fail(format!("systems file: {e}")))?,
        )
        .map_err(|e| fail(format!("systems file: {e}")))?;
        if systems.is_empty() {
            return Err(fail("no systems (API keys)".into()));
        }
        for s in &systems {
            if !api_keys.insert(s.key_sha256.to_ascii_lowercase()) {
                return Err(fail(format!("API key of system {} is also used elsewhere", s.name)));
            }
        }
        if !key_ids.insert(key.key_id().to_string()) {
            return Err(fail("signing key is the same as another tenant's".into()));
        }
        // no shared key: only the systems file's keys work
        let mut st = AppState::with_signer(&c.institution, key, &hex::encode(random32()), clock).with_systems(systems);
        if let Some(log) = &c.audit_log {
            let kf = c.audit_key_file.as_ref().ok_or_else(|| fail("audit_log needs audit_key_file".into()))?;
            let k = match std::fs::read_to_string(at(kf)) {
                Ok(h) => <[u8; 32]>::try_from(hex::decode(h.trim()).map_err(|e| fail(e.to_string()))?)
                    .map_err(|_| fail("audit key must be 32 bytes".into()))?,
                Err(_) => {
                    let k = random32();
                    std::fs::write(at(kf), hex::encode(k)).map_err(|e| fail(e.to_string()))?;
                    k
                }
            };
            if !audit_keys.insert(k) {
                return Err(fail("audit key is the same as another tenant's".into()));
            }
            st = st.with_audit(audit::AuditLog::open(&at(log), k).map_err(|e| fail(format!("audit log: {e:?}")))?);
        }
        if let Some(b) = &c.branding_file {
            let t: sentinel_branding::TenantBranding =
                serde_json::from_str(&std::fs::read_to_string(at(b)).map_err(|e| fail(format!("branding file: {e}")))?)
                    .map_err(|e| fail(format!("branding file: {e}")))?;
            t.validate().map_err(|p| fail(format!("branding: {}", p.join("; "))))?;
            st = st.with_branding(at(b));
        }
        if let Some(f) = &c.connectors_file {
            st = st.with_connectors(&at(f)).map_err(fail)?;
        }
        let d = crate::guard::GuardConfig::default();
        st = st.with_guard(crate::guard::GuardConfig {
            member_contacts_per_hour: c.member_contacts_per_hour.unwrap_or(d.member_contacts_per_hour),
            max_contacts_per_minute: c.max_contacts_per_minute.unwrap_or(d.max_contacts_per_minute),
        });
        if let Some(f) = &c.pause_file {
            st = st.with_pause_file(at(f));
        }
        if let Some(f) = &c.security_log {
            st = st.with_security_log(at(f));
        }
        if let Some(f) = &c.lookup_key_file {
            st = st.with_lookup_key_file(&at(f)).map_err(fail)?;
        }
        if let Some(f) = &c.alerts_file {
            st = st.with_alerts_file(at(f)).map_err(fail)?;
        }
        if c.state_key_pkcs11.is_some() && c.state_key_file.is_none() {
            return Err(fail("state_key_pkcs11 without state_key_file".into()));
        }
        match (&c.state_file, &c.state_key_file) {
            (Some(f), Some(kf)) => {
                let k = crate::sealed_state::StateKey::from_file_with(&at(kf), c.state_key_pkcs11.as_deref())
                    .map_err(fail)?;
                if !state_keys.insert(k.id()) {
                    return Err(fail("state key is the same as another tenant's".into()));
                }
                let previous = match &c.previous_state_key_file {
                    Some(pf) => {
                        let p = crate::sealed_state::StateKey::from_existing_file(&at(pf)).map_err(fail)?;
                        if p.id() != k.id() && !state_keys.insert(p.id()) {
                            return Err(fail("previous state key is the same as another tenant's".into()));
                        }
                        Some(p)
                    }
                    None => None,
                };
                st = st.with_state_store_rotating(at(f), Some(k), previous).map_err(fail)?.0;
            }
            (Some(_), None) => {
                return Err(fail("state_file needs state_key_file: member secrets are kept sealed".into()))
            }
            (None, Some(_)) => return Err(fail("state_key_file without state_file".into())),
            _ if c.previous_state_key_file.is_some() && c.state_file.is_none() => {
                return Err(fail("previous_state_key_file without state_file".into()))
            }
            (None, None) => {}
        }
        out.push(Tenant { id: c.id, institution: c.institution, state: st });
    }
    Ok(out)
}

#[cfg(feature = "pkcs11")]
fn hsm_key(label: &str) -> Result<std::sync::Arc<dyn KeySigner>, String> {
    let cfg = crate::hsm::Pkcs11Config::from_env()?;
    Ok(std::sync::Arc::new(crate::hsm::Pkcs11Signer::open(&cfg, label)?))
}

#[cfg(not(feature = "pkcs11"))]
fn hsm_key(_label: &str) -> Result<std::sync::Arc<dyn KeySigner>, String> {
    Err("pkcs11_key needs a build with the pkcs11 feature".into())
}

/// Every tenant's routes under `/t/{tenant}/`, plus `/healthz`.
pub fn router(tenants: &[Tenant]) -> Router {
    let mut r = Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
    for t in tenants {
        r = r.nest(&format!("/t/{}", t.id), crate::router(t.state.clone()));
    }
    r
}
