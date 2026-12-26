//! The service a financial institution runs (or K6 runs for it) for steps S3 and S5.
//!
//! | Route | Caller | What it does |
//! |---|---|---|
//! | `POST /v1/enroll` | institution (API key) | create the pairwise secret for a customer; returns an enrollment link the customer's Sentinel app scans |
//! | `POST /v1/contacts` | institution dialer, texting or mail system (API key) | record that the institution contacted a customer now |
//! | `POST /v1/pass` | institution mail or messaging system (API key) | issue a Sender Pass for one message |
//! | `POST /v1/unenroll` | institution (API key) | forget a customer's pairwise secret |
//! | `POST /v1/safe-code` | the agent's screen (API key, `safe_code` scope) | the 6-digit code the agent reads out on a live call; the member's app checks it ([`sentinel_core::safecode`]) |
//! | `POST /v1/pause` | the institution's security team (API key, `emergency` scope) | stop serving the beacon now; resumed only on the host ([`guard`]) |
//! | `POST /v1/hooks/{name}` | the institution's calling or texting platform (its own webhook settings) | record a contact from a vendor event ([`connectors`]) |
//! | `GET /v1/beacon` | anyone, through the oblivious relay | the latest signed beacon (fingerprints only) |
//! | `GET /v1/branding` | the institution's app (SDK screens), hosted pages, emails | the branding members see: Sentinel by K6 Labs unless this tenant has white label on ([`sentinel_branding`]) |
//!
//! One process can serve several institutions as separate tenants ([`tenants`]), each
//! under `/t/{tenant}/` with its own signing key, API keys, rate limits, audit log,
//! customer secrets and branding.
//!
//! Each institution system (dialer, texting, mail, enrollment desk) gets its own API key
//! limited to the routes it needs ([`System`]), and its own rate limit. Every authenticated
//! call is written to a hash-chained audit log ([`audit`]) that names the system, the route,
//! the result and a keyed hash of the customer reference: never a secret, number or link.
//!
//! The beacon is rebuilt every minute and on demand when older than a minute. It holds
//! 32-bit fingerprints of keyed tokens; it names no customer and no number.
//!
//! This build keeps state in memory with an optional state file, sealed under a key kept
//! in its own file ([`sealed_state`]; plain JSON only when no key is given, for
//! development). Not built: the signing key in an HSM, and a storage adapter for the
//! institution's own database with keys in its key management (milestone 3 deployment).

#![forbid(unsafe_code)]

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
pub use sentinel_core::beacon::{enrollment_uri, parse_enrollment_uri, signed_enrollment_uri};
use sentinel_core::beacon::{try_signed_enrollment_uri, BeaconPublisher, SignedBeacon};
use sentinel_core::Channel;
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::sig::KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub mod alerts;
pub mod audit;
pub mod connectors;
pub mod guard;
#[cfg(feature = "pkcs11")]
pub mod hsm;
pub mod member_verify;
pub mod sealed_state;
pub mod signal;
pub mod ssf;
pub mod staff;
pub mod staff_report;
pub mod stats;
pub mod tenants;

/// What an API key may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Enroll,
    Unenroll,
    Contacts,
    Pass,
    /// The kill switch, `POST /v1/pause` ([`guard`]).
    Emergency,
    /// Two-way safe codes for agents, `POST /v1/safe-code`.
    #[serde(rename = "safe_code")]
    SafeCode,
    /// The fraud desk's feed of member alerts, `GET /v1/alerts` ([`alerts`]).
    Alerts,
    /// Caller verification for the contact center ([`member_verify`]).
    #[serde(rename = "member_verify")]
    MemberVerify,
    /// The fraud engine checks Sentinel Signals ([`signal`]).
    Signal,
    /// Daily aggregate counts for the institution's monitoring, `GET /v1/report` ([`stats`]).
    Report,
    /// Workforce edition: the help desk's employee checks and IT device enrollment ([`staff`]).
    Helpdesk,
    /// Workforce edition: finance reads payment checks ([`staff`]).
    Payments,
    /// Workforce edition: the security team reads employee risk claims ([`staff`]).
    Risk,
}

pub const ALL_SCOPES: [Scope; 13] = [
    Scope::Enroll,
    Scope::Unenroll,
    Scope::Contacts,
    Scope::Pass,
    Scope::Emergency,
    Scope::SafeCode,
    Scope::Alerts,
    Scope::Report,
    Scope::MemberVerify,
    Scope::Signal,
    Scope::Helpdesk,
    Scope::Payments,
    Scope::Risk,
];

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Scope::Enroll => "enroll",
            Scope::Unenroll => "unenroll",
            Scope::Contacts => "contacts",
            Scope::Pass => "pass",
            Scope::Emergency => "emergency",
            Scope::SafeCode => "safe_code",
            Scope::Alerts => "alerts",
            Scope::Report => "report",
            Scope::MemberVerify => "member_verify",
            Scope::Signal => "signal",
            Scope::Helpdesk => "helpdesk",
            Scope::Payments => "payments",
            Scope::Risk => "risk",
        }
    }
}

/// One institution system and its key. The key file holds only the SHA-256 of the key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct System {
    pub name: String,
    /// Hex SHA-256 of the bearer token.
    pub key_sha256: String,
    pub scopes: Vec<Scope>,
    /// Requests per minute before 429 (default 600).
    #[serde(default = "default_rate")]
    pub per_minute: u32,
}

fn default_rate() -> u32 {
    600
}

struct Bucket {
    minute: u64,
    used: u32,
}
use zeroize::Zeroizing;

pub struct Inner {
    pub institution: String,
    publisher: BeaconPublisher,
    /// The institution's signing key (the same key the beacon is signed with), in memory or
    /// in an HSM ([`hsm`]).
    pass_key: Arc<dyn sentinel_trust::sig::KeySigner>,
    customers: HashMap<String, Zeroizing<[u8; 32]>>,
    latest: Option<SignedBeacon>,
    systems: Vec<(System, [u8; 32])>,
    buckets: HashMap<String, Bucket>,
    audit: Option<audit::AuditLog>,
    /// The tenant's branding file, read on every request so a change applies at once.
    branding_file: Option<std::path::PathBuf>,
    /// The last branding read from that file that was valid; served while the file is
    /// missing, unreadable or invalid, so a white-label tenant never falls back to Sentinel's.
    branding_last_good: Option<sentinel_branding::TenantBranding>,
    /// Vendor webhooks by name ([`connectors`]).
    connectors: HashMap<String, connectors::Connector>,
    /// Key for the member phone lookup: HMAC-SHA256(key, digits) to member references.
    lookup_key: Zeroizing<[u8; 32]>,
    phones: HashMap<[u8; 32], Vec<String>>,
    /// The lookup key comes from its own file and is never written to the state file.
    lookup_key_external: bool,
    /// Limits, pause and security events ([`guard`]).
    guard: guard::Guard,
    /// Member alerts for the fraud desk ([`alerts`]).
    alerts: alerts::Alerts,
    /// Signing keys of the institution's automated assistants, by agent id: agent Sender
    /// Passes (docs/AGENT-CONTACT.md). Each must be listed in the registry with its scope.
    agents: HashMap<String, Arc<dyn sentinel_trust::sig::KeySigner>>,
    /// Daily counts for `GET /v1/report` ([`stats`]); counted from `&Inner` too, because
    /// security events are written there.
    stats: std::cell::RefCell<stats::Stats>,
    /// Caller verification: device keys and open challenges ([`member_verify`]).
    verify: member_verify::Verifications,
    /// Workforce edition staff routes ([`staff`]); off unless [`AppState::with_staff`].
    staff: staff::Staff,
    /// Request nonces of accepted Sentinel Signals, until they expire ([`signal`]).
    signals_seen: HashMap<String, u64>,
    /// Where the state is saved after every change ([`AppState::with_state_store`]).
    state_store: Option<Arc<sealed_state::StateStore>>,
    clock: fn() -> u64,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Mutex<Inner>>);

/// What [`AppState::load_state`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateFile {
    /// No file yet: a new service.
    Missing,
    /// A plain JSON file (development, or an older build). Saved sealed from now on if a
    /// key is given.
    Plain,
    /// A sealed file that opened under the key.
    Sealed,
    /// A sealed file that opened under the previous key; saved under the new key at once.
    Rotated,
}

impl Inner {
    /// Audit lines written by this process.
    pub fn audit_lines(&self) -> Vec<String> {
        self.audit.as_ref().map(|a| a.lines.clone()).unwrap_or_default()
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl AppState {
    pub fn new(institution: &str, key: KeyPair, api_key: &str, clock: fn() -> u64) -> Self {
        Self::with_signer(institution, Arc::new(key), api_key, clock)
    }

    /// A service whose signing key may be in an HSM: beacons, Sender Passes and enrollment
    /// links are all signed through `key`. If it fails, those routes answer 503 and write a
    /// `signing_failed` security event; nothing is signed another way.
    pub fn with_signer(
        institution: &str,
        key: Arc<dyn sentinel_trust::sig::KeySigner>,
        api_key: &str,
        clock: fn() -> u64,
    ) -> Self {
        let pass_key = key.clone();
        let mut lookup_key = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, lookup_key.as_mut());
        Self(Arc::new(Mutex::new(Inner {
            institution: institution.into(),
            publisher: BeaconPublisher::with_signer(institution, key),
            pass_key,
            customers: HashMap::new(),
            latest: None,
            systems: vec![],
            buckets: HashMap::new(),
            audit: None,
            branding_file: None,
            branding_last_good: None,
            connectors: HashMap::new(),
            lookup_key,
            phones: HashMap::new(),
            lookup_key_external: false,
            guard: guard::Guard::default(),
            alerts: alerts::Alerts::default(),
            agents: HashMap::new(),
            stats: Default::default(),
            verify: member_verify::Verifications::default(),
            staff: staff::Staff::default(),
            signals_seen: HashMap::new(),
            state_store: None,
            clock,
        })))
        .with_systems(vec![System {
            name: "default".into(),
            key_sha256: hex::encode(sentinel_trust::sha256(api_key)),
            scopes: ALL_SCOPES.to_vec(),
            per_minute: default_rate(),
        }])
    }

    /// Replace the API keys with one key per institution system.
    /// Add one of the institution's automated assistants and its pass signing key.
    pub fn with_agent(self, id: &str, key: KeyPair) -> Self {
        self.with_agent_signer(id, Arc::new(key))
    }

    /// An automated assistant whose pass key is any signer, such as a key in an HSM.
    pub fn with_agent_signer(self, id: &str, key: Arc<dyn sentinel_trust::sig::KeySigner>) -> Self {
        self.lock().agents.insert(id.into(), key);
        self
    }

    pub fn with_systems(self, systems: Vec<System>) -> Self {
        {
            let mut g = self.lock();
            g.systems = systems
                .into_iter()
                .filter_map(|s| {
                    let h = <[u8; 32]>::try_from(hex::decode(&s.key_sha256).ok()?).ok()?;
                    Some((s, h))
                })
                .collect();
        }
        self
    }

    /// Write every authenticated call to this audit log.
    pub fn with_audit(self, log: audit::AuditLog) -> Self {
        self.lock().audit = Some(log);
        self
    }

    /// Contact limits ([`guard`]).
    pub fn with_guard(self, cfg: guard::GuardConfig) -> Self {
        self.lock().guard.cfg = cfg;
        self
    }

    /// Keep a pause in this file: while it exists the beacon is not served; deleting it on
    /// the host is the only way to resume ([`guard`]).
    pub fn with_pause_file(self, f: std::path::PathBuf) -> Self {
        self.lock().guard.pause_file = Some(f);
        self
    }

    /// Append security events (JSON lines, no member data) to this file ([`guard`]).
    pub fn with_security_log(self, f: std::path::PathBuf) -> Self {
        self.lock().guard.security_log = Some(f);
        self
    }

    /// Read the member phone lookup key from its own file (hex; created with a random key if
    /// missing), so a copy of the state file alone does not let anyone test phone numbers
    /// against the stored hashes. Production: a secret store or HSM separate from the
    /// database that holds the hashes.
    pub fn with_lookup_key_file(self, f: &std::path::Path) -> Result<Self, String> {
        let key = match std::fs::read_to_string(f) {
            Ok(h) => hex::decode(h.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| format!("{}: not a 32-byte hex key", f.display()))?,
            Err(_) => {
                let mut k = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
                std::fs::write(f, hex::encode(k)).map_err(|e| format!("{}: {e}", f.display()))?;
                k
            }
        };
        {
            let mut g = self.lock();
            *g.lookup_key = key;
            g.lookup_key_external = true;
        }
        Ok(self)
    }

    /// Keep member alerts in this file as well as in memory ([`alerts`]).
    pub fn with_alerts_file(self, f: std::path::PathBuf) -> Result<Self, String> {
        self.lock().alerts.open(f)?;
        Ok(self)
    }

    /// Run as a workforce staff tenant ([`staff`]): the staff routes answer only after this.
    pub fn with_staff(self, c: staff::Config) -> Self {
        {
            let mut g = self.lock();
            g.staff.stats.period = c.report_period;
            g.staff.config = Some(c);
        }
        self
    }

    /// Workforce edition (W12): send verified risk-level changes to a Shared Signals receiver
    /// by polling ([`ssf`]).
    pub fn with_ssf(self, t: ssf::Transmitter) -> Self {
        self.lock().staff.ssf = Some(t);
        self
    }

    /// Caller verification policy (cooling period for new device keys, hardware keys only).
    pub fn with_member_verify_policy(self, p: member_verify::Policy) -> Self {
        self.lock().verify.policy = p;
        self
    }

    /// Whether the beacon is paused now.
    pub fn paused(&self) -> bool {
        is_paused(&mut self.lock())
    }

    /// Serve the vendor webhooks in a connectors file ([`connectors::load`]). A generic
    /// connector must name a system that exists and has the `contacts` scope.
    pub fn with_connectors(self, file: &std::path::Path) -> Result<Self, String> {
        let list = connectors::load(file)?;
        {
            let mut g = self.lock();
            for (name, c) in list {
                if let connectors::Connector::Generic(cfg) = &c {
                    let sys = cfg.system.as_deref().unwrap_or("");
                    if !g.systems.iter().any(|(s, _)| s.name == sys && s.scopes.contains(&Scope::Contacts)) {
                        return Err(format!("connector {name}: system {sys} is not listed with the contacts scope"));
                    }
                }
                g.connectors.insert(name, c);
            }
        }
        Ok(self)
    }

    /// Connector names, for the start-up message.
    pub fn connector_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.lock().connectors.keys().cloned().collect();
        v.sort();
        v
    }

    /// Read this tenant's branding from `path` (a [`sentinel_branding::TenantBranding`]).
    pub fn with_branding(self, path: std::path::PathBuf) -> Self {
        self.lock().branding_file = Some(path);
        let _ = self.branding(); // remember it as the last valid branding now
        self
    }

    /// The branding members see now. A file that is missing, unreadable or invalid is not
    /// used (a message goes to stderr): the last valid branding stays in effect, so a
    /// white-label tenant is never shown Sentinel's branding by a bad edit or a disk error
    /// (review SR-06). Only a file that was never valid gives Sentinel's default.
    pub fn branding(&self) -> sentinel_branding::Effective {
        let path = self.lock().branding_file.clone();
        let Some(path) = path else { return sentinel_branding::effective(&Default::default()) };
        let read = std::fs::read_to_string(&path)
            .map_err(|e| vec![e.to_string()])
            .and_then(|t| {
                serde_json::from_str::<sentinel_branding::TenantBranding>(&t).map_err(|e| vec![e.to_string()])
            })
            .and_then(|t| t.validate().map(|_| t));
        match read {
            Ok(t) => {
                let e = sentinel_branding::effective(&t);
                self.lock().branding_last_good = Some(t);
                e
            }
            Err(p) => {
                eprintln!(
                    "branding file {} not used, keeping the last valid branding: {}",
                    path.display(),
                    p.join("; ")
                );
                sentinel_branding::effective(&self.lock().branding_last_good.clone().unwrap_or_default())
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Rebuild the beacon if it is missing or more than a minute old.
    pub fn refresh(&self) -> SignedBeacon {
        self.try_refresh().expect("signing the beacon failed")
    }

    /// The beacon for this minute, signed now if it is not yet. If the signer fails the
    /// last beacon is not served in its place (phones then show "cannot confirm"); a
    /// `signing_failed` security event is written.
    pub fn try_refresh(&self) -> Result<SignedBeacon, String> {
        let mut g = self.lock();
        let t = (g.clock)();
        let fresh = g.latest.as_ref().is_some_and(|b| b.body.to_minute == sentinel_core::beacon::minute(t));
        if !fresh {
            match g.publisher.try_publish(t) {
                Ok(b) => g.latest = Some(b),
                Err(e) => {
                    security_event(&g, "signing_failed", "beacon", Scope::Contacts, StatusCode::SERVICE_UNAVAILABLE);
                    return Err(e);
                }
            }
        }
        Ok(g.latest.clone().expect("just published"))
    }

    /// Development state file: customer secrets as hex. Production keeps these in the
    /// institution's database, encrypted.
    pub fn export_customers(&self) -> HashMap<String, String> {
        self.lock().customers.iter().map(|(k, v)| (k.clone(), hex::encode(v.as_ref()))).collect()
    }
    /// Development state file: customer secrets, the phone lookup key and the keyed phone
    /// hashes (no numbers). Production keeps these in the institution's database, encrypted.
    pub fn export_state(&self) -> serde_json::Value {
        let g = self.lock();
        let phones: HashMap<String, &Vec<String>> = g.phones.iter().map(|(k, v)| (hex::encode(k), v)).collect();
        // each secret's hex is moved into the value, never copied, so wiping the value
        // ([`sealed_state::wipe`]) overwrites every copy this function made
        let customers: serde_json::Map<String, serde_json::Value> =
            g.customers.iter().map(|(k, v)| (k.clone(), serde_json::Value::String(hex::encode(v.as_ref())))).collect();
        let mut v = serde_json::json!({
            "phones": phones,
            "device_keys": &g.verify.keys,
            "staff_keys": &g.staff.keys,
        });
        v["customers"] = serde_json::Value::Object(customers);
        if !g.lookup_key_external {
            v["lookup_key"] = hex::encode(g.lookup_key.as_ref()).into();
        }
        v
    }

    /// Save the state to `path`: sealed under `key` when one is given
    /// ([`sealed_state`]), plain JSON otherwise (development only). The file is replaced
    /// atomically, and every copy of the secrets made on the way is overwritten.
    pub fn save_state(&self, path: &std::path::Path, key: Option<&sealed_state::StateKey>) -> Result<(), String> {
        let mut v = self.export_state();
        let plain = sealed_state::to_bytes_exact(&v);
        sealed_state::wipe(&mut v);
        match key {
            Some(k) => {
                let institution = self.lock().institution.clone();
                sealed_state::write_atomic(path, sealed_state::seal(k, &institution, &plain).as_bytes())
            }
            None => sealed_state::write_atomic(path, &plain),
        }
    }

    /// Load the state from `path` (fail closed, as [`Self::load_state`]) and from then on
    /// save it there after every change to what it holds: an enrollment, an unenrollment, a
    /// member's device key. A plain file is saved sealed at once when a key is given.
    pub fn with_state_store(
        self,
        path: std::path::PathBuf,
        key: Option<sealed_state::StateKey>,
    ) -> Result<(Self, StateFile), String> {
        self.with_state_store_rotating(path, key, None)
    }

    /// As [`Self::with_state_store`], and also accept a file sealed under `previous`: it is
    /// opened with the previous key and saved under `key` at once (key rotation). The save
    /// is atomic, so a crash leaves the file under the old key and the same start can be
    /// repeated. The previous key must differ from the new one.
    pub fn with_state_store_rotating(
        self,
        path: std::path::PathBuf,
        key: Option<sealed_state::StateKey>,
        previous: Option<sealed_state::StateKey>,
    ) -> Result<(Self, StateFile), String> {
        if let Some(p) = &previous {
            match &key {
                None => return Err("a previous state key needs a state key to rotate to".into()),
                Some(k) if k.id() == p.id() => return Err("the previous state key is the same as the state key".into()),
                _ => {}
            }
        }
        let found = self.load_state_rotating(&path, key.as_ref(), previous.as_ref())?;
        let seal_now = matches!(found, StateFile::Plain | StateFile::Rotated) && key.is_some();
        self.lock().state_store = Some(Arc::new(sealed_state::StateStore::new(path, key)));
        if seal_now {
            self.persist()?;
        }
        Ok((self, found))
    }

    /// Save the state now, if a store is set. Called by every route that changes it, after
    /// the change and before answering, so what the caller is told is on disk.
    pub fn persist(&self) -> Result<(), String> {
        let Some(store) = self.lock().state_store.clone() else {
            return Ok(());
        };
        let _one_at_a_time = store.writing.lock().unwrap_or_else(|e| e.into_inner());
        self.save_state(&store.path, store.key.as_ref())
    }

    /// The key id sealing the state file, if there is a store with a key.
    pub fn state_key_id(&self) -> Option<String> {
        self.lock().state_store.as_ref().and_then(|s| s.key.as_ref().map(|k| k.id()))
    }

    /// Load the state saved by [`Self::save_state`]. A missing file is an empty state. A
    /// sealed file needs its key and must open, or this returns an error and changes
    /// nothing (the caller must not start, so nothing overwrites the members' secrets).
    /// A plain file (development, or written by an older build) is read either way.
    pub fn load_state(
        &self,
        path: &std::path::Path,
        key: Option<&sealed_state::StateKey>,
    ) -> Result<StateFile, String> {
        self.load_state_rotating(path, key, None)
    }

    /// As [`Self::load_state`]; a sealed file naming the previous key is opened with it
    /// ([`StateFile::Rotated`]). The caller saves it under the new key.
    pub fn load_state_rotating(
        &self,
        path: &std::path::Path,
        key: Option<&sealed_state::StateKey>,
        previous: Option<&sealed_state::StateKey>,
    ) -> Result<StateFile, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => Zeroizing::new(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(StateFile::Missing),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let sealed = sealed_state::is_sealed(&text);
        let mut rotated = false;
        let plain = if sealed {
            let mut k = key.ok_or_else(|| format!("{} is sealed: start with --state-key-file", path.display()))?;
            if let Some(p) = previous {
                if sealed_state::key_id_of(&text).as_deref() == Some(p.id().as_str()) {
                    k = p;
                    rotated = true;
                }
            }
            let institution = self.lock().institution.clone();
            sealed_state::open(k, &institution, &text).map_err(|e| format!("{}: {e}", path.display()))?
        } else {
            Zeroizing::new(text.as_bytes().to_vec())
        };
        let mut v: serde_json::Value =
            serde_json::from_slice(&plain).map_err(|e| format!("{}: not a state file: {e}", path.display()))?;
        self.import_state(v.clone());
        sealed_state::wipe(&mut v);
        Ok(match (sealed, rotated) {
            (true, true) => StateFile::Rotated,
            (true, false) => StateFile::Sealed,
            _ => StateFile::Plain,
        })
    }
    /// Reads [`Self::export_state`], or the older file of customer secrets only.
    pub fn import_state(&self, v: serde_json::Value) {
        if v.get("customers").is_none() {
            if let Ok(m) = serde_json::from_value(v) {
                self.import_customers(m);
            }
            return;
        }
        if let Ok(m) = serde_json::from_value(v["customers"].clone()) {
            self.import_customers(m);
        }
        let mut g = self.lock();
        if g.lookup_key_external {
            // the key file wins; a key in the state file is ignored
        } else if let Some(k) =
            v["lookup_key"].as_str().and_then(|h| hex::decode(h).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok())
        {
            *g.lookup_key = k;
        }
        if let Ok(k) = serde_json::from_value::<HashMap<String, member_verify::DeviceKey>>(v["device_keys"].clone()) {
            g.verify.keys = k;
        }
        if let Ok(k) = serde_json::from_value::<HashMap<String, staff::StaffKey>>(v["staff_keys"].clone()) {
            g.staff.keys = k;
        }
        if let Ok(p) = serde_json::from_value::<HashMap<String, Vec<String>>>(v["phones"].clone()) {
            for (h, refs) in p {
                if let Some(k) = hex::decode(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                    g.phones.insert(k, refs);
                }
            }
        }
    }
    pub fn import_customers(&self, m: HashMap<String, String>) {
        let mut g = self.lock();
        for (k, v) in m {
            if let Some(b) = hex::decode(v).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                g.customers.insert(k, Zeroizing::new(b));
                g.alerts.invalidate();
            }
        }
    }
}

/// Failed API keys allowed per tenant per minute before every unknown key gets 429 for the
/// rest of the minute. Valid keys are not affected: they are matched first.
pub const FAILED_KEYS_PER_MINUTE: u32 = 30;
/// Name used in the audit log for calls with a missing or unknown key.
const UNKNOWN: &str = "(unknown key)";

/// A call with a missing or unknown key: counted against the tenant's per-minute limit, and
/// written to the audit log once when the minute's first one arrives and once when the
/// limit is reached, so guessing is visible without letting a guesser fill the log
/// (review SR-14).
pub(crate) fn refuse_unknown(g: &mut Inner, scope: Scope) -> StatusCode {
    refuse_unknown_as(g, scope, "unknown_key")
}

/// [`refuse_unknown`], naming the security event (for example a bad webhook signature).
pub(crate) fn refuse_unknown_as(g: &mut Inner, scope: Scope, event: &str) -> StatusCode {
    let t = (g.clock)();
    let b = g.buckets.entry(UNKNOWN.into()).or_insert(Bucket { minute: t / 60, used: 0 });
    if b.minute != t / 60 {
        *b = Bucket { minute: t / 60, used: 0 };
    }
    b.used = b.used.saturating_add(1);
    let (used, code) = (
        b.used,
        if b.used > FAILED_KEYS_PER_MINUTE { StatusCode::TOO_MANY_REQUESTS } else { StatusCode::UNAUTHORIZED },
    );
    if used == 1 || used == FAILED_KEYS_PER_MINUTE + 1 {
        if let Some(a) = g.audit.as_mut() {
            a.record(t, UNKNOWN, scope, None, code.as_u16());
        }
        g.guard.event(t, &g.institution, event, UNKNOWN, scope.name(), code.as_u16());
    }
    count(g, &format!("security_{event}"));
    code
}

/// Write a security event for the institution's monitoring ([`guard`]).
pub(crate) fn security_event(g: &Inner, event: &str, system: &str, scope: Scope, status: StatusCode) {
    g.guard.event((g.clock)(), &g.institution, event, system, scope.name(), status.as_u16());
    count(g, &format!("security_{event}"));
}

/// Count one event for the daily report ([`stats`]).
pub(crate) fn count(g: &Inner, name: &str) {
    g.stats.borrow_mut().bump((g.clock)(), name);
}

/// Whether the beacon is paused, writing a security event when the pause file was removed.
fn is_paused(g: &mut Inner) -> bool {
    let (paused, resumed) = g.guard.check();
    if resumed {
        security_event(g, "resumed", "(pause file removed)", Scope::Emergency, StatusCode::OK);
    }
    paused
}

/// Record one contact for an enrolled member, within the limits ([`guard`]). Returns
/// whether it was recorded.
pub(crate) fn record_contact(
    g: &mut Inner,
    who: &str,
    customer_ref: &str,
    channel: Channel,
    origin: &str,
    agent: Option<&str>,
) -> bool {
    let t = (g.clock)();
    let Some(k) = g.customers.get(customer_ref).map(|k| **k) else { return false };
    match g.guard.admit(customer_ref, t) {
        guard::Admit::MemberLimit => {
            security_event(g, "member_limit", who, Scope::Contacts, StatusCode::TOO_MANY_REQUESTS);
            return false;
        }
        guard::Admit::Spike => {
            g.guard.pause("contact spike");
            security_event(g, "spike_pause", who, Scope::Contacts, StatusCode::SERVICE_UNAVAILABLE);
        }
        guard::Admit::Yes => {}
    }
    match agent {
        Some(a) => g.publisher.record_agent(&k, channel, origin, a, t),
        None => g.publisher.record(&k, channel, origin, t),
    }
    // the next beacon request rebuilds the filter with this contact in it
    g.latest = None;
    let name = match channel {
        Channel::Call => "contacts_call",
        Channel::Sms => "contacts_sms",
        Channel::Email => "contacts_email",
        _ => "contacts_other",
    };
    count(g, name);
    true
}

/// Which system is calling, if its key is valid and allowed `scope`; and whether it is
/// within its rate. Errors: 401 unknown key, 403 key not allowed this route, 429 too many
/// (for a system over its rate, or for unknown keys over [`FAILED_KEYS_PER_MINUTE`]).
pub(crate) fn authorize(s: &AppState, h: &HeaderMap, scope: Scope) -> Result<String, StatusCode> {
    let token = h.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token else {
        return Err(refuse_unknown(&mut s.lock(), scope));
    };
    let given = sentinel_trust::sha256(token);
    let mut g = s.lock();
    // compare with every key, without an early exit
    let mut found = None;
    for (sys, want) in &g.systems {
        if given.iter().zip(want.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0 {
            found = Some(sys.clone());
        }
    }
    let Some(sys) = found else {
        return Err(refuse_unknown(&mut g, scope));
    };
    let t = (g.clock)();
    let result = if !sys.scopes.contains(&scope) {
        Err(StatusCode::FORBIDDEN)
    } else {
        let b = g.buckets.entry(sys.name.clone()).or_insert(Bucket { minute: t / 60, used: 0 });
        if b.minute != t / 60 {
            *b = Bucket { minute: t / 60, used: 0 };
        }
        b.used += 1;
        if b.used > sys.per_minute {
            Err(StatusCode::TOO_MANY_REQUESTS)
        } else {
            Ok(sys.name.clone())
        }
    };
    if let Err(code) = result {
        if let Some(a) = g.audit.as_mut() {
            a.record(t, &sys.name, scope, None, code.as_u16());
        }
        let ev = if code == StatusCode::FORBIDDEN { "key_not_allowed" } else { "rate_limited" };
        security_event(&g, ev, &sys.name, scope, code);
    }
    result
}

pub(crate) fn log(s: &AppState, system: &str, scope: Scope, customer_ref: Option<&str>, status: StatusCode) {
    let mut g = s.lock();
    let t = (g.clock)();
    if let Some(a) = g.audit.as_mut() {
        a.record(t, system, scope, customer_ref, status.as_u16());
    }
}

#[derive(Deserialize)]
pub struct EnrollReq {
    pub customer_ref: String,
    /// The member's phone numbers (at most 5), for connectors that name the member by
    /// number. Kept only as keyed hashes; replaces any numbers given before.
    #[serde(default)]
    pub phones: Vec<String>,
}

/// Forget the phone hashes that point at `customer_ref`.
fn forget_phones(g: &mut Inner, customer_ref: &str) {
    g.phones.retain(|_, refs| {
        refs.retain(|r| r != customer_ref);
        !refs.is_empty()
    });
}
#[derive(Serialize, Deserialize)]
pub struct EnrollResp {
    pub institution: String,
    /// Scanned by the customer's Sentinel app (QR code or deep link). Shown once.
    pub enrollment_uri: String,
}

#[derive(Deserialize)]
pub struct ContactReq {
    pub customer_ref: String,
    pub channel: Channel,
    /// The number or email domain the contact comes from.
    pub origin: String,
    /// The institution's automated assistant making the contact, if one is (its id in the
    /// registry, docs/AGENT-CONTACT.md).
    #[serde(default)]
    pub agent: Option<String>,
}
#[derive(Serialize, Deserialize)]
pub struct ContactResp {
    /// False when the customer has not enrolled; nothing is recorded then.
    pub recorded: bool,
}

#[derive(Deserialize)]
pub struct PassReq {
    pub customer_ref: Option<String>,
    /// For customers who have not enrolled: the address the message goes to.
    pub address: Option<String>,
    pub channel: String,
    /// Issue the pass as this automated assistant (signed with its key, format 2).
    #[serde(default)]
    pub agent: Option<String>,
}

/// Authentication is checked before the body is parsed, so an unauthenticated caller
/// learns nothing about the request format. A body that does not parse is answered 400 and
/// written to the audit log as 400 (it used to go unlogged).
pub(crate) fn parse<T: serde::de::DeserializeOwned>(
    s: &AppState,
    who: &str,
    scope: Scope,
    b: &[u8],
) -> Result<T, StatusCode> {
    serde_json::from_slice(b).map_err(|_| {
        log(s, who, scope, None, StatusCode::BAD_REQUEST);
        StatusCode::BAD_REQUEST
    })
}

async fn enroll(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<EnrollResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::Enroll)?;
    let r: EnrollReq = parse(&s, &who, Scope::Enroll, &body)?;
    let digits: Option<Vec<String>> = r.phones.iter().map(|p| connectors::phone_digits(p)).collect();
    if r.customer_ref.is_empty() || r.customer_ref.len() > 128 || r.phones.len() > 5 || digits.is_none() {
        log(&s, &who, Scope::Enroll, None, StatusCode::BAD_REQUEST);
        return Err(StatusCode::BAD_REQUEST);
    }
    log(&s, &who, Scope::Enroll, Some(&r.customer_ref), StatusCode::OK);
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, secret.as_mut());
    let mut g = s.lock();
    // signed, so a phone accepts it from outside the app (FINDINGS F-19)
    let uri = match try_signed_enrollment_uri(&g.institution, &secret, g.pass_key.as_ref(), (g.clock)()) {
        Ok(u) => u,
        Err(e) => {
            // nothing is stored: no secret without a link the member can use
            eprintln!("enrollment link not signed: {e}");
            security_event(&g, "signing_failed", &who, Scope::Enroll, StatusCode::SERVICE_UNAVAILABLE);
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    forget_phones(&mut g, &r.customer_ref);
    for d in digits.unwrap_or_default() {
        let k = connectors::phone_key(&g.lookup_key, &d);
        let refs = g.phones.entry(k).or_default();
        if !refs.contains(&r.customer_ref) {
            refs.push(r.customer_ref.clone());
        }
    }
    // a new enrollment secret means a new device key, which waits out the cooling period
    g.verify.forget(&r.customer_ref);
    g.customers.insert(r.customer_ref, secret);
    g.alerts.invalidate();
    let resp = EnrollResp { institution: g.institution.clone(), enrollment_uri: uri };
    drop(g);
    // the link is given out only once the secret behind it is saved: a link whose secret
    // a restart has lost would leave the member's phone unable to confirm anything
    saved_or_503(&s, &who, Scope::Enroll)?;
    count(&s.lock(), "enrollments");
    Ok(Json(resp))
}

/// Save the state after a change; if the save fails, write a `state_not_saved` security
/// event and answer 503 so the institution's system retries.
pub(crate) fn saved_or_503(s: &AppState, who: &str, scope: Scope) -> Result<(), StatusCode> {
    s.persist().map_err(|e| {
        eprintln!("state not saved: {e}");
        security_event(&s.lock(), "state_not_saved", who, scope, StatusCode::SERVICE_UNAVAILABLE);
        StatusCode::SERVICE_UNAVAILABLE
    })
}

async fn contact(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<ContactResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::Contacts)?;
    let r: ContactReq = parse(&s, &who, Scope::Contacts, &body)?;
    log(&s, &who, Scope::Contacts, Some(&r.customer_ref), StatusCode::OK);
    if r.agent.as_ref().is_some_and(|a| a.is_empty() || a.len() > 64) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let recorded = record_contact(&mut s.lock(), &who, &r.customer_ref, r.channel, &r.origin, r.agent.as_deref());
    Ok(Json(ContactResp { recorded }))
}

async fn pass(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<SenderPass>, StatusCode> {
    let who = authorize(&s, &h, Scope::Pass)?;
    let r: PassReq = parse(&s, &who, Scope::Pass, &body)?;
    let p = {
        let g = s.lock();
        let t = (g.clock)();
        let unsigned = |e: String| {
            eprintln!("Sender Pass not signed: {e}");
            security_event(&g, "signing_failed", &who, Scope::Pass, StatusCode::SERVICE_UNAVAILABLE);
            StatusCode::SERVICE_UNAVAILABLE
        };
        let issue = |b: &RecipientBinding| match &r.agent {
            None => SenderPass::try_issue(g.pass_key.as_ref(), &g.institution, b, &r.channel, t).map_err(unsigned),
            Some(a) => {
                let k = g.agents.get(a).ok_or(StatusCode::NOT_FOUND)?;
                SenderPass::try_issue_agent(k.as_ref(), &g.institution, a, b, &r.channel, t).map_err(unsigned)
            }
        };
        match (&r.customer_ref, &r.address) {
            (Some(c), _) => g
                .customers
                .get(c)
                .ok_or(StatusCode::NOT_FOUND)
                .and_then(|k| issue(&RecipientBinding::Enrolled(k.as_ref()))),
            (None, Some(a)) => issue(&RecipientBinding::Address(a)),
            (None, None) => Err(StatusCode::BAD_REQUEST),
        }
    };
    // the status the caller gets, not the status before the outcome was known (review SR-10)
    log(&s, &who, Scope::Pass, r.customer_ref.as_deref(), p.as_ref().map_or_else(|e| *e, |_| StatusCode::OK));
    if p.is_ok() {
        count(&s.lock(), "passes_issued");
    }
    p.map(Json)
}

#[derive(Deserialize)]
pub struct UnenrollReq {
    pub customer_ref: String,
}
#[derive(Serialize, Deserialize)]
pub struct UnenrollResp {
    /// False when there was nothing to forget.
    pub removed: bool,
}

/// Forget a customer's pairwise secret: the institution's contacts are no longer put in
/// the beacon for them, and their app shows NOT ENROLLED once it has unenrolled too.
async fn unenroll(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<UnenrollResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::Unenroll)?;
    let r: UnenrollReq = parse(&s, &who, Scope::Unenroll, &body)?;
    log(&s, &who, Scope::Unenroll, Some(&r.customer_ref), StatusCode::OK);
    let mut g = s.lock();
    forget_phones(&mut g, &r.customer_ref);
    g.guard.forget(&r.customer_ref);
    g.verify.forget(&r.customer_ref);
    let removed = g.customers.remove(&r.customer_ref).is_some();
    g.alerts.invalidate();
    drop(g);
    // the member's secret leaves the disk before the institution is told it is gone
    saved_or_503(&s, &who, Scope::Unenroll)?;
    if removed {
        count(&s.lock(), "unenrollments");
    }
    Ok(Json(UnenrollResp { removed }))
}

/// `GET /v1/report?days=N&format=json|ndjson|cef|hec`: daily aggregate counts for the
/// institution's SIEM ([`stats`], docs/INSTITUTION-EXPORT.md). Completed UTC days only, at
/// most 35, counts of 1 to 4 suppressed, no member data. Any other query is a bad request.
async fn report(
    State(s): State<AppState>,
    h: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Result<axum::response::Response, StatusCode> {
    use axum::response::IntoResponse;
    let who = authorize(&s, &h, Scope::Report)?;
    let (mut days, mut format) = (7u64, stats::Format::Json);
    for pair in raw.as_deref().unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("days", v)) => {
                days = v.parse().ok().filter(|d| (1..=stats::KEPT_DAYS).contains(d)).ok_or(StatusCode::BAD_REQUEST)?
            }
            Some(("format", v)) => format = stats::Format::parse(v).ok_or(StatusCode::BAD_REQUEST)?,
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    let mut g = s.lock();
    let t = (g.clock)();
    let body = stats::render(&g.institution, &g.stats.borrow().report(t, days), format);
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Report, None, 200);
    }
    Ok(([(axum::http::header::CONTENT_TYPE, format.content_type())], body).into_response())
}

/// 503 while paused ([`guard`]): devices then show "cannot confirm", never CONFIRMED.
async fn beacon(State(s): State<AppState>) -> Result<Json<SignedBeacon>, StatusCode> {
    if s.paused() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    s.try_refresh().map(Json).map_err(|e| {
        eprintln!("beacon not signed: {e}");
        StatusCode::SERVICE_UNAVAILABLE
    })
}

#[derive(Deserialize)]
pub struct SafeCodeReq {
    pub customer_ref: String,
}
#[derive(Serialize, Deserialize)]
pub struct SafeCodeResp {
    pub institution: String,
    /// Six digits for the agent to read out. Never shown to or asked of the member.
    pub code: String,
    /// Unix seconds after which the member's app no longer accepts it.
    pub valid_until: u64,
}

/// A safe code for the agent on a live call with this member. It makes the member's app
/// say the caller is really at the institution, so it is held to the same limits as a
/// recorded contact (per-member limit, spike pause) and refused while paused (docs/SAFE-CODE.md).
async fn safe_code(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<SafeCodeResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::SafeCode)?;
    let r: SafeCodeReq = parse(&s, &who, Scope::SafeCode, &body)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let result = if is_paused(&mut g) {
        Err(StatusCode::SERVICE_UNAVAILABLE)
    } else if let Some(k) = g.customers.get(&r.customer_ref).map(|k| Zeroizing::new(**k)) {
        match g.guard.admit(&r.customer_ref, t) {
            guard::Admit::MemberLimit => {
                security_event(&g, "member_limit", &who, Scope::SafeCode, StatusCode::TOO_MANY_REQUESTS);
                Err(StatusCode::TOO_MANY_REQUESTS)
            }
            guard::Admit::Spike => {
                g.guard.pause("contact spike");
                security_event(&g, "spike_pause", &who, Scope::SafeCode, StatusCode::SERVICE_UNAVAILABLE);
                Err(StatusCode::SERVICE_UNAVAILABLE)
            }
            guard::Admit::Yes => Ok(k),
        }
    } else {
        Err(StatusCode::NOT_FOUND)
    };
    let status = result.as_ref().map_or_else(|e| *e, |_| StatusCode::OK);
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::SafeCode, Some(&r.customer_ref), status.as_u16());
    }
    let k = result?;
    let (code, valid_until) = sentinel_core::safecode::issue(&k, &g.institution, t);
    count(&g, "safe_codes_issued");
    Ok(Json(SafeCodeResp { institution: g.institution.clone(), code: code.to_string(), valid_until }))
}

#[derive(Serialize, Deserialize)]
pub struct PauseResp {
    pub paused: bool,
    /// True when a pause file holds the pause (resume by deleting it on the host); false
    /// when the pause lasts until the service restarts.
    pub held_by_file: bool,
}

/// The kill switch: stop serving the beacon now. There is no resume route on purpose.
async fn pause(State(s): State<AppState>, h: HeaderMap) -> Result<Json<PauseResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::Emergency)?;
    log(&s, &who, Scope::Emergency, None, StatusCode::OK);
    let mut g = s.lock();
    g.guard.pause("kill switch");
    security_event(&g, "paused", &who, Scope::Emergency, StatusCode::OK);
    Ok(Json(PauseResp { paused: true, held_by_file: g.guard.pause_file.is_some() }))
}

async fn branding(State(s): State<AppState>) -> Json<sentinel_branding::Effective> {
    Json(s.branding())
}

pub fn router(s: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/enroll", post(enroll))
        .route("/v1/contacts", post(contact))
        .route("/v1/pass", post(pass))
        .route("/v1/unenroll", post(unenroll))
        .route("/v1/hooks/{name}", post(connectors::hook))
        .route("/v1/safe-code", post(safe_code))
        .route("/v1/ask", post(alerts::post_ask).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route("/v1/alerts", get(alerts::get_alerts))
        .route("/v1/report", get(report))
        .route("/v1/member-key", post(member_verify::post_key).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route("/v1/member-verify", post(member_verify::start))
        .route(
            "/v1/member-verify/answer",
            post(member_verify::post_answer).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route("/v1/member-verify/{id}", get(member_verify::status))
        .route("/v1/staff/console", get(staff::console))
        .route("/v1/staff/console.js", get(staff::console_js))
        .route("/v1/staff/console.css", get(staff::console_css))
        .route("/v1/staff/it-code", post(staff::it_code))
        .route("/v1/staff/register", post(staff::register).layer(axum::extract::DefaultBodyLimit::max(65536)))
        .route("/v1/staff/revoke", post(staff::revoke))
        .route("/v1/staff/challenge", post(staff::start))
        .route("/v1/staff/challenge/{id}", get(staff::status))
        .route("/v1/staff/approve", post(staff::approve).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route("/v1/staff/payment", post(staff::post_payment).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route("/v1/staff/payment/{case}", get(staff::get_payment))
        .route("/v1/staff/risk", post(staff::post_risk).layer(axum::extract::DefaultBodyLimit::max(4096)))
        .route("/v1/staff/risk/{user}", get(staff::get_risk))
        .route("/v1/staff/report", get(staff::report))
        .route("/v1/staff/appeal", post(staff::post_appeal))
        .route("/v1/staff/appeals", get(staff::get_appeals))
        .route("/.well-known/ssf-configuration", get(staff::ssf_metadata))
        .route("/v1/staff/ssf/jwks", get(staff::ssf_jwks))
        .route("/v1/staff/ssf/poll", post(staff::ssf_poll))
        .route(
            "/v1/staff/security-report",
            post(staff::post_security_report).layer(axum::extract::DefaultBodyLimit::max(96 * 1024)),
        )
        .route("/v1/staff/security-reports", get(staff::get_security_reports))
        .route("/v1/staff/security-reports/{id}/attachment", get(staff::get_report_attachment))
        .route("/v1/signal/check", post(signal::check).layer(axum::extract::DefaultBodyLimit::max(8192)))
        .route("/v1/pause", post(pause))
        .route("/v1/beacon", get(beacon))
        .route("/v1/branding", get(branding))
        .with_state(s)
}
