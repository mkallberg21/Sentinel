//! The engine: runs S1 to S8 for each incoming item and each risky user action.
//!
//! Every item goes through [`sentinel_erasure::Gate::inspect`]: parsing, claim, proof,
//! beacon check, stage labels and chain tokens all run inside the locked arena. What
//! leaves is an [`Analysis`] of labels and keyed tokens, never the content. The chain is
//! updated and the decision made only after the gate has verified the erasure, so no
//! ring or notification can happen first.

use crate::beacon::{Beacon, BeaconResult, SignedBeacon};
use crate::chain::{Chain, ChainView, EntityKind, Risk, Tokens};
use crate::item::{link_hosts, phone_numbers, Channel, Communication};
use crate::origin::{self, Claim, ClaimBasis, Contradiction, Delta, Proof, ProofKind, Tier};
use crate::stage::{self, Stage};
use sentinel_erasure::{ErasureReport, Export, Gate, GateError};
use sentinel_trust::hybrid::HybridPublic;
use sentinel_trust::registry::{Registry, SafeRoute, SignedRegistry};
use sentinel_trust::sig::{self, KeyPair, PublicKey};
use sentinel_trust::Reason;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Drop confirmed impersonation, warn on unproven claims, deliver the rest.
    Balanced,
    /// Only proven senders ring or notify; everything else goes to a quiet list.
    Fortress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// Deliver with a verified badge.
    DeliverVerified,
    Deliver,
    /// Deliver with a warning label and the safe route.
    Warn,
    /// Deliver to a quiet list without ringing or notifying.
    Silence,
    /// Do not deliver; keep in Sentinel's review list.
    Quarantine,
    /// Reject the call.
    Block,
    /// The item could not be read or settled; it is held, not delivered.
    Hold,
}

type ShopIntel = ([u8; 32], HashSet<String>, HashSet<String>);

/// What leaves the gate for one item. Labels and keyed tokens only.
#[derive(Clone, Debug, PartialEq)]
pub struct Analysis {
    pub readable: bool,
    /// Company directory check (workforce edition), computed inside the gate.
    pub staff: Option<crate::workforce::StaffCheck>,
    pub channel: Option<Channel>,
    pub claim: Option<Claim>,
    pub proofs: Vec<Proof>,
    pub pass_nonce: Option<(u64, String)>,
    pub pass_refusal: Option<Reason>,
    pub beacon: Option<BeaconResult>,
    pub delta: Option<Delta>,
    pub stages: u8,
    /// Something to act on: a link, a phone number, or a pretext, contact, pressure or
    /// ask stage. A contradicted claim with nothing to act on is warned about, not held,
    /// in Balanced mode.
    pub actionable: bool,
    /// On-device model score (log-odds of a scam) for items with text.
    pub model_score: Option<f32>,
    pub tokens: Tokens,
    /// Institutions whose token appears in this item's tokens, for the safe route.
    pub owned_target: bool,
    /// The sending number is on the published list of numbers reported as scams by enough
    /// independent users (S10). Computed inside the gate; the number never leaves it.
    pub reported_sender: bool,
    /// The institution's agent proven to have sent this (agent pass or agent beacon record).
    pub agent: Option<String>,
    /// The text asks for a device-takeover step: install an app from outside the store,
    /// or switch on accessibility or screen sharing (`stage::DEVICE_TAKEOVER`).
    pub device_takeover: bool,
}
// SAFETY: every field is plain data, a String, or a Vec/Option of types built the same way
// (derived Clone, no Rc, Arc, Cow or references), so clone is a deep copy.
unsafe impl Export for Analysis {}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedReceipt {
    pub report: ErasureReport,
    pub device_key: PublicKey,
    pub sig: String,
}

impl SignedReceipt {
    fn message(r: &ErasureReport) -> String {
        format!("sentinel-erasure-receipt/v1|{}", sentinel_trust::canon(r))
    }
    pub fn verify(&self) -> bool {
        sig::verify(&self.device_key, Self::message(&self.report), &self.sig)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub decision: Decision,
    pub tier: Tier,
    pub institution: Option<String>,
    pub claim_basis: Vec<ClaimBasis>,
    pub proofs: Vec<ProofKind>,
    pub contradictions: Vec<Contradiction>,
    pub cautions: Vec<Contradiction>,
    pub pass_refusal: Option<Reason>,
    pub beacon: Option<BeaconResult>,
    pub stages: Vec<Stage>,
    pub chain: ChainView,
    pub safe_route: Option<SafeRoute>,
    /// Send the family guardian a tier-only alert (no content, numbers or names).
    pub guardian_alert: bool,
    /// The on-device model rated the text a likely scam.
    #[serde(default)]
    pub model_flag: bool,
    /// A threat advisory in force for the claimed institution (for example a breach):
    /// its reason, shown with the verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
    /// The sender's number is on the reported-scam list (S10).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reported_sender: bool,
    /// The name of the institution's automated assistant that proved it sent this; set only
    /// when the contact is verified (docs/AGENT-CONTACT.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The company directory check, when the item involves a directory contact (workforce
    /// edition): Verified, Not confirmed or Contradicted, with the directory's real route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staff: Option<crate::workforce::StaffCheck>,
    pub receipt: SignedReceipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionKind {
    OpenLink,
    CallNumber,
    Payment,
    ShareCode,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Action {
    pub kind: ActionKind,
    /// The URL, number or payee the user is about to use.
    pub target: String,
}

/// The target is the user's link, number or payee: overwrite it when the action is freed
/// (review SR-08).
impl Drop for Action {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.target);
    }
}

/// JSON of `v` in a buffer sized up front, so it is never reallocated (a reallocation frees
/// a partial copy without overwriting it). `text_len` is the length of the strings in `v`;
/// JSON escaping can make each byte at most 6 bytes long.
pub(crate) fn to_json_unmoved<T: Serialize>(v: &T, text_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(text_len.saturating_mul(6).saturating_add(512));
    serde_json::to_writer(&mut out, v).expect("serializable");
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Intervention {
    Allow,
    Warn,
    Hold,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub intervention: Intervention,
    pub tier: Tier,
    pub chain: ChainView,
    /// The institution the chain or the target claims, and where to go instead.
    pub institution: Option<String>,
    pub safe_route: Option<SafeRoute>,
    pub guardian_alert: bool,
    pub receipt: SignedReceipt,
}

/// The answer to a two-way safe code check ([`Sentinel::check_safe_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SafeCodeCheck {
    /// The caller read out this member's current code: a person at the institution.
    Match,
    /// Not this member's code from this institution now.
    NoMatch,
    /// What was typed is not a 6-digit code.
    NotACode,
    /// This device is not enrolled with the institution, so there is no code to check.
    NotEnrolled,
    /// An emergency stop notice named the institution's keys: shown as cannot confirm.
    Stopped,
    UnknownInstitution,
}

/// One line of panic help ([`Sentinel::panic_routes`]): the verified way to reach an
/// institution, from the signed registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanicRoute {
    pub id: String,
    pub name: String,
    pub phone: String,
    pub url: String,
    pub enrolled: bool,
}

/// One window of call audio checked for a synthetic voice ([`Sentinel::check_voice`]).
#[derive(Clone, Debug, Serialize)]
pub struct VoiceOutcome {
    /// 0 to 1; None when the window was shorter than one second.
    pub score: Option<f64>,
    /// The window scored at or above the model's threshold.
    pub synthetic: bool,
    pub threshold: f64,
    pub receipt: SignedReceipt,
}

#[derive(Debug)]
pub enum EngineError {
    Gate(GateError),
    Registry(Reason),
    /// The item is too big to inspect inside the locked arena. It is held, not inspected,
    /// and the gate stays usable (finding F-9).
    TooLarge {
        bytes: usize,
        limit: usize,
    },
}

/// Locked-arena bytes an item may need per input byte, plus a fixed allowance. Measured
/// with `examples/arena_sweep.rs` over 14 kinds of text: ordinary messages and scam texts
/// need at most 10.6; deliberately dense text (one-letter words, hundreds of unique links)
/// up to 34. Such text may overflow the arena; it is then held and the gate stays usable,
/// so the limit is set for real messages (finding F-9).
pub const ARENA_PER_INPUT_BYTE: usize = 12;
pub const ARENA_FIXED_BYTES: usize = 4096;

/// The largest item (JSON bytes) this device's locked arena can inspect.
pub fn max_item_bytes(arena_bytes: usize) -> usize {
    arena_bytes.saturating_sub(ARENA_FIXED_BYTES) / ARENA_PER_INPUT_BYTE
}
impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gate(e) => write!(f, "{e}"),
            Self::Registry(r) => write!(f, "registry refused: {r}"),
            Self::TooLarge { bytes, limit } => {
                write!(f, "item of {bytes} bytes is larger than this device can check in locked memory ({limit}); held")
            }
        }
    }
}
impl std::error::Error for EngineError {}
impl From<GateError> for EngineError {
    fn from(e: GateError) -> Self {
        Self::Gate(e)
    }
}

pub struct Sentinel {
    /// Federation policy pinned in the app (None: single registry root).
    federation: Option<sentinel_trust::transparency::FederationPolicy>,
    /// Last transparency-log checkpoint accepted with a federated registry.
    checkpoint: Option<sentinel_trust::transparency::CheckpointBody>,
    root: HybridPublic,
    registry: Registry,
    gate: &'static Gate,
    chain: Chain,
    enrollments: HashMap<String, Zeroizing<[u8; 32]>>,
    beacons: HashMap<String, Beacon>,
    pass_seen: HashMap<String, u64>,
    device_key: KeyPair,
    receipts: VecDeque<SignedReceipt>,
    /// Threshold-intel list of reported scam stores: key and fingerprints.
    shop_intel: Option<ShopIntel>,
    /// What Sentinel saw recently, for the Sentinel Signal ([`crate::signal`]). Memory only.
    signals: crate::signal::Tracker,
    /// Threat advisories in force (see `advisory`), and the newest serial accepted.
    advisories: Vec<crate::advisory::Advisory>,
    advisory_serial: Option<u64>,
    stopped_keys: Vec<String>,
    /// Tags of enrollment secrets held when a stop notice arrived ([`secret_tag`]).
    stopped_secrets: Vec<String>,
    pub mode: Mode,
    /// Change order 4 option (off by default): a call from a number on the published
    /// reported-scam list rings silently instead of with a warning. The number is on the
    /// list or not; there is no score and no call audio. A proven caller is never affected.
    pub silence_reported_calls: bool,
    /// Company directories (workforce edition), each verified against its pin.
    directories: Vec<sentinel_trust::directory::Directory>,
    /// Highest directory serial accepted per tenant (rollback refused).
    directory_serials: std::collections::BTreeMap<String, u64>,
    /// Directory key ids revoked by directory emergency stops, kept for good.
    directory_stopped: Vec<String>,
    /// Workforce risk signals (W11), kept with the durable state.
    staff_risk: crate::staff_risk::StaffRisk,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShopOutcome {
    pub verdict: crate::shop::ShopVerdict,
    /// Why the verdict was made stricter by a threat advisory, if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
    pub receipt: SignedReceipt,
}

const RECEIPTS_KEPT: usize = 1000;

/// What has to survive an app restart (finding F-6): the highest registry serial accepted
/// (rollback protection) and the nonces of Sender Passes already accepted, with their
/// epochs (replay protection). Holds no content: a number and random nonces. The platform
/// layer saves it after every item and registry update and hands it back at start.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Durable {
    pub format: u32,
    pub registry_serial: u64,
    /// The last transparency-log checkpoint this device accepted with a federated registry
    /// (docs/spec/verified-contact.md section 9): later releases must extend it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<sentinel_trust::transparency::CheckpointBody>,
    pub pass_seen: std::collections::BTreeMap<String, u64>,
    /// Newest threat-advisory serial accepted (no rollback to fewer warnings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_serial: Option<u64>,
    /// Institution key ids revoked by emergency stop notices (`sentinel_trust::stop`). Kept
    /// for good: a revoked key never becomes trusted again on this device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped_keys: Vec<String>,
    /// Tags of the enrollment secrets this device held for an institution when its stop
    /// notice arrived ([`secret_tag`]: a keyed hash, not the secret). Safe codes made from
    /// those secrets are refused for good; enrolling again gives a new secret.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped_secrets: Vec<String>,
    /// Workforce edition: the highest company directory serial accepted per tenant.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub directory_serials: std::collections::BTreeMap<String, u64>,
    /// Workforce edition: key ids revoked by directory emergency stops.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directory_stopped: Vec<String>,
    /// Workforce edition: the risk signal state (kinds and times only, no content), so a
    /// restart of the app does not clear a high signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staff_risk: Option<crate::staff_risk::StaffRisk>,
}

/// A tag for an enrollment secret that reveals nothing about it: HMAC of a fixed label
/// under the secret.
pub fn secret_tag(k: &[u8; 32]) -> String {
    hex::encode(sentinel_trust::hmac256(k, &[b"sentinel-stopped-secret/v1"]))
}

/// Most key ids kept from stop notices (each notice names at most 16).
const STOPPED_KEYS_KEPT: usize = 1024;

pub const DURABLE_FORMAT: u32 = 1;

/// Start-up registry check that fails safe instead of failing off. A release that is only
/// expired (signature, serial and structure all good) is still loaded, so a phone that
/// restarts while the Sentinel service is unreachable keeps every on-device protection;
/// while it is expired the engine grants no proof from it (`analyze`), so contacts are
/// warned about rather than vouched for. Any other refusal still stops the start.
fn verify_at_start(
    root: &HybridPublic,
    registry: &SignedRegistry,
    now: u64,
    last_serial: Option<u64>,
) -> Result<Registry, Reason> {
    match registry.verify(root, now, last_serial) {
        Err(Reason::Expired) => registry.verify(root, registry.body.expires_at.saturating_sub(1), last_serial),
        r => r,
    }
}

impl Sentinel {
    /// `root` is the pinned registry root. The device receipt key is created here; the
    /// platform layer stores it in the OS key store.
    pub fn new(root: HybridPublic, registry: &SignedRegistry, now: u64, mode: Mode) -> Result<Self, EngineError> {
        let reg = verify_at_start(&root, registry, now, None).map_err(EngineError::Registry)?;
        Self::with_registry(root, reg, mode)
    }

    /// True once the registry this engine runs on has passed its expiry (a newer release
    /// could not be fetched). Protection keeps running, but nothing counts as proof: see
    /// [`verify_at_start`] and docs/RESILIENCE.md. Apps show "institution list out of date".
    pub fn registry_expired(&self, now: u64) -> bool {
        now >= self.registry.body().expires_at
    }

    /// Start with the state saved before a restart. A registry older than the newest one
    /// this device has accepted is refused (`Stale`), so a rollback cannot slip in at
    /// start-up; pass nonces seen in the current or previous epoch stay refused.
    pub fn resume(
        root: HybridPublic,
        registry: &SignedRegistry,
        saved: &Durable,
        now: u64,
        mode: Mode,
    ) -> Result<Self, EngineError> {
        if saved.format != DURABLE_FORMAT {
            return Err(EngineError::Registry(Reason::Malformed));
        }
        let reg = verify_at_start(&root, registry, now, Some(saved.registry_serial)).map_err(EngineError::Registry)?;
        let s = Self::with_registry(root, reg, mode)?;
        Ok(s.restore(saved, now))
    }

    /// Start on a federated registry (2 of 3 signers, transparency log, witnesses), from the
    /// bundle saved before a restart or a newer one. The checkpoint and serial the device
    /// accepted before are enforced, so a restart cannot roll the device back or onto a fork.
    pub fn resume_federated(
        root: HybridPublic,
        policy: sentinel_trust::transparency::FederationPolicy,
        bundle: &sentinel_trust::transparency::Bundle,
        saved: Option<&Durable>,
        now: u64,
        mode: Mode,
    ) -> Result<Self, EngineError> {
        if saved.is_some_and(|d| d.format != DURABLE_FORMAT) || !policy.well_formed() {
            return Err(EngineError::Registry(Reason::Malformed));
        }
        let prior = sentinel_trust::transparency::Accepted {
            serial: saved.map(|d| d.registry_serial),
            checkpoint: saved.and_then(|d| d.checkpoint.clone()),
        };
        // Same rule as `verify_at_start`: a bundle that has only expired still starts the
        // engine offline, and `registry_expired` then turns proofs into warnings.
        let (reg, kept) = match bundle.verify(&policy, now, &prior) {
            Err(Reason::Expired) => {
                bundle.verify(&policy, bundle.federated.release.body.expires_at.saturating_sub(1), &prior)
            }
            r => r,
        }
        .map_err(EngineError::Registry)?;
        let mut s = Self::with_registry(root, reg, mode)?;
        s.federation = Some(policy);
        s.checkpoint = kept.checkpoint;
        Ok(match saved {
            Some(d) => s.restore(d, now),
            None => s,
        })
    }

    /// Pin the federation policy built into the app; from then on registry updates must come
    /// as federated bundles ([`Self::update_registry_federated`]).
    pub fn set_federation_policy(
        &mut self,
        policy: sentinel_trust::transparency::FederationPolicy,
    ) -> Result<(), Reason> {
        if !policy.well_formed() {
            return Err(Reason::Malformed);
        }
        self.federation = Some(policy);
        Ok(())
    }

    /// Replace the registry with a newer federated release, checked offline: quorum of
    /// signers, inclusion in a witnessed log checkpoint that extends the one this device
    /// accepted, then the usual time and serial checks.
    pub fn update_registry_federated(
        &mut self,
        bundle: &sentinel_trust::transparency::Bundle,
        now: u64,
    ) -> Result<(), Reason> {
        let policy = self.federation.as_ref().ok_or(Reason::UnknownSigner)?;
        let prior = sentinel_trust::transparency::Accepted {
            serial: Some(self.registry.serial()),
            checkpoint: self.checkpoint.clone(),
        };
        let (reg, kept) = bundle.verify(policy, now, &prior)?;
        self.registry = reg;
        self.registry.revoke_locally(&self.stopped_keys);
        self.checkpoint = kept.checkpoint;
        Ok(())
    }

    /// The last accepted checkpoint's log size (None on a single-root registry).
    pub fn log_size(&self) -> Option<u64> {
        self.checkpoint.as_ref().map(|c| c.size)
    }

    fn restore(mut self, saved: &Durable, now: u64) -> Self {
        let s = &mut self;
        let epoch = sentinel_trust::pass::epoch_of(now);
        s.advisory_serial = saved.advisory_serial;
        s.stopped_keys = saved.stopped_keys.iter().take(STOPPED_KEYS_KEPT).cloned().collect();
        s.registry.revoke_locally(&s.stopped_keys);
        s.stopped_secrets = saved.stopped_secrets.iter().take(STOPPED_KEYS_KEPT).cloned().collect();
        s.directory_serials = saved.directory_serials.clone();
        s.directory_stopped = saved.directory_stopped.iter().take(STOPPED_KEYS_KEPT).cloned().collect();
        s.staff_risk = saved.staff_risk.clone().unwrap_or_default();
        s.pass_seen = saved.pass_seen.iter().filter(|(_, e)| **e + 1 >= epoch).map(|(n, e)| (n.clone(), *e)).collect();
        if s.checkpoint.is_none() {
            s.checkpoint = saved.checkpoint.clone();
        }
        self
    }

    /// The state to save (see [`Durable`]).
    pub fn durable(&self) -> Durable {
        Durable {
            format: DURABLE_FORMAT,
            registry_serial: self.registry.serial(),
            checkpoint: self.checkpoint.clone(),
            advisory_serial: self.advisory_serial,
            stopped_keys: self.stopped_keys.clone(),
            stopped_secrets: self.stopped_secrets.clone(),
            directory_serials: self.directory_serials.clone(),
            directory_stopped: self.directory_stopped.clone(),
            staff_risk: (self.staff_risk != Default::default()).then(|| self.staff_risk.clone()),
            pass_seen: self.pass_seen.iter().map(|(n, e)| (n.clone(), *e)).collect(),
        }
    }

    fn with_registry(root: HybridPublic, reg: Registry, mode: Mode) -> Result<Self, EngineError> {
        Ok(Self {
            root,
            registry: reg,
            federation: None,
            checkpoint: None,
            gate: Gate::shared(),
            chain: Chain::new().map_err(|e| EngineError::Gate(GateError::Poisoned(e)))?,
            enrollments: HashMap::new(),
            beacons: HashMap::new(),
            pass_seen: HashMap::new(),
            device_key: KeyPair::generate(),
            receipts: VecDeque::new(),
            shop_intel: None,
            signals: crate::signal::Tracker::default(),
            advisories: Vec::new(),
            advisory_serial: None,
            stopped_keys: Vec::new(),
            stopped_secrets: Vec::new(),
            mode,
            silence_reported_calls: false,
            directories: Vec::new(),
            directory_serials: Default::default(),
            directory_stopped: Vec::new(),
            staff_risk: Default::default(),
        })
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }
    pub fn device_key(&self) -> &PublicKey {
        &self.device_key.public
    }
    pub fn receipts(&self) -> impl Iterator<Item = &SignedReceipt> {
        self.receipts.iter()
    }
    pub fn chain_len(&self) -> usize {
        self.chain.len()
    }
    /// Chain tokens held now. Test builds only (`reviewer-test`); see `Chain::held_tokens`.
    #[cfg(feature = "reviewer-test")]
    pub fn held_tokens(&self) -> Vec<crate::chain::Token> {
        self.chain.held_tokens()
    }
    pub fn shreds(&self) -> (u64, u64) {
        (self.chain.shred_ok, self.chain.shred_failed)
    }

    /// Replace the registry with a newer signed one (rollback refused).
    pub fn update_registry(&mut self, s: &SignedRegistry, now: u64) -> Result<(), Reason> {
        // once federated, the single root alone can no longer change the registry
        if self.federation.is_some() {
            return Err(Reason::Quorum);
        }
        self.registry = s.verify(&self.root, now, Some(self.registry.serial()))?;
        self.registry.revoke_locally(&self.stopped_keys);
        Ok(())
    }

    /// Workforce edition: load or replace a company directory. It must verify against the pin
    /// device management gave (tenant, directory key, optional institution) and the current
    /// public registry, and its serial may not be lower than one already accepted for that
    /// tenant. Keys revoked by earlier directory stops stay revoked.
    pub fn load_directory(
        &mut self,
        signed: &sentinel_trust::directory::SignedDirectory,
        pin: &sentinel_trust::directory::DirectoryPin,
        now: u64,
    ) -> Result<(), Reason> {
        let last = self.directory_serials.get(&pin.tenant).copied();
        let mut d = signed.verify(pin, &self.registry, now, last)?;
        d.revoke_locally(&self.directory_stopped);
        self.directory_serials.insert(d.tenant().to_string(), d.serial());
        self.directories.retain(|x| x.tenant() != d.tenant());
        self.directories.push(d);
        Ok(())
    }

    /// Workforce edition: apply a directory emergency stop to the directory of its tenant.
    /// The revoked key ids are kept with the durable state.
    pub fn apply_directory_stop(
        &mut self,
        stop: &sentinel_trust::directory::SignedDirectoryStop,
    ) -> Result<usize, Reason> {
        let d =
            self.directories.iter_mut().find(|d| d.tenant() == stop.stop.tenant).ok_or(Reason::UnknownInstitution)?;
        let added = d.apply_stop(stop)?;
        for id in &added {
            if !self.directory_stopped.contains(id) && self.directory_stopped.len() < STOPPED_KEYS_KEPT {
                self.directory_stopped.push(id.clone());
            }
        }
        Ok(added.len())
    }

    /// Company directories loaded (tenant, company, serial).
    pub fn directories(&self) -> Vec<(String, String, u64)> {
        self.directories.iter().map(|d| (d.tenant().to_string(), d.company().to_string(), d.serial())).collect()
    }

    /// Store the pairwise secret set up when the user enrolled with an institution.
    pub fn enroll(&mut self, institution: &str, secret: [u8; 32]) -> Result<(), Reason> {
        self.registry.get(institution).ok_or(Reason::UnknownInstitution)?;
        self.enrollments.insert(institution.into(), Zeroizing::new(secret));
        Ok(())
    }

    /// Enroll from a link that came from outside the app (tapped, scanned or pasted): it must
    /// be signed by the institution and current (`beacon::verify_enrollment_link`, F-19).
    pub fn enroll_from_link(&mut self, uri: &str, now: u64) -> Result<String, Reason> {
        let (inst, secret) = crate::beacon::verify_enrollment_link(uri, &self.registry, now)?;
        self.enroll(&inst, secret)?;
        Ok(inst)
    }

    /// Forget the pairwise secret for an institution (the user unenrolled). Verify caller
    /// then answers NOT ENROLLED for it. Returns false if there was none.
    pub fn unenroll(&mut self, institution: &str) -> bool {
        self.enrollments.remove(institution).is_some()
    }

    /// Institutions this device is enrolled with.
    pub fn enrolled(&self) -> Vec<String> {
        let mut v: Vec<String> = self.enrollments.keys().cloned().collect();
        v.sort();
        v
    }

    /// A beacon fetched through the relay. Refused unless signed by a listed key that is not
    /// revoked, and within the size and time limits. A refused beacon also drops the one held
    /// for that institution, so verification shows unavailable at once rather than trusting
    /// an older filter from a key that may be stolen.
    pub fn add_beacon(&mut self, b: &SignedBeacon) -> Result<(), Reason> {
        match b.verify(&self.registry) {
            Ok(v) => {
                self.beacons.insert(v.institution.clone(), v);
                Ok(())
            }
            Err(e) => {
                if self.registry.get(&b.body.institution).is_some() {
                    self.beacons.remove(&b.body.institution);
                }
                Err(e)
            }
        }
    }

    /// An emergency stop notice (served in place of the institution's beacon after a breach).
    /// Verified against the registry; the keys it names are revoked on this device for good,
    /// and the institution's beacon is dropped, so nothing it signed confirms a call or proves
    /// a sender. Returns the institution.
    pub fn apply_stop(&mut self, s: &sentinel_trust::stop::SignedStop) -> Result<String, Reason> {
        let ids = s.verify(&self.registry)?.to_vec();
        for id in ids {
            if !self.stopped_keys.contains(&id) && self.stopped_keys.len() < STOPPED_KEYS_KEPT {
                self.stopped_keys.push(id);
            }
        }
        self.registry.revoke_locally(&self.stopped_keys);
        // the member secrets may have left with the key: codes from this one never count again
        if let Some(k) = self.enrollments.get(&s.stop.institution) {
            let tag = secret_tag(k);
            if !self.stopped_secrets.contains(&tag) && self.stopped_secrets.len() < STOPPED_KEYS_KEPT {
                self.stopped_secrets.push(tag);
            }
        }
        self.beacons.remove(&s.stop.institution);
        Ok(s.stop.institution.clone())
    }

    /// Key ids revoked by emergency stop notices on this device.
    pub fn stopped_keys(&self) -> &[String] {
        &self.stopped_keys
    }

    /// Two-way safe code ([`crate::safecode`]): is the code the caller read out this
    /// member's code from `institution` right now? Answers `Stopped` (shown as cannot
    /// confirm) when this enrollment secret was held as an emergency stop notice for the
    /// institution arrived, since member secrets may have been taken in the breach. It stays
    /// stopped after the institution recovers, until the member enrolls again (new secret).
    pub fn check_safe_code(&self, institution: &str, entered: &str, now: u64) -> SafeCodeCheck {
        if self.registry.get(institution).is_none() {
            return SafeCodeCheck::UnknownInstitution;
        }
        let Some(k) = self.enrollments.get(institution) else { return SafeCodeCheck::NotEnrolled };
        if self.stopped_secrets.contains(&secret_tag(k)) {
            return SafeCodeCheck::Stopped;
        }
        if crate::safecode::digits(entered).is_none() {
            return SafeCodeCheck::NotACode;
        }
        if crate::safecode::matches(k, institution, entered, now) {
            SafeCodeCheck::Match
        } else {
            SafeCodeCheck::NoMatch
        }
    }

    /// A member alert for the institution's fraud team ([`crate::ask`]), made with this
    /// device's enrollment secret. `None` if the device is not enrolled with it.
    pub fn ask_request(
        &self,
        institution: &str,
        kind: crate::ask::AskKind,
        now: u64,
    ) -> Option<crate::ask::AskRequest> {
        self.enrollments.get(institution).map(|k| crate::ask::make(k, institution, kind, now))
    }

    /// Caller verification ([`crate::member_verify`]): the registration of this device's key
    /// with an institution it is enrolled with. `None` if not enrolled.
    pub fn member_key_request(
        &self,
        institution: &str,
        key: &sentinel_trust::sig::PublicKey,
        hardware: bool,
        now: u64,
    ) -> Option<crate::member_verify::KeyRegistration> {
        self.enrollments.get(institution).map(|k| crate::member_verify::register(k, institution, key, hardware, now))
    }

    /// Caller verification: the answer body for the device key to sign. `None` if not
    /// enrolled or the code is not six digits.
    pub fn member_answer_body(
        &self,
        institution: &str,
        code: &str,
        decision: crate::member_verify::Decision,
        key_id: &str,
        now: u64,
    ) -> Option<crate::member_verify::AnswerBody> {
        if !crate::member_verify::six_digits(code) {
            return None;
        }
        self.enrollments
            .get(institution)
            .map(|k| crate::member_verify::body(k, institution, code, decision, key_id, now))
    }

    /// Caller verification: add the enrollment-secret proof to a signed body.
    pub fn member_answer_seal(
        &self,
        body: crate::member_verify::AnswerBody,
        sig_hex: String,
    ) -> Option<crate::member_verify::Answer> {
        let k = self.enrollments.get(&body.institution)?;
        Some(crate::member_verify::seal(k, body, sig_hex))
    }

    /// Panic help: the verified way to reach each institution, the ones this device is
    /// enrolled with first, then by name.
    pub fn panic_routes(&self) -> Vec<PanicRoute> {
        let mut v: Vec<PanicRoute> = self
            .registry
            .institutions()
            .iter()
            .map(|i| PanicRoute {
                id: i.id.clone(),
                name: i.name.clone(),
                phone: i.safe_route.phone.clone(),
                url: i.safe_route.url.clone(),
                enrolled: self.enrollments.contains_key(&i.id),
            })
            .collect();
        v.sort_by(|a, b| b.enrolled.cmp(&a.enrolled).then_with(|| a.name.cmp(&b.name)));
        v
    }

    /// Score one window of call audio (16-bit PCM, 16 kHz, mono, little-endian; 1 to 6
    /// seconds) for a synthetic voice. The audio is inspected inside the erasure gate and
    /// erased, like a message; only the score leaves. Nothing is added to the chain.
    pub fn check_voice(&mut self, pcm16: Vec<u8>) -> Result<VoiceOutcome, EngineError> {
        let settled = self.gate.inspect(pcm16, |b| crate::voice::score_pcm16(b).map(f64::to_bits))?;
        let score = settled.value.map(f64::from_bits);
        let receipt = self.sign_receipt(settled.report);
        Ok(VoiceOutcome {
            score,
            synthetic: score.is_some_and(|s| s >= crate::voice::THRESHOLD),
            threshold: crate::voice::THRESHOLD,
            receipt,
        })
    }

    /// Refuse an item too big for the locked arena before it is inspected, so it is held
    /// rather than spilling to unlocked memory (which would poison the gate). The caller's
    /// buffer is zeroized either way.
    fn fits(&self, mut raw: Vec<u8>) -> Result<Vec<u8>, EngineError> {
        let limit = max_item_bytes(self.gate.arena_bytes());
        if raw.len() > limit {
            let bytes = raw.len();
            zeroize::Zeroize::zeroize(&mut raw);
            return Err(EngineError::TooLarge { bytes, limit });
        }
        Ok(raw)
    }

    /// The largest item this device can check (JSON bytes).
    pub fn max_item_bytes(&self) -> usize {
        max_item_bytes(self.gate.arena_bytes())
    }

    fn sign_receipt(&mut self, report: ErasureReport) -> SignedReceipt {
        let sig = self.device_key.sign(SignedReceipt::message(&report));
        let r = SignedReceipt { report, device_key: self.device_key.public.clone(), sig };
        if self.receipts.len() == RECEIPTS_KEPT {
            self.receipts.pop_front();
        }
        self.receipts.push_back(r.clone());
        r
    }

    /// Load signed threat advisories (replaces the ones in force). Returns how many apply.
    pub fn set_advisories(&mut self, signed: &crate::advisory::SignedAdvisories, now: u64) -> Result<usize, Reason> {
        let list = signed.verify(&self.registry, now, self.advisory_serial)?;
        self.advisory_serial = Some(signed.body.serial);
        self.advisories = list;
        Ok(self.advisories.iter().filter(|a| a.from <= now && now < a.until).count())
    }

    /// Load the published list of stores reported by enough independent users.
    pub fn set_shop_intel(&mut self, key: [u8; 32], fingerprints: impl IntoIterator<Item = String>) {
        self.set_shop_lists(key, fingerprints, std::iter::empty());
    }

    /// Reported stores and the lookalike watch list, both as keyed fingerprints.
    pub fn set_shop_lists(
        &mut self,
        key: [u8; 32],
        reported: impl IntoIterator<Item = String>,
        watch: impl IntoIterator<Item = String>,
    ) {
        self.shop_intel = Some((key, reported.into_iter().collect(), watch.into_iter().collect()));
    }

    /// Shop Check: score a store page ([`crate::shop::PageFacts`] as JSON) inside the gate.
    pub fn check_shop(&mut self, raw: Vec<u8>, now: u64) -> Result<ShopOutcome, EngineError> {
        let raw = self.fits(raw)?;
        let intel = &self.shop_intel;
        let settled = self.gate.inspect(raw, |bytes| {
            let reported = |site: &str| {
                intel.as_ref().is_some_and(|(k, set, _)| set.contains(&crate::shop::intel_fingerprint(k, site)))
            };
            let watched = |site: &str| {
                intel.as_ref().is_some_and(|(k, _, w)| w.contains(&crate::shop::intel_fingerprint(k, site)))
            };
            match serde_json::from_slice::<crate::shop::PageFacts>(bytes) {
                Ok(p) => Some(crate::shop::analyze_with(&p, &reported, &watched)),
                Err(_) => None,
            }
        })?;
        let receipt = self.sign_receipt(settled.report);
        let mut verdict = settled.value.ok_or(EngineError::Registry(Reason::Malformed))?;
        let mut advisory = None;
        if let Some(a) =
            verdict.brand_site.as_deref().and_then(|b| crate::advisory::for_brand(&self.advisories, b, now))
        {
            if verdict.level == crate::shop::ShopLevel::Caution {
                verdict.level = crate::shop::ShopLevel::Danger;
                verdict.headline = format!("Likely a fake store. {}", verdict.headline);
            }
            advisory = Some(a.reason.clone());
        }
        Ok(ShopOutcome { verdict, advisory, receipt })
    }

    /// S1 to S8 for one incoming item. `raw` is the item as JSON ([`Communication`]); the
    /// caller's buffer is zeroized.
    pub fn receive(&mut self, raw: Vec<u8>, now: u64) -> Result<Outcome, EngineError> {
        let raw = self.fits(raw)?;
        self.chain.rotate(now);
        let pass_epoch = sentinel_trust::pass::epoch_of(now);
        self.pass_seen.retain(|_, e| *e + 1 >= pass_epoch);

        let registry = &self.registry;
        let chain = &self.chain;
        let enrollments = &self.enrollments;
        let beacons = &self.beacons;
        let seen: HashSet<String> = self.pass_seen.keys().cloned().collect();
        let intel = self.shop_intel.as_ref();
        let dirs = &self.directories;
        let settled = self
            .gate
            .inspect(raw, |bytes| analyze(bytes, registry, chain, enrollments, beacons, &seen, intel, dirs, now))?;
        let a = settled.value;
        let receipt = self.sign_receipt(settled.report);

        let Some(channel) = a.channel.filter(|_| a.readable) else {
            return Ok(Outcome {
                decision: Decision::Hold,
                tier: Tier::NoClaim,
                institution: None,
                claim_basis: vec![],
                proofs: vec![],
                contradictions: vec![],
                cautions: vec![],
                pass_refusal: None,
                beacon: None,
                stages: vec![],
                chain: ChainView {
                    events: 0,
                    channels: 0,
                    stages: vec![],
                    worst_tier: Tier::NoClaim,
                    risk: Risk::None,
                },
                safe_route: None,
                guardian_alert: false,
                model_flag: false,
                advisory: None,
                reported_sender: false,
                agent: None,
                staff: None,
                receipt,
            });
        };
        if let Some((e, n)) = &a.pass_nonce {
            self.pass_seen.insert(n.clone(), *e);
        }
        let delta = a.delta.clone().unwrap_or(Delta { tier: Tier::NoClaim, contradictions: vec![], cautions: vec![] });
        let view = self.chain.view(now, &a.tokens, channel, a.stages, delta.tier);
        self.chain.record(now, a.tokens.clone(), channel, a.stages, delta.tier);

        let mut decision = decide(self.mode, channel, delta.tier, view.risk, a.stages, a.model_score);
        // A contradicted claim with nothing to act on and no other sign ("Lakeside Pay:
        // you received $40 from Jordan" from an unknown number): warn, do not hold.
        if decision == Decision::Quarantine
            && self.mode == Mode::Balanced
            && !a.actionable
            && view.risk < Risk::High
            && !a.model_score.is_some_and(crate::model::likely_scam)
        {
            decision = Decision::Warn;
        }
        let advisory =
            a.claim.as_ref().and_then(|c| crate::advisory::for_institution(&self.advisories, &c.institution, now));
        if let Some(adv) = advisory {
            let call = matches!(channel, Channel::Call | Channel::Voip);
            decision = crate::advisory::tighten(decision, adv, delta.tier, call, a.stages);
        }
        let advisory = advisory.filter(|_| delta.tier != Tier::Proven).map(|a| a.reason.clone());
        // a number many people reported: at least a warning, never for a proven sender
        let reported_sender = a.reported_sender && delta.tier != Tier::Proven;
        if reported_sender && matches!(decision, Decision::Deliver) {
            decision = Decision::Warn;
        }
        // asked to sideload an app or hand over accessibility or the screen: at least a
        // warning, never for a proven sender (threat desk 2026-12-17)
        if a.device_takeover && delta.tier != Tier::Proven && matches!(decision, Decision::Deliver) {
            decision = Decision::Warn;
        }
        // Change order 7: the member chose to silence calls from reported numbers. Silenced,
        // never rejected: the call still reaches the call log and voicemail.
        if reported_sender
            && self.silence_reported_calls
            && matches!(channel, Channel::Call | Channel::Voip)
            && decision == Decision::Warn
        {
            decision = Decision::Silence;
        }
        let inst = a.claim.as_ref().and_then(|c| self.registry.get(&c.institution));
        let agent = match (delta.tier, inst, &a.agent) {
            (Tier::Proven, Some(i), Some(id)) => i.agents.iter().find(|x| &x.id == id).map(|x| x.label.clone()),
            _ => None,
        };
        let safe_route = match delta.tier {
            Tier::Contradicted | Tier::Unproven => inst.map(|i| i.safe_route.clone()),
            _ => None,
        };
        // Workforce edition: a contradicted directory claim, or any bank-detail change, is at
        // least a warning. A verified directory contact never relaxes the institution check.
        let staff = a.staff.clone();
        if let Some(sc) = &staff {
            use crate::workforce::{StaffReason, StaffTier};
            let warn = sc.tier == StaffTier::Contradicted || sc.reasons.contains(&StaffReason::BankDetailChange);
            if warn && decision == Decision::Deliver {
                decision = Decision::Warn;
            }
            if sc.tier == StaffTier::Contradicted
                && self.mode == Mode::Fortress
                && matches!(decision, Decision::Warn | Decision::Silence)
            {
                decision = Decision::Quarantine;
            }
        }
        // Workforce edition (W11): a contradicted item raises the staff risk signal. Only on
        // a phone with a company directory; nothing about the item is kept, only the time.
        if !self.directories.is_empty()
            && (delta.tier == Tier::Contradicted
                || staff.as_ref().is_some_and(|sc| sc.tier == crate::workforce::StaffTier::Contradicted))
        {
            self.staff_risk.on(crate::staff_risk::Event::Contradicted, now);
        }
        let out = Outcome {
            decision,
            tier: delta.tier,
            institution: inst.map(|i| i.name.clone()),
            claim_basis: a.claim.as_ref().map(|c| c.basis.clone()).unwrap_or_default(),
            proofs: a.proofs.iter().map(|p| p.kind).collect(),
            contradictions: delta.contradictions,
            cautions: delta.cautions,
            pass_refusal: a.pass_refusal,
            beacon: a.beacon,
            stages: stage::from_bits(a.stages),
            guardian_alert: view.risk == Risk::High && view.stages.contains(&Stage::Ask),
            model_flag: a.model_score.is_some_and(crate::model::likely_scam),
            advisory,
            reported_sender,
            agent,
            staff,
            chain: view,
            safe_route,
            receipt,
        };
        self.signals.on_item(&out, now);
        Ok(out)
    }

    /// S7: a risky action the user is about to take (open a link, call a number, pay,
    /// share a code).
    pub fn check_action(&mut self, action: &Action, now: u64) -> Result<ActionOutcome, EngineError> {
        self.chain.rotate(now);
        let raw = self.fits(to_json_unmoved(action, action.target.len()))?;
        let registry = &self.registry;
        let chain = &self.chain;
        let kind = action.kind;
        let settled = self.gate.inspect(raw, |bytes| analyze_action(bytes, kind, registry, chain, now))?;
        let (a, inst_tokens) = settled.value;
        let receipt = self.sign_receipt(settled.report);
        let channel = match kind {
            ActionKind::CallNumber => Channel::Call,
            _ => Channel::Link,
        };
        let tier = a.delta.as_ref().map(|d| d.tier).unwrap_or(Tier::NoClaim);
        let view = self.chain.view(now, &a.tokens, channel, a.stages, tier);

        // the institution: claimed by the target itself, else found in the linked chain
        let mut inst_id = a.claim.as_ref().map(|c| c.institution.clone());
        if inst_id.is_none() {
            inst_id = self.chain_institution(now, &a.tokens, &inst_tokens);
        }
        let intervention = if a.owned_target {
            Intervention::Allow
        } else {
            match view.risk {
                Risk::High => Intervention::Hold,
                Risk::Medium => Intervention::Warn,
                _ if tier == Tier::Contradicted => Intervention::Warn,
                _ => Intervention::Allow,
            }
        };
        self.chain.record(now, a.tokens.clone(), channel, a.stages, tier);
        let inst = inst_id.as_deref().and_then(|i| self.registry.get(i));
        let out = ActionOutcome {
            intervention,
            tier,
            guardian_alert: intervention == Intervention::Hold,
            chain: view,
            institution: inst.map(|i| i.name.clone()),
            safe_route: if intervention == Intervention::Allow { None } else { inst.map(|i| i.safe_route.clone()) },
            receipt,
        };
        self.signals.on_action(&out, now);
        Ok(out)
    }

    /// Sentinel Signal ([`crate::signal`]): a signed statement for `audience` (an institution
    /// this device is enrolled with) answering its payment request `request_nonce`. `None` if
    /// not enrolled with it or the nonce is not 8 to 64 bytes of hex.
    pub fn signal(&self, audience: &str, request_nonce: &str, now: u64) -> Option<crate::signal::Signal> {
        let k = self.enrollments.get(audience)?;
        crate::signal::make(k, audience, request_nonce, &self.signals, now)
    }

    /// The Sentinel Signal level now and its category (what [`Self::signal`] would say).
    pub fn signal_level(&self, now: u64) -> (crate::signal::Level, Option<crate::signal::Category>) {
        self.signals.current(now)
    }

    /// The member sent a member alert (raises the Sentinel Signal).
    pub fn note_member_alert(&mut self, now: u64) {
        self.signals.on_member_alert(now);
    }

    /// The platform saw a remote-access tool running during a call (raises the Signal).
    pub fn note_remote_access_during_call(&mut self, now: u64) {
        self.signals.on_remote_access_during_call(now);
        self.staff_risk.on(crate::staff_risk::Event::RemoteAccessActive, now);
    }

    /// Workforce edition (W11): report an event to the staff risk signal.
    pub fn staff_risk_event(&mut self, e: crate::staff_risk::Event, now: u64) {
        self.staff_risk.on(e, now);
    }

    /// Workforce edition (W11): the staff risk signal (level and category only).
    pub fn staff_risk(&self) -> &crate::staff_risk::StaffRisk {
        &self.staff_risk
    }

    /// Workforce edition (W9): an appeal of one alert from the employee's own record.
    #[allow(clippy::too_many_arguments)]
    pub fn staff_risk_appeal(
        &self,
        about_issued_at: u64,
        reason: sentinel_trust::devicekey::AppealReason,
        tenant: &str,
        user: &str,
        device_key: &str,
        audience: &str,
        nonce_hex: &str,
        now: u64,
    ) -> Option<sentinel_trust::devicekey::Statement> {
        self.staff_risk.appeal(about_issued_at, reason, tenant, user, device_key, audience, nonce_hex, now)
    }

    /// Workforce edition (W11): build the next risk claim for the device key to sign.
    pub fn staff_risk_claim(
        &mut self,
        tenant: &str,
        user: &str,
        device_key: &str,
        audience: &str,
        nonce_hex: &str,
        now: u64,
    ) -> sentinel_trust::devicekey::Statement {
        self.staff_risk.claim(tenant, user, device_key, audience, nonce_hex, now)
    }

    /// Which registry institution's token appears in the events linked to these tokens.
    fn chain_institution(&self, now: u64, tokens: &Tokens, inst_tokens: &[(String, Tokens)]) -> Option<String> {
        let linked = self.chain.linked_tokens(now, tokens);
        inst_tokens
            .iter()
            .find(|(_, t)| t.current.iter().chain(t.previous.iter()).any(|x| linked.contains(x)))
            .map(|(id, _)| id.clone())
    }
}

/// A single item with no claim still earns a warning when it carries the scam pattern on
/// its own: an ask (payment, gift card, code, login) together with pressure or a pretext.
fn scam_pattern(stages: u8) -> bool {
    let has = |s: Stage| stages & s.bit() != 0;
    has(Stage::Ask) && (has(Stage::Pressure) || has(Stage::Pretext))
}

fn decide(mode: Mode, channel: Channel, tier: Tier, risk: Risk, stages: u8, model_score: Option<f32>) -> Decision {
    let call = matches!(channel, Channel::Call | Channel::Voip);
    let d = match (mode, tier) {
        (_, Tier::Proven) => Decision::DeliverVerified,
        (Mode::Fortress, Tier::Contradicted) if call => Decision::Block,
        (Mode::Balanced, Tier::Contradicted) if call => Decision::Warn,
        (_, Tier::Contradicted) => Decision::Quarantine,
        (Mode::Fortress, _) => Decision::Silence,
        (Mode::Balanced, Tier::Unproven) => Decision::Warn,
        (Mode::Balanced, Tier::NoClaim) => Decision::Deliver,
    };
    let model_flag = model_score.is_some_and(crate::model::likely_scam);
    if d == Decision::Deliver && (risk >= Risk::High || scam_pattern(stages) || model_flag) {
        Decision::Warn
    } else {
        d
    }
}

/// A name in the text alone, with nothing to act on (no link, no number to call, no
/// pretext, pressure or ask, no account alert), is a mention ("I'm at Harbor Financial"),
/// not a claim to be the institution.
fn is_mention(cl: &Claim, c: &Communication, stages: u8) -> bool {
    let only_name = cl.basis.iter().all(|b| *b == ClaimBasis::NameInText);
    let actionable = [Stage::Pretext, Stage::Pressure, Stage::Ask].iter().any(|s| stages & s.bit() != 0);
    // a caller presenting as the institution (caller name, or the name the caller gave
    // in Verify caller) is a claim, not a mention
    let caller_named = c.channel == Channel::Call && !c.display_name.trim().is_empty();
    // checked last: it reads the words again, so only for what is otherwise a mention
    // (threat desk 2026-12-18, the vishing kit's reply-bait alerts)
    only_name
        && !actionable
        && !caller_named
        && link_hosts(&c.body).is_empty()
        && phone_numbers(&c.body).is_empty()
        && !stage::account_alert(c)
}

fn entities(c: &Communication, claim: Option<&Claim>) -> Vec<(EntityKind, String)> {
    let mut e = Vec::new();
    if let Some(cl) = claim {
        e.push((EntityKind::Institution, cl.institution.clone()));
    }
    if c.from_is_number() {
        e.push((EntityKind::Number, sentinel_trust::registry::normalize_number(&c.from)));
    } else if let Some(d) = c.from_domain() {
        e.push((EntityKind::Domain, d));
    }
    for n in phone_numbers(&c.body) {
        e.push((EntityKind::Number, n));
    }
    for h in link_hosts(&c.body) {
        e.push((EntityKind::Domain, h));
    }
    // Chain linking uses at most MAX_CHAIN_ENTITIES per item (sender and claim first).
    // A text stuffed with unique links or numbers otherwise needed 36 locked bytes per
    // byte and a token per entry in the stored chain (finding F-9). Every link is still
    // checked for the verdict; only chain linking is capped.
    e.truncate(MAX_CHAIN_ENTITIES);
    e
}

/// Most entities (sender, claimed institution, numbers, link hosts) one item adds to the
/// scam chain.
pub const MAX_CHAIN_ENTITIES: usize = 16;

/// Runs inside the gate.
#[allow(clippy::too_many_arguments)]
fn analyze(
    bytes: &[u8],
    reg: &Registry,
    chain: &Chain,
    enrollments: &HashMap<String, Zeroizing<[u8; 32]>>,
    beacons: &HashMap<String, Beacon>,
    seen: &HashSet<String>,
    intel: Option<&ShopIntel>,
    dirs: &[sentinel_trust::directory::Directory],
    now: u64,
) -> Analysis {
    let Ok(c) = serde_json::from_slice::<Communication>(bytes) else {
        return Analysis {
            readable: false,
            staff: None,
            channel: None,
            claim: None,
            proofs: vec![],
            pass_nonce: None,
            pass_refusal: None,
            beacon: None,
            delta: None,
            stages: 0,
            actionable: true,
            model_score: None,
            tokens: Tokens::default(),
            owned_target: false,
            reported_sender: false,
            agent: None,
            device_takeover: false,
        };
    };
    let enrolled = |i: &str| enrollments.get(i).map(|k| **k);
    let names = reg
        .institutions()
        .iter()
        .flat_map(|i| std::iter::once(i.name.as_str()).chain(i.aliases.iter().map(String::as_str)));
    let (stage_bits, device_takeover) = stage::stages_and_takeover_masking(&c, names);
    let actionable = stage_bits != 0 || !link_hosts(&c.body).is_empty() || !phone_numbers(&c.body).is_empty();
    let model_score = match c.channel {
        Channel::Call | Channel::Voip => None,
        _ => Some(crate::model::score_of(&c.parts())),
    };
    let (mut proofs, nonce, pass_refusal) = origin::proven_identity(reg, &c, &enrolled, now, seen);
    // a mention is dropped only when nothing about the item speaks for the institution
    let carries_proof = c.evidence.sender_pass.is_some() || !proofs.is_empty();
    let claim = origin::asserted_identity(reg, &c)
        .filter(|cl| carries_proof || !(is_mention(cl, &c, stage_bits) || origin::named_as_a_service(reg, cl, &c)));

    // S5: ask the claimed institution, out of band, when the claim is not proven
    let mut beacon = None;
    let mut denied = false;
    let mut beacon_agent = None;
    if let Some(cl) = &claim {
        if !proofs.iter().any(|p| p.institution == cl.institution) {
            let origin_id = c.from_domain().unwrap_or_else(|| c.from.clone());
            let mut r = match (enrolled(&cl.institution), beacons.get(&cl.institution)) {
                (None, _) => BeaconResult::NotEnrolled,
                (Some(_), None) => BeaconResult::Unavailable,
                (Some(k), Some(b)) => b.check(&k, c.channel, &origin_id, now),
            };
            // a contact made by one of the institution's agents (revoked agents are skipped)
            if r == BeaconResult::NotConfirmed {
                if let (Some(k), Some(b)) = (enrolled(&cl.institution), beacons.get(&cl.institution)) {
                    for ag in reg.active_agents(&cl.institution) {
                        let on_channel = ag.channels.iter().any(|ch| ch == c.channel.as_str());
                        if on_channel
                            && b.check_agent(&k, c.channel, &origin_id, &ag.id, now) == BeaconResult::Confirmed
                        {
                            r = BeaconResult::Confirmed;
                            beacon_agent = Some(ag.id.clone());
                            break;
                        }
                    }
                }
            }
            match r {
                BeaconResult::Confirmed => {
                    proofs.push(Proof { institution: cl.institution.clone(), kind: ProofKind::ContactBeacon })
                }
                BeaconResult::NotConfirmed => denied = true,
                _ => {}
            }
            beacon = Some(r);
        }
    }
    // An expired registry may still list keys, numbers or domains that a newer release
    // (which this device could not fetch) revoked or removed, so nothing counts as proof:
    // the contact is warned about, never vouched for (fail safe, docs/RESILIENCE.md).
    if now >= reg.body().expires_at {
        proofs.clear();
        if beacon == Some(BeaconResult::Confirmed) {
            beacon = Some(BeaconResult::Unavailable);
        }
        beacon_agent = None;
    }
    let mut delta = origin::delta(reg, &c, claim.as_ref(), &proofs, denied, pass_refusal.is_some());
    // verified AI-agent contact (docs/AGENT-CONTACT.md)
    let agent = if proofs.iter().any(|p| p.kind == ProofKind::AgentPass) {
        c.evidence.sender_pass.as_ref().and_then(|p| p.body.agent.clone())
    } else {
        beacon_agent
    };
    if let Some(cl) = &claim {
        let text = format!("{} {} {}", c.display_name, c.subject, c.body);
        let listed = agent.as_ref().and_then(|id| reg.get(&cl.institution)?.agents.iter().find(|a| &a.id == id));
        if let Some(ag) = listed {
            if crate::agent::asks(&text).iter().any(|k| !ag.may_ask.contains(k)) {
                delta.contradictions.push(Contradiction::AgentOutOfScope);
                delta.tier = Tier::Contradicted;
            }
        } else if delta.tier != Tier::Proven
            && crate::agent::claims_agent(&text)
            && (stage_bits & Stage::Ask.bit() != 0 || !crate::agent::asks(&text).is_empty())
        {
            delta.contradictions.push(Contradiction::UnprovenAgentClaim);
            delta.tier = Tier::Contradicted;
        }
    }
    // S10 for senders: numbers on calls, VoIP and chat; numbers, short codes and sender IDs
    // on texts; exact addresses on email. Never a chat contact name, never a mail domain.
    let reported_sender = intel.is_some_and(|(key, reported, _)| {
        match c.channel {
            Channel::Call | Channel::Voip | Channel::Chat => crate::shop::number_fingerprint(key, &c.from),
            Channel::Sms => crate::shop::sms_sender_fingerprint(key, &c.from),
            Channel::Email => crate::shop::email_sender_fingerprint(key, &c.from),
            _ => None,
        }
        .is_some_and(|f| reported.contains(&f))
    });
    let tokens = chain.tokens(now, &entities(&c, claim.as_ref()));
    let staff = crate::workforce::check(dirs, &c);
    Analysis {
        readable: true,
        staff,
        channel: Some(c.channel),
        stages: stage_bits,
        actionable,
        model_score,
        claim,
        proofs,
        pass_nonce: nonce.map(|n| (sentinel_trust::pass::epoch_of(now), n)),
        pass_refusal,
        beacon,
        delta: Some(delta),
        tokens,
        owned_target: false,
        reported_sender,
        agent,
        device_takeover,
    }
}

/// Runs inside the gate. Returns the action's analysis and every registry institution's
/// token (so the institution behind a linked chain can be named without storing it).
fn analyze_action(
    bytes: &[u8],
    kind: ActionKind,
    reg: &Registry,
    chain: &Chain,
    now: u64,
) -> (Analysis, Vec<(String, Tokens)>) {
    let target = serde_json::from_slice::<Action>(bytes).map(|mut a| std::mem::take(&mut a.target)).unwrap_or_default();
    let channel = if kind == ActionKind::CallNumber { Channel::Call } else { Channel::Link };
    let c = Communication {
        channel,
        from: String::new(),
        to: String::new(),
        display_name: String::new(),
        subject: String::new(),
        body: target.clone(),
        evidence: Default::default(),
    };
    let claim = origin::asserted_identity(reg, &c);
    let mut ents = entities(&c, claim.as_ref());
    let owned_target = match kind {
        ActionKind::CallNumber => {
            let n = sentinel_trust::registry::normalize_number(&target);
            ents.push((EntityKind::Number, n.clone()));
            reg.by_number(&n).is_some()
        }
        _ => {
            let hosts = link_hosts(&target);
            !hosts.is_empty() && hosts.iter().all(|h| reg.by_domain(h).is_some())
        }
    };
    let delta = origin::delta(reg, &c, claim.as_ref(), &[], false, false);
    let stages = match kind {
        ActionKind::CallNumber => Stage::Contact.bit(),
        _ => Stage::Ask.bit(),
    };
    let tokens = chain.tokens(now, &ents);
    let inst_tokens = reg
        .institutions()
        .iter()
        .map(|i| (i.id.clone(), chain.tokens(now, &[(EntityKind::Institution, i.id.clone())])))
        .collect();
    let a = Analysis {
        readable: true,
        staff: None,
        channel: Some(channel),
        claim,
        proofs: vec![],
        pass_nonce: None,
        pass_refusal: None,
        beacon: None,
        delta: Some(delta),
        stages,
        actionable: true,
        model_score: None,
        tokens,
        owned_target,
        reported_sender: false,
        agent: None,
        device_takeover: false,
    };
    (a, inst_tokens)
}
