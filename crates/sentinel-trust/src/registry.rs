//! The signed institution registry (steps S2, S3 and S7).
//!
//! Each entry lists what a financial institution really uses to reach its customers:
//! phone numbers, short codes, email domains, the keys that sign its Sender Passes and
//! contact beacons, and the safe route Sentinel offers in place of a number or link a
//! scammer supplied. The registry is signed with the hybrid registry root, carries a
//! serial number that only moves forward (a device refuses an older registry) and an
//! expiry, and lists revoked key identifiers so a phone that has been offline still
//! refuses a revoked key once it syncs.

use crate::hybrid::{self, HybridKeyPair, HybridPublic, HybridSig};
use crate::sig::PublicKey;
use crate::Reason;
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
const KIND: &str = "registry";

/// What sort of organization a registry entry is. Written as a lower-case word in the signed
/// form. Kinds added after a build (the verified-sender network opens the registry to any
/// organization that contacts consumers) are kept as [`InstitutionKind::Unlisted`] with their
/// exact word, so the canonical form, and with it the registry signature, is unchanged and an
/// older app keeps the whole release instead of refusing it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum InstitutionKind {
    Bank,
    CreditUnion,
    CardIssuer,
    Brokerage,
    Insurer,
    PaymentApp,
    /// A government agency or service, such as the IRS or the Postal Service, which scam
    /// texts impersonate as often as banks.
    Government,
    /// Power, gas and water companies.
    Utility,
    /// Hospitals, clinics, pharmacies and health plans.
    Healthcare,
    Retailer,
    /// Phone, cable and internet providers.
    Telecom,
    /// Parcel and delivery companies.
    Delivery,
    /// Software and device companies (the "tech support" pretext).
    Technology,
    /// A kind this build does not know: a lower-case slug of at most 40 characters.
    Unlisted(String),
}

impl InstitutionKind {
    const KNOWN: [(&'static str, InstitutionKind); 13] = [
        ("bank", InstitutionKind::Bank),
        ("credit-union", InstitutionKind::CreditUnion),
        ("card-issuer", InstitutionKind::CardIssuer),
        ("brokerage", InstitutionKind::Brokerage),
        ("insurer", InstitutionKind::Insurer),
        ("payment-app", InstitutionKind::PaymentApp),
        ("government", InstitutionKind::Government),
        ("utility", InstitutionKind::Utility),
        ("healthcare", InstitutionKind::Healthcare),
        ("retailer", InstitutionKind::Retailer),
        ("telecom", InstitutionKind::Telecom),
        ("delivery", InstitutionKind::Delivery),
        ("technology", InstitutionKind::Technology),
    ];

    pub fn as_str(&self) -> &str {
        match self {
            InstitutionKind::Unlisted(s) => s,
            k => Self::KNOWN.iter().find(|(_, v)| v == k).map(|(s, _)| *s).expect("every known kind is listed"),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        if let Some((_, k)) = Self::KNOWN.iter().find(|(w, _)| *w == s) {
            return Some(k.clone());
        }
        let slug = !s.is_empty()
            && s.len() <= 40
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !s.starts_with('-')
            && !s.ends_with('-');
        slug.then(|| InstitutionKind::Unlisted(s.to_string()))
    }

    /// Financial institutions (the kinds the member product was built for).
    pub fn is_financial(&self) -> bool {
        matches!(
            self,
            InstitutionKind::Bank
                | InstitutionKind::CreditUnion
                | InstitutionKind::CardIssuer
                | InstitutionKind::Brokerage
                | InstitutionKind::Insurer
                | InstitutionKind::PaymentApp
        )
    }
}

impl Serialize for InstitutionKind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for InstitutionKind {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        InstitutionKind::parse(&s).ok_or_else(|| serde::de::Error::custom("institution kind must be a lower-case slug"))
    }
}

#[cfg(test)]
mod kind_tests {
    use super::*;

    #[test]
    fn kinds_round_trip_exactly_including_ones_this_build_does_not_know() {
        for (w, k) in InstitutionKind::KNOWN.iter() {
            assert_eq!(serde_json::to_string(k).unwrap(), format!("\"{w}\""));
            assert_eq!(&serde_json::from_str::<InstitutionKind>(&format!("\"{w}\"")).unwrap(), k);
        }
        let future: InstitutionKind = serde_json::from_str("\"airline\"").unwrap();
        assert_eq!(future, InstitutionKind::Unlisted("airline".into()));
        assert_eq!(serde_json::to_string(&future).unwrap(), "\"airline\"");
        for bad in ["\"Airline\"", "\"\"", "\"-x\"", "\"a b\"", "1"] {
            assert!(serde_json::from_str::<InstitutionKind>(bad).is_err(), "{bad}");
        }
        assert!(InstitutionKind::CreditUnion.is_financial() && !InstitutionKind::Utility.is_financial());
    }
}

/// Where Sentinel sends the user instead of the number or link in a suspicious message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeRoute {
    pub phone: String,
    pub url: String,
}

/// What one of the institution's automated assistants may ask a member for
/// (docs/AGENT-CONTACT.md). Anything not listed is out of the agent's scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentAsk {
    /// One-time or verification codes.
    Code,
    Password,
    Payment,
    RemoteAccess,
    CardNumber,
    PersonalId,
}

/// An automated assistant (AI agent) the institution uses to contact members.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    /// Stable id, unique within the institution.
    pub id: String,
    /// The name members see, for example "Harbor Assistant".
    pub label: String,
    /// Signs this agent's Sender Passes (format 2). Revoked through the registry's `revoked`
    /// list or an emergency stop like any institution key.
    pub key: PublicKey,
    /// Channels it contacts members on: "sms", "email", "app", "call", "chat".
    pub channels: Vec<String>,
    /// What it may ask for; empty means nothing sensitive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub may_ask: Vec<AgentAsk>,
}

/// Most agents one institution may list.
pub const MAX_AGENTS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Institution {
    /// Stable identifier, lower-case slug.
    pub id: String,
    pub name: String,
    /// Other names customers and scammers use ("Harbor", "HFCU").
    pub aliases: Vec<String>,
    pub kind: InstitutionKind,
    /// E.164 numbers the institution calls and texts from.
    pub numbers: Vec<String>,
    pub short_codes: Vec<String>,
    /// Email and web domains. A subdomain of a listed domain matches.
    pub domains: Vec<String>,
    pub safe_route: SafeRoute,
    /// Keys that sign this institution's Sender Passes and contact beacons.
    pub keys: Vec<PublicKey>,
    /// Where the institution publishes its contact beacon, if it takes part.
    pub beacon_url: Option<String>,
    /// Keys the institution's security team keeps offline to sign emergency stop notices
    /// (`stop.rs`) that revoke its signing keys after a breach. Never used to sign beacons or
    /// passes. Absent (and not part of the signed form) when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emergency_keys: Vec<PublicKey>,
    /// Automated assistants that contact members for the institution (docs/AGENT-CONTACT.md).
    /// Absent (and not part of the signed form) when empty, so older registries verify unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<Agent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBody {
    pub format: u32,
    pub serial: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub institutions: Vec<Institution>,
    /// Revoked key identifiers, sorted and unique.
    pub revoked: Vec<String>,
    /// Keys that sign threat advisories (for example "this institution reported a breach").
    /// Separate from the registry root, so the advisory service can run unattended; the
    /// root vouches for them here and revokes them through `revoked`. Absent (and not part
    /// of the signed form) when empty, so older registries verify unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_keys: Vec<PublicKey>,
    /// Remote-access tools added since the apps were built (device safety). Devices add
    /// these to their built-in list; a release can add tools but not remove built-in ones.
    /// Absent (and not part of the signed form) when empty, so older registries verify.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_access: Vec<RemoteTool>,
    /// Keys that sign subscription tokens for the desktop app (docs/BILLING.md). Separate
    /// from the root so the billing service can run unattended; revoked through `revoked`.
    /// Absent (and not part of the signed form) when empty, so older registries verify.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub billing_keys: Vec<PublicKey>,
    /// Keys the Sentinel operator keeps offline to sign emergency stop notices for any
    /// institution (`stop.rs`), for when the institution cannot act in time. Absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emergency_keys: Vec<PublicKey>,
    /// The oldest app build each platform may still use, one entry per platform, sorted by
    /// platform (docs/REGISTRY-RELEASES.md, "Minimum app versions"). An app older than its
    /// entry keeps protecting but asks the member to update. Absent (and not part of the
    /// signed form) when empty, so older registries verify unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub min_app_versions: Vec<MinAppVersion>,
}

/// Platforms an app minimum can name.
pub const APP_PLATFORMS: &[&str] = &["android", "desktop", "ios"];

/// The oldest build of one platform's app this registry still supports: the Android
/// `versionCode`, the iPhone `CFBundleVersion`, the desktop build number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinAppVersion {
    pub platform: String,
    pub build: u64,
}

/// A remote-access tool: something that lets another person see or control the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteTool {
    pub name: String,
    /// Android package ids of the part that is controlled from elsewhere.
    #[serde(default)]
    pub android: Vec<String>,
    /// Desktop process names, lower case, without `.exe`.
    #[serde(default)]
    pub desktop: Vec<String>,
}

/// Most remote-access tools a release may carry (the built-in list has 17).
pub const MAX_REMOTE_TOOLS: usize = 300;

impl RemoteTool {
    /// A plain name, at least one id, and ids that look like package or program names
    /// (so a release cannot smuggle odd text into the app's lookups).
    fn well_formed(&self) -> bool {
        let id = |x: &String, extra: &[char]| {
            !x.is_empty()
                && x.len() <= 120
                && x.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || extra.contains(&c))
        };
        let name_ok =
            !self.name.trim().is_empty() && self.name.chars().count() <= 60 && !self.name.chars().any(char::is_control);
        let android_ok = self.android.iter().all(|a| id(a, &[]) && a.contains('.'));
        let desktop_ok = self.desktop.iter().all(|d| id(d, &['-']) && !d.ends_with(".exe"));
        name_ok && android_ok && desktop_ok && !(self.android.is_empty() && self.desktop.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRegistry {
    pub body: RegistryBody,
    pub sig: HybridSig,
}

impl SignedRegistry {
    pub fn sign(root: &HybridKeyPair, mut body: RegistryBody) -> Self {
        body.revoked.sort();
        body.revoked.dedup();
        let sig = root.sign(KIND, &crate::canon(&body));
        Self { body, sig }
    }

    /// Verify against the pinned root. `last_serial` is the highest serial this device has
    /// accepted; a lower one is a rollback and is refused.
    pub fn verify(&self, root: &HybridPublic, now: u64, last_serial: Option<u64>) -> Result<Registry, Reason> {
        let b = &self.body;
        if b.format != FORMAT {
            return Err(Reason::Malformed);
        }
        if !hybrid::verify(root, KIND, &crate::canon(b), &self.sig) {
            return Err(Reason::BadSignature);
        }
        Self::check_body(b, now, last_serial)
    }

    /// Format, time, serial and structure checks, after a signature check (single root here,
    /// a quorum of signers in `transparency.rs`).
    pub(crate) fn check_body(b: &RegistryBody, now: u64, last_serial: Option<u64>) -> Result<Registry, Reason> {
        if b.format != FORMAT {
            return Err(Reason::Malformed);
        }
        if now < b.issued_at {
            return Err(Reason::NotYetValid);
        }
        if now >= b.expires_at {
            return Err(Reason::Expired);
        }
        if last_serial.is_some_and(|s| b.serial < s) {
            return Err(Reason::Stale);
        }
        let sorted = b.revoked.windows(2).all(|w| w[0] < w[1]);
        let mut ids: Vec<&str> = b.institutions.iter().map(|i| i.id.as_str()).collect();
        ids.sort();
        let unique = ids.windows(2).all(|w| w[0] != w[1]);
        if !sorted || !unique {
            return Err(Reason::Malformed);
        }
        let agents_ok = b.institutions.iter().all(|i| {
            let mut ids: Vec<&str> = i.agents.iter().map(|a| a.id.as_str()).collect();
            ids.sort();
            i.agents.len() <= MAX_AGENTS
                && ids.windows(2).all(|w| w[0] != w[1])
                && i.agents
                    .iter()
                    .all(|a| !a.id.is_empty() && a.id.len() <= 64 && !a.label.trim().is_empty() && a.label.len() <= 64)
        });
        if !agents_ok {
            return Err(Reason::Malformed);
        }
        if b.remote_access.len() > MAX_REMOTE_TOOLS || !b.remote_access.iter().all(RemoteTool::well_formed) {
            return Err(Reason::Malformed);
        }
        let mins = &b.min_app_versions;
        if !mins.iter().all(|m| APP_PLATFORMS.contains(&m.platform.as_str()))
            || !mins.windows(2).all(|w| w[0].platform < w[1].platform)
        {
            return Err(Reason::Malformed);
        }
        Ok(Registry { body: b.clone() })
    }
}

/// A verified registry. Only [`SignedRegistry::verify`] and
/// [`crate::transparency::FederatedRegistry::verify`] make one.
#[derive(Clone, Debug)]
pub struct Registry {
    body: RegistryBody,
}

/// Digits only, with a US country code added to ten-digit numbers.
pub fn normalize_number(n: &str) -> String {
    let d: String = n.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.len() == 10 {
        format!("1{d}")
    } else {
        d
    }
}

/// Lower-case host with any `www.` removed.
pub fn normalize_domain(d: &str) -> String {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    d.strip_prefix("www.").map(str::to_string).unwrap_or(d)
}

fn domain_matches(host: &str, listed: &str) -> bool {
    let (h, l) = (normalize_domain(host), normalize_domain(listed));
    h == l || h.ends_with(&format!(".{l}"))
}

impl Registry {
    pub fn serial(&self) -> u64 {
        self.body.serial
    }
    /// Remote-access tools this release adds to the built-in list.
    pub fn remote_access(&self) -> &[RemoteTool] {
        &self.body.remote_access
    }

    pub fn institutions(&self) -> &[Institution] {
        &self.body.institutions
    }
    pub fn get(&self, id: &str) -> Option<&Institution> {
        self.body.institutions.iter().find(|i| i.id == id)
    }
    /// The advisory-signing key with this identifier, if listed and not revoked.
    pub fn advisory_key(&self, key_id: &str) -> Result<&PublicKey, Reason> {
        let k = self.body.advisory_keys.iter().find(|k| k.id == key_id).ok_or(Reason::UnknownSigner)?;
        if self.is_revoked(key_id) {
            return Err(Reason::RevokedKey);
        }
        Ok(k)
    }
    /// The subscription-signing key with this identifier, if listed and not revoked.
    pub fn billing_key(&self, key_id: &str) -> Result<&PublicKey, Reason> {
        let k = self.body.billing_keys.iter().find(|k| k.id == key_id).ok_or(Reason::UnknownSigner)?;
        if self.is_revoked(key_id) {
            return Err(Reason::RevokedKey);
        }
        Ok(k)
    }
    /// The verified release.
    /// True when this registry asks apps of `platform` older than its minimum to update.
    /// An unknown platform, or no minimum for it, never asks.
    pub fn update_required(&self, platform: &str, build: u64) -> bool {
        self.body.min_app_versions.iter().any(|m| m.platform == platform && build < m.build)
    }
    pub fn body(&self) -> &RegistryBody {
        &self.body
    }
    /// Revoke keys on this device only, from a verified emergency stop notice. Survives
    /// registry updates because the engine applies it again to every newer release.
    pub fn revoke_locally(&mut self, ids: &[String]) {
        self.body.revoked.extend(ids.iter().cloned());
        self.body.revoked.sort();
        self.body.revoked.dedup();
    }
    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.body.revoked.binary_search_by(|k| k.as_str().cmp(key_id)).is_ok()
    }
    /// The institution's key with this identifier, if listed and not revoked.
    pub fn active_key(&self, institution: &str, key_id: &str) -> Result<&PublicKey, Reason> {
        let inst = self.get(institution).ok_or(Reason::UnknownInstitution)?;
        let k = inst.keys.iter().find(|k| k.id == key_id).ok_or(Reason::UnknownSigner)?;
        if self.is_revoked(key_id) {
            return Err(Reason::RevokedKey);
        }
        Ok(k)
    }
    /// The institution's agent with this id signed by this key, if listed and not revoked.
    pub fn active_agent(&self, institution: &str, agent_id: &str, key_id: &str) -> Result<&Agent, Reason> {
        let inst = self.get(institution).ok_or(Reason::UnknownInstitution)?;
        let a = inst.agents.iter().find(|a| a.id == agent_id && a.key.id == key_id).ok_or(Reason::UnknownSigner)?;
        if self.is_revoked(key_id) {
            return Err(Reason::RevokedKey);
        }
        Ok(a)
    }
    /// The institution's agents whose keys are not revoked.
    pub fn active_agents(&self, institution: &str) -> Vec<&Agent> {
        self.get(institution)
            .map(|i| i.agents.iter().filter(|a| !self.is_revoked(&a.key.id)).collect())
            .unwrap_or_default()
    }
    pub fn by_number(&self, number: &str) -> Option<&Institution> {
        let n = normalize_number(number);
        if n.is_empty() {
            return None;
        }
        self.body.institutions.iter().find(|i| {
            i.numbers.iter().any(|x| normalize_number(x) == n) || i.short_codes.iter().any(|x| normalize_number(x) == n)
        })
    }
    pub fn by_domain(&self, host: &str) -> Option<&Institution> {
        self.body.institutions.iter().find(|i| i.domains.iter().any(|d| domain_matches(host, d)))
    }
    pub fn owns_number(&self, institution: &str, number: &str) -> bool {
        self.by_number(number).is_some_and(|i| i.id == institution)
    }
    pub fn owns_domain(&self, institution: &str, host: &str) -> bool {
        self.get(institution).is_some_and(|i| i.domains.iter().any(|d| domain_matches(host, d)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sig::KeyPair;

    pub fn sample(key: &KeyPair, serial: u64) -> RegistryBody {
        RegistryBody {
            format: FORMAT,
            serial,
            issued_at: 1_000,
            expires_at: 1_000_000,
            institutions: vec![Institution {
                id: "harbor-financial".into(),
                name: "Harbor Financial".into(),
                aliases: vec!["Harbor".into()],
                kind: InstitutionKind::CreditUnion,
                numbers: vec!["+1 800 555 0142".into()],
                short_codes: vec!["42742".into()],
                domains: vec!["harborfinancial.example".into()],
                safe_route: SafeRoute { phone: "+18005550142".into(), url: "https://harborfinancial.example".into() },
                keys: vec![key.public.clone()],
                beacon_url: None,
                emergency_keys: vec![],
                agents: vec![],
            }],
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        }
    }

    #[test]
    fn min_app_versions_are_signed_optional_and_shape_checked() {
        let root = HybridKeyPair::generate();
        let k = KeyPair::generate();
        let min = |p: &str, b: u64| MinAppVersion { platform: p.into(), build: b };
        // without the field the signed form is exactly what older devices sign and verify
        assert!(!crate::canon(&sample(&k, 1)).contains("min_app_versions"));
        let r = SignedRegistry::sign(&root, sample(&k, 1)).verify(&root.public(), 2_000, None).unwrap();
        assert!(!r.update_required("android", 0), "no minimum never asks");
        let mut body = sample(&k, 2);
        body.min_app_versions = vec![min("android", 40), min("ios", 7)];
        let s = SignedRegistry::sign(&root, body);
        let r = s.verify(&root.public(), 2_000, None).unwrap();
        assert!(r.update_required("android", 39));
        assert!(!r.update_required("android", 40), "the minimum itself is supported");
        assert!(!r.update_required("desktop", 1), "a platform without an entry is never asked");
        assert!(!r.update_required("windows-phone", 0), "an unknown platform is never asked");
        assert!(r.update_required("ios", 6));
        // raised after signing: the signature breaks
        let mut edited = s.clone();
        edited.body.min_app_versions[0].build = 1_000;
        assert_eq!(edited.verify(&root.public(), 2_000, None).unwrap_err(), Reason::BadSignature);
        // unknown platforms, duplicates and unsorted entries are refused even when signed
        for bad in
            [vec![min("blackberry", 1)], vec![min("ios", 1), min("android", 1)], vec![min("ios", 1), min("ios", 2)]]
        {
            let mut b = sample(&k, 3);
            b.min_app_versions = bad.clone();
            assert_eq!(
                SignedRegistry::sign(&root, b).verify(&root.public(), 2_000, None).unwrap_err(),
                Reason::Malformed,
                "{bad:?}"
            );
        }
        assert!(serde_json::from_str::<MinAppVersion>(r#"{"platform":"ios","build":1,"note":"x"}"#).is_err());
    }

    #[test]
    fn billing_keys_are_signed_optional_and_revocable() {
        let root = HybridKeyPair::generate();
        let k = KeyPair::generate();
        let billing = KeyPair::generate();
        // without the field the signed form is exactly what older devices sign and verify
        assert!(!crate::canon(&sample(&k, 1)).contains("billing_keys"));
        let mut body = sample(&k, 2);
        body.billing_keys = vec![billing.public.clone()];
        let s = SignedRegistry::sign(&root, body.clone());
        let r = s.verify(&root.public(), 2_000, None).unwrap();
        assert_eq!(r.billing_key(&billing.public.id).unwrap(), &billing.public);
        // an institution or advisory key is not a billing key
        assert_eq!(r.billing_key(&k.public.id).unwrap_err(), Reason::UnknownSigner);
        // a key slipped in after signing breaks the signature
        let mut edited = s.clone();
        edited.body.billing_keys.push(KeyPair::generate().public);
        assert_eq!(edited.verify(&root.public(), 2_000, None).unwrap_err(), Reason::BadSignature);
        // revoked in a later release
        let mut later = body;
        later.serial = 3;
        later.revoked = vec![billing.public.id.clone()];
        let r = SignedRegistry::sign(&root, later).verify(&root.public(), 2_000, None).unwrap();
        assert_eq!(r.billing_key(&billing.public.id).unwrap_err(), Reason::RevokedKey);
    }

    #[test]
    fn remote_access_tools_are_signed_shape_checked_and_optional() {
        let root = HybridKeyPair::generate();
        let k = KeyPair::generate();
        let tool = |name: &str, android: &[&str], desktop: &[&str]| RemoteTool {
            name: name.into(),
            android: android.iter().map(|s| s.to_string()).collect(),
            desktop: desktop.iter().map(|s| s.to_string()).collect(),
        };
        // without the field the signed form is exactly what older devices sign and verify
        let plain = sample(&k, 1);
        assert!(!crate::canon(&plain).contains("remote_access"));
        // with it, the tools are covered by the signature
        let mut body = sample(&k, 2);
        body.remote_access = vec![tool("NewDesk", &["com.newdesk.host"], &["newdesk", "newdesk-agent"])];
        let s = SignedRegistry::sign(&root, body.clone());
        let r = s.verify(&root.public(), 2_000, None).unwrap();
        assert_eq!(r.remote_access()[0].desktop, ["newdesk", "newdesk-agent"]);
        let mut edited = s.clone();
        edited.body.remote_access[0].android[0] = "com.attacker.app".into();
        assert_eq!(edited.verify(&root.public(), 2_000, None).unwrap_err(), Reason::BadSignature);
        // odd shapes are refused even when signed
        for bad in [
            tool("", &["com.a.b"], &[]),
            tool("NoIds", &[], &[]),
            tool("Upper", &["Com.A.B"], &[]),
            tool("NoDot", &["comab"], &[]),
            tool("Exe", &[], &["tool.exe"]),
            tool("Space", &[], &["two words"]),
            tool("Line\nbreak", &["com.a.b"], &[]),
        ] {
            let mut b = sample(&k, 3);
            b.remote_access = vec![bad.clone()];
            assert_eq!(
                SignedRegistry::sign(&root, b).verify(&root.public(), 2_000, None).unwrap_err(),
                Reason::Malformed,
                "{bad:?}"
            );
        }
        let mut b = sample(&k, 4);
        b.remote_access = vec![tool("Many", &["com.a.b"], &[]); MAX_REMOTE_TOOLS + 1];
        assert_eq!(SignedRegistry::sign(&root, b).verify(&root.public(), 2_000, None).unwrap_err(), Reason::Malformed);
        // unknown fields in a tool are refused when parsing
        assert!(serde_json::from_str::<RemoteTool>(r#"{"name":"X","android":["a.b"],"note":"hi"}"#).is_err());
    }

    #[test]
    fn verify_checks_signature_time_rollback_and_revocation() {
        let root = HybridKeyPair::generate();
        let k = KeyPair::generate();
        let s = SignedRegistry::sign(&root, sample(&k, 5));
        let r = s.verify(&root.public(), 2_000, Some(5)).unwrap();
        assert!(r.active_key("harbor-financial", &k.public.id).is_ok());
        assert_eq!(s.verify(&root.public(), 2_000, Some(6)).unwrap_err(), Reason::Stale);
        assert_eq!(s.verify(&root.public(), 500, None).unwrap_err(), Reason::NotYetValid);
        assert_eq!(s.verify(&root.public(), 1_000_000, None).unwrap_err(), Reason::Expired);
        assert_eq!(s.verify(&HybridKeyPair::generate().public(), 2_000, None).unwrap_err(), Reason::BadSignature);
        let mut tampered = s.clone();
        tampered.body.institutions[0].numbers.push("+15550000000".into());
        assert_eq!(tampered.verify(&root.public(), 2_000, None).unwrap_err(), Reason::BadSignature);

        let mut body = sample(&k, 6);
        body.revoked.push(k.public.id.clone());
        let r = SignedRegistry::sign(&root, body).verify(&root.public(), 2_000, Some(5)).unwrap();
        assert_eq!(r.active_key("harbor-financial", &k.public.id).unwrap_err(), Reason::RevokedKey);
        assert_eq!(r.active_key("nobody", &k.public.id).unwrap_err(), Reason::UnknownInstitution);
    }

    #[test]
    fn lookups_normalize() {
        let root = HybridKeyPair::generate();
        let r =
            SignedRegistry::sign(&root, sample(&KeyPair::generate(), 1)).verify(&root.public(), 2_000, None).unwrap();
        assert_eq!(r.by_number("(800) 555-0142").unwrap().id, "harbor-financial");
        assert_eq!(r.by_number("42742").unwrap().id, "harbor-financial");
        assert!(r.by_number("+1 555 0100").is_none());
        assert!(r.by_domain("alerts.harborfinancial.example").is_some());
        assert!(r.by_domain("WWW.HarborFinancial.example").is_some());
        assert!(r.by_domain("harborfinancial.example.evil.test").is_none());
        assert!(r.by_domain("evilharborfinancial.example").is_none());
    }
}
