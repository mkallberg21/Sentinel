//! The signed company directory (workforce edition, docs/workforce/PHASE0-DESIGN.md D1).
//!
//! A company lists the contacts its staff must be able to trust: the IT help desk,
//! executives, finance, HR, security and key vendors, with the numbers, addresses, domains
//! and keys each really uses, where to reach them for real, and what each may ask a member of
//! staff for. The company signs it with its own directory key (hybrid, like the registry
//! root); devices learn which key to trust from the company's device management (a
//! [`DirectoryPin`]), never from the directory itself.
//!
//! The directory is separate from the public institution registry: company contacts are
//! confidential, each company keys and revokes its own, and adding them to the registry
//! would change a format every member's app reads. A directory can never vouch for a public
//! institution: an entry that uses a registry institution's name, number or domain is
//! refused on the device (unless the directory is pinned as that institution's own staff
//! directory, and then only for that institution), so a stolen company key cannot make a
//! bank's name look verified.

use crate::hybrid::{self, HybridKeyPair, HybridPublic, HybridSig};
use crate::registry::{normalize_domain, normalize_number, Registry, SafeRoute};
use crate::sig::PublicKey;
use crate::Reason;
use serde::{Deserialize, Serialize};

pub const FORMAT: u32 = 1;
const KIND: &str = "directory";
/// Most entries a directory may hold.
pub const MAX_ENTRIES: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    HelpDesk,
    Executive,
    Finance,
    Hr,
    Security,
    Vendor,
    Other,
}

impl Role {
    /// The words staff see after the company name ("Verified: Harbor CU IT Help Desk").
    pub fn label(self) -> &'static str {
        match self {
            Role::HelpDesk => "IT Help Desk",
            Role::Executive => "Executive",
            Role::Finance => "Finance",
            Role::Hr => "HR",
            Role::Security => "Security",
            Role::Vendor => "Vendor",
            Role::Other => "Contact",
        }
    }
}

/// What a listed contact may ask a member of staff for. Anything not listed is out of scope:
/// a proven contact asking for it is still contradicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ask {
    Code,
    Password,
    Payment,
    RemoteAccess,
    CardNumber,
    PersonalId,
    BankDetailChange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Stable identifier, lower-case slug, unique in the directory.
    pub id: String,
    /// What staff see: "IT Help Desk", "Jane Doe", "Acme Supplies".
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub role: Role,
    /// Numbers this contact calls and texts from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numbers: Vec<String>,
    /// Exact email addresses. Staff share the company domain with anyone who takes over one
    /// mailbox, so internal people are matched by address, not domain.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// Domains every address of which speaks for this contact (vendors with their own domain).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// Keys that sign this contact's passes and beacon records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<PublicKey>,
    /// How to reach this contact for real.
    pub safe_route: SafeRoute,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub may_ask: Vec<Ask>,
}

/// Company settings the device enforces. Signed with the directory, so neither a local
/// attacker nor the service can change them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Payments and bank-detail changes at or above this amount (cents) need a second
    /// verified person.
    pub payment_threshold_cents: u64,
    /// Help-desk approvals from a device whose key is not hardware-backed are refused.
    pub hardware_key_required: bool,
    /// The company asks for a fresh risk claim at sign-in to its sensitive apps (opt-in).
    pub fresh_claim_at_sign_in: bool,
    /// Monthly unless the company has chosen weekly (allowed from 200 staff).
    pub report_period: ReportPeriod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportPeriod {
    Monthly,
    Weekly,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            payment_threshold_cents: 1_000_000,
            hardware_key_required: true,
            fresh_claim_at_sign_in: false,
            report_period: ReportPeriod::Monthly,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryBody {
    pub format: u32,
    /// The company's tenant id, lower-case slug; must equal the pinned tenant.
    pub tenant: String,
    /// The company name staff see.
    pub company: String,
    pub serial: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub entries: Vec<Entry>,
    /// Revoked key identifiers (entry keys and device keys), sorted and unique.
    pub revoked: Vec<String>,
    /// Keys the company's security team keeps offline for emergency stop notices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emergency_keys: Vec<PublicKey>,
    pub policy: Policy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDirectory {
    pub body: DirectoryBody,
    pub sig: HybridSig,
}

/// What the device trusts, from the company's device management (managed app configuration)
/// or, later, a signed enrollment link. Never taken from the directory itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryPin {
    pub tenant: String,
    pub key: HybridPublic,
    /// Set when this is a registry institution's own staff directory (the credit union pilot):
    /// its entries may then use that institution's own numbers and domains, and only its.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub institution: Option<String>,
}

/// Why an entry was left out of a verified directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryRefusal {
    /// Uses a public institution's name or alias.
    ClaimsInstitutionName,
    /// Uses a number the public registry lists for an institution.
    ClaimsInstitutionNumber,
    /// Uses an address or domain under a public institution's domain.
    ClaimsInstitutionDomain,
}

fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// Direction overrides and invisible characters, which can make one name display as another.
fn invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

fn plain(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(|c| c.is_control() || invisible(c))
}

fn number_ok(n: &str) -> bool {
    let d = normalize_number(n);
    (4..=15).contains(&d.len())
}

fn domain_ok(d: &str) -> bool {
    let d = normalize_domain(d);
    d.contains('.')
        && d.len() <= 253
        && d.split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// Lower-case, trimmed address; `None` if it is not `local@domain`.
pub fn normalize_address(a: &str) -> Option<String> {
    let a = a.trim().to_ascii_lowercase();
    let (local, domain) = a.split_once('@')?;
    (!local.is_empty() && !local.contains('@') && domain_ok(domain)).then_some(a)
}

fn domain_matches(host: &str, listed: &str) -> bool {
    let (h, l) = (normalize_domain(host), normalize_domain(listed));
    h == l || h.ends_with(&format!(".{l}"))
}

impl Entry {
    fn well_formed(&self) -> bool {
        slug(&self.id)
            && plain(&self.name, 80)
            && self.aliases.len() <= 8
            && self.aliases.iter().all(|a| plain(a, 80))
            && self.numbers.len() <= 20
            && self.numbers.iter().all(|n| number_ok(n))
            && self.addresses.len() <= 20
            && self.addresses.iter().all(|a| normalize_address(a).as_deref() == Some(a.as_str()))
            && self.domains.len() <= 10
            && self.domains.iter().all(|d| domain_ok(d))
            && self.keys.len() <= 8
            && self.may_ask.windows(2).all(|w| w[0] < w[1])
            // internal people are matched by exact address; only vendors and the help desk
            // (often a ticketing domain) may vouch for a whole domain
            && (self.domains.is_empty() || matches!(self.role, Role::Vendor | Role::HelpDesk))
            // at least one way to recognise the contact
            && !(self.numbers.is_empty() && self.addresses.is_empty() && self.domains.is_empty() && self.keys.is_empty())
    }

    /// Why this entry may not stand next to the public registry, if it may not.
    fn conflict(&self, public: &Registry, own: Option<&str>) -> Option<EntryRefusal> {
        let other = |id: &str| own != Some(id);
        let words = std::iter::once(&self.name).chain(&self.aliases).map(|w| w.trim().to_lowercase());
        for w in words {
            let hit = public
                .institutions()
                .iter()
                .find(|i| std::iter::once(&i.name).chain(&i.aliases).any(|n| n.trim().to_lowercase() == w));
            if hit.is_some_and(|i| other(&i.id)) {
                return Some(EntryRefusal::ClaimsInstitutionName);
            }
        }
        if self.numbers.iter().any(|n| public.by_number(n).is_some_and(|i| other(&i.id))) {
            return Some(EntryRefusal::ClaimsInstitutionNumber);
        }
        let domains = self
            .domains
            .iter()
            .map(|d| normalize_domain(d))
            .chain(self.addresses.iter().filter_map(|a| a.split_once('@').map(|(_, d)| d.to_string())));
        for d in domains {
            if public.by_domain(&d).is_some_and(|i| other(&i.id)) {
                return Some(EntryRefusal::ClaimsInstitutionDomain);
            }
        }
        None
    }
}

impl Policy {
    fn well_formed(&self) -> bool {
        (1..=100_000_000_000).contains(&self.payment_threshold_cents)
    }
}

impl SignedDirectory {
    pub fn sign(key: &HybridKeyPair, mut body: DirectoryBody) -> Self {
        body.revoked.sort();
        body.revoked.dedup();
        for e in &mut body.entries {
            e.may_ask.sort();
            e.may_ask.dedup();
        }
        let sig = key.sign(KIND, &crate::canon(&body));
        Self { body, sig }
    }

    /// Verify against the pinned key and tenant, the public registry and the highest serial
    /// this device accepted. Entries that would vouch for a public institution are left out
    /// and listed in [`Directory::refused`]; anything else wrong refuses the whole directory.
    pub fn verify(
        &self,
        pin: &DirectoryPin,
        public: &Registry,
        now: u64,
        last_serial: Option<u64>,
    ) -> Result<Directory, Reason> {
        let b = &self.body;
        if b.format != FORMAT {
            return Err(Reason::Malformed);
        }
        if !hybrid::verify(&pin.key, KIND, &crate::canon(b), &self.sig) {
            return Err(Reason::BadSignature);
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
        let mut ids: Vec<&str> = b.entries.iter().map(|e| e.id.as_str()).collect();
        ids.sort();
        let ok = slug(&b.tenant)
            && plain(&b.company, 80)
            && b.entries.len() <= MAX_ENTRIES
            && ids.windows(2).all(|w| w[0] != w[1])
            && b.revoked.windows(2).all(|w| w[0] < w[1])
            && b.entries.iter().all(Entry::well_formed)
            && b.policy.well_formed()
            && pin.institution.as_deref().is_none_or(|i| public.get(i).is_some());
        if !ok {
            return Err(Reason::Malformed);
        }
        if b.tenant != pin.tenant {
            return Err(Reason::WrongRecipient);
        }
        let own = pin.institution.as_deref();
        let (mut entries, mut refused) = (vec![], vec![]);
        for e in &b.entries {
            match e.conflict(public, own) {
                Some(r) => refused.push((e.id.clone(), r)),
                None => entries.push(e.clone()),
            }
        }
        Ok(Directory {
            tenant: b.tenant.clone(),
            company: b.company.clone(),
            serial: b.serial,
            entries,
            refused,
            revoked: b.revoked.clone(),
            emergency_keys: b.emergency_keys.clone(),
            policy: b.policy.clone(),
        })
    }
}

/// Key ids one directory stop may revoke.
pub const STOP_MAX_REVOKE: usize = 16;

/// An emergency stop for a company directory (design WT-8): signed by one of the directory's
/// `emergency_keys`, which the company's security team keeps offline, it revokes entry keys,
/// employee device keys or the directory key itself without waiting for a new directory. It
/// can only take trust away. Its own label (`sentinel-directory-stop/v1`) keeps it from being
/// read as an institution's stop notice ([`crate::stop`]) or the reverse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryStopBody {
    pub format: u32,
    pub tenant: String,
    /// Key ids to revoke, sorted and unique.
    pub revoke: Vec<String>,
    pub issued_at: u64,
    /// The emergency key that signed.
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDirectoryStop {
    pub stop: DirectoryStopBody,
    pub sig: String,
}

fn stop_message(b: &DirectoryStopBody) -> String {
    format!("sentinel-directory-stop/v1|{}", crate::canon(b))
}

impl SignedDirectoryStop {
    pub fn sign(emergency: &crate::sig::KeyPair, tenant: &str, revoke: &[String], now: u64) -> Self {
        let mut revoke = revoke.to_vec();
        revoke.sort();
        revoke.dedup();
        let stop = DirectoryStopBody {
            format: FORMAT,
            tenant: tenant.into(),
            revoke,
            issued_at: now,
            key_id: emergency.public.id.clone(),
        };
        let sig = emergency.sign(stop_message(&stop));
        Self { stop, sig }
    }
}

/// A verified directory. Only [`SignedDirectory::verify`] makes one.
#[derive(Clone, Debug)]
pub struct Directory {
    tenant: String,
    company: String,
    serial: u64,
    entries: Vec<Entry>,
    refused: Vec<(String, EntryRefusal)>,
    revoked: Vec<String>,
    emergency_keys: Vec<PublicKey>,
    policy: Policy,
}

/// A directory entry that matched, with the words staff see.
#[derive(Clone, Copy, Debug)]
pub struct Match<'a> {
    pub directory: &'a Directory,
    pub entry: &'a Entry,
}

impl Match<'_> {
    /// "Harbor CU IT Help Desk", "Harbor CU: Jane Doe (Executive)".
    pub fn headline(&self) -> String {
        match self.entry.role {
            Role::HelpDesk if self.entry.name == Role::HelpDesk.label() => {
                format!("{} {}", self.directory.company, self.entry.name)
            }
            r => format!("{}: {} ({})", self.directory.company, self.entry.name, r.label()),
        }
    }
    /// The id used in verdicts: `<tenant>/<entry>`.
    pub fn id(&self) -> String {
        format!("{}/{}", self.directory.tenant, self.entry.id)
    }
}

impl Directory {
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn company(&self) -> &str {
        &self.company
    }
    pub fn serial(&self) -> u64 {
        self.serial
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
    pub fn emergency_keys(&self) -> &[PublicKey] {
        &self.emergency_keys
    }
    /// Entries left out because they would vouch for a public institution.
    pub fn refused(&self) -> &[(String, EntryRefusal)] {
        &self.refused
    }
    pub fn get(&self, id: &str) -> Option<Match<'_>> {
        self.entries.iter().find(|e| e.id == id).map(|entry| Match { directory: self, entry })
    }
    /// Apply an emergency stop: check it was signed by one of this directory's emergency keys
    /// for this tenant, then revoke its keys here. Returns the key ids it revoked. A stop
    /// signed by a key the directory also uses for an entry is refused.
    pub fn apply_stop(&mut self, s: &SignedDirectoryStop) -> Result<Vec<String>, Reason> {
        let b = &s.stop;
        let sorted = b.revoke.windows(2).all(|w| w[0] < w[1]);
        if b.format != FORMAT || b.revoke.is_empty() || b.revoke.len() > STOP_MAX_REVOKE || !sorted {
            return Err(Reason::Malformed);
        }
        if b.tenant != self.tenant {
            return Err(Reason::UnknownInstitution);
        }
        if self.entries.iter().flat_map(|e| e.keys.iter()).any(|k| k.id == b.key_id) {
            return Err(Reason::UnknownSigner);
        }
        let key = self.emergency_keys.iter().find(|k| k.id == b.key_id).ok_or(Reason::UnknownSigner)?;
        if self.is_revoked(&b.key_id) {
            return Err(Reason::RevokedKey);
        }
        if !crate::sig::verify(key, stop_message(b), &s.sig) {
            return Err(Reason::BadSignature);
        }
        let mut added = vec![];
        for id in &b.revoke {
            if let Err(i) = self.revoked.binary_search(id) {
                self.revoked.insert(i, id.clone());
                added.push(id.clone());
            }
        }
        Ok(added)
    }

    /// Revoke key ids this device already learned of (from earlier emergency stops).
    pub fn revoke_locally(&mut self, ids: &[String]) {
        for id in ids {
            if let Err(i) = self.revoked.binary_search(id) {
                self.revoked.insert(i, id.clone());
            }
        }
    }

    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked.binary_search_by(|k| k.as_str().cmp(key_id)).is_ok()
    }
    /// The entry's key with this identifier, if listed and not revoked.
    pub fn active_key(&self, entry: &str, key_id: &str) -> Result<&PublicKey, Reason> {
        let e = self.entries.iter().find(|e| e.id == entry).ok_or(Reason::UnknownInstitution)?;
        let k = e.keys.iter().find(|k| k.id == key_id).ok_or(Reason::UnknownSigner)?;
        if self.is_revoked(key_id) {
            return Err(Reason::RevokedKey);
        }
        Ok(k)
    }
    pub fn by_number(&self, number: &str) -> Option<Match<'_>> {
        let n = normalize_number(number);
        if n.is_empty() {
            return None;
        }
        self.entries
            .iter()
            .find(|e| e.numbers.iter().any(|x| normalize_number(x) == n))
            .map(|entry| Match { directory: self, entry })
    }
    /// An exact address first, then a listed domain (vendors, help-desk ticketing).
    pub fn by_address(&self, address: &str) -> Option<Match<'_>> {
        let a = normalize_address(address)?;
        let host = a.split_once('@').map(|(_, d)| d.to_string())?;
        self.entries
            .iter()
            .find(|e| e.addresses.contains(&a))
            .or_else(|| self.entries.iter().find(|e| e.domains.iter().any(|d| domain_matches(&host, d))))
            .map(|entry| Match { directory: self, entry })
    }
    /// Entries a message claims to come from, by name or alias as whole words (for the
    /// claim check: a claim plus no proof plus an ask is a contradiction).
    pub fn claimed_in(&self, text: &str) -> Vec<Match<'_>> {
        let t = format!(" {} ", text.to_lowercase().replace(|c: char| !c.is_alphanumeric(), " "));
        let squeeze = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let t = format!(" {} ", squeeze(&t));
        self.entries
            .iter()
            .filter(|e| {
                std::iter::once(&e.name).chain(&e.aliases).any(|n| {
                    let n = squeeze(&n.to_lowercase().replace(|c: char| !c.is_alphanumeric(), " "));
                    !n.is_empty() && t.contains(&format!(" {n} "))
                })
            })
            .map(|entry| Match { directory: self, entry })
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::registry::tests::sample;
    use crate::registry::SignedRegistry;
    use crate::sig::KeyPair;

    pub fn public() -> Registry {
        let root = HybridKeyPair::generate();
        SignedRegistry::sign(&root, sample(&KeyPair::generate(), 1)).verify(&root.public(), 2_000, None).unwrap()
    }

    fn route() -> SafeRoute {
        SafeRoute { phone: "+1 555 0100".into(), url: "https://intranet.acme.example/help".into() }
    }

    pub fn entry(id: &str, name: &str, role: Role) -> Entry {
        Entry {
            id: id.into(),
            name: name.into(),
            aliases: vec![],
            role,
            numbers: vec![],
            addresses: vec![],
            domains: vec![],
            keys: vec![],
            safe_route: route(),
            may_ask: vec![],
        }
    }

    pub fn body(serial: u64) -> DirectoryBody {
        let mut help = entry("it-help-desk", "IT Help Desk", Role::HelpDesk);
        help.numbers = vec!["+1 555 0100".into()];
        help.addresses = vec!["helpdesk@acme.example".into()];
        help.may_ask = vec![Ask::RemoteAccess];
        let mut cfo = entry("jane-doe", "Jane Doe", Role::Executive);
        cfo.aliases = vec!["CFO".into()];
        cfo.addresses = vec!["jane.doe@acme.example".into()];
        let mut vendor = entry("northwind", "Northwind Supplies", Role::Vendor);
        vendor.domains = vec!["northwind.example".into()];
        DirectoryBody {
            format: FORMAT,
            tenant: "acme".into(),
            company: "Acme".into(),
            serial,
            issued_at: 1_000,
            expires_at: 1_000_000,
            entries: vec![help, cfo, vendor],
            revoked: vec![],
            emergency_keys: vec![],
            policy: Policy::default(),
        }
    }

    fn pin(k: &HybridKeyPair) -> DirectoryPin {
        DirectoryPin { tenant: "acme".into(), key: k.public(), institution: None }
    }

    #[test]
    fn a_signed_directory_verifies_and_finds_its_contacts() {
        let k = HybridKeyPair::generate();
        let d = SignedDirectory::sign(&k, body(3)).verify(&pin(&k), &public(), 2_000, Some(2)).unwrap();
        assert_eq!(d.serial(), 3);
        assert!(d.refused().is_empty());
        assert_eq!(d.by_number("(555) 0100").map(|m| m.entry.id.as_str()), None, "different digits");
        assert_eq!(d.by_number("+15550100").unwrap().headline(), "Acme IT Help Desk");
        assert_eq!(d.by_address(" Jane.Doe@ACME.example ").unwrap().headline(), "Acme: Jane Doe (Executive)");
        // another mailbox on the company domain is not Jane, and not the company
        assert!(d.by_address("jane.d0e@acme.example").is_none());
        assert!(d.by_address("ceo@acme.example").is_none());
        // a vendor's whole domain, subdomains included
        assert_eq!(d.by_address("ar@billing.northwind.example").unwrap().id(), "acme/northwind");
        assert!(d.by_address("ar@northwind-example.com").is_none());
        // claims by whole words, case and punctuation ignored
        let ids = |t: &str| d.claimed_in(t).iter().map(|m| m.entry.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids("Hi, this is the IT help-desk. Install this tool."), vec!["it-help-desk"]);
        assert_eq!(ids("From the CFO: wire this today"), vec!["jane-doe"]);
        assert!(ids("jane doesn't know").is_empty());
    }

    #[test]
    fn tampering_rollback_wrong_tenant_and_times_are_refused() {
        let k = HybridKeyPair::generate();
        let p = public();
        let s = SignedDirectory::sign(&k, body(5));
        let mut edited = s.clone();
        edited.body.entries[0].numbers.push("+1 555 0199".into());
        assert_eq!(edited.verify(&pin(&k), &p, 2_000, None).unwrap_err(), Reason::BadSignature);
        let mut policy = s.clone();
        policy.body.policy.payment_threshold_cents = 1;
        assert_eq!(policy.verify(&pin(&k), &p, 2_000, None).unwrap_err(), Reason::BadSignature);
        let other = HybridKeyPair::generate();
        assert_eq!(s.verify(&pin(&other), &p, 2_000, None).unwrap_err(), Reason::BadSignature);
        let mut wrong = pin(&k);
        wrong.tenant = "globex".into();
        assert_eq!(s.verify(&wrong, &p, 2_000, None).unwrap_err(), Reason::WrongRecipient);
        assert_eq!(s.verify(&pin(&k), &p, 2_000, Some(6)).unwrap_err(), Reason::Stale);
        assert_eq!(s.verify(&pin(&k), &p, 999, None).unwrap_err(), Reason::NotYetValid);
        assert_eq!(s.verify(&pin(&k), &p, 1_000_000, None).unwrap_err(), Reason::Expired);
        // a directory signature is not a registry signature, nor the reverse
        let as_registry = crate::hybrid::verify(&k.public(), "registry", &crate::canon(&s.body), &s.sig);
        assert!(!as_registry);
    }

    #[test]
    fn malformed_directories_are_refused_whole() {
        let k = HybridKeyPair::generate();
        let p = public();
        let bad = |f: &dyn Fn(&mut DirectoryBody)| {
            let mut b = body(1);
            f(&mut b);
            SignedDirectory::sign(&k, b).verify(&pin(&k), &p, 2_000, None).unwrap_err()
        };
        assert_eq!(bad(&|b| b.format = 2), Reason::Malformed);
        assert_eq!(bad(&|b| b.entries[1].id = "it-help-desk".into()), Reason::Malformed, "duplicate id");
        assert_eq!(bad(&|b| b.entries[0].id = "IT Help".into()), Reason::Malformed, "id not a slug");
        assert_eq!(bad(&|b| b.entries[0].name = "Help\u{202e}Desk".into()), Reason::Malformed, "direction override");
        assert_eq!(
            bad(&|b| b.entries[1].domains = vec!["acme.example".into()]),
            Reason::Malformed,
            "a person cannot vouch for a domain"
        );
        assert_eq!(
            bad(&|b| b.entries[1].addresses = vec!["Jane@acme.example".into()]),
            Reason::Malformed,
            "addresses stored normalized"
        );
        assert_eq!(bad(&|b| b.entries[0].numbers = vec!["12".into()]), Reason::Malformed);
        assert_eq!(
            bad(&|b| {
                b.entries[2].domains.clear();
            }),
            Reason::Malformed,
            "no way to recognise the contact"
        );
        assert_eq!(bad(&|b| b.policy.payment_threshold_cents = 0), Reason::Malformed);
        assert_eq!(bad(&|b| b.tenant = "Acme Corp".into()), Reason::Malformed);
        // unknown fields are refused by the format itself
        let mut v = serde_json::to_value(SignedDirectory::sign(&k, body(1))).unwrap();
        v["body"]["entries"][0]["note"] = "anything".into();
        assert!(serde_json::from_value::<SignedDirectory>(v).is_err());
    }

    #[test]
    fn a_directory_can_never_vouch_for_a_public_institution() {
        let k = HybridKeyPair::generate();
        let p = public(); // lists Harbor Financial: +1 800 555 0142, harborfinancial.example, alias "Harbor"
        let mut b = body(1);
        let mut fake = entry("harbor-fraud", "Harbor", Role::Other);
        fake.numbers = vec!["+1 555 0177".into()];
        let mut fake_number = entry("bank-line", "Our Bank Line", Role::Finance);
        fake_number.numbers = vec!["(800) 555-0142".into()];
        let mut fake_domain = entry("bank-mail", "Bank Mail", Role::Vendor);
        fake_domain.domains = vec!["alerts.harborfinancial.example".into()];
        let mut fake_address = entry("bank-person", "Pat Smith", Role::Finance);
        fake_address.addresses = vec!["pat@harborfinancial.example".into()];
        b.entries.extend([fake, fake_number, fake_domain, fake_address]);
        let d = SignedDirectory::sign(&k, b.clone()).verify(&pin(&k), &p, 2_000, None).unwrap();
        assert_eq!(
            d.refused(),
            &[
                ("harbor-fraud".to_string(), EntryRefusal::ClaimsInstitutionName),
                ("bank-line".to_string(), EntryRefusal::ClaimsInstitutionNumber),
                ("bank-mail".to_string(), EntryRefusal::ClaimsInstitutionDomain),
                ("bank-person".to_string(), EntryRefusal::ClaimsInstitutionDomain),
            ]
        );
        assert_eq!(d.entries().len(), 3, "the company's own entries still stand");
        assert!(d.by_number("+1 800 555 0142").is_none());
        assert!(d.by_address("pat@harborfinancial.example").is_none());

        // Harbor's own staff directory, pinned as Harbor's: its own number and domain are allowed
        let mut own = pin(&k);
        own.institution = Some("harbor-financial".into());
        let d = SignedDirectory::sign(&k, b.clone()).verify(&own, &p, 2_000, None).unwrap();
        assert!(d.refused().is_empty(), "{:?}", d.refused());
        assert_eq!(d.by_address("pat@harborfinancial.example").unwrap().entry.id, "bank-person");
        // pinned to an institution the registry does not list
        own.institution = Some("nobody".into());
        assert_eq!(SignedDirectory::sign(&k, b).verify(&own, &p, 2_000, None).unwrap_err(), Reason::Malformed);
    }

    #[test]
    fn entry_keys_are_revocable() {
        let k = HybridKeyPair::generate();
        let key = KeyPair::generate();
        let mut b = body(1);
        b.entries[0].keys = vec![key.public.clone()];
        let p = public();
        let d = SignedDirectory::sign(&k, b.clone()).verify(&pin(&k), &p, 2_000, None).unwrap();
        assert_eq!(d.active_key("it-help-desk", &key.public.id).unwrap(), &key.public);
        assert_eq!(d.active_key("jane-doe", &key.public.id).unwrap_err(), Reason::UnknownSigner);
        assert_eq!(d.active_key("nobody", &key.public.id).unwrap_err(), Reason::UnknownInstitution);
        b.serial = 2;
        b.revoked = vec![key.public.id.clone()];
        let d = SignedDirectory::sign(&k, b).verify(&pin(&k), &p, 2_000, Some(1)).unwrap();
        assert_eq!(d.active_key("it-help-desk", &key.public.id).unwrap_err(), Reason::RevokedKey);
    }

    #[test]
    fn emergency_stop_revokes_and_only_takes_trust_away() {
        use crate::sig::KeyPair;
        use crate::stop::SignedStop;
        let t = 1_781_546_520;
        let dk = HybridKeyPair::generate();
        let p = public();
        let verified = |b: DirectoryBody| SignedDirectory::sign(&dk, b).verify(&pin(&dk), &p, 2_000, None).unwrap();
        let emergency = KeyPair::generate();
        let entry_key = KeyPair::generate();
        let mut b = body(1);
        b.emergency_keys = vec![emergency.public.clone()];
        b.entries[0].keys = vec![entry_key.public.clone()];
        let tenant = b.tenant.clone();
        let mut d = verified(b.clone());
        assert!(d.active_key(&b.entries[0].id, &entry_key.public.id).is_ok());
        let stop = SignedDirectoryStop::sign(&emergency, &tenant, std::slice::from_ref(&entry_key.public.id), t);
        assert_eq!(d.apply_stop(&stop).unwrap(), vec![entry_key.public.id.clone()]);
        assert_eq!(d.active_key(&b.entries[0].id, &entry_key.public.id), Err(Reason::RevokedKey));
        // applying again changes nothing
        assert!(d.apply_stop(&stop).unwrap().is_empty());
        // another tenant, a key that is not an emergency key, an entry's own key, a changed body
        let mut fresh = verified(b.clone());
        let other = SignedDirectoryStop::sign(&emergency, "other-co", &["aa".repeat(32)], t);
        assert_eq!(fresh.apply_stop(&other), Err(Reason::UnknownInstitution));
        let stranger = SignedDirectoryStop::sign(&KeyPair::generate(), &tenant, &["aa".repeat(32)], t);
        assert_eq!(fresh.apply_stop(&stranger), Err(Reason::UnknownSigner));
        let by_entry = SignedDirectoryStop::sign(&entry_key, &tenant, &["aa".repeat(32)], t);
        assert_eq!(fresh.apply_stop(&by_entry), Err(Reason::UnknownSigner));
        let mut forged = SignedDirectoryStop::sign(&emergency, &tenant, &["aa".repeat(32)], t);
        forged.stop.revoke = vec!["bb".repeat(32)];
        assert_eq!(fresh.apply_stop(&forged), Err(Reason::BadSignature));
        let mut empty = SignedDirectoryStop::sign(&emergency, &tenant, &["aa".repeat(32)], t);
        empty.stop.revoke.clear();
        assert_eq!(fresh.apply_stop(&empty), Err(Reason::Malformed));
        // an institution's stop notice is not a directory stop: different label and fields
        let inst = SignedStop::sign(&emergency, &tenant, &["aa".repeat(32)], t);
        let as_dir: Result<SignedDirectoryStop, _> = serde_json::from_value(serde_json::to_value(&inst).unwrap());
        assert!(as_dir.is_err());
        let relabelled = SignedDirectoryStop {
            stop: DirectoryStopBody {
                format: FORMAT,
                tenant: tenant.clone(),
                revoke: inst.stop.revoke.clone(),
                issued_at: t,
                key_id: emergency.public.id.clone(),
            },
            sig: inst.sig.clone(),
        };
        assert_eq!(fresh.apply_stop(&relabelled), Err(Reason::BadSignature));
    }
}
