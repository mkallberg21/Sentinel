//! Self-serve onboarding for the verified-sender network (docs/SENDER-NETWORK.md).
//!
//! Any organization that calls, texts or emails consumers (utilities, health care, insurers,
//! government, retailers) applies here, proves it controls its domains and numbers, passes
//! automatic identity checks, and is exported into the next signed registry release, after
//! which devices treat its name like a bank's: its own proven mail, calls and Sender Passes
//! verify, and anything else using its name is NOT CONFIRMED or contradicted.
//!
//! | Route | Who | What |
//! |---|---|---|
//! | `POST /v1/senders` | anyone (rate limited) | apply; returns an applicant token and the domain proof tokens |
//! | `GET /v1/senders/{id}` | applicant | tier and every check with its result |
//! | `POST /v1/senders/{id}/check-domains` | applicant | fetch `https://<domain>/.well-known/sentinel-verify.txt` for each domain |
//! | `POST /v1/senders/{id}/send-codes` | applicant | send a six-digit code to each number (text or voice, by the SMS provider) |
//! | `POST /v1/senders/{id}/prove-number` | applicant | enter a code |
//! | `POST /v1/senders/{id}/review` | operator | record a manual identity check or a name decision |
//! | `POST /v1/senders/{id}/suspend` | operator | suspend with a reason code (abuse, identity, domain lost, owner request) |
//! | `GET /v1/senders/export` | operator | registry entries of every listed sender, domain proofs re-checked now |
//! | `GET /v1/network/metrics` | operator | counts by tier and kind |
//!
//! Tiers: 0 applied; 1 controls its domains and numbers (never shown on devices); 2 listed
//! (tier 1 plus organization identity, domain at least 90 days old, safe route on a proven
//! domain, and no name collision with a listed organization). Institution-grade entries
//! (signed contract, beacon, keys in an HSM) are added by the operator as before.
//!
//! No member data passes through here. The applicant token is stored only as a hash.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use sentinel_trust::registry::{normalize_domain, normalize_number, Institution, InstitutionKind, SafeRoute};
use sentinel_trust::sig::PublicKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

/// A domain registered more recently than this is not listed (lookalike domains are new).
pub const MIN_DOMAIN_AGE_SECS: u64 = 90 * 86_400;
/// Applications accepted per hour, in total.
pub const APPLICATIONS_PER_HOUR: usize = 100;
/// How long a number code can be entered.
pub const CODE_TTL_SECS: u64 = 15 * 60;
/// Wrong codes per number before it must be sent again.
pub const CODE_ATTEMPTS: u32 = 5;
/// Codes sent to one number in a day.
pub const CODES_PER_NUMBER_PER_DAY: usize = 3;
pub const WELL_KNOWN: &str = ".well-known/sentinel-verify.txt";

/// Outside services, as plain functions so tests replace them.
#[derive(Clone)]
pub struct Providers {
    /// The body of `https://<domain>/.well-known/sentinel-verify.txt`, if served.
    pub fetch_well_known: fn(&str) -> Option<String>,
    /// Send `code` to `number` by text or voice; true when the provider accepted it.
    pub send_code: fn(&str, &str) -> bool,
    /// When the domain was registered (RDAP), Unix seconds.
    pub rdap: fn(&str) -> Option<u64>,
    /// The legal name of a Legal Entity Identifier (GLEIF), if it exists and is active.
    pub lei_name: fn(&str) -> Option<String>,
    pub clock: fn() -> u64,
}

pub fn fetch_well_known(domain: &str) -> Option<String> {
    // The applicant chooses the domain, so the name may resolve to the service's own network.
    // Connect only to public addresses (F-27): the filtering resolver is the one ureq
    // connects with, so a name that answers differently a second time cannot slip through.
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .redirects(0)
        .resolver(public_only)
        .build();
    let body = agent.get(&format!("https://{domain}/{WELL_KNOWN}")).call().ok()?.into_string().ok()?;
    (body.len() <= 4096).then_some(body)
}

/// Resolve `netloc` (host:port) and keep only public unicast addresses; none left is an error.
pub fn public_only(netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    let all: Vec<_> = netloc.to_socket_addrs()?.collect();
    let public: Vec<_> = all.into_iter().filter(|a| is_public(a.ip())).collect();
    if public.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no public address"));
    }
    Ok(public)
}

/// True for an address on the public internet: not loopback, private, link-local, shared
/// (carrier NAT), documentation, benchmarking, reserved, multicast or unspecified, and for
/// IPv6 also not unique-local, and judged by the IPv4 address it maps or translates to.
pub fn is_public(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_public(IpAddr::V4(m));
            }
            let s = v.segments();
            if s[0] == 0x64 && s[1] == 0xff9b {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)));
            }
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_unique_local()
                || v.is_unicast_link_local()
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || s[0] == 0)
        }
    }
}

/// GLEIF's public API (no key). VERIFY: terms of use for automated lookups.
pub fn gleif_lei_name(lei: &str) -> Option<String> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10)).build();
    let body = agent.get(&format!("https://api.gleif.org/api/v1/lei-records/{lei}")).call().ok()?.into_string().ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    let e = &v["data"]["attributes"]["entity"];
    if e["status"] != "ACTIVE" {
        return None;
    }
    e["legalName"]["name"].as_str().map(String::from)
}

/// No SMS or voice provider is configured: nothing is sent (an account is a GAP).
pub fn no_sms(_: &str, _: &str) -> bool {
    false
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    /// The registered legal name.
    pub legal_name: String,
    /// The name consumers know ("Lakeshore Power").
    pub display_name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub kind: InstitutionKind,
    pub domains: Vec<String>,
    /// Numbers it calls and texts from (E.164).
    #[serde(default)]
    pub numbers: Vec<String>,
    pub safe_route: SafeRoute,
    /// Keys that will sign its Sender Passes.
    #[serde(default)]
    pub pass_keys: Vec<PublicKey>,
    /// Legal Entity Identifier, for the automatic identity check.
    #[serde(default)]
    pub lei: Option<String>,
    /// Where the operator writes about this application (not published).
    pub contact_email: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckResult {
    Pass,
    Fail,
    Pending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckName {
    DomainsProven,
    NumbersProven,
    DomainAge,
    SafeRouteOnDomain,
    NameCollision,
    Identity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuspendReason {
    AbuseReports,
    IdentityMismatch,
    DomainLost,
    OwnerRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NumberProof {
    proven: bool,
    code_hash: Option<String>,
    sent_at: Option<u64>,
    attempts: u32,
    sends: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sender {
    id: String,
    token_sha256: String,
    app: Application,
    applied_at: u64,
    domains_proven: BTreeMap<String, bool>,
    numbers: BTreeMap<String, NumberProof>,
    identity_reviewed: Option<bool>,
    name_override: bool,
    suspended: Option<SuspendReason>,
    listed_at: Option<u64>,
}

#[derive(Default)]
struct Store {
    senders: HashMap<String, Sender>,
    applied: Vec<u64>,
}

#[derive(Clone)]
pub struct Senders {
    store: Arc<Mutex<Store>>,
    providers: Providers,
    /// Organizations already in the registry (from the registry file at start).
    listed: Arc<Vec<Institution>>,
    operator_sha256: [u8; 32],
    token_key: [u8; 32],
    /// Applications are kept in this file (JSON) across restarts.
    file: Option<Arc<std::path::PathBuf>>,
}

impl Senders {
    pub fn new(providers: Providers, listed: Vec<Institution>, operator_token: &str, token_key: [u8; 32]) -> Self {
        Self {
            store: Arc::default(),
            providers,
            listed: Arc::new(listed),
            operator_sha256: sentinel_trust::sha256(operator_token),
            token_key,
            file: None,
        }
    }

    /// Keep applications in `f` (loaded now if it exists). Holds contact addresses and
    /// hashed applicant tokens: the operator's own data, on its own host.
    pub fn with_file(mut self, f: std::path::PathBuf) -> Result<Self, String> {
        if let Ok(t) = std::fs::read_to_string(&f) {
            let list: Vec<Sender> = serde_json::from_str(&t).map_err(|e| format!("{}: {e}", f.display()))?;
            self.lock().senders = list.into_iter().map(|s| (s.id.clone(), s)).collect();
        }
        self.file = Some(Arc::new(f));
        Ok(self)
    }

    fn persist(&self, st: &Store) {
        let Some(f) = &self.file else { return };
        let mut list: Vec<&Sender> = st.senders.values().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        let tmp = f.with_extension("tmp");
        let ok = std::fs::write(&tmp, serde_json::to_string_pretty(&list).expect("serializable"))
            .and_then(|_| std::fs::rename(&tmp, f.as_ref()));
        if let Err(e) = ok {
            eprintln!("senders file: {e}");
        }
    }

    /// Number of applications kept.
    pub fn count(&self) -> usize {
        self.lock().senders.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The content the applicant serves at `https://<domain>/.well-known/sentinel-verify.txt`.
    pub fn domain_token(&self, id: &str, domain: &str) -> String {
        let h =
            sentinel_trust::hmac256(&self.token_key, &[b"sentinel-sender-domain/v1", id.as_bytes(), domain.as_bytes()]);
        format!("sentinel-verify={}", hex::encode(&h[..16]))
    }
}

fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

fn plain(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

fn domain_ok(d: &str) -> bool {
    d == normalize_domain(d)
        && d.contains('.')
        && d.len() <= 253
        && d.split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        // no top-level domain is all digits, so this refuses IP address literals (F-27)
        && !d.rsplit('.').next().is_some_and(|tld| tld.bytes().all(|c| c.is_ascii_digit()))
}

fn words(s: &str) -> String {
    s.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// Does `name` use `listed` (equal, or containing it as whole words)?
fn uses_name(name: &str, listed: &str) -> bool {
    let (n, l) = (words(name), words(listed));
    !l.is_empty() && (n == l || format!(" {n} ").contains(&format!(" {l} ")))
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.contains('@') && !host.contains(':')).then(|| normalize_domain(host))
}

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

impl Application {
    fn validate(&self) -> bool {
        plain(&self.legal_name, 120)
            && plain(&self.display_name, 80)
            && self.aliases.len() <= 5
            && self.aliases.iter().all(|a| plain(a, 80))
            && (1..=5).contains(&self.domains.len())
            && self.domains.iter().all(|d| domain_ok(d))
            && self.numbers.len() <= 10
            && self.numbers.iter().all(|n| (8..=15).contains(&normalize_number(n).len()) && n.trim().starts_with('+'))
            && self.pass_keys.len() <= 4
            && plain(&self.contact_email, 254)
            && self.contact_email.contains('@')
            && self.lei.as_deref().is_none_or(|l| l.len() == 20 && l.bytes().all(|b| b.is_ascii_alphanumeric()))
            && plain(&self.safe_route.phone, 32)
            && url_host(&self.safe_route.url).is_some()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub check: CheckName,
    pub result: CheckResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SenderView {
    pub id: String,
    pub tier: u8,
    pub listed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended: Option<SuspendReason>,
    pub checks: Vec<Check>,
    /// Domain proof tokens: serve each at `https://<domain>/.well-known/sentinel-verify.txt`.
    pub domain_tokens: BTreeMap<String, String>,
}

impl Senders {
    fn checks(&self, s: &Sender, others: &[&Sender]) -> Vec<Check> {
        use CheckResult::*;
        let r = |b: bool| if b { Pass } else { Fail };
        let domains = s.domains_proven.values().all(|x| *x);
        let numbers = s.numbers.values().all(|n| n.proven);
        let t = (self.providers.clock)();
        // domain age: every domain registered long enough ago; unknown is pending
        let mut age = Pass;
        for d in s.domains_proven.keys() {
            match (self.providers.rdap)(d) {
                Some(reg) if reg + MIN_DOMAIN_AGE_SECS <= t => {}
                Some(_) => age = Fail,
                None => {
                    if age == Pass {
                        age = Pending
                    }
                }
            }
        }
        let route_ok =
            url_host(&s.app.safe_route.url).is_some_and(|h| s.domains_proven.iter().any(|(d, ok)| *ok && under(&h, d)));
        // the same organization may re-apply: a listed entry sharing a proven domain is not a collision
        let names: Vec<&String> =
            std::iter::once(&s.app.display_name).chain(&s.app.aliases).chain([&s.app.legal_name]).collect();
        let proven: Vec<&String> = s.domains_proven.iter().filter(|(_, ok)| **ok).map(|(d, _)| d).collect();
        let collides_listed = self.listed.iter().any(|i| {
            let same_org = i.domains.iter().any(|d| proven.iter().any(|p| under(p, &normalize_domain(d))));
            !same_org
                && std::iter::once(&i.name)
                    .chain(&i.aliases)
                    .any(|l| names.iter().any(|n| uses_name(n, l) || uses_name(l, n)))
        });
        let collides_other = others.iter().any(|o| {
            o.id != s.id
                && o.listed_at.is_some()
                && std::iter::once(&o.app.display_name)
                    .chain(&o.app.aliases)
                    .any(|l| names.iter().any(|n| uses_name(n, l) || uses_name(l, n)))
        });
        let collision = if s.name_override { Pass } else { r(!(collides_listed || collides_other)) };
        let identity = match (s.identity_reviewed, s.app.lei.as_deref()) {
            (Some(v), _) => r(v),
            (None, Some(lei)) => match (self.providers.lei_name)(lei) {
                Some(n) => r(words(&n) == words(&s.app.legal_name)),
                None => Fail,
            },
            (None, None) => Pending,
        };
        vec![
            Check { check: CheckName::DomainsProven, result: r(domains) },
            Check { check: CheckName::NumbersProven, result: r(numbers) },
            Check { check: CheckName::DomainAge, result: age },
            Check { check: CheckName::SafeRouteOnDomain, result: r(route_ok) },
            Check { check: CheckName::NameCollision, result: collision },
            Check { check: CheckName::Identity, result: identity },
        ]
    }

    fn tier_of(checks: &[Check]) -> u8 {
        let pass = |n: CheckName| checks.iter().any(|c| c.check == n && c.result == CheckResult::Pass);
        if !(pass(CheckName::DomainsProven) && pass(CheckName::NumbersProven)) {
            0
        } else if checks.iter().all(|c| c.result == CheckResult::Pass) {
            2
        } else {
            1
        }
    }

    /// Recompute checks and tier; records when a sender is first listed.
    fn view(&self, st: &mut Store, id: &str) -> Option<SenderView> {
        let checks = {
            let s = st.senders.get(id)?;
            let others: Vec<&Sender> = st.senders.values().collect();
            self.checks(s, &others)
        };
        let tier = Self::tier_of(&checks);
        let t = (self.providers.clock)();
        let s = st.senders.get_mut(id)?;
        if tier == 2 && s.listed_at.is_none() {
            s.listed_at = Some(t);
        }
        let domain_tokens = s.domains_proven.keys().map(|d| (d.clone(), self.domain_token(id, d))).collect();
        Some(SenderView {
            id: id.to_string(),
            tier,
            listed: tier == 2 && s.suspended.is_none(),
            suspended: s.suspended,
            checks,
            domain_tokens,
        })
    }
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

fn applicant(st: &Store, id: &str, h: &HeaderMap) -> Result<(), StatusCode> {
    let s = st.senders.get(id).ok_or(StatusCode::NOT_FOUND)?;
    let tok = bearer(h).ok_or(StatusCode::UNAUTHORIZED)?;
    if ct_eq(hex::encode(sentinel_trust::sha256(tok)).as_bytes(), s.token_sha256.as_bytes()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn operator(s: &Senders, h: &HeaderMap) -> Result<(), StatusCode> {
    let tok = bearer(h).ok_or(StatusCode::UNAUTHORIZED)?;
    if ct_eq(&sentinel_trust::sha256(tok), &s.operator_sha256) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Applied {
    pub id: String,
    /// Shown once; keep it to check and continue the application.
    pub applicant_token: String,
    pub view: SenderView,
}

async fn apply(State(s): State<Senders>, body: axum::body::Bytes) -> Result<Json<Applied>, StatusCode> {
    let app: Application = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !app.validate() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let t = (s.providers.clock)();
    let mut st = s.lock();
    st.applied.retain(|x| *x + 3600 > t);
    if st.applied.len() >= APPLICATIONS_PER_HOUR {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    st.applied.push(t);
    let id = format!("s-{}", rand_hex(8));
    let token = rand_hex(24);
    let sender = Sender {
        id: id.clone(),
        token_sha256: hex::encode(sentinel_trust::sha256(&token)),
        domains_proven: app.domains.iter().map(|d| (d.clone(), false)).collect(),
        numbers: app
            .numbers
            .iter()
            .map(|n| {
                (
                    normalize_number(n),
                    NumberProof { proven: false, code_hash: None, sent_at: None, attempts: 0, sends: vec![] },
                )
            })
            .collect(),
        app,
        applied_at: t,
        identity_reviewed: None,
        name_override: false,
        suspended: None,
        listed_at: None,
    };
    st.senders.insert(id.clone(), sender);
    let view = s.view(&mut st, &id).expect("just inserted");
    s.persist(&st);
    Ok(Json(Applied { id, applicant_token: token, view }))
}

async fn get_sender(
    State(s): State<Senders>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SenderView>, StatusCode> {
    let mut st = s.lock();
    applicant(&st, &id, &h)?;
    s.view(&mut st, &id).map(Json).ok_or(StatusCode::NOT_FOUND)
}

async fn check_domains(
    State(s): State<Senders>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SenderView>, StatusCode> {
    let domains: Vec<String> = {
        let st = s.lock();
        applicant(&st, &id, &h)?;
        st.senders[&id].domains_proven.keys().cloned().collect()
    };
    // fetch outside the lock
    let results: Vec<(String, bool)> = domains
        .into_iter()
        .map(|d| {
            let want = s.domain_token(&id, &d);
            let ok = (s.providers.fetch_well_known)(&d).is_some_and(|b| b.lines().any(|l| l.trim() == want));
            (d, ok)
        })
        .collect();
    let mut st = s.lock();
    if let Some(snd) = st.senders.get_mut(&id) {
        for (d, ok) in results {
            snd.domains_proven.insert(d, ok);
        }
    }
    let v = s.view(&mut st, &id);
    s.persist(&st);
    v.map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Serialize, Deserialize)]
pub struct CodesSent {
    /// Numbers a code was sent to (normalized digits).
    pub sent: Vec<String>,
    /// Numbers no code could be sent to now (daily limit, or no provider).
    pub not_sent: Vec<String>,
}

fn code_hash(id: &str, number: &str, code: &str) -> String {
    hex::encode(sentinel_trust::sha256(format!("sentinel-sender-code/v1|{id}|{number}|{code}")))
}

async fn send_codes(
    State(s): State<Senders>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<CodesSent>, StatusCode> {
    let t = (s.providers.clock)();
    let mut st = s.lock();
    applicant(&st, &id, &h)?;
    let snd = st.senders.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
    let (mut sent, mut not_sent) = (vec![], vec![]);
    for (n, p) in snd.numbers.iter_mut().filter(|(_, p)| !p.proven) {
        p.sends.retain(|x| *x + 86_400 > t);
        let mut b = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
        let code = format!("{:06}", u64::from_be_bytes(b) % 1_000_000);
        if p.sends.len() < CODES_PER_NUMBER_PER_DAY && (s.providers.send_code)(n, &code) {
            p.sends.push(t);
            p.code_hash = Some(code_hash(&id, n, &code));
            p.sent_at = Some(t);
            p.attempts = 0;
            sent.push(n.clone());
        } else {
            not_sent.push(n.clone());
        }
    }
    s.persist(&st);
    Ok(Json(CodesSent { sent, not_sent }))
}

#[derive(Deserialize)]
pub struct ProveNumber {
    pub number: String,
    pub code: String,
}

async fn prove_number(
    State(s): State<Senders>,
    h: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<SenderView>, StatusCode> {
    let r: ProveNumber = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let t = (s.providers.clock)();
    let mut st = s.lock();
    applicant(&st, &id, &h)?;
    let n = normalize_number(&r.number);
    let snd = st.senders.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
    let p = snd.numbers.get_mut(&n).ok_or(StatusCode::NOT_FOUND)?;
    let live = p.sent_at.is_some_and(|x| x + CODE_TTL_SECS > t) && p.attempts < CODE_ATTEMPTS;
    let Some(want) = p.code_hash.clone().filter(|_| live) else { return Err(StatusCode::GONE) };
    p.attempts += 1;
    if !ct_eq(code_hash(&id, &n, r.code.trim()).as_bytes(), want.as_bytes()) {
        s.persist(&st);
        return Err(StatusCode::FORBIDDEN);
    }
    p.proven = true;
    p.code_hash = None;
    let v = s.view(&mut st, &id);
    s.persist(&st);
    v.map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    /// The operator checked the organization's identity documents: true passes, false fails.
    #[serde(default)]
    pub identity: Option<bool>,
    /// The operator decided a name match with a listed organization is not a collision.
    #[serde(default)]
    pub name_override: Option<bool>,
}

async fn review(
    State(s): State<Senders>,
    h: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<SenderView>, StatusCode> {
    operator(&s, &h)?;
    let r: Review = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut st = s.lock();
    let snd = st.senders.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
    if let Some(v) = r.identity {
        snd.identity_reviewed = Some(v);
    }
    if let Some(v) = r.name_override {
        snd.name_override = v;
    }
    let v = s.view(&mut st, &id);
    s.persist(&st);
    v.map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suspend {
    /// A reason suspends; none reinstates.
    pub reason: Option<SuspendReason>,
}

async fn suspend(
    State(s): State<Senders>,
    h: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<SenderView>, StatusCode> {
    operator(&s, &h)?;
    let r: Suspend = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut st = s.lock();
    st.senders.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?.suspended = r.reason;
    let v = s.view(&mut st, &id);
    s.persist(&st);
    v.map(Json).ok_or(StatusCode::NOT_FOUND)
}

#[derive(Serialize, Deserialize)]
pub struct Export {
    /// Registry entries for `sentinel registry sign --source`.
    pub institutions: Vec<Institution>,
    /// Listed senders left out now, with the reason.
    pub left_out: BTreeMap<String, SuspendReason>,
}

fn slug(name: &str, id: &str) -> String {
    let w = words(name).replace(' ', "-");
    let w: String = w.chars().take(40).collect();
    format!("{}-{}", w.trim_matches('-'), &id[2..6])
}

async fn export(State(s): State<Senders>, h: HeaderMap) -> Result<Json<Export>, StatusCode> {
    operator(&s, &h)?;
    let ids: Vec<String> = {
        let mut st = s.lock();
        let ids: Vec<String> = st.senders.keys().cloned().collect();
        ids.into_iter().filter(|id| s.view(&mut st, id).is_some_and(|v| v.listed)).collect()
    };
    let (mut institutions, mut left_out) = (vec![], BTreeMap::new());
    for id in ids {
        let snd = s.lock().senders[&id].clone();
        // a sender that stopped serving its domain proof is no longer listed (domain sold or lost)
        let lost = snd.app.domains.iter().any(|d| {
            let want = s.domain_token(&id, d);
            !(s.providers.fetch_well_known)(d).is_some_and(|b| b.lines().any(|l| l.trim() == want))
        });
        if lost {
            s.lock().senders.get_mut(&id).expect("listed").suspended = Some(SuspendReason::DomainLost);
            left_out.insert(id, SuspendReason::DomainLost);
            continue;
        }
        let a = snd.app;
        institutions.push(Institution {
            id: slug(&a.display_name, &id),
            name: a.display_name,
            aliases: a.aliases,
            kind: a.kind,
            numbers: a.numbers,
            short_codes: vec![],
            domains: a.domains,
            safe_route: a.safe_route,
            keys: a.pass_keys,
            beacon_url: None,
            emergency_keys: vec![],
            // self-serve senders cannot list automated assistants yet (docs/AGENT-CONTACT.md)
            agents: vec![],
        });
    }
    institutions.sort_by(|a, b| a.id.cmp(&b.id));
    s.persist(&s.lock());
    Ok(Json(Export { institutions, left_out }))
}

#[derive(Serialize, Deserialize, Default)]
pub struct Metrics {
    pub applied: usize,
    pub tier1: usize,
    pub listed: usize,
    pub suspended: usize,
    pub listed_by_kind: BTreeMap<String, usize>,
    /// Median seconds from application to first listing, for listed senders.
    pub median_secs_to_listed: Option<u64>,
}

async fn metrics(State(s): State<Senders>, h: HeaderMap) -> Result<Json<Metrics>, StatusCode> {
    operator(&s, &h)?;
    let mut st = s.lock();
    let ids: Vec<String> = st.senders.keys().cloned().collect();
    let mut m = Metrics { applied: ids.len(), ..Default::default() };
    let mut times = vec![];
    for id in ids {
        let Some(v) = s.view(&mut st, &id) else { continue };
        let snd = &st.senders[&id];
        if v.suspended.is_some() {
            m.suspended += 1;
        } else if v.listed {
            m.listed += 1;
            *m.listed_by_kind.entry(snd.app.kind.as_str().to_string()).or_default() += 1;
        } else if v.tier == 1 {
            m.tier1 += 1;
        }
        if let Some(l) = snd.listed_at {
            times.push(l - snd.applied_at);
        }
    }
    times.sort();
    m.median_secs_to_listed = times.get(times.len() / 2).copied();
    Ok(Json(m))
}

/// Serve sender onboarding on `app`.
pub fn with_senders(app: Router, s: Senders) -> Router {
    app.merge(
        Router::new()
            .route("/v1/senders", post(apply))
            .route("/v1/senders/export", get(export))
            .route("/v1/senders/{id}", get(get_sender))
            .route("/v1/senders/{id}/check-domains", post(check_domains))
            .route("/v1/senders/{id}/send-codes", post(send_codes))
            .route("/v1/senders/{id}/prove-number", post(prove_number))
            .route("/v1/senders/{id}/review", post(review))
            .route("/v1/senders/{id}/suspend", post(suspend))
            .route("/v1/network/metrics", get(metrics))
            .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
            .with_state(s),
    )
}
