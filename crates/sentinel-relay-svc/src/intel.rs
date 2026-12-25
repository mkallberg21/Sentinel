//! Threshold intel for Shop Check (step S10), the lookalike watch list and domain age.
//!
//! A store is published only when it has been reported by at least `threshold`
//! **registered, mature** reporter keys **from at least `threshold` different networks**:
//!
//! - Registration costs a proof of work (`pow_bits`), so keys are not free to mass-produce.
//! - A key's reports count only once the key is `maturity_secs` old (a day by default), so
//!   a burst of new keys cannot flag a store; reports filed earlier are kept and count when
//!   the key matures.
//! - Reports from one network (IPv4 /24, IPv6 /48) count once per store, so one person on
//!   one connection cannot reach the threshold with many keys. Networks are stored as keyed
//!   hashes, not addresses.
//!
//! What this does not stop: a well-resourced attacker with many networks and days of
//! patience. Device attestation (Play Integrity on Android, App Attest on iOS) is the
//! production answer and needs the publisher's Google and Apple developer accounts; the
//! `attested` count is reported so a later policy can require it.

use axum::extract::{ConnectInfo, Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use sentinel_core::shop::{intel_fingerprint, week_of, IntelList, IntelReport, ReporterRegistration};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

pub const REPORTS_PER_REPORTER_PER_WEEK: usize = 20;
/// Reports older than this many weeks no longer count.
pub const INTEL_WEEKS: u64 = 8;
pub const DEFAULT_POW_BITS: u32 = 20;
pub const DEFAULT_MATURITY_SECS: u64 = 86_400;
const AGE_CACHE_SECS: u64 = 7 * 86_400;

#[derive(Default)]
struct Store {
    /// reporter key id -> registered at
    reporters: HashMap<String, u64>,
    /// fingerprint -> reporter key id -> (network hash, week)
    reports: BTreeMap<String, BTreeMap<String, (String, u64)>>,
    per_reporter: HashMap<(String, u64), usize>,
    /// site -> (looked up at, registered at)
    ages: HashMap<String, (u64, Option<u64>)>,
}

#[derive(Clone)]
pub struct Intel {
    store: Arc<Mutex<Store>>,
    pub key: [u8; 32],
    net_salt: [u8; 32],
    pub threshold: usize,
    pub pow_bits: u32,
    pub maturity_secs: u64,
    /// Fingerprints of lookalike sites from the watch (see the `sentinel-watch` tool).
    pub watch: Arc<Mutex<BTreeSet<String>>>,
    /// Registration time of a domain (RDAP). Replaced in tests.
    pub rdap: fn(&str) -> Option<u64>,
    /// Proxies whose `X-Forwarded-For` names the reporter's address (see proxy.rs).
    pub proxies: crate::proxy::TrustedProxies,
}

/// The intel state kept across restarts ([`crate::persist`]). Domain ages are a cache and
/// are not kept.
#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IntelSnapshot {
    pub key: String,
    pub net_salt: String,
    pub reporters: BTreeMap<String, u64>,
    pub reports: BTreeMap<String, BTreeMap<String, (String, u64)>>,
    pub per_reporter: Vec<(String, u64, usize)>,
}

impl Intel {
    pub fn snapshot(&self) -> IntelSnapshot {
        let g = self.lock();
        let mut per_reporter: Vec<_> = g.per_reporter.iter().map(|((k, w), n)| (k.clone(), *w, *n)).collect();
        per_reporter.sort();
        IntelSnapshot {
            key: hex_of(&self.key),
            net_salt: hex_of(&self.net_salt),
            reporters: g.reporters.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            reports: g.reports.clone(),
            per_reporter,
        }
    }

    /// Put back saved intel, including its fingerprint key and network salt, so published
    /// fingerprints and network counts mean the same after a restart.
    pub fn restore(&mut self, s: IntelSnapshot) -> Result<(), String> {
        let k32 = |h: &str| -> Result<[u8; 32], String> {
            hex::decode(h).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| "relay state: bad intel key".to_string())
        };
        self.key = k32(&s.key)?;
        self.net_salt = k32(&s.net_salt)?;
        let mut g = self.lock();
        g.reporters = s.reporters.into_iter().collect();
        g.reports = s.reports;
        g.per_reporter = s.per_reporter.into_iter().map(|(k, w, n)| ((k, w), n)).collect();
        Ok(())
    }

    pub fn new(key: [u8; 32], net_salt: [u8; 32], threshold: usize) -> Self {
        Self {
            store: Arc::default(),
            key,
            net_salt,
            threshold: threshold.max(1),
            pow_bits: DEFAULT_POW_BITS,
            maturity_secs: DEFAULT_MATURITY_SECS,
            watch: Arc::default(),
            rdap: rdap_lookup,
            proxies: crate::proxy::TrustedProxies::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Load a watch file (`{"entries": [{"domain": ...}, ...]}`) as fingerprints.
    pub fn load_watch(&self, json: &str) -> Result<usize, String> {
        let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let set: BTreeSet<String> = v["entries"]
            .as_array()
            .ok_or("watch file has no entries")?
            .iter()
            .filter_map(|e| e["domain"].as_str())
            .map(|d| intel_fingerprint(&self.key, &sentinel_core::shop::registrable(&d.to_ascii_lowercase())))
            .collect();
        let n = set.len();
        *self.watch.lock().unwrap_or_else(|e| e.into_inner()) = set;
        Ok(n)
    }

    fn network(&self, ip: IpAddr) -> String {
        let prefix = match ip {
            IpAddr::V4(a) => {
                let o = a.octets();
                format!("v4|{}.{}.{}", o[0], o[1], o[2])
            }
            IpAddr::V6(a) => {
                let s = a.segments();
                format!("v6|{:x}:{:x}:{:x}", s[0], s[1], s[2])
            }
        };
        hex_of(&sentinel_trust::hmac256(&self.net_salt, &[prefix.as_bytes()])[..12])
    }

    /// Fingerprints that meet the threshold at time `t`.
    pub fn published(&self, t: u64) -> Vec<String> {
        let week = week_of(t);
        let mut g = self.lock();
        let reporters = g.reporters.clone();
        g.reports.retain(|_, by| {
            by.retain(|_, (_, w)| *w + INTEL_WEEKS > week);
            !by.is_empty()
        });
        g.reports
            .iter()
            .filter(|(_, by)| {
                let mature: Vec<&(String, u64)> = by
                    .iter()
                    .filter(|(k, _)| reporters.get(*k).is_some_and(|at| at + self.maturity_secs <= t))
                    .map(|(_, v)| v)
                    .collect();
                let nets: BTreeSet<&String> = mature.iter().map(|(n, _)| n).collect();
                mature.len() >= self.threshold && nets.len() >= self.threshold
            })
            .map(|(f, _)| f.clone())
            .collect()
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Look up a domain's registration date through the public RDAP bootstrap.
pub fn rdap_lookup(domain: &str) -> Option<u64> {
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10)).redirects(4).build();
    let body = agent.get(&format!("https://rdap.org/domain/{domain}")).call().ok()?.into_string().ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    sentinel_core::shop::rdap_registered(&v)
}

fn peer(ci: Option<Extension<ConnectInfo<SocketAddr>>>) -> IpAddr {
    ci.map(|c| c.0 .0.ip()).unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

pub async fn register(State(r): State<crate::Relay>, Json(reg): Json<ReporterRegistration>) -> StatusCode {
    let i = &r.intel;
    if !reg.verify(i.pow_bits) {
        return StatusCode::BAD_REQUEST;
    }
    let t = (r.clock)();
    i.lock().reporters.entry(reg.reporter.id).or_insert(t);
    r.changed();
    StatusCode::CREATED
}

pub async fn report(
    State(r): State<crate::Relay>,
    ci: Option<Extension<ConnectInfo<SocketAddr>>>,
    via_gateway: Option<Extension<crate::gateway::NetworkTag>>,
    headers: axum::http::HeaderMap,
    Json(rep): Json<IntelReport>,
) -> StatusCode {
    let i = &r.intel;
    let week = week_of((r.clock)());
    if !rep.verify() || rep.week + 1 < week || rep.week > week {
        return StatusCode::BAD_REQUEST;
    }
    // through the oblivious gateway the device's address is not known here: use the
    // relay's network tag (see gateway.rs); direct requests use the connection's address
    let net = match via_gateway {
        Some(Extension(t)) => hex_of(&sentinel_trust::hmac256(&i.net_salt, &[t.0.as_bytes()])[..12]),
        None => i.network(i.proxies.client(peer(ci), &headers)),
    };
    let mut g = i.lock();
    if !g.reporters.contains_key(&rep.reporter.id) {
        return StatusCode::FORBIDDEN; // register the key first
    }
    g.per_reporter.retain(|(_, w), _| *w + 1 >= week);
    let n = g.per_reporter.entry((rep.reporter.id.clone(), week)).or_default();
    if *n >= REPORTS_PER_REPORTER_PER_WEEK {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    *n += 1;
    g.reports.entry(rep.fingerprint).or_default().insert(rep.reporter.id, (net, rep.week));
    drop(g);
    r.changed();
    StatusCode::ACCEPTED
}

pub async fn shops(State(r): State<crate::Relay>) -> Json<IntelList> {
    let i = &r.intel;
    Json(IntelList {
        key: hex_of(&i.key),
        threshold: i.threshold,
        fingerprints: i.published((r.clock)()),
        watch: i.watch.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect(),
        pow_bits: i.pow_bits,
    })
}

#[derive(Serialize)]
pub struct DomainAge {
    pub domain: String,
    /// Unix time of registration, when the registry publishes it.
    pub registered: Option<u64>,
}

/// `GET /v1/domain-age/{domain}`: the registration date, cached for a week. Only the
/// registrable domain is accepted (no paths); the relay keeps no record of who asked.
pub async fn domain_age(
    State(r): State<crate::Relay>,
    Path(domain): Path<String>,
) -> Result<Json<DomainAge>, StatusCode> {
    let d = domain.to_ascii_lowercase();
    let ok = d.len() <= 253
        && d.contains('.')
        && d.split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    if !ok || sentinel_core::shop::registrable(&d) != d {
        return Err(StatusCode::BAD_REQUEST);
    }
    let t = (r.clock)();
    if let Some((at, reg)) = r.intel.lock().ages.get(&d).copied() {
        if at + AGE_CACHE_SECS > t {
            return Ok(Json(DomainAge { domain: d, registered: reg }));
        }
    }
    let f = r.intel.rdap;
    let q = d.clone();
    let reg = tokio::task::spawn_blocking(move || f(&q)).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut g = r.intel.lock();
    if g.ages.len() > 100_000 {
        g.ages.clear();
    }
    g.ages.insert(d.clone(), (t, reg));
    Ok(Json(DomainAge { domain: d, registered: reg }))
}
