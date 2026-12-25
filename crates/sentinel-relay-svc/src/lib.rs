//! The guardian alert relay (step S9 delivery).
//!
//! | Route | Caller | What it does |
//! |---|---|---|
//! | `POST /v1/guardian/{mailbox}` | the protected person's device | queue one sealed alert |
//! | `GET /v1/guardian` | the guardian's device, `Authorization: Bearer <read token>` | collect and delete the queued alerts |
//!
//! The relay learns as little as the format allows. Alerts are sealed to the guardian and
//! padded to one size, so it cannot read them or tell a pairing, an alert and a daily
//! summary apart. A mailbox id is a hash of the guardian's read token: posting needs the
//! id, collecting needs the token, so a device can post but not read, and anyone who sees
//! the relay's memory can do neither. The relay keeps no account, name or phone number and
//! logs no addresses.
//!
//! It also serves Shop Check (details and limits in [`intel`]):
//!
//! | Route | Caller | What it does |
//! |---|---|---|
//! | `POST /v1/intel/register` | any device, once per reporter key | proof of work, signed |
//! | `POST /v1/intel/report` | a registered device | one signed report that a site (by keyed fingerprint) is a scam store |
//! | `GET /v1/intel/shops` | any device | the key, reported stores past the threshold, the lookalike watch list |
//! | `GET /v1/domain-age/{domain}` | any device | when the domain was registered (public RDAP data, cached) |
//!
//! Limits: 4 KB per alert, 200 queued alerts per mailbox, alerts dropped after 14 days.
//! Not built yet: per-sender rate limits, and running it behind the oblivious relay so the
//! relay also cannot see IP addresses.

#![forbid(unsafe_code)]

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use sentinel_core::guardian::{mailbox_for_token, Envelope, FORMAT, PADDED};
use std::collections::{HashMap, VecDeque};

pub mod billing;
pub mod gateway;
pub mod intel;
pub mod persist;
pub mod proxy;
pub mod report;
pub mod senders;
pub use intel::Intel;
use std::sync::{Arc, Mutex};

pub const MAX_QUEUED: usize = 200;
pub const KEEP_SECS: u64 = 14 * 86_400;
/// A sealed alert (hex) plus the envelope fields.
const MAX_BODY: usize = (PADDED + 16) * 2 + 1024;

/// Mailbox id to queued (arrival time, sealed alert).
type Mailboxes = HashMap<String, VecDeque<(u64, Envelope)>>;

#[derive(Clone)]
pub struct Relay {
    boxes: Arc<Mutex<Mailboxes>>,
    pub intel: Intel,
    clock: fn() -> u64,
    /// Where the state is kept across restarts (`--state-file`); none keeps it in memory only.
    pub store: Option<persist::Store>,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Relay {
    pub fn new(clock: fn() -> u64) -> Self {
        Self::with_intel(clock, rand_key(), 3)
    }

    pub fn with_intel(clock: fn() -> u64, intel_key: [u8; 32], threshold: usize) -> Self {
        Self { boxes: Arc::default(), intel: Intel::new(intel_key, rand_key(), threshold), clock, store: None }
    }

    /// Everything [`persist`] keeps.
    pub fn snapshot(&self) -> persist::Snapshot {
        let b = self.boxes.lock().unwrap_or_else(|e| e.into_inner());
        let mut mailboxes: Vec<_> = b.iter().map(|(k, q)| (k.clone(), q.iter().cloned().collect())).collect();
        mailboxes.sort_by(|a: &(String, Vec<_>), b| a.0.cmp(&b.0));
        persist::Snapshot { intel: self.intel.snapshot(), mailboxes }
    }

    /// Put back a saved state (at start, before serving). Alerts past [`KEEP_SECS`] are dropped.
    pub fn restore(&mut self, s: persist::Snapshot) -> Result<(), String> {
        self.intel.restore(s.intel)?;
        let mut b = self.boxes.lock().unwrap_or_else(|e| e.into_inner());
        for (k, q) in s.mailboxes {
            if valid_mailbox(&k) {
                b.insert(k, q.into_iter().take(MAX_QUEUED).collect());
            }
        }
        drop(b);
        self.sweep();
        Ok(())
    }

    /// Note a change for the next write of the state file.
    pub fn changed(&self) {
        if let Some(s) = &self.store {
            s.mark();
        }
    }

    /// Drop alerts older than [`KEEP_SECS`] and empty mailboxes.
    pub fn sweep(&self) {
        let t = (self.clock)();
        let mut b = self.boxes.lock().unwrap_or_else(|e| e.into_inner());
        b.retain(|_, q| {
            q.retain(|(at, _)| at + KEEP_SECS > t);
            !q.is_empty()
        });
    }

    pub fn queued(&self) -> usize {
        self.boxes.lock().unwrap_or_else(|e| e.into_inner()).values().map(VecDeque::len).sum()
    }
}

pub(crate) fn rand_key() -> [u8; 32] {
    use rand::RngCore;
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

fn valid_mailbox(m: &str) -> bool {
    m.len() == 32 && m.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

async fn post_alert(State(r): State<Relay>, Path(mailbox): Path<String>, Json(env): Json<Envelope>) -> StatusCode {
    // a sealed alert is always (PADDED + 16-byte tag) bytes, hex encoded
    if !valid_mailbox(&mailbox) || env.mailbox != mailbox || env.format != FORMAT || env.ct.len() != (PADDED + 16) * 2 {
        return StatusCode::BAD_REQUEST;
    }
    let t = (r.clock)();
    let mut b = r.boxes.lock().unwrap_or_else(|e| e.into_inner());
    let q = b.entry(mailbox).or_default();
    if q.len() >= MAX_QUEUED {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    q.push_back((t, env));
    drop(b);
    r.changed();
    StatusCode::ACCEPTED
}

async fn collect(State(r): State<Relay>, headers: HeaderMap) -> Result<Json<Vec<Envelope>>, StatusCode> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let mailbox = mailbox_for_token(token).ok_or(StatusCode::UNAUTHORIZED)?;
    r.sweep();
    let q = r.boxes.lock().unwrap_or_else(|e| e.into_inner()).remove(&mailbox).unwrap_or_default();
    if !q.is_empty() {
        r.changed();
    }
    Ok(Json(q.into_iter().map(|(_, e)| e).collect()))
}

/// `GET /v1/advisories`: the newest signed threat advisories (from the watchtower), served
/// as published. Devices verify them against the registry's advisory keys, so the relay
/// cannot add or change one. 404 when none are published.
pub fn with_advisories(app: Router, file: std::path::PathBuf) -> Router {
    serve_file(app, "/v1/advisories", file)
}

/// `GET /v1/registry`: the newest signed institution registry, served as published.
/// Devices verify it against the root key built into the app and refuse an older serial,
/// so the service cannot forge or roll it back.
pub fn with_registry(app: Router, file: std::path::PathBuf) -> Router {
    serve_file(app, "/v1/registry", file)
}

/// `GET /v1/registry/federated`: the newest federated registry bundle (2 of 3 signers, a
/// witnessed transparency-log checkpoint and consistency proofs from every earlier log size;
/// docs/spec/verified-contact.md section 9), served as published. Devices check it offline,
/// so the service cannot forge it, hide it from the log or fork the history.
pub fn with_federated_registry(app: Router, file: std::path::PathBuf) -> Router {
    serve_file(app, "/v1/registry/federated", file)
}

fn serve_file(app: Router, route: &'static str, file: std::path::PathBuf) -> Router {
    let serve = move || {
        let file = file.clone();
        async move {
            match std::fs::read_to_string(&file) {
                Ok(t) if t.len() < 8 << 20 => ([("content-type", "application/json")], t).into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    };
    app.merge(Router::new().route(route, get(serve)))
}

type BeaconCache = Arc<Mutex<HashMap<String, (std::time::Instant, String)>>>;

/// Emergency stop notices in force, by institution id (signed JSON as posted).
pub type Stops = Arc<Mutex<HashMap<String, String>>>;

/// `POST /v1/stop`: an emergency stop notice (`sentinel_trust::stop`) signed by an
/// institution's or the operator's offline emergency key, checked here against the registry
/// release this service serves (`registry_file`) and kept in `stops_file` across restarts.
/// From then on `GET /v1/beacon/{institution}` answers with the notice instead of the beacon,
/// on the request devices already make every minute, so every enrolled device revokes the
/// named keys within about a minute. Anyone may post: only a valid signature is accepted, and
/// a notice can only take trust away. It stays in force until the operator removes it from
/// the file after the institution has new keys in a registry release (docs/BREACH-CONTAINMENT.md).
pub fn with_stops(
    app: Router,
    registry_file: std::path::PathBuf,
    stops_file: Option<std::path::PathBuf>,
) -> (Router, Stops) {
    let loaded: HashMap<String, String> = stops_file
        .as_ref()
        .and_then(|f| std::fs::read_to_string(f).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let stops: Stops = Arc::new(Mutex::new(loaded));
    let st = stops.clone();
    let post_stop = move |body: axum::body::Bytes| {
        let (stops, registry_file, stops_file) = (st.clone(), registry_file.clone(), stops_file.clone());
        async move {
            let Ok(notice) = serde_json::from_slice::<sentinel_trust::stop::SignedStop>(&body) else {
                return (StatusCode::BAD_REQUEST, "not a stop notice").into_response();
            };
            let reg: Option<sentinel_trust::registry::SignedRegistry> =
                std::fs::read_to_string(&registry_file).ok().and_then(|t| serde_json::from_str(&t).ok());
            let Some(reg) = reg else { return (StatusCode::SERVICE_UNAVAILABLE, "no registry").into_response() };
            if let Err(e) = notice.verify_against(&reg.body) {
                return (StatusCode::FORBIDDEN, format!("refused: {e}")).into_response();
            }
            let id = notice.stop.institution.clone();
            let mut g = stops.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(id.clone(), String::from_utf8_lossy(&body).into_owned());
            if let Some(f) = &stops_file {
                let tmp = f.with_extension("tmp");
                if std::fs::write(&tmp, serde_json::to_string(&*g).unwrap_or_default()).is_err()
                    || std::fs::rename(&tmp, f).is_err()
                {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "stop accepted in memory but not saved")
                        .into_response();
                }
            }
            eprintln!("emergency stop in force for {id}");
            Json(serde_json::json!({ "institution": id, "in_force": true })).into_response()
        }
    };
    let app = app.merge(Router::new().route("/v1/stop", post(post_stop)).layer(DefaultBodyLimit::max(16 * 1024)));
    (app, stops)
}

/// `GET /v1/beacon/{institution}`: the institution's latest signed beacon, fetched by this
/// service from the institution's beacon address (`sources`: id to URL) and cached for 20
/// seconds. Reached through the oblivious relay, so the institution sees only this service
/// asking, and this service never sees which device asked. Devices verify the signature.
pub fn with_beacon_proxy(app: Router, sources: HashMap<String, String>) -> Router {
    with_beacon_proxy_and_stops(app, sources, None)
}

/// [`with_beacon_proxy`], answering with the emergency stop notice in force for an
/// institution ([`with_stops`]) instead of its beacon. The institution's own server is not
/// asked at all then, so a breached beacon server cannot suppress the notice.
/// One HTTP agent for every fetch from institutions' services, keeping connections open for
/// reuse (`ureq::get` made a new agent, and so a new connection, per fetch).
fn institution_agent() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| ureq::AgentBuilder::new().max_idle_connections(256).max_idle_connections_per_host(256).build())
}

pub fn with_beacon_proxy_and_stops(app: Router, sources: HashMap<String, String>, stops: Option<Stops>) -> Router {
    let cache: BeaconCache = Arc::new(Mutex::new(HashMap::new()));
    // One fetch per institution at a time: when the cache entry expires under load, the first
    // request fetches and the rest wait for its answer instead of all asking the institution
    // at once (0.04% of beacon requests failed with 502 at 64 and 256 simulated devices).
    let fetching: HashMap<String, Arc<tokio::sync::Mutex<()>>> =
        sources.keys().map(|k| (k.clone(), Arc::new(tokio::sync::Mutex::new(())))).collect();
    let fetching = Arc::new(fetching);
    let sources = Arc::new(sources);
    let sources_for_ask = sources.clone();
    let serve = move |Path(id): Path<String>| {
        let (cache, sources, stops, fetching) = (cache.clone(), sources.clone(), stops.clone(), fetching.clone());
        async move {
            if let Some(notice) =
                stops.as_ref().and_then(|s| s.lock().unwrap_or_else(|e| e.into_inner()).get(&id).cloned())
            {
                return ([("content-type", "application/json")], notice).into_response();
            }
            let Some(url) = sources.get(&id).cloned() else { return StatusCode::NOT_FOUND.into_response() };
            let fresh = |cache: &BeaconCache| {
                cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .filter(|(at, _)| at.elapsed() < std::time::Duration::from_secs(20))
                    .map(|(_, body)| body.clone())
            };
            if let Some(body) = fresh(&cache) {
                return ([("content-type", "application/json")], body).into_response();
            }
            let Some(gate) = fetching.get(&id).cloned() else { return StatusCode::NOT_FOUND.into_response() };
            let _one = gate.lock().await;
            // another request may have fetched it while this one waited
            if let Some(body) = fresh(&cache) {
                return ([("content-type", "application/json")], body).into_response();
            }
            let fetched = tokio::task::spawn_blocking(move || -> Result<String, String> {
                let r = institution_agent()
                    .get(&url)
                    .timeout(std::time::Duration::from_secs(5))
                    .call()
                    .map_err(|e| e.to_string())?;
                let mut s = String::new();
                use std::io::Read;
                r.into_reader().take(8 << 20).read_to_string(&mut s).map_err(|e| e.to_string())?;
                Ok(s)
            })
            .await;
            match fetched {
                Ok(Ok(body)) => {
                    cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(id, (std::time::Instant::now(), body.clone()));
                    ([("content-type", "application/json")], body).into_response()
                }
                Ok(Err(e)) => {
                    // the institution's server, never a member: safe to log
                    eprintln!("beacon fetch for {id} failed: {e}");
                    StatusCode::BAD_GATEWAY.into_response()
                }
                Err(_) => StatusCode::BAD_GATEWAY.into_response(),
            }
        }
    };
    app.merge(Router::new().route("/v1/beacon/{institution}", get(serve)))
        .merge(forwarder(sources_for_ask.clone(), "/v1/ask/{institution}", "/ask"))
        .merge(forwarder(sources_for_ask.clone(), "/v1/member-key/{institution}", "/member-key"))
        .merge(forwarder(sources_for_ask, "/v1/member-verify/answer/{institution}", "/member-verify/answer"))
}

/// Member requests forwarded to the institution's service next to its beacon
/// (`.../v1/beacon` becomes `.../v1<suffix>`): `POST /v1/ask/{institution}`, a member alert
/// for the fraud team (docs/MEMBER-ALERTS.md); `POST /v1/member-key/{institution}` and
/// `POST /v1/member-verify/answer/{institution}`, caller verification
/// (docs/CALLER-VERIFICATION.md). Reached through the oblivious relay, so the institution
/// never sees the phone's address; this service sees a tag that changes every minute and
/// cannot tell which member sent it. Still forwarded during an emergency stop: members
/// reaching their institution matter most then.
fn forwarder(sources: Arc<HashMap<String, String>>, route: &'static str, suffix: &'static str) -> Router {
    let forward = move |Path(id): Path<String>, body: axum::body::Bytes| {
        let sources = sources.clone();
        async move {
            let Some(url) = sources.get(&id).and_then(|u| u.strip_suffix("/beacon")).map(|b| format!("{b}{suffix}"))
            else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if serde_json::from_slice::<serde_json::Value>(&body).is_err() {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let sent = tokio::task::spawn_blocking(move || -> Result<(u16, String), String> {
                let r = match institution_agent()
                    .post(&url)
                    .set("content-type", "application/json")
                    .timeout(std::time::Duration::from_secs(8))
                    .send_bytes(&body)
                {
                    Ok(r) => r,
                    Err(ureq::Error::Status(code, _)) => return Ok((code, String::new())),
                    Err(e) => return Err(e.to_string()),
                };
                let mut s = String::new();
                use std::io::Read;
                r.into_reader().take(4096).read_to_string(&mut s).map_err(|e| e.to_string())?;
                Ok((200, s))
            })
            .await;
            match sent {
                Ok(Ok((200, body))) => ([("content-type", "application/json")], body).into_response(),
                Ok(Ok((code, _))) => StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY).into_response(),
                _ => StatusCode::BAD_GATEWAY.into_response(),
            }
        }
    };
    Router::new().route(route, post(forward)).layer(DefaultBodyLimit::max(4096))
}

type RangeCache = Arc<Mutex<HashMap<String, (std::time::Instant, String)>>>;

/// Prefixes kept in the breach range cache before it is cleared (each answer is about 30 KB).
const BREACH_CACHE_MAX: usize = 2048;

/// `GET /v1/breach/range/{prefix}`: the Pwned Passwords range for a five-character hash
/// prefix, fetched by this service from `upstream` (normally `https://api.pwnedpasswords.com`)
/// with padding on, and cached for an hour. Reached through the oblivious relay, so the breach
/// service sees only this service, and this service never sees which device asked; the device
/// sent only 5 of the 40 hash characters and matches the rest itself.
pub fn with_breach_proxy(app: Router, upstream: String) -> Router {
    let cache: RangeCache = Arc::new(Mutex::new(HashMap::new()));
    let upstream = Arc::new(upstream.trim_end_matches('/').to_string());
    let serve = move |Path(prefix): Path<String>| {
        let (cache, upstream) = (cache.clone(), upstream.clone());
        async move {
            if !sentinel_shield::breach::valid_prefix(&prefix) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            if let Some((at, body)) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&prefix) {
                if at.elapsed() < std::time::Duration::from_secs(3600) {
                    return ([("content-type", "text/plain")], body.clone()).into_response();
                }
            }
            let url = format!("{upstream}/range/{prefix}");
            let fetched = tokio::task::spawn_blocking(move || -> Result<String, String> {
                let r = ureq::get(&url)
                    .set("Add-Padding", "true")
                    .set("User-Agent", "Sentinel-breach-check")
                    .timeout(std::time::Duration::from_secs(8))
                    .call()
                    .map_err(|e| e.to_string())?;
                let mut s = String::new();
                use std::io::Read;
                r.into_reader().take(2 << 20).read_to_string(&mut s).map_err(|e| e.to_string())?;
                Ok(s)
            })
            .await;
            match fetched {
                Ok(Ok(body)) => {
                    let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
                    if c.len() >= BREACH_CACHE_MAX {
                        c.clear();
                    }
                    c.insert(prefix, (std::time::Instant::now(), body.clone()));
                    ([("content-type", "text/plain")], body).into_response()
                }
                _ => StatusCode::BAD_GATEWAY.into_response(),
            }
        }
    };
    app.merge(Router::new().route("/v1/breach/range/{prefix}", get(serve)))
}

/// Range answers are padded to this many lines so their size reveals nothing.
pub const EXPOSURE_RANGE_LINES: usize = 64;

/// `GET /v1/exposure/range/{prefix}` (change order 3): breached email and phone hashes whose
/// SHA-256 starts with the six-character prefix, as `SUFFIX:COUNT` lines padded with random
/// count-0 lines to a fixed size. The device sent only the prefix and matches the rest itself.
///
/// `range_file` lines are `FULLHASH:COUNT`. TEST DATA ONLY until a breach data licence that
/// allows partial-hash email and phone lookups is signed (GAP); then this route fetches from
/// that provider the way `/v1/breach/range` does.
pub fn with_exposure_ranges(app: Router, range_file: &str) -> Router {
    let mut by_prefix: HashMap<String, Vec<String>> = HashMap::new();
    for l in range_file.lines() {
        let Some((h, c)) = l.trim().split_once(':') else { continue };
        let h = h.trim().to_ascii_uppercase();
        if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) && c.trim().parse::<u64>().is_ok() {
            let p = sentinel_shield::exposure::PREFIX_LEN;
            by_prefix.entry(h[..p].to_string()).or_default().push(format!("{}:{}", &h[p..], c.trim()));
        }
    }
    let by_prefix = Arc::new(by_prefix);
    let serve = move |Path(prefix): Path<String>| {
        let by_prefix = by_prefix.clone();
        async move {
            if !sentinel_shield::exposure::valid_prefix(&prefix) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            let mut lines: Vec<String> = by_prefix.get(&prefix).cloned().unwrap_or_default();
            lines.truncate(EXPOSURE_RANGE_LINES);
            use rand::Rng;
            let mut rng = rand::thread_rng();
            while lines.len() < EXPOSURE_RANGE_LINES {
                let pad: [u8; 29] = rng.gen();
                lines.push(format!("{}:0", &hex::encode_upper(pad)[..58]));
            }
            lines.sort();
            ([("content-type", "text/plain")], lines.join("\n")).into_response()
        }
    };
    app.merge(Router::new().route("/v1/exposure/range/{prefix}", get(serve)))
}

pub fn router(r: Relay) -> Router {
    Router::new()
        .route("/v1/guardian/{mailbox}", post(post_alert))
        .route("/v1/guardian", get(collect))
        .route("/v1/intel/register", post(intel::register))
        .route("/v1/intel/report", post(intel::report))
        .route("/v1/intel/shops", get(intel::shops))
        .route("/v1/domain-age/{domain}", get(intel::domain_age))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(r)
}
