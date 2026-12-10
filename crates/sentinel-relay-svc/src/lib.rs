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
//! It also collects Shop Check reports (threshold intel, step S10):
//!
//! | Route | Caller | What it does |
//! |---|---|---|
//! | `POST /v1/intel/report` | any device | one signed report that a site (by fingerprint) is a scam store |
//! | `GET /v1/intel/shops` | any device | the key and the fingerprints reported by at least `threshold` different reporters |
//!
//! A site is published only after reports from `threshold` different reporter keys, so
//! one person (or one competitor) cannot get a store flagged alone, and no report says who
//! sent it. Reporter keys are free to make, so this does not yet stop someone creating
//! many keys: production needs device attestation (Play Integrity, App Attest) and the
//! oblivious relay. The relay operator holds the key and so can test guesses against
//! fingerprints; the keyed list only keeps it from being a readable list of addresses.
//!
//! Limits: 4 KB per alert, 200 queued alerts per mailbox, alerts dropped after 14 days.
//! Not built yet: per-sender rate limits, and running it behind the oblivious relay so the
//! relay also cannot see IP addresses.

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use sentinel_core::guardian::{mailbox_for_token, Envelope, FORMAT, PADDED};
use sentinel_core::shop::{week_of, IntelList, IntelReport};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

pub const MAX_QUEUED: usize = 200;
pub const KEEP_SECS: u64 = 14 * 86_400;
const MAX_BODY: usize = 4096;

/// Mailbox id to queued (arrival time, sealed alert).
type Mailboxes = HashMap<String, VecDeque<(u64, Envelope)>>;

/// Fingerprint to the reporter key ids that reported it, and the week of the last report.
type Reports = BTreeMap<String, (BTreeSet<String>, u64)>;

pub const REPORTS_PER_REPORTER_PER_WEEK: usize = 20;
/// Reports older than this many weeks no longer count.
pub const INTEL_WEEKS: u64 = 8;

#[derive(Clone)]
pub struct Relay {
    boxes: Arc<Mutex<Mailboxes>>,
    reports: Arc<Mutex<Reports>>,
    per_reporter: Arc<Mutex<HashMap<(String, u64), usize>>>,
    intel_key: [u8; 32],
    pub threshold: usize,
    clock: fn() -> u64,
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Relay {
    pub fn new(clock: fn() -> u64) -> Self {
        Self::with_intel(clock, rand_key(), 3)
    }

    pub fn with_intel(clock: fn() -> u64, intel_key: [u8; 32], threshold: usize) -> Self {
        Self {
            boxes: Arc::default(),
            reports: Arc::default(),
            per_reporter: Arc::default(),
            intel_key,
            threshold: threshold.max(1),
            clock,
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

fn rand_key() -> [u8; 32] {
    use rand::RngCore;
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

async fn report(State(r): State<Relay>, Json(rep): Json<IntelReport>) -> StatusCode {
    let week = week_of((r.clock)());
    if !rep.verify() || rep.week + 1 < week || rep.week > week {
        return StatusCode::BAD_REQUEST;
    }
    {
        let mut pr = r.per_reporter.lock().unwrap_or_else(|e| e.into_inner());
        pr.retain(|(_, w), _| *w + 1 >= week);
        let n = pr.entry((rep.reporter.id.clone(), week)).or_default();
        if *n >= REPORTS_PER_REPORTER_PER_WEEK {
            return StatusCode::TOO_MANY_REQUESTS;
        }
        *n += 1;
    }
    let mut g = r.reports.lock().unwrap_or_else(|e| e.into_inner());
    let e = g.entry(rep.fingerprint).or_default();
    e.0.insert(rep.reporter.id);
    e.1 = e.1.max(rep.week);
    StatusCode::ACCEPTED
}

async fn shops(State(r): State<Relay>) -> Json<IntelList> {
    let week = week_of((r.clock)());
    let mut g = r.reports.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, (_, w)| *w + INTEL_WEEKS > week);
    Json(IntelList {
        key: r.intel_key.iter().map(|b| format!("{b:02x}")).collect(),
        threshold: r.threshold,
        fingerprints: g.iter().filter(|(_, (who, _))| who.len() >= r.threshold).map(|(f, _)| f.clone()).collect(),
    })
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
    Ok(Json(q.into_iter().map(|(_, e)| e).collect()))
}

pub fn router(r: Relay) -> Router {
    Router::new()
        .route("/v1/guardian/{mailbox}", post(post_alert))
        .route("/v1/guardian", get(collect))
        .route("/v1/intel/report", post(report))
        .route("/v1/intel/shops", get(shops))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(r)
}
