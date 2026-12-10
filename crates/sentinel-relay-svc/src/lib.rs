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

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use sentinel_core::guardian::{mailbox_for_token, Envelope, FORMAT, PADDED};
use std::collections::{HashMap, VecDeque};

pub mod gateway;
pub mod intel;
pub use intel::Intel;
use std::sync::{Arc, Mutex};

pub const MAX_QUEUED: usize = 200;
pub const KEEP_SECS: u64 = 14 * 86_400;
const MAX_BODY: usize = 4096;

/// Mailbox id to queued (arrival time, sealed alert).
type Mailboxes = HashMap<String, VecDeque<(u64, Envelope)>>;

#[derive(Clone)]
pub struct Relay {
    boxes: Arc<Mutex<Mailboxes>>,
    pub intel: Intel,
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
        Self { boxes: Arc::default(), intel: Intel::new(intel_key, rand_key(), threshold), clock }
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

/// `GET /v1/advisories`: the newest signed threat advisories (from the watchtower), served
/// as published. Devices verify them against the registry's advisory keys, so the relay
/// cannot add or change one. 404 when none are published.
pub fn with_advisories(app: Router, file: std::path::PathBuf) -> Router {
    let serve = move || {
        let file = file.clone();
        async move {
            match std::fs::read_to_string(&file) {
                Ok(t) if t.len() < 1 << 20 => ([("content-type", "application/json")], t).into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    };
    app.merge(Router::new().route("/v1/advisories", get(serve)))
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
