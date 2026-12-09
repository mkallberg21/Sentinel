//! The service a financial institution runs (or K6 runs for it) for steps S3 and S5.
//!
//! | Route | Caller | What it does |
//! |---|---|---|
//! | `POST /v1/enroll` | institution (API key) | create the pairwise secret for a customer; returns an enrollment link the customer's Sentinel app scans |
//! | `POST /v1/contacts` | institution dialer, texting or mail system (API key) | record that the institution contacted a customer now |
//! | `POST /v1/pass` | institution mail or messaging system (API key) | issue a Sender Pass for one message |
//! | `GET /v1/beacon` | anyone, through the oblivious relay | the latest signed beacon (fingerprints only) |
//!
//! The beacon is rebuilt every minute and on demand when older than a minute. It holds
//! 32-bit fingerprints of keyed tokens; it names no customer and no number.
//!
//! This build keeps state in memory with an optional JSON state file for development. In
//! production the signing key lives in an HSM and the customer secrets in the
//! institution's own database, encrypted; both are milestone 3 deployment work.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
pub use sentinel_core::beacon::{enrollment_uri, parse_enrollment_uri};
use sentinel_core::beacon::{BeaconPublisher, SignedBeacon};
use sentinel_core::Channel;
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::sig::KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub struct Inner {
    pub institution: String,
    publisher: BeaconPublisher,
    pass_key: KeyPair,
    customers: HashMap<String, Zeroizing<[u8; 32]>>,
    latest: Option<SignedBeacon>,
    api_key_hash: [u8; 32],
    clock: fn() -> u64,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Mutex<Inner>>);

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl AppState {
    pub fn new(institution: &str, key: KeyPair, api_key: &str, clock: fn() -> u64) -> Self {
        let pass_key = KeyPair::from_secret_hex(&key.secret_hex_dev_only()).expect("same key");
        Self(Arc::new(Mutex::new(Inner {
            institution: institution.into(),
            publisher: BeaconPublisher::new(institution, key),
            pass_key,
            customers: HashMap::new(),
            latest: None,
            api_key_hash: sentinel_trust::sha256(api_key),
            clock,
        })))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Rebuild the beacon if it is missing or more than a minute old.
    pub fn refresh(&self) -> SignedBeacon {
        let mut g = self.lock();
        let t = (g.clock)();
        let fresh = g.latest.as_ref().is_some_and(|b| b.body.to_minute == sentinel_core::beacon::minute(t));
        if !fresh {
            let b = g.publisher.publish(t);
            g.latest = Some(b);
        }
        g.latest.clone().expect("just published")
    }

    /// Development state file: customer secrets as hex. Production keeps these in the
    /// institution's database, encrypted.
    pub fn export_customers(&self) -> HashMap<String, String> {
        self.lock().customers.iter().map(|(k, v)| (k.clone(), hex::encode(v.as_ref()))).collect()
    }
    pub fn import_customers(&self, m: HashMap<String, String>) {
        let mut g = self.lock();
        for (k, v) in m {
            if let Some(b) = hex::decode(v).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
                g.customers.insert(k, Zeroizing::new(b));
            }
        }
    }
}

fn authorized(s: &AppState, h: &HeaderMap) -> bool {
    let Some(v) = h.get("authorization").and_then(|v| v.to_str().ok()) else { return false };
    let Some(token) = v.strip_prefix("Bearer ") else { return false };
    let given = sentinel_trust::sha256(token);
    let want = s.lock().api_key_hash;
    // compare hashes without an early exit
    given.iter().zip(want.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

#[derive(Deserialize)]
pub struct EnrollReq {
    pub customer_ref: String,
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
}

/// Authentication is checked before the body is parsed, so an unauthenticated caller
/// learns nothing about the request format.
fn parse<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, StatusCode> {
    serde_json::from_slice(b).map_err(|_| StatusCode::BAD_REQUEST)
}

async fn enroll(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<EnrollResp>, StatusCode> {
    if !authorized(&s, &h) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let r: EnrollReq = parse(&body)?;
    if r.customer_ref.is_empty() || r.customer_ref.len() > 128 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, secret.as_mut());
    let mut g = s.lock();
    let uri = enrollment_uri(&g.institution, &secret);
    g.customers.insert(r.customer_ref, secret);
    Ok(Json(EnrollResp { institution: g.institution.clone(), enrollment_uri: uri }))
}

async fn contact(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<ContactResp>, StatusCode> {
    if !authorized(&s, &h) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let r: ContactReq = parse(&body)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let Some(k) = g.customers.get(&r.customer_ref).map(|k| **k) else {
        return Ok(Json(ContactResp { recorded: false }));
    };
    g.publisher.record(&k, r.channel, &r.origin, t);
    // the next beacon request rebuilds the filter with this contact in it
    g.latest = None;
    Ok(Json(ContactResp { recorded: true }))
}

async fn pass(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<SenderPass>, StatusCode> {
    if !authorized(&s, &h) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let r: PassReq = parse(&body)?;
    let g = s.lock();
    let t = (g.clock)();
    let p = match (&r.customer_ref, &r.address) {
        (Some(c), _) => {
            let k = g.customers.get(c).ok_or(StatusCode::NOT_FOUND)?;
            SenderPass::issue(&g.pass_key, &g.institution, &RecipientBinding::Enrolled(k.as_ref()), &r.channel, t)
        }
        (None, Some(a)) => SenderPass::issue(&g.pass_key, &g.institution, &RecipientBinding::Address(a), &r.channel, t),
        (None, None) => return Err(StatusCode::BAD_REQUEST),
    };
    Ok(Json(p))
}

async fn beacon(State(s): State<AppState>) -> Json<SignedBeacon> {
    Json(s.refresh())
}

pub fn router(s: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/enroll", post(enroll))
        .route("/v1/contacts", post(contact))
        .route("/v1/pass", post(pass))
        .route("/v1/beacon", get(beacon))
        .with_state(s)
}
