//! Desktop subscriptions through Stripe (docs/BILLING.md).
//!
//! - `POST /v1/billing/checkout` `{plan, claim_hash}`: starts a Stripe Checkout session for
//!   a subscription and returns its URL. The app made a random claim secret first and sends
//!   only its hash, which Stripe keeps as the session's `client_reference_id`.
//! - `POST /v1/stripe/webhook`: Stripe's events, accepted only with a valid
//!   `Stripe-Signature`. Each event is resolved to its Subscription, whose current state is
//!   read back from Stripe, so events arriving out of order or twice do no harm.
//! - `POST /v1/billing/token` `{claim_secret}`: a signed subscription token
//!   (`sentinel_core::subscription`) while the subscription is active, trialing or retrying a
//!   payment; 402 once it has ended; 404 for a secret nobody paid with.
//! - `POST /v1/billing/portal` `{claim_secret}`: a Stripe Customer Portal link to change or
//!   cancel.
//!
//! The service keeps, per claim hash: the Stripe subscription and customer ids, the status,
//! the end of the paid period and the plan. No email, name or card: those stay with Stripe.
//! The app reaches these routes through the oblivious relay like every other route, so the
//! service does not learn the computer's address either.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use sentinel_core::subscription::{claim_hash, SignedSubscription, GRACE_SECS};
use sentinel_trust::sig::KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Stripe API version this code is written against.
pub const STRIPE_VERSION: &str = "2026-08-26.dahlia";
/// Webhook timestamps older or newer than this are refused (replay protection).
pub const TOLERANCE_SECS: u64 = 300;

#[derive(Clone)]
pub struct BillingConfig {
    /// Stripe restricted API key (rk_...), with write access to Checkout Sessions and the
    /// Customer Portal and read access to Subscriptions only.
    pub api_key: String,
    pub webhook_secret: String,
    /// Plan name (as put in tokens) to Stripe Price id.
    pub prices: BTreeMap<String, String>,
    pub success_url: String,
    pub cancel_url: String,
    /// `https://api.stripe.com` in production; a local fake in tests.
    pub stripe_base: String,
    pub key: Arc<KeyPair>,
    pub state_file: Option<PathBuf>,
    pub clock: fn() -> u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Sub {
    pub subscription: String,
    pub customer: String,
    pub status: String,
    pub period_end: u64,
    pub plan: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Store {
    /// claim hash to subscription
    claims: BTreeMap<String, Sub>,
    /// recent event ids, so a redelivered event is acknowledged without work
    seen: VecDeque<String>,
}

#[derive(Clone)]
pub struct Billing {
    cfg: Arc<BillingConfig>,
    store: Arc<Mutex<Store>>,
}

impl Billing {
    pub fn new(cfg: BillingConfig) -> Self {
        let store = cfg
            .state_file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self { cfg: Arc::new(cfg), store: Arc::new(Mutex::new(store)) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, s: &Store) {
        if let Some(f) = &self.cfg.state_file {
            let tmp = f.with_extension("tmp");
            if std::fs::write(&tmp, serde_json::to_vec(s).unwrap()).is_ok() {
                let _ = std::fs::rename(&tmp, f);
            }
        }
    }

    pub fn subscription_for(&self, claim_hash: &str) -> Option<Sub> {
        self.lock().claims.get(claim_hash).cloned()
    }

    fn plan_of_price(&self, price: &str) -> Option<String> {
        self.cfg.prices.iter().find(|(_, p)| p.as_str() == price).map(|(n, _)| n.clone())
    }
}

/// Check a `Stripe-Signature` header (`t=<unix>,v1=<hex hmac>`; several v1 allowed while a
/// secret is being rolled) against the raw body.
pub fn verify_stripe_signature(secret: &str, header: &str, body: &[u8], now: u64) -> bool {
    let mut t = None;
    let mut sigs = vec![];
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", v)) => t = v.parse::<u64>().ok(),
            Some(("v1", v)) => sigs.push(v.to_ascii_lowercase()),
            _ => {}
        }
    }
    let Some(t) = t else { return false };
    if t.abs_diff(now) > TOLERANCE_SECS {
        return false;
    }
    // Stripe's scheme: HMAC-SHA-256 over "{t}.{body}", plain concatenation
    let mut signed = format!("{t}.").into_bytes();
    signed.extend_from_slice(body);
    let mac = sentinel_trust::hmac256_plain(secret.as_bytes(), &signed);
    let expect: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    // constant-time comparison
    sigs.iter()
        .any(|s| s.len() == expect.len() && s.bytes().zip(expect.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0)
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn stripe_id(s: &str, prefix: &str) -> bool {
    s.starts_with(prefix) && s.len() < 255 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// One call to the Stripe API (form-encoded, as Stripe expects).
fn stripe(cfg: &BillingConfig, method: &str, path: &str, form: &[(&str, &str)]) -> Result<serde_json::Value, String> {
    let url = format!("{}{}", cfg.stripe_base.trim_end_matches('/'), path);
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(20)).build();
    let req = match method {
        "GET" => agent.get(&url),
        _ => agent.post(&url),
    }
    .set("authorization", &format!("Bearer {}", cfg.api_key))
    .set("stripe-version", STRIPE_VERSION);
    let resp = if method == "GET" { req.call() } else { req.send_form(form) };
    match resp {
        Ok(r) => {
            r.into_string().map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        }
        // never echo Stripe's body: it may quote the request
        Err(ureq::Error::Status(s, _)) => Err(format!("stripe status {s}")),
        Err(e) => Err(format!("stripe: {}", e.kind())),
    }
}

/// The period end of a Subscription object. Newer API versions keep it on each item.
fn period_end(sub: &serde_json::Value) -> u64 {
    sub["current_period_end"]
        .as_u64()
        .or_else(|| sub["items"]["data"].as_array()?.iter().filter_map(|i| i["current_period_end"].as_u64()).max())
        .unwrap_or(0)
}

fn price_of(sub: &serde_json::Value) -> Option<String> {
    Some(sub["items"]["data"].as_array()?.first()?["price"]["id"].as_str()?.to_string())
}

#[derive(Deserialize)]
struct CheckoutReq {
    plan: String,
    claim_hash: String,
}

async fn checkout(State(b): State<Billing>, Json(r): Json<CheckoutReq>) -> Response {
    if !valid_hex64(&r.claim_hash) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(price) = b.cfg.prices.get(&r.plan).cloned() else { return StatusCode::NOT_FOUND.into_response() };
    let cfg = b.cfg.clone();
    let res = tokio::task::spawn_blocking(move || {
        stripe(
            &cfg,
            "POST",
            "/v1/checkout/sessions",
            &[
                ("mode", "subscription"),
                ("line_items[0][price]", &price),
                ("line_items[0][quantity]", "1"),
                ("client_reference_id", &r.claim_hash),
                ("success_url", &cfg.success_url),
                ("cancel_url", &cfg.cancel_url),
            ],
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => match v["url"].as_str() {
            Some(u) if u.starts_with("https://") => Json(serde_json::json!({ "url": u })).into_response(),
            _ => StatusCode::BAD_GATEWAY.into_response(),
        },
        _ => StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// Read the subscription back from Stripe and store its state under `claim` (or under the
/// claim already holding it).
fn refresh(b: &Billing, subscription: &str, claim: Option<&str>) -> Result<(), String> {
    let s = stripe(&b.cfg, "GET", &format!("/v1/subscriptions/{subscription}"), &[])?;
    let customer = s["customer"].as_str().unwrap_or_default().to_string();
    let status = s["status"].as_str().unwrap_or_default().to_string();
    let plan = price_of(&s).and_then(|p| b.plan_of_price(&p)).unwrap_or_default();
    let mut st = b.lock();
    let key = match claim {
        Some(c) => Some(c.to_string()),
        None => st.claims.iter().find(|(_, v)| v.subscription == subscription).map(|(k, _)| k.clone()),
    };
    // a subscription no app has claimed (made in the Dashboard, say) is not ours to track
    let Some(key) = key else { return Ok(()) };
    st.claims
        .insert(key, Sub { subscription: subscription.into(), customer, status, period_end: period_end(&s), plan });
    b.save(&st);
    Ok(())
}

async fn webhook(State(b): State<Billing>, headers: HeaderMap, body: Bytes) -> StatusCode {
    let sig = headers.get("stripe-signature").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !verify_stripe_signature(&b.cfg.webhook_secret, sig, &body, (b.cfg.clock)()) {
        return StatusCode::BAD_REQUEST;
    }
    let Ok(ev) = serde_json::from_slice::<serde_json::Value>(&body) else { return StatusCode::BAD_REQUEST };
    let id = ev["id"].as_str().unwrap_or_default().to_string();
    if b.lock().seen.contains(&id) {
        return StatusCode::OK;
    }
    let o = &ev["data"]["object"];
    let kind = ev["type"].as_str().unwrap_or_default();
    // (subscription id, claim hash if this event carries one)
    let target: Option<(String, Option<String>)> = match kind {
        "checkout.session.completed" | "checkout.session.async_payment_succeeded" => {
            let paid = matches!(o["payment_status"].as_str(), Some("paid" | "no_payment_required"));
            let claim = o["client_reference_id"].as_str().filter(|c| valid_hex64(c));
            match (paid, o["mode"].as_str(), o["subscription"].as_str(), claim) {
                (true, Some("subscription"), Some(s), Some(c)) => Some((s.into(), Some(c.into()))),
                _ => None,
            }
        }
        "customer.subscription.created" | "customer.subscription.updated" | "customer.subscription.deleted" => {
            o["id"].as_str().map(|s| (s.into(), None))
        }
        "invoice.paid" | "invoice.payment_failed" => {
            // the invoice's subscription (older versions: `subscription`; newer: under `parent`)
            o["subscription"]
                .as_str()
                .or_else(|| o["parent"]["subscription_details"]["subscription"].as_str())
                .map(|s| (s.into(), None))
        }
        _ => None,
    };
    if let Some((sub, claim)) = target {
        if !stripe_id(&sub, "sub_") {
            return StatusCode::BAD_REQUEST;
        }
        let b2 = b.clone();
        let r = tokio::task::spawn_blocking(move || refresh(&b2, &sub, claim.as_deref())).await;
        if !matches!(r, Ok(Ok(()))) {
            // Stripe retries a failed delivery, so the state catches up
            return StatusCode::SERVICE_UNAVAILABLE;
        }
    }
    let mut st = b.lock();
    st.seen.push_back(id);
    while st.seen.len() > 2000 {
        st.seen.pop_front();
    }
    b.save(&st);
    StatusCode::OK
}

#[derive(Deserialize)]
struct ClaimReq {
    claim_secret: String,
}

async fn token(State(b): State<Billing>, Json(r): Json<ClaimReq>) -> Response {
    if !valid_hex64(&r.claim_secret) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(s) = b.subscription_for(&claim_hash(&r.claim_secret)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = (b.cfg.clock)();
    // past_due: Stripe is still retrying the payment; the grace period covers it
    let live = matches!(s.status.as_str(), "active" | "trialing" | "past_due");
    if !live || s.period_end + GRACE_SECS <= now || s.plan.is_empty() {
        return (StatusCode::PAYMENT_REQUIRED, Json(serde_json::json!({ "status": s.status }))).into_response();
    }
    match SignedSubscription::issue(&b.cfg.key, &s.plan, now, s.period_end + GRACE_SECS) {
        Ok(t) => Json(t).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn portal(State(b): State<Billing>, Json(r): Json<ClaimReq>) -> Response {
    if !valid_hex64(&r.claim_secret) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(s) = b.subscription_for(&claim_hash(&r.claim_secret)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let cfg = b.cfg.clone();
    let res = tokio::task::spawn_blocking(move || {
        stripe(
            &cfg,
            "POST",
            "/v1/billing_portal/sessions",
            &[("customer", &s.customer), ("return_url", &cfg.cancel_url)],
        )
    })
    .await;
    match res {
        Ok(Ok(v)) => match v["url"].as_str() {
            Some(u) => Json(serde_json::json!({ "url": u })).into_response(),
            None => StatusCode::BAD_GATEWAY.into_response(),
        },
        _ => StatusCode::BAD_GATEWAY.into_response(),
    }
}

pub fn with_billing(app: Router, b: Billing) -> Router {
    app.merge(
        Router::new()
            .route("/v1/billing/checkout", post(checkout))
            .route("/v1/billing/token", post(token))
            .route("/v1/billing/portal", post(portal))
            .route("/v1/stripe/webhook", post(webhook))
            .with_state(b),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, t: u64, body: &[u8]) -> String {
        let mut signed = format!("{t}.").into_bytes();
        signed.extend_from_slice(body);
        let m = sentinel_trust::hmac256_plain(secret.as_bytes(), &signed);
        format!("t={t},v1={}", m.iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    #[test]
    fn stripe_signatures() {
        let body = br#"{"id":"evt_1"}"#;
        let h = sign("whsec_test", 1000, body);
        assert!(verify_stripe_signature("whsec_test", &h, body, 1000));
        assert!(verify_stripe_signature("whsec_test", &h, body, 1000 + TOLERANCE_SECS));
        assert!(!verify_stripe_signature("whsec_test", &h, body, 1000 + TOLERANCE_SECS + 1), "too old");
        assert!(!verify_stripe_signature("whsec_other", &h, body, 1000), "wrong secret");
        assert!(!verify_stripe_signature("whsec_test", &h, br#"{"id":"evt_2"}"#, 1000), "body changed");
        assert!(!verify_stripe_signature("whsec_test", "v1=00", body, 1000), "no timestamp");
        // a rolled secret: either signature may match
        let both = format!("{},v1={}", sign("whsec_test", 1000, body), "ab".repeat(32));
        assert!(verify_stripe_signature("whsec_test", &both, body, 1000));
    }

    /// A signature computed outside this code base (Python's hmac module, as Stripe documents
    /// the scheme: HMAC-SHA-256 of "{t}.{body}" keyed with the endpoint secret). The fake-Stripe
    /// tests sign with this crate's own helper, so only a fixed outside value catches a scheme
    /// that differs from Stripe's: an earlier version length-prefixed the parts and would have
    /// refused every real webhook.
    #[test]
    fn stripe_signature_matches_an_independent_vector() {
        let body = br#"{"id":"evt_1"}"#;
        let h = "t=1000,v1=387e46d34ab34bb0f3624adcaa371a0332240720155daad95713dfea27253ccd";
        assert!(verify_stripe_signature("whsec_test", h, body, 1000));
    }

    #[test]
    fn period_end_old_and_new_api_shapes() {
        assert_eq!(period_end(&serde_json::json!({"current_period_end": 5})), 5);
        assert_eq!(
            period_end(&serde_json::json!({"items": {"data": [{"current_period_end": 7}, {"current_period_end": 9}]}})),
            9
        );
        assert_eq!(period_end(&serde_json::json!({})), 0);
    }
}
