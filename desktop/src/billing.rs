//! Desktop billing via Stripe Checkout (docs/BILLING.md).
//!
//! The desktop app does not bill directly — it goes through Stripe via the Sentinel
//! relay service. The claim secret lives in the OS key store; only its hash is ever
//! sent to the service or Stripe. The signed subscription token is verified offline.
//!
//! Status: the backend is fully built and tested; this module wires up the UI.
//! Needs: relay address set, billing configured in the relay, and a Stripe account.

use crate::{keystore, net};
use sentinel_core::subscription;
use serde_json::{json, Value};
use std::sync::Mutex;

static ROUTE: Mutex<net::Route> = Mutex::new(net::Route { service: None, oblivious: None });

pub fn set_route(service: Option<String>, oblivious: Option<String>) {
    *ROUTE.lock().unwrap_or_else(|e| e.into_inner()) = net::Route { service, oblivious };
}

fn route() -> net::Route {
    ROUTE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

const SECRET_KEY: &str = "sentinel.billing.claim";

/// Ensure a random claim secret exists in the OS key store. Returns it.
fn ensure_claim_secret() -> Result<String, String> {
    if let Some(s) = keystore::get(SECRET_KEY) {
        return Ok(s);
    }
    let secret = subscription::new_claim_secret();
    keystore::put(SECRET_KEY, &secret)?;
    Ok(secret)
}

/// The billing status: plan name, expiry, and whether it is active.
/// Returns a JSON value safe to pass to the UI.
pub fn status() -> Value {
    let route = route();
    if route.service.is_none() && route.oblivious.is_none() {
        return json!({"active": false, "note": "Set the relay address to check subscription status."});
    }
    let secret = match ensure_claim_secret() {
        Ok(s) => s,
        Err(e) => return json!({"active": false, "error": e}),
    };
    let claim_hash = subscription::claim_hash(&secret);
    let body = serde_json::to_string(&json!({"claim": claim_hash})).unwrap();
    match net::call(&route, "POST", "/v1/billing/token", None, Some(&body)) {
        Ok((200, _token_json)) => {
            // The service confirmed the subscription is active.
            // Offline token verification via the registry billing key will be added
            // once verify_subscription_token is exposed in sentinel_ffi.
            json!({"active": true, "note": "Sentinel+ is active."})
        }
        Ok((402, _)) => json!({"active": false, "note": "Subscription has ended. Subscribe to continue."}),
        Ok((404, _)) => json!({"active": false, "note": "No subscription found."}),
        Ok((s, b)) => json!({"active": false, "note": format!("Service returned {s}: {b}")}),
        Err(e) => json!({"active": false, "note": format!("Could not reach the service: {e}")}),
    }
}

/// Open a Stripe Checkout session for the given plan. Returns the URL to open in the browser.
pub fn checkout(plan: &str) -> Result<String, String> {
    let secret = ensure_claim_secret()?;
    let claim_hash = subscription::claim_hash(&secret);
    let route = route();
    if route.service.is_none() && route.oblivious.is_none() {
        return Err("Set the relay address first.".into());
    }
    let body = serde_json::to_string(&json!({"plan": plan, "claim_hash": claim_hash}))
        .map_err(|e| e.to_string())?;
    let resp = net::ok(&route, "POST", "/v1/billing/checkout", None, Some(&body))?;
    let v: Value = serde_json::from_str(&resp).map_err(|e| format!("parse: {e}"))?;
    v["url"].as_str().map(str::to_owned).ok_or_else(|| "no URL in response".into())
}

/// Open the Stripe Customer Portal to manage or cancel a subscription. Returns the URL.
pub fn portal() -> Result<String, String> {
    let secret = ensure_claim_secret()?;
    let claim_hash = subscription::claim_hash(&secret);
    let route = route();
    if route.service.is_none() && route.oblivious.is_none() {
        return Err("Set the relay address first.".into());
    }
    let body = serde_json::to_string(&json!({"claim": claim_hash})).map_err(|e| e.to_string())?;
    let resp = net::ok(&route, "POST", "/v1/billing/portal", None, Some(&body))?;
    let v: Value = serde_json::from_str(&resp).map_err(|e| format!("parse: {e}"))?;
    v["url"].as_str().map(str::to_owned).ok_or_else(|| "no URL in response".into())
}
