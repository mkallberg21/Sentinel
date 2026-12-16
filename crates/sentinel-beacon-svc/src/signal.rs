//! Sentinel Signal checks for the institution's fraud engine (docs/SENTINEL-SIGNAL.md,
//! [`sentinel_core::signal`]).
//!
//! `POST /v1/signal/check` (scope `signal`): the fraud engine passes the member reference it
//! already has, the nonce of the payment request and the signal the member's app sent with
//! it. The answer is the level and category, or `unknown` with the refusal: a missing,
//! expired, replayed or unproved signal is never "none". Each signal is accepted once.

use crate::{authorize, log, AppState, Scope};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use sentinel_core::signal::{self, Category, Level, Refusal, Signal};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckReq {
    pub customer_ref: String,
    pub request_nonce: String,
    /// Absent when the member's app sent none.
    #[serde(default)]
    pub signal: Option<Signal>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    None,
    Elevated,
    High,
    /// No usable signal: apply the institution's own rules, never treat as none.
    Unknown,
}

#[derive(Serialize, Deserialize)]
pub struct CheckResp {
    pub level: Answer,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    /// Why the signal was not used (`missing`, `not-enrolled` or a refusal code).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
}

fn unknown(why: &str) -> Json<CheckResp> {
    Json(CheckResp { level: Answer::Unknown, category: None, refusal: Some(why.to_string()) })
}

pub async fn check(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<CheckResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::Signal)?;
    let r: CheckReq = crate::parse(&s, &who, Scope::Signal, &body)?;
    log(&s, &who, Scope::Signal, Some(&r.customer_ref), StatusCode::OK);
    let Some(sig) = r.signal else { return Ok(unknown("missing")) };
    let mut g = s.lock();
    let t = (g.clock)();
    let inst = g.institution.clone();
    let Some(k) = g.customers.get(&r.customer_ref).map(|k| **k) else { return Ok(unknown("not-enrolled")) };
    let code = |r: Refusal| serde_json::to_value(r).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
    match signal::check(&k, &inst, &r.request_nonce, &sig, t) {
        Err(e) => Ok(unknown(&code(e))),
        Ok((level, category)) => {
            g.signals_seen.retain(|_, exp| *exp > t);
            if g.signals_seen.contains_key(&sig.body.request_nonce) {
                return Ok(unknown(&code(Refusal::Replayed)));
            }
            g.signals_seen.insert(sig.body.request_nonce.clone(), sig.body.expires_at);
            let level = match level {
                Level::None => Answer::None,
                Level::Elevated => Answer::Elevated,
                Level::High => Answer::High,
            };
            Ok(Json(CheckResp { level, category, refusal: None }))
        }
    }
}
