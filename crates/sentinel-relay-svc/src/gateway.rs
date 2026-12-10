//! The Oblivious HTTP gateway in front of the relay's own routes (RFC 9458).
//!
//! `POST /ohttp` takes an encrypted request (`message/ohttp-req`) that arrived through an
//! oblivious relay run by a separate company, decrypts it, runs it against this service's
//! routes and returns the encrypted response. `GET /ohttp-keys` publishes the public key.
//!
//! The gateway never sees the device's IP address, only the oblivious relay's. To keep the
//! one-network-counts-once rule for scam-store reports, the oblivious relay adds a
//! `sentinel-network` tag (a keyed hash of the device's network made with the relay's own
//! secret, so the gateway cannot turn it back into an address) and proves it is the
//! configured relay with `sentinel-relay-auth`. Without a valid proof every oblivious
//! request counts as one shared network, so tags cannot be forged to multiply reports.
//! Inside the encrypted request only `content-type` and `authorization` are honoured.

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use sentinel_oblivious::{Gateway, KEYS_TYPE, RESPONSE_TYPE};
use std::sync::Arc;
use tower::ServiceExt;

/// The network tag a request is grouped under for report counting.
#[derive(Clone, Debug)]
pub struct NetworkTag(pub String);

#[derive(Clone)]
struct Gw {
    inner: Router,
    gateway: Arc<Gateway>,
    /// SHA-256 of the shared secret the oblivious relay presents.
    relay_auth: Option<[u8; 32]>,
}

const MAX_ENC: usize = 80 * 1024;
const MAX_INNER_RESPONSE: usize = 1024 * 1024;

pub fn with_gateway(inner: Router, gateway: Arc<Gateway>, relay_secret: Option<&str>) -> Router {
    let gw = Gw { inner: inner.clone(), gateway, relay_auth: relay_secret.map(sentinel_trust::sha256) };
    let outer = Router::new().route("/ohttp", post(ohttp)).route("/ohttp-keys", get(keys)).with_state(gw);
    inner.merge(outer)
}

async fn keys(State(g): State<Gw>) -> Response {
    ([("content-type", KEYS_TYPE)], g.gateway.key_config().to_vec()).into_response()
}

fn tag(g: &Gw, headers: &HeaderMap) -> String {
    let presented = headers.get("sentinel-relay-auth").and_then(|v| v.to_str().ok()).map(sentinel_trust::sha256);
    match (g.relay_auth, presented) {
        (Some(want), Some(got)) if want == got => headers
            .get("sentinel-network")
            .and_then(|v| v.to_str().ok())
            .filter(|t| t.len() <= 64 && t.bytes().all(|c| c.is_ascii_hexdigit()))
            .map(|t| format!("relay|{t}"))
            .unwrap_or_else(|| "relay|unknown".into()),
        _ => "unattributed".into(),
    }
}

async fn ohttp(State(g): State<Gw>, headers: HeaderMap, body: Body) -> Response {
    let Ok(enc) = to_bytes(body, MAX_ENC).await else { return StatusCode::PAYLOAD_TOO_LARGE.into_response() };
    let Ok((inner, reply)) = g.gateway.open(&enc) else { return StatusCode::BAD_REQUEST.into_response() };
    if !inner.path.starts_with("/v1/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut req = Request::builder().method(inner.method.as_str()).uri(inner.path.as_str());
    for (k, v) in &inner.headers {
        if k == "content-type" || k == "authorization" {
            req = req.header(k.as_str(), v.as_str());
        }
    }
    let Ok(mut req) = req.body(Body::from(inner.body)) else { return StatusCode::BAD_REQUEST.into_response() };
    req.extensions_mut().insert(NetworkTag(tag(&g, &headers)));
    let resp = match g.inner.clone().oneshot(req).await {
        Ok(r) => r,
        Err(e) => match e {},
    };
    let status = resp.status().as_u16();
    let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let Ok(b) = to_bytes(resp.into_body(), MAX_INNER_RESPONSE).await else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    match reply(status, &ct, &b) {
        Ok(out) => ([("content-type", RESPONSE_TYPE)], out).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
