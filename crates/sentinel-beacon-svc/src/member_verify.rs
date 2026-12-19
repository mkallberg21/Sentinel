//! Caller verification for the institution's contact center (docs/CALLER-VERIFICATION.md,
//! [`sentinel_core::member_verify`]).
//!
//! * `POST /v1/member-key` (no API key; from the member's app through the Sentinel service):
//!   register the device-bound key, proved with the enrollment secret.
//! * `POST /v1/member-verify` (scope `member_verify`, the agent's screen): start a challenge
//!   for a member; returns six digits to read out, or NOT VERIFIED `no-device` at once.
//! * `POST /v1/member-verify/answer` (no API key; from the member's app): the signed answer.
//! * `GET /v1/member-verify/{id}` (scope `member_verify`): VERIFIED, NOT VERIFIED with a
//!   reason code, or pending.
//!
//! Nothing here can make a member's phone show CONFIRMED, so it does not count against the
//! contact limit; it has its own limits (challenges and answers per member per hour).
//! Re-enrolling or unenrolling a member forgets their device key: a fresh enrollment (for
//! example a link sent to a SIM-swapped number) must register a new key, which then waits
//! out the cooling period. Security events carry no member reference.

use crate::{authorize, log, security_event, AppState, Inner, Scope};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use sentinel_core::member_verify::{self as mv, Answer, Decision, KeyRegistration, Reason, Status};
use sentinel_trust::sig::PublicKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Challenges an agent may start for one member in an hour.
pub const CHALLENGES_PER_MEMBER_PER_HOUR: usize = 10;
/// Wrong answers from one member's device in an hour before its answers are refused.
pub const BAD_ANSWERS_PER_MEMBER_PER_HOUR: usize = 5;
/// Challenges kept (answered and expired ones are dropped oldest first beyond this).
pub const KEPT: usize = 50_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceKey {
    pub key: PublicKey,
    pub hardware: bool,
    pub registered_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    /// A key younger than this does not verify ([`mv::DEFAULT_COOLING_SECS`]).
    pub cooling_secs: u64,
    /// Refuse keys the app does not claim are hardware-backed.
    pub require_hardware: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self { cooling_secs: mv::DEFAULT_COOLING_SECS, require_hardware: true }
    }
}

struct Challenge {
    customer_ref: String,
    code: String,
    issued_at: u64,
    status: Status,
    reason: Option<Reason>,
    answered_at: Option<u64>,
}

#[derive(Default)]
pub struct Verifications {
    pub(crate) keys: HashMap<String, DeviceKey>,
    challenges: HashMap<String, Challenge>,
    order: std::collections::VecDeque<String>,
    started: HashMap<String, Vec<u64>>,
    bad: HashMap<String, Vec<u64>>,
    seen: HashMap<String, u64>,
    pub policy: Policy,
}

impl Verifications {
    /// Forget a member's device key (re-enrollment or unenrollment).
    pub fn forget(&mut self, customer_ref: &str) {
        self.keys.remove(customer_ref);
    }
}

fn within_hour(v: &mut Vec<u64>, t: u64) -> usize {
    v.retain(|x| *x + 3600 > t);
    v.len()
}

fn random_digits() -> String {
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    format!("{:06}", u64::from_be_bytes(b) % 1_000_000)
}

fn random_id() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

/// Expire a pending challenge whose code is past its time.
fn settle(c: &mut Challenge, t: u64) {
    if c.status == Status::Pending && t >= c.issued_at + mv::CODE_TTL_SECS {
        c.status = Status::NotVerified;
        c.reason = Some(Reason::NoAnswer);
    }
}

fn member_by_tag(g: &mut Inner, tag: &str, t: u64) -> Option<String> {
    crate::alerts::ensure_index(g, t / 60);
    crate::alerts::lookup(g, tag)
}

#[derive(Serialize, Deserialize)]
pub struct KeyResp {
    pub registered: bool,
    /// Unix seconds from which this key can verify calls.
    pub usable_from: u64,
}

/// `POST /v1/member-key`: the member's app registers its device key.
pub async fn post_key(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<KeyResp>, StatusCode> {
    const WHO: &str = "member-app";
    let r: KeyRegistration = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let inst = g.institution.clone();
    let found = member_by_tag(&mut g, &r.tag, t);
    let ok = found.as_ref().and_then(|c| g.customers.get(c)).is_some_and(|k| mv::check_registration(k, &inst, &r, t));
    let Some(cref) = found.filter(|_| ok) else {
        security_event(&g, "member_key_unproved", WHO, Scope::MemberVerify, StatusCode::FORBIDDEN);
        return Err(StatusCode::FORBIDDEN);
    };
    if g.verify.seen.contains_key(&r.nonce) {
        let k = g.verify.keys.get(&cref).cloned();
        return match k.filter(|k| k.key == r.key) {
            Some(k) => {
                Ok(Json(KeyResp { registered: true, usable_from: k.registered_at + g.verify.policy.cooling_secs }))
            }
            None => Err(StatusCode::FORBIDDEN),
        };
    }
    g.verify.seen.insert(r.nonce.clone(), t);
    g.verify.seen.retain(|_, x| *x + 600 > t);
    let existing = g.verify.keys.get(&cref).cloned();
    let entry = match existing {
        Some(k) if k.key == r.key && k.hardware == r.hardware => k,
        Some(_) => {
            // a different key for a member who had one: the old phone is replaced, and the new
            // key waits out the cooling period like any new key
            security_event(&g, "member_key_replaced", WHO, Scope::MemberVerify, StatusCode::OK);
            DeviceKey { key: r.key.clone(), hardware: r.hardware, registered_at: t }
        }
        None => DeviceKey { key: r.key.clone(), hardware: r.hardware, registered_at: t },
    };
    let usable_from = entry.registered_at + g.verify.policy.cooling_secs;
    g.verify.keys.insert(cref.clone(), entry);
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::MemberVerify, Some(&cref), 200);
    }
    drop(g);
    crate::saved_or_503(&s, WHO, Scope::MemberVerify)?;
    Ok(Json(KeyResp { registered: true, usable_from }))
}

#[derive(Deserialize)]
pub struct StartReq {
    pub customer_ref: String,
}

#[derive(Serialize, Deserialize)]
pub struct ChallengeResp {
    pub id: String,
    pub status: Status,
    /// Six digits to read to the caller; absent when the answer is already known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    /// Seconds from the start of the challenge to the member's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_after_secs: Option<u64>,
}

fn view(id: &str, c: &Challenge) -> ChallengeResp {
    ChallengeResp {
        id: id.to_string(),
        status: c.status,
        code: (c.status == Status::Pending).then(|| c.code.clone()),
        expires_at: (c.status == Status::Pending).then_some(c.issued_at + mv::CODE_TTL_SECS),
        reason: c.reason,
        answered_after_secs: c.answered_at.map(|a| a - c.issued_at),
    }
}

/// `POST /v1/member-verify`: the agent's screen starts a challenge.
pub async fn start(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<ChallengeResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::MemberVerify)?;
    let r: StartReq = crate::parse(&s, &who, Scope::MemberVerify, &body)?;
    let mut g = s.lock();
    let t = (g.clock)();
    if !g.customers.contains_key(&r.customer_ref) {
        drop(g);
        log(&s, &who, Scope::MemberVerify, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    }
    let n = within_hour(g.verify.started.entry(r.customer_ref.clone()).or_default(), t);
    if n >= CHALLENGES_PER_MEMBER_PER_HOUR {
        security_event(&g, "member_verify_limit", &who, Scope::MemberVerify, StatusCode::TOO_MANY_REQUESTS);
        if let Some(a) = g.audit.as_mut() {
            a.record(t, &who, Scope::MemberVerify, Some(&r.customer_ref), 429);
        }
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    g.verify.started.entry(r.customer_ref.clone()).or_default().push(t);
    let id = random_id();
    let has_key = g.verify.keys.contains_key(&r.customer_ref);
    // a code unique among all open challenges (answers are matched by code)
    let mut code = random_digits();
    while g.verify.challenges.values().any(|c| c.status == Status::Pending && c.code == code) {
        code = random_digits();
    }
    let c = Challenge {
        customer_ref: r.customer_ref.clone(),
        code,
        issued_at: t,
        status: if has_key { Status::Pending } else { Status::NotVerified },
        reason: (!has_key).then_some(Reason::NoDevice),
        answered_at: None,
    };
    let resp = view(&id, &c);
    g.verify.challenges.insert(id.clone(), c);
    g.verify.order.push_back(id);
    while g.verify.order.len() > KEPT {
        if let Some(old) = g.verify.order.pop_front() {
            g.verify.challenges.remove(&old);
        }
    }
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::MemberVerify, Some(&r.customer_ref), 200);
    }
    Ok(Json(resp))
}

/// `GET /v1/member-verify/{id}`: the agent's screen reads the result.
pub async fn status(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ChallengeResp>, StatusCode> {
    let who = authorize(&s, &h, Scope::MemberVerify)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let Some(c) = g.verify.challenges.get_mut(&id) else {
        drop(g);
        log(&s, &who, Scope::MemberVerify, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    settle(c, t);
    let v = view(&id, c);
    Ok(Json(v))
}

#[derive(Serialize, Deserialize)]
pub struct AnswerResp {
    pub received: bool,
}

/// `POST /v1/member-verify/answer`: the member's app answers a code.
pub async fn post_answer(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<AnswerResp>, StatusCode> {
    const WHO: &str = "member-app";
    let a: Answer = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let inst = g.institution.clone();
    let Some(cref) = member_by_tag(&mut g, &a.body.tag, t) else {
        security_event(&g, "member_answer_unproved", WHO, Scope::MemberVerify, StatusCode::FORBIDDEN);
        return Err(StatusCode::FORBIDDEN);
    };
    let k = g.customers.get(&cref).map(|k| **k);
    let dev = g.verify.keys.get(&cref).cloned();
    let (Some(k), Some(dev)) = (k, dev) else {
        security_event(&g, "member_answer_unproved", WHO, Scope::MemberVerify, StatusCode::FORBIDDEN);
        return Err(StatusCode::FORBIDDEN);
    };
    let checked = mv::check_answer(&k, &inst, &dev.key, &a, t);
    if checked == Err(None) {
        security_event(&g, "member_answer_unproved", WHO, Scope::MemberVerify, StatusCode::FORBIDDEN);
        return Err(StatusCode::FORBIDDEN);
    }
    if g.verify.seen.contains_key(&a.body.nonce) {
        return Ok(Json(AnswerResp { received: true }));
    }
    g.verify.seen.insert(a.body.nonce.clone(), t);
    if within_hour(g.verify.bad.entry(cref.clone()).or_default(), t) >= BAD_ANSWERS_PER_MEMBER_PER_HOUR {
        security_event(&g, "member_answer_limit", WHO, Scope::MemberVerify, StatusCode::TOO_MANY_REQUESTS);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    // the open challenge with this code, whoever it was issued for
    let (hardware_required, cooling) = (g.verify.policy.require_hardware, g.verify.policy.cooling_secs);
    for c in g.verify.challenges.values_mut() {
        settle(c, t);
    }
    let target = g.verify.challenges.values_mut().find(|c| c.status == Status::Pending && c.code == a.body.code);
    let Some(c) = target else {
        g.verify.bad.entry(cref.clone()).or_default().push(t);
        if let Some(au) = g.audit.as_mut() {
            au.record(t, WHO, Scope::MemberVerify, Some(&cref), 404);
        }
        return Err(StatusCode::NOT_FOUND);
    };
    let reason = if c.customer_ref != cref {
        // an enrolled device answered someone else's challenge: the caller is not that member
        Some(Reason::WrongMember)
    } else if let Err(Some(r)) = checked {
        Some(r)
    } else {
        match a.body.decision {
            Decision::Deny => Some(Reason::MemberDenied),
            Decision::TheyCalledMe => Some(Reason::MemberReportsInboundCall),
            Decision::Approve if !dev.hardware && hardware_required => Some(Reason::KeyNotHardware),
            Decision::Approve if t < dev.registered_at + cooling => Some(Reason::DeviceTooNew),
            Decision::Approve => None,
        }
    };
    c.status = if reason.is_some() { Status::NotVerified } else { Status::Verified };
    c.reason = reason;
    c.answered_at = Some(t);
    let victim = c.customer_ref.clone();
    match reason {
        Some(Reason::WrongMember) => {
            g.verify.bad.entry(cref.clone()).or_default().push(t);
            security_event(&g, "member_verify_wrong_member", WHO, Scope::MemberVerify, StatusCode::OK);
        }
        Some(Reason::MemberReportsInboundCall) => {
            security_event(&g, "member_verify_relay_reported", WHO, Scope::MemberVerify, StatusCode::OK);
        }
        _ => {}
    }
    if let Some(au) = g.audit.as_mut() {
        au.record(t, WHO, Scope::MemberVerify, Some(&victim), 200);
    }
    Ok(Json(AnswerResp { received: true }))
}
