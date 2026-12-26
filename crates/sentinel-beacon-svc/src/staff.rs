//! The workforce edition's staff routes (docs/workforce/PHASE0-DESIGN.md D2, 6.2, 6.3, 9.3;
//! Phase 1 item W7): the help desk verifies a caller who claims to be an employee, finance
//! records payment and bank-detail change checks, and the security team reads short-lived risk
//! claims. Every statement from an employee's device is signed by its device-bound key and
//! checked by [`sentinel_trust::devicekey`].
//!
//! * `POST /v1/staff/it-code` (scope `helpdesk`): a one-time enrollment code for an employee,
//!   given to them in person or through a channel IT already trusts.
//! * `POST /v1/staff/register` (no API key; the employee's app): register the device key,
//!   with the IT code. A new key for the same employee replaces the old one.
//! * `POST /v1/staff/revoke` (scope `helpdesk`): revoke a device key (lost or replaced phone).
//! * `POST /v1/staff/challenge` (scope `helpdesk`): the agent's screen starts a check for an
//!   employee and reads its six digits to the caller, or gets NOT VERIFIED
//!   `no-enrolled-device` at once.
//! * `POST /v1/staff/approve` (no API key; the employee's app): the signed answer.
//! * `GET /v1/staff/challenge/{id}` (scope `helpdesk`): VERIFIED, NOT VERIFIED with one
//!   reason code, or pending.
//! * `POST /v1/staff/payment` (no API key) and `GET /v1/staff/payment/{case}` (scope
//!   `payments`): signed verifications of a payment case, with the approvers' device key ids.
//! * `POST /v1/staff/security-report` (device-signed) and `GET /v1/staff/security-reports`
//!   (scope `risk`): "Report this to security" (W16): category, verdict, minute and claimed
//!   contact, plus an attachment only if the employee confirmed it separately.
//! * `GET /.well-known/ssf-configuration`, `GET /v1/staff/ssf/jwks` (public) and
//!   `POST /v1/staff/ssf/poll` (scope `risk`): risk-level changes as Shared Signals (W12,
//!   [`crate::ssf`]).
//! * `GET /v1/staff/report` (scope `report`): monthly aggregate counts (W15,
//!   [`crate::staff_report`]).
//! * `GET /v1/staff/console` (no API key): the help desk page (W8), which asks the agent for
//!   the help desk key and calls the routes above from the browser.
//! * `POST /v1/staff/risk` (no API key) and `GET /v1/staff/risk/{user}` (scope `risk`): the
//!   employee device's latest risk claim; with none live the answer says `expired` or
//!   `no-claim` and carries no level, because a missing claim is not "no risk" (WT-6).
//!
//! Pull only (D4): nothing is pushed to a device, and the service never picks a device to
//! contact; the employee's app sends each statement when the employee acts. Nothing here
//! carries message content, numbers, links or app names: the statements have closed forms.
//! The routes answer 404 until the service is configured as a staff tenant
//! ([`crate::AppState::with_staff`]). State: device keys are saved with the service state;
//! codes, challenges, payment checks and risk claims are kept in memory only (GAP for a
//! multi-instance service).

use crate::{authorize, log, security_event, AppState, Scope};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use sentinel_trust::devicekey::{
    self as dk, ApprovalDecision, DeviceState, KeyStore, NonceLog, PaymentResult, Refusal, RiskCategory, RiskLevel,
    Signed, Statement,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// How long a help-desk code may be answered.
pub const CODE_TTL_SECS: u64 = 120;
/// How long an IT enrollment code lives.
pub const IT_CODE_TTL_SECS: u64 = 600;
pub const CHALLENGES_PER_USER_PER_HOUR: usize = 10;
pub const IT_CODES_PER_USER_PER_HOUR: usize = 5;
/// Refused statements from one device key in an hour before it is refused outright.
pub const BAD_PER_KEY_PER_HOUR: usize = 5;
pub const KEPT: usize = 50_000;

/// How this service runs as a staff tenant.
#[derive(Clone, Debug)]
pub struct Config {
    pub tenant: String,
    /// The audience employee devices name in every statement (this service's id).
    pub audience: String,
    /// Refuse device keys that are not in secure hardware.
    pub hardware_only: bool,
    /// Report periods (decision 4): monthly unless a company of 200 or more chose weekly.
    pub report_period: crate::staff_report::Period,
    /// Staff the company has, as it states it; decides whether weekly reports are allowed.
    pub staff_count: u32,
}

impl Config {
    /// Refuse settings the design does not allow (weekly reports below 200 staff).
    pub fn check(self) -> Result<Self, String> {
        use crate::staff_report::{Period, WEEKLY_FROM_STAFF};
        if self.report_period == Period::Weekly && self.staff_count < WEEKLY_FROM_STAFF {
            return Err(format!(
                "weekly staff reports need {WEEKLY_FROM_STAFF} staff or more ({} given); monthly reports keep small teams' counts from showing one person",
                self.staff_count
            ));
        }
        Ok(self)
    }
}

/// A registered employee device key (saved with the service state).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaffKey {
    pub registered: dk::Registered,
    pub registered_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Pending,
    Verified,
    NotVerified,
}

/// Why a help-desk check did not verify. Every NOT VERIFIED carries exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// The employee has no registered device key: verify another way.
    NoEnrolledDevice,
    /// No answer before the code expired.
    NoAnswer,
    /// The employee declined.
    Declined,
    /// The employee says someone called them and asked for this: treat the caller as an
    /// attacker relaying a takeover.
    SomeoneCalledMe,
    /// The digits entered were not the ones read out.
    WrongCode,
    /// The answer came from a device key registered to another employee.
    WrongEmployee,
    /// The device reported a remote-access tool or screen sharing active when it answered.
    DeviceAtRisk,
}

struct Challenge {
    user: String,
    code: String,
    issued_at: u64,
    status: Status,
    reason: Option<Reason>,
    answered_at: Option<u64>,
}

struct ItCode {
    user: String,
    expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaymentCheck {
    pub entry: String,
    pub result: PaymentResult,
    pub device_key: String,
    pub user: String,
    pub at: u64,
}

/// Whether a risk answer comes from a live claim. A missing or expired claim is never "no
/// risk" (design WT-6): the receiver decides what to do without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimState {
    Live,
    Expired,
    NoClaim,
    /// The help desk verified the employee after an appeal (W9); level none until the
    /// device's next claim, at most 5 minutes.
    ClearedByHelpDesk,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RiskView {
    pub user: String,
    pub claim: ClaimState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<RiskLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<RiskCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Default)]
pub struct Staff {
    pub config: Option<Config>,
    pub(crate) keys: HashMap<String, StaffKey>,
    it_codes: HashMap<String, ItCode>,
    challenges: HashMap<String, Challenge>,
    order: VecDeque<String>,
    started: HashMap<String, Vec<u64>>,
    it_issued: HashMap<String, Vec<u64>>,
    bad: HashMap<String, Vec<u64>>,
    nonces: NonceLog,
    payments: HashMap<String, Vec<PaymentCheck>>,
    risk: HashMap<String, RiskView>,
    reports: VecDeque<SecurityReport>,
    next_report: u64,
    pub(crate) stats: crate::staff_report::StaffStats,
    pub(crate) ssf: Option<crate::ssf::Transmitter>,
    ssf_queue: crate::ssf::Queue,
    appeals: VecDeque<Appeal>,
    next_appeal: u64,
}

fn within_hour(v: &mut Vec<u64>, t: u64) -> usize {
    v.retain(|x| *x + 3600 > t);
    v.len()
}

fn random_digits(n: u32) -> String {
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    format!("{:0w$}", u64::from_be_bytes(b) % 10u64.pow(n), w = n as usize)
}

fn random_id() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

fn user_ok(u: &str) -> bool {
    !u.is_empty() && u.len() <= 128 && u.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@:/-".contains(&b))
}

fn settle(c: &mut Challenge, t: u64) {
    if c.status == Status::Pending && t >= c.issued_at + CODE_TTL_SECS {
        c.status = Status::NotVerified;
        c.reason = Some(Reason::NoAnswer);
    }
}

/// The staff config, or 404 when this service is not a staff tenant.
fn config(s: &AppState) -> Result<Config, StatusCode> {
    s.lock().staff.config.clone().ok_or(StatusCode::NOT_FOUND)
}

/// Verify a statement from an employee device; a refusal is a security event and 403.
fn check(s: &AppState, scope: Scope, event: &str, body: &[u8]) -> Result<(Statement, u64), StatusCode> {
    config(s)?;
    let signed: Signed = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    check_signed(s, scope, event, signed)
}

fn check_signed(s: &AppState, scope: Scope, event: &str, signed: Signed) -> Result<(Statement, u64), StatusCode> {
    const WHO: &str = "staff-app";
    let cfg = config(s)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let key_id = signed.statement.envelope().device_key.clone();
    if within_hour(g.staff.bad.entry(key_id.clone()).or_default(), t) >= BAD_PER_KEY_PER_HOUR {
        security_event(&g, "staff_statement_limit", WHO, scope, StatusCode::TOO_MANY_REQUESTS);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let expect = dk::Expect { tenant: &cfg.tenant, audience: &cfg.audience, hardware_only: cfg.hardware_only };
    let staff = &mut g.staff;
    let keys = &staff.keys;
    let lookup = |id: &str| keys.get(id).map(|k| k.registered.clone());
    match dk::verify(&signed, &expect, &lookup, &mut staff.nonces, t) {
        Ok(st) => Ok((st, t)),
        Err(r) => {
            if r != Refusal::Replayed {
                g.staff.bad.entry(key_id).or_default().push(t);
            }
            g.staff.stats.bump(t, "statements_refused");
            security_event(&g, &format!("{event}_{}", r.as_str().replace('-', "_")), WHO, scope, StatusCode::FORBIDDEN);
            Err(StatusCode::FORBIDDEN)
        }
    }
}

#[derive(Deserialize)]
pub struct UserReq {
    pub user: String,
}

#[derive(Serialize, Deserialize)]
pub struct ItCodeResp {
    pub code: String,
    pub expires_at: u64,
}

/// `POST /v1/staff/it-code`: IT issues a one-time enrollment code for an employee.
pub async fn it_code(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<ItCodeResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Helpdesk)?;
    let r: UserReq = crate::parse(&s, &who, Scope::Helpdesk, &body)?;
    if !user_ok(&r.user) {
        log(&s, &who, Scope::Helpdesk, None, StatusCode::BAD_REQUEST);
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut g = s.lock();
    let t = (g.clock)();
    if within_hour(g.staff.it_issued.entry(r.user.clone()).or_default(), t) >= IT_CODES_PER_USER_PER_HOUR {
        security_event(&g, "staff_it_code_limit", &who, Scope::Helpdesk, StatusCode::TOO_MANY_REQUESTS);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    g.staff.it_issued.entry(r.user.clone()).or_default().push(t);
    g.staff.it_codes.retain(|_, c| c.expires_at > t);
    let mut code = random_digits(8);
    while g.staff.it_codes.contains_key(&code) {
        code = random_digits(8);
    }
    let expires_at = t + IT_CODE_TTL_SECS;
    g.staff.it_codes.insert(code.clone(), ItCode { user: r.user.clone(), expires_at });
    g.staff.stats.bump(t, "it_codes_issued");
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Helpdesk, Some(&r.user), 200);
    }
    Ok(Json(ItCodeResp { code, expires_at }))
}

#[derive(Serialize, Deserialize)]
pub struct RegisterResp {
    pub registered: bool,
    pub store: KeyStore,
}

/// `POST /v1/staff/register`: the employee's app registers its device key with an IT code.
pub async fn register(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<RegisterResp>, StatusCode> {
    const WHO: &str = "staff-app";
    let (st, t) = check(&s, Scope::Helpdesk, "staff_register", &body)?;
    let Statement::Registration { env, public_sec1, store, it_code, .. } = st else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut g = s.lock();
    let ok = it_code
        .as_deref()
        .and_then(|c| g.staff.it_codes.get(c))
        .is_some_and(|c| c.user == env.user && c.expires_at > t);
    if !ok {
        security_event(&g, "staff_register_no_code", WHO, Scope::Helpdesk, StatusCode::FORBIDDEN);
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(c) = it_code.as_deref() {
        g.staff.it_codes.remove(c);
    }
    let b = hex::decode(&public_sec1).map_err(|_| StatusCode::BAD_REQUEST)?;
    let key = sentinel_trust::sig::PublicKey::parse_sec1(&b).ok_or(StatusCode::BAD_REQUEST)?;
    // one active device per employee in Phase 1: a new key retires the old one
    let replaced =
        g.staff.keys.values_mut().filter(|k| k.registered.user == env.user && !k.registered.revoked).fold(0, |n, k| {
            k.registered.revoked = true;
            n + 1
        });
    if replaced > 0 {
        security_event(&g, "staff_key_replaced", WHO, Scope::Helpdesk, StatusCode::OK);
        g.staff.stats.bump(t, "devices_replaced");
    }
    g.staff.stats.bump(t, "devices_registered");
    g.staff.keys.insert(
        key.id.clone(),
        StaffKey {
            registered: dk::Registered { key, user: env.user.clone(), store, revoked: false },
            registered_at: t,
        },
    );
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::Helpdesk, Some(&env.user), 200);
    }
    drop(g);
    crate::saved_or_503(&s, WHO, Scope::Helpdesk)?;
    Ok(Json(RegisterResp { registered: true, store }))
}

#[derive(Deserialize)]
pub struct RevokeReq {
    pub device_key: String,
}

#[derive(Serialize, Deserialize)]
pub struct RevokeResp {
    pub revoked: bool,
}

/// `POST /v1/staff/revoke`: IT revokes a device key.
pub async fn revoke(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<RevokeResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Helpdesk)?;
    let r: RevokeReq = crate::parse(&s, &who, Scope::Helpdesk, &body)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let Some(k) = g.staff.keys.get_mut(&r.device_key) else {
        drop(g);
        log(&s, &who, Scope::Helpdesk, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    k.registered.revoked = true;
    let user = k.registered.user.clone();
    g.staff.stats.bump(t, "devices_revoked");
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Helpdesk, Some(&user), 200);
    }
    drop(g);
    crate::saved_or_503(&s, &who, Scope::Helpdesk)?;
    Ok(Json(RevokeResp { revoked: true }))
}

#[derive(Serialize, Deserialize)]
pub struct ChallengeResp {
    pub id: String,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_after_secs: Option<u64>,
}

fn view(id: &str, c: &Challenge) -> ChallengeResp {
    let pending = c.status == Status::Pending;
    ChallengeResp {
        id: id.to_string(),
        status: c.status,
        code: pending.then(|| c.code.clone()),
        expires_at: pending.then_some(c.issued_at + CODE_TTL_SECS),
        reason: c.reason,
        answered_after_secs: c.answered_at.map(|a| a - c.issued_at),
    }
}

/// `POST /v1/staff/challenge`: the help desk starts a check for an employee.
pub async fn start(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<ChallengeResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Helpdesk)?;
    let r: UserReq = crate::parse(&s, &who, Scope::Helpdesk, &body)?;
    if !user_ok(&r.user) {
        log(&s, &who, Scope::Helpdesk, None, StatusCode::BAD_REQUEST);
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut g = s.lock();
    let t = (g.clock)();
    if within_hour(g.staff.started.entry(r.user.clone()).or_default(), t) >= CHALLENGES_PER_USER_PER_HOUR {
        security_event(&g, "staff_challenge_limit", &who, Scope::Helpdesk, StatusCode::TOO_MANY_REQUESTS);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    g.staff.started.entry(r.user.clone()).or_default().push(t);
    let has_key = g.staff.keys.values().any(|k| k.registered.user == r.user && !k.registered.revoked);
    let id = random_id();
    let c = Challenge {
        user: r.user.clone(),
        code: random_digits(6),
        issued_at: t,
        status: if has_key { Status::Pending } else { Status::NotVerified },
        reason: (!has_key).then_some(Reason::NoEnrolledDevice),
        answered_at: None,
    };
    let resp = view(&id, &c);
    g.staff.stats.bump(t, "helpdesk_checks_started");
    if !has_key {
        g.staff.stats.bump(t, "helpdesk_no_enrolled_device");
    }
    g.staff.challenges.insert(id.clone(), c);
    g.staff.order.push_back(id);
    while g.staff.order.len() > KEPT {
        if let Some(old) = g.staff.order.pop_front() {
            g.staff.challenges.remove(&old);
        }
    }
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Helpdesk, Some(&r.user), 200);
    }
    Ok(Json(resp))
}

/// `GET /v1/staff/challenge/{id}`: the help desk reads the result.
pub async fn status(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ChallengeResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Helpdesk)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let Some(c) = g.staff.challenges.get_mut(&id) else {
        drop(g);
        log(&s, &who, Scope::Helpdesk, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    settle(c, t);
    Ok(Json(view(&id, c)))
}

#[derive(Serialize, Deserialize)]
pub struct Received {
    pub received: bool,
}

/// `POST /v1/staff/approve`: the employee's signed answer to a help-desk check.
pub async fn approve(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<Received>, StatusCode> {
    const WHO: &str = "staff-app";
    let (st, t) = check(&s, Scope::Helpdesk, "staff_approve", &body)?;
    let Statement::Approval { env, challenge, code, decision, device_state } = st else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut g = s.lock();
    let Some(c) = g.staff.challenges.get_mut(&challenge) else {
        drop(g);
        log(&s, WHO, Scope::Helpdesk, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    settle(c, t);
    if c.status != Status::Pending {
        return Err(StatusCode::CONFLICT);
    }
    let reason = if c.user != env.user {
        Some(Reason::WrongEmployee)
    } else if c.code != code {
        Some(Reason::WrongCode)
    } else {
        match decision {
            ApprovalDecision::Decline => Some(Reason::Declined),
            ApprovalDecision::SomeoneCalledMe => Some(Reason::SomeoneCalledMe),
            ApprovalDecision::Approve if device_state != DeviceState::Ok => Some(Reason::DeviceAtRisk),
            ApprovalDecision::Approve => None,
        }
    };
    c.status = if reason.is_some() { Status::NotVerified } else { Status::Verified };
    c.reason = reason;
    c.answered_at = Some(t);
    let user = c.user.clone();
    // W9: a verified check resolves the employee's open appeals and clears the risk until the
    // device's next claim
    if reason.is_none() && g.staff.appeals.iter().any(|a| a.user == user && a.state == AppealState::Open) {
        for a in g.staff.appeals.iter_mut().filter(|a| a.user == user && a.state == AppealState::Open) {
            a.state = AppealState::Resolved;
            a.resolved_at = Some(t);
        }
        g.staff.stats.bump(t, "appeals_resolved");
        let previous = g.staff.risk.get(&user).and_then(|v| v.level);
        if previous.is_some_and(|l| l != RiskLevel::None) {
            if let Some(tx) = g.staff.ssf.clone() {
                let jti = random_hex16();
                let set = tx.risk_level_change(&user, previous, RiskLevel::None, RiskCategory::None, &jti, t);
                g.staff.ssf_queue.push(jti, set, t);
            }
        }
        let device_key = g.staff.risk.get(&user).and_then(|v| v.device_key.clone());
        g.staff.risk.insert(
            user.clone(),
            RiskView {
                user: user.clone(),
                claim: ClaimState::ClearedByHelpDesk,
                level: Some(RiskLevel::None),
                category: Some(RiskCategory::None),
                device_key,
                expires_at: Some(t + sentinel_trust::devicekey::MAX_LIFETIME_SECS),
            },
        );
        security_event(&g, "staff_risk_cleared_by_help_desk", WHO, Scope::Helpdesk, StatusCode::OK);
    }
    // an answer can only verify or end in one of these reasons; no-enrolled-device is counted
    // at the start and no-answer is the difference between started and answered checks
    let counter = match reason {
        None => Some("helpdesk_verified"),
        Some(Reason::Declined) => Some("helpdesk_declined"),
        Some(Reason::SomeoneCalledMe) => Some("helpdesk_someone_called_me"),
        Some(Reason::WrongCode) => Some("helpdesk_wrong_code"),
        Some(Reason::WrongEmployee) => Some("helpdesk_wrong_employee"),
        Some(Reason::DeviceAtRisk) => Some("helpdesk_device_at_risk"),
        Some(Reason::NoEnrolledDevice | Reason::NoAnswer) => None,
    };
    if let Some(c) = counter {
        g.staff.stats.bump(t, c);
    }
    match reason {
        Some(Reason::WrongEmployee) => {
            security_event(&g, "staff_check_wrong_employee", WHO, Scope::Helpdesk, StatusCode::OK)
        }
        Some(Reason::SomeoneCalledMe) => {
            security_event(&g, "staff_check_relay_reported", WHO, Scope::Helpdesk, StatusCode::OK)
        }
        Some(Reason::DeviceAtRisk) => {
            security_event(&g, "staff_check_device_at_risk", WHO, Scope::Helpdesk, StatusCode::OK)
        }
        _ => {}
    }
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::Helpdesk, Some(&user), 200);
    }
    Ok(Json(Received { received: true }))
}

#[derive(Serialize, Deserialize)]
pub struct PaymentResp {
    pub case: String,
    pub checks: Vec<PaymentCheck>,
    /// Distinct device keys that recorded `verified` for this case.
    pub verified_by: usize,
    /// Whether any check said `not-verified`: hold the payment.
    pub any_not_verified: bool,
}

fn payment_view(case: &str, v: &[PaymentCheck]) -> PaymentResp {
    let mut keys: Vec<&str> =
        v.iter().filter(|c| c.result == PaymentResult::Verified).map(|c| c.device_key.as_str()).collect();
    keys.sort();
    keys.dedup();
    PaymentResp {
        case: case.to_string(),
        checks: v.to_vec(),
        verified_by: keys.len(),
        any_not_verified: v.iter().any(|c| c.result == PaymentResult::NotVerified),
    }
}

/// `POST /v1/staff/payment`: an employee records a payment or bank-detail change check.
pub async fn post_payment(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<PaymentResp>, StatusCode> {
    const WHO: &str = "staff-app";
    let (st, t) = check(&s, Scope::Payments, "staff_payment", &body)?;
    let Statement::Payment { env, case, entry, result } = st else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut g = s.lock();
    let v = g.staff.payments.entry(case.clone()).or_default();
    if v.len() >= 20 {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    v.push(PaymentCheck { entry, result, device_key: env.device_key.clone(), user: env.user.clone(), at: t });
    let resp = payment_view(&case, v);
    if result == PaymentResult::NotVerified {
        security_event(&g, "staff_payment_not_verified", WHO, Scope::Payments, StatusCode::OK);
    }
    g.staff.stats.bump(
        t,
        if result == PaymentResult::Verified { "payment_checks_verified" } else { "payment_checks_not_verified" },
    );
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::Payments, Some(&env.user), 200);
    }
    Ok(Json(resp))
}

/// `GET /v1/staff/payment/{case}`: finance reads the checks recorded for a case.
pub async fn get_payment(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(case): Path<String>,
) -> Result<Json<PaymentResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Payments)?;
    let g = s.lock();
    let Some(v) = g.staff.payments.get(&case) else {
        drop(g);
        log(&s, &who, Scope::Payments, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(Json(payment_view(&case, v)))
}

/// `POST /v1/staff/risk`: the employee device's risk claim, sent when its risk changes.
pub async fn post_risk(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<Received>, StatusCode> {
    const WHO: &str = "staff-app";
    let (st, t) = check(&s, Scope::Risk, "staff_risk", &body)?;
    let Statement::Risk { env, level, category } = st else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut g = s.lock();
    if level == RiskLevel::High {
        security_event(&g, "staff_risk_high", WHO, Scope::Risk, StatusCode::OK);
    }
    g.staff.stats.bump(
        t,
        match level {
            RiskLevel::None => "risk_claims_none",
            RiskLevel::Elevated => "risk_claims_elevated",
            RiskLevel::High => "risk_claims_high",
        },
    );
    // W12: a change of the verified level becomes one Security Event Token for the receiver
    let previous = g.staff.risk.get(&env.user).and_then(|v| v.level);
    if previous != Some(level) && !(previous.is_none() && level == RiskLevel::None) {
        if let Some(tx) = g.staff.ssf.clone() {
            let jti = random_hex16();
            let set = tx.risk_level_change(&env.user, previous, level, category, &jti, t);
            g.staff.ssf_queue.push(jti, set, t);
        }
    }
    g.staff.risk.insert(
        env.user.clone(),
        RiskView {
            user: env.user.clone(),
            claim: ClaimState::Live,
            level: Some(level),
            category: Some(category),
            device_key: Some(env.device_key.clone()),
            expires_at: Some(env.expires_at),
        },
    );
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::Risk, Some(&env.user), 200);
    }
    Ok(Json(Received { received: true }))
}

/// `GET /v1/staff/risk/{user}`: the employee's live risk claim, or `expired` / `no-claim`
/// with no level (a missing claim is not "no risk").
pub async fn get_risk(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(user): Path<String>,
) -> Result<Json<RiskView>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Risk)?;
    let g = s.lock();
    let t = (g.clock)();
    let v = match g.staff.risk.get(&user) {
        Some(r) if r.expires_at.is_some_and(|e| e > t) => r.clone(),
        found => RiskView {
            user: user.clone(),
            claim: if found.is_some() { ClaimState::Expired } else { ClaimState::NoClaim },
            level: None,
            category: None,
            device_key: None,
            expires_at: None,
        },
    };
    drop(g);
    log(&s, &who, Scope::Risk, Some(&user), StatusCode::OK);
    Ok(Json(v))
}

/// Appeals kept, and how many one employee may send in a day.
pub const APPEALS_KEPT: usize = 1_000;
pub const APPEAL_KEEP_SECS: u64 = 30 * 86_400;
pub const APPEALS_PER_USER_PER_DAY: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppealState {
    Open,
    Resolved,
}

/// An employee's appeal of a risk alert, as the help desk sees it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Appeal {
    pub id: u64,
    pub user: String,
    pub about_issued_at: u64,
    pub category: RiskCategory,
    pub reason: sentinel_trust::devicekey::AppealReason,
    pub received_at: u64,
    pub state: AppealState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct AppealResp {
    pub received: bool,
    pub id: u64,
    /// What the employee should do next.
    pub next: String,
}

/// `POST /v1/staff/appeal` (device-signed): "This was a mistake" on a risk alert. The help desk
/// then verifies the employee (`POST /v1/staff/challenge`); a verified answer clears the risk.
pub async fn post_appeal(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<AppealResp>, StatusCode> {
    const WHO: &str = "staff-app";
    let (st, t) = check(&s, Scope::Helpdesk, "staff_appeal", &body)?;
    let Statement::Appeal { env, about_issued_at, category, reason } = st else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut g = s.lock();
    let day = g.staff.appeals.iter().filter(|a| a.user == env.user && a.received_at + 86_400 > t).count();
    if day >= APPEALS_PER_USER_PER_DAY {
        security_event(&g, "staff_appeal_limit", WHO, Scope::Helpdesk, StatusCode::TOO_MANY_REQUESTS);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    g.staff.appeals.retain(|a| a.received_at + APPEAL_KEEP_SECS > t);
    while g.staff.appeals.len() >= APPEALS_KEPT {
        g.staff.appeals.pop_front();
    }
    g.staff.next_appeal += 1;
    let id = g.staff.next_appeal;
    g.staff.appeals.push_back(Appeal {
        id,
        user: env.user.clone(),
        about_issued_at,
        category,
        reason,
        received_at: t,
        state: AppealState::Open,
        resolved_at: None,
    });
    g.staff.stats.bump(t, "appeals_received");
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::Helpdesk, Some(&env.user), 200);
    }
    Ok(Json(AppealResp {
        received: true,
        id,
        next: "Your help desk will verify you. When they start a check, approve it on this device.".into(),
    }))
}

#[derive(Serialize, Deserialize)]
pub struct AppealsResp {
    pub appeals: Vec<Appeal>,
}

/// `GET /v1/staff/appeals` (scope `helpdesk`): open appeals first, then resolved ones.
pub async fn get_appeals(State(s): State<AppState>, h: HeaderMap) -> Result<Json<AppealsResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Helpdesk)?;
    let g = s.lock();
    let mut appeals: Vec<Appeal> = g.staff.appeals.iter().cloned().collect();
    drop(g);
    appeals.sort_by_key(|a| (a.state != AppealState::Open, a.id));
    log(&s, &who, Scope::Helpdesk, None, StatusCode::OK);
    Ok(Json(AppealsResp { appeals }))
}

fn random_hex16() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    hex::encode(b)
}

fn transmitter(s: &AppState) -> Result<crate::ssf::Transmitter, StatusCode> {
    config(s)?;
    s.lock().staff.ssf.clone().ok_or(StatusCode::NOT_FOUND)
}

/// `GET /.well-known/ssf-configuration` (public): Shared Signals transmitter metadata.
pub async fn ssf_metadata(State(s): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    let t = transmitter(&s)?;
    let base = t.issuer.trim_end_matches('/').to_string();
    Ok(Json(t.metadata(&format!("{base}/v1/staff/ssf/jwks"), &format!("{base}/v1/staff/ssf/poll"))))
}

/// `GET /v1/staff/ssf/jwks` (public): the transmitter's public key.
pub async fn ssf_jwks(State(s): State<AppState>) -> Result<Json<serde_json::Value>, StatusCode> {
    Ok(Json(transmitter(&s)?.jwks()))
}

/// `POST /v1/staff/ssf/poll` (scope `risk`): RFC 8936 poll. Acknowledged tokens are dropped,
/// up to 100 others returned at once; never held open.
pub async fn ssf_poll(
    State(s): State<AppState>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<crate::ssf::PollResponse>, StatusCode> {
    transmitter(&s)?;
    let who = authorize(&s, &h, Scope::Risk)?;
    let req: crate::ssf::PollRequest = if body.is_empty() {
        serde_json::from_str("{}").expect("empty poll")
    } else {
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?
    };
    if req.ack.len() > 1_000 || req.ack.iter().any(|j| j.len() != 32 || !j.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut g = s.lock();
    let t = (g.clock)();
    let (sets, more) = g.staff.ssf_queue.poll(&req.ack, req.max_events.unwrap_or(crate::ssf::MAX_EVENTS_PER_POLL), t);
    if req.set_errs.as_ref().is_some_and(|e| !e.is_empty()) {
        security_event(&g, "staff_ssf_receiver_errors", &who, Scope::Risk, StatusCode::OK);
    }
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Risk, None, 200);
    }
    Ok(Json(crate::ssf::PollResponse {
        sets: sets.into_iter().map(|(j, set)| (j, serde_json::Value::String(set))).collect(),
        more_available: more,
    }))
}

/// Reports kept for the security team (oldest dropped first), and how long.
pub const REPORTS_KEPT: usize = 1_000;
pub const REPORT_KEEP_SECS: u64 = 30 * 86_400;
/// Reports one employee may send in an hour.
pub const REPORTS_PER_USER_PER_HOUR: usize = 20;

/// An employee's report to security, as the security team reads it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityReport {
    pub id: u64,
    pub received_at: u64,
    pub user: String,
    pub device_key: String,
    pub category: dk::ReportCategory,
    pub verdict: dk::ReportVerdict,
    pub seen_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed: Option<String>,
    /// Size of the attachment the employee chose to add; read it with
    /// `GET /v1/staff/security-reports/{id}/attachment`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_bytes: Option<u32>,
    #[serde(skip)]
    attachment: Option<zeroize::Zeroizing<Vec<u8>>>,
}

/// What the employee's app posts: the signed report and, only if the employee confirmed it
/// as a separate step, the attachment whose hash the report carries.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportPost {
    pub report: Signed,
    #[serde(default)]
    pub attachment_b64: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct ReportResp {
    pub received: bool,
    pub id: u64,
}

/// `POST /v1/staff/security-report`: "Report this to security" from an employee's app.
pub async fn post_security_report(
    State(s): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<ReportResp>, StatusCode> {
    use base64::Engine as _;
    const WHO: &str = "staff-app";
    config(&s)?;
    let r: ReportPost = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    // the attachment must be exactly the one the signed report names, or absent on both sides
    let named = match &r.report.statement {
        Statement::Report { attachment, .. } => attachment.clone(),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let bytes = match (&named, &r.attachment_b64) {
        (None, None) => None,
        (Some(a), Some(b)) => {
            let raw = zeroize::Zeroizing::new(
                base64::engine::general_purpose::STANDARD.decode(b).map_err(|_| StatusCode::BAD_REQUEST)?,
            );
            if raw.len() as u64 != u64::from(a.bytes) || sentinel_trust::h256(raw.as_slice()) != a.sha256 {
                return Err(StatusCode::BAD_REQUEST);
            }
            Some(raw)
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    drop(body);
    let (st, t) = check_signed(&s, Scope::Risk, "staff_security_report", r.report)?;
    let Statement::Report { env, category, verdict, seen_at, claimed, .. } = st else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut g = s.lock();
    if within_hour(g.staff.started.entry(format!("report:{}", env.user)).or_default(), t) >= REPORTS_PER_USER_PER_HOUR {
        security_event(&g, "staff_security_report_limit", WHO, Scope::Risk, StatusCode::TOO_MANY_REQUESTS);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    g.staff.started.entry(format!("report:{}", env.user)).or_default().push(t);
    g.staff.next_report += 1;
    let id = g.staff.next_report;
    g.staff.reports.retain(|x| x.received_at + REPORT_KEEP_SECS > t);
    g.staff.reports.push_back(SecurityReport {
        id,
        received_at: t,
        user: env.user.clone(),
        device_key: env.device_key.clone(),
        category,
        verdict,
        seen_at,
        claimed,
        attachment_bytes: bytes.as_ref().map(|b| b.len() as u32),
        attachment: bytes,
    });
    while g.staff.reports.len() > REPORTS_KEPT {
        g.staff.reports.pop_front();
    }
    g.staff.stats.bump(t, "security_reports_received");
    security_event(&g, "staff_security_report", WHO, Scope::Risk, StatusCode::OK);
    if let Some(a) = g.audit.as_mut() {
        a.record(t, WHO, Scope::Risk, Some(&env.user), 200);
    }
    Ok(Json(ReportResp { received: true, id }))
}

#[derive(Serialize, Deserialize)]
pub struct ReportsResp {
    pub reports: Vec<SecurityReport>,
}

/// `GET /v1/staff/security-reports?after=N` (scope `risk`): the security team's queue,
/// oldest first, without attachments.
pub async fn get_security_reports(
    State(s): State<AppState>,
    h: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Result<Json<ReportsResp>, StatusCode> {
    config(&s)?;
    let who = authorize(&s, &h, Scope::Risk)?;
    let mut after = 0u64;
    for pair in raw.as_deref().unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("after", v)) => after = v.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    let g = s.lock();
    let reports = g.staff.reports.iter().filter(|r| r.id > after).cloned().collect();
    drop(g);
    log(&s, &who, Scope::Risk, None, StatusCode::OK);
    Ok(Json(ReportsResp { reports }))
}

/// `GET /v1/staff/security-reports/{id}/attachment` (scope `risk`): the attachment an employee
/// chose to send, as bytes. Every read is in the audit log under the reporting employee.
pub async fn get_report_attachment(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<u64>,
) -> Result<axum::response::Response, StatusCode> {
    use axum::response::IntoResponse;
    config(&s)?;
    let who = authorize(&s, &h, Scope::Risk)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let Some(r) = g.staff.reports.iter().find(|r| r.id == id) else {
        drop(g);
        log(&s, &who, Scope::Risk, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    let (Some(bytes), user) = (r.attachment.as_ref().map(|b| b.to_vec()), r.user.clone()) else {
        drop(g);
        log(&s, &who, Scope::Risk, None, StatusCode::NOT_FOUND);
        return Err(StatusCode::NOT_FOUND);
    };
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Risk, Some(&user), 200);
    }
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CONTENT_DISPOSITION, "attachment"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response())
}

/// `GET /v1/staff/report?periods=N` (scope `report`): aggregate counts per completed period
/// ([`crate::staff_report`]), no per-employee rows, counts of 1 to 4 suppressed.
pub async fn report(
    State(s): State<AppState>,
    h: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Result<Json<crate::staff_report::Report>, StatusCode> {
    let cfg = config(&s)?;
    let who = authorize(&s, &h, Scope::Report)?;
    let mut n = 3u64;
    for pair in raw.as_deref().unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("periods", v)) => {
                n = v
                    .parse()
                    .ok()
                    .filter(|d| (1..=crate::staff_report::KEPT_MONTHS).contains(d))
                    .ok_or(StatusCode::BAD_REQUEST)?
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    let mut g = s.lock();
    let t = (g.clock)();
    let r = g.staff.stats.report(&cfg.tenant, t, n);
    if let Some(a) = g.audit.as_mut() {
        a.record(t, &who, Scope::Report, None, 200);
    }
    Ok(Json(r))
}

// ------------------------------------------------------------------ help desk page (W8)

/// The help desk page's content security policy: only this page's own script and style, calls
/// only to this service, never framed.
pub const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(s: &AppState, kind: &'static str, body: &'static str) -> Result<axum::response::Response, StatusCode> {
    use axum::http::header;
    use axum::response::IntoResponse;
    config(s)?;
    Ok((
        [
            (header::CONTENT_TYPE, kind),
            (header::CONTENT_SECURITY_POLICY, CONSOLE_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}

/// `GET /v1/staff/console`: the help desk page. No API key to load it; the agent types the
/// help desk key, which the page keeps in the browser tab only and sends as a bearer key.
pub async fn console(State(s): State<AppState>) -> Result<axum::response::Response, StatusCode> {
    asset(&s, "text/html; charset=utf-8", include_str!("console/console.html"))
}

/// `GET /v1/staff/console.js`
pub async fn console_js(State(s): State<AppState>) -> Result<axum::response::Response, StatusCode> {
    asset(&s, "text/javascript; charset=utf-8", include_str!("console/console.js"))
}

/// `GET /v1/staff/console.css`
pub async fn console_css(State(s): State<AppState>) -> Result<axum::response::Response, StatusCode> {
    asset(&s, "text/css; charset=utf-8", include_str!("console/console.css"))
}
