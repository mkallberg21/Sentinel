//! Weekly protection report by email.
//!
//! | Route | Caller | What it does |
//! |---|---|---|
//! | `POST /v1/report/subscribe` | the subscriber's device, `{"email"}` | create a subscription and email a confirmation link; returns `{"subscription", "token"}`, which the device keeps |
//! | `GET /v1/report/confirm/{code}` | the subscriber, from the confirmation email | confirm (double opt-in) |
//! | `POST /v1/report/week` | the device, through the oblivious relay, once a week | `{"subscription", "token", "report"}`: send that week's report |
//! | `POST /v1/report/unsubscribe` | the device | `{"subscription", "token"}`: stop and forget the address |
//! | `GET /v1/report/stop/{code}` | the subscriber, from any report | stop and forget the address |
//!
//! What the service holds: per subscription the email address, a hash of the device's
//! token, the two link codes, the start date and the last week sent. What the device sends
//! is a [`sentinel_core::report::Finished`]: counts only, no string field, unknown fields
//! refused, checked for consistency. The service renders the email from it, so it learns
//! the counts it mails out; it never receives message text, numbers, names or links, and
//! through the oblivious relay it does not see the device's address.
//!
//! Abuse limits: an address gets at most one confirmation email per 24 hours (so the route
//! cannot be used to flood someone's inbox), at most [`MAX_CONFIRMATIONS_PER_HOUR`]
//! confirmation emails go out per hour in total, and a week is mailed once.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use sentinel_core::report::{render, week_of, Finished};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const MAX_CONFIRMATIONS_PER_HOUR: u32 = 200;
const CONFIRM_GAP_SECS: u64 = 86_400;

/// How email leaves the service.
#[derive(Clone, Debug)]
pub enum Mailer {
    /// Write each email as a JSON file in this folder (development and tests).
    Outbox(PathBuf),
    /// Postmark's HTTP API (https://postmarkapp.com/developer/api/email-api).
    Postmark { server_token: String, from: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

impl Mailer {
    fn send(&self, e: &Email) -> Result<(), String> {
        match self {
            Mailer::Outbox(dir) => {
                std::fs::create_dir_all(dir).map_err(|x| x.to_string())?;
                let n = std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0);
                let f = dir.join(format!("{:06}.json", n + 1));
                std::fs::write(f, serde_json::to_vec_pretty(e).unwrap()).map_err(|x| x.to_string())
            }
            Mailer::Postmark { server_token, from } => ureq::post("https://api.postmarkapp.com/email")
                .timeout(std::time::Duration::from_secs(15))
                .set("accept", "application/json")
                .set("content-type", "application/json")
                .set("x-postmark-server-token", server_token)
                .send_string(
                    &serde_json::json!({
                        "From": from, "To": e.to, "Subject": e.subject,
                        "TextBody": e.text, "HtmlBody": e.html, "MessageStream": "outbound",
                    })
                    .to_string(),
                )
                .map(|_| ())
                .map_err(|x| format!("postmark: {x}")),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sub {
    email: String,
    token_sha256: String,
    confirm: String,
    stop: String,
    confirmed: bool,
    created: u64,
    confirm_sent_at: u64,
    last_week_sent: Option<u64>,
}

#[derive(Default, Serialize, Deserialize)]
struct Store {
    subs: HashMap<String, Sub>,
    #[serde(default)]
    hour: (u64, u32),
}

#[derive(Clone)]
pub struct Reports {
    store: Arc<Mutex<Store>>,
    mailer: Arc<Mailer>,
    /// Where the confirm and stop links point, for example https://service.example.
    public_base: String,
    state_file: Option<PathBuf>,
    trial_weeks: u32,
    clock: fn() -> u64,
}

fn random_hex(n: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn sha(s: &str) -> String {
    hex::encode(sentinel_trust::sha256(s.as_bytes()))
}

/// A plain address only: one @, a dotted domain, no spaces or control characters.
pub fn plausible_email(e: &str) -> bool {
    let Some((local, domain)) = e.split_once('@') else { return false };
    e.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && e.chars().all(|c| c.is_ascii_graphic() && !"<>()[],;:\"\\".contains(c))
}

impl Reports {
    pub fn new(
        mailer: Mailer,
        public_base: &str,
        state_file: Option<PathBuf>,
        trial_weeks: u32,
        clock: fn() -> u64,
    ) -> Self {
        let store = state_file
            .as_ref()
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self {
            store: Arc::new(Mutex::new(store)),
            mailer: Arc::new(mailer),
            public_base: public_base.trim_end_matches('/').to_string(),
            state_file,
            trial_weeks,
            clock,
        }
    }

    fn save(&self, s: &Store) {
        if let Some(f) = &self.state_file {
            let tmp = f.with_extension("tmp");
            if std::fs::write(&tmp, serde_json::to_vec(s).unwrap()).is_ok() {
                let _ = std::fs::rename(&tmp, f);
            }
        }
    }

    pub fn subscriptions(&self) -> usize {
        self.store.lock().unwrap_or_else(|e| e.into_inner()).subs.len()
    }

    async fn deliver(&self, e: Email) -> Result<(), String> {
        let m = self.mailer.clone();
        tokio::task::spawn_blocking(move || m.send(&e)).await.map_err(|x| x.to_string())?
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeReq {
    pub email: String,
}

#[derive(Serialize, Deserialize)]
pub struct SubscribeResp {
    pub subscription: String,
    pub token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub subscription: String,
    pub token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeekReq {
    pub subscription: String,
    pub token: String,
    pub report: Finished,
}

fn page(title: &str, line: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{title}</title></head><body style=\"font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:520px;margin:60px auto;padding:0 20px;color:#101828\"><h1 style=\"font-size:24px\">{title}</h1><p style=\"font-size:16px;color:#475467\">{line}</p></body></html>"
    ))
}

async fn subscribe(State(r): State<Reports>, Json(req): Json<SubscribeReq>) -> Response {
    let email = req.email.trim().to_ascii_lowercase();
    if !plausible_email(&email) {
        return (StatusCode::BAD_REQUEST, "not an email address").into_response();
    }
    let now = (r.clock)();
    let (resp, mail) = {
        let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
        if s.subs.values().any(|x| x.email == email && now.saturating_sub(x.confirm_sent_at) < CONFIRM_GAP_SECS) {
            return (StatusCode::TOO_MANY_REQUESTS, "a confirmation was sent to this address in the last 24 hours")
                .into_response();
        }
        let hour = now / 3600;
        if s.hour.0 != hour {
            s.hour = (hour, 0);
        }
        if s.hour.1 >= MAX_CONFIRMATIONS_PER_HOUR {
            return (StatusCode::TOO_MANY_REQUESTS, "try again later").into_response();
        }
        s.hour.1 += 1;
        let (id, token) = (random_hex(16), random_hex(32));
        let sub = Sub {
            email: email.clone(),
            token_sha256: sha(&token),
            confirm: random_hex(16),
            stop: random_hex(16),
            confirmed: false,
            created: now,
            confirm_sent_at: now,
            last_week_sent: None,
        };
        let link = format!("{}/v1/report/confirm/{}", r.public_base, sub.confirm);
        let stop = format!("{}/v1/report/stop/{}", r.public_base, sub.stop);
        let mail = Email {
            to: email,
            subject: "Confirm your Sentinel weekly report".into(),
            text: format!(
                "Someone, probably you, asked for Sentinel's weekly report at this address.\n\nConfirm: {link}\n\nIf it was not you, ignore this email and nothing more will be sent.\nForget this address now: {stop}\n"
            ),
            html: format!(
                "<p>Someone, probably you, asked for Sentinel's weekly report at this address.</p><p><a href=\"{link}\" style=\"display:inline-block;background:#0b1f3a;color:#fff;padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:600\">Confirm my weekly report</a></p><p style=\"color:#667085;font-size:13px\">If it was not you, ignore this email and nothing more will be sent. <a href=\"{stop}\">Forget this address now</a>.</p>"
            ),
        };
        s.subs.insert(id.clone(), sub);
        r.save(&s);
        (SubscribeResp { subscription: id, token }, mail)
    };
    match r.deliver(mail).await {
        Ok(()) => Json(resp).into_response(),
        Err(e) => {
            eprintln!("confirmation email not sent: {e}");
            let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
            s.subs.remove(&resp.subscription);
            r.save(&s);
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

async fn confirm(State(r): State<Reports>, Path(code): Path<String>) -> Response {
    let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
    let Some(id) = s.subs.iter().find(|(_, x)| x.confirm == code).map(|(k, _)| k.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            page("Link not found", "This link has expired or was already used to stop the report."),
        )
            .into_response();
    };
    let email = s.subs[&id].email.clone();
    // one subscription per address: a newer confirmed one replaces older ones
    s.subs.retain(|k, x| k == &id || x.email != email);
    if let Some(x) = s.subs.get_mut(&id) {
        x.confirmed = true;
    }
    r.save(&s);
    page(
        "You are subscribed",
        "Sentinel will email your weekly report every Monday. Every report has a link to stop it.",
    )
    .into_response()
}

async fn stop(State(r): State<Reports>, Path(code): Path<String>) -> Response {
    let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
    let before = s.subs.len();
    s.subs.retain(|_, x| x.stop != code);
    let removed = s.subs.len() < before;
    r.save(&s);
    if removed {
        page("Stopped", "No more reports will be sent, and this address has been deleted.").into_response()
    } else {
        page("Already stopped", "There is no report for this link.").into_response()
    }
}

fn authorized<'a>(s: &'a mut Store, id: &str, token: &str) -> Option<&'a mut Sub> {
    let want = sha(token);
    s.subs
        .get_mut(id)
        .filter(|x| x.token_sha256.as_bytes().iter().zip(want.as_bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0)
}

async fn unsubscribe(State(r): State<Reports>, Json(a): Json<Auth>) -> Response {
    let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
    if authorized(&mut s, &a.subscription, &a.token).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    s.subs.remove(&a.subscription);
    r.save(&s);
    Json(serde_json::json!({"removed": true})).into_response()
}

async fn week(State(r): State<Reports>, Json(req): Json<WeekReq>) -> Response {
    let now = (r.clock)();
    let f = req.report;
    let consistent = f.week.well_formed()
        && f.previous.is_none_or(|p| p.well_formed() && p.week < f.week.week)
        && f.week.week < week_of(now)
        && f.totals.weeks >= 1
        && f.totals.flagged >= f.week.flagged() as u64;
    let email = {
        let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = authorized(&mut s, &req.subscription, &req.token) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        if !sub.confirmed {
            return (StatusCode::CONFLICT, "not confirmed yet").into_response();
        }
        if !consistent {
            return (StatusCode::BAD_REQUEST, "report refused").into_response();
        }
        if sub.last_week_sent.is_some_and(|w| w >= f.week.week) {
            return Json(serde_json::json!({"sent": false})).into_response();
        }
        let weeks_in = (now.saturating_sub(sub.created) / sentinel_core::report::WEEK_SECS) as u32;
        let trial_left = (weeks_in < r.trial_weeks).then(|| r.trial_weeks - weeks_in - 1);
        let mut e = render(&f, trial_left);
        let stop = format!("{}/v1/report/stop/{}", r.public_base, sub.stop);
        e.text.push_str(&format!("\n\nStop these reports: {stop}\n"));
        e.html = e.html.replacen(
            "</body>",
            &format!("<p style=\"text-align:center;font-size:12px;color:#667085;margin:0 0 28px\"><a href=\"{stop}\" style=\"color:#667085\">Stop these reports</a></p></body>"),
            1,
        );
        sub.last_week_sent = Some(f.week.week);
        let to = sub.email.clone();
        r.save(&s);
        Email { to, subject: e.subject, text: e.text, html: e.html }
    };
    match r.deliver(email).await {
        Ok(()) => Json(serde_json::json!({"sent": true})).into_response(),
        Err(e) => {
            eprintln!("weekly report not sent: {e}");
            let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(x) = s.subs.get_mut(&req.subscription) {
                x.last_week_sent = f.previous.map(|p| p.week);
            }
            r.save(&s);
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

/// Add the report routes. The `/v1/` routes are reachable through the oblivious gateway;
/// the confirm and stop links are opened from the email.
pub fn with_reports(app: Router, r: Reports) -> Router {
    app.merge(
        Router::new()
            .route("/v1/report/subscribe", post(subscribe))
            .route("/v1/report/confirm/{code}", get(confirm))
            .route("/v1/report/stop/{code}", get(stop))
            .route("/v1/report/week", post(week))
            .route("/v1/report/unsubscribe", post(unsubscribe))
            .with_state(r),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_addresses_pass() {
        for ok in ["ana@example.com", "a.b+tag@mail.example.co.uk"] {
            assert!(plausible_email(ok), "{ok}");
        }
        for bad in [
            "",
            "ana",
            "ana@",
            "@x.com",
            "ana@localhost",
            "a b@x.com",
            "ana@x.com\r\nBcc: v@y.com",
            "a@b@c.com",
            "<ana@x.com>",
            "ana@.com",
        ] {
            assert!(!plausible_email(bad), "{bad:?}");
        }
    }
}
