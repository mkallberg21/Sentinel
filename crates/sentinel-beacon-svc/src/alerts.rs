//! Member alerts for the institution's fraud team (docs/MEMBER-ALERTS.md).
//!
//! * `POST /v1/ask`: from a member's app, through the Sentinel service. No API key: the
//!   alert is proved with the member's enrollment secret ([`sentinel_core::ask`]). The member
//!   is found by the per-minute tag, using an index of every enrolled member's tags for the
//!   current minute and the one either side, built once a minute when an alert arrives.
//! * `GET /v1/alerts?after=N` (scope `alerts`): the fraud desk's feed, oldest first, with the
//!   institution's own member reference. Kept in memory (newest 10,000) and, with an alerts
//!   file, appended there and reloaded at start.
//!
//! An alert can never make a phone show CONFIRMED; at worst a forged one bothers the fraud
//! team. Limits: 5 alerts per member per hour; at most 600 unmatched alerts a minute before
//! the route answers 429; a replayed alert is accepted once. Security events carry no member
//! reference.

use crate::{security_event, AppState, Inner, Scope};
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use sentinel_core::ask::{self, AskKind, AskRequest};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Alerts kept in memory for the feed.
pub const KEPT: usize = 10_000;
/// Alerts accepted from one member in an hour.
pub const PER_MEMBER_PER_HOUR: usize = 5;
/// Alerts that match no member, per minute, before the route refuses everything for the
/// rest of the minute (each one costs an index lookup only, but a flood still costs).
pub const UNMATCHED_PER_MINUTE: u32 = 600;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub seq: u64,
    /// Unix seconds when the institution received it.
    pub time: u64,
    /// The institution's own reference for the member.
    pub customer_ref: String,
    pub kind: AskKind,
}

#[derive(Default)]
pub struct Alerts {
    index_minute: Option<u64>,
    index: HashMap<String, String>,
    seen: HashMap<String, u64>,
    recent: HashMap<String, Vec<u64>>,
    queue: VecDeque<Alert>,
    next_seq: u64,
    unmatched: (u64, u32),
    file: Option<std::path::PathBuf>,
}

impl Alerts {
    /// Forget the tag index (a member enrolled or left); rebuilt at the next alert.
    pub fn invalidate(&mut self) {
        self.index_minute = None;
    }

    /// Keep alerts in this file (JSON lines with member references: the institution's own
    /// data, on its own host). Loads the newest [`KEPT`] at start.
    pub fn open(&mut self, f: std::path::PathBuf) -> Result<(), String> {
        if let Ok(text) = std::fs::read_to_string(&f) {
            for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
                let a: Alert =
                    serde_json::from_str(line).map_err(|e| format!("{} line {}: {e}", f.display(), n + 1))?;
                self.next_seq = self.next_seq.max(a.seq + 1);
                self.queue.push_back(a);
                if self.queue.len() > KEPT {
                    self.queue.pop_front();
                }
            }
        }
        self.file = Some(f);
        Ok(())
    }
}

pub(crate) fn ensure_index(g: &mut Inner, minute: u64) {
    if g.alerts.index_minute == Some(minute) {
        return;
    }
    let inst = g.institution.clone();
    let mut index = HashMap::with_capacity(g.customers.len() * 3);
    for (r, k) in &g.customers {
        for m in minute.saturating_sub(ask::SKEW_MINUTES)..=minute + ask::SKEW_MINUTES {
            index.insert(ask::tag(k, &inst, m), r.clone());
        }
    }
    g.alerts.index = index;
    g.alerts.index_minute = Some(minute);
    g.alerts.seen.retain(|_, m| *m + 2 * ask::SKEW_MINUTES + 1 > minute);
}

/// The member whose tag this is, after [`ensure_index`] for the current minute.
pub(crate) fn lookup(g: &Inner, tag: &str) -> Option<String> {
    g.alerts.index.get(tag).cloned()
}

#[derive(Serialize, Deserialize)]
pub struct AskResp {
    pub received: bool,
}

/// `POST /v1/ask`: an alert from a member's app.
pub async fn post_ask(State(s): State<AppState>, body: axum::body::Bytes) -> Result<Json<AskResp>, StatusCode> {
    const WHO: &str = "member-app";
    let r: AskRequest = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut g = s.lock();
    let t = (g.clock)();
    let minute = t / 60;
    if g.alerts.unmatched.0 != minute {
        g.alerts.unmatched = (minute, 0);
    }
    if g.alerts.unmatched.1 >= UNMATCHED_PER_MINUTE {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    ensure_index(&mut g, minute);
    let found = g.alerts.index.get(&r.tag).cloned();
    let verified =
        found.as_ref().and_then(|cref| g.customers.get(cref)).is_some_and(|k| ask::verify(k, &g.institution, &r, t));
    let Some(cref) = found.filter(|_| verified) else {
        g.alerts.unmatched.1 += 1;
        if g.alerts.unmatched.1 == UNMATCHED_PER_MINUTE {
            security_event(&g, "alert_flood", WHO, Scope::Alerts, StatusCode::TOO_MANY_REQUESTS);
        }
        security_event(&g, "alert_unproved", WHO, Scope::Alerts, StatusCode::FORBIDDEN);
        return Err(StatusCode::FORBIDDEN);
    };
    if g.alerts.seen.contains_key(&r.nonce) {
        // the same alert again (a retry or a replay): accepted once
        return Ok(Json(AskResp { received: true }));
    }
    g.alerts.seen.insert(r.nonce.clone(), r.minute);
    let times = g.alerts.recent.entry(cref.clone()).or_default();
    times.retain(|x| *x + 3600 > t);
    if times.len() >= PER_MEMBER_PER_HOUR {
        security_event(&g, "alert_limit", WHO, Scope::Alerts, StatusCode::TOO_MANY_REQUESTS);
        if let Some(a) = g.audit.as_mut() {
            a.record(t, WHO, Scope::Alerts, Some(&cref), 429);
        }
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    times.push(t);
    let a = Alert { seq: g.alerts.next_seq, time: t, customer_ref: cref.clone(), kind: r.kind };
    g.alerts.next_seq += 1;
    if let Some(f) = &g.alerts.file {
        use std::io::Write;
        let line = serde_json::to_string(&a).expect("serializable");
        if let Err(e) =
            std::fs::OpenOptions::new().create(true).append(true).open(f).and_then(|mut h| writeln!(h, "{line}"))
        {
            eprintln!("alerts file: {e}");
        }
    }
    crate::count(
        &g,
        match a.kind {
            AskKind::IsThisYou => "alerts_is_this_you",
            AskKind::ThinkScammed => "alerts_think_scammed",
        },
    );
    g.alerts.queue.push_back(a);
    if g.alerts.queue.len() > KEPT {
        g.alerts.queue.pop_front();
    }
    if let Some(au) = g.audit.as_mut() {
        au.record(t, WHO, Scope::Alerts, Some(&cref), 200);
    }
    Ok(Json(AskResp { received: true }))
}

#[derive(Deserialize)]
pub struct AfterQ {
    #[serde(default)]
    pub after: Option<u64>,
}

impl AfterQ {
    /// `after=N` (or nothing); anything else is a bad request.
    pub fn parse(raw: Option<&str>) -> Result<Self, StatusCode> {
        let mut after = None;
        for pair in raw.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
            match pair.split_once('=') {
                Some(("after", v)) => after = Some(v.parse().map_err(|_| StatusCode::BAD_REQUEST)?),
                _ => return Err(StatusCode::BAD_REQUEST),
            }
        }
        Ok(Self { after })
    }
}

#[derive(Serialize, Deserialize)]
pub struct AlertsResp {
    pub alerts: Vec<Alert>,
    /// Pass as `after` next time.
    pub last: Option<u64>,
}

/// `GET /v1/alerts?after=N`: alerts with a sequence number above N (all kept, without N).
pub async fn get_alerts(
    State(s): State<AppState>,
    h: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Json<AlertsResp>, StatusCode> {
    let q = AfterQ::parse(raw.as_deref())?;
    let who = crate::authorize(&s, &h, Scope::Alerts)?;
    let mut g = s.lock();
    let list: Vec<Alert> = g.alerts.queue.iter().filter(|a| q.after.is_none_or(|n| a.seq > n)).cloned().collect();
    let last = list.last().map(|a| a.seq).or(q.after);
    let t = (g.clock)();
    if let Some(au) = g.audit.as_mut() {
        au.record(t, &who, Scope::Alerts, None, 200);
    }
    Ok(Json(AlertsResp { alerts: list, last }))
}
