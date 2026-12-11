//! Weekly protection report on the desktop (docs/WEEKLY-REPORT.md): every check feeds one
//! weekly tally of counts; a finished week is sent through the Sentinel service (and the
//! oblivious relay when set), and the service emails the subscriber. No message text,
//! number, name or link is kept or sent.
//!
//! The tally lives in a file, not in memory, because the browser extension's native host
//! is a separate process that adds to it too; each update loads, changes and saves it under
//! a lock in this process. Two processes writing in the same instant can lose one count.

use sentinel_ffi::{SentinelEngine, WeeklyReport};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());
const SUB: &str = "report-subscription";
const MAX_PENDING: usize = 4;

fn dir() -> PathBuf {
    crate::state_path().parent().map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

fn write(p: PathBuf, s: &str) {
    let _ = std::fs::create_dir_all(dir());
    let tmp = p.with_extension("tmp");
    if std::fs::write(&tmp, s).is_ok() {
        let _ = std::fs::rename(&tmp, &p);
    }
}

/// Load, change and save the tally. Returns the finished week (JSON) when one ended.
fn with(f: impl FnOnce(&WeeklyReport) -> String) -> String {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let p = dir().join("weekly-report.json");
    let r = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| WeeklyReport::from_state(s).ok())
        .unwrap_or_else(|| WeeklyReport::new(crate::now()));
    let done = f(&r);
    write(p, &r.state_json());
    if !done.is_empty() {
        let pp = dir().join("weekly-pending.json");
        let mut pending: Vec<Value> =
            std::fs::read_to_string(&pp).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        pending.push(serde_json::from_str(&done).unwrap_or(Value::Null));
        let n = pending.len().saturating_sub(MAX_PENDING);
        pending.drain(..n);
        write(pp, &Value::Array(pending).to_string());
    }
    done
}

fn after(done: String) {
    if !done.is_empty() {
        std::thread::spawn(send_pending);
    }
}

/// After `engine.receive`, with the item's channel (`sms`, `email`, `call`, `chat`, ...).
pub fn item(engine: &SentinelEngine, outcome_json: &str, channel: &str) {
    after(with(|r| r.on_item_for(engine, outcome_json.into(), channel.into(), crate::now()).unwrap_or_default()));
}

/// After `engine.check_action`.
pub fn action(outcome_json: &str) {
    after(with(|r| r.on_action(outcome_json.into(), crate::now()).unwrap_or_default()));
}

/// A link or site checked: the app's level (`ok`, `caution`, `danger`, `verified`).
pub fn link(level: &str) {
    let l = match level {
        "danger" => "stop",
        "caution" => "warn",
        _ => "ok",
    };
    after(with(|r| r.on_link(l.into(), crate::now()).unwrap_or_default()));
}

/// A store page checked by the browser extension: the app's level.
pub fn shop(level: &str) {
    let v = json!({"verdict": {"level": level}}).to_string();
    after(with(|r| r.on_shop(v, crate::now()).unwrap_or_default()));
}

/// A computer call whose voice was checked.
pub fn voice(synthetic: bool) {
    after(with(|r| r.on_voice_call(synthetic, crate::now())));
}

/// Called every minute so a quiet week still ends and is sent.
pub fn roll() {
    let done = with(|r| r.roll(crate::now()));
    if !done.is_empty() || pending_count() > 0 {
        send_pending();
    }
}

fn pending_count() -> usize {
    std::fs::read_to_string(dir().join("weekly-pending.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .map(|v| v.len())
        .unwrap_or(0)
}

fn subscription() -> Option<Value> {
    crate::keystore::get(SUB).and_then(|s| serde_json::from_str(&s).ok())
}

/// Send finished weeks. Refused or already-sent weeks are dropped; on a network failure
/// or before the subscriber confirms they are kept.
pub fn send_pending() {
    let Some(s) = subscription() else { return };
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pp = dir().join("weekly-pending.json");
    let pending: Vec<Value> =
        std::fs::read_to_string(&pp).ok().and_then(|x| serde_json::from_str(&x).ok()).unwrap_or_default();
    let route = crate::guardian::route();
    let mut keep = vec![];
    for w in pending {
        let body = json!({"subscription": s["subscription"], "token": s["token"], "report": w}).to_string();
        match crate::net::call(&route, "POST", "/v1/report/week", None, Some(&body)) {
            Err(_) => keep.push(w),
            Ok((st, _)) if st >= 500 || st == 409 => keep.push(w),
            Ok((401, _)) => crate::keystore::delete(SUB), // stopped from an email
            Ok(_) => {}
        }
    }
    write(pp, &Value::Array(keep).to_string());
}

/// Ask for the weekly email.
pub fn subscribe(email: &str) -> Result<String, String> {
    let e = email.trim();
    let (st, b) = crate::net::call(
        &crate::guardian::route(),
        "POST",
        "/v1/report/subscribe",
        None,
        Some(&json!({"email": e}).to_string()),
    )?;
    match st {
        200 => {
            let o: Value = serde_json::from_str(&b).map_err(|x| x.to_string())?;
            let saved = json!({"subscription": o["subscription"], "token": o["token"], "email": e});
            crate::keystore::put(SUB, &saved.to_string())?;
            Ok(format!("Check your inbox at {e} and confirm."))
        }
        400 => Err("That does not look like an email address.".into()),
        429 => Err("A confirmation was already sent to that address today.".into()),
        s => Err(format!("The service could not send the confirmation ({s}).")),
    }
}

pub fn unsubscribe() -> String {
    if let Some(s) = subscription() {
        let body = json!({"subscription": s["subscription"], "token": s["token"]}).to_string();
        let _ = crate::net::call(&crate::guardian::route(), "POST", "/v1/report/unsubscribe", None, Some(&body));
    }
    crate::keystore::delete(SUB);
    "Weekly report stopped. Your address has been deleted.".into()
}

/// For `--weekly-check`: replace the tally with one that started a week ago and fed these
/// items then, so the week is over and the service accepts it. Returns the finished week.
pub fn feed_past_week(engine: &SentinelEngine, items: &[(&str, &str, &str)]) -> String {
    let t0 = crate::now() - 7 * 86_400;
    write(dir().join("weekly-report.json"), &WeeklyReport::new(t0).state_json());
    with(|r| {
        for (channel, from, body) in items {
            let item = json!({"channel": channel, "from": from, "body": body}).to_string();
            if let Ok(out) = engine.receive(item, t0) {
                let _ = r.on_item_for(engine, out, (*channel).into(), t0);
            }
        }
        r.roll(crate::now())
    })
}

/// This week so far and whether an address is subscribed (shown on the app's report card).
pub fn status() -> Value {
    with(|_| String::new()); // creates the tally on first use
    let cur = std::fs::read_to_string(dir().join("weekly-report.json"))
        .ok()
        .and_then(|s| WeeklyReport::from_state(s).ok())
        .map(|r| serde_json::from_str::<Value>(&r.current_json()).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    json!({"week": cur, "email": subscription().map(|s| s["email"].clone()), "pending": pending_count()})
}
