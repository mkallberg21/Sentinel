//! Family Guardian on the desktop (S9). This computer can protect its user (alerts go to a
//! family member's device) or be the guardian's device (collect and show alerts), or both.
//!
//! Alerts are sealed in the engine library; this module only stores state, posts sealed
//! envelopes to the relay and collects them. Nothing it handles contains message content.

use sentinel_ffi::{GuardianSender, GuardianSide};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Mutex;

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    relay: String,
    /// Oblivious relay in front of the service (RFC 9458); empty to talk to it directly.
    #[serde(default)]
    oblivious: String,
    /// This computer's user is protected: the sealing side's state. Only here when the OS
    /// key store is unavailable (or written by an older build); normally in the key store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sender: Option<String>,
    /// This computer is a guardian's device (same rule as `sender`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    side: Option<String>,
    /// The pairing keys are in the OS key store, not in this file.
    #[serde(default)]
    in_key_store: bool,
    /// Envelopes not yet accepted by the relay.
    outbox: Vec<String>,
    /// The latest alerts shown to the guardian (text only, at most 50).
    shown: Vec<Value>,
}

struct Live {
    saved: Saved,
    sender: Option<GuardianSender>,
    side: Option<GuardianSide>,
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);

fn path() -> std::path::PathBuf {
    crate::state_path().with_file_name("guardian.json")
}

const SENDER_KEY: &str = "guardian:sender";
const SIDE_KEY: &str = "guardian:side";

/// Put one role's state in the OS key store, or remove it when that role is not paired.
fn store(name: &str, state: Option<&str>) -> bool {
    match state {
        Some(v) => crate::keystore::put(name, v).is_ok() && crate::keystore::get(name).as_deref() == Some(v),
        None => {
            crate::keystore::delete(name);
            true
        }
    }
}

/// The pairing keys go to the OS key store (docs/SECRETS-AT-REST.md); the file keeps the
/// relay address, the outbox of sealed envelopes and the alert texts shown. Where the
/// system has no key store (a Linux desktop without a keyring), the keys stay in the file
/// and the status says so.
fn save(l: &mut Live) {
    let sender = l.sender.as_ref().map(|x| x.state_json());
    let side = l.side.as_ref().map(|x| x.state_json());
    let in_store = store(SENDER_KEY, sender.as_deref()) && store(SIDE_KEY, side.as_deref());
    l.saved.in_key_store = in_store;
    let (sender, side) = if in_store { (None, None) } else { (sender, side) };
    let mut s = Saved {
        relay: l.saved.relay.clone(),
        oblivious: l.saved.oblivious.clone(),
        sender,
        side,
        in_key_store: in_store,
        outbox: l.saved.outbox.clone(),
        shown: l.saved.shown.clone(),
    };
    let p = path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_string(&s).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, &p);
    }
    use zeroize::Zeroize;
    if let Some(x) = s.sender.as_mut() {
        x.zeroize();
    }
    if let Some(x) = s.side.as_mut() {
        x.zeroize();
    }
}

fn with<R>(f: impl FnOnce(&mut Live) -> R) -> R {
    let mut g = LIVE.lock().unwrap_or_else(|e| e.into_inner());
    let l = g.get_or_insert_with(|| {
        let mut saved: Saved =
            std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let from_file = saved.sender.is_some() || saved.side.is_some();
        let (sender, side) = if from_file {
            (saved.sender.take(), saved.side.take())
        } else if saved.in_key_store {
            (crate::keystore::get(SENDER_KEY), crate::keystore::get(SIDE_KEY))
        } else {
            (None, None)
        };
        let mut l = Live {
            sender: sender.and_then(|s| GuardianSender::from_state(s).ok()),
            side: side.and_then(|s| GuardianSide::from_state(s).ok()),
            saved,
        };
        if from_file {
            // keys an older build (or a system without a key store) left in the file:
            // move them into the key store if there is one now
            save(&mut l);
        }
        l
    });
    f(l)
}

fn route_of(saved: &Saved) -> crate::net::Route {
    crate::net::Route {
        service: Some(saved.relay.clone()).filter(|r| !r.is_empty()),
        oblivious: Some(saved.oblivious.clone()).filter(|r| !r.is_empty()),
    }
}

/// Where service requests go (see `net`).
pub fn route() -> crate::net::Route {
    with(|l| route_of(&l.saved))
}

/// Send service requests through an oblivious relay (empty to stop).
pub fn set_oblivious(url: &str) -> Result<(), String> {
    let r = if url.trim().is_empty() { String::new() } else { relay_ok(url)? };
    with(|l| {
        l.saved.oblivious = r;
        save(l);
    });
    Ok(())
}

fn relay_ok(url: &str) -> Result<String, String> {
    let u = url.trim().trim_end_matches('/');
    let local = u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost");
    if u.starts_with("https://") || local {
        Ok(u.to_string())
    } else {
        Err("the relay address must start with https:// (or be on this computer for testing)".into())
    }
}

/// Post whatever is waiting. Called after each new envelope; keeps failures for later.
fn flush(l: &mut Live) {
    let Some(sender) = &l.sender else { return };
    let path = format!("/v1/guardian/{}", sender.mailbox());
    let route = route_of(&l.saved);
    let mut left = vec![];
    for e in std::mem::take(&mut l.saved.outbox) {
        let ok = crate::net::ok(&route, "POST", &path, None, Some(&e)).is_ok();
        if !ok {
            left.push(e);
        }
    }
    l.saved.outbox = left;
}

/// After every engine outcome: queue and post any alert the outcome calls for.
/// `action` is the action kind for `check_action` outcomes.
pub fn after(outcome_json: &str, action: Option<&str>, now: u64) {
    with(|l| {
        let Some(sender) = &l.sender else { return };
        let r = match action {
            Some(k) => sender.on_action(k.into(), outcome_json.into(), now),
            None => sender.on_item(outcome_json.into(), now),
        };
        if let Ok(v) = r {
            l.saved.outbox.extend(v);
        }
        if !l.saved.outbox.is_empty() {
            flush(l);
        }
        save(l);
    })
}

/// Caregiver mode: the person sent a member alert to their institution's fraud team
/// (`is-this-you` or `think-scammed`); tell the guardian too (docs/MEMBER-ALERTS.md).
pub fn member_alert(kind: &str, now: u64) {
    with(|l| {
        let Some(sender) = &l.sender else { return };
        if let Ok(v) = sender.on_member_alert(kind.into(), now) {
            l.saved.outbox.extend(v);
        }
        if !l.saved.outbox.is_empty() {
            flush(l);
        }
        save(l);
    })
}

/// The configured relay address, if any.
pub fn relay() -> Option<String> {
    with(|l| Some(l.saved.relay.clone()).filter(|r| !r.is_empty()))
}

/// Set the relay address without pairing (for Shop Check reports).
pub fn set_relay(url: &str) -> Result<(), String> {
    let r = relay_ok(url)?;
    with(|l| {
        l.saved.relay = r;
        save(l);
    });
    Ok(())
}

pub fn status() -> Value {
    with(|l| {
        json!({
            "relay": l.saved.relay,
            "oblivious": l.saved.oblivious,
            "protected": l.sender.as_ref().map(|s| json!({"code": s.pairing_code(), "waiting": l.saved.outbox.len()})),
            "guardian": l.side.as_ref().map(|s| json!({"uri": s.pairing_uri(), "code": s.pairing_code()})),
            "keys_in_os_key_store": l.saved.in_key_store,
            "shown": l.saved.shown,
        })
    })
}

/// Protect this computer's user: accept the guardian's pairing link.
pub fn pair(uri: &str, relay: &str, now: u64) -> Result<String, String> {
    let relay = relay_ok(relay)?;
    let s = GuardianSender::pair(uri.trim().into()).map_err(|e| e.to_string())?;
    with(|l| {
        l.saved.relay = relay;
        l.saved.outbox = vec![s.paired(now)];
        let code = s.pairing_code();
        l.sender = Some(s);
        flush(l);
        save(l);
        if l.saved.outbox.is_empty() {
            Ok(code)
        } else {
            Err(format!("paired (code {code}), but the relay could not be reached; it will retry"))
        }
    })
}

/// Make this computer a guardian's device. Returns the pairing link.
pub fn create(relay: &str) -> Result<String, String> {
    let relay = relay_ok(relay)?;
    with(|l| {
        l.saved.relay = relay;
        let s = GuardianSide::generate();
        let uri = s.pairing_uri();
        l.side = Some(s);
        l.saved.shown.clear();
        save(l);
        Ok(uri)
    })
}

/// Collect and open new alerts from the relay.
pub fn collect() -> Result<Vec<Value>, String> {
    with(|l| {
        let side = l.side.as_ref().ok_or("this computer is not a guardian's device")?;
        let body = crate::net::ok(&route_of(&l.saved), "GET", "/v1/guardian", Some(side.read_token().as_str()), None)?;
        let list: Vec<Value> = serde_json::from_str(&body).map_err(|e| e.to_string())?;
        let mut new = vec![];
        for e in list {
            match side.open(e.to_string()) {
                Ok(o) => {
                    let v: Value = serde_json::from_str(&o).unwrap_or(Value::Null);
                    new.push(json!({"text": v["text"], "kind": v["alert"]["kind"], "minute": v["alert"]["minute"]}));
                }
                Err(err) => new.push(json!({"text": format!("An alert was refused ({err})."), "kind": "refused"})),
            }
        }
        l.saved.shown.extend(new.iter().cloned());
        let n = l.saved.shown.len();
        if n > 50 {
            l.saved.shown.drain(..n - 50);
        }
        save(l);
        Ok(new)
    })
}

/// Send today's counts now.
pub fn send_summary(now: u64) -> Result<(), String> {
    with(|l| {
        let s = l.sender.as_ref().ok_or("not paired with a guardian")?;
        l.saved.outbox.push(s.summary_now(now));
        flush(l);
        save(l);
        if l.saved.outbox.is_empty() {
            Ok(())
        } else {
            Err("the relay could not be reached; it will retry".into())
        }
    })
}

pub fn unpair(role: &str) {
    with(|l| {
        match role {
            "protected" => {
                l.sender = None;
                l.saved.outbox.clear();
            }
            _ => {
                l.side = None;
                l.saved.shown.clear();
            }
        }
        save(l);
    })
}

/// For `--guardian-check`: the saved file as an older build wrote it (keys included).
pub fn state_for_check() -> Value {
    with(|l| {
        json!({
            "relay": l.saved.relay,
            "oblivious": l.saved.oblivious,
            "sender": l.sender.as_ref().map(|x| x.state_json()),
            "side": l.side.as_ref().map(|x| x.state_json()),
            "outbox": l.saved.outbox,
            "shown": l.saved.shown,
        })
    })
}

/// For `--guardian-check`: forget the loaded state so the next call reads it from disk.
pub fn reload_for_check() {
    *LIVE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_address_rules() {
        assert!(relay_ok("https://relay.example/").is_ok());
        assert_eq!(relay_ok("http://127.0.0.1:8788/").unwrap(), "http://127.0.0.1:8788");
        assert!(relay_ok("http://relay.example").is_err());
        assert!(relay_ok("ftp://x").is_err());
    }
}
