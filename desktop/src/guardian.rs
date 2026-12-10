//! Family Guardian on the desktop (S9). This computer can protect its user (alerts go to a
//! family member's device) or be the guardian's device (collect and show alerts), or both.
//!
//! Alerts are sealed in the engine library; this module only stores state, posts sealed
//! envelopes to the relay and collects them. Nothing it handles contains message content.

use sentinel_ffi::{GuardianSender, GuardianSide};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    relay: String,
    /// This computer's user is protected: the sealing side's state.
    sender: Option<String>,
    /// This computer is a guardian's device.
    side: Option<String>,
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

/// Holds private keys in this development build; production keeps them in the OS key store.
fn save(l: &Live) {
    let mut s = Saved {
        relay: l.saved.relay.clone(),
        sender: l.sender.as_ref().map(|x| x.state_json()),
        side: l.side.as_ref().map(|x| x.state_json()),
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
        let saved: Saved =
            std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        Live {
            sender: saved.sender.clone().and_then(|s| GuardianSender::from_state(s).ok()),
            side: saved.side.clone().and_then(|s| GuardianSide::from_state(s).ok()),
            saved,
        }
    });
    f(l)
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build()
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
    let url = format!("{}/v1/guardian/{}", l.saved.relay, sender.mailbox());
    let a = agent();
    let mut left = vec![];
    for e in std::mem::take(&mut l.saved.outbox) {
        let ok = a.post(&url).set("content-type", "application/json").send_string(&e).is_ok();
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
            "protected": l.sender.as_ref().map(|s| json!({"code": s.pairing_code(), "waiting": l.saved.outbox.len()})),
            "guardian": l.side.as_ref().map(|s| json!({"uri": s.pairing_uri(), "code": s.pairing_code()})),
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
        let url = format!("{}/v1/guardian", l.saved.relay);
        let body = agent()
            .get(&url)
            .set("authorization", &format!("Bearer {}", side.read_token()))
            .call()
            .map_err(|e| format!("relay: {e}"))?
            .into_string()
            .map_err(|e| e.to_string())?;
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
