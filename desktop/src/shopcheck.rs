//! Shop Check on the desktop: scam-store verdicts for the browser extension and the app,
//! and reports to the threshold-intel list on the relay.

use sentinel_ffi::{new_reporter_secret, reporter_registration, shop_report, site_of, SentinelEngine};
use serde_json::{json, Value};
use std::sync::Mutex;

const LEVELS: [&str; 4] = ["ok", "verified", "caution", "danger"];

fn rank(level: &str) -> usize {
    match level {
        "danger" => 3,
        "caution" => 2,
        _ => 0,
    }
}

/// Days since the store's domain was registered, from the relay (public registration
/// data). Only the registrable domain is sent; None when no relay is set or it is unknown.
pub fn domain_age_days(url: &str, now: u64) -> Option<u32> {
    let site = site_of(url.into())?;
    let body = crate::net::ok(&crate::guardian::route(), "GET", &format!("/v1/domain-age/{site}"), None, None).ok()?;
    let v: Value = serde_json::from_str(&body).ok()?;
    let reg = v["registered"].as_u64()?;
    Some((now.saturating_sub(reg) / 86_400) as u32)
}

/// Store pages from the browser: add the domain's age, then score.
pub fn shop_page(engine: &SentinelEngine, mut page: Value, now: u64) -> Result<Value, String> {
    if let Some(d) = page["url"].as_str().and_then(|u| domain_age_days(u, now)) {
        page["domain_age_days"] = d.into();
    }
    shop_verdict(engine, page)
}

/// The engine's shop verdict reduced to what the browser and the app show.
pub fn shop_verdict(engine: &SentinelEngine, page: Value) -> Result<Value, String> {
    let o: Value = serde_json::from_str(&engine.check_shop(page.to_string()).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let v = &o["verdict"];
    Ok(json!({
        "kind": "shop",
        "level": v["level"],
        "headline": v["headline"],
        "why": o["why"],
        "brand_site": v["brand_site"],
        "site": v["site"],
        "is_store": v["is_store"],
        "erased": o["receipt"]["report"]["verified"],
    }))
}

/// A link's verdict: the message engine's, or the Shop Check address verdict when that is
/// more serious (a brand lookalike or a reported store).
pub fn merge_link(engine: &SentinelEngine, url: &str, v: Value) -> Value {
    let Ok(s) = shop_verdict(engine, json!({"url": url})) else { return v };
    let a = v["level"].as_str().unwrap_or("ok");
    let b = s["level"].as_str().unwrap_or("ok");
    debug_assert!(LEVELS.contains(&a));
    if rank(b) > rank(a) {
        s
    } else {
        v
    }
}

// ------------------------------------------------------------------ threshold intel

static LIST: Mutex<Option<String>> = Mutex::new(None);

fn fetch_list() -> Result<String, String> {
    let body = crate::net::ok(&crate::guardian::route(), "GET", "/v1/intel/shops", None, None)?;
    *LIST.lock().unwrap_or_else(|e| e.into_inner()) = Some(body.clone());
    Ok(body)
}

/// Load the published list of reported stores into the engine. Returns how many.
pub fn refresh_intel(engine: &SentinelEngine) -> Result<u32, String> {
    crate::guardian::relay().ok_or("no relay address set")?;
    let list = fetch_list()?;
    refresh_advisories(engine);
    engine.set_shop_intel(list).map_err(|e| e.to_string())
}

const REPORTER_KEY: &str = "reporter-key";

/// This computer's scam-store reporter key, kept in the OS key store
/// (docs/SECRETS-AT-REST.md). A key an older build left in `reporter.key` is moved there on
/// first use. Without a key store (a Linux desktop with no keyring) it stays in the file.
pub(crate) fn reporter_secret() -> String {
    let p = crate::state_path().with_file_name("reporter.key");
    let kept = |v: &str| {
        crate::keystore::put(REPORTER_KEY, v).is_ok() && crate::keystore::get(REPORTER_KEY).as_deref() == Some(v)
    };
    if let Ok(old) = std::fs::read_to_string(&p) {
        let old = old.trim().to_string();
        if kept(&old) {
            let _ = std::fs::remove_file(&p);
        }
        return old;
    }
    if let Some(s) = crate::keystore::get(REPORTER_KEY) {
        return s;
    }
    let s = new_reporter_secret();
    if !kept(&s) {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let _ = std::fs::write(&p, &s);
    }
    s
}

/// Register this computer's reporter key with the relay once (proof of work, about a
/// second). Done at start-up, because the relay counts a key's reports only once the key
/// is a day old.
pub fn ensure_registered() -> Result<(), String> {
    let marker = crate::state_path().with_file_name("reporter.registered");
    let relay = crate::guardian::relay().ok_or("no relay address set")?;
    if std::fs::read_to_string(&marker).is_ok_and(|r| r.trim() == relay) {
        return Ok(());
    }
    let list = fetch_list()?;
    let bits = serde_json::from_str::<Value>(&list).ok().and_then(|v| v["pow_bits"].as_u64()).unwrap_or(20) as u32;
    let reg = reporter_registration(reporter_secret(), bits).map_err(|e| e.to_string())?;
    crate::net::ok(&crate::guardian::route(), "POST", "/v1/intel/register", None, Some(&reg))?;
    let _ = std::fs::write(&marker, &relay);
    Ok(())
}

/// Report a site as a scam store. Only the site's keyed fingerprint and a report-only
/// signature are sent: no page, no address path, no account.
pub fn report(url: &str) -> Result<Value, String> {
    send_report(|list, secret| shop_report(url.into(), list, secret).map_err(|e| e.to_string()))
}

/// Report a phone number that called or texted as a scam (same threshold as stores).
pub fn report_number(number: &str) -> Result<Value, String> {
    send_report(|list, secret| sentinel_ffi::number_report(number.into(), list, secret).map_err(|e| e.to_string()))
}

/// Report an email address or a text sender (short code or sender ID) as a scam (same
/// threshold as stores and numbers). Only the keyed fingerprint is sent.
pub fn report_sender(channel: &str, sender: &str) -> Result<Value, String> {
    send_report(|list, secret| {
        sentinel_ffi::sender_report(channel.into(), sender.into(), list, secret).map_err(|e| e.to_string())
    })
}

fn send_report(make: impl FnOnce(String, String) -> Result<String, String>) -> Result<Value, String> {
    crate::guardian::relay().ok_or("set the relay address in Sentinel first")?;
    // take the cached list in its own statement: a guard held across the match would
    // still be locked when fetch_list locks it again
    let cached = LIST.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let list = match cached {
        Some(l) => l,
        None => fetch_list()?,
    };
    ensure_registered()?;
    let r = make(list, reporter_secret())?;
    crate::net::ok(&crate::guardian::route(), "POST", "/v1/intel/report", None, Some(&r))?;
    Ok(json!({"reported": true}))
}

/// Load the service's signed threat advisories (breaches and scam waves). The engine
/// accepts them only if signed by an advisory key its registry lists; the sample registry
/// of development builds lists none from the hosted service, so this is a no-op there.
pub fn refresh_advisories(engine: &SentinelEngine) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // a newer signed registry first (checked against the built-in root; older refused)
    if let Ok(body) = crate::net::ok(&crate::guardian::route(), "GET", "/v1/registry", None, None) {
        if let Err(e) = engine.update_registry(body, now) {
            eprintln!("registry not loaded: {e}");
        }
    }
    if let Ok(body) = crate::net::ok(&crate::guardian::route(), "GET", "/v1/advisories", None, None) {
        if let Err(e) = engine.set_advisories(body, now) {
            eprintln!("advisories not loaded: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lookalike_link_outranks_an_ok_message_verdict() {
        let e = SentinelEngine::sample("balanced".into(), 1_700_000_000).unwrap();
        let v = merge_link(&e, "https://yeti-clearance.shop/p", json!({"level": "ok", "headline": "fine"}));
        assert_eq!((v["kind"].as_str(), v["level"].as_str()), (Some("shop"), Some("danger")));
        let v = merge_link(&e, "https://www.yeti.com/", json!({"level": "ok", "headline": "fine"}));
        assert_eq!(v["headline"], "fine");
    }
}
