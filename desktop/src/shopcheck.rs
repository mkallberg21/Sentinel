//! Shop Check on the desktop: scam-store verdicts for the browser extension and the app,
//! and reports to the threshold-intel list on the relay.

use sentinel_ffi::{new_reporter_secret, shop_report, SentinelEngine};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

const LEVELS: [&str; 4] = ["ok", "verified", "caution", "danger"];

fn rank(level: &str) -> usize {
    match level {
        "danger" => 3,
        "caution" => 2,
        _ => 0,
    }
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

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build()
}

fn fetch_list(relay: &str) -> Result<String, String> {
    let body = agent()
        .get(&format!("{relay}/v1/intel/shops"))
        .call()
        .map_err(|e| format!("relay: {e}"))?
        .into_string()
        .map_err(|e| e.to_string())?;
    *LIST.lock().unwrap_or_else(|e| e.into_inner()) = Some(body.clone());
    Ok(body)
}

/// Load the published list of reported stores into the engine. Returns how many.
pub fn refresh_intel(engine: &SentinelEngine) -> Result<u32, String> {
    let relay = crate::guardian::relay().ok_or("no relay address set")?;
    let list = fetch_list(&relay)?;
    engine.set_shop_intel(list).map_err(|e| e.to_string())
}

fn reporter_secret() -> String {
    let p = crate::state_path().with_file_name("reporter.key");
    if let Ok(s) = std::fs::read_to_string(&p) {
        return s.trim().to_string();
    }
    let s = new_reporter_secret();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&p, &s);
    s
}

/// Report a site as a scam store. Only the site's keyed fingerprint and a report-only
/// signature are sent: no page, no address path, no account.
pub fn report(url: &str) -> Result<Value, String> {
    let relay = crate::guardian::relay().ok_or("set the relay address in Sentinel first")?;
    // take the cached list in its own statement: a guard held across the match would
    // still be locked when fetch_list locks it again
    let cached = LIST.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let list = match cached {
        Some(l) => l,
        None => fetch_list(&relay)?,
    };
    let r = shop_report(url.into(), list, reporter_secret()).map_err(|e| e.to_string())?;
    agent()
        .post(&format!("{relay}/v1/intel/report"))
        .set("content-type", "application/json")
        .send_string(&r)
        .map_err(|e| format!("relay: {e}"))?;
    Ok(json!({"reported": true}))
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
