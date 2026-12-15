//! Verify caller on the desktop: fetch the enrolled institutions' newest contact beacons,
//! then ask the engine whether the call was really theirs (CONFIRMED / NOT CONFIRMED, or
//! why it cannot say). The call joins the scam chain and can alert a paired guardian.
//!
//! When a Sentinel service is set, beacons come through it (`/v1/beacon/{id}`, and through
//! the oblivious relay when one is set), so the institution never sees this computer's
//! address. Without a service they are fetched directly from the institution. Either way
//! the engine checks the institution's signature.

use sentinel_ffi::SentinelEngine;
use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

/// Fetch and load beacons for the enrolled institutions. Returns (loaded, failed).
pub fn refresh_beacons(engine: &SentinelEngine, enrolled: &[String]) -> (usize, usize) {
    let urls: Value = serde_json::from_str(&engine.beacon_urls()).unwrap_or(Value::Null);
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(8)).build();
    let (mut ok, mut failed) = (0, 0);
    for id in enrolled {
        let Some(u) = urls[id].as_str() else { continue };
        let route = crate::guardian::route();
        let body = if route.service.is_some() || route.oblivious.is_some() {
            crate::net::ok(&route, "GET", &format!("/v1/beacon/{id}"), None, None).ok()
        } else {
            agent.get(u).call().ok().and_then(|r| {
                let mut b = String::new();
                r.into_reader().take(256 * 1024).read_to_string(&mut b).ok().map(|_| b)
            })
        };
        match body.map(|b| engine.add_beacon(b)) {
            Some(Ok(())) => ok += 1,
            _ => failed += 1,
        }
    }
    (ok, failed)
}

/// What the app shows: result, institution, headline and the number to call back.
pub fn verify(
    engine: &SentinelEngine,
    enrolled: &[String],
    number: &str,
    claimed: &str,
    now: u64,
) -> Result<Value, String> {
    let digits = number.chars().filter(|c| c.is_ascii_digit()).count();
    if !(5..=15).contains(&digits) {
        return Err("Enter the number that called you.".into());
    }
    refresh_beacons(engine, enrolled);
    let v = engine.verify_caller(number.into(), claimed.into(), now).map_err(|e| e.to_string())?;
    crate::guardian::after(&v.outcome_json, None, now);
    crate::weekly::item(engine, &v.outcome_json, "call");
    let c: Value = serde_json::from_str(&v.check_json).map_err(|e| e.to_string())?;
    Ok(json!({
        "result": c["result"],
        "institution": c["institution"],
        "headline": c["headline"],
        "call_back": c["safe_route"]["phone"],
    }))
}

/// Two-way safe code: fetch beacons first (an emergency stop notice arrives on the same
/// download), then check the code the caller read out. The computer never shows a code.
pub fn safe_code(engine: &SentinelEngine, enrolled: &[String], institution: &str, code: String, now: u64) -> Value {
    refresh_beacons(engine, enrolled);
    serde_json::from_str(&engine.check_safe_code(institution.into(), code, now)).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_code_answers_and_panic_lists_the_enrolled_institution_first() {
        let e = SentinelEngine::sample("balanced".into(), 1_796_000_000).unwrap();
        let v = safe_code(&e, &[], "harbor-financial", "123456".into(), 1_796_000_000);
        assert_eq!(v["result"], "not-enrolled");
        e.enroll("harbor-financial".into(), "3c".repeat(32)).unwrap();
        let v = safe_code(&e, &[], "harbor-financial", "12-34".into(), 1_796_000_000);
        assert_eq!(v["result"], "not-a-code");
        let a = safe_code(&e, &[], "harbor-financial", "000000".into(), 1_796_000_000);
        let b = safe_code(&e, &[], "harbor-financial", "999999".into(), 1_796_000_000);
        assert!(a["result"] == "no-match" || b["result"] == "no-match");
        assert!(a["headline"].as_str().unwrap().contains("+1 800 555 0142") || a["result"] == "match");
        let p: Value = serde_json::from_str(&e.panic_routes()).unwrap();
        assert_eq!((p[0]["id"].as_str(), p[0]["enrolled"].as_bool()), (Some("harbor-financial"), Some(true)));
    }

    #[test]
    fn verify_caller_answers_and_refuses_junk() {
        let e = SentinelEngine::sample("balanced".into(), 1_796_000_000).unwrap();
        assert!(verify(&e, &[], "abc", "", 1_796_000_000).is_err());
        let v = verify(&e, &[], "+1 555 0178", "", 1_796_000_000).unwrap();
        assert_eq!(v["result"], "unknown");
        let v = verify(&e, &[], "+1 800 555 0142", "Harbor Financial", 1_796_000_010).unwrap();
        assert_eq!(v["result"], "cannot-confirm");
        assert_eq!(v["call_back"], "+1 800 555 0142");
        assert!(v["headline"].as_str().unwrap().contains("cannot confirm"));
    }
}
