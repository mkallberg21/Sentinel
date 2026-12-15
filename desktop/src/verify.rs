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

/// A member alert for the institution's fraud team (docs/MEMBER-ALERTS.md): `is-this-you`
/// or `think-scammed`. Sent through the Sentinel service (and the oblivious relay) when one is
/// set, else to the institution's service next to its beacon. Returns what to show.
pub fn member_alert(engine: &SentinelEngine, institution: &str, kind: &str, now: u64) -> Value {
    let routes: Value = serde_json::from_str(&engine.panic_routes()).unwrap_or(Value::Null);
    let r = routes.as_array().and_then(|a| a.iter().find(|r| r["id"] == institution)).cloned().unwrap_or(Value::Null);
    let name = r["name"].as_str().unwrap_or(institution).to_string();
    let phone = r["phone"].as_str().filter(|p| !p.is_empty()).unwrap_or("the number on your card").to_string();
    let Ok(body) = engine.ask_request(institution.into(), kind.into(), now) else {
        return json!({"sent": false, "headline": format!("You have not set up {name} in Sentinel, so Sentinel cannot reach its fraud team. Call {phone}.")});
    };
    let route = crate::guardian::route();
    let status = if route.service.is_some() || route.oblivious.is_some() {
        crate::net::call(&route, "POST", &format!("/v1/ask/{institution}"), None, Some(&body))
            .map(|(s, _)| s)
            .unwrap_or(0)
    } else {
        let urls: Value = serde_json::from_str(&engine.beacon_urls()).unwrap_or(Value::Null);
        match urls[institution].as_str().and_then(|u| u.strip_suffix("/beacon")) {
            Some(base) => ureq::post(&format!("{base}/ask"))
                .timeout(Duration::from_secs(8))
                .set("content-type", "application/json")
                .send_string(&body)
                .map(|r| r.status())
                .unwrap_or_else(|e| match e {
                    ureq::Error::Status(c, _) => c,
                    _ => 0,
                }),
            None => 0,
        }
    };
    // caregiver mode: the guardian is told too, whether or not the fraud team was reached
    crate::guardian::member_alert(kind, now);
    json!({"sent": status == 200, "headline": alert_message(&name, &phone, kind, status)})
}

fn alert_message(name: &str, phone: &str, kind: &str, status: u16) -> String {
    match (status, kind) {
        (200, "is-this-you") => {
            format!("{name}'s fraud team has been told you asked. Hang up and call {phone}; do not stay on the line.")
        }
        (200, _) => {
            format!("{name}'s fraud team has been told. Call {phone} now so they can help you lock your accounts.")
        }
        (429, _) => format!("You have sent several alerts in the last hour. Call {name} on {phone}."),
        _ => format!("Sentinel could not reach {name}'s fraud team. Call {phone}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_alert_says_what_happened_and_always_gives_the_number() {
        let e = SentinelEngine::sample("balanced".into(), 1_796_000_000).unwrap();
        let v = member_alert(&e, "harbor-financial", "is-this-you", 1_796_000_000);
        assert_eq!(v["sent"], false);
        assert!(v["headline"].as_str().unwrap().contains("not set up"));
        assert!(alert_message("Harbor", "+1 800 555 0142", "think-scammed", 200).contains("has been told"));
        for s in [0, 403, 429, 502] {
            assert!(alert_message("Harbor", "+1 800 555 0142", "is-this-you", s).contains("+1 800 555 0142"));
        }
    }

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
