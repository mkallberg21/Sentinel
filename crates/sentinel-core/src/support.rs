//! "Copy support details" (docs/SUPPORT.md): what a member can paste to Sentinel support so
//! a problem can be looked at without the member describing their messages or calls.
//!
//! Closed by construction: every line comes from a fixed template filled only with the app
//! version, the platform, the protection mode, the registry's serial and dates, counts, the
//! names of institutions and companies the member enrolled with, and on/off states of
//! settings named by the app (each name checked against a fixed pattern). Nothing from a
//! message, call, link, number, receipt or the chain can appear: this module never reads
//! them. The member sees the text before copying it, and nothing is sent by the app.

use crate::engine::{Mode, Sentinel};
use std::collections::BTreeMap;

/// Settings the app may report, at most this many.
pub const MAX_SETTINGS: usize = 24;

fn day(t: u64) -> String {
    let days = (t / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn setting_name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn version_ok(v: &str) -> bool {
    !v.is_empty() && v.len() <= 32 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b".-+_ ()".contains(&c))
}

/// The support details, one line per fact. Refuses an app version, platform or setting name
/// outside the fixed patterns rather than printing it.
pub fn details(
    s: &Sentinel,
    app_version: &str,
    platform: &str,
    settings: &BTreeMap<String, bool>,
    now: u64,
) -> Result<Vec<String>, &'static str> {
    const PLATFORMS: &[&str] = &["android", "ios", "windows", "macos", "linux"];
    if !version_ok(app_version) {
        return Err("app version");
    }
    if !PLATFORMS.contains(&platform) {
        return Err("platform");
    }
    if settings.len() > MAX_SETTINGS || !settings.keys().all(|k| setting_name_ok(k)) {
        return Err("settings");
    }
    let r = s.registry().body();
    let mode = match s.mode {
        Mode::Balanced => "balanced",
        Mode::Fortress => "fortress",
    };
    let mut v = vec![
        format!("Sentinel {app_version} on {platform}"),
        format!("Protection mode: {mode}"),
        format!(
            "Institution list: release {}, published {}, {} ({} institutions)",
            r.serial,
            day(r.issued_at),
            if now >= r.expires_at {
                format!("EXPIRED on {}", day(r.expires_at))
            } else {
                format!("valid until {}", day(r.expires_at))
            },
            r.institutions.len()
        ),
    ];
    let enrolled = s.enrolled();
    v.push(if enrolled.is_empty() {
        "Linked institutions: none".into()
    } else {
        let names: Vec<String> = enrolled
            .iter()
            .map(|id| r.institutions.iter().find(|i| &i.id == id).map(|i| i.name.clone()).unwrap_or_else(|| id.clone()))
            .collect();
        format!("Linked institutions: {}", names.join(", "))
    });
    let dirs = s.directories();
    if !dirs.is_empty() {
        let d: Vec<String> =
            dirs.iter().map(|(_, company, serial)| format!("{company} (directory {serial})")).collect();
        v.push(format!("Company directories: {}", d.join(", ")));
    }
    v.push(format!("Revoked keys known to this device: {}", s.stopped_keys().len()));
    for (k, on) in settings {
        v.push(format!("Setting {}: {}", k.replace('_', " "), if *on { "on" } else { "off" }));
    }
    v.push("Not included: your messages, calls, numbers, links, history and verdicts".into());
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;

    #[test]
    fn details_are_closed_and_name_no_content() {
        let f = demo::fixture(demo::T0);
        let mut s = Sentinel::new(f.root.public(), &f.registry, demo::T0, Mode::Balanced).unwrap();
        let inst = s.registry().institutions()[0].clone();
        s.enroll(&inst.id, [7u8; 32]).unwrap();
        // something received, so there is content in the engine that must not appear
        let item = serde_json::json!({"channel": "sms", "from": "+1 202 555 0177",
            "body": "Your account is locked, call 1-888-555-0101 now", "evidence": {}});
        let _ = s.receive(serde_json::to_vec(&item).unwrap(), demo::T0 + 5);
        let mut settings = BTreeMap::new();
        settings.insert("call_screening".to_string(), true);
        settings.insert("link_guard".to_string(), false);
        let lines = details(&s, "1.4.0 (140)", "android", &settings, demo::T0 + 10).unwrap();
        let text = lines.join("\n");
        assert!(
            text.starts_with("Sentinel 1.4.0 (140) on android\nProtection mode: balanced\nInstitution list: release "),
            "{text}"
        );
        assert!(text.contains(&format!("Linked institutions: {}", inst.name)), "{text}");
        assert!(text.contains("Setting call screening: on") && text.contains("Setting link guard: off"), "{text}");
        for leaked in ["555 0177", "0101", "locked", "+1 202"] {
            assert!(!text.contains(leaked), "{leaked} in {text}");
        }
        // only the fixed patterns are printed
        let bad = |k: &str| {
            let mut m = BTreeMap::new();
            m.insert(k.to_string(), true);
            details(&s, "1.4.0", "android", &m, demo::T0)
        };
        assert_eq!(bad("Call me at +1 202 555 0177"), Err("settings"));
        assert_eq!(details(&s, "1.4.0; rm", "android", &settings, demo::T0), Err("app version"));
        assert_eq!(details(&s, "1.4.0", "my phone +1 202", &settings, demo::T0), Err("platform"));
        // an expired list says so
        let late = details(&s, "1.4.0", "windows", &BTreeMap::new(), s.registry().body().expires_at + 1).unwrap();
        assert!(late[2].contains("EXPIRED on "), "{late:?}");
    }
}
