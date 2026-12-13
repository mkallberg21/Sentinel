//! Worked examples for the safety scan and the breach check.

use sentinel_shield::breach::{valid_prefix, verdict, PasswordQuery};
use sentinel_shield::{catalog, scan, scan_json, App, Level, Severity, Snapshot};

fn clean_phone() -> Snapshot {
    Snapshot {
        platform: "android".into(),
        security_patch_age_days: Some(20),
        screen_lock: Some(true),
        rooted: Some(false),
        developer_options: Some(false),
        usb_debugging: Some(false),
        call_active: Some(false),
        screen_shared: Some(false),
        wifi_open: Some(false),
        ..Default::default()
    }
}

fn ids(s: &Snapshot) -> Vec<&'static str> {
    scan(s).findings.iter().map(|f| f.id).collect()
}

#[test]
fn a_clean_phone_is_protected() {
    let r = scan(&clean_phone());
    assert_eq!((r.level, r.score, r.scam_in_progress), (Level::Protected, 100, false), "{r:?}");
    assert!(r.findings.is_empty() && r.not_checked.is_empty(), "{r:?}");
}

/// The scam this exists for: "your account is compromised, install AnyDesk so I can help".
#[test]
fn remote_access_during_a_call_is_a_scam_in_progress() {
    let mut s = clean_phone();
    s.apps.push(App {
        id: "com.anydesk.anydeskandroid".into(),
        label: "AnyDesk".into(),
        running: true,
        ..Default::default()
    });
    s.call_active = Some(true);
    let r = scan(&s);
    assert!(r.scam_in_progress && r.level == Level::Danger, "{r:?}");
    assert_eq!(r.findings[0].id, "remote_access_during_call");
    assert!(r.findings[0].title.contains("AnyDesk") && r.findings[0].fix.starts_with("Hang up"));
    // control: same app, no call -> high, not a scam in progress
    s.call_active = Some(false);
    let r = scan(&s);
    assert!(!r.scam_in_progress && r.level == Level::AtRisk, "{r:?}");
    // control: installed but not running -> medium
    s.apps[0].running = false;
    assert_eq!(ids(&s), ["remote_access_installed"]);
    assert_eq!(scan(&s).level, Level::Check);
}

#[test]
fn desktop_remote_access_and_screen_sharing() {
    let mut s = Snapshot {
        platform: "windows".into(),
        screen_lock: Some(true),
        security_patch_age_days: Some(10),
        realtime_protection: Some(true),
        firewall: Some(true),
        disk_encrypted: Some(true),
        screen_shared: Some(false),
        processes: vec![
            "explorer.exe".into(),
            r"C:\Program Files\TeamViewer\TeamViewer.exe".into(),
            "QuickAssist.exe".into(),
        ],
        call_active: Some(true),
        ..Default::default()
    };
    let r = scan(&s);
    assert!(r.scam_in_progress, "{r:?}");
    assert!(r.findings[0].title.starts_with("Quick Assist, TeamViewer is running"), "{}", r.findings[0].title);
    s.processes.truncate(1);
    s.screen_shared = Some(true);
    assert_eq!(ids(&s), ["screen_shared_during_call"]);
    s.call_active = Some(false);
    assert_eq!(ids(&s), ["screen_shared"]);
}

#[test]
fn banking_malware_permissions_from_outside_the_store() {
    let mut s = clean_phone();
    let trojan = App {
        id: "com.flash.player.update".into(),
        label: "Flash Update".into(),
        sideloaded: true,
        accessibility: true,
        reads_sms: true,
        overlay: true,
        ..Default::default()
    };
    s.apps.push(trojan.clone());
    let r = scan(&s);
    assert_eq!((r.findings[0].id, r.level), ("banking_malware_pattern", Level::Danger), "{r:?}");
    assert!(!r.scam_in_progress, "malware is danger, but not a call in progress");
    // control: the same powers from the app store are not flagged (screen readers, password managers)
    s.apps[0].sideloaded = false;
    assert!(ids(&s).is_empty());
    // each weaker combination, sideloaded
    for (app, want) in [
        (App { accessibility: true, ..Default::default() }, "sideloaded_accessibility"),
        (App { notification_listener: true, ..Default::default() }, "sideloaded_reads_codes"),
        (App { overlay: true, ..Default::default() }, "sideloaded_powerful"),
        (App { device_admin: true, ..Default::default() }, "sideloaded_powerful"),
    ] {
        let mut s = clean_phone();
        s.apps.push(App { id: "x.y".into(), sideloaded: true, ..app });
        assert_eq!(ids(&s), [want]);
    }
    // a sideloaded app with no powers is fine
    let mut s = clean_phone();
    s.apps.push(App { id: "x.y".into(), sideloaded: true, ..Default::default() });
    assert!(ids(&s).is_empty());
}

#[test]
fn device_hygiene_findings_and_order() {
    let mut s = clean_phone();
    s.rooted = Some(true);
    s.screen_lock = Some(false);
    s.security_patch_age_days = Some(400);
    s.usb_debugging = Some(true);
    s.developer_options = Some(true);
    s.wifi_open = Some(true);
    let r = scan(&s);
    let got: Vec<_> = r.findings.iter().map(|f| (f.id, f.severity)).collect();
    assert_eq!(
        got,
        [
            ("rooted", Severity::High),
            ("no_screen_lock", Severity::High),
            ("patch_very_old", Severity::High),
            ("usb_debugging", Severity::Medium),
            ("open_wifi", Severity::Low),
        ],
        "worst first; developer options folded into USB debugging"
    );
    assert_eq!(r.score, 100 - 25 * 3 - 10 - 3);
    s.security_patch_age_days = Some(120);
    assert!(ids(&s).contains(&"patch_old"));
}

#[test]
fn unknown_facts_are_listed_not_judged() {
    let r = scan(&Snapshot { platform: "ios".into(), ..Default::default() });
    assert_eq!(r.level, Level::Protected);
    assert_eq!(r.not_checked, ["screen sharing", "root or jailbreak", "screen lock", "security updates"]);
    let r = scan(&Snapshot {
        platform: "macos".into(),
        realtime_protection: Some(false),
        firewall: Some(false),
        ..Default::default()
    });
    let got: Vec<_> = r.findings.iter().map(|f| f.id).collect();
    assert_eq!(got, ["malware_protection_off", "firewall_off"]);
    assert!(r.not_checked.contains(&"disk encryption"));
}

#[test]
fn json_surface_refuses_unknown_fields() {
    let out = scan_json(r#"{"platform":"android","screen_lock":false}"#).unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["level"], "at_risk");
    assert_eq!(v["findings"][0]["id"], "no_screen_lock");
    assert!(scan_json(r#"{"platform":"android","messages":["hi"]}"#).is_err(), "no field can carry content");
}

#[test]
fn catalogue_is_well_formed() {
    let ids: Vec<_> = catalog::android_ids().collect();
    assert!(ids.len() >= 10, "{}", ids.len());
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), ids.len(), "duplicate package id");
    assert!(ids.iter().all(|i| i.contains('.') && !i.contains(' ')));
    assert!(catalog::REMOTE_ACCESS
        .iter()
        .all(|t| t.desktop.iter().all(|p| *p == p.to_ascii_lowercase() && !p.ends_with(".exe"))));
    assert_eq!(
        catalog::desktop_tool("/Applications/AnyDesk.app/Contents/MacOS/AnyDesk").map(|t| t.name),
        Some("AnyDesk")
    );
    assert!(catalog::android_tool("com.microsoft.rdc.androidx").is_none(), "controller apps are not listed");
}

/// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8 (published test value).
#[test]
fn breach_check_sends_five_characters_and_matches_locally() {
    let q = PasswordQuery::new("password");
    assert_eq!(q.prefix, "5BAA6");
    assert!(valid_prefix(&q.prefix));
    let range = "003D68EB55068C33ACE09247EE4C639306B:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD9:0\r\n";
    assert_eq!(q.times_seen(range), 52_256_179);
    assert_eq!(PasswordQuery::new("a long and unusual passphrase 9f3k").times_seen(range), 0);
    assert!(verdict(52_256_179).contains("52,256,179"));
    assert!(verdict(0).starts_with("Not found"));
    for bad in ["5baa6", "5BAA", "5BAA6X", "GGGGG"] {
        assert!(!valid_prefix(bad), "{bad}");
    }
}

/// The Android app can only see the catalogued apps it lists in its manifest `<queries>`:
/// every id in the catalogue must be there, or the scan silently misses that tool.
#[test]
fn android_manifest_queries_every_catalogued_app() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../android/app/src/main/AndroidManifest.xml"))
            .unwrap();
    for id in catalog::android_ids() {
        assert!(manifest.contains(&format!("<package android:name=\"{id}\" />")), "{id} missing from <queries>");
    }
}

/// Tools added by a signed registry release are caught like built-in ones, on both
/// platforms, and the built-in list still wins for its own ids.
#[test]
fn tools_added_by_a_registry_release_are_caught() {
    use sentinel_shield::catalog::AddedTool;
    let added = vec![AddedTool {
        name: "NewDesk".into(),
        android: vec!["com.newdesk.host".into()],
        desktop: vec!["newdesk-agent".into()],
    }];
    let desktop: Snapshot = serde_json::from_str(
        r#"{"platform":"windows","call_active":true,"processes":["C:/Program Files/NewDesk/NewDesk-Agent.exe"]}"#,
    )
    .unwrap();
    assert!(!sentinel_shield::scan(&desktop).scam_in_progress, "unknown before the release");
    let r = sentinel_shield::scan_with(&desktop, &added);
    assert!(r.scam_in_progress);
    assert!(r.findings[0].title.starts_with("NewDesk is running while you are on a call"));

    let phone: Snapshot = serde_json::from_str(
        r#"{"platform":"android","apps":[{"id":"com.newdesk.host","label":"NewDesk","sideloaded":true,"accessibility":true,"overlay":true},{"id":"com.anydesk.anydeskandroid","label":"AnyDesk"}]}"#,
    )
    .unwrap();
    let r = sentinel_shield::scan_with(&phone, &added);
    let installed = r.findings.iter().find(|f| f.id == "remote_access_installed").unwrap();
    assert_eq!(installed.title, "Remote-access app installed: AnyDesk, NewDesk");
    // a catalogued tool is reported as remote access, not also as a sideloaded spy app
    assert!(!r.findings.iter().any(|f| f.title.contains("NewDesk") && f.id != "remote_access_installed"));
}
