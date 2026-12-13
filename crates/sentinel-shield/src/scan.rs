//! Safety scan: turns facts the platform collects about the device (never message content)
//! into findings a person can act on, and spots a scam in progress.
//!
//! The platform layer (Android, iPhone, desktop) fills a [`Snapshot`]; [`scan`] applies the
//! rules. Unknown facts are `None` and produce no finding, so a platform that cannot see
//! something (an iPhone cannot list other apps) is never reported as safe or unsafe for it;
//! [`Report::not_checked`] lists what could not be checked.

use crate::catalog;
use serde::{Deserialize, Serialize};

/// Facts about the device at one moment. Collected locally; never leaves the device.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Snapshot {
    /// `android`, `ios`, `windows`, `macos` or `linux`.
    pub platform: String,
    /// Days since the operating system's last security update, if known.
    pub security_patch_age_days: Option<u32>,
    /// A screen lock (PIN, password, pattern or biometric) is set.
    pub screen_lock: Option<bool>,
    /// Signs of root (Android) or jailbreak (iPhone) were found.
    pub rooted: Option<bool>,
    pub developer_options: Option<bool>,
    pub usb_debugging: Option<bool>,
    /// Installed apps the platform could see (Android: the catalogue plus apps holding
    /// powerful permissions).
    pub apps: Vec<App>,
    /// Running process names (desktop).
    pub processes: Vec<String>,
    /// A phone or internet call is in progress.
    pub call_active: Option<bool>,
    /// This app's screen is being recorded, cast or shared.
    pub screen_shared: Option<bool>,
    /// Connected to a Wi-Fi network with no password.
    pub wifi_open: Option<bool>,
    /// Desktop: real-time malware protection (Microsoft Defender, XProtect or another product) is on.
    pub realtime_protection: Option<bool>,
    pub firewall: Option<bool>,
    pub disk_encrypted: Option<bool>,
}

/// One installed app and the powers it holds.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct App {
    pub id: String,
    /// The name shown on the device; displayed to the device's own user only.
    pub label: String,
    /// Installed from outside an app store (no store as installer).
    pub sideloaded: bool,
    /// Its accessibility service is switched on: it can read the screen and tap for you.
    pub accessibility: bool,
    /// Can read every notification, including one-time codes.
    pub notification_listener: bool,
    /// Device administrator: can lock or wipe the phone and resist removal.
    pub device_admin: bool,
    pub reads_sms: bool,
    /// Can draw over other apps (fake login screens on top of a banking app).
    pub overlay: bool,
    /// Running now (desktop processes, or an Android service known to be active).
    pub running: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// One thing found, in words a non-technical person can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable id (for tests, telemetry counts and translations).
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub why: &'static str,
    pub fix: &'static str,
}

/// Overall level, worst finding first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Nothing to fix.
    Protected,
    /// Worth fixing, no immediate danger.
    Check,
    /// Something here is commonly used against people.
    AtRisk,
    /// Act now: likely a scam in progress or malware.
    Danger,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub level: Level,
    /// 0 to 100; 100 means nothing found.
    pub score: u8,
    /// Someone may be controlling or watching this device during a call: the app should
    /// interrupt with a full-screen warning, not a notification.
    pub scam_in_progress: bool,
    pub findings: Vec<Finding>,
    /// Facts the platform could not see, so they were not judged.
    pub not_checked: Vec<&'static str>,
}

fn f(id: &'static str, severity: Severity, title: impl Into<String>, why: &'static str, fix: &'static str) -> Finding {
    Finding { id, severity, title: title.into(), why, fix }
}

const RA_WHY: &str = "Scammers posing as your bank, a delivery firm or tech support ask you to install these so they can watch your codes arrive and move your money themselves.";

/// Run every rule over one snapshot, with the built-in remote-access list.
pub fn scan(s: &Snapshot) -> Report {
    scan_with(s, &[])
}

/// Run every rule over one snapshot. `added` holds remote-access tools from a signed
/// registry release (newer than the app); they are matched after the built-in list.
pub fn scan_with(s: &Snapshot, added: &[catalog::AddedTool]) -> Report {
    let mut out = Vec::new();
    let mut not_checked = Vec::new();
    let in_call = s.call_active == Some(true);

    // remote access: installed (Android catalogue) or running (desktop processes)
    let mut ra_running: Vec<&str> = s.processes.iter().filter_map(|p| catalog::desktop_name(p, added)).collect();
    let mut ra_installed: Vec<&str> = Vec::new();
    for a in &s.apps {
        if let Some(name) = catalog::android_name(&a.id, added) {
            if a.running {
                ra_running.push(name);
            } else {
                ra_installed.push(name);
            }
        }
    }
    ra_running.sort_unstable();
    ra_running.dedup();
    ra_installed.sort_unstable();
    ra_installed.dedup();
    ra_installed.retain(|n| !ra_running.contains(n));
    if !ra_running.is_empty() && in_call {
        out.push(f(
            "remote_access_during_call",
            Severity::Critical,
            format!("{} is running while you are on a call", ra_running.join(", ")),
            "This is how remote-access scams work: the caller keeps you talking while they use your device. No real bank, government office or tech company will ask you to do this.",
            "Hang up now. Close the remote-access app or turn off the internet. Then call your bank on the number on your card.",
        ));
    } else if !ra_running.is_empty() {
        out.push(f(
            "remote_access_running",
            Severity::High,
            format!("{} is running: someone may be able to see or control this device", ra_running.join(", ")),
            RA_WHY,
            "If you did not start it yourself for someone you know, close it and remove it.",
        ));
    }
    if !ra_installed.is_empty() {
        out.push(f(
            "remote_access_installed",
            Severity::Medium,
            format!("Remote-access app installed: {}", ra_installed.join(", ")),
            RA_WHY,
            "If you did not install it for someone you know and trust, remove it.",
        ));
    }

    match (s.screen_shared, in_call) {
        (Some(true), true) => out.push(f(
            "screen_shared_during_call",
            Severity::Critical,
            "Your screen is being shared while you are on a call",
            "Callers who ask you to share your screen can read your codes, balances and passwords as you type them.",
            "Stop sharing now and hang up. Your bank will never ask you to share your screen.",
        )),
        (Some(true), false) => out.push(f(
            "screen_shared",
            Severity::Medium,
            "Your screen is being recorded or shared",
            "Anything on screen, including codes and passwords, can be seen by whoever receives it.",
            "Stop the recording or sharing unless you started it on purpose.",
        )),
        (None, _) => not_checked.push("screen sharing"),
        _ => {}
    }

    // apps with powers banking malware uses (Android)
    for a in s.apps.iter().filter(|a| a.sideloaded && catalog::android_name(&a.id, added).is_none()) {
        let name = if a.label.is_empty() { a.id.as_str() } else { a.label.as_str() };
        let reads_codes = a.reads_sms || a.notification_listener;
        if a.accessibility && (reads_codes || a.overlay) {
            out.push(f(
                "banking_malware_pattern",
                Severity::Critical,
                format!("\"{name}\" can read your screen and your codes, and was not installed from an app store"),
                "Banking malware is installed outside the app store, then asks for accessibility and message access to read codes and tap buttons for the thief.",
                "Remove it now: Settings, Apps, then the app, then Uninstall. If it cannot be removed, turn off its device administrator access first. Then change your banking password from another device.",
            ));
        } else if a.accessibility {
            out.push(f(
                "sideloaded_accessibility",
                Severity::High,
                format!("\"{name}\" can read your screen and tap for you, and was not installed from an app store"),
                "Accessibility access lets an app see everything on screen and act as you.",
                "Turn off its accessibility access in Settings, Accessibility, unless you know exactly why it needs it.",
            ));
        } else if reads_codes {
            out.push(f(
                "sideloaded_reads_codes",
                Severity::High,
                format!("\"{name}\" can read your texts or notifications, and was not installed from an app store"),
                "One-time codes arrive by text and notification; an app that reads them can pass them on.",
                "Remove its message and notification access, or remove the app.",
            ));
        } else if a.device_admin || a.overlay {
            out.push(f(
                "sideloaded_powerful",
                Severity::Medium,
                format!("\"{name}\" has powerful access and was not installed from an app store"),
                "Drawing over other apps can put a fake login screen on top of your bank's app; device administrators resist removal.",
                "Remove the access, or the app, unless you trust where it came from.",
            ));
        }
    }

    match s.rooted {
        Some(true) => out.push(f(
            "rooted",
            Severity::High,
            if s.platform == "ios" { "This iPhone appears to be jailbroken" } else { "This phone appears to be rooted" },
            "The phone's built-in protections that keep apps apart are switched off, so one bad app can read the others.",
            "Restore the official system software, or do not use this phone for banking.",
        )),
        None if matches!(s.platform.as_str(), "android" | "ios") => not_checked.push("root or jailbreak"),
        _ => {}
    }
    match s.screen_lock {
        Some(false) => out.push(f(
            "no_screen_lock",
            Severity::High,
            "No screen lock is set",
            "Anyone who picks up the device can open your banking and email apps.",
            "Set a PIN, password or fingerprint in Settings.",
        )),
        None => not_checked.push("screen lock"),
        _ => {}
    }
    match s.security_patch_age_days {
        Some(d) if d > 365 => out.push(f(
            "patch_very_old",
            Severity::High,
            format!("Security updates are {} months old", d / 30),
            "Old system software has known holes that malware uses.",
            "Install system updates. If the device no longer gets them, consider replacing it for banking.",
        )),
        Some(d) if d > 90 => out.push(f(
            "patch_old",
            Severity::Medium,
            format!("Security updates are {} months old", d / 30),
            "Recent updates fix holes that are being used against people now.",
            "Install system updates in Settings.",
        )),
        None => not_checked.push("security updates"),
        _ => {}
    }
    if s.usb_debugging == Some(true) {
        out.push(f(
            "usb_debugging",
            Severity::Medium,
            "USB debugging is on",
            "A computer plugged into the phone can install apps and read data without asking.",
            "Turn it off in Settings, Developer options, unless you are developing apps.",
        ));
    } else if s.developer_options == Some(true) {
        out.push(f(
            "developer_options",
            Severity::Low,
            "Developer options are on",
            "Scammers sometimes walk people through these settings to weaken protections.",
            "Turn developer options off if you do not use them.",
        ));
    }
    if s.wifi_open == Some(true) {
        out.push(f(
            "open_wifi",
            Severity::Low,
            "Connected to Wi-Fi with no password",
            "Others on the network may see which sites you visit, and fake hotspots copy real names.",
            "Use mobile data for banking, or a network with a password.",
        ));
    }
    if matches!(s.platform.as_str(), "windows" | "macos" | "linux") {
        match s.realtime_protection {
            Some(false) => out.push(f(
                "malware_protection_off",
                Severity::High,
                "Real-time malware protection is off",
                "Without it, a harmful download can run without any warning.",
                "Turn on Microsoft Defender (Windows Security, Virus and threat protection) or your security product.",
            )),
            None if s.platform != "linux" => not_checked.push("malware protection"),
            _ => {}
        }
        match s.firewall {
            Some(false) => out.push(f(
                "firewall_off",
                Severity::Medium,
                "The firewall is off",
                "Programs on the network can reach this computer directly.",
                "Turn the firewall on in your system's security settings.",
            )),
            None => not_checked.push("firewall"),
            _ => {}
        }
        match s.disk_encrypted {
            Some(false) => out.push(f(
                "disk_not_encrypted",
                Severity::Medium,
                "The disk is not encrypted",
                "If the computer is lost or stolen, your files and saved passwords can be read.",
                "Turn on BitLocker or Device Encryption (Windows), FileVault (Mac) or disk encryption (Linux).",
            )),
            None => not_checked.push("disk encryption"),
            _ => {}
        }
    }

    out.sort_by_key(|x| std::cmp::Reverse(x.severity));
    let penalty: u32 = out
        .iter()
        .map(|x| match x.severity {
            Severity::Critical => 60,
            Severity::High => 25,
            Severity::Medium => 10,
            Severity::Low => 3,
            Severity::Info => 0,
        })
        .sum();
    let worst = out.first().map(|x| x.severity);
    let scam_in_progress =
        out.iter().any(|x| matches!(x.id, "remote_access_during_call" | "screen_shared_during_call"));
    Report {
        level: match worst {
            Some(Severity::Critical) => Level::Danger,
            Some(Severity::High) => Level::AtRisk,
            Some(Severity::Medium | Severity::Low) => Level::Check,
            _ => Level::Protected,
        },
        score: 100u32.saturating_sub(penalty) as u8,
        scam_in_progress,
        findings: out,
        not_checked,
    }
}

/// [`scan`] over snapshot JSON, returning report JSON (the FFI surface).
pub fn scan_json(snapshot: &str) -> Result<String, String> {
    scan_json_with(snapshot, &[])
}

/// [`scan_json`] with remote-access tools added by a signed registry release.
pub fn scan_json_with(snapshot: &str, added: &[catalog::AddedTool]) -> Result<String, String> {
    let s: Snapshot = serde_json::from_str(snapshot).map_err(|e| format!("snapshot: {e}"))?;
    serde_json::to_string(&scan_with(&s, added)).map_err(|e| e.to_string())
}
