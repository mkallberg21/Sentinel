//! Device safety scan on the computer: collects facts (running programs, malware protection,
//! firewall, disk encryption, last update) and hands them to the shared scanner. Nothing about
//! files, messages or browsing is read, and nothing leaves the computer.

use sentinel_ffi::SentinelEngine;
use serde_json::{json, Value};
use std::process::Command;

#[cfg(windows)]
fn quiet(c: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    c.creation_flags(0x0800_0000) // CREATE_NO_WINDOW: no console flashes from the app
}
#[cfg(not(windows))]
fn quiet(c: &mut Command) -> &mut Command {
    c
}

fn run(prog: &str, args: &[&str]) -> Option<String> {
    let out = quiet(&mut Command::new(prog)).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Running program names.
fn processes() -> Vec<String> {
    if cfg!(windows) {
        run("tasklist", &["/fo", "csv", "/nh"])
            .map(|t| {
                t.lines().filter_map(|l| l.split("\",\"").next().map(|n| n.trim_matches('"').to_string())).collect()
            })
            .unwrap_or_default()
    } else {
        run("ps", &["-axo", "comm="]).map(|t| t.lines().map(|l| l.trim().to_string()).collect()).unwrap_or_default()
    }
}

/// The Windows facts, from three PowerShell calls run at the same time (the update history
/// alone takes several seconds); each prints `name=value` lines, empty when unknown.
#[cfg(windows)]
fn windows_facts() -> Value {
    const PARTS: [&str; 3] = [
        r#"$ErrorActionPreference='SilentlyContinue'
"realtime=" + (Get-MpComputerStatus).RealTimeProtectionEnabled"#,
        r#"$ErrorActionPreference='SilentlyContinue'
$p = @(Get-NetFirewallProfile)
if ($p.Count -gt 0) { "firewall_off_profiles=" + @($p | Where-Object { -not $_.Enabled }).Count }
"bitlocker=" + (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '').Self.ExtendedProperty('System.Volume.BitLockerProtection')"#,
        r#"$ErrorActionPreference='SilentlyContinue'
$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf) { "patch_days=" + [int]((Get-Date) - $hf.InstalledOn).TotalDays }"#,
    ];
    let out: String = std::thread::scope(|sc| {
        let hs: Vec<_> = PARTS
            .iter()
            .map(|ps| {
                sc.spawn(move || {
                    run("powershell", &["-NoProfile", "-NonInteractive", "-Command", ps]).unwrap_or_default()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap_or_default()).collect::<Vec<_>>().join(
            "
",
        )
    });
    let get = |k: &str| {
        out.lines()
            .find_map(|l| l.trim().strip_prefix(k).and_then(|v| v.strip_prefix('=')))
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let realtime = match get("realtime") {
        Some("True") => json!(true),
        Some("False") => json!(false),
        _ => Value::Null,
    };
    let firewall =
        get("firewall_off_profiles").and_then(|v| v.parse::<u32>().ok()).map(|n| json!(n == 0)).unwrap_or(Value::Null);
    // 1 on, 3 encrypting: encrypted; 2 off; anything else (0 not supported, empty) unknown
    let disk = match get("bitlocker") {
        Some("1" | "3") => json!(true),
        Some("2") => json!(false),
        _ => Value::Null,
    };
    let patch = get("patch_days").and_then(|v| v.parse::<u32>().ok()).map(|d| json!(d)).unwrap_or(Value::Null);
    json!({"realtime_protection": realtime, "firewall": firewall, "disk_encrypted": disk, "security_patch_age_days": patch})
}

#[cfg(target_os = "macos")]
fn mac_facts() -> Value {
    let has = |prog: &str, args: &[&str], needle: &str| {
        run(prog, args).map(|o| json!(o.contains(needle))).unwrap_or(Value::Null)
    };
    json!({
        // Gatekeeper (with XProtect, built in) is macOS's own malware protection
        "realtime_protection": has("spctl", &["--status"], "assessments enabled"),
        "firewall": has("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"], "enabled"),
        "disk_encrypted": has("fdesetup", &["status"], "FileVault is On"),
    })
}

/// The platform name the scanner expects.
fn platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// The snapshot for this computer.
pub fn snapshot() -> Value {
    let mut s = json!({"platform": platform(), "processes": processes()});
    #[cfg(windows)]
    let facts = windows_facts();
    #[cfg(target_os = "macos")]
    let facts = mac_facts();
    #[cfg(not(any(windows, target_os = "macos")))]
    let facts = json!({});
    if let (Some(o), Some(f)) = (s.as_object_mut(), facts.as_object()) {
        for (k, v) in f {
            if !v.is_null() {
                o.insert(k.clone(), v.clone());
            }
        }
    }
    s
}

/// Scan this computer; returns the report JSON value.
/// Remote-access tools come from the built-in list plus the engine's verified registry.
pub fn scan(engine: &SentinelEngine) -> Result<Value, String> {
    report(engine, snapshot())
}

/// Scan while the user is on a call (the call voice check is on): only the running programs
/// matter here, so the slower system checks are skipped.
pub fn scan_during_call(engine: &SentinelEngine) -> Result<Value, String> {
    report(engine, json!({"platform": platform(), "processes": processes(), "call_active": true}))
}

fn report(engine: &SentinelEngine, snapshot: Value) -> Result<Value, String> {
    let report = engine.shield_scan(snapshot.to_string()).map_err(|e| e.to_string())?;
    serde_json::from_str(&report).map_err(|e| e.to_string())
}

/// Password breach check through the Sentinel service (and the oblivious relay when set):
/// only the five-character prefix is sent; the password is overwritten after use.
/// Change order 3: shown only once a licensed breach data source serves the route.
pub const EXPOSURE_CHECK_RELEASED: bool = false;

/// Has this email address or phone number been in a data breach? Only 6 of 64 hash
/// characters are sent through the service; the match is made here.
pub fn exposure_check(value: String) -> Result<Value, String> {
    let kind = if value.contains('@') { "email" } else { "phone" };
    let prefix = sentinel_ffi::exposure_prefix(kind.into(), value.clone()).map_err(|e| e.to_string())?;
    let range = crate::net::ok(&crate::guardian::route(), "GET", &format!("/v1/exposure/range/{prefix}"), None, None)
        .map_err(|e| {
        if e.contains("no relay address") {
            "Set your Sentinel service address first (Family Guardian or Settings).".to_string()
        } else {
            e
        }
    })?;
    let out = sentinel_ffi::exposure_check(kind.into(), value, range).map_err(|e| e.to_string())?;
    serde_json::from_str(&out).map_err(|e| e.to_string())
}

pub fn password_check(password: String) -> Result<Value, String> {
    let prefix = sentinel_ffi::breach_prefix(password.clone());
    let range = crate::net::ok(&crate::guardian::route(), "GET", &format!("/v1/breach/range/{prefix}"), None, None)
        .map_err(|e| {
            if e.contains("no relay address") {
                "Set your Sentinel service address first (Family Guardian or Settings).".to_string()
            } else {
                e
            }
        })?;
    let out = sentinel_ffi::breach_check(password, range);
    serde_json::from_str(&out).map_err(|e| e.to_string())
}
