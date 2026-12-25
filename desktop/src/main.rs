#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Sentinel for Windows, macOS and Linux.
//!
//! The window is a static page (`ui/`) talking to the commands below. Everything is
//! checked locally through the same engine and JSON surface the phone apps use; nothing
//! leaves the computer. Optional Link Guard watches the clipboard for links and checks
//! each new one; it reports a verdict, never the copied text.

mod billing;
mod devicescan;
mod guardian;
mod keystore;
mod mailwatch;
use sentinel_mail as mail;
mod native_host;
mod net;
mod oauth_mail;
mod screenqr;
mod screentext;
mod shopcheck;
mod verify;
mod voice;
mod weekly;

use sentinel_ffi::{demo_checks, erasure_status, SentinelEngine};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{Emitter, Manager, State};
use tauri_plugin_notification::NotificationExt;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct App {
    engine: Arc<SentinelEngine>,
    enrolled: Mutex<Vec<String>>,
    guard: Arc<AtomicBool>,
    /// Set while the call voice check is listening; cleared to stop it.
    voice: Arc<AtomicBool>,
}

/// One line for the user. Never quotes the message.
pub fn headline(o: &Value) -> String {
    let inst = o["institution"].as_str();
    let who = inst.unwrap_or("who it claims to be");
    let d = o["decision"].as_str().or(o["intervention"].as_str()).unwrap_or("hold");
    let mut h = match d {
        "deliver-verified" => match o["agent"].as_str() {
            Some(a) => format!("Verified {} assistant ({a})", inst.unwrap_or("institution")),
            None => format!("Verified: {}", inst.unwrap_or("sender")),
        },
        "deliver" | "allow" => "No problems found".to_string(),
        "warn" if inst.is_some() => format!("Caution: this claims to be {who} and is not proven"),
        "warn" => "Caution: risky pattern".to_string(),
        "quarantine" | "hold" => format!("Blocked: this is not {who}"),
        "block" => format!("Call blocked: not {who}"),
        "silence" => "Silenced".to_string(),
        other => other.to_string(),
    };
    if let Some(p) = o["safe_route"]["phone"].as_str() {
        h.push_str(&format!(". Contact them at {p}"));
    }
    if let Some(r) = o["advisory"].as_str() {
        h.push_str(&format!(". {r}"));
    }
    if o["reported_sender"].as_bool() == Some(true) {
        let what = match o["channel"].as_str() {
            Some("email") => "address",
            Some("sms") => "sender",
            _ => "number",
        };
        h.push_str(&format!(". Many people have reported this {what} as a scam"));
    }
    h
}

fn looks_like_link(t: &str) -> bool {
    let t = t.trim();
    !t.contains(char::is_whitespace)
        && t.len() < 2048
        && (t.starts_with("http://") || t.starts_with("https://") || t.starts_with("www."))
}

// ------------------------------------------------------------- saved engine state

/// Where the engine's restart state lives (finding F-6): the newest registry serial and
/// accepted Sender Pass nonces. No content.
fn state_path() -> std::path::PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share")))
    };
    base.unwrap_or_else(std::env::temp_dir).join("Sentinel").join("engine-state.json")
}

/// The engine, resumed from saved state when there is any. A saved state that is
/// refused (a registry older than one already accepted) is reported, not discarded.
fn start_engine() -> SentinelEngine {
    if let Ok(saved) = std::fs::read_to_string(state_path()) {
        match SentinelEngine::sample_resumed(saved, "balanced".into(), now()) {
            Ok(e) => return e,
            Err(e) => eprintln!("saved engine state refused: {e}"),
        }
    }
    SentinelEngine::sample("balanced".into(), now()).expect("engine")
}

fn save_state(engine: &SentinelEngine) {
    let p = state_path();
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, engine.durable_state()).is_ok() {
        let _ = std::fs::rename(&tmp, &p);
    }
}

/// Check pasted text: a lone link is checked as "about to open", anything else as a
/// message. The text is consumed here and not kept.
fn check_text(engine: &SentinelEngine, text: String) -> Result<Value, String> {
    let link = looks_like_link(&text).then(|| text.trim().to_string());
    let (out, _) = check_text_raw(engine, text)?;
    let v = summarize(&out)?;
    Ok(match link {
        Some(u) => shopcheck::merge_link(engine, &u, v),
        None => v,
    })
}

/// The engine outcome JSON, and the action kind when the text was checked as a link.
fn check_text_raw(engine: &SentinelEngine, text: String) -> Result<(String, Option<&'static str>), String> {
    if looks_like_link(&text) {
        let o = engine.check_action(json!({"kind": "open-link", "target": text.trim()}).to_string(), now());
        Ok((o.map_err(|e| e.to_string())?, Some("open-link")))
    } else {
        let o = engine.receive(json!({"channel": "sms", "from": "", "body": text}).to_string(), now());
        Ok((o.map_err(|e| e.to_string())?, None))
    }
}

/// User-facing checks: also tell a paired guardian when the outcome calls for it.
fn check_text_for_user(engine: &SentinelEngine, text: String) -> Result<Value, String> {
    let link = looks_like_link(&text).then(|| text.trim().to_string());
    let (out, kind) = check_text_raw(engine, text)?;
    guardian::after(&out, kind, now());
    let v = summarize(&out)?;
    match kind {
        Some(_) => {
            weekly::action(&out);
            weekly::link(v["level"].as_str().unwrap_or("ok"));
        }
        None => weekly::item(engine, &out, "sms"),
    }
    Ok(match link {
        Some(u) => shopcheck::merge_link(engine, &u, v),
        None => v,
    })
}

/// Check a full engine item (JSON), e.g. an email built by the mail module.
fn check_item(engine: &SentinelEngine, item_json: String) -> Result<Value, String> {
    let out = engine.receive(item_json, now()).map_err(|e| e.to_string())?;
    summarize(&out)
}

/// The engine's outcome reduced to what the app shows: level, headline, erasure.
fn summarize(out: &str) -> Result<Value, String> {
    let o: Value = serde_json::from_str(out).map_err(|e| e.to_string())?;
    let erased = o["receipt"]["report"]["verified"].as_bool().unwrap_or(false);
    let level = match o["decision"].as_str().or(o["intervention"].as_str()).unwrap_or("") {
        "deliver-verified" => "verified",
        "deliver" | "allow" => "ok",
        "warn" | "silence" => "caution",
        _ => "danger",
    };
    Ok(json!({"headline": headline(&o), "level": level, "erased": erased, "institution": o["institution"]}))
}

/// Device safety scan (runs programs that take a second or two, so off the main thread).
#[tauri::command]
async fn device_scan(app: State<'_, App>) -> Result<Value, String> {
    let engine = app.engine.clone();
    tauri::async_runtime::spawn_blocking(move || devicescan::scan(&engine)).await.map_err(|e| e.to_string())?
}

/// Has this password appeared in a data breach (k-anonymity through the service).
#[tauri::command]
async fn password_check(password: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || devicescan::password_check(password))
        .await
        .map_err(|e| e.to_string())?
}

/// Change order 3: email or phone breach check (hidden until released).
#[tauri::command]
async fn exposure_check(value: String) -> Result<Value, String> {
    if !devicescan::EXPOSURE_CHECK_RELEASED {
        return Err("not available yet".into());
    }
    tauri::async_runtime::spawn_blocking(move || devicescan::exposure_check(value)).await.map_err(|e| e.to_string())?
}

/// Whether optional change-order features are switched on in this build.
#[tauri::command]
fn released_features() -> Value {
    json!({"exposure_check": devicescan::EXPOSURE_CHECK_RELEASED})
}

/// Account security check answers (change order 4), kept beside the engine state on this
/// computer only. Holds fixed question ids and yes, no or not-sure; nothing else.
fn account_check_path() -> std::path::PathBuf {
    state_path().with_file_name("account-check.json")
}

fn account_check_load() -> serde_json::Map<String, Value> {
    std::fs::read_to_string(account_check_path())
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("answers").and_then(|a| a.as_object()).cloned())
        .unwrap_or_default()
}

fn account_check_report(answers: &serde_json::Map<String, Value>) -> Result<Value, String> {
    let body = json!({"format": 1, "answers": answers}).to_string();
    let r = sentinel_ffi::account_check_report(body).map_err(|e| e.to_string())?;
    serde_json::from_str(&r).map_err(|e| e.to_string())
}

/// The account security report for the stored answers.
#[tauri::command]
fn account_check() -> Result<Value, String> {
    account_check_report(&account_check_load())
}

/// Record one answer, then return the new report. The answer is checked against the fixed
/// list before it is saved, so an unknown id or value is refused and nothing is written.
#[tauri::command]
fn account_answer(id: String, value: String) -> Result<Value, String> {
    let mut a = account_check_load();
    a.insert(id, Value::String(value));
    let r = account_check_report(&a)?;
    let p = account_check_path();
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, json!({"format": 1, "answers": a}).to_string()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
    Ok(r)
}

/// Forget every answer.
#[tauri::command]
fn account_clear() -> Result<Value, String> {
    let _ = std::fs::remove_file(account_check_path());
    account_check_report(&serde_json::Map::new())
}

/// Shown while the registry has expired and no newer one could be downloaded
/// (docs/RESILIENCE.md): protection keeps running, nothing is shown as verified.
const REGISTRY_OUT_OF_DATE: &str = "Sentinel's list of institutions is out of date. Scam checks still run, but no call, text or email can be shown as verified until a newer list downloads. Connect to the internet and open Sentinel to update it.";

fn registry_notice(engine: &SentinelEngine, now: u64) -> Option<&'static str> {
    engine.registry_expired(now).then_some(REGISTRY_OUT_OF_DATE)
}

/// This app's build number: raise it with every release. A signed registry can name a
/// minimum desktop build (docs/REGISTRY-RELEASES.md, "Minimum app versions").
const DESKTOP_BUILD: u64 = 1;

/// Shown when the registry's minimum desktop build is above this one. Same words on every app.
const UPDATE_NEEDED: &str = "This version of Sentinel is out of date. Checks still run, but some protections need the newest version. Download the newest Sentinel for this computer.";

fn update_notice(engine: &SentinelEngine) -> Option<&'static str> {
    engine.update_required("desktop".into(), DESKTOP_BUILD).then_some(UPDATE_NEEDED)
}

/// Open-source notices for the third-party software built into this app
/// (scripts/notices/generate.py; the scan fails when they are out of date).
const NOTICES: &str = include_str!("../third-party-notices.txt");

#[tauri::command]
fn notices() -> &'static str {
    NOTICES
}

/// "Copy support details" (docs/SUPPORT.md): built by the shared core from a closed list
/// of facts; shown to the person, who copies it. Nothing is sent.
#[tauri::command]
fn support_details(app: State<App>) -> Result<String, String> {
    let platform = match std::env::consts::OS {
        "windows" => "windows",
        "macos" => "macos",
        _ => "linux",
    };
    let settings = json!({"link_guard": app.guard.load(Ordering::Relaxed)}).to_string();
    app.engine
        .support_details(env!("CARGO_PKG_VERSION").into(), platform.into(), settings, now())
        .map_err(|e| format!("{e:?}"))
}

#[tauri::command]
fn status(app: State<App>) -> Value {
    let s: Value = serde_json::from_str(&erasure_status()).unwrap_or(Value::Null);
    let receipts: Value = serde_json::from_str(&app.engine.receipts()).unwrap_or(Value::Null);
    json!({
        "locked": s["lock"]["locked_in_ram"],
        "lock_detail": s["lock"]["detail"],
        "arch": s["arch"],
        "measurement": s["measurement"],
        "receipts": receipts,
        "enrolled": *app.enrolled.lock().unwrap(),
        "guard": app.guard.load(Ordering::Relaxed),
        "institutions": serde_json::from_str::<Value>(&app.engine.institutions()).unwrap_or(Value::Null),
        "registry_notice": registry_notice(&app.engine, now()),
        "update_notice": update_notice(&app.engine),
    })
}

#[tauri::command]
fn check(app: State<App>, text: String) -> Result<Value, String> {
    let v = check_text_for_user(&app.engine, text);
    save_state(&app.engine);
    v
}

/// QR from screen: find QR codes on the screens and check each one like a pasted item.
#[tauri::command]
async fn scan_screen_qr(app: State<'_, App>) -> Result<Vec<Value>, String> {
    let engine = app.engine.clone();
    let v = tauri::async_runtime::spawn_blocking(move || -> Result<Vec<Value>, String> {
        let codes = screenqr::scan_screens()?;
        let mut out = vec![];
        for c in codes {
            let mut v = check_text_for_user(&engine, c.clone())?;
            // show the address for links (the user's own screen); never other contents
            v["target"] = if looks_like_link(&c) { json!(c) } else { json!("a code that is not a web address") };
            out.push(v);
        }
        save_state(&engine);
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())?;
    v
}

/// Screenshot check: the picture on the clipboard is read on this computer and its text
/// checked like pasted text. The result never shows the text.
#[tauri::command]
async fn check_screenshot(app: State<'_, App>) -> Result<Value, String> {
    let engine = app.engine.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<Value, String> {
        let text = screentext::read_clipboard_picture()?;
        if text.trim().is_empty() {
            return Ok(json!({"found_text": false, "level": "ok", "headline": "No text found in this picture.", "erased": true}));
        }
        let mut v = check_text_for_user(&engine, text)?;
        v["found_text"] = json!(true);
        save_state(&engine);
        Ok(v)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn run_demo() -> Value {
    let a: Vec<Value> = serde_json::from_str(&demo_checks()).unwrap_or_default();
    let passed = a.iter().filter(|c| c["pass"] == true).count();
    json!({"passed": passed, "total": a.len()})
}

#[tauri::command]
fn enroll(app: State<App>, uri: String) -> Result<String, String> {
    // the link carries the pairwise secret: it goes to the OS key store, never a file
    // pasted by the member: must be signed by the institution (FINDINGS F-19)
    let id = app.engine.enroll_from_link(uri.clone(), now()).map_err(|e| e.to_string())?;
    {
        let mut v = app.enrolled.lock().unwrap();
        if !v.contains(&id) {
            v.push(id.clone());
        }
    }
    if let Err(e) = keystore::save_enrollment(&id, &uri) {
        return Err(format!("Enrolled with {id} until Sentinel closes; it could not be saved: {e}"));
    }
    Ok(id)
}

#[tauri::command]
fn unenroll(app: State<App>, id: String) -> bool {
    keystore::forget_enrollment(&id);
    app.enrolled.lock().unwrap().retain(|i| i != &id);
    app.engine.unenroll(id)
}

#[tauri::command]
fn enrolled(app: State<App>) -> Vec<String> {
    app.enrolled.lock().unwrap().clone()
}

/// Start or stop the call voice check. While on, a `voice` event carries the status after
/// each scored window (scores and counts only; audio never leaves the engine).
#[tauri::command]
fn voice_listen(app: State<'_, App>, handle: tauri::AppHandle, on: bool) -> Result<bool, String> {
    if !on {
        app.voice.store(false, Ordering::Relaxed);
        return Ok(false);
    }
    if app.voice.swap(true, Ordering::Relaxed) {
        return Ok(true);
    }
    let (engine, flag) = (app.engine.clone(), app.voice.clone());
    // A call is in progress: check once whether someone may be controlling this computer
    // (remote-access tool running). One check when the call starts, no polling.
    let (h2, e2) = (handle.clone(), engine.clone());
    std::thread::spawn(move || {
        if let Ok(r) = devicescan::scan_during_call(&e2) {
            if r["scam_in_progress"] == true {
                let _ = h2.emit("shield-alert", &r);
            }
        }
    });
    std::thread::spawn(move || {
        let stop = Arc::new(AtomicBool::new(false));
        let watch = (flag.clone(), stop.clone());
        std::thread::spawn(move || {
            while watch.0.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
            }
            watch.1.store(true, Ordering::Relaxed);
        });
        let h = handle.clone();
        let r = voice::listen(engine, stop, move |st| {
            let _ = h.emit("voice", &st);
        });
        if let Ok(s) = &r {
            if s.windows > 0 {
                weekly::voice(s.warned);
            }
        }
        flag.store(false, Ordering::Relaxed);
        let _ = handle.emit("voice-stopped", r.err());
    });
    Ok(true)
}

/// A fresh repeat-back phrase to put to an unknown caller.
#[tauri::command]
fn voice_challenge() -> String {
    sentinel_ffi::voice_challenge_phrase()
}

/// Judge the caller's reply from the voice scores heard while they answered.
#[tauri::command]
fn voice_judge(scores: Vec<f64>) -> String {
    sentinel_ffi::voice_challenge_judge(scores)
}

/// Store the family code word as a salted, slow hash (never the word itself), in the OS
/// key store.
#[tauri::command]
async fn code_word_set(word: String) -> Result<bool, String> {
    let stored = tauri::async_runtime::spawn_blocking(move || sentinel_ffi::code_word_new(word))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    keystore::put("code-word", &stored)?;
    Ok(true)
}

/// Does what the caller said match the family code word? None when no word is set.
#[tauri::command]
async fn code_word_check(heard: String) -> Result<Option<bool>, String> {
    let Some(stored) = keystore::get("code-word") else { return Ok(None) };
    tauri::async_runtime::spawn_blocking(move || Some(sentinel_ffi::code_word_matches(stored, heard)))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn verify_caller(app: State<'_, App>, number: String, claimed: String) -> Result<Value, String> {
    let enrolled = app.enrolled.lock().unwrap().clone();
    let engine = app.engine.clone();
    let v = tauri::async_runtime::spawn_blocking(move || {
        let v = verify::verify(&engine, &enrolled, &number, &claimed, now());
        save_state(&engine);
        v
    })
    .await
    .map_err(|e| e.to_string())?;
    v
}

#[tauri::command]
async fn check_safe_code(app: State<'_, App>, institution: String, code: String) -> Result<Value, String> {
    let enrolled = app.enrolled.lock().unwrap().clone();
    let engine = app.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let v = verify::safe_code(&engine, &enrolled, &institution, code, now());
        save_state(&engine);
        v
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn member_alert(app: State<'_, App>, institution: String, kind: String) -> Result<Value, String> {
    let engine = app.engine.clone();
    tauri::async_runtime::spawn_blocking(move || verify::member_alert(&engine, &institution, &kind, now()))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn panic_routes(app: State<App>) -> Value {
    serde_json::from_str(&app.engine.panic_routes()).unwrap_or(Value::Null)
}

#[tauri::command]
fn set_mode(app: State<App>, mode: String) -> Result<(), String> {
    app.engine.set_mode(mode).map_err(|e| e.to_string())
}

/// Inbox Check. Runs on a worker thread; the password is used for this sign-in only and
/// is not stored.
#[tauri::command]
async fn mail_scan(app: State<'_, App>, account: mail::Account) -> Result<Vec<mail::MailVerdict>, String> {
    let engine = app.engine.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let r = mail::scan(&account, &|item| check_mail_item(&engine, item));
        save_state(&engine);
        r
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One email through the engine, the Family Guardian and the weekly tally.
fn check_mail_item(engine: &SentinelEngine, item: String) -> Result<Value, String> {
    let out = engine.receive(item, now()).map_err(|e| e.to_string())?;
    guardian::after(&out, None, now());
    weekly::item(engine, &out, "email");
    summarize(&out)
}

/// Watch for new mail: test the sign-in, keep the password in the OS key store.
#[tauri::command]
async fn mail_watch_start(host: String, port: Option<u16>, user: String, password: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        mailwatch::start(host, port.unwrap_or(993), user, password)?;
        Ok(mailwatch::status())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn mail_watch_stop() -> Value {
    mailwatch::stop();
    mailwatch::status()
}

#[tauri::command]
fn mail_watch_status() -> Value {
    mailwatch::status()
}

#[tauri::command]
async fn shop_report(url: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || shopcheck::report(&url)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn number_report(number: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || shopcheck::report_number(&number)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sender_report(channel: String, sender: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || shopcheck::report_sender(&channel, &sender))
        .await
        .map_err(|e| e.to_string())?
}

/// This week so far, and the weekly email address if subscribed.
#[tauri::command]
fn weekly_status() -> Value {
    weekly::status()
}

// MARK: Billing (docs/BILLING.md)

#[tauri::command]
fn billing_status() -> Value {
    billing::status()
}

#[tauri::command]
async fn billing_checkout(plan: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || billing::checkout(&plan)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn billing_portal() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(billing::portal).await.map_err(|e| e.to_string())?
}

/// Open a URL in the default browser (free function so other modules can call it).
pub fn launch_browser(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") && !url.starts_with("http://127.0.0.1") {
        return Err("Only https:// or localhost OAuth URLs can be opened.".into());
    }
    #[cfg(target_os = "windows")]
    std::process::Command::new("cmd").args(["/c", "start", url]).spawn().map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    std::process::Command::new("open").arg(url).spawn().map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    std::process::Command::new("xdg-open").arg(url).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

/// Open a URL in the default browser.
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    // Validate that this is an https:// URL before opening.
    if !url.starts_with("https://") {
        return Err("Only https:// URLs can be opened.".into());
    }
    #[cfg(target_os = "windows")]
    std::process::Command::new("cmd").args(["/c", "start", &url]).spawn().map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    std::process::Command::new("open").arg(&url).spawn().map_err(|e| e.to_string())?;
    #[cfg(target_os = "linux")]
    std::process::Command::new("xdg-open").arg(&url).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn mail_oauth_connect(provider: String) -> Result<String, String> {
    let p = match provider.to_lowercase().as_str() {
        "gmail" => oauth_mail::Provider::Gmail,
        "outlook" => oauth_mail::Provider::Outlook,
        _ => return Err(format!("Unknown provider: {provider}")),
    };
    tauri::async_runtime::spawn_blocking(move || oauth_mail::sign_in(p).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn weekly_subscribe(email: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || weekly::subscribe(&email)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn weekly_unsubscribe() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(weekly::unsubscribe).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn set_relay(relay: String) -> Result<(), String> {
    // Update billing route whenever the relay changes.
    billing::set_route(Some(relay.clone()), None);
    guardian::set_relay(&relay)
}

#[tauri::command]
fn set_oblivious(relay: String) -> Result<(), String> {
    billing::set_route(None, Some(relay.clone()));
    guardian::set_oblivious(&relay)
}

#[tauri::command]
fn guardian_status() -> Value {
    guardian::status()
}

#[tauri::command]
async fn guardian_pair(uri: String, relay: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || guardian::pair(&uri, &relay, now()))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn guardian_create(relay: String) -> Result<String, String> {
    guardian::create(&relay)
}

#[tauri::command]
async fn guardian_collect(handle: tauri::AppHandle) -> Result<Vec<Value>, String> {
    let alerts = tauri::async_runtime::spawn_blocking(guardian::collect).await.map_err(|e| e.to_string())??;
    // Show a desktop notification when new non-refused alerts arrive.
    // Privacy: the notification body names no sender, number, message or institution.
    let new_real: Vec<_> = alerts.iter().filter(|a| a["kind"].as_str() != Some("refused")).collect();
    if !new_real.is_empty() {
        let _ = handle
            .notification()
            .builder()
            .title("Sentinel: Family Guardian alert")
            .body(if new_real.len() == 1 {
                "A family member may have encountered a suspicious contact. Open Sentinel to see the alert."
            } else {
                "New Family Guardian alerts. Open Sentinel to review them."
            })
            .show();
    }
    Ok(alerts)
}

#[tauri::command]
async fn guardian_summary() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(|| guardian::send_summary(now())).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn guardian_unpair(role: String) {
    guardian::unpair(&role)
}

#[tauri::command]
fn browser_protection() -> Value {
    json!({"installed": native_host::installed()})
}

#[tauri::command]
fn install_browser_protection() -> Result<Vec<String>, String> {
    native_host::install()
}

#[tauri::command]
fn set_guard(app: State<App>, on: bool) {
    app.guard.store(on, Ordering::Relaxed);
}

/// Link Guard: poll the clipboard; when a new link appears, check it and tell the window.
fn spawn_guard(handle: tauri::AppHandle, engine: Arc<SentinelEngine>, on: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut cb = match arboard::Clipboard::new() {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut last: Option<[u8; 32]> = None;
        loop {
            std::thread::sleep(Duration::from_millis(1200));
            if !on.load(Ordering::Relaxed) {
                continue;
            }
            let Ok(t) = cb.get_text() else { continue };
            if !looks_like_link(&t) {
                continue;
            }
            // remember only a fingerprint of the last link, not the link
            let fp = fingerprint(&t);
            if last == Some(fp) {
                continue;
            }
            last = Some(fp);
            if let Ok(v) = check_text_for_user(&engine, t) {
                let _ = handle.emit("link-guard", v);
            }
        }
    });
}

fn fingerprint(t: &str) -> [u8; 32] {
    // FNV-style spread over 32 bytes; only for "is this the same link as last time"
    let mut out = [0u8; 32];
    let mut h: u64 = 0xcbf29ce484222325;
    for (i, b) in t.bytes().enumerate() {
        h = (h ^ b as u64).wrapping_mul(0x100000001b3);
        out[i % 32] ^= (h >> 24) as u8;
    }
    out
}

/// `--self-test`: run the engine checks headless and exit non-zero on any failure. Used
/// by CI on each desktop platform to prove the built app's engine works there.
fn self_test() -> i32 {
    let mut bad = 0;
    let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
    let demo = run_demo();
    println!("worked example: {} of {} checks passed", demo["passed"], demo["total"]);
    if demo["passed"] != demo["total"] {
        bad += 1;
    }
    let cases = [
        ("Harbor Financial: unusual activity, call 555-0100", "danger"),
        ("https://harbor-secure-login.example/verify", "danger"),
        ("See you at lunch", "ok"),
    ];
    for (t, want) in cases {
        match check_text(&engine, t.to_string()) {
            Ok(v) if v["level"] == want && v["erased"] == true => println!("PASS {want}: {}", v["headline"]),
            other => {
                bad += 1;
                println!("FAIL want {want}: {other:?}")
            }
        }
    }
    let s: Value = serde_json::from_str(&erasure_status()).unwrap();
    println!("erasure: arch {} locked {} ({})", s["arch"], s["lock"]["locked_in_ram"], s["lock"]["detail"]);
    if bad == 0 {
        println!("self-test passed");
    }
    bad
}

/// End-to-end Shop Check against a running relay started with `--intel-threshold 1`.
fn shop_check(relay: &str) -> i32 {
    let step = |what: &str, ok: bool| {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        ok
    };
    let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
    let mut ok = step("relay address accepted", guardian::set_relay(relay).is_ok());
    let site = "https://www.plainfield-home-goods.com/item/7";
    let before = check_text(&engine, site.into()).unwrap_or(Value::Null);
    ok &= step("an ordinary store link is not flagged before any report", before["level"] != "danger");
    let r = shopcheck::report(site);
    ok &= step(&format!("report key registered with proof of work, report accepted ({r:?})"), r.is_ok());
    let n = shopcheck::refresh_intel(&engine);
    ok &= step(&format!("published list loaded ({n:?} stores)"), n == Ok(1));
    let after = check_text(&engine, "https://plainfield-home-goods.com/other".into()).unwrap_or(Value::Null);
    println!("     verdict: {} / {}", after["level"], after["headline"]);
    ok &= step("after the threshold, every page of that store is flagged", after["level"] == "danger");
    let age = shopcheck::domain_age_days("https://www.wikipedia.org/wiki/x", now());
    ok &= step(&format!("domain age looked up through the relay ({age:?} days)"), age.is_some_and(|d| d > 365 * 20));
    let saved = std::fs::read_to_string(state_path().with_file_name("reporter.key")).unwrap_or_default();
    ok &= step("only a report key is kept, not the site", !saved.contains("plainfield"));
    if ok {
        println!("shop end-to-end passed");
        0
    } else {
        1
    }
}

fn guardian_check(relay: &str) -> i32 {
    let step = |what: &str, ok: bool| {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        ok
    };
    let uri = match guardian::create(relay) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let code = guardian::pair(&uri, relay, now());
    let mut ok = step("pair with the guardian's link and reach the relay", code.is_ok());
    let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
    let scam = "Harbor Financial: unusual activity on your account. Act now: pay the $500 unlock fee at https://harbor-unlock.example/pay today.";
    let v = check_text_for_user(&engine, scam.into()).unwrap_or(Value::Null);
    ok &= step("the scam text is stopped", v["level"] == "danger");
    let v = check_text_for_user(&engine, "https://harbor-unlock.example/pay".into()).unwrap_or(Value::Null);
    ok &= step("opening its link is paused", v["level"] == "danger");
    // the daily summary carries only a band with a zero-knowledge proof; the guardian's
    // device checks the proof when it opens the alert
    let sent = guardian::send_summary(now());
    let mut got = guardian::collect().unwrap_or_default();
    ok &= step("the daily summary is sent", sent.is_ok());
    if got.iter().all(|a| a["kind"] != "daily-summary") {
        got.extend(guardian::collect().unwrap_or_default());
    }
    let texts: Vec<String> = got.iter().map(|a| a["text"].as_str().unwrap_or("").to_string()).collect();
    for t in &texts {
        println!("     guardian sees: {t}");
    }
    let st = guardian::status();
    ok &= step(
        "both screens show the same code",
        code.as_ref().ok().map(String::as_str) == st["guardian"]["code"].as_str(),
    );
    ok &= step("the guardian is told a link was paused", texts.iter().any(|t| t.contains("before opening a link")));
    // one text stopped and one link paused: the band is 1 to 4, and its proof was accepted
    ok &= step(
        "the summary shows only a proven band (1 to 4), never counts",
        texts.iter().any(|t| t == "Today: Sentinel stopped or paused 1 to 4 scam attempts.")
            && got.iter().all(|a| a["kind"] != "refused"),
    );
    let leaks = ["Harbor", "harbor", "500", "unlock", "http", "555"];
    ok &= step(
        "no content, numbers, names or links reach the guardian",
        texts.iter().all(|t| !leaks.iter().any(|l| t.contains(l))),
    );
    let saved = std::fs::read_to_string(state_path().with_file_name("guardian.json")).unwrap_or_default();
    // (the saved state is hex keys and ciphertext, so only words are meaningful here)
    let words = ["Harbor", "harbor", "unlock", "unusual"];
    ok &= step("nothing from the message is in the saved guardian state", !words.iter().any(|l| saved.contains(l)));
    // where the pairing keys are kept (docs/SECRETS-AT-REST.md)
    let probe = format!("probe-{}", std::process::id());
    let has_store = keystore::put(&probe, "x").is_ok() && keystore::get(&probe).as_deref() == Some("x");
    keystore::delete(&probe);
    let file: Value = serde_json::from_str(&saved).unwrap_or(Value::Null);
    let keys_in_file = !file["sender"].is_null() || !file["side"].is_null();
    if has_store {
        ok &= step(
            "the pairing keys are in the OS key store, not in the app data folder",
            !keys_in_file && guardian::status()["keys_in_os_key_store"] == true,
        );
        // a file written by an older build, with the keys in it, is moved into the store
        let old = guardian::state_for_check();
        let path = state_path().with_file_name("guardian.json");
        let _ = std::fs::write(&path, old.to_string());
        guardian::reload_for_check();
        // the next use loads the file, as the app does at start
        let st = guardian::status();
        let moved: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_default()).unwrap_or(Value::Null);
        ok &= step(
            "keys an older build left in the file are moved into the OS key store, still paired",
            moved["sender"].is_null()
                && moved["side"].is_null()
                && st["protected"].is_object()
                && st["guardian"].is_object(),
        );
    } else {
        ok &= step(
            "no OS key store on this system: the keys stay in the app data folder and the status says so",
            keys_in_file && guardian::status()["keys_in_os_key_store"] == false,
        );
    }
    guardian::unpair("protected");
    guardian::unpair("guardian");
    if ok {
        println!("guardian end-to-end passed");
        0
    } else {
        1
    }
}

/// `--weekly-check <service> <outbox>`: the weekly report end to end against a running
/// service started with `--report-outbox <outbox>`. Subscribes, confirms from the emailed
/// link, sends a finished week of real checks and reads the email it produced. Uses the real
/// state folder and OS key store, so point LOCALAPPDATA / HOME at a scratch folder.
fn weekly_check(service: &str, outbox: &str) -> i32 {
    let step = |what: &str, ok: bool| {
        println!("{} {what}", if ok { "PASS" } else { "FAIL" });
        ok
    };
    let mails = || -> Vec<Value> {
        let mut f: Vec<_> =
            std::fs::read_dir(outbox).map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        f.sort();
        f.iter().filter_map(|p| serde_json::from_slice(&std::fs::read(p).ok()?).ok()).collect()
    };
    let mut ok = true;
    if let Err(e) = guardian::set_relay(service) {
        eprintln!("{e}");
        return 1;
    }
    let r = weekly::subscribe("weekly-check@example.com");
    ok &= step("subscribe: the service emails a confirmation", r.is_ok() && mails().len() == 1);
    let confirm = mails()
        .first()
        .and_then(|m| m["text"].as_str().map(String::from))
        .and_then(|t| t.split_whitespace().find(|w| w.contains("/v1/report/confirm/")).map(String::from));
    let confirmed = confirm.as_deref().and_then(|u| ureq::get(u).call().ok()).is_some_and(|r| r.status() == 200);
    ok &= step("confirm: the emailed link works", confirmed);
    let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
    let done = weekly::feed_past_week(
        &engine,
        &[
            (
                "sms",
                "+1 202 555 0177",
                "Harbor Financial: your account is locked. Verify now at harbor-unlock.example/login",
            ),
            (
                "chat",
                "+44 7700 900123",
                "Harbor Financial security: card frozen, verify within 1 hour at harbor-card.example",
            ),
            ("sms", "+1 415 555 0142", "Running late, see you at the cafe"),
        ],
    );
    ok &= step("a finished week is produced", !done.is_empty());
    weekly::send_pending();
    let m = mails();
    let report = m.get(1).cloned().unwrap_or(Value::Null);
    let subject = report["subject"].as_str().unwrap_or("");
    ok &= step(
        &format!("the report email arrives: \"{subject}\""),
        subject == "Sentinel stopped 2 scams aimed at you this week",
    );
    let all = format!("{}{}", report["text"], report["html"]);
    ok &= step("it carries the amount at stake and its source", all.contains("$1,409") && all.contains("FTC"));
    ok &= step(
        "no message word, number or name reaches it",
        !["Harbor", "202 555", "7700", "415 555", "locked", "frozen", "cafe"].iter().any(|w| all.contains(w)),
    );
    ok &= step("nothing left waiting to send", weekly::status()["pending"] == 0);
    let _ = weekly::unsubscribe();
    ok &= step("stop: the subscription is forgotten", weekly::status()["email"].is_null());
    if ok {
        println!("weekly report end-to-end passed");
        0
    } else {
        1
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if native_host::launched_by_browser(&args) {
        let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
        let _ = shopcheck::refresh_intel(&engine); // no relay set, or offline: page signals still apply
        let link = |url: String| {
            let v = check_text(&engine, url)?;
            weekly::link(v["level"].as_str().unwrap_or("ok"));
            Ok(v)
        };
        let shop = |page: Value| {
            let v = shopcheck::shop_page(&engine, page, now())?;
            weekly::shop(v["level"].as_str().unwrap_or("ok"));
            Ok(v)
        };
        let report = |url: String| shopcheck::report(&url);
        std::process::exit(native_host::serve(&native_host::Handlers { link: &link, shop: &shop, report: &report }));
    }
    if args.iter().any(|a| a == "--self-test") {
        std::process::exit(self_test());
    }
    if args.iter().any(|a| a == "--mail-check") {
        // account JSON in SENTINEL_MAIL_ACCOUNT (testing and scripted use)
        let acct: mail::Account =
            match std::env::var("SENTINEL_MAIL_ACCOUNT").ok().and_then(|j| serde_json::from_str(&j).ok()) {
                Some(a) => a,
                None => {
                    eprintln!("set SENTINEL_MAIL_ACCOUNT to {{\"host\",\"port\",\"user\",\"password\"}}");
                    std::process::exit(2)
                }
            };
        let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
        match mail::scan(&acct, &|item| check_item(&engine, item)) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
    }
    if args.iter().any(|a| a == "--mail-new") {
        // New-mail watching, one poll: account JSON in SENTINEL_MAIL_ACCOUNT, the cursor
        // from the previous poll (if any) in SENTINEL_MAIL_CURSOR. Prints verdicts and cursor.
        let acct: Option<mail::Account> =
            std::env::var("SENTINEL_MAIL_ACCOUNT").ok().and_then(|j| serde_json::from_str(&j).ok());
        let Some(acct) = acct else {
            eprintln!("set SENTINEL_MAIL_ACCOUNT");
            std::process::exit(2)
        };
        let since: Option<mail::Cursor> =
            std::env::var("SENTINEL_MAIL_CURSOR").ok().and_then(|j| serde_json::from_str(&j).ok());
        let engine = SentinelEngine::sample("balanced".into(), now()).expect("engine");
        match mail::scan_new(&acct, since, &|item| check_item(&engine, item)) {
            Ok((v, c)) => {
                println!("{}", json!({"verdicts": v, "cursor": c}));
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
    }
    if let Some(i) = args.iter().position(|a| a == "--weekly-check") {
        let service = args.get(i + 1).cloned().unwrap_or_else(|| "http://127.0.0.1:8793".into());
        let outbox = args.get(i + 2).cloned().unwrap_or_else(|| "outbox".into());
        std::process::exit(weekly_check(&service, &outbox));
    }
    if let Some(i) = args.iter().position(|a| a == "--guardian-check") {
        // End-to-end check against a running relay, playing both people on this computer.
        // Uses the real state files, so point LOCALAPPDATA / XDG_DATA_HOME / HOME at a
        // scratch folder when testing.
        let relay = args.get(i + 1).cloned().unwrap_or_else(|| "http://127.0.0.1:8788".into());
        std::process::exit(guardian_check(&relay));
    }
    if let Some(i) = args.iter().position(|a| a == "--shop-check") {
        let relay = args.get(i + 1).cloned().unwrap_or_else(|| "http://127.0.0.1:8788".into());
        // optional: an oblivious relay in front of it
        if let Some(o) = args.get(i + 2) {
            if let Err(e) = guardian::set_oblivious(o) {
                eprintln!("{e}");
                std::process::exit(2);
            }
        }
        std::process::exit(shop_check(&relay));
    }
    if args.iter().any(|a| a == "--device-scan") {
        // Prints this computer's snapshot and safety report as JSON.
        let snap = devicescan::snapshot();
        match devicescan::scan(&start_engine()) {
            Ok(r) => {
                println!("{}", serde_json::to_string_pretty(&json!({"snapshot": snap, "report": r})).unwrap());
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
    }
    if let Some(i) = args.iter().position(|a| a == "--breach-check") {
        // `--breach-check <service> [oblivious]` with the password in SENTINEL_BREACH_PASSWORD
        // (never on the command line, where other programs can read it).
        let Some(service) = args.get(i + 1) else {
            eprintln!("usage: --breach-check <service> [oblivious relay]");
            std::process::exit(2)
        };
        let set = guardian::set_relay(service)
            .and_then(|_| guardian::set_oblivious(args.get(i + 2).map(String::as_str).unwrap_or("")));
        let pw = std::env::var("SENTINEL_BREACH_PASSWORD").unwrap_or_default();
        match set.and_then(|_| devicescan::password_check(pw)) {
            Ok(v) => {
                println!("{v}");
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
    }
    if args.iter().any(|a| a == "--keystore-check") {
        // Round trip through the real OS key store with a throwaway entry.
        let name = format!("self-test-{}", std::process::id());
        let v = "sentinel://enroll?v=1&i=harbor-financial&k=".to_string() + &"5a".repeat(32);
        let ok = keystore::put(&name, &v).is_ok() && keystore::get(&name).as_deref() == Some(v.as_str());
        keystore::delete(&name);
        let gone = keystore::get(&name).is_none();
        println!(
            "OS key store: write and read back {}, delete {}",
            if ok { "ok" } else { "FAILED" },
            if gone { "ok" } else { "FAILED" }
        );
        // the scam-store reporter key lives there too, and stays the same across reads
        let k1 = shopcheck::reporter_secret();
        let file = state_path().with_file_name("reporter.key");
        let rep = !k1.is_empty() && shopcheck::reporter_secret() == k1 && !file.exists();
        println!("reporter key in the OS key store, not in a file: {}", if rep { "ok" } else { "FAILED" });
        std::process::exit(if ok && gone && rep { 0 } else { 1 });
    }
    if let Some(i) = args.iter().position(|a| a == "--voice-check") {
        // Check a WAV file the way call audio is checked; prints the status as JSON.
        let path = args.get(i + 1).cloned().unwrap_or_default();
        let engine = start_engine();
        match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| voice::check_wav(&engine, &b)) {
            Ok(st) => {
                println!("{}", serde_json::to_string(&st).unwrap());
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
    }
    if args.iter().any(|a| a == "--install-browser-host") {
        match native_host::install() {
            Ok(b) => {
                println!("registered for: {}", b.join(", "));
                std::process::exit(0)
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
    }
    let engine = Arc::new(start_engine());
    let mut restored = vec![];
    for uri in keystore::saved_enrollments() {
        if let Ok(id) = engine.enroll_from_uri(uri) {
            restored.push(id);
        }
    }
    let guard = Arc::new(AtomicBool::new(false));
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(App {
            engine: engine.clone(),
            enrolled: Mutex::new(restored),
            guard: guard.clone(),
            voice: Arc::new(AtomicBool::new(false)),
        })
        .invoke_handler(tauri::generate_handler![
            notices,
            device_scan,
            password_check,
            account_check,
            account_answer,
            exposure_check,
            released_features,
            support_details,
            account_clear,
            status,
            check,
            run_demo,
            enroll,
            set_mode,
            set_guard,
            browser_protection,
            install_browser_protection,
            mail_scan,
            mail_watch_start,
            mail_watch_stop,
            mail_watch_status,
            guardian_status,
            guardian_pair,
            guardian_create,
            guardian_collect,
            guardian_summary,
            guardian_unpair,
            shop_report,
            number_report,
            sender_report,
            scan_screen_qr,
            check_screenshot,
            set_relay,
            set_oblivious,
            verify_caller,
            check_safe_code,
            panic_routes,
            member_alert,
            voice_listen,
            unenroll,
            enrolled,
            voice_challenge,
            voice_judge,
            code_word_set,
            code_word_check,
            weekly_status,
            weekly_subscribe,
            weekly_unsubscribe,
            billing_status,
            billing_checkout,
            billing_portal,
            open_url,
            mail_oauth_connect
        ])
        .setup(move |app| {
            spawn_guard(app.handle().clone(), engine.clone(), guard);
            mailwatch::spawn(app.handle().clone(), engine.clone());
            // the weekly report: end the week on time even when nothing was checked
            std::thread::spawn(|| loop {
                weekly::roll();
                std::thread::sleep(Duration::from_secs(60));
            });
            // Shop Check: load the reported-store and lookalike lists, register the report key
            std::thread::spawn(move || {
                let _ = shopcheck::refresh_intel(&engine);
                let _ = shopcheck::ensure_registered();
            });
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.set_title("Sentinel");
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("run the app");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headline_never_quotes_content() {
        let e = SentinelEngine::sample("balanced".into(), now()).unwrap();
        let secret = "Harbor Financial: your code 991827 call 555-0100 now";
        let v = check_text(&e, secret.into()).unwrap();
        assert!(!v["headline"].as_str().unwrap().contains("991827"));
        assert_eq!(v["level"], "danger");
    }

    #[test]
    fn the_notices_list_every_component_with_its_licence_text() {
        assert!(NOTICES.starts_with("Sentinel for desktop"));
        assert!(!NOTICES.contains("sentinel-mail"), "our own crates are not third-party");
        for c in ["tauri ", "serde ", "zeroize "] {
            assert!(NOTICES.contains(&format!("\n{c}")), "{c} missing");
        }
        assert!(NOTICES.contains("Apache License") && NOTICES.contains("Permission is hereby granted"));
    }

    #[test]
    fn an_out_of_date_registry_is_shown_and_a_current_one_is_not() {
        // a registry issued 60 days ago has passed its 30-day life
        let old = SentinelEngine::sample("balanced".into(), now() - 60 * 86_400).unwrap();
        assert_eq!(registry_notice(&old, now()), Some(REGISTRY_OUT_OF_DATE));
        let current = SentinelEngine::sample("balanced".into(), now()).unwrap();
        assert_eq!(registry_notice(&current, now()), None);
        assert!(!REGISTRY_OUT_OF_DATE.contains('\u{2014}') && REGISTRY_OUT_OF_DATE.contains("out of date"));
        // the sample registry names no minimum build, so no update is asked for
        assert_eq!(update_notice(&current), None);
        assert!(!UPDATE_NEEDED.contains('\u{2014}') && UPDATE_NEEDED.contains("out of date"));
    }

    #[test]
    fn account_check_refuses_unknown_answers_before_saving() {
        let mut a = serde_json::Map::new();
        a.insert("bank-two-step".into(), Value::String("yes".into()));
        let r = account_check_report(&a).unwrap();
        assert_eq!(r["done"], 1);
        a.insert("not-a-question".into(), Value::String("yes".into()));
        assert!(account_check_report(&a).is_err());
        let mut b = serde_json::Map::new();
        b.insert("bank-two-step".into(), Value::String("maybe".into()));
        assert!(account_check_report(&b).is_err());
        assert!(account_check_path().ends_with("Sentinel/account-check.json"));
    }

    #[test]
    fn state_path_is_per_user() {
        let p = state_path();
        assert!(p.ends_with("Sentinel/engine-state.json"), "{p:?}");
    }

    #[test]
    fn link_detection() {
        assert!(looks_like_link("https://x.example/a"));
        assert!(!looks_like_link("see https://x.example"));
        assert!(!looks_like_link("hello"));
    }
}
