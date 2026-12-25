//! New-mail watching: Inbox Check in the background.
//!
//! When the user turns it on, the app signs in once to test the account, keeps the
//! password in the OS key store (never in a file) and then checks INBOX every two minutes
//! for mail that arrived since the last check, read-only (`sentinel_mail::scan_new`). An
//! impersonation raises an operating-system notification that says only that a new email
//! was flagged: no sender, subject, institution or content. The plain settings file holds
//! the server, the user name and the mailbox cursor (two numbers), nothing else.

use sentinel_ffi::SentinelEngine;
use sentinel_mail as mail;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;
use tauri_plugin_notification::NotificationExt;

const KEY: &str = "mail.password";
pub const EVERY: Duration = Duration::from_secs(120);

#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    host: String,
    port: u16,
    user: String,
    cursor: Option<mail::Cursor>,
}

fn path() -> std::path::PathBuf {
    crate::state_path().with_file_name("mail-watch.json")
}

fn load() -> Option<Saved> {
    serde_json::from_str(&std::fs::read_to_string(path()).ok()?).ok()
}

fn save(s: &Saved) -> Result<(), String> {
    let p = path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_string(s).unwrap()).map_err(|e| e.to_string())?;
    std::fs::rename(tmp, p).map_err(|e| e.to_string())
}

fn account(s: &Saved, password: String) -> mail::Account {
    mail::Account {
        host: s.host.clone(),
        port: s.port,
        user: s.user.clone(),
        password,
        plain: false,
        limit: 25,
        authserv_id: None,
        access_token: None,
    }
}

/// Whether watching is on, and for which account (server and user name only).
pub fn status() -> Value {
    match load() {
        Some(s) => json!({"watching": true, "host": s.host, "user": s.user}),
        None => json!({"watching": false}),
    }
}

/// Turn watching on: sign in once (which also sets the starting point, so mail already
/// in the inbox is not reported as new), then keep the password in the OS key store.
pub fn start(host: String, port: u16, user: String, password: String) -> Result<(), String> {
    let s = Saved { host, port, user, cursor: None };
    let (_, cursor) = mail::scan_new(&account(&s, password.clone()), None, &|_| Err("not checking".into()))?;
    crate::keystore::put(KEY, &password)?;
    save(&Saved { cursor: Some(cursor), ..s })
}

/// Turn watching off and forget the password.
pub fn stop() {
    crate::keystore::delete(KEY);
    let _ = std::fs::remove_file(path());
}

/// One poll: check mail that arrived since the last one. Returns the verdicts.
pub fn poll(check: &dyn Fn(String) -> Result<Value, String>) -> Result<Vec<mail::MailVerdict>, String> {
    let Some(s) = load() else { return Ok(vec![]) };
    let password = crate::keystore::get(KEY).ok_or("the saved password is missing; turn watching on again")?;
    let (verdicts, cursor) = mail::scan_new(&account(&s, password), s.cursor, check)?;
    save(&Saved { cursor: Some(cursor), ..s })?;
    Ok(verdicts)
}

/// The notification for flagged new mail. Fixed wording: never a sender, subject or name.
pub fn notice(flagged: usize) -> String {
    if flagged == 1 {
        "A new email was flagged as impersonation. Do not use its links or numbers; open Sentinel to see it.".into()
    } else {
        format!("{flagged} new emails were flagged as impersonation. Do not use their links or numbers; open Sentinel to see them.")
    }
}

/// Background watcher. Runs for the life of the app and does nothing while watching is off.
pub fn spawn(handle: tauri::AppHandle, engine: Arc<SentinelEngine>) {
    std::thread::spawn(move || loop {
        std::thread::sleep(EVERY);
        if load().is_none() {
            continue;
        }
        match poll(&|item| crate::check_mail_item(&engine, item)) {
            Ok(v) if !v.is_empty() => {
                crate::save_state(&engine);
                let flagged = v.iter().filter(|m| m.level == "danger").count();
                if flagged > 0 {
                    let _ = handle.notification().builder().title("Sentinel").body(notice(flagged)).show();
                }
                let _ = handle.emit("mail-new", &v);
            }
            Ok(_) => {}
            Err(e) => {
                let _ = handle.emit("mail-watch-error", e);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_names_nothing() {
        for n in [1, 3] {
            let t = notice(n);
            assert!(t.contains("flagged") && !t.contains('@') && !t.contains("Harbor"), "{t}");
        }
    }
}
