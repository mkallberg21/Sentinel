//! Native messaging host for the Link Guard browser extension.
//!
//! The browser starts `sentinel-desktop` with the extension's origin as an argument and
//! talks to it over stdin/stdout: each message is a 32-bit length in native byte order
//! followed by that many bytes of JSON. The host checks each link with the same engine
//! as the app and answers with a verdict; the link is not stored or sent anywhere.

use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const HOST_NAME: &str = "com.projectrobz.sentinel";
/// Chrome, Edge and Brave: fixed by the `key` in the extension's manifest.
pub const CHROMIUM_EXTENSION_ID: &str = "pdodfgndkgpnamcplicmmiknebnhepig";
pub const FIREFOX_EXTENSION_ID: &str = "link-guard@projectrobz.com";
const MAX_IN: usize = 64 * 1024;
const MAX_URL: usize = 8 * 1024;

/// True when the browser launched us as the extension's native host.
pub fn launched_by_browser(args: &[String]) -> bool {
    args.iter().any(|a| a.starts_with("chrome-extension://") || a == FIREFOX_EXTENSION_ID)
}

pub fn read_message(r: &mut impl Read) -> io::Result<Option<Value>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n > MAX_IN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map(Some).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn write_message(w: &mut impl Write, v: &Value) -> io::Result<()> {
    let b = serde_json::to_vec(v)?;
    w.write_all(&(b.len() as u32).to_ne_bytes())?;
    w.write_all(&b)?;
    w.flush()
}

/// What the host can do. `link` turns a link into a verdict (messages and Shop Check
/// address signals); `shop` scores a store page; `report` files a scam-store report.
pub struct Handlers<'a> {
    pub link: &'a dyn Fn(String) -> Result<Value, String>,
    pub shop: &'a dyn Fn(Value) -> Result<Value, String>,
    pub report: &'a dyn Fn(String) -> Result<Value, String>,
}

fn web_url(msg: &Value) -> Option<&str> {
    msg["url"].as_str().filter(|u| u.len() <= MAX_URL && (u.starts_with("http://") || u.starts_with("https://")))
}

/// One request to one reply.
pub fn handle(msg: &Value, h: &Handlers) -> Value {
    let id = msg["id"].clone();
    let check = h.link;
    match msg["type"].as_str() {
        Some("check-shop") => {
            let Some(url) = web_url(msg) else {
                return json!({"id": id, "error": "missing or oversized url"});
            };
            let text: String = msg["text"].as_str().unwrap_or("").chars().take(20_000).collect();
            let title: String = msg["title"].as_str().unwrap_or("").chars().take(300).collect();
            let hosts: Vec<String> = msg["checkout_hosts"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).take(20).map(|s| s.chars().take(300).collect()).collect())
                .unwrap_or_default();
            match (h.shop)(json!({"url": url, "title": title, "text": text, "checkout_hosts": hosts})) {
                Ok(v) => {
                    let mut r = v;
                    r["id"] = id;
                    r
                }
                Err(e) => json!({"id": id, "error": e}),
            }
        }
        Some("report-shop") => {
            let Some(url) = web_url(msg) else {
                return json!({"id": id, "error": "missing or oversized url"});
            };
            match (h.report)(url.to_string()) {
                Ok(mut v) => {
                    v["id"] = id;
                    v
                }
                Err(e) => json!({"id": id, "error": e}),
            }
        }
        Some("check-link") => {
            let Some(url) = msg["url"].as_str().filter(|u| u.len() <= MAX_URL) else {
                return json!({"id": id, "error": "missing or oversized url"});
            };
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return json!({"id": id, "level": "ok", "headline": "Not a web link", "erased": true});
            }
            match check(url.to_string()) {
                Ok(v) => {
                    let mut r = json!({
                        "id": id,
                        "level": v["level"],
                        "headline": v["headline"],
                        "erased": v["erased"],
                        "institution": v["institution"],
                    });
                    for k in ["kind", "why", "brand_site", "site"] {
                        if !v[k].is_null() {
                            r[k] = v[k].clone();
                        }
                    }
                    r
                }
                Err(e) => json!({"id": id, "error": e}),
            }
        }
        Some("ping") => json!({"id": id, "ok": true, "version": env!("CARGO_PKG_VERSION")}),
        _ => json!({"id": id, "error": "unknown request"}),
    }
}

pub fn serve(h: &Handlers) -> i32 {
    let (mut i, mut o) = (io::stdin().lock(), io::stdout().lock());
    loop {
        match read_message(&mut i) {
            Ok(Some(m)) => {
                if write_message(&mut o, &handle(&m, h)).is_err() {
                    return 1;
                }
            }
            Ok(None) => return 0,
            Err(_) => return 1,
        }
    }
}

// ------------------------------------------------------------------ registration

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default()
}

fn manifest(exe: &Path, firefox: bool) -> Value {
    let mut m = json!({
        "name": HOST_NAME,
        "description": "Sentinel Link Guard: checks links on this computer",
        "path": exe.to_string_lossy(),
        "type": "stdio",
    });
    if firefox {
        m["allowed_extensions"] = json!([FIREFOX_EXTENSION_ID]);
    } else {
        m["allowed_origins"] = json!([format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")]);
    }
    m
}

/// Where each browser looks for host manifests (macOS and Linux), or the registry keys
/// that point at them (Windows). Returns (browser, location, is_firefox).
fn targets() -> Vec<(&'static str, String, bool)> {
    let h = home();
    let p = |s: &str| h.join(s).to_string_lossy().into_owned();
    if cfg!(windows) {
        vec![
            ("Chrome", r"Software\Google\Chrome\NativeMessagingHosts".into(), false),
            ("Edge", r"Software\Microsoft\Edge\NativeMessagingHosts".into(), false),
            ("Chromium", r"Software\Chromium\NativeMessagingHosts".into(), false),
            ("Brave", r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts".into(), false),
            ("Firefox", r"Software\Mozilla\NativeMessagingHosts".into(), true),
        ]
    } else if cfg!(target_os = "macos") {
        let a = "Library/Application Support/";
        vec![
            ("Chrome", p(&format!("{a}Google/Chrome/NativeMessagingHosts")), false),
            ("Edge", p(&format!("{a}Microsoft Edge/NativeMessagingHosts")), false),
            ("Chromium", p(&format!("{a}Chromium/NativeMessagingHosts")), false),
            ("Brave", p(&format!("{a}BraveSoftware/Brave-Browser/NativeMessagingHosts")), false),
            ("Firefox", p(&format!("{a}Mozilla/NativeMessagingHosts")), true),
        ]
    } else {
        vec![
            ("Chrome", p(".config/google-chrome/NativeMessagingHosts"), false),
            ("Edge", p(".config/microsoft-edge/NativeMessagingHosts"), false),
            ("Chromium", p(".config/chromium/NativeMessagingHosts"), false),
            ("Brave", p(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"), false),
            ("Firefox", p(".mozilla/native-messaging-hosts"), true),
        ]
    }
}

#[cfg(windows)]
fn data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(home).join("Sentinel")
}

/// Register the host for every supported browser for this user. Returns what was done.
pub fn install() -> Result<Vec<String>, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut done = vec![];
    #[cfg(windows)]
    {
        let dir = data_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        for firefox in [false, true] {
            let f = dir.join(if firefox { "host-firefox.json" } else { "host-chromium.json" });
            std::fs::write(&f, serde_json::to_vec_pretty(&manifest(&exe, firefox)).unwrap())
                .map_err(|e| e.to_string())?;
        }
        for (browser, key, firefox) in targets() {
            let f = dir.join(if firefox { "host-firefox.json" } else { "host-chromium.json" });
            let st = std::process::Command::new("reg")
                .args(["add", &format!(r"HKCU\{key}\{HOST_NAME}"), "/ve", "/t", "REG_SZ", "/d"])
                .arg(&f)
                .arg("/f")
                .output()
                .map_err(|e| e.to_string())?;
            if st.status.success() {
                done.push(browser.to_string());
            }
        }
    }
    #[cfg(not(windows))]
    for (browser, dir, firefox) in targets() {
        if std::fs::create_dir_all(&dir).is_ok() {
            let f = Path::new(&dir).join(format!("{HOST_NAME}.json"));
            if std::fs::write(&f, serde_json::to_vec_pretty(&manifest(&exe, firefox)).unwrap()).is_ok() {
                done.push(browser.to_string());
            }
        }
    }
    if done.is_empty() {
        Err("could not register with any browser".into())
    } else {
        Ok(done)
    }
}

/// Whether the host is registered (for at least one browser) and points at this app.
pub fn installed() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    #[cfg(windows)]
    let file = data_dir().join("host-chromium.json");
    #[cfg(not(windows))]
    let file = Path::new(&targets()[0].1).join(format!("{HOST_NAME}.json"));
    std::fs::read(file)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|m| m["path"].as_str() == Some(&*exe.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trip() {
        let mut buf = vec![];
        write_message(&mut buf, &json!({"id": 1, "type": "ping"})).unwrap();
        write_message(&mut buf, &json!({"id": 2})).unwrap();
        let mut r = &buf[..];
        assert_eq!(read_message(&mut r).unwrap().unwrap()["type"], "ping");
        assert_eq!(read_message(&mut r).unwrap().unwrap()["id"], 2);
        assert!(read_message(&mut r).unwrap().is_none(), "clean end of stream");
    }

    #[test]
    fn oversized_and_truncated_input_is_refused() {
        let mut big = (MAX_IN as u32 + 1).to_ne_bytes().to_vec();
        big.extend([b'x'; 8]);
        assert!(read_message(&mut &big[..]).is_err());
        let mut cut = 10u32.to_ne_bytes().to_vec();
        cut.extend(b"{\"a\"");
        assert!(read_message(&mut &cut[..]).is_err());
    }

    #[test]
    fn requests() {
        let check = |u: String| -> Result<Value, String> {
            Ok(
                json!({"level": if u.contains("bad") { "danger" } else { "ok" }, "headline": "h", "erased": true, "extra": "dropped"}),
            )
        };
        let shop = |v: Value| -> Result<Value, String> {
            Ok(json!({"level": "danger", "len": v["text"].as_str().unwrap().len()}))
        };
        let report = |u: String| -> Result<Value, String> { Ok(json!({"reported": u})) };
        let h = Handlers { link: &check, shop: &shop, report: &report };
        let r = handle(&json!({"id": 7, "type": "check-link", "url": "https://bad.example/"}), &h);
        assert_eq!(r, json!({"id": 7, "level": "danger", "headline": "h", "erased": true, "institution": null}));
        assert_eq!(handle(&json!({"id": 8, "type": "check-link", "url": "file:///etc/passwd"}), &h)["level"], "ok");
        assert!(handle(&json!({"id": 9, "type": "check-link"}), &h)["error"].is_string());
        let long = format!("https://a.example/{}", "x".repeat(MAX_URL));
        assert!(handle(&json!({"id": 10, "type": "check-link", "url": long}), &h)["error"].is_string());
        assert!(handle(&json!({"id": 11, "type": "nope"}), &h)["error"].is_string());
        let big = "y".repeat(50_000);
        let r = handle(&json!({"id": 12, "type": "check-shop", "url": "https://s.example/", "text": big}), &h);
        assert_eq!((r["id"].clone(), r["len"].clone()), (json!(12), json!(20_000)), "page text capped");
        assert!(handle(&json!({"id": 13, "type": "check-shop", "url": "javascript:x"}), &h)["error"].is_string());
        assert_eq!(
            handle(&json!({"id": 14, "type": "report-shop", "url": "https://s.example/a"}), &h)["reported"],
            "https://s.example/a"
        );
    }

    #[test]
    fn mutated_streams_never_panic_or_echo_unbounded() {
        // Mutation fuzzing of the framing and the request handler (the browser is outside
        // input): 20,000 streams made by flipping, inserting and cutting bytes of valid
        // frames. Every stream must end in Ok(None), Ok(Some) or Err without a panic, no
        // reply may echo an url over MAX_URL, and no read may allocate past MAX_IN.
        let check = |u: String| -> Result<Value, String> { Ok(json!({"level": "ok", "headline": u})) };
        let shop = |v: Value| -> Result<Value, String> { Ok(json!({"len": v["text"].as_str().map(str::len)})) };
        let report = |u: String| -> Result<Value, String> { Ok(json!({"reported": u})) };
        let h = Handlers { link: &check, shop: &shop, report: &report };
        let mut seeds = vec![];
        for m in [
            json!({"id": 1, "type": "check-link", "url": "https://a.example/x"}),
            json!({"id": 2, "type": "check-shop", "url": "https://s.example/", "text": "t", "checkout_hosts": ["p.example"]}),
            json!({"id": 3, "type": "report-shop", "url": "https://s.example/a"}),
            json!({"id": [1, {"a": null}], "type": 5, "url": ["x"]}),
        ] {
            let mut b = vec![];
            write_message(&mut b, &m).unwrap();
            seeds.push(b);
        }
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let mut s = seeds[(next() % seeds.len() as u64) as usize].clone();
            for _ in 0..1 + next() % 4 {
                let i = (next() as usize) % s.len().max(1);
                match next() % 4 {
                    0 if !s.is_empty() => s[i] ^= 1 << (next() % 8),
                    1 => s.insert(i.min(s.len()), next() as u8),
                    2 if !s.is_empty() => s.truncate(i),
                    _ if s.len() >= 4 => s[..4].copy_from_slice(&((next() % (2 * MAX_IN as u64)) as u32).to_ne_bytes()),
                    _ => {}
                }
            }
            let mut r = &s[..];
            while let Ok(Some(msg)) = read_message(&mut r) {
                let out = handle(&msg, &h);
                for k in ["headline", "reported"] {
                    assert!(out[k].as_str().is_none_or(|u| u.len() <= MAX_URL), "unbounded echo: {out}");
                }
            }
        }
    }

    #[test]
    fn launch_detection_and_manifests() {
        assert!(launched_by_browser(&["x".into(), format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")]));
        assert!(launched_by_browser(&["x".into(), "/p/host.json".into(), FIREFOX_EXTENSION_ID.into()]));
        assert!(!launched_by_browser(&["x".into(), "--self-test".into()]));
        let m = manifest(Path::new("/opt/s"), false);
        assert_eq!(m["allowed_origins"][0], format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/"));
        assert!(manifest(Path::new("/opt/s"), true)["allowed_extensions"].is_array());
    }
}
