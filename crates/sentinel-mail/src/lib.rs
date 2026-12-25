//! Inbox Check: reads recent mail over IMAP and checks each message with the engine.
//!
//! Read-only: the mailbox is opened with EXAMINE and bodies are fetched with BODY.PEEK,
//! so nothing is marked read, moved or deleted. Each message becomes an engine item
//! (sender, display name, subject, text, and the provider's DKIM and DMARC results), and
//! the inspection runs inside the erasure gate like every other item. What the app keeps
//! and shows is the sender address, the date and the verdict; never the subject or body.
//!
//! The IMAP library holds the fetched bytes in ordinary memory while they are read;
//! Sentinel overwrites its own copies (the raw message and the item JSON) as soon as the
//! engine has them.

use base64::Engine as _;
use mail_parser::{Address, MessageParser};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroize;

pub mod imap;

/// Header an institution adds to carry a Sentinel Sender Pass: base64url (no padding)
/// of the pass JSON.
pub const PASS_HEADER: &str = "Sentinel-Pass";
const MAX_BODY_CHARS: usize = 20_000;

#[derive(Clone, Debug, Deserialize)]
pub struct Account {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub password: String,
    /// An OAuth access token (Outlook or Gmail sign-in); when set it is used with
    /// AUTHENTICATE XOAUTH2 instead of the password.
    #[serde(default)]
    pub access_token: Option<String>,
    /// Plain IMAP (no TLS). Only accepted for localhost, for testing.
    #[serde(default)]
    pub plain: bool,
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// The receiving provider's authserv-id (the first word of its Authentication-Results
    /// header, for example `mx.google.com`). When set, results from any other server are
    /// ignored. Defaults by host where the provider's id is known ([`default_authserv`]);
    /// unset for providers that do not put one in the header (Outlook).
    #[serde(default)]
    pub authserv_id: Option<String>,
}

/// The authserv-id a provider's IMAP host is known to use, if any.
pub fn default_authserv(host: &str) -> Option<String> {
    match host.to_ascii_lowercase().as_str() {
        "imap.gmail.com" | "imap.googlemail.com" => Some("mx.google.com".into()),
        _ => None,
    }
}

impl Account {
    fn authserv(&self) -> Option<String> {
        self.authserv_id.clone().or_else(|| default_authserv(&self.host))
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.password.zeroize();
        if let Some(t) = self.access_token.as_mut() {
            t.zeroize();
        }
    }
}

fn default_port() -> u16 {
    993
}
fn default_limit() -> u32 {
    25
}

#[derive(Clone, Debug, Serialize)]
pub struct MailVerdict {
    pub uid: u32,
    pub from: String,
    pub date: String,
    pub level: String,
    pub headline: String,
    pub erased: bool,
}

/// DMARC outcome recorded by the receiving provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dmarc {
    Pass,
    Fail,
    /// none, temperror, permerror or no result
    Unknown,
}

/// DKIM `d=` domain that passed and the DMARC result, from one Authentication-Results
/// header value. Use it only on the provider's own header ([`topmost_header`]).
pub fn auth_results(header: &str) -> (Option<String>, Dmarc) {
    auth_results_from(header, None)
}

/// As [`auth_results`], but when `authserv` is given the header must have been written by
/// that server (its authserv-id, the text before the first `;`), or nothing is trusted.
pub fn auth_results_from(header: &str, authserv: Option<&str>) -> (Option<String>, Dmarc) {
    let h = header.to_ascii_lowercase();
    if let Some(want) = authserv {
        let id = h.split(';').next().unwrap_or("").split_whitespace().next().unwrap_or("");
        if id != want.to_ascii_lowercase() {
            return (None, Dmarc::Unknown);
        }
    }
    let clean = |d: &str| d.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-').to_string();
    // every signature that passed: a message sent through a mailing service often carries the
    // service's own signature as well as the sender's, in either order
    let mut passed: Vec<String> = vec![];
    let mut dmarc = Dmarc::Unknown;
    let mut from = None;
    for part in h.split(';').map(str::trim) {
        if part.starts_with("dkim=pass") {
            if let Some(d) = part
                .split_whitespace()
                .find_map(|t| t.strip_prefix("header.d=").or_else(|| t.strip_prefix("header.i=@")))
                .map(clean)
                .filter(|d| !d.is_empty())
            {
                passed.push(d);
            }
        }
        if part.starts_with("dmarc=") {
            if part.starts_with("dmarc=pass") {
                dmarc = Dmarc::Pass;
            } else if part.starts_with("dmarc=fail") {
                dmarc = Dmarc::Fail;
            }
            from = part.split_whitespace().find_map(|t| t.strip_prefix("header.from=")).map(clean);
        }
    }
    // Prefer the signature aligned with the visible From domain (the one DMARC judged); it is
    // still only a signature that passed, so this can confirm a genuine sender that the first
    // signature (the mailing service's) hid, and cannot make a failed one count.
    let aligned = from.as_deref().and_then(|f| {
        passed.iter().find(|d| d.as_str() == f || f.ends_with(&format!(".{d}")) || d.ends_with(&format!(".{f}")))
    });
    (aligned.or(passed.first()).cloned(), dmarc)
}

/// The value of the first (topmost) header named `name` in a raw message, unfolded.
///
/// A receiving provider adds its trace headers, including its Authentication-Results, above
/// the headers the sender wrote, so the topmost one is the provider's own and anything
/// further down may be forged by the sender. (mail-parser's own lookup returns the
/// bottom-most header, which is the one a sender controls: review finding SR-01.)
pub fn topmost_header(raw: &[u8], name: &str) -> Option<String> {
    let mut found: Option<Vec<u8>> = None;
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break; // end of the header block
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some(v) = found.as_mut() {
                v.push(b' ');
                v.extend_from_slice(line.trim_ascii());
            }
            continue;
        }
        if found.is_some() {
            break; // the matching header has ended
        }
        if let Some(i) = line.iter().position(|&b| b == b':') {
            if line[..i].trim_ascii().eq_ignore_ascii_case(name.as_bytes()) {
                found = Some(line[i + 1..].trim_ascii().to_vec());
            }
        }
    }
    found.map(|v| String::from_utf8_lossy(&v).into_owned())
}

/// Text of an HTML part with link targets kept (phishing hides the real host in `href`).
/// Written into one buffer sized up front and never reallocated, with no temporary strings,
/// so no partial copy of the message is freed without being overwritten (review SR-08).
fn strip_html(html: &str) -> String {
    // never longer than the input plus a little: a tag of n bytes becomes at most its link
    // target plus three spaces, which is shorter than the tag
    let mut out = String::with_capacity(html.len() + 16);
    let mut tag_start: Option<usize> = None;
    let mut i = 0;
    while i < html.len() {
        let ch = html[i..].chars().next().unwrap_or(' ');
        let n = ch.len_utf8();
        match (ch, tag_start) {
            ('<', _) => tag_start = Some(i + 1),
            ('>', Some(st)) => {
                tag_start = None;
                let tag = &html[st..i];
                if let Some(h) = tag.as_bytes().windows(5).position(|w| w.eq_ignore_ascii_case(b"href=")) {
                    let rest = tag[h + 5..].trim_start_matches(['"', '\'']);
                    let end = rest.find(['"', '\'', ' ']).unwrap_or(rest.len());
                    if rest[..end].starts_with("http") {
                        out.push(' ');
                        out.push_str(&rest[..end]);
                        out.push(' ');
                    }
                }
                out.push(' ');
            }
            (_, Some(_)) => {}
            ('&', None) if html[i..].starts_with("&nbsp;") => {
                out.push(' ');
                i += 6;
                continue;
            }
            ('&', None) if html[i..].starts_with("&amp;") => {
                out.push('&');
                i += 5;
                continue;
            }
            (c, None) => out.push(c),
        }
        i += n;
    }
    out
}

/// Build the engine item for one raw message. Returns the item and the sender address.
pub fn item_from_raw(raw: &[u8], to: &str) -> Option<(Value, String, String)> {
    item_from_raw_with(raw, to, None)
}

/// As [`item_from_raw`], trusting authentication results only from `authserv` when given.
pub fn item_from_raw_with(raw: &[u8], to: &str, authserv: Option<&str>) -> Option<(Value, String, String)> {
    let m = MessageParser::default().parse(raw)?;
    let (from, name) = match m.from() {
        Some(Address::List(l)) if !l.is_empty() => {
            (l[0].address().unwrap_or_default().to_string(), l[0].name().unwrap_or_default().to_string())
        }
        _ => (String::new(), String::new()),
    };
    // only the provider's own header: the topmost one (SR-01)
    let ar = topmost_header(raw, "Authentication-Results").unwrap_or_default();
    let (dkim, dmarc) = auth_results_from(&ar, authserv);
    let mut body = mail_body(&m);
    if body.len() > MAX_BODY_CHARS {
        let mut cut = MAX_BODY_CHARS;
        while !body.is_char_boundary(cut) {
            cut -= 1;
        }
        body.truncate(cut);
    }
    let pass = m.header_raw(PASS_HEADER).and_then(|v| {
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v.trim()).ok()?;
        serde_json::from_slice::<Value>(&b).ok()
    });
    let mut evidence =
        json!({"dkim_domain": dkim, "dmarc_pass": dmarc == Dmarc::Pass, "dmarc_fail": dmarc == Dmarc::Fail});
    if let Some(p) = pass {
        evidence["sender_pass"] = p;
    }
    let date = m.date().map(|d| d.to_rfc3339()).unwrap_or_default();
    let item = json!({
        "channel": "email",
        "from": from,
        "to": to,
        "display_name": name,
        "subject": m.subject().unwrap_or_default(),
        "body": body,
        "evidence": evidence,
    });
    body.zeroize();
    Some((item, from, date))
}

/// The text the engine checks: the plain part, plus links from the HTML part that the plain
/// part does not show; or the HTML part's text when there is no plain part. One buffer,
/// sized up front; every temporary copy is overwritten before it is freed (review SR-08).
fn mail_body(m: &mail_parser::Message) -> String {
    use mail_parser::PartType;
    // Read the parts as they are. `body_text` and `body_html` would convert an HTML-only
    // message to text, or a text-only one to HTML, in strings that grow and so leave freed
    // partial copies behind (finding F-14); Sentinel strips HTML itself.
    let text: Option<&str> = m.text_part(0).and_then(|p| match &p.body {
        PartType::Text(t) => Some(t.as_ref()),
        _ => None,
    });
    let html: Option<&str> = m.html_part(0).and_then(|p| match &p.body {
        PartType::Html(h) => Some(h.as_ref()),
        _ => None,
    });
    let mut stripped = html.map(strip_html).unwrap_or_default();
    let has_text = text.is_some_and(|t| !t.trim().is_empty());
    let mut body = String::with_capacity(text.map_or(0, str::len) + stripped.len() + 16);
    if has_text {
        body.push_str(text.unwrap_or_default());
        for u in stripped.split_whitespace().filter(|w| w.starts_with("http")) {
            if !body.contains(u) {
                body.push(' ');
                body.push_str(u);
            }
        }
    } else {
        body.push_str(&stripped);
    }
    stripped.zeroize();
    body
}

fn wipe_str(c: &mut std::borrow::Cow<str>) {
    if let std::borrow::Cow::Owned(s) = c {
        s.zeroize();
    }
}

fn wipe_addrs(a: &mut [mail_parser::Addr]) {
    for x in a {
        x.name.as_mut().map(wipe_str);
        x.address.as_mut().map(wipe_str);
    }
}

/// Overwrite every buffer the parser decoded (base64 and quoted-printable bodies, encoded
/// header words, addresses) before the parsed message is freed. Text the parser only
/// borrowed from the raw message is overwritten with the raw message itself.
fn wipe_message(m: &mut mail_parser::Message) {
    use mail_parser::{Address, HeaderValue, PartType};
    for part in &mut m.parts {
        for h in &mut part.headers {
            match &mut h.value {
                HeaderValue::Text(c) => wipe_str(c),
                HeaderValue::TextList(v) => v.iter_mut().for_each(wipe_str),
                HeaderValue::Address(Address::List(l)) => wipe_addrs(l),
                HeaderValue::Address(Address::Group(g)) => g.iter_mut().for_each(|g| {
                    g.name.as_mut().map(wipe_str);
                    wipe_addrs(&mut g.addresses);
                }),
                _ => {}
            }
        }
        match &mut part.body {
            PartType::Text(c) | PartType::Html(c) => wipe_str(c),
            PartType::Binary(b) | PartType::InlineBinary(b) => {
                if let std::borrow::Cow::Owned(v) = b {
                    v.zeroize();
                }
            }
            PartType::Message(inner) => wipe_message(inner),
            _ => {}
        }
    }
}

#[derive(Serialize)]
struct MailItem<'a> {
    channel: &'static str,
    from: &'a str,
    to: &'a str,
    display_name: &'a str,
    subject: &'a str,
    body: &'a str,
    evidence: Value,
}

/// The engine item as JSON text, built without a JSON value tree (whose strings would be
/// freed without being overwritten), in a buffer that is never reallocated.
fn item_text(raw: &[u8], to: &str, authserv: Option<&str>) -> Option<(zeroize::Zeroizing<String>, String, String)> {
    let mut m = MessageParser::default().parse(raw)?;
    let out = item_text_of(&m, raw, to, authserv);
    wipe_message(&mut m);
    out
}

fn item_text_of(
    m: &mail_parser::Message,
    raw: &[u8],
    to: &str,
    authserv: Option<&str>,
) -> Option<(zeroize::Zeroizing<String>, String, String)> {
    let (from, name) = match m.from() {
        Some(Address::List(l)) if !l.is_empty() => {
            (l[0].address().unwrap_or_default().to_string(), l[0].name().unwrap_or_default().to_string())
        }
        _ => (String::new(), String::new()),
    };
    let name = zeroize::Zeroizing::new(name);
    let ar = topmost_header(raw, "Authentication-Results").unwrap_or_default();
    let (dkim, dmarc) = auth_results_from(&ar, authserv);
    let mut body = zeroize::Zeroizing::new(mail_body(m));
    if body.len() > MAX_BODY_CHARS {
        let mut cut = MAX_BODY_CHARS;
        while !body.is_char_boundary(cut) {
            cut -= 1;
        }
        body.truncate(cut);
    }
    let pass = m.header_raw(PASS_HEADER).and_then(|v| {
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v.trim()).ok()?;
        serde_json::from_slice::<Value>(&b).ok()
    });
    let mut evidence =
        json!({"dkim_domain": dkim, "dmarc_pass": dmarc == Dmarc::Pass, "dmarc_fail": dmarc == Dmarc::Fail});
    if let Some(p) = pass {
        evidence["sender_pass"] = p;
    }
    let subject = m.subject().unwrap_or_default();
    let item = MailItem { channel: "email", from: &from, to, display_name: &name, subject, body: &body, evidence };
    let len = from.len() + to.len() + name.len() + subject.len() + body.len() + 4096;
    let mut out = Vec::with_capacity(len.saturating_mul(6));
    serde_json::to_writer(&mut out, &item).ok()?;
    let date = m.date().map(|d| d.to_rfc3339()).unwrap_or_default();
    let text = zeroize::Zeroizing::new(String::from_utf8(out).ok()?);
    Some((text, from, date))
}

/// Check one raw message with `check` (item JSON in, verdict out).
pub fn check_raw(
    raw: Vec<u8>,
    uid: u32,
    to: &str,
    check: &dyn Fn(String) -> Result<Value, String>,
) -> Option<MailVerdict> {
    check_raw_with(raw, uid, to, None, check)
}

/// As [`check_raw`], trusting authentication results only from `authserv` when given.
pub fn check_raw_with(
    mut raw: Vec<u8>,
    uid: u32,
    to: &str,
    authserv: Option<&str>,
    check: &dyn Fn(String) -> Result<Value, String>,
) -> Option<MailVerdict> {
    let parsed = item_text(&raw, to, authserv);
    raw.zeroize();
    let (s, from, date) = parsed?;
    // the engine takes the copy and overwrites it; `s` overwrites itself when dropped
    let v = check(String::clone(&s)).ok()?;
    Some(MailVerdict {
        uid,
        from,
        date,
        level: v["level"].as_str().unwrap_or("caution").into(),
        headline: v["headline"].as_str().unwrap_or_default().into(),
        erased: v["erased"].as_bool().unwrap_or(false),
    })
}

/// Fetch the newest `limit` messages from INBOX (read-only) and check each.
#[cfg(feature = "tls")]
pub fn scan(acct: &Account, check: &dyn Fn(String) -> Result<Value, String>) -> Result<Vec<MailVerdict>, String> {
    let local = matches!(acct.host.as_str(), "localhost" | "127.0.0.1" | "::1");
    if acct.plain && !local {
        return Err("plain IMAP is only allowed to this computer; use TLS (port 993)".into());
    }
    let addr = (acct.host.as_str(), acct.port);
    scan_session(open(acct, addr)?, acct, check)
}

/// [`scan`] over a connection the platform opened (Android: its own TLS socket, with the
/// greeting not yet read). The IMAP protocol and every parser stay in this crate.
pub fn scan_stream<S: imap::Stream>(
    stream: S,
    acct: &Account,
    check: &dyn Fn(String) -> Result<Value, String>,
) -> Result<Vec<MailVerdict>, String> {
    scan_session(imap::Session::new(stream)?, acct, check)
}

fn sign_in<S: imap::Stream>(s: &mut imap::Session<S>, acct: &Account) -> Result<(), String> {
    match acct.access_token.as_deref() {
        Some(t) if !t.is_empty() => s.authenticate_xoauth2(&acct.user, t),
        _ => s.login(&acct.user, &acct.password),
    }
}

fn scan_session<S: imap::Stream>(
    mut s: imap::Session<S>,
    acct: &Account,
    check: &dyn Fn(String) -> Result<Value, String>,
) -> Result<Vec<MailVerdict>, String> {
    let mut out = Vec::new();
    sign_in(&mut s, acct)?;
    let mb = s.examine("INBOX")?;
    if mb.exists > 0 {
        let first = mb.exists.saturating_sub(acct.limit.max(1) - 1).max(1);
        s.fetch_bodies(&format!("{first}:*"), false, |uid, body| {
            if let Some(v) =
                check_raw_with(body.to_vec(), uid.unwrap_or(0), &acct.user, acct.authserv().as_deref(), check)
            {
                out.push(v);
            }
        })?;
    }
    let _ = s.logout();
    out.reverse(); // newest first
    Ok(out)
}

/// How long a mail server may take to answer before Inbox Check gives up.
#[cfg(feature = "tls")]
const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Connects (TLS unless `plain`, which the callers allow only to this computer) and reads
/// the greeting.
#[cfg(feature = "tls")]
fn open(acct: &Account, addr: (&str, u16)) -> Result<imap::Session<Box<dyn imap::Stream>>, String> {
    use std::net::{TcpStream, ToSocketAddrs};
    let mut last = String::from("the mail server's address did not resolve");
    let mut tcp = None;
    for a in addr.to_socket_addrs().map_err(|e| e.to_string())? {
        match TcpStream::connect_timeout(&a, IO_TIMEOUT) {
            Ok(t) => {
                tcp = Some(t);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let tcp = tcp.ok_or(last)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(|e| e.to_string())?;
    let stream: Box<dyn imap::Stream> = if acct.plain {
        Box::new(tcp)
    } else {
        let tls = native_tls::TlsConnector::builder().build().map_err(|e| e.to_string())?;
        Box::new(tls.connect(acct.host.as_str(), tcp).map_err(|e| e.to_string())?)
    };
    imap::Session::new(stream)
}

/// Where new-mail watching left off: the mailbox's UIDVALIDITY and the next UID expected.
/// Saved by the app between polls; holds no content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub uid_validity: u32,
    pub uid_next: u32,
}

/// Messages that arrived in INBOX since `since` (read-only), each checked, newest first,
/// and the cursor for the next poll. The first poll (`since` is `None`) and a poll after
/// the server renumbered the mailbox (UIDVALIDITY changed) only set the cursor: mail that
/// was already there is for [`scan`], not for new-mail alerts. At most `limit` messages
/// are checked per poll; older ones in a burst are skipped, not queued.
#[cfg(feature = "tls")]
pub fn scan_new(
    acct: &Account,
    since: Option<Cursor>,
    check: &dyn Fn(String) -> Result<Value, String>,
) -> Result<(Vec<MailVerdict>, Cursor), String> {
    let local = matches!(acct.host.as_str(), "localhost" | "127.0.0.1" | "::1");
    if acct.plain && !local {
        return Err("plain IMAP is only allowed to this computer; use TLS (port 993)".into());
    }
    let addr = (acct.host.as_str(), acct.port);
    let mut out = Vec::new();
    let mut s = open(acct, addr)?;
    sign_in(&mut s, acct)?;
    let mb = s.examine("INBOX")?;
    let now = Cursor {
        uid_validity: mb.uid_validity.ok_or("the server gave no UIDVALIDITY")?,
        uid_next: mb.uid_next.ok_or("the server gave no UIDNEXT")?,
    };
    match since {
        Some(c) if c.uid_validity == now.uid_validity && now.uid_next > c.uid_next => {
            let first = c.uid_next.max(now.uid_next.saturating_sub(acct.limit.max(1)));
            s.fetch_bodies(&format!("{first}:*"), true, |uid, body| {
                // "n:*" also returns the newest message when n is past the end
                let uid = uid.unwrap_or(0);
                if uid < first {
                    return;
                }
                if let Some(v) = check_raw_with(body.to_vec(), uid, &acct.user, acct.authserv().as_deref(), check) {
                    out.push(v);
                }
            })?;
        }
        _ => {}
    }
    let cursor = now;
    let _ = s.logout();
    out.sort_by_key(|v| std::cmp::Reverse(v.uid));
    Ok((out, cursor))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHISH: &[u8] = b"Return-Path: <alerts@harborfinancial-secure.example>\r\n\
Authentication-Results: mx.mail.example; dkim=pass header.d=harborfinancial-secure.example; spf=pass; dmarc=pass header.from=harborfinancial-secure.example\r\n\
From: Harbor Financial <alerts@harborfinancial-secure.example>\r\n\
To: alex@harbortest.local\r\n\
Subject: Harbor Financial: verify your account\r\n\
Date: Wed, 09 Dec 2026 14:02:00 -0600\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/alternative; boundary=b1\r\n\r\n\
--b1\r\nContent-Type: text/plain\r\n\r\nWe noticed unusual activity. Verify within 24 hours.\r\n\
--b1\r\nContent-Type: text/html\r\n\r\n<p>We noticed unusual activity.</p><a href=\"https://harborfinancial-secure.example/verify\">Verify now</a><img src=\"https://t.example/p.gif\">\r\n--b1--\r\n";

    /// A scripted IMAP server over an in-memory stream, as Android hands in its own TLS
    /// socket (change order 2): the whole read-only session runs here and each message is
    /// checked; the reply never carries the subject or body.
    struct Scripted {
        reply: Vec<u8>,
        at: usize,
        sent: Vec<u8>,
    }

    impl std::io::Read for Scripted {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = 7.min(out.len()).min(self.reply.len() - self.at);
            out[..n].copy_from_slice(&self.reply[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    impl std::io::Write for Scripted {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.sent.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn scan_over_a_stream_the_platform_opened() {
        let mut reply = b"* OK ready\r\ns1 OK LOGIN completed\r\n* 1 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n* OK [UIDNEXT 6] ok\r\ns2 OK [READ-ONLY] EXAMINE completed\r\n".to_vec();
        reply.extend_from_slice(format!("* 1 FETCH (UID 5 BODY[] {{{}}}\r\n", PHISH.len()).as_bytes());
        reply.extend_from_slice(PHISH);
        reply.extend_from_slice(b")\r\ns3 OK Fetch completed\r\n* BYE\r\ns4 OK LOGOUT completed\r\n");
        let acct: Account = serde_json::from_value(serde_json::json!({
            "host": "imap.mail.example", "user": "alex@harbortest.local", "password": "app-password", "limit": 5
        }))
        .unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let check = |item: String| -> Result<Value, String> {
            seen.borrow_mut().push(item);
            Ok(serde_json::json!({"level": "danger", "headline": "Not from Harbor Financial", "erased": true}))
        };
        let mut stream = Scripted { reply, at: 0, sent: Vec::new() };
        let v = scan_stream(&mut stream, &acct, &check).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].uid, v[0].level.as_str(), v[0].erased), (5, "danger", true));
        assert!(v[0].from.contains("harborfinancial-secure.example"));
        // the engine saw the message; the verdict carries neither subject nor body
        assert!(seen.borrow()[0].contains("unusual activity"));
        let out = serde_json::to_string(&v).unwrap();
        assert!(!out.contains("verify your account") && !out.contains("unusual activity"), "{out}");
        // read-only: EXAMINE and BODY.PEEK, never SELECT or a STORE
        let sent = String::from_utf8_lossy(&stream.sent).to_string();
        assert!(sent.contains("EXAMINE") && !sent.contains("SELECT") && !sent.contains("STORE"), "{sent}");
    }

    #[test]
    fn authentication_results() {
        assert_eq!(
            auth_results("mx.example; dkim=pass header.d=Harbor.example header.s=s1; dmarc=pass (p=reject)"),
            (Some("harbor.example".into()), Dmarc::Pass)
        );
        assert_eq!(auth_results("mx; dkim=fail header.d=a.example; dmarc=fail"), (None, Dmarc::Fail));
        assert_eq!(auth_results("mx; dkim=pass header.i=@b.example"), (Some("b.example".into()), Dmarc::Unknown));
        assert_eq!(auth_results("mx; dmarc=temperror"), (None, Dmarc::Unknown));
        assert_eq!(auth_results(""), (None, Dmarc::Unknown));
    }

    /// Real header layouts (domains changed): Gmail lists one dkim result per signature, and a
    /// bank's mail sent through a mailing service carries the service's signature too, first
    /// or second. Microsoft writes no authserv-id, comments in parentheses and no space after
    /// some semicolons.
    #[test]
    fn the_signature_aligned_with_the_from_domain_is_used() {
        let gmail = "mx.google.com;\tdkim=pass header.i=@sendgrid.example header.s=smtpapi header.b=AbC12;\t\
                     dkim=pass header.i=@bank.example header.s=s1 header.b=XyZ9;\t\
                     spf=pass (google.com: domain of bounces@sendgrid.example designates 1.2.3.4 as permitted sender) smtp.mailfrom=bounces@sendgrid.example;\t\
                     dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=bank.example";
        assert_eq!(auth_results(gmail), (Some("bank.example".into()), Dmarc::Pass));
        let microsoft = "spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=mail.bank.example; dkim=pass (signature was verified) \
                         header.d=esp.example;dkim=pass (signature was verified) header.d=mail.bank.example;dmarc=pass action=none \
                         header.from=bank.example;compauth=pass reason=100";
        assert_eq!(auth_results(microsoft), (Some("mail.bank.example".into()), Dmarc::Pass));
        // no aligned signature: the first one that passed, as before (the engine then finds it
        // is not the institution's)
        assert_eq!(
            auth_results("mx; dkim=pass header.d=esp.example; dmarc=pass header.from=bank.example"),
            (Some("esp.example".into()), Dmarc::Pass)
        );
        // a failed signature for the From domain never counts, even listed first
        assert_eq!(
            auth_results("mx; dkim=fail header.d=bank.example; dkim=pass header.d=attacker.example; dmarc=fail header.from=bank.example"),
            (Some("attacker.example".into()), Dmarc::Fail)
        );
        // a lookalike that only ends with the same letters is not aligned
        assert_eq!(
            auth_results("mx; dkim=pass header.d=esp.example; dkim=pass header.d=evilbank.example; dmarc=pass header.from=bank.example"),
            (Some("esp.example".into()), Dmarc::Pass)
        );
    }

    #[test]
    fn only_the_topmost_authentication_results_counts() {
        let raw = b"Authentication-Results: mx.provider.example; dkim=none;
	dmarc=fail header.from=bank.example
Received: from x
Authentication-Results: mx.provider.example; dkim=pass header.d=bank.example; dmarc=pass
From: a@bank.example

body
Authentication-Results: in the body; dkim=pass
";
        let top = topmost_header(raw, "authentication-results").unwrap();
        assert_eq!(top, "mx.provider.example; dkim=none; dmarc=fail header.from=bank.example", "first, unfolded");
        assert_eq!(auth_results(&top), (None, Dmarc::Fail));
        assert_eq!(topmost_header(raw, "X-Missing"), None);
        assert_eq!(
            topmost_header(
                b"Subject: x

Authentication-Results: body",
                "Authentication-Results"
            ),
            None
        );
    }

    #[test]
    fn authserv_id_must_match_when_known() {
        let h = "mx.google.com; dkim=pass header.d=bank.example; dmarc=pass";
        assert_eq!(auth_results_from(h, Some("mx.google.com")), (Some("bank.example".into()), Dmarc::Pass));
        assert_eq!(auth_results_from(h, Some("MX.Google.com")).1, Dmarc::Pass);
        assert_eq!(auth_results_from(h, Some("mx.other.example")), (None, Dmarc::Unknown));
        assert_eq!(
            auth_results_from("mx.google.com 1; dmarc=pass", Some("mx.google.com")).1,
            Dmarc::Pass,
            "version number"
        );
        assert_eq!(default_authserv("IMAP.gmail.com").as_deref(), Some("mx.google.com"));
        assert_eq!(default_authserv("outlook.office365.com"), None);
    }

    #[test]
    fn builds_the_item_with_links_from_html() {
        let (item, from, date) = item_from_raw(PHISH, "alex@harbortest.local").unwrap();
        assert_eq!(from, "alerts@harborfinancial-secure.example");
        assert!(date.starts_with("2026-12-09"));
        assert_eq!(item["display_name"], "Harbor Financial");
        assert_eq!(item["evidence"]["dkim_domain"], "harborfinancial-secure.example");
        assert_eq!(item["evidence"]["dmarc_pass"], true);
        assert!(
            item["body"].as_str().unwrap().contains("https://harborfinancial-secure.example/verify"),
            "{}",
            item["body"]
        );
    }

    #[test]
    fn verdict_never_carries_subject_or_body() {
        let check = |_: String| -> Result<Value, String> {
            Ok(json!({"level": "danger", "headline": "Blocked", "erased": true}))
        };
        let v = check_raw(PHISH.to_vec(), 7, "alex@harbortest.local", &check).unwrap();
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.contains("verify your account") && !s.contains("unusual activity"));
        assert_eq!(v.uid, 7);
    }

    #[test]
    fn pass_header_is_decoded_into_evidence() {
        let pass = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"body":{"x":1},"sig":"ab"}"#);
        let raw = format!("From: a@b.example\r\nSentinel-Pass: {pass}\r\nSubject: s\r\n\r\nhello\r\n");
        let (item, _, _) = item_from_raw(raw.as_bytes(), "").unwrap();
        assert_eq!(item["evidence"]["sender_pass"]["sig"], "ab");
    }

    #[test]
    fn plain_imap_refused_off_this_computer() {
        let a = Account {
            host: "imap.example.com".into(),
            port: 143,
            user: "u".into(),
            password: "p".into(),
            plain: true,
            limit: 5,
            authserv_id: None,
            access_token: None,
        };
        let check = |_: String| -> Result<Value, String> { unreachable!() };
        assert!(scan(&a, &check).unwrap_err().contains("only allowed"));
    }
}
