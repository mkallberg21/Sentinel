//! Connectors: an institution's existing calling and texting platforms record contacts
//! through their own webhook settings, with no code at the institution.
//!
//! `POST /v1/hooks/{name}` takes a vendor's event, finds the member and records the contact
//! exactly as `POST /v1/contacts` would. Two kinds, set up in a connectors file
//! ([`ConnectorConfig`]):
//!
//! - **twilio**: Twilio call and message status callbacks (Twilio carries the calls and texts
//!   of many institutions and their alert vendors). Authenticated by Twilio's own request
//!   signature (`X-Twilio-Signature`, HMAC-SHA1 of the URL and sorted parameters with the
//!   account's auth token, or HMAC-SHA256 when Twilio's signature settings header asks for it).
//!   An outbound call is recorded at `queued`, `initiated` or `ringing`, so the member's phone
//!   can confirm it while it rings (turn on the "initiated" status callback event in Twilio);
//!   a message at `accepted`, `queued`, `sending` or `sent`. Other events are answered and
//!   ignored. Member: the `To` number; origin: the `From` number.
//! - **generic**: any platform that can send a web request with a bearer key when it dials
//!   or texts (a call-centre platform's outbound event, a data action). Field names are set
//!   in the file: where the member reference or the member's phone is, where the origin
//!   number is (or a fixed origin), the channel, and optionally a field and the values that
//!   mean "contact starting now". JSON (dotted paths) or form bodies. The key is an ordinary
//!   system key with the `contacts` scope, named in the connector.
//!
//! Members are found by phone through numbers the institution gave at enrollment
//! (`phones` in `POST /v1/enroll`). The service keeps a keyed hash of each number
//! (HMAC-SHA256 under a random per-institution key), never the number, and forgets it at
//! unenroll. A number shared by several enrolled members (a household line) records the
//! contact for each of them. Numbers are compared as digits, a ten-digit number read as
//! a North American one.
//!
//! Every vendor event is answered 200 with `recorded` (false when the member is not
//! enrolled, the number is unknown or the event is not a contact start), so vendors do not
//! retry; a bad signature or key is 401, an unknown connector 404. The audit log names the
//! connector, and the keyed hash of each member reference recorded, never a number.

use crate::{log, record_contact, refuse_unknown_as, security_event, AppState, Bucket, Scope};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::Engine;
use hmac::{Hmac, Mac};
use sentinel_core::Channel;
use serde::Deserialize;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// One entry of the connectors file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    /// Used in the path: `/v1/hooks/{name}`. Lower-case letters, digits and hyphens.
    pub name: String,
    /// `twilio` or `generic`.
    pub kind: String,
    /// twilio: file holding the auth token (or webhook shared key). Relative to the file.
    pub secret_file: Option<String>,
    /// twilio: the full URL Twilio is configured to call, as Twilio sees it (behind a proxy,
    /// the public address). Twilio signs this URL.
    pub public_url: Option<String>,
    /// twilio: events per minute before 429 (default 600).
    pub per_minute: Option<u32>,
    /// twilio: the account (`AC...`) events must come from; any other account's event is
    /// refused even if signed, as a second check if one auth token serves several accounts.
    pub account_sid: Option<String>,
    /// generic: the system (from the systems file, with the `contacts` scope) whose key the
    /// platform sends as a bearer token.
    pub system: Option<String>,
    /// generic: `call`, `sms` or `email`.
    pub channel: Option<Channel>,
    /// generic: field holding the institution's member reference...
    pub member_ref_field: Option<String>,
    /// ...or the member's phone number.
    pub member_phone_field: Option<String>,
    /// generic: field holding the number or domain the contact comes from...
    pub origin_field: Option<String>,
    /// ...or a fixed origin, when every contact from this platform uses one number.
    pub origin: Option<String>,
    /// generic: only record when this field holds one of `when_in` (for example a status
    /// field and `["dialing"]`); omit to record every event.
    pub when_field: Option<String>,
    #[serde(default)]
    pub when_in: Vec<String>,
}

#[derive(Clone)]
pub(crate) enum Connector {
    Twilio { secret: Zeroizing<Vec<u8>>, url: String, per_minute: u32, account: Option<String> },
    Generic(Box<ConnectorConfig>),
}

/// Read and check a connectors file; paths in it are relative to its folder.
pub(crate) fn load(file: &std::path::Path) -> Result<Vec<(String, Connector)>, String> {
    let dir = file.parent().unwrap_or(std::path::Path::new("."));
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let configs: Vec<ConnectorConfig> = serde_json::from_str(&text).map_err(|e| format!("connectors file: {e}"))?;
    let mut out: Vec<(String, Connector)> = vec![];
    for c in configs {
        let fail = |m: &str| format!("connector {}: {m}", c.name);
        let valid = !c.name.is_empty()
            && c.name.len() <= 63
            && c.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid || out.iter().any(|(n, _)| *n == c.name) {
            return Err(fail("name must be unique, lower-case letters, digits and hyphens"));
        }
        let conn = match c.kind.as_str() {
            "twilio" => {
                let f = c.secret_file.as_ref().ok_or_else(|| fail("twilio needs secret_file"))?;
                let secret = std::fs::read_to_string(dir.join(f)).map_err(|e| fail(&format!("secret file: {e}")))?;
                let secret = secret.trim();
                if secret.is_empty() {
                    return Err(fail("secret file is empty"));
                }
                let url = c.public_url.clone().ok_or_else(|| fail("twilio needs public_url"))?;
                if !url.starts_with("https://") {
                    return Err(fail("public_url must be https"));
                }
                Connector::Twilio {
                    secret: Zeroizing::new(secret.as_bytes().to_vec()),
                    url,
                    per_minute: c.per_minute.unwrap_or(600),
                    account: c.account_sid.clone(),
                }
            }
            "generic" => {
                if c.system.is_none() || c.channel.is_none() {
                    return Err(fail("generic needs system and channel"));
                }
                if c.member_ref_field.is_some() == c.member_phone_field.is_some() {
                    return Err(fail("generic needs exactly one of member_ref_field and member_phone_field"));
                }
                if c.origin_field.is_some() == c.origin.is_some() {
                    return Err(fail("generic needs exactly one of origin_field and origin"));
                }
                if c.when_field.is_some() && c.when_in.is_empty() {
                    return Err(fail("when_field needs when_in"));
                }
                Connector::Generic(Box::new(c.clone()))
            }
            _ => return Err(fail("kind must be twilio or generic")),
        };
        out.push((c.name.clone(), conn));
    }
    Ok(out)
}

/// A phone number as digits for matching: ten digits without a leading + are read as a
/// North American number. None when it is not 8 to 15 digits.
pub fn phone_digits(p: &str) -> Option<String> {
    let mut d: String = p.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.len() == 10 && !p.trim_start().starts_with('+') {
        d.insert(0, '1');
    }
    (8..=15).contains(&d.len()).then_some(d)
}

pub(crate) fn phone_key(key: &[u8; 32], digits: &str) -> [u8; 32] {
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(digits.as_bytes());
    m.finalize().into_bytes().into()
}

/// `application/x-www-form-urlencoded` pairs, in order, repeats kept.
fn form_pairs(body: &[u8]) -> Vec<(String, String)> {
    fn dec(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'+' => out.push(b' '),
                b'%' if i + 2 < b.len() => {
                    match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                        Ok(v) => {
                            out.push(v);
                            i += 2;
                        }
                        Err(_) => out.push(b'%'),
                    }
                }
                c => out.push(c),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (dec(k), dec(v))
        })
        .collect()
}

/// Twilio's request signature over `url` and the form parameters: names sorted, each
/// name's distinct values sorted, appended with no separators; HMAC-SHA1, or HMAC-SHA256,
/// base64. Matches Twilio's published validator.
pub fn twilio_signature(secret: &[u8], url: &str, params: &[(String, String)], sha256: bool) -> String {
    let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (k, v) in params {
        by_name.entry(k).or_default().push(v);
    }
    let mut data = url.to_string();
    for (k, vs) in by_name.iter_mut() {
        vs.sort_unstable();
        vs.dedup();
        for v in vs.iter() {
            data.push_str(k);
            data.push_str(v);
        }
    }
    let mac = if sha256 {
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(secret).expect("any key length");
        m.update(data.as_bytes());
        m.finalize().into_bytes().to_vec()
    } else {
        let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).expect("any key length");
        m.update(data.as_bytes());
        m.finalize().into_bytes().to_vec()
    };
    base64::engine::general_purpose::STANDARD.encode(mac)
}

/// The URL with and without its default port, as Twilio's validator accepts either.
fn url_variants(url: &str) -> Vec<String> {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let (host, path) = rest.find('/').map_or((rest, ""), |i| (&rest[..i], &rest[i..]));
    let port = if scheme == "https" { ":443" } else { ":80" };
    match host.strip_suffix(port) {
        Some(bare) => vec![url.to_string(), format!("{scheme}://{bare}{path}")],
        None if !host.contains(':') => vec![url.to_string(), format!("{scheme}://{host}{port}{path}")],
        None => vec![url.to_string()],
    }
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

/// Whether Twilio's signature settings header asks for HMAC-SHA256 (read as twilio-python's
/// `get_signature_algorithm` does: parts in any order, spaces allowed around them and the `=`).
fn wants_sha256(h: &HeaderMap) -> bool {
    h.get("x-twilio-webhooks-signature-settings")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.split(',').find_map(|p| {
                let (k, v) = p.split_once('=')?;
                (k.trim().eq_ignore_ascii_case("algorithm")).then(|| v.trim().to_string())
            })
        })
        .is_some_and(|a| a.eq_ignore_ascii_case("hmac_sha256"))
}

fn twilio_valid(secret: &[u8], url: &str, h: &HeaderMap, params: &[(String, String)]) -> bool {
    let Some(given) = h.get("x-twilio-signature").and_then(|v| v.to_str().ok()) else { return false };
    let sha256 = wants_sha256(h);
    url_variants(url)
        .iter()
        .any(|u| same(twilio_signature(secret, u, params, sha256).as_bytes(), given.trim().as_bytes()))
}

/// What a vendor event asks for: whom, from where, how.
struct Event {
    member_ref: Option<String>,
    member_phone: Option<String>,
    origin: String,
    channel: Channel,
}

fn twilio_event(p: &[(String, String)]) -> Option<Event> {
    let get = |k: &str| p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let (channel, starting) = if get("CallSid").is_some() {
        let outbound = get("Direction").is_some_and(|d| d.starts_with("outbound"));
        let status = get("CallStatus").unwrap_or("");
        (Channel::Call, outbound && ["queued", "initiated", "ringing"].contains(&status))
    } else if get("MessageSid").or(get("SmsSid")).is_some() {
        let status = get("MessageStatus").or(get("SmsStatus")).unwrap_or("");
        (Channel::Sms, ["accepted", "queued", "sending", "sent"].contains(&status))
    } else {
        return None;
    };
    if !starting {
        return None;
    }
    Some(Event {
        member_ref: None,
        member_phone: Some(get("To")?.to_string()),
        origin: get("From")?.to_string(),
        channel,
    })
}

/// A field from a JSON body (dotted path; strings and numbers) or a form body.
fn field(json: Option<&serde_json::Value>, form: &[(String, String)], path: &str) -> Option<String> {
    match json {
        Some(v) => {
            let mut v = v;
            for part in path.split('.') {
                v = v.get(part)?;
            }
            match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            }
        }
        None => form.iter().find(|(k, _)| k == path).map(|(_, v)| v.clone()),
    }
}

fn generic_event(c: &ConnectorConfig, body: &[u8]) -> Result<Option<Event>, StatusCode> {
    let json: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let form = if json.is_none() { form_pairs(body) } else { vec![] };
    if json.is_none() && form.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let f = |p: &str| field(json.as_ref(), &form, p);
    if let Some(w) = &c.when_field {
        if !f(w).is_some_and(|v| c.when_in.contains(&v)) {
            return Ok(None);
        }
    }
    let origin = match (&c.origin, &c.origin_field) {
        (Some(o), _) => o.clone(),
        (None, Some(of)) => f(of).ok_or(StatusCode::BAD_REQUEST)?,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let member_ref = c.member_ref_field.as_deref().map(|p| f(p).ok_or(StatusCode::BAD_REQUEST)).transpose()?;
    let member_phone = c.member_phone_field.as_deref().map(|p| f(p).ok_or(StatusCode::BAD_REQUEST)).transpose()?;
    Ok(Some(Event { member_ref, member_phone, origin, channel: c.channel.expect("checked at load") }))
}

#[derive(serde::Serialize, Deserialize)]
pub struct HookResp {
    /// True when the contact was recorded for at least one enrolled member.
    pub recorded: bool,
}

pub(crate) async fn hook(
    State(s): State<AppState>,
    Path(name): Path<String>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<HookResp>, StatusCode> {
    let conn = s.lock().connectors.get(&name).cloned().ok_or(StatusCode::NOT_FOUND)?;
    let who = format!("hook:{name}");
    let event = match &conn {
        Connector::Twilio { secret, url, per_minute, account } => {
            let params = form_pairs(&body);
            if !twilio_valid(secret, url, &h, &params) {
                return Err(refuse_unknown_as(&mut s.lock(), Scope::Contacts, "webhook_signature_invalid"));
            }
            if let Some(want) = account {
                let got = params.iter().find(|(k, _)| k == "AccountSid").map(|(_, v)| v.as_str());
                if got != Some(want.as_str()) {
                    security_event(&s.lock(), "webhook_wrong_account", &who, Scope::Contacts, StatusCode::UNAUTHORIZED);
                    log(&s, &who, Scope::Contacts, None, StatusCode::UNAUTHORIZED);
                    return Err(StatusCode::UNAUTHORIZED);
                }
            }
            {
                let mut g = s.lock();
                let t = (g.clock)();
                let b = g.buckets.entry(who.clone()).or_insert(Bucket { minute: t / 60, used: 0 });
                if b.minute != t / 60 {
                    *b = Bucket { minute: t / 60, used: 0 };
                }
                b.used += 1;
                if b.used > *per_minute {
                    drop(g);
                    log(&s, &who, Scope::Contacts, None, StatusCode::TOO_MANY_REQUESTS);
                    return Err(StatusCode::TOO_MANY_REQUESTS);
                }
            }
            twilio_event(&params)
        }
        Connector::Generic(c) => {
            let system = crate::authorize(&s, &h, Scope::Contacts)?;
            if Some(&system) != c.system.as_ref() {
                log(&s, &system, Scope::Contacts, None, StatusCode::FORBIDDEN);
                return Err(StatusCode::FORBIDDEN);
            }
            generic_event(c, &body).inspect_err(|e| log(&s, &who, Scope::Contacts, None, *e))?
        }
    };
    let Some(e) = event else {
        log(&s, &who, Scope::Contacts, None, StatusCode::OK);
        return Ok(Json(HookResp { recorded: false }));
    };
    let refs: Vec<String> = match (e.member_ref, e.member_phone) {
        (Some(r), _) => vec![r],
        (None, Some(p)) => match phone_digits(&p) {
            Some(d) => {
                let g = s.lock();
                g.phones.get(&phone_key(&g.lookup_key, &d)).cloned().unwrap_or_default()
            }
            None => vec![],
        },
        _ => vec![],
    };
    let mut recorded = false;
    {
        let mut g = s.lock();
        for r in &refs {
            recorded |= record_contact(&mut g, &who, r, e.channel, &e.origin, None);
        }
    }
    if refs.is_empty() {
        log(&s, &who, Scope::Contacts, None, StatusCode::OK);
    }
    for r in &refs {
        log(&s, &who, Scope::Contacts, Some(r), StatusCode::OK);
    }
    Ok(Json(HookResp { recorded }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    /// The vectors in Twilio's own validator tests (twilio-python,
    /// tests/unit/test_request_validator.py): token 12345.
    #[test]
    fn twilio_published_vectors() {
        let url = "https://mycompany.com/myapp.php?foo=1&bar=2";
        let p = pairs(&[
            ("CallSid", "CA1234567890ABCDE"),
            ("Digits", "1234"),
            ("From", "+14158675309"),
            ("To", "+18005551212"),
            ("Caller", "+14158675309"),
        ]);
        assert_eq!(twilio_signature(b"12345", url, &p, false), "RSOYDt4T1cUTdK1PDd93/VVr8B8=");
        let dup = pairs(&[
            ("Sid", "CA123"),
            ("SidAccount", "AC123"),
            ("Digits", "5678"),
            ("Digits", "1234"),
            ("Digits", "1234"),
        ]);
        assert_eq!(twilio_signature(b"12345", url, &dup, false), "IK+Dwps556ElfBT0I3Rgjkr1wJU=");
        assert_ne!(twilio_signature(b"12345", url, &p, true), twilio_signature(b"12345", url, &p, false));
        // HMAC-SHA256 over the same data, computed with Python's hmac module from the same
        // construction that reproduces Twilio's published SHA1 value above (twilio-python's own
        // SHA256 test computes its expected value the same way)
        assert_eq!(twilio_signature(b"12345", url, &p, true), "033hgUJA9M/hXIZsYjwkerEP/DBm35nEri5FhCYjA5s=");
    }

    /// The signature settings header as Twilio's validator reads it (twilio-python
    /// `get_signature_algorithm` tests): any order, spaces around the parts and the `=`, and
    /// SHA1 when the algorithm is missing or empty.
    #[test]
    fn twilio_signature_settings_header() {
        let wants = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-twilio-webhooks-signature-settings", v.parse().unwrap());
            wants_sha256(&h)
        };
        assert!(wants("key=webhooks_sharedkey_1,algorithm=HMAC_SHA256"));
        assert!(wants(" key=k , algorithm = HMAC_SHA256 "));
        assert!(!wants("algorithm=HMAC_SHA1,key=k"));
        for v in ["", "key=k", "key=k,algorithm="] {
            assert!(!wants(v), "{v}");
        }
        assert!(!wants_sha256(&HeaderMap::new()));
    }

    #[test]
    fn forms_ports_and_numbers() {
        assert_eq!(
            form_pairs(b"To=%2B18005551212&Body=hi+there&x=%zz"),
            pairs(&[("To", "+18005551212"), ("Body", "hi there"), ("x", "%zz")])
        );
        assert_eq!(url_variants("https://a.example/h"), vec!["https://a.example/h", "https://a.example:443/h"]);
        assert_eq!(url_variants("https://a.example:443/h"), vec!["https://a.example:443/h", "https://a.example/h"]);
        assert_eq!(phone_digits("(800) 555-0142").as_deref(), Some("18005550142"));
        assert_eq!(phone_digits("+1 800 555 0142").as_deref(), Some("18005550142"));
        assert_eq!(phone_digits("+44 20 7946 0958").as_deref(), Some("442079460958"));
        assert_eq!(phone_digits("12345"), None);
    }

    #[test]
    fn which_twilio_events_are_contacts() {
        let call = |status: &str, dir: &str| {
            twilio_event(&pairs(&[
                ("CallSid", "CA1"),
                ("CallStatus", status),
                ("Direction", dir),
                ("To", "+1"),
                ("From", "+2"),
            ]))
        };
        assert!(call("initiated", "outbound-api").is_some());
        assert!(call("ringing", "outbound-dial").is_some());
        assert!(call("completed", "outbound-api").is_none());
        assert!(call("ringing", "inbound").is_none());
        let sms = |status: &str| {
            twilio_event(&pairs(&[("MessageSid", "SM1"), ("MessageStatus", status), ("To", "+1"), ("From", "+2")]))
        };
        assert!(matches!(sms("sent").map(|e| e.channel), Some(Channel::Sms)));
        assert!(sms("delivered").is_none());
        assert!(twilio_event(&pairs(&[("Foo", "bar")])).is_none());
    }
}
