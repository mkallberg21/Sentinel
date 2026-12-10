//! Requests to the Sentinel service: directly, or through the oblivious relay when one is
//! set (RFC 9458), so the service never sees this computer's address.

use sentinel_ffi::ObliviousRequest;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

/// Where requests go: the service, and optionally the oblivious relay in front of it.
/// Passed in (not read here) so callers holding the settings lock cannot deadlock.
#[derive(Clone, Debug, Default)]
pub struct Route {
    pub service: Option<String>,
    pub oblivious: Option<String>,
}

static KEYS: Mutex<Option<(String, Vec<u8>)>> = Mutex::new(None);

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(15)).build()
}

fn read(r: ureq::Response, cap: u64) -> Result<Vec<u8>, String> {
    let mut b = vec![];
    r.into_reader().take(cap).read_to_end(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// The gateway's public key, fetched through the oblivious relay and kept for the session.
fn keys(oblivious: &str) -> Result<Vec<u8>, String> {
    if let Some((o, k)) = KEYS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        if o == oblivious {
            return Ok(k);
        }
    }
    let k = read(
        agent().get(&format!("{oblivious}/ohttp-keys")).call().map_err(|e| format!("oblivious relay: {e}"))?,
        4096,
    )?;
    *KEYS.lock().unwrap_or_else(|e| e.into_inner()) = Some((oblivious.to_string(), k.clone()));
    Ok(k)
}

/// One request to `path` on the service. Returns the status and body.
pub fn call(
    route: &Route,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    if let Some(o) = &route.oblivious {
        let k = keys(o)?;
        let req = ObliviousRequest::new(
            k,
            method.into(),
            path.into(),
            if body.is_some() { "application/json".into() } else { String::new() },
            auth.map(|a| format!("Bearer {a}")).unwrap_or_default(),
            body.unwrap_or("").as_bytes().to_vec(),
        )
        .map_err(|e| e.to_string())?;
        let r = agent()
            .post(&format!("{o}/"))
            .set("content-type", "message/ohttp-req")
            .send_bytes(&req.encapsulated())
            .map_err(|e| format!("oblivious relay: {e}"))?;
        let resp = req.open(read(r, 2 * 1024 * 1024)?).map_err(|e| e.to_string())?;
        return Ok((resp.status, String::from_utf8_lossy(&resp.body).into_owned()));
    }
    let base = route.service.clone().ok_or("no relay address set")?;
    let url = format!("{base}{path}");
    let mut r = match method {
        "GET" => agent().get(&url),
        _ => agent().post(&url).set("content-type", "application/json"),
    };
    if let Some(a) = auth {
        r = r.set("authorization", &format!("Bearer {a}"));
    }
    let resp = match body {
        Some(b) => r.send_string(b),
        None => r.call(),
    };
    match resp {
        Ok(r) => {
            let s = r.status();
            Ok((s, String::from_utf8_lossy(&read(r, 2 * 1024 * 1024)?).into_owned()))
        }
        Err(ureq::Error::Status(s, r)) => Ok((s, r.into_string().unwrap_or_default())),
        Err(e) => Err(format!("relay: {e}")),
    }
}

/// As [`call`], failing on any status outside 200..300.
pub fn ok(route: &Route, method: &str, path: &str, auth: Option<&str>, body: Option<&str>) -> Result<String, String> {
    let (s, b) = call(route, method, path, auth, body)?;
    if (200..300).contains(&s) {
        Ok(b)
    } else {
        Err(format!("the service answered {s}"))
    }
}
