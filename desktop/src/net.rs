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
/// The flag says whether it was kept from earlier (and so may be out of date).
fn keys(oblivious: &str) -> Result<(Vec<u8>, bool), String> {
    if let Some((o, k)) = KEYS.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        if o == oblivious {
            return Ok((k, true));
        }
    }
    let k = read(
        agent().get(&format!("{oblivious}/ohttp-keys")).call().map_err(|e| format!("oblivious relay: {e}"))?,
        4096,
    )?;
    *KEYS.lock().unwrap_or_else(|e| e.into_inner()) = Some((oblivious.to_string(), k.clone()));
    Ok((k, false))
}

fn forget_keys() {
    *KEYS.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        let mut retried = false;
        loop {
            let (k, kept) = keys(o)?;
            let req = ObliviousRequest::new(
                k,
                method.into(),
                path.into(),
                if body.is_some() { "application/json".into() } else { String::new() },
                auth.map(|a| format!("Bearer {a}")).unwrap_or_default(),
                body.unwrap_or("").as_bytes().to_vec(),
            )
            .map_err(|e| e.to_string())?;
            match agent()
                .post(&format!("{o}/"))
                .set("content-type", "message/ohttp-req")
                .send_bytes(&req.encapsulated())
            {
                Ok(r) => {
                    let resp = req.open(read(r, 2 * 1024 * 1024)?).map_err(|e| e.to_string())?;
                    return Ok((resp.status, String::from_utf8_lossy(&resp.body).into_owned()));
                }
                // The gateway could not open the request, so it was never acted on: its key
                // has changed since ours was fetched (docs/OPERATIONS.md, Backups). Fetch the
                // key again and send once more.
                Err(ureq::Error::Status(400, _)) if kept && !retried => {
                    forget_keys();
                    retried = true;
                }
                Err(e) => return Err(format!("oblivious relay: {e}")),
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_oblivious::Gateway;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    type Shared = Arc<Mutex<Gateway>>;

    /// A relay and gateway in one: GET /ohttp-keys gives `published`'s key; POST / opens the
    /// request with `opener` (400 if it cannot, as the real gateway does) and answers with
    /// the path it saw. Either key can be swapped while running; POSTs are counted.
    fn fake_relay(published: Shared, opener: Shared, posts: Arc<AtomicUsize>) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let mut rd = BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                rd.read_line(&mut line).unwrap();
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    rd.read_line(&mut h).unwrap();
                    if h.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; len];
                rd.read_exact(&mut body).unwrap();
                let (status, out) = if line.starts_with("GET /ohttp-keys") {
                    (200, published.lock().unwrap().key_config().to_vec())
                } else {
                    posts.fetch_add(1, Ordering::SeqCst);
                    match opener.lock().unwrap().open(&body) {
                        Ok((inner, reply)) => (200, reply(200, "text/plain", inner.path.as_bytes()).unwrap()),
                        Err(_) => (400, vec![]),
                    }
                };
                write!(
                    c,
                    "HTTP/1.1 {status} X
content-length: {}
connection: close

",
                    out.len()
                )
                .unwrap();
                c.write_all(&out).unwrap();
            }
        });
        addr
    }

    fn gw(seed: u8) -> Gateway {
        Gateway::from_seed(1, &[seed; 32]).unwrap()
    }

    #[test]
    fn a_changed_gateway_key_is_fetched_again_once() {
        // the service restarts with a new key (gateway.seed lost or rotated): the next request
        // fails once, the key is fetched again, and the request goes through
        let g = Arc::new(Mutex::new(gw(1)));
        let posts = Arc::new(AtomicUsize::new(0));
        let route = Route { service: None, oblivious: Some(fake_relay(g.clone(), g.clone(), posts.clone())) };
        assert_eq!(call(&route, "GET", "/v1/registry", None, None).unwrap(), (200, "/v1/registry".into()));
        *g.lock().unwrap() = gw(2);
        assert_eq!(call(&route, "GET", "/v1/intel/shops", None, None).unwrap(), (200, "/v1/intel/shops".into()));
        assert_eq!(posts.load(Ordering::SeqCst), 3, "one request, then one refused and one retried");

        // a gateway that can never open what it is sent fails after one retry, no loop
        let published = Arc::new(Mutex::new(gw(3)));
        let opener = Arc::new(Mutex::new(gw(4)));
        let posts = Arc::new(AtomicUsize::new(0));
        let route = Route { service: None, oblivious: Some(fake_relay(published, opener, posts.clone())) };
        assert!(call(&route, "GET", "/v1/a", None, None).is_err());
        assert_eq!(posts.load(Ordering::SeqCst), 1, "a freshly fetched key is not retried");
        assert!(call(&route, "GET", "/v1/b", None, None).is_err());
        assert_eq!(posts.load(Ordering::SeqCst), 3, "a kept key is retried exactly once");
    }
}
