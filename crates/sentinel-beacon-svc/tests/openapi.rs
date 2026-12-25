//! The OpenAPI contract (`openapi.json`) against the running service: the same routes, and
//! every response (success and each declared error) matches the documented schema.
//! A small schema checker is used so the contract needs no extra dependency.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_beacon_svc::{router, AppState, Scope, System};
use sentinel_core::demo;
use sentinel_trust::sig::KeyPair;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn spec() -> Value {
    serde_json::from_str(include_str!("../openapi.json")).expect("openapi.json parses")
}

fn clock() -> u64 {
    demo::T0 + 9 * 60
}

fn resolve<'a>(spec: &'a Value, s: &'a Value) -> &'a Value {
    match s.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let path = r.strip_prefix("#/").expect("local ref");
            let mut v = spec;
            for part in path.split('/') {
                v = &v[part];
            }
            assert!(!v.is_null(), "unresolved {r}");
            resolve(spec, v)
        }
        None => s,
    }
}

/// Check `v` against schema `s`; errors name the JSON path.
fn check(spec: &Value, s: &Value, v: &Value, at: &str, errs: &mut Vec<String>) {
    let s = resolve(spec, s);
    if let Some(all) = s.get("allOf").and_then(Value::as_array) {
        for sub in all {
            check(spec, sub, v, at, errs);
        }
    }
    if let Some(c) = s.get("const") {
        if c != v {
            errs.push(format!("{at}: expected {c}, got {v}"));
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        if !e.contains(v) {
            errs.push(format!("{at}: {v} not in {e:?}"));
        }
    }
    // a type list such as ["string", "null"] allows null
    let t = match s.get("type") {
        Some(Value::String(t)) => t.as_str(),
        Some(Value::Array(ts)) => {
            if v.is_null() && ts.iter().any(|x| x == "null") {
                return;
            }
            match ts.iter().filter_map(Value::as_str).find(|x| *x != "null") {
                Some(t) => t,
                None => return,
            }
        }
        _ => return,
    };
    match t {
        "object" => {
            let Some(o) = v.as_object() else {
                errs.push(format!("{at}: not an object"));
                return;
            };
            let props = s.get("properties").and_then(Value::as_object);
            for r in s.get("required").and_then(Value::as_array).into_iter().flatten() {
                if !o.contains_key(r.as_str().unwrap()) {
                    errs.push(format!("{at}: missing required {r}"));
                }
            }
            for (k, val) in o {
                match props.and_then(|p| p.get(k)) {
                    Some(ps) => check(spec, ps, val, &format!("{at}.{k}"), errs),
                    None => match s.get("additionalProperties") {
                        Some(Value::Bool(false)) => errs.push(format!("{at}: undocumented field {k}")),
                        Some(ap) if ap.is_object() => check(spec, ap, val, &format!("{at}.{k}"), errs),
                        _ => {}
                    },
                }
            }
        }
        "string" => {
            let Some(x) = v.as_str() else {
                errs.push(format!("{at}: not a string"));
                return;
            };
            let n = x.chars().count() as u64;
            if s.get("minLength").and_then(Value::as_u64).is_some_and(|m| n < m) {
                errs.push(format!("{at}: shorter than minLength"));
            }
            if s.get("maxLength").and_then(Value::as_u64).is_some_and(|m| n > m) {
                errs.push(format!("{at}: longer than maxLength"));
            }
            if let Some(p) = s.get("pattern").and_then(Value::as_str) {
                match p {
                    "^[0-9a-f]*$" => {
                        if !x.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                            errs.push(format!("{at}: not lower-case hex"));
                        }
                    }
                    "^[0-9]{6}$" => {
                        if x.len() != 6 || !x.bytes().all(|b| b.is_ascii_digit()) {
                            errs.push(format!("{at}: not six digits"));
                        }
                    }
                    other => panic!("the checker does not know the pattern {other}"),
                }
            }
        }
        "integer" => match v.as_u64().or_else(|| v.as_i64().map(|i| i as u64)) {
            Some(i) if s.get("minimum").and_then(Value::as_u64).is_some_and(|m| i < m) => {
                errs.push(format!("{at}: below minimum"))
            }
            Some(_) if v.is_i64() || v.is_u64() => {}
            _ => errs.push(format!("{at}: not an integer")),
        },
        "boolean" => {
            if !v.is_boolean() {
                errs.push(format!("{at}: not a boolean"));
            }
        }
        "null" => {
            if !v.is_null() {
                errs.push(format!("{at}: not null"));
            }
        }
        // the member alerts feed returns a list; every item is checked against `items`
        "array" => match v.as_array() {
            Some(list) => {
                let items = s.get("items").expect("an array schema needs items");
                for (i, x) in list.iter().enumerate() {
                    check(spec, items, x, &format!("{at}[{i}]"), errs);
                }
            }
            None => errs.push(format!("{at}: not an array")),
        },
        other => panic!("checker does not know type {other}"),
    }
}

fn assert_matches(spec: &Value, schema: &Value, v: &Value, what: &str) {
    let mut errs = vec![];
    check(spec, schema, v, "$", &mut errs);
    assert!(errs.is_empty(), "{what} does not match the contract: {errs:?}\nvalue: {v}");
}

/// The routes the router serves, read from its source so a new route without a contract fails.
fn served_routes() -> BTreeSet<(String, String)> {
    let src = include_str!("../src/lib.rs");
    let mut out = BTreeSet::new();
    // rustfmt may wrap a long `.route(` call, so read the path and handler across line breaks
    for (i, _) in src.match_indices(".route(") {
        let rest = src[i + ".route(".len()..].trim_start();
        let Some(rest) = rest.strip_prefix('"') else { continue };
        let path = &rest[..rest.find('"').unwrap()];
        let call = &rest[..rest.find("))").unwrap_or(rest.len())];
        let method = if call.contains("get(") { "get" } else { "post" };
        out.insert((method.to_string(), path.to_string()));
    }
    out
}

fn documented_routes(spec: &Value) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (path, ops) in spec["paths"].as_object().unwrap() {
        for m in ops.as_object().unwrap().keys() {
            out.insert((m.clone(), path.clone()));
        }
    }
    out
}

struct Api {
    app: axum::Router,
    spec: Value,
}

impl Api {
    /// Call an operation; check the status is declared for it and the body matches.
    async fn call(&self, method: &str, path: &str, key: Option<&str>, body: Value, want: StatusCode) -> Value {
        // the contract's path for this URL: exact, or with `{param}` segments
        let paths = self.spec["paths"].as_object().unwrap();
        let documented = if paths.contains_key(path) {
            path.to_string()
        } else {
            let segs: Vec<&str> = path.split('/').collect();
            paths
                .keys()
                .find(|p| {
                    let ps: Vec<&str> = p.split('/').collect();
                    ps.len() == segs.len() && ps.iter().zip(&segs).all(|(a, b)| a == b || a.starts_with('{'))
                })
                .cloned()
                .unwrap_or_default()
        };
        let op = &self.spec["paths"][documented.as_str()][method.to_lowercase()];
        assert!(op.is_object(), "{method} {path} is not in the contract");
        if method == "POST" && want != StatusCode::UNAUTHORIZED && want != StatusCode::BAD_REQUEST {
            let schema = &op["requestBody"]["content"]["application/json"]["schema"];
            assert_matches(&self.spec, schema, &body, &format!("request to {path}"));
        }
        let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
        if let Some(k) = key {
            r = r.header("authorization", format!("Bearer {k}"));
        }
        let req = r.body(if method == "GET" { Body::empty() } else { Body::from(body.to_string()) }).unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(status, want, "{method} {path}");
        let declared = resolve(&self.spec, &op["responses"][status.as_str()]);
        assert!(declared.is_object(), "{method} {path} returned {status}, which the contract does not declare");
        match declared.get("content") {
            Some(c) if c.get("application/json").is_some() => {
                let v: Value = serde_json::from_slice(&bytes).expect("JSON body");
                assert_matches(&self.spec, &c["application/json"]["schema"], &v, &format!("{method} {path} {status}"));
                v
            }
            Some(c) => {
                let v = Value::String(String::from_utf8(bytes.to_vec()).unwrap());
                assert_matches(&self.spec, &c["text/plain"]["schema"], &v, &format!("{method} {path} {status}"));
                v
            }
            None => {
                assert!(bytes.is_empty(), "{method} {path} {status}: the contract says no body");
                Value::Null
            }
        }
    }
}

fn key_hash(k: &str) -> String {
    hex::encode(sentinel_trust::sha256(k))
}

#[test]
fn contract_lists_exactly_the_served_routes() {
    let spec = spec();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(documented_routes(&spec), served_routes(), "routes in openapi.json and src/lib.rs differ");
    // every operation has an id, and every secured one declares 401, 403 and 429
    for (path, ops) in spec["paths"].as_object().unwrap() {
        for (m, op) in ops.as_object().unwrap() {
            assert!(op["operationId"].is_string(), "{m} {path} has no operationId");
            if op.get("security").is_none() {
                for code in ["401", "403", "429"] {
                    assert!(op["responses"][code].is_object(), "{m} {path} does not declare {code}");
                }
            }
        }
    }
}

#[tokio::test]
async fn every_response_matches_the_contract() {
    let f = demo::fixture(demo::T0);
    let key = KeyPair::from_secret_hex(&f.harbor_key.secret_hex_dev_only()).unwrap();
    let svc = AppState::new("harbor-financial", key, "unused", clock).with_systems(vec![
        System {
            name: "desk".into(),
            key_sha256: key_hash("desk-key"),
            scopes: vec![Scope::Enroll, Scope::Unenroll],
            per_minute: 600,
        },
        System {
            name: "dialer".into(),
            key_sha256: key_hash("dialer-key"),
            scopes: vec![Scope::Contacts, Scope::Pass],
            per_minute: 600,
        },
        System { name: "slow".into(), key_sha256: key_hash("slow-key"), scopes: vec![Scope::Contacts], per_minute: 1 },
        System {
            name: "agent".into(),
            key_sha256: key_hash("agent-key"),
            scopes: vec![Scope::SafeCode],
            per_minute: 600,
        },
        System {
            name: "fraud".into(),
            key_sha256: key_hash("fraud-key"),
            scopes: vec![Scope::Alerts],
            per_minute: 600,
        },
        System { name: "siem".into(), key_sha256: key_hash("siem-key"), scopes: vec![Scope::Report], per_minute: 600 },
        System {
            name: "fraud-engine".into(),
            key_sha256: key_hash("signal-key"),
            scopes: vec![Scope::Signal],
            per_minute: 600,
        },
        System {
            name: "verify".into(),
            key_sha256: key_hash("verify-key"),
            scopes: vec![Scope::MemberVerify],
            per_minute: 600,
        },
    ]);
    let api = Api { app: router(svc), spec: spec() };
    let ok = StatusCode::OK;

    api.call("GET", "/healthz", None, json!(null), ok).await;

    // enrollment
    let e = api.call("POST", "/v1/enroll", Some("desk-key"), json!({"customer_ref": "m-001"}), ok).await;
    assert_eq!(e["institution"], "harbor-financial");
    api.call("POST", "/v1/enroll", Some("desk-key"), json!({"customer_ref": ""}), StatusCode::BAD_REQUEST).await;
    api.call("POST", "/v1/enroll", Some("desk-key"), json!({"nope": 1}), StatusCode::BAD_REQUEST).await;
    api.call("POST", "/v1/enroll", Some("wrong"), json!({"customer_ref": "m-002"}), StatusCode::UNAUTHORIZED).await;
    api.call("POST", "/v1/enroll", Some("dialer-key"), json!({"customer_ref": "m-002"}), StatusCode::FORBIDDEN).await;

    // contacts and passes
    let c = api
        .call(
            "POST",
            "/v1/contacts",
            Some("dialer-key"),
            json!({"customer_ref": "m-001", "channel": "call", "origin": "+18005550100"}),
            ok,
        )
        .await;
    assert_eq!(c["recorded"], true);
    let c = api
        .call(
            "POST",
            "/v1/contacts",
            Some("dialer-key"),
            json!({"customer_ref": "m-404", "channel": "sms", "origin": "+18005550100"}),
            ok,
        )
        .await;
    assert_eq!(c["recorded"], false);
    api.call(
        "POST",
        "/v1/contacts",
        Some("dialer-key"),
        json!({"customer_ref": "m-001", "channel": "fax", "origin": "x"}),
        StatusCode::BAD_REQUEST,
    )
    .await;
    api.call("POST", "/v1/pass", Some("dialer-key"), json!({"customer_ref": "m-001", "channel": "email"}), ok).await;
    api.call("POST", "/v1/pass", Some("dialer-key"), json!({"address": "member@example.com", "channel": "email"}), ok)
        .await;
    api.call(
        "POST",
        "/v1/pass",
        Some("dialer-key"),
        json!({"customer_ref": "m-404", "channel": "email"}),
        StatusCode::NOT_FOUND,
    )
    .await;
    api.call("POST", "/v1/pass", Some("dialer-key"), json!({"channel": "email"}), StatusCode::BAD_REQUEST).await;

    // rate limit: the second call in the same minute
    let body = json!({"customer_ref": "m-001", "channel": "call", "origin": "+18005550100"});
    api.call("POST", "/v1/contacts", Some("slow-key"), body.clone(), ok).await;
    api.call("POST", "/v1/contacts", Some("slow-key"), body, StatusCode::TOO_MANY_REQUESTS).await;

    // the public beacon, with the recorded contact in it
    let b = api.call("GET", "/v1/beacon", None, json!(null), ok).await;
    assert!(!b["body"]["fingerprints"].as_str().unwrap().is_empty());

    // branding: Sentinel by K6 Labs unless the tenant's configuration turns white label on
    let br = api.call("GET", "/v1/branding", None, json!(null), ok).await;
    assert_eq!((br["white_label"].as_bool(), br["display_name"].as_str()), (Some(false), Some("Sentinel by K6 Labs")));

    // member alerts: proved with the member's secret, read by the fraud desk
    let (_, secret) = sentinel_beacon_svc::parse_enrollment_uri(e["enrollment_uri"].as_str().unwrap()).unwrap();
    let ask =
        |kind| serde_json::to_value(sentinel_core::ask::make(&secret, "harbor-financial", kind, clock())).unwrap();
    let r = api.call("POST", "/v1/ask", None, ask(sentinel_core::ask::AskKind::IsThisYou), ok).await;
    assert_eq!(r["received"], true);
    let forged = serde_json::to_value(sentinel_core::ask::make(
        &[1; 32],
        "harbor-financial",
        sentinel_core::ask::AskKind::ThinkScammed,
        clock(),
    ))
    .unwrap();
    api.call("POST", "/v1/ask", None, forged, StatusCode::FORBIDDEN).await;
    api.call("POST", "/v1/ask", None, json!({"nope": 1}), StatusCode::BAD_REQUEST).await;
    let feed = api.call("GET", "/v1/alerts", Some("fraud-key"), json!(null), ok).await;
    assert_eq!(feed["alerts"][0]["customer_ref"], "m-001");
    api.call("GET", "/v1/alerts", Some("dialer-key"), json!(null), StatusCode::FORBIDDEN).await;
    api.call("GET", "/v1/alerts", Some("wrong"), json!(null), StatusCode::UNAUTHORIZED).await;

    // aggregate export for the institution's SIEM
    let rep = api.call("GET", "/v1/report", Some("siem-key"), json!(null), ok).await;
    assert_eq!(rep["institution"], "harbor-financial");
    api.call("GET", "/v1/report", Some("fraud-key"), json!(null), StatusCode::FORBIDDEN).await;
    api.call("GET", "/v1/report", Some("wrong"), json!(null), StatusCode::UNAUTHORIZED).await;

    // two-way safe code for an agent on a live call
    let sc = api.call("POST", "/v1/safe-code", Some("agent-key"), json!({"customer_ref": "m-001"}), ok).await;
    assert_eq!(sc["code"].as_str().map(str::len), Some(6));
    api.call("POST", "/v1/safe-code", Some("agent-key"), json!({"customer_ref": "m-404"}), StatusCode::NOT_FOUND).await;
    api.call("POST", "/v1/safe-code", Some("dialer-key"), json!({"customer_ref": "m-001"}), StatusCode::FORBIDDEN)
        .await;
    api.call("POST", "/v1/safe-code", Some("agent-key"), json!({"nope": 1}), StatusCode::BAD_REQUEST).await;

    // caller verification: device key, challenge, answer, result
    use sentinel_core::member_verify as mv;
    let dev = KeyPair::generate();
    let reg = serde_json::to_value(mv::register(&secret, "harbor-financial", &dev.public, true, clock())).unwrap();
    let k = api.call("POST", "/v1/member-key", None, reg, ok).await;
    assert_eq!(k["registered"], true);
    let stranger =
        serde_json::to_value(mv::register(&[2; 32], "harbor-financial", &dev.public, true, clock())).unwrap();
    api.call("POST", "/v1/member-key", None, stranger, StatusCode::FORBIDDEN).await;
    api.call("POST", "/v1/member-key", None, json!({"nope": 1}), StatusCode::BAD_REQUEST).await;
    let c = api.call("POST", "/v1/member-verify", Some("verify-key"), json!({"customer_ref": "m-001"}), ok).await;
    assert_eq!(c["status"], "pending");
    let code = c["code"].as_str().unwrap().to_string();
    let path = format!("/v1/member-verify/{}", c["id"].as_str().unwrap());
    api.call("GET", &path, Some("verify-key"), json!(null), ok).await;
    let ans =
        serde_json::to_value(mv::answer(&secret, &dev, "harbor-financial", &code, mv::Decision::Approve, clock()))
            .unwrap();
    let r = api.call("POST", "/v1/member-verify/answer", None, ans, ok).await;
    assert_eq!(r["received"], true);
    let done = api.call("GET", &path, Some("verify-key"), json!(null), ok).await;
    assert_eq!((done["status"].as_str(), done["reason"].as_str()), (Some("not-verified"), Some("device-too-new")));
    let none =
        serde_json::to_value(mv::answer(&secret, &dev, "harbor-financial", "000000", mv::Decision::Approve, clock()))
            .unwrap();
    let st = if code == "000000" { ok } else { StatusCode::NOT_FOUND };
    api.call("POST", "/v1/member-verify/answer", None, none, st).await;
    let forged =
        serde_json::to_value(mv::answer(&[2; 32], &dev, "harbor-financial", &code, mv::Decision::Approve, clock()))
            .unwrap();
    api.call("POST", "/v1/member-verify/answer", None, forged, StatusCode::FORBIDDEN).await;
    api.call("POST", "/v1/member-verify/answer", None, json!({"nope": 1}), StatusCode::BAD_REQUEST).await;
    api.call("GET", "/v1/member-verify/00", Some("verify-key"), json!(null), StatusCode::NOT_FOUND).await;
    api.call("GET", &path, Some("dialer-key"), json!(null), StatusCode::FORBIDDEN).await;
    api.call("GET", &path, Some("wrong"), json!(null), StatusCode::UNAUTHORIZED).await;
    api.call("POST", "/v1/member-verify", Some("verify-key"), json!({"customer_ref": "m-404"}), StatusCode::NOT_FOUND)
        .await;
    api.call("POST", "/v1/member-verify", Some("verify-key"), json!({"nope": 1}), StatusCode::BAD_REQUEST).await;

    // Sentinel Signal for the fraud engine
    let nonce = "00112233445566778899aabbccddeeff";
    let tracker = sentinel_core::signal::Tracker::default();
    let sig = serde_json::to_value(
        sentinel_core::signal::make(&secret, "harbor-financial", nonce, &tracker, clock()).unwrap(),
    )
    .unwrap();
    let r = api
        .call(
            "POST",
            "/v1/signal/check",
            Some("signal-key"),
            json!({"customer_ref": "m-001", "request_nonce": nonce, "signal": sig}),
            ok,
        )
        .await;
    assert_eq!(r["level"], "none");
    let again = api
        .call(
            "POST",
            "/v1/signal/check",
            Some("signal-key"),
            json!({"customer_ref": "m-001", "request_nonce": nonce, "signal": sig}),
            ok,
        )
        .await;
    assert_eq!((again["level"].as_str(), again["refusal"].as_str()), (Some("unknown"), Some("replayed")));
    let missing = api
        .call(
            "POST",
            "/v1/signal/check",
            Some("signal-key"),
            json!({"customer_ref": "m-001", "request_nonce": nonce}),
            ok,
        )
        .await;
    assert_eq!((missing["level"].as_str(), missing["refusal"].as_str()), (Some("unknown"), Some("missing")));
    let other = api
        .call(
            "POST",
            "/v1/signal/check",
            Some("signal-key"),
            json!({"customer_ref": "m-001", "request_nonce": "ffeeddccbbaa99887766554433221100", "signal": sig}),
            ok,
        )
        .await;
    assert_eq!(other["refusal"], "wrong-request");
    api.call(
        "POST",
        "/v1/signal/check",
        Some("verify-key"),
        json!({"customer_ref": "m-001", "request_nonce": nonce}),
        StatusCode::FORBIDDEN,
    )
    .await;
    api.call("POST", "/v1/signal/check", Some("signal-key"), json!({"nope": 1}), StatusCode::BAD_REQUEST).await;

    // unenroll
    let u = api.call("POST", "/v1/unenroll", Some("desk-key"), json!({"customer_ref": "m-001"}), ok).await;
    assert_eq!(u["removed"], true);
    let u = api.call("POST", "/v1/unenroll", Some("desk-key"), json!({"customer_ref": "m-001"}), ok).await;
    assert_eq!(u["removed"], false);
}
