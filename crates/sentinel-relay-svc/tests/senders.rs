//! The verified-sender network end to end (docs/SENDER-NETWORK.md): a utility that is not a
//! bank enrolls itself, proves its domain and number, is exported into a signed registry
//! release, and on a phone its spoofed texts are NOT CONFIRMED while its own signed mail is
//! verified. Lookalikes, young domains, name collisions and lost domains are not listed.

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_core::{Mode, Sentinel};
use sentinel_relay_svc::senders::{with_senders, Providers, Senders, MIN_DOMAIN_AGE_SECS};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::pass::{RecipientBinding, SenderPass};
use sentinel_trust::registry::{Institution, RegistryBody, SignedRegistry, FORMAT};
use sentinel_trust::sig::KeyPair;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use tower::ServiceExt;

const NOW: u64 = 1_796_000_000;
const OPERATOR: &str = "operator-token";
const STARTER: &str = include_str!("../../../registry/us-starter.json");

/// What each domain serves at the well-known path, and the codes "texted" to numbers.
static SERVED: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
static TEXTED: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
/// The tests share the fakes above, so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clock() -> u64 {
    NOW
}
fn fetch(d: &str) -> Option<String> {
    SERVED.lock().unwrap().as_ref()?.get(d).cloned()
}
fn text(n: &str, code: &str) -> bool {
    TEXTED.lock().unwrap().get_or_insert_with(HashMap::new).insert(n.to_string(), code.to_string());
    true
}
fn rdap(d: &str) -> Option<u64> {
    // the lookalike was registered last week; everything else years ago
    Some(if d.contains("lakeshore-power-billing") { NOW - 7 * 86_400 } else { NOW - 6 * 365 * 86_400 })
}
fn lei(l: &str) -> Option<String> {
    (l == "5493001KJTIIGC8Y1R12").then(|| "Lakeshore Power and Light Company".to_string())
}

fn listed() -> Vec<Institution> {
    let v: Value = serde_json::from_str(STARTER).unwrap();
    v["institutions"].as_array().unwrap().iter().map(|i| serde_json::from_value(i.clone()).unwrap()).collect()
}

fn app() -> axum::Router {
    let p = Providers { fetch_well_known: fetch, send_code: text, rdap, lei_name: lei, clock };
    with_senders(axum::Router::new(), Senders::new(p, listed(), OPERATOR, [9; 32]))
}

async fn call(app: &axum::Router, method: &str, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut r = Request::builder().method(method).uri(path).header("content-type", "application/json");
    if let Some(t) = token {
        r = r.header("authorization", format!("Bearer {t}"));
    }
    let body = if body.is_null() { Body::empty() } else { Body::from(body.to_string()) };
    let resp = app.clone().oneshot(r.body(body).unwrap()).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn check(v: &Value, name: &str) -> String {
    v["checks"].as_array().unwrap().iter().find(|c| c["check"] == name).unwrap()["result"].as_str().unwrap().to_string()
}

/// Apply, serve the domain token, prove every number. Returns (id, token, last view).
async fn onboard(app: &axum::Router, application: Value, serve: bool) -> (String, String, Value) {
    let (st, a) = call(app, "POST", "/v1/senders", None, application).await;
    assert_eq!(st, StatusCode::OK, "{a}");
    let (id, tok) = (a["id"].as_str().unwrap().to_string(), a["applicant_token"].as_str().unwrap().to_string());
    assert_eq!(a["view"]["tier"], 0);
    if serve {
        let mut s = SERVED.lock().unwrap();
        for (d, t) in a["view"]["domain_tokens"].as_object().unwrap() {
            s.get_or_insert_with(HashMap::new).insert(d.clone(), format!("# Sentinel\n{}\n", t.as_str().unwrap()));
        }
    }
    let (_, v) = call(app, "POST", &format!("/v1/senders/{id}/check-domains"), Some(&tok), Value::Null).await;
    let (st, sent) = call(app, "POST", &format!("/v1/senders/{id}/send-codes"), Some(&tok), Value::Null).await;
    assert_eq!(st, StatusCode::OK);
    let mut last = v;
    for n in sent["sent"].as_array().unwrap() {
        let n = n.as_str().unwrap();
        let code = TEXTED.lock().unwrap().as_ref().unwrap()[n].clone();
        // one wrong try first
        let wrong = if code == "000000" { "111111" } else { "000000" };
        let (st, _) = call(
            app,
            "POST",
            &format!("/v1/senders/{id}/prove-number"),
            Some(&tok),
            json!({"number": n, "code": wrong}),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, v) = call(
            app,
            "POST",
            &format!("/v1/senders/{id}/prove-number"),
            Some(&tok),
            json!({"number": n, "code": code}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        last = v;
    }
    (id, tok, last)
}

fn lakeshore(pass_key: &KeyPair) -> Value {
    json!({
        "legal_name": "Lakeshore Power and Light Company",
        "display_name": "Lakeshore Power",
        "aliases": ["Lakeshore Electric"],
        "kind": "utility",
        "domains": ["lakeshorepower.example"],
        "numbers": ["+1 555 0150"],
        "safe_route": {"phone": "+1 555 0150", "url": "https://lakeshorepower.example/contact"},
        "pass_keys": [pass_key.public],
        "lei": "5493001KJTIIGC8Y1R12",
        "contact_email": "it@lakeshorepower.example"
    })
}

#[tokio::test]
async fn a_utility_enrolls_itself_and_its_spoofs_are_not_confirmed() {
    let _s = SERIAL.lock().await;
    let app = app();
    let pass_key = KeyPair::generate();
    let started = std::time::Instant::now();
    let (id, tok, v) = onboard(&app, lakeshore(&pass_key), true).await;
    assert_eq!((v["tier"].as_u64(), v["listed"].as_bool()), (Some(2), Some(true)), "{v}");
    for c in ["domains-proven", "numbers-proven", "domain-age", "safe-route-on-domain", "name-collision", "identity"] {
        assert_eq!(check(&v, c), "pass", "{c}");
    }
    let (st, _) = call(&app, "GET", &format!("/v1/senders/{id}"), Some("not-the-token"), Value::Null).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, mine) = call(&app, "GET", &format!("/v1/senders/{id}"), Some(&tok), Value::Null).await;
    assert_eq!((st, mine["tier"].as_u64()), (StatusCode::OK, Some(2)));

    // the operator exports it and signs a registry release with it
    let (st, _) = call(&app, "GET", "/v1/senders/export", Some(&tok), Value::Null).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "applicants cannot export");
    let (st, ex) = call(&app, "GET", "/v1/senders/export", Some(OPERATOR), Value::Null).await;
    assert_eq!(st, StatusCode::OK);
    let entries: Vec<Institution> = serde_json::from_value(ex["institutions"].clone()).unwrap();
    assert_eq!(entries.len(), 1);
    let utility = entries[0].clone();
    assert_eq!((utility.name.as_str(), utility.kind.as_str()), ("Lakeshore Power", "utility"));
    let elapsed = started.elapsed();
    eprintln!(
        "self-serve onboarding, machine time: {} ms (DNS, web server and the operator's own steps are on top)",
        elapsed.as_millis()
    );

    let root = HybridKeyPair::generate();
    let mut institutions = listed();
    institutions.push(utility.clone());
    let reg = SignedRegistry::sign(
        &root,
        RegistryBody {
            format: FORMAT,
            serial: 1,
            issued_at: NOW - 60,
            expires_at: NOW + 86_400,
            institutions,
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![],
            emergency_keys: vec![],
            remote_access: vec![],
        },
    );
    let mut phone = Sentinel::new(root.public(), &reg, NOW, Mode::Balanced).unwrap();
    let receive = |s: &mut Sentinel, item: Value| {
        serde_json::to_value(s.receive(serde_json::to_vec(&item).unwrap(), NOW).unwrap()).unwrap()
    };

    // spoofed texts using its name: not confirmed, with the safe route from the registry
    for body in [
        "Lakeshore Power: your service will be disconnected today. Pay now at https://lakeshore-pay.example",
        "Lakeshore Power: final notice, call 555-0199 to avoid disconnection",
        "LAKESHORE ELECTRIC: we owe you a refund, reply with your card number",
    ] {
        let o = receive(&mut phone, json!({"channel": "sms", "from": "+1 555 0199", "body": body}));
        assert_eq!(o["institution"], "Lakeshore Power", "{body}: {o}");
        assert_ne!(o["tier"], "proven", "{body}");
        assert_ne!(o["decision"], "deliver-verified", "{body}");
        assert_ne!(o["decision"], "deliver", "{body}: {o}");
        assert_eq!(o["safe_route"]["phone"], "+1 555 0150");
    }
    // its own mail with a Sender Pass bound to the recipient's address: verified
    let pass = SenderPass::issue(&pass_key, &utility.id, &RecipientBinding::Address("pat@example.com"), "email", NOW);
    let o = receive(
        &mut phone,
        json!({"channel": "email", "from": "billing@lakeshorepower.example", "to": "pat@example.com",
               "body": "Lakeshore Power: your December statement is ready.", "evidence": {"sender_pass": pass}}),
    );
    assert_eq!((o["tier"].as_str(), o["decision"].as_str()), (Some("proven"), Some("deliver-verified")), "{o}");
    // a friend mentioning it is not a claim that needs proof
    let o = receive(
        &mut phone,
        json!({"channel": "sms", "from": "+1 555 0123", "body": "power is out at lakeshore, bring candles"}),
    );
    assert_ne!(o["decision"], "warn", "{o}");

    // metrics for the operator
    let (_, m) = call(&app, "GET", "/v1/network/metrics", Some(OPERATOR), Value::Null).await;
    assert_eq!((m["listed"].as_u64(), m["listed_by_kind"]["utility"].as_u64()), (Some(1), Some(1)), "{m}");
    assert!(m["median_secs_to_listed"].as_u64().unwrap() < 86_400);
}

#[tokio::test]
async fn lookalikes_collisions_and_lost_domains_are_not_listed() {
    let _s = SERIAL.lock().await;
    let app = app();
    // a lookalike domain registered last week, with the utility's name
    let (_, _, v) = onboard(
        &app,
        json!({"legal_name": "LSP Billing LLC", "display_name": "Lakeshore Power Billing", "kind": "utility",
               "domains": ["lakeshore-power-billing.example"], "numbers": ["+1 555 0177"],
               "safe_route": {"phone": "+1 555 0177", "url": "https://lakeshore-power-billing.example"},
               "contact_email": "x@lakeshore-power-billing.example"}),
        true,
    )
    .await;
    assert_eq!(
        (v["tier"].as_u64(), check(&v, "domain-age"), check(&v, "identity")),
        (Some(1), "fail".into(), "pending".into())
    );

    // a real-looking company using a bank's name: collision, even after identity review
    let (id, _, _) = onboard(
        &app,
        json!({"legal_name": "Chase Energy Partners LLC", "display_name": "Chase Energy", "kind": "utility",
               "domains": ["chase-energy.example"], "numbers": ["+1 555 0188"],
               "safe_route": {"phone": "+1 555 0188", "url": "https://chase-energy.example"},
               "contact_email": "ops@chase-energy.example"}),
        true,
    )
    .await;
    let (st, v) =
        call(&app, "POST", &format!("/v1/senders/{id}/review"), Some(OPERATOR), json!({"identity": true})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!((v["tier"].as_u64(), check(&v, "name-collision")), (Some(1), "fail".into()), "{v}");

    // domain never proven: tier 0
    let (_, _, v) = onboard(
        &app,
        json!({"legal_name": "Northside Water Co", "display_name": "Northside Water", "kind": "utility",
               "domains": ["northsidewater.example"], "numbers": ["+1 555 0166"],
               "safe_route": {"phone": "+1 555 0166", "url": "https://northsidewater.example"},
               "contact_email": "it@northsidewater.example"}),
        false,
    )
    .await;
    assert_eq!((v["tier"].as_u64(), check(&v, "domains-proven")), (Some(0), "fail".into()));

    // a listed sender that stops serving its proof drops out of the next export
    let (id, _, v) = onboard(&app, lakeshore(&KeyPair::generate()), true).await;
    assert_eq!(v["listed"], true);
    SERVED.lock().unwrap().as_mut().unwrap().remove("lakeshorepower.example");
    let (_, ex) = call(&app, "GET", "/v1/senders/export", Some(OPERATOR), Value::Null).await;
    assert!(ex["institutions"].as_array().unwrap().iter().all(|i| i["name"] != "Lakeshore Power"), "{ex}");
    assert_eq!(ex["left_out"][&id], "domain-lost");
    // and the operator can suspend for abuse
    let (st, v) =
        call(&app, "POST", &format!("/v1/senders/{id}/suspend"), Some(OPERATOR), json!({"reason": "abuse-reports"}))
            .await;
    assert_eq!(
        (st, v["listed"].as_bool(), v["suspended"].as_str()),
        (StatusCode::OK, Some(false), Some("abuse-reports"))
    );

    // malformed applications are refused
    for bad in [
        json!({"legal_name": "", "display_name": "X", "kind": "utility", "domains": ["x.example"], "safe_route": {"phone": "+1 555 0100", "url": "https://x.example"}, "contact_email": "a@x.example"}),
        json!({"legal_name": "X", "display_name": "X", "kind": "Utility", "domains": ["x.example"], "safe_route": {"phone": "+1 555 0100", "url": "https://x.example"}, "contact_email": "a@x.example"}),
        json!({"legal_name": "X", "display_name": "X", "kind": "utility", "domains": ["X.example"], "safe_route": {"phone": "+1 555 0100", "url": "https://x.example"}, "contact_email": "a@x.example"}),
        json!({"legal_name": "X", "display_name": "X", "kind": "utility", "domains": ["x.example"], "safe_route": {"phone": "+1 555 0100", "url": "http://x.example"}, "contact_email": "a@x.example"}),
        // an IP address literal is not a domain (F-27: the service fetches from it)
        json!({"legal_name": "X", "display_name": "X", "kind": "utility", "domains": ["10.0.0.5"], "safe_route": {"phone": "+1 555 0100", "url": "https://x.example"}, "contact_email": "a@x.example"}),
        json!({"legal_name": "X", "display_name": "X", "kind": "utility", "domains": ["169.254.169.254"], "safe_route": {"phone": "+1 555 0100", "url": "https://x.example"}, "contact_email": "a@x.example"}),
    ] {
        assert_eq!(call(&app, "POST", "/v1/senders", None, bad.clone()).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
    let _ = MIN_DOMAIN_AGE_SECS;
}

/// F-27: the domain check fetches from a name the applicant chose. Names that resolve to the
/// service's own network are never connected to; public addresses are.
#[test]
fn domain_proof_fetches_only_from_public_addresses() {
    use sentinel_relay_svc::senders::{is_public, public_only};
    use std::net::IpAddr;
    for private in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "192.0.0.8",
        "198.18.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "64:ff9b::a00:1",
        "2001:db8::1",
    ] {
        assert!(!is_public(private.parse::<IpAddr>().unwrap()), "{private} must not count as public");
    }
    for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"] {
        assert!(is_public(public.parse::<IpAddr>().unwrap()), "{public} is public");
    }
    // the resolver ureq connects with: loopback names and literals give no address at all
    for netloc in ["localhost:443", "127.0.0.1:443", "[::1]:443", "10.0.0.5:443"] {
        assert!(public_only(netloc).is_err(), "{netloc}");
    }
    assert!(sentinel_relay_svc::senders::fetch_well_known("localhost").is_none());
}
