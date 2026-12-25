//! Desktop subscriptions end to end against a fake Stripe on a real port (docs/BILLING.md):
//! checkout, the signed webhook, the token the app checks offline, renewal, a failed
//! payment, cancellation, and what the service stores.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use sentinel_core::subscription::{claim_hash, new_claim_secret, SignedSubscription, Status, GRACE_SECS};
use sentinel_relay_svc::billing::{with_billing, Billing, BillingConfig};
use sentinel_trust::hybrid::HybridKeyPair;
use sentinel_trust::registry::{RegistryBody, SignedRegistry, FORMAT};
use sentinel_trust::sig::KeyPair;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

const T0: u64 = 1_800_000_000;
static NOW: AtomicU64 = AtomicU64::new(T0);
fn now() -> u64 {
    NOW.load(Ordering::SeqCst)
}
const SECRET: &str = "whsec_test_secret";

#[derive(Default)]
struct Fake {
    /// subscription id to (status, period end, price)
    subs: BTreeMap<String, (String, u64, String)>,
    checkout_forms: Vec<String>,
    gets: u32,
}
type Shared = Arc<Mutex<Fake>>;

async fn fake_stripe(fake: Shared) -> String {
    async fn checkout(State(f): State<Shared>, body: String) -> Json<serde_json::Value> {
        f.lock().unwrap().checkout_forms.push(body);
        Json(serde_json::json!({"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1"}))
    }
    async fn sub(State(f): State<Shared>, Path(id): Path<String>) -> Json<serde_json::Value> {
        let mut f = f.lock().unwrap();
        f.gets += 1;
        let (status, end, price) = f.subs.get(&id).cloned().unwrap();
        // the current API shape: the period end lives on each item
        Json(serde_json::json!({
            "id": id, "object": "subscription", "customer": "cus_test_1", "status": status,
            "items": {"data": [{"current_period_end": end, "price": {"id": price}}]}
        }))
    }
    async fn portal(body: String) -> Json<serde_json::Value> {
        assert!(body.contains("customer=cus_test_1"), "{body}");
        Json(serde_json::json!({"url": "https://billing.stripe.com/p/session/test_1"}))
    }
    let app = Router::new()
        .route("/v1/checkout/sessions", post(checkout))
        .route("/v1/subscriptions/{id}", get(sub))
        .route("/v1/billing_portal/sessions", post(portal))
        .with_state(fake);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

fn sig_header(body: &str, t: u64, secret: &str) -> String {
    // Stripe's scheme: HMAC-SHA-256 over "{t}.{body}"
    let m = sentinel_trust::hmac256_plain(secret.as_bytes(), format!("{t}.{body}").as_bytes());
    format!("t={t},v1={}", m.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

async fn call(app: &Router, path: &str, body: String, headers: &[(&str, String)]) -> (StatusCode, serde_json::Value) {
    let mut r = Request::post(path).header("content-type", "application/json");
    for (k, v) in headers {
        r = r.header(*k, v);
    }
    let resp = app.clone().oneshot(r.body(Body::from(body)).unwrap()).await.unwrap();
    let st = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null))
}

async fn event(app: &Router, id: &str, kind: &str, object: serde_json::Value) -> StatusCode {
    let body = serde_json::json!({"id": id, "object": "event", "type": kind, "data": {"object": object}}).to_string();
    call(app, "/v1/stripe/webhook", body.clone(), &[("stripe-signature", sig_header(&body, now(), SECRET))]).await.0
}

#[tokio::test]
async fn desktop_subscription_end_to_end() {
    let fake: Shared = Arc::default();
    let base = fake_stripe(fake.clone()).await;
    let billing_key = Arc::new(KeyPair::generate());
    let dir = std::env::temp_dir().join(format!("sentinel-billing-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("billing.json");
    let cfg = BillingConfig {
        api_key: "rk_test_x".into(),
        webhook_secret: SECRET.into(),
        prices: BTreeMap::from([("sentinel-monthly".into(), "price_monthly".into())]),
        success_url: "https://example.com/ok".into(),
        cancel_url: "https://example.com/back".into(),
        stripe_base: base,
        key: billing_key.clone(),
        state_file: Some(state.clone()),
        clock: now,
    };
    let app = with_billing(Router::new(), Billing::new(cfg.clone()));
    let root = HybridKeyPair::generate();
    let reg = SignedRegistry::sign(
        &root,
        RegistryBody {
            format: FORMAT,
            serial: 1,
            issued_at: T0 - 10,
            expires_at: T0 + 400 * 86_400,
            institutions: vec![],
            revoked: vec![],
            advisory_keys: vec![],
            min_app_versions: vec![],
            billing_keys: vec![billing_key.public.clone()],
            emergency_keys: vec![],
            remote_access: vec![],
        },
    )
    .verify(&root.public(), T0, None)
    .unwrap();

    // 1. the app makes a claim secret and starts checkout with its hash
    let secret = new_claim_secret();
    let hash = claim_hash(&secret);
    let (st, v) = call(
        &app,
        "/v1/billing/checkout",
        serde_json::json!({"plan": "sentinel-monthly", "claim_hash": hash}).to_string(),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(v["url"].as_str().unwrap().starts_with("https://checkout.stripe.com/"));
    let form = fake.lock().unwrap().checkout_forms[0].clone();
    assert!(form.contains("mode=subscription") && form.contains(&format!("client_reference_id={hash}")), "{form}");
    assert!(!form.contains(&secret), "the secret never reaches Stripe");
    assert!(!form.contains("payment_method_types"), "payment methods come from the Dashboard");
    // unknown plan, malformed hash
    assert_eq!(
        call(&app, "/v1/billing/checkout", serde_json::json!({"plan": "gold", "claim_hash": hash}).to_string(), &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            "/v1/billing/checkout",
            serde_json::json!({"plan": "sentinel-monthly", "claim_hash": "x"}).to_string(),
            &[]
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // before payment: nothing to claim
    let claim = serde_json::json!({ "claim_secret": secret }).to_string();
    assert_eq!(call(&app, "/v1/billing/token", claim.clone(), &[]).await.0, StatusCode::NOT_FOUND);

    // 2. Stripe reports the paid checkout
    fake.lock().unwrap().subs.insert("sub_test_1".into(), ("active".into(), T0 + 30 * 86_400, "price_monthly".into()));
    let session = serde_json::json!({"object": "checkout.session", "mode": "subscription", "payment_status": "paid",
        "client_reference_id": hash, "subscription": "sub_test_1", "customer_details": {"email": "payer@example.com"}});
    assert_eq!(event(&app, "evt_1", "checkout.session.completed", session.clone()).await, StatusCode::OK);

    // forged, stale and replayed deliveries
    let body = serde_json::json!({"id": "evt_x", "type": "checkout.session.completed", "data": {"object": session}})
        .to_string();
    let forged = sig_header(&body, now(), "whsec_wrong");
    assert_eq!(
        call(&app, "/v1/stripe/webhook", body.clone(), &[("stripe-signature", forged)]).await.0,
        StatusCode::BAD_REQUEST
    );
    let stale = sig_header(&body, now() - 3600, SECRET);
    assert_eq!(call(&app, "/v1/stripe/webhook", body, &[("stripe-signature", stale)]).await.0, StatusCode::BAD_REQUEST);
    let gets = fake.lock().unwrap().gets;
    assert_eq!(event(&app, "evt_1", "checkout.session.completed", serde_json::json!({})).await, StatusCode::OK);
    assert_eq!(fake.lock().unwrap().gets, gets, "a redelivered event does no work");

    // 3. the app exchanges its secret for a token and checks it offline
    let (st, v) = call(&app, "/v1/billing/token", claim.clone(), &[]).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let tok: SignedSubscription = serde_json::from_value(v).unwrap();
    assert_eq!(
        tok.verify(&reg, now()),
        Ok(Status::Active { plan: "sentinel-monthly".into(), until: T0 + 30 * 86_400 + GRACE_SECS })
    );
    // someone else's secret
    let other = serde_json::json!({ "claim_secret": new_claim_secret() }).to_string();
    assert_eq!(call(&app, "/v1/billing/token", other, &[]).await.0, StatusCode::NOT_FOUND);
    // manage or cancel
    let (st, v) = call(&app, "/v1/billing/portal", claim.clone(), &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(v["url"].as_str().unwrap().starts_with("https://billing.stripe.com/"));

    // 4. renewal: the next invoice is paid (current API shape: subscription under `parent`)
    NOW.store(T0 + 31 * 86_400, Ordering::SeqCst);
    fake.lock().unwrap().subs.insert("sub_test_1".into(), ("active".into(), T0 + 61 * 86_400, "price_monthly".into()));
    let inv =
        serde_json::json!({"object": "invoice", "parent": {"subscription_details": {"subscription": "sub_test_1"}}});
    assert_eq!(event(&app, "evt_2", "invoice.paid", inv.clone()).await, StatusCode::OK);
    let (_, v) = call(&app, "/v1/billing/token", claim.clone(), &[]).await;
    let tok: SignedSubscription = serde_json::from_value(v).unwrap();
    assert_eq!(tok.body.expires_at, T0 + 61 * 86_400 + GRACE_SECS);

    // 5. a failed renewal: Stripe retries (past_due); the app keeps working through the grace period
    NOW.store(T0 + 61 * 86_400 + 3600, Ordering::SeqCst);
    fake.lock()
        .unwrap()
        .subs
        .insert("sub_test_1".into(), ("past_due".into(), T0 + 61 * 86_400, "price_monthly".into()));
    assert_eq!(event(&app, "evt_3", "invoice.payment_failed", inv).await, StatusCode::OK);
    assert_eq!(call(&app, "/v1/billing/token", claim.clone(), &[]).await.0, StatusCode::OK);
    NOW.store(T0 + 61 * 86_400 + GRACE_SECS, Ordering::SeqCst);
    assert_eq!(call(&app, "/v1/billing/token", claim.clone(), &[]).await.0, StatusCode::PAYMENT_REQUIRED, "grace over");

    // 6. cancelled
    fake.lock()
        .unwrap()
        .subs
        .insert("sub_test_1".into(), ("canceled".into(), T0 + 61 * 86_400, "price_monthly".into()));
    let s = serde_json::json!({"id": "sub_test_1", "object": "subscription"});
    assert_eq!(event(&app, "evt_4", "customer.subscription.deleted", s).await, StatusCode::OK);
    let (st, v) = call(&app, "/v1/billing/token", claim.clone(), &[]).await;
    assert_eq!((st, v["status"].as_str()), (StatusCode::PAYMENT_REQUIRED, Some("canceled")));

    // 7. what the service keeps: ids, status, period end, plan; no email, no secret
    let saved = std::fs::read_to_string(&state).unwrap();
    assert!(saved.contains(&hash) && saved.contains("sub_test_1"));
    assert!(!saved.contains("payer@example.com") && !saved.contains(&secret), "{saved}");
    // and it survives a restart
    let again = Billing::new(cfg);
    assert_eq!(again.subscription_for(&hash).unwrap().status, "canceled");
    let _ = std::fs::remove_dir_all(&dir);
}
