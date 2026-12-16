//! Caller verification through the Sentinel service: the phone's key registration and its
//! answer are forwarded to the institution's service next to its beacon, unchanged, and the
//! institution's answer comes back. Unknown institutions are 404, non-JSON bodies 400.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_relay_svc::{router, Relay};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

fn clock() -> u64 {
    1_796_000_000
}

#[tokio::test(flavor = "multi_thread")]
async fn key_registrations_and_answers_reach_the_institution_unchanged() {
    let got: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(vec![]));
    let route = |path: &'static str, got: Arc<Mutex<Vec<(String, String)>>>| {
        axum::routing::post(move |body: String| {
            let got = got.clone();
            async move {
                got.lock().unwrap().push((path.to_string(), body));
                (StatusCode::OK, "{\"received\":true}")
            }
        })
    };
    let inst = axum::Router::new()
        .route("/v1/member-key", route("/v1/member-key", got.clone()))
        .route("/v1/member-verify/answer", route("/v1/member-verify/answer", got.clone()));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, inst).await.unwrap() });

    let mut sources = std::collections::HashMap::new();
    sources.insert("harbor-financial".to_string(), format!("http://{addr}/v1/beacon"));
    let app = sentinel_relay_svc::with_beacon_proxy(router(Relay::new(clock)), sources);
    let call = |path: &str, body: &str| {
        let app = app.clone();
        let req =
            Request::post(path).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap();
        async move {
            let r = app.oneshot(req).await.unwrap();
            let st = r.status();
            (st, String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned())
        }
    };
    let (st, b) = call("/v1/member-key/harbor-financial", "{\"key\":1}").await;
    assert_eq!((st, b.as_str()), (StatusCode::OK, "{\"received\":true}"));
    let (st, _) = call("/v1/member-verify/answer/harbor-financial", "{\"answer\":2}").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        *got.lock().unwrap(),
        vec![
            ("/v1/member-key".to_string(), "{\"key\":1}".to_string()),
            ("/v1/member-verify/answer".to_string(), "{\"answer\":2}".to_string()),
        ]
    );
    assert_eq!(call("/v1/member-key/unknown-bank", "{}").await.0, StatusCode::NOT_FOUND);
    assert_eq!(call("/v1/member-verify/answer/harbor-financial", "not json").await.0, StatusCode::BAD_REQUEST);
}
