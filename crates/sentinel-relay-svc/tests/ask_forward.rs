//! Member alerts through the Sentinel service: `POST /v1/ask/{institution}` is forwarded to
//! the institution's service next to its beacon, unchanged, with the institution's answer
//! passed back. Nothing identifying is added on the way.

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
async fn alerts_reach_the_institution_unchanged_and_its_answer_comes_back() {
    // the institution's service: answers 200 to a good alert and 403 to anything else
    let got: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(vec![]));
    let g = got.clone();
    let inst = axum::Router::new().route(
        "/v1/ask",
        axum::routing::post(move |h: axum::http::HeaderMap, body: String| {
            let g = g.clone();
            async move {
                let fwd = h.get("x-forwarded-for").map(|v| v.to_str().unwrap_or("").to_string()).unwrap_or_default();
                g.lock().unwrap().push((body.clone(), fwd));
                if body.contains("\"good\"") {
                    (StatusCode::OK, "{\"received\":true}").into_response_parts()
                } else {
                    (StatusCode::FORBIDDEN, "").into_response_parts()
                }
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, inst).await.unwrap() });

    let mut sources = std::collections::HashMap::new();
    sources.insert("harbor-financial".to_string(), format!("http://{addr}/v1/beacon"));
    sources.insert("odd-bank".to_string(), format!("http://{addr}/feed.json"));
    let app = sentinel_relay_svc::with_beacon_proxy(router(Relay::new(clock)), sources);
    let post = |path: &str, body: &str| {
        Request::post(path).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()
    };
    let call = |req: Request<Body>| {
        let app = app.clone();
        async move {
            let r = app.oneshot(req).await.unwrap();
            let st = r.status();
            (st, String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned())
        }
    };

    let (st, body) = call(post("/v1/ask/harbor-financial", "{\"kind\":\"good\"}")).await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "{\"received\":true}"));
    assert_eq!(call(post("/v1/ask/harbor-financial", "{\"kind\":\"bad\"}")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(post("/v1/ask/no-such-bank", "{}")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(post("/v1/ask/odd-bank", "{}")).await.0, StatusCode::NOT_FOUND, "no ask address known");
    assert_eq!(call(post("/v1/ask/harbor-financial", "not json")).await.0, StatusCode::BAD_REQUEST);
    let big = format!("{{\"x\":\"{}\"}}", "a".repeat(8000));
    assert_eq!(call(post("/v1/ask/harbor-financial", &big)).await.0, StatusCode::PAYLOAD_TOO_LARGE);

    let seen = got.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "only well-formed alerts are forwarded");
    assert_eq!(seen[0].0, "{\"kind\":\"good\"}", "forwarded unchanged");
    assert!(seen.iter().all(|(_, fwd)| fwd.is_empty()), "no client address added");
}

trait Parts {
    fn into_response_parts(self) -> axum::response::Response;
}
impl Parts for (StatusCode, &'static str) {
    fn into_response_parts(self) -> axum::response::Response {
        axum::response::IntoResponse::into_response(self)
    }
}
