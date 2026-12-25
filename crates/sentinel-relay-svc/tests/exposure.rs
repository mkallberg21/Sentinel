//! Change order 3: the email and phone breach check through the service. Only six hash
//! characters reach the service; the answer is padded to a fixed size; the match is local.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sentinel_relay_svc::{with_exposure_ranges, EXPOSURE_RANGE_LINES};
use sentinel_shield::exposure::{full_hash, ExposureQuery, Kind};
use tower::ServiceExt;

#[global_allocator]
static A: sentinel_erasure::DomainAllocator = sentinel_erasure::DomainAllocator;

async fn get(app: &axum::Router, path: &str) -> (StatusCode, String) {
    let r = app.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap();
    let st = r.status();
    (st, String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned())
}

#[tokio::test]
async fn exposure_range_is_padded_and_matched_on_the_device() {
    // test data: one breached email (3 breaches) and one breached phone number (1)
    let file = format!(
        "{}:3\n{}:1\nnot a line\n",
        full_hash(Kind::Email, "alex@example.com").unwrap(),
        full_hash(Kind::Phone, "+1 202 555 0123").unwrap()
    );
    let app = with_exposure_ranges(axum::Router::new(), &file);

    let q = ExposureQuery::new(Kind::Email, "Alex@Example.com").unwrap();
    let (st, body) = get(&app, &format!("/v1/exposure/range/{}", q.prefix)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.lines().count(), EXPOSURE_RANGE_LINES);
    assert_eq!(q.breaches(&body), 3);

    let p = ExposureQuery::new(Kind::Phone, "(202) 555-0123").unwrap();
    let (_, body) = get(&app, &format!("/v1/exposure/range/{}", p.prefix)).await;
    assert_eq!(p.breaches(&body), 1);

    // control: an address not in the data gets the same-size answer and no match
    let c = ExposureQuery::new(Kind::Email, "sam@example.com").unwrap();
    let (_, body) = get(&app, &format!("/v1/exposure/range/{}", c.prefix)).await;
    assert_eq!(body.lines().count(), EXPOSURE_RANGE_LINES);
    assert_eq!(c.breaches(&body), 0);

    // only a six-character upper-case hex prefix is accepted
    for bad in ["ABCDE", "ABCDEF0", "abcdef", "ZZZZZZ"] {
        assert_eq!(get(&app, &format!("/v1/exposure/range/{bad}")).await.0, StatusCode::BAD_REQUEST, "{bad}");
    }
}
