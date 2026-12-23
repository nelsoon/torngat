//! The two sides of the API, each served by a router of its own (#571): what one serves, the other
//! does not know.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use torngat_apiserver::routes::{self, Side};
use torngat_apiserver::{router, testing};
use tower::ServiceExt;

/// The answer to a request without a body, by the administrator or by a caller without a key.
async fn call(app: &Router, method: &Method, uri: &str, key: bool) -> (StatusCode, Bytes) {
    let caller = if key {
        testing::admin()
    } else {
        testing::proved(None)
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .extension(caller)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes())
}

/// Every route, asked of the router of each side: a route of the other side is answered as a path
/// that does not exist, once the caller's key was checked. A side knows its own, as the router of
/// both does: a method that no route takes is refused as such there. (A route's own answer can not
/// say it: a missing object is answered as an unknown path is.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_side_answers_the_other_s_routes_as_unknown_paths() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let state = testing::state(&store, dir.path());
    let both = router(state.clone());
    let sides = [Side::Tenant, Side::Platform];
    let apps = sides.map(|side| (side, testing::router_of(side, state.clone())));
    let unknown = call(&both, &Method::GET, "/v1/nothing", true).await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    let mut seen = [0, 0];
    for r in routes::table().routes() {
        let (method, uri) = (r.verb.method(), r.path.replace(['{', '}'], ""));
        let known = call(&both, &Method::TRACE, &uri, true).await;
        assert_eq!(known.0, StatusCode::METHOD_NOT_ALLOWED, "{r:?}");
        for (i, (side, app)) in apps.iter().enumerate() {
            let probe = call(app, &Method::TRACE, &uri, true).await;
            if r.sides().contains(side) {
                seen[i] += 1;
                assert_eq!(probe, known, "{side:?} {r:?}");
            } else {
                assert_eq!(probe, unknown, "{side:?} {r:?}");
                let answer = call(app, &method, &uri, true).await;
                assert_eq!(answer, unknown, "{side:?} {r:?}");
            }
            let (status, _) = call(app, &method, &uri, false).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{side:?} {r:?}");
        }
    }
    // The version, the roles and one role are counted twice.
    assert_eq!(seen[0] + seen[1], routes::table().routes().len() + 3);
    assert!(seen.iter().all(|n| *n > 25), "{seen:?}");
    store.shutdown().await.unwrap();
}
