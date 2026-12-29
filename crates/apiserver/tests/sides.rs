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

/// The answer to a request with an empty `spec`, by the administrator or by a caller without a key.
async fn call(app: &Router, method: &Method, uri: &str, key: bool) -> (StatusCode, Bytes) {
    send(app, method, uri, key, r#"{"spec": {}}"#.into()).await
}

async fn send(
    app: &Router,
    method: &Method,
    uri: &str,
    key: bool,
    body: String,
) -> (StatusCode, Bytes) {
    let caller = if key {
        testing::admin()
    } else {
        testing::proved(None)
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .extension(caller)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    (status, resp.into_body().collect().await.unwrap().to_bytes())
}

/// Every route, asked of the router of each side: a route of the other side is answered as a path
/// that does not exist, once the caller's key was checked. A side knows its own, as the router of
/// both does: a method that no route takes is refused as such there. (A route's own answer can not
/// say it: a missing object is answered as an unknown path is.) What is in an organization is asked
/// of each side in one that it serves (#553).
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
        let method = r.verb.method();
        for (i, (side, app)) in apps.iter().enumerate() {
            let org = match side {
                Side::Tenant => "org",
                Side::Platform => "system",
            };
            let uri = r.path.replace("{org}", org).replace(['{', '}'], "");
            let known = call(&both, &Method::TRACE, &uri, true).await;
            assert_eq!(known.0, StatusCode::METHOD_NOT_ALLOWED, "{r:?}");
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
    // The version, the roles, and what is in an organization, are counted twice.
    let table = routes::table();
    let shared = table.routes().iter().filter(|r| r.sides().len() == 2);
    assert_eq!(seen[0] + seen[1], table.routes().len() + shared.count());
    assert!(seen.iter().all(|n| *n > 25), "{seen:?}");
    store.shutdown().await.unwrap();
}

/// #553: the operators' side serves the platform's own organization, and answers every other one, a
/// name that does not decode too, as a path that does not exist, whatever the method and also where
/// the organization is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operators_side_serves_the_platform_organization_and_no_other() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    torngat_apiserver::ensure_platform_organization(&store)
        .await
        .unwrap();
    testing::write_project(&store, "acme", "web").await;
    let app = testing::router_of(Side::Platform, testing::state(&store, dir.path()));
    let unknown = call(&app, &Method::GET, "/v1/nothing", true).await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    let table = routes::table();
    let routes = table.routes().iter();
    for r in routes.filter(|r| r.path.starts_with("/v1/orgs/{org}")) {
        for org in ["acme", "nobody-s", "system2", "SYSTEM", "%ff", "system%2fx"] {
            let uri = r.path.replace("{org}", org).replace("{project}", "web");
            let uri = uri.replace(['{', '}'], "");
            for method in [r.verb.method(), Method::TRACE] {
                let answer = call(&app, &method, &uri, true).await;
                assert_eq!(answer, unknown, "{method} {uri}");
            }
        }
    }
    let projects = "/v1/orgs/system/projects";
    let made = format!("{projects}?project_id=tools");
    for (method, uri) in [
        (Method::GET, "/v1/orgs/system"),
        (Method::GET, "/v1/orgs/%73ystem"),
        (Method::POST, made.as_str()),
        (Method::GET, projects),
        (Method::GET, "/v1/orgs/system/projects/tools/instances"),
    ] {
        let (status, body) = call(&app, &method, uri, true).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body:?}");
    }
    store.shutdown().await.unwrap();
}

/// #559: the operators' side makes folders in the platform's own organization, one in another, moves one
/// and a project, and deletes them, within the lists of what its program may write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operators_side_makes_and_deletes_folders_of_the_platform_organization() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    torngat_apiserver::ensure_platform_organization(&store)
        .await
        .unwrap();
    let app = testing::router_of(Side::Platform, testing::state(&store, dir.path()));
    let folders = "/v1/orgs/system/folders";
    let mut made = Vec::new();
    for (folder, uri) in [
        ("tools", format!("{folders}?folder_id=tools")),
        ("ci", format!("{folders}?folder_id=ci&parent=tools")),
    ] {
        let (status, body) = call(&app, &Method::POST, &uri, true).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body:?}");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let uid = v["metadata"]["uid"].as_str().unwrap().to_owned();
        made.push(format!("{folders}/{folder}?uid={uid}"));
    }
    let project = "/v1/orgs/system/projects?project_id=web&parent=ci";
    let (status, body) = call(&app, &Method::POST, project, true).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    for (of, parent) in [
        ("folders/ci", None),
        ("projects/web", Some("tools")),
        ("projects/web", None),
    ] {
        let uri = format!("/v1/orgs/system/{of}:move");
        let to = serde_json::json!({ "parent": parent });
        let (status, body) = send(&app, &Method::POST, &uri, true, to.to_string()).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body:?}");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["spec"]["parent"], to["parent"], "{uri}");
    }
    for uri in made.iter().rev() {
        let (status, body) = call(&app, &Method::DELETE, uri, true).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body:?}");
    }
    let tree = torngat_store::Key::new("tenancy", ["orgs", "system", "tree"]).unwrap();
    assert!(store.get(&tree).await.unwrap().is_none());
    store.shutdown().await.unwrap();
}

/// #553: an operation is found on the side that serves its organization, and is not there on the
/// other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_of_the_platform_organization_is_found_on_the_operators_side_only() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let state = testing::state(&store, dir.path());
    let sides = [Side::Tenant, Side::Platform];
    let apps = sides.map(|side| (side, testing::router_of(side, state.clone())));
    torngat_apiserver::ensure_platform_organization(&store)
        .await
        .unwrap();
    testing::write_project(&store, "acme", "web").await;
    let web = "/v1/orgs/system/projects?project_id=web";
    let made = call(&apps[1].1, &Method::POST, web, true).await;
    assert_eq!(made.0, StatusCode::OK, "{made:?}");
    for (org, of) in [("acme", Side::Tenant), ("system", Side::Platform)] {
        let id = testing::write_operation(&store, org).await;
        for (side, app) in &apps {
            let uri = format!("/v1/orgs/{org}/projects/web/operations/{id}");
            let (status, body) = call(app, &Method::GET, &uri, true).await;
            let want = if *side == of { 200 } else { 404 };
            assert_eq!(status, want, "{org} on {side:?}: {body:?}");
        }
    }
    store.shutdown().await.unwrap();
}
