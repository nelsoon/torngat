//! The exact text of the operators' answers that had no type of their own once (#562), and which
//! handler a custom method reaches, against a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::{AppState, Backup, testing};
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

async fn env() -> (Router, Store, TempDir) {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let app = testing::both_sides(AppState {
        backup: Backup::new(|| async { Ok(Some(b"sealed".to_vec())) }),
        ..testing::state(&store, dir.path())
    });
    (app, store, dir)
}

/// The administrator's request with `body` as JSON, as it is: the status, the headers and the text
/// answered.
async fn call(app: &Router, verb: &str, uri: &str, body: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::builder()
        .method(verb)
        .uri(uri)
        .extension(testing::admin())
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap();
    let (head, body) = app.clone().oneshot(req).await.unwrap().into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    (head.status, head.headers, text)
}

async fn put(store: &Store, path: [&str; 2], v: Value) {
    let key = Key::new("platform", path).unwrap();
    let bytes = serde_json::to_vec(&v).unwrap();
    store.put(key, bytes, Precondition::Absent).await.unwrap();
}

fn node(n: &str) -> Value {
    json!({"metadata": {"name": n, "scope": {"kind": "platform"}, "uid": uuid::Uuid::now_v7()},
           "spec": {"roles": []}, "status": {}})
}

/// Every delete of the operators' that has nothing to say answers `{}`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_delete_answers_an_empty_object() {
    let (app, store, _dir) = env().await;
    put(&store, ["nodes", "n1"], node("n1")).await;
    let pool = json!({"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                      "first": "203.0.113.10", "last": "203.0.113.20"});
    let sum = "0".repeat(64);
    let source = json!({"url": "https://h/x", "checksum": {"sha256": sum}});
    let made = [
        (
            "storagePools?storage_pool_id=p1",
            "storagePools/p1",
            json!({"spec": {"node": "n1", "driver": "lvm", "source": "data"}}),
        ),
        (
            "volumeTypes?volume_type_id=t1",
            "volumeTypes/t1",
            json!({"spec": {"pools": ["p1"]}}),
        ),
        (
            "hostNetworks?host_network_id=h1",
            "hostNetworks/h1",
            json!({"spec": {"node": "n1", "uplink": "eno1", "roles": ["provider"],
                            "physnet": "physnet1"}}),
        ),
        (
            "providerNetworks?provider_network_id=public",
            "providerNetworks/public",
            json!({"spec": {"physnet": "physnet1", "pool": pool}}),
        ),
        (
            "images?image_id=debian",
            "images/debian",
            json!({"spec": {"source": source, "volume_type": "t1"}}),
        ),
        (
            "nodeRegistrations?node_registration_id=n5",
            "nodeRegistrations/n5",
            json!({"roles": ["compute"]}),
        ),
    ];
    for (create, _, body) in &made {
        let uri = format!("/v1/platform/{create}");
        let (s, _, text) = call(&app, "POST", &uri, &body.to_string()).await;
        assert_eq!(s, StatusCode::OK, "{create}: {text}");
    }
    // The other way round: some name one made before them.
    for (_, one, _) in made.iter().rev() {
        if *one != "images/debian" {
            deleted(&app, one).await;
            continue;
        }
        // An image's delete answers its operation.
        let (s, headers, text) = call(&app, "DELETE", &format!("/v1/platform/{one}"), "").await;
        let op: Value = serde_json::from_str(&text).unwrap();
        assert_eq!((s, &op["verb"]), (StatusCode::OK, &json!("delete")));
        assert_eq!(op["target"], "platform/images/debian");
        assert_eq!(headers["content-type"], "application/json");
    }
    let (_, _, text) = call(&app, "POST", "/v1/platform/joinTokens", "{}").await;
    let token: Value = serde_json::from_str(&text).unwrap();
    let id = token["name"].as_str().unwrap();
    deleted(&app, &format!("joinTokens/{id}")).await;
    // Another node: a pool that is being deleted still holds its own.
    put(&store, ["nodes", "n2"], node("n2")).await;
    deleted(&app, "nodes/n2").await;
    store.shutdown().await.unwrap();
}

async fn deleted(app: &Router, one: &str) {
    let (s, headers, text) = call(app, "DELETE", &format!("/v1/platform/{one}"), "").await;
    assert_eq!((s, text.as_str()), (StatusCode::OK, "{}"), "{one}");
    assert_eq!(headers["content-type"], "application/json", "{one}");
}

/// The two answers that show a token, and the backup: their text and headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_and_a_backup_are_answered_as_before_and_never_cached() {
    let (app, store, _dir) = env().await;
    put(&store, ["nodes", "n1"], node("n1")).await;
    let now = time::OffsetDateTime::now_utc();
    let identity = torngat_pki::NodeIdentity {
        spki_sha256: "00".repeat(32),
        key_storage: torngat_pki::KeyStorage::File,
        issue_time: now,
        not_after: now + time::Duration::days(30),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: None,
    };
    let identity = serde_json::to_value(identity).unwrap();
    put(&store, ["nodeidentities", "n1"], identity).await;

    let join = r#"{"node":"n2","description":"rack 4"}"#;
    for (uri, body, fields) in [
        (
            "/v1/platform/joinTokens",
            join,
            &[
                "name",
                "node",
                "description",
                "create_time",
                "expire_time",
                "token",
            ][..],
        ),
        (
            "/v1/platform/nodes/n1:renewalToken",
            "{}",
            &["node", "create_time", "expire_time", "token"][..],
        ),
    ] {
        let (s, headers, text) = call(&app, "POST", uri, body).await;
        assert_eq!(s, StatusCode::OK, "{uri}");
        assert_eq!(headers["cache-control"], "no-store", "{uri}");
        assert_eq!(headers["content-type"], "application/json", "{uri}");
        // These fields, in this order, and no other. The text holds the token: not printed.
        let v: Value = serde_json::from_str(&text).unwrap();
        let written = fields.iter().map(|f| format!("\"{f}\":{}", v[f]));
        let written = written.collect::<Vec<_>>().join(",");
        assert!(text == format!("{{{written}}}"), "{uri}: other fields");
    }

    let (s, headers, text) = call(&app, "GET", "/v1/platform/backup", "").await;
    assert_eq!((s, text.as_str()), (StatusCode::OK, "sealed"));
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["content-type"], "application/octet-stream");
    store.shutdown().await.unwrap();
}

/// Each custom method reaches a handler of its own, which gets the name without the suffix; any
/// other suffix, or none, is the same `404` on both paths, whatever the body is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_method_reaches_its_handler_and_any_other_is_404() {
    let (app, store, _dir) = env().await;
    let error = |code, message: &str, status| {
        json!({"error": {"code": code, "message": message, "status": status}}).to_string()
    };
    let no_node = error(404, "platform/nodes/n9 not found", "NOT_FOUND");
    let no_member = error(404, "member 9 not found", "NOT_FOUND");
    let unreadable = "invalid request body: it is not the JSON this request takes (what was sent \
                      is not repeated)";
    let unreadable = error(400, unreadable, "INVALID_ARGUMENT");
    let force = r#"{"role":"compute","number":1}"#;
    for (call_on, good, want, bad) in [
        ("nodes/n9:renewalToken", "{}", &no_node, r#"{"x":1}"#),
        (
            "nodes/n9:cancelForceRemoveRole",
            r#"{"role":"compute","number":1}"#,
            &no_node,
            "{}",
        ),
        ("nodes/n9:forceRemoveRole", force, &no_node, "{}"),
        ("members/n9:remove", r#"{"member":9}"#, &no_member, "{}"),
        // It takes no body, and does not read one.
        ("members/n9:renew", "", &no_node, ""),
    ] {
        let uri = format!("/v1/platform/{call_on}");
        let (_, _, text) = call(&app, "POST", &uri, good).await;
        assert_eq!(text, *want, "{uri}");
        if !bad.is_empty() {
            let (_, _, text) = call(&app, "POST", &uri, bad).await;
            assert_eq!(text, unreadable, "{uri}");
        }
        // The name is the handler's to refuse.
        let (s, _, text) = call(&app, "POST", &uri.replace("n9", "N9"), good).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}");
        assert!(text.contains("invalid node name"), "{uri}: {text}");
    }
    let unknown = error(404, "resource not found", "NOT_FOUND");
    for path in ["nodes/n9", "members/n9"] {
        for suffix in ["", ":other", ":renewa", ":renews", ":remove:x", "renew"] {
            for body in ["", "{}", "not JSON"] {
                let uri = format!("/v1/platform/{path}{suffix}");
                let (s, _, text) = call(&app, "POST", &uri, body).await;
                assert_eq!((s, &text), (StatusCode::NOT_FOUND, &unknown), "{uri}");
            }
        }
    }
    // A method of the other path is none here.
    for uri in [
        "nodes/n9:renew",
        "nodes/n9:remove",
        "members/n9:renewalToken",
    ] {
        let (_, _, text) = call(&app, "POST", &format!("/v1/platform/{uri}"), "{}").await;
        assert_eq!(text, unknown, "{uri}");
    }
    store.shutdown().await.unwrap();
}
