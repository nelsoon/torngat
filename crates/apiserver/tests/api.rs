//! API tests against a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::{ClientKey, revision, testing};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::Store;
use tower::ServiceExt;

const BASE: &str = "/v1/orgs/acme/projects/web/instances";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

/// With the projects `web` (of [`BASE`]) and `other` of the organization `acme`: nothing is made in
/// a project that does not exist.
async fn env() -> Env {
    let e = env_without_projects().await;
    for project in ["web", "other"] {
        testing::write_project(&e.store, "acme", project).await;
    }
    e
}

async fn env_without_projects() -> Env {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let app = testing::both_sides(testing::state(&store, dir.path()));
    Env {
        app,
        store,
        _dir: dir,
    }
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    auth: bool,
) -> (StatusCode, Value) {
    let key = if auth {
        testing::admin()
    } else {
        ClientKey(None)
    };
    call_as(app, method, uri, body, key).await
}

/// [`call`] as the client of a connection that proved `key` (`ClientKey(None)`: no certificate).
async fn call_as(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    key: ClientKey,
) -> (StatusCode, Value) {
    let b = Request::builder().method(method).uri(uri).extension(key);
    let req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, v)
}

fn spec() -> Value {
    json!({"vcpus": 2, "memory_mib": 2048})
}

/// A key the store does not hold.
fn other_key() -> ClientKey {
    ClientKey(Some(AdminFingerprint([7; 32])))
}

/// A caller without a certificate is refused: no key, no administrator (edge 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_without_a_certificate_is_refused() {
    let e = env().await;
    let (s, v) = call(&e.app, "GET", BASE, None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["status"], "UNAUTHENTICATED");
    // A request with no `ClientKey` at all (not served by `serve_tls`) is refused the same way.
    let req = Request::builder().uri(BASE).body(Body::empty()).unwrap();
    assert_eq!(
        e.app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    e.store.shutdown().await.unwrap();
}

/// Only a key the store holds is the administrator: a proved key of no stored fingerprint is
/// refused, and a key added later is taken at its next request: the controller that wrote it does
/// not wait for its list of refused keys to age (edge 3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_stored_key_is_the_administrator() {
    let e = env().await;
    let (s, v) = call_as(&e.app, "GET", BASE, None, other_key()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["error"]["status"], "UNAUTHENTICATED");
    let (s, v) = call(&e.app, "GET", BASE, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(
        &e.app,
        "POST",
        KEYS,
        Some(json!({"name": "second", "fingerprint": format!("torngatk1-sha256:{}", "07".repeat(32))})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call_as(&e.app, "GET", BASE, None, other_key()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A bearer token is no credential any more: refused without a key, and ignored beside one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bearer_token_is_no_longer_a_credential() {
    let e = env().await;
    for (key, want) in [
        (ClientKey(None), StatusCode::UNAUTHORIZED),
        (other_key(), StatusCode::UNAUTHORIZED),
        (testing::admin(), StatusCode::OK),
    ] {
        let req = Request::builder()
            .uri(BASE)
            .header(
                "authorization",
                "Bearer wrong-token-wrong-token-wrong-token",
            )
            .extension(key)
            .body(Body::empty())
            .unwrap();
        assert_eq!(e.app.clone().oneshot(req).await.unwrap().status(), want);
    }
    e.store.shutdown().await.unwrap();
}

const KEYS: &str = "/v1/platform/adminKeys";

/// `torngatk1-sha256:` and 32 bytes of `b`, in hex.
fn fp(b: u8) -> String {
    format!("torngatk1-sha256:{}", format!("{b:02x}").repeat(32))
}

/// The names of the stored keys, as the API lists them.
async fn key_names(app: &Router) -> Vec<String> {
    let (s, v) = call(app, "GET", KEYS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["name"].as_str().unwrap().to_owned())
        .collect()
}

/// The key list keeps one to four keys through the API: a fifth is refused, the last cannot be
/// removed, a name or a key already there is refused, an unknown name is not found, and a
/// malformed fingerprint is refused; each refusal leaves the list as it was (edge 7). Only the
/// administrator reads or changes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_list_keeps_one_to_four_keys() {
    let e = env().await;
    for method in ["GET", "POST"] {
        let (s, _) = call(
            &e.app,
            method,
            KEYS,
            Some(json!({"name": "x", "fingerprint": fp(1)})),
            false,
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method}");
    }
    let (s, _) = call(&e.app, "DELETE", &format!("{KEYS}/test"), None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = call(&e.app, "GET", KEYS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({"keys": [{"name": "test", "fingerprint": testing::admin_key().1.to_string()}]})
    );
    let add = async |name: &str, f: String| {
        call(
            &e.app,
            "POST",
            KEYS,
            Some(json!({"name": name, "fingerprint": f})),
            true,
        )
        .await
    };
    for (i, name) in ["k1", "k2", "k3"].into_iter().enumerate() {
        let (s, v) = add(name, fp(i as u8 + 1)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let four = key_names(&e.app).await;
    assert_eq!(four, ["test", "k1", "k2", "k3"]);
    let refusals = [
        (
            add("k4", fp(9)).await,
            StatusCode::BAD_REQUEST,
            "FAILED_PRECONDITION",
        ),
        (
            add("k1", fp(9)).await,
            StatusCode::CONFLICT,
            "ALREADY_EXISTS",
        ),
        (
            add("k9", fp(1)).await,
            StatusCode::CONFLICT,
            "ALREADY_EXISTS",
        ),
        (
            add("k9", "sha256:00".into()).await,
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
        ),
        (
            add("Not A Name", fp(9)).await,
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
        ),
        (
            call(&e.app, "DELETE", &format!("{KEYS}/nope"), None, true).await,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
        ),
    ];
    for ((s, v), want, status) in refusals {
        assert_eq!(
            (s, v["error"]["status"].as_str()),
            (want, Some(status)),
            "{v}"
        );
    }
    assert_eq!(
        key_names(&e.app).await,
        four,
        "the refusals changed nothing"
    );
    for name in ["k1", "k2", "k3"] {
        let (s, v) = call(&e.app, "DELETE", &format!("{KEYS}/{name}"), None, true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    // The last key is the caller's own: refused, as any removal of its own key is.
    let (s, v) = call(&e.app, "DELETE", &format!("{KEYS}/test"), None, true).await;
    assert_eq!(
        (s, v["error"]["status"].as_str()),
        (StatusCode::BAD_REQUEST, Some("FAILED_PRECONDITION")),
        "{v}"
    );
    assert_eq!(key_names(&e.app).await, ["test"], "never below one key");
    e.store.shutdown().await.unwrap();
}

/// A request never removes the key it was made with, whatever the other keys: after any removal
/// the caller's key remains. Another key removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_cannot_remove_its_own_key() {
    let e = env().await;
    let (s, v) = call(
        &e.app,
        "POST",
        KEYS,
        Some(json!({"name": "k1", "fingerprint": fp(1)})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&e.app, "DELETE", &format!("{KEYS}/test"), None, true).await;
    assert_eq!(
        (s, v["error"]["status"].as_str()),
        (StatusCode::BAD_REQUEST, Some("FAILED_PRECONDITION")),
        "{v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("the key this request was made with"),
        "{v}"
    );
    assert_eq!(key_names(&e.app).await, ["test", "k1"], "nothing removed");
    let (s, v) = call_as(
        &e.app,
        "DELETE",
        &format!("{KEYS}/test"),
        None,
        other_key_of(1),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call_as(&e.app, "GET", KEYS, None, other_key_of(1)).await;
    assert_eq!(
        (s, v["keys"][0]["name"].as_str()),
        (StatusCode::OK, Some("k1"))
    );
    e.store.shutdown().await.unwrap();
}

/// With `?fingerprint=`, a removal by name takes only the key of that fingerprint: a key put under
/// the same name since it was read stays (`409`); a malformed fingerprint is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_by_name_can_name_the_key_it_removes() {
    let e = env().await;
    let (s, v) = call(
        &e.app,
        "POST",
        KEYS,
        Some(json!({"name": "k1", "fingerprint": fp(1)})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for (q, want, status) in [
        (fp(2), StatusCode::CONFLICT, "ABORTED"),
        (
            "sha256:00".to_owned(),
            StatusCode::BAD_REQUEST,
            "INVALID_ARGUMENT",
        ),
    ] {
        let uri = format!("{KEYS}/k1?fingerprint={q}");
        let (s, v) = call(&e.app, "DELETE", &uri, None, true).await;
        assert_eq!(
            (s, v["error"]["status"].as_str()),
            (want, Some(status)),
            "{v}"
        );
    }
    assert_eq!(key_names(&e.app).await, ["test", "k1"], "nothing removed");
    let uri = format!("{KEYS}/k1?fingerprint={}", fp(1));
    let (s, v) = call(&e.app, "DELETE", &uri, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(key_names(&e.app).await, ["test"]);
    e.store.shutdown().await.unwrap();
}

/// With the administrator keys missing from the store, or unreadable, every caller with a key is
/// answered `500` (not a refusal of its key, which cannot be checked); a caller without a key is
/// still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_keys_are_an_error_not_a_refusal() {
    let e = env().await;
    let key = torngat_apiserver::admin_keys::admin_keys_key().unwrap();
    for bad in [None, Some(b"{}".to_vec())] {
        match bad.clone() {
            Some(v) => e
                .store
                .put(key.clone(), v, torngat_store::Precondition::None)
                .await
                .unwrap(),
            None => e
                .store
                .delete(key.clone(), torngat_store::Precondition::None)
                .await
                .unwrap(),
        };
        // A fresh server: nothing kept from a read before.
        let dir = TempDir::new().unwrap();
        let app = testing::both_sides(testing::state(&e.store, dir.path()));
        for k in [testing::admin(), other_key()] {
            let (s, v) = call_as(&app, "GET", BASE, None, k).await;
            assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{bad:?} {v}");
        }
        let (s, _) = call_as(&app, "GET", BASE, None, ClientKey(None)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    e.store.shutdown().await.unwrap();
}

/// #144 8d (owner, 8a round 2, point 2): a key that cannot be checked now (the store does not
/// answer) is `503` with `Retry-After`, as no leader is: nothing was done, so the client may send
/// the request again, there or elsewhere. A caller without a key is still refused `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_cannot_be_checked_now_is_a_503_with_retry_after() {
    let e = env().await;
    e.store.shutdown().await.unwrap();
    for (method, uri) in [("GET", BASE), ("POST", BASE), ("GET", "/v1/version")] {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .body(Body::empty())
            .unwrap();
        let resp = e.app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri}"
        );
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .map(|v| v.to_str().unwrap()),
            Some("1"),
            "{method} {uri}"
        );
    }
    let (s, _) = call_as(&e.app, "GET", BASE, None, ClientKey(None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// #144 8d: `consistency=leader` is accepted on every route (every read is the leader's in this
/// version); any other value, an empty one or the parameter twice is `400`, only once the caller
/// is authenticated (a caller without a key is refused `401` first). Another parameter that the
/// route does not take is refused later (`every_route_refuses_a_parameter_it_does_not_take_and_one_twice`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_consistency_parameter_is_checked_after_authentication() {
    let e = env().await;
    for uri in [
        format!("{BASE}?consistency=leader"),
        format!("{BASE}?page_size=1&consistency=leader"),
        "/v1/version?consistency=leader".to_owned(),
        "/v1/platform/nodes?consistency=leader".to_owned(),
    ] {
        let (s, v) = call(&e.app, "GET", &uri, None, true).await;
        assert_eq!(s, StatusCode::OK, "{uri} {v}");
    }
    for q in [
        "consistency=local",
        "consistency=",
        "consistency=Leader",
        "consistency=leader&consistency=leader",
    ] {
        for path in [BASE, "/v1/version"] {
            let uri = format!("{path}?{q}");
            let (s, v) = call(&e.app, "GET", &uri, None, true).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{uri} {v}");
            assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{uri}");
            let (s, _) = call(&e.app, "GET", &uri, None, false).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{uri}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// #144 8d: `min_revision` takes the revision token a write's etag carries (without its quotes),
/// of this cluster, on every route, once the caller is authenticated: met on the leader, it
/// changes nothing of the answer. A token that does not decode, a bare number (no Raft number
/// crosses the API), one of another cluster, an empty one or the parameter twice is `400`; a
/// caller refused learns nothing of it (`401` first).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_min_revision_parameter_is_checked_after_authentication() {
    let e = env().await;
    call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-m"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    let (_, vm) = call(&e.app, "GET", &format!("{BASE}/vm-m"), None, true).await;
    let token = vm["metadata"]["etag"]
        .as_str()
        .unwrap()
        .trim_matches('"')
        .to_owned();
    let position = revision::RevisionToken::decode(&token).unwrap().position;
    for uri in [
        format!("{BASE}/vm-m?min_revision={token}"),
        format!("{BASE}?min_revision={token}&consistency=leader"),
        format!("/v1/version?min_revision={token}"),
    ] {
        let (s, v) = call(&e.app, "GET", &uri, None, true).await;
        assert_eq!(s, StatusCode::OK, "{uri} {v}");
    }
    let (_, got) = call(
        &e.app,
        "GET",
        &format!("{BASE}/vm-m?min_revision={token}"),
        None,
        true,
    )
    .await;
    assert_eq!(got["metadata"]["etag"], vm["metadata"]["etag"]);
    let elsewhere = revision::RevisionToken {
        cluster: torngat_store::ClusterUid::from_bytes([0x5a; 16]),
        position,
    }
    .encode();
    assert_ne!(testing::cluster().as_bytes(), &[0x5a; 16]);
    let quoted = format!("%22{token}%22");
    let twice = format!("{token}&min_revision={token}");
    for (q, why) in [
        (elsewhere.as_str(), "another cluster"),
        ("7", "a bare number"),
        ("", "empty"),
        ("AREREREREREREREREREREREAAAAAAAAA", "too short"),
        (quoted.as_str(), "quoted"),
        (twice.as_str(), "twice"),
    ] {
        for path in [BASE, "/v1/version"] {
            let uri = format!("{path}?min_revision={q}");
            let (s, v) = call(&e.app, "GET", &uri, None, true).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {uri} {v}");
            assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{why}: {uri}");
            let (s, _) = call(&e.app, "GET", &uri, None, false).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{why}: {uri}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A flood of requests with a key the store does not hold costs the store at most one read per
/// second (the list they are refused from is at most a second old), and none of them is let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_keys_cost_at_most_one_store_read_a_second() {
    let e = env().await;
    let (s, _) = call_as(&e.app, "GET", BASE, None, other_key()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let reads = || e.store.op_counts().0;
    let (before, started) = (reads(), std::time::Instant::now());
    for _ in 0..10 {
        let calls: Vec<_> = (0..50)
            .map(|_| {
                let app = e.app.clone();
                tokio::spawn(async move { call_as(&app, "GET", BASE, None, other_key()).await })
            })
            .collect();
        for c in calls {
            let (s, v) = c.await.unwrap();
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
        }
    }
    let (made, took) = (reads() - before, started.elapsed());
    assert!(
        made <= took.as_secs() + 1,
        "{made} reads of the store in {took:?} for 500 refusals"
    );
    e.store.shutdown().await.unwrap();
}

/// A key removed is refused at its next request, even when the change did not go through this
/// server (another controller, `set-admin-key`): a known key is always confirmed by a read of the
/// store, whatever list is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_key_is_refused_at_once() {
    let e = env().await;
    let (s, v) = call(
        &e.app,
        "POST",
        KEYS,
        Some(json!({"name": "k1", "fingerprint": fp(1)})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call_as(&e.app, "GET", BASE, None, other_key_of(1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Written straight to the store: this server's list still holds k1.
    testing::write_admin_key(&e.store).await;
    let (s, v) = call_as(&e.app, "GET", BASE, None, other_key_of(1)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    let (s, v) = call(&e.app, "GET", BASE, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// Two changes of the key list made at once do not both win: each is a compare-and-swap on the
/// list it read, so of two removals that would together leave no key (each caller removes the
/// other's key), one is refused or aborted, and a key is always left (edge 8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_changes_of_the_keys_do_not_both_win() {
    let e = env().await;
    for _ in 0..20 {
        let (s, v) = call(
            &e.app,
            "POST",
            KEYS,
            Some(json!({"name": "k1", "fingerprint": fp(1)})),
            true,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (test, k1) = (format!("{KEYS}/test"), format!("{KEYS}/k1"));
        let (a, b) = tokio::join!(
            call(&e.app, "DELETE", &k1, None, true),
            call_as(&e.app, "DELETE", &test, None, other_key_of(1)),
        );
        let won = [&a, &b]
            .iter()
            .filter(|(s, _)| *s == StatusCode::OK)
            .count();
        assert_eq!(won, 1, "one of the two wins: {a:?} {b:?}");
        for (s, v) in [&a, &b] {
            assert!(
                *s == StatusCode::OK
                    || matches!(
                        v["error"]["status"].as_str(),
                        Some("ABORTED" | "FAILED_PRECONDITION" | "UNAUTHENTICATED")
                    ),
                "{s} {v}"
            );
        }
        let (s, v) = call_as(&e.app, "GET", KEYS, None, other_key_of(1)).await;
        let left = if s == StatusCode::OK {
            v
        } else {
            call(&e.app, "GET", KEYS, None, true).await.1
        };
        let left = left["keys"].as_array().unwrap().len();
        assert_eq!(left, 2 - won, "one key at least: {a:?} {b:?}");
        // Back to `test` alone, for the next round.
        if left == 2 {
            let (s, v) = call(&e.app, "DELETE", &format!("{KEYS}/k1"), None, true).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        } else if b.0 == StatusCode::OK {
            // `test` was removed: put it back with k1's key, then remove k1.
            let (s, v) = call_as(
                &e.app,
                "POST",
                KEYS,
                Some(json!({"name": "test", "fingerprint": testing::admin_key().1.to_string()})),
                other_key_of(1),
            )
            .await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let (s, v) = call(&e.app, "DELETE", &format!("{KEYS}/k1"), None, true).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The proved key whose fingerprint is [`fp`]`(b)`.
fn other_key_of(b: u8) -> ClientKey {
    ClientKey(Some(AdminFingerprint([b; 32])))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_get_update_delete() {
    let e = env().await;
    let uri = format!("{BASE}?instance_id=vm-1");
    let body = json!({"spec": spec(), "labels": {"env": "dev"}});
    // With what the server sets: refused, and the same request without it makes the instance.
    for (field, forged) in [
        ("status", json!({"phase": "running"})),
        (
            "metadata",
            json!({"uid": "00000000-0000-0000-0000-000000000001"}),
        ),
    ] {
        let mut body = body.clone();
        body[field] = forged;
        let (s, v) = call(&e.app, "POST", &uri, Some(body), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, op) = call(&e.app, "POST", &uri, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "{op}");
    assert_eq!(op["target"], "orgs/acme/projects/web/instances/vm-1");
    assert_eq!(op["done"], false);

    let (s, vm) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(vm["status"]["phase"], "pending");
    assert_ne!(
        vm["metadata"]["uid"],
        "00000000-0000-0000-0000-000000000001"
    );
    assert_eq!(vm["metadata"]["generation"], 1);
    assert_eq!(placed(&e, "instances").await["cell"], "c0");
    let etag = vm["metadata"]["etag"].as_str().unwrap().to_owned();

    // Duplicate create.
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(
        (s, v["error"]["status"].as_str()),
        (StatusCode::CONFLICT, Some("ALREADY_EXISTS"))
    );

    // Update with the right etag bumps generation; with a stale one is rejected.
    let (s, vm2) = call(
        &e.app,
        "PATCH",
        &format!("{BASE}/vm-1"),
        Some(json!({"etag": etag, "spec": {"vcpus": 4, "memory_mib": 2048}})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{vm2}");
    assert_eq!(vm2["metadata"]["generation"], 2);
    assert_ne!(vm2["metadata"]["etag"], etag);
    let (s, v) = call(
        &e.app,
        "PATCH",
        &format!("{BASE}/vm-1"),
        Some(json!({"etag": etag, "labels": {}})),
        true,
    )
    .await;
    assert_eq!(
        (s, v["error"]["status"].as_str()),
        (StatusCode::CONFLICT, Some("ABORTED"))
    );

    // Label-only change does not bump generation.
    let (_, vm3) = call(
        &e.app,
        "PATCH",
        &format!("{BASE}/vm-1"),
        Some(json!({"labels": {"env": "prod"}})),
        true,
    )
    .await;
    assert_eq!(vm3["metadata"]["generation"], 2);

    // Operation is retrievable.
    let (s, o) = call(
        &e.app,
        "GET",
        &format!("/v1/{}", op["name"].as_str().unwrap()),
        None,
        true,
    )
    .await;
    assert_eq!((s, &o["target"]), (StatusCode::OK, &op["target"]));

    // Delete, then 404.
    let (s, _) = call(&e.app, "DELETE", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, "DELETE", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// The uid of [`BASE`]'s project.
async fn project_uid(e: &Env) -> Value {
    let (s, v) = call(&e.app, "GET", "/v1/orgs/acme/projects/web", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["metadata"]["uid"].clone()
}

/// The store key of the operation `id` of [`BASE`]'s project.
fn op_key(id: &str) -> torngat_store::Key {
    torngat_store::Key::new("ops", ["operations", "orgs", "acme", "projects", "web", id]).unwrap()
}

/// Every operation stored, wherever it is: its key and its record.
async fn stored_ops(store: &Store) -> Vec<(torngat_store::Key, Value)> {
    let all = torngat_store::Prefix::new("ops", ["operations"]).unwrap();
    let rows = store.list(&all, None, 1000).await.unwrap();
    let record = |v: &[u8]| serde_json::from_slice(v).unwrap();
    rows.into_iter()
        .map(|(k, v)| (k, record(&v.value)))
        .collect()
}

/// Creates `vm-1` with a request id and, if `placed`, puts it on node `n1` as the scheduler does.
/// The create's operation.
async fn created(e: &Env, placed: bool) -> Value {
    let rid = "6f1c2f3e-0a4b-4c5d-8e9f-0123456789af";
    let uri = format!("{BASE}?instance_id=vm-1&request_id={rid}");
    let (s, op) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::OK, "{op}");
    if placed {
        edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
            v["status"]["node"] = json!("n1");
            v["status"]["node_uid"] = json!(uid_of("n1"));
        })
        .await;
    }
    op
}

/// Checks that `now` is the create's operation `before` ended `CANCELLED` since, and that nothing
/// else of it changed.
fn only_cancelled(before: &Value, now: &Value) {
    let mut want = before.clone();
    want["done"] = json!(true);
    want["error"] = json!({"code": "CANCELLED", "message": "the instance was deleted"});
    want["end_time"] = now["end_time"].clone();
    assert!(now["end_time"].is_string(), "{now}");
    assert_eq!(*now, want);
}

/// A create's operation, stored under its project, says its name, its request id and when it
/// began; the delete that cancels it keeps all of that and adds its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_keeps_its_fields_through_cancellation() {
    for placed in [true, false] {
        let e = env().await;
        let create = created(&e, placed).await;
        let id = create["id"].as_str().unwrap();
        assert_eq!(
            create["name"],
            format!("orgs/acme/projects/web/operations/{id}")
        );
        assert_eq!(create["request_id"], "6f1c2f3e-0a4b-4c5d-8e9f-0123456789af");
        assert!(create["create_time"].is_string(), "{create}");
        assert!(create.get("end_time").is_none(), "{create}");
        // Filled in once projects have one: kept too.
        let uid = json!(uid_of("web"));
        let segs = ["operations", "orgs", "acme", "projects", "web", id];
        edit(&e.store, &segs, "ops", |v| v["project_uid"] = uid.clone()).await;
        let mut before = create.clone();
        before["project_uid"] = uid;

        let (s, op) = call(&e.app, "DELETE", &format!("{BASE}/vm-1"), None, true).await;
        assert_eq!(s, StatusCode::OK, "{op}");
        assert_eq!(op["done"], !placed);
        assert_eq!(op["end_time"].is_string(), !placed, "{op}");
        assert!(op["create_time"].is_string(), "{op}");
        let ops: std::collections::BTreeMap<_, _> =
            stored_ops(&e.store).await.into_iter().collect();
        assert_eq!(ops.len(), 2, "{ops:?}");
        only_cancelled(&before, &ops[&op_key(id)]);
        assert_eq!(ops[&op_key(op["id"].as_str().unwrap())], op);
        e.store.shutdown().await.unwrap();
    }
}

/// A delete, its operation and the end of a create still pending are one write to the store,
/// whether the instance is on a node (marked) or not (removed); in the second case what becomes of
/// its boot disk is in it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_and_its_operation_are_one_write() {
    for (placed, boot) in [(true, false), (false, false), (false, true)] {
        let e = env().await;
        let create = created(&e, placed).await;
        if boot {
            let disk = json!({"volume_type": "fast", "size_gib": 1, "keep": true});
            edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
                v["spec"]["boot_disk"] = disk.clone();
            })
            .await;
            let (_, vm) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
            let mut meta = vm["metadata"].clone();
            meta["name"] = json!("vm-1-boot");
            let owner = json!({"instance": vm["metadata"]["uid"], "delete_with_it": true});
            let volume = json!({"metadata": meta, "status": {"owner": owner},
                                "spec": {"volume_type": "fast", "size_gib": 1}});
            let volume = serde_json::to_vec(&volume).unwrap();
            let absent = torngat_store::Precondition::Absent;
            e.store.put(vm_1_boot(), volume, absent).await.unwrap();
        }
        let writes = e.store.op_counts().1;
        let (s, op) = call(&e.app, "DELETE", &format!("{BASE}/vm-1"), None, true).await;
        assert_eq!(s, StatusCode::OK, "{op}");
        assert_eq!(e.store.op_counts().1 - writes, 1, "placed: {placed}");
        if boot {
            let left = e.store.get(&vm_1_boot()).await.unwrap().unwrap();
            let left: Value = serde_json::from_slice(&left.value).unwrap();
            assert!(left["status"].get("owner").is_none(), "kept: {left}");
        }
        let ops = stored_ops(&e.store).await;
        assert!(ops.iter().any(|(_, o)| *o == op), "{ops:?}");
        let cancelled = |o: &Value| o["id"] == create["id"] && o["error"]["code"] == "CANCELLED";
        assert!(ops.iter().any(|(_, o)| cancelled(o)), "{ops:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// A delete whose client goes away right after one of its writes, of the create's operation or of
/// the instance, did all of it or nothing: the create is cancelled exactly when its instance is
/// marked or gone, and the operation that a marked instance names is there. The delete sent again
/// answers that operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_create_is_never_left_pending() {
    let instance = torngat_store::Key::new("compute", instance_segs("vm-1")).unwrap();
    for placed in [true, false] {
        for at_instance in [true, false] {
            let e = env().await;
            let create = created(&e, placed).await;
            let (create_key, _) = stored_ops(&e.store).await.remove(0);
            let held = if at_instance { &instance } else { &create_key };
            let (reached, _release) = e.store.pause_after_next_put(held.clone());
            let one = format!("{BASE}/vm-1");
            let app = e.app.clone();
            let uri = one.clone();
            let mut delete =
                tokio::spawn(async move { call(&app, "DELETE", &uri, None, true).await });
            // Written, and not answered: the client goes away.
            tokio::select! {
                r = reached => r.unwrap(),
                r = &mut delete => panic!("answered before it was held: {r:?}"),
            }
            delete.abort();
            assert!(delete.await.unwrap_err().is_cancelled());

            let case = format!("placed: {placed}, at the instance's write: {at_instance}");
            let ops = stored_ops(&e.store).await;
            let of = |id: &Value| ops.iter().find(|(_, o)| o["id"] == *id).map(|(_, o)| o);
            let cancelled = of(&create["id"]).unwrap()["error"]["code"] == "CANCELLED";
            let (s, vm) = call(&e.app, "GET", &one, None, true).await;
            let deleted = s == StatusCode::NOT_FOUND || vm["metadata"]["delete_time"].is_string();
            assert_eq!(cancelled, deleted, "{case}: {ops:?}");
            assert_eq!(ops.len(), 2, "{case}: {ops:?}");
            if placed {
                let link = &vm["status"]["pending_operation"];
                let marked = of(link).unwrap_or_else(|| panic!("{case}: {link} is not there"));
                let (s, again) = call(&e.app, "DELETE", &one, None, true).await;
                assert_eq!((s, &again), (StatusCode::OK, marked), "{case}");
            }
            e.store.shutdown().await.unwrap();
        }
    }
}

/// What the record of a pending create is never holds up its instance's delete: one that is
/// missing or does not decode is made again, cancelled, and is read under its project as any other;
/// one already done stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_goes_on_whatever_the_creates_record_is() {
    for record in ["missing", "corrupt", "done"] {
        let e = env().await;
        let create = created(&e, true).await;
        let key = op_key(create["id"].as_str().unwrap());
        let none = torngat_store::Precondition::None;
        let mut done = create.clone();
        done["done"] = json!(true);
        match record {
            "missing" => e.store.delete(key.clone(), none).await,
            "corrupt" => e.store.put(key.clone(), b"{\"id\": 7".to_vec(), none).await,
            _ => {
                let v = serde_json::to_vec(&done).unwrap();
                e.store.put(key.clone(), v, none).await
            }
        }
        .unwrap();
        let (s, op) = call(&e.app, "DELETE", &format!("{BASE}/vm-1"), None, true).await;
        assert_eq!(s, StatusCode::OK, "{record}: {op}");
        let now: Value =
            serde_json::from_slice(&e.store.get(&key).await.unwrap().unwrap().value).unwrap();
        if record == "done" {
            assert_eq!(now, done);
        } else {
            assert_eq!(now["error"]["code"], "CANCELLED", "{record}: {now}");
            assert_eq!(now["project_uid"], project_uid(&e).await, "{record}: {now}");
            assert_eq!(
                (&now["verb"], &op["verb"]),
                (&json!("create"), &json!("delete"))
            );
        }
        let uri = format!("/v1/{}", create["name"].as_str().unwrap());
        assert_eq!(
            call(&e.app, "GET", &uri, None, true).await,
            (StatusCode::OK, now)
        );
        e.store.shutdown().await.unwrap();
    }
}

/// What another writes between a delete's reads and its write makes the write fail whole, and the
/// delete looks again: at an instance that is gone (`404`), changed (deleted all the same, but not
/// with an `etag`, which no longer names it: `409`), or whose create completed meanwhile (that
/// operation stays as it ended).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_that_races_another_write_looks_again() {
    let instance = torngat_store::Key::new("compute", instance_segs("vm-1")).unwrap();
    for (race, etag, want) in [
        ("gone", false, StatusCode::NOT_FOUND),
        ("changed", false, StatusCode::OK),
        ("changed", true, StatusCode::CONFLICT),
        ("completed", false, StatusCode::OK),
    ] {
        for placed in [true, false] {
            let case = format!("{race}, etag: {etag}, placed: {placed}");
            let e = env().await;
            let create = created(&e, placed).await;
            let id = create["id"].as_str().unwrap();
            let key = op_key(id);
            let mut uri = format!("{BASE}/vm-1");
            if etag {
                let (_, vm) = call(&e.app, "GET", &uri, None, true).await;
                let etag = vm["metadata"]["etag"].as_str().unwrap().replace('"', "%22");
                uri = format!("{uri}?etag={etag}");
            }
            // Held once the instance is read, at the read of its create's operation.
            let (reached, release) = e.store.pause_next_get(key.clone());
            let app = e.app.clone();
            let delete = tokio::spawn(async move { call(&app, "DELETE", &uri, None, true).await });
            reached.await.unwrap();
            let mut completed = create.clone();
            completed["done"] = json!(true);
            let segs = instance_segs("vm-1");
            match race {
                "gone" => {
                    let none = torngat_store::Precondition::None;
                    e.store.delete(instance.clone(), none).await.unwrap();
                }
                "changed" => {
                    edit(&e.store, &segs, "compute", |v| {
                        v["status"]["observed_generation"] = json!(1);
                    })
                    .await;
                }
                _ => {
                    let op = ["operations", "orgs", "acme", "projects", "web", id];
                    edit(&e.store, &op, "ops", |v| *v = completed.clone()).await;
                    edit(&e.store, &segs, "compute", |v| {
                        v["status"]["pending_operation"] = Value::Null;
                    })
                    .await;
                }
            }
            release.send(()).unwrap();
            let (s, v) = delete.await.unwrap();
            assert_eq!(s, want, "{case}: {v}");
            let ops = stored_ops(&e.store).await;
            let of_create = &ops.iter().find(|(k, _)| *k == key).unwrap().1;
            match (race, want) {
                ("changed", StatusCode::OK) => only_cancelled(&create, of_create),
                ("completed", _) => assert_eq!(*of_create, completed, "{case}"),
                _ => assert_eq!(*of_create, create, "{case}"),
            }
            let deletes = usize::from(want == StatusCode::OK);
            assert_eq!(ops.len(), 1 + deletes, "{case}: {ops:?}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// The operation of a create is found at the address in its name, by its whole id, which must be a
/// UUID, and not without a key of the administrator's or a sign-in. One stored under no project, as
/// earlier versions did, is not found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_is_found_under_its_project_by_its_whole_id() {
    let e = env().await;
    let create = created(&e, false).await;
    let under = "/v1/orgs/acme/projects/web/operations";
    let uri = format!("{under}/{}", create["id"].as_str().unwrap());
    assert_eq!(uri, format!("/v1/{}", create["name"].as_str().unwrap()));
    let (s, v) = call(&e.app, "GET", &uri, None, true).await;
    assert_eq!((s, &v), (StatusCode::OK, &create));
    for key in [ClientKey(None), other_key()] {
        let (s, v) = call_as(&e.app, "GET", &uri, None, key).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    }
    let (s, _) = call(&e.app, "GET", &format!("{under}/web"), None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let put = |segs: &[&str], v: &Value| {
        let key = torngat_store::Key::new("ops", segs.iter().copied()).unwrap();
        let v = serde_json::to_vec(v).unwrap();
        e.store.put(key, v, torngat_store::Precondition::Absent)
    };
    // An id that only ends a longer segment is not it.
    let other = "0193a000-0000-7000-8000-00000000abcd";
    let longer = format!("x{other}");
    let web = ["operations", "orgs", "acme", "projects", "web"];
    put(&[&web[..], &[&longer]].concat(), &create)
        .await
        .unwrap();
    put(&["operations", other], &create).await.unwrap();
    let (s, _) = call(&e.app, "GET", &format!("{under}/{other}"), None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    e.store.shutdown().await.unwrap();
}

/// The store segments of instance `name` (keyspace `compute`).
fn instance_segs(name: &str) -> [&str; 6] {
    ["orgs", "acme", "projects", "web", "instances", name]
}

/// An instance on a node is not removed by its delete: it is marked (`delete_time`, a new
/// generation for its node to see), shown `deleting`, and the answer is the delete's operation,
/// pending and saying it waits for the node (without naming it: tenants are not told where their
/// instances run); its create's operation ends cancelled. A second
/// delete answers the same operation and changes nothing; an update is refused. One without a
/// node runs nowhere: it is removed at once, and its operation is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_an_instance_on_a_node_marks_it_and_one_without_is_removed_at_once() {
    let e = env().await;
    let (_, create) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    // Placed, as the scheduler does.
    edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
        v["status"]["node"] = json!("n1");
        v["status"]["node_uid"] = json!(uid_of("n1"));
        v["status"]["phase"] = json!("running");
    })
    .await;
    let one = format!("{BASE}/vm-1");
    let (_, before) = call(&e.app, "GET", &one, None, true).await;

    let (s, op) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::OK, "{op}");
    assert_eq!(op["done"], false, "{op}");
    assert_eq!(op["target"], "orgs/acme/projects/web/instances/vm-1");
    assert_eq!(op["message"], "waiting for the instance's node to stop it");
    assert!(op.get("error").is_none());
    let (s, got) = call(
        &e.app,
        "GET",
        &format!("/v1/{}", op["name"].as_str().unwrap()),
        None,
        true,
    )
    .await;
    assert_eq!((s, &got), (StatusCode::OK, &op));

    let (s, vm) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(vm["status"]["phase"], "deleting");
    assert!(vm["metadata"]["delete_time"].is_string(), "{vm}");
    assert_eq!(vm["metadata"]["generation"], 2);
    let there = placed(&e, "instances").await;
    assert_eq!(there["node"], "n1");
    assert_eq!(there["phase"], "deleting");
    assert_eq!(vm["status"]["pending_operation"], op["id"]);
    assert_eq!(vm["metadata"]["uid"], before["metadata"]["uid"]);
    let (_, list) = call(&e.app, "GET", BASE, None, true).await;
    assert_eq!(list["items"][0]["status"]["phase"], "deleting");
    // Stored as the node last reported it: the API shows `deleting`.
    let key = torngat_store::Key::new("compute", instance_segs("vm-1")).unwrap();
    let stored: Value =
        serde_json::from_slice(&e.store.get(&key).await.unwrap().unwrap().value).unwrap();
    assert_eq!(stored["status"]["phase"], "running");
    // The create that was still pending ends, cancelled.
    let (_, c) = call(
        &e.app,
        "GET",
        &format!("/v1/{}", create["name"].as_str().unwrap()),
        None,
        true,
    )
    .await;
    assert_eq!(c["done"], true);
    assert_eq!(c["error"]["code"], "CANCELLED");

    // Again: the same operation, nothing written.
    let rev = e.store.get(&key).await.unwrap().unwrap().revision;
    let op_key = op_key(op["id"].as_str().unwrap());
    let op_rev = e.store.get(&op_key).await.unwrap().unwrap().revision;
    let (_, writes) = e.store.op_counts();
    let (s, again) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!((s, &again), (StatusCode::OK, &op));
    assert_eq!(
        e.store.op_counts().1,
        writes,
        "no write, not even a refused one"
    );
    assert_eq!(e.store.get(&key).await.unwrap().unwrap().revision, rev);
    assert_eq!(
        e.store.get(&op_key).await.unwrap().unwrap().revision,
        op_rev
    );

    // Nothing changes it now: not its spec, its labels nor its power state.
    for body in [
        json!({"spec": {"vcpus": 4, "memory_mib": 2048}}),
        json!({"labels": {"env": "prod"}}),
        json!({"spec": {"vcpus": 2, "memory_mib": 2048, "power_state": "stopped"}}),
    ] {
        let (s, v) = call(&e.app, "PATCH", &one, Some(body), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    }
    assert_eq!(e.store.get(&key).await.unwrap().unwrap().revision, rev);

    // Never placed: removed at once, its operation done.
    let (_, _) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-2"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    let two = format!("{BASE}/vm-2");
    let (s, op2) = call(&e.app, "DELETE", &two, None, true).await;
    assert_eq!(s, StatusCode::OK, "{op2}");
    assert_eq!(op2["done"], true, "{op2}");
    assert!(op2.get("error").is_none() && op2.get("message").is_none());
    let (s, _) = call(&e.app, "GET", &two, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, got) = call(
        &e.app,
        "GET",
        &format!("/v1/{}", op2["name"].as_str().unwrap()),
        None,
        true,
    )
    .await;
    assert_eq!((s, &got), (StatusCode::OK, &op2));
    let (s, _) = call(&e.app, "DELETE", &two, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// Asks `method` of `vm-1`.
async fn asks(e: &Env, method: &str) -> (StatusCode, Value) {
    let uri = format!("{BASE}/vm-1:{method}");
    call(&e.app, "POST", &uri, None, true).await
}

/// `vm-1` and the operation `op`, as stored.
async fn vm_1_and(e: &Env, op: &Value) -> (Value, Value) {
    let of_vm = torngat_store::Key::new("compute", instance_segs("vm-1")).unwrap();
    let mut read = Vec::new();
    for key in [of_vm, op_key(op["id"].as_str().unwrap())] {
        let v = e.store.get(&key).await.unwrap().unwrap();
        read.push(serde_json::from_slice(&v.value).unwrap());
    }
    let [vm, op] = <[Value; 2]>::try_from(read).unwrap();
    (vm, op)
}

/// `vm-1` on `n1`, wanted `power` and so, with no operation open.
async fn settled(power: &str) -> Env {
    let e = env().await;
    created(&e, true).await;
    edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
        v["spec"]["power_state"] = json!(power);
        v["status"]["phase"] = json!(power);
        let status = v["status"].as_object_mut().unwrap();
        status.remove("pending_operation");
    })
    .await;
    e
}

/// #145: a start is asked, in the write that records its operation: the wish is the scheduler's to write.
/// Sent again it answers the same operation, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_is_asked_and_changes_no_wish() {
    let e = settled("stopped").await;
    let (_, writes) = e.store.op_counts();
    let (s, op) = asks(&e, "start").await;
    assert_eq!(s, StatusCode::OK, "{op}");
    assert_eq!(e.store.op_counts().1 - writes, 1, "one write");
    assert_eq!((&op["verb"], &op["done"]), (&json!("start"), &json!(false)));
    assert_eq!(op["target"], "orgs/acme/projects/web/instances/vm-1");
    assert_eq!(op["project_uid"], project_uid(&e).await);
    let (vm, stored) = vm_1_and(&e, &op).await;
    assert_eq!(stored, op);
    assert_eq!(vm["status"]["start_asked"], true);
    assert_eq!(vm["status"]["pending_operation"], op["id"]);
    assert_eq!(vm["spec"]["power_state"], "stopped");
    assert_eq!(vm["metadata"]["generation"], 1);
    // Its owner reads the operation, and not how it is asked.
    let (_, shown) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(shown["status"]["pending_operation"], op["id"]);
    assert!(shown["status"].get("start_asked").is_none(), "{shown}");

    let (_, writes) = e.store.op_counts();
    assert_eq!(asks(&e, "start").await, (StatusCode::OK, op.clone()));
    assert_eq!(e.store.op_counts().1, writes, "nothing written");

    // Deleted meanwhile: it ends cancelled, and the instance goes as any other.
    let (s, delete) = call(&e.app, "DELETE", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(s, StatusCode::OK, "{delete}");
    let (vm, ended) = vm_1_and(&e, &op).await;
    assert_eq!(vm["status"]["pending_operation"], delete["id"]);
    assert_eq!(ended["error"]["code"], "CANCELLED");
    for method in ["start", "stop"] {
        let (s, v) = asks(&e, method).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// A stop writes the wish and its operation in one write. One that takes the place of a start, asked or
/// granted, ends that cancelled in the same write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_takes_the_place_of_a_start() {
    for granted in [false, true] {
        let e = settled("stopped").await;
        let (_, start) = asks(&e, "start").await;
        if granted {
            edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
                v["spec"]["power_state"] = json!("running");
                v["metadata"]["generation"] = json!(2);
                v["status"].as_object_mut().unwrap().remove("start_asked");
            })
            .await;
        }
        let (_, writes) = e.store.op_counts();
        let (s, stop) = asks(&e, "stop").await;
        assert_eq!(s, StatusCode::OK, "{stop}");
        assert_eq!(e.store.op_counts().1 - writes, 1, "one write");
        assert_eq!(
            (&stop["verb"], &stop["done"]),
            (&json!("stop"), &json!(false))
        );
        let (vm, ended) = vm_1_and(&e, &start).await;
        assert_eq!(ended["done"], true);
        let error = json!({"code": "CANCELLED", "message": "the instance was stopped"});
        assert_eq!(ended["error"], error);
        assert_eq!(vm["spec"]["power_state"], "stopped");
        assert!(vm["status"].get("start_asked").is_none(), "{vm}");
        assert_eq!(vm["status"]["pending_operation"], stop["id"]);
        // The wish changed only where the start was granted.
        let generation = if granted { 3 } else { 1 };
        assert_eq!(vm["metadata"]["generation"], generation);

        // Again: the same operation. A start waits until it is stopped, and is told for what.
        assert_eq!(asks(&e, "stop").await, (StatusCode::OK, stop.clone()));
        let (s, v) = asks(&e, "start").await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains(stop["name"].as_str().unwrap()), "{said}");
        e.store.shutdown().await.unwrap();
    }
}

/// While an instance is being created neither is taken: the delete is the way out. What is as asked
/// already answers an operation that is done, and is not written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_and_a_stop_wait_for_the_create_and_are_done_where_nothing_changes() {
    let e = env().await;
    let create = created(&e, false).await;
    for method in ["start", "stop"] {
        let (s, v) = asks(&e, method).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains(create["name"].as_str().unwrap()), "{said}");
    }
    e.store.shutdown().await.unwrap();

    for (power, method) in [("running", "start"), ("stopped", "stop")] {
        let e = settled(power).await;
        let key = torngat_store::Key::new("compute", instance_segs("vm-1")).unwrap();
        let before = e.store.get(&key).await.unwrap().unwrap().revision;
        let (s, op) = asks(&e, method).await;
        assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(true)), "{op}");
        assert!(op.get("error").is_none() && op["end_time"].is_string());
        assert_eq!(vm_1_and(&e, &op).await.1, op, "it can be read");
        let after = e.store.get(&key).await.unwrap().unwrap().revision;
        assert_eq!(after, before, "{method}: the instance is not written");
        e.store.shutdown().await.unwrap();
    }
    let e = env().await;
    assert_eq!(asks(&e, "start").await.0, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// What is asked is the wish already, and the instance is not so: where its node says that it failed, the
/// operation says so, and until then it waits. Neither changes the wish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_and_a_stop_are_done_only_once_the_instance_is_so() {
    for (power, method, between) in [
        ("running", "start", "starting"),
        ("stopped", "stop", "stopping"),
    ] {
        let e = settled(power).await;
        let of_vm = instance_segs("vm-1");
        edit(&e.store, &of_vm, "compute", |v| {
            v["status"]["phase"] = json!("failed");
            v["status"]["message"] = json!("it broke");
        })
        .await;
        let (_, before) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
        let (s, op) = asks(&e, method).await;
        assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(true)), "{op}");
        let error = json!({"code": "INTERNAL", "message": "it broke"});
        assert_eq!(op["error"], error, "{method}");
        assert_eq!(vm_1_and(&e, &op).await.1, op);
        let (_, after) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
        assert_eq!(after, before, "{method}: the instance is not written");

        edit(&e.store, &of_vm, "compute", |v| {
            v["status"]["phase"] = json!(between);
        })
        .await;
        let (s, op) = asks(&e, method).await;
        assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(false)), "{op}");
        let (vm, stored) = vm_1_and(&e, &op).await;
        assert_eq!(stored, op);
        assert_eq!(vm["status"]["pending_operation"], op["id"]);
        assert!(vm["status"].get("start_asked").is_none(), "{vm}");
        assert_eq!(vm["spec"]["power_state"], power);
        assert_eq!(vm["metadata"]["generation"], 1);
        assert_eq!(asks(&e, method).await, (StatusCode::OK, op.clone()));

        // Its record lost, or not to be read: a stop with nothing to stop waits as a start does.
        for damaged in [true, false] {
            use torngat_store::Precondition;
            let key = op_key(op["id"].as_str().unwrap());
            if damaged {
                let put = e.store.put(key, b"{".to_vec(), Precondition::None);
                put.await.unwrap();
            } else {
                e.store.delete(key, Precondition::None).await.unwrap();
            }
            let (s, v) = asks(&e, method).await;
            assert_eq!(s, StatusCode::CONFLICT, "{method}: {v}");
        }
        e.store.shutdown().await.unwrap();
    }

    // What its node said of an earlier generation, of a change before, ends nothing.
    for (power, method, phase) in [
        ("running", "start", "failed"),
        ("stopped", "stop", "failed"),
        ("stopped", "stop", "stopped"),
    ] {
        let e = settled(power).await;
        for (observed, done) in [(2, false), (3, true)] {
            edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
                v["metadata"]["generation"] = json!(3);
                v["status"]["phase"] = json!(phase);
                v["status"]["observed_generation"] = json!(observed);
                let status = v["status"].as_object_mut().unwrap();
                status.remove("pending_operation");
            })
            .await;
            let (_, op) = asks(&e, method).await;
            assert_eq!(op["done"], done, "{method} {phase} of {observed}: {op}");
            assert_eq!(op["error"].is_object(), done && phase == "failed", "{op}");
        }
        e.store.shutdown().await.unwrap();
    }

    // On no node nothing of it runs, whatever its phase says.
    let e = settled("stopped").await;
    edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
        v["status"] = json!({"phase": "failed", "message": "it broke"});
    })
    .await;
    let (_, op) = asks(&e, "stop").await;
    assert_eq!(op["done"], true);
    assert!(op.get("error").is_none(), "{op}");
    e.store.shutdown().await.unwrap();
}

/// A start and a stop go by their methods alone: a `PATCH` that changes the wish is refused and names
/// them, whatever else it changes; one that sends the wish as it is changes the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_changes_no_wish() {
    let uri = format!("{BASE}/vm-1");
    for (power, other) in [("running", "stopped"), ("stopped", "running")] {
        let e = settled(power).await;
        for body in [
            json!({"spec": {"power_state": other}}),
            json!({"spec": {"power_state": other}, "labels": {"a": "b"}}),
        ] {
            let (_, before) = call(&e.app, "GET", &uri, None, true).await;
            let (s, v) = call(&e.app, "PATCH", &uri, Some(body), true).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
            let said = v["error"]["message"].as_str().unwrap();
            assert!(said.contains(":start") && said.contains(":stop"), "{said}");
            assert_eq!(call(&e.app, "GET", &uri, None, true).await.1, before);
        }
        let same = json!({"spec": {"power_state": power, "user_data": "hello"}});
        let (s, v) = call(&e.app, "PATCH", &uri, Some(same), true).await;
        assert_eq!(
            (s, &v["spec"]["user_data"]),
            (StatusCode::OK, &json!("hello")),
            "{v}"
        );
        e.store.shutdown().await.unwrap();
    }
}

/// Q845: `vcpus` and `memory_mib` change, larger or smaller, only on an instance that its node said is
/// stopped at its present generation, or that is on no node, and while no start is asked. The refusal
/// says to stop it first and how, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_size_changes_only_while_the_node_says_the_instance_is_stopped() {
    let e = settled("stopped").await;
    let uri = format!("{BASE}/vm-1");
    let said = async |power: &str, status: &Value| {
        edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
            v["metadata"]["generation"] = json!(5);
            v["spec"] = json!({"vcpus": 2, "memory_mib": 2048, "power_state": power});
            v["status"] = status.clone();
        })
        .await;
    };
    let on = |phase: &str, observed: u64| {
        json!({"node": "n1", "node_uid": uuid::Uuid::from_u128(1), "phase": phase,
            "observed_generation": observed})
    };
    let with = |mut status: Value, field: &str| {
        status[field] = json!(true);
        status
    };
    let sizes = [
        json!({"vcpus": 1}),
        json!({"vcpus": 3}),
        json!({"memory_mib": 1024}),
        json!({"memory_mib": 4096}),
    ];
    for (power, status, may) in [
        ("stopped", on("stopped", 5), true),
        ("stopped", with(on("stopped", 5), "parked"), true),
        ("stopped", json!({}), true),
        ("running", json!({}), true),
        ("running", on("running", 5), false),
        ("running", on("failed", 5), false),
        // A stop that was only asked; what the node said before the last change.
        ("stopped", on("running", 4), false),
        ("stopped", on("stopping", 5), false),
        ("stopped", on("stopped", 4), false),
        // Its guest ended by itself, or its stop failed.
        ("running", on("stopped", 5), false),
        ("stopped", on("failed", 5), false),
        // A start is asked.
        ("stopped", with(on("stopped", 5), "start_asked"), false),
        ("stopped", json!({"start_asked": true}), false),
    ] {
        for size in &sizes {
            said(power, &status).await;
            let (_, before) = call(&e.app, "GET", &uri, None, true).await;
            let (s, v) = call(&e.app, "PATCH", &uri, Some(json!({"spec": size})), true).await;
            let what = format!("{power} {status} {size}: {v}");
            if may {
                assert_eq!(s, StatusCode::OK, "{what}");
                let (field, to) = size.as_object().unwrap().iter().next().unwrap();
                assert_eq!(&v["spec"][field], to, "{what}");
                continue;
            }
            let error = &v["error"];
            assert_eq!(s, StatusCode::BAD_REQUEST, "{what}");
            assert_eq!(error["status"], "FAILED_PRECONDITION", "{what}");
            let said = error["message"].as_str().unwrap();
            for how in [
                "torngat instance stop NAME --wait",
                "instances/{instance}:stop",
            ] {
                assert!(said.contains(how), "{what}");
            }
            assert_eq!(call(&e.app, "GET", &uri, None, true).await.1, before);
        }
        // The size as it is, sent with another change, is none.
        said(power, &status).await;
        let same = json!({"spec": {"vcpus": 2, "memory_mib": 2048, "user_data": "hello"}});
        let (s, v) = call(&e.app, "PATCH", &uri, Some(same), true).await;
        assert_eq!(s, StatusCode::OK, "{power} {status}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// Clients cannot mark an instance deleted, nor set its generation: a create or an update with
/// `metadata` in its body is refused, as with every server-set field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_cannot_set_delete_time() {
    let e = env().await;
    let meta = json!({"delete_time": "2026-12-04T00:00:00Z", "generation": 7});
    let uri = format!("{BASE}?instance_id=vm-1");
    let one = format!("{BASE}/vm-1");
    let forged = json!({"spec": spec(), "metadata": meta});
    let (s, v) = call(&e.app, "POST", &uri, Some(forged), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let honest = json!({"spec": spec()});
    let (s, v) = call(&e.app, "POST", &uri, Some(honest), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(
        &e.app,
        "PATCH",
        &one,
        Some(json!({"labels": {"env": "dev"}, "metadata": meta})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let labels = json!({"labels": {"env": "dev"}});
    let (s, v) = call(&e.app, "PATCH", &one, Some(labels), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, vm) = call(&e.app, "GET", &one, None, true).await;
    assert!(vm["metadata"].get("delete_time").is_none(), "{vm}");
    assert_eq!(vm["metadata"]["generation"], 1);
    assert_eq!(vm["status"]["phase"], "pending");
    e.store.shutdown().await.unwrap();
}

/// A delete ends the create operation still in flight in the write that replaces its link in the
/// instance: when that write is refused nothing changed, the create operation is still pending with
/// its instance and still linked, and a delete tried again cancels it and marks the instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_delete_changes_nothing() {
    let e = env().await;
    let (_, create) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    let segs = instance_segs("vm-1");
    let key = torngat_store::Key::new("compute", segs).unwrap();
    // Placed, and padded so that the mark (its `delete_time`) no longer fits in a store value.
    edit(&e.store, &segs, "compute", |v| {
        v["status"]["node"] = json!("n1");
        v["status"]["node_uid"] = json!(uid_of("n1"));
        v["metadata"]["labels"] = json!({"pad": ""});
    })
    .await;
    let len = e.store.get(&key).await.unwrap().unwrap().value.len();
    let pad = torngat_store::MAX_VALUE_LEN - len - 20;
    edit(&e.store, &segs, "compute", |v| {
        v["metadata"]["labels"]["pad"] = json!("x".repeat(pad));
    })
    .await;
    let one = format!("{BASE}/vm-1");
    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (_, vm) = call(&e.app, "GET", &one, None, true).await;
    assert!(vm["metadata"].get("delete_time").is_none(), "not marked");
    let create_uri = format!("/v1/{}", create["name"].as_str().unwrap());
    let (_, c) = call(&e.app, "GET", &create_uri, None, true).await;
    assert_eq!(c, create, "still pending");
    assert_eq!(vm["status"]["pending_operation"], create["id"]);

    edit(&e.store, &segs, "compute", |v| {
        v["metadata"]["labels"] = json!({});
    })
    .await;
    let (s, op) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(false)), "{op}");
    assert_ne!(op["id"], create["id"]);
    let (_, c2) = call(&e.app, "GET", &create_uri, None, true).await;
    only_cancelled(&create, &c2);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_id_makes_create_idempotent() {
    let e = env().await;
    let rid = "6f1c2f3e-0a4b-4c5d-8e9f-0123456789ab";
    let uri = format!("{BASE}?instance_id=vm-r&request_id={rid}");
    let (s1, op1) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    let (s2, op2) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    assert_eq!(op1["id"], op2["id"]);
    // Same request_id for another resource is refused.
    let (s, _) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-other&request_id={rid}"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    e.store.shutdown().await.unwrap();
}

/// A request id claimed for a name, whose operation was never written, while an instance of that
/// name exists: since the instance and its operation are created in one write (#157), that
/// instance was made by another request. The retry is told so; no operation is made up for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_of_a_claim_without_its_operation_answers_already_exists() {
    let e = env().await;
    // The instance, created by a request without this request id.
    let (s, other) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-r"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{other}");
    // A claim of the request id for the same name whose attempt never wrote its operation.
    let rid = "6f1c2f3e-0a4b-4c5d-8e9f-0123456789ac";
    let op_id = "0193a000-0000-7000-8000-00000000abcd";
    let claim =
        torngat_store::Key::new("ops", ["requests", "orgs", "acme", "projects", "web", rid])
            .unwrap();
    let rec = json!({"v": 1, "target": "orgs/acme/projects/web/instances/vm-r", "operation": op_id,
        "spec": spec(), "labels": {}, "project_uid": project_uid(&e).await});
    e.store
        .put(
            claim,
            serde_json::to_vec(&rec).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();

    let uri = format!("{BASE}?instance_id=vm-r&request_id={rid}");
    let (s, v) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["status"], "ALREADY_EXISTS", "{v}");
    let op_key = op_key(op_id);
    assert!(
        e.store.get(&op_key).await.unwrap().is_none(),
        "no operation written for a create this request did not make"
    );
    let (s, _) = call(
        &e.app,
        "GET",
        &format!("/v1/orgs/acme/projects/web/operations/{op_id}"),
        None,
        true,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // The instance is the other request's, untouched.
    let (s, inst) = call(&e.app, "GET", &format!("{BASE}/vm-r"), None, true).await;
    assert_eq!(s, StatusCode::OK, "{inst}");
    assert_eq!(inst["status"]["pending_operation"], other["id"]);
    e.store.shutdown().await.unwrap();
}

/// The same replay, while the first attempt writes its instance and operation after the replay
/// read the operation and before it read the instance: the replay answers that operation, not
/// `ALREADY_EXISTS`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_answers_an_operation_written_between_its_reads() {
    use torngat_store::{Key, Precondition};
    let e = env().await;
    let rid = "6f1c2f3e-0a4b-4c5d-8e9f-0123456789ad";
    let op_id = "0193a000-0000-7000-8000-00000000abce";
    let target = "orgs/acme/projects/web/instances/vm-r";
    let claim = Key::new("ops", ["requests", "orgs", "acme", "projects", "web", rid]).unwrap();
    let rec = json!({"v": 1, "target": target, "operation": op_id, "spec": spec(), "labels": {},
        "project_uid": project_uid(&e).await});
    e.store
        .put(
            claim,
            serde_json::to_vec(&rec).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    // The replay's first read of the instance waits until the first attempt has written.
    let inst_key = Key::new("compute", target.split('/')).unwrap();
    let (reached, release) = e.store.pause_next_get(inst_key.clone());
    let app = e.app.clone();
    let uri = format!("{BASE}?instance_id=vm-r&request_id={rid}");
    let replay =
        tokio::spawn(
            async move { call(&app, "POST", &uri, Some(json!({"spec": spec()})), true).await },
        );
    reached.await.unwrap();
    // The first attempt's write of the instance and its operation (one transaction in
    // `create_instance`; two writes here, both done before the replay goes on, which is the same
    // to it). The replay only checks that the instance's key exists.
    let op = json!({"id": op_id, "target": target, "done": false});
    for (key, value) in [(op_key(op_id), op), (inst_key, json!({"first": "attempt"}))] {
        e.store
            .put(
                key,
                serde_json::to_vec(&value).unwrap(),
                Precondition::Absent,
            )
            .await
            .unwrap();
    }
    release.send(()).unwrap();
    let (s, v) = replay.await.unwrap();
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["id"], op_id, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A create whose client goes away (its request future dropped, as hyper does when the connection
/// closes) still writes its instance and operation: a retry with the same request id gets that
/// operation (#157, owner's decision Q352 a). The claim is in the create's write since #555, after
/// which nothing is left to do, so the client goes away between two attempts of that write: the
/// first found a claim of the id from before the update, which the second replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_finishes_when_its_client_goes_away_after_the_claim() {
    use torngat_store::Key;
    let e = env().await;
    let rid = "6f1c2f3e-0a4b-4c5d-8e9f-0123456789ae";
    let claim = Key::new("ops", ["requests", "orgs", "acme", "projects", "web", rid]).unwrap();
    let target = "orgs/acme/projects/web/instances/vm-gone";
    let old = json!({"target": target, "operation": uid_of("old")});
    let old = serde_json::to_vec(&old).unwrap();
    let absent = torngat_store::Precondition::Absent;
    let old = e.store.put(claim.clone(), old, absent).await.unwrap();
    // The create reads the claim once its first write is refused.
    let (reached, release) = e.store.pause_next_get(claim.clone());
    let app = e.app.clone();
    let uri = format!("{BASE}?instance_id=vm-gone&request_id={rid}");
    let first = {
        let uri = uri.clone();
        tokio::spawn(
            async move { call(&app, "POST", &uri, Some(json!({"spec": spec()})), true).await },
        )
    };
    reached.await.unwrap();
    // The client goes away: its request's future is dropped while the create reads the claim.
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    release.send(()).unwrap_or(());
    // The create goes on without its client, and no retry does it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let rec: Value = loop {
        let now = e.store.get(&claim).await.unwrap().unwrap();
        if now.revision != old {
            break serde_json::from_slice(&now.value).unwrap();
        }
        assert!(tokio::time::Instant::now() < deadline, "the create ended");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let (s, v) = loop {
        let (s, v) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
        if s != StatusCode::SERVICE_UNAVAILABLE || tokio::time::Instant::now() > deadline {
            break (s, v);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["id"], rec["operation"], "{v}");
    let (s, inst) = call(&e.app, "GET", &format!("{BASE}/vm-gone"), None, true).await;
    assert_eq!(s, StatusCode::OK, "{inst}");
    assert_eq!(inst["status"]["pending_operation"], rec["operation"]);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_invalid_input() {
    let e = env().await;
    for (uri, body) in [
        (
            format!("{BASE}?instance_id=Bad_Name"),
            json!({"spec": spec()}),
        ),
        (
            format!("{BASE}?instance_id=vm-x"),
            json!({"spec": {"vcpus": 0, "memory_mib": 2048}}),
        ),
        (
            format!("{BASE}?instance_id=vm-x"),
            json!({"spec": spec(), "labels": {"Bad Key": "v"}}),
        ),
        (format!("{BASE}?instance_id=vm-x"), json!({"nospec": 1})),
        (
            format!("{BASE}?instance_id=vm-x&request_id=not-a-uuid"),
            json!({"spec": spec()}),
        ),
        (
            "/v1/orgs/ACME/projects/web/instances?instance_id=vm-x".to_owned(),
            json!({"spec": spec()}),
        ),
    ] {
        let (s, v) = call(&e.app, "POST", &uri, Some(body), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{uri}: {v}");
        assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{uri}");
    }
    // Oversized body.
    let big = json!({"spec": spec(), "labels": {"k": "x".repeat(300 * 1024)}});
    let (s, _) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-big"),
        Some(big),
        true,
    )
    .await;
    assert!(
        s == StatusCode::PAYLOAD_TOO_LARGE || s == StatusCode::BAD_REQUEST,
        "{s}"
    );
    // Path names are validated (no traversal into other keys).
    let (s, _) = call(
        &e.app,
        "GET",
        &format!("{BASE}/..%2F..%2Fplatform"),
        None,
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    e.store.shutdown().await.unwrap();
}

/// No claim is stored, by a create or by a change; an instance that an earlier version stored with
/// one can be read, relabelled, and changed without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claims_are_refused_at_a_create_and_at_a_change() {
    let e = env().await;
    let refused = |(s, v): (StatusCode, Value)| {
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{v}");
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains("claims are not available yet"), "{said}");
    };
    let mut claims = spec();
    claims["claims"] = json!(["gpu"]);
    let with = json!({"spec": claims});
    // Of a change: a field left out is kept.
    let same = json!({"spec": {"vcpus": 4}});
    let without = json!({"spec": {"claims": []}});
    let uri = format!("{BASE}?instance_id=vm-1");
    refused(call(&e.app, "POST", &uri, Some(with.clone()), true).await);
    let one = format!("{BASE}/vm-1");
    let (s, _) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    refused(call(&e.app, "PATCH", &one, Some(with.clone()), true).await);

    edit(&e.store, &instance_segs("vm-1"), "compute", |v| {
        assert_eq!(v["spec"]["claims"], json!([]));
        v["spec"]["claims"] = json!(["gpu"]);
    })
    .await;
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!((s, &v["spec"]["claims"]), (StatusCode::OK, &json!(["gpu"])));
    // The stored spec sent back whole changes nothing: nothing is written, the claims stay.
    let (s, again) = call(&e.app, "PATCH", &one, Some(with.clone()), true).await;
    assert_eq!((s, &again), (StatusCode::OK, &v));
    // With a change it is refused, the claims in it or left out.
    let mut changed = with;
    changed["spec"]["vcpus"] = json!(4);
    for body in [changed, same] {
        refused(call(&e.app, "PATCH", &one, Some(body), true).await);
    }
    let labels = json!({"labels": {"env": "dev"}});
    for (body, claims) in [(labels, json!(["gpu"])), (without, json!([]))] {
        let (s, v) = call(&e.app, "PATCH", &one, Some(body), true).await;
        assert_eq!((s, &v["spec"]["claims"]), (StatusCode::OK, &claims), "{v}");
    }
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_keys_and_user_data() {
    let e = env().await;
    let key =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINQ9QFLifAUDeIhOKWd3Wirj6tesOrGlrJtQ4rm3nxA4 me@host";
    let mut good = spec();
    good["ssh_keys"] = json!([key]);
    good["user_data"] = json!("#cloud-config\npackages: [nginx]\n");
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-k"),
        Some(json!({"spec": good})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&e.app, "GET", &format!("{BASE}/vm-k"), None, true).await;
    assert_eq!(v["spec"]["ssh_keys"], json!([key]));
    assert_eq!(v["spec"]["user_data"], good["user_data"]);
    for (bad, want) in [
        (json!({"ssh_keys": [key, "ssh-rsa nope"]}), "ssh_keys[1]"),
        (
            json!({"ssh_keys": [format!("command=\"/bin/sh\" {key}")]}),
            "ssh_keys[0]",
        ),
        (json!({"ssh_keys": vec![key; 33]}), "at most 32 ssh_keys"),
        (
            json!({"user_data": "x".repeat(64 * 1024 + 1)}),
            "user_data is at most",
        ),
    ] {
        let mut sp = spec();
        for (k, v) in bad.as_object().unwrap() {
            sp[k] = v.clone();
        }
        let (s, v) = call(
            &e.app,
            "POST",
            &format!("{BASE}?instance_id=vm-bad"),
            Some(json!({"spec": sp})),
            true,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{want}: {v}");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains(want), "{msg}");
    }
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_paginates_and_isolates_projects() {
    let e = env().await;
    for i in 0..5 {
        call(
            &e.app,
            "POST",
            &format!("{BASE}?instance_id=vm-{i}"),
            Some(json!({"spec": spec()})),
            true,
        )
        .await;
    }
    // Another project with a name that extends this one must not leak in.
    call(
        &e.app,
        "POST",
        "/v1/orgs/acme/projects/web-2/instances?instance_id=vm-z",
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    let (_, p1) = call(&e.app, "GET", &format!("{BASE}?page_size=2"), None, true).await;
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    let tok = p1["next_page_token"].as_str().unwrap();
    let (_, p2) = call(
        &e.app,
        "GET",
        &format!("{BASE}?page_size=10&page_token={tok}"),
        None,
        true,
    )
    .await;
    let names: Vec<&str> = p2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["vm-2", "vm-3", "vm-4"]);
    assert!(p2.get("next_page_token").is_none());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_paths_need_auth() {
    let e = env().await;
    let (s, _) = call(&e.app, "GET", "/v1/nope", None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&e.app, "GET", "/v1/nope", None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_etags_are_rejected() {
    let e = env().await;
    call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-e"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    let (_, vm) = call(&e.app, "GET", &format!("{BASE}/vm-e"), None, true).await;
    let good = vm["metadata"]["etag"]
        .as_str()
        .unwrap()
        .trim_matches('"')
        .to_owned();
    for bad in [
        good.clone(),
        format!("\"+{good}\""),
        format!("\"\"{good}\"\""),
        "\"\"".into(),
    ] {
        let (s, v) = call(
            &e.app,
            "PATCH",
            &format!("{BASE}/vm-e"),
            Some(json!({"etag": bad, "labels": {}})),
            true,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// The store revision of an etag the API gave, read with the codec, and the cluster it names.
fn token(etag: &Value) -> revision::RevisionToken {
    let text = etag.as_str().unwrap();
    let inner = text.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
    revision::RevisionToken::decode(inner).unwrap()
}

/// Etags are revision tokens of this cluster, on every path that gives or takes one (an object's
/// read, update and delete; a node's update, which sets its host target, and its removal). The
/// same position in another cluster (a restored one), and the plain number in quotes that etags
/// were before, are refused as stale (`409`); a text that is no token is a bad request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn etags_are_tokens_of_this_cluster_and_others_are_refused() {
    let e = env().await;
    let other = torngat_store::ClusterUid::from_bytes([0x12; 16]);
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-t"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let vm = format!("{BASE}/vm-t");
    let (_, cur) = call(&e.app, "GET", &vm, None, true).await;
    let read = token(&cur["metadata"]["etag"]);
    assert_eq!(read.cluster, testing::cluster());

    let foreign = json!(revision::etag(other, read.position).0);
    let old = json!(format!("\"{}\"", read.position));
    for (sent, status) in [
        (foreign.clone(), StatusCode::CONFLICT),
        (old.clone(), StatusCode::CONFLICT),
        (json!("\"A!\""), StatusCode::BAD_REQUEST),
    ] {
        let body = json!({"etag": sent, "labels": {"a": "b"}});
        let (s, v) = call(&e.app, "PATCH", &vm, Some(body), true).await;
        assert_eq!(s, status, "{sent}: {v}");
        let q = sent.as_str().unwrap().replace('"', "%22");
        let (s, v) = call(&e.app, "DELETE", &format!("{vm}?etag={q}"), None, true).await;
        assert_eq!(s, status, "{sent}: {v}");
    }
    let (_, now) = call(&e.app, "GET", &vm, None, true).await;
    assert_eq!(now, cur, "nothing changed");

    let body = json!({"etag": cur["metadata"]["etag"], "labels": {"a": "b"}});
    let (s, changed) = call(&e.app, "PATCH", &vm, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "{changed}");
    let written = token(&changed["metadata"]["etag"]);
    assert_eq!(written.cluster, testing::cluster());
    assert!(written.position > read.position);
    let (_, now) = call(&e.app, "GET", &vm, None, true).await;
    assert_eq!(now["metadata"]["etag"], changed["metadata"]["etag"]);

    // A node: its update (through the objects' common path) and its removal.
    add_node(&e.store, "n1").await;
    let n1 = "/v1/platform/nodes/n1";
    let (_, node) = call(&e.app, "GET", n1, None, true).await;
    let at = token(&node["metadata"]["etag"]);
    assert_eq!(at.cluster, testing::cluster());
    let target = json!({"roles": ["compute"], "host_version": "2026.2.0"});
    for sent in [
        json!(revision::etag(other, at.position).0),
        json!(format!("\"{}\"", at.position)),
    ] {
        let body = json!({"etag": sent, "spec": target});
        let (s, v) = call(&e.app, "PATCH", n1, Some(body), true).await;
        assert_eq!(s, StatusCode::CONFLICT, "{sent}: {v}");
        let q = sent.as_str().unwrap().replace('"', "%22");
        let (s, v) = call(&e.app, "DELETE", &format!("{n1}?etag={q}"), None, true).await;
        assert_eq!(s, StatusCode::CONFLICT, "{sent}: {v}");
    }
    let body = json!({"etag": node["metadata"]["etag"], "spec": target});
    let (s, v) = call(&e.app, "PATCH", n1, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["host_version"], "2026.2.0");
    assert_eq!(token(&v["metadata"]["etag"]).cluster, testing::cluster());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_duplicate_creates_share_one_operation() {
    let e = env().await;
    let rid = "0a1b2c3d-0000-4000-8000-000000000001";
    let uri = format!("{BASE}?instance_id=vm-c&request_id={rid}");
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = e.app.clone();
        let uri = uri.clone();
        set.spawn(
            async move { call(&app, "POST", &uri, Some(json!({"spec": spec()})), true).await },
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    while let Some(r) = set.join_next().await {
        let (s, op) = r.unwrap();
        // Every duplicate either gets the operation or is told to retry; never ALREADY_EXISTS.
        assert!(
            s == StatusCode::OK || s == StatusCode::SERVICE_UNAVAILABLE,
            "{s} {op}"
        );
        if s == StatusCode::OK {
            ids.insert(op["id"].as_str().unwrap().to_owned());
        }
    }
    assert_eq!(ids.len(), 1);
    // A retry after the dust settles returns the same operation.
    let (s, op) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::OK);
    assert!(ids.contains(op["id"].as_str().unwrap()));
    // The same request id in another project is independent.
    let (s, _) = call(
        &e.app,
        "POST",
        &format!("/v1/orgs/acme/projects/other/instances?instance_id=vm-c&request_id={rid}"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_tokens_show_the_secret_once() {
    let e = env().await;
    const T: &str = "/v1/platform/joinTokens";
    let (s, _) = call(&e.app, "POST", T, Some(json!({})), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, t) = call(
        &e.app,
        "POST",
        T,
        Some(json!({"node": "n2", "ttl_seconds": 3600, "description": "rack 4"})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", t["error"]);
    let text = t["token"].as_str().unwrap();
    let (tok, ca) = torngat_pki::JoinToken::parse(text).unwrap();
    assert_eq!(ca, torngat_pki::CaHash([7; 32]));
    assert_eq!(tok.id(), t["name"].as_str().unwrap());
    assert_eq!(t["node"], "n2");

    // Never shown again.
    let (s, l) = call(&e.app, "GET", T, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(l["items"].as_array().unwrap().len(), 1);
    assert!(l["items"][0].get("token").is_none());
    assert!(!l.to_string().contains(text.split('.').nth(2).unwrap()));
    let one = format!("{T}/{}", tok.id());
    let (s, g) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert!(g.get("token").is_none());

    // Validation.
    for bad in [
        json!({"ttl_seconds": 1}),
        json!({"ttl_seconds": 99_999_999}),
        json!({"node": "Bad_Name"}),
        json!({"description": "a\nb"}),
        json!({"secret_sha256": "00"}),
    ] {
        let (s, v) = call(&e.app, "POST", T, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} -> {}", v["error"]);
    }
    let (s, _) = call(&e.app, "GET", &format!("{T}/not-an-id"), None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Revoke.
    let (s, _) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// A join token bound to `node` (or to none), written straight into the store as a token made
/// before the node joined, whatever is there now: its id.
async fn stored_token(store: &Store, node: Option<&str>) -> String {
    let t = torngat_pki::JoinToken::generate().unwrap();
    let rec = t.record(
        node.map(|n| torngat_api::Name::new(n).unwrap()),
        time::Duration::hours(1),
        String::new(),
    );
    store
        .put(
            torngat_store::Key::new("platform", ["jointokens", t.id()]).unwrap(),
            serde_json::to_vec(&rec).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    t.id().to_owned()
}

/// The ids of the stored join tokens, as the API lists them, sorted.
async fn token_ids(e: &Env) -> Vec<String> {
    let (s, l) = call(
        &e.app,
        "GET",
        "/v1/platform/joinTokens?page_size=1000",
        None,
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{l}");
    let mut ids: Vec<String> = l["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

/// #181 (owner's decision Q185 a): a join token bound to a name is not made while that name has
/// a node record or an identity, and nothing is stored; once the node is removed, it is. A token
/// bound to no name, or to a name only registered in advance, is made as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_not_made_for_a_name_in_use() {
    let e = env().await;
    const T: &str = "/v1/platform/joinTokens";
    add_node(&e.store, "n1").await;
    // An identity without a record (enrolled by an earlier release): in use too.
    e.store
        .put(
            torngat_store::Key::new("platform", ["nodeidentities", "n3"]).unwrap(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    for node in ["n1", "n3"] {
        let (s, v) = call(&e.app, "POST", T, Some(json!({"node": node})), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{node}: {}", v["error"]);
        assert_eq!(
            v["error"]["status"], "FAILED_PRECONDITION",
            "{node}: {}",
            v["error"]
        );
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains(&format!("the node {node} exists")), "{msg}");
        // The answer's secret is never printed, even when this fails.
        assert!(v.get("token").is_none(), "{node}: a token was made");
    }
    assert!(token_ids(&e).await.is_empty(), "nothing stored");
    // No name, a free name, a name registered in advance: made.
    let (s, v) = register(&e, "n4", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for body in [json!({}), json!({"node": "n2"}), json!({"node": "n4"})] {
        let (s, v) = call(&e.app, "POST", T, Some(body.clone()), true).await;
        assert_eq!(s, StatusCode::OK, "{body}: {}", v["error"]);
    }
    // Once the node is removed, its name takes a token.
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&e.app, "POST", T, Some(json!({"node": "n1"})), true).await;
    assert_eq!(s, StatusCode::OK, "{}", v["error"]);
    assert_eq!(v["node"], "n1");
    assert_eq!(token_ids(&e).await.len(), 4);
    e.store.shutdown().await.unwrap();
}

/// #181 (owner's decision Q185 a): removing a node deletes every join token bound to its name,
/// more than one page of them included; a token bound to another name, or to none, is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_s_removal_deletes_the_tokens_bound_to_its_name() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    e.store
        .put(
            torngat_store::Key::new("platform", ["nodeidentities", "n1"]).unwrap(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    // Made before the node joined (none can be made while it is there).
    for _ in 0..105 {
        stored_token(&e.store, Some("n1")).await;
    }
    let mut kept = vec![
        stored_token(&e.store, Some("n2")).await,
        stored_token(&e.store, None).await,
    ];
    kept.sort();
    assert_eq!(token_ids(&e).await.len(), 107);
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(token_ids(&e).await, kept);
    e.store.shutdown().await.unwrap();
}

/// #181: a token record this release cannot decode (as a newer release may write it during an
/// update) is still deleted with the node its `node` names; one naming another node, or none, is
/// kept; a record that is not JSON at all refuses the removal (the node is put back), naming its
/// key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_s_removal_deletes_its_tokens_this_release_cannot_decode() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let token = |id: &str| torngat_store::Key::new("platform", ["jointokens", id]).unwrap();
    let put = async |id: &str, value: Vec<u8>| {
        e.store
            .put(token(id), value, torngat_store::Precondition::Absent)
            .await
            .unwrap();
    };
    let newer = |node: Option<&str>| {
        serde_json::to_vec(&json!({"id": "x", "secret_sha256": "00", "node": node,
            "description": "", "create_time": "2026-12-15T00:00:00Z",
            "expire_time": "2026-12-16T00:00:00Z", "a_later_field": true}))
        .unwrap()
    };
    put("00000000000000a1", newer(Some("n1"))).await;
    put("00000000000000a2", newer(Some("n2"))).await;
    put("00000000000000a3", newer(None)).await;
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let held = async |id: &str| e.store.get(&token(id)).await.unwrap().is_some();
    assert!(!held("00000000000000a1").await, "bound to n1: deleted");
    assert!(held("00000000000000a2").await, "bound to n2: kept");
    assert!(held("00000000000000a3").await, "bound to none: kept");

    // Not JSON: the removal is refused and the node put back.
    add_node(&e.store, "n3").await;
    put("00000000000000a4", b"\x00not json".to_vec()).await;
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n3", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("platform/jointokens/00000000000000a4"),
        "{msg}"
    );
    // Put back: its phase as before the removal, and not made ineligible.
    let (s, n3) = call(&e.app, "GET", "/v1/platform/nodes/n3", None, true).await;
    assert_eq!(s, StatusCode::OK, "{n3}");
    assert_eq!(n3["status"]["phase"], "provisioning", "{n3}");
    assert_ne!(n3["spec"]["placement"], "ineligible", "{n3}");
    assert!(held("00000000000000a4").await);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tpm_policy_can_be_read_and_changed() {
    let e = env().await;
    const T: &str = "/v1/platform/settings/tpm";
    let (s, _) = call(&e.app, "GET", T, None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&e.app, "PUT", T, Some(json!({"required": false})), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, v) = call(&e.app, "GET", T, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"required": true}));

    let (s, v) = call(&e.app, "PUT", T, Some(json!({"required": false})), true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"required": false}));
    let (s, v) = call(&e.app, "GET", T, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"required": false}));

    let (s, _) = call(
        &e.app,
        "PUT",
        T,
        Some(json!({"required": true, "extra": 1})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = call(&e.app, "GET", T, None, true).await;
    assert_eq!(v, json!({"required": false}));
    e.store.shutdown().await.unwrap();
}

/// The cluster level is for administrators only, and only its hold can be set: the level itself
/// is the leader's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cluster_level_can_be_read_and_held_by_an_administrator() {
    let e = env().await;
    const L: &str = "/v1/platform/settings/level";
    for (m, body) in [("GET", None), ("PUT", Some(json!({"hold": true})))] {
        let (s, _) = call(&e.app, m, L, body, false).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m}");
    }
    let (s, v) = call(&e.app, "GET", L, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"level": "2026.1", "hold": false}));

    let (s, v) = call(&e.app, "PUT", L, Some(json!({"hold": true})), true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"level": "2026.1", "hold": true}));
    let (_, v) = call(&e.app, "GET", L, None, true).await;
    assert_eq!(v, json!({"level": "2026.1", "hold": true}));
    let (s, v) = call(&e.app, "PUT", L, Some(json!({"hold": false})), true).await;
    assert_eq!(
        (s, v),
        (StatusCode::OK, json!({"level": "2026.1", "hold": false}))
    );

    // The level cannot be set through the API, and nothing else is taken.
    for bad in [
        json!({"hold": true, "level": "2030.1"}),
        json!({"level": "2030.1"}),
        json!({}),
        json!({"hold": "yes"}),
    ] {
        let (s, _) = call(&e.app, "PUT", L, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (_, v) = call(&e.app, "GET", L, None, true).await;
    assert_eq!(v, json!({"level": "2026.1", "hold": false}));
    e.store.shutdown().await.unwrap();
}

const STREAMS: &str = "/v1/platform/settings/nodestreams";

/// [`call`] with `body` sent as it is, as JSON: what is not JSON.
async fn call_raw(
    app: &Router,
    method: &str,
    uri: &str,
    body: Vec<u8>,
    auth: bool,
) -> (StatusCode, Vec<u8>) {
    let key = if auth {
        testing::admin()
    } else {
        ClientKey(None)
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .extension(key)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

/// Q452 a (#257): a body the API cannot read (not JSON, a value of the wrong type, an unknown
/// variant or field, the node update's own reader) is refused `400 INVALID_ARGUMENT` with one fixed
/// message, which repeats nothing of the body: no value, no key, no parser text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_that_does_not_read_is_refused_without_repeating_it() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    // Shaped as a line of a private key; not a real one.
    let secret = "o8hBaJm3nWq7fXr2Kd9LpE5ZsYtU1vGcHx4iMbN6eQ";
    let create = format!("{BASE}?instance_id=v");
    let pool = format!("{POOLS}?storage_pool_id=p");
    let cases: Vec<(&str, &str, String)> = vec![
        ("POST", &create, format!(r#"{{"spec": "{secret}"}}"#)),
        (
            "POST",
            &create,
            format!(r#"{{"spec": {{"vcpus": "{secret}"}}}}"#),
        ),
        (
            "POST",
            &create,
            format!(r#"{{"{secret}": 1, "spec": {{}}}}"#),
        ),
        // What notes the fields that a type ignores (`merge::Known`): a valid spec and one key
        // more.
        (
            "POST",
            &pool,
            format!(
                r#"{{"spec": {{"node": "n1", "driver": "lvm", "source": "data", "{secret}": 1}}}}"#
            ),
        ),
        ("POST", &create, format!(r#"{{"spec": {secret}"#)),
        ("PUT", STREAMS, format!(r#"{{"streams": "{secret}"}}"#)),
        (
            "PUT",
            "/v1/platform/settings/tpm",
            format!(r#"{{"required": "{secret}"}}"#),
        ),
        (
            "PATCH",
            "/v1/platform/nodes/n1",
            format!(r#"{{"spec": {{"roles": ["{secret}"]}}}}"#),
        ),
        (
            "PATCH",
            "/v1/platform/nodes/n1",
            format!(r#"{{"spec": {{"{secret}": 1}}}}"#),
        ),
        (
            "PATCH",
            "/v1/platform/nodes/n1",
            format!(r#"{{"spec": "{secret}"}}"#),
        ),
    ];
    for (method, uri, body) in cases {
        let (s, answer) = call_raw(&e.app, method, uri, body.clone().into_bytes(), true).await;
        let v: Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(s, StatusCode::BAD_REQUEST, "{method} {uri} {body}: {v}");
        assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{v}");
        assert_eq!(
            v["error"]["message"],
            "invalid request body: it is not the JSON this request takes (what was sent is not \
             repeated)",
            "{method} {uri} {body}"
        );
        // No part of the body, of 6 bytes or more, is in the answer.
        let shown = String::from_utf8_lossy(&answer);
        for part in body.as_bytes().windows(6) {
            let part = String::from_utf8_lossy(part);
            assert!(!shown.contains(&*part), "{body} answered {part:?}: {shown}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The answer of a body refused with axum's own text (no JSON content type, over the size
/// limit, `handlers::body`): `400 INVALID_ARGUMENT`, and no part of `secret` in it (#257).
async fn refused_without(app: &Router, req: Request<Body>, secret: &str) -> String {
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let shown = String::from_utf8_lossy(&bytes).into_owned();
    for part in secret.as_bytes().windows(6) {
        let part = String::from_utf8_lossy(part);
        assert!(!shown.contains(&*part), "answered {part:?}: {shown}");
    }
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{v}");
    v["error"]["message"].as_str().unwrap().to_owned()
}

/// #257: the two body refusals that keep axum's text (a body without the JSON content type, a
/// body over `MAX_BODY`) repeat nothing of the body either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_refused_for_its_type_or_size_is_not_repeated() {
    let e = env().await;
    let secret = "o8hBaJm3nWq7fXr2Kd9LpE5ZsYtU1vGcHx4iMbN6eQ";
    let uri = format!("{BASE}?instance_id=v");
    let request = |content_type: &str, body: String| {
        Request::builder()
            .method("POST")
            .uri(&uri)
            .extension(testing::admin())
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap()
    };
    let body =
        format!(r#"{{"spec": {{"vcpus": 2, "memory_mib": 2048}}, "labels": {{"k": "{secret}"}}}}"#);
    let said = refused_without(&e.app, request("text/plain", body), secret).await;
    assert!(said.contains("Content-Type"), "{said}");
    let big = format!(
        r#"{{"spec": {{"vcpus": 2, "memory_mib": 2048}}, "labels": {{"k": "{}"}}}}"#,
        secret.repeat(torngat_apiserver::MAX_BODY / secret.len() + 1)
    );
    let said = refused_without(&e.app, request("application/json", big), secret).await;
    assert!(said.starts_with("invalid request body:"), "{said}");
    e.store.shutdown().await.unwrap();
}

/// #257: a boot setting that lists a SHA-256 twice is refused, and the answer does not repeat it
/// (it may be a key in hex sent by mistake).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_boot_signer_listed_twice_is_not_repeated() {
    let e = env().await;
    let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let body = json!({"required": false, "pk": [], "kek": [], "db": [hex, hex], "boot": []});
    let (s, answer) = call_raw(
        &e.app,
        "PUT",
        "/v1/platform/settings/boot",
        body.to_string().into_bytes(),
        true,
    )
    .await;
    let shown = String::from_utf8_lossy(&answer);
    assert_eq!(s, StatusCode::BAD_REQUEST, "{shown}");
    assert!(shown.contains("listed twice"), "{shown}");
    assert!(!shown.contains(&hex[..16]), "{shown}");
    e.store.shutdown().await.unwrap();
}

/// Where the setting is stored: the key the controllers' node index reads.
fn node_streams_key() -> torngat_store::Key {
    torngat_store::Key::new("platform", ["settings", "nodestreams"]).unwrap()
}

/// The setting and its etag apart.
fn streams_and_etag(mut v: Value) -> (Value, Value) {
    let etag = v
        .as_object_mut()
        .and_then(|o| o.remove("etag"))
        .unwrap_or(Value::Null);
    (v, etag)
}

/// Where nodes take their `Sync` stream (#144 7d-2, `docs/SECURITY-NOTES.md`, **streams off the
/// leader**): read and written by administrators only; no record reads `leader`; a `PUT` stores
/// exactly the versioned record the controllers read (the known answer of
/// `node_streams_known_answer`), and its body is checked for its form only (another value, an
/// unknown field, a missing field, not JSON: `400`); with the etag a `GET` gave, the write is
/// made only if the setting has not changed since (`409`); a stored value that does not decode
/// is a `500`, never read as a value, and a `PUT` without an etag replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_streams_setting_is_read_and_set_by_an_administrator() {
    let e = env().await;
    for (m, body) in [("GET", None), ("PUT", Some(json!({"streams": "voters"})))] {
        let (s, _) = call(&e.app, m, STREAMS, body, false).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m}");
    }
    assert!(e.store.get(&node_streams_key()).await.unwrap().is_none());

    // No record: `leader`, at the etag of revision 0.
    let (s, v) = call(&e.app, "GET", STREAMS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let none = revision::etag(testing::cluster(), 0).0;
    assert_eq!(
        streams_and_etag(v),
        (json!({"streams": "leader"}), json!(none))
    );

    let (s, v) = call(
        &e.app,
        "PUT",
        STREAMS,
        Some(json!({"streams": "voters"})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (v, put_etag) = streams_and_etag(v);
    assert_eq!(v, json!({"streams": "voters"}));
    let (v, etag) = streams_and_etag(call(&e.app, "GET", STREAMS, None, true).await.1);
    assert_eq!((v, &etag), (json!({"streams": "voters"}), &put_etag));
    // Stored as the record the controllers read, byte for byte.
    let raw = e
        .store
        .get(&node_streams_key())
        .await
        .unwrap()
        .unwrap()
        .value;
    assert_eq!(raw, br#"{"version":1,"streams":"voters"}"#);

    for bad in [
        json!({"streams": "all"}),
        json!({"streams": "Voters"}),
        json!({"streams": "voters", "version": 1}),
        json!({"streams": "voters", "extra": 1}),
        json!({}),
        json!({"etag": etag.clone()}),
        json!("voters"),
        json!({"streams": "voters", "etag": "nope"}),
    ] {
        let (s, v) = call(&e.app, "PUT", STREAMS, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let (s, v) = call_raw(&e.app, "PUT", STREAMS, b"{not json".to_vec(), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v:?}");
    let (v, _) = streams_and_etag(call(&e.app, "GET", STREAMS, None, true).await.1);
    assert_eq!(v, json!({"streams": "voters"}), "unchanged");

    // With the etag read: taken once; a second change from the same reading is refused and
    // changes nothing; the etag of revision 0 once a record exists is refused too.
    let (s, v) = call(
        &e.app,
        "PUT",
        STREAMS,
        Some(json!({"streams": "leader", "etag": etag.clone()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for stale in [etag, json!(none)] {
        let (s, v) = call(
            &e.app,
            "PUT",
            STREAMS,
            Some(json!({"streams": "voters", "etag": stale})),
            true,
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    let (v, _) = streams_and_etag(call(&e.app, "GET", STREAMS, None, true).await.1);
    assert_eq!(v, json!({"streams": "leader"}));
    let raw = e.store.get(&node_streams_key()).await.unwrap().unwrap();
    assert_eq!(raw.value, br#"{"version":1,"streams":"leader"}"#);

    // A stored value that does not decode (another version) is never read as a value; a `PUT`
    // without an etag replaces it.
    e.store
        .put(
            node_streams_key(),
            br#"{"version":2,"streams":"voters"}"#.to_vec(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let (s, _) = call(&e.app, "GET", STREAMS, None, true).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (s, v) = call(
        &e.app,
        "PUT",
        STREAMS,
        Some(json!({"streams": "voters"})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (v, _) = streams_and_etag(call(&e.app, "GET", STREAMS, None, true).await.1);
    assert_eq!(v, json!({"streams": "voters"}));
    e.store.shutdown().await.unwrap();
}

/// Q151 a: `voters` is not checked against the cluster level: it is taken while an administrator
/// holds the level, as at any other time (the admin guide says when to turn it on).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn put_voters_is_not_checked_against_the_level() {
    let e = env().await;
    let (s, _) = call(
        &e.app,
        "PUT",
        "/v1/platform/settings/level",
        Some(json!({"hold": true})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(
        &e.app,
        "PUT",
        STREAMS,
        Some(json!({"streams": "voters"})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let raw = e.store.get(&node_streams_key()).await.unwrap().unwrap();
    assert_eq!(raw.value, br#"{"version":1,"streams":"voters"}"#);
    e.store.shutdown().await.unwrap();
}

const NEW_NODES: &str = "/v1/platform/settings/defaultnoderoles";

/// Where the automatic setup is stored: the key the controller's join reads.
fn new_nodes_key() -> torngat_store::Key {
    torngat_store::Key::new("platform", ["settings", "newnodes"]).unwrap()
}

/// The roles new nodes receive at their join (#167, `docs/SECURITY-NOTES.md`, **automatic
/// setup**): read and written by administrators only (no key, another key: `401`); no record
/// reads no role; a `PUT` stores exactly the versioned record the join reads (the known answer of
/// `the_new_nodes_setting_known_answer`); with the etag a `GET` gave, the write is made only if
/// the setting has not changed since (`409`); a stored value that does not decode is a `500`,
/// never read as a value, and a `PUT` without an etag replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_administrator_sets_the_new_nodes_setting() {
    let e = env().await;
    let put = || Some(json!({"roles": ["compute"]}));
    for (m, body) in [("GET", None), ("PUT", put())] {
        let (s, _) = call(&e.app, m, NEW_NODES, body.clone(), false).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m}");
        let (s, _) = call_as(&e.app, m, NEW_NODES, body, other_key()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m}");
    }
    assert!(e.store.get(&new_nodes_key()).await.unwrap().is_none());

    // No record: no role, at the etag of revision 0.
    let (s, v) = call(&e.app, "GET", NEW_NODES, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let none = revision::etag(testing::cluster(), 0).0;
    assert_eq!(streams_and_etag(v), (json!({"roles": []}), json!(none)));

    let (s, v) = call(&e.app, "PUT", NEW_NODES, put(), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (v, put_etag) = streams_and_etag(v);
    assert_eq!(v, json!({"roles": ["compute"]}));
    let (v, etag) = streams_and_etag(call(&e.app, "GET", NEW_NODES, None, true).await.1);
    assert_eq!((v, &etag), (json!({"roles": ["compute"]}), &put_etag));
    // Stored as the record the join reads, byte for byte.
    let raw = e.store.get(&new_nodes_key()).await.unwrap().unwrap().value;
    assert_eq!(raw, br#"{"version":1,"roles":["compute"]}"#);

    // With the etag read: taken once; a second change from the same reading is refused and
    // changes nothing; the etag of revision 0 once a record exists is refused too.
    let (s, v) = call(
        &e.app,
        "PUT",
        NEW_NODES,
        Some(json!({"roles": ["storage", "compute"], "etag": etag.clone()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for stale in [etag, json!(none)] {
        let (s, v) = call(
            &e.app,
            "PUT",
            NEW_NODES,
            Some(json!({"roles": [], "etag": stale})),
            true,
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    let raw = e.store.get(&new_nodes_key()).await.unwrap().unwrap().value;
    assert_eq!(raw, br#"{"version":1,"roles":["compute","storage"]}"#);

    // No role at all: stored as such, and read back as no role.
    let (s, v) = call(&e.app, "PUT", NEW_NODES, Some(json!({"roles": []})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let raw = e.store.get(&new_nodes_key()).await.unwrap().unwrap().value;
    assert_eq!(raw, br#"{"version":1,"roles":[]}"#);

    // A stored value that does not decode (another version) is never read as a value; a `PUT`
    // without an etag replaces it.
    e.store
        .put(
            new_nodes_key(),
            br#"{"version":2,"roles":["compute"]}"#.to_vec(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let (s, _) = call(&e.app, "GET", NEW_NODES, None, true).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (s, v) = call(&e.app, "PUT", NEW_NODES, put(), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (v, _) = streams_and_etag(call(&e.app, "GET", NEW_NODES, None, true).await.1);
    assert_eq!(v, json!({"roles": ["compute"]}));
    e.store.shutdown().await.unwrap();
}

/// #167 (owner's decision Q251 a): the automatic setup gives `compute`, `storage` and `gateway`
/// only. A role that makes a member of the store, an unknown role name, a body of another form or
/// not JSON is refused (`400`), and the setting is as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_setup_refuses_member_roles_and_unknown_roles() {
    let e = env().await;
    let (s, v) = call(
        &e.app,
        "PUT",
        NEW_NODES,
        Some(json!({"roles": ["compute", "storage", "gateway"]})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let before = e.store.get(&new_nodes_key()).await.unwrap().unwrap();
    for bad in [
        json!({"roles": ["controller"]}),
        json!({"roles": ["compute", "standby-controller"]}),
        json!({"roles": ["worker"]}),
        json!({"roles": ["Compute"]}),
        json!({"roles": "compute"}),
        json!({"roles": ["compute"], "version": 1}),
        json!({"roles": ["compute"], "extra": 1}),
        json!({}),
        json!(["compute"]),
        json!({"roles": ["compute"], "etag": "nope"}),
    ] {
        let (s, v) = call(&e.app, "PUT", NEW_NODES, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let (s, v) = call_raw(&e.app, "PUT", NEW_NODES, b"{not json".to_vec(), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v:?}");
    let after = e.store.get(&new_nodes_key()).await.unwrap().unwrap();
    assert_eq!(
        (after.revision, after.value),
        (before.revision, before.value),
        "unchanged"
    );
    e.store.shutdown().await.unwrap();
}

const NODE_WRITES: &str = "/v1/platform/settings/nodewrites";

/// Where the node write budget's setting is stored (#158).
fn node_writes_key() -> torngat_store::Key {
    torngat_store::Key::new("platform", ["settings", "nodewrites"]).unwrap()
}

/// #158 (`docs/SECURITY-NOTES.md`, **node write budget**): the setting is read and written by
/// administrators only (no key, another key: `401`); no record reads 5 a second, a burst of 200,
/// `enforce`, each named a default (the product's defaults, owner's decision of 2026-12-19); a
/// `PUT` stores exactly the versioned record of the known answer
/// (`the_node_writes_setting_on_the_wire`) with only the fields given, so that `{"mode":"count"}`
/// leaves the rate and the burst to the release's defaults and `{}` returns every field to its
/// default; with the etag a `GET` gave, the write is made only if the setting has not changed
/// since (`409`); a stored value that does not decode is a `500`, never read as a value, and a
/// `PUT` without an etag replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_platform_administrator_sets_the_node_writes_setting() {
    let e = env().await;
    let all = json!({"writes_per_second": 10, "burst": 400, "mode": "enforce"});
    for (m, body) in [("GET", None), ("PUT", Some(all.clone()))] {
        let (s, _) = call(&e.app, m, NODE_WRITES, body.clone(), false).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m}");
        let (s, _) = call_as(&e.app, m, NODE_WRITES, body, other_key()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m}");
    }
    assert!(e.store.get(&node_writes_key()).await.unwrap().is_none());

    // No record: the defaults, each named, at the etag of revision 0.
    let every_default = json!({"writes_per_second": 5, "burst": 200, "mode": "enforce",
        "defaults": ["writes_per_second", "burst", "mode"]});
    let (s, v) = call(&e.app, "GET", NODE_WRITES, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let none = revision::etag(testing::cluster(), 0).0;
    assert_eq!(streams_and_etag(v), (every_default.clone(), json!(none)));

    let (s, v) = call(&e.app, "PUT", NODE_WRITES, Some(all.clone()), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (v, put_etag) = streams_and_etag(v);
    let enforce = json!({"writes_per_second": 10, "burst": 400, "mode": "enforce", "defaults": []});
    assert_eq!(v, enforce);
    let (v, etag) = streams_and_etag(call(&e.app, "GET", NODE_WRITES, None, true).await.1);
    assert_eq!((v, &etag), (enforce.clone(), &put_etag));
    let raw = e.store.get(&node_writes_key()).await.unwrap().unwrap();
    assert_eq!(
        raw.value,
        br#"{"version":1,"writes_per_second":10,"burst":400,"mode":"enforce"}"#
    );

    // With the etag read: taken once, and only the mode is stored; a second change from the same
    // reading, or the etag of revision 0 once a record exists, is refused and changes nothing.
    let (s, v) = call(
        &e.app,
        "PUT",
        NODE_WRITES,
        Some(json!({"mode": "count", "etag": etag.clone()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let count_only = json!({"writes_per_second": 5, "burst": 200, "mode": "count",
        "defaults": ["writes_per_second", "burst"]});
    assert_eq!(streams_and_etag(v).0, count_only);
    for stale in [etag, json!(none)] {
        let mut stale_put = all.clone();
        stale_put["etag"] = stale;
        let (s, v) = call(&e.app, "PUT", NODE_WRITES, Some(stale_put), true).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    let raw = e.store.get(&node_writes_key()).await.unwrap().unwrap();
    assert_eq!(raw.value, br#"{"version":1,"mode":"count"}"#);
    let (v, _) = streams_and_etag(call(&e.app, "GET", NODE_WRITES, None, true).await.1);
    assert_eq!(v, count_only);

    // An empty body: every field back to its default.
    let (s, v) = call(&e.app, "PUT", NODE_WRITES, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(streams_and_etag(v).0, every_default);
    let raw = e.store.get(&node_writes_key()).await.unwrap().unwrap();
    assert_eq!(raw.value, br#"{"version":1}"#);

    // A stored value that does not decode (another version, out of bounds, a mode not a string)
    // is never read as a value; a `PUT` without an etag replaces it.
    for stored in [
        &br#"{"version":2,"writes_per_second":5,"burst":200,"mode":"enforce"}"#[..],
        br#"{"version":1,"writes_per_second":0,"burst":200,"mode":"enforce"}"#,
        br#"{"version":1,"mode":{"count":null}}"#,
    ] {
        e.store
            .put(
                node_writes_key(),
                stored.to_vec(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        let (s, _) = call(&e.app, "GET", NODE_WRITES, None, true).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
        let (s, v) = call(&e.app, "PUT", NODE_WRITES, Some(all.clone()), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (v, _) = streams_and_etag(call(&e.app, "GET", NODE_WRITES, None, true).await.1);
        assert_eq!(v, enforce);
    }
    e.store.shutdown().await.unwrap();
}

/// #158: a rate out of 1 to 50 a second, a burst out of 50 to 5,000 (given alone or with the
/// others), another mode or a mode not a string, `null` for a field, an unknown field (the format
/// version included: it is set by the server; `defaults` too: it is the answer's), a bare string,
/// an array of the values, a field given twice or a body that is not JSON is refused (`400`), and
/// the setting is as it was. Both ends of each bound are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_node_writes_setting_refuses_values_out_of_bounds() {
    let e = env().await;
    let put = |rate: u64, burst: u64| json!({"writes_per_second": rate, "burst": burst, "mode": "enforce"});
    for (rate, burst) in [(1, 50), (50, 5_000)] {
        let (s, v) = call(&e.app, "PUT", NODE_WRITES, Some(put(rate, burst)), true).await;
        assert_eq!(s, StatusCode::OK, "{rate} {burst}: {v}");
    }
    let before = e.store.get(&node_writes_key()).await.unwrap().unwrap();
    for bad in [
        put(0, 200),
        put(51, 200),
        put(5, 49),
        put(5, 5_001),
        put(5, 1 << 32),
        json!({"writes_per_second": 0}),
        json!({"burst": 5_001}),
        json!({"writes_per_second": -1, "burst": 200, "mode": "count"}),
        json!({"writes_per_second": 5.5, "burst": 200, "mode": "count"}),
        json!({"writes_per_second": 5, "burst": 200, "mode": "off"}),
        json!({"mode": {"count": null}}),
        json!({"writes_per_second": null}),
        json!({"burst": null, "mode": "count"}),
        json!({"mode": null}),
        json!({"writes_per_second": 5, "burst": 200, "mode": "count", "version": 1}),
        json!({"writes_per_second": 5, "burst": 200, "mode": "count", "extra": 1}),
        json!({"mode": "count", "defaults": ["writes_per_second", "burst"]}),
        json!({"writes_per_second": 5, "burst": 200, "mode": "count", "etag": "nope"}),
        json!("count"),
        json!([10, 400, "enforce"]),
    ] {
        let (s, v) = call(&e.app, "PUT", NODE_WRITES, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    for raw in [
        &b"{not json"[..],
        br#"{"writes_per_second":5,"burst":200,"mode":"count","mode":"enforce"}"#,
    ] {
        let (s, v) = call_raw(&e.app, "PUT", NODE_WRITES, raw.to_vec(), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v:?}");
    }
    let after = e.store.get(&node_writes_key()).await.unwrap().unwrap();
    assert_eq!(
        (after.revision, after.value),
        (before.revision, before.value),
        "unchanged"
    );
    e.store.shutdown().await.unwrap();
}

const REGISTRATIONS: &str = "/v1/platform/nodeRegistrations";

/// Where a node's registration in advance is stored: the key the controller's join reads.
fn registration_key(n: &str) -> torngat_store::Key {
    torngat_store::Key::new("platform", ["noderegistrations", n]).unwrap()
}

/// `POST` of a registration of `n` with `body`.
async fn register(e: &Env, n: &str, body: Value) -> (StatusCode, Value) {
    let uri = format!("{REGISTRATIONS}?node_registration_id={n}");
    call(&e.app, "POST", &uri, Some(body), true).await
}

/// #74, #167 (`docs/SECURITY-NOTES.md`, **advance registration**): registrations are made, read
/// and deleted by administrators only (no key, another key: `401`, nothing written); a `POST`
/// stores the versioned record the join reads; `GET` shows it, alone and in the list; no update
/// (`PATCH`, `PUT`: no route); `DELETE` removes it. A stored value that cannot be read is a `500`
/// on its `GET`, left out of the list, and still deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_administrator_registers_a_node() {
    let e = env().await;
    let one = format!("{REGISTRATIONS}/n5");
    let post = format!("{REGISTRATIONS}?node_registration_id=n5");
    let body = || Some(json!({"roles": ["compute"], "labels": {"rack": "r12"}}));
    for (m, uri, b) in [
        ("GET", REGISTRATIONS, None),
        ("POST", post.as_str(), body()),
        ("GET", one.as_str(), None),
        ("DELETE", one.as_str(), None),
    ] {
        let (s, _) = call(&e.app, m, uri, b.clone(), false).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {uri}");
        let (s, _) = call_as(&e.app, m, uri, b, other_key()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {uri}");
    }
    assert!(
        e.store
            .get(&registration_key("n5"))
            .await
            .unwrap()
            .is_none()
    );

    let (s, v) = register(&e, "n5", body().unwrap()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["name"], "n5");
    assert_eq!(v["roles"], json!(["compute"]));
    assert_eq!(v["labels"], json!({"rack": "r12"}));
    let raw = e.store.get(&registration_key("n5")).await.unwrap().unwrap();
    let stored = torngat_api::registration::NodeRegistration::decode(&raw.value).unwrap();
    assert_eq!(stored.roles(), &[torngat_api::node::Role::Compute].into());
    assert_eq!(
        v["create_time"],
        serde_json::to_value(&stored).unwrap()["create_time"]
    );
    assert_eq!(stored.labels(), &[("rack".into(), "r12".into())].into());
    let (s, got) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!((s, &got), (StatusCode::OK, &v));
    let (s, list) = call(&e.app, "GET", REGISTRATIONS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    assert_eq!(list["items"], json!([v]));
    for m in ["PATCH", "PUT"] {
        let (s, _) = call(&e.app, m, &one, body(), true).await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "{m}");
    }

    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        e.store
            .get(&registration_key("n5"))
            .await
            .unwrap()
            .is_none()
    );
    for m in ["GET", "DELETE"] {
        let (s, _) = call(&e.app, m, &one, None, true).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{m}");
    }

    // A value of another version: never read as a value; deleted all the same.
    e.store
        .put(
            registration_key("n6"),
            br#"{"version":2,"roles":["compute"]}"#.to_vec(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let (s, _) = register(&e, "n7", json!({"roles": []})).await;
    assert_eq!(s, StatusCode::OK);
    let uri = format!("{REGISTRATIONS}/n6");
    let (s, _) = call(&e.app, "GET", &uri, None, true).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (_, list) = call(&e.app, "GET", REGISTRATIONS, None, true).await;
    let names: Vec<&Value> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| &i["name"])
        .collect();
    assert_eq!(names, [&json!("n7")]);
    let (s, _) = call(&e.app, "DELETE", &uri, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        e.store
            .get(&registration_key("n6"))
            .await
            .unwrap()
            .is_none()
    );
    e.store.shutdown().await.unwrap();
}

/// #167, case 10: a registration is refused for a name that has a node record, or an identity
/// alone ("the node exists: use `torngat node set-roles`"), and for a name already registered
/// (`409`); nothing is written. Once the name is free, it is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_is_refused_for_a_name_in_use() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let identity = torngat_store::Key::new("platform", ["nodeidentities", "n2"]).unwrap();
    e.store
        .put(
            identity.clone(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    for n in ["n1", "n2"] {
        let (s, v) = register(&e, n, json!({"roles": ["compute"]})).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{n}: {v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{n}");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(
            msg.contains("exists: use `torngat node set-roles`"),
            "{msg}"
        );
        assert!(e.store.get(&registration_key(n)).await.unwrap().is_none());
    }
    let (s, _) = register(&e, "n3", json!({"roles": []})).await;
    assert_eq!(s, StatusCode::OK);
    let before = e.store.get(&registration_key("n3")).await.unwrap().unwrap();
    let (s, v) = register(&e, "n3", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["status"], "ALREADY_EXISTS");
    let after = e.store.get(&registration_key("n3")).await.unwrap().unwrap();
    assert_eq!(
        (after.revision, after.value),
        (before.revision, before.value)
    );
    // The identity alone deleted: the name is free.
    e.store
        .delete(identity, torngat_store::Precondition::None)
        .await
        .unwrap();
    let (s, v) = register(&e, "n2", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// #167 (owner's decision Q251 a, Q253 b): a registration gives `compute`, `storage` and
/// `gateway` only; a role that makes a member of the store, an unknown role, labels that fail
/// the checks of every object, an identity field (not in this release), no `roles`, a field
/// the request does not have (a placement among them), a bad name: refused (`400`), nothing
/// written. No role at all is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_refuses_member_roles() {
    let e = env().await;
    for bad in [
        json!({"roles": ["controller"]}),
        json!({"roles": ["compute", "standby-controller"]}),
        json!({"roles": ["worker"]}),
        json!({"roles": "compute"}),
        json!({"labels": {}}),
        json!({"roles": [], "labels": {"Bad Key": "v"}}),
        json!({"roles": [], "labels": {"k": "a\u{202e}b"}}),
        json!({"roles": [], "ek_sha256": "a".repeat(64)}),
        json!({"roles": [], "serial": "s1"}),
        json!({"roles": [], "bmc_address": "192.0.2.9"}),
        json!({"roles": [], "placement": "ineligible"}),
        json!({"roles": [], "version": 1}),
    ] {
        let (s, v) = register(&e, "n1", bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
        assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{bad}");
    }
    for field in ["ek_sha256", "serial", "bmc_address"] {
        let (_, v) = register(&e, "n1", json!({"roles": [], field: "x"})).await;
        let msg = v["error"]["message"].as_str().unwrap();
        assert_eq!(msg, format!("{field} is not in this release"));
    }
    let (s, v) = register(&e, "Bad-Name", json!({"roles": []})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        e.store
            .get(&registration_key("n1"))
            .await
            .unwrap()
            .is_none()
    );
    let (s, v) = register(&e, "n1", json!({"roles": [], "ek_sha256": null})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["roles"], json!([]));
    e.store.shutdown().await.unwrap();
}

/// #167 (owner's decision Q254 b, `docs/SECURITY-NOTES.md`, **node labels**): a node's labels
/// change through the node update, by an administrator only, checked as every object's; a
/// node being removed takes none; the roles and the target are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_labels_change_only_by_an_administrator() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let uri = "/v1/platform/nodes/n1";
    let labels = |l: Value| Some(json!({ "labels": l }));
    let (s, _) = call(&e.app, "PATCH", uri, labels(json!({"rack": "r1"})), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call_as(
        &e.app,
        "PATCH",
        uri,
        labels(json!({"rack": "r1"})),
        other_key(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    for bad in [
        json!({"Bad Key": "v"}),
        json!({"k": "a\nb"}),
        json!(["rack"]),
    ] {
        let (s, v) = call(&e.app, "PATCH", uri, labels(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert!(v["metadata"].get("labels").is_none(), "{v}");

    let (s, v) = call(
        &e.app,
        "PATCH",
        uri,
        labels(json!({"rack": "r1", "zone": "a"})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert_eq!(v["metadata"]["labels"], json!({"rack": "r1", "zone": "a"}));
    assert_eq!(v["spec"]["roles"], json!(["compute"]));

    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["phase"] = json!("decommissioned");
    })
    .await;
    let (s, v) = call(&e.app, "PATCH", uri, labels(json!(null)), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert_eq!(v["metadata"]["labels"], json!({"rack": "r1", "zone": "a"}));
    e.store.shutdown().await.unwrap();
}

const POOLS: &str = "/v1/platform/storagePools";
const TYPES: &str = "/v1/platform/volumeTypes";
const UID: &str = "0193a000-0000-7000-8000-000000000001";
const VOLUMES: &str = "/v1/orgs/acme/projects/web/volumes";

/// The unique id of test node `node`: its record holds it, and what is placed on it copies it
/// (#181).
fn uid_of(node: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_bytes())
}

/// Adds a node to the store, as the controller does.
async fn add_node(store: &Store, n: &str) {
    let node = json!({"metadata": {"name": n, "scope": {"kind": "platform"}, "uid": uid_of(n)}, "spec": {"roles": ["compute"]}, "status": {}});
    store
        .put(
            torngat_store::Key::new("platform", ["nodes", n]).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
}

async fn storage_env() -> Env {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let pool = json!({"spec": {"node": "n1", "driver": "lvm", "source": "data"}});
    let uri = format!("{POOLS}?storage_pool_id=n1-data");
    let (s, v) = call(&e.app, "POST", &uri, Some(pool), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let t = json!({"spec": {"pools": ["n1-data"]}});
    let uri = format!("{TYPES}?volume_type_id=fast");
    let (s, v) = call(&e.app, "POST", &uri, Some(t), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e
}

/// Changes a stored object, as the controller does.
async fn edit(store: &Store, segs: &[&str], keyspace: &str, f: impl Fn(&mut Value)) {
    let key = torngat_store::Key::new(keyspace, segs.iter().copied()).unwrap();
    let cur = store.get(&key).await.unwrap().unwrap();
    let mut v: Value = serde_json::from_slice(&cur.value).unwrap();
    f(&mut v);
    store
        .put(
            key,
            serde_json::to_vec(&v).unwrap(),
            torngat_store::Precondition::Revision(cur.revision),
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_is_removed_once_empty() {
    let e = storage_env().await;
    const N: &str = "/v1/platform/nodes/n1";
    let ident = torngat_store::Key::new("platform", ["nodeidentities", "n1"]).unwrap();
    e.store
        .put(
            ident.clone(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, _) = call(&e.app, "DELETE", N, None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The controller's own node: refused before anything else, even once empty.
    let mut st = testing::state(&e.store, e._dir.path());
    st.seam =
        torngat_seam::Seam::serving(e.store.clone(), Some(torngat_api::Name::new("n1").unwrap()));
    let ctl = testing::both_sides(st);
    let (s, v) = call(&ctl, "DELETE", N, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("runs the controller"), "{v}");

    // Its pool is still there: refused, nothing changed.
    let (s, v) = call(&e.app, "DELETE", N, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("storage pools"), "{v}");
    assert!(e.store.get(&ident).await.unwrap().is_some());
    let (_, v) = call(&e.app, "GET", N, None, true).await;
    // Still `eligible` (#167 PR 5: the default, not written; it replaced `unschedulable: false`).
    assert_eq!(v["spec"].get("placement"), None, "{v}");
    let pool = torngat_store::Key::new("platform", ["storagepools", "n1-data"]).unwrap();
    e.store
        .delete(pool, torngat_store::Precondition::None)
        .await
        .unwrap();

    let (s, _) = call(&e.app, "DELETE", &format!("{N}?etag=%221%22"), None, true).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&e.app, "DELETE", &format!("{N}?etag=nope"), None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&e.app, "DELETE", N, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(e.store.get(&ident).await.unwrap().is_none(), "not revoked");
    let (s, _) = call(&e.app, "GET", N, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, "DELETE", N, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Enrolled but never registered: still removed (its name is freed).
    e.store
        .put(
            ident.clone(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, _) = call(&e.app, "DELETE", N, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert!(e.store.get(&ident).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_needs_authentication() {
    let e = storage_env().await;
    for uri in [POOLS, TYPES, VOLUMES] {
        for method in ["GET", "POST"] {
            let (s, _) = call(&e.app, method, uri, None, false).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_admin_sets_roles_and_unknown_roles_are_refused() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let uri = "/v1/platform/nodes/n1";
    let (_, cur) = call(&e.app, "GET", uri, None, true).await;
    let body = |roles: Value| json!({"etag": cur["metadata"]["etag"], "spec": {"roles": roles}});

    // Not without the administrator's key.
    let (s, _) = call(&e.app, "PATCH", uri, Some(body(json!([]))), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // An unknown role name is refused, and the node is as it was.
    for roles in [json!(["worker"]), json!(["Compute"]), json!("compute")] {
        let (s, v) = call(&e.app, "PATCH", uri, Some(body(roles.clone())), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{roles}: {v}");
    }
    // Only roles change here (and the placement, `tests/placement.rs`): `unschedulable` is gone
    // (#167 PR 5), refused now as a field this release does not know.
    let other =
        json!({"etag": cur["metadata"]["etag"], "spec": {"roles": [], "unschedulable": true}});
    let (s, _) = call(&e.app, "PATCH", uri, Some(other), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Labels too (#167, owner's decision Q254 b), with or without a spec; a body with neither, or
    // with no label (Q508 c), changes nothing.
    for (b, labels) in [
        (
            json!({"etag": cur["metadata"]["etag"], "labels": {"a": "b"}}),
            json!({"a": "b"}),
        ),
        (
            json!({"labels": {}, "spec": {"roles": ["compute"]}}),
            json!({"a": "b"}),
        ),
        // No label left: the field is left out.
        (
            json!({"labels": null, "spec": {"roles": ["compute"]}}),
            Value::Null,
        ),
    ] {
        let (s, v) = call(&e.app, "PATCH", uri, Some(b), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["metadata"]["labels"], labels, "{v}");
    }
    let (s, v) = call(&e.app, "PATCH", uri, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert_eq!(v["spec"]["roles"], json!(["compute"]));
    // The labels moved the node's etag: the rest starts from the node as it is now.
    let cur = v;
    let body = |roles: Value| json!({"etag": cur["metadata"]["etag"], "spec": {"roles": roles}});

    // A stale etag is refused; the right one changes the roles, also to none.
    let (s, v) = call(&e.app, "PATCH", uri, Some(body(json!(["storage"]))), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["roles"], json!(["storage"]));
    let (s, _) = call(&e.app, "PATCH", uri, Some(body(json!([]))), true).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, cur) = call(&e.app, "GET", uri, None, true).await;
    let none = json!({"etag": cur["metadata"]["etag"], "spec": {"roles": []}});
    let (s, v) = call(&e.app, "PATCH", uri, Some(none), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["roles"], json!([]));
    // Not the profile either; and a node being removed takes no change.
    let put = async |spec: Value| {
        let (_, cur) = call(&e.app, "GET", uri, None, true).await;
        let b = json!({"etag": cur["metadata"]["etag"], "spec": spec});
        call(&e.app, "PATCH", uri, Some(b), true).await
    };
    let (s, v) = put(json!({"roles": [], "profile": "other"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT");
    let phase = async |p: &str| {
        edit(&e.store, &["nodes", "n1"], "platform", |v| {
            v["status"]["phase"] = json!(p);
        })
        .await
    };
    phase("decommissioned").await;
    let (s, v) = put(json!({"roles": ["storage"]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("is being removed"),
        "{v}"
    );
    phase("active").await;

    // `compute` is taken away also while an instance is on the node (owner's decision Q28 a,
    // #240 RR-6): its removal opens and lists the instance; given back, it is cancelled. Other
    // roles are taken away, and adding roles is never refused.
    let (s, v) = put(json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let inst = json!({"spec": spec()});
    let (s, _) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm"),
        Some(inst),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let path = ["orgs", "acme", "projects", "web", "instances", "vm"];
    edit(&e.store, &path, "compute", |v| {
        v["status"]["node"] = json!("n1");
        v["status"]["node_uid"] = json!(uid_of("n1"));
    })
    .await;
    let (s, v) = put(json!({"roles": []})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["role_removals"][0]["role"], "compute", "{v}");
    let msg = v["status"]["role_removals"][0]["compute"]["holders"][0]["instance"]
        .as_str()
        .unwrap();
    assert!(msg.contains("acme/web/vm"), "{msg}");
    let (s, v) = put(json!({"roles": ["compute", "storage"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = put(json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    edit(&e.store, &path, "compute", |v| {
        v["status"]["node"] = Value::Null;
        v["status"]["node_uid"] = Value::Null;
    })
    .await;
    let (s, v) = put(json!({"roles": []})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(
        &e.app,
        "PATCH",
        "/v1/platform/nodes/nope",
        Some(body(json!([]))),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_admin_sets_the_target_host_version() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let uri = "/v1/platform/nodes/n1";
    let (_, cur) = call(&e.app, "GET", uri, None, true).await;
    assert!(cur["spec"].get("host_version").is_none());
    let body = |spec: Value| json!({"etag": cur["metadata"]["etag"], "spec": spec});
    let ok = json!({"roles": ["compute"], "host_version": "2026.2.0"});

    // Not without the administrator's key.
    let (s, _) = call(&e.app, "PATCH", uri, Some(body(ok.clone())), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Bad syntax is refused, and the node is as it was.
    for bad in [
        json!("2026.1"),
        json!("2026.1.0.0"),
        json!("v2026.1.0"),
        json!("2026.01.0"),
        json!("2026.0.1"),
        json!("2026.1.0\n"),
        json!("9999999.9999.9999"),
        json!("9".repeat(4096)),
        json!(2026),
        json!(["2026.1.0"]),
        json!({"a": 1}),
    ] {
        let spec = json!({"roles": ["compute"], "host_version": bad});
        let (s, v) = call(&e.app, "PATCH", uri, Some(body(spec)), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    // Other spec fields still refused, with or without the target. (Labels are taken with it
    // since #167, owner's decision Q254 b: below, once the target is set.)
    for spec in [
        json!({"roles": ["compute"], "host_version": "2026.2.0", "unschedulable": true}),
        json!({"roles": ["compute"], "host_version": "2026.2.0", "profile": "other"}),
        json!({"roles": ["compute"], "host_version": "2026.2.0", "extra": 1}),
    ] {
        let (s, v) = call(&e.app, "PATCH", uri, Some(body(spec.clone())), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{spec}: {v}");
    }
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert!(v["spec"].get("host_version").is_none(), "{v}");

    // `null` clears (Q508 c), and there is nothing to clear here. A value of another type is
    // refused; the message names no field since Q452 a (#257): it repeats nothing of the body.
    let spec = json!({"roles": ["compute"], "host_version": null});
    let (s, v) = call(&e.app, "PATCH", uri, Some(json!({ "spec": spec })), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["metadata"]["etag"], cur["metadata"]["etag"], "{v}");
    let spec = json!({"roles": ["compute"], "host_version": ["2026.2.0"]});
    let (s, v) = call(&e.app, "PATCH", uri, Some(body(spec)), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT");
    assert_eq!(
        v["error"]["message"],
        "invalid request body: it is not the JSON this request takes (what was sent is not \
         repeated)",
        "{v}"
    );
    // The control: the same change without the version reads.
    let (s, v) = call(
        &e.app,
        "PATCH",
        uri,
        Some(json!({"spec": {"roles": ["compute"]}})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Without an etag a change of the target is refused, and the node is as it was.
    let no_etag = |spec: Value| json!({"spec": spec});
    let (s, v) = call(&e.app, "PATCH", uri, Some(no_etag(ok.clone())), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    assert!(v["error"]["message"].as_str().unwrap().contains("etag"));
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert!(v["spec"].get("host_version").is_none(), "{v}");

    // Set; a stale etag is refused.
    let (s, v) = call(&e.app, "PATCH", uri, Some(body(ok)), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["host_version"], "2026.2.0");
    assert_eq!(v["spec"]["roles"], json!(["compute"]));
    let stale = json!({"roles": ["compute"], "host_version": "2026.3.0"});
    let (s, _) = call(&e.app, "PATCH", uri, Some(body(stale)), true).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let put = async |spec: Value| {
        let (_, cur) = call(&e.app, "GET", uri, None, true).await;
        let b = json!({"etag": cur["metadata"]["etag"], "spec": spec});
        call(&e.app, "PATCH", uri, Some(b), true).await
    };
    // Another valid version replaces it.
    let (s, v) = put(json!({"roles": ["compute"], "host_version": "2026.2.1"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["host_version"], "2026.2.1");
    // Labels with the target, in one body with the etag: taken, the target kept (#167, Q254 b).
    let (_, cur) = call(&e.app, "GET", uri, None, true).await;
    let spec = json!({"roles": ["compute"], "host_version": "2026.2.1"});
    let labels = json!({"etag": cur["metadata"]["etag"], "labels": {"a": "b"}, "spec": spec});
    let (s, v) = call(&e.app, "PATCH", uri, Some(labels), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["host_version"], "2026.2.1");
    assert_eq!(v["metadata"]["labels"], json!({"a": "b"}), "{v}");

    // A node being removed takes neither a new target nor a cleared one (`""` clears).
    let phase = async |p: &str| {
        edit(&e.store, &["nodes", "n1"], "platform", |v| {
            v["status"]["phase"] = json!(p);
        })
        .await
    };
    phase("decommissioned").await;
    for spec in [
        json!({"roles": ["compute"], "host_version": "2026.3.0"}),
        json!({"roles": ["compute"], "host_version": ""}),
    ] {
        let (s, v) = put(spec).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("is being removed")
        );
    }
    phase("active").await;
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert_eq!(v["spec"]["host_version"], "2026.2.1");

    // Clearing it without an etag is refused too, also with the same roles; a change of the
    // roles alone needs none.
    let (s, v) = call(
        &e.app,
        "PATCH",
        uri,
        Some(no_etag(json!({"roles": ["compute"], "host_version": ""}))),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    let keep = json!({"roles": ["compute", "storage"], "host_version": "2026.2.1"});
    let (s, v) = call(&e.app, "PATCH", uri, Some(no_etag(keep)), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["host_version"], "2026.2.1");
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert_eq!(v["spec"]["host_version"], "2026.2.1", "{v}");

    // Clear it (explicitly, with the current etag).
    let (s, v) = put(json!({"roles": ["compute"], "host_version": ""})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["spec"].get("host_version").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_the_target_out_keeps_it_and_clearing_is_explicit() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let uri = "/v1/platform/nodes/n1";
    let put = async |spec: Value, etag: bool| {
        let (_, cur) = call(&e.app, "GET", uri, None, true).await;
        let b = if etag {
            json!({"etag": cur["metadata"]["etag"], "spec": spec})
        } else {
            json!({"spec": spec})
        };
        call(&e.app, "PATCH", uri, Some(b), true).await
    };
    let target = async || {
        let (_, v) = call(&e.app, "GET", uri, None, true).await;
        v["spec"].get("host_version").cloned()
    };
    // A node without a target: the roles-only body of the previous version still works.
    let (s, v) = put(json!({"roles": ["compute"]}), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(target().await, None);
    let (s, v) = put(json!({"roles": ["compute"], "host_version": ""}), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(target().await, None);

    let (s, v) = put(
        json!({"roles": ["compute"], "host_version": "2026.2.0"}),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Roles only, with or without the etag: changed, and the target stays.
    for (etag, role) in [(true, "storage"), (false, "compute")] {
        let (s, v) = put(json!({"roles": [role]}), etag).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["spec"]["roles"], json!([role]));
        assert_eq!(target().await, Some(json!("2026.2.0")));
    }
    let keep = json!({"roles": ["storage"], "host_version": "2026.2.0"});
    let (s, v) = put(keep, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["roles"], json!(["storage"]));
    // The explicit clear, in its two forms: refused without the etag, done with it.
    for clear in [json!(""), json!(null)] {
        let set = json!({"roles": ["storage"], "host_version": "2026.2.0"});
        assert_eq!(put(set, true).await.0, StatusCode::OK);
        let clear = json!({"roles": ["storage"], "host_version": clear});
        let (s, v) = put(clear.clone(), false).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        assert_eq!(target().await, Some(json!("2026.2.0")));
        let (s, v) = put(clear, true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(target().await, None);
    }
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_pools() {
    let e = storage_env().await;
    let post = async |id: &str, spec: Value| {
        let uri = format!("{POOLS}?storage_pool_id={id}");
        call(&e.app, "POST", &uri, Some(json!({"spec": spec})), true).await
    };
    let spec = json!({"node": "n1", "driver": "lvm", "source": "data"});
    // The same name; the same storage under another name; another driver is other storage.
    assert_eq!(post("n1-data", spec.clone()).await.0, StatusCode::CONFLICT);
    assert_eq!(post("again", spec).await.0, StatusCode::CONFLICT);
    let zfs = json!({"node": "n1", "driver": "zfs", "source": "data"});
    assert_eq!(post("n1-zfs", zfs).await.0, StatusCode::OK);
    for bad in [
        json!({"node": "n2", "driver": "lvm", "source": "data"}),
        json!({"node": "n1", "driver": "lvm", "source": "../data"}),
        json!({"node": "n1", "driver": "lvm", "source": "-f"}),
        json!({"node": "n1", "driver": "tape", "source": "x"}),
        json!({"node": "n1", "driver": "lvm", "source": "x", "extra": 1}),
    ] {
        let (s, v) = post("bad", bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }

    // The platform's part cannot be set by a client: a forged one is refused, and does not steer
    // the pool that a create without it makes.
    let uri = format!("{POOLS}?storage_pool_id=forged");
    let honest = json!({"spec": {"node": "n1", "driver": "lvm", "source": "forged"}});
    let mut forged = honest.clone();
    forged["status"] = json!({"ready": true, "capacity_bytes": 1, "health": {"state": "healthy"}});
    let (s, v) = call(&e.app, "POST", &uri, Some(forged), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = call(&e.app, "POST", &uri, Some(honest), true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["status"]["ready"], false);
    assert_eq!(v["status"]["capacity_bytes"], 0);
    assert_eq!(v["status"]["health"]["state"], "unknown");
    assert_eq!(v["spec"]["scrub_interval_days"], 30);

    let one = format!("{POOLS}/n1-data");
    let patch = |spec: Value| call(&e.app, "PATCH", &one, Some(json!({"spec": spec})), true);
    let moved = json!({"node": "n1", "driver": "lvm", "source": "other"});
    assert_eq!(patch(moved).await.0, StatusCode::BAD_REQUEST);
    let closed = json!({"node": "n1", "driver": "lvm", "source": "data", "unschedulable": true});
    let (s, v) = patch(closed).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["metadata"]["generation"], 2);
    let never = json!({"node": "n1", "driver": "lvm", "source": "data", "scrub_interval_days": 0});
    assert_eq!(patch(never).await.1["spec"]["scrub_interval_days"], 0);
    let rare =
        json!({"node": "n1", "driver": "lvm", "source": "data", "scrub_interval_days": 3651});
    assert_eq!(patch(rare).await.0, StatusCode::BAD_REQUEST);

    // Fields written by a newer version do not get in the way.
    edit(&e.store, &["storagepools", "n1-data"], "platform", |v| {
        v["spec"]["later"] = json!(1);
    })
    .await;
    assert_eq!(
        call(&e.app, "GET", &one, None, true).await.0,
        StatusCode::OK
    );

    // Not deleted while it holds volumes, nor while a type has it.
    edit(&e.store, &["storagepools", "n1-data"], "platform", |v| {
        v["status"]["reservations"] = json!({UID: 5});
    })
    .await;
    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    edit(&e.store, &["storagepools", "n1-data"], "platform", |v| {
        v["status"]["reservations"] = json!({});
    })
    .await;
    let (_, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(v["error"]["message"], "n1-data is in a volume type");
    let t = format!("{TYPES}/fast");
    assert_eq!(
        call(&e.app, "DELETE", &t, None, true).await.0,
        StatusCode::OK
    );
    let stale = format!("{one}?etag=%221%22");
    assert_eq!(
        call(&e.app, "DELETE", &stale, None, true).await.0,
        StatusCode::CONFLICT
    );
    // A pool that its node may have marked waits for it.
    edit(&e.store, &["storagepools", "n1-data"], "platform", |v| {
        v["status"]["claimed"] = json!(true);
    })
    .await;
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    let (_, v) = call(&e.app, "GET", &one, None, true).await;
    assert!(v["metadata"]["delete_time"].is_string());
    let b = json!({"spec": {"pools": ["n1-data"]}});
    let uri = format!("{TYPES}?volume_type_id=late");
    assert_eq!(
        call(&e.app, "POST", &uri, Some(b), true).await.0,
        StatusCode::BAD_REQUEST
    );
    edit(&e.store, &["storagepools", "n1-data"], "platform", |v| {
        v["status"]["claimed"] = json!(false);
    })
    .await;
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    // The controller removes it (crates/controller/tests/storage.rs).
    let (status, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["metadata"]["delete_time"].is_string());
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn volume_types() {
    let e = storage_env().await;
    for pools in [json!([]), json!(["nope"]), json!(["n1-data", "nope"])] {
        let uri = format!("{TYPES}?volume_type_id=bad");
        let b = json!({"spec": {"pools": pools}});
        assert_eq!(
            call(&e.app, "POST", &uri, Some(b), true).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let one = format!("{TYPES}/fast");
    let b = json!({"spec": {"pools": ["nope"]}});
    assert_eq!(
        call(&e.app, "PATCH", &one, Some(b), true).await.0,
        StatusCode::BAD_REQUEST
    );
    let uri = format!("{VOLUMES}?volume_id=v1");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    assert_eq!(
        call(&e.app, "POST", &uri, Some(b), true).await.0,
        StatusCode::OK
    );
    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    let vol = format!("{VOLUMES}/v1");
    assert_eq!(
        call(&e.app, "DELETE", &vol, None, true).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    e.store.shutdown().await.unwrap();
}

/// A type that an instance names for its boot disk stays while the disk's volume is not made: here
/// its image is still imported (#623). It goes once the instance is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_type_an_instance_waits_for_is_not_deleted() {
    let e = storage_env().await;
    let fast = format!("{TYPES}/fast");
    let uri = format!("{TYPES}?volume_type_id=other");
    let other = json!({"spec": {"pools": ["n1-data"]}});
    let (s, v) = call(&e.app, "POST", &uri, Some(other), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The image is in another type: only the instance names `fast`.
    let image = json!({"spec": {"volume_type": "other", "source": {
        "url": "https://cloud.example/a.raw", "checksum": {"sha256": "0".repeat(64)}}}});
    let web = "/v1/orgs/acme/projects/web";
    let uri = format!("{web}/images?image_id=debian");
    let (s, v) = call(&e.app, "POST", &uri, Some(image), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let vm = json!({"spec": {"vcpus": 1, "memory_mib": 512, "boot_disk": {
        "volume_type": "fast", "size_gib": 1, "image": {"name": "debian"}}}});
    let uri = format!("{web}/instances?instance_id=vm-1");
    let (s, v) = call(&e.app, "POST", &uri, Some(vm), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, v) = call(&e.app, "DELETE", &fast, None, true).await;
    let want = json!({"code": 400, "status": "FAILED_PRECONDITION",
        "message": "fast is used by the boot disk of orgs/acme/projects/web/instances/vm-1"});
    assert_eq!((s, &v["error"]), (StatusCode::BAD_REQUEST, &want));
    assert_eq!(
        call(&e.app, "GET", &fast, None, true).await.0,
        StatusCode::OK
    );

    let vm = format!("{web}/instances/vm-1");
    let (s, v) = call(&e.app, "DELETE", &vm, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&e.app, "DELETE", &fast, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn volumes() {
    let e = storage_env().await;
    let post = async |id: &str, spec: Value| {
        let uri = format!("{VOLUMES}?volume_id={id}");
        call(&e.app, "POST", &uri, Some(json!({"spec": spec})), true).await
    };
    let (s, v) = post("v1", json!({"volume_type": "fast", "size_gib": 10})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["phase"], "pending");
    assert_eq!(v["metadata"]["name"], "v1");
    assert_eq!(placed(&e, "volumes").await.get("pool"), None);
    for bad in [
        json!({"volume_type": "nope", "size_gib": 10}),
        json!({"volume_type": "fast", "size_gib": 0}),
        json!({"volume_type": "fast", "size_gib": 65537}),
        json!({"volume_type": "fast", "size_gib": 1, "pool": "n1-data"}),
        json!(["fast", 1, true]),
    ] {
        let (s, v) = post("bad", bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let one = format!("{VOLUMES}/v1");
    let patch = |spec: Value| call(&e.app, "PATCH", &one, Some(json!({"spec": spec})), true);
    // Nothing was granted yet.
    let smaller = json!({"volume_type": "fast", "size_gib": 9});
    let (s, v) = patch(smaller.clone()).await;
    assert_eq!(s, StatusCode::OK);
    // No change: no write.
    assert_eq!(
        patch(smaller).await.1["metadata"]["etag"],
        v["metadata"]["etag"]
    );
    let other = json!({"volume_type": "slow", "size_gib": 10});
    assert_eq!(patch(other).await.0, StatusCode::BAD_REQUEST);
    let grown = json!({"volume_type": "fast", "size_gib": 11, "delete_protection": true});
    assert_eq!(patch(grown).await.0, StatusCode::OK);
    let (_, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(v["error"]["message"], "v1 is protected from deletion");
    let open = json!({"delete_protection": false});
    assert_eq!(patch(open).await.0, StatusCode::OK);

    // Other projects do not see it.
    let other = "/v1/orgs/acme/projects/other/volumes";
    let (_, v) = call(&e.app, "GET", other, None, true).await;
    assert_eq!(v["items"], json!([]));

    // A placed volume is deleted by the platform, and cannot change meanwhile.
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    edit(&e.store, &segs, "storage", |v| {
        v["status"] = json!({"phase": "ready", "granted_bytes": 11u64 << 30, "attached_to": UID,
            "pool": {"name": "n1-data", "uid": UID}});
    })
    .await;
    let smaller = json!({"volume_type": "fast", "size_gib": 10});
    assert_eq!(patch(smaller).await.0, StatusCode::BAD_REQUEST);
    // Not while an instance uses it.
    let (_, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(v["error"]["message"], "v1 is used by an instance");
    edit(&e.store, &segs, "storage", |v| {
        v["status"]["attached_to"] = Value::Null;
    })
    .await;
    for _ in 0..2 {
        assert_eq!(
            call(&e.app, "DELETE", &one, None, true).await.0,
            StatusCode::OK
        );
    }
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["status"]["phase"], "deleting");
    assert!(v["metadata"]["delete_time"].is_string());
    let grown = json!({"volume_type": "fast", "size_gib": 12});
    assert_eq!(patch(grown).await.1["error"]["message"], "being deleted");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn volume_request_ids() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000002";
    let post_size = async |id: &str, gib: u64| {
        let uri = format!("{VOLUMES}?volume_id={id}&request_id={rid}");
        let b = json!({"spec": {"volume_type": "fast", "size_gib": gib}});
        call(&e.app, "POST", &uri, Some(b), true).await
    };
    let post = async |id: &str| post_size(id, 1).await;
    let (s, first) = post("v1").await;
    assert_eq!(s, StatusCode::OK);
    let (s, again) = post("v1").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(first["metadata"]["uid"], again["metadata"]["uid"]);
    assert_eq!(post("v2").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(post_size("v1", 2).await.0, StatusCode::BAD_REQUEST);
    // A late retry does not bring a deleted volume back.
    let one = format!("{VOLUMES}/v1");
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    assert_eq!(post("v1").await.0, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_attempts_share_a_request_id() {
    let e = storage_env().await;
    for i in 0..30u32 {
        let uri =
            format!("{VOLUMES}?volume_id=v{i}&request_id=0193a000-0000-7000-8000-0000000001{i:02}");
        let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
        let attempts: Vec<_> = (0..4)
            .map(|_| {
                let (app, uri, b) = (e.app.clone(), uri.clone(), b.clone());
                tokio::spawn(async move { call(&app, "POST", &uri, Some(b), true).await })
            })
            .collect();
        let mut uids = std::collections::BTreeSet::new();
        for a in attempts {
            let (s, v) = a.await.unwrap();
            assert_eq!(s, StatusCode::OK, "{v}");
            uids.insert(v["metadata"]["uid"].to_string());
        }
        assert_eq!(uids.len(), 1);
    }
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_id_waits_for_a_name_in_use() {
    let e = storage_env().await;
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let plain = format!("{VOLUMES}?volume_id=v1");
    let with_id = format!("{plain}&request_id=0193a000-0000-7000-8000-000000000003");
    let one = format!("{VOLUMES}/v1");
    let post = async |uri: &str| call(&e.app, "POST", uri, Some(b.clone()), true).await;
    assert_eq!(post(&plain).await.0, StatusCode::OK);
    let (s, v) = post(&with_id).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["error"]["status"], "ALREADY_EXISTS");
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    assert_eq!(post(&with_id).await.0, StatusCode::OK);

    // As after a crash between creating the volume and recording it.
    let segs = [
        "volumerequests",
        "orgs",
        "acme",
        "projects",
        "web",
        "0193a000-0000-7000-8000-000000000003",
    ];
    edit(&e.store, &segs, "ops", |v| v["created"] = Value::Null).await;
    assert_eq!(post(&with_id).await.0, StatusCode::OK);
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    assert_eq!(post(&with_id).await.0, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// An attempt that creates its volume after another attempt of its request id created it and the
/// client deleted it undoes its create, also when its client goes away meanwhile (its request
/// future dropped, as hyper does when the connection closes): the deleted volume does not come
/// back (#157, owner's decision Q352 a).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_create_undoes_itself_when_its_client_goes_away() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000004";
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    let key = torngat_store::Key::new("storage", segs).unwrap();
    // The attempt waits once it has created its volume, before it records that it did.
    let (reached, release) = e.store.pause_after_next_put(key.clone());
    let (app, uri) = (
        e.app.clone(),
        format!("{VOLUMES}?volume_id=v1&request_id={rid}"),
    );
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let attempt = tokio::spawn(async move { call(&app, "POST", &uri, Some(b), true).await });
    reached.await.unwrap();
    // Meanwhile another attempt created the volume, the client deleted it, and that one recorded it.
    let rec = ["volumerequests", "orgs", "acme", "projects", "web", rid];
    edit(&e.store, &rec, "ops", |v| {
        v["created"] = json!("2026-01-01T00:00:00Z");
    })
    .await;
    // The client goes away.
    attempt.abort();
    assert!(attempt.await.unwrap_err().is_cancelled());
    release.send(()).unwrap_or(());

    // The attempt goes on without its client and deletes the volume it made.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while e.store.get(&key).await.unwrap().is_some() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (s, v) = call(&e.app, "GET", &format!("{VOLUMES}/v1"), None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A volume that an attempt brought back and whose undo failed is removed by the next retry of
/// its request id, though that retry did not create it (#157, owner's decision Q355 b).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_removes_a_volume_whose_undo_failed() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000005";
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    let key = torngat_store::Key::new("storage", segs).unwrap();
    let uri = format!("{VOLUMES}?volume_id=v1&request_id={rid}");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    // The attempt waits once it has created its volume, before it records that it did.
    let (reached, release) = e.store.pause_after_next_put(key.clone());
    let attempt = tokio::spawn({
        let (app, uri, b) = (e.app.clone(), uri.clone(), b.clone());
        async move { call(&app, "POST", &uri, Some(b), true).await }
    });
    reached.await.unwrap();
    // Meanwhile another attempt created the volume, the client deleted it, and that one recorded it.
    let rec = ["volumerequests", "orgs", "acme", "projects", "web", rid];
    edit(&e.store, &rec, "ops", |v| {
        v["created"] = json!("2026-01-01T00:00:00Z");
    })
    .await;
    // The attempt's undo fails: the volume does not decode when it reads it.
    let (undo_reached, undo_release) = e.store.pause_next_get(key.clone());
    release.send(()).unwrap();
    undo_reached.await.unwrap();
    let cur = e.store.get(&key).await.unwrap().unwrap();
    let rev = e
        .store
        .put(
            key.clone(),
            b"{}".to_vec(),
            torngat_store::Precondition::Revision(cur.revision),
        )
        .await
        .unwrap();
    undo_release.send(()).unwrap();
    let (s, v) = attempt.await.unwrap();
    assert!(s.is_server_error(), "{s} {v}");
    e.store
        .put(
            key.clone(),
            cur.value,
            torngat_store::Precondition::Revision(rev),
        )
        .await
        .unwrap();
    let one = format!("{VOLUMES}/v1");
    assert_eq!(
        call(&e.app, "GET", &one, None, true).await.0,
        StatusCode::OK
    );

    // A retry answers as before, and the volume is gone.
    let (s, v) = call(&e.app, "POST", &uri, Some(b), true).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A retry does not undo a brought-back volume that a client DELETE would refuse (protected, or
/// used by an instance): it answers NOT_FOUND as for any leftover, and the volume stays where its
/// author finds it (GET by name, the project's list) and deletes it like any other once it may
/// (#157, owner's decision Q369 b).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_keeps_a_brought_back_volume_that_a_delete_would_refuse() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000007";
    let uri = format!("{VOLUMES}?volume_id=v1&request_id={rid}");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let one = format!("{VOLUMES}/v1");
    assert_eq!(
        call(&e.app, "POST", &uri, Some(b.clone()), true).await.0,
        StatusCode::OK
    );
    // As if the recorded volume had been deleted and this one brought back.
    let rec = ["volumerequests", "orgs", "acme", "projects", "web", rid];
    edit(&e.store, &rec, "ops", |v| {
        v["created"] = json!("2026-01-01T00:00:00Z");
    })
    .await;
    let found = async || {
        let (s, v) = call(&e.app, "GET", &one, None, true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // Not marked for deletion either (a placed volume's undo would).
        assert!(v["metadata"]["delete_time"].is_null(), "{v}");
        let (s, list) = call(&e.app, "GET", VOLUMES, None, true).await;
        assert_eq!(s, StatusCode::OK, "{list}");
        assert_eq!(list["items"][0]["metadata"]["uid"], v["metadata"]["uid"]);
    };
    let retry = async || {
        let (s, v) = call(&e.app, "POST", &uri, Some(b.clone()), true).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    };

    // Protected.
    let patch = async |spec: Value| {
        let (s, v) = call(&e.app, "PATCH", &one, Some(json!({ "spec": spec })), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    };
    patch(json!({"volume_type": "fast", "size_gib": 1, "delete_protection": true})).await;
    retry().await;
    found().await;
    patch(json!({"delete_protection": false})).await;

    // Placed and used by an instance.
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    edit(&e.store, &segs, "storage", |v| {
        v["status"] = json!({"phase": "ready", "granted_bytes": 1u64 << 30, "attached_to": UID,
            "pool": {"name": "n1-data", "uid": UID}});
    })
    .await;
    retry().await;
    found().await;

    // Released, it is deleted like any volume.
    edit(&e.store, &segs, "storage", |v| {
        v["status"]["attached_to"] = Value::Null;
    })
    .await;
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["phase"], "deleting");
    e.store.shutdown().await.unwrap();
}

/// A volume request sent again after its volume was deleted answers `404` and makes nothing, also
/// when the attempt that made the volume stopped before the second write of its record, which says
/// when the volume was made (owner's decision Q664 a): the record is there because the volume was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_volume_is_not_made_again_by_its_request() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000008";
    let uri = format!("{VOLUMES}?volume_id=v1&request_id={rid}");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let post = async || call(&e.app, "POST", &uri, Some(b.clone()), true).await;
    assert_eq!(post().await.0, StatusCode::OK);
    let rec = ["volumerequests", "orgs", "acme", "projects", "web", rid];
    edit(&e.store, &rec, "ops", |v| v["created"] = Value::Null).await;
    let one = format!("{VOLUMES}/v1");
    let (s, _) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::OK);
    for _ in 0..2 {
        let (s, v) = post().await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
        let (s, v) = call(&e.app, "GET", &one, None, true).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// The delete of a volume answers its operation, recorded in the one write that removes the volume, or
/// marks it where it has a pool. Sent again it answers the same one, whatever etag it has, and writes
/// nothing. One that was marked without an operation gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_s_delete_answers_its_operation() {
    let e = storage_env().await;
    let one = format!("{VOLUMES}/v1");
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    let make = async || {
        let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
        let uri = format!("{VOLUMES}?volume_id=v1");
        let (s, v) = call(&e.app, "POST", &uri, Some(b), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let etag = v["metadata"]["etag"].as_str().unwrap();
        etag.replace('"', "%22")
    };
    // Its answer, and how many writes it made.
    let delete = async |uri: &str| {
        let writes = e.store.op_counts().1;
        let (s, op) = call(&e.app, "DELETE", uri, None, true).await;
        (s, op, e.store.op_counts().1 - writes)
    };
    let followed = async |op: &Value| {
        let uri = format!("/v1/{}", op["name"].as_str().unwrap());
        assert_eq!(e_get(&e, &uri).await, (StatusCode::OK, op.clone()));
        assert_eq!(op["verb"], "delete");
        assert_eq!(op["target"], "orgs/acme/projects/web/volumes/v1");
        assert!(op["project_uid"].is_string(), "{op}");
    };

    // It holds nothing yet: gone at once.
    make().await;
    let (s, op, writes) = delete(&one).await;
    assert_eq!((s, writes), (StatusCode::OK, 1), "{op}");
    assert_eq!(op["done"], true, "{op}");
    followed(&op).await;
    assert_eq!(e_get(&e, &one).await.0, StatusCode::NOT_FOUND);
    assert_eq!(delete(&one).await.0, StatusCode::NOT_FOUND);

    let first = make().await;
    let place = |v: &mut Value| {
        v["status"]["phase"] = json!("ready");
        v["status"]["pool"] = json!({"name": "n1-data", "uid": uuid::Uuid::now_v7()});
        v["spec"]["delete_protection"] = json!(true);
    };
    edit(&e.store, &segs, "storage", place).await;
    let ops = stored_ops(&e.store).await;
    let old = format!("{one}?etag={first}");
    // Refused: no mark, and no operation.
    assert_eq!(delete(&one).await.0, StatusCode::BAD_REQUEST);
    let free = |v: &mut Value| v["spec"]["delete_protection"] = json!(false);
    edit(&e.store, &segs, "storage", free).await;
    let (s, _, writes) = delete(&old).await;
    assert_eq!((s, writes), (StatusCode::CONFLICT, 0));
    assert_eq!(stored_ops(&e.store).await, ops);

    let (s, op, writes) = delete(&one).await;
    assert_eq!((s, writes), (StatusCode::OK, 1), "{op}");
    assert_eq!(op["done"], false, "{op}");
    assert_eq!(op["message"], "waiting for its storage to be freed");
    followed(&op).await;
    let (_, v) = e_get(&e, &one).await;
    assert_eq!(v["status"]["phase"], "deleting");
    assert_eq!(v["status"]["pending_operation"], op["id"]);
    for uri in [&one, &old] {
        assert_eq!(delete(uri).await, (StatusCode::OK, op.clone(), 0), "{uri}");
    }

    // As the platform marks a boot disk by itself. That one was not to be deleted by a client.
    let by_itself = |v: &mut Value| {
        v["status"]
            .as_object_mut()
            .unwrap()
            .remove("pending_operation");
        v["spec"]["delete_protection"] = json!(true);
    };
    edit(&e.store, &segs, "storage", by_itself).await;
    let (s, made, writes) = delete(&old).await;
    assert_eq!((s, writes), (StatusCode::OK, 1), "{made}");
    assert_ne!(made["id"], op["id"]);
    followed(&made).await;
    let (_, now) = e_get(&e, &one).await;
    assert_eq!(now["metadata"]["delete_time"], v["metadata"]["delete_time"]);
    assert_eq!(now["status"]["pending_operation"], made["id"]);
    assert_eq!(delete(&one).await, (StatusCode::OK, made, 0));

    // One that is marked and has neither a pool nor an operation is not expected: nothing goes on, so
    // this delete removes it, and is refused what any other is.
    let no_pool = |v: &mut Value| {
        by_itself(v);
        v["status"].as_object_mut().unwrap().remove("pool");
    };
    edit(&e.store, &segs, "storage", no_pool).await;
    let (s, said, writes) = delete(&old).await;
    assert_eq!((s, writes), (StatusCode::CONFLICT, 0), "{said}");
    let (s, said, writes) = delete(&one).await;
    assert_eq!((s, writes), (StatusCode::BAD_REQUEST, 0), "{said}");
    let attached = |v: &mut Value| {
        free(v);
        v["status"]["attached_to"] = json!(uuid::Uuid::now_v7());
    };
    edit(&e.store, &segs, "storage", attached).await;
    let (s, said, writes) = delete(&one).await;
    assert_eq!((s, writes), (StatusCode::BAD_REQUEST, 0), "{said}");
    let detached = |v: &mut Value| {
        v["status"].as_object_mut().unwrap().remove("attached_to");
    };
    edit(&e.store, &segs, "storage", detached).await;
    let (s, op, writes) = delete(&one).await;
    assert_eq!((s, writes, &op["done"]), (StatusCode::OK, 1, &json!(true)));
    assert_eq!(e_get(&e, &one).await.0, StatusCode::NOT_FOUND);

    // An image's is the image's to delete, marked or not.
    make().await;
    edit(&e.store, &segs, "storage", place).await;
    edit(&e.store, &segs, "storage", free).await;
    assert_eq!(delete(&one).await.0, StatusCode::OK);
    let of_image = |v: &mut Value| {
        by_itself(v);
        v["status"]["owner"] = json!({"image": uuid::Uuid::now_v7()});
    };
    edit(&e.store, &segs, "storage", of_image).await;
    let (s, said, writes) = delete(&one).await;
    assert_eq!((s, writes), (StatusCode::BAD_REQUEST, 0), "{said}");
    e.store.shutdown().await.unwrap();
}

/// A delete sent again whose operation's record is lost is no `404`, which would say that the instance or
/// the volume is gone: it says that the delete goes on. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_whose_operation_is_lost_does_not_say_gone() {
    let e = storage_env().await;
    let volume = format!("{VOLUMES}/v1");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let uri = format!("{VOLUMES}?volume_id=v1");
    let (s, v) = call(&e.app, "POST", &uri, Some(b), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    let place = |v: &mut Value| {
        v["status"]["pool"] = json!({"name": "n1-data", "uid": uuid::Uuid::now_v7()});
    };
    edit(&e.store, &segs, "storage", place).await;
    created(&e, true).await;
    for uri in [volume, format!("{BASE}/vm-1")] {
        let (s, op) = call(&e.app, "DELETE", &uri, None, true).await;
        assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(false)), "{op}");
        let key = op_key(op["id"].as_str().unwrap());
        let none = torngat_store::Precondition::None;
        e.store.delete(key, none).await.unwrap();
        let writes = e.store.op_counts().1;
        let (s, said) = call(&e.app, "DELETE", &uri, None, true).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{said}");
        let text = said["error"]["message"].as_str().unwrap();
        let target = op["target"].as_str().unwrap();
        assert!(text.starts_with(&format!("{target} is still being deleted")));
        assert_eq!(e.store.op_counts().1, writes);
        assert_eq!(e_get(&e, &uri).await.0, StatusCode::OK);
    }
    e.store.shutdown().await.unwrap();
}

/// An attempt that finds the volume its request recorded when it comes to undo the one it saw
/// keeps it and answers it: the client deleted the volume this attempt created, the request's
/// volume was made again and recorded (by an earlier version: a retry answers `404` now, Q664 a),
/// and only then this attempt went on (#157).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undo_keeps_the_volume_its_request_recorded() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000006";
    let segs = ["orgs", "acme", "projects", "web", "volumes", "v1"];
    let key = torngat_store::Key::new("storage", segs).unwrap();
    let uri = format!("{VOLUMES}?volume_id=v1&request_id={rid}");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    // The attempt waits once it has created its volume, before it records that it did.
    let (reached, release) = e.store.pause_after_next_put(key.clone());
    let attempt = tokio::spawn({
        let (app, uri, b) = (e.app.clone(), uri.clone(), b.clone());
        async move { call(&app, "POST", &uri, Some(b), true).await }
    });
    reached.await.unwrap();
    // The client sees the volume and deletes it. A retry does not make it again.
    let one = format!("{VOLUMES}/v1");
    let made = e.store.get(&key).await.unwrap().unwrap();
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    let (s, v) = call(&e.app, "POST", &uri, Some(b), true).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // As a retry of an earlier version did: it made the request's volume again and recorded it.
    let mut kept: Value = serde_json::from_slice(&made.value).unwrap();
    kept["metadata"]["create_time"] = json!("2026-01-01T00:00:00Z");
    let absent = torngat_store::Precondition::Absent;
    let again = e.store.put(key, kept.to_string().into_bytes(), absent);
    again.await.unwrap();
    let rec = ["volumerequests", "orgs", "acme", "projects", "web", rid];
    edit(&e.store, &rec, "ops", |v| {
        v["created"] = kept["metadata"]["create_time"].clone();
    })
    .await;
    release.send(()).unwrap();

    let (s, v) = attempt.await.unwrap();
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["metadata"]["create_time"],
        kept["metadata"]["create_time"]
    );
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v["metadata"]["create_time"],
        kept["metadata"]["create_time"]
    );
    e.store.shutdown().await.unwrap();
}

/// The controller's status writes to the object at `key` while a test's updates run, each on the
/// value read (`status.message` set to a count): a write lost to an update is made again at once,
/// one that lands is followed by a pause of `pause`, doubled after each one that lands while no
/// update ended ([`Statuses::updated`]), up to a second (#139). An update reads, then writes on the
/// revision read, and is refused `409` after `CAS_RETRIES` attempts lost: on a loaded machine its
/// read-to-write took longer than a fixed pause, every attempt lost to a status write, and the
/// update was refused, as it should be against a writer that fast.
struct Statuses {
    updates: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<Option<Value>>,
}

impl Statuses {
    fn write(store: &Store, key: torngat_store::Key, pause: Duration) -> Self {
        let updates = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn({
            let (store, updates, stop) = (store.clone(), updates.clone(), stop.clone());
            async move {
                let (mut last, mut i) = (None, 0);
                // No update ended before the first write lands: it waits `pause`.
                let (mut wait, mut since) = (pause, usize::MAX);
                while !stop.load(Ordering::SeqCst) {
                    i += 1;
                    let cur = store.get(&key).await.unwrap().unwrap();
                    let mut v: Value = serde_json::from_slice(&cur.value).unwrap();
                    v["status"]["message"] = json!(format!("{i}"));
                    let put = store
                        .put(
                            key.clone(),
                            serde_json::to_vec(&v).unwrap(),
                            torngat_store::Precondition::Revision(cur.revision),
                        )
                        .await;
                    if put.is_ok() {
                        last = Some(v["status"]["message"].clone());
                        let done = updates.load(Ordering::SeqCst);
                        wait = if done == since {
                            (wait * 2).min(Duration::from_secs(1))
                        } else {
                            pause
                        };
                        since = done;
                        tokio::time::sleep(wait).await;
                    }
                }
                last
            }
        });
        Self {
            updates,
            stop,
            task,
        }
    }

    /// An update ended: the pause after the next status write is `pause` again.
    fn updated(&self) {
        self.updates.fetch_add(1, Ordering::SeqCst);
    }

    /// Stops the writes; the message of the last status written.
    async fn stop(self) -> Option<Value> {
        self.stop.store(true, Ordering::SeqCst);
        self.task.await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updates_survive_status_changes() {
    let e = storage_env().await;
    let uri = format!("{VOLUMES}?volume_id=v1");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    assert_eq!(
        call(&e.app, "POST", &uri, Some(b), true).await.0,
        StatusCode::OK
    );
    let key = torngat_store::Key::new(
        "storage",
        ["orgs", "acme", "projects", "web", "volumes", "v1"],
    )
    .unwrap();
    let platform = Statuses::write(&e.store, key, Duration::from_millis(1));
    let one = format!("{VOLUMES}/v1");
    for gib in 2..40 {
        let b = json!({"spec": {"volume_type": "fast", "size_gib": gib}});
        let (s, v) = call(&e.app, "PATCH", &one, Some(b), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["spec"]["size_gib"], gib);
        platform.updated();
    }
    platform.stop().await;
    e.store.shutdown().await.unwrap();
}

/// An instance update without an etag is read-modify-write: a status the controller writes in
/// between is read again, not a `409` (#139). With an etag, a status written since the client
/// read is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instance_updates_survive_status_changes() {
    let e = env().await;
    let uri = format!("{BASE}?instance_id=vm-s");
    let (s, v) = call(&e.app, "POST", &uri, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let segs = ["orgs", "acme", "projects", "web", "instances", "vm-s"];
    let key = torngat_store::Key::new("compute", segs).unwrap();
    let platform = Statuses::write(&e.store, key, Duration::from_millis(5));
    let one = format!("{BASE}/vm-s");
    let mut seen = std::collections::BTreeSet::new();
    for mib in 1..40 {
        let b = json!({"spec": {"vcpus": 2, "memory_mib": 1024 + mib * 64}});
        let (s, v) = call(&e.app, "PATCH", &one, Some(b), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["spec"]["memory_mib"], 1024 + mib * 64);
        seen.insert(v["status"]["message"].to_string());
        platform.updated();
    }
    let last = platform.stop().await;
    // Status writes came in between the updates, and the updates lost none of them.
    assert!(
        seen.len() > 1,
        "no status written while the updates ran: {seen:?}"
    );
    let (_, cur) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(Some(cur["status"]["message"].clone()), last);

    edit(&e.store, &segs, "compute", |v| {
        v["status"]["message"] = json!("after")
    })
    .await;
    let b = json!({"etag": cur["metadata"]["etag"], "labels": {"a": "b"}});
    let (s, v) = call(&e.app, "PATCH", &one, Some(b), true).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instance_disks() {
    let e = storage_env().await;
    let post = async |id: &str, spec: Value| {
        let uri = format!("{BASE}?instance_id={id}");
        call(&e.app, "POST", &uri, Some(json!({ "spec": spec })), true).await
    };
    let boot = |t: &str| json!({"vcpus": 1, "memory_mib": 512, "boot_disk": {"volume_type": t, "size_gib": 10}});
    // An unknown type, a name too long for "<name>-boot", a disk twice.
    let (s, v) = post("a", boot("nope")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("volume type")
    );
    let (s, _) = post(&"a".repeat(60), boot("fast")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let twice = json!({"vcpus": 1, "memory_mib": 512, "disks": [{"volume": "d"}, {"volume": "d"}]});
    assert_eq!(post("a", twice).await.0, StatusCode::BAD_REQUEST);
    let (s, v) = post("web", boot("fast")).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // On a node and running: disks do not change, the boot disk only grows.
    edit(
        &e.store,
        &["orgs", "acme", "projects", "web", "instances", "web"],
        "compute",
        |v| {
            v["status"]["node"] = json!("n1");
            v["status"]["node_uid"] = json!(uid_of("n1"));
            v["status"]["phase"] = json!("running");
        },
    )
    .await;
    let one = format!("{BASE}/web");
    let patch =
        async |spec: Value| call(&e.app, "PATCH", &one, Some(json!({ "spec": spec })), true).await;
    // Added while it runs; removed only while stopped.
    let mut with_disk = boot("fast");
    with_disk["disks"] = json!([{"volume": "data"}]);
    let (s, v) = patch(with_disk.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut without = boot("fast");
    without["disks"] = json!([]);
    let (s, v) = patch(without).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    let mut smaller = boot("fast");
    smaller["boot_disk"]["size_gib"] = json!(5);
    assert_eq!(patch(smaller).await.0, StatusCode::BAD_REQUEST);
    let mut bigger = with_disk.clone();
    bigger["boot_disk"]["size_gib"] = json!(20);
    bigger["boot_disk"]["keep"] = json!(true);
    let (s, v) = patch(bigger.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["boot_disk"]["keep"], true);

    // Stopped: they can.
    let mut stopped = bigger.clone();
    stopped["power_state"] = json!("stopped");
    let of_web = ["orgs", "acme", "projects", "web", "instances", "web"];
    edit(&e.store, &of_web, "compute", |v| {
        let status = v["status"].as_object_mut().unwrap();
        status.remove("pending_operation");
    })
    .await;
    let (s, v) = call(&e.app, "POST", &format!("{one}:stop"), None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    edit(&e.store, &of_web, "compute", |v| {
        v["status"]["phase"] = json!("stopped");
    })
    .await;
    stopped["disks"] = json!([]);
    let (s, v) = patch(stopped).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// The record of the boot volume of the instance `vm-1`.
fn vm_1_boot() -> torngat_store::Key {
    let segs = ["orgs", "acme", "projects", "web", "volumes", "vm-1-boot"];
    torngat_store::Key::new("storage", segs).unwrap()
}

/// A misspelt `keep` is refused, not left out: the boot disk would go with the instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_misspelt_keep_makes_no_instance() {
    let e = storage_env().await;
    let uri = format!("{BASE}?instance_id=vm-1");
    let create = async |keep: &str| {
        let disk = json!({"volume_type": "fast", "size_gib": 10, keep: true});
        let spec = json!({"vcpus": 1, "memory_mib": 512, "boot_disk": disk});
        call(&e.app, "POST", &uri, Some(json!({"spec": spec})), true).await
    };
    let (s, v) = create("kep").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT");
    let one = format!("{BASE}/vm-1");
    let (s, _) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = create("keep").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(v["spec"]["boot_disk"]["keep"], true);
    e.store.shutdown().await.unwrap();
}

/// #602: `keep` changed and the instance deleted right after, with no disks pass in between (no
/// leader, or the scheduling program stopped): an instance on no node is removed at once, and its
/// boot disk goes or stays as the last answered change says, whatever the volume was marked with.
/// Kept, it has no owner any more, so nothing deletes it; not kept, it is marked to go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_boot_disk_follows_the_last_change_of_keep_when_its_instance_is_deleted() {
    let e = storage_env().await;
    let spec = |keep: bool| {
        json!({"vcpus": 1, "memory_mib": 512,
               "boot_disk": {"volume_type": "fast", "size_gib": 10, "keep": keep}})
    };
    let vkey = vm_1_boot();
    // As made, and as changed (more than once) before the delete; with an etag or not.
    for (made, changes, etag) in [
        (false, vec![true], false),
        (false, vec![true], true),
        (true, vec![false], false),
        (false, vec![true, false, true], false),
        (true, vec![], false),
        (false, vec![], false),
    ] {
        let what = format!("made with {made}, changed to {changes:?}");
        let uri = format!("{BASE}?instance_id=vm-1");
        let body = Some(json!({"spec": spec(made)}));
        let (s, v) = call(&e.app, "POST", &uri, body, true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let one = format!("{BASE}/vm-1");
        let (_, vm) = call(&e.app, "GET", &one, None, true).await;
        let uid = vm["metadata"]["uid"].clone();
        // The boot volume, as the disks pass made it then.
        let mut meta = vm["metadata"].clone();
        meta["name"] = json!("vm-1-boot");
        meta["uid"] = json!("0193a000-0000-7000-8000-00000000b007");
        let owner = |with_it: bool| json!({"instance": uid, "delete_with_it": with_it});
        let volume = json!({"metadata": meta, "spec": {"volume_type": "fast", "size_gib": 10},
                            "status": {"phase": "ready", "owner": owner(!made)}});
        e.store
            .put(
                vkey.clone(),
                serde_json::to_vec(&volume).unwrap(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        let mut last = vm;
        for keep in &changes {
            let body = Some(json!({"spec": spec(*keep)}));
            let (s, v) = call(&e.app, "PATCH", &one, body, true).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            last = v;
        }
        let uri = match last["metadata"]["etag"].as_str().filter(|_| etag) {
            Some(tag) => format!("{one}?etag={}", tag.replace('"', "%22")),
            None => one.clone(),
        };
        let (s, op) = call(&e.app, "DELETE", &uri, None, true).await;
        assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(true)), "{op}");
        let (s, _) = call(&e.app, "GET", &one, None, true).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        let stored: Value =
            serde_json::from_slice(&e.store.get(&vkey).await.unwrap().unwrap().value).unwrap();
        let left = match changes.last().unwrap_or(&made) {
            true => Value::Null,
            false => owner(true),
        };
        assert_eq!(stored["status"]["owner"], left, "{what}");
        assert_eq!(stored["metadata"]["uid"], meta["uid"], "{what}");
        assert_eq!(stored["status"]["phase"], "ready", "{what}");
    }
    e.store.shutdown().await.unwrap();
}

/// #602: an instance on no node whose boot volume does not decode is not removed: whether that
/// volume is its own, and is to be kept, cannot be told. Readable again, it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_whose_boot_volume_does_not_decode_is_not_removed() {
    let e = storage_env().await;
    let spec = json!({"vcpus": 1, "memory_mib": 512,
                      "boot_disk": {"volume_type": "fast", "size_gib": 10, "keep": true}});
    let uri = format!("{BASE}?instance_id=vm-1");
    let (s, create) = call(&e.app, "POST", &uri, Some(json!({"spec": spec})), true).await;
    assert_eq!(s, StatusCode::OK, "{create}");
    let vkey = vm_1_boot();
    let none = torngat_store::Precondition::None;
    e.store
        .put(vkey.clone(), b"not a volume".to_vec(), none)
        .await
        .unwrap();
    let one = format!("{BASE}/vm-1");
    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    let (s, _) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK);
    // Nothing was done: its create still runs.
    let create = format!("/v1/{}", create["name"].as_str().unwrap());
    let (_, c) = call(&e.app, "GET", &create, None, true).await;
    assert_eq!(c["done"], false, "{c}");
    e.store.delete(vkey, none).await.unwrap();
    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!((s, &v["done"]), (StatusCode::OK, &json!(true)), "{v}");
    e.store.shutdown().await.unwrap();
}

/// An image whose address the API takes no more, as its host is a number, stored by an earlier
/// release: it is read, listed and deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_image_with_an_address_taken_no_more_is_read_and_deleted() {
    let e = storage_env().await;
    const IMAGES: &str = "/v1/orgs/acme/projects/web/images";
    let old = "https://3221225991/debian.qcow2";
    let body = |url: &str| {
        let source = json!({"url": url, "checksum": {"sha256": "a".repeat(64)}});
        Some(json!({"spec": {"source": source, "volume_type": "fast"}}))
    };
    let make = format!("{IMAGES}?image_id=debian");
    let (s, v) = call(&e.app, "POST", &make, body(old), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = call(&e.app, "POST", &make, body("https://h/x"), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let segs = ["orgs", "acme", "projects", "web", "images", "debian"];
    edit(&e.store, &segs, "images", |v| {
        v["spec"]["source"]["url"] = json!(old);
    })
    .await;

    let one = format!("{IMAGES}/debian");
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(
        (s, &v["spec"]["source"]["url"]),
        (StatusCode::OK, &json!(old))
    );
    let (_, v) = call(&e.app, "GET", IMAGES, None, true).await;
    assert_eq!(v["items"][0]["spec"]["source"]["url"], old, "{v}");
    // No change is taken: neither of its source nor of its description alone.
    let source = json!({"source": {"url": "https://h/x"}});
    for spec in [source, json!({"description": "old"})] {
        let change = Some(json!({"spec": spec}));
        let (s, v) = call(&e.app, "PATCH", &one, change, true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{spec}: {v}");
    }
    let (s, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["source"]["url"], old, "{v}");
    assert_eq!(v["spec"]["description"], "", "{v}");
    let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn images() {
    let e = storage_env().await;
    let sha = "a".repeat(64);
    let spec = |url: &str| json!({"source": {"url": url, "checksum": {"sha256": sha}}, "volume_type": "fast"});
    let platform = "/v1/platform/images";
    let project = "/v1/orgs/acme/projects/web/images";
    for base in [platform, project] {
        let post = async |id: &str, spec: Value| {
            let uri = format!("{base}?image_id={id}");
            call(&e.app, "POST", &uri, Some(json!({"spec": spec})), true).await
        };
        let (s, v) = post("debian", spec("https://cloud.example/debian.qcow2")).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (_, v) = e_get(&e, &format!("{base}/debian")).await;
        assert_eq!(v["status"]["phase"], "pending");
        let mut no_type = spec("https://h/x");
        no_type["volume_type"] = json!("nope");
        let mut extra = spec("https://h/x");
        extra["node"] = json!("n1");
        for bad in [
            spec("http://cloud.example/x"),
            spec("https://user:pw@cloud.example/x"),
            json!({"source": {"url": "https://h/x", "checksum": {"md5": sha}}, "volume_type": "fast"}),
            json!({"source": {"url": "https://h/x", "checksum": {"sha256": "ab"}}, "volume_type": "fast"}),
            no_type,
            extra,
        ] {
            let (s, v) = post("bad", bad.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
        }
        // Room for "<name>-staging".
        let (s, _) = post(&"a".repeat(56), spec("https://h/x")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(
            post(&"a".repeat(55), spec("https://h/x")).await.0,
            StatusCode::OK
        );

        // Only the description changes.
        let one = format!("{base}/debian");
        let patch = |spec: Value| call(&e.app, "PATCH", &one, Some(json!({"spec": spec})), true);
        let mut described = spec("https://cloud.example/debian.qcow2");
        described["description"] = json!("Debian 13");
        assert_eq!(patch(described).await.0, StatusCode::OK);
        assert_eq!(patch(spec("https://h/y")).await.0, StatusCode::BAD_REQUEST);
        let (_, v) = call(&e.app, "GET", base, None, true).await;
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
    }

    // Projects see only theirs.
    let (_, v) = call(
        &e.app,
        "GET",
        "/v1/orgs/acme/projects/other/images",
        None,
        true,
    )
    .await;
    assert_eq!(v["items"], json!([]));

    // A type used by an image stays.
    let (_, v) = call(&e.app, "DELETE", &format!("{TYPES}/fast"), None, true).await;
    assert_eq!(v["error"]["message"], "fast is used by images");

    // Without a node yet, an image goes at once; with one, the platform deletes its volumes first.
    let one = format!("{project}/debian");
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&e.app, "GET", &one, None, true).await.0,
        StatusCode::NOT_FOUND
    );
    let one = format!("{platform}/debian");
    edit(&e.store, &["images", "debian"], "images", |v| {
        v["status"] = json!({"phase": "importing", "node": "n1"});
    })
    .await;
    assert_eq!(
        call(&e.app, "DELETE", &one, None, true).await.0,
        StatusCode::OK
    );
    let (_, v) = call(&e.app, "GET", &one, None, true).await;
    assert_eq!(v["status"]["phase"], "deleting");
    assert!(v["metadata"]["delete_time"].is_string());

    // An image's volume is changed only through its image.
    let uri = format!("{VOLUMES}?volume_id=web-image");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    assert_eq!(
        call(&e.app, "POST", &uri, Some(b), true).await.0,
        StatusCode::OK
    );
    let segs = ["orgs", "acme", "projects", "web", "volumes", "web-image"];
    edit(&e.store, &segs, "storage", |v| {
        v["status"]["owner"] = json!({"image": UID});
    })
    .await;
    let vol = format!("{VOLUMES}/web-image");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 2}});
    let (s, v) = call(&e.app, "PATCH", &vol, Some(b), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        v["error"]["message"],
        "web-image belongs to an image: delete the image instead"
    );
    let (_, v) = call(&e.app, "DELETE", &vol, None, true).await;
    assert_eq!(
        v["error"]["message"],
        "web-image belongs to an image: delete the image instead"
    );
    e.store.shutdown().await.unwrap();
}

/// The create and the delete of an image, of a project and of the platform, answer an operation that is
/// recorded in the write that makes, marks or removes the image. The delete ends the create's operation
/// where that is still open, in the same write. Sent again it answers the same one, whatever etag it has,
/// and writes nothing; one that was marked without an operation gets one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_s_create_and_delete_answer_operations() {
    let e = storage_env().await;
    let signed = "https://cloud.example/a.raw?signature=marker-signature";
    let source = json!({"url": signed, "checksum": {"sha256": "a".repeat(64)}});
    let body = json!({"spec": {"source": source, "volume_type": "fast"}, "labels": {"a": "b"}});
    let post = async |base: &str, body: &Value| {
        let uri = format!("{base}?image_id=debian");
        let (s, op) = call(&e.app, "POST", &uri, Some(body.clone()), true).await;
        assert_eq!(s, StatusCode::OK, "{op}");
        op
    };
    // Its answer, and how many writes it made.
    let delete = async |uri: &str| {
        let writes = e.store.op_counts().1;
        let (s, op) = call(&e.app, "DELETE", uri, None, true).await;
        (s, op, e.store.op_counts().1 - writes)
    };
    let project = ["orgs", "acme", "projects", "web", "images", "debian"];
    for (base, path, segs) in [
        (
            "/v1/orgs/acme/projects/web/images",
            "orgs/acme/projects/web/images/debian",
            &project[..],
        ),
        (
            "/v1/platform/images",
            "platform/images/debian",
            &project[4..],
        ),
    ] {
        let one = format!("{base}/debian");
        // The operation as it is stored is the one `op`, on this image.
        let followed = async |op: &Value, verb: &str| {
            let uri = format!("/v1/{}", op["name"].as_str().unwrap());
            assert_eq!(e_get(&e, &uri).await, (StatusCode::OK, op.clone()));
            assert_eq!((&op["verb"], &op["target"]), (&json!(verb), &json!(path)));
            let in_project = path.starts_with("orgs/");
            assert_eq!(op["project_uid"].is_string(), in_project, "{op}");
        };
        let cancelled = async |op: &Value| {
            let (_, now) = e_get(&e, &format!("/v1/{}", op["name"].as_str().unwrap())).await;
            assert_eq!((&now["done"], &now["id"]), (&json!(true), &op["id"]));
            let want = json!({"code": "CANCELLED", "message": "the image was deleted"});
            assert_eq!(now["error"], want);
        };

        let made = post(base, &body).await;
        assert_eq!(made["done"], false, "{made}");
        assert_eq!(made["message"], "waiting for its import");
        followed(&made, "create").await;
        let (_, image) = e_get(&e, &one).await;
        assert_eq!(image["status"]["pending_operation"], made["id"]);
        let etag = image["metadata"]["etag"].as_str().unwrap();
        let old = format!("{one}?etag={}", etag.replace('"', "%22"));
        let ops = stored_ops(&e.store).await;
        let uri = format!("{base}?image_id=debian");
        let (s, said) = call(&e.app, "POST", &uri, Some(body.clone()), true).await;
        assert_eq!(s, StatusCode::CONFLICT, "{said}");
        assert_eq!(stored_ops(&e.store).await, ops);

        // On no node: gone at once, and the create is over.
        let (s, op, writes) = delete(&one).await;
        assert_eq!((s, writes), (StatusCode::OK, 1), "{op}");
        assert_eq!((&op["done"], &op["error"]), (&json!(true), &Value::Null));
        followed(&op, "delete").await;
        cancelled(&made).await;
        assert_eq!(e_get(&e, &one).await.0, StatusCode::NOT_FOUND);
        assert_eq!(delete(&one).await.0, StatusCode::NOT_FOUND);

        let mut upload = body.clone();
        upload["spec"]["source"]
            .as_object_mut()
            .unwrap()
            .remove("url");
        let made = post(base, &upload).await;
        assert_eq!(made["message"], "waiting for its upload, then its import");
        let place = |v: &mut Value| {
            v["status"]["phase"] = json!("importing");
            v["status"]["node"] = json!("n1");
        };
        edit(&e.store, segs, "images", place).await;
        let (s, said, writes) = delete(&old).await;
        assert_eq!((s, writes), (StatusCode::CONFLICT, 0), "{said}");
        let (s, op, writes) = delete(&one).await;
        assert_eq!((s, writes), (StatusCode::OK, 1), "{op}");
        assert_eq!(op["done"], false, "{op}");
        assert_eq!(op["message"], "waiting for its storage to be freed");
        followed(&op, "delete").await;
        cancelled(&made).await;
        let (_, v) = e_get(&e, &one).await;
        assert_eq!(v["status"]["phase"], "deleting");
        assert_eq!(v["status"]["pending_operation"], op["id"]);
        for uri in [&one, &old] {
            assert_eq!(delete(uri).await, (StatusCode::OK, op.clone(), 0), "{uri}");
        }

        // Marked by an earlier version.
        let unlinked = |v: &mut Value| {
            let status = v["status"].as_object_mut().unwrap();
            status.remove("pending_operation").unwrap();
        };
        edit(&e.store, segs, "images", unlinked).await;
        let (s, again, writes) = delete(&old).await;
        assert_eq!((s, writes), (StatusCode::OK, 1), "{again}");
        assert_ne!(again["id"], op["id"]);
        followed(&again, "delete").await;
        let (_, now) = e_get(&e, &one).await;
        assert_eq!(now["metadata"]["delete_time"], v["metadata"]["delete_time"]);
        assert_eq!(delete(&one).await, (StatusCode::OK, again.clone(), 0));

        // Its operation's record lost: the image is not said to be gone.
        let mut key = vec!["operations"];
        key.extend(&segs[..segs.len() - 2]);
        if key.len() == 1 {
            key.push("platform");
        }
        key.push(again["id"].as_str().unwrap());
        let key = torngat_store::Key::new("ops", key).unwrap();
        let none = torngat_store::Precondition::None;
        e.store.delete(key, none).await.unwrap();
        let (s, said, writes) = delete(&one).await;
        let want = (StatusCode::INTERNAL_SERVER_ERROR, 0);
        assert_eq!((s, writes), want, "{said}");
        let text = said["error"]["message"].as_str().unwrap();
        assert!(text.starts_with(&format!("{path} is still being deleted")));
    }
    e.store.shutdown().await.unwrap();
}

/// The leader ends a create at its next pass. A delete before that ends it as it ended, not as cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_delete_of_an_image_ends_a_create_that_is_over_as_it_ended() {
    let e = storage_env().await;
    let source = json!({"url": "https://h/a.raw", "checksum": {"sha256": "a".repeat(64)}});
    let body = json!({"spec": {"source": source, "volume_type": "fast"}});
    let failed = |message: &str| json!({"code": "INTERNAL", "message": message});
    let segs = ["images", "debian"];
    for (phase, message, error) in [
        ("ready", Value::Null, Value::Null),
        ("failed", json!("too big"), failed("too big")),
        ("failed", Value::Null, failed("the import failed")),
    ] {
        let uri = "/v1/platform/images?image_id=debian";
        let (s, made) = call(&e.app, "POST", uri, Some(body.clone()), true).await;
        assert_eq!(s, StatusCode::OK, "{made}");
        let ended = |v: &mut Value| {
            v["status"]["phase"] = json!(phase);
            v["status"]["message"] = message.clone();
        };
        edit(&e.store, &segs, "images", ended).await;
        let one = "/v1/platform/images/debian";
        let (s, op) = call(&e.app, "DELETE", one, None, true).await;
        assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(true)), "{op}");
        let create = format!("/v1/{}", made["name"].as_str().unwrap());
        let (_, now) = e_get(&e, &create).await;
        assert_eq!((&now["done"], &now["error"]), (&json!(true), &error));
    }
    e.store.shutdown().await.unwrap();
}

/// An image that a boot disk is being filled from is not deleted, and no operation is made. One that is
/// being deleted already is followed, whatever is copied from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_being_copied_is_not_deleted() {
    let e = storage_env().await;
    let one = "/v1/platform/images/debian";
    let source = json!({"url": "https://h/a.raw", "checksum": {"sha256": "a".repeat(64)}});
    let body = json!({"spec": {"source": source, "volume_type": "fast"}});
    let uri = "/v1/platform/images?image_id=debian";
    let (s, v) = call(&e.app, "POST", uri, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, image) = e_get(&e, one).await;
    edit(&e.store, &["images", "debian"], "images", |v| {
        v["status"]["node"] = json!("n1");
    })
    .await;
    let uri = format!("{VOLUMES}?volume_id=boot");
    let b = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let (s, v) = call(&e.app, "POST", &uri, Some(b), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let disk = ["orgs", "acme", "projects", "web", "volumes", "boot"];
    let filled = async |filled: bool| {
        edit(&e.store, &disk, "storage", |v| {
            let fill = json!({"image": image["metadata"]["uid"], "volume": UID, "size_bytes": 1});
            v["status"]["fill"] = fill;
            v["status"]["owner"] = json!({"instance": UID, "delete_with_it": true});
            v["status"]["filled"] = json!(filled);
        })
        .await;
    };
    filled(false).await;
    let ops = stored_ops(&e.store).await;
    let (s, v) = call(&e.app, "DELETE", one, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let want = "debian is being copied to a boot disk: try again later";
    assert_eq!(v["error"]["message"], want);
    assert_eq!(stored_ops(&e.store).await, ops);
    filled(true).await;
    let (s, op) = call(&e.app, "DELETE", one, None, true).await;
    assert_eq!((s, &op["done"]), (StatusCode::OK, &json!(false)), "{op}");
    filled(false).await;
    let (s, again) = call(&e.app, "DELETE", one, None, true).await;
    assert_eq!((s, again), (StatusCode::OK, op));
    e.store.shutdown().await.unwrap();
}

/// The request id of a project's image create sent again answers the same operation, also once the
/// image changed; with anything else asked it is refused. Its record, which outlives the image, keeps a
/// digest of what was asked: the address can hold a signature. The platform's create takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_s_request_id_is_a_project_s() {
    let e = storage_env().await;
    let rid = "0193a000-0000-7000-8000-000000000021";
    let base = "/v1/orgs/acme/projects/web/images";
    let uri = format!("{base}?image_id=debian&request_id={rid}");
    let signed = "https://cloud.example/a.raw?signature=marker-signature";
    let body = |url: &str, label: &str| {
        let source = json!({"url": url, "checksum": {"sha256": "a".repeat(64)}});
        json!({"spec": {"source": source, "volume_type": "fast"}, "labels": {"a": label}})
    };
    let post = async |uri: &str, body: Value| call(&e.app, "POST", uri, Some(body), true).await;
    let (s, op) = post(&uri, body(signed, "b")).await;
    assert_eq!(s, StatusCode::OK, "{op}");
    assert_eq!(op["request_id"], rid);
    let segs = ["orgs", "acme", "projects", "web", "images", "debian"];
    edit(&e.store, &segs, "images", |v| {
        v["metadata"]["labels"] = json!({"a": "c"});
    })
    .await;
    // Every image, operation and request record, with its revision.
    let stored = async || {
        let mut all = Vec::new();
        for keyspace in ["images", "ops"] {
            let whole = torngat_store::Prefix::new(keyspace, []).unwrap();
            all.extend(e.store.list(&whole, None, 100).await.unwrap());
        }
        all
    };
    let before = stored().await;
    let again = post(&uri, body(signed, "b")).await;
    assert_eq!(again, (StatusCode::OK, op.clone()));
    let other = uri.replace("=debian&", "=other&");
    for (uri, body) in [
        (&uri, body(signed, "c")),
        (&uri, body("https://cloud.example/b.raw", "b")),
        (&other, body(signed, "b")),
    ] {
        let (s, said) = post(uri, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{said}");
        let want = "request_id was already used for a different request";
        assert_eq!(said["error"]["message"], want);
    }
    assert_eq!(stored().await, before);

    let of_ops = |k: &torngat_store::Key, below: &str| k.as_str().starts_with(below);
    let records = before
        .iter()
        .filter(|(k, _)| of_ops(k, "ops/imagerequests/"));
    assert_eq!(records.count(), 1);
    for (key, v) in before.iter().filter(|(k, _)| of_ops(k, "ops/")) {
        let text = String::from_utf8(v.value.clone()).unwrap();
        assert!(!text.contains("marker-signature"), "{key:?}: {text}");
    }

    let uri = format!("/v1/platform/images?image_id=debian&request_id={rid}");
    let (s, said) = post(&uri, body(signed, "b")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{said}");
    let text = said["error"]["message"].as_str().unwrap();
    assert!(text.starts_with("an image of the platform takes no request_id"));
    assert_eq!(stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// PUTs raw bytes.
async fn put_bytes(app: &Router, uri: &str, data: Vec<u8>) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("PUT")
        .uri(uri)
        .extension(testing::admin())
        .header("content-type", "application/octet-stream")
        .body(Body::from(data))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn image_uploads() {
    let e = storage_env().await;
    let disk: Vec<u8> = (0..1_000_000u32).map(|i| (i % 249) as u8).collect();
    let sha = torngat_pki::hex_sha256(&disk);
    let base = "/v1/orgs/acme/projects/web/images";
    let spec = json!({"spec": {"source": {"checksum": {"sha256": sha}}, "volume_type": "fast"}});
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("{base}?image_id=up"),
        Some(spec),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let link = v["id"].clone();
    let (s, v) = e_get(&e, &format!("{base}/up")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["spec"]["source"].is_object());
    assert!(v["spec"]["source"].get("url").is_none());
    let part = |n: u32| format!("{base}/up/upload/parts/{n}");

    // Larger than the body limit of other requests; any order; one sent again.
    assert_eq!(
        put_bytes(&e.app, &part(2), disk[600_000..].to_vec())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        put_bytes(&e.app, &part(1), b"wrong".to_vec()).await.0,
        StatusCode::OK
    );
    let (s, v) = put_bytes(&e.app, &part(1), disk[..600_000].to_vec()).await;
    assert_eq!((s, &v["bytes"]), (StatusCode::OK, &json!(600_000)));
    assert_eq!(
        put_bytes(&e.app, &part(0), vec![1]).await.0,
        StatusCode::BAD_REQUEST
    );
    let (_, v) = call(&e.app, "GET", &format!("{base}/up/upload"), None, true).await;
    assert_eq!(
        v["parts"],
        json!([{"part": 1, "bytes": 600_000}, {"part": 2, "bytes": 400_000}])
    );

    let finish = format!("{base}/up/upload:finish");
    let (s, v) = call(&e.app, "POST", &finish, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["uploaded"], true);
    assert_eq!(v["status"]["download_bytes"], 1_000_000);
    // The create goes on: the image is not imported yet.
    assert_eq!(v["status"]["pending_operation"], link);
    // Once only.
    assert_eq!(
        put_bytes(&e.app, &part(3), vec![1]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&e.app, "POST", &finish, None, true).await.0,
        StatusCode::BAD_REQUEST
    );

    // A wrong checksum is refused at the finish, and the parts can be sent again.
    let spec = json!({"spec": {"source": {"checksum": {"sha256": "0".repeat(64)}}, "volume_type": "fast"}});
    call(
        &e.app,
        "POST",
        &format!("{base}?image_id=bad"),
        Some(spec),
        true,
    )
    .await;
    put_bytes(&e.app, &format!("{base}/bad/upload/parts/1"), disk.clone()).await;
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("{base}/bad/upload:finish"),
        None,
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["message"], "the checksum does not match");

    // An image with a URL takes no upload.
    let spec = json!({"spec": {"source": {"url": "https://h/x", "checksum": {"sha256": sha}}, "volume_type": "fast"}});
    call(
        &e.app,
        "POST",
        &format!("{base}?image_id=url"),
        Some(spec),
        true,
    )
    .await;
    let (s, v) = put_bytes(&e.app, &format!("{base}/url/upload/parts/1"), vec![1]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["message"], "url is downloaded from its URL");
    // Nor one that is not there.
    let (s, _) = put_bytes(&e.app, &format!("{base}/nope/upload/parts/1"), vec![1]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// A part whose data is cut is the client's error, `400`, and not logged as an internal one; it
/// leaves no part. An error of the disk stays internal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_cut_on_its_way_is_the_client_s_error() {
    let e = storage_env().await;
    let base = "/v1/orgs/acme/projects/web/images";
    let source = json!({"checksum": {"sha256": "0".repeat(64)}});
    let spec = json!({"spec": {"source": source, "volume_type": "fast"}});
    let new = format!("{base}?image_id=up");
    let (s, v) = call(&e.app, "POST", &new, Some(spec), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let logs = LogCapture::start();
    let cut = [
        Ok("some of it"),
        Err(std::io::Error::other("connection reset")),
    ];
    let req = Request::builder()
        .method("PUT")
        .uri(format!("{base}/up/upload/parts/1"))
        .extension(testing::admin())
        .body(Body::from_stream(futures_util::stream::iter(cut)))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{v}");
    let text = logs.text();
    assert!(!text.contains("internal error"), "{text}");
    let (_, v) = call(&e.app, "GET", &format!("{base}/up/upload"), None, true).await;
    assert_eq!(v["parts"], json!([]), "{v}");

    let disk = torngat_uploads::UploadError::Io(std::io::Error::other("no space left"));
    let disk = torngat_apiserver::ApiError::from(disk);
    assert!(
        matches!(disk, torngat_apiserver::ApiError::Internal(_)),
        "{disk:?}"
    );
    e.store.shutdown().await.unwrap();
}

/// The one object of `kind` that there is, as the operator reads it.
async fn placed(e: &Env, kind: &str) -> Value {
    let (s, v) = e_get(e, &format!("/v1/platform/placement/{kind}")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 1, "{v}");
    v["items"][0].clone()
}

/// #181: `node_uid` is server-set. A client that sends one, on the create or the update of a pool
/// or a host network, or on the create of an instance, is refused: a pool and a host network
/// take the id of their node's record when they are made, and keep it through an update; an
/// instance is on no node until the controller places it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_strips_a_node_uid_a_client_sends() {
    let e = storage_env().await;
    let forged = "0193a000-0000-7000-8000-00000000f00d";
    let call = async |method: &str, uri: &str, body: Value| {
        call(&e.app, method, uri, Some(body), true).await
    };
    let made = [
        (
            "/v1/platform/storagePools?storage_pool_id=p2",
            "/v1/platform/storagePools/p2",
            json!({"node": "n1", "driver": "lvm", "source": "other"}),
        ),
        (
            "/v1/platform/hostNetworks?host_network_id=h1",
            "/v1/platform/hostNetworks/h1",
            json!({"node": "n1", "uplink": "eno1", "roles": ["platform"]}),
        ),
    ];
    for (create, one, spec) in made {
        let (s, v) = call(
            "POST",
            create,
            json!({"spec": spec.clone(), "status": {"node_uid": forged}}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        let (s, v) = call("POST", create, json!({"spec": spec.clone()})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["status"]["node_uid"], json!(uid_of("n1")), "{v}");
        let (s, v) = call(
            "PATCH",
            one,
            json!({"labels": {"a": "b"}, "spec": spec, "status": {"node_uid": forged}}),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        let (s, v) = call("PATCH", one, json!({"labels": {"a": "b"}, "spec": spec})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (_, v) = e_get(&e, one).await;
        assert_eq!(v["status"]["node_uid"], json!(uid_of("n1")), "{v}");
    }
    let uri = format!("{BASE}?instance_id=vm-1");
    let status = json!({"node": "n1", "node_uid": forged});
    let (s, v) = call("POST", &uri, json!({"spec": spec(), "status": status})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = call("POST", &uri, json!({"spec": spec()})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = placed(&e, "instances").await;
    assert_eq!(v["name"], "vm-1");
    assert!(v.get("node_uid").is_none(), "{v}");
    assert!(v.get("node").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
}

/// #181, owner's decision Q182 a: creating a pool or a host network on a node and removing the
/// node exclude each other. Each round races creations against the node's removal; after it,
/// either the node is still there (its removal refused) or nothing was made on it: never a pool
/// or host network of a node that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_or_a_host_network_racing_a_removal_is_refused() {
    let e = env().await;
    let (mut removed, mut made, mut refusals) = (0, 0, Vec::new());
    // The removal's lead (ms) when it starts first, doubled each time it lost with it: on a loaded
    // machine 30 ms was not enough for it to win a round of 12 (#139). Rounds go on (up to 60)
    // until each side won one.
    let mut lead = 30;
    for round in 0..60 {
        if round >= 12 && removed > 0 && made > 0 {
            break;
        }
        let node = format!("r{round}");
        add_node(&e.store, &node).await;
        // Which side starts first (ms): each wins some rounds, and some rounds race close.
        let (create_after, remove_after) = [(0, 0), (lead, 0), (0, 30), (1, 2)][round % 4];
        let mut tasks = Vec::new();
        for j in 0..3 {
            let pool = (
                format!("/v1/platform/storagePools?storage_pool_id=p{round}-{j}"),
                json!({"node": node, "driver": "lvm", "source": format!("vg{j}")}),
            );
            let host = (
                format!("/v1/platform/hostNetworks?host_network_id=h{round}-{j}"),
                json!({"node": node, "uplink": format!("eno{j}"), "roles": ["platform"]}),
            );
            for (uri, spec) in [pool, host] {
                let app = e.app.clone();
                tasks.push(tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(create_after)).await;
                    call(&app, "POST", &uri, Some(json!({"spec": spec})), true).await
                }));
            }
        }
        let app = e.app.clone();
        let uri = format!("/v1/platform/nodes/{node}");
        let removal = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(remove_after)).await;
            call(&app, "DELETE", &uri, None, true).await
        });
        for t in tasks {
            let (s, v) = t.await.unwrap();
            assert!(s == StatusCode::OK || s.is_client_error(), "{s}: {v}");
            made += usize::from(s == StatusCode::OK);
        }
        let (s, v) = removal.await.unwrap();
        assert!(s == StatusCode::OK || s.is_client_error(), "{s}: {v}");
        if s != StatusCode::OK {
            refusals.push(v["error"]["message"].clone());
            if create_after > remove_after {
                lead = (lead * 2).min(2000);
            }
        }
        let gone = e
            .store
            .get(&torngat_store::Key::new("platform", ["nodes", node.as_str()]).unwrap())
            .await
            .unwrap()
            .is_none();
        if gone {
            removed += 1;
            for kind in ["storagePools", "hostNetworks"] {
                let (_, list) = e_get(&e, &format!("/v1/platform/{kind}")).await;
                let left: Vec<&Value> = list["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|o| o["spec"]["node"] == json!(node))
                    .collect();
                assert!(
                    left.is_empty(),
                    "round {round}: {kind} of a node removed: {left:?}"
                );
            }
        }
    }
    // Both sides won some rounds, or the race was not run (a check that cannot fail is none).
    assert!(
        removed > 0 && made > 0,
        "removed {removed}, made {made}, refused: {refusals:?}"
    );
    e.store.shutdown().await.unwrap();
}

/// `GET uri` as the administrator.
async fn e_get(e: &Env, uri: &str) -> (StatusCode, Value) {
    call(&e.app, "GET", uri, None, true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn networks() {
    let e = storage_env().await;
    let post = async |uri: String, spec: Value| {
        call(&e.app, "POST", &uri, Some(json!({"spec": spec})), true).await
    };
    // Host networks.
    let host = json!({"node": "n1", "uplink": "eno1", "vlan": 100, "roles": ["provider"], "physnet": "physnet1"});
    let (s, v) = post(
        "/v1/platform/hostNetworks?host_network_id=n1-prov".into(),
        host.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["mtu"], 1500);
    let (s, _) = post(
        "/v1/platform/hostNetworks?host_network_id=again".into(),
        host.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Its physnet cannot change.
    let one = "/v1/platform/hostNetworks/n1-prov";
    let mut moved = host.clone();
    moved["physnet"] = json!("physnet2");
    assert_eq!(
        call(&e.app, "PATCH", one, Some(json!({"spec": moved})), true)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    // Another uplink to the same physnet.
    let (s, _) = post(
        "/v1/platform/hostNetworks?host_network_id=n1-prov2".into(),
        json!({"node": "n1", "uplink": "eno3", "roles": ["provider"], "physnet": "physnet1"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    for bad in [
        json!({"node": "nope", "uplink": "eno1", "roles": ["platform"]}),
        json!({"node": "n1", "uplink": "eno1;x", "roles": ["platform"]}),
        json!({"node": "n1", "uplink": "eno2", "roles": ["provider"]}),
        json!({"node": "n1", "uplink": "eno2", "roles": []}),
    ] {
        let (s, v) = post(
            "/v1/platform/hostNetworks?host_network_id=bad".into(),
            bad.clone(),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    // Provider networks.
    let pool = json!({"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                      "first": "203.0.113.10", "last": "203.0.113.20"});
    let (s, v) = post(
        "/v1/platform/providerNetworks?provider_network_id=public".into(),
        json!({"physnet": "physnet1", "pool": pool, "tenants": false}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut bad_pool = pool.clone();
    bad_pool["gateway"] = json!("203.0.113.15");
    let (s, _) = post(
        "/v1/platform/providerNetworks?provider_network_id=bad".into(),
        json!({"physnet": "physnet1", "pool": bad_pool}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // The same segment with overlapping addresses: two tables for one range.
    let mut overlap = pool.clone();
    overlap["cidr"] = json!("203.0.113.128/25");
    overlap["gateway"] = json!("203.0.113.129");
    overlap["first"] = json!("203.0.113.130");
    overlap["last"] = json!("203.0.113.140");
    let (s, _) = post(
        "/v1/platform/providerNetworks?provider_network_id=again".into(),
        json!({"physnet": "physnet1", "pool": overlap}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Networks of a project: a provider network only once the operator opens it.
    let nets = "/v1/orgs/acme/projects/web/networks";
    let wan = json!({"provider": {"network": "public"}});
    let (s, _) = post(format!("{nets}?network_id=wan"), wan.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let one = "/v1/platform/providerNetworks/public";
    let (_, cur) = call(&e.app, "GET", one, None, true).await;
    let mut spec = cur["spec"].clone();
    spec["tenants"] = json!(true);
    spec["egress"] = json!(true);
    assert_eq!(
        call(&e.app, "PATCH", one, Some(json!({"spec": spec})), true)
            .await
            .0,
        StatusCode::OK
    );
    spec["pool"]["last"] = json!("203.0.113.30");
    assert_eq!(
        call(&e.app, "PATCH", one, Some(json!({"spec": spec})), true)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(format!("{nets}?network_id=wan"), wan).await.0,
        StatusCode::OK
    );
    let (s, v) = post(
        format!("{nets}?network_id=lan"),
        json!({"private": {"cidr": "10.0.0.0/24"}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for bad in [
        json!({"private": {"cidr": "10.0.0.1/24"}}),
        json!({"private": {"cidr": "10.0.0.0/8"}}),
        // Private networks go out by public: its addresses would be out of reach.
        json!({"private": {"cidr": "203.0.113.0/25"}}),
    ] {
        assert_eq!(
            post(format!("{nets}?network_id=bad"), bad).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    // Another project sees none of them.
    let others = "/v1/orgs/acme/projects/other/networks";
    let (_, v) = call(&e.app, "GET", others, None, true).await;
    assert_eq!(v["items"], json!([]));
    let lan = format!("{others}/lan");
    let (s, _) = call(&e.app, "GET", &lan, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Not while in use: by a project's network, or an instance.
    let (_, v) = call(&e.app, "DELETE", one, None, true).await;
    assert_eq!(
        v["error"]["message"],
        "public is used by networks of projects"
    );
    let inst = json!({"spec": {"vcpus": 1, "memory_mib": 64, "interfaces": [{"network": "lan"}]}});
    call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm"),
        Some(inst),
        true,
    )
    .await;
    let (_, v) = call(&e.app, "DELETE", &format!("{nets}/lan"), None, true).await;
    assert_eq!(v["error"]["message"], "lan is used by instances");
    assert_eq!(
        call(&e.app, "DELETE", &format!("{nets}/wan"), None, true)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&e.app, "DELETE", one, None, true).await.0,
        StatusCode::OK
    );
    e.store.shutdown().await.unwrap();
}

/// #181: an instance placed on an earlier node of the name (its `node_uid` is not the record's)
/// is on no node: no console session is opened to the new node for it, and the refusal says why.
/// The control: the same instance with the node's id goes on to the node (which this server
/// cannot reach here).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_node_of_an_old_name_gets_no_console_session_of_the_old_one() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let (s, op) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op}");
    let segs = ["orgs", "acme", "projects", "web", "instances", "vm-1"];
    let console = format!("{BASE}/vm-1/consoleOutput");
    for old in [json!(uuid::Uuid::now_v7()), Value::Null] {
        edit(&e.store, &segs, "compute", |v| {
            v["status"]["node"] = json!("n1");
            v["status"]["node_uid"] = old.clone();
        })
        .await;
        let (s, v) = call(&e.app, "GET", &console, None, true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        let msg = v["error"]["message"].as_str().unwrap();
        assert!(msg.contains("on no node"), "{msg}");
    }
    edit(&e.store, &segs, "compute", |v| {
        v["status"]["node_uid"] = json!(uid_of("n1"));
    })
    .await;
    let (s, v) = call(&e.app, "GET", &console, None, true).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_output_needs_a_node() {
    let e = env().await;
    let console = format!("{BASE}/vm-1/consoleOutput");
    let (s, _) = call(&e.app, "GET", &console, None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&e.app, "GET", &console, None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, op) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op}");
    let (s, v) = call(&e.app, "GET", &console, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    // On a node that this server cannot reach.
    add_node(&e.store, "n1").await;
    let segs = ["orgs", "acme", "projects", "web", "instances", "vm-1"];
    edit(&e.store, &segs, "compute", |v| {
        v["status"]["node"] = json!("n1");
        v["status"]["node_uid"] = json!(uid_of("n1"));
    })
    .await;
    let (s, v) = call(&e.app, "GET", &console, None, true).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    e.store.shutdown().await.unwrap();
}

/// Console output is asked of the node in the instance's status, whatever the request says, and
/// the guest's bytes are served as they are, as a type no browser renders.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_output_comes_from_the_status_node_and_is_served_as_bytes() {
    use torngat_apiserver::{ConsoleError, Consoles};
    const GUEST: &[u8] = b"<script>\x1b[2J\xff";
    let e = env().await;
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = asked.clone();
    let mut state = testing::state(&e.store, e._dir.path());
    state.consoles = Consoles::new(
        move |node, _, _| {
            log.lock().unwrap().push((node.name.to_string(), node.uid));
            async { Ok(GUEST.to_vec()) }
        },
        |_, _, _| async { Err(ConsoleError::Unreachable) },
    );
    let app = testing::both_sides(state);
    for node in ["n1", "n2"] {
        add_node(&e.store, node).await;
    }
    let create = format!("{BASE}?instance_id=vm-1");
    let (s, v) = call(&app, "POST", &create, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let segs = ["orgs", "acme", "projects", "web", "instances", "vm-1"];
    edit(&e.store, &segs, "compute", |v| {
        v["status"]["node"] = json!("n1");
        v["status"]["node_uid"] = json!(uid_of("n1"));
    })
    .await;
    // The request cannot name another node.
    let output = format!("{BASE}/vm-1/consoleOutput");
    let (s, v) = call(&app, "GET", &format!("{output}?node=n2"), None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(asked.lock().unwrap().is_empty());
    let mut req = Request::get(output).body(Body::empty()).unwrap();
    req.extensions_mut().insert(testing::admin());
    let r = app.oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-type"], "application/octet-stream");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    assert_eq!(body, GUEST);
    assert_eq!(*asked.lock().unwrap(), [("n1".to_owned(), uid_of("n1"))]);
    e.store.shutdown().await.unwrap();
}

/// #571: a customers' route that reads a key outside its caller's list is refused, and its answer
/// says nothing of the key. The console output of an instance, where the node is asked here as tests
/// alone do (its console too, by the same function), reads its node's record: on a handle whose list
/// has it, the operators' program's, the request goes on to the node; on the customers' caller's it
/// is refused, while the instance is read. The list is not widened for them: the node-facing
/// program makes that check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customers_route_that_reads_outside_its_list_is_refused() {
    use torngat_apiserver::routes::Side;
    let e = env().await;
    add_node(&e.store, "n1").await;
    let create = format!("{BASE}?instance_id=vm-1");
    let (s, v) = call(&e.app, "POST", &create, Some(json!({"spec": spec()})), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let segs = ["orgs", "acme", "projects", "web", "instances", "vm-1"];
    edit(&e.store, &segs, "compute", |v| {
        v["status"]["node"] = json!("n1");
        v["status"]["node_uid"] = json!(uid_of("n1"));
    })
    .await;
    let state = testing::state(&e.store, e._dir.path());
    let customers = testing::router_of(Side::Tenant, state.clone());
    let asked_here = testing::both_sides(state);
    let (vm, console) = (format!("{BASE}/vm-1"), format!("{BASE}/vm-1/consoleOutput"));
    let (s, _) = call(&asked_here, "GET", &console, None, true).await;
    assert_eq!(
        s,
        StatusCode::SERVICE_UNAVAILABLE,
        "the node was looked for"
    );
    let (s, v) = call(&customers, "GET", &console, None, true).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert!(!v.to_string().contains("platform/"), "{v}");
    let (s, v) = call(&customers, "GET", &vm, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn node_status_shows_the_certificate_from_the_identity() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    add_node(&e.store, "n2").await;
    // What a stored status says is not shown: the identity is.
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["certificate"] = json!({"expire_time": "2099-01-01T00:00:00Z",
            "renew_time": "2098-01-01T00:00:00Z", "warning": false});
    })
    .await;
    let now = time::OffsetDateTime::now_utc();
    let ident = torngat_pki::NodeIdentity {
        spki_sha256: "00".repeat(32),
        key_storage: torngat_pki::KeyStorage::File,
        issue_time: now - time::Duration::days(340),
        not_after: now + time::Duration::days(25),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: Some(uuid::Uuid::now_v7()),
    };
    e.store
        .put(
            torngat_store::Key::new("platform", ["nodeidentities", "n1"]).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let expected = serde_json::to_value(ident.certificate_status(now, None)).unwrap();
    let (s, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["certificate"], expected, "{v}");
    assert_eq!(v["status"]["certificate"]["warning"], json!(true));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes", None, true).await;
    let items = v["items"].as_array().unwrap();
    assert_eq!(items[0]["status"]["certificate"], expected, "{v}");
    // No identity: nothing to show.
    assert!(items[1]["status"].get("certificate").is_none(), "{v}");

    // Renewed months ago, but the node reports still holding the old one: warned about.
    add_node(&e.store, "n3").await;
    let renewed = torngat_pki::NodeIdentity {
        not_after: now + time::Duration::days(240),
        ..ident.clone()
    };
    e.store
        .put(
            torngat_store::Key::new("platform", ["nodeidentities", "n3"]).unwrap(),
            serde_json::to_vec(&renewed).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let held = now + time::Duration::days(115);
    edit(&e.store, &["nodes", "n3"], "platform", |v| {
        v["status"]["held_certificate_expire_time"] = json!(
            held.format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        );
    })
    .await;
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n3", None, true).await;
    assert_eq!(v["status"]["certificate"]["warning"], json!(true), "{v}");
    assert!(
        !renewed.certificate_status(now, None).warning,
        "only for what it holds"
    );
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_tokens_are_made_for_enrolled_nodes_only_and_shown_once() {
    let e = env().await;
    const T: &str = "/v1/platform/nodes/n1:renewalToken";
    let ikey = torngat_store::Key::new("platform", ["nodeidentities", "n1"]).unwrap();
    let stored = |v: &torngat_store::Versioned| -> torngat_pki::NodeIdentity {
        serde_json::from_slice(&v.value).unwrap()
    };
    // Admin only, as join tokens.
    let (s, _) = call(&e.app, "POST", T, Some(json!({})), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // No such node.
    let (s, v) = call(&e.app, "POST", T, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    // A node without an identity (removed, or never enrolled).
    add_node(&e.store, "n1").await;
    let (s, v) = call(&e.app, "POST", T, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    assert!(v.to_string().contains("no identity"), "{v}");

    let now = time::OffsetDateTime::now_utc();
    let ident = torngat_pki::NodeIdentity {
        spki_sha256: "00".repeat(32),
        key_storage: torngat_pki::KeyStorage::File,
        issue_time: now - time::Duration::days(400),
        not_after: now - time::Duration::days(35),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: Some(uuid::Uuid::now_v7()),
    };
    e.store
        .put(
            ikey.clone(),
            serde_json::to_vec(&ident).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();

    // Validation, and only this custom method.
    for bad in [
        json!({"ttl_seconds": 1}),
        json!({"ttl_seconds": 99_999_999}),
        json!({"node": "n2"}),
        // A list is not taken for the fields in their order.
        json!([3600]),
    ] {
        let (s, v) = call(&e.app, "POST", T, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} -> {v}");
    }
    for uri in [
        "/v1/platform/nodes/n1",
        "/v1/platform/nodes/n1:other",
        "/v1/platform/nodes/n1:renewalTokens",
    ] {
        let (s, v) = call(&e.app, "POST", uri, Some(json!({})), true).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri} -> {v}");
    }
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/nodes/N1:renewalToken",
        Some(json!({})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        e.store.get(&ikey).await.unwrap().map(|v| stored(&v)) == Some(ident.clone()),
        "nothing changed"
    );

    // Made: the token once, its hash only in the node's identity, the rest of it unchanged.
    let (s, t) = call(&e.app, "POST", T, Some(json!({"ttl_seconds": 3600})), true).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["node"], "n1");
    let text = t["token"].as_str().unwrap();
    let token = torngat_pki::RenewalToken::parse(text).unwrap();
    assert_eq!(token.node().as_str(), "n1");
    let secret = torngat_pki::hex(token.secret());
    let v = e.store.get(&ikey).await.unwrap().unwrap();
    assert!(!String::from_utf8_lossy(&v.value).contains(&secret));
    let first = stored(&v);
    let rec = first.renewal_token.clone().unwrap();
    assert!(rec.admits(token.secret(), now));
    assert_eq!(rec.expire_time - rec.create_time, time::Duration::hours(1));
    assert_eq!(
        torngat_pki::NodeIdentity {
            renewal_token: None,
            ..first
        },
        ident,
        "the identity is otherwise unchanged"
    );
    // Never cached, never shown again.
    let req = Request::builder()
        .method("POST")
        .uri(T)
        .extension(testing::admin())
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let (_, g) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert!(!g.to_string().contains(&secret), "{g}");
    assert!(!g.to_string().contains(&rec.secret_sha256), "{g}");

    // A new one replaces it: the first no longer works.
    let (s, t2) = call(&e.app, "POST", T, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::OK, "{t2}");
    let second = torngat_pki::RenewalToken::parse(t2["token"].as_str().unwrap()).unwrap();
    let rec2 = stored(&e.store.get(&ikey).await.unwrap().unwrap())
        .renewal_token
        .unwrap();
    assert!(rec2.admits(second.secret(), now));
    assert!(!rec2.admits(token.secret(), now));
    assert_eq!(
        rec2.expire_time - rec2.create_time,
        time::Duration::seconds(torngat_api::join::DEFAULT_TTL_SECONDS as i64)
    );

    // The controller's own node: refused (`torngatd run` renews it), nothing replaced.
    let mut st = testing::state(&e.store, e._dir.path());
    st.seam =
        torngat_seam::Seam::serving(e.store.clone(), Some(torngat_api::Name::new("n1").unwrap()));
    let ctl = testing::both_sides(st);
    let (s, v) = call(&ctl, "POST", T, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    assert!(v.to_string().contains("torngatd run"), "{v}");
    let unchanged = stored(&e.store.get(&ikey).await.unwrap().unwrap())
        .renewal_token
        .unwrap();
    assert_eq!(unchanged, rec2, "not replaced");
    // Another node through that controller: made as before.
    add_node(&e.store, "n2").await;
    let (s, v) = call(
        &ctl,
        "POST",
        "/v1/platform/nodes/n2:renewalToken",
        Some(json!({})),
        true,
    )
    .await;
    assert!(
        v.to_string().contains("no identity"),
        "{s} {v}: past the controller check"
    );

    // Being removed: refused.
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["phase"] = json!("decommissioned");
    })
    .await;
    let (s, v) = call(&e.app, "POST", T, Some(json!({})), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("being removed"), "{v}");
    let rec3 = stored(&e.store.get(&ikey).await.unwrap().unwrap())
        .renewal_token
        .unwrap();
    assert_eq!(rec3, rec2, "not replaced");
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn version() {
    let e = env().await;
    let (s, v) = call(&e.app, "GET", "/v1/version", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({"version": torngat_api::version::VERSION, "name": torngat_api::version::NAME})
    );
    let (s, v) = call(&e.app, "GET", "/v1/version", None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["status"], "UNAUTHENTICATED");
    e.store.shutdown().await.unwrap();
}
/// What a role that makes a member needs on a node: an identity (`storage`: `file` or `tpm`),
/// its phase and the address its control connection came from (`None`: none seen); and, as an
/// agent of this release reports it, holding no membership (role removal's gate).
async fn member_candidate(
    store: &Store,
    n: &str,
    storage: &str,
    phase: &str,
    control: Option<&str>,
) {
    add_node(store, n).await;
    edit(store, &["nodes", n], "platform", |v| {
        v["status"]["membership"] = json!({});
        v["status"]["phase"] = json!(phase);
        if let Some(a) = control {
            v["status"]["control_address"] = json!(a);
        }
    })
    .await;
    let ident = json!({
        "spki_sha256": "cd".repeat(32),
        "key_storage": storage,
        "issue_time": "2027-01-01T00:00:00Z",
        "not_after": "2028-01-01T00:00:00Z",
    });
    store
        .put(
            torngat_store::Key::new("platform", ["nodeidentities", n]).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
}

/// The store's first member, as `torngatd init --peer-address 10.0.0.1` records it.
async fn first_member(store: &Store) {
    torngat_members::init_first(
        store,
        torngat_members::NewMember {
            node: torngat_api::Name::new("c0").unwrap(),
            kind: torngat_api::node::MemberKind::Controller,
            address: Some("10.0.0.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
}

/// Writes the cluster's node key policy.
async fn tpm_required(store: &Store, required: bool) {
    store
        .put(
            torngat_store::Key::new("platform", ["settings", "tpm"]).unwrap(),
            serde_json::to_vec(&json!({ "required": required })).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// Sets `n`'s spec (read first, its etag sent back).
async fn set_spec(e: &Env, n: &str, spec: Value) -> (StatusCode, Value) {
    let uri = format!("/v1/platform/nodes/{n}");
    let (_, cur) = call(&e.app, "GET", &uri, None, true).await;
    let b = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    call(&e.app, "PATCH", &uri, Some(b), true).await
}

fn refused(r: (StatusCode, Value), status: &str, words: &str) {
    let (s, v) = r;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], status, "{v}");
    let m = v["error"]["message"].as_str().unwrap();
    assert!(m.contains(words), "{words:?} not in {m:?}");
}

/// The node's member record that is not removed, as the store holds it.
async fn record_of(store: &Store, n: &str) -> Option<(u64, torngat_members::Record)> {
    let m = torngat_members::read(store).await.unwrap();
    m.current(&torngat_api::Name::new(n).unwrap())
        .unwrap()
        .map(|(id, _, r)| (id, r.clone()))
}

/// The role `standby-controller` makes a member record (state `adding`, a new Raft id, the peer
/// address given or the control connection's), shown in node status; taking it away marks the
/// record `removing`. Refused: a store without the id counter, a node not active, not enrolled,
/// with a file key while TPMs are required, without an address that can be defaulted (none, or
/// loopback), also a controller, already a controller member, changing a member's address, given
/// back while being removed. The refusals leave the nodes and the records as they were. A node
/// with a member record is not removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_standby_controller_role_makes_and_ends_a_member_record() {
    use torngat_api::node::{MemberKind, MemberState};
    let e = env().await;
    let standby = json!({"roles": ["compute", "standby-controller"]});
    tpm_required(&e.store, false).await;
    // A store made without member records: no member can be made.
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    refused(
        set_spec(&e, "n1", standby.clone()).await,
        "FAILED_PRECONDITION",
        "Raft id counter",
    );
    first_member(&e.store).await;

    // Not active.
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["phase"] = json!("provisioning");
    })
    .await;
    refused(
        set_spec(&e, "n1", standby.clone()).await,
        "FAILED_PRECONDITION",
        "not active",
    );
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["phase"] = json!("active");
    })
    .await;
    // Not enrolled.
    member_candidate(&e.store, "n2", "file", "active", Some("10.0.0.6")).await;
    e.store
        .delete(
            torngat_store::Key::new("platform", ["nodeidentities", "n2"]).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    refused(
        set_spec(&e, "n2", standby.clone()).await,
        "FAILED_PRECONDITION",
        "not enrolled",
    );
    // A file key while TPMs are required; a TPM key is taken then.
    tpm_required(&e.store, true).await;
    refused(
        set_spec(&e, "n1", standby.clone()).await,
        "FAILED_PRECONDITION",
        "file",
    );
    member_candidate(&e.store, "t1", "tpm", "active", Some("10.0.0.8")).await;
    let (s, v) = set_spec(&e, "t1", standby.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["member"]["id"], 2, "{v}");
    tpm_required(&e.store, false).await;
    // No address to default to: none seen, or loopback; and a given one others cannot reach.
    member_candidate(&e.store, "n3", "file", "active", None).await;
    refused(
        set_spec(&e, "n3", standby.clone()).await,
        "INVALID_ARGUMENT",
        "peer address",
    );
    edit(&e.store, &["nodes", "n3"], "platform", |v| {
        v["status"]["control_address"] = json!("127.0.0.1");
    })
    .await;
    refused(
        set_spec(&e, "n3", standby.clone()).await,
        "INVALID_ARGUMENT",
        "peer address",
    );
    refused(
        set_spec(
            &e,
            "n3",
            json!({"roles": ["standby-controller"], "peer_address": "127.0.0.1:7445"}),
        )
        .await,
        "INVALID_ARGUMENT",
        "peer address",
    );
    // Both controller roles.
    refused(
        set_spec(
            &e,
            "n1",
            json!({"roles": ["controller", "standby-controller"]}),
        )
        .await,
        "INVALID_ARGUMENT",
        "not both",
    );
    // The refusals left the nodes and the records as they were.
    for n in ["n1", "n2", "n3"] {
        assert_eq!(record_of(&e.store, n).await, None, "{n}");
        let (_, v) = call(
            &e.app,
            "GET",
            &format!("/v1/platform/nodes/{n}"),
            None,
            true,
        )
        .await;
        assert_eq!(v["spec"]["roles"], json!(["compute"]), "{n}");
        assert!(v["status"].get("member").is_none(), "{v}");
    }

    // Given: a record with the next id, at the control connection's address, for the key of the
    // node's identity; shown by get and list.
    let (s, v) = set_spec(&e, "n1", standby.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, r) = record_of(&e.store, "n1").await.unwrap();
    assert_eq!(id, 3);
    assert_eq!(
        (r.kind, r.state, r.address),
        (
            MemberKind::NonVoting,
            MemberState::Adding,
            Some("10.0.0.5:7445".parse().unwrap())
        )
    );
    assert_eq!(r.spki_sha256, "cd".repeat(32));
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    let m = &v["status"]["member"];
    assert_eq!(
        (&m["id"], &m["kind"], &m["state"], &m["address"]),
        (
            &json!(3),
            &json!("non_voting"),
            &json!("adding"),
            &json!("10.0.0.5:7445")
        )
    );
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes", None, true).await;
    let listed = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["metadata"]["name"] == "n1")
        .unwrap()
        .clone();
    assert_eq!(listed["status"]["member"]["id"], 3);
    // Given again: the same record.
    let (s, v) = set_spec(&e, "n1", standby.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(record_of(&e.store, "n1").await.unwrap().0, 3);
    // A node with a member record is not removed.
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("member record"), "{v}");
    // The first member, a controller, is not made a standby.
    member_candidate(&e.store, "c0", "file", "active", Some("10.0.0.10")).await;
    refused(
        set_spec(&e, "c0", standby.clone()).await,
        "FAILED_PRECONDITION",
        "controller",
    );

    // Taken away: the record is marked removing, and still shown; the role is not given back
    // until the record is removed.
    let (s, v) = set_spec(&e, "n1", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["member"]["state"], "removing", "{v}");
    let (id, removing) = record_of(&e.store, "n1").await.unwrap();
    assert_eq!(id, 3);
    assert_eq!(
        removing,
        torngat_members::Record {
            state: MemberState::Removing,
            since: removing.since,
            ..r.clone()
        }
    );
    refused(
        set_spec(&e, "n1", standby.clone()).await,
        "FAILED_PRECONDITION",
        "being removed",
    );
    // Its address no longer changes: it is not adding.
    refused(
        set_spec(
            &e,
            "n1",
            json!({"roles": ["compute"], "peer_address": "10.0.0.9:7445"}),
        )
        .await,
        "FAILED_PRECONDITION",
        "cannot change",
    );
    // Removed (as the reconciler will do): given back, a new record with a new id, at the
    // address given; the removed one is kept as it was.
    torngat_members::set_state(
        &e.store,
        3,
        &[MemberState::Removing],
        MemberState::Removed,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    // Its node reported it cleared (role removal's gate: the leader's mark).
    mark_cleared(&e, 3).await;
    let key = torngat_members::record_key(3).unwrap();
    let tombstone = e.store.get(&key).await.unwrap();
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert!(v["status"].get("member").is_none(), "{v}");
    let (s, v) = set_spec(
        &e,
        "n1",
        json!({"roles": ["standby-controller"], "peer_address": "10.0.0.7:7446"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, r) = record_of(&e.store, "n1").await.unwrap();
    assert_eq!((id, r.address), (4, Some("10.0.0.7:7446".parse().unwrap())));
    assert_eq!(e.store.get(&key).await.unwrap(), tombstone);
    e.store.shutdown().await.unwrap();
}

/// Writes the cluster's boot setting with `boot` and `db` holding `names` certificates each.
async fn boot_lists(store: &Store, names: usize) {
    let list: Vec<String> = (0..names).map(|i| format!("{i:02x}").repeat(32)).collect();
    let policy = json!({"version": 1, "required": false, "pk": list, "kek": list, "db": list,
        "boot": list});
    store
        .put(
            torngat_store::Key::new("platform", ["settings", "boot"]).unwrap(),
            serde_json::to_vec(&policy).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// The role `controller` makes a controller record (`adding`, a new id) under a controller's
/// checks: a key held in the node's TPM whatever the cluster's TPM setting, and a boot setting whose
/// boot and db lists name certificates; each refusal leaves the node and the records as they were.
/// A standby given `controller` in place of its role keeps its record and id, made a controller's
/// (`learner`), only once it is a learner or ready. Taken away from a controller that never voted:
/// `removing`; from the first controller while it is the store's only voter: refused, as for any
/// last voter (another voter:
/// `the_controller_role_taken_from_a_voter_marks_it_removing_under_its_checks`). Both roles at
/// once: refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_controller_role_makes_a_controller_record_under_its_checks() {
    use torngat_api::node::{MemberKind, MemberState};
    let e = env().await;
    let controller = json!({"roles": ["compute", "controller"]});
    first_member(&e.store).await;
    // TPMs not required by the cluster: a controller still needs one.
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "f1", "file", "active", Some("10.0.0.5")).await;
    boot_lists(&e.store, 1).await;
    refused(
        set_spec(&e, "f1", controller.clone()).await,
        "FAILED_PRECONDITION",
        "a controller must hold its node key in its TPM",
    );
    // No boot setting (nothing accepted), then one with empty lists.
    member_candidate(&e.store, "t1", "tpm", "active", Some("10.0.0.6")).await;
    e.store
        .delete(
            torngat_store::Key::new("platform", ["settings", "boot"]).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    refused(
        set_spec(&e, "t1", controller.clone()).await,
        "FAILED_PRECONDITION",
        "boot setting accepts no certificate",
    );
    boot_lists(&e.store, 0).await;
    refused(
        set_spec(&e, "t1", controller.clone()).await,
        "FAILED_PRECONDITION",
        "boot setting accepts no certificate",
    );
    // Both controller roles.
    refused(
        set_spec(
            &e,
            "t1",
            json!({"roles": ["controller", "standby-controller"]}),
        )
        .await,
        "INVALID_ARGUMENT",
        "not both",
    );
    for n in ["f1", "t1"] {
        assert_eq!(record_of(&e.store, n).await, None, "{n}");
        let (_, v) = call(
            &e.app,
            "GET",
            &format!("/v1/platform/nodes/{n}"),
            None,
            true,
        )
        .await;
        assert_eq!(v["spec"]["roles"], json!(["compute"]), "{n}");
    }
    // Given: a controller record, adding, a new id, the node's key and address.
    boot_lists(&e.store, 1).await;
    let (s, v) = set_spec(&e, "t1", controller.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, r) = record_of(&e.store, "t1").await.unwrap();
    assert_eq!(id, 2);
    assert_eq!(
        (r.kind, r.state, r.address),
        (
            MemberKind::Controller,
            MemberState::Adding,
            Some("10.0.0.6:7445".parse().unwrap())
        )
    );
    assert_eq!(v["status"]["member"]["kind"], "controller", "{v}");
    // Taken away before it ever voted: removing, as a standby's.
    let (s, v) = set_spec(&e, "t1", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        record_of(&e.store, "t1").await.unwrap().1.state,
        MemberState::Removing
    );

    // A standby made a controller: only once it is a learner or ready, then the same id.
    member_candidate(&e.store, "s1", "tpm", "active", Some("10.0.0.7")).await;
    let (s, v) = set_spec(&e, "s1", json!({"roles": ["standby-controller"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (sid, standby) = record_of(&e.store, "s1").await.unwrap();
    refused(
        set_spec(&e, "s1", json!({"roles": ["controller"]})).await,
        "FAILED_PRECONDITION",
        "only once it is a learner or ready",
    );
    for from in [MemberState::Adding, MemberState::Learner] {
        let to = if from == MemberState::Adding {
            MemberState::Learner
        } else {
            MemberState::Ready
        };
        torngat_members::set_state(&e.store, sid, &[from], to, time::OffsetDateTime::now_utc())
            .await
            .unwrap();
    }
    let (s, v) = set_spec(&e, "s1", json!({"roles": ["controller"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (same, made) = record_of(&e.store, "s1").await.unwrap();
    assert_eq!(same, sid);
    assert_eq!(
        made,
        torngat_members::Record {
            kind: MemberKind::Controller,
            state: MemberState::Learner,
            since: made.since,
            ..standby
        }
    );
    // A controller is not made a standby again by a role, nor renewed.
    refused(
        set_spec(&e, "s1", json!({"roles": ["standby-controller"]})).await,
        "FAILED_PRECONDITION",
        "as a controller",
    );
    let (s, v) = call(&e.app, "POST", "/v1/platform/members/s1:renew", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    assert_eq!(record_of(&e.store, "s1").await, Some((sid, made.clone())));

    // The first member, the store's only voter, holding the role: taking it away is refused (the
    // last voter, as any), nothing changes.
    member_candidate(&e.store, "c0", "tpm", "active", Some("10.0.0.10")).await;
    let (s, v) = set_spec(&e, "c0", json!({"roles": ["controller", "compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(record_of(&e.store, "c0").await.unwrap().0, 1);
    refused(
        set_spec(&e, "c0", json!({"roles": ["compute"]})).await,
        "FAILED_PRECONDITION",
        "the last voter is never removed",
    );
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/c0", None, true).await;
    assert_eq!(v["spec"]["roles"], json!(["controller", "compute"]), "{v}");
    assert_eq!(
        record_of(&e.store, "c0").await.unwrap().1.state,
        MemberState::Voter
    );
    // Not removed while a member: the hint names the role of its record's kind.
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/c0", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v.to_string().contains("take its controller role away"),
        "{v}"
    );
    e.store.shutdown().await.unwrap();
}

/// The role `controller` taken away from a voter: its record is marked `removing` (the reconciler
/// then takes it out of the voters), whatever the store records as its first controller: nothing,
/// a value that cannot be read, or that voter itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_controller_role_taken_from_a_voter_marks_it_removing_under_its_checks() {
    use torngat_api::node::MemberState;
    let e = env().await;
    first_member(&e.store).await;
    boot_lists(&e.store, 1).await;
    // Three voters' records (Raft's voters stay member 1 alone: the rule counts Raft's).
    let mut ids = Vec::new();
    for (n, ip) in [("t1", "10.0.0.6"), ("t2", "10.0.0.7"), ("t3", "10.0.0.8")] {
        member_candidate(&e.store, n, "tpm", "active", Some(ip)).await;
        let (s, v) = set_spec(&e, n, json!({"roles": ["compute", "controller"]})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (id, _) = record_of(&e.store, n).await.unwrap();
        torngat_members::set_state(
            &e.store,
            id,
            &[MemberState::Adding],
            MemberState::Voter,
            time::OffsetDateTime::now_utc(),
        )
        .await
        .unwrap();
        ids.push(id);
    }
    // The first controller's id not recorded, not readable, then naming the voter removed: the
    // record is marked removing each time.
    let first = torngat_members::first_key().unwrap();
    let names_t3 = torngat_members::encode_first(ids[2]).unwrap();
    for (n, value) in [
        ("t1", None),
        ("t2", Some(b"{".to_vec())),
        ("t3", Some(names_t3)),
    ] {
        match value {
            None => e
                .store
                .delete(first.clone(), torngat_store::Precondition::None)
                .await
                .map(|_| ())
                .unwrap(),
            Some(v) => e
                .store
                .put(first.clone(), v, torngat_store::Precondition::None)
                .await
                .map(|_| ())
                .unwrap(),
        }
        let (s, v) = set_spec(&e, n, json!({"roles": ["compute"]})).await;
        assert_eq!(s, StatusCode::OK, "{n}: {v}");
        assert_eq!(
            record_of(&e.store, n).await.unwrap().1.state,
            MemberState::Removing,
            "{n}"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// Updates of one node's roles at once, giving and taking the role: never two records of the
/// node that are not removed; the next update brings the record in line with the roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_role_updates_keep_one_member_record_per_node() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let mut tasks = Vec::new();
    for i in 0..12 {
        let app = e.app.clone();
        tasks.push(tokio::spawn(async move {
            let roles = if i % 3 == 2 {
                json!(["compute"])
            } else {
                json!(["compute", "standby-controller"])
            };
            // No etag: each update applies to the node as it is then.
            let b = json!({"spec": {"roles": roles}});
            call(&app, "PATCH", "/v1/platform/nodes/n1", Some(b), true).await
        }));
    }
    for t in tasks {
        let (s, v) = t.await.unwrap();
        // Refused while a taken role's record is being removed, or after lost compare-and-swaps.
        assert!(
            [
                StatusCode::OK,
                StatusCode::BAD_REQUEST,
                StatusCode::CONFLICT
            ]
            .contains(&s),
            "{s}: {v}"
        );
    }
    // One record at most that is not removed (`current` fails on two).
    let m = torngat_members::read(&e.store).await.unwrap();
    m.current(&torngat_api::Name::new("n1").unwrap()).unwrap();
    // Taken away last: the record follows.
    let (s, v) = set_spec(&e, "n1", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    if let Some((_, r)) = record_of(&e.store, "n1").await {
        assert_eq!(r.state, torngat_api::node::MemberState::Removing);
    }
    e.store.shutdown().await.unwrap();
}

/// Sets `n`'s roles in its stored record, as an update that passed its check before the records
/// changed would have left them.
async fn store_roles(store: &Store, n: &str, roles: Value) {
    edit(store, &["nodes", n], "platform", |v| {
        v["spec"]["roles"] = roles.clone()
    })
    .await;
}

/// The role stored while no member could be made (the node left `active` in between) is refused,
/// not answered as done; the node keeps the roles written, the records are as they were, and
/// setting the roles again once the cause is gone makes the member.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_left_without_its_member_is_refused_not_answered_as_done() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    let standby = json!({"roles": ["compute", "standby-controller"]});

    // The role stored, the node no longer active: no member, and the call says so.
    member_candidate(&e.store, "n2", "file", "provisioning", Some("10.0.0.6")).await;
    store_roles(&e.store, "n2", standby["roles"].clone()).await;
    let (s, v) = set_spec(&e, "n2", standby.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let m = v["error"]["message"].as_str().unwrap();
    assert!(
        m.contains("were stored, but no member of the store was made") && m.contains("not active"),
        "{m}"
    );
    assert_eq!(record_of(&e.store, "n2").await, None);
    // Repaired by setting the roles again once the node is active.
    edit(&e.store, &["nodes", "n2"], "platform", |v| {
        v["status"]["phase"] = json!("active");
    })
    .await;
    let (s, v) = set_spec(&e, "n2", standby.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["member"]["state"], "adding", "{v}");
    e.store.shutdown().await.unwrap();
}

/// A member record that cannot be read hides no membership in silence: every node shows why its
/// membership cannot be told (`status.member_error`), in a get and in the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_member_record_is_shown_not_hidden() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert!(v["status"].get("member_error").is_none(), "{v}");
    e.store
        .put(
            torngat_members::record_key(7).unwrap(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let why = v["status"]["member_error"].as_str().unwrap();
    assert!(why.contains("platform/raft/members/7"), "{why}");
    assert!(v["status"].get("member").is_none());
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes", None, true).await;
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["status"]["member_error"].is_string()),
        "{v}"
    );
    e.store.shutdown().await.unwrap();
}

/// A standby's address, recorded by default from its control connection, is corrected while its
/// record is `adding` (through the same update, `set-roles --peer-address`), as many times as
/// needed and only to an address other members can reach; once the member is past `adding` a
/// change is refused and the record stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_s_address_is_corrected_only_while_adding() {
    use torngat_api::node::MemberState;
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let roles = json!(["standby-controller"]);
    let (s, v) = set_spec(&e, "n1", json!({ "roles": roles })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"]["member"]["address"], "10.0.0.5:7445");
    let (id, _) = record_of(&e.store, "n1").await.unwrap();
    for a in ["192.0.2.9:7446", "192.0.2.10:7445"] {
        let (s, v) = set_spec(&e, "n1", json!({"roles": roles, "peer_address": a})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["status"]["member"]["address"], a, "{v}");
        let (same, r) = record_of(&e.store, "n1").await.unwrap();
        assert_eq!(
            (same, r.address, r.state),
            (id, Some(a.parse().unwrap()), MemberState::Adding)
        );
    }
    let (s, v) = set_spec(
        &e,
        "n1",
        json!({"roles": roles, "peer_address": "169.254.1.1:7445"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // Not in the update that takes the role away.
    refused(
        set_spec(
            &e,
            "n1",
            json!({"roles": [], "peer_address": "192.0.2.12:7445"}),
        )
        .await,
        "FAILED_PRECONDITION",
        "takes its role away",
    );
    assert_eq!(
        record_of(&e.store, "n1").await.unwrap().1.state,
        MemberState::Adding
    );
    // Past `adding` (as the reconciler will move it): fixed.
    torngat_members::set_state(
        &e.store,
        id,
        &[MemberState::Adding],
        MemberState::Learner,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let before = record_of(&e.store, "n1").await;
    refused(
        set_spec(
            &e,
            "n1",
            json!({"roles": roles, "peer_address": "192.0.2.11:7445"}),
        )
        .await,
        "FAILED_PRECONDITION",
        "cannot change",
    );
    assert_eq!(record_of(&e.store, "n1").await, before);

    // An address that passed the update's check while the record was `adding` and reached the
    // record only after it moved on (the node's spec written with it): the update is refused, the
    // record keeps its address, and the spec is set back to it.
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["spec"]["peer_address"] = json!("192.0.2.13:7445");
    })
    .await;
    let (s, v) = set_spec(
        &e,
        "n1",
        json!({"roles": roles, "peer_address": "192.0.2.13:7445"}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    let m = v["error"]["message"].as_str().unwrap();
    assert!(
        m.contains("192.0.2.13:7445 was not applied") && m.contains("keeps 192.0.2.10:7445"),
        "{m}"
    );
    assert_eq!(record_of(&e.store, "n1").await, before);
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(v["spec"]["peer_address"], "192.0.2.10:7445", "{v}");
    // From then on, spec and record agree: an update goes through.
    let (s, v) = set_spec(
        &e,
        "n1",
        json!({"roles": roles, "peer_address": "192.0.2.10:7445"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// The member list is the administrator's only: without a certificate, or with a key the store does
/// not keep, it is refused and shows nothing. For the
/// administrator: each record that is not removed, with its place in Raft as this controller (the
/// leader) sees it; a member not in Raft yet has no lag; a removed record is listed after them
/// while its removal is not over, and not once it is (owner's decision Q53 b); a record that cannot
/// be read is named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_member_list_is_for_administrators_and_shows_raft_as_the_leader_sees_it() {
    use torngat_api::node::MemberState;
    let e = env().await;
    // The test store's own Raft id is 1: member 1 is this controller.
    first_member(&e.store).await;
    let standby = |n: &str| torngat_members::NewMember {
        node: torngat_api::Name::new(n).unwrap(),
        kind: torngat_api::node::MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    let now = time::OffsetDateTime::now_utc();
    let s2 = torngat_members::create(&e.store, &standby("n2"), now)
        .await
        .unwrap();
    let s3 = torngat_members::create(&e.store, &standby("n3"), now)
        .await
        .unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&e.store, s3, &[from], to, now)
            .await
            .unwrap();
    }
    const MEMBERS: &str = "/v1/platform/members";
    let (s, v) = call(&e.app, "GET", MEMBERS, None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    assert!(v.get("members").is_none(), "{v}");
    for key in [ClientKey(None), other_key()] {
        let req = Request::builder()
            .uri(MEMBERS)
            .extension(key)
            .body(Body::empty())
            .unwrap();
        let resp = e.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(!String::from_utf8_lossy(&body).contains("192.0.2.7"));
    }
    let (s, v) = call(&e.app, "GET", MEMBERS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["leader"], 1, "{v}");
    assert!(
        v.get("raft_note").is_none() && v.get("unreadable").is_none(),
        "{v}"
    );
    let m = v["members"].as_array().unwrap();
    // Owner's decision Q53 b (role removal): a removed record whose removal is not over (no
    // cleared mark yet) is listed after the current ones, with its removal's state and what its
    // machine may still hold; once its mark is written it is not listed (below).
    assert_eq!(
        m.len(),
        3,
        "the removed record is listed while its removal waits: {v}"
    );
    assert_eq!(
        (
            &m[2]["id"],
            &m[2]["state"],
            &m[2]["removal"],
            &m[2]["raft_role"]
        ),
        (
            &json!(s3),
            &json!("removed"),
            &json!("in_progress"),
            &json!("not_in_raft")
        )
    );
    assert_eq!(m[2]["may_hold"], json!(["store", "member_keys"]));
    assert!(m[1].get("removal").is_none(), "{v}");
    assert_eq!(
        (
            &m[0]["id"],
            &m[0]["node"],
            &m[0]["raft_role"],
            &m[0]["behind"]
        ),
        (&json!(1), &json!("c0"), &json!("leader"), &json!(0))
    );
    assert_eq!(
        (&m[1]["id"], &m[1]["state"], &m[1]["raft_role"]),
        (&json!(s2), &json!("adding"), &json!("not_in_raft"))
    );
    assert_eq!(m[1]["address"], "192.0.2.7:7445");
    assert!(m[1].get("behind").is_none() && m[1].get("last_contact_ms").is_none());
    // Its removal over (its mark written): the removed record is not listed.
    torngat_members::cleared::mark(
        &e.store,
        s3,
        &torngat_members::cleared::Mark::new(torngat_members::cleared::How::Reported, now),
    )
    .await
    .unwrap();
    let (s, v) = call(&e.app, "GET", MEMBERS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let m = v["members"].as_array().unwrap();
    assert_eq!(
        m.len(),
        2,
        "a removed record whose removal is over is not listed: {v}"
    );
    assert_eq!((&m[0]["id"], &m[1]["id"]), (&json!(1), &json!(s2)));
    // A record this version cannot read: named, not hidden.
    e.store
        .put(
            torngat_members::record_key(9).unwrap(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, v) = call(&e.app, "GET", MEMBERS, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["unreadable"], json!([9]));
    e.store.shutdown().await.unwrap();
}

/// `POST /v1/platform/members/{node}:renew`: administrator only; for a node that holds the role
/// `standby-controller`, its record is marked `removing` (the reconciler then makes it a new
/// member). Refused, nothing changed: no token, an unknown node, a node without the role, a
/// controller, a record already being removed (also the same renewal sent again).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewing_a_member_is_for_a_standby_and_marks_its_record_removing() {
    use torngat_api::node::MemberState;
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let (s, v) = set_spec(&e, "n1", json!({ "roles": ["standby-controller"] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, _) = record_of(&e.store, "n1").await.unwrap();
    let renew = |n: &str| format!("/v1/platform/members/{n}:renew");
    let (s, _) = call(&e.app, "POST", &renew("n1"), None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(
        record_of(&e.store, "n1").await.unwrap().1.state,
        MemberState::Adding
    );
    let (s, _) = call(&e.app, "POST", &renew("n9"), None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // A node without the role, and the controller's own node (member 1, no such role).
    member_candidate(&e.store, "n2", "file", "active", Some("10.0.0.6")).await;
    add_node(&e.store, "c0").await;
    for n in ["n2", "c0"] {
        refused(
            call(&e.app, "POST", &renew(n), None, true).await,
            "FAILED_PRECONDITION",
            "does not hold the role standby-controller",
        );
    }
    // A controller member holding the role is refused by the record's kind.
    edit(&e.store, &["nodes", "c0"], "platform", |v| {
        v["spec"]["roles"] = json!(["standby-controller"]);
    })
    .await;
    refused(
        call(&e.app, "POST", &renew("c0"), None, true).await,
        "FAILED_PRECONDITION",
        "is a controller",
    );
    // A node that would not pass the role's checks now (not active): refused with the reason,
    // nothing written.
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["phase"] = json!("provisioning");
    })
    .await;
    refused(
        call(&e.app, "POST", &renew("n1"), None, true).await,
        "FAILED_PRECONDITION",
        "could not be made a member again: node n1 is not active",
    );
    assert_eq!(
        record_of(&e.store, "n1").await.unwrap().1.state,
        MemberState::Adding
    );
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["phase"] = json!("active");
    })
    .await;
    // A node that does not report its membership (an earlier release), or reports a part this
    // release does not know (a later one), could never be made a member again: refused, nothing
    // written, the message naming what to update (owner's decision Q78 a).
    let uid = "00112233445566778899aabbccddeeff";
    for (report, message) in [
        (
            None,
            "node n1 runs a release that does not report its membership: update it first",
        ),
        (
            Some(
                json!({"held": {"cluster_uid": uid, "id": id, "kind": "non_voting"},
                "unknown_parts": true}),
            ),
            "node n1 runs a newer release than the controllers: update the controllers first",
        ),
    ] {
        reports(&e, "n1", report.clone()).await;
        refused(
            call(&e.app, "POST", &renew("n1"), None, true).await,
            "FAILED_PRECONDITION",
            message,
        );
        assert_eq!(
            record_of(&e.store, "n1").await.unwrap().1.state,
            MemberState::Adding,
            "{report:?}"
        );
    }
    // The membership it holds is not gated: it renews it.
    reports(
        &e,
        "n1",
        Some(json!({"held": {"cluster_uid": uid, "id": id, "kind": "non_voting"}})),
    )
    .await;
    let (s, v) = call(&e.app, "POST", &renew("n1"), None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((&v["id"], &v["state"]), (&json!(id), &json!("removing")));
    let before = record_of(&e.store, "n1").await;
    assert_eq!(before.as_ref().unwrap().1.state, MemberState::Removing);
    refused(
        call(&e.app, "POST", &renew("n1"), None, true).await,
        "FAILED_PRECONDITION",
        "already being removed",
    );
    assert_eq!(record_of(&e.store, "n1").await, before);
    // Another update of the node during the renewal (its target host version) is done, and
    // changes nothing else: the roles and the record as they were.
    let (s, v) = set_spec(
        &e,
        "n1",
        json!({"roles": ["standby-controller"], "host_version": "2026.1.0"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["spec"]["roles"], json!(["standby-controller"]));
    assert_eq!(v["status"]["member"]["state"], "removing");
    assert_eq!(record_of(&e.store, "n1").await, before);
    let (s, _) = call(&e.app, "POST", "/v1/platform/members/n1", None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "only the :renew method");
    e.store.shutdown().await.unwrap();
}

/// The role held while its record is `removing` (a renewal, or updates that crossed): an update
/// that keeps the role (here the same roles sent again) is done; once the record is removed, the
/// leader's reconciler makes the new member. The roles and the record stay as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_keeps_the_role_during_a_renewal_is_done() {
    use torngat_api::node::MemberState;
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    let standby = json!({"roles": ["compute", "standby-controller"]});

    // The role held, its record on its way out (a renewal, or updates that crossed): an update
    // that does not give the role now is done (the reconciler makes the new member once the record
    // is removed); the roles and the record stay as they were.
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let (s, v) = set_spec(&e, "n1", standby.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, _) = record_of(&e.store, "n1").await.unwrap();
    torngat_members::set_state(
        &e.store,
        id,
        &[MemberState::Adding],
        MemberState::Removing,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (s, v) = set_spec(&e, "n1", standby.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(v["spec"]["roles"], standby["roles"]);
    assert_eq!(v["status"]["member"]["state"], "removing");
    e.store.shutdown().await.unwrap();
}

/// An update that gives the role while the node's record is still `removing` (its role taken away
/// a moment before, or a renewal under way) is refused by the update's check, before anything is
/// written: the roles and the record are as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_that_gives_the_role_while_its_record_is_removing_is_refused() {
    use torngat_api::node::MemberState;
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let (s, v) = set_spec(
        &e,
        "n1",
        json!({"roles": ["compute", "standby-controller"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = set_spec(&e, "n1", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, r) = record_of(&e.store, "n1").await.unwrap();
    assert_eq!(r.state, MemberState::Removing);
    let before = record_of(&e.store, "n1").await;
    refused(
        set_spec(
            &e,
            "n1",
            json!({"roles": ["compute", "standby-controller"]}),
        )
        .await,
        "FAILED_PRECONDITION",
        &format!("is still being removed from the store (member {id})"),
    );
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(v["spec"]["roles"], json!(["compute"]));
    assert_eq!(record_of(&e.store, "n1").await, before);
    e.store.shutdown().await.unwrap();
}

/// Node `n` with the role `standby-controller` given, then taken away, its record then removed
/// (as the reconciler ends it): the removal of its role waits for its node. The removed id.
async fn removed_standby(e: &Env, n: &str) -> u64 {
    use torngat_api::node::MemberState;
    let (s, v) = set_spec(e, n, json!({"roles": ["compute", "standby-controller"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = set_spec(e, n, json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, _) = record_of(&e.store, n).await.unwrap();
    torngat_members::set_state(
        &e.store,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    id
}

/// Node `n`'s report of its membership, as `Register` stores it (`None`: no report): with the
/// time it was stored, now (#240, Q116 b).
async fn reports(e: &Env, n: &str, membership: Option<Value>) {
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    edit(&e.store, &["nodes", n], "platform", |v| match &membership {
        Some(m) => {
            v["status"]["membership"] = m.clone();
            v["status"]["membership_time"] = json!(now);
        }
        None => {
            let status = v["status"].as_object_mut().unwrap();
            status.remove("membership");
            status.remove("membership_time");
        }
    })
    .await;
}

/// Writes member `id`'s cleared mark (as the leader's pass does).
async fn mark_cleared(e: &Env, id: u64) {
    torngat_members::cleared::mark(
        &e.store,
        id,
        &torngat_members::cleared::Mark::new(
            torngat_members::cleared::How::Reported,
            time::OffsetDateTime::now_utc(),
        ),
    )
    .await
    .unwrap();
}

/// The member gate at the API (role removal, spec 4.6): a member role given back is refused while
/// a removed record of the node has no cleared mark (whatever the node reports: its report that
/// it cleared it is not the mark), while that mark cannot be read, and while the node reports no
/// membership (an earlier release), holds or is clearing one, or reports a part this release does
/// not know. Each refusal writes nothing (the roles and the records as they were). Once the mark
/// is there and the node holds nothing, the role is given and a new member made. A renewal's own
/// check is not gated (the node holds the membership it renews).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_role_given_back_before_the_node_cleared_is_refused() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let gone = removed_standby(&e, "n1").await;
    let back = json!({"roles": ["compute", "standby-controller"]});
    let uid = "00112233445566778899aabbccddeeff";
    let unchanged = |e: &Env| {
        let store = e.store.clone();
        let app = e.app.clone();
        async move {
            let (_, v) = call(&app, "GET", "/v1/platform/nodes/n1", None, true).await;
            assert_eq!(v["spec"]["roles"], json!(["compute"]), "{v}");
            assert_eq!(record_of(&store, "n1").await, None);
        }
    };
    // No mark: refused, whatever the node reports (holding nothing, or that it cleared it).
    for report in [
        json!({}),
        json!({"cleared": {"cluster_uid": uid, "id": gone}}),
    ] {
        reports(&e, "n1", Some(report)).await;
        refused(
            set_spec(&e, "n1", back.clone()).await,
            "FAILED_PRECONDITION",
            &format!("was member {gone} of the store"),
        );
        unchanged(&e).await;
    }
    // A mark that cannot be read: nothing is decided.
    let key = torngat_members::cleared::mark_key(gone).unwrap();
    e.store
        .put(
            key.clone(),
            b"not a mark".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    refused(
        set_spec(&e, "n1", back.clone()).await,
        "FAILED_PRECONDITION",
        "nothing is decided",
    );
    unchanged(&e).await;
    e.store
        .delete(key, torngat_store::Precondition::None)
        .await
        .unwrap();
    mark_cleared(&e, gone).await;
    // The node's report: none, held, clearing, a later release's.
    for (report, said) in [
        (None, "does not report its membership"),
        (
            Some(json!({"held": {"cluster_uid": uid, "id": 9, "kind": "non_voting"}})),
            "reports that it holds member 9",
        ),
        (
            Some(json!({"clearing": {"cluster_uid": uid, "id": gone, "reason": "no_evidence"}})),
            "still clearing",
        ),
        (
            Some(json!({"cleared": {"cluster_uid": uid, "id": gone}, "unknown_parts": true})),
            "a part this release does not know",
        ),
    ] {
        reports(&e, "n1", report).await;
        refused(
            set_spec(&e, "n1", back.clone()).await,
            "FAILED_PRECONDITION",
            said,
        );
        unchanged(&e).await;
    }
    // Cleared and holding nothing: given, a new member.
    reports(
        &e,
        "n1",
        Some(json!({"cleared": {"cluster_uid": uid, "id": gone}})),
    )
    .await;
    let (s, v) = set_spec(&e, "n1", back.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, _) = record_of(&e.store, "n1").await.unwrap();
    assert!(id > gone);
    // Its renewal is not gated: the node holds that membership.
    reports(
        &e,
        "n1",
        Some(json!({"held": {"cluster_uid": uid, "id": id, "kind": "non_voting"}})),
    )
    .await;
    let (s, v) = call(&e.app, "POST", "/v1/platform/members/n1:renew", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["state"], "removing");
    e.store.shutdown().await.unwrap();
}

/// A node is not deleted while a removal of one of its member roles is not over (D5 a): its
/// record removed without a cleared mark, or with one that cannot be read. Once the mark is there,
/// it is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_removal_is_not_over_is_not_deleted() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let gone = removed_standby(&e, "n1").await;
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v.to_string()
            .contains("a removal of a member role that is not over"),
        "{v}"
    );
    let key = torngat_members::cleared::mark_key(gone).unwrap();
    e.store
        .put(
            key.clone(),
            b"not a mark".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("cannot be told"), "{v}");
    let (s, _) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "not deleted");
    e.store
        .delete(key, torngat_store::Precondition::None)
        .await
        .unwrap();
    mark_cleared(&e, gone).await;
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// `status.role_removals` (owner's decisions Q53 b, Q54 a, Q55 a): computed at each read, from the
/// records, their marks and the node's own report, in the node's view and in the node list; never
/// stored with the node. A removal that is over is not shown. A mark that cannot be read shows as
/// an error on the entry, its state computed without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_removals_are_computed_at_each_read_and_never_stored() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let gone = removed_standby(&e, "n1").await;
    let uid = "00112233445566778899aabbccddeeff";
    reports(
        &e,
        "n1",
        Some(json!({"clearing": {"cluster_uid": uid, "id": gone, "reason": "busy"}})),
    )
    .await;
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    let r = &v["status"]["role_removals"];
    assert_eq!(r.as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(
        (
            &r[0]["role"],
            &r[0]["state"],
            &r[0]["member"],
            &r[0]["node_reports"]
        ),
        (
            &json!("standby-controller"),
            &json!("in_progress"),
            &json!(gone),
            &json!("clearing:busy")
        )
    );
    assert_eq!(r[0]["may_hold"], json!(["store", "member_keys"]));
    assert!(
        r[0]["limit"].is_string() && r[0].get("error").is_none(),
        "{r}"
    );
    // In the node list too.
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes", None, true).await;
    let listed = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["metadata"]["name"] == "n1")
        .unwrap()
        .clone();
    assert_eq!(listed["status"]["role_removals"], *r);
    // Never stored with the node.
    let stored = e
        .store
        .get(&torngat_store::Key::new("platform", ["nodes", "n1"]).unwrap())
        .await
        .unwrap()
        .unwrap();
    let stored: Value = serde_json::from_slice(&stored.value).unwrap();
    assert!(stored["status"].get("role_removals").is_none(), "{stored}");
    // A mark that cannot be read: shown with why, the state computed without it.
    let key = torngat_members::cleared::mark_key(gone).unwrap();
    e.store
        .put(
            key.clone(),
            b"not a mark".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    let r = &v["status"]["role_removals"][0];
    assert_eq!(r["state"], "in_progress", "{v}");
    assert!(
        r["error"]
            .as_str()
            .is_some_and(|e| e.contains("nothing is decided")),
        "{r}"
    );
    // The member list says the same of that record.
    let (_, v) = call(&e.app, "GET", "/v1/platform/members", None, true).await;
    let row = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == json!(gone))
        .unwrap()
        .clone();
    assert_eq!(
        (&row["removal"], &row["node_reports"]),
        (&json!("in_progress"), &json!("clearing:busy"))
    );
    assert!(row["removal_error"].is_string(), "{row}");
    // Over: shown nowhere.
    e.store
        .delete(key, torngat_store::Precondition::None)
        .await
        .unwrap();
    mark_cleared(&e, gone).await;
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert!(v["status"].get("role_removals").is_none(), "{v}");
    e.store.shutdown().await.unwrap();
}

/// Member `id`'s cleared mark as the store holds it, if any.
async fn stored_mark(e: &Env, id: u64) -> Option<torngat_members::cleared::Mark> {
    torngat_members::read(&e.store)
        .await
        .unwrap()
        .cleared(id)
        .unwrap()
        .cloned()
}

/// Writes a member record of node `n` as it is (as a release before the member gate could leave
/// one: a removed record beside a current one of the same node), at the next id, the counter
/// raised past it.
async fn raw_record(e: &Env, n: &str, state: torngat_api::node::MemberState) -> u64 {
    raw_record_of(e, n, torngat_api::node::MemberKind::NonVoting, state).await
}

/// [`raw_record`] with the record's kind.
async fn raw_record_of(
    e: &Env,
    n: &str,
    kind: torngat_api::node::MemberKind,
    state: torngat_api::node::MemberState,
) -> u64 {
    let (next, rev) = torngat_members::read(&e.store)
        .await
        .unwrap()
        .counter()
        .unwrap();
    let r = torngat_members::Record {
        node: torngat_api::Name::new(n).unwrap(),
        kind,
        state,
        address: Some("10.0.0.9:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
        since: time::OffsetDateTime::now_utc(),
        keys_sent: None,
    };
    e.store
        .put(
            torngat_members::record_key(next).unwrap(),
            torngat_members::encode(&r).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    e.store
        .put(
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(next + 1).unwrap(),
            torngat_store::Precondition::Revision(rev),
        )
        .await
        .unwrap();
    next
}

/// A controller lost for good (its record `removed` with no cleared mark, as the recovery of the
/// store leaves it): its node is not deleted, and the refusal says why. `member remove` ends the
/// wait, and then the node is deleted. With an instance still on the node the refusal after the
/// forget no longer names the member's removal but still names the instances.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_controller_is_deleted_once_forgotten() {
    use torngat_api::node::{MemberKind, MemberState};
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    for n in ["n1", "n2"] {
        member_candidate(&e.store, n, "file", "active", Some("10.0.0.5")).await;
    }
    let lost = raw_record_of(&e, "n1", MemberKind::Controller, MemberState::Removed).await;
    let lost2 = raw_record_of(&e, "n2", MemberKind::Controller, MemberState::Removed).await;
    // An instance left on n2.
    let (s, op) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{op}");
    edit(
        &e.store,
        &["orgs", "acme", "projects", "web", "instances", "vm-1"],
        "compute",
        |v| {
            v["status"]["node"] = json!("n2");
            v["status"]["node_uid"] = json!(uid_of("n2"));
        },
    )
    .await;
    let refusal = |v: &Value| v["error"]["message"].as_str().unwrap().to_owned();
    for n in ["n1", "n2"] {
        let (s, v) = call(
            &e.app,
            "DELETE",
            &format!("/v1/platform/nodes/{n}"),
            None,
            true,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert!(
            refusal(&v).contains("a removal of a member role that is not over"),
            "{v}"
        );
    }
    for (n, id) in [("n1", lost), ("n2", lost2)] {
        let uri = format!("/v1/platform/members/{n}:remove");
        let (s, v) = call(&e.app, "POST", &uri, Some(json!({"member": id})), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    // Nothing waits any more: n1 is deleted.
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // n2 still holds an instance: the refusal names it and no longer the member's removal.
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n2", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let m = refusal(&v);
    assert!(m.contains("instances"), "{v}");
    assert!(!m.contains("member role"), "{v}");
    let (s, _) = call(&e.app, "GET", "/v1/platform/nodes/n2", None, true).await;
    assert_eq!(s, StatusCode::OK, "not deleted");
    e.store.shutdown().await.unwrap();
}

/// Force and forget (role removal, RR-4; spec row 6): administrators' acts, behind the
/// administrator's key; each ends the wait for one removed member record of the node, named by its
/// id, and is refused, writing nothing, for a body of another form, a node that does not exist
/// (force), an id without a record, another node's record, a force of another role, a record still
/// being removed, a node that holds a current record (owner's decision Q82 a), a wait already
/// ended, and `compute` (no removal of it waits in this release). The answer is the removal as it
/// ended: forced or forgotten, by the caller's key, with what the machine may still hold, without
/// the node's report. The methods that share the paths (`:renewalToken`, `:renew`) are unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn force_and_forget_are_for_administrators_and_only_for_a_removal_that_waits() {
    use torngat_api::node::MemberState;
    use torngat_members::cleared::How;
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    for n in ["n1", "n2", "n3", "n4"] {
        member_candidate(&e.store, n, "file", "active", Some("10.0.0.5")).await;
    }
    let gone = removed_standby(&e, "n1").await;
    let gone2 = removed_standby(&e, "n2").await;
    // n3: its record still `removing`.
    let (s, v) = set_spec(
        &e,
        "n3",
        json!({"roles": ["compute", "standby-controller"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = set_spec(&e, "n3", json!({"roles": ["compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (removing, r) = record_of(&e.store, "n3").await.unwrap();
    assert_eq!(r.state, MemberState::Removing);
    // n4: a removed record beside a current one (left by a renewal before the member gate).
    let old = raw_record(&e, "n4", MemberState::Removed).await;
    let live = raw_record(&e, "n4", MemberState::Ready).await;
    const FORCE: &str = "/v1/platform/nodes/n1:forceRemoveRole";
    const FORGET: &str = "/v1/platform/members/n1:remove";
    let force = |n: &str, body: Value| {
        let app = e.app.clone();
        let uri = format!("/v1/platform/nodes/{n}:forceRemoveRole");
        async move { call(&app, "POST", &uri, Some(body), true).await }
    };
    let forget = |n: &str, body: Value| {
        let app = e.app.clone();
        let uri = format!("/v1/platform/members/{n}:remove");
        async move { call(&app, "POST", &uri, Some(body), true).await }
    };
    let standby = |id: u64| json!({"role": "standby-controller", "member": id});
    // Not an administrator: refused before anything is read.
    for key in [ClientKey(None), other_key()] {
        let (s, _) = call_as(&e.app, "POST", FORCE, Some(standby(gone)), key).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = call_as(&e.app, "POST", FORGET, Some(json!({"member": gone})), key).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        let (s, _) = call_as(&e.app, "GET", "/v1/platform/roleRemovals", None, key).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    // Bodies of another form.
    let by_other = format!("torngatk1-sha256:{}", "ef".repeat(32));
    for body in [
        json!({"role": "standby-controller"}),
        json!({"role": "standby-controller", "member": gone, "number": 1}),
        json!({"role": "storage", "number": 1}),
        json!({"role": "standby-controller", "member": gone, "all": true}),
        // Who did it is never taken from the body.
        json!({"role": "standby-controller", "member": gone, "by": by_other}),
    ] {
        refused(force("n1", body).await, "INVALID_ARGUMENT", "");
    }
    for body in [
        json!({"member": 0}),
        json!({}),
        json!({"members": [gone]}),
        json!({"member": gone, "by": by_other}),
    ] {
        refused(forget("n1", body).await, "INVALID_ARGUMENT", "");
    }
    // A node that does not exist: force answers 404 (forget is for a record whose node is gone).
    let (s, v) = force("n9", standby(gone)).await;
    assert_eq!(
        (s, &v["error"]["status"]),
        (StatusCode::NOT_FOUND, &json!("NOT_FOUND")),
        "{v}"
    );
    // An id without a record.
    let (s, v) = forget("n1", json!({"member": 999})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    let (s, _) = force("n1", standby(999)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Another node's record, another role, a record still being removed, a node that holds a
    // current record, compute.
    refused(
        forget("n1", json!({"member": gone2})).await,
        "FAILED_PRECONDITION",
        &format!("member {gone2} is not a membership of node n1"),
    );
    refused(
        force("n1", json!({"role": "controller", "member": gone})).await,
        "FAILED_PRECONDITION",
        "not one of the role controller",
    );
    for r in [
        force("n3", standby(removing)).await,
        forget("n3", json!({"member": removing})).await,
    ] {
        refused(
            r,
            "FAILED_PRECONDITION",
            &format!("member {removing} of node n3 is removing"),
        );
    }
    for r in [
        force("n4", standby(old)).await,
        forget("n4", json!({"member": old})).await,
    ] {
        refused(
            r,
            "FAILED_PRECONDITION",
            &format!("node n4 is member {live} of the store now"),
        );
    }
    // A current record named itself: not being removed (never "taken out of the group first").
    for r in [
        force("n4", standby(live)).await,
        forget("n4", json!({"member": live})).await,
    ] {
        refused(
            r,
            "FAILED_PRECONDITION",
            &format!("member {live} is not being removed (it is ready on node n4)"),
        );
    }
    refused(
        force("n1", json!({"role": "compute", "number": 1})).await,
        "FAILED_PRECONDITION",
        "no removal of compute number 1 waits on node n1",
    );
    for id in [gone, gone2, removing, old, live] {
        assert_eq!(
            stored_mark(&e, id).await,
            None,
            "member {id}: nothing written"
        );
    }
    // Forced: the mark with the caller's key; the answer says what may remain.
    let admin = testing::admin().0.unwrap();
    let (s, v) = force("n1", standby(gone)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (
            &v["node"],
            &v["role"],
            &v["state"],
            &v["member"],
            &v["how"],
            &v["by"]
        ),
        (
            &json!("n1"),
            &json!("standby-controller"),
            &json!("forced"),
            &json!(gone),
            &json!("forced"),
            &json!(admin.to_string())
        )
    );
    assert_eq!(v["may_hold"], json!(["store", "member_keys"]));
    assert!(
        v.get("node_reports").is_none() && v["ended"].is_string(),
        "{v}"
    );
    let m = stored_mark(&e, gone).await.unwrap();
    assert_eq!((m.how, m.by.clone()), (How::Forced, Some(admin.into())));
    // Again: the wait already ended, and how; the mark unchanged.
    refused(
        force("n1", standby(gone)).await,
        "FAILED_PRECONDITION",
        &format!("the wait for member {gone} already ended: forced at"),
    );
    refused(
        forget("n1", json!({"member": gone})).await,
        "FAILED_PRECONDITION",
        "already ended: forced",
    );
    assert_eq!(stored_mark(&e, gone).await, Some(m));
    // Forgotten.
    let (s, v) = forget("n2", json!({"member": gone2})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["state"], &v["how"]),
        (&json!("forced"), &json!("forgotten"))
    );
    assert_eq!(stored_mark(&e, gone2).await.unwrap().how, How::Forgotten);
    // The renewal token's method on the same path is unchanged.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/nodes/n1:renewalToken",
        Some(json!({})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(
        &e.app,
        "POST",
        "/v1/platform/nodes/n1:other",
        Some(json!({})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&e.app, "POST", "/v1/platform/members/n1:other", None, true).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// After a force or a forget (#240, owner's decisions Q116 b, Q118 b), the member gate believes
/// a report that holds nothing only if the controller stored it after the mark: one stored before
/// (it may come from before the node joined) is refused, naming the mark and how the node reports
/// again, and writes nothing; the same report stored again afterwards lets the role back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_force_only_a_report_stored_later_is_believed() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
    let gone = removed_standby(&e, "n1").await;
    // Stored before the force: the stale `{}` of a node that joined and stopped.
    reports(&e, "n1", Some(json!({}))).await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/nodes/n1:forceRemoveRole",
        Some(json!({"role": "standby-controller", "member": gone})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let back = json!({"roles": ["compute", "standby-controller"]});
    refused(
        set_spec(&e, "n1", back.clone()).await,
        "FAILED_PRECONDITION",
        &format!("not after the wait for member {gone} was ended (forced at "),
    );
    refused(
        set_spec(&e, "n1", back.clone()).await,
        "FAILED_PRECONDITION",
        "`systemctl restart torngatd` on the node",
    );
    assert_eq!(record_of(&e.store, "n1").await, None);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    reports(&e, "n1", Some(json!({}))).await;
    let (s, v) = set_spec(&e, "n1", back).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(record_of(&e.store, "n1").await.unwrap().0 > gone);
}

/// Force and forget answer `FAILED_PRECONDITION`, writing nothing, while the node's last report is
/// stamped more than 5 minutes ahead of the controller's clock (owner's decision Q127 b), naming
/// the clocks and `drop_report_time`. With `drop_report_time` (Q140 c), on force and on forget, the
/// wait ends, the time is cleared, and the node is refused a member role until it reports again,
/// then given it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn force_and_forget_refuse_a_report_stamped_far_ahead() {
    for drop_by in ["force", "forget"] {
        let e = env().await;
        first_member(&e.store).await;
        tpm_required(&e.store, false).await;
        member_candidate(&e.store, "n1", "file", "active", Some("10.0.0.5")).await;
        let gone = removed_standby(&e, "n1").await;
        let ahead = (time::OffsetDateTime::now_utc() + time::Duration::hours(1))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        edit(&e.store, &["nodes", "n1"], "platform", |v| {
            v["status"]["membership"] = json!({});
            v["status"]["membership_time"] = json!(ahead);
        })
        .await;
        let force = (
            "/v1/platform/nodes/n1:forceRemoveRole",
            json!({"role": "standby-controller", "member": gone}),
        );
        let forget = ("/v1/platform/members/n1:remove", json!({"member": gone}));
        for (uri, body) in [&force, &forget] {
            let (s, v) = call(&e.app, "POST", uri, Some(body.clone()), true).await;
            for part in [
                "more than 5 minutes ahead of this controller's clock",
                "`drop_report_time`",
            ] {
                refused((s, v.clone()), "FAILED_PRECONDITION", part);
            }
        }
        let m = torngat_members::read(&e.store).await.unwrap();
        assert_eq!(m.cleared(gone).unwrap(), None, "nothing written");
        let (uri, mut body) = if drop_by == "force" { force } else { forget };
        body["drop_report_time"] = json!(true);
        let (s, v) = call(&e.app, "POST", uri, Some(body), true).await;
        assert_eq!(s, StatusCode::OK, "{drop_by}: {v}");
        let (_, node) = call(&e.app, "GET", "/v1/platform/nodes/n1", None, true).await;
        assert!(node["status"].get("membership_time").is_none(), "{node}");
        let back = json!({"roles": ["compute", "standby-controller"]});
        refused(
            set_spec(&e, "n1", back.clone()).await,
            "FAILED_PRECONDITION",
            "was stored without a time",
        );
        assert_eq!(record_of(&e.store, "n1").await, None);
        // Its next registration.
        reports(&e, "n1", Some(json!({}))).await;
        let (s, v) = set_spec(&e, "n1", back).await;
        assert_eq!(s, StatusCode::OK, "{drop_by}: {v}");
    }
}

/// After force or forget (spec 3.4, "The gate after it"; D5 a): the mark satisfies the gate's first
/// half only, so a node that still reports holding a membership is refused a member role (naming
/// `torngatd member reset`), and one that reports holding nothing gets it; a node whose wait was
/// forgotten can be deleted. A record whose node record is gone (deleted under an earlier release)
/// is forgotten too, and nothing else ends its wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_wait_lets_the_node_back_only_on_its_own_report() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    for n in ["n1", "n2", "n3"] {
        member_candidate(&e.store, n, "file", "active", Some("10.0.0.5")).await;
    }
    let gone = removed_standby(&e, "n1").await;
    let uid = "00112233445566778899aabbccddeeff";
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/nodes/n1:forceRemoveRole",
        Some(json!({"role": "standby-controller", "member": gone})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let back = json!({"roles": ["compute", "standby-controller"]});
    reports(
        &e,
        "n1",
        Some(json!({"held": {"cluster_uid": uid, "id": gone, "kind": "non_voting"}})),
    )
    .await;
    refused(
        set_spec(&e, "n1", back.clone()).await,
        "FAILED_PRECONDITION",
        "`torngatd member reset` on the node",
    );
    assert_eq!(record_of(&e.store, "n1").await, None);
    // Still clearing it: refused too.
    reports(
        &e,
        "n1",
        Some(json!({"clearing": {"cluster_uid": uid, "id": gone, "reason": "busy"}})),
    )
    .await;
    refused(
        set_spec(&e, "n1", back.clone()).await,
        "FAILED_PRECONDITION",
        &format!("node n1 is still clearing member {gone}"),
    );
    assert_eq!(record_of(&e.store, "n1").await, None);
    reports(&e, "n1", Some(json!({}))).await;
    let (s, v) = set_spec(&e, "n1", back).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(record_of(&e.store, "n1").await.unwrap().0 > gone);
    // Forgotten: the node is deleted.
    let gone2 = removed_standby(&e, "n2").await;
    let (s, _) = call(&e.app, "DELETE", "/v1/platform/nodes/n2", None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/members/n2:remove",
        Some(json!({"member": gone2})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&e.app, "DELETE", "/v1/platform/nodes/n2", None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // A record whose node record is gone: forgotten.
    let gone3 = removed_standby(&e, "n3").await;
    e.store
        .delete(
            torngat_store::Key::new("platform", ["nodes", "n3"]).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/members/n3:remove",
        Some(json!({"member": gone3})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        stored_mark(&e, gone3).await.unwrap().how,
        torngat_members::cleared::How::Forgotten
    );
    e.store.shutdown().await.unwrap();
}

/// `GET /v1/platform/roleRemovals` (owner's decision Q80 a): the removals that are not over, of
/// every node, with the node named; with `?state=ended`, those that ended, with how, by whom and
/// when; a forced one with what the machine may still hold until its node reports that membership
/// cleared; one done by the node's own report with nothing said to remain; a record whose node
/// record is gone listed without a report. Another `state`, or another parameter, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_removals_are_listed_running_or_ended_with_what_may_remain() {
    const LIST: &str = "/v1/platform/roleRemovals";
    const ENDED: &str = "/v1/platform/roleRemovals?state=ended";
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    for n in ["n1", "n2", "n3"] {
        member_candidate(&e.store, n, "file", "active", Some("10.0.0.5")).await;
    }
    let uid = "00112233445566778899aabbccddeeff";
    let gone = removed_standby(&e, "n1").await;
    let gone2 = removed_standby(&e, "n2").await;
    let gone3 = removed_standby(&e, "n3").await;
    reports(
        &e,
        "n1",
        Some(json!({"held": {"cluster_uid": uid, "id": gone, "kind": "non_voting"}})),
    )
    .await;
    e.store
        .delete(
            torngat_store::Key::new("platform", ["nodes", "n3"]).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let removals = |uri: &'static str| {
        let app = e.app.clone();
        async move {
            let (s, v) = call(&app, "GET", uri, None, true).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            v["removals"].as_array().unwrap().clone()
        }
    };
    let of = |list: &[Value], id: u64| list.iter().find(|r| r["member"] == json!(id)).cloned();
    for uri in [LIST, "/v1/platform/roleRemovals?state=running"] {
        let running = removals(uri).await;
        assert_eq!(running.len(), 3, "{running:?}");
        let r = of(&running, gone).unwrap();
        assert_eq!(
            (&r["node"], &r["state"], &r["node_reports"]),
            (&json!("n1"), &json!("in_progress"), &json!("held"))
        );
        let r3 = of(&running, gone3).unwrap();
        assert_eq!(r3["node"], "n3");
        assert!(r3.get("node_reports").is_none(), "{r3}");
    }
    assert!(removals(ENDED).await.is_empty());
    for uri in [
        "/v1/platform/roleRemovals?state=over",
        "/v1/platform/roleRemovals?node=n1",
    ] {
        refused(
            call(&e.app, "GET", uri, None, true).await,
            "INVALID_ARGUMENT",
            "",
        );
    }
    // Forced, forgotten (its node record gone), and done by the node's report.
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/nodes/n1:forceRemoveRole",
        Some(json!({"role": "standby-controller", "member": gone})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(
        &e.app,
        "POST",
        "/v1/platform/members/n3:remove",
        Some(json!({"member": gone3})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    mark_cleared(&e, gone2).await;
    assert!(removals(LIST).await.is_empty());
    let ended = removals(ENDED).await;
    assert_eq!(ended.len(), 3, "{ended:?}");
    let admin = testing::admin().0.unwrap().to_string();
    let r = of(&ended, gone).unwrap();
    assert_eq!(
        (
            &r["node"],
            &r["state"],
            &r["how"],
            &r["by"],
            &r["node_reports"]
        ),
        (
            &json!("n1"),
            &json!("forced"),
            &json!("forced"),
            &json!(admin),
            &json!("held")
        )
    );
    assert_eq!(r["may_hold"], json!(["store", "member_keys"]));
    assert!(r["ended"].is_string() && r.get("limit").is_none(), "{r}");
    let r3 = of(&ended, gone3).unwrap();
    assert_eq!(
        (&r3["how"], &r3["may_hold"]),
        (&json!("forgotten"), &json!(["store", "member_keys"]))
    );
    assert!(r3.get("node_reports").is_none(), "{r3}");
    let r2 = of(&ended, gone2).unwrap();
    assert_eq!(
        (&r2["state"], &r2["how"]),
        (&json!("done"), &json!("reported"))
    );
    assert!(
        r2.get("may_hold").is_none() && r2.get("by").is_none(),
        "{r2}"
    );
    // Once the forced node reports that membership cleared, nothing more is said to remain.
    reports(
        &e,
        "n1",
        Some(json!({"cleared": {"cluster_uid": uid, "id": gone}})),
    )
    .await;
    let r = of(&removals(ENDED).await, gone).unwrap();
    assert_eq!(r["node_reports"], "cleared");
    assert!(r.get("may_hold").is_none(), "{r}");
    // A mark that cannot be read may be an end: in both lists, with why, never left out.
    member_candidate(&e.store, "n4", "file", "active", Some("10.0.0.5")).await;
    let odd = removed_standby(&e, "n4").await;
    e.store
        .put(
            torngat_members::cleared::mark_key(odd).unwrap(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    for uri in [LIST, ENDED] {
        let r = of(&removals(uri).await, odd).unwrap_or_else(|| panic!("{uri}: member {odd}"));
        assert!(
            r["error"]
                .as_str()
                .is_some_and(|e| e.contains("nothing is decided")),
            "{uri}: {r}"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// The removals of roles take the parameters that every read takes, with `state` too; a value that
/// is not one, or any other parameter, is refused still.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_removals_take_the_parameters_of_a_read() {
    let e = env().await;
    let cluster = testing::cluster();
    let token = revision::RevisionToken {
        cluster,
        position: 1,
    };
    let token = token.encode();
    let get = async |query: &str| {
        let uri = format!("/v1/platform/roleRemovals?{query}");
        call(&e.app, "GET", &uri, None, true).await
    };
    let both = format!("consistency=leader&min_revision={token}");
    for query in [
        "consistency=leader".to_owned(),
        both.clone(),
        format!("state=ended&{both}"),
    ] {
        let (s, v) = get(&query).await;
        assert_eq!((s, &v["removals"]), (StatusCode::OK, &json!([])), "{query}");
    }
    for query in [
        "consistency=any".to_owned(),
        "min_revision=1".to_owned(),
        format!("{both}&node=n1"),
        format!("{both}&consistency=leader"),
    ] {
        refused(get(&query).await, "INVALID_ARGUMENT", "");
    }
    e.store.shutdown().await.unwrap();
}

/// `/v1/platform/settings/boot` (`docs/SECURITY-NOTES.md`, **boot attestation**): administrators only;
/// without a record, as required as TPMs are and nothing accepted; lists of SHA-256 digests,
/// bounded, checked, stored as a versioned record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_boot_setting_is_for_administrators_and_follows_the_tpm_setting_by_default() {
    let e = env().await;
    const B: &str = "/v1/platform/settings/boot";
    let h = |c: char| c.to_string().repeat(64);
    let body = json!({"required": true, "pk": [h('a')], "kek": [h('b')], "db": [h('d'), h('c')], "boot": [h('c')]});
    let (s, _) = call(&e.app, "GET", B, None, false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&e.app, "PUT", B, Some(body.clone()), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The setting without its etag; the etag apart.
    let split = |mut v: Value| {
        let etag = v.as_object_mut().unwrap().remove("etag").unwrap();
        (v, etag)
    };
    let empty =
        |required: bool| json!({"required": required, "pk": [], "kek": [], "db": [], "boot": []});
    let (s, v) = call(&e.app, "GET", B, None, true).await;
    assert_eq!(s, StatusCode::OK);
    // No record yet: the etag of revision 0.
    let none = revision::etag(testing::cluster(), 0).0;
    assert_eq!(split(v), (empty(true), json!(none)));
    let (s, _) = call(
        &e.app,
        "PUT",
        "/v1/platform/settings/tpm",
        Some(json!({"required": false})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&e.app, "GET", B, None, true).await;
    assert_eq!(split(v).0, empty(false));

    let (s, v) = call(&e.app, "PUT", B, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let stored = json!({"required": true, "pk": [h('a')], "kek": [h('b')], "db": [h('c'), h('d')], "boot": [h('c')]});
    let (v, put_etag) = split(v);
    assert_eq!(v, stored);
    let (v, etag) = split(call(&e.app, "GET", B, None, true).await.1);
    assert_eq!((v, &etag), (stored.clone(), &put_etag));
    // Stored with its version.
    let raw = e
        .store
        .get(&torngat_store::Key::new("platform", ["settings", "boot"]).unwrap())
        .await
        .unwrap()
        .unwrap();
    let p = torngat_pki::BootPolicy::decode(&raw.value).unwrap();
    assert_eq!((p.version, p.db.len()), (1, 2));

    for bad in [
        json!({"required": true, "pk": ["A".repeat(64)]}),
        json!({"required": true, "db": [h('1'), h('1')]}),
        json!({"required": true, "boot": ["1".repeat(63)]}),
        json!({"required": true, "kek": (0..65).map(|i| format!("{i:064x}")).collect::<Vec<_>>()}),
        json!({"required": true, "extra": 1}),
        json!({"pk": []}),
        // Required with nothing accepted for boot, or a boot signer not in db: it would refuse
        // every join, or hold a signer that can never count.
        json!({"required": true, "pk": [h('a')], "kek": [h('b')], "db": [h('c')], "boot": []}),
        json!({"required": true, "pk": [h('a')], "kek": [h('b')], "db": [h('c')], "boot": [h('e')]}),
        json!({"required": true}),
    ] {
        let (s, v) = call(&e.app, "PUT", B, Some(bad.clone()), true).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    let (_, v) = call(&e.app, "GET", B, None, true).await;
    assert_eq!(split(v).0, stored, "unchanged");

    // A change made with the etag read: taken once; a second change made from the same reading
    // (another administrator's, or a lost update) is refused and changes nothing.
    let mut first = stored.clone();
    first["db"] = json!([h('c'), h('d'), h('e')]);
    first["etag"] = etag.clone();
    let (s, v) = call(&e.app, "PUT", B, Some(first), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut second = stored.clone();
    second["kek"] = json!([h('b'), h('f')]);
    second["etag"] = etag;
    let (s, v) = call(&e.app, "PUT", B, Some(second), true).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (v, _) = split(call(&e.app, "GET", B, None, true).await.1);
    assert_eq!(
        (&v["db"], &v["kek"]),
        (&json!([h('c'), h('d'), h('e')]), &json!([h('b')]))
    );
    // "0" once a record exists: refused too; a malformed etag is a bad request.
    let mut zero = stored.clone();
    zero["etag"] = json!("\"0\"");
    let (s, _) = call(&e.app, "PUT", B, Some(zero), true).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let mut zero = stored.clone();
    zero["etag"] = json!(none);
    let (s, _) = call(&e.app, "PUT", B, Some(zero), true).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let mut bad = stored;
    bad["etag"] = json!("nope");
    let (s, _) = call(&e.app, "PUT", B, Some(bad), true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    e.store.shutdown().await.unwrap();
}

/// A node's last boot check is shown in its status from the controller's record, to
/// administrators only: every node route needs the administrator token, and what a tenant sees of
/// a node (the name an instance is placed on) carries none of it. A stored status never shows it,
/// and removing the node removes the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boot_checks_are_shown_to_administrators_only() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    const N: &str = "/v1/platform/nodes/n1";
    let record = json!({"version": 1, "time": "2026-12-01T10:00:00Z", "result": "failed",
        "reason": "foreign_signer", "pcr7": "77".repeat(32), "pcr11": "bb".repeat(32)});
    let key = torngat_store::Key::new("platform", ["bootchecks", "n1"]).unwrap();
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&record).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let shown = json!({"time": "2026-12-01T10:00:00Z", "result": "failed",
        "reason": "foreign_signer", "pcr7": "77".repeat(32), "pcr11": "bb".repeat(32)});
    let (s, v) = call(&e.app, "GET", N, None, true).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["status"]["boot"], shown, "{v}");
    let (_, v) = call(&e.app, "GET", "/v1/platform/nodes", None, true).await;
    assert_eq!(v["items"][0]["status"]["boot"], shown, "{v}");
    // Without the administrator token: nothing of it.
    for uri in [N, "/v1/platform/nodes"] {
        let (s, v) = call(&e.app, "GET", uri, None, false).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(!v.to_string().contains("pcr"), "{v}");
    }
    // An instance placed on the node: to the operator its node's name, nothing of its boot; to a
    // tenant nothing of the node.
    let (s, _) = call(
        &e.app,
        "POST",
        &format!("{BASE}?instance_id=vm-1"),
        Some(json!({"spec": spec()})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    edit(
        &e.store,
        &["orgs", "acme", "projects", "web", "instances", "vm-1"],
        "compute",
        |v| {
            v["status"]["node"] = json!("n1");
            v["status"]["node_uid"] = json!(uid_of("n1"));
        },
    )
    .await;
    let (_, vm) = call(&e.app, "GET", &format!("{BASE}/vm-1"), None, true).await;
    assert_eq!(vm["metadata"]["name"], "vm-1");
    assert!(vm["status"].get("node").is_none(), "{vm}");
    let there = placed(&e, "instances").await;
    assert_eq!(there["node"], "n1", "{there}");
    for v in [vm, there] {
        let text = v.to_string();
        assert!(
            !text.contains("pcr") && !text.contains("foreign_signer"),
            "{v}"
        );
    }
    // A stored status is not what is shown: the record is.
    edit(&e.store, &["nodes", "n1"], "platform", |v| {
        v["status"]["boot"] = json!({"time": "2026-12-01T10:00:00Z", "result": "passed"});
    })
    .await;
    let (_, v) = call(&e.app, "GET", N, None, true).await;
    assert_eq!(v["status"]["boot"], shown, "{v}");
    e.store
        .delete(key.clone(), torngat_store::Precondition::None)
        .await
        .unwrap();
    let (_, v) = call(&e.app, "GET", N, None, true).await;
    assert_eq!(v["status"].get("boot"), None, "{v}");
    // Removing the node removes its record.
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&record).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    e.store
        .delete(
            torngat_store::Key::new(
                "compute",
                ["orgs", "acme", "projects", "web", "instances", "vm-1"],
            )
            .unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let (s, v) = call(&e.app, "DELETE", N, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(e.store.get(&key).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

thread_local! {
    /// What this thread logged since its [`LogCapture`] started; `None`: not capturing.
    static CAPTURED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// The log's writer: to this thread's capture, if it captures; else nowhere.
struct ThisThread;

impl std::io::Write for ThisThread {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        CAPTURED.with_borrow_mut(|c| {
            if let Some(c) = c {
                c.extend_from_slice(b);
            }
        });
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What this thread logs, as text, while this lives (#248). The request runs inline in the test's
/// own task, so this thread's capture holds what the handler logs.
///
/// Through one subscriber for the whole program, set at the first capture: with one of this thread
/// alone, a callsite another test's thread reached first meanwhile was cached as of no interest,
/// and the line was lost (#139). The interest of each callsite is computed again once it is set,
/// for one reached while it was being set.
struct LogCapture;

impl LogCapture {
    fn start() -> Self {
        static SET: std::sync::Once = std::sync::Once::new();
        SET.call_once(|| {
            let all = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .with_writer(|| ThisThread)
                .finish();
            tracing::subscriber::set_global_default(all).unwrap();
            tracing::callsite::rebuild_interest_cache();
        });
        CAPTURED.set(Some(Vec::new()));
        Self
    }

    fn text(&self) -> String {
        CAPTURED.with_borrow(|c| String::from_utf8(c.clone().unwrap()).unwrap())
    }
}

impl Drop for LogCapture {
    fn drop(&mut self) {
        CAPTURED.set(None);
    }
}

/// Adding and removing an administrator key logs the fingerprint of the key the request was made
/// with, the name and fingerprint of the key changed, and no key material: not the key file's PEM
/// (certificate or private key) of the administrator (#248).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_and_removing_an_admin_key_logs_the_callers_fingerprint_and_never_the_key() {
    let e = env().await;
    let caller = testing::admin_key().1.to_string();
    let (file, _) = testing::admin_key();
    let logs = LogCapture::start();
    let (s, v) = call(
        &e.app,
        "POST",
        KEYS,
        Some(json!({"name": "spare", "fingerprint": fp(7)})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = logs.text();
    let line = text.lines().find(|l| l.contains("administrator key added"));
    let line = line.unwrap_or_else(|| panic!("no line for the addition: {text}"));
    assert!(line.contains(&format!("by={caller}")), "{line}");
    assert!(line.contains("name=spare"), "{line}");
    assert!(line.contains(&format!("fingerprint={}", fp(7))), "{line}");
    let (s, v) = call(&e.app, "DELETE", &format!("{KEYS}/spare"), None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let text = logs.text();
    let line = text
        .lines()
        .find(|l| l.contains("administrator key removed"));
    let line = line.unwrap_or_else(|| panic!("no line for the removal: {text}"));
    assert!(line.contains(&format!("by={caller}")), "{line}");
    assert!(line.contains("name=spare"), "{line}");
    assert!(line.contains(&format!("fingerprint={}", fp(7))), "{line}");
    // Nothing of the key file: no PEM label, and none of its base64 lines.
    assert!(!text.contains("-----"), "{text}");
    for l in file
        .lines()
        .filter(|l| l.len() > 20 && !l.starts_with("---"))
    {
        assert!(!text.contains(l), "a line of the key file is in the log");
    }
    e.store.shutdown().await.unwrap();
}

/// The lines of the log on organizations and projects, from their message on.
fn tenancy_lines(logs: &LogCapture) -> Vec<String> {
    let at = |l: &str| l.find("tenancy object").map(|at| l[at..].to_owned());
    logs.text().lines().filter_map(at).collect()
}

/// The four writes of organizations and projects, in an order in which each can be made.
const TENANCY_WRITES: [(&str, &str, &str); 4] = [
    (
        "POST",
        "/v1/platform/organizations?organization_id=acme",
        "created object=orgs/acme ",
    ),
    ("PATCH", "/v1/orgs/acme", "changed object=orgs/acme "),
    (
        "POST",
        "/v1/orgs/acme/projects?project_id=web",
        "created object=orgs/acme/projects/web ",
    ),
    (
        "PATCH",
        "/v1/orgs/acme/projects/web",
        "changed object=orgs/acme/projects/web ",
    ),
];

/// A create or a change of an organization or a project whose client goes away while the store
/// writes it (its request future dropped, as hyper does when the connection closes) is logged all
/// the same. On one thread, so that the capture sees the task the write runs in.
#[tokio::test]
async fn a_tenancy_write_is_logged_when_its_client_goes_away() {
    let e = env_without_projects().await;
    let logs = LogCapture::start();
    let mut missing = Vec::new();
    for (method, uri, line) in TENANCY_WRITES {
        let released = tokio::time::Instant::now() + Duration::from_secs(4);
        e.store.stall_apply_until(released).unwrap();
        let app = e.app.clone();
        let text = json!({"spec": {"display_name": method}});
        let request = tokio::spawn(async move { call(&app, method, uri, Some(text), true).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled(), "{method} {uri}");
        // The store writes it, with or without its log line.
        let path = uri.replace("platform/organizations?organization_id=", "orgs/");
        let path = path.replace("?project_id=", "/");
        let deadline = released + Duration::from_secs(20);
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (s, v) = call(&e.app, "GET", &path, None, true).await;
            let written = s == StatusCode::OK && v["spec"]["display_name"] == method;
            if written && tenancy_lines(&logs).iter().any(|l| l.contains(line)) {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                assert!(written, "{method} {uri}: {v}");
                missing.push(line);
                break;
            }
        }
    }
    assert_eq!(missing, Vec::<&str>::new());
    e.store.shutdown().await.unwrap();
}

/// A write whose outcome the API does not learn (the store answers too late) is logged as that,
/// with the path and the uid: of an organization's create, the uid that its retry then answers,
/// which made nothing and logs nothing.
#[tokio::test]
async fn a_tenancy_write_of_unknown_outcome_is_logged() {
    let e = env_without_projects().await;
    // The same store, which waits less for a write.
    let store = e.store.clone();
    let store = store.with_timeouts(Duration::from_secs(10), Duration::from_millis(500));
    let dir = tempfile::TempDir::new().unwrap();
    let app = torngat_apiserver::testing::both_sides(testing::state(&store, dir.path()));
    let logs = LogCapture::start();
    let mut want = Vec::new();
    for (i, (method, uri, line)) in TENANCY_WRITES.into_iter().enumerate() {
        let uri = match i {
            0 => format!("{uri}&request_id={}", uuid::Uuid::now_v7()),
            _ => uri.to_owned(),
        };
        let text = || Some(json!({"spec": {"display_name": format!("Secret {i}")}}));
        let released = tokio::time::Instant::now() + Duration::from_secs(2);
        store.stall_apply_until(released).unwrap();
        let (s, v) = call(&app, method, &uri, text(), true).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{method} {uri}: {v}");
        tokio::time::sleep_until(released).await;
        // The write is made all the same: later than `released` when the disk is slow.
        let path = if i < 2 {
            "/v1/orgs/acme"
        } else {
            "/v1/orgs/acme/projects/web"
        };
        let until = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut read = call(&e.app, "GET", path, None, true).await;
        while read.1["spec"]["display_name"] != format!("Secret {i}") {
            let now = tokio::time::Instant::now();
            assert!(
                now < until,
                "{method} {uri} not made: {} {}",
                read.0,
                read.1
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
            read = call(&e.app, "GET", path, None, true).await;
        }
        if i == 0 {
            read = call(&e.app, "POST", &uri, text(), true).await;
        }
        assert_eq!(read.0, StatusCode::OK, "{}", read.1);
        assert_eq!(read.1["spec"]["display_name"], format!("Secret {i}"));
        let uid = read.1["metadata"]["uid"].as_str().unwrap();
        want.push(format!(
            "tenancy object not known to be {line}uid={uid} by_name=test"
        ));
        // A write that adds to a quota and had no answer is followed by barriers, until one is
        // answered: the first within the stall, the next a second after it gave up. One that takes
        // the next stall lets the next write through once it is over. So the next stall waits until
        // none was asked for longer than the two are apart, by this task's own steps.
        let (mut asked, mut quiet) = (store.op_counts().1, 0);
        while quiet < 125 {
            assert!(
                tokio::time::Instant::now() < until,
                "{method} {uri}: still asked"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
            let now = store.op_counts().1;
            quiet = if now == asked { quiet + 1 } else { 0 };
            asked = now;
        }
    }
    assert_eq!(tenancy_lines(&logs), want);
    assert!(!logs.text().contains("Secret"), "{}", logs.text());
    e.store.shutdown().await.unwrap();
}

/// An organization or a project whose record cannot be read answers `503`, as one whose state key
/// cannot, also to a list, and the log names it; a list goes on after it by its name.
#[tokio::test]
async fn a_damaged_tenancy_record_is_unavailable_and_named() {
    let e = env_without_projects().await;
    for (_, uri, _) in [TENANCY_WRITES[0], TENANCY_WRITES[2]] {
        let (s, v) = call(&e.app, "POST", uri, Some(json!({"spec": {}})), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let mut wrong = Vec::new();
    for (segs, one, list) in [
        (
            &["orgs", "acme", "projects", "web"][..],
            "/v1/orgs/acme/projects/web",
            "/v1/orgs/acme/projects",
        ),
        (
            &["organizations", "acme"][..],
            "/v1/orgs/acme",
            "/v1/platform/organizations",
        ),
    ] {
        let key = torngat_store::Key::new("tenancy", segs.iter().copied()).unwrap();
        let damaged = br#"{"spec": {"display_name": "Secret"}, "metadata": "Secret"}"#.to_vec();
        let any = torngat_store::Precondition::None;
        e.store.put(key, damaged, any).await.unwrap();
        for (method, uri) in [("GET", one), ("GET", list), ("PATCH", one)] {
            let logs = LogCapture::start();
            let text = (method == "PATCH").then(|| json!({"spec": {"display_name": "x"}}));
            let (s, _) = call(&e.app, method, uri, text, true).await;
            let named = format!("tenancy record cannot be used object=\"{}\"", &one[4..]);
            let log = logs.text();
            if s != StatusCode::SERVICE_UNAVAILABLE || !log.contains(&named) {
                wrong.push(format!("{method} {uri}: {s} {log}"));
            }
            assert!(!log.contains("Secret"), "{log}");
        }
        let name = one.rsplit('/').next().unwrap();
        let after = format!("{list}?page_token={name}");
        let (s, v) = call(&e.app, "GET", &after, None, true).await;
        assert_eq!((s, v), (StatusCode::OK, json!({"items": []})));
    }
    assert_eq!(wrong, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

/// Every create and change of an organization or a project logs its path with its uid, as another
/// object can have the path later, and the administrator key's name; never a text of the request.
/// A repeated create and a refused one changed nothing and log no such line.
/// On one thread, so that the capture sees the task the write runs in.
#[tokio::test]
async fn a_tenancy_change_is_logged_with_its_uid() {
    let e = env_without_projects().await;
    let id = uuid::Uuid::now_v7();
    let new_org = format!("/v1/platform/organizations?organization_id=acme&request_id={id}");
    let logs = LogCapture::start();
    let mut want = Vec::new();
    for (method, uri, line) in [
        ("POST", new_org.as_str(), Some("created object=orgs/acme")),
        ("POST", new_org.as_str(), None),
        ("PATCH", "/v1/orgs/acme", Some("changed object=orgs/acme")),
        (
            "POST",
            "/v1/orgs/acme/projects?project_id=web",
            Some("created object=orgs/acme/projects/web"),
        ),
        (
            "PATCH",
            "/v1/orgs/acme/projects/web",
            Some("changed object=orgs/acme/projects/web"),
        ),
        // The same text again.
        ("PATCH", "/v1/orgs/acme/projects/web", None),
    ] {
        let text = json!({"spec": {"display_name": format!("Secret {method}")}});
        let (s, v) = call(&e.app, method, uri, Some(text), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let uid = v["metadata"]["uid"].as_str().unwrap();
        want.extend(line.map(|l| format!("tenancy object {l} uid={uid} by_name=test")));
    }
    let again = "/v1/platform/organizations?organization_id=acme";
    let (s, _) = call(&e.app, "POST", again, Some(json!({"spec": {}})), true).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let other = Some(json!({"spec": {"display_name": "Secret other"}}));
    let (s, _) = call(&e.app, "POST", &new_org, other, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(tenancy_lines(&logs), want);
    assert!(!logs.text().contains("Secret"), "{}", logs.text());
    e.store.shutdown().await.unwrap();
}

/// Every step of a delete of an organization or a project that is written is logged with its path,
/// its uid and the administrator key's name: the mark, the end, or, here for a delete that goes on
/// from the mark of one cut short, that the object is active again as something is in it. A delete
/// that wrote nothing, as one refused before its mark, logs no such line.
#[tokio::test]
async fn a_tenancy_delete_is_logged_with_its_uid() {
    let e = env_without_projects().await;
    let mut uids = Vec::new();
    for (_, uri, _) in [TENANCY_WRITES[0], TENANCY_WRITES[2]] {
        let (s, v) = call(&e.app, "POST", uri, Some(json!({"spec": {}})), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        uids.push(v["metadata"]["uid"].as_str().unwrap().to_owned());
    }
    let logs = LogCapture::start();
    let org = "/v1/platform/organizations/acme";
    let web = format!("/v1/orgs/acme/projects/web?uid={}", uids[1]);
    let mut want = Vec::new();
    let marked = "marked for deletion";
    let back = "active again, as it is not empty";
    edit(
        &e.store,
        &["state", "organizations", "acme"],
        "tenancy",
        |v| {
            v["deleting"] = json!("2026-12-14T10:00:00Z");
        },
    )
    .await;
    for (uri, code, steps) in [
        (org, 400, &[back][..]),
        (org, 400, &[]),
        ("/v1/orgs/acme/projects/web", 400, &[]),
        (&web, 200, &[marked, "deleted"]),
        (&web, 404, &[]),
        (org, 200, &[marked, "deleted"]),
        (org, 404, &[]),
    ] {
        let (s, v) = call(&e.app, "DELETE", uri, None, true).await;
        assert_eq!(s.as_u16(), code, "{uri}: {v}");
        let (path, uid) = match uri == org {
            true => ("orgs/acme", &uids[0]),
            false => ("orgs/acme/projects/web", &uids[1]),
        };
        let line = |step| format!("tenancy object {step} object={path} uid={uid} by_name=test");
        want.extend(steps.iter().map(line));
    }
    assert_eq!(tenancy_lines(&logs), want);
}

/// A suspension and its resume are logged with what they are on, the suspension's id and the administrator
/// key's name, and never with the reason or the note. A refused one, and the same one asked for
/// again, log nothing. On one thread, so that the capture sees the task the write runs in.
#[tokio::test]
async fn a_suspension_and_its_resume_are_logged() {
    const SUSPENSIONS: &str = "/v1/platform/suspensions";
    let e = env().await;
    let logs = LogCapture::start();
    let body = json!({"organization": "acme", "level": "stopped", "reason": "secret one",
                      "note": "secret two"});
    let (s, made) = call(&e.app, "POST", SUSPENSIONS, Some(body.clone()), true).await;
    assert_eq!(s, StatusCode::OK, "{made}");
    let (s, v) = call(&e.app, "POST", SUSPENSIONS, Some(body.clone()), true).await;
    assert_eq!((s, &v), (StatusCode::OK, &made));
    let mut other = body;
    other["reason"] = json!("secret three");
    let (s, v) = call(&e.app, "POST", SUSPENSIONS, Some(other), true).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let uid = made["uid"].as_str().unwrap();
    let resume = format!("{SUSPENSIONS}/{uid}:resume");
    for want in [StatusCode::OK, StatusCode::NOT_FOUND] {
        let why = json!({"reason": "secret four"});
        let (s, v) = call(&e.app, "POST", &resume, Some(why), true).await;
        assert_eq!(s, want, "{v}");
    }
    let text = logs.text();
    let lines: Vec<_> = text
        .lines()
        .filter(|l| l.contains("operator_suspension"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    for (line, said) in lines.iter().zip(["suspension made", "suspension resumed"]) {
        for part in [said, "WARN", "orgs/acme", uid, "by_name=test"] {
            assert!(line.contains(part), "{part}: {line}");
        }
    }
    assert!(!text.contains("secret"), "{text}");
    e.store.shutdown().await.unwrap();
}

/// A change of a suspension is logged as the suspension is, with what it changed and never the reason; one
/// that changes nothing is not. On one thread, so that the capture sees the task the write runs in.
#[tokio::test]
async fn a_change_of_a_suspension_is_logged() {
    const SUSPENSIONS: &str = "/v1/platform/suspensions";
    let e = env().await;
    let logs = LogCapture::start();
    let body = json!({"organization": "acme", "level": "stopped", "deletes": "allowed",
                      "reason": "secret one"});
    let (s, made) = call(&e.app, "POST", SUSPENSIONS, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "{made}");
    let uid = made["uid"].as_str().unwrap();
    let one = format!("{SUSPENSIONS}/{uid}");
    let say = async |deletes| {
        let to = json!({"deletes": deletes, "reason": "secret two"});
        let (s, v) = call(&e.app, "PATCH", &one, Some(to), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    };
    for deletes in ["allowed", "refused", "allowed"] {
        say(deletes).await;
    }
    for level in ["changes", "stopped"] {
        let to = json!({"level": level, "reason": "secret two"});
        let (s, v) = call(&e.app, "PATCH", &one, Some(to), true).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let text = logs.text();
    let lines: Vec<_> = text
        .lines()
        .filter(|l| l.contains("operator_suspension"))
        .collect();
    let terms = [
        ("stopped", "allowed"),
        ("stopped", "refused"),
        ("stopped", "allowed"),
        ("changes", "allowed"),
        ("stopped", "allowed"),
    ];
    assert_eq!(lines.len(), terms.len(), "{text}");
    for (i, (line, (level, deletes))) in lines.iter().zip(terms).enumerate() {
        let now = format!(" level=\"{level}\" deletes=\"{deletes}\"");
        let (said, from) = match i.checked_sub(1).map(|before| terms[before]) {
            None => ("suspension made, with deletes allowed", String::new()),
            Some((level, deletes)) => (
                "suspension changed",
                format!(" from_level=\"{level}\" from_deletes=\"{deletes}\""),
            ),
        };
        for part in [said, "WARN", "orgs/acme", uid, "by_name=test", &now, &from] {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert_eq!(line.contains("from_"), i > 0, "{line}");
    }
    // The change that its history has no room for is in the log, which says that it is there alone.
    for _ in 2..torngat_seam::holds::MAX_CHANGES / 2 {
        say("refused").await;
        say("allowed").await;
    }
    let lacks = "its history lacks it";
    assert!(!logs.text().contains(lacks));
    say("refused").await;
    let text = logs.text();
    let line = text.lines().find(|l| l.contains(lacks)).unwrap();
    assert!(line.contains("orgs/acme") && line.contains(uid), "{line}");
    assert!(!text.contains("secret"), "{text}");
    e.store.shutdown().await.unwrap();
}

/// A suspension whose record can be read but has no room left for its end is resumed all the same, without
/// history, as one that cannot be read: nothing stays suspended for good. The log says so, with nothing
/// of the record. On one thread, so that the capture sees the task the write runs in.
#[tokio::test]
async fn a_suspension_with_no_room_for_its_end_is_lifted_without_history() {
    use torngat_seam::holds::{Hold, MAX_HOLD_BYTES, note_key, org_key};
    const SUSPENSIONS: &str = "/v1/platform/suspensions";
    let e = env().await;
    let body = json!({"organization": "acme", "level": "stopped", "reason": "secret one",
                      "note": "secret two"});
    let (s, made) = call(&e.app, "POST", SUSPENSIONS, Some(body.clone()), true).await;
    assert_eq!(s, StatusCode::OK, "{made}");
    let uid = made["uid"].as_str().unwrap();
    let key = org_key(&"acme".try_into().unwrap()).unwrap();
    let mut hold = Hold::decode(&e.store.get(&key).await.unwrap().unwrap().value).unwrap();
    hold.changes = vec![json!("")];
    let room = MAX_HOLD_BYTES - hold.encode().unwrap().len();
    hold.changes = vec![json!("s".repeat(room))];
    let full = hold.encode().unwrap();
    assert_eq!(full.len(), MAX_HOLD_BYTES);
    let put = e.store.put(key, full, torngat_store::Precondition::None);
    put.await.unwrap();

    let logs = LogCapture::start();
    let resume = format!("{SUSPENSIONS}/{uid}:resume");
    let why = json!({"reason": "secret three"});
    let (s, v) = call(&e.app, "POST", &resume, Some(why), true).await;
    assert_eq!((s, &v["uid"]), (StatusCode::OK, &made["uid"]), "{v}");
    for state in ["in_force", "resumed"] {
        let list = format!("{SUSPENSIONS}?state={state}");
        let (s, v) = call(&e.app, "GET", &list, None, true).await;
        assert_eq!((s, &v["items"]), (StatusCode::OK, &json!([])), "{state}");
    }
    let note = e.store.get(&note_key(uid).unwrap()).await.unwrap();
    assert_eq!(note, None, "its note goes with it");
    let text = logs.text();
    let line = text.lines().find(|l| l.contains("keeps no history"));
    let line = line.unwrap();
    assert!(line.contains("orgs/acme") && line.contains(uid), "{line}");
    assert!(text.contains("suspension resumed"), "{text}");
    assert!(!text.contains("secret") && !text.contains("sss"), "{text}");
    let (s, v) = call(&e.app, "POST", SUSPENSIONS, Some(body), true).await;
    assert_eq!(s, StatusCode::OK, "it can be suspended again: {v}");
    e.store.shutdown().await.unwrap();
}

/// Every write of an identity provider logs its path with its uid and the administrator key's name,
/// and of a change that it disabled or enabled the provider, if it did; never a text of the request. A refused
/// one logs no such line. On one thread, so that the capture sees the task the write runs in.
#[tokio::test]
async fn a_change_of_an_identity_provider_is_logged() {
    let e = env().await;
    testing::open_super_admin(&e.store, "acme").await;
    let logs = LogCapture::start();
    let corp = "/v1/orgs/acme/identityProviders/corp";
    let disable = "/v1/orgs/acme/identityProviders/corp:disable";
    let new = "/v1/orgs/acme/identityProviders?identity_provider_id=corp";
    let spec = |disabled: bool| {
        json!({"spec": {"issuer": "https://secret.example", "audiences": ["Secret"],
                        "disabled": disabled}})
    };
    let (mut uid, mut etag) = (String::new(), serde_json::Value::Null);
    let mut longer = spec(true)["spec"].take();
    longer["max_token_age_seconds"] = json!(7200);
    for (method, uri, body, want) in [
        ("POST", new, Some(spec(false)), StatusCode::OK),
        ("POST", new, Some(spec(false)), StatusCode::CONFLICT),
        ("DELETE", corp, None, StatusCode::BAD_REQUEST),
        (
            "PATCH",
            corp,
            Some(json!({"labels": {"a": "secret"}})),
            StatusCode::OK,
        ),
        ("POST", disable, Some(json!({})), StatusCode::OK),
        ("PATCH", corp, Some(json!({"spec": longer})), StatusCode::OK),
        ("PATCH", corp, Some(spec(false)), StatusCode::BAD_REQUEST),
        ("DELETE", corp, None, StatusCode::TOO_MANY_REQUESTS),
    ] {
        let body = body.map(|mut body| {
            if (method, want) == ("PATCH", StatusCode::OK) {
                body["etag"] = etag.clone();
            }
            body
        });
        let (s, v) = call(&e.app, method, uri, body, true).await;
        assert_eq!(s, want, "{method} {uri}: {v}");
        if let Some(made) = v["metadata"]["uid"].as_str() {
            uid = made.to_owned();
            etag = v["metadata"]["etag"].clone();
        }
    }
    // Its record damaged, and the minute since its create over.
    let iam = |path: &str| torngat_store::Key::new("iam", path.split('/')).unwrap();
    let put = async |path: &str, value: &[u8]| {
        let any = torngat_store::Precondition::None;
        e.store.put(iam(path), value.to_vec(), any).await.unwrap()
    };
    let long_ago = br#"{"v":1,"time":"2026-01-01T00:00:00Z"}"#;
    put("orgs/acme/providerchange", long_ago).await;
    put("orgs/acme/providers/corp", b"Secret").await;
    let (s, v) = call(&e.app, "DELETE", corp, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let said = v["error"]["message"].as_str().unwrap();
    let etag = said.split_once("etag ").unwrap().1.replace('"', "%22");
    let named = format!("{corp}?etag={etag}");
    let (s, v) = call(&e.app, "DELETE", &named, None, true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let log = logs.text();
    let at = |l: &str| l.find("identity provider").map(|at| l[at..].to_owned());
    let lines: Vec<String> = log.lines().filter_map(at).collect();
    let object = format!("object=orgs/acme/identityProviders/corp uid={uid} by_name=test");
    // The last leaves it disabled, as it was.
    let want = ["created", "changed", "changed, disabled", "changed"];
    let mut want = want
        .map(|w| format!("identity provider {w} {object}"))
        .to_vec();
    let object = object.replace(&uid, &uuid::Uuid::nil().to_string());
    want.push(format!(
        "identity provider with an unreadable record deleted {object}"
    ));
    assert_eq!(lines, want);
    assert!(!log.to_lowercase().contains("secret"), "{log}");
    e.store.shutdown().await.unwrap();
}

/// Each role given or taken away is logged once, with who did it, the role, whom it is for and the
/// node it is on. What is refused is not, and neither is anything of one that cannot be read.
#[tokio::test]
async fn a_role_given_and_taken_away_is_logged() {
    let e = env().await;
    testing::open_super_admin(&e.store, "acme").await;
    let logs = LogCapture::start();
    let provider = json!({"spec": {"issuer": "https://idp.example", "audiences": ["a"]}});
    let new = "/v1/orgs/acme/identityProviders?identity_provider_id=corp";
    let (s, v) = call(&e.app, "POST", new, Some(provider), true).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let all = "/v1/orgs/acme/roleBindings";
    // A line break is refused in an identifier; a quote is escaped in the log.
    let group = json!({"kind": "group", "provider": "corp", "id": "a \"b\""});
    let give = json!({"spec": {"role": "viewer", "principal": group}});
    let (s, made) = call(&e.app, "POST", all, Some(give.clone()), true).await;
    assert_eq!(s, StatusCode::OK, "{made}");
    let (s, v) = call(&e.app, "POST", all, Some(give), true).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    let id = text(&made["metadata"]["uid"]);
    let org = text(&made["metadata"]["node_uid"]);
    let damaged = torngat_store::Key::new("iam", "orgs/acme/bindings/x".split('/')).unwrap();
    let any = torngat_store::Precondition::None;
    let put = e.store.put(damaged, b"Secret".to_vec(), any);
    put.await.unwrap();
    for (id, want) in [
        (&*id, StatusCode::OK),
        (&*id, StatusCode::NOT_FOUND),
        ("x", StatusCode::OK),
    ] {
        let (s, v) = call(&e.app, "DELETE", &format!("{all}/{id}"), None, true).await;
        assert_eq!(s, want, "{id}: {v}");
    }
    let log = logs.text();
    let at = |l: &str| l.find("role binding").map(|at| l[at..].to_owned());
    let lines: Vec<String> = log.lines().filter_map(at).collect();
    let what = format!(r#"viewer to group "a \"b\"" of corp on {org}, Direct"#);
    let object = format!("object=orgs/acme/roleBindings/{id} uid={id} by_name=test");
    let nil = uuid::Uuid::nil();
    assert_eq!(
        lines,
        [
            format!("role binding created: {what} {object}"),
            format!("role binding removed: {what} {object}"),
            format!(
                "role binding removed: one that cannot be read \
                 object=orgs/acme/roleBindings/x uid={nil} by_name=test"
            ),
        ]
    );
    assert!(!log.contains("Secret"), "{log}");
    e.store.shutdown().await.unwrap();
}

/// Each role that an organization makes for itself, changes or deletes is logged once, with who did it
/// and the permissions added and removed, and never with its title or its description, which are
/// texts of a tenant. Of names that this version does not know only how many went is said. What is
/// refused is not logged.
#[tokio::test]
async fn a_change_of_a_custom_role_is_logged_without_its_texts() {
    let e = env().await;
    let logs = LogCapture::start();
    let one = "/v1/orgs/acme/roles/ops";
    let new = "/v1/orgs/acme/roles?role_id=ops";
    let (list, get) = ("network.networks.list", "network.networks.get");
    let made = json!({"title": "Secret A", "description": "Secret B", "permissions": [list]});
    let changed = json!({"title": "Secret C", "permissions": [get]});
    let mut uid = String::new();
    for (method, uri, body, want) in [
        ("POST", new, Some(made.clone()), 200),
        ("POST", new, Some(made), 409),
        ("PATCH", one, Some(changed.clone()), 200),
        // Not a request: two names that this version does not know are stored.
        ("aside", one, None, 200),
        ("PATCH", one, Some(changed), 200),
        ("PATCH", one, Some(json!({"description": "Secret D"})), 200),
        ("DELETE", one, None, 200),
        ("DELETE", one, None, 404),
    ] {
        if method == "aside" {
            let key = torngat_store::Key::new("iam", ["orgs", "acme", "roles", "ops"]).unwrap();
            let role = e.store.get(&key).await.unwrap().unwrap();
            let mut role: Value = serde_json::from_slice(&role.value).unwrap();
            role["permissions"] = json!([get, "secret.y.get", "secret.z.get"]);
            let role = serde_json::to_vec(&role).unwrap();
            let any = torngat_store::Precondition::None;
            e.store.put(key, role, any).await.unwrap();
            continue;
        }
        let (s, v) = call(&e.app, method, uri, body, true).await;
        assert_eq!(s, want, "{method} {uri}: {v}");
        if let Some(made) = v["uid"].as_str() {
            uid = made.to_owned();
        }
    }
    let log = logs.text();
    let at = |l: &str| l.find("custom role").map(|at| l[at..].to_owned());
    let lines: Vec<String> = log.lines().filter_map(at).collect();
    let object = format!("object=orgs/acme/roles/ops uid={uid} by_name=test");
    assert_eq!(
        lines,
        [
            format!("custom role made: {list} {object}"),
            format!("custom role changed: added [{get}], removed [{list}] {object}"),
            format!("custom role changed: added [], removed [] and 2 not known {object}"),
            format!("custom role changed {object}"),
            format!("custom role deleted {object}"),
        ]
    );
    assert!(!log.to_lowercase().contains("secret"), "{log}");
    e.store.shutdown().await.unwrap();
}

/// S-R23: each change of a service account and of its keys is logged once, with who made it and the
/// account by its full name and its uid. What is refused is not.
#[tokio::test]
async fn no_log_field_holds_an_account_s_bare_name() {
    let e = env().await;
    let logs = LogCapture::start();
    let all = "/v1/orgs/acme/serviceAccounts";
    let (new, one) = (
        format!("{all}?service_account_id=billing-bot"),
        format!("{all}/billing-bot"),
    );
    let print = format!("torngatk1-sha256:{}", "0f".repeat(32));
    let key = json!({"name": "ci", "fingerprint": print});
    let mut uid = String::new();
    for (method, uri, body, want) in [
        ("POST", new.clone(), json!({}), StatusCode::OK),
        ("POST", new, json!({}), StatusCode::CONFLICT),
        ("POST", format!("{one}/keys"), key.clone(), StatusCode::OK),
        ("POST", format!("{one}/keys"), key, StatusCode::CONFLICT),
        (
            "PATCH",
            one.clone(),
            json!({"spec": {"disabled": true}}),
            StatusCode::OK,
        ),
        (
            "DELETE",
            format!("{one}/keys/ci"),
            json!({}),
            StatusCode::OK,
        ),
        ("DELETE", one, json!({}), StatusCode::OK),
    ] {
        let (s, v) = call(&e.app, method, &uri, Some(body), true).await;
        assert_eq!(s, want, "{method} {uri}: {v}");
        if uid.is_empty() {
            uid = v["metadata"]["uid"].as_str().unwrap().to_owned();
        }
    }
    let log = logs.text();
    let at = |l: &str| l.find("service account ").map(|at| l[at..].to_owned());
    let lines: Vec<String> = log.lines().filter_map(at).collect();
    let said = [
        "created",
        &format!("changed, key ci added: {print}"),
        "disabled",
        &format!("changed, key ci removed: {print}"),
        "deleted",
    ];
    let object = format!("object=orgs/acme/serviceAccounts/billing-bot uid={uid} by_name=test");
    assert_eq!(lines, said.map(|s| format!("service account {s} {object}")));
    // Nowhere else in the log either.
    for line in log.lines() {
        let rest = line.replace("orgs/acme/serviceAccounts/billing-bot", "");
        assert!(!rest.contains("billing-bot"), "{line}");
    }
    e.store.shutdown().await.unwrap();
}

/// #174, first half: the log lines of a change of a node's target host version, of its role
/// `compute`, and of the end of a role removal's wait name the administrator key that made it
/// (`by_name`, its label in the store). The host target's line, which named no key before, gets the
/// name alone, not the fingerprint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_target_and_role_changes_log_the_administrator_key_s_name() {
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    add_node(&e.store, "n1").await;
    member_candidate(&e.store, "n2", "file", "active", Some("10.0.0.5")).await;
    member_candidate(&e.store, "n3", "file", "active", Some("10.0.0.6")).await;
    let gone = removed_standby(&e, "n2").await;
    let post = async |uri: &str, body: Value| call(&e.app, "POST", uri, Some(body), true).await;
    const FORCE: &str = "/v1/platform/nodes/n1:forceRemoveRole";
    const WITHDRAW: &str = "/v1/platform/nodes/n1:cancelForceRemoveRole";
    let removal = json!({"role": "compute", "number": 1});
    let logs = LogCapture::start();
    for (s, v) in [
        set_spec(
            &e,
            "n1",
            json!({"roles": ["compute"], "host_version": "2026.2.0"}),
        )
        .await,
        set_spec(&e, "n1", json!({"roles": [], "host_version": "2026.2.0"})).await,
        post(FORCE, removal.clone()).await,
        post(WITHDRAW, removal).await,
        set_spec(
            &e,
            "n1",
            json!({"roles": ["compute"], "host_version": "2026.2.0"}),
        )
        .await,
        post("/v1/platform/members/n2:remove", json!({"member": gone})).await,
        set_spec(
            &e,
            "n3",
            json!({"roles": ["compute"], "placement": "ineligible"}),
        )
        .await,
        set_spec(
            &e,
            "n3",
            json!({"roles": ["compute", "standby-controller"], "placement": "ineligible"}),
        )
        .await,
    ] {
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let text = logs.text();
    assert_named(
        &text,
        &[
            ("host target changed", 1),
            ("compute taken away", 1),
            ("a force of the removal of compute was asked", 1),
            ("the force of a removal of compute was cancelled", 1),
            ("compute given back", 1),
            ("the wait for a removed member was ended", 1),
            ("placement changed", 1),
            // `compute` taken away and given back, and the standby controller's role: not the
            // updates that leave the roles as they are.
            ("roles changed", 3),
        ],
    );
    for (old, new) in [
        (r#"["compute"]"#, "[]"),
        ("[]", r#"["compute"]"#),
        (r#"["compute"]"#, r#"["compute", "standby-controller"]"#),
    ] {
        let roles = format!("old={old} new={new} by_name=test");
        assert_eq!(text.matches(&roles).count(), 1, "{roles}: {text}");
    }
    let target = text.lines().find(|l| l.contains("host target changed"));
    assert!(!target.unwrap().contains("sha256"), "{target:?}");
    e.store.shutdown().await.unwrap();
}

/// The log `text` holds each of `lines` as many times as given, each time with the name of the
/// administrator key ([`testing::admin_key`]'s, `test`).
fn assert_named(text: &str, lines: &[(&str, usize)]) {
    let mut wrong = Vec::new();
    for (what, times) in lines {
        let found: Vec<_> = text.lines().filter(|l| l.contains(what)).collect();
        if found.len() != *times {
            wrong.push(format!("{what}: {} lines, not {times}", found.len()));
        }
        let unnamed = found.iter().filter(|l| !l.contains("by_name=test"));
        wrong.extend(unnamed.map(|l| format!("no name: {l}")));
    }
    assert!(wrong.is_empty(), "{wrong:#?}\n{text}");
}

/// Updates node `n2` to `spec` and runs `meanwhile` once the update is written, before its member
/// record follows the roles: at the request's second read of the node.
async fn set_spec_and_meanwhile(
    e: &Env,
    spec: Value,
    meanwhile: impl AsyncFnOnce(),
) -> (StatusCode, Value) {
    let uri = "/v1/platform/nodes/n2";
    let (_, cur) = call(&e.app, "GET", uri, None, true).await;
    let body = json!({"etag": cur["metadata"]["etag"], "spec": spec});
    let key = torngat_store::Key::new("platform", ["nodes", "n2"]).unwrap();
    let (first, go) = e.store.pause_next_get(key.clone());
    let between = async {
        first.await.unwrap();
        let (second, go_on) = e.store.pause_next_get(key);
        go.send(()).unwrap();
        second.await.unwrap();
        meanwhile().await;
        go_on.send(()).unwrap();
    };
    // On this task, so that this thread's capture holds what the handler logs.
    tokio::join!(call(&e.app, "PATCH", uri, Some(body), true), between).0
}

/// An update that lost its write to one of the same roles changes the labels alone when it is made
/// again: the log names one change of the roles, the other's, and one removal of `compute` opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_update_made_again_keeps_nothing_of_its_first_try() {
    let e = env().await;
    add_node(&e.store, "n1").await;
    let uri = "/v1/platform/nodes/n1";
    let key = torngat_store::Key::new("platform", ["nodes", "n1"]).unwrap();
    let logs = LogCapture::start();
    let (read, go) = e.store.pause_after_next_get(key);
    let both = json!({"spec": {"roles": []}, "labels": {"a": "b"}});
    let first = call(&e.app, "PATCH", uri, Some(both), true);
    let ((s, v), ()) = tokio::join!(first, async {
        read.await.unwrap();
        let (s, v) = set_spec(&e, "n1", json!({"roles": []})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        go.send(()).unwrap();
    });
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["metadata"]["labels"], json!({"a": "b"}), "{v}");
    assert_eq!(
        v["status"]["role_removals"][0]["compute"]["number"], 1,
        "{v}"
    );
    let text = logs.text();
    assert_eq!(text.matches("roles changed").count(), 1, "{text}");
    e.store.shutdown().await.unwrap();
}

/// A list of roles sent without an etag before another administrator took `controller` away does not
/// give it back: refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_is_not_made_a_controller_again_by_an_older_list() {
    let e = env().await;
    first_member(&e.store).await;
    member_candidate(&e.store, "c0", "tpm", "active", Some("10.0.0.10")).await;
    let (s, v) = set_spec(&e, "c0", json!({"roles": ["controller", "compute"]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let uri = "/v1/platform/nodes/c0";
    let key = torngat_store::Key::new("platform", ["nodes", "c0"]).unwrap();
    let (read, go) = e.store.pause_after_next_get(key.clone());
    let older = json!({"spec": {"roles": ["controller", "compute", "storage"]}});
    let ((s, v), ()) = tokio::join!(call(&e.app, "PATCH", uri, Some(older), true), async {
        read.await.unwrap();
        // The only voter is not taken away through the API: as another controller's would be.
        let node = e.store.get(&key).await.unwrap().unwrap().value;
        let mut node: Value = serde_json::from_slice(&node).unwrap();
        node["spec"]["roles"] = json!(["compute"]);
        let node = serde_json::to_vec(&node).unwrap();
        let put = e
            .store
            .put(key.clone(), node, torngat_store::Precondition::None);
        put.await.unwrap();
        go.send(()).unwrap();
    });
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (_, v) = call(&e.app, "GET", uri, None, true).await;
    assert_eq!(v["spec"]["roles"], json!(["compute"]), "{v}");
    e.store.shutdown().await.unwrap();
}

/// #174, first half: an update of a node that is undone, whole or in part, names the
/// administrator key in the line that says so, as in the line of the change it undoes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undone_node_update_logs_the_administrator_key_s_name() {
    use torngat_api::node::{MemberState, Role};
    use torngat_members::removal;
    let e = env().await;
    first_member(&e.store).await;
    tpm_required(&e.store, false).await;
    member_candidate(&e.store, "n2", "tpm", "active", Some("10.0.0.5")).await;
    let boot = async |signers: Vec<String>| {
        let v = json!({"version": 1, "required": false,
            "pk": signers, "kek": signers, "db": signers, "boot": signers});
        let (ns, path) = torngat_pki::BOOT_POLICY_KEY;
        let key = torngat_store::Key::new(ns, path).unwrap();
        let v = serde_json::to_vec(&v).unwrap();
        let any = torngat_store::Precondition::None;
        e.store.put(key, v, any).await.unwrap();
    };
    boot(vec!["ab".repeat(32)]).await;
    let both = ["compute", "standby-controller"];
    let (s, v) = set_spec(&e, "n2", json!({"roles": both})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (id, _) = record_of(&e.store, "n2").await.unwrap();
    let to = async |from, to| {
        let now = time::OffsetDateTime::now_utc();
        torngat_members::set_state(&e.store, id, &[from], to, now)
            .await
            .unwrap();
    };
    let (adding, learner) = (MemberState::Adding, MemberState::Learner);
    let logs = LogCapture::start();
    let refused = |(s, v): (StatusCode, Value), why: &str| {
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{s} {v}");
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.contains(why), "{message}");
    };

    // The record leaves `adding` before it takes the address asked for.
    let spec = json!({"roles": both, "peer_address": "10.0.0.6:7445"});
    let answer = set_spec_and_meanwhile(&e, spec, async || to(adding, learner).await).await;
    refused(answer, "nothing of this update");

    // A controller's checks no longer pass when the record is to become a controller's.
    let spec = json!({"roles": ["compute", "controller"]});
    let answer = set_spec_and_meanwhile(&e, spec, async || boot(vec![]).await).await;
    refused(answer, "cannot be made a controller now");

    // The address again, and `compute` taken away in the same update, its removal forced since.
    to(learner, adding).await;
    let spec = json!({"roles": ["standby-controller"], "peer_address": "10.0.0.6:7445"});
    let answer = set_spec_and_meanwhile(&e, spec, async || {
        let n2 = torngat_api::Name::new("n2").unwrap();
        let now = time::OffsetDateTime::now_utc();
        removal::change(&e.store, &n2, Role::Compute, |l| {
            l?.with_force(now, None, time::Duration::hours(1))
        })
        .await
        .unwrap();
        to(adding, learner).await;
    })
    .await;
    refused(answer, "cancel the force first");
    assert_named(
        &logs.text(),
        &[
            ("node update undone: its peer address was not applied", 1),
            (
                "node update undone: the node cannot be made a controller now",
                1,
            ),
            ("node update partly undone", 1),
        ],
    );
    e.store.shutdown().await.unwrap();
}

// ---------- provider networks' allocation records (#144 S2-4n) ----------

/// Makes the provider network `name` (a pool of its own `/24`) and returns it.
async fn make_provider_network(e: &Env, name: &str, net: u8) -> Value {
    let pool = json!({"scope": "external", "cidr": format!("198.51.{net}.0/24"),
                      "gateway": format!("198.51.{net}.1"), "first": format!("198.51.{net}.10"),
                      "last": format!("198.51.{net}.20")});
    let (s, v) = call(
        &e.app,
        "POST",
        &format!("/v1/platform/providerNetworks?provider_network_id={name}"),
        Some(json!({"spec": {"physnet": "physnet1", "vlan": u16::from(net) + 100, "pool": pool}})),
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// The allocation record of the provider network `name`, by its literal key.
fn allocations_key(name: &str) -> torngat_store::Key {
    torngat_store::Key::new("network", ["allocations", "provider", name]).unwrap()
}

async fn put_allocations(e: &Env, name: &str, record: Value) {
    e.store
        .put(
            allocations_key(name),
            serde_json::to_vec(&record).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// F: a provider network whose record holds an address is not deleted; its object (which holds
/// none) is not what is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_network_with_addresses_in_use_is_not_deleted() {
    let e = env().await;
    let pn = make_provider_network(&e, "public", 100).await;
    put_allocations(
        &e,
        "public",
        json!({"v": 1, "network_uid": pn["metadata"]["uid"],
               "allocations": {"198.51.100.10": uuid::Uuid::now_v7()}}),
    )
    .await;
    let one = "/v1/platform/providerNetworks/public";
    let (s, v) = call(&e.app, "DELETE", one, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    assert_eq!(v["error"]["message"], "public has 1 addresses in use");
    assert_eq!(call(&e.app, "GET", one, None, true).await.0, StatusCode::OK);
    // A record that cannot be read: refused too.
    put_allocations(
        &e,
        "public",
        json!({"v": 2, "network_uid": pn["metadata"]["uid"], "allocations": {}}),
    )
    .await;
    let (s, v) = call(&e.app, "DELETE", one, None, true).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(
        v["error"]["message"],
        "the addresses given on public cannot be read"
    );
    e.store.shutdown().await.unwrap();
}

/// A provider network is deleted with its record, in one write: its own empty record, or the
/// record of a network of that name deleted before (another uid), goes with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_provider_network_leaves_no_record() {
    let e = env().await;
    let pn = make_provider_network(&e, "public", 100).await;
    make_provider_network(&e, "other", 101).await;
    put_allocations(
        &e,
        "public",
        json!({"v": 1, "network_uid": pn["metadata"]["uid"], "allocations": {}}),
    )
    .await;
    put_allocations(
        &e,
        "other",
        json!({"v": 1, "network_uid": uuid::Uuid::now_v7(),
               "allocations": {"198.51.101.10": uuid::Uuid::now_v7()}}),
    )
    .await;
    for name in ["public", "other"] {
        let one = format!("/v1/platform/providerNetworks/{name}");
        let (s, v) = call(&e.app, "DELETE", &one, None, true).await;
        assert_eq!(s, StatusCode::OK, "{name}: {v}");
        assert!(
            e.store.get(&allocations_key(name)).await.unwrap().is_none(),
            "{name}"
        );
        assert_eq!(
            call(&e.app, "GET", &one, None, true).await.0,
            StatusCode::NOT_FOUND
        );
    }
    e.store.shutdown().await.unwrap();
}

/// F: a record sits under `network/`, beside the projects' networks: a provider network's delete,
/// which looks for the projects' networks that name it, does not read it as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_under_network_is_not_read_as_a_network_by_the_api() {
    let e = env().await;
    let pn = make_provider_network(&e, "public", 100).await;
    make_provider_network(&e, "other", 101).await;
    put_allocations(
        &e,
        "public",
        json!({"v": 1, "network_uid": pn["metadata"]["uid"], "allocations": {}}),
    )
    .await;
    let (s, v) = call(
        &e.app,
        "DELETE",
        "/v1/platform/providerNetworks/other",
        None,
        true,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A provider network shows in `status.allocations` its record's addresses, on a get, a list and
/// the answer to a change; never those its stored object may still hold (where they were kept
/// before), nor those of a record of another uid; a record that cannot be read shows none and
/// says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_network_shows_its_allocations_from_the_record() {
    let e = env().await;
    let pn = make_provider_network(&e, "public", 100).await;
    let uid = pn["metadata"]["uid"].clone();
    let one = "/v1/platform/providerNetworks/public";
    let list = "/v1/platform/providerNetworks";
    // Addresses in the stored object only: not shown.
    edit(&e.store, &["providernetworks", "public"], "platform", |v| {
        v["status"]["allocations"] = json!({"198.51.100.15": uuid::Uuid::now_v7()});
    })
    .await;
    let (_, got) = call(&e.app, "GET", one, None, true).await;
    assert_eq!(got["status"].get("allocations"), None, "{got}");
    let (a, b) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    let shown = json!({"198.51.100.10": a, "198.51.100.11": b});
    put_allocations(
        &e,
        "public",
        json!({"v": 1, "network_uid": uid, "allocations": shown}),
    )
    .await;
    let (_, got) = call(&e.app, "GET", one, None, true).await;
    assert_eq!(got["status"]["allocations"], shown, "{got}");
    let (_, all) = call(&e.app, "GET", list, None, true).await;
    assert_eq!(all["items"][0]["status"]["allocations"], shown, "{all}");
    let mut spec = got["spec"].clone();
    spec["tenants"] = json!(true);
    let (s, changed) = call(&e.app, "PATCH", one, Some(json!({"spec": spec})), true).await;
    assert_eq!(s, StatusCode::OK, "{changed}");
    assert_eq!(changed["status"]["allocations"], shown, "{changed}");
    // Of a network deleted before: none.
    put_allocations(
        &e,
        "public",
        json!({"v": 1, "network_uid": uuid::Uuid::now_v7(), "allocations": shown}),
    )
    .await;
    let (_, got) = call(&e.app, "GET", one, None, true).await;
    assert_eq!(got["status"].get("allocations"), None, "{got}");
    // Unreadable: none, and said.
    put_allocations(
        &e,
        "public",
        json!({"v": 2, "network_uid": uid, "allocations": shown}),
    )
    .await;
    for got in [
        call(&e.app, "GET", one, None, true).await.1,
        call(&e.app, "GET", list, None, true).await.1["items"][0].clone(),
    ] {
        assert_eq!(got["status"].get("allocations"), None, "{got}");
        assert_eq!(
            got["status"]["message"],
            "the addresses given on this network cannot be read"
        );
    }
    e.store.shutdown().await.unwrap();
}
