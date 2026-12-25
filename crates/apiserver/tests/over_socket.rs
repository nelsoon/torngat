//! The API over the serving program's handle in its second form: the seam's client of a server,
//! on a Unix socket, of the first form's handle (#144 S2-5d, spec 4.4 A3 to A5). The member
//! updates over the socket are in `src/members.rs`'s tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::routes::Side;
use torngat_apiserver::{AppState, Backup, ClientKey, Runs, testing};
use torngat_pki::admin::AdminFingerprint;
use torngat_seam::{BackupFuture, BackupOperations, SealedBackup, Seam};
use tower::ServiceExt;

const KEYS: &str = "/v1/platform/adminKeys";

/// `method` on `uri` with `body`, made with `key`: the status and the body (JSON, or the bytes as
/// a string).
async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    key: ClientKey,
) -> (StatusCode, Value) {
    let (s, bytes) = call_raw(app, method, uri, body, key).await;
    let v = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (s, v)
}

async fn call_raw(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    key: ClientKey,
) -> (StatusCode, Vec<u8>) {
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
    (status, bytes.to_vec())
}

/// S2-5d A3: the administrator keys are replaced over the socket (`AdminKeys.Replace`), and a
/// controller that runs no services checks a key against its copy over the socket (`LocalGet`):
/// the key added is taken, another refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_administrator_keys_are_replaced_and_read_from_the_copy_over_the_socket() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let (st, over) = testing::state_over_socket(Side::Platform, &store, dir.path()).await;
    let app = testing::both_sides(st.clone());
    let added = format!("torngatk1-sha256:{}", "01".repeat(32));
    let (s, v) = call(
        &app,
        "POST",
        KEYS,
        Some(json!({"name": "k1", "fingerprint": added})),
        testing::admin(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&app, "GET", KEYS, None, testing::admin()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names: Vec<_> = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["test", "k1"]);
    // Checked from the copy: the key added is known there, another is refused. The copy first
    // catches up with the leader, by a read index of this store (it leads).
    st.current
        .read_from(Arc::new(torngat_seam::testing::LeaderReads(store.clone())));
    let copy = testing::both_sides(AppState {
        runs: Runs::NoServices,
        ..st
    });
    let key = |b: u8| ClientKey(Some(AdminFingerprint([b; 32])));
    // Taken: past the check, a controller that runs no services sends the request to the leader,
    // and this one knows no leader's address.
    let (s, v) = call(&copy, "GET", KEYS, None, key(1)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("no controller leads the cluster now"),
        "{v}"
    );
    let (s, v) = call(&copy, "GET", KEYS, None, key(9)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d A4: the level's hold is set over the socket (`Level.Hold`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_level_s_hold_is_set_over_the_socket() {
    const L: &str = "/v1/platform/settings/level";
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let (st, over) = testing::state_over_socket(Side::Platform, &store, dir.path()).await;
    let app = testing::both_sides(st);
    let (s, v) = call(
        &app,
        "PUT",
        L,
        Some(json!({"hold": true})),
        testing::admin(),
    )
    .await;
    assert_eq!(
        (s, v),
        (StatusCode::OK, json!({"level": "2026.1", "hold": true}))
    );
    let (s, v) = call(&app, "GET", L, None, testing::admin()).await;
    assert_eq!(
        (s, v),
        (StatusCode::OK, json!({"level": "2026.1", "hold": true}))
    );
    drop(over);
    store.shutdown().await.unwrap();
}

/// The controller program's backup, as a test gives it: it says it began, then waits for `go`.
struct Held {
    began: tokio::sync::Notify,
    go: tokio::sync::Semaphore,
}

impl BackupOperations for Held {
    fn make_backup(&self) -> BackupFuture<'_> {
        Box::pin(async move {
            self.began.notify_one();
            drop(self.go.acquire().await);
            Ok(Some(SealedBackup::new(b"a sealed backup".to_vec())))
        })
    }
}

/// S2-5d A5: a backup is made through the API's one handle, over the socket: `GET
/// /v1/platform/backup` gives its bytes; a second asked meanwhile is `ABORTED`, with the text of
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_is_made_through_the_api_s_one_handle() {
    const B: &str = "/v1/platform/backup";
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let held = Arc::new(Held {
        began: tokio::sync::Notify::new(),
        go: tokio::sync::Semaphore::new(0),
    });
    let over = torngat_seam::testing::over_socket(
        Seam::serving(store.clone(), None)
            .with_backup_operations(held.clone())
            .of_caller(torngat_seam::Caller::Platform),
        Arc::new(torngat_seam::testing::LeaderReads(store.clone())),
        Arc::new(|_| None),
        testing::cluster(),
        "the CA's certificate".into(),
    )
    .await;
    let app = testing::both_sides(AppState {
        seam: over.seam.clone(),
        backup: Backup::through(over.seam.clone()),
        ..testing::state(&store, dir.path())
    });
    let first = tokio::spawn({
        let app = app.clone();
        async move { call_raw(&app, "GET", B, None, testing::admin()).await }
    });
    held.began.notified().await;
    let (s, v) = call(&app, "GET", B, None, testing::admin()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["status"], "ABORTED", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains(torngat_seam::BACKUP_BUSY),
        "{v}"
    );
    held.go.add_permits(1);
    let (s, bytes) = first.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bytes, b"a sealed backup");
    drop(over);
    store.shutdown().await.unwrap();
}

/// #619: the backup is sent with its SHA-256 in `Repr-Digest` (RFC 9530), base64 between colons
/// (FIPS 180-4's example `abc`), and no error carries one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_is_sent_with_its_sha_256() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    for (made, status, digest) in [
        (
            Some(b"abc".to_vec()),
            StatusCode::OK,
            Some("sha-256=:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=:"),
        ),
        (None, StatusCode::BAD_REQUEST, None),
    ] {
        let app = testing::both_sides(AppState {
            backup: Backup::new({
                let made = made.clone();
                move || {
                    let made = made.clone();
                    async move { Ok(made) }
                }
            }),
            ..testing::state(&store, dir.path())
        });
        let req = Request::get("/v1/platform/backup")
            .extension(testing::admin())
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), status);
        let sent = resp.headers().get("repr-digest");
        assert_eq!(sent.map(|d| d.to_str().unwrap()), digest);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        if let Some(made) = made {
            assert_eq!(body, made);
        }
    }
    store.shutdown().await.unwrap();
}

/// One project's delete is finished at a time (`Project.End`): one that meets another tries again
/// for about a second, then answers `409`, "being finished", its project still being deleted. Sent
/// again after the other ended, it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_s_delete_that_meets_another_s_end_says_so() {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let (st, over) = testing::state_over_socket(Side::Tenant, &store, dir.path()).await;
    let app = testing::router_of(Side::Tenant, st);
    let mut uids = Vec::new();
    for project in ["web", "db"] {
        testing::write_project(&store, "acme", project).await;
        let uri = format!("/v1/orgs/acme/projects/{project}");
        let (s, v) = call(&app, "GET", &uri, None, testing::admin()).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        uids.push(v["metadata"]["uid"].as_str().unwrap().to_owned());
    }
    let web = format!("/v1/orgs/acme/projects/web?uid={}", uids[0]);
    let db = format!("/v1/orgs/acme/projects/db?uid={}", uids[1]);
    let key = torngat_store::Key::new("keys", ["projects", &uids[0]]).unwrap();
    let (reached, release) = store.pause_next_get(key);
    let first = call(&app, "DELETE", &web, None, testing::admin());
    let second = async {
        reached.await.unwrap();
        let since = std::time::Instant::now();
        let (s, v) = call(&app, "DELETE", &db, None, testing::admin()).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["error"]["status"], "ABORTED");
        let why = v["error"]["message"].as_str().unwrap();
        assert!(why.contains("is being finished"), "{why}");
        // It waited for the other in between (how long is drawn).
        assert!(since.elapsed() >= std::time::Duration::from_millis(50));
        let uri = db.split('?').next().unwrap();
        let (s, v) = call(&app, "GET", uri, None, testing::admin()).await;
        assert_eq!(
            (s, &v["status"]["phase"]),
            (StatusCode::OK, &json!("deleting"))
        );
        release.send(()).unwrap();
    };
    let ((s, v), ()) = tokio::join!(first, second);
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&app, "DELETE", &db, None, testing::admin()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    drop(over);
    store.shutdown().await.unwrap();
}
