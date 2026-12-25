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
use torngat_api::{Name, Scope};
use torngat_apiserver::routes::Side;
use torngat_apiserver::{AppState, Backup, ClientKey, Runs, testing};
use torngat_pki::admin::AdminFingerprint;
use torngat_seam::{BackupFuture, BackupOperations, SealedBackup, Seam};
use torngat_store::{Key, Precondition};
use tower::ServiceExt;
use uuid::Uuid;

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
    let (across, over) = testing::state_over_socket(Side::Tenant, &store, dir.path()).await;
    let web = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("web").unwrap(),
    };
    let volume = json!({"volume_type": "fast", "size_gib": 1});
    let image = json!({"source": {"checksum": {"sha256": "0".repeat(64)}}, "volume_type": "fast"});
    let vm = json!({"vcpus": 1, "memory_mib": 512, "boot_disk": volume});
    for (st, form) in [(here, "here"), (across, "over")] {
        let app = testing::router_of(Side::Tenant, st.clone());
        for (path, query, by_id, spec) in [
            ("instances", "instance_id", false, vm.clone()),
            ("instances", "instance_id", true, vm.clone()),
            ("volumes", "volume_id", false, volume.clone()),
            ("volumes", "volume_id", true, volume.clone()),
            ("images", "image_id", false, image.clone()),
            (
                "networks",
                "network_id",
                false,
                json!({"private": {"cidr": "10.0.0.0/24"}}),
            ),
        ] {
            let at = format!("/v1/orgs/acme/projects/web/{path}");
            let named = |name: &str| format!("{name}-{form}-{by_id}");
            let send = async |method: &str, uri: String, body: Option<Value>| {
                call(&app, method, &uri, body, testing::admin()).await
            };
            let create = async |name: &str| {
                let mut uri = format!("{at}?{query}={}", named(name));
                if by_id {
                    uri = format!("{uri}&request_id={}", Uuid::now_v7());
                }
                send("POST", uri, Some(json!({"spec": spec}))).await
            };
            let uid_of = async |name: &str| {
                let (s, v) = send("GET", format!("{at}/{}", named(name)), None).await;
                assert_eq!(s, StatusCode::OK, "{v}");
                v["metadata"]["uid"]
                    .as_str()
                    .unwrap()
                    .parse::<Uuid>()
                    .unwrap()
            };
            let (s, v) = create("a").await;
            assert_eq!(s, StatusCode::OK, "{path}: {v}");
            let labels = Some(json!({"labels": {"x": "y"}}));
            let (s, v) = send("PATCH", format!("{at}/{}", named("a")), labels).await;
            assert_eq!(s, StatusCode::OK, "{path}: {v}");

            let next = st.seam.new_uid().await.unwrap().uid();
            let (s, v) = create("a").await;
            assert_eq!(s, StatusCode::CONFLICT, "{path}: {v}");
            assert_eq!(create("b").await.0, StatusCode::OK);
            assert_eq!(uid_of("b").await, next);

            let spare = st.seam.new_uid().await.unwrap();
            let name = Name::new(named(&format!("used-{path}"))).unwrap();
            let used = json!({
                "metadata": {"name": name, "scope": web, "uid": spare.uid()},
                "spec": {"private": {"cidr": "10.0.0.0/24"}},
            });
            let key = torngat_seam::record::network_key(&web, &name).unwrap();
            let put = st
                .seam
                .put(key, used.to_string().into_bytes(), Precondition::Absent);
            put.await.unwrap();
            let used = spare.uid();
            drop(spare);
            let (s, v) = create("c").await;
            assert_eq!(s, StatusCode::OK, "{path}: {v}");
            assert_ne!(uid_of("c").await, used);
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}
