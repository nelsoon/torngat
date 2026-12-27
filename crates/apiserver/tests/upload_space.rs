//! Uploads that would take too much, over the API (#571): what the client is told.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::routes::Side;
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Store};
use torngat_uploads::{Disk, MAX_PART_BYTES, PARTS_AT_ONCE_OF_ONE, Uploads};
use tower::ServiceExt;
use uuid::Uuid;

const GIB: u64 = 1 << 30;

struct Env {
    store: Store,
    dir: TempDir,
}

impl Env {
    /// With the images `img` of the organizations `acme` and `beta`, which wait for their uploads.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        for (org, uid) in [("acme", 1), ("beta", 2)] {
            testing::write_project(&store, org, "web").await;
            let image = json!({
                "metadata": {"name": "img", "uid": Uuid::from_u128(uid), "generation": 1,
                    "scope": {"kind": "project", "org": org, "project": "web"}},
                "spec": {"source": {"checksum": {"sha256": "0".repeat(64)}}, "volume_type": "fast"},
                "status": {"phase": "pending"},
            });
            let at = ["orgs", org, "projects", "web", "images", "img"];
            put_record(&store, Key::new("images", at).unwrap(), &image).await;
        }
        Self { store, dir }
    }

    fn kept(&self) -> std::path::PathBuf {
        self.dir.path().join("uploads")
    }

    /// The customers' API, its uploads on a disk of `gib` with `free` bytes free.
    fn on_a_disk(&self, gib: u64, free: u64) -> Router {
        let mut state = testing::state_of(Side::Tenant, &self.store, self.dir.path());
        let disk = move |_: &Path| {
            Ok(Disk {
                bytes: gib * GIB,
                free,
                files: 1000,
                files_free: 1000,
            })
        };
        state.uploads = Some(Uploads::new(self.kept()).keeping_free_of(disk));
        testing::router_of(Side::Tenant, state)
    }
}

async fn put_record(store: &Store, key: Key, value: &Value) {
    let put = store.put(key, value.to_string().into_bytes(), Precondition::None);
    put.await.unwrap();
}

/// Sends part `n` of the image of `org`.
async fn part(app: &Router, org: &str, n: u32, body: Body) -> (StatusCode, HeaderMap, Value) {
    let uri = format!("/v1/orgs/{org}/projects/web/images/img/upload/parts/{n}");
    let req = Request::put(uri).extension(testing::admin());
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let (head, body) = resp.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    (
        head.status,
        head.headers,
        serde_json::from_slice(&body).unwrap(),
    )
}

/// `answer` is a `429` for `reason`, to be tried again after so many seconds.
fn held_back(answer: &(StatusCode, HeaderMap, Value), reason: &str, after: &str) {
    let (status, head, v) = answer;
    assert_eq!(*status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(head["retry-after"], after, "{v}");
    assert_eq!(v["error"]["details"][0]["reason"], reason, "{v}");
}

/// A part that takes its image over the operator's largest image is refused, not the finish alone.
/// The parts before it are files without data here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_over_the_largest_image_is_refused() {
    let e = Env::new().await;
    let settings = Key::new("platform", ["settings", "images"]).unwrap();
    put_record(&e.store, settings, &json!({"max_image_gib": 1})).await;
    let dir = e.kept().join(Uuid::from_u128(1).to_string());
    std::fs::create_dir_all(&dir).unwrap();
    for n in 1..=GIB / MAX_PART_BYTES {
        let f = std::fs::File::create(dir.join(format!("part-{n:05}"))).unwrap();
        f.set_len(MAX_PART_BYTES).unwrap();
    }
    let app = e.on_a_disk(100, 90 * GIB);
    let (status, _, v) = part(&app, "acme", 17, "x".into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let message = "the upload is larger than 1073741824 bytes";
    assert_eq!(v["error"]["message"], message);
    assert!(!dir.join("part-00017").exists());
    // In place of one of them it is not too much.
    let (status, _, v) = part(&app, "acme", 16, "x".into()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// An organization with its parts at once under way is told so, and another one uploads meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_at_its_parts_is_told_so() {
    let e = Env::new().await;
    let app = e.on_a_disk(100, 90 * GIB);
    let mut under_way = Vec::new();
    for n in 1..=PARTS_AT_ONCE_OF_ONE {
        let (app, n) = (app.clone(), u32::try_from(n).unwrap());
        let (asked, begun) = tokio::sync::oneshot::channel::<()>();
        let mut asked = Some(asked);
        // Says when it is read, and never gives a byte.
        let body = futures_util::stream::poll_fn(move |_| {
            drop(asked.take());
            std::task::Poll::<Option<Result<Bytes, std::io::Error>>>::Pending
        });
        let sent = async move { part(&app, "acme", n, Body::from_stream(body.fuse())).await };
        under_way.push(tokio::spawn(sent));
        begun.await.unwrap_err();
    }
    let answer = part(&app, "acme", 9, "x".into()).await;
    held_back(&answer, "ORGANIZATION_IN_FLIGHT", "1");
    let place = &answer.2["error"]["details"][0]["metadata"]["place"];
    assert_eq!(*place, "upload");
    assert_eq!(part(&app, "beta", 1, "x".into()).await.0, StatusCode::OK);

    for sent in under_way {
        sent.abort();
        assert!(sent.await.unwrap_err().is_cancelled());
    }
    assert_eq!(part(&app, "acme", 9, "x".into()).await.0, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// Without room for uploads a part is held back, for a minute: because the disk has no more than what
/// is left free, or because the organization has its share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_without_room_is_held_back() {
    let e = Env::new().await;
    let app = e.on_a_disk(100, 20 * GIB);
    let answer = part(&app, "acme", 1, "x".into()).await;
    held_back(&answer, "UPLOADS_FULL", "60");

    // 1 MiB above what is left free, half of it for one organization.
    let app = e.on_a_disk(100, 20 * GIB + (1 << 20));
    let half = vec![0; (1 << 19) + 1];
    let answer = part(&app, "acme", 1, half.into()).await;
    held_back(&answer, "ORGANIZATION_UPLOADS_FULL", "60");
    assert_eq!(part(&app, "beta", 1, "x".into()).await.0, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}
