//! Uploads that would take too much, over the API (#571): what the client is told.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::request::Builder;
use axum::http::{HeaderMap, Request, StatusCode};
use futures_util::StreamExt;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::image::Checksum;
use torngat_apiserver::routes::Side;
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Store};
use torngat_uploads::{Disk, FINISHES_AT_ONCE, MAX_PART_BYTES, PARTS_AT_ONCE_OF_ONE, Uploads};
use tower::ServiceExt;
use uuid::Uuid;

const GIB: u64 = 1 << 30;

struct Env {
    store: Store,
    dir: TempDir,
}

impl Env {
    /// With the images `img` of the organizations `acme` and `beta`, and `other` of `acme`, which wait
    /// for their uploads.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        for org in ["acme", "beta"] {
            testing::write_project(&store, org, "web").await;
        }
        for (org, name, uid) in [("acme", "img", 1), ("beta", "img", 2), ("acme", "other", 3)] {
            let image = json!({
                "metadata": {"name": name, "uid": Uuid::from_u128(uid), "generation": 1,
                    "scope": {"kind": "project", "org": org, "project": "web"}},
                "spec": {"source": {"checksum": {"sha256": "0".repeat(64)}}, "volume_type": "fast"},
                "status": {"phase": "pending"},
            });
            let at = ["orgs", org, "projects", "web", "images", name];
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
    answered(app, Request::put(uri), body).await
}

/// Finishes the upload of `image` of `acme`.
async fn finish(app: &Router, image: &str) -> (StatusCode, HeaderMap, Value) {
    let uri = format!("/v1/orgs/acme/projects/web/images/{image}/upload:finish");
    answered(app, Request::post(uri), Body::empty()).await
}

async fn answered(app: &Router, req: Builder, body: Body) -> (StatusCode, HeaderMap, Value) {
    let req = req.extension(testing::admin()).body(body).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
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

/// While an upload is finished, a second finish of it and a part are `409`, and the finish of another
/// upload of the organization is held back. The parts are files without data here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_is_finished_once_at_a_time() {
    let e = Env::new().await;
    let app = e.on_a_disk(100, 90 * GIB);
    for (uid, parts) in [(1, 64), (3, 1)] {
        let dir = e.kept().join(Uuid::from_u128(uid).to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("organization"), "acme").unwrap();
        for n in 1..=parts {
            let f = std::fs::File::create(dir.join(format!("part-{n:05}"))).unwrap();
            f.set_len(MAX_PART_BYTES).unwrap();
        }
    }
    let first = tokio::spawn({
        let app = app.clone();
        async move { finish(&app, "img").await }
    });
    // A part whose body breaks is not taken before either: it says when the finish has begun.
    let broken = async || {
        let body = futures_util::stream::iter([Err::<Bytes, _>(std::io::Error::other("cut"))]);
        part(&app, "acme", 1, Body::from_stream(body)).await
    };
    let refused = loop {
        let answer = broken().await;
        if answer.0 == StatusCode::CONFLICT {
            break answer;
        }
        assert!(!first.is_finished(), "{:?}", first.await);
    };
    let again = finish(&app, "img").await;
    for (status, _, v) in [refused, again] {
        assert_eq!(status, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["error"]["status"], "ABORTED");
        let message = "the upload is being finished: ask again later";
        assert_eq!(v["error"]["message"], message);
    }
    let other = finish(&app, "other").await;
    held_back(&other, "ORGANIZATION_IN_FLIGHT", "1");
    let place = &other.2["error"]["details"][0]["metadata"]["place"];
    assert_eq!(*place, "upload_finish");
    assert!(!first.is_finished(), "the test needs a longer upload");
    first.abort();
    e.store.shutdown().await.unwrap();
}

/// The operator's bound on an image is checked when its upload is finished.
#[tokio::test]
async fn an_upload_over_the_largest_image_is_not_finished() {
    let e = Env::new().await;
    let settings = Key::new("platform", ["settings", "images"]).unwrap();
    put_record(&e.store, settings, &json!({"max_image_gib": 1})).await;
    let app = e.on_a_disk(100, 90 * GIB);
    // Files without data: 1 GiB, and one byte more.
    let dir = e.kept().join(Uuid::from_u128(1).to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let whole = GIB / MAX_PART_BYTES;
    let sizes = (0..whole).map(|_| MAX_PART_BYTES).chain([1]);
    for (n, size) in (1..).zip(sizes) {
        let f = std::fs::File::create(dir.join(format!("part-{n:05}"))).unwrap();
        f.set_len(size).unwrap();
    }
    let (status, _, v) = finish(&app, "img").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let message = v["error"]["message"].as_str().unwrap();
    assert!(message.contains("larger than 1073741824 bytes"), "{v}");
    e.store.shutdown().await.unwrap();
}

/// As many uploads as are finished at once: one more is told that everybody's are too many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finish_too_many_is_told_so() {
    let e = Env::new().await;
    let mut state = testing::state_of(Side::Tenant, &e.store, e.dir.path());
    let uploads = Uploads::new(e.kept());
    state.uploads = Some(uploads.clone());
    let app = testing::router_of(Side::Tenant, state);
    assert_eq!(part(&app, "acme", 1, "x".into()).await.0, StatusCode::OK);
    // Of the platform, so that no organization's share is what refuses.
    let mut held = Vec::new();
    for _ in 0..FINISHES_AT_ONCE {
        let image = Uuid::now_v7();
        let dir = e.kept().join(image.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        for n in 1..=64 {
            let f = std::fs::File::create(dir.join(format!("part-{n:05}"))).unwrap();
            f.set_len(MAX_PART_BYTES).unwrap();
        }
        let (uploads, wrong) = (uploads.clone(), Checksum::Sha256("0".repeat(64)));
        held.push(tokio::spawn(async move {
            uploads.finish(image, &wrong, u64::MAX).await
        }));
    }
    let answer = loop {
        let answer = finish(&app, "img").await;
        if answer.0 == StatusCode::TOO_MANY_REQUESTS {
            break answer;
        }
        // Until all have begun it is read, and is not what its image says.
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.2);
        assert!(held.iter().all(|f| !f.is_finished()), "longer uploads");
    };
    held_back(&answer, "API_BUSY", "1");
    let place = &answer.2["error"]["details"][0]["metadata"]["place"];
    assert_eq!(*place, "upload_finish");
    held.iter().for_each(|f| f.abort());
    e.store.shutdown().await.unwrap();
}

/// A client that sends a whole part before it reads gets the answer to one that is not taken: the
/// connection is not closed under it. Over a real socket, which holds far less than the part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_is_still_sending_gets_the_refusal() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = Env::new().await;
    let app = e.on_a_disk(100, 20 * GIB);
    let app = app.layer(axum::Extension(testing::admin()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let mut c = tokio::net::TcpStream::connect(at).await.unwrap();
    let head = format!(
        "PUT /v1/orgs/acme/projects/web/images/img/upload/parts/1 HTTP/1.1\r\nHost: api\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {MAX_PART_BYTES}\r\n\r\n"
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let chunk = vec![7; 1 << 20];
    for sent in 0..MAX_PART_BYTES >> 20 {
        let more = c.write_all(&chunk).await;
        assert!(more.is_ok(), "cut after {sent} MiB: {more:?}");
    }
    let mut got = [0; 12];
    c.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"HTTP/1.1 429");
    server.abort();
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
/// is left free, or because the organization has its share. One that has nothing is told the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_without_room_is_held_back() {
    let e = Env::new().await;
    let app = e.on_a_disk(100, 20 * GIB);
    let answer = part(&app, "acme", 1, "x".into()).await;
    held_back(&answer, "UPLOADS_FULL", "60");

    // 1 MiB above what is left free, half of it for one organization.
    let app = e.on_a_disk(100, 20 * GIB + (1 << 20));
    let half = vec![0; (1 << 19) + 1];
    let answer = part(&app, "acme", 1, half.clone().into()).await;
    held_back(&answer, "UPLOADS_FULL", "60");
    assert_eq!(part(&app, "acme", 1, "x".into()).await.0, StatusCode::OK);
    let answer = part(&app, "acme", 2, half.into()).await;
    held_back(&answer, "ORGANIZATION_UPLOADS_FULL", "60");
    assert_eq!(part(&app, "beta", 1, "x".into()).await.0, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}
