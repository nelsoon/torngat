//! The pages of the lists of both sides are bounded in bytes, and give every object once (#555).
#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;
use uuid::Uuid;

/// What a page's items come to at most, and room for what is around them.
const MOST: usize = (4 << 20) + 1024;

/// How many objects of each kind there are, and the bytes of one: more than a page.
const THERE: usize = 8;
const LARGE: usize = 900 << 10;

/// The bytes of the answer to `uri`, and what it says.
async fn get(app: &Router, uri: &str) -> (usize, Value) {
    let r = Request::builder().uri(uri).extension(testing::admin());
    let r = r.body(Body::empty()).unwrap();
    let r = app.clone().oneshot(r).await.unwrap();
    let status = r.status().as_u16();
    let body = r.into_body().collect().await.unwrap().to_bytes();
    let said: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, 200, "{uri}: {}", said["error"]);
    (body.len(), said)
}

/// The names in the pages of `list`, in their order, and how many pages there are.
async fn walk(app: &Router, list: &str) -> (Vec<String>, usize) {
    let (mut found, mut pages, mut uri) = (Vec::new(), 0, list.to_owned());
    loop {
        let (bytes, page) = get(app, &uri).await;
        assert!(bytes <= MOST, "{uri}: {bytes} bytes");
        for item in page["items"].as_array().unwrap() {
            let name = item["metadata"]["name"].as_str();
            let name = name.or(item["name"].as_str()).unwrap();
            found.push(name.to_owned());
        }
        pages += 1;
        let Some(token) = page["next_page_token"].as_str() else {
            return (found, pages);
        };
        let more = if list.contains('?') { '&' } else { '?' };
        uri = format!("{list}{more}page_token={}", token.replace('/', "%2F"));
        assert!(pages <= THERE, "{list}: it never ends");
    }
}

fn names() -> Vec<String> {
    (0..THERE).map(|i| format!("o{i:02}")).collect()
}

async fn put(store: &Store, key: Key, value: Vec<u8>) {
    store.put(key, value, Precondition::None).await.unwrap();
}

/// Lists of objects that are large as they are stored, on both sides, with 1,000 asked for: no answer
/// is over the bound, and the pages give each object once, in order. A list whose items do not show
/// what is large reads several times for a page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_page_is_over_its_bytes_and_none_leaves_an_object_out() {
    let dir = tempfile::tempdir().unwrap();
    let store = testing::open_store(dir.path()).await;
    testing::write_project(&store, "acme", "web").await;
    let project = ["orgs", "acme", "projects", "web"];
    let disk = json!({"volume_type": "fast", "size_gib": 1});
    let instance = json!({"vcpus": 1, "memory_mib": 64});
    let node = json!({"roles": ["compute"]});
    let pool = json!({"node": "n1", "driver": "lvm", "source": "data"});
    let image = json!({"volume_type": "fast", "source": {"url": "https://images.example/i",
        "checksum": {"sha256": "00".repeat(32)}}});
    let ready = json!({"phase": "ready"});
    for (keyspace, below, kind, spec, status) in [
        (
            "compute",
            &project[..],
            "instances",
            instance,
            json!({"phase": "running"}),
        ),
        ("storage", &project, "volumes", disk, ready.clone()),
        ("images", &project, "images", image.clone(), ready.clone()),
        ("images", &[], "images", image, ready),
        ("platform", &[], "nodes", node, json!({})),
        ("platform", &[], "storagepools", pool, json!({})),
    ] {
        let scope = match below {
            [] => json!({"kind": "platform"}),
            _ => json!({"kind": "project", "org": "acme", "project": "web"}),
        };
        for name in names() {
            let v = json!({
                "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(),
                    "labels": {"large": "x".repeat(LARGE)}},
                "spec": spec, "status": status,
            });
            let segments = below.iter().copied().chain([kind, &name]);
            let key = Key::new(keyspace, segments).unwrap();
            put(&store, key, v.to_string().into_bytes()).await;
        }
    }
    let app = testing::both_sides(testing::state(&store, dir.path()));
    let in_project = "/v1/orgs/acme/projects/web";
    for (list, many) in [
        (format!("{in_project}/instances?page_size=1000"), 2),
        (format!("{in_project}/volumes?page_size=1000"), 2),
        (format!("{in_project}/images?page_size=1000"), 2),
        ("/v1/platform/images?page_size=1000".into(), 2),
        ("/v1/platform/nodes?page_size=1000".into(), 2),
        ("/v1/platform/storagePools?page_size=1000".into(), 2),
        // Their items are small: they read on to the end of the list, or of the page asked for.
        ("/v1/orgs/acme/catalog/images?page_size=1000".into(), 1),
        ("/v1/platform/placement/instances?page_size=1000".into(), 1),
        (
            "/v1/platform/placement/instances?page_size=3&org=acme".into(),
            3,
        ),
    ] {
        let (found, pages) = walk(&app, &list).await;
        assert_eq!(found, names(), "{list}");
        assert_eq!(pages, many, "{list}");
    }
    let filtered = "/v1/platform/placement/instances?page_size=1000&name=o06";
    assert_eq!(walk(&app, filtered).await.0, ["o06"]);
    store.shutdown().await.unwrap();
}

/// Organizations, whose list reads their states too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_organizations_are_bounded_too() {
    let dir = tempfile::tempdir().unwrap();
    let store = testing::open_store(dir.path()).await;
    for name in names() {
        testing::write_project(&store, &name, "web").await;
    }
    let all = Prefix::new("tenancy", ["organizations"]).unwrap();
    let mut made = 0;
    for (key, v) in store.list(&all, None, 1000).await.unwrap() {
        let mut v: Value = serde_json::from_slice(&v.value).unwrap();
        if v["metadata"]["scope"]["kind"] == "platform" {
            v["metadata"]["labels"] = json!({"large": "x".repeat(LARGE)});
            put(&store, key, v.to_string().into_bytes()).await;
            made += 1;
        }
    }
    assert_eq!(made, THERE);
    let app = testing::both_sides(testing::state(&store, dir.path()));
    let (found, pages) = walk(&app, "/v1/platform/organizations?page_size=1000").await;
    assert_eq!(found, names());
    assert_eq!(pages, 2);
    store.shutdown().await.unwrap();
}

/// Records that cannot be read are left out, and the list goes on after them, also where a page ends
/// at one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_goes_on_after_what_it_leaves_out() {
    let dir = tempfile::tempdir().unwrap();
    let store = testing::open_store(dir.path()).await;
    let mut want = Vec::new();
    for (i, name) in names().into_iter().enumerate() {
        let good = json!({"version": 1, "roles": ["compute"], "labels": {}, "ek_sha256": null,
            "serial": null, "bmc_address": null, "create_time": "2026-12-27T00:00:00Z"});
        let value = if i % 3 == 1 {
            want.push(name.clone());
            good.to_string().into_bytes()
        } else {
            vec![b'x'; LARGE]
        };
        let key = Key::new("platform", ["noderegistrations", &name]).unwrap();
        put(&store, key, value).await;
    }
    let app = testing::both_sides(testing::state(&store, dir.path()));
    for size in [1, 2, 1000] {
        let list = format!("/v1/platform/nodeRegistrations?page_size={size}");
        let (found, pages) = walk(&app, &list).await;
        assert_eq!(found, want, "{list}");
        assert!(pages > 1, "{list}: {pages} pages");
    }
    store.shutdown().await.unwrap();
}
