//! `GET /v1/platform/placement/...` (#145): every project's objects, by where they are.
#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;
use uuid::Uuid;

/// In every stored field that a customer writes and no placement shows.
const CUSTOMER: &str = "marker-customer";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

/// The uid of a node; `old` was an earlier `n1`.
fn node_uid(name: &str) -> Uuid {
    Uuid::from_u128(match name {
        "n1" => 11,
        "n2" => 12,
        _ => 13,
    })
}

/// Pools: `p1` is on `n1`, `p2` on `n2`. `old` is the uid of an earlier `p1`, on another node.
fn pool_uid(name: &str) -> Uuid {
    Uuid::from_u128(match name {
        "p1" => 1,
        "p2" => 2,
        _ => 3,
    })
}

impl Env {
    /// Instances, a volume and an image each in the projects `acme/web`, `acme/webs` and
    /// `beta/web`, and a volume and an image of the platform.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        let state = testing::state(&store, dir.path());
        let app = torngat_apiserver::testing::both_sides(state);
        let e = Self {
            app,
            store,
            _dir: dir,
        };
        for node in ["n1", "n2"] {
            let v = json!({
                "metadata": {"name": node, "scope": {"kind": "platform"}, "uid": node_uid(node)},
                "spec": {"roles": ["compute"]}, "status": {},
            });
            e.put("platform", &["nodes", node], &v).await;
        }
        for (pool, node) in [("p1", "n1"), ("p2", "n2")] {
            let v = json!({
                "metadata": {"name": pool, "scope": {"kind": "platform"}, "uid": pool_uid(pool)},
                "spec": {"node": node, "driver": "lvm", "source": "data"},
                "status": {"node_uid": node_uid(node)},
            });
            e.put("platform", &["storagepools", pool], &v).await;
        }
        for (at, name, node, uid) in [
            ("acme/web", "a", "n1", "n1"),
            ("acme/web", "b", "n2", "n2"),
            ("acme/webs", "a", "n1", "n1"),
            // Of an earlier node of that name: on no node.
            ("beta/web", "a", "n1", "old"),
        ] {
            let spec = json!({"vcpus": 1, "memory_mib": 64, "user_data": CUSTOMER,
                "ssh_keys": [CUSTOMER]});
            let status = json!({"phase": "running", "node": node,
                "node_uid": node_uid(uid), "runtime": "qemu"});
            e.object("compute", "instances", at, name, spec, status)
                .await;
        }
        for (at, name, pool, uid) in [
            ("acme/web", "a", "p1", "p1"),
            ("acme/web", "b", "p2", "p2"),
            ("beta/web", "a", "p1", "old"),
            ("platform", "a", "p1", "p1"),
        ] {
            let spec = json!({"volume_type": "fast", "size_gib": 1});
            let pool = json!({"name": pool, "uid": pool_uid(uid)});
            let status = json!({"phase": "ready", "pool": pool, "granted_bytes": 7});
            e.object("storage", "volumes", at, name, spec, status).await;
        }
        for (at, node) in [("acme/web", "n1"), ("platform", "n2")] {
            let sum = json!({"sha256": "00".repeat(32)});
            let url = format!("https://images.example/?token={CUSTOMER}");
            let spec = json!({"volume_type": "fast", "description": CUSTOMER,
                "source": {"url": url, "checksum": sum}});
            let status = json!({"phase": "importing", "node": node, "node_uid": node_uid(node)});
            e.object("images", "images", at, "a", spec, status).await;
        }
        e
    }

    async fn put(&self, keyspace: &str, segs: &[&str], v: &Value) {
        let key = Key::new(keyspace, segs.iter().copied()).unwrap();
        let v = v.to_string().into_bytes();
        self.store.put(key, v, Precondition::None).await.unwrap();
    }

    async fn object(
        &self,
        keyspace: &str,
        kind: &str,
        at: &str,
        name: &str,
        spec: Value,
        status: Value,
    ) {
        let (scope, mut segs) = match at.split_once('/') {
            None => (json!({"kind": "platform"}), vec![]),
            Some((org, project)) => (
                json!({"kind": "project", "org": org, "project": project}),
                vec!["orgs", org, "projects", project],
            ),
        };
        segs.extend([kind, name]);
        let v = json!({
            "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "cell": "c0",
                "labels": {"a": CUSTOMER}},
            "spec": spec, "status": status,
        });
        self.put(keyspace, &segs, &v).await;
    }

    async fn get(&self, uri: &str) -> (u16, Value) {
        let r = Request::builder()
            .uri(format!("/v1/platform/placement/{uri}"))
            .extension(testing::admin())
            .body(Body::empty())
            .unwrap();
        let r = self.app.clone().oneshot(r).await.unwrap();
        let status = r.status().as_u16();
        let body = r.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains(CUSTOMER), "{uri}: {text}");
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// Where each object of the answer to `uri` is, and its name.
    async fn found(&self, uri: &str) -> Vec<String> {
        let (status, v) = self.get(uri).await;
        assert_eq!(status, 200, "{uri}: {v}");
        assert!(v.get("next_page_token").is_none(), "{uri}: {v}");
        names(&v)
    }
}

fn names(v: &Value) -> Vec<String> {
    let one = |o: &Value| {
        let name = o["name"].as_str().unwrap();
        match o["organization"].as_str() {
            Some(org) => format!("{org}/{}/{name}", o["project"].as_str().unwrap()),
            None => format!("platform/{name}"),
        }
    };
    v["items"].as_array().unwrap().iter().map(one).collect()
}

/// Every project's objects, and each filter alone and with others. A name nobody has gives
/// an empty list; a filter that means nothing for the kind is refused, not passed over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placement_filters() {
    let e = Env::new().await;
    for (uri, want) in [
        (
            "instances",
            &["acme/web/a", "acme/web/b", "acme/webs/a", "beta/web/a"][..],
        ),
        ("instances?node=n1", &["acme/web/a", "acme/webs/a"]),
        ("instances?node=n9", &[]),
        (
            "instances?org=acme",
            &["acme/web/a", "acme/web/b", "acme/webs/a"],
        ),
        (
            "instances?org=acme&project=web",
            &["acme/web/a", "acme/web/b"],
        ),
        ("instances?org=acme&project=web&node=n2", &["acme/web/b"]),
        (
            "instances?name=a",
            &["acme/web/a", "acme/webs/a", "beta/web/a"],
        ),
        ("instances?org=nobody", &[]),
        (
            "volumes",
            &["acme/web/a", "acme/web/b", "beta/web/a", "platform/a"],
        ),
        (
            "volumes?pool=p1",
            &["acme/web/a", "beta/web/a", "platform/a"],
        ),
        // Its pool was another one of that name.
        ("volumes?node=n1", &["acme/web/a", "platform/a"]),
        ("volumes?node=n2", &["acme/web/b"]),
        ("volumes?node=n2&pool=p1", &[]),
        ("volumes?node=n9", &[]),
        ("images", &["platform/a", "acme/web/a"]),
        ("images?node=n2", &["platform/a"]),
    ] {
        assert_eq!(e.found(uri).await, want, "{uri}");
    }
    let (_, v) = e.get("instances?name=b").await;
    let one = &v["items"][0];
    assert_eq!(one["node"], "n2");
    assert_eq!(one["runtime"], "qemu");
    assert_eq!(one["cell"], "c0");
    let uid = one["uid"].as_str().unwrap();
    let by_uid = e.found(&format!("instances?uid={uid}")).await;
    assert_eq!(by_uid, ["acme/web/b"]);
    let (_, v) = e.get("volumes?name=b").await;
    assert_eq!(v["items"][0]["granted_bytes"], 7);

    for bad in [
        "instances?project=web",
        "instances?pool=p1",
        "images?pool=p1",
        "instances?node=N1",
        "instances?uid=x",
        "instances?page_token=orgs/A/x",
        // Of another project than the one that is asked for.
        "instances?org=beta&page_token=orgs/acme/projects/web/instances/a",
    ] {
        let (status, v) = e.get(bad).await;
        assert_eq!(status, 400, "{bad}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// Page after page of any size, with a filter or without, gives each object once and in order; a
/// filter that takes little does not make a short page look like the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placement_pages() {
    let e = Env::new().await;
    for (uri, want) in [
        (
            "instances?name=a",
            &["acme/web/a", "acme/webs/a", "beta/web/a"][..],
        ),
        ("instances?node=n2", &["acme/web/b"]),
        ("volumes?org=acme", &["acme/web/a", "acme/web/b"]),
        ("volumes?node=n1", &["acme/web/a", "platform/a"]),
        ("images?node=n9", &[]),
    ] {
        for size in 1..=5 {
            let (mut found, mut token) = (Vec::new(), String::new());
            for _ in 0..10 {
                let (status, v) = e.get(&format!("{uri}&page_size={size}{token}")).await;
                assert_eq!(status, 200, "{uri}: {v}");
                let page = names(&v);
                assert!(page.len() <= size, "{uri}: {v}");
                found.extend(page);
                match v["next_page_token"].as_str() {
                    Some(t) => token = format!("&page_token={t}"),
                    None => {
                        token.clear();
                        break;
                    }
                }
            }
            assert_eq!(found, want, "{uri} by {size}");
            assert_eq!(token, "", "{uri} by {size}: it never ends");
        }
    }
    e.store.shutdown().await.unwrap();
}
