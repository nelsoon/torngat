//! `GET /v1/platform/nodes` (#160): what the server keeps of a page's nodes apart from their
//! records is read together, in a number of store reads that does not follow the page's size, and
//! each node is shown as the read of that node alone shows it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::routes::Side;
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

const NODES: &str = "/v1/platform/nodes";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

async fn env() -> Env {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let app = testing::both_sides(testing::state(&store, dir.path()));
    Env {
        app,
        store,
        _dir: dir,
    }
}

async fn get(app: &Router, uri: &str) -> Value {
    let req = Request::builder()
        .uri(uri)
        .extension(testing::admin())
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "{uri}: {v}");
    v
}

fn uid_of(n: &str) -> uuid::Uuid {
    let mut b = [0x51_u8; 16];
    for (i, c) in n.bytes().enumerate() {
        b[i % 16] = b[i % 16].wrapping_mul(31).wrapping_add(c);
    }
    uuid::Builder::from_random_bytes(b).into_uuid()
}

async fn put(e: &Env, segments: &[&str], value: Vec<u8>) {
    let key = Key::new(segments[0], segments[1..].iter().copied()).unwrap();
    e.store.put(key, value, Precondition::None).await.unwrap();
}

async fn put_json(e: &Env, segments: &[&str], value: Value) {
    put(e, segments, value.to_string().into_bytes()).await;
}

async fn node(e: &Env, n: &str, phase: &str) {
    let record = json!({"metadata": {"name": n, "scope": {"kind": "platform"}, "uid": uid_of(n)},
        "spec": {"roles": ["storage"]},
        "status": {"phase": phase, "compute": {"state": "held", "instances": 1}}});
    put_json(e, &["platform", "nodes", n], record).await;
}

/// `n`'s identity, its expiry in the year `year`, to tell one from another.
async fn identity(e: &Env, n: &str, year: usize) {
    let v = json!({"spki_sha256": "ab".repeat(32), "key_storage": "file",
        "issue_time": "2026-01-01T00:00:00Z", "not_after": format!("{year}-01-01T00:00:00Z"),
        "node_uid": uid_of(n)});
    put_json(e, &["platform", "nodeidentities", n], v).await;
}

/// `n`'s boot check, with its name as the PCR's value, to tell one from another.
async fn boot(e: &Env, n: &str) {
    let v = json!({"version": 1, "time": "2026-02-01T00:00:00Z", "result": "passed", "pcr7": n});
    put_json(e, &["platform", "bootchecks", n], v).await;
}

/// The removal record of `compute` of `n`, open or ended.
async fn removal(e: &Env, n: &str, number: usize, ended: bool) {
    let mut v = json!({"version": 2, "number": number, "requested": "2026-03-01T00:00:00Z"});
    if ended {
        v["ended"] = json!("2026-03-02T00:00:00Z");
        v["how"] = json!("done");
    }
    put_json(e, &["platform", "roleremovals", n, "compute"], v).await;
}

/// An instance on `n`: a holder of its open removal.
async fn instance_on(e: &Env, name: &str, n: &str) {
    let v = json!({
        "metadata": {"name": name, "scope": {"kind": "project", "org": "acme", "project": "web"},
                     "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": n, "node_uid": uid_of(n), "phase": "running"},
    });
    let at = [
        "compute",
        "orgs",
        "acme",
        "projects",
        "web",
        "instances",
        name,
    ];
    put_json(e, &at, v).await;
}

/// A record of each kind of the node `n`: its identity, its boot check and an ended removal.
async fn all_records(e: &Env, n: &str) {
    identity(e, n, 2126).await;
    boot(e, n).await;
    removal(e, n, 1, true).await;
}

/// The store reads of `GET uri`.
async fn reads(e: &Env, uri: &str) -> u64 {
    let before = e.store.op_counts().0;
    get(&e.app, uri).await;
    e.store.op_counts().0 - before
}

/// The pages of `size` nodes, from the first to the last, each at most `size` long.
async fn pages(app: &Router, size: usize) -> Vec<Vec<Value>> {
    let (mut found, mut token) = (Vec::new(), String::new());
    loop {
        let v = get(app, &format!("{NODES}?page_size={size}{token}")).await;
        let items = v["items"].as_array().unwrap().clone();
        assert!(items.len() <= size, "{v}");
        found.push(items);
        match v["next_page_token"].as_str() {
            Some(t) => token = format!("&page_token={t}"),
            None => return found,
        }
    }
}

fn names(items: &[Value]) -> Vec<&str> {
    items
        .iter()
        .map(|v| v["metadata"]["name"].as_str().unwrap())
        .collect()
}

/// At each page size, the pages together hold the nodes `all` once each, in order, each as its
/// own read answers it.
async fn same_as_alone(app: &Router, all: &[&str]) {
    let mut alone = Vec::new();
    for n in all {
        alone.push(get(app, &format!("{NODES}/{n}")).await);
    }
    for size in [1, 2, 3, 4, 5, 7, all.len(), all.len() + 1, 1000] {
        let listed = pages(app, size).await.concat();
        assert_eq!(names(&listed), all, "pages of {size}");
        for (one, listed) in alone.iter().zip(&listed) {
            assert_eq!(listed, one, "pages of {size}");
        }
    }
}

/// A page of 100 nodes takes as many store reads as one of 10, a small number, whether the nodes
/// have their records or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_of_nodes_takes_a_constant_number_of_reads() {
    let e = env().await;
    for i in 0..230 {
        let n = format!("ld-{i:05}");
        node(&e, &n, "active").await;
        // The second page's nodes have no record of any kind.
        if !(100..200).contains(&i) {
            all_records(&e, &n).await;
        }
    }
    // The first request also reads the administrators' keys, kept for the next ones.
    get(&e.app, &format!("{NODES}?page_size=1")).await;
    let ten = reads(&e, &format!("{NODES}?page_size=10")).await;
    let hundred = reads(&e, &format!("{NODES}?page_size=100")).await;
    assert_eq!(hundred, ten);
    assert!(hundred <= 10, "{hundred} reads for a page of 100 nodes");
    let without = format!("{NODES}?page_size=100&page_token=ld-00099");
    let without = reads(&e, &without).await;
    assert!(without <= 10, "{without} reads for nodes without records");
    e.store.shutdown().await.unwrap();
}

/// Records of nodes that are gone, more of them than the page has nodes, are not shown, and cost
/// at most one read more for each kind of record of each node of the page, however many they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_of_nodes_that_are_gone_cost_a_page_a_bounded_number_of_reads() {
    let e = env().await;
    let all = ["a", "m", "z"];
    for n in all {
        node(&e, n, "active").await;
        all_records(&e, n).await;
    }
    let before = reads(&e, NODES).await;
    for i in 0..60 {
        all_records(&e, &format!("b{i}")).await;
    }
    let after = reads(&e, NODES).await;
    assert!(after <= before + 3 * 3, "{after} reads, {before} before");
    same_as_alone(&e.app, &all).await;
    e.store.shutdown().await.unwrap();
}

/// A page equals what the read of one node answers for each of its nodes, in every state: no
/// record of a kind, a removal open (with its instances), ended or unreadable, a boot check or an
/// identity unreadable, being joined, being removed, with names that are the start of others (a
/// removal's key, `<node>/compute`, sorts after that of `<node>-x`: not in the nodes' order), and
/// between them records whose node is gone. In both forms of the store's handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_shows_each_node_as_its_own_read_does() {
    let e = env().await;
    let nodes = [
        ("a", "active"),
        ("a-b", "joining"),
        ("a0", "active"),
        ("bad-boot", "active"),
        ("bad-identity", "active"),
        ("bad-removal", "active"),
        ("bare", "provisioning"),
        ("n", "active"),
        ("n-1", "active"),
        ("n-1-a", "decommissioned"),
        ("n-10", "active"),
        ("n0", "active"),
        ("n1", "active"),
        ("z", "active"),
    ];
    for (n, phase) in nodes {
        node(&e, n, phase).await;
    }
    let with_identity = ["a", "bad-boot", "n", "n-1", "n-1-a", "n-10", "n1", "z"];
    for (i, n) in with_identity.into_iter().enumerate() {
        identity(&e, n, 2100 + i).await;
    }
    for n in ["a-b", "bad-identity", "n", "n-1", "n-1-a", "n0", "z"] {
        boot(&e, n).await;
    }
    let being_removed = ["a", "a-b", "n", "n-1", "n-10", "z"];
    for (i, n) in being_removed.into_iter().enumerate() {
        removal(&e, n, 10 + i, false).await;
        instance_on(&e, &format!("vm{i}"), n).await;
    }
    removal(&e, "n-1-a", 3, true).await;
    removal(&e, "n1", 4, true).await;
    for at in [
        &["platform", "bootchecks", "bad-boot"][..],
        &["platform", "nodeidentities", "bad-identity"],
        &["platform", "roleremovals", "bad-removal", "compute"],
        // Under a removal's node, a key of another release's.
        &["platform", "roleremovals", "n", "later"],
    ] {
        put(&e, at, b"not a record".to_vec()).await;
    }
    // Nodes that are gone.
    for n in ["a-a", "a-c", "c", "n-1-b", "n-11", "n-2", "zz"] {
        all_records(&e, n).await;
    }
    // The states are there, not only alike.
    let status = async |n: &str| get(&e.app, &format!("{NODES}/{n}")).await["status"].clone();
    let n = status("n").await;
    let holders = &n["role_removals"][0]["compute"]["holders"];
    assert_eq!(holders[0]["instance"], "acme/web/vm2", "{n}");
    assert_eq!(n["boot"]["pcr7"], "n", "{n}");
    assert!(n["certificate"].is_object(), "{n}");
    let bare = status("bare").await;
    for f in ["role_removals", "boot", "certificate"] {
        assert!(bare.get(f).is_none(), "{f}: {bare}");
    }
    let bad = status("bad-removal").await;
    assert!(bad["role_removals"][0]["error"].is_string(), "{bad}");

    let all = nodes.map(|(n, _)| n);
    same_as_alone(&e.app, &all).await;
    let dir = TempDir::new().unwrap();
    let (st, over) = testing::state_over_socket(Side::Platform, &e.store, dir.path()).await;
    same_as_alone(&testing::both_sides(st), &all).await;
    drop(over);
    e.store.shutdown().await.unwrap();
}

/// The instances that hold a removal are read after the page's records: one placed while the last
/// kind of them, the identities, is read is among the holders of its node's open removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_placed_while_a_page_s_records_are_read_holds_its_removal() {
    let e = env().await;
    for (i, n) in ["a", "b"].into_iter().enumerate() {
        node(&e, n, "active").await;
        identity(&e, n, 2126).await;
        removal(&e, n, 1 + i, false).await;
    }
    let at = Key::new("platform", ["nodeidentities", "a"]).unwrap();
    let (reached, release) = e.store.pause_next_get(at);
    let app = e.app.clone();
    let listing = tokio::spawn(async move { get(&app, NODES).await });
    reached.await.unwrap();
    instance_on(&e, "vm", "b").await;
    release.send(()).unwrap();
    let v = listing.await.unwrap();
    let b = &v["items"][1];
    assert_eq!(b["metadata"]["name"], "b", "{v}");
    let holders = &b["status"]["role_removals"][0]["compute"]["holders"];
    assert_eq!(holders[0]["instance"], "acme/web/vm", "{b}");
    e.store.shutdown().await.unwrap();
}

/// The ends of the paging: no node at all, one node, a page that ends at the last node (an empty
/// page follows it, as for every list), and a token past every node or of a node that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paging_the_nodes_ends_right_at_its_edges() {
    let e = env().await;
    // Records alone, without a node, list nothing.
    all_records(&e, "gone").await;
    assert_eq!(get(&e.app, NODES).await, json!({"items": []}));
    let all = ["a", "a-b", "b", "b0"];
    for (i, n) in all.into_iter().enumerate() {
        node(&e, n, "active").await;
        all_records(&e, n).await;
        same_as_alone(&e.app, &all[..=i]).await;
    }
    let shape = |p: Vec<Vec<Value>>| p.iter().map(Vec::len).collect::<Vec<_>>();
    assert_eq!(shape(pages(&e.app, 3).await), [3, 1]);
    assert_eq!(shape(pages(&e.app, 2).await), [2, 2, 0]);
    let last = get(&e.app, &format!("{NODES}?page_token=b0")).await;
    assert_eq!(last, json!({"items": []}));
    let gone = get(&e.app, &format!("{NODES}?page_token=aa")).await;
    assert_eq!(names(gone["items"].as_array().unwrap()), ["b", "b0"]);
    e.store.shutdown().await.unwrap();
}
