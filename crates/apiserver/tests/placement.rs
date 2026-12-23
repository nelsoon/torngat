//! A node's placement through the API (#167 PR 5; owner's decisions Q256, Q257 a, Q258 a, Q264,
//! Q265 c): `placement` for the node and `role_placement` for `compute` only, set by an
//! administrator through the node update and only with the node's etag; `maintenance` refused;
//! an entry only for a role the node holds, dropped in the write that takes the role away (the
//! one that opens its removal), so a role given back has none.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::node::{Node, NodePhase, Placement, Role};
use torngat_apiserver::testing;
use torngat_members::removal::{self, Removal};
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

const N1: &str = "/v1/platform/nodes/n1";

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

/// A call with the administrator's key, or with none.
async fn call_as(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    admin: bool,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if admin {
        b = b.extension(testing::admin());
    }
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    call_as(app, method, uri, body, true).await
}

fn node_key(node: &str) -> Key {
    Key::new("platform", ["nodes", node]).unwrap()
}

fn removal_key(node: &str) -> Key {
    removal::removal_key(&Name::new(node).unwrap(), Role::Compute).unwrap()
}

/// Node `n1` with `spec`, as the controller makes it.
async fn node(e: &Env, spec: Value) {
    node_in(e, "active", spec).await;
}

/// `n1` in `phase`, with `spec`.
async fn node_in(e: &Env, phase: &str, spec: Value) {
    let record = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid_of("n1")},
        "spec": spec, "status": {"phase": phase}});
    e.store
        .put(
            node_key("n1"),
            serde_json::to_vec(&record).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
}

/// An instance `vm` assigned to `n1`: taking `compute` away then opens a removal.
async fn instance_on_n1(e: &Env) {
    let inst = json!({
        "metadata": {"name": "vm", "scope": {"kind": "project", "org": "acme", "project": "web"},
                     "uid": uuid::Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": uid_of("n1"), "phase": "running"},
    });
    let key = Key::new(
        "compute",
        ["orgs", "acme", "projects", "web", "instances", "vm"],
    )
    .unwrap();
    e.store
        .put(
            key,
            serde_json::to_vec(&inst).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
}

/// The node record of `n1` as stored, and its revision. Checks the invariant of Q264 on it: a
/// stored `role_placement` names only `compute`, and only while the roles hold it.
async fn stored(e: &Env) -> (Node, u64) {
    let v = e.store.get(&node_key("n1")).await.unwrap().unwrap();
    let node: Node = serde_json::from_slice(&v.value).unwrap();
    for role in node.spec.role_placement.keys() {
        assert_eq!(*role, Role::Compute, "{:?}", node.spec);
        assert!(node.spec.roles.contains(role), "{:?}", node.spec);
    }
    (node, v.revision)
}

/// The spec of `n1` as read, changed by `f`, sent back with the etag read, or without it.
async fn update(e: &Env, etag: bool, f: impl FnOnce(&mut Value)) -> (StatusCode, Value) {
    let (_, cur) = call(&e.app, "GET", N1, None).await;
    let mut spec = cur["spec"].clone();
    f(&mut spec);
    let body = if etag {
        json!({"etag": cur["metadata"]["etag"], "spec": spec})
    } else {
        json!({"spec": spec})
    };
    let r = call(&e.app, "PATCH", N1, Some(body)).await;
    stored(e).await;
    r
}

fn refused(r: (StatusCode, Value), status: &str, text: &str) {
    let (s, v) = r;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], status, "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains(text), "{msg}");
}

fn ok(r: (StatusCode, Value)) -> Value {
    assert_eq!(r.0, StatusCode::OK, "{}", r.1);
    r.1
}

/// Set and cleared by an administrator through the node update; `eligible` is not written, for
/// the node nor as an entry; the answer is the node as stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placement_is_set_and_cleared_through_the_node_update() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    let (_, cur) = call(&e.app, "GET", N1, None).await;
    let closed = json!({"etag": cur["metadata"]["etag"],
        "spec": {"roles": ["compute"], "placement": "ineligible"}});
    let (s, _) = call_as(&e.app, "PATCH", N1, Some(closed), false).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(stored(&e).await.0.spec.placement, Placement::Eligible);

    let v = ok(update(&e, true, |s| s["placement"] = json!("ineligible")).await);
    assert_eq!(v["spec"]["placement"], "ineligible", "{v}");
    let v = ok(update(&e, true, |s| {
        s["role_placement"] = json!({"compute": "ineligible"});
    })
    .await);
    assert_eq!(
        v["spec"]["role_placement"],
        json!({"compute": "ineligible"})
    );
    let (n, _) = stored(&e).await;
    assert_eq!(n.spec.placement, Placement::Ineligible);
    assert_eq!(
        n.spec.role_placement,
        [(Role::Compute, Placement::Ineligible)].into()
    );

    // Left out, each stays. Cleared: `eligible`, which is not written, for the node or as an entry.
    ok(update(&e, true, |s| *s = json!({"roles": ["compute"]})).await);
    let (kept, _) = stored(&e).await;
    assert_eq!(kept.spec, n.spec);
    let v = ok(update(&e, true, |s| {
        s["placement"] = json!("eligible");
        s["role_placement"] = json!({"compute": "eligible"});
    })
    .await);
    assert!(v["spec"].get("placement").is_none(), "{v}");
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    let (n, _) = stored(&e).await;
    assert_eq!(n.spec.placement, Placement::Eligible);
    assert!(n.spec.role_placement.is_empty());
    // `eligible` on an open node changes nothing.
    let v = ok(update(&e, true, |s| s["placement"] = json!("eligible")).await);
    assert!(v["spec"].get("placement").is_none(), "{v}");
    assert_eq!(stored(&e).await.0.spec.placement, Placement::Eligible);
    e.store.shutdown().await.unwrap();
}

/// Q277 c: `"placement": "eligible"` given with the etag reopens a closed node; without the etag it
/// is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eligible_given_with_the_etag_reopens_a_node() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"], "placement": "ineligible"})).await;
    let open = |s: &mut Value| s["placement"] = json!("eligible");
    refused(
        update(&e, false, open).await,
        "FAILED_PRECONDITION",
        "leave it out, or send the etag",
    );
    assert_eq!(stored(&e).await.0.spec.placement, Placement::Ineligible);
    let v = ok(update(&e, true, open).await);
    assert!(v["spec"].get("placement").is_none(), "{v}");
    assert_eq!(stored(&e).await.0.spec.placement, Placement::Eligible);
    e.store.shutdown().await.unwrap();
}

/// `eligible` given with the etag clears the entry of `compute`; an empty `"role_placement"` names no
/// entry and changes none (Q508 c, in place of Q277 c).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_is_cleared_by_its_name_only() {
    let e = env().await;
    let closed = json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}});
    node(&e, closed).await;
    let v = ok(update(&e, true, |s| s["role_placement"] = json!({})).await);
    assert_eq!(
        v["spec"]["role_placement"],
        json!({"compute": "ineligible"})
    );
    let clear = json!({"compute": "eligible"});
    let v = ok(update(&e, true, |s| s["role_placement"] = clear).await);
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    let (n, _) = stored(&e).await;
    assert!(n.spec.role_placement.is_empty(), "{:?}", n.spec);
    assert!(n.spec.configured_to_take_instances());
    e.store.shutdown().await.unwrap();
}

/// Q277 c: `"placement": "eligible"` and an empty `"role_placement"` on an open node change
/// nothing, with no etag: nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eligible_on_an_open_node_changes_nothing() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    let (_, before) = stored(&e).await;
    let body =
        json!({"spec": {"roles": ["compute"], "placement": "eligible", "role_placement": {}}});
    let v = ok(call(&e.app, "PATCH", N1, Some(body)).await);
    assert!(v["spec"].get("placement").is_none(), "{v}");
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    let (n, after) = stored(&e).await;
    assert_eq!(after, before);
    assert_eq!(n.spec.placement, Placement::Eligible);
    assert!(n.spec.role_placement.is_empty());
    // Any other word is still read strictly.
    let draining = json!({"spec": {"roles": ["compute"], "placement": "draining"}});
    let (s, v) = call(&e.app, "PATCH", N1, Some(draining)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A change of a placement needs the etag (owner's decision Q257 a). A body without one that
/// leaves the field out keeps it, on a closed node (case 20) and on an open one (case 21). A stale
/// etag is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_changes_only_with_the_etag() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    let (_, first) = call(&e.app, "GET", N1, None).await;
    // Case 21: no etag, no placement on an open node: as before.
    ok(update(&e, false, |s| s["roles"] = json!(["compute", "storage"])).await);
    for set in [
        json!({"roles": ["compute"], "placement": "ineligible"}),
        json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}}),
    ] {
        refused(
            call(&e.app, "PATCH", N1, Some(json!({"spec": set.clone()}))).await,
            "FAILED_PRECONDITION",
            "leave it out, or send the etag",
        );
        // The etag read before the change of roles is stale.
        let stale = json!({"etag": first["metadata"]["etag"], "spec": set});
        let (s, v) = call(&e.app, "PATCH", N1, Some(stale)).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    let (n, _) = stored(&e).await;
    assert_eq!(n.spec.placement, Placement::Eligible);
    assert!(n.spec.role_placement.is_empty());

    // Case 20: closed, a roles-only body without the etag keeps it closed.
    ok(update(&e, true, |s| {
        s["placement"] = json!("ineligible");
        s["role_placement"] = json!({"compute": "ineligible"});
    })
    .await);
    let (before, rev) = stored(&e).await;
    let roles_only = json!({"spec": {"roles": ["compute", "gateway"]}});
    ok(call(&e.app, "PATCH", N1, Some(roles_only)).await);
    let (after, _) = stored(&e).await;
    assert_eq!(
        (after.spec.placement, &after.spec.role_placement),
        (before.spec.placement, &before.spec.role_placement)
    );
    // The spec sent back whole without the etag keeps it closed too.
    ok(update(&e, false, |s| s["roles"] = json!(["compute"])).await);
    let (after, _) = stored(&e).await;
    assert_eq!(
        (after.spec.placement, &after.spec.role_placement),
        (before.spec.placement, &before.spec.role_placement)
    );
    assert!(stored(&e).await.1 > rev);
    e.store.shutdown().await.unwrap();
}

/// `maintenance` is refused in this release, for the node and for the role (Q258 a).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_is_refused_in_this_release() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    let (_, rev) = stored(&e).await;
    refused(
        update(&e, true, |s| s["placement"] = json!("maintenance")).await,
        "INVALID_ARGUMENT",
        "maintenance is not in this release",
    );
    refused(
        update(&e, true, |s| {
            s["role_placement"] = json!({"compute": "maintenance"});
        })
        .await,
        "INVALID_ARGUMENT",
        "maintenance is not in this release",
    );
    assert_eq!(stored(&e).await.1, rev, "nothing written");
    e.store.shutdown().await.unwrap();
}

/// Only `compute` takes a placement in this release (Q265 c, case 27): an entry for any other
/// role is refused, also one the node holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_compute_takes_a_placement() {
    let e = env().await;
    let all = json!([
        "controller",
        "compute",
        "storage",
        "gateway",
        "standby-controller"
    ]);
    node(&e, json!({"roles": all})).await;
    let (_, rev) = stored(&e).await;
    for role in ["controller", "storage", "gateway", "standby-controller"] {
        refused(
            update(&e, true, |s| {
                s["role_placement"] = json!({role: "ineligible"});
            })
            .await,
            "INVALID_ARGUMENT",
            "only compute takes a placement in this release",
        );
    }
    assert_eq!(stored(&e).await.1, rev, "nothing written");
    e.store.shutdown().await.unwrap();
}

/// An entry for a role the node does not hold is refused (Q264, case 26), also when the same
/// update gives the role (case 50: give it, then close it), also when nothing else changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_for_a_role_not_held_is_refused() {
    let e = env().await;
    node(&e, json!({"roles": ["storage"]})).await;
    let (_, rev) = stored(&e).await;
    let closed = json!({"compute": "ineligible"});
    refused(
        update(&e, true, |s| s["role_placement"] = closed.clone()).await,
        "FAILED_PRECONDITION",
        "does not hold compute",
    );
    refused(
        update(&e, true, |s| {
            s["roles"] = json!(["storage", "compute"]);
            s["role_placement"] = closed.clone();
        })
        .await,
        "FAILED_PRECONDITION",
        "does not hold compute",
    );
    assert_eq!(stored(&e).await.1, rev, "nothing written");
    assert_eq!(e.store.get(&removal_key("n1")).await.unwrap(), None);
    // Given, then closed: accepted.
    ok(update(&e, true, |s| s["roles"] = json!(["storage", "compute"])).await);
    ok(update(&e, true, |s| s["role_placement"] = closed.clone()).await);
    e.store.shutdown().await.unwrap();
}

/// Taking `compute` away drops its entry in the same write as the role and the removal it opens:
/// one write, one revision (cases 48, 51). The body may carry the stored entry (as `set-roles`
/// sends the spec back) or leave it out; one that carries a different entry is refused (case 52).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_is_dropped_in_the_write_that_takes_its_role_away() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    instance_on_n1(&e).await;
    // Case 52: closing the role while taking it away.
    refused(
        update(&e, true, |s| {
            s["roles"] = json!([]);
            s["role_placement"] = json!({"compute": "ineligible"});
        })
        .await,
        "INVALID_ARGUMENT",
        "takes compute away",
    );
    assert_eq!(e.store.get(&removal_key("n1")).await.unwrap(), None);

    ok(update(&e, true, |s| {
        s["role_placement"] = json!({"compute": "ineligible"});
    })
    .await);
    // Case 51: the spec sent back whole, with its entry.
    let (_, writes) = e.store.op_counts();
    let v = ok(update(&e, true, |s| s["roles"] = json!([])).await);
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    let (n, node_rev) = stored(&e).await;
    assert_eq!(e.store.op_counts().1 - writes, 1, "one write");
    assert!(n.spec.role_placement.is_empty(), "{:?}", n.spec);
    let r = e.store.get(&removal_key("n1")).await.unwrap().unwrap();
    assert_eq!(r.revision, node_rev, "one revision for both");
    let r = removal::decode_removal(&r.value).unwrap();
    assert_eq!((r.number, r.is_over()), (1, false));
    assert_eq!(v["status"]["role_removals"][0]["role"], "compute", "{v}");
    e.store.shutdown().await.unwrap();
}

/// A role given back has no entry: its earlier `ineligible` went with it (Q264, case 49).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_given_back_has_no_placement() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    instance_on_n1(&e).await;
    ok(update(&e, true, |s| {
        s["role_placement"] = json!({"compute": "ineligible"});
    })
    .await);
    ok(update(&e, true, |s| s["roles"] = json!([])).await);
    let v = ok(update(&e, true, |s| s["roles"] = json!(["compute"])).await);
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    let (n, _) = stored(&e).await;
    assert!(n.spec.role_placement.is_empty());
    assert!(n.spec.configured_to_take_instances());
    e.store.shutdown().await.unwrap();
}

/// The server's drop is not a placement change (case 53): taking `compute` away from a node
/// whose `compute` is `ineligible` needs no etag, as any change of roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_a_role_away_is_not_a_placement_change() {
    let e = env().await;
    node(&e, json!({"roles": ["compute", "storage"]})).await;
    instance_on_n1(&e).await;
    ok(update(&e, true, |s| {
        s["role_placement"] = json!({"compute": "ineligible"});
    })
    .await);
    // With the stored entry in the body, and without it.
    let v = ok(update(&e, false, |s| s["roles"] = json!(["storage"])).await);
    assert!(v["spec"].get("role_placement").is_none(), "{v}");
    assert!(e.store.get(&removal_key("n1")).await.unwrap().is_some());
    e.store.shutdown().await.unwrap();

    let e = env().await;
    node(
        &e,
        json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}}),
    )
    .await;
    ok(call(&e.app, "PATCH", N1, Some(json!({"spec": {"roles": []}}))).await);
    assert!(stored(&e).await.0.spec.role_placement.is_empty());
    e.store.shutdown().await.unwrap();
}

/// On a node still `joining`, taking `compute` away opens no removal and is a plain write: the
/// entry of `compute` is dropped in that one write all the same, whether the body carries it
/// or leaves it out, with no etag.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_is_dropped_when_compute_leaves_a_joining_node() {
    for carried in [false, true] {
        let e = env().await;
        let closed = json!({"compute": "ineligible"});
        node_in(
            &e,
            "joining",
            json!({"roles": ["compute"], "role_placement": closed}),
        )
        .await;
        let (_, before) = stored(&e).await;
        let spec = if carried {
            json!({"roles": [], "role_placement": closed})
        } else {
            json!({"roles": []})
        };
        let (s, v) = call(&e.app, "PATCH", N1, Some(json!({"spec": spec}))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(v["spec"].get("role_placement").is_none(), "{v}");
        let (n, after) = stored(&e).await;
        assert!(n.spec.roles.is_empty(), "{:?}", n.spec);
        assert!(n.spec.role_placement.is_empty(), "{:?}", n.spec);
        assert_eq!(n.status.phase, NodePhase::Joining);
        // One write, and no removal record.
        assert_eq!(after, before + 1, "carried {carried}");
        assert!(e.store.get(&removal_key("n1")).await.unwrap().is_none());
        e.store.shutdown().await.unwrap();
    }
}

/// Role changes never touch the node's own placement (case 54): `compute` taken away and given
/// back, the node stays `ineligible`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_changes_never_touch_the_nodes_placement() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    ok(update(&e, true, |s| s["placement"] = json!("ineligible")).await);
    for roles in [json!([]), json!(["compute"]), json!(["compute", "gateway"])] {
        ok(update(&e, false, |s| s["roles"] = roles.clone()).await);
        let (n, _) = stored(&e).await;
        assert_eq!(n.spec.placement, Placement::Ineligible, "{roles}");
        assert!(!n.spec.configured_to_take_instances());
    }
    e.store.shutdown().await.unwrap();
}

/// The invariant of Q264, after every update of a sequence, accepted or refused: a stored
/// `role_placement` names only `compute`, and only while the stored roles hold it ([`stored`]
/// checks it after each). That a reader ignores an entry for a role not held is
/// `the_effective_state_is_the_stricter_of_node_and_role` in `api`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_role_placement_names_only_compute_held() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    instance_on_n1(&e).await;
    let closed = json!({"compute": "ineligible"});
    let other = json!({"storage": "ineligible"});
    // (with the etag, the spec, accepted)
    let steps = [
        (
            true,
            json!({"roles": ["compute"], "role_placement": closed}),
            true,
        ),
        (
            true,
            json!({"roles": ["storage"], "role_placement": closed}),
            true,
        ),
        (
            true,
            json!({"roles": ["storage"], "role_placement": closed}),
            false,
        ),
        (true, json!({"roles": ["storage", "compute"]}), true),
        (
            true,
            json!({"roles": ["compute"], "role_placement": other}),
            false,
        ),
        (
            true,
            json!({"roles": ["compute"], "role_placement": closed}),
            true,
        ),
        (false, json!({"roles": [], "role_placement": closed}), true),
        (true, json!({"roles": [], "placement": "ineligible"}), true),
    ];
    for (i, (etag, spec, accepted)) in steps.into_iter().enumerate() {
        let (_, cur) = call(&e.app, "GET", N1, None).await;
        let body = if etag {
            json!({"etag": cur["metadata"]["etag"], "spec": spec})
        } else {
            json!({"spec": spec})
        };
        let (s, v) = call(&e.app, "PATCH", N1, Some(body)).await;
        assert_eq!(s == StatusCode::OK, accepted, "step {i}: {v}");
        stored(&e).await;
    }
    let (n, _) = stored(&e).await;
    assert!(n.spec.roles.is_empty() && n.spec.role_placement.is_empty());
    assert_eq!(n.spec.placement, Placement::Ineligible);
    e.store.shutdown().await.unwrap();
}

/// A refused node removal leaves the placement as it was, the node's and the role's (case 31):
/// the deletion puts back what its decommission closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_node_removal_leaves_the_placement() {
    for node_placement in [None, Some("ineligible")] {
        let e = env().await;
        let mut spec = json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}});
        if let Some(p) = node_placement {
            spec["placement"] = json!(p);
        }
        node(&e, spec).await;
        instance_on_n1(&e).await;
        let (before, _) = stored(&e).await;
        refused(
            call(&e.app, "DELETE", N1, None).await,
            "FAILED_PRECONDITION",
            "instances",
        );
        let (after, _) = stored(&e).await;
        assert_eq!(after.spec, before.spec, "{node_placement:?}");
        assert_eq!(after.status.phase, before.status.phase);
        e.store.shutdown().await.unwrap();
    }
}

/// A placement neither opens nor ends a removal of `compute`: closing and opening the node or
/// the role writes no removal record, and changes none that is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placement_neither_starts_nor_ends_a_role_removal() {
    let e = env().await;
    node(&e, json!({"roles": ["compute"]})).await;
    instance_on_n1(&e).await;
    ok(update(&e, true, |s| s["placement"] = json!("ineligible")).await);
    ok(update(&e, true, |s| {
        s["role_placement"] = json!({"compute": "ineligible"});
    })
    .await);
    assert_eq!(e.store.get(&removal_key("n1")).await.unwrap(), None);

    ok(update(&e, true, |s| s["roles"] = json!([])).await);
    let open = e.store.get(&removal_key("n1")).await.unwrap().unwrap();
    for change in ["eligible", "ineligible"] {
        let v = ok(update(&e, true, |s| s["placement"] = json!(change)).await);
        assert_eq!(v["spec"].get("placement").is_none(), change == "eligible");
        let now = e.store.get(&removal_key("n1")).await.unwrap().unwrap();
        assert_eq!(now, open, "{change:?}");
    }
    let r: Removal = removal::decode_removal(&open.value).unwrap();
    assert!(!r.is_over());
    e.store.shutdown().await.unwrap();
}

/// The unique id of test node `node`: its record holds it, and what is placed on it copies it
/// (#181).
fn uid_of(node: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_bytes())
}
