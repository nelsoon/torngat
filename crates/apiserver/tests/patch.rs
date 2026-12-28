//! `PATCH` as a JSON merge patch (#145, R3-7d; owner's decision Q508 c): what is sent changes, the
//! rest stays. The rules of the merge itself are tested beside it (`src/merge/tests.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_apiserver::{router, testing};
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

const N1: &str = "/v1/platform/nodes/n1";
const VM: &str = "/v1/orgs/acme/projects/web/instances/vm";
const DATA: &str = "/v1/orgs/acme/projects/web/volumes/data";
const CORP: &str = "/v1/orgs/acme/identityProviders/corp";
const OPS: &str = "/v1/platform/identityProviders/ops";
const MERGE: &str = "application/merge-patch+json";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

/// The API with a node, and an organization with an instance, a volume and an identity provider,
/// and one of the platform's.
async fn env() -> Env {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let node = json!({
        "metadata": {"name": "n1", "scope": {"kind": "platform"}, "generation": 1,
                     "uid": "00000000-0000-4000-8000-000000000001"},
        "spec": {"roles": ["compute"]},
        "status": {},
    });
    let node = serde_json::to_vec(&node).unwrap();
    let put = store.put(node_key(), node, Precondition::Absent);
    put.await.unwrap();
    let e = Env {
        app: router(testing::state(&store, dir.path())),
        store,
        _dir: dir,
    };
    let web = "/v1/orgs/acme/projects/web";
    let disk = json!({"volume_type": "fast", "size_gib": 10, "delete_protection": true});
    for (uri, spec) in [
        ("/v1/platform/organizations?organization_id=acme", json!({})),
        ("/v1/orgs/acme/projects?project_id=web", json!({})),
        (
            "/v1/platform/storagePools?storage_pool_id=p1",
            json!({"node": "n1", "driver": "lvm", "source": "data"}),
        ),
        (
            "/v1/platform/volumeTypes?volume_type_id=fast",
            json!({"pools": ["p1"]}),
        ),
        (&format!("{web}/volumes?volume_id=data"), disk),
        (
            &format!("{web}/instances?instance_id=vm"),
            json!({"vcpus": 1, "memory_mib": 64, "user_data": "hello"}),
        ),
        (
            "/v1/orgs/acme/identityProviders?identity_provider_id=corp",
            json!({"issuer": "https://idp.example", "audiences": ["one", "two"]}),
        ),
        (
            "/v1/platform/identityProviders?identity_provider_id=ops",
            json!({"issuer": "https://idp.example", "audiences": ["one", "two"]}),
        ),
    ] {
        let body = json!({"spec": spec, "labels": {"env": "dev", "team": "a"}});
        ok(e.send("POST", uri, "application/json", &body).await);
        if uri.ends_with("?organization_id=acme") {
            testing::open_emergency_account(&e.store, "acme").await;
        }
    }
    e
}

fn node_key() -> Key {
    Key::new("platform", ["nodes", "n1"]).unwrap()
}

fn vm_key() -> Key {
    Key::new(
        "compute",
        ["orgs", "acme", "projects", "web", "instances", "vm"],
    )
    .unwrap()
}

impl Env {
    async fn send(&self, method: &str, uri: &str, kind: &str, body: &Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .header("content-type", kind)
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn patch(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        self.send("PATCH", uri, MERGE, &body).await
    }

    async fn get(&self, uri: &str) -> Value {
        ok(self
            .send("GET", uri, "application/json", &Value::Null)
            .await)
    }
}

/// The first request has read the object. One refused before it reads never does.
async fn reached(read: tokio::sync::oneshot::Receiver<()>) {
    let read = tokio::time::timeout(std::time::Duration::from_secs(20), read).await;
    read.expect("the request ended without reading").unwrap();
}

fn ok((s, v): (StatusCode, Value)) -> Value {
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

fn refused((s, v): (StatusCode, Value), status: &str, text: &str) {
    assert_eq!(v["error"]["status"], status, "{s} {v}");
    let said = v["error"]["message"].as_str().unwrap();
    assert!(said.contains(text), "{said}");
}

/// One field sent is one field changed: the rest of the spec, and the labels not named, stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_changes_only_what_it_sends() {
    let e = env().await;
    let before = e.get(VM).await;
    let body = json!({"spec": {"vcpus": 2}, "labels": {"env": null, "tier": "web"}});
    let after = ok(e.patch(VM, body).await);
    let mut want = before["spec"].clone();
    want["vcpus"] = json!(2);
    assert_eq!(after["spec"], want);
    assert_eq!(
        after["metadata"]["labels"],
        json!({"team": "a", "tier": "web"})
    );
    assert_eq!(after["metadata"]["generation"], 2);
    // The other content type takes the same body.
    let body = json!({"spec": {"user_data": null}, "labels": null});
    let after = ok(e.send("PATCH", VM, "application/json", &body).await);
    want.as_object_mut().unwrap().remove("user_data");
    assert_eq!(after["spec"], want);
    assert_eq!(after["metadata"].get("labels"), None, "{after}");
    let (s, _) = e.send("PATCH", VM, "text/plain", &body).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    e.store.shutdown().await.unwrap();
}

/// Refused, and nothing written: a field that the kind does not have, at the top of the spec and in
/// it, and what only the platform sets. The refusal repeats nothing of what was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_with_an_unknown_or_server_set_field_is_refused() {
    let e = env().await;
    for uri in [VM, DATA, CORP, OPS, N1, "/v1/orgs/acme"] {
        let before = e.get(uri).await;
        for spec in [json!({"s3cret": 1}), json!({"s3cret": null})] {
            let answer = e.patch(uri, json!({ "spec": spec })).await;
            assert!(!answer.1.to_string().contains("s3cret"), "{}", answer.1);
            refused(answer, "INVALID_ARGUMENT", "invalid request body");
        }
        for field in ["metadata", "status"] {
            for forged in [json!({"s3cret": 1}), json!(null)] {
                let answer = e.patch(uri, json!({ field: forged })).await;
                assert!(!answer.1.to_string().contains("s3cret"), "{}", answer.1);
                refused(answer, "INVALID_ARGUMENT", "is not what the object has now");
            }
        }
        let uid = &before["metadata"]["uid"];
        let answer = e.patch(uri, json!({ "uid": uid })).await;
        refused(answer, "INVALID_ARGUMENT", "set by the platform");
        assert_eq!(e.get(uri).await, before);
    }
    let disk = json!({"volume_type": "fast", "size_gib": 10, "s3cret": 1});
    let answer = e.patch(VM, json!({"spec": {"boot_disk": disk}})).await;
    refused(answer, "INVALID_ARGUMENT", "invalid request body");
    e.store.shutdown().await.unwrap();
}

/// E15: a patch that changes nothing is answered with the object, and nothing is written, the
/// platform's state key included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_that_changes_nothing_writes_nothing() {
    let e = env().await;
    let state = Key::new("iam", ["platform", "state"]).unwrap();
    let state = async || e.store.get(&state).await.unwrap().unwrap().revision;
    for uri in [VM, DATA, CORP, OPS, N1, "/v1/orgs/acme"] {
        let before = e.get(uri).await;
        let platform = state().await;
        for body in [
            json!({}),
            json!({"spec": {}, "labels": {}}),
            json!({"spec": before["spec"], "etag": before["metadata"]["etag"]}),
            json!({"labels": {"never": null}}),
        ] {
            let after = ok(e.patch(uri, body).await);
            assert_eq!(after["metadata"], before["metadata"], "{uri}");
            assert_eq!(state().await, platform, "{uri}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// E16: a list is replaced whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_in_a_patch_replaces_the_list() {
    let e = env().await;
    let etag = e.get(CORP).await["metadata"]["etag"].take();
    let body = json!({"etag": etag, "spec": {"audiences": ["three"]}});
    let after = ok(e.patch(CORP, body).await);
    assert_eq!(after["spec"]["audiences"], json!(["three"]));
    assert_eq!(after["spec"]["issuer"], "https://idp.example");
    e.store.shutdown().await.unwrap();
}

/// E17: `null` on a field that is never without a value is refused; it does not put the default
/// back, which would enable a provider or take a protection away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_null_never_stands_for_a_default() {
    let e = env().await;
    for (uri, field) in [
        (VM, "vcpus"),
        (DATA, "delete_protection"),
        (CORP, "disabled"),
        (CORP, "audiences"),
        (OPS, "disabled"),
        (OPS, "audiences"),
        (N1, "roles"),
        (N1, "placement"),
    ] {
        let etag = e.get(uri).await["metadata"]["etag"].take();
        let body = json!({"etag": etag, "spec": {field: null}});
        let answer = e.patch(uri, body).await;
        refused(answer, "INVALID_ARGUMENT", "invalid request body");
    }
    e.store.shutdown().await.unwrap();
}

/// E18: a patch with only an etag changes nothing and still checks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_with_only_an_etag_checks_it() {
    let e = env().await;
    for uri in [VM, N1] {
        let stale = e.get(uri).await["metadata"]["etag"].take();
        ok(e.patch(uri, json!({"labels": {"a": "b"}})).await);
        let now = e.get(uri).await["metadata"]["etag"].take();
        ok(e.patch(uri, json!({ "etag": now })).await);
        let (s, v) = e.patch(uri, json!({ "etag": stale })).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// E19: two patches of different fields, the second written between the first's read and its write:
/// both hold, for the instance and for the node (all but its roles needs the etag). With the etag the
/// first is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_patches_of_different_fields_both_hold() {
    let e = env().await;
    for (uri, key, one, two, generation) in [
        (
            VM,
            vm_key(),
            json!({"spec": {"vcpus": 2}, "labels": {"one": "1"}}),
            json!({"spec": {"memory_mib": 128}, "labels": {"two": "2"}}),
            3,
        ),
        (
            N1,
            node_key(),
            json!({"spec": {"roles": ["compute", "storage"]}, "labels": {"one": "1"}}),
            json!({"labels": {"two": "2"}}),
            2,
        ),
    ] {
        let (read, go) = e.store.pause_after_next_get(key.clone());
        let (first, second) = tokio::join!(e.patch(uri, one.clone()), async {
            reached(read).await;
            let second = e.patch(uri, two.clone()).await;
            go.send(()).unwrap();
            second
        });
        let (first, second) = (ok(first), ok(second));
        assert_eq!(first["metadata"]["generation"], generation, "{first}");
        assert_eq!(first["metadata"]["labels"]["one"], "1");
        assert_eq!(first["metadata"]["labels"]["two"], "2");
        if uri == VM {
            assert_eq!(first["spec"]["vcpus"], 2);
            assert_eq!(first["spec"]["memory_mib"], 128);
        } else {
            assert_eq!(first["spec"]["roles"], one["spec"]["roles"]);
        }
        let mut late = one;
        late["etag"] = second["metadata"]["etag"].clone();
        let (s, v) = e.patch(uri, late).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// A list of roles sent without an etag is made only on the roles it first found: on others it would
/// undo the change made meanwhile, here a removal of `compute` opened. A controller taken away:
/// `a_node_is_not_made_a_controller_again_by_an_older_list` (`tests/api.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_roles_never_undoes_another_change_of_them() {
    let e = env().await;
    let (read, go) = e.store.pause_after_next_get(node_key());
    let body = json!({"spec": {"roles": ["compute", "storage"]}, "labels": {"late": "1"}});
    let ((s, v), taken) = tokio::join!(e.patch(N1, body), async {
        reached(read).await;
        let taken = e.patch(N1, json!({"spec": {"roles": []}})).await;
        go.send(()).unwrap();
        ok(taken)
    });
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let now = e.get(N1).await;
    assert_eq!(now["spec"]["roles"], json!([]));
    assert_eq!(now["metadata"], taken["metadata"]);
    let removal = &now["status"]["role_removals"][0]["compute"];
    assert_eq!(removal["number"], 1, "{now}");
    e.store.shutdown().await.unwrap();
}

/// A patch without an etag is checked again on the object as it is at its write: a volume that got
/// more space meanwhile is not made smaller by a size that was larger when it was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_is_checked_on_what_it_is_written_on() {
    let e = env().await;
    let key = ["orgs", "acme", "projects", "web", "volumes", "data"];
    let key = Key::new("storage", key).unwrap();
    let (read, go) = e.store.pause_after_next_get(key.clone());
    let sent = e.patch(DATA, json!({"spec": {"size_gib": 20}}));
    let (answer, ()) = tokio::join!(sent, async {
        reached(read).await;
        let stored = e.store.get(&key).await.unwrap().unwrap().value;
        let mut volume: Value = serde_json::from_slice(&stored).unwrap();
        volume["spec"]["size_gib"] = json!(30);
        volume["status"] = json!({"phase": "placed", "granted_bytes": 30_u64 << 30});
        let volume = serde_json::to_vec(&volume).unwrap();
        let put = e.store.put(key.clone(), volume, Precondition::None);
        put.await.unwrap();
        go.send(()).unwrap();
    });
    refused(answer, "INVALID_ARGUMENT", "cannot get smaller");
    assert_eq!(e.get(DATA).await["spec"]["size_gib"], 30);
    e.store.shutdown().await.unwrap();
}

/// The roles alone keep the node's target version and its placement, with or without the etag;
/// `null` clears the target, with the etag only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_keeps_what_a_patch_leaves_out() {
    let e = env().await;
    let etag = async || e.get(N1).await["metadata"]["etag"].take();
    let spec = json!({"host_version": "2026.1.0", "placement": "ineligible",
                      "role_placement": {"compute": "ineligible"}});
    ok(e.patch(N1, json!({"etag": etag().await, "spec": spec}))
        .await);
    for (roles, with_etag) in [
        (json!(["compute", "storage"]), false),
        (json!(["compute", "gateway"]), true),
    ] {
        let mut body = json!({"spec": {"roles": roles, "role_placement": {}}});
        if with_etag {
            body["etag"] = etag().await;
        }
        ok(e.patch(N1, body).await);
        let now = e.get(N1).await["spec"].take();
        assert_eq!(now["roles"], roles);
        for (field, value) in spec.as_object().unwrap() {
            assert_eq!(&now[field], value, "{now}");
        }
    }
    let clear = json!({"host_version": null});
    let answer = e.patch(N1, json!({ "spec": clear })).await;
    refused(answer, "FAILED_PRECONDITION", "needs the etag");
    let after = ok(e
        .patch(N1, json!({"etag": etag().await, "spec": clear}))
        .await);
    assert_eq!(after["spec"].get("host_version"), None, "{after}");
    let open = json!({"role_placement": {"compute": "eligible"}});
    let after = ok(e
        .patch(N1, json!({"etag": etag().await, "spec": open}))
        .await);
    assert_eq!(after["spec"].get("role_placement"), None, "{after}");
    assert_eq!(after["spec"]["placement"], "ineligible");
    e.store.shutdown().await.unwrap();
}
