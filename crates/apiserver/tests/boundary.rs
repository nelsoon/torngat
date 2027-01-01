//! The API boundary (`docs/SECURITY-NOTES.md`, **apiserver**): what a client may not set is
//! refused at the create and at the update, and every `validate()` runs, for every kind of object with a spec that a client creates
//! or changes; and for the requests that carry no such object.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::access::{CreateEligibilityRequest, CreateSupportRequest};
use torngat_api::constraints::PutConstraintsRequest;
use torngat_api::custom_constraint::{
    CreateCustomConstraintRequest, TestCustomConstraintRequest, UpdateCustomConstraintRequest,
};
use torngat_api::deny::CreateDenyRuleRequest;
use torngat_api::group::CreateGroupRequest;
use torngat_api::iam::{CreateRoleBindingRequest, CreateRoleRequest, Node, UpdateRoleRequest};
use torngat_api::join::{CreateJoinTokenRequest, CreateRenewalTokenRequest};
use torngat_api::settings::{BootSettings, ImageSettings};
use torngat_api::tag::{CreateTagKeyRequest, NewTagValue};
use torngat_api::troubleshoot::TroubleshootPolicyRequest;
use torngat_api::user::CreateUserRequest;
use torngat_api::{Name, compute, identity, image, network, node, storage, suspension, tenancy};
use torngat_apiserver::{routes, testing};
use torngat_iam::Permission;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;

const PROJECT: &str = "/v1/orgs/acme/projects/web";
/// What a forged object says of itself, never a value the server gives.
const FORGED_ID: &str = "00000000-0000-4000-8000-0000000f0f0f";
const FORGED_TIME: &str = "2001-02-03T04:05:06Z";

struct Env {
    app: Router,
    store: Store,
    _formulas: testing::FormulaProgram,
    _dir: TempDir,
}

/// The API on a store that holds the node `n1`, as the controller adds it.
async fn env() -> Env {
    let dir = TempDir::new().unwrap();
    let store = testing::open_store(dir.path()).await;
    let node = json!({
        "metadata": {"name": "n1", "scope": {"kind": "platform"},
                     "uid": "00000000-0000-4000-8000-000000000001"},
        "spec": {"roles": ["compute"]},
        "status": {},
    });
    store
        .put(
            Key::new("platform", ["nodes", "n1"]).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let takes_all = testing::FormulaProgram::takes_all;
    let formulas = testing::FormulaProgram::start(dir.path().join("formulas"), takes_all);
    let mut state = testing::state(&store, dir.path());
    state.formulas = formulas.formulas();
    Env {
        app: testing::both_sides(state),
        store,
        _formulas: formulas,
        _dir: dir,
    }
}

/// What an organization gets before anything that names an identity provider of it: `made` is the address
/// of a create that was answered.
async fn after_the_create(e: &Env, made: &str) {
    if let Some(org) = made.strip_prefix("/v1/platform/organizations?organization_id=") {
        testing::open_super_admin(&e.store, org).await;
    }
}

/// A request as the administrator.
async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let body = body.map_or_else(Body::empty, |v| Body::from(v.to_string()));
    send(app, method, uri, body).await
}

/// [`call`], with its body as it is sent.
async fn send(app: &Router, method: Method, uri: &str, body: Body) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .extension(testing::admin())
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// What the `validate()` of a body says of it; `None` when it passes, or does not even
/// deserialize.
type Refusal = fn(&Value) -> Option<String>;

macro_rules! refusal {
    ($t:ty) => {
        |v| {
            let read = serde_json::from_value::<$t>(v.clone()).ok()?;
            read.validate().err().map(|e| e.to_string())
        }
    };
}

/// One kind of object, with metadata, a spec and a status, that a client creates or changes.
struct Kind {
    /// Its collection, and the query parameter that names a new object. `None`: not created
    /// through the API (a node).
    create: Option<(String, &'static str)>,
    name: &'static str,
    /// The object of that name.
    one: String,
    spec: Value,
    /// The same with what only its `validate()` refuses.
    bad: Value,
    refusal: Refusal,
}

/// Every kind, each after the kinds it names.
fn kinds() -> Vec<Kind> {
    let kind = |collection: String,
                id: &'static str,
                name: &'static str,
                spec: Value,
                (field, value): (&str, Value),
                refusal: Refusal| {
        let mut bad = spec.clone();
        bad[field] = value;
        Kind {
            one: format!("{collection}/{name}"),
            create: (!id.is_empty()).then_some((collection, id)),
            name,
            spec,
            bad,
            refusal,
        }
    };
    let image = json!({"source": {"url": "https://cloud.example/x.qcow2",
                                  "checksum": {"sha256": "a".repeat(64)}},
                       "volume_type": "fast"});
    vec![
        Kind {
            // Created in the platform's collection, read and changed at its own path.
            one: "/v1/orgs/acme".into(),
            ..kind(
                "/v1/platform/organizations".into(),
                "organization_id",
                "acme",
                json!({"display_name": "Acme"}),
                ("description", json!("a\nb")),
                refusal!(tenancy::OrganizationSpec),
            )
        },
        kind(
            "/v1/orgs/acme/folders".into(),
            "folder_id",
            "eng",
            json!({"display_name": "Engineering"}),
            ("description", json!("a\nb")),
            refusal!(tenancy::FolderSpec),
        ),
        kind(
            "/v1/orgs/acme/projects".into(),
            "project_id",
            "web",
            json!({"display_name": "Web"}),
            ("description", json!("a\nb")),
            refusal!(tenancy::ProjectSpec),
        ),
        kind(
            "/v1/orgs/acme/identityProviders".into(),
            "identity_provider_id",
            "corp",
            json!({"issuer": "https://idp.example", "audiences": ["torngat"]}),
            ("issuer", json!("https://idp.example:8443")),
            refusal!(identity::IdentityProviderSpec),
        ),
        kind(
            "/v1/platform/identityProviders".into(),
            "identity_provider_id",
            "corp",
            json!({"issuer": "https://idp.example", "audiences": ["torngat"]}),
            ("issuer", json!("https://idp.example:8443")),
            refusal!(identity::IdentityProviderSpec),
        ),
        kind(
            "/v1/platform/nodes".into(),
            "",
            "n1",
            json!({"roles": ["compute"]}),
            ("peer_address", json!("127.0.0.1:7445")),
            refusal!(node::NodeSpec),
        ),
        kind(
            "/v1/platform/storagePools".into(),
            "storage_pool_id",
            "n1-data",
            json!({"node": "n1", "driver": "lvm", "source": "data"}),
            ("scrub_interval_days", json!(u32::MAX)),
            refusal!(storage::StoragePoolSpec),
        ),
        kind(
            "/v1/platform/volumeTypes".into(),
            "volume_type_id",
            "fast",
            json!({"pools": ["n1-data"]}),
            ("description", json!("a\nb")),
            refusal!(storage::VolumeTypeSpec),
        ),
        kind(
            format!("{PROJECT}/volumes"),
            "volume_id",
            "data",
            json!({"volume_type": "fast", "size_gib": 10}),
            ("size_gib", json!(0)),
            refusal!(storage::VolumeSpec),
        ),
        kind(
            "/v1/platform/images".into(),
            "image_id",
            "debian",
            image.clone(),
            ("description", json!("a\nb")),
            refusal!(image::ImageSpec),
        ),
        kind(
            format!("{PROJECT}/images"),
            "image_id",
            "debian",
            image,
            ("description", json!("a\nb")),
            refusal!(image::ImageSpec),
        ),
        kind(
            "/v1/platform/hostNetworks".into(),
            "host_network_id",
            "n1-prov",
            json!({"node": "n1", "uplink": "eno1", "vlan": 100, "roles": ["provider"],
                   "physnet": "physnet1"}),
            ("mtu", json!(100)),
            refusal!(network::HostNetworkSpec),
        ),
        kind(
            "/v1/platform/providerNetworks".into(),
            "provider_network_id",
            "public",
            json!({"physnet": "physnet1", "tenants": false,
                   "pool": {"scope": "external", "cidr": "203.0.113.0/24",
                            "gateway": "203.0.113.1", "first": "203.0.113.10",
                            "last": "203.0.113.20"}}),
            (
                "dns",
                json!(["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]),
            ),
            refusal!(network::ProviderNetworkSpec),
        ),
        kind(
            format!("{PROJECT}/networks"),
            "network_id",
            "lan",
            json!({"private": {"cidr": "10.0.0.0/24"}}),
            ("private", json!({"cidr": "10.0.0.0/8"})),
            refusal!(network::NetworkSpec),
        ),
        kind(
            format!("{PROJECT}/instances"),
            "instance_id",
            "web",
            json!({"vcpus": 2, "memory_mib": 2048}),
            ("vcpus", json!(0)),
            refusal!(compute::InstanceSpec),
        ),
    ]
}

/// `body` with every server-set part a client could try.
fn forge(mut body: Value) -> Value {
    body["metadata"] = json!({
        "name": "forged", "scope": {"kind": "platform"}, "uid": FORGED_ID, "cell": "forged",
        "labels": {"forged": "yes"}, "generation": 99, "etag": "forged",
        "create_time": FORGED_TIME, "update_time": FORGED_TIME, "delete_time": FORGED_TIME,
    });
    body["status"] = json!({
        "phase": "running", "runtime": "running", "node": "n1", "node_uid": FORGED_ID,
        "message": "forged", "observed_generation": 99, "pending_operation": FORGED_ID,
        "granted_bytes": 99, "formatted": true, "format_started": true, "capacity_bytes": 99,
        "allocations": {"10.0.0.9": FORGED_ID}, "agent_version": "forged",
        "keys_generation": 99, "keys_time": FORGED_TIME,
        "interfaces": [{"network": "forged", "network_uid": FORGED_ID, "ip": "10.0.0.9",
                        "mac": "02:00:00:00:00:09"}],
        "owner": {"instance": FORGED_ID, "delete_with_it": true}, "attached_to": FORGED_ID,
        "fill": {"image": FORGED_ID, "volume": FORGED_ID, "size_bytes": 99},
        "pool": {"name": "forged", "uid": FORGED_ID}, "epoch": 99,
        "grants": [{"node_uid": FORGED_ID, "mode": "writer", "epoch": 99,
                    "for": {"instance": FORGED_ID}}],
        "held": [{"node_uid": FORGED_ID, "mode": "writer", "epoch": 99}],
    });
    for k in [
        "uid",
        "cell",
        "generation",
        "create_time",
        "update_time",
        "delete_time",
    ] {
        body[k] = body["metadata"][k].clone();
    }
    body
}

/// What is stored of the object at `one`, if it is of a tenant: its routes do not show it whole.
async fn stored(e: &Env, one: &str) -> Option<Value> {
    let mut segs: Vec<_> = one.strip_prefix("/v1/orgs/")?.split('/').collect();
    let (keyspace, above) = match segs[..] {
        [_] => ("tenancy", "organizations"),
        [_, "folders" | "projects", _] => ("tenancy", "orgs"),
        [_, "identityProviders", _] => {
            segs[1] = "providers";
            ("iam", "orgs")
        }
        [_, _, _, "instances", _] => ("compute", "orgs"),
        [_, _, _, "volumes", _] => ("storage", "orgs"),
        [_, _, _, "images", _] => ("images", "orgs"),
        [_, _, _, "networks", _] => ("network", "orgs"),
        _ => panic!("{one}: where is it stored?"),
    };
    let key = Key::new(keyspace, [&[above], &segs[..]].concat()).unwrap();
    let v = e.store.get(&key).await.unwrap().unwrap();
    Some(serde_json::from_slice(&v.value).unwrap())
}

/// Every object as read back after its create and after an update, each body passed through
/// `send` first; a tenant's also as it is stored. A write whose body `send` changed is refused,
/// and changes nothing; then it is made as it was.
async fn made(send: fn(Value) -> Value) -> Vec<Value> {
    let e = env().await;
    let mut out = Vec::new();
    for k in kinds() {
        let body = |env: &str| send(json!({"spec": k.spec, "labels": {"env": env}}));
        let mut writes = vec![(Method::PATCH, k.one.clone(), body("dev"))];
        if let Some((collection, id)) = &k.create {
            let uri = format!("{collection}?{id}={}", k.name);
            writes.insert(0, (Method::POST, uri, body("test")));
        }
        for (method, uri, mut body) in writes {
            let honest = json!({"spec": body["spec"], "labels": body["labels"]});
            if body != honest {
                let before = call(&e.app, Method::GET, &k.one, None).await;
                for part in body.as_object().unwrap().keys() {
                    if honest.get(part).is_none() {
                        let mut one = honest.clone();
                        one[part] = body[part].clone();
                        refused(&uri, &call(&e.app, method.clone(), &uri, Some(&one)).await);
                    }
                }
                refused(&uri, &call(&e.app, method.clone(), &uri, Some(&body)).await);
                assert_eq!(call(&e.app, Method::GET, &k.one, None).await, before);
                body = honest;
            }
            let (s, v) = call(&e.app, method, &uri, Some(&body)).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {v}");
            after_the_create(&e, &uri).await;
            let (s, v) = call(&e.app, Method::GET, &k.one, None).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {v}");
            out.push(v);
            out.extend(stored(&e, &k.one).await);
        }
    }
    e.store.shutdown().await.unwrap();
    out
}

/// A client sets an object's labels and spec, nothing else: with the metadata and the status of
/// its own making in the body (and their fields beside them), a create and an update are refused,
/// for every kind, and what is made after is as if they had not been sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_server_sets_is_never_taken_from_a_client() {
    let (honest, forged) = (made(|b| b).await, made(forge).await);
    assert_eq!(honest.len(), forged.len());
    for (mut h, mut f) in honest.into_iter().zip(forged) {
        // What differs from one run to the next: looked at here, then left out of the comparison.
        for (part, field, bad) in [
            ("metadata", "uid", FORGED_ID),
            ("metadata", "etag", "forged"),
            ("metadata", "create_time", FORGED_TIME),
            ("metadata", "update_time", FORGED_TIME),
            ("status", "pending_operation", FORGED_ID),
            ("status", "keys_time", FORGED_TIME),
        ] {
            assert_ne!(f[part][field], json!(bad), "{f}");
            for v in [&mut h, &mut f] {
                if let Some(x) = v[part].get_mut(field) {
                    *x = Value::Null;
                }
            }
        }
        assert_eq!(f, h);
    }
}

/// Whether the request address `uri` is on the route `path`.
fn is_at(uri: &str, path: &str) -> bool {
    let uri = uri.split('?').next().unwrap();
    let (uri, path) = (uri.split('/'), path.split('/'));
    uri.clone().count() == path.clone().count()
        && uri.zip(path).all(|(u, p)| u == p || p.starts_with('{'))
}

/// Where each object in `v` is, as JSON pointers.
fn objects(v: &Value, at: &str) -> Vec<String> {
    let below: Vec<_> = match v {
        Value::Object(fields) => fields.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Value::Array(items) => {
            let items = items.iter().enumerate();
            items.map(|(i, v)| (i.to_string(), v)).collect()
        }
        _ => Vec::new(),
    };
    let own = v.is_object().then(|| at.to_owned());
    let below = below.into_iter();
    let below = below.flat_map(|(k, v)| objects(v, &format!("{at}/{k}")));
    own.into_iter().chain(below).collect()
}

/// A change of the spec that the object at `one` takes; of a network, whose spec never changes, none.
fn change_of(one: &str) -> Value {
    let changes = [
        ("/providerNetworks/", json!({"dns": ["192.0.2.1"]})),
        ("/hostNetworks/", json!({"mtu": 9000})),
        ("/networks/", json!({})),
        ("/identityProviders/", json!({"audiences": ["other"]})),
        ("/nodes/", json!({"placement": "ineligible"})),
        ("/storagePools/", json!({"scrub_interval_days": 7})),
        ("/volumes/", json!({"delete_protection": true})),
        ("/instances/", json!({"vcpus": 1})),
    ];
    let found = changes.into_iter().find(|(part, _)| one.contains(part));
    found.map_or_else(|| json!({"description": "new"}), |(_, change)| change)
}

/// Every kind, each object made with two labels.
async fn filled() -> (Env, Vec<Kind>) {
    let e = env().await;
    for k in kinds() {
        let (method, uri) = match &k.create {
            Some((collection, id)) => (Method::POST, format!("{collection}?{id}={}", k.name)),
            None => (Method::PATCH, k.one.clone()),
        };
        let body = json!({"spec": k.spec, "labels": {"a": "1", "b": "2"}});
        let (s, v) = call(&e.app, method, &uri, Some(&body)).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        after_the_create(&e, &uri).await;
    }
    (e, kinds())
}

/// An object as read, sent back whole with one field of its spec and one label changed, is taken:
/// what only the platform sets is what the object has, and is ignored. So is a part of it, and a
/// `null` for what the object does not show.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_object_sent_back_as_read_is_taken() {
    let (e, kinds) = filled().await;
    for k in kinds {
        let get = async || {
            let (s, v) = call(&e.app, Method::GET, &k.one, None).await;
            assert_eq!(s, StatusCode::OK, "{}: {v}", k.one);
            v
        };
        let read = get().await;
        for part in [
            json!({"metadata": read["metadata"]}),
            json!({"status": read["status"]}),
            json!({"metadata": {"name": read["metadata"]["name"], "delete_time": null}}),
            json!({"metadata": {}}),
        ] {
            let (s, v) = call(&e.app, Method::PATCH, &k.one, Some(&part)).await;
            assert_eq!(s, StatusCode::OK, "{}: {v}", k.one);
            assert_eq!(get().await, read, "nothing was asked for");
        }
        let mut body = read.clone();
        let change = change_of(&k.one);
        for (field, value) in change.as_object().unwrap() {
            assert_ne!(body["spec"][field], *value, "{}", k.one);
            body["spec"][field] = value.clone();
        }
        body["labels"] = json!({"a": "3"});
        // Some changes need it.
        body["etag"] = read["metadata"]["etag"].clone();
        let (s, v) = call(&e.app, Method::PATCH, &k.one, Some(&body)).await;
        assert_eq!(s, StatusCode::OK, "{}: {v}", k.one);
        let now = get().await;
        assert_eq!(now["spec"], body["spec"], "{}", k.one);
        assert_eq!(now["metadata"]["labels"], json!({"a": "3", "b": "2"}));
        assert_eq!(now["metadata"]["uid"], read["metadata"]["uid"]);
    }
    e.store.shutdown().await.unwrap();
}

/// The path of each value in `v` that is no object, or an empty one.
fn values(v: &Value, at: &str) -> Vec<String> {
    match v.as_object().filter(|fields| !fields.is_empty()) {
        Some(fields) => {
            let below = fields.iter().map(|(k, v)| values(v, &format!("{at}/{k}")));
            below.flatten().collect()
        }
        None => vec![at.to_owned()],
    }
}

/// Another value of the same form.
fn other(v: &Value) -> Value {
    match v {
        Value::Null => json!(1),
        Value::Bool(b) => json!(!b),
        Value::Number(n) => json!(n.as_u64().unwrap() + 1),
        Value::String(s) => json!(format!("{s}0")),
        Value::Array(items) => [&items[..], &[json!("s3cret")]].concat().into(),
        Value::Object(_) => json!({"s3cret": 1}),
    }
}

/// Each field of what only the platform sets that is not what the object has refuses the change,
/// for every kind: the answer names it, and says nothing of what was sent or of what is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_only_field_that_differs_is_refused() {
    let (e, kinds) = filled().await;
    for k in kinds {
        let (_, read) = call(&e.app, Method::GET, &k.one, None).await;
        let ask = async |part: Value| {
            let mut body = json!({"labels": {"a": "3"}});
            for (name, value) in part.as_object().unwrap() {
                body[name] = value.clone();
            }
            let answer = call(&e.app, Method::PATCH, &k.one, Some(&body)).await;
            let said = refused(&k.one, &answer);
            assert!(!said.contains("s3cret"), "{said}");
            let (_, after) = call(&e.app, Method::GET, &k.one, None).await;
            assert_eq!(after, read, "{body}");
            said
        };
        let differs = |at: &str| {
            format!(
                "{at} is not what the object has now: remove it, or read the object again (labels \
                 are changed in labels, at the top level)"
            )
        };
        for part in ["metadata", "status"] {
            for at in values(&read[part], "") {
                let mut sent = read[part].clone();
                let field = sent.pointer_mut(&at).unwrap();
                *field = other(field);
                let path = if part == "metadata" && at.starts_with("/labels/") {
                    "metadata.labels".into()
                } else {
                    format!("{part}{}", at.replace('/', "."))
                };
                let said = ask(json!({part: sent})).await;
                assert_eq!(said, differs(&path), "{}", k.one);
            }
            for sent in [
                json!(null),
                json!("s3cret"),
                json!({"s3cret": 1}),
                json!([]),
            ] {
                // A volume type has no status, and shows `null`.
                if sent != read[part] {
                    assert_eq!(ask(json!({part: sent})).await, differs(part));
                }
            }
        }
        // A label taken away or added there is no change of the labels, and is not taken for one.
        for labels in [
            json!({"a": "1"}),
            json!({"a": "1", "b": "2", "s3cret": "3"}),
        ] {
            let said = ask(json!({"metadata": {"labels": labels}})).await;
            assert_eq!(said, differs("metadata.labels"));
        }
        // What a tenant is not shown is refused alike, whether it is right or not.
        if k.one.starts_with("/v1/orgs/") {
            for (part, field, right) in [("metadata", "cell", "c0"), ("status", "node", "n1")] {
                for guess in [right, "s3cret"] {
                    let said = ask(json!({part: {field: guess}})).await;
                    assert_eq!(said, differs(part));
                }
            }
        }
        for uid in [read["metadata"]["uid"].clone(), Value::Null] {
            let said = ask(json!({"uid": uid})).await;
            assert!(said.contains("set by the platform"), "{said}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A change is compared only for who may read the object: each one that a `PATCH` changes is read by
/// a `GET` at its path, whose permission has the same name but for its verb. If there is no such
/// permission, everybody who belongs to what the change is asked on reads it.
#[test]
fn each_changed_object_has_a_permission_to_read_it() {
    let table = routes::table();
    let changes = table
        .routes()
        .iter()
        .filter(|r| r.verb == routes::Verb::Patch);
    let mut found = 0;
    for change in changes {
        let path = change.path;
        let routes::Access::Needs(needs) = change.access else {
            panic!("{path} asks no permission");
        };
        let kind = needs.permission.name().strip_suffix(".update").unwrap();
        let get = Permission::from_name(&format!("{kind}.get"));
        match table.find(&Method::GET, path).unwrap().access {
            routes::Access::Needs(read) => {
                assert_eq!(
                    (Some(read.permission), read.scope),
                    (get, needs.scope),
                    "{path}"
                );
            }
            routes::Access::SignedIn { scope } => {
                assert_eq!((get, scope), (None, Some(needs.scope)), "{path}");
            }
            access => panic!("{path} is read as {access:?}"),
        }
        found += 1;
    }
    assert!(found > 10, "{found}");
}

/// An object that has no metadata and no spec, whose fields are all at the top.
struct Top {
    /// Where it is made, and as what.
    made: (&'static str, Value),
    /// Where it is, `{uid}` for the uid that it got.
    one: &'static str,
    /// What every change of it has.
    with: Value,
    /// Names of fields that only the platform sets.
    read_only: &'static [&'static str],
    /// Names that mean something else in a change than in the object.
    of_the_change: &'static [&'static str],
}

fn flat() -> [Top; 3] {
    let limit = json!({
        "kind": "volume", "on": ["create"], "expression": "resource", "message": "No.",
    });
    let role = json!({
        "title": "Ops", "description": "Nights", "permissions": ["compute.instances.list"],
    });
    let suspension = json!({"organization": "beta", "level": "stopped", "reason": "unpaid"});
    [
        Top {
            made: ("/v1/orgs/acme/roles?role_id=ops", role),
            one: "/v1/orgs/acme/roles/ops",
            with: json!({}),
            read_only: &["name", "uid", "create_time", "update_time"],
            of_the_change: &[],
        },
        Top {
            made: (
                "/v1/orgs/acme/constraints/custom?custom_constraint_id=size",
                limit,
            ),
            one: "/v1/orgs/acme/constraints/custom/size",
            with: json!({}),
            read_only: &["name", "kind", "create_time", "update_time"],
            of_the_change: &[],
        },
        Top {
            made: ("/v1/platform/suspensions", suspension),
            one: "/v1/platform/suspensions/{uid}",
            with: json!({"deletes": "refused", "reason": "x"}),
            read_only: &[
                "organization",
                "uid",
                "object_uid",
                "by",
                "time",
                "instances",
            ],
            of_the_change: &["reason"],
        },
    ]
}

/// Every update route of the table, whatever form its object has: the object as read is taken, and
/// changes nothing. Of an object of [`flat`] each field with another value is either changed or
/// refuses the change; what only the platform sets is refused by its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_update_takes_the_object_as_it_was_read() {
    let (e, kinds) = filled().await;
    // Of its own, so that the suspension is on nothing else here.
    let beta = "/v1/platform/organizations?organization_id=beta";
    let (s, v) = call(&e.app, Method::POST, beta, Some(&json!({"spec": {}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut tops = BTreeMap::new();
    for top in flat() {
        let (uri, body) = &top.made;
        let (s, v) = call(&e.app, Method::POST, uri, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        let one = if top.one.contains("{uid}") {
            top.one.replace("{uid}", v["uid"].as_str().unwrap())
        } else {
            top.one.to_owned()
        };
        tops.insert(one, top);
    }
    // It has a spec and no labels, so it is in neither: what else a change of it refuses is in
    // `an_account_sent_back_as_read_is_taken_and_no_other`.
    let account = "/v1/orgs/acme/serviceAccounts?service_account_id=app";
    let (s, v) = call(&e.app, Method::POST, account, Some(&json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut all: Vec<_> = kinds.iter().map(|k| k.one.as_str()).collect();
    all.push("/v1/orgs/acme/serviceAccounts/app");
    // As a local user: `a_user_sent_back_as_read_is_taken_and_no_other`.
    let user = "/v1/orgs/acme/users?user_id=max";
    let (s, v) = call(&e.app, Method::POST, user, Some(&json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    all.push("/v1/orgs/acme/users/max");
    // As a group of them: `a_group_sent_back_as_read_is_taken_and_no_other`.
    let group = "/v1/orgs/acme/groups?group_id=ops";
    let (s, v) = call(&e.app, Method::POST, group, Some(&json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    all.push("/v1/orgs/acme/groups/ops");
    all.extend(tops.keys().map(String::as_str));
    let table = routes::table();
    for r in table
        .routes()
        .iter()
        .filter(|r| r.verb == routes::Verb::Patch)
    {
        let found = all.iter().find(|one| is_at(one, r.path));
        let one =
            *found.unwrap_or_else(|| panic!("{}: add its object to `kinds` or `flat`", r.path));
        let get = async || {
            let (s, v) = call(&e.app, Method::GET, one, None).await;
            assert_eq!(s, StatusCode::OK, "{one}: {v}");
            v
        };
        let read = get().await;
        let (s, v) = call(&e.app, Method::PATCH, one, Some(&read)).await;
        assert_eq!(s, StatusCode::OK, "{one}: {v}");
        assert_eq!(get().await, read, "{one}: nothing was asked for");
        let Some(top) = tops.get(one) else {
            continue;
        };
        let mut read_only = Vec::new();
        for (field, value) in read.as_object().unwrap() {
            let before = get().await;
            let mut sent = top.with.clone();
            sent[field] = other(value);
            let (s, v) = call(&e.app, Method::PATCH, one, Some(&sent)).await;
            assert!(!v.to_string().contains("s3cret"), "{one}: {v}");
            let after = get().await;
            if s == StatusCode::OK && top.of_the_change.contains(&field.as_str()) {
                assert_eq!(after, before, "{one}: {field} is the change's own");
                continue;
            }
            if s == StatusCode::OK {
                assert_eq!(after[field], sent[field], "{one}: {field} was ignored");
                continue;
            }
            assert_eq!(after, before, "{one}: a refused change of {field}");
            let said = v["error"]["message"].as_str().unwrap();
            if said.starts_with(&format!("{field} is not what the object has now: ")) {
                assert_eq!(s, StatusCode::BAD_REQUEST, "{one}: {v}");
                read_only.push(field.as_str());
            }
        }
        for field in top.read_only {
            assert!(
                read_only.contains(field),
                "{one}: {field} is not one of {read_only:?}"
            );
        }
        for part in [json!({"s3cret": null}), json!({"uid": null}), json!([])] {
            let mut body = part;
            if let (Some(body), Some(with)) = (body.as_object_mut(), top.with.as_object()) {
                body.extend(with.clone());
            }
            let (s, v) = call(&e.app, Method::PATCH, one, Some(&body)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{one}: {body}: {v}");
            assert!(!v.to_string().contains("s3cret"), "{v}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// Every create that takes a body, each after what it names: its address, and a body it takes.
fn creates() -> Vec<(String, Value)> {
    let key = format!("torngatk1-sha256:{}", "a".repeat(64));
    let account_key = format!("torngatk1-sha256:{}", "b".repeat(64));
    let without_a_spec = [
        (
            "/v1/platform/nodeRegistrations?node_registration_id=n9",
            json!({"roles": ["compute"], "labels": {"a": "1"}}),
        ),
        ("/v1/platform/joinTokens", json!({"node": "n9"})),
        (
            "/v1/platform/adminKeys",
            json!({"name": "new", "fingerprint": key}),
        ),
    ];
    let with_a_spec = kinds().into_iter().filter_map(|k| {
        let (collection, id) = k.create?;
        let uri = format!("{collection}?{id}={}", k.name);
        Some((uri, json!({"spec": k.spec, "labels": {"a": "1"}})))
    });
    let ann = json!({"kind": "user", "provider": "corp", "id": "ann"});
    let own = json!({"spec": {"role": "billing", "role_owner": "organization", "principal": ann}});
    let role = json!({
        "title": "Billing", "description": "", "permissions": ["compute.instances.list"],
    });
    let prod = json!({"name": "prod", "description": ""});
    let key = json!({"name": "env", "description": "", "values": [prod]});
    let tag = json!({"key": "env", "value": "prod"});
    let project = json!({"kind": "project", "org": "acme", "project": "web"});
    let rule = json!({"node": project, "spec": {
        "principals": [ann, {"kind": "users"}], "except": [{"kind": "service_accounts"}],
        "permissions": ["storage.volumes.delete"], "sets": ["changes"],
    }});
    let suspension = json!({
        "organization": "acme", "project": "web", "level": "stopped", "deletes": "refused",
        "reason": "unpaid", "note": "ticket 1",
    });
    let access = [
        ("/v1/orgs/acme/denyRules?deny_rule_id=new".into(), rule),
        ("/v1/orgs/acme/roles?role_id=billing".into(), role),
        (
            "/v1/orgs/acme/eligibilities".into(),
            json!({"node": project, "spec": {
                "role": "viewer", "principal": ann, "max_seconds": 3600,
                "approvers": [{"kind": "group", "provider": "corp", "id": "ann"}],
            }}),
        ),
        (
            "/v1/platform/organizations/acme/accessRequests".into(),
            json!({"role": "viewer", "node": project, "reason": "ticket 1"}),
        ),
        ("/v1/orgs/acme/tagKeys".into(), key),
        (
            "/v1/orgs/acme/tagKeys/env/values".into(),
            json!({"name": "test", "description": ""}),
        ),
        ("/v1/orgs/acme/tagBindings".into(), tag.clone()),
        (format!("{PROJECT}/tagBindings"), tag),
        (
            "/v1/orgs/acme/roleBindings".into(),
            json!({"spec": {"role": "viewer", "principal": ann}}),
        ),
        // In the folder of `kinds`, which is made first.
        ("/v1/orgs/acme/folders/eng/roleBindings".into(), own.clone()),
        (format!("{PROJECT}/roleBindings"), own),
        (
            "/v1/orgs/acme/serviceAccounts?service_account_id=bot".into(),
            json!({"spec": {"disabled": false}}),
        ),
        (
            "/v1/orgs/acme/serviceAccounts/bot/keys".into(),
            json!({"name": "ci", "fingerprint": account_key}),
        ),
        (
            "/v1/orgs/acme/users?user_id=ann".into(),
            json!({"spec": {"display_name": "Ann"}, "code_ttl_seconds": 600}),
        ),
        (
            "/v1/orgs/acme/groups?group_id=ops".into(),
            json!({"spec": {"display_name": "Operations"}}),
        ),
        ("/v1/platform/suspensions".into(), suspension),
    ];
    let without_a_spec = without_a_spec.map(|(uri, body)| (uri.to_owned(), body));
    let others = without_a_spec.into_iter().chain(with_a_spec);
    others.chain(access).collect()
}

/// A route that makes an object asks for a permission to create: each is in [`creates`].
#[test]
fn the_creates_checked_are_every_create() {
    let table = routes::table();
    let creates = creates();
    let mut found = 0;
    for r in table.routes() {
        let routes::Access::Needs(needs) = r.access else {
            continue;
        };
        if r.verb == routes::Verb::Post && needs.permission.name().ends_with(".create") {
            let checked = creates.iter().any(|(uri, _)| is_at(uri, r.path));
            assert!(
                checked,
                "{} makes an object and is not in `creates`",
                r.path
            );
            found += 1;
        }
    }
    assert_eq!(found, creates.len());
}

/// What only the server sets, by the names it has in an object as read: refused by name.
const SERVER_SET: [&str; 4] = ["metadata", "status", "etag", "uid"];
/// What it sets in an object's metadata: no field at the top of a body.
const IN_METADATA: [&str; 5] = [
    "cell",
    "generation",
    "create_time",
    "update_time",
    "delete_time",
];

/// A create with a field that the kind does not have, or with a name twice, in any object of its
/// body, or with what only the server sets, is refused with a fixed message, for every kind, and
/// makes nothing: its collection reads the same after. The same request without it makes the
/// object, which the collection shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_with_an_unknown_field_or_a_name_twice_makes_nothing() {
    const SAID: &str = "invalid request body: it is not the JSON this request takes (what was \
                        sent is not repeated)";
    let e = env().await;
    for (uri, good) in creates() {
        let collection = uri.split('?').next().unwrap();
        // A tag key's values are read with it, and a service account's keys.
        let within = ["/values", "/keys"];
        let whose = within.iter().find_map(|w| collection.strip_suffix(w));
        let collection = whose.unwrap_or(collection);
        let list = async || {
            let (s, v) = call(&e.app, Method::GET, collection, None).await;
            assert_eq!(s, StatusCode::OK, "{collection}: {v}");
            v
        };
        let before = list().await;
        let text = good.to_string();
        let mut bad = Vec::new();
        for at in objects(&good, "") {
            let object = good.pointer(&at).unwrap();
            let part = object.to_string();
            for (field, v) in object.as_object().unwrap() {
                let twice = format!(r#"{{"{field}":{v},{}"#, &part[1..]);
                bad.push(text.replacen(&part, &twice, 1));
            }
            // Any name is a label's.
            if at != "/labels" {
                let mut body = good.clone();
                body.pointer_mut(&at).unwrap()["unheard_of"] = json!(1);
                bad.push(body.to_string());
            }
        }
        for body in bad {
            let answer = send(&e.app, Method::POST, &uri, Body::from(body.clone())).await;
            assert_eq!(refused(&body, &answer), SAID, "{uri}: {body}");
        }
        for name in SERVER_SET.into_iter().chain(IN_METADATA) {
            let said = if SERVER_SET.contains(&name) {
                format!(
                    "{name} is set by the platform: remove it from what you send (an object's \
                     labels go in labels, at the top level)"
                )
            } else {
                SAID.into()
            };
            for value in [json!(FORGED_ID), json!({"labels": {"a": "1"}}), Value::Null] {
                let mut body = good.clone();
                body[name] = value;
                let answer = call(&e.app, Method::POST, &uri, Some(&body)).await;
                assert_eq!(refused(name, &answer), said, "{uri}: {body}");
            }
        }
        assert_eq!(list().await, before, "{uri}");
        let (s, v) = call(&e.app, Method::POST, &uri, Some(&good)).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
        after_the_create(&e, &uri).await;
        assert_ne!(list().await, before, "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// The message of a request refused as invalid.
fn refused(what: &str, (s, v): &(StatusCode, Value)) -> String {
    assert_eq!(*s, StatusCode::BAD_REQUEST, "{what}: {v}");
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{what}: {v}");
    v["error"]["message"].as_str().unwrap().to_owned()
}

/// Every route of the table, whatever it does: a parameter that it does not take, and one twice, are
/// refused before anything is done. The answer names the parameter and never says its value, nor a
/// name that is no parameter's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_route_refuses_a_parameter_it_does_not_take_and_one_twice() {
    let e = env().await;
    // An operation is looked for before its query is.
    for uri in [
        "/v1/platform/organizations?organization_id=acme",
        "/v1/orgs/acme/projects?project_id=web",
    ] {
        let (s, v) = call(&e.app, Method::POST, uri, Some(&json!({"spec": {}}))).await;
        assert_eq!(s, StatusCode::OK, "{uri}: {v}");
    }
    let uri = format!("{PROJECT}/instances?instance_id=vm");
    let vm = json!({"spec": {"vcpus": 1, "memory_mib": 512}});
    let (s, operation) = call(&e.app, Method::POST, &uri, Some(&vm)).await;
    assert_eq!(s, StatusCode::OK, "{operation}");
    let operation = operation["id"].as_str().unwrap();
    let names = [("{org}", "acme"), ("{project}", "web"), ("{id}", operation)];
    let mut reading = 0;
    for r in routes::table().routes() {
        let at = names.iter().fold(r.path.to_owned(), |at, (param, name)| {
            at.replace(param, name)
        });
        let at: Vec<_> = at.split('/').collect();
        let at: Vec<_> = at
            .iter()
            .map(|s| if s.starts_with('{') { "x1" } else { s })
            .collect();
        let at = at.join("/");
        let ask = async |query: String| {
            let answer = call(&e.app, r.verb.method(), &format!("{at}?{query}"), None).await;
            let said = refused(&format!("{:?} {at}?{query}", r.verb), &answer);
            assert!(!said.contains("s3cret"), "{said}");
            said
        };
        let unknown = "invalid query: this request does not take the parameter request_idd";
        assert_eq!(ask("request_idd=s3cret".into()).await, unknown);
        let also = r
            .query
            .iter()
            .map(|name| format!("{name}=s3cret&"))
            .collect::<String>();
        assert_eq!(ask(format!("{also}request_idd=s3cret")).await, unknown);
        for no_name in [
            "s3cret",
            "=s3cret",
            "S3cret=1",
            "%FF=s3cret",
            "a%20s3cret=1",
        ] {
            let said = ask(no_name.into()).await;
            assert_eq!(
                said,
                "invalid query: this request does not take one of its parameters"
            );
        }
        for name in r.query {
            let said = ask(format!("{name}=s3cret&{name}=s3cret")).await;
            assert_eq!(
                said,
                format!("invalid query: it has the parameter {name} twice")
            );
        }
        reading += usize::from(!r.query.is_empty());
    }
    assert!(reading > 40, "{reading} routes read a query");
    // What it costs to ignore one: a create taken for one that is safe to send again.
    let lan = json!({"spec": {"ipv4_cidr": "10.0.0.0/24"}});
    let id = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
    for (collection, query, body) in [
        ("networks", format!("network_id=lan&request_id={id}"), lan),
        (
            "instances",
            format!("instance_id=other&request_idd={id}"),
            vm,
        ),
    ] {
        let list = format!("{PROJECT}/{collection}");
        let before = call(&e.app, Method::GET, &list, None).await;
        let made = call(
            &e.app,
            Method::POST,
            &format!("{list}?{query}"),
            Some(&body),
        )
        .await;
        refused(&query, &made);
        assert_eq!(call(&e.app, Method::GET, &list, None).await, before);
    }
    e.store.shutdown().await.unwrap();
}

/// Every route that answers a list takes the parameters of its pages: whoever reads one page by page,
/// as our own client does, is not refused. And no query type refuses the two parameters that every
/// route takes.
#[test]
fn every_list_is_read_by_the_page_and_every_query_with_the_read_parameters() {
    let table = routes::table();
    let lists: std::collections::BTreeSet<_> = (table.calls().iter())
        .filter(|c| c.shape.answer.contains("torngat_api::view::List<"))
        .map(|c| (c.verb.method().to_string(), c.path))
        .collect();
    let lists = |r: &&routes::Route| lists.contains(&(r.verb.method().to_string(), r.path));
    let without: Vec<_> = (table.routes().iter())
        .filter(lists)
        .filter(|r| {
            !["page_size", "page_token"]
                .iter()
                .all(|p| r.query.contains(p))
        })
        .map(|r| r.path)
        .collect();
    assert_eq!(without, [""; 0], "lists that are not read by the page");
    let lists = table.routes().iter().filter(lists).count();
    assert!(lists > 30, "{lists} lists");
    let closed = table.routes().iter().filter(|r| r.refuses_others);
    let closed: Vec<_> = closed.map(|r| (r.verb, r.path)).collect();
    assert!(closed.is_empty(), "they refuse consistency: {closed:?}");
}

/// The parameters that a route takes are read from its handler: known answers of some.
#[test]
fn the_parameters_of_some_routes_known_answer() {
    let table = routes::table();
    let network = "/v1/orgs/{org}/projects/{project}/networks";
    let one = format!("{network}/{{network}}");
    for (method, path, takes) in [
        (Method::GET, network, &["page_size", "page_token"][..]),
        (Method::POST, network, &["network_id"]),
        (Method::GET, &one, &[]),
        (Method::PATCH, &one, &[]),
        (Method::DELETE, &one, &["etag"]),
        (
            Method::DELETE,
            "/v1/orgs/{org}/projects/{project}",
            &["uid", "etag"],
        ),
        (Method::GET, "/v1/version", &[]),
        (Method::POST, "/v1/platform/nodes/{node}", &[]),
    ] {
        assert_eq!(
            table.find(&method, path).unwrap().query,
            takes,
            "{method} {path}"
        );
    }
}

/// A spec that deserializes and that its `validate()` refuses, and labels the metadata's refuses,
/// are refused at the create and at the update, for every kind, and nothing is written. (A
/// network's update is refused because its spec never changes.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_validate_runs_at_the_create_and_at_the_update() {
    let e = env().await;
    let bad_labels = json!({"Bad Key": "v"});
    for k in kinds() {
        let why = (k.refusal)(&k.bad).expect("it deserializes, and only validate() refuses it");
        assert_eq!((k.refusal)(&k.spec), None, "{}", k.one);
        if let Some((collection, id)) = &k.create {
            let uri = format!("{collection}?{id}={}", k.name);
            let create = async |b: Value| call(&e.app, Method::POST, &uri, Some(&b)).await;
            let said = refused(&uri, &create(json!({"spec": k.bad})).await);
            assert!(said.contains(&why), "{uri}: {said:?}, not {why:?}");
            refused(
                &uri,
                &create(json!({"spec": k.spec, "labels": bad_labels})).await,
            );
            let (s, v) = call(&e.app, Method::GET, &k.one, None).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
            let (s, v) = create(json!({"spec": k.spec})).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {v}");
            after_the_create(&e, &uri).await;
        }
        let before = call(&e.app, Method::GET, &k.one, None).await;
        assert_eq!(before.0, StatusCode::OK, "{}: {}", k.one, before.1);
        let update = async |b: Value| call(&e.app, Method::PATCH, &k.one, Some(&b)).await;
        let said = refused(&k.one, &update(json!({"spec": k.bad})).await);
        // A network's spec never changes: any other one is refused for that, `validate()` not run.
        let why = if k.one == format!("{PROJECT}/networks/lan") {
            network::NetworkError::Immutable.to_string()
        } else {
            why
        };
        assert!(said.contains(&why), "{}: {said:?}, not {why:?}", k.one);
        refused(&k.one, &update(json!({"labels": bad_labels})).await);
        let after = call(&e.app, Method::GET, &k.one, None).await;
        assert_eq!(after, before, "a refused update changed it");
    }
    // The scope and the names, checked as they are parsed.
    let body = json!({"spec": {"vcpus": 2, "memory_mib": 2048}});
    for uri in [
        "/v1/orgs/Acme/projects/web/instances?instance_id=x",
        "/v1/orgs/acme/projects/we_b/instances?instance_id=x",
        "/v1/orgs/acme/projects/web/instances?instance_id=X",
    ] {
        refused(uri, &call(&e.app, Method::POST, uri, Some(&body)).await);
    }
    e.store.shutdown().await.unwrap();
}

/// The bodies that are no object's: each refused with what its `validate()` says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_validate_runs_on_the_other_requests() {
    let e = env().await;
    // On the node that the path names, which `validate_on` is given.
    let given: Refusal = |body| {
        let asked: CreateRoleBindingRequest = serde_json::from_value(body.clone()).unwrap();
        let org = Name::new("acme").unwrap();
        let refused = asked.validate_on(&Node::Organization { org });
        refused.err().map(|e| e.to_string())
    };
    let limits: Refusal = |body| {
        let asked: PutConstraintsRequest = serde_json::from_value(body.clone()).unwrap();
        asked.spec.validate().err().map(|e| e.to_string())
    };
    let group: Refusal = |body| {
        let asked: CreateGroupRequest = serde_json::from_value(body.clone()).unwrap();
        asked.spec.validate().err().map(|e| e.to_string())
    };
    let cases: [(Method, &str, Value, Refusal); 26] = [
        (
            Method::POST,
            "/v1/orgs/acme/users?user_id=ann",
            json!({"spec": {"display_name": "a\nb"}}),
            refusal!(CreateUserRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/groups?group_id=ops",
            json!({"spec": {"display_name": "a\nb"}}),
            group,
        ),
        (
            Method::POST,
            "/v1/orgs/acme/constraints/custom?custom_constraint_id=size",
            json!({"kind": "instance", "on": ["create"], "expression": "(", "message": "No."}),
            |body| {
                let asked: CreateCustomConstraintRequest =
                    serde_json::from_value(body.clone()).unwrap();
                let refused = asked.named(Name::new("size").unwrap()).validate();
                refused.err().map(|e| e.to_string())
            },
        ),
        (
            Method::PATCH,
            "/v1/orgs/acme/constraints/custom/size",
            json!({"message": " "}),
            refusal!(UpdateCustomConstraintRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/constraints/custom:test",
            json!({"expression": "true"}),
            refusal!(TestCustomConstraintRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/policy:troubleshoot",
            json!({
                "principal": {"kind": "group", "provider": "corp", "id": "ops"},
                "permission": "iam.policy.get", "node": {"kind": "organization", "org": "acme"},
            }),
            |body| {
                let asked: TroubleshootPolicyRequest =
                    serde_json::from_value(body.clone()).unwrap();
                let refused = asked.validate_in(&Name::new("acme").unwrap());
                refused.err().map(|e| e.to_string())
            },
        ),
        (
            Method::POST,
            "/v1/orgs/acme/tagKeys",
            json!({"name": "env", "values": [{"name": "a"}, {"name": "a"}]}),
            refusal!(CreateTagKeyRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/tagKeys/env/values",
            json!({"name": "prod", "description": "a\nb"}),
            refusal!(NewTagValue),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/roles?role_id=ops",
            json!({"permissions": []}),
            refusal!(CreateRoleRequest),
        ),
        (
            Method::PATCH,
            "/v1/orgs/acme/roles/ops",
            json!({"permissions": []}),
            refusal!(UpdateRoleRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/denyRules?deny_rule_id=new",
            json!({"node": {"kind": "organization", "org": "acme"}, "spec": {"principals": []}}),
            refusal!(CreateDenyRuleRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/eligibilities",
            json!({"node": {"kind": "organization", "org": "acme"}, "spec": {
                "role": "viewer", "max_seconds": 3600, "approvers": [],
                "principal": {"kind": "user", "provider": "corp", "id": "ann"},
            }}),
            refusal!(CreateEligibilityRequest),
        ),
        (
            Method::POST,
            "/v1/platform/organizations/acme/accessRequests",
            json!({"reason": " "}),
            refusal!(CreateSupportRequest),
        ),
        (
            Method::POST,
            "/v1/orgs/acme/roleBindings",
            json!({"spec": {"role": "platform.viewer",
                            "principal": {"kind": "user", "provider": "corp", "id": "ann"}}}),
            given,
        ),
        (
            Method::POST,
            "/v1/platform/joinTokens",
            json!({"ttl_seconds": 1}),
            refusal!(CreateJoinTokenRequest),
        ),
        (
            Method::POST,
            "/v1/platform/nodes/n1:renewalToken",
            json!({"ttl_seconds": 1}),
            refusal!(CreateRenewalTokenRequest),
        ),
        (
            Method::POST,
            "/v1/platform/nodes/n1:forceRemoveRole",
            json!({"role": "compute", "number": 0}),
            refusal!(node::ForceRemoveRole),
        ),
        (
            Method::POST,
            "/v1/platform/nodes/n1:cancelForceRemoveRole",
            json!({"role": "compute", "number": 0}),
            refusal!(node::CancelForceRemoveRole),
        ),
        (
            Method::POST,
            "/v1/platform/members/n1:remove",
            json!({"member": 0}),
            refusal!(node::RemoveMember),
        ),
        (
            Method::POST,
            "/v1/platform/suspensions",
            json!({"organization": "acme", "level": "stopped", "reason": " "}),
            refusal!(suspension::NewSuspension),
        ),
        (
            Method::PATCH,
            "/v1/platform/suspensions/x",
            json!({"deletes": "allowed", "reason": " "}),
            refusal!(suspension::ChangeSuspension),
        ),
        (
            Method::POST,
            "/v1/platform/suspensions/x:resume",
            json!({"reason": ""}),
            refusal!(suspension::ResumeRequest),
        ),
        (
            Method::POST,
            "/v1/platform/suspensions:resume",
            json!({"organization": "acme", "reason": ""}),
            refusal!(suspension::ResumeSuspensionOf),
        ),
        (
            Method::PUT,
            "/v1/platform/settings/boot",
            json!({"required": false, "pk": ["ab"], "kek": [], "db": [], "boot": []}),
            refusal!(BootSettings),
        ),
        (
            Method::PUT,
            "/v1/orgs/acme/constraints",
            json!({"spec": {"compute": {"max_instance": {"vcpus": 0}}}, "etag": "0"}),
            limits,
        ),
        (
            Method::PUT,
            "/v1/platform/settings/images",
            json!({"max_image_gib": 0}),
            refusal!(ImageSettings),
        ),
    ];
    for (method, uri, body, refusal) in cases {
        let why = refusal(&body).expect("it deserializes, and only validate() refuses it");
        let said = refused(uri, &call(&e.app, method, uri, Some(&body)).await);
        assert!(said.contains(&why), "{uri}: {said:?}, not {why:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// The change of a suspension: the one `PATCH` of no object with metadata, a spec and a status.
const SUSPENSION: &str = "/v1/platform/suspensions/{id}";

/// The kinds above are all of them: every route that changes an object (`PATCH`), and every
/// collection a client creates one in. Not among them, as they take no object with metadata, a spec
/// and a status: node registrations, administrator keys, join tokens, role bindings, custom roles, deny
/// rules, custom constraints, tag keys, tags, suspensions, service accounts (`load/tests/accounts.rs`), the settings (`PUT`) and the exchange of a token for a session, whose
/// body is a client's name; those with a `validate()` are in
/// [`every_validate_runs_on_the_other_requests`].
#[test]
fn the_kinds_checked_are_every_kind_a_client_writes() {
    let kinds = kinds();
    let checked = |path: &str| {
        let is = |uri: &str| is_at(uri, path);
        kinds
            .iter()
            .any(|k| is(&k.one) || k.create.as_ref().is_some_and(|(c, _)| is(c)))
    };
    let table = routes::table();
    let written: Vec<&str> = table
        .routes()
        .iter()
        .filter(|r| r.access != routes::Access::Exchange)
        // Nothing with metadata either: a passkey's answer, and the name of one to remove.
        .filter(|r| r.access != routes::Access::Stranger)
        .filter(|r| r.path != "/v1/orgs/{org}/superAdmin:removePasskey")
        .filter(|r| {
            r.verb == routes::Verb::Patch
                || (r.verb == routes::Verb::Post && r.group == routes::Group::Writes)
        })
        .map(|r| r.path)
        .filter(|path| *path != SUSPENSION)
        .collect();
    assert!(written.len() > 15, "{written:?}");
    for path in written {
        if matches!(
            path,
            "/v1/orgs/{org}/roleBindings"
                | "/v1/orgs/{org}/folders/{folder}/roleBindings"
                | "/v1/orgs/{org}/projects/{project}/roleBindings"
                | "/v1/orgs/{org}/roles"
                | "/v1/orgs/{org}/roles/{role}"
                | "/v1/orgs/{org}/denyRules"
                | "/v1/orgs/{org}/eligibilities"
                | "/v1/orgs/{org}/accessRequests"
                | "/v1/orgs/{org}/accessRequests/{request}"
                | "/v1/platform/organizations/{org}/accessRequests"
                | "/v1/platform/organizations/{org}/accessRequests/{request}"
                | "/v1/orgs/{org}/constraints/custom"
                | "/v1/orgs/{org}/constraints/custom/{constraint}"
                | "/v1/orgs/{org}/constraints/custom:test"
                | "/v1/orgs/{org}/tagKeys"
                | "/v1/orgs/{org}/tagKeys/{key}/values"
                | "/v1/orgs/{org}/tagBindings"
                | "/v1/orgs/{org}/projects/{project}/tagBindings"
                // A display name, and the custom methods of a user: `load/tests/tokens/users.rs`.
                | "/v1/orgs/{org}/users"
                | "/v1/orgs/{org}/users/{user}"
                // The same of a group: `load/tests/tokens/groups.rs`.
                | "/v1/orgs/{org}/groups"
                | "/v1/orgs/{org}/groups/{group}"
                | "/v1/orgs/{org}/serviceAccounts"
                | "/v1/orgs/{org}/serviceAccounts/{account}"
                | "/v1/orgs/{org}/serviceAccounts/{account}/keys"
                // An etag alone, for `:newExternalId`: `load/tests/allowed.rs`.
                | "/v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}"
                // A reference: `a_trust_is_asked_whole_and_of_the_account_as_read`.
                | "/v1/orgs/{org}/serviceAccounts/{account}/trusts/{other}/{trusted}"
                // The name of an organization: `who_may_not_switch_is_told_one_thing`.
                | "/v1/orgs/{org}/sessions:switch"
                | "/v1/orgs/{org}/sessions:impersonate"
        ) {
            continue;
        }
        assert!(
            checked(path),
            "{path} is written by clients and not in `kinds`"
        );
    }
}

/// The lines of `text` but those of its test modules: from a `mod` marked `#[cfg(test)]` to the `}`
/// at column 0 that closes it (a comment may follow), under rustfmt. A test item of another form is
/// kept, so that no code is ever left out with it.
fn without_test_modules(text: &str) -> Vec<&str> {
    let (mut kept, mut marked, mut skipped) = (Vec::new(), false, false);
    for line in text.lines() {
        if skipped {
            skipped = line != "}" && !line.starts_with("} //");
            continue;
        }
        let module = line.starts_with("mod ") || line.starts_with("pub(crate) mod ");
        skipped = marked && module && line.ends_with('{');
        if !skipped {
            kept.push(line);
        }
        marked = line == "#[cfg(test)]";
    }
    kept
}

#[test]
fn the_scan_leaves_out_test_modules_only() {
    let text = "a\n#[cfg(test)]\nmod testdisk;\nb {\n    #[cfg(test)]\n    c: D,\n}\n\
                #[cfg(test)]\nmod tests {\n    fn t() {\n    }\n}\ne\n\
                #[cfg(test)]\nmod more {\n    f\n} // mod more\ng\n";
    let kept: Vec<&str> = without_test_modules(text)
        .into_iter()
        .map(str::trim)
        .collect();
    let mark = "#[cfg(test)]";
    let want = [
        "a",
        mark,
        "mod testdisk;",
        "b {",
        mark,
        "c: D,",
        "}",
        mark,
        "e",
        mark,
        "g",
    ];
    assert_eq!(kept, want);
}

/// A source check: the router is served over TLS streams alone. In the code of every crate it is
/// mounted only by the API crate's three serving functions, which take nothing but TLS streams, and
/// HTTP is served by three lines: theirs, and two that are not the API's: the node's metadata
/// service, and the CLI's `torngat login`, which takes one answer of a browser on this machine's
/// loopback (RFC 8252, 7.3; its own limits: `the_listener_is_on_loopback_alone_and_closes_after_its_one_answer`).
#[test]
fn the_api_is_served_only_over_tls() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let mut mounts = Vec::new();
    let mut servers = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(crates)
        .unwrap()
        .map(|c| c.unwrap().path().join("src"))
        .filter(|d| d.is_dir())
        .collect();
    assert!(dirs.len() > 10, "{dirs:?}");
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                // A module's own tests may call the router directly.
                if path.file_name().is_some_and(|n| n != "tests") {
                    dirs.push(path);
                }
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let file = path.strip_prefix(crates).unwrap().display().to_string();
            for line in without_test_modules(&text).into_iter().map(str::trim) {
                let has = |what: &str| line.contains(what) && !line.starts_with("//");
                let mounted = ["router(", "router_with(", "router_for("]
                    .into_iter()
                    .any(has);
                let made = line.contains("fn router") || line.contains("fn customers_router(");
                if mounted && !made {
                    mounts.push(format!("{file}: {line}"));
                }
                if has("serve_connection") || has("axum::serve") {
                    servers.push(format!("{file}: {line}"));
                }
            }
        }
    }
    mounts.sort();
    assert_eq!(
        mounts,
        [
            // The customers' listeners' on the network.
            "apiserver/src/lib.rs: let app = customers_router(state, keys);",
            // Of both sides, for tests alone (`cfg`).
            "apiserver/src/lib.rs: router_for(None, state, evaluator)",
            // Any other listener's: one side.
            "apiserver/src/lib.rs: router_for(Some(side), state, Arc::new(Roles::default()))",
            "apiserver/src/lib.rs: router_with(state, Arc::new(Roles::default()))",
            // For tests alone: the module is built only with the `test-util` feature.
            "apiserver/src/testing.rs: crate::router_for(Some(side), state, Arc::new(torngat_iam::Roles::default()))",
            // No part of the API: the web interface's pages (#558).
            "torngatd/src/web.rs: let served = serve_pages_until(conns, files.router(), over, STOP_GRACE);",
        ]
    );
    servers.sort();
    assert_eq!(
        servers,
        [
            "agent/src/metadata.rs: .serve_connection(hyper_util::rt::TokioIo::new(stream), service);",
            "apiserver/src/lib.rs: .serve_connection(",
            "cli/src/login.rs: .serve_connection(TokioIo::new(tcp), service);",
        ]
    );
    let lib = std::fs::read_to_string(crates.join("apiserver/src/lib.rs")).unwrap();
    // Two of the serving functions mount the side they are told, the third the customers', and no
    // build but a test's has both on one router.
    assert_eq!(
        lib.matches("serve_app(incoming, side_of(side, state), ")
            .count(),
        2
    );
    for f in ["pub fn router(", "pub(crate) fn router_with("] {
        let gated = format!("#[cfg(any(test, feature = \"test-util\"))]\n{f}");
        assert!(lib.contains(&gated), "{f}");
    }
    // The customers' router is mounted by that one function alone, on the listener it is told.
    let customers = "serve_app(incoming, customers.0, listener, ";
    assert_eq!(lib.matches(customers).count(), 1);
    assert_eq!(lib.matches("customers.0").count(), 1);
    for f in [
        "serve_tls",
        "serve_tls_until",
        "serve_customers_until",
        "serve_pages_until",
        "serve_app",
    ] {
        let from = lib.find(&format!("async fn {f}<S>(")).expect(f);
        let head = &lib[from..from + lib[from..].find("\n{").unwrap()];
        let takes = "S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>";
        assert!(head.contains(takes), "{head}");
    }
}
