//! What the operator reads of the organizations' quotas (#145): what each holds, counted from the
//! records, also those that cannot be read.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;
use uuid::Uuid;

const QUOTAS: &str = "/v1/platform/quotas";

const DEFAULTS: &str = "/v1/platform/settings/quotas";
const ACME: &str = "/v1/platform/quotas/acme";
const WEB: &str = "/v1/orgs/acme/projects/web";

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    let r = Request::builder().method(method).uri(uri);
    let r = r.extension(testing::admin());
    let r = match body {
        Some(body) => (r.header("content-type", "application/json")).body(body.to_string().into()),
        None => r.body(Body::empty()),
    };
    let r = app.clone().oneshot(r.unwrap()).await.unwrap();
    let status = r.status().as_u16();
    let body = r.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn get(app: &Router, uri: &str) -> (u16, Value) {
    call(app, "GET", uri, None).await
}

/// Sets `limits` at `uri` with the etag that is there now, and what is answered.
async fn set(app: &Router, uri: &str, limits: Value) -> (u16, Value) {
    let etag = get(app, uri).await.1["etag"].clone();
    let body = json!({"limits": limits, "etag": etag});
    call(app, "PUT", uri, Some(body)).await
}

/// Makes the network `name` in `acme`'s project `web`, as the customer does.
async fn network(app: &Router, name: &str) -> (u16, Value) {
    let uri = format!("{WEB}/networks?network_id={name}");
    let body = json!({"spec": {"private": {"cidr": "10.0.0.0/24"}}});
    call(app, "POST", &uri, Some(body)).await
}

/// `acme` and its project `web`, the store that they are in, and the API.
async fn acme(dir: &std::path::Path) -> (Store, Router) {
    let store = testing::open_store(dir).await;
    testing::write_project(&store, "acme", "web").await;
    let app = testing::both_sides(testing::state(&store, dir));
    (store, app)
}

/// The limits that every organization begins with.
fn shipped() -> Value {
    json!({"instances": 20, "vcpus": 40, "memory_mib": 102_400, "volumes": 40, "storage_gib": 2048,
        "images": 20, "networks": 20, "projects": 10})
}

/// Stores `value` in `acme`'s project `web`.
async fn put(store: &Store, keyspace: &str, kind: &str, name: &str, value: Vec<u8>) {
    let segments = ["orgs", "acme", "projects", "web", kind, name];
    let key = Key::new(keyspace, segments).unwrap();
    store.put(key, value, Precondition::None).await.unwrap();
}

fn object(name: &str, spec: Value) -> Vec<u8> {
    let scope = json!({"kind": "project", "org": "acme", "project": "web"});
    let metadata = json!({"name": name, "scope": scope, "uid": Uuid::now_v7()});
    json!({"metadata": metadata, "spec": spec})
        .to_string()
        .into_bytes()
}

/// Each organization with what it holds, one at a time and in pages; one that holds nothing and one that
/// is not there; a record that cannot be read counts and is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_reads_what_each_organization_holds() {
    let dir = tempfile::tempdir().unwrap();
    let store = testing::open_store(dir.path()).await;
    for org in ["acme", "beta", "gamma"] {
        testing::write_project(&store, org, "web").await;
    }
    let boot = json!({"volume_type": "fast", "size_gib": 20});
    let instance = json!({"vcpus": 2, "memory_mib": 512, "boot_disk": boot});
    let disk = json!({"volume_type": "fast", "size_gib": 5});
    put(&store, "compute", "instances", "a", object("a", instance)).await;
    put(&store, "storage", "volumes", "data", object("data", disk)).await;
    let app = testing::both_sides(testing::state(&store, dir.path()));

    let usage = |of: [u64; 9]| {
        let [
            instances,
            vcpus,
            memory_mib,
            volumes,
            storage_gib,
            images,
            networks,
            projects,
            unreadable,
        ] = of;
        json!({"instances": instances, "vcpus": vcpus, "memory_mib": memory_mib, "volumes": volumes,
            "storage_gib": storage_gib, "images": images, "networks": networks, "projects": projects,
            "unreadable": unreadable})
    };
    // The etag of no record: what an organization without limits of its own is set with.
    let none = get(&app, DEFAULTS).await.1["etag"].clone();
    let quota = |org: &str, of| {
        json!({"organization": org, "limits": {}, "in_force": shipped(), "usage": usage(of),
            "etag": none})
    };
    let acme = quota("acme", [1, 2, 512, 1, 25, 0, 0, 1, 0]);
    let one = format!("{QUOTAS}/acme");
    assert_eq!(get(&app, &one).await, (200, acme.clone()));

    let empty = |org| quota(org, [0, 0, 0, 0, 0, 0, 0, 1, 0]);
    let (status, page) = get(&app, &format!("{QUOTAS}?page_size=2")).await;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["items"], json!([acme, empty("beta")]));
    let token = page["next_page_token"].as_str().unwrap();
    let rest = get(&app, &format!("{QUOTAS}?page_size=2&page_token={token}")).await;
    assert_eq!(rest, (200, json!({"items": [empty("gamma")]})));

    // What changes is in the next answer, counted again or not.
    put(&store, "network", "networks", "damaged", b"{".to_vec()).await;
    let acme = quota("acme", [1, 2, 512, 1, 25, 0, 1, 1, 1]);
    for uri in [one.clone(), format!("{one}?recount=true")] {
        assert_eq!(get(&app, &uri).await, (200, acme.clone()), "{uri}");
    }

    for (uri, want) in [
        (format!("{QUOTAS}/nobody"), 404),
        (format!("{QUOTAS}/No"), 400),
        (format!("{one}?recount=perhaps"), 400),
        (format!("{one}?page_size=1"), 400),
        (format!("{QUOTAS}?recount=true"), 400),
    ] {
        let (status, said) = get(&app, &uri).await;
        assert_eq!(status, want, "{uri}: {said}");
    }
    store.shutdown().await.unwrap();
}

/// The limits of an organization and the defaults: replaced whole, on the condition of the etag; what is
/// left out follows the next; and what the platform's organization, an unknown one or a bad body is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_sets_limits_and_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    let with = |more: Value| {
        let mut all = shipped();
        for (name, limit) in more.as_object().unwrap() {
            all[name] = limit.clone();
        }
        all
    };

    let none = get(&app, ACME).await.1["etag"].clone();
    let own = json!({"vcpus": 4, "networks": "unlimited"});
    let (status, set_one) = set(&app, ACME, own.clone()).await;
    assert_eq!(status, 200, "{set_one}");
    assert_eq!(set_one["limits"], own);
    assert_eq!(set_one["in_force"], with(own.clone()));
    assert!(set_one["update_time"].is_string(), "{set_one}");
    assert_eq!(get(&app, ACME).await, (200, set_one.clone()));
    assert_eq!(get(&app, QUOTAS).await.1["items"], json!([set_one]));

    let defaults = json!({"vcpus": 9, "images": 3});
    let (status, said) = set(&app, DEFAULTS, defaults.clone()).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(said["limits"], defaults);
    assert_eq!(said["in_force"], with(defaults.clone()));
    assert_eq!(get(&app, DEFAULTS).await, (200, said.clone()));
    let both = with(json!({"vcpus": 4, "networks": "unlimited", "images": 3}));
    assert_eq!(get(&app, ACME).await.1["in_force"], both);

    // An etag of before the change, and the one of none: refused, and nothing changed.
    assert_eq!(set(&app, ACME, json!({"vcpus": 5})).await.0, 200);
    let after = get(&app, ACME).await;
    assert_eq!(after.1["limits"], json!({"vcpus": 5}));
    for etag in [set_one["etag"].clone(), none] {
        let body = json!({"limits": {"vcpus": 6}, "etag": etag});
        let (status, said) = call(&app, "PUT", ACME, Some(body)).await;
        assert_eq!(status, 409, "{said}");
    }
    assert_eq!(get(&app, ACME).await, after);

    let (status, reset) = call(&app, "DELETE", ACME, None).await;
    assert_eq!((status, &reset["limits"]), (200, &json!({})), "{reset}");
    assert_eq!(reset["in_force"], with(defaults));
    assert_eq!(get(&app, ACME).await, (200, reset.clone()));
    // Again: there is nothing to take off.
    assert_eq!(call(&app, "DELETE", ACME, None).await, (200, reset));

    let etag = get(&app, ACME).await.1["etag"].clone();
    for (uri, body, want) in [
        (ACME, json!({"limits": {}}), 400),
        (ACME, json!({"limits": {"cpus": 1}, "etag": etag}), 400),
        (ACME, json!({"limits": {"vcpus": -1}, "etag": etag}), 400),
        (ACME, json!({"limits": {}, "etag": etag, "usage": {}}), 400),
        (ACME, json!({"limits": {}, "etag": "mine"}), 400),
        (
            DEFAULTS,
            json!({"limits": {"vcpus": "many"}, "etag": etag}),
            400,
        ),
        (
            "/v1/platform/quotas/nobody",
            json!({"limits": {}, "etag": etag}),
            404,
        ),
    ] {
        let (status, said) = call(&app, "PUT", uri, Some(body.clone())).await;
        assert_eq!(status, want, "{uri} {body}: {said}");
    }
    let nobody = call(&app, "DELETE", "/v1/platform/quotas/nobody", None).await;
    assert_eq!(nobody.0, 404, "{nobody:?}");
    store.shutdown().await.unwrap();
}

/// The organization's own people read its limits, which are its own and what it holds; those of a project
/// what the project holds, and the limits as the organization's: nothing of what the other projects hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_reads_its_quota_and_a_project_only_what_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    testing::write_project(&store, "acme", "shop").await;
    let made = network(&app, "one").await;
    assert!(made.0 < 300, "{made:?}");
    const QUOTA: &str = "/v1/orgs/acme/quota";
    let held = |networks: u64| {
        json!({"instances": 0, "vcpus": 0, "memory_mib": 0, "volumes": 0, "storage_gib": 0,
            "images": 0, "networks": networks, "unreadable": 0})
    };
    let mut usage = held(1);
    usage["projects"] = json!(2);
    let mut quota =
        json!({"organization": "acme", "limits": {}, "in_force": shipped(), "usage": usage});
    assert_eq!(get(&app, QUOTA).await, (200, quota.clone()));
    // Neither project has limits of its own: the etag is the one of none.
    let none = get(&app, DEFAULTS).await.1["etag"].clone();
    let of_project = |project: &str, networks: u64, limits: &Value| {
        json!({"organization": "acme", "project": project, "limits": {}, "usage": held(networks),
            "organization_limits": limits, "etag": none})
    };
    let both = async |limits: &Value| {
        for (project, networks) in [("web", 1), ("shop", 0)] {
            let uri = format!("/v1/orgs/acme/projects/{project}/quota");
            let want = of_project(project, networks, limits);
            assert_eq!(get(&app, &uri).await, (200, want));
        }
    };
    both(&shipped()).await;

    let own = json!({"networks": 0, "vcpus": "unlimited"});
    assert_eq!(set(&app, ACME, own.clone()).await.0, 200);
    quota["limits"] = own.clone();
    for name in ["networks", "vcpus"] {
        quota["in_force"][name] = own[name].clone();
    }
    quota["over"] = json!(["networks"]);
    assert_eq!(get(&app, QUOTA).await, (200, quota.clone()));
    both(&quota["in_force"]).await;

    // Limits that cannot be read are left out, not taken for none.
    let key = Key::new("quotas", ["orgs", "acme"]).unwrap();
    let damage = store.put(key, b"{".to_vec(), Precondition::None);
    damage.await.unwrap();
    let (status, unknown) = get(&app, QUOTA).await;
    assert_eq!(
        (status, &unknown["in_force"]),
        (200, &json!({})),
        "{unknown}"
    );
    both(&json!({})).await;

    for (uri, want) in [
        ("/v1/orgs/nobody/quota", 404),
        ("/v1/orgs/acme/projects/nothing/quota", 404),
        ("/v1/orgs/No/quota", 400),
    ] {
        let (status, said) = get(&app, uri).await;
        assert_eq!(status, want, "{uri}: {said}");
    }
    store.shutdown().await.unwrap();
}

const WEB_QUOTA: &str = "/v1/orgs/acme/projects/web/quota";

fn web_limits() -> Key {
    Key::new("quotas", ["projects", "acme", "web"]).unwrap()
}

/// The entries of a refusal, each as whose limit it is, its name and the limit.
fn over(said: &Value) -> Vec<String> {
    let details = said["error"]["details"].as_array().unwrap();
    let text = |d: &Value, name: &str| d["metadata"][name].as_str().unwrap().to_owned();
    (details.iter())
        .map(|d| ["layer", "quota", "limit"].map(|name| text(d, name)))
        .map(|one| one.join(" "))
        .collect()
}

/// The limits of a project: replaced whole on the condition of the etag, taken also below what it holds
/// and above its organization's, and taken off. Of two limits the lower one decides, and one refusal names
/// both. The other project is held to its organization's alone, and what a project may not be given is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_sets_the_limits_of_its_projects() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    testing::write_project(&store, "acme", "shop").await;
    assert_eq!(set(&app, ACME, json!({"networks": 4})).await.0, 200);
    for name in ["one", "two"] {
        let made = network(&app, name).await;
        assert!(made.0 < 300, "{made:?}");
    }
    let none = get(&app, WEB_QUOTA).await.1;
    assert_eq!(none["limits"], json!({}));

    // Below what it holds: taken, and said.
    let (status, low) = set(&app, WEB_QUOTA, json!({"networks": 1, "vcpus": 8})).await;
    assert_eq!(status, 200, "{low}");
    assert_eq!(low["limits"], json!({"networks": 1, "vcpus": 8}));
    assert_eq!(low["over"], json!(["networks"]));
    assert_eq!(low["usage"]["networks"], 2);
    assert_eq!(get(&app, WEB_QUOTA).await, (200, low.clone()));
    let (status, said) = network(&app, "three").await;
    assert_eq!(
        (status, over(&said)),
        (403, vec!["project networks 1".into()])
    );
    // The other project's answer says nothing of it, and it is not held by it.
    let shop = "/v1/orgs/acme/projects/shop";
    let other = get(&app, &format!("{shop}/quota")).await.1;
    assert_eq!(
        (&other["limits"], other.get("over")),
        (&json!({}), None),
        "{other}"
    );
    let private = json!({"spec": {"private": {"cidr": "10.0.0.0/24"}}});
    let in_shop = format!("{shop}/networks?network_id=n");
    let made = call(&app, "POST", &in_shop, Some(private)).await;
    assert!(made.0 < 300, "{made:?}");

    // Above its organization's: taken, and lifts nothing. With both full, both are named.
    assert_eq!(set(&app, WEB_QUOTA, json!({"networks": 9})).await.0, 200);
    let made = network(&app, "three").await;
    assert!(made.0 < 300, "{made:?}");
    let (status, said) = network(&app, "four").await;
    let of_org = "organization networks 4".to_owned();
    assert_eq!((status, over(&said)), (403, vec![of_org.clone()]));
    assert_eq!(set(&app, WEB_QUOTA, json!({"networks": 3})).await.0, 200);
    let (status, said) = network(&app, "four").await;
    let both = vec!["project networks 3".to_owned(), of_org];
    assert_eq!((status, over(&said)), (403, both), "{said}");

    // An etag of before the change, and the one of none.
    let now = get(&app, WEB_QUOTA).await;
    for etag in [&low["etag"], &none["etag"]] {
        let body = json!({"limits": {}, "etag": etag});
        let (status, said) = call(&app, "PUT", WEB_QUOTA, Some(body)).await;
        assert_eq!(status, 409, "{said}");
    }
    let etag = &now.1["etag"];
    for (uri, body, want) in [
        (WEB_QUOTA, json!({"limits": {}}), 400),
        (
            WEB_QUOTA,
            json!({"limits": {"projects": 1}, "etag": etag}),
            400,
        ),
        (
            WEB_QUOTA,
            json!({"limits": {"vcpus": "unlimited"}, "etag": etag}),
            400,
        ),
        (WEB_QUOTA, json!({"limits": {}, "etag": "mine"}), 400),
        (
            "/v1/orgs/acme/projects/nothing/quota",
            json!({"limits": {}, "etag": etag}),
            404,
        ),
    ] {
        let (status, said) = call(&app, "PUT", uri, Some(body.clone())).await;
        assert_eq!(status, want, "{uri} {body}: {said}");
    }
    assert_eq!(get(&app, WEB_QUOTA).await, now);

    let (status, reset) = call(&app, "DELETE", WEB_QUOTA, None).await;
    assert_eq!((status, &reset["limits"]), (200, &json!({})), "{reset}");
    assert_eq!(reset["etag"], none["etag"]);
    assert_eq!(get(&app, WEB_QUOTA).await, (200, reset.clone()));
    assert_eq!(store.get(&web_limits()).await.unwrap(), None);
    assert_eq!(call(&app, "DELETE", WEB_QUOTA, None).await, (200, reset));
    store.shutdown().await.unwrap();
}

/// Limits of a project that cannot be read are shown as that and refuse in that project alone. Whoever may
/// set them repairs them, by setting them or by taking them off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_of_a_project_that_cannot_be_read_hold_only_that_project() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    testing::write_project(&store, "acme", "shop").await;
    for (i, repair) in ["PUT", "DELETE"].into_iter().enumerate() {
        let damage = store.put(web_limits(), b"{".to_vec(), Precondition::None);
        damage.await.unwrap();
        let (status, shown) = get(&app, WEB_QUOTA).await;
        assert_eq!(
            (status, &shown["unreadable"], &shown["limits"]),
            (200, &json!(true), &json!({})),
            "{shown}"
        );
        assert_eq!(shown["organization_limits"], shipped());
        let (status, said) = network(&app, "one").await;
        let error = &said["error"];
        assert_eq!(status, 503, "{said}");
        assert_eq!(error["details"][0]["reason"], "QUOTA_UNREADABLE", "{said}");
        let text = error["message"].as_str().unwrap();
        assert!(
            text.contains("an administrator of the organization"),
            "{text}"
        );
        let shop = format!("/v1/orgs/acme/projects/shop/networks?network_id=n{i}");
        let body = json!({"spec": {"private": {"cidr": "10.0.0.0/24"}}});
        let beside = call(&app, "POST", &shop, Some(body)).await;
        assert!(beside.0 < 300, "{beside:?}");
        let repaired = match repair {
            "PUT" => set(&app, WEB_QUOTA, json!({"networks": 5})).await,
            _ => call(&app, "DELETE", WEB_QUOTA, None).await,
        };
        assert_eq!(repaired.0, 200, "{repaired:?}");
        assert!(repaired.1.get("unreadable").is_none(), "{repaired:?}");
        let made = network(&app, &format!("n{i}")).await;
        assert!(made.0 < 300, "{made:?}");
    }
    store.shutdown().await.unwrap();
}

/// With a deleted project go its limits. Those that were left all the same hold no project that has the
/// name later, and are not shown as its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_project_leaves_no_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    assert_eq!(set(&app, WEB_QUOTA, json!({"networks": 0})).await.0, 200);
    let left = store.get(&web_limits()).await.unwrap().unwrap().value;
    let web = get(&app, WEB).await.1["metadata"]["uid"].clone();
    let web = format!("{WEB}?uid={}", web.as_str().unwrap());
    let (status, said) = call(&app, "DELETE", &web, None).await;
    assert!(status < 300, "{said}");
    assert_eq!(store.get(&web_limits()).await.unwrap(), None);
    assert_eq!(get(&app, WEB_QUOTA).await.0, 404);

    let put = store.put(web_limits(), left, Precondition::Absent);
    put.await.unwrap();
    let again = "/v1/orgs/acme/projects?project_id=web";
    let made = call(&app, "POST", again, Some(json!({"spec": {}}))).await;
    assert!(made.0 < 300, "{made:?}");
    let quota = get(&app, WEB_QUOTA).await.1;
    assert_eq!(quota["limits"], json!({}), "{quota}");
    let made = network(&app, "one").await;
    assert!(made.0 < 300, "{made:?}");
    // They are replaced like any others.
    let (status, own) = set(&app, WEB_QUOTA, json!({"networks": 1})).await;
    assert_eq!(status, 200, "{own}");
    assert_eq!(network(&app, "two").await.0, 403);
    store.shutdown().await.unwrap();
}

/// A customer whose organization takes long to count is told to ask again after the wait, and the others
/// are answered meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quota_that_is_not_counted_in_time_is_a_503_and_keeps_no_other_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = acme(dir.path()).await;
    testing::write_project(&store, "beta", "web").await;
    let goes = Arc::new(AtomicBool::new(false));
    let held = goes.clone();
    let mut state = testing::state(&store, dir.path());
    state.seam = state.seam.with_held_counts(Arc::new(move |org| {
        let until = Instant::now() + Duration::from_secs(60);
        while org.as_str() == "beta" && !held.load(SeqCst) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    }));
    let app = testing::both_sides(state);
    let begun = Instant::now();
    let (slow, other) = tokio::join!(get(&app, "/v1/orgs/beta/quota"), async {
        let other = get(&app, "/v1/orgs/acme/quota").await;
        (other, begun.elapsed())
    });
    assert_eq!(slow.0, 503, "{slow:?}");
    assert!(begun.elapsed() >= Duration::from_secs(10));
    let ((status, said), took) = other;
    assert_eq!(status, 200, "{said}");
    assert!(took < Duration::from_secs(8), "{took:?}");
    goes.store(true, SeqCst);
    let (status, counted) = get(&app, "/v1/orgs/beta/quota").await;
    assert_eq!(
        (status, &counted["usage"]["projects"]),
        (200, &json!(1)),
        "{counted}"
    );
    store.shutdown().await.unwrap();
}

/// The platform's own organization has no limit, and is given none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_s_organization_has_no_limits() {
    let dir = tempfile::tempdir().unwrap();
    let store = testing::open_store(dir.path()).await;
    let made = torngat_apiserver::ensure_platform_organization(&store);
    made.await.unwrap();
    let app = testing::both_sides(testing::state(&store, dir.path()));
    let uri = format!("{QUOTAS}/system");
    assert_eq!(set(&app, DEFAULTS, json!({"projects": 0})).await.0, 200);
    let project = "/v1/orgs/system/projects?project_id=tools";
    let (status, said) = call(&app, "POST", project, Some(json!({"spec": {}}))).await;
    assert!(status < 300, "{said}");
    let before = get(&app, &uri).await;
    assert_eq!(before.1["usage"]["projects"], 1, "{before:?}");
    let unlimited = |v: &Value| v.as_object().unwrap().values().all(|l| l == "unlimited");
    assert!(unlimited(&before.1["in_force"]), "{before:?}");
    assert!(before.1.get("over").is_none(), "{before:?}");
    let tools = "/v1/orgs/system/projects/tools/quota";
    let refused = [
        set(&app, &uri, json!({"projects": 1})).await,
        call(&app, "DELETE", &uri, None).await,
        set(&app, tools, json!({"networks": 1})).await,
        call(&app, "DELETE", tools, None).await,
    ];
    for (status, said) in refused {
        assert_eq!(status, 400, "{said}");
        assert_eq!(said["error"]["status"], "FAILED_PRECONDITION", "{said}");
    }
    assert_eq!(get(&app, &uri).await, before);
    store.shutdown().await.unwrap();
}

/// A customer is refused what would pass a limit, and told which; and with a limit below what it holds
/// nothing goes, but nothing more is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_is_refused_what_passes_a_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    assert_eq!(set(&app, ACME, json!({"networks": 1})).await.0, 200);
    let made = network(&app, "one").await;
    assert!(made.0 < 300, "{made:?}");

    let (status, said) = network(&app, "two").await;
    assert_eq!(status, 403, "{said}");
    let error = &said["error"];
    assert_eq!(error["status"], "RESOURCE_EXHAUSTED");
    let message = error["message"].as_str().unwrap();
    let begins = "orgs/acme would pass its limit of 1 networks (1 asked): nothing was made";
    assert!(message.starts_with(begins), "{message}");
    let details = error["details"].as_array().unwrap();
    assert_eq!(details.len(), 1, "{details:?}");
    assert_eq!(details[0]["reason"], "QUOTA_EXCEEDED");
    let metadata = json!({"asked": "1", "layer": "organization", "limit": "1", "quota": "networks",
        "resource": "orgs/acme"});
    assert_eq!(details[0]["metadata"], metadata);
    assert_eq!(get(&app, &format!("{WEB}/networks/two")).await.0, 404);

    let (status, lowered) = set(&app, ACME, json!({"networks": 0})).await;
    assert_eq!(status, 200, "{lowered}");
    assert_eq!(lowered["over"], json!(["networks"]));
    assert_eq!(get(&app, &format!("{WEB}/networks/one")).await.0, 200);
    assert_eq!(network(&app, "two").await.0, 403);
    assert_eq!(set(&app, ACME, json!({})).await.0, 200);
    let made = network(&app, "two").await;
    assert!(made.0 < 300, "{made:?}");
    store.shutdown().await.unwrap();
}

/// The volume type `fast`.
async fn fast(store: &Store) {
    let fast = json!({
        "metadata": {"name": "fast", "scope": {"kind": "platform"}, "uid": Uuid::now_v7()},
        "spec": {"pools": []},
    });
    let key = Key::new("platform", ["volumetypes", "fast"]).unwrap();
    let put = store.put(key, fast.to_string().into_bytes(), Precondition::None);
    put.await.unwrap();
}

/// A start, by the vCPUs and by the memory that it takes again, and a volume that grows are held to the
/// limits of the project while its organization has room. What is refused stays as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_and_a_grow_are_held_to_the_limits_of_a_project() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    fast(&store).await;
    let vm = json!({"vcpus": 2, "memory_mib": 1024, "power_state": "stopped"});
    let mut vm: Value = serde_json::from_slice(&object("vm", vm)).unwrap();
    vm["status"] = json!({"phase": "stopped", "node": "n1", "parked": true});
    let vm = vm.to_string().into_bytes();
    put(&store, "compute", "instances", "vm", vm).await;
    let held = get(&app, WEB_QUOTA).await.1["usage"].clone();
    assert_eq!(
        (&held["instances"], &held["vcpus"], &held["memory_mib"]),
        (&json!(1), &json!(0), &json!(0))
    );
    let vm = format!("{WEB}/instances/vm");
    let before = get(&app, &vm).await;
    let start = format!("{vm}:start");
    for (limits, want) in [
        (json!({"vcpus": 1}), &["project vcpus 1"][..]),
        (json!({"memory_mib": 512}), &["project memory_mib 512"]),
        (
            json!({"vcpus": 1, "memory_mib": 512}),
            &["project vcpus 1", "project memory_mib 512"],
        ),
    ] {
        assert_eq!(set(&app, WEB_QUOTA, limits).await.0, 200);
        let (status, said) = call(&app, "POST", &start, None).await;
        assert_eq!(status, 403, "{said}");
        assert_eq!(over(&said), want, "{said}");
        assert_eq!(get(&app, &vm).await, before);
    }
    let room = json!({"vcpus": 2, "memory_mib": 1024, "storage_gib": 2});
    assert_eq!(set(&app, WEB_QUOTA, room).await.0, 200);
    let started = call(&app, "POST", &start, None).await;
    assert!(started.0 < 300, "{started:?}");

    let disk = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let made = format!("{WEB}/volumes?volume_id=disk");
    let made = call(&app, "POST", &made, Some(disk)).await;
    assert!(made.0 < 300, "{made:?}");
    let disk = format!("{WEB}/volumes/disk");
    let grow = async |size_gib: u64| {
        let now = get(&app, &disk).await.1;
        let mut spec = now["spec"].clone();
        spec["size_gib"] = json!(size_gib);
        let body = json!({"etag": now["metadata"]["etag"], "spec": spec});
        call(&app, "PATCH", &disk, Some(body)).await
    };
    let (status, said) = grow(3).await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(over(&said), ["project storage_gib 2"], "{said}");
    assert_eq!(get(&app, &disk).await.1["spec"]["size_gib"], 1);
    let grown = grow(2).await;
    assert_eq!(grown.0, 200, "{grown:?}");
    store.shutdown().await.unwrap();
}

/// With as many volumes as it may have, a customer makes no instance whose boot disk is to be kept, and
/// has none of an instance kept that was not to be; one that is not kept is let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_boot_disk_to_be_kept_is_held_to_the_limit_of_volumes() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    fast(&store).await;
    assert_eq!(set(&app, ACME, json!({"volumes": 1})).await.0, 200);
    let instance = async |name: &str, keep: bool| {
        let uri = format!("{WEB}/instances?instance_id={name}");
        let disk = json!({"volume_type": "fast", "size_gib": 1, "keep": keep});
        let body = json!({"spec": {"vcpus": 1, "memory_mib": 512, "boot_disk": disk}});
        call(&app, "POST", &uri, Some(body)).await
    };
    for (name, keep) in [("kept", true), ("plain", false)] {
        let made = instance(name, keep).await;
        assert!(made.0 < 300, "{made:?}");
    }
    let is_refused = |(status, said): (u16, Value)| {
        assert_eq!(status, 403, "{said}");
        let quota = &said["error"]["details"][0]["metadata"]["quota"];
        assert_eq!(quota, "volumes", "{said}");
    };
    is_refused(instance("more", true).await);
    assert_eq!(get(&app, &format!("{WEB}/instances/more")).await.0, 404);
    let keep = async |name: &str, keep: bool| {
        let uri = format!("{WEB}/instances/{name}");
        let now = get(&app, &uri).await.1;
        let mut spec = now["spec"].clone();
        spec["boot_disk"]["keep"] = json!(keep);
        let body = json!({"etag": now["metadata"]["etag"], "spec": spec});
        call(&app, "PATCH", &uri, Some(body)).await
    };
    is_refused(keep("plain", true).await);
    assert_eq!(get(&app, ACME).await.1["usage"]["volumes"], 1);
    let given_up = keep("kept", false).await;
    assert_eq!(given_up.0, 200, "{given_up:?}");
    let now = keep("plain", true).await;
    assert_eq!(now.0, 200, "{now:?}");
    store.shutdown().await.unwrap();
}

/// A create sent again with its request id has its first answer, also when there is no room any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_sent_again_is_not_checked_again() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    fast(&store).await;
    assert_eq!(set(&app, ACME, json!({"volumes": 1})).await.0, 200);
    let volume = async |name: &str, id: Uuid| {
        let uri = format!("{WEB}/volumes?volume_id={name}&request_id={id}");
        let body = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
        call(&app, "POST", &uri, Some(body)).await
    };
    let id = Uuid::now_v7();
    let made = volume("one", id).await;
    assert!(made.0 < 300, "{made:?}");
    assert!(made.1["metadata"]["uid"].is_string(), "{made:?}");
    let (status, said) = volume("two", Uuid::now_v7()).await;
    assert_eq!(status, 403, "{said}");
    let again = volume("one", id).await;
    assert_eq!(again.0, made.0, "{again:?}");
    assert_eq!(again.1["metadata"]["uid"], made.1["metadata"]["uid"]);
    store.shutdown().await.unwrap();
}

/// The same of an instance, whose repeat has another uid and so counts beside the first: at the limit of
/// each number that it holds, with limits that cannot be read, and with both sent at the same time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_sent_again_has_its_first_answer_at_every_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    fast(&store).await;
    let instance = async |name: &str, id: Uuid| {
        let uri = format!("{WEB}/instances?instance_id={name}&request_id={id}");
        let disk = json!({"volume_type": "fast", "size_gib": 1});
        let body = json!({"spec": {"vcpus": 1, "memory_mib": 512, "boot_disk": disk}});
        call(&app, "POST", &uri, Some(body)).await
    };
    let own = Key::new("quotas", ["orgs", "acme"]).unwrap();
    for (n, (quota, each)) in (1..).zip([
        ("instances", 1),
        ("vcpus", 1),
        ("memory_mib", 512),
        ("storage_gib", 1),
    ]) {
        assert_eq!(set(&app, ACME, json!({quota: n * each})).await.0, 200);
        let (name, id) = (format!("i{n}"), Uuid::now_v7());
        let (one, two) = tokio::join!(instance(&name, id), instance(&name, id));
        let more = instance("more", Uuid::now_v7()).await;
        assert_eq!(more.0, 403, "{quota}: {more:?}");
        let again = instance(&name, id).await;
        let damage = store.put(own.clone(), b"{".to_vec(), Precondition::None);
        damage.await.unwrap();
        let unreadable = instance(&name, id).await;
        assert_eq!(set(&app, ACME, json!({})).await.0, 200);
        for answer in [&two, &again, &unreadable] {
            assert!(answer.0 < 300, "{quota}: {answer:?}");
            assert_eq!(answer.1["id"], one.1["id"], "{quota}: {answer:?}");
        }
        assert!(one.1["id"].is_string(), "{one:?}");
    }
    store.shutdown().await.unwrap();
}

/// A create of a name that is taken says so, also at the limit; a project's too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_is_taken_is_said_before_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    fast(&store).await;
    let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
    let vm = json!({"vcpus": 1, "memory_mib": 512});
    let kinds = [
        ("instances", "instance_id", vm),
        (
            "volumes",
            "volume_id",
            json!({"volume_type": "fast", "size_gib": 1}),
        ),
        (
            "images",
            "image_id",
            json!({"source": source, "volume_type": "fast"}),
        ),
        (
            "networks",
            "network_id",
            json!({"private": {"cidr": "10.0.0.0/24"}}),
        ),
    ];
    let make = async |kind: &str, id: &str, spec: &Value, name: &str| {
        let uri = format!("{WEB}/{kind}?{id}={name}");
        let (status, said) = call(&app, "POST", &uri, Some(json!({"spec": spec}))).await;
        (status, said["error"]["status"].clone())
    };
    for (kind, id, spec) in &kinds {
        let made = make(kind, id, spec, "one").await;
        assert!(made.0 < 300, "{kind}: {made:?}");
    }
    let full = json!({"instances": 1, "volumes": 1, "images": 1, "networks": 1, "projects": 1});
    assert_eq!(set(&app, ACME, full).await.0, 200);
    let taken = (409, json!("ALREADY_EXISTS"));
    let refused = (403, json!("RESOURCE_EXHAUSTED"));
    for (kind, id, spec) in &kinds {
        assert_eq!(make(kind, id, spec, "one").await, taken, "{kind}");
        assert_eq!(make(kind, id, spec, "two").await, refused, "{kind}");
    }
    for (name, want) in [("web", taken), ("shop", refused)] {
        let uri = format!("/v1/orgs/acme/projects?project_id={name}");
        let (status, said) = call(&app, "POST", &uri, Some(json!({"spec": {}}))).await;
        let answer = (status, said["error"]["status"].clone());
        assert_eq!(answer, want, "{said}");
    }
    store.shutdown().await.unwrap();
}

/// A project in a folder counts as any other, and a folder does not: the limit of projects refuses one more
/// in a folder too, until one of them is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_in_a_folder_counts_in_the_quota() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    let make = async |uri: &str| call(&app, "POST", uri, Some(json!({"spec": {}}))).await;
    let folder = make("/v1/orgs/acme/folders?folder_id=eng").await;
    assert_eq!(folder.0, 200, "{folder:?}");
    assert_eq!(set(&app, ACME, json!({"projects": 2})).await.0, 200);
    let held = async || get(&app, ACME).await.1["usage"]["projects"].clone();
    assert_eq!(held().await, 1);

    let new = |name: &str| format!("/v1/orgs/acme/projects?project_id={name}&parent=eng");
    let (status, made) = make(&new("api")).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(made["spec"]["parent"], "eng");
    assert_eq!(held().await, 2);
    let (status, said) = make(&new("shop")).await;
    assert_eq!(status, 403, "{said}");
    assert_eq!(said["error"]["details"][0]["reason"], "QUOTA_EXCEEDED");
    assert_eq!(get(&app, "/v1/orgs/acme/projects/shop").await.0, 404);

    let uid = made["metadata"]["uid"].as_str().unwrap();
    let one = format!("/v1/orgs/acme/projects/api?uid={uid}");
    let gone = call(&app, "DELETE", &one, None).await;
    assert_eq!(gone.0, 200, "{gone:?}");
    assert_eq!(held().await, 1);
    let (status, made) = make(&new("shop")).await;
    assert_eq!(status, 200, "{made}");
    store.shutdown().await.unwrap();
}

/// Limits that cannot be read are shown as that, refuse what is checked against them, and are repaired by
/// being set, or by the defaults.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_that_cannot_be_read_are_shown_and_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    let damage = async |key: &Key| {
        let put = store.put(key.clone(), b"{".to_vec(), Precondition::None);
        put.await.unwrap();
    };
    let own = Key::new("quotas", ["orgs", "acme"]).unwrap();
    let defaults = Key::new("platform", ["settings", "quotas"]).unwrap();
    let refused = async || {
        let (status, said) = network(&app, "one").await;
        assert_eq!(status, 503, "{said}");
        let reason = &said["error"]["details"][0]["reason"];
        assert_eq!(reason, "QUOTA_UNREADABLE", "{said}");
    };

    damage(&own).await;
    let (status, shown) = get(&app, ACME).await;
    assert_eq!(status, 200, "{shown}");
    assert_eq!(shown["unreadable"], true);
    assert_eq!(
        (&shown["limits"], &shown["in_force"]),
        (&json!({}), &json!({}))
    );
    assert_eq!(get(&app, QUOTAS).await.1["items"], json!([shown]));
    refused().await;
    let (status, set_again) = set(&app, ACME, json!({"vcpus": 1})).await;
    assert_eq!(status, 200, "{set_again}");
    assert!(set_again.get("unreadable").is_none(), "{set_again}");
    damage(&own).await;
    let (status, reset) = call(&app, "DELETE", ACME, None).await;
    assert_eq!((status, &reset["in_force"]), (200, &shipped()), "{reset}");

    // The defaults, for all that has no limit of its own.
    damage(&defaults).await;
    let (status, shown) = get(&app, DEFAULTS).await;
    assert_eq!(
        (status, &shown["unreadable"]),
        (200, &json!(true)),
        "{shown}"
    );
    assert_eq!(shown["in_force"], json!({}));
    refused().await;
    assert_eq!(set(&app, ACME, json!({"networks": 1})).await.0, 200);
    let acme = get(&app, ACME).await.1;
    assert_eq!(acme["in_force"], json!({"networks": 1}));
    assert!(acme.get("unreadable").is_none(), "{acme}");
    let made = network(&app, "one").await;
    assert!(made.0 < 300, "{made:?}");
    let (status, said) = set(&app, DEFAULTS, json!({})).await;
    assert_eq!((status, &said["in_force"]), (200, &shipped()), "{said}");
    store.shutdown().await.unwrap();
}

/// With a deleted organization go its limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_leaves_no_limits() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = acme(dir.path()).await;
    assert_eq!(set(&app, ACME, json!({"networks": 1})).await.0, 200);
    let own = Key::new("quotas", ["orgs", "acme"]).unwrap();
    assert!(store.get(&own).await.unwrap().is_some());
    let web = get(&app, WEB).await.1["metadata"]["uid"].clone();
    let web = format!("{WEB}?uid={}", web.as_str().unwrap());
    for uri in [web.as_str(), "/v1/platform/organizations/acme"] {
        let (status, said) = call(&app, "DELETE", uri, None).await;
        assert!(status < 300, "{uri}: {said}");
    }
    assert_eq!(store.get(&own).await.unwrap(), None);
    assert_eq!(get(&app, ACME).await.0, 404);
    store.shutdown().await.unwrap();
}
