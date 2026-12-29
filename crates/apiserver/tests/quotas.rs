//! What the operator reads of the organizations' quotas (#145): what each holds, counted from the
//! records, also those that cannot be read.
#![allow(clippy::unwrap_used)]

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

async fn get(app: &Router, uri: &str) -> (u16, Value) {
    let r = Request::builder().uri(uri).extension(testing::admin());
    let r = r.body(Body::empty()).unwrap();
    let r = app.clone().oneshot(r).await.unwrap();
    let status = r.status().as_u16();
    let body = r.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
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
    let quota = |org: &str, of| json!({"organization": org, "usage": usage(of)});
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
