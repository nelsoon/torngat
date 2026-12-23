#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use serde::Serialize;
use serde_json::Value;
use torngat_api::Name;
use torngat_api::image::ImagePhase;
use torngat_api::view::samples;
use torngat_store::Precondition;
use tower::ServiceExt as _;
use uuid::Uuid;

use super::*;
use crate::load::tests::As;
use crate::testing;

const PATHS: [&str; 3] = [
    "/v1/catalog/images",
    "/v1/catalog/volumeTypes",
    "/v1/catalog/networks",
];
/// Two chunks and more of each kind, one in five an item.
const THERE: usize = 2 * CHUNK + 30;

fn is_item(i: usize) -> bool {
    i % 5 == 3
}

fn name_of(i: usize) -> String {
    format!("i{i:03}")
}

async fn put<S: Serialize, So: Serialize>(
    st: &AppState,
    kind: &Kind,
    i: usize,
    mut object: Object<S, So>,
) {
    object.metadata.name = Name::new(name_of(i)).unwrap();
    let key = kind.key(&Scope::Platform, &object.metadata.name).unwrap();
    let value = serde_json::to_vec(&object).unwrap();
    st.seam.put(key, value, Precondition::None).await.unwrap();
}

/// The objects of the three kinds: those that are items, and with `all` those that are not, for each
/// reason there is.
async fn fill(st: &AppState, all: bool) {
    for i in (0..THERE).filter(|i| all || is_item(*i)) {
        let mut image = samples::platform_image();
        let mut volume_type = samples::volume_type();
        let mut network = samples::provider_network();
        // One that is no item is being deleted, or else is not ready, or not for projects.
        if is_item(i) || i % 2 == 0 {
            image.metadata.delete_time = None;
            network.metadata.delete_time = None;
        }
        if is_item(i) {
            volume_type.metadata.delete_time = None;
        } else if i % 2 == 0 {
            image.status.phase = ImagePhase::Failed;
            network.spec.tenants = false;
        }
        put(st, &IMAGES, i, image).await;
        put(st, &TYPES, i, volume_type).await;
        put(st, &PROVIDER_NETWORKS, i, network).await;
    }
}

/// The answer to somebody of an organization who has no role.
async fn call(app: &Router, uri: &str) -> (u16, Value) {
    let request = Request::builder()
        .uri(uri)
        .extension(testing::admin())
        .body(Body::empty())
        .unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let body = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// What is no item leaves no trace: every page, by every size and from every token, is the one of a
/// platform that has the items alone, and an object that is no item is answered as a name that
/// nothing has. No role is needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catalog_says_nothing_of_what_is_no_item() {
    let mut apps = Vec::new();
    let mut open = Vec::new();
    for all in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        let st = testing::state(&store, dir.path());
        fill(&st, all).await;
        let nobody = Arc::new(As::of(Uuid::from_u128(1), "ann"));
        apps.push(crate::router_with(st, nobody));
        open.push((store, dir));
    }
    let items: Vec<_> = (0..THERE).filter(|i| is_item(*i)).map(name_of).collect();
    for path in PATHS {
        for size in [1, 7, items.len() - 1, items.len(), 1000] {
            let (mut found, mut token) = (Vec::new(), String::new());
            loop {
                let uri = format!("{path}?page_size={size}{token}");
                let (status, page) = call(&apps[0], &uri).await;
                assert_eq!(status, 200, "{uri}: {page}");
                assert_eq!((status, page.clone()), call(&apps[1], &uri).await, "{uri}");
                let here = page["items"].as_array().unwrap();
                let name = |i: &Value| i["metadata"]["name"].as_str().unwrap().to_owned();
                found.extend(here.iter().map(name));
                let Some(next) = page["next_page_token"].as_str() else {
                    break;
                };
                assert_eq!(here.len(), size, "{uri}: short, and not the last");
                assert!(found.len() < items.len(), "{uri}: nothing follows");
                token = format!("&page_token={next}");
            }
            assert_eq!(found, items, "{path} by {size}");
        }
        for i in 0..10 {
            let uri = format!("{path}/{}", name_of(i));
            let answer = call(&apps[0], &uri).await;
            assert_eq!(answer.0, if is_item(i) { 200 } else { 404 }, "{uri}");
            assert_eq!(answer, call(&apps[1], &uri).await, "{uri}");
            // A token that names what is no item is as good as any name.
            let uri = format!("{path}?page_size=2&page_token={}", name_of(i));
            assert_eq!(call(&apps[0], &uri).await, call(&apps[1], &uri).await);
        }
    }
    drop(apps);
    for (store, _dir) in open {
        store.shutdown().await.unwrap();
    }
}
