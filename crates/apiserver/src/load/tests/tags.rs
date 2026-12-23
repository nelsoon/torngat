//! The routes of the tag keys of an organization and their values ([`crate::tags`]).

use torngat_api::tag::{MAX_TAG_KEYS_PER_ORGANIZATION, MAX_TAG_VALUES_PER_KEY};
use torngat_store::Operation;

use super::custom_routes::refused;
use super::proof::moves;
use super::*;
use crate::routes::Verb;

const KEYS: &str = "/v1/orgs/acme/tagKeys";
const ENV: &str = "/v1/orgs/acme/tagKeys/env";
const VALUES: &str = "/v1/orgs/acme/tagKeys/env/values";
const PROD: &str = "/v1/orgs/acme/tagKeys/env/values/prod";
const ENV_KEY: &str = "iam/orgs/acme/tag-keys/env";
const ACME_STATE: &str = "tenancy/state/organizations/acme";

fn named(name: &str) -> Value {
    json!({ "name": name })
}

/// The key `env` with the values `prod` and `dev`.
fn env_key() -> Value {
    json!({"name": "env", "description": "where it runs", "values": [
        {"name": "prod", "description": "customers use it"},
        {"name": "dev"},
    ]})
}

impl Env {
    /// The administrator's key asks.
    async fn key(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        self.says(Roles::default(), (method, uri, body)).await
    }

    /// The same, answered.
    async fn does(&self, method: &str, uri: &str, body: Value) -> Value {
        let (status, v) = self.key(method, uri, body).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
        v
    }
}

/// A key is made with its values, read, added to and deleted, by who administers the organization.
/// Who made it is not said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrator_defines_tags() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let ada = async |method, uri: &str, body| {
        let (status, v) = e.says(e.user("ada"), (method, uri, body)).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
        v
    };
    let names = |key: &Value| {
        let values = key["values"].as_array().unwrap().iter();
        values.map(|v| v["name"].clone()).collect::<Vec<_>>()
    };
    let made = ada("POST", KEYS, env_key()).await;
    assert_eq!(made["description"], "where it runs");
    assert_eq!(made["values"][0]["description"], "customers use it");
    assert_eq!(names(&made), ["prod", "dev"]);
    let stored = String::from_utf8(e.raw(ENV_KEY).await.value).unwrap();
    assert!(stored.contains("\"created_by\""), "{stored}");
    assert_eq!(made["created_by"], json!(null));
    assert_eq!(ada("GET", ENV, json!({})).await, made);

    let added = ada("POST", VALUES, named("test")).await;
    assert_eq!(names(&added), ["prod", "dev", "test"]);
    assert_eq!(ada("GET", ENV, json!({})).await, added);
    assert_eq!(added["uid"], made["uid"]);
    for i in 0..2 {
        assert_eq!(added["values"][i], made["values"][i]);
    }
    assert_eq!(ada("DELETE", PROD, json!({})).await, json!({}));
    let left = ada("GET", ENV, json!({})).await;
    assert_eq!(names(&left), ["dev", "test"]);

    // One made again under its name is another.
    let again = ada("POST", VALUES, named("prod")).await;
    assert_ne!(again["values"][2]["uid"], made["values"][0]["uid"]);
    ada("DELETE", ENV, json!({})).await;
    assert_eq!(ada("GET", KEYS, json!({})).await, json!({"items": []}));
    let again = ada("POST", KEYS, env_key()).await;
    assert_ne!(again["uid"], made["uid"]);
    e.store.shutdown().await.unwrap();
}

/// Q728 a: tags are the administrator's of the organization. Every tenant role on it reads them;
/// nobody else does, an administrator of one of its projects neither, and a stranger is told the
/// same whether the organization is there or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_organization_s_administrator_defines_tags() {
    let e = Env::new().await;
    e.does("POST", KEYS, env_key()).await;
    let before = e.raw(ENV_KEY).await;
    for role in ["viewer", "editor", "auditor"] {
        e.grant(&org(), role, role).await;
    }
    e.grant(&web(), "admin", "of-web").await;
    for (who, reads) in [
        ("viewer", 200),
        ("editor", 200),
        ("auditor", 200),
        ("of-web", 403),
        ("nobody", 403),
    ] {
        for uri in [KEYS, ENV] {
            assert_eq!(e.status(e.user(who), "GET", uri).await, reads, "{who}");
        }
        for (method, uri, body, needs) in [
            ("POST", KEYS, named("tier"), "iam.tagKeys.create"),
            ("POST", VALUES, named("test"), "iam.tagKeys.create"),
            ("DELETE", ENV, json!({}), "iam.tagKeys.delete"),
            ("DELETE", PROD, json!({}), "iam.tagKeys.delete"),
        ] {
            refused(e.says(e.user(who), (method, uri, body)).await, 403, needs);
        }
    }
    assert_eq!(e.raw(ENV_KEY).await, before);
    let stranger = As::of(Uuid::from_u128(9), "x");
    let mut said = Vec::new();
    for org in ["acme", "none"] {
        let uri = format!("/v1/orgs/{org}/tagKeys");
        let (status, v) = e.says(stranger.clone(), ("GET", &uri, json!({}))).await;
        assert_eq!(status, 403, "{v}");
        said.push(v.to_string().replace(org, ""));
    }
    assert_eq!(said[0], said[1]);
    e.store.shutdown().await.unwrap();
}

/// A name in use is not given again, each bound is taken and one more is refused, and what is not
/// there is not found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tag_keys_of_an_organization_are_bounded() {
    let e = Env::new().await;
    e.does("POST", KEYS, env_key()).await;
    refused(e.key("POST", KEYS, named("env")).await, 409, "tagKeys/env");
    refused(e.key("POST", VALUES, named("dev")).await, 409, "values/dev");
    for i in 2..MAX_TAG_VALUES_PER_KEY {
        e.does("POST", VALUES, named(&format!("v{i}"))).await;
    }
    refused(
        e.key("POST", VALUES, named("over")).await,
        400,
        "has 16 values",
    );
    // One that cannot be read counts, and its name is taken.
    e.put("iam/orgs/acme/tag-keys/broken", json!({"v": 9}))
        .await;
    refused(
        e.key("POST", KEYS, named("broken")).await,
        409,
        "tagKeys/broken",
    );
    for i in 2..MAX_TAG_KEYS_PER_ORGANIZATION {
        e.does("POST", KEYS, named(&format!("k{i}"))).await;
    }
    refused(
        e.key("POST", KEYS, named("over")).await,
        400,
        "has 16 tag keys",
    );

    let all = e.does("GET", KEYS, json!({})).await["items"].clone();
    let (mut paged, mut token) = (Vec::new(), String::new());
    loop {
        let uri = format!("{KEYS}?page_size=5{token}");
        let page = e.does("GET", &uri, json!({})).await;
        paged.extend(page["items"].as_array().unwrap().clone());
        let Some(next) = page["next_page_token"].as_str() else {
            break;
        };
        token = format!("&page_token={next}");
    }
    assert_eq!(json!(paged), all);
    assert_eq!(paged.len(), MAX_TAG_KEYS_PER_ORGANIZATION);
    assert_eq!(
        e.key("GET", &format!("{KEYS}?page_token=A"), json!({}))
            .await
            .0,
        400
    );

    let none = format!("{KEYS}/none");
    for (method, uri, body) in [
        ("GET", none.clone(), json!({})),
        ("DELETE", none.clone(), json!({})),
        ("POST", format!("{none}/values"), named("a")),
        ("DELETE", format!("{VALUES}/none"), json!({})),
        ("GET", "/v1/orgs/none/tagKeys".into(), json!({})),
        ("POST", "/v1/orgs/none/tagKeys".into(), named("a")),
    ] {
        refused(e.key(method, &uri, body).await, 404, "none");
    }
    e.store.shutdown().await.unwrap();
}

/// A key whose record cannot be read is shown as that, and not changed; it is deleted by its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_key_that_cannot_be_read_can_only_be_deleted() {
    let e = Env::new().await;
    e.put(ENV_KEY, json!({"v": 9, "name": "secret-text"})).await;
    let before = e.raw(ENV_KEY).await;
    let shown = e.does("GET", ENV, json!({})).await;
    assert_eq!(shown["unreadable"], json!(true));
    assert_eq!(
        e.does("GET", KEYS, json!({})).await["items"],
        json!([shown])
    );
    assert!(!shown.to_string().contains("secret-text"), "{shown}");
    for (method, uri) in [("POST", VALUES), ("DELETE", PROD)] {
        let got = e.key(method, uri, named("test")).await;
        refused(got, 400, "it can only be deleted");
    }
    assert_eq!(e.raw(ENV_KEY).await, before);
    e.does("DELETE", ENV, json!({})).await;
    e.does("POST", KEYS, env_key()).await;
    e.store.shutdown().await.unwrap();
}

/// The etag is of the key with its values: one read before a value was added deletes neither the
/// key nor a value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_is_not_deleted_on_a_stale_etag() {
    let e = Env::new().await;
    let on = |uri: &str, key: &Value| {
        let etag = key["etag"].as_str().unwrap().replace('"', "%22");
        format!("{uri}?etag={etag}")
    };
    let old = e.does("POST", KEYS, env_key()).await;
    let new = e.does("POST", VALUES, named("test")).await;
    for uri in [ENV, PROD] {
        assert_eq!(e.key("DELETE", &on(uri, &old), json!({})).await.0, 409);
    }
    assert_eq!(e.does("GET", ENV, json!({})).await, new);
    e.does("DELETE", &on(PROD, &new), json!({})).await;
    let left = e.does("GET", ENV, json!({})).await;
    e.does("DELETE", &on(ENV, &left), json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// Two values added at once are both there: the second is added to the key as the first left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_key_is_changed_as_it_is_when_it_is_written() {
    let e = Env::new().await;
    e.does("POST", KEYS, env_key()).await;
    let (reached, go) = e.store.pause_after_next_get(at(ENV_KEY));
    let other = async {
        reached.await.unwrap();
        e.does("POST", VALUES, named("one")).await;
        drop(go);
    };
    let asked = ("POST", VALUES, named("two"));
    let (status, body) = e.call_beside(Roles::default(), asked, other).await;
    assert_eq!(status, 200, "{body}");
    let stored = String::from_utf8(e.raw(ENV_KEY).await.value).unwrap();
    assert!(stored.contains("\"one\"") && stored.contains("\"two\""));
    e.store.shutdown().await.unwrap();
}

/// Who loses the permission once they were let in changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_is_not_written_on_an_old_decision() {
    for asked in [
        ("POST", KEYS, named("tier")),
        ("POST", VALUES, named("test")),
        ("DELETE", PROD, json!({})),
        ("DELETE", ENV, json!({})),
    ] {
        let e = Env::new().await;
        e.does("POST", KEYS, env_key()).await;
        let admin = e.grant(&org(), "admin", "ada").await;
        let keys = e.does("GET", KEYS, json!({})).await;
        // Read alone by the handler; the decisions read it in a set.
        let (reached, go) = e.store.pause_after_next_get(at(ACME_STATE));
        let lost = async {
            reached.await.unwrap();
            let gone = Operation::Delete { key: at(&admin) };
            moves(&e.store, &org(), vec![gone]).await;
            drop(go);
        };
        let (status, body) = e.call_beside(e.user("ada"), asked, lost).await;
        assert_eq!(status, 403, "{body}");
        assert_eq!(e.does("GET", KEYS, json!({})).await, keys);
        e.store.shutdown().await.unwrap();
    }
}

/// Every write of a tag key puts the organization's state key again as it is, so that whatever is
/// decided by a tag is decided again: seen in the store, and in the source, where one function
/// writes. Attaching joins the first list with its route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_tag_write_rewrites_the_state_key() {
    let e = Env::new().await;
    let mut before = e.raw(ACME_STATE).await;
    for (method, uri, body) in [
        ("POST", KEYS, env_key()),
        ("POST", VALUES, named("test")),
        ("DELETE", PROD, json!({})),
        ("DELETE", ENV, json!({})),
    ] {
        e.does(method, uri, body).await;
        let now = e.raw(ACME_STATE).await;
        assert_eq!(now.value, before.value);
        assert!(now.revision > before.revision, "{method} {uri}");
        before = now;
    }
    e.store.shutdown().await.unwrap();

    let source = include_str!("../../tags.rs");
    let count = |what: &str| source.matches(what).count();
    let changes = count("Operation::Put {") + count("Operation::Delete {");
    // A create; a change or a delete.
    assert_eq!((changes, count(" write_on(")), (3, 2));
    for other in ["write_at(", ".put(", ".delete("] {
        assert_eq!(count(other), 0, "{other}");
    }
}

/// A key or a value that is attached somewhere is not deleted, as a rule that reads it would change
/// with it. Nothing can be attached yet, and then a delete has nothing to look for; from the route
/// that attaches one on (`POST /v1/orgs/{org}/tagBindings`), both deletes are refused here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_that_is_attached_is_not_deleted() {
    let (_, table) = crate::routes::all(None);
    let mut routes = table.routes().iter();
    let attaches = routes.any(|r| r.verb == Verb::Post && r.path.ends_with("/tagBindings"));
    let e = Env::new().await;
    e.does("POST", KEYS, env_key()).await;
    let attach = (
        "/v1/orgs/acme/tagBindings",
        json!({"key": "env", "value": "prod"}),
    );
    let (status, v) = e.key("POST", attach.0, attach.1).await;
    assert_eq!(status, if attaches { 200 } else { 404 }, "{v}");
    let want = if attaches { 400 } else { 200 };
    for uri in [PROD, ENV] {
        let (status, v) = e.key("DELETE", uri, json!({})).await;
        assert_eq!(status, want, "{uri}: {v}");
    }
    e.store.shutdown().await.unwrap();
}
