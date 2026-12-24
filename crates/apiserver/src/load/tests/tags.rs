//! The routes of the tag keys of an organization and their values ([`crate::tags`]).

use torngat_api::tag::{MAX_TAG_KEYS_PER_ORGANIZATION, MAX_TAG_VALUES_PER_KEY};
use torngat_iam::{Tags, encode_tags};
use torngat_store::Operation;

use super::custom_routes::refused;
use super::proof::moves;
use super::*;

const TAG_KEYS: &str = "/v1/orgs/{org}/tagKeys";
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
        refused(got, 400, "it cannot be changed");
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

impl Env {
    /// Stores the tags of `of`, each a value of `key` by their names, as attached to the object that
    /// is there or to `earlier`.
    async fn tagged(&self, of: &Scope, key: &Value, value: &str, earlier: Option<Uuid>) {
        let node = match earlier {
            Some(uid) => uid,
            None => uid(&self.store, of).await,
        };
        let id = |v: &Value| v["uid"].as_str().unwrap().parse::<Uuid>().unwrap();
        let mut values = key["values"].as_array().unwrap().iter();
        let value = values.find(|v| v["name"] == value).unwrap();
        let tags = Tags::from([(id(key), id(value))]);
        let time = time::OffsetDateTime::UNIX_EPOCH;
        let record = encode_tags(node, &tags, "test", time).unwrap();
        self.put_raw(&tags_of(of), record).await;
    }
}

fn tags_of(of: &Scope) -> String {
    format!("iam/{}/tags", of.segments().join("/"))
}

/// What a node has of a key keeps that key and that value from being deleted, whoever asks, and
/// nothing else. The refusal says which nodes, ten at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_or_value_that_a_node_has_is_not_deleted() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    let team = e.does("POST", KEYS, named("team")).await;
    e.grant(&org(), "admin", "ada").await;
    e.tagged(&org(), &env, "prod", None).await;
    e.tagged(&web(), &env, "dev", None).await;
    let dev = format!("{VALUES}/dev");
    for (uri, nodes) in [
        (PROD, "take it off first: orgs/acme\""),
        (&dev, "take it off first: orgs/acme/projects/web\""),
        (
            ENV,
            "take it off first: orgs/acme, orgs/acme/projects/web\"",
        ),
    ] {
        for by_key in [true, false] {
            let delete = ("DELETE", uri, json!({}));
            let (status, v) = match by_key {
                true => e.says(Roles::default(), delete).await,
                false => e.says(e.user("ada"), delete).await,
            };
            assert_eq!(status, 400, "{v}");
            assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
            assert!(v.to_string().contains(nodes), "{uri}: {v}");
        }
    }
    assert_eq!(e.does("GET", ENV, json!({})).await, env);
    // What nobody has goes, and what is no longer attached.
    e.does("DELETE", &format!("{KEYS}/team"), json!({})).await;
    e.does("POST", VALUES, named("test")).await;
    e.does("DELETE", &format!("{VALUES}/test"), json!({})).await;
    e.delete(&tags_of(&org())).await;
    e.does("DELETE", PROD, json!({})).await;

    for i in 0..11 {
        testing::write_project(&e.store, "acme", &format!("p{i}")).await;
        let project = Name::new(format!("p{i}")).unwrap();
        let org = Name::new("acme").unwrap();
        e.tagged(&Scope::Project { org, project }, &env, "dev", None)
            .await;
    }
    let (_, v) = e.key("DELETE", ENV, json!({})).await;
    let said = v["error"]["message"].as_str().unwrap();
    assert_eq!(said.matches("/projects/").count(), 10, "{said}");
    assert!(said.ends_with(", and more"), "{said}");
    assert!(!said.contains(team["uid"].as_str().unwrap()));
    e.store.shutdown().await.unwrap();
}

/// Tags that cannot be read may be any: they keep every key and value from being deleted. Those that
/// an earlier object of the name had, or one that is gone left, read or not, keep none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tags_that_cannot_be_read_hold_back_a_delete() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    for of in [org(), web()] {
        let at = tags_of(&of);
        e.put(&at, json!({"v": 9, "text": "secret-text"})).await;
        for uri in [PROD, ENV] {
            let (status, v) = e.key("DELETE", uri, json!({})).await;
            assert!(!v.to_string().contains("secret-text"), "{v}");
            refused((status, v), 400, "(its tags cannot be read)");
        }
        e.delete(&at).await;
    }
    let gone = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("gone").unwrap(),
    };
    e.put(&tags_of(&gone), json!({"v": 9})).await;
    e.tagged(&web(), &env, "prod", Some(Uuid::from_u128(80)))
        .await;
    e.does("DELETE", PROD, json!({})).await;
    e.does("DELETE", ENV, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// Nobody can say which tags are of a key that cannot be read: it is not deleted while a node has
/// one of a key that is none of the others'.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_key_that_cannot_be_read_is_not_deleted_while_a_node_may_have_it() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    let mut tier = named("tier");
    tier["values"] = json!([named("gold")]);
    let tier = e.does("POST", KEYS, tier).await;
    e.tagged(&org(), &tier, "gold", None).await;
    e.tagged(&web(), &env, "prod", None).await;
    e.put(ENV_KEY, json!({"v": 9})).await;
    let got = e.key("DELETE", ENV, json!({})).await;
    refused(got, 400, "take it off first: orgs/acme/projects/web");
    e.delete(&tags_of(&web())).await;
    e.does("DELETE", ENV, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// A key or a value that is attached somewhere is not deleted, as a rule that reads it would change
/// with it. Nothing can be attached yet, and a delete has nothing to look for. Whatever brings a way
/// to attach one, a permission or a route of any verb, fails here, until this test attaches one by
/// it and both deletes are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_that_is_attached_is_not_deleted() {
    let attach = Permission::from_name("iam.tagBindings.create");
    let (_, table) = crate::routes::all(None);
    let of_tags = |path: &str| path.to_lowercase().contains("tag");
    let routes = table.routes().iter().filter(|r| of_tags(r.path));
    let others: Vec<_> = routes.filter(|r| !r.path.starts_with(TAG_KEYS)).collect();
    assert_eq!((attach, &others[..]), (None, &[][..]));

    let e = Env::new().await;
    e.does("POST", KEYS, env_key()).await;
    for uri in [PROD, ENV] {
        e.does("DELETE", uri, json!({})).await;
    }
    e.store.shutdown().await.unwrap();
}
