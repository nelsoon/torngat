//! The routes of the tag keys of an organization and their values ([`crate::tags`]), and of what is
//! attached ([`crate::tag_bindings`]).

use torngat_api::tag::{MAX_TAG_KEYS_PER_ORGANIZATION, MAX_TAG_VALUES_PER_KEY};
use torngat_iam::{Tags, encode_tags};
use torngat_store::Operation;

use super::custom_routes::refused;
use super::proof::moves;
use super::rules::denied_by;
use super::*;
use crate::auth::proof::let_in;
use crate::tenancy::race_tests::{Meanwhile, change_state};

pub(super) mod named;

pub(super) const KEYS: &str = "/v1/orgs/acme/tagKeys";
pub(super) const ENV: &str = "/v1/orgs/acme/tagKeys/env";
const VALUES: &str = "/v1/orgs/acme/tagKeys/env/values";
pub(super) const PROD: &str = "/v1/orgs/acme/tagKeys/env/values/prod";
const ENV_KEY: &str = "iam/orgs/acme/tag-keys/env";
const WEB_TAGS: &str = "/v1/orgs/acme/projects/web/tagBindings";
const ACME_TAGS: &str = "/v1/orgs/acme/tagBindings";
const ACME_STATE: &str = "tenancy/state/organizations/acme";

fn named(name: &str) -> Value {
    json!({ "name": name })
}

fn tag(key: &str, value: &str) -> Value {
    json!({"key": key, "value": value})
}

fn id(v: &Value) -> Uuid {
    v["uid"].as_str().unwrap().parse().unwrap()
}

/// The key `env` with the values `prod` and `dev`.
pub(super) fn env_key() -> Value {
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
    pub(super) async fn does(&self, method: &str, uri: &str, body: Value) -> Value {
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
/// writes. So does every write of what is attached, to a project too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_tag_write_rewrites_the_state_key() {
    let e = Env::new().await;
    let mut before = e.raw(ACME_STATE).await;
    for (method, uri, body) in [
        ("POST", KEYS, env_key()),
        ("POST", VALUES, named("test")),
        ("POST", ACME_TAGS, tag("env", "prod")),
        ("POST", WEB_TAGS, tag("env", "prod")),
        ("POST", WEB_TAGS, tag("env", "dev")),
        ("DELETE", &format!("{WEB_TAGS}/env"), json!({})),
        ("DELETE", &format!("{ACME_TAGS}?all=true"), json!({})),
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

    for (source, writes) in [
        // A create; a change or a delete.
        (include_str!("../../tags.rs"), (3, 2)),
        (include_str!("../../tag_bindings.rs"), (2, 1)),
    ] {
        let count = |what: &str| source.matches(what).count();
        let changes = count("Operation::Put {") + count("Operation::Delete {");
        assert_eq!((changes, count(" write_on(")), writes);
        for other in ["write_at(", ".put(", ".delete("] {
            assert_eq!(count(other), 0, "{other}");
        }
    }
}

impl Env {
    /// Stores the tags of `of`, each a value of `key` by their names, as attached to the object that
    /// is there or to `earlier`.
    pub(super) async fn tagged(&self, of: &Scope, key: &Value, value: &str, earlier: Option<Uuid>) {
        let node = match earlier {
            Some(uid) => uid,
            None => uid(&self.store, of).await,
        };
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

    testing::resume_quotas(&e.store).await;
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
    assert!(got.1.to_string().contains("tagBindings?key_uid="));
    refused(got, 400, "take it off first: orgs/acme/projects/web");
    let uid = env["uid"].as_str().unwrap();
    e.does("DELETE", &format!("{WEB_TAGS}?key_uid={uid}"), json!({}))
        .await;
    e.does("DELETE", ENV, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// A key or a value that is attached somewhere is not deleted, as a rule that reads it would change
/// with it, until it is taken off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_that_is_attached_is_not_deleted() {
    for (tags, on) in [
        (ACME_TAGS, "first: orgs/acme"),
        (WEB_TAGS, "first: orgs/acme/projects/web"),
    ] {
        let e = Env::new().await;
        e.does("POST", KEYS, env_key()).await;
        e.does("POST", tags, tag("env", "prod")).await;
        for uri in [PROD, ENV] {
            refused(e.key("DELETE", uri, json!({})).await, 400, on);
        }
        e.does("DELETE", &format!("{tags}/env"), json!({})).await;
        for uri in [PROD, ENV] {
            e.does("DELETE", uri, json!({})).await;
        }
        e.store.shutdown().await.unwrap();
    }
}

/// A value that is attached once the delete of it, or of its key, has looked where it is: the delete
/// looks again. What it had read of the tags does not say so: the organization's state key does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_attached_while_it_is_deleted_is_kept() {
    for uri in [PROD, ENV] {
        for tags in [ACME_TAGS, WEB_TAGS] {
            let e = Env::new().await;
            let env = e.does("POST", KEYS, env_key()).await;
            // Read by the search after the organization's tags and all those of the projects.
            testing::write_project(&e.store, "acme", "old").await;
            let old = Scope::Project {
                org: Name::new("acme").unwrap(),
                project: Name::new("old").unwrap(),
            };
            e.tagged(&old, &env, "prod", Some(Uuid::from_u128(80)))
                .await;
            let (reached, go) = e.store.pause_after_next_get(state_key(&old).unwrap());
            let attached = async {
                reached.await.unwrap();
                e.does("POST", tags, tag("env", "prod")).await;
                drop(go);
            };
            let asked = ("DELETE", uri, json!({}));
            let (status, v) = e.call_beside(Roles::default(), asked, attached).await;
            assert_eq!(status, 400, "{v}");
            assert!(v.contains("is attached to something"), "{v}");
            assert_eq!(e.does("GET", ENV, json!({})).await, env);
            e.store.shutdown().await.unwrap();
        }
    }
}

/// The other order: a value that is deleted, by itself or with its key, once the attach has read it
/// is not attached. Nor is any to a project, or an organization, whose delete began meanwhile, nor to a
/// project that was made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tag_deleted_while_it_is_attached_is_not_there() {
    for tags in [ACME_TAGS, WEB_TAGS] {
        for uri in [PROD, ENV] {
            let e = Env::new().await;
            e.does("POST", KEYS, env_key()).await;
            let (reached, go) = e.store.pause_after_next_get(at(ENV_KEY));
            let deleted = async {
                reached.await.unwrap();
                e.does("DELETE", uri, json!({})).await;
                drop(go);
            };
            let asked = ("POST", tags, tag("env", "prod"));
            let (status, v) = e.call_beside(Roles::default(), asked, deleted).await;
            assert_eq!(status, 400, "{v}");
            assert!(v.contains("there is no orgs/acme/tagKeys/env"), "{v}");
            let left = e.does("GET", tags, json!({})).await;
            assert_eq!(left["items"], json!([]));
            e.store.shutdown().await.unwrap();
        }
    }
    for (tags, of, change, status, why) in [
        (
            WEB_TAGS,
            web(),
            Meanwhile::DeleteBegan,
            400,
            "is being deleted",
        ),
        (
            WEB_TAGS,
            web(),
            Meanwhile::MadeAgain,
            409,
            "changed: read it again",
        ),
        (
            ACME_TAGS,
            org(),
            Meanwhile::DeleteBegan,
            400,
            "is being deleted",
        ),
        (
            WEB_TAGS,
            org(),
            Meanwhile::DeleteBegan,
            400,
            "is being deleted",
        ),
    ] {
        let e = Env::new().await;
        e.does("POST", KEYS, env_key()).await;
        let was = uid(&e.store, &of).await;
        let (reached, go) = e.store.pause_after_next_get(at(ENV_KEY));
        let meanwhile = async {
            reached.await.unwrap();
            change_state(&e.st, &of, was, change).await;
            drop(go);
        };
        let asked = ("POST", tags, tag("env", "prod"));
        let (got, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
        assert_eq!(got, status, "{tags} {change:?}: {v}");
        assert!(v.contains(why), "{v}");
        for of in [org(), web()] {
            let stored = e.store.get(&at(&tags_of(&of))).await.unwrap();
            assert!(stored.is_none());
        }
        e.store.shutdown().await.unwrap();
    }
}

/// All the tags are taken off only when that is said: a parameter that is mistyped, or none, or both
/// take off nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_tags_are_taken_off_only_when_asked() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.does("POST", WEB_TAGS, tag("env", "prod")).await;
    let before = e.raw(&tags_of(&web())).await;
    let uid = env["uid"].as_str().unwrap();
    for query in [
        String::new(),
        "?all=false".into(),
        "?key=env".into(),
        format!("?keyUid={uid}"),
        format!("?all=true&keyUid={uid}"),
        format!("?all=true&key_uid={uid}"),
    ] {
        let uri = format!("{WEB_TAGS}{query}");
        assert_eq!(e.key("DELETE", &uri, json!({})).await.0, 400, "{query}");
        assert_eq!(e.raw(&tags_of(&web())).await, before, "{query}");
    }
    e.does("DELETE", &format!("{WEB_TAGS}?all=true"), json!({}))
        .await;
    e.store.shutdown().await.unwrap();
}

/// A project has its organization's tags and its own, its own value where both have the key. A value
/// takes the place of another of its key; the one that is there already is not written again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrator_attaches_tags() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let ada = async |method, uri: &str, body| {
        let (status, v) = e.says(e.user("ada"), (method, uri, body)).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
        v
    };
    let env = e.does("POST", KEYS, env_key()).await;
    let mut tier = named("tier");
    tier["values"] = json!([named("gold")]);
    e.does("POST", KEYS, tier).await;

    let on_org = ada("POST", ACME_TAGS, tag("env", "prod")).await;
    assert_eq!(
        on_org,
        json!({
            "node": {"kind": "organization", "org": "acme"},
            "key": "env", "key_uid": env["uid"],
            "value": "prod", "value_uid": env["values"][0]["uid"],
        })
    );
    let list = async |uri: &str| e.does("GET", uri, json!({})).await["items"].clone();
    assert_eq!(list(ACME_TAGS).await, json!([on_org]));
    assert_eq!(list(WEB_TAGS).await, json!([on_org]));
    let own = ada("POST", WEB_TAGS, tag("env", "prod")).await;
    assert_eq!(own["node"]["project"], "web");
    let own = ada("POST", WEB_TAGS, tag("env", "dev")).await;
    assert_eq!(list(WEB_TAGS).await, json!([own]));
    let before = e.raw(&tags_of(&web())).await;
    ada("POST", WEB_TAGS, tag("env", "dev")).await;
    assert_eq!(e.raw(&tags_of(&web())).await, before);
    ada("POST", WEB_TAGS, tag("tier", "gold")).await;
    let both = list(WEB_TAGS).await;
    assert_eq!(both.as_array().unwrap().len(), 2);
    let first = format!("{WEB_TAGS}?page_size=1");
    let page = e.does("GET", &first, json!({})).await;
    assert_eq!(page["items"], json!([both[0]]));
    let token = page["next_page_token"].as_str().unwrap();
    let next = format!("{first}&page_token={token}");
    let last = e.does("GET", &next, json!({})).await;
    assert_eq!(last, json!({"items": [both[1]]}));
    // The tag that the token names was taken off in between, here and on the organization.
    for of in [WEB_TAGS, ACME_TAGS] {
        ada("DELETE", &format!("{of}/env"), json!({})).await;
    }
    assert_eq!(e.does("GET", &next, json!({})).await, last);
    ada("POST", ACME_TAGS, tag("env", "prod")).await;
    ada("POST", WEB_TAGS, tag("env", "dev")).await;
    let bad = format!("{WEB_TAGS}?page_token=env");
    refused(e.key("GET", &bad, json!({})).await, 400, "page_token");
    assert_eq!(list(ACME_TAGS).await, json!([on_org]));

    let of_tier = format!("{WEB_TAGS}/tier");
    ada("DELETE", &of_tier, json!({})).await;
    refused(e.key("DELETE", &of_tier, json!({})).await, 404, "tier");
    let by_uid = format!("{WEB_TAGS}?key_uid={}", env["uid"].as_str().unwrap());
    ada("DELETE", &by_uid, json!({})).await;
    refused(
        e.key("DELETE", &by_uid, json!({})).await,
        404,
        "tagBindings",
    );
    assert_eq!(list(WEB_TAGS).await, json!([on_org]));
    // With the last one the record goes.
    let stored = e.store.get(&at(&tags_of(&web()))).await.unwrap();
    assert!(stored.is_none());

    for (body, why) in [
        (tag("none", "prod"), "there is no orgs/acme/tagKeys/none"),
        (tag("env", "none"), "tagKeys/env/values/none"),
    ] {
        refused(e.key("POST", WEB_TAGS, body).await, 400, why);
    }
    let none = "/v1/orgs/acme/projects/none/tagBindings";
    let asked = e.key("POST", none, tag("env", "prod")).await;
    refused(asked, 404, "projects/none");
    e.store.shutdown().await.unwrap();
}

/// Who attaches a tag to a project, or takes one off, holds that on the organization: a rule on the
/// project could otherwise be lifted by its own administrator. They read them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_s_administrator_attaches_no_tag() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    e.does("POST", WEB_TAGS, tag("env", "prod")).await;
    let before = e.raw(&tags_of(&web())).await;
    e.grant(&web(), "admin", "of-web").await;
    e.grant(&org(), "editor", "eddy").await;
    let one = format!("{WEB_TAGS}/env");
    let all = format!("{WEB_TAGS}?all=true");
    let by_uid = format!("{WEB_TAGS}?key_uid={}", env["uid"].as_str().unwrap());
    for who in ["of-web", "eddy", "nobody"] {
        for (method, uri, body, needs) in [
            (
                "POST",
                WEB_TAGS,
                tag("env", "dev"),
                "iam.tagBindings.create",
            ),
            ("DELETE", &one, json!({}), "iam.tagBindings.delete"),
            ("DELETE", &by_uid, json!({}), "iam.tagBindings.delete"),
            ("DELETE", &all, json!({}), "iam.tagBindings.delete"),
        ] {
            refused(e.says(e.user(who), (method, uri, body)).await, 403, needs);
        }
        let reads = if who == "nobody" { 403 } else { 200 };
        assert_eq!(e.status(e.user(who), "GET", WEB_TAGS).await, reads);
    }
    assert_eq!(e.status(e.user("of-web"), "GET", ACME_TAGS).await, 403);
    assert_eq!(e.raw(&tags_of(&web())).await, before);
    e.store.shutdown().await.unwrap();
}

/// Who attaches in the place of another value takes that one off, and is asked for it: here somebody
/// allowed the one and not the other, whom no role that there is makes, but a deny rule on the
/// organization does. One on the project does not: a project's tags are changed with a permission on the
/// organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_is_replaced_by_who_may_take_it_off() {
    #[derive(Debug)]
    struct NoDelete(As);
    impl Evaluator for NoDelete {
        fn who(&self, principal: &Principal) -> Who {
            self.0.who(principal)
        }
        fn decide(
            &self,
            facts: &Facts,
            who: &Who,
            permission: Permission,
            scope: torngat_iam::Scope<'_>,
        ) -> Result<Outcome, Undecided> {
            if permission == Permission::IamTagBindingsDelete {
                return Ok(Outcome::Deny {
                    held_by: Vec::new(),
                    rules: Vec::new(),
                    missing_tags: Default::default(),
                });
            }
            self.0.decide(facts, who, permission, scope)
        }
    }
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.does("POST", KEYS, env_key()).await;
    let ada = async |value| {
        let who = NoDelete(e.user("ada"));
        e.says(who, ("POST", WEB_TAGS, tag("env", value))).await
    };
    assert_eq!(ada("prod").await.0, 200);
    assert_eq!(ada("prod").await.0, 200);
    let before = e.raw(&tags_of(&web())).await;
    refused(ada("dev").await, 403, "iam.tagBindings.delete");
    assert_eq!(e.raw(&tags_of(&web())).await, before);

    let deny = async |on: &Scope, name| {
        let mut rule = e.rule_on(on, name).await;
        rule["spec"]["sets"] = json!([]);
        rule["spec"]["permissions"] = json!(["iam.tagBindings.delete"]);
        e.put_rule(name, rule.to_string().into_bytes()).await;
    };
    let ada = async |value| {
        let asked = ("POST", WEB_TAGS, tag("env", value));
        e.says(e.user("ada"), asked).await
    };
    deny(&org(), "keep-tags").await;
    let (status, v) = ada("dev").await;
    let by = denied_by("iam.tagBindings.delete", "orgs/acme", &["keep-tags"]);
    assert_eq!((status.as_u16(), &v["error"]["details"]), (403, &by), "{v}");
    assert_eq!(e.raw(&tags_of(&web())).await, before);
    // It takes nothing off.
    assert_eq!(ada("prod").await.0, 200);
    e.no_rule("keep-tags").await;
    deny(&web(), "web-tags").await;
    assert_eq!(ada("dev").await.0, 200);
    assert_ne!(e.raw(&tags_of(&web())).await, before);
    e.store.shutdown().await.unwrap();
}

/// The bound is taken and one more is refused; another value of a key that is there is not one more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tags_of_a_node_are_bounded() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    // Of keys that are gone, as there cannot be more keys than a node can have tags.
    let gone = (1..=torngat_api::tag::MAX_TAGS_PER_NODE as u128).map(Uuid::from_u128);
    let mut tags: Tags = gone.map(|uid| (uid, Uuid::now_v7())).collect();
    let node = uid(&e.store, &web()).await;
    let time = time::OffsetDateTime::UNIX_EPOCH;
    let full = encode_tags(node, &tags, "test", time).unwrap();
    e.put_raw(&tags_of(&web()), full).await;
    let asked = e.key("POST", WEB_TAGS, tag("env", "prod")).await;
    refused(asked, 400, "the most there can be");

    // Their names are not known, and each is taken off by the uid of its key.
    let items = e.does("GET", WEB_TAGS, json!({})).await["items"].clone();
    let first = Uuid::from_u128(1);
    assert_eq!(items[0]["key_uid"], json!(first));
    assert!(items[0].get("key").is_none() && items[0].get("value").is_none());
    e.does("DELETE", &format!("{WEB_TAGS}?key_uid={first}"), json!({}))
        .await;
    tags.remove(&first);
    for (value, at) in [("prod", 0), ("dev", 1)] {
        e.does("POST", WEB_TAGS, tag("env", value)).await;
        tags.insert(id(&env), id(&env["values"][at]));
        let stored = e.raw(&tags_of(&web())).await.value;
        assert_eq!(torngat_iam::decode_tags(node, &stored).unwrap(), tags);
    }
    e.store.shutdown().await.unwrap();
}

/// How many tags count at `tags`.
async fn items(e: &Env, tags: &str) -> usize {
    let all = e.does("GET", tags, json!({})).await;
    all["items"].as_array().unwrap().len()
}

/// Tags that cannot be read are never taken for none: a user is refused everything there, and
/// nothing is attached beside them. The administrator's key takes all of them off, and beside it only the
/// super admin (`the_super_admin_takes_off_tags_that_cannot_be_read`). Those of an earlier
/// object of the name are none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tags_that_cannot_be_read_are_the_key_s_to_take_off() {
    for (of, tags) in [(org(), ACME_TAGS), (web(), WEB_TAGS)] {
        let e = Env::new().await;
        let all = format!("{tags}?all=true");
        let env = e.does("POST", KEYS, env_key()).await;
        e.grant(&org(), "admin", "ada").await;
        let stranger = As::of(Uuid::from_u128(9), "x");
        let before = e.says(stranger.clone(), ("GET", tags, json!({}))).await;
        assert_eq!(before.0, 403);
        e.put(&tags_of(&of), json!({"v": 9, "text": "secret-text"}))
            .await;
        assert_eq!(e.status(e.user("ada"), "GET", NETWORKS).await, 503);
        assert_eq!(e.says(stranger, ("GET", tags, json!({}))).await, before);
        let one = format!("{tags}/env");
        for (method, uri, body) in [
            ("POST", tags, tag("env", "prod")),
            ("DELETE", &one, json!({})),
        ] {
            let got = e.key(method, uri, body).await;
            assert!(!got.1.to_string().contains("secret-text"));
            refused(got, 400, "has tags that cannot be read");
        }
        e.does("DELETE", &all, json!({})).await;
        assert_eq!(e.status(e.user("ada"), "GET", NETWORKS).await, 200);

        e.tagged(&of, &env, "prod", Some(Uuid::from_u128(80))).await;
        assert_eq!(items(&e, tags).await, 0);
        e.does("POST", tags, tag("env", "dev")).await;
        // All of them are nobody else's to take off, also when they can be read: whoever else was
        // let in is refused.
        let mut names = std::collections::BTreeMap::from([("org".into(), "acme".into())]);
        if of == web() {
            names.insert("project".into(), "web".into());
        }
        let asked = crate::tag_bindings::delete_tag_bindings(
            axum::extract::State(e.st.clone()),
            axum::Extension(testing::service_account(1)),
            axum::Extension(let_in(&e.st, &org()).await.unwrap()),
            axum::extract::Path(names),
            Ok(axum::extract::Query::try_from_uri(&all.parse().unwrap()).unwrap()),
        );
        let why = asked.await.err().unwrap();
        assert!(matches!(why, ApiError::KeyOrSuperAdminOnly), "{why:?}");
        assert_eq!(items(&e, tags).await, 1);
        e.does("DELETE", &all, json!({})).await;
        assert_eq!(items(&e, tags).await, 0);
        // With none there, nothing is to be done.
        e.does("DELETE", &all, json!({})).await;
        e.store.shutdown().await.unwrap();
    }
}

/// What a decision is made from has the tags of each node, as they are now. The platform has none,
/// and the administrator's key is decided without any. The organization's deny rules are beside them,
/// for a permission that one can deny.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_is_handed_the_tags() {
    let e = Env::new().await;
    let env = e.does("POST", KEYS, env_key()).await;
    let of = |value: usize| Tags::from([(id(&env), id(&env["values"][value]))]);
    let facts = async |who: Who, on: &Scope, asked| {
        let st = match on {
            Scope::Platform => e.operators(),
            _ => e.st.clone(),
        };
        let read = st.loads.read(&st.seam, &who, on, None, false, asked);
        read.await.unwrap().facts
    };
    let tags = |facts: &Facts| -> Vec<_> { facts.chain.iter().map(|on| on.tags.clone()).collect() };
    let read = async |who, on: &Scope| tags(&facts(who, on, None).await);
    let ada = || Who::User(e.user("ada").0);
    let none = || Some(Tags::new());
    assert_eq!(read(ada(), &web()).await, [none(), none()]);
    e.does("POST", ACME_TAGS, tag("env", "prod")).await;
    assert_eq!(read(ada(), &web()).await, [Some(of(0)), none()]);
    e.does("POST", WEB_TAGS, tag("env", "dev")).await;
    assert_eq!(read(ada(), &web()).await, [Some(of(0)), Some(of(1))]);
    assert_eq!(read(ada(), &org()).await, [Some(of(0))]);
    e.rule(&web(), "suspension").await;
    let asked = Some(Permission::NetworkNetworksCreate);
    let both = facts(ada(), &web(), asked).await;
    assert_eq!(tags(&both), [Some(of(0)), Some(of(1))]);
    let rules = both.rules.unwrap();
    assert_eq!(rules.len(), 1);
    assert!(rules[0].rule.is_ok(), "{rules:?}");
    e.tagged(&web(), &env, "prod", Some(Uuid::from_u128(80)))
        .await;
    assert_eq!(read(ada(), &web()).await, [Some(of(0)), none()]);
    let olga = Who::User(As::operator("olga").0);
    assert_eq!(read(olga, &Scope::Platform).await, [none()]);
    let key = read(Who::Key, &web()).await;
    assert!(key.iter().all(Option::is_none), "{key:?}");
    e.store.shutdown().await.unwrap();
}
