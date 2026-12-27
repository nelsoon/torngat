//! Who can administer an organization, as the platform's operator says it (`:setup` and `:recover`,
//! [`crate::platform::administrators`]), through the gate and decided by the roles in the store.

use torngat_api::identity::MAX_PROVIDERS_PER_ORGANIZATION;

use super::freeze::LEVELS;
use super::grants::{conditions, parsed};
use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

const SETUP: &str = "/v1/platform/organizations/fresh:setup";
const RECOVER: &str = "/v1/platform/organizations/fresh:recover";
const PROVIDERS: &str = "/v1/orgs/fresh/identityProviders";
const CORP: &str = "/v1/orgs/fresh/identityProviders/corp";
const BINDINGS: &str = "/v1/orgs/fresh/roleBindings";
const RULES: &str = "/v1/orgs/fresh/denyRules";
const LAST: &str = "iam/orgs/fresh/providerchange";
const CORP_KEY: &str = "iam/orgs/fresh/providers/corp";

fn fresh() -> Scope {
    Scope::Organization {
        org: Name::new("fresh").unwrap(),
    }
}

fn spec(provider: &str) -> Value {
    json!({"issuer": format!("https://{provider}.example"), "audiences": ["torngat"]})
}

fn new_provider(name: &str) -> (&'static str, String, Value) {
    let uri = format!("{PROVIDERS}?identity_provider_id={name}");
    ("POST", uri, json!({"spec": spec(name)}))
}

/// A request that names `id` of `corp`, with that provider.
fn names(id: &str) -> Value {
    json!({"user": {"provider": "corp", "id": id}, "identity_provider": spec("corp")})
}

/// The same without the provider.
fn names_only(id: &str) -> Value {
    json!({"user": {"provider": "corp", "id": id}})
}

fn why(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

type Stored = Vec<(Key, Versioned)>;

/// The organization `fresh`, with nothing in it.
struct Fresh {
    e: Env,
    uid: Uuid,
}

impl Fresh {
    async fn new() -> Self {
        let e = Env::new().await;
        let made = "/v1/platform/organizations?organization_id=fresh";
        let (status, _, v) = e
            .call(Roles::default(), "POST", made, json!({"spec": {}}))
            .await;
        assert_eq!(status, 200, "{v}");
        let uid = uid(&e.store, &fresh()).await;
        Self { e, uid }
    }

    /// The answer to a request of the administrator's key.
    async fn by_key(&self, method: &str, uri: &str, body: Value) -> (u16, Value) {
        self.by(Roles::default(), method, uri, body).await
    }

    async fn by(
        &self,
        who: impl Evaluator + 'static,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (u16, Value) {
        let (status, _, v) = self.e.call(who, method, uri, body).await;
        (status.as_u16(), parsed(&v))
    }

    async fn ok(&self, method: &str, uri: &str, body: Value) -> Value {
        let (status, v) = self.by_key(method, uri, body).await;
        assert_eq!(status, 200, "{method} {uri}: {v}");
        v
    }

    /// The refusal of a request of the administrator's key, which writes nothing.
    async fn refused(&self, uri: &str, body: Value) -> (u16, Value) {
        let before = self.stored().await;
        let (status, v) = self.by_key("POST", uri, body).await;
        assert_ne!(status, 200, "{uri}: {v}");
        assert_eq!(self.stored().await, before, "{uri}: {v}");
        (status, v)
    }

    async fn stored(&self) -> Stored {
        self.e.store.export().await.unwrap()
    }

    /// The user that the answer `v` names, as they sign in with its provider.
    fn named(&self, v: &Value) -> As {
        let provider = &v["identity_provider"];
        assert_eq!(provider["spec"]["disabled"], json!(false), "{v}");
        let who = &v["role_binding"]["spec"]["principal"];
        assert_eq!(who["provider_uid"], provider["metadata"]["uid"], "{v}");
        let mut one = As::of(self.uid, who["id"].as_str().unwrap());
        one.0.provider_uid = serde_json::from_value(who["provider_uid"].clone()).unwrap();
        one
    }

    /// Whether `who` gives a role on the organization, which only its administrator can.
    async fn administers(&self, who: As) -> bool {
        let all = CORP.trim_end_matches("/corp");
        let one = self.ok("GET", all, json!({})).await["items"][0].clone();
        let body = json!({"spec": {"role": "viewer", "principal": {
            "kind": "user", "provider": one["metadata"]["name"], "id": format!("v{}", Uuid::now_v7()),
        }}});
        self.by(who, "POST", BINDINGS, body).await.0 == 200
    }

    /// The last create or delete of a provider, and the last stop of `corp`, were longer ago.
    async fn a_minute_later(&self) {
        self.e.delete(LAST).await;
        if let Some(record) = self.e.value(CORP_KEY).await {
            let mut record: Value = serde_json::from_slice(&record).unwrap();
            record["status"]["keys_time"] = json!("2026-12-01T00:00:00Z");
            self.e.put(CORP_KEY, record).await;
        }
    }

    /// Its provider `corp` is disabled, as anybody who may do it asks: the etag it has then.
    async fn stop(&self) -> Value {
        let v = self.ok("POST", &format!("{CORP}:disable"), json!({})).await;
        v["metadata"]["etag"].clone()
    }

    async fn end(self) {
        self.e.store.shutdown().await.unwrap();
    }
}

/// An organization with nothing in it gets a provider and an administrator in one request, by a role
/// on the platform: the user signs in with that very provider and gives roles. The same request again
/// changes nothing, also once they did more; with other content it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_organization_is_set_up_once() {
    let f = Fresh::new().await;
    f.e.grant(&Scope::Platform, "platform.admin", "olga").await;
    f.e.grant(&Scope::Platform, "platform.viewer", "vera").await;
    for (who, uri) in [("vera", SETUP), ("vera", RECOVER), ("olga", RECOVER)] {
        let before = f.stored().await;
        let (status, v) = f.by(As::operator(who), "POST", uri, names("ann")).await;
        assert_eq!(status, 403, "{who} {uri}: {v}");
        assert_eq!(f.stored().await, before, "{who} {uri}");
    }
    let setup = async || {
        f.by(As::operator("olga"), "POST", SETUP, names("ann"))
            .await
    };
    let (status, made) = setup().await;
    assert_eq!(status, 200, "{made}");
    let binding = &made["role_binding"];
    assert_eq!(binding["spec"]["role"], "admin");
    assert_eq!(binding["metadata"]["origin"], "setup");
    assert_eq!(binding["metadata"]["node"], json!(node(&fresh())));
    assert_eq!(binding["metadata"]["node_uid"], json!(f.uid));
    assert_eq!(binding["status"], json!({"applies": true}));
    // As it is read afterwards, by the routes of the organization.
    assert_eq!(
        f.ok("GET", CORP, json!({})).await,
        made["identity_provider"]
    );
    let one = binding["metadata"]["uid"].as_str().unwrap();
    let read = f.ok("GET", &format!("{BINDINGS}/{one}"), json!({})).await;
    assert_eq!(read, *binding);
    let ann = f.named(&made);

    let before = f.stored().await;
    assert_eq!(setup().await, (200, made.clone()));
    assert_eq!(f.stored().await, before);
    assert!(f.administers(ann.clone()).await);
    let project = "/v1/orgs/fresh/projects?project_id=web";
    let (status, v) = f
        .by(ann.clone(), "POST", project, json!({"spec": {}}))
        .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(setup().await, (200, made.clone()));

    let mut other_issuer = names("ann");
    other_issuer["identity_provider"] = spec("other");
    let mut other_name = names("ann");
    other_name["user"]["provider"] = json!("second");
    for body in [names("bob"), other_issuer, other_name] {
        let (status, v) = f.refused(SETUP, body).await;
        assert_eq!(status, 409, "{v}");
        assert!(why(&v).contains("not empty"), "{v}");
    }
    // Their role is gone: the setup does not give it again.
    f.ok("POST", RECOVER, names_only("bob")).await;
    f.ok("DELETE", &format!("{BINDINGS}/{one}"), json!({}))
        .await;
    assert_eq!(f.refused(SETUP, names("ann")).await.0, 409);
    assert!(!f.administers(ann).await);
    f.end().await;
}

/// `admin` under a condition is not the administrator that either names: a setup sent again does not
/// find its own, and a recovery writes one without a condition beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrator_under_a_condition_does_not_count() {
    let f = Fresh::new().await;
    for (uri, body) in [(SETUP, names("ann")), (RECOVER, names_only("ann"))] {
        let made = f.ok("POST", uri, body.clone()).await;
        assert_eq!(f.ok("POST", uri, body).await, made, "{uri}");
        let id = &made["role_binding"]["metadata"]["uid"];
        let key = format!("iam/orgs/fresh/bindings/{}", id.as_str().unwrap());
        let mut record: Value = serde_json::from_slice(&f.e.value(&key).await.unwrap()).unwrap();
        record["condition"] = conditions("In production").0;
        f.e.put(&key, record.clone()).await;

        let (status, v) = f.refused(SETUP, names("ann")).await;
        assert_eq!(status, 409, "{uri}: {v}");
        let again = f.ok("POST", RECOVER, names_only("ann")).await;
        let other = &again["role_binding"];
        assert_ne!(other["metadata"]["uid"], *id, "{uri}");
        assert_eq!(other["spec"].get("condition"), None, "{uri}: {other}");
        assert!(f.administers(f.named(&again)).await, "{uri}");
        let kept = f.e.value(&key).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&kept).unwrap(), record);
        f.ok(
            "DELETE",
            &format!("{BINDINGS}/{}", id.as_str().unwrap()),
            json!({}),
        )
        .await;
        let other = other["metadata"]["uid"].as_str().unwrap();
        f.e.delete(&format!("iam/orgs/fresh/bindings/{other}"))
            .await;
    }
    f.end().await;
}

/// Whatever could let somebody in makes an organization not empty, by its key: also a record that
/// cannot be read. What lets nobody in does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setup_asks_for_an_empty_organization() {
    let f = Fresh::new().await;
    for (key, what) in [
        ("iam/orgs/fresh/providers/old", "an identity provider"),
        ("iam/orgs/fresh/bindings/b1", "a role binding"),
        ("tenancy/orgs/fresh/projects/web", "a project"),
        ("tenancy/orgs/fresh/folders/dev", "a project"),
        (
            "iam/orgs/fresh/local/emergency/account",
            "an emergency account",
        ),
        ("iam/orgs/fresh/serviceaccounts/app", "a service account"),
        (
            "iam/orgs/fresh/outside/partner",
            "an agreement with another organization",
        ),
    ] {
        f.e.put_raw(key, b"{".to_vec()).await;
        let (status, v) = f.refused(SETUP, names("ann")).await;
        assert_eq!(status, 409, "{key}: {v}");
        assert!(why(&v).contains(&format!("it has {what}:")), "{key}: {v}");
        f.e.delete(key).await;
    }
    // Those of another organization, whose name begins the same, are not its own.
    f.e.put_raw("iam/orgs/fresh2/bindings/b1", b"{".to_vec())
        .await;
    f.e.put_raw("iam/orgs/fresh/roles/ops", b"{".to_vec()).await;
    // A code that waits: its use asks for an empty organization again
    // (`empty_is_asked_again_when_a_first_code_is_used`).
    f.e.put_raw("iam/emergency/orgs/fresh", b"{".to_vec()).await;
    f.ok("POST", SETUP, names("ann")).await;
    f.end().await;
}

/// The first administrator is a person of a provider that the request brings: nothing else is taken.
/// Neither is done for the platform's own organization, for one that is not there, nor for one that is
/// being deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_for_nobody_is_refused() {
    let f = Fresh::new().await;
    let mut group = names("dev");
    group["user"]["kind"] = json!("group");
    let mut stopped = names("ann");
    stopped["identity_provider"]["disabled"] = json!(true);
    let mut unusable = names("ann");
    unusable["identity_provider"]["issuer"] = json!("http://corp.example");
    let mut ahead = names("ann");
    ahead["identity_provider"]["tokens_not_before"] = json!("2999-01-01T00:00:00Z");
    let mut unknown = names("ann");
    unknown["identity_provider"]["claims"] = json!(1);
    for body in [group, stopped, unusable, ahead, unknown] {
        for uri in [SETUP, RECOVER] {
            let (status, v) = f.refused(uri, body.clone()).await;
            assert_eq!(status, 400, "{uri} {body}: {v}");
        }
    }
    let (status, v) = f.refused(SETUP, names_only("ann")).await;
    assert_eq!(status, 400, "{v}");
    for act in ["setup", "recover"] {
        for (org, code) in [("system", 400), ("none", 404)] {
            let uri = format!("/v1/platform/organizations/{org}:{act}");
            let (status, v) = f.refused(&uri, names("ann")).await;
            assert_eq!(status, code, "{uri}: {v}");
        }
    }
    change_state(&f.e.st, &fresh(), f.uid, Meanwhile::DeleteBegan).await;
    for uri in [SETUP, RECOVER] {
        let (status, v) = f.refused(uri, names("ann")).await;
        assert_eq!(status, 400, "{uri}: {v}");
        assert!(why(&v).contains("is being deleted"), "{v}");
    }
    f.end().await;
}

/// What comes between a setup's reads and its write is not overwritten: the organization is not empty
/// any more, or it is frozen. A write that leaves it empty does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setup_is_written_on_what_it_read() {
    let (method, uri, body) = new_provider("second");
    let freeze = json!({"organization": "fresh", "level": "changes", "reason": "unpaid"});
    let role = json!({"permissions": ["network.networks.list"]});
    let account = "/v1/orgs/fresh/serviceAccounts?service_account_id=app";
    let partner = "/v1/orgs/fresh/outsideOrganizations/partner";
    let agreement = json!({"lets_in": false, "lets_out": true});
    for (method, uri, body, want) in [
        (method, uri.as_str(), body, 409),
        ("POST", account, json!({}), 409),
        ("PUT", partner, agreement, 409),
        ("POST", "/v1/platform/freezes", freeze, 403),
        ("POST", "/v1/orgs/fresh/roles?role_id=ops", role, 200),
    ] {
        let f = Fresh::new().await;
        let state = state_key(&fresh()).unwrap();
        let (read, go) = f.e.store.pause_after_next_get(state);
        let meanwhile = async {
            read.await.unwrap();
            f.ok(method, uri, body).await;
            drop(go);
        };
        let key = Roles::default();
        let asked = ("POST", SETUP, names("ann"));
        let (status, v) = f.e.call_beside(key, asked, meanwhile).await;
        assert_eq!(status, want, "{uri}: {v}");
        let bindings = given_on(&fresh(), "bindings").unwrap();
        let made = f.e.store.list(&bindings, None, 10).await.unwrap().len();
        assert_eq!(made, usize::from(want == 200), "{uri}");
        let corp = f.e.value(CORP_KEY).await;
        assert_eq!(corp.is_some(), want == 200, "{uri}");
        f.end().await;
    }
}

/// A freeze holds a setup back, whatever its level, and not a recovery; the administrator named then
/// can change nothing until it is lifted, and is one afterwards. A setup sent again is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_organization_is_recovered_and_not_set_up() {
    for level in LEVELS {
        let f = Fresh::new().await;
        let freeze = f.e.freeze_to(&fresh(), level).await;
        let (status, v) = f.refused(SETUP, names("ann")).await;
        assert_eq!(status, 403, "{v}");
        assert_eq!(v["error"]["details"][0]["reason"], "FROZEN", "{v}");
        let made = f.ok("POST", RECOVER, names("ann")).await;
        assert_eq!(made["role_binding"]["metadata"]["origin"], "recovery");
        let ann = f.named(&made);
        assert!(!f.administers(ann.clone()).await, "{level}");
        f.e.lift(&freeze).await;
        assert!(f.administers(ann).await, "{level}");
        f.end().await;

        let f = Fresh::new().await;
        let made = f.ok("POST", SETUP, names("ann")).await;
        f.e.freeze_to(&fresh(), level).await;
        assert_eq!(f.ok("POST", SETUP, names("ann")).await, made);
        f.end().await;
    }
}

/// What an organization can be like when nobody administers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Was {
    Empty,
    NoRole,
    Stopped,
    OtherProviders,
    NoRoomForAProvider,
    UnreadableProvider,
    OtherUnreadableProvider,
    UnreadableBinding,
    NoRoomForABinding,
    Denied,
    Frozen,
}

const EVERY: [Was; 11] = [
    Was::Empty,
    Was::NoRole,
    Was::Stopped,
    Was::OtherProviders,
    Was::NoRoomForAProvider,
    Was::UnreadableProvider,
    Was::OtherUnreadableProvider,
    Was::UnreadableBinding,
    Was::NoRoomForABinding,
    Was::Denied,
    Was::Frozen,
];

impl Fresh {
    async fn make(&self, was: Was) {
        let provider = async |name: &str| {
            let (method, uri, body) = new_provider(name);
            self.ok(method, &uri, body).await;
            self.a_minute_later().await;
        };
        match was {
            Was::Empty => {}
            Was::NoRole => provider("corp").await,
            Was::Stopped => {
                provider("corp").await;
                self.stop().await;
                self.a_minute_later().await;
            }
            Was::OtherProviders => provider("p0").await,
            Was::NoRoomForAProvider => {
                for i in 0..MAX_PROVIDERS_PER_ORGANIZATION {
                    provider(&format!("p{i}")).await;
                }
            }
            Was::UnreadableProvider => self.e.put_raw(CORP_KEY, b"{".to_vec()).await,
            Was::OtherUnreadableProvider => {
                provider("corp").await;
                let old = "iam/orgs/fresh/providers/old";
                self.e.put_raw(old, b"{".to_vec()).await;
            }
            Was::UnreadableBinding => {
                let damaged = "iam/orgs/fresh/bindings/b1";
                self.e.put_raw(damaged, b"{".to_vec()).await;
            }
            Was::NoRoomForABinding => {
                provider("corp").await;
                for _ in 0..MAX_ROLE_BINDINGS_PER_NODE {
                    self.e.grant(&fresh(), "admin", "gone").await;
                }
            }
            Was::Denied => {
                provider("corp").await;
                let rule = json!({
                    "node": node(&fresh()),
                    "spec": {"principals": [{"kind": "users"}],
                             "sets": ["changes"]},
                });
                let new = format!("{RULES}?deny_rule_id=all");
                self.ok("POST", &new, rule).await;
            }
            Was::Frozen => drop(self.e.freeze_to(&fresh(), "stopped").await),
        }
    }

    /// The etag of the record at `key`, readable or not.
    async fn etag(&self, key: &str) -> String {
        let v = self.e.store.get(&at(key)).await.unwrap().unwrap();
        crate::revision::etag(testing::cluster(), v.revision).0
    }

    /// Deletes the provider `name`, whose record cannot be read, as the refusal says.
    async fn delete_unreadable(&self, name: &str) {
        let etag = self.etag(&format!("iam/orgs/fresh/providers/{name}")).await;
        let etag = etag.replace('"', "%22");
        let one = format!("{PROVIDERS}/{name}?etag={etag}");
        self.ok("DELETE", &one, json!({})).await;
        self.a_minute_later().await;
    }
}

/// Whatever an organization is like, an administrator's key names somebody who administers it then,
/// if with a request before that the refusal tells of. This is the last way in: a state added to an
/// organization that can keep everybody out gets a line here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_state_of_an_organization_has_a_way_in() {
    for was in EVERY {
        let f = Fresh::new().await;
        f.make(was).await;
        let mut asked = names("ann");
        let refusal = async |body: &Value, code: u16, says: &str| {
            let (status, v) = f.refused(RECOVER, body.clone()).await;
            assert_eq!(status, code, "{was:?}: {v}");
            assert!(why(&v).contains(says), "{was:?}: {v}");
        };
        match was {
            Was::Stopped => {
                refusal(&asked, 400, "is disabled").await;
                asked["identity_provider_etag"] = json!(f.etag(CORP_KEY).await);
            }
            Was::NoRoomForAProvider => {
                refusal(&asked, 400, "4 identity providers").await;
                asked = names_only("ann");
                asked["user"]["provider"] = json!("p2");
            }
            Was::UnreadableProvider => {
                refusal(&asked, 400, "corp cannot be read: delete it first").await;
                f.delete_unreadable("corp").await;
                // Its name is never another provider's.
                refusal(&asked, 409, "corp").await;
                asked["user"]["provider"] = json!("next");
            }
            Was::OtherUnreadableProvider => {
                refusal(&asked, 400, "old cannot be read: delete it first").await;
                f.delete_unreadable("old").await;
            }
            Was::NoRoomForABinding => {
                refusal(&asked, 400, "256 role bindings").await;
                let one = &f.e.ids(&fresh()).await[0];
                f.ok("DELETE", &format!("{BINDINGS}/{one}"), json!({}))
                    .await;
            }
            _ => {}
        }
        let v = f.ok("POST", RECOVER, asked.clone()).await;
        let ann = f.named(&v);
        match was {
            // The rule holds the new administrator too, but not from deleting it.
            Was::Denied => {
                assert!(!f.administers(ann.clone()).await);
                let gone = format!("{RULES}/all");
                let (status, v) = f.by(ann.clone(), "DELETE", &gone, json!({})).await;
                assert_eq!(status, 200, "{v}");
            }
            Was::Frozen => {
                let freezes = f.ok("GET", "/v1/platform/freezes", json!({})).await;
                f.e.lift(freezes["items"][0]["uid"].as_str().unwrap()).await;
            }
            Was::NoRoomForABinding => {
                let one = &f.e.ids(&fresh()).await[0];
                f.ok("DELETE", &format!("{BINDINGS}/{one}"), json!({}))
                    .await;
            }
            _ => {}
        }
        assert!(f.administers(ann).await, "{was:?}");
        // Sent again it finds them, and makes no second role binding.
        let before = f.stored().await;
        assert_eq!(f.ok("POST", RECOVER, asked).await, v, "{was:?}");
        assert_eq!(f.stored().await, before, "{was:?}");
        f.end().await;
    }
}

/// A recovery takes the organization's provider as it is, and never one that is not as the request
/// says; a disabled one it enables only as the request read it: a stop that came later stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_enables_only_what_it_read() {
    let f = Fresh::new().await;
    f.refused(RECOVER, names_only("ann")).await;
    let (method, uri, body) = new_provider("corp");
    let made = f.ok(method, &uri, body).await;
    let mut other = names("ann");
    other["identity_provider"]["audiences"] = json!(["another"]);
    let (status, v) = f.refused(RECOVER, other).await;
    assert_eq!(status, 409, "{v}");

    let old = made["metadata"]["etag"].clone();
    f.stop().await;
    let asked = |etag: &Value| {
        let mut body = names_only("ann");
        body["identity_provider_etag"] = etag.clone();
        body
    };
    assert_eq!(f.refused(RECOVER, asked(&old)).await.0, 409);
    let state = state_key(&fresh()).unwrap();
    f.a_minute_later().await;
    let read_then = json!(f.etag(CORP_KEY).await);
    let (read, go) = f.e.store.pause_after_next_get(state);
    let again = async {
        read.await.unwrap();
        f.stop().await;
        drop(go);
    };
    let key = Roles::default();
    let recover = ("POST", RECOVER, asked(&read_then));
    let (status, v) = f.e.call_beside(key, recover, again).await;
    assert_eq!(status, 409, "{v}");
    let corp = f.ok("GET", CORP, json!({})).await;
    assert_eq!(corp["spec"]["disabled"], true, "the later stop stays");
    assert!(f.e.ids(&fresh()).await.is_empty(), "and nobody got a role");

    let v = f
        .ok("POST", RECOVER, asked(&corp["metadata"]["etag"]))
        .await;
    assert_eq!(v["identity_provider"], f.ok("GET", CORP, json!({})).await);
    assert_eq!(
        v["identity_provider"]["metadata"]["uid"],
        made["metadata"]["uid"]
    );
    assert!(f.administers(f.named(&v)).await);
    f.end().await;
}

/// A recovery keeps the minutes of the organization's own requests: one that records a provider waits for
/// the last create or delete of one, and one that enables a provider for its last stop. The keys that were
/// fetched before the enable count for nothing after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_waits_its_minute() {
    let f = Fresh::new().await;
    let waits = async |body: Value| {
        let (status, v) = f.refused(RECOVER, body).await;
        assert_eq!(status, 429, "{v}");
    };
    let (method, uri, body) = new_provider("old");
    f.ok(method, &uri, body).await;
    waits(names("ann")).await;
    f.a_minute_later().await;
    let old = format!("{PROVIDERS}/old");
    f.ok("POST", &format!("{old}:disable"), json!({})).await;
    f.ok("DELETE", &old, json!({})).await;
    waits(names("ann")).await;
    f.a_minute_later().await;
    f.ok("POST", RECOVER, names("ann")).await;

    let mut asked = names_only("bob");
    asked["identity_provider_etag"] = f.stop().await;
    waits(asked.clone()).await;
    f.a_minute_later().await;
    asked["identity_provider_etag"] = json!(f.etag(CORP_KEY).await);
    let generation = async || {
        let record = f.e.value(CORP_KEY).await.unwrap();
        let record: Value = serde_json::from_slice(&record).unwrap();
        record["status"]["keys_generation"].as_u64().unwrap()
    };
    let before = generation().await;
    f.ok("POST", RECOVER, asked).await;
    assert!(generation().await > before);
    f.end().await;
}

/// A recovery is a warning that names the key, the organization and its uid, for an alert; one that
/// found all of it there, and a setup, are not.
#[tokio::test]
async fn a_recovery_is_a_warning_in_the_log() {
    let f = Fresh::new().await;
    let (_set, lines) = crate::places::tests::logged("");
    f.ok("POST", SETUP, names("ann")).await;
    f.ok("POST", RECOVER, names("ann")).await;
    f.ok("POST", RECOVER, names("bob")).await;
    let lines = lines();
    let alerts: Vec<_> = lines
        .iter()
        .filter(|l| l.contains("operator_recovery"))
        .collect();
    assert_eq!(alerts.len(), 1, "{lines:?}");
    let one = alerts[0];
    let uid = format!("uid={}", f.uid);
    for said in [
        "WARN",
        "object=orgs/fresh ",
        &uid,
        "by_name=test",
        "known=true",
    ] {
        assert!(one.contains(said), "{said}: {one}");
    }
    // Who was named is in the line of the role binding.
    let named = lines.iter().filter(|l| l.contains("role binding created"));
    let named: Vec<_> = named.collect();
    assert_eq!(named.len(), 2, "{lines:?}");
    assert!(
        named[1].contains("bob") && named[1].contains("Recovery"),
        "{}",
        named[1]
    );
    f.end().await;
}
