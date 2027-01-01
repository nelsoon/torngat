//! What the gate reads for a decision, and what it decides from it: with users that no provider
//! vouches for yet, and role bindings and providers written into the store by hand. The routes that
//! write role bindings are in `grants`.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::iam::{
    AccountOwner, MAX_ACCOUNT_ADDRESSES, MAX_CUSTOM_ROLES_PER_OWNER, MAX_PRINCIPAL_ID_LEN,
    MAX_ROLE_BINDING_RECORD_LEN, MAX_ROLE_BINDINGS_PER_NODE, MAX_ROLE_RECORD_LEN, UsableFrom,
};
use torngat_api::network::IpRange;
use torngat_api::tenancy::MAX_FOLDER_DEPTH;
use torngat_iam::{
    CatalogueError, Evaluator, MAX_CONDITION_BYTES_PER_NODE, MAX_CONDITIONS_PER_NODE,
    MAX_DENY_RULE_RECORD_LEN, MAX_FORMULAS_ASKED, MAX_NODE_TAGS_RECORD_LEN, Outcome, Permission,
    Principal, Roles, Undecided, User,
};
use torngat_members::leader::{Answer, ReadIndexed};
use torngat_store::{MAX_SET_BYTES, MAX_SET_ROWS, Precondition, Store};
use tower::ServiceExt as _;
use uuid::Uuid;

use super::switched::{By, Guest};
use super::*;
use crate::routes::{self, Side};
use crate::{AppState, testing};

const IDP: Uuid = Uuid::from_u128(7);
const PLATFORM_IDP: Uuid = Uuid::from_u128(8);
const PROVIDERS: &str = "/v1/orgs/acme/identityProviders";
const PROVIDER: &str = "/v1/orgs/acme/identityProviders/idp";
const NEW_PROVIDER: &str = "/v1/orgs/acme/identityProviders?identity_provider_id=new";
const IDP_KEY: &str = "iam/orgs/acme/providers/idp";

/// Decides by the roles `1`, and takes the caller, whoever it is, for the user `0`.
#[derive(Debug, Clone)]
pub(crate) struct As(User, Roles);

impl As {
    /// `id` of the provider of the organization `org`.
    pub(crate) fn of(org: Uuid, id: &str) -> Self {
        Self(
            User {
                owner: Owner::Organization(org),
                provider_uid: IDP,
                id: id.into(),
                groups: torngat_api::identity::Groups::NotStated,
                super_admin: false,
            },
            Roles::default(),
        )
    }

    /// The super admin `account` of the organization `org`.
    fn super_admin(org: Uuid, account: Uuid) -> Self {
        let mut one = Self::of(org, "account");
        (one.0.provider_uid, one.0.super_admin) = (account, true);
        one.0.groups = torngat_api::identity::Groups::Stated(Vec::new());
        one
    }

    /// `id` of the platform's provider.
    fn operator(id: &str) -> Self {
        Self(
            User {
                owner: Owner::Platform,
                provider_uid: PLATFORM_IDP,
                id: id.into(),
                groups: torngat_api::identity::Groups::NotStated,
                super_admin: false,
            },
            Roles::default(),
        )
    }
}

impl Evaluator for As {
    fn who(&self, _: &Principal) -> Who {
        Who::User(self.0.clone())
    }

    fn decide(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        self.1.decide(facts, who, permission, scope)
    }

    fn may_give(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        gives: &torngat_iam::Gives,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<torngat_iam::Give, Undecided> {
        self.1.may_give(facts, who, permission, gives, scope)
    }

    fn decide_for_giving(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        self.1.decide_for_giving(facts, who, permission, scope)
    }

    fn formulas_asked<'a>(
        &self,
        facts: &'a Facts,
        who: &Who,
        permission: Permission,
        gives: Option<&torngat_iam::Gives>,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<BTreeMap<&'a Formula, torngat_iam::FormulaOf>, Undecided> {
        self.1.formulas_asked(facts, who, permission, gives, scope)
    }

    fn explain<'a>(
        &self,
        facts: &'a Facts,
        who: &Who,
        asked: &torngat_api::iam::Principal,
        permission: Permission,
        scope: torngat_iam::Scope<'_>,
        outcome: &Result<Outcome, Undecided>,
    ) -> Result<torngat_iam::Explained<'a>, torngat_iam::Unexplained> {
        (self.1).explain(facts, who, asked, permission, scope, outcome)
    }

    fn with_stored(
        &self,
        stored: StoredRoles,
    ) -> Result<Option<Arc<dyn Evaluator>>, CatalogueError> {
        Ok(Some(Arc::new(Self(self.0.clone(), self.1.with(stored)?))))
    }

    fn custom_roles(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: torngat_iam::Scope<'_>,
    ) -> Vec<torngat_api::iam::RoleName> {
        self.1.custom_roles(facts, who, permission, scope)
    }

    fn damaged<'a>(&self, facts: &'a Facts) -> Vec<(&'a Node, &'a str, NotApplied)> {
        self.1.damaged(facts)
    }
}

/// The record of the provider `idp` of `of`.
fn provider(of: &Scope, uid: Uuid) -> Value {
    json!({
        "metadata": {"name": "idp", "scope": of, "uid": uid, "generation": 1},
        "spec": {"issuer": "https://idp.example", "audiences": ["torngat"], "disabled": false},
    })
}

fn org() -> Scope {
    Scope::Organization {
        org: Name::new("acme").unwrap(),
    }
}

fn web() -> Scope {
    Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("web").unwrap(),
    }
}

/// The API on a store with the project `web` of the organization `acme`, a provider of each, and
/// what is needed to write more.
struct Env {
    st: AppState,
    store: Store,
    acme: Uuid,
    _dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        testing::write_project(&store, "acme", "web").await;
        let st = testing::state_of(Side::Tenant, &store, dir.path());
        let acme = uid(&store, &org()).await;
        let e = Self {
            st,
            store,
            acme,
            _dir: dir,
        };
        e.put("iam/platform/state", json!({"v": 1})).await;
        e.put(IDP_KEY, provider(&org(), IDP)).await;
        e.put(
            "iam/platform/providers/idp",
            provider(&Scope::Platform, PLATFORM_IDP),
        )
        .await;
        e
    }

    /// The state as the operators' program has it: `st` is the customers'.
    fn operators(&self) -> crate::AppState {
        testing::given_to(Side::Platform, self.st.clone())
    }

    /// The state as the program that serves `on` has it.
    fn st_on(&self, on: &Scope) -> crate::AppState {
        match on {
            Scope::Platform => self.operators(),
            _ => self.st.clone(),
        }
    }

    async fn put(&self, key: &str, value: Value) {
        self.put_raw(key, value.to_string().into_bytes()).await;
    }

    async fn put_raw(&self, key: &str, value: Vec<u8>) {
        let put = self.store.put(at(key), value, Precondition::None);
        put.await.unwrap();
    }

    /// Grants `role` on `on` to the user `id` of the node's provider: the binding's key.
    async fn grant(&self, on: &Scope, role: &str, id: &str) -> String {
        let of = match on {
            Scope::Platform => None,
            on => Some(uid(&self.store, on).await),
        };
        let binding = Uuid::now_v7();
        let key = format!("iam/{}/bindings/{binding}", on.segments().join("/"));
        self.put(&key, grant(binding, on, of, role, id)).await;
        key
    }

    async fn delete(&self, key: &str) {
        let gone = self.store.delete(at(key), Precondition::None);
        gone.await.unwrap();
    }

    /// The answer to the administrator's request `method uri body`, decided by `evaluator`.
    async fn call(
        &self,
        evaluator: impl Evaluator + 'static,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        self.call_on(None, true, evaluator, method, uri, body).await
    }

    /// Both sides of the API, each on its own handle, their requests decided by `evaluator`.
    fn app(&self, evaluator: Arc<dyn Evaluator>) -> axum::Router {
        testing::both_sides_by(self.st.clone(), |side, st| {
            crate::router_for(Some(side), st, evaluator.clone())
        })
    }

    /// The answer of the side `only` to the request `method uri body` of the administrator, or of a
    /// caller without a `key`, decided by `evaluator`.
    async fn call_on(
        &self,
        only: Option<Side>,
        key: bool,
        evaluator: impl Evaluator + 'static,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let app = match only {
            Some(side) => {
                let st = testing::given_to(side, self.st.clone());
                crate::router_for(only, st, Arc::new(evaluator))
            }
            None => self.app(Arc::new(evaluator)),
        };
        let caller = if key {
            testing::admin()
        } else {
            testing::proved(None)
        };
        let r = Request::builder().method(method).uri(uri);
        let r = r
            .header(header::CONTENT_TYPE, "application/json")
            .extension(caller)
            .body(Body::from(body.to_string()))
            .unwrap();
        let (head, body) = app.oneshot(r).await.unwrap().into_parts();
        let body = to_bytes(body, usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        (head.status, head.headers, body)
    }

    async fn status(&self, who: impl Evaluator + 'static, method: &str, uri: &str) -> StatusCode {
        self.call(who, method, uri, network()).await.0
    }

    fn user(&self, id: &str) -> As {
        As::of(self.acme, id)
    }
}

fn at(key: &str) -> Key {
    let mut segs = key.split('/');
    Key::new(segs.next().unwrap(), segs).unwrap()
}

async fn uid(store: &Store, of: &Scope) -> Uuid {
    let v = store.get(&state_key(of).unwrap()).await.unwrap().unwrap();
    read_state(of, &v).unwrap().uid
}

/// The node of a scope, for a stored record or a body.
fn node(of: &Scope) -> Node {
    of.into()
}

fn grant(id: Uuid, on: &Scope, node_uid: Option<Uuid>, role: &str, who: &str) -> Value {
    let provider = if node_uid.is_some() {
        IDP
    } else {
        PLATFORM_IDP
    };
    let mut record = json!({
        "v": 1, "uid": id, "node": node(on), "role": role,
        "principal": {
            "kind": "user", "provider": "idp", "provider_uid": provider, "id": who,
        },
        "create_time": "2026-12-22T00:00:00Z", "created_by": "test", "origin": "direct",
    });
    if let Some(uid) = node_uid {
        record["node_uid"] = json!(uid);
    }
    record
}

fn network() -> Value {
    json!({"spec": {"private": {"cidr": "10.0.0.0/24"}}})
}

const NETWORKS: &str = "/v1/orgs/acme/projects/web/networks";
const NEW_NETWORK: &str = "/v1/orgs/acme/projects/web/networks?network_id=n1";

/// #145: where things are is read with a role on the platform. The administrator of an organization,
/// and of the project the things are in, is refused it for that project too, and so is the
/// platform's viewer (owner's decision Q652 a): only the platform's administrator reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn placement_is_the_operator_s() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    e.grant(&web(), "admin", "ann").await;
    e.grant(&Scope::Platform, "platform.viewer", "vera").await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    for kind in ["instances", "volumes", "images"] {
        for query in ["", "?org=acme&project=web"] {
            let uri = format!("/v1/platform/placement/{kind}{query}");
            for who in [e.user("ann"), As::operator("vera")] {
                let (status, _, v) = e.call(who, "GET", &uri, json!(null)).await;
                assert_eq!(status, 403, "{uri}: {v}");
                let v: Value = serde_json::from_str(&v).unwrap();
                let lacks = &v["error"]["details"][0];
                assert_eq!(lacks["permission"], "platform.placement.list", "{v}");
                assert_eq!(lacks["roles"], json!(["platform.admin"]));
            }
            let status = e.status(As::operator("olga"), "GET", &uri).await;
            assert_eq!(status, 200, "{uri}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The roles in the store decide: a viewer reads and does not write, an editor writes, a role on
/// the organization reaches its project, one on the project does not reach the organization, and a
/// user without one is refused everywhere. A role binding removed counts for nothing at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stored_roles_decide() {
    use StatusCode as S;
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    let editor = e.grant(&org(), "editor", "eddy").await;
    e.grant(&org(), "auditor", "audrey").await;
    e.grant(&org(), "admin", "ada").await;
    let (vera, eddy, nobody) = (e.user("vera"), e.user("eddy"), e.user("nobody"));
    let (audrey, ada) = (e.user("audrey"), e.user("ada"));
    for (who, method, uri, want) in [
        (&nobody, "GET", NETWORKS, S::FORBIDDEN),
        (&vera, "GET", NETWORKS, S::OK),
        (&vera, "POST", NEW_NETWORK, S::FORBIDDEN),
        (&vera, "GET", "/v1/orgs/acme", S::FORBIDDEN),
        (&vera, "GET", "/v1/platform/nodes", S::FORBIDDEN),
        (&eddy, "GET", "/v1/orgs/acme", S::OK),
        (&eddy, "POST", NEW_NETWORK, S::OK),
        (&eddy, "GET", "/v1/platform/nodes", S::FORBIDDEN),
        (&eddy, "GET", PROVIDERS, S::FORBIDDEN),
        (&audrey, "GET", PROVIDERS, S::OK),
        (&audrey, "GET", PROVIDER, S::OK),
        (&audrey, "POST", NEW_PROVIDER, S::FORBIDDEN),
        (&audrey, "PATCH", PROVIDER, S::FORBIDDEN),
        (&audrey, "DELETE", PROVIDER, S::FORBIDDEN),
        (&ada, "GET", PROVIDER, S::OK),
        // Allowed, then refused by the route: the body is a network, the provider is not disabled.
        (&ada, "POST", NEW_PROVIDER, S::BAD_REQUEST),
        (&ada, "PATCH", PROVIDER, S::BAD_REQUEST),
        (&ada, "DELETE", PROVIDER, S::BAD_REQUEST),
    ] {
        let got = e.status(who.clone(), method, uri).await;
        assert_eq!(got, want, "{} {method} {uri}", who.0.id);
    }
    e.delete(&editor).await;
    let got = e.status(eddy, "GET", NETWORKS).await;
    assert_eq!(got, S::FORBIDDEN, "its role binding is gone");
    // The platform's: another state, its own bindings, its own provider.
    e.grant(&Scope::Platform, "platform.viewer", "olga").await;
    let olga = As::operator("olga");
    let got = e.status(olga.clone(), "GET", "/v1/platform/nodes").await;
    assert_eq!(got, S::OK);
    assert_eq!(e.status(olga, "GET", NETWORKS).await, S::FORBIDDEN);
    e.store.shutdown().await.unwrap();
}

/// The catalog is read in an organization (owner's decision Q718 b): with each predefined role on
/// it, and by the administrator's key. A role on a project of it, on another organization or on the platform is
/// not enough, and that refusal is the same whether the organization is there or not. While it is
/// being deleted it is read as before; once it is gone, or when it never was, the key is told so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catalog_is_read_with_a_role_on_the_organization() {
    use StatusCode as S;
    let e = Env::new().await;
    testing::write_project(&e.store, "other", "web").await;
    let mut fast = torngat_api::view::samples::volume_type();
    fast.metadata.name = Name::new("fast").unwrap();
    fast.metadata.delete_time = None;
    e.put("platform/volumetypes/fast", json!(fast)).await;
    let roles = ["viewer", "editor", "admin", "auditor"];
    for role in roles {
        e.grant(&org(), role, role).await;
    }
    e.grant(&web(), "admin", "pat").await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let refused = [e.user("pat"), e.user("nobody"), As::operator("olga")];
    let state = state_key(&org()).unwrap();
    let kinds = [
        ("images", S::OK),
        ("volumeTypes", S::OK),
        ("networks", S::OK),
        ("images/none", S::NOT_FOUND),
        ("volumeTypes/fast", S::OK),
        ("networks/none", S::NOT_FOUND),
    ];
    let ask = async |who: As, org: &str, of: &str| {
        let uri = format!("/v1/orgs/{org}/catalog/{of}");
        let (status, _, body) = e.call(who, "GET", &uri, json!(null)).await;
        (status, body.replace(&format!("orgs/{org}"), "orgs/ORG"))
    };
    let key = async |org: &str, of: &str| {
        let uri = format!("/v1/orgs/{org}/catalog/{of}");
        e.call(Roles::default(), "GET", &uri, json!(null)).await
    };
    let of_state = |state| StateKey { uid: e.acme, state };
    let at = time::OffsetDateTime::UNIX_EPOCH;
    for being_deleted in [false, true] {
        if being_deleted {
            let deleting = of_state(torngat_api::tenancy::State::Deleting(at));
            e.put_raw(state.as_str(), deleting.encode().unwrap()).await;
        }
        for (of, want) in kinds {
            for role in roles {
                let (status, body) = ask(e.user(role), "acme", of).await;
                assert_eq!(status, want, "{role} {of}, {being_deleted}: {body}");
                // Its own, and not another one's.
                let (status, body) = ask(e.user(role), "other", of).await;
                assert_eq!(status, S::FORBIDDEN, "{role} {of}: {body}");
            }
            let (status, _, body) = key("acme", of).await;
            assert_eq!(status, want, "the key, {of}, {being_deleted}: {body}");
            for who in &refused {
                let there = ask(who.clone(), "acme", of).await;
                assert_eq!(there.0, S::FORBIDDEN, "{} {of}: {}", who.0.id, there.1);
                assert_eq!(there, ask(who.clone(), "none", of).await, "{of}");
            }
        }
    }
    let gone = of_state(torngat_api::tenancy::State::Gone(at));
    e.put_raw(state.as_str(), gone.encode().unwrap()).await;
    for (of, _) in kinds {
        for org in ["acme", "none"] {
            let (status, _, body) = key(org, of).await;
            assert_eq!(status, S::NOT_FOUND, "{org} {of}: {body}");
            assert!(body.contains(&format!("orgs/{org}")), "{of}: {body}");
        }
        assert_eq!(ask(e.user("viewer"), "acme", of).await.0, S::FORBIDDEN);
    }
    e.store.shutdown().await.unwrap();
}

/// Who deletes a project: an administrator of it; an organization: the platform's. The caller is
/// decided on once, so a delete that ends its caller's own role still clears what is left. Sent
/// again it needs the right again: a role on the project went with it, one on its organization did
/// not. An organization's roles end with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_that_ends_its_caller_s_role_still_clears() {
    use StatusCode as S;
    const ORG: &str = "/v1/platform/organizations/acme";
    const OLD: &str = "ops/operations/orgs/acme/projects/web";
    let e = Env::new().await;
    e.grant(&org(), "editor", "eddy").await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&web(), "admin", "pat").await;
    e.grant(&Scope::Platform, "platform.viewer", "vic").await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let left = async |under: &str| {
        let (keyspace, path) = under.split_once('/').unwrap();
        let prefix = Prefix::new(keyspace, path.split('/')).unwrap();
        e.store.list(&prefix, None, 100).await.unwrap().len()
    };
    // More than one page.
    let leave = async || {
        for i in 0..20 {
            e.put(&format!("{OLD}/{i}"), json!({})).await;
        }
    };
    let web = uid(&e.store, &web()).await;
    let web = format!("/v1/orgs/acme/projects/web?uid={web}");
    let (pat, ada, olga) = (e.user("pat"), e.user("ada"), As::operator("olga"));

    leave().await;
    for who in [e.user("eddy"), olga.clone()] {
        assert_eq!(e.status(who, "DELETE", &web).await, S::FORBIDDEN);
    }
    assert_eq!(left(OLD).await, 20);
    assert_eq!(e.status(pat.clone(), "DELETE", &web).await, S::OK);
    assert_eq!(left(OLD).await, 0);
    leave().await;
    assert_eq!(e.status(pat, "DELETE", &web).await, S::FORBIDDEN);
    assert_eq!(left(OLD).await, 20);
    let again = e.status(ada.clone(), "DELETE", &web).await;
    assert_eq!((again, left(OLD).await), (S::NOT_FOUND, 0));

    // The sessions of its people, and the count of them, which end with it.
    let session = format!("sessions/8a/{:062x}/{:032x}", 0, 0);
    for of in ["orgs/acme", "platform"] {
        e.put(&format!("iam/{of}/{session}"), json!({})).await;
        e.put(&format!("iam/{of}/sessioncount"), json!({})).await;
    }
    for who in [ada.clone(), As::operator("vic")] {
        assert_eq!(e.status(who, "DELETE", ORG).await, S::FORBIDDEN);
    }
    assert_eq!(e.status(ada.clone(), "GET", PROVIDERS).await, S::OK);
    assert_eq!(e.status(olga.clone(), "DELETE", ORG).await, S::OK);
    assert_eq!(left("iam/orgs").await, 0);
    assert_eq!(left("iam/platform/sessions").await, 1, "another's stay");
    assert_eq!(e.status(ada, "GET", PROVIDERS).await, S::FORBIDDEN);
    assert_eq!(e.status(olga, "DELETE", ORG).await, S::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

/// The delete of a project is decided once: one whose caller loses the role on it while the
/// controller program is at the end still ends the project and its key. One that was cut after its
/// mark goes on only for a caller who has the right when it is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_goes_on_without_its_caller_s_role_and_is_sent_again_only_with_it() {
    let e = Env::new().await;
    let web_uid = uid(&e.store, &web()).await;
    let uri = format!("/v1/orgs/acme/projects/web?uid={web_uid}");
    let key = at(&format!("keys/projects/{web_uid}"));
    let state = state_key(&web()).unwrap();
    let marked = StateKey {
        uid: web_uid,
        state: torngat_api::tenancy::State::Deleting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let marked = marked.encode().unwrap();
    e.put_raw(state.as_str(), marked.clone()).await;
    let status = e.status(e.user("pat"), "DELETE", &uri).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let still = e.store.get(&state).await.unwrap().unwrap();
    assert_eq!(still.value, marked);
    assert!(e.store.get(&key).await.unwrap().is_none());

    let role = e.grant(&web(), "admin", "pat").await;
    let (reached, release) = e.store.pause_after_next_get(key.clone());
    let revoke = async {
        reached.await.unwrap();
        e.delete(&role).await;
        release.send(()).unwrap();
    };
    let (status, ()) = tokio::join!(e.status(e.user("pat"), "DELETE", &uri), revoke);
    assert_eq!(status, StatusCode::OK);
    assert!(e.store.get(&state).await.unwrap().is_none());
    let tombstone = e.store.get(&key).await.unwrap().unwrap().value;
    let tombstone: Value = serde_json::from_slice(&tombstone).unwrap();
    assert!(tombstone["destroyed"].is_string());
    e.store.shutdown().await.unwrap();
}

/// I5: a user without the permission gets the same answer, byte for byte, whether the project is
/// there, is being deleted, was made again under its name or never was, and whether its
/// organization is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_does_not_say_whether_the_project_exists() {
    let e = Env::new().await;
    // Of the project as it was: another one has the name below.
    e.grant(&web(), "admin", "old").await;
    let state = state_key(&web()).unwrap();
    let project = record_key(&web()).unwrap();
    let mut told = Vec::new();
    let mut ask = async |what: &'static str| {
        for (method, uri) in [("GET", NETWORKS), ("POST", NEW_NETWORK)] {
            let (status, _, body) = e.call(e.user("old"), method, uri, network()).await;
            told.push((what, method, status, body));
        }
    };
    let get = async |key: &Key| e.store.get(key).await.unwrap().unwrap().value;
    let (mut s, mut p): (Value, Value) = (
        serde_json::from_slice(&get(&state).await).unwrap(),
        serde_json::from_slice(&get(&project).await).unwrap(),
    );
    let again = json!(Uuid::now_v7());
    s["uid"] = again.clone();
    p["metadata"]["uid"] = again;
    e.put(state.as_str(), s).await;
    e.put(project.as_str(), p).await;
    ask("made again").await;
    let deleting = StateKey {
        uid: uid(&e.store, &web()).await,
        state: torngat_api::tenancy::State::Deleting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let deleting = deleting.encode().unwrap();
    e.put_raw(state.as_str(), deleting).await;
    ask("being deleted").await;
    e.delete(state.as_str()).await;
    e.delete(project.as_str()).await;
    ask("missing").await;
    e.delete(state_key(&org()).unwrap().as_str()).await;
    ask("no organization").await;
    for (what, method, status, body) in &told {
        assert_eq!(*status, StatusCode::FORBIDDEN, "{what}: {body}");
        let same = told.iter().find(|t| t.1 == *method).unwrap();
        assert_eq!(*body, same.3, "{what}");
    }
    e.store.shutdown().await.unwrap();
}

/// #553: on the customers' side the platform's own organization is answered, on every route, as a
/// name that nobody made: to a customer, to a person of the platform and to a caller without a key,
/// byte for byte but for the name each asked (of the same length here). Nothing of it is
/// read: its records are damaged here, and nobody is told so. An administrator's key alone is told
/// where it is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_side_answers_the_platform_organization_as_a_name_that_is_not_there() {
    let e = Env::new().await;
    for at in ["organizations/system", "state/organizations/system"] {
        e.put_raw(&format!("tenancy/{at}"), b"damaged".to_vec())
            .await;
    }
    e.grant(&org(), "admin", "ada").await;
    let table = routes::table();
    let routes = table.routes().iter();
    let mut asked = 0;
    for r in routes.filter(|r| r.path.starts_with("/v1/orgs/{org}")) {
        asked += 1;
        let method = r.verb.method();
        let ask = async |org: &str, key: bool, who: Option<As>| {
            let uri = r.path.replace("{org}", org).replace(['{', '}'], "");
            let (side, method) = (Some(Side::Tenant), method.as_str());
            let (status, headers, body) = match who {
                Some(who) => e.call_on(side, key, who, method, &uri, json!({})).await,
                None => {
                    e.call_on(side, key, Roles::default(), method, &uri, json!({}))
                        .await
                }
            };
            (
                status,
                headers,
                body.replace(&format!("orgs/{org}"), "orgs/*"),
            )
        };
        let keyless = async |org| ask(org, false, None).await;
        let system = keyless("system").await;
        assert_eq!(system.0, StatusCode::UNAUTHORIZED, "{r:?}");
        assert_eq!(system, keyless("nobody").await, "{r:?}");
        // No credential is looked at: a key is told what nobody is.
        if r.access == routes::Access::Stranger {
            assert_eq!(ask("system", true, None).await, system, "{r:?}");
            continue;
        }
        // No role decides the exchange nor what is about one's own session: a key is told the same
        // of every organization, that it needs none. A person's token is another test's
        // (`a_side_reads_no_token_for_an_organization_of_the_other`).
        if matches!(r.access, routes::Access::Exchange | routes::Access::Session) {
            let told = ask("system", true, None).await;
            assert_eq!(told.0, StatusCode::BAD_REQUEST, "{r:?}");
            assert_eq!(told, ask("nobody", true, None).await, "{r:?}");
            continue;
        }
        for who in [e.user("ada"), As::operator("olga")] {
            let of = async |org| ask(org, true, Some(who.clone())).await;
            let (system, nobody) = (of("system").await, of("nobody").await);
            assert_eq!(system.0, StatusCode::FORBIDDEN, "{r:?}: {}", system.2);
            assert_eq!(system, nobody, "{r:?}");
        }
        let (status, _, told) = ask("system", true, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{r:?}");
        assert!(told.contains("under the name platform.torngat"), "{told}");
        // Its name written another way is its name; one that only begins alike is a customer's.
        let (_, _, again) = ask("%73ystem", true, None).await;
        assert_eq!(again, told, "{r:?}");
        let (_, _, other) = ask("system2", true, None).await;
        assert!(!other.contains("operators"), "{r:?}: {other}");
    }
    assert!(asked > 20, "{asked}");
    e.store.shutdown().await.unwrap();
}

/// A `403` says the permission, on what, and the roles that would do, all from the request and the
/// catalogue: not who has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_names_the_roles_that_would_do() {
    let e = Env::new().await;
    e.grant(&web(), "admin", "ada").await;
    let refused = e.call(e.user("vera"), "POST", NEW_NETWORK, network()).await;
    let body: Value = serde_json::from_str(&refused.2).unwrap();
    assert_eq!(
        body["error"]["details"],
        json!([{
            "@type": "api.torngat/PermissionDenied",
            "permission": "network.networks.create",
            "resource": "orgs/acme/projects/web",
            "roles": ["editor", "admin"],
            "decided_by": [],
        }])
    );
    assert!(!refused.2.contains("ada"));
    e.store.shutdown().await.unwrap();
}

/// The administrator's key does everything whatever the role bindings and providers are, damaged
/// ones and ones that no version writes: it does not read them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_works_beside_damaged_role_bindings_and_providers() {
    let e = Env::new().await;
    for of in ["orgs/acme", "orgs/acme/projects/web", "platform"] {
        e.put(&format!("iam/{of}/bindings/x"), json!([1])).await;
        e.put(&format!("iam/{of}/providers/x"), json!("x")).await;
    }
    e.put("iam/platform/state", json!({"v": 9})).await;
    let key = Roles::default;
    assert_eq!(e.status(key(), "GET", NETWORKS).await, StatusCode::OK);
    assert_eq!(e.status(key(), "POST", NEW_NETWORK).await, StatusCode::OK);
    for uri in [
        "/v1/orgs/acme",
        "/v1/platform/nodes",
        "/v1/platform/organizations",
    ] {
        assert_eq!(e.status(key(), "GET", uri).await, StatusCode::OK, "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// A role binding that does not decode gives nothing and takes nothing from the others; it is
/// given to the evaluator with the id in its key, which logs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_role_binding_is_passed_over_and_told() {
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    let mut later = grant(
        Uuid::now_v7(),
        &web(),
        Some(uid(&e.store, &web()).await),
        "admin",
        "v",
    );
    later["only_from"] = json!("a later release");
    for (id, value) in [("a-list", json!([1])), ("later", later)] {
        e.put(&format!("iam/orgs/acme/projects/web/bindings/{id}"), value)
            .await;
    }
    let vera = e.user("vera");
    assert_eq!(
        e.status(vera.clone(), "GET", NETWORKS).await,
        StatusCode::OK
    );
    let who = Who::User(vera.0.clone());
    let read =
        e.st.loads
            .read(&e.st.seam, &who, &web(), None, false, None)
            .await
            .unwrap();
    let damaged = vera.damaged(&read.facts);
    let told: Vec<_> = damaged.iter().map(|(_, id, why)| (*id, *why)).collect();
    let why = NotApplied::Unreadable;
    assert_eq!(told, [("a-list", why), ("later", why)]);
    assert!(!e.st.loads.first_seen("orgs/acme/projects/web later".into()));
    e.store.shutdown().await.unwrap();
}

/// A role binding that names a custom role that is not there, by its owner and uid, gives
/// nothing, also when a predefined role has its name, and changes nothing else: the other role
/// bindings go on, a refusal is the one of somebody with none, and the log is not told, as nothing
/// is damaged. One of an owner this version does not know gives nothing either, and is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_binding_of_a_custom_role_gives_nothing_and_stops_no_other() {
    let e = Env::new().await;
    let platform = Scope::Platform;
    let own = async |on: &Scope, id: &str, role: &str, owner: &str, who: &str| {
        let of = match on {
            Scope::Platform => None,
            on => Some(uid(&e.store, on).await),
        };
        let mut binding = grant(id.parse().unwrap(), on, of, role, who);
        binding["role_owner"] = json!(owner);
        binding["role_uid"] = json!(Uuid::from_u128(9));
        let key = format!("iam/{}/bindings/{id}", on.segments().join("/"));
        e.put(&key, binding).await;
    };
    let ids: Vec<_> = (1..=5).map(|n| Uuid::from_u128(n).to_string()).collect();
    own(&web(), &ids[0], "editor", "organization", "cora").await;
    own(&org(), &ids[1], "admin", "organization", "cora").await;
    own(&org(), &ids[2], "net-ops", "organization", "cora").await;
    own(&platform, &ids[3], "node-reader", "platform", "olga").await;

    let nodes = "/v1/platform/nodes";
    let (cora, olga) = (e.user("cora"), As::operator("olga"));
    for (who, nobody, method, uri) in [
        (&cora, e.user("nobody"), "GET", NETWORKS),
        (&cora, e.user("nobody"), "POST", NEW_NETWORK),
        (&cora, e.user("nobody"), "GET", "/v1/orgs/acme"),
        (&olga, As::operator("nobody"), "GET", nodes),
    ] {
        let (status, _, body) = e.call(who.clone(), method, uri, network()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        let refused = e.call(nobody, method, uri, network()).await;
        assert_eq!(body, refused.2, "{method} {uri}");
    }
    e.grant(&web(), "viewer", "cora").await;
    e.grant(&platform, "platform.viewer", "olga").await;
    assert_eq!(
        e.status(cora.clone(), "GET", NETWORKS).await,
        StatusCode::OK
    );
    let write = e.status(cora.clone(), "POST", NEW_NETWORK).await;
    assert_eq!(write, StatusCode::FORBIDDEN);
    assert_eq!(e.status(olga.clone(), "GET", nodes).await, StatusCode::OK);

    let told = async |who: &As, on: &Scope| {
        let user = Who::User(who.0.clone());
        let st = e.st_on(on);
        let read = st.loads.read(&st.seam, &user, on, None, false, None).await;
        let read = read.unwrap();
        let damaged = who.damaged(&read.facts).into_iter();
        damaged
            .map(|(_, id, why)| (id.to_owned(), why))
            .collect::<Vec<_>>()
    };
    assert_eq!(told(&cora, &web()).await, []);
    assert_eq!(told(&olga, &platform).await, []);
    own(&web(), &ids[4], "viewer", "folder", "dora").await;
    let later = [(ids[4].clone(), NotApplied::UnknownRole)];
    assert_eq!(told(&cora, &web()).await, later);
    let dora = e.status(e.user("dora"), "GET", NETWORKS).await;
    assert_eq!(dora, StatusCode::FORBIDDEN);
    e.store.shutdown().await.unwrap();
}

/// The log has each damaged role binding once in a while, and a bounded number of them, however
/// many there are and however often they are read.
#[tokio::test(start_paused = true)]
async fn the_log_of_damaged_role_bindings_is_bounded() {
    let loads = Loads::default();
    let named = |n: usize| (0..n).filter(|i| loads.first_seen(i.to_string())).count();
    assert_eq!((named(3), named(3)), (3, 0));
    assert_eq!(named(1000), DAMAGED_LOGGED - 3);
    tokio::time::advance(DAMAGED_EVERY).await;
    assert_eq!(named(1), 1);
}

/// What refuses a decision, for the administrator's key too where it reads it: every kind of state,
/// record and provider that cannot be read. `503` to try again, and never a word of what is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_that_cannot_be_read_refuses() {
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    e.grant(&org(), "viewer", "vera").await;
    e.grant(&Scope::Platform, "platform.viewer", "olga").await;
    let (web, acme) = (NETWORKS, "/v1/orgs/acme");
    let web_state = state_key(&super::tests::web()).unwrap();
    let web_record = record_key(&super::tests::web()).unwrap();
    let org_state = state_key(&org()).unwrap();
    let in_folder = {
        let v = e.store.get(&web_record).await.unwrap().unwrap().value;
        let mut p: Value = serde_json::from_slice(&v).unwrap();
        p["spec"]["parent"] = json!("eng");
        p
    };
    let of_another = {
        let v = e.store.get(&web_record).await.unwrap().unwrap().value;
        let mut p: Value = serde_json::from_slice(&v).unwrap();
        p["metadata"]["uid"] = json!(Uuid::now_v7());
        p
    };
    let changed = |at: &str, to: Value| {
        let mut p = provider(&org(), IDP);
        *p.pointer_mut(at).unwrap() = to;
        Some(p)
    };
    // The emergency stop: a record that does not say whether it is on is none, though a request may
    // leave it out.
    let mut silent = provider(&org(), IDP);
    let spec = silent["spec"].as_object_mut().unwrap();
    assert_eq!(spec.remove("disabled"), Some(json!(false)));
    // Its fields in their order, as serde alone would read them.
    let p = provider(&org(), IDP);
    let in_order = json!([p["metadata"], p["spec"], {"keys_generation": 1}]);
    let nil = changed("/metadata/uid", json!(Uuid::nil()));
    let other_s = changed("/metadata/name", json!("other"));
    let platform_s = Some(provider(&Scope::Platform, IDP));
    let no_provider_s = changed("/spec/issuer", json!("http://idp.example"));
    for (key, value, uri, key_too) in [
        (org_state.as_str(), Some(json!({"v": 9})), acme, true),
        (org_state.as_str(), Some(json!({"v": 9})), web, true),
        (web_state.as_str(), Some(json!({"v": 9})), web, true),
        (web_record.as_str(), Some(json!([])), web, false),
        (web_record.as_str(), Some(in_folder), web, false),
        (web_record.as_str(), Some(of_another), web, false),
        (web_record.as_str(), None, web, false),
        (
            IDP_KEY,
            Some(json!({"metadata": {"uid": IDP}, "spec": {}})),
            web,
            false,
        ),
        (IDP_KEY, Some(silent), web, false),
        (IDP_KEY, Some(in_order), web, false),
        (IDP_KEY, nil, acme, false),
        (IDP_KEY, other_s, acme, false),
        (IDP_KEY, platform_s, acme, false),
        (IDP_KEY, no_provider_s, web, false),
        (
            "iam/platform/state",
            Some(json!({"v": 2})),
            "/v1/platform/nodes",
            false,
        ),
        (
            "iam/platform/state",
            Some(json!([1])),
            "/v1/platform/nodes",
            false,
        ),
        (
            "iam/platform/providers/idp",
            Some(json!([])),
            "/v1/platform/nodes",
            false,
        ),
    ] {
        let user = if uri.starts_with("/v1/platform") {
            As::operator("olga")
        } else {
            e.user("vera")
        };
        assert_eq!(
            e.status(user.clone(), "GET", uri).await,
            StatusCode::OK,
            "{uri}"
        );
        let was = e.store.get(&at(key)).await.unwrap();
        match &value {
            Some(v) => e.put(key, v.clone()).await,
            None => e.delete(key).await,
        }
        let (status, headers, body) = e.call(user, "GET", uri, json!({})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{key} {value:?}");
        assert!(headers.contains_key(header::RETRY_AFTER), "{key}");
        assert!(!body.contains("iam") && !body.contains("tenancy"), "{body}");
        let by_key = e.status(Roles::default(), "GET", uri).await;
        let want = if key_too { status } else { StatusCode::OK };
        assert_eq!(by_key, want, "the key, {key} {value:?}");
        match was {
            Some(v) => e.put_raw(key, v.value).await,
            None => e.delete(key).await,
        }
    }
    e.store.shutdown().await.unwrap();
}

/// More role bindings than one read gives is `503`, not a decision on those that fit; the
/// administrator's key is not concerned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_over_its_bound_refuses() {
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    for i in 0..MAX_SET_ROWS {
        e.put(
            &format!("iam/orgs/acme/projects/web/bindings/{i}"),
            json!({}),
        )
        .await;
    }
    let (status, headers, _) = e.call(e.user("vera"), "GET", NETWORKS, json!({})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(header::RETRY_AFTER));
    let by_key = e.status(Roles::default(), "GET", NETWORKS).await;
    assert_eq!(by_key, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// Every user of a project whose name another one had is decided on by its own role bindings: those
/// of the old one, as many as a decision reads at most, are gone before the new one is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_project_s_users_are_not_held_up_by_an_old_one_s_role_bindings() {
    let e = Env::new().await;
    for _ in 0..MAX_SET_ROWS {
        e.grant(&web(), "admin", "old").await;
    }
    // Ended, and its delete cut before it cleared anything.
    e.delete(state_key(&web()).unwrap().as_str()).await;
    e.delete(record_key(&web()).unwrap().as_str()).await;
    let new = "/v1/orgs/acme/projects?project_id=web";
    let made = e.call(Roles::default(), "POST", new, json!({"spec": {}}));
    let (status, _, body) = made.await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.grant(&web(), "viewer", "vera").await;
    let vera = e.status(e.user("vera"), "GET", NETWORKS).await;
    assert_eq!(vera, StatusCode::OK);
    let old = e.status(e.user("old"), "GET", NETWORKS).await;
    assert_eq!(old, StatusCode::FORBIDDEN);
    e.store.shutdown().await.unwrap();
}

/// What one decision reads at most fits the bounds of a [`ReadSet`], by the bounds of what is read:
/// so no tenant can make its own calls, or another's, fail by what it stores.
#[test]
fn the_load_s_worst_case_fits_its_bound() {
    use torngat_api::identity::{
        MAX_AUDIENCES, MAX_CA_LEN, MAX_PROVIDER_TEXT_LEN, MAX_PROVIDERS_PER_ORGANIZATION,
        MAX_SCOPES,
    };
    use torngat_api::meta::{MAX_LABEL_KEY_LEN, MAX_LABEL_VALUE_LEN, MAX_LABELS};
    // A state key and its key. A project's record, its 64 labels at their longest.
    const STATE: usize = 512;
    const RECORD: usize = 32 << 10;
    let long = "n".repeat(torngat_api::name::MAX_NAME_LEN);
    let on = Scope::Project {
        org: Name::new(&long).unwrap(),
        project: Name::new(&long).unwrap(),
    };
    let id = Uuid::max();
    let key = format!("iam/{}/bindings/{id}", on.segments().join("/"));
    let row = key.len() + MAX_ROLE_BINDING_RECORD_LEN;
    let user = Who::User(As::of(id, "u").0);
    let asked = Some(Permission::ComputeInstancesCreate);
    // They signed in: their provider's record is read with the others, and not once more.
    let key = Key::new("iam", ["orgs", &long, "providers", &long]).unwrap();
    let signed_in = Stamp {
        key,
        revision: Some(1),
    };
    let plan = Plan::new(&user, &on, Some(&signed_in), asked).unwrap();
    assert!(!plan.set().unwrap().keys().contains(&signed_in.key));
    let nodes = plan.nodes.len();
    assert_eq!((nodes, plan.prefixes.len()), (2, 5));
    // With a session, its record is read beside them.
    let signed_in = Stamp {
        key: Key::new("iam", ["orgs", &long, "sessions", &long, &long]).unwrap(),
        revision: Some(1),
    };
    let by_session = Plan::new(&user, &on, Some(&signed_in), asked).unwrap();
    assert!(by_session.set().unwrap().keys().contains(&signed_in.key));
    let session = signed_in.key.as_str().len() + torngat_iam::MAX_SESSION_RECORD_LEN;
    let rows = MAX_ROLE_BINDINGS_PER_NODE;
    assert!(rows <= MAX_SET_ROWS);
    // The largest record that a provider can have: each text as long as it may be, of characters
    // that JSON writes as two where the type allows one.
    let quoted = |i: usize, max: usize| format!("{i:03}{}", "\"".repeat(max - 3));
    let several =
        |n: usize| -> Vec<_> { (0..n).map(|i| quoted(i, MAX_PROVIDER_TEXT_LEN)).collect() };
    let (begin, end) = (
        "-----BEGIN CERTIFICATE-----",
        "MAA=-----END CERTIFICATE-----",
    );
    let ca = "\n".repeat(MAX_CA_LEN - begin.len() - end.len());
    let issuer = "https://idp.example/";
    let plain = "s".repeat(MAX_PROVIDER_TEXT_LEN - 3);
    let label = |i: usize| {
        let key = format!("{i:03}{}", "k".repeat(MAX_LABEL_KEY_LEN - 3));
        (key, json!(quoted(i, MAX_LABEL_VALUE_LEN)))
    };
    let labels: serde_json::Map<_, _> = (0..MAX_LABELS).map(label).collect();
    let of = Scope::Organization {
        org: Name::new(&long).unwrap(),
    };
    let time = "2026-12-14T10:00:00.123456789Z";
    let largest = json!({
        "metadata": {
            "name": long, "scope": of, "uid": id, "labels": labels, "generation": u64::MAX,
            "create_time": time, "update_time": time,
        },
        "spec": {
            "issuer": format!("{issuer}{}", "i".repeat(MAX_PROVIDER_TEXT_LEN - issuer.len())),
            "audiences": several(MAX_AUDIENCES), "subject_claim": "oid",
            "algorithms": ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
            "groups_claim": quoted(0, MAX_PROVIDER_TEXT_LEN), "groups_are_names": false,
            "ca": format!("{begin}{ca}{end}"), "max_token_age_seconds": 86_400,
            "tokens_not_before": time, "disabled": false, "keys_generation": u64::MAX,
            "scopes": (0..MAX_SCOPES).map(|i| format!("{i:03}{plain}")).collect::<Vec<_>>(),
        },
        "status": {"keys_generation": u64::MAX - 1, "keys_time": time},
    });
    // It is one that a request can record, as it is stored.
    let read = whole_record(&of, &long, largest.to_string().as_bytes()).unwrap();
    read.metadata.validate().unwrap();
    let stored = serde_json::to_string(&read).unwrap().len();
    assert!(stored > 2 * (MAX_CA_LEN - 100), "{stored}");
    let provider = format!("iam/orgs/{long}/providers/{long}").len() + stored;
    let providers = MAX_PROVIDERS_PER_ORGANIZATION * provider;
    // The largest record of a suspension.
    let at = plan.holds.iter().map(|(_, key)| key.as_str().len()).max();
    let suspension = torngat_seam::holds::MAX_HOLD_BYTES + at.unwrap();
    // The custom roles of the organization (#559).
    let role = format!("iam/orgs/{long}/roles/{long}").len() + MAX_ROLE_RECORD_LEN;
    let roles = MAX_CUSTOM_ROLES_PER_OWNER * role;
    // Its deny rules (#560).
    let rule = format!("iam/orgs/{long}/denyrules/{long}").len() + MAX_DENY_RULE_RECORD_LEN;
    let rules = MAX_DENY_RULES_PER_ORGANIZATION * rule;
    let tags = MAX_NODE_TAGS_RECORD_LEN;
    assert_eq!(plan.tags.len(), nodes);
    // The conditions of its role bindings, beside the rest of each (#559).
    let of_node = STATE + suspension + rows * row + MAX_CONDITION_BYTES_PER_NODE + tags;
    let worst = nodes * of_node + RECORD + providers + roles + rules;
    // The tree of the organization's folders (#559), of which it is one key.
    let tree = plan.tree.as_ref().unwrap().as_str().len() + torngat_iam::MAX_FOLDER_TREE_LEN;
    let worst = worst + session + tree;
    assert!(worst <= MAX_SET_BYTES, "{worst}");
    // A local user's own record (#557) is one key more, and fits beside all that.
    let mut local = As::of(id, &Uuid::from_u128(5).to_string()).0;
    local.provider_uid = id;
    let uid = local.local_uid().unwrap();
    let by_local = Plan::new(&Who::User(local.clone()), &on, Some(&signed_in), asked).unwrap();
    let keys = by_local.set().unwrap().keys().to_vec();
    let user_key = local_users::user_key(&Name::new(&long).unwrap(), uid).unwrap();
    assert!(keys.contains(&user_key));
    let of_anybody = by_session.set().unwrap().keys().len();
    assert_eq!((of_anybody, keys.len()), (9, 10));
    let of_local = user_key.as_str().len() + torngat_accounts::MAX_RECORD_LEN;
    assert!(worst + of_local <= MAX_SET_BYTES, "{worst} and {of_local}");
    // The super admin reads none, whatever its identifier.
    let mut emergency = local.clone();
    emergency.super_admin = true;
    let by_super_admin = Plan::new(&Who::User(emergency), &on, Some(&signed_in), asked).unwrap();
    let keys = by_super_admin.set().unwrap().keys().to_vec();
    assert!(!keys.iter().any(|key| key.as_str().contains("/users/")));
    // A service account has the same read for it, with its key's record in the session's place.
    let named = || Name::new(&long).unwrap();
    let account = Who::Account(torngat_iam::Account {
        owner: AccountOwner::Organization { org: named() },
        owner_uid: Some(id),
        name: named(),
        uid: id,
        acting_for: None,
    });
    let half = "f".repeat(32);
    let its_key = Stamp {
        key: Key::new("iam", ["orgs", &long, "accountkeys", &half, &half]).unwrap(),
        revision: Some(1),
    };
    let record = torngat_iam::AccountKeyRecord {
        v: torngat_iam::Format,
        owner: torngat_iam::KeyOwner::Organization {},
        organization_uid: id,
        account: named(),
        account_uid: id,
        key: named(),
        expire_time: time::OffsetDateTime::UNIX_EPOCH + Duration::from_nanos(123_456_789),
        disabled: false,
        usable_from: Some(UsableFrom {
            addresses: vec![
                IpRange::parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128").unwrap();
                MAX_ACCOUNT_ADDRESSES
            ],
        }),
    };
    let its = its_key.key.as_str().len() + serde_json::to_vec(&record).unwrap().len();
    assert!(its <= session, "{its}");
    let by_account = Plan::new(&account, &on, Some(&its_key), asked).unwrap();
    assert_eq!(by_account.prefixes, by_session.prefixes);
    let (its, a_person_s) = (by_account.set().unwrap(), by_session.set().unwrap());
    assert!(its.keys().contains(&its_key.key));
    assert_eq!(its.keys().len(), a_person_s.keys().len());
    // A guest (#559): of their own organization its state, its suspension, their session there and one
    // provider, and what the two say of each other; not the providers of the organization they are at.
    let theirs = As::of(Uuid::from_u128(1), "u").0;
    let provider_uid = theirs.provider_uid;
    let home = Arc::new(Guest {
        home: Name::new(format!("h{}", &long[1..])).unwrap(),
        home_uid: Uuid::from_u128(1),
        at: named(),
        at_uid: id,
        revision: 1,
        by: By::Person {
            session: torngat_pki::Holder::person(provider_uid, "u")
                .session(&half)
                .unwrap(),
            provider: named(),
            provider_uid,
            provider_generation: 1,
            local: None,
        },
    });
    let checked = CheckedBy {
        record: Some(&signed_in),
        guest: Some(&home),
    };
    let by_guest = Plan::new(&Who::User(theirs), &on, checked, asked).unwrap();
    let set = by_guest.set().unwrap();
    let kept_free = torngat_store::MAX_SET_KEYS - set.keys().len();
    assert_eq!((kept_free, by_guest.prefixes.len()), (1, 4));
    let said = 2 * (torngat_iam::MAX_AGREEMENT_RECORD_LEN + 4 * long.len());
    let of_home = STATE + suspension + session + provider + said;
    assert!(
        of_home <= providers,
        "less than the providers not read: {of_home}"
    );
    // One who is a local user there: their record is read in the provider's place, and is shorter.
    let of_local = Arc::new(Guest {
        home: home.home.clone(),
        home_uid: home.home_uid,
        at: named(),
        at_uid: id,
        revision: 1,
        by: By::Person {
            session: torngat_pki::Holder::person(home.home_uid, "u")
                .session(&half)
                .unwrap(),
            provider: Name::new(torngat_iam::LOCAL_PROVIDER).unwrap(),
            provider_uid: home.home_uid,
            provider_generation: 1,
            local: Some(uid),
        },
    });
    local.owner = Owner::Organization(home.home_uid);
    local.provider_uid = home.home_uid;
    let checked = CheckedBy {
        record: Some(&signed_in),
        guest: Some(&of_local),
    };
    let by_local = Plan::new(&Who::User(local), &on, checked, asked).unwrap();
    let its = by_local.set().unwrap();
    let user_key = local_users::user_key(&home.home, uid).unwrap();
    assert_eq!((its.keys().len(), set.keys().len()), (15, 15));
    assert!(its.keys().contains(&user_key));
    assert!(user_key.as_str().len() + torngat_accounts::MAX_RECORD_LEN <= provider);
    // A service of another organization: of its own one the state and the suspension, its key and that it may
    // act there; what the two say of each other; and the account that it acts as.
    let account = torngat_iam::Account {
        owner: AccountOwner::Organization { org: named() },
        owner_uid: Some(id),
        name: named(),
        uid: id,
        acting_for: Some(torngat_iam::ActingFor {
            organization: home.home.clone(),
            organization_uid: home.home_uid,
            account: named(),
            account_uid: id,
        }),
    };
    let service = Arc::new(Guest {
        home: home.home.clone(),
        home_uid: home.home_uid,
        at: named(),
        at_uid: id,
        revision: 1,
        by: By::Service {
            switch: torngat_iam::Impersonation {
                account: account.clone(),
                reference: torngat_api::external::ExternalId::new(half.as_str()).unwrap(),
                key: testing::admin_key().1,
                key_name: named(),
            },
            address: None,
        },
    });
    let checked = CheckedBy {
        record: Some(&signed_in),
        guest: Some(&service),
    };
    let by_service = Plan::new(&Who::Account(account), &on, checked, asked).unwrap();
    let set = by_service.set().unwrap();
    let kept_free = torngat_store::MAX_SET_KEYS - set.keys().len();
    assert_eq!((kept_free, by_service.prefixes.len()), (0, 4));
    // Of an account: who made it, its two keys and its four trusts.
    let author = testing::person(1, &"\"".repeat(MAX_PRINCIPAL_ID_LEN)).author();
    let account = 7 * (serde_json::to_string(&author).unwrap().len() + 1024) + 2048;
    let allowed = torngat_iam::MAX_ALLOWED_RECORD_LEN;
    let of_home = STATE + suspension + session + allowed + account + said;
    assert!(
        of_home <= providers,
        "less than the providers not read: {of_home}"
    );

    // And every formula stored on them and on the folders between them can be asked in one decision.
    let formulas =
        (nodes + MAX_FOLDER_DEPTH) * MAX_CONDITIONS_PER_NODE + MAX_DENY_RULES_PER_ORGANIZATION;
    assert_eq!(formulas, MAX_FORMULAS_ASKED);
    // A role binding made for an account (#558) is read with one node's role bindings and the account,
    // whose record has three authors, its ranges of addresses and little else: less than the other
    // node's role bindings.
    let author = testing::person(1, &"\"".repeat(MAX_PRINCIPAL_ID_LEN)).author();
    let account = 3
        * (serde_json::to_string(&author).unwrap().len() + 4 * torngat_api::name::MAX_NAME_LEN)
        + 2048;
    let made = rows * row + MAX_CONDITION_BYTES_PER_NODE + providers + roles + account;
    assert!(made <= worst && worst <= MAX_SET_BYTES, "{made}");
}

/// The largest read there is to be, once projects are in folders (#555), from the store: as many role
/// bindings as a node can have, each as long as one can be, on each of the folders above a project,
/// with the folders' states, the project's record and the tree of the folders.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_role_bindings_of_four_folders_fit_in_one_read() {
    // Two names, a uid and the JSON around them, for each of the 256 folders of an organization.
    const TREE: usize = 256 * 200;
    let e = Env::new().await;
    let long = "n".repeat(torngat_api::name::MAX_NAME_LEN);
    let mut kept = vec![("tenancy/record".to_owned(), 32 << 10)];
    kept.push(("tenancy/tree".to_owned(), TREE));
    let mut prefixes = Vec::new();
    for f in 0..MAX_FOLDER_DEPTH {
        kept.push((format!("tenancy/state/{f}"), 512));
        let folder = format!("f{f}{}", &long[2..]);
        let segs = ["orgs", &long, "folders", &folder, "bindings"];
        prefixes.push(Prefix::new("iam", segs).unwrap());
        for _ in 0..MAX_ROLE_BINDINGS_PER_NODE {
            let id = Uuid::now_v7();
            let mut record = grant(id, &web(), Some(id), &long, "u");
            record["node"] = json!({"kind": "folder", "org": long, "folder": folder});
            let short = record.to_string().len() - "test".len();
            record["created_by"] = json!("a".repeat(MAX_ROLE_BINDING_RECORD_LEN - short));
            let (id, value) = (id.to_string(), record.to_string().into_bytes());
            assert_eq!(value.len(), MAX_ROLE_BINDING_RECORD_LEN);
            assert!(StoredBinding::decode(&id, &value).binding.is_some());
            let key = Key::new("iam", segs.into_iter().chain([id.as_str()])).unwrap();
            e.put_raw(key.as_str(), value).await;
        }
    }
    for (key, len) in &kept {
        e.put_raw(key, vec![b'x'; *len]).await;
    }
    let keys = kept.iter().map(|(key, _)| at(key)).collect();
    let set = ReadSet::new(keys, prefixes).unwrap();
    let read = e.store.read_set(&set).await.unwrap();
    let rows: Vec<_> = read.prefixes.iter().map(Vec::len).collect();
    assert_eq!(rows, [MAX_ROLE_BINDINGS_PER_NODE; MAX_FOLDER_DEPTH]);
    let rows = read.prefixes.iter().flatten();
    let rows: usize = rows.map(|(k, v)| k.as_str().len() + v.value.len()).sum();
    let kept: usize = read.keys.iter().flatten().map(|v| v.value.len()).sum();
    // With room for more to be read beside them.
    assert_eq!((rows, kept), (1_767_424, 86_016));
    assert!(rows + kept + (128 << 10) < MAX_SET_BYTES);
    e.store.shutdown().await.unwrap();
}

/// A source of read indexes that answers each set when it is told to.
struct Held {
    store: Store,
    entered: AtomicUsize,
    ended: AtomicUsize,
    go: Semaphore,
}

impl Held {
    fn new(store: &Store) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
            entered: AtomicUsize::new(0),
            ended: AtomicUsize::new(0),
            go: Semaphore::new(0),
        })
    }

    async fn until_entered(&self, n: usize) {
        let entered = async {
            while self.entered.load(Ordering::SeqCst) < n {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let entered = tokio::time::timeout(Duration::from_secs(10), entered).await;
        entered.unwrap();
    }
}

impl ReadIndexed for Held {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            self.entered.fetch_add(1, Ordering::SeqCst);
            self.go.acquire().await?.forget();
            let read = self.store.read_set(&set).await;
            self.ended.fetch_add(1, Ordering::SeqCst);
            Ok(read?)
        })
    }
}

/// The reads at once are bounded (here those of the administrator's keys): one more waits for a
/// place, and is `503` when none is given back in time. A caller that goes away does not give back
/// the place of its read, which still runs; the place comes back when the read ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reads_at_once_are_bounded_until_each_ends() {
    let e = Env::new().await;
    let held = Held::new(&e.store);
    let seam = e.st.seam.clone().with_read_index(held.clone());
    let loads = Loads::with(1, 1, Duration::from_secs(5));
    let mut short = loads.clone();
    short.within = Duration::from_millis(100);
    let first = {
        let (loads, seam) = (loads.clone(), seam.clone());
        tokio::spawn(async move {
            loads
                .read(&seam, &Who::Key, &web(), None, false, None)
                .await
                .map(|_| ())
        })
    };
    held.until_entered(1).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let from = Instant::now();
    let refused = short
        .read(&seam, &Who::Key, &web(), None, false, None)
        .await;
    assert!(matches!(refused, Err(ApiError::PermissionUnread)));
    assert!(from.elapsed() < Duration::from_secs(3));
    assert_eq!(held.entered.load(Ordering::SeqCst), 1, "it was not read");
    assert_eq!(loads.key_sets.available_permits(), 0);
    held.go.add_permits(2);
    // Waits for the first read's place, then keeps its own for as long as it uses what it found.
    let read = loads
        .read(&seam, &Who::Key, &web(), None, false, None)
        .await
        .unwrap();
    assert_eq!(held.ended.load(Ordering::SeqCst), 2);
    assert_eq!(loads.key_sets.available_permits(), 0);
    drop(read);
    assert_eq!(loads.key_sets.available_permits(), 1);
    // A read that does not end is given up at the deadline, and its place comes back.
    let refused = short
        .read(&seam, &Who::Key, &web(), None, false, None)
        .await;
    assert!(matches!(refused, Err(ApiError::PermissionUnread)));
    assert_eq!(loads.key_sets.available_permits(), 1);
    e.store.shutdown().await.unwrap();
}

/// A request sent on, and one told that there is no leader, takes one of the same places: no other
/// bound holds what is read for it. The version, which needs no permission, reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_not_served_here_counts_among_the_reads() {
    struct Applied(Arc<Held>);
    impl ReadIndexed for Applied {
        fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
            Box::pin(async { Ok(1) })
        }

        fn read_set(&self, set: ReadSet, by: Instant) -> Answer<'_, SetRead> {
            self.0.read_set(set, by)
        }
    }
    let mut e = Env::new().await;
    let held = Held::new(&e.store);
    let source: Arc<dyn ReadIndexed> = Arc::new(Applied(held.clone()));
    e.st.runs = crate::Runs::NoServices;
    e.st.loads = Loads::with(1, 1, Duration::from_millis(100));
    assert!(e.st.current.read_from(source.clone()));
    e.st.seam = e.st.seam.clone().with_read_index(source);
    let place = e.st.loads.key_sets.clone().acquire_owned().await.unwrap();
    let busy = e.call(Roles::default(), "GET", NETWORKS, json!({})).await;
    assert!(busy.2.contains("permission"), "{}", busy.2);
    assert_eq!(held.entered.load(Ordering::SeqCst), 0);
    let version = e.status(Roles::default(), "GET", "/v1/version").await;
    assert_eq!(version, StatusCode::OK);
    drop(place);
    held.go.add_permits(1);
    let told = e.call(Roles::default(), "GET", NETWORKS, json!({})).await;
    assert_eq!(held.ended.load(Ordering::SeqCst), 1);
    assert_ne!(told.2, busy.2, "decided, then told that there is no leader");
    e.store.shutdown().await.unwrap();
}

/// A list in a project that is not there is `404` for a caller who may list there; what a delete
/// that was cut left in it can still be read and deleted by its name, by the administrator's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_in_a_missing_project_is_not_found() {
    let e = Env::new().await;
    let key = Roles::default;
    assert_eq!(e.status(key(), "POST", NEW_NETWORK).await, StatusCode::OK);
    e.delete(state_key(&web()).unwrap().as_str()).await;
    e.delete(record_key(&web()).unwrap().as_str()).await;
    for kind in ["instances", "volumes", "networks", "images"] {
        let uri = format!("/v1/orgs/acme/projects/web/{kind}");
        let (status, _, body) = e.call(key(), "GET", &uri, json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{kind}: {body}");
    }
    let one = format!("{NETWORKS}/n1");
    assert_eq!(e.status(key(), "GET", &one).await, StatusCode::OK);
    assert_eq!(e.status(key(), "DELETE", &one).await, StatusCode::OK);
    assert_eq!(
        e.status(key(), "POST", NEW_NETWORK).await,
        StatusCode::NOT_FOUND
    );
    e.store.shutdown().await.unwrap();
}

/// A path part that is no name is `400` before anything is read for a decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_part_that_is_no_name_is_refused_before_the_read() {
    let mut e = Env::new().await;
    // A read would not get a place.
    e.st.loads = Loads::with(0, 0, Duration::from_millis(50));
    for uri in ["/v1/orgs/A%20x", "/v1/orgs/acme/projects/%2E%2E/networks"] {
        let status = e.status(e.user("vera"), "GET", uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// Decides by the roles, and takes the caller, whoever it is, for a service account.
#[derive(Debug)]
struct AsAccount(torngat_iam::Account);

impl AsAccount {
    /// The account `app` of `owner`, by these uids.
    fn of(owner: AccountOwner, owner_uid: Uuid, uid: Uuid) -> Self {
        Self(torngat_iam::Account {
            owner_uid: (owner != AccountOwner::Platform {}).then_some(owner_uid),
            owner,
            name: Name::new("app").unwrap(),
            uid,
            acting_for: None,
        })
    }
}

impl Evaluator for AsAccount {
    fn who(&self, _: &Principal) -> Who {
        Who::Account(self.0.clone())
    }

    fn decide(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        Roles::default().decide(facts, who, permission, scope)
    }
}

/// None is recorded for the platform or a project (#558): until their grants are read, a service
/// account of either is refused `403` whatever it asks, also where the store cannot be read: never
/// `503`, which would have it try again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_is_refused_and_not_told_to_retry() {
    let e = Env::new().await;
    let name = |n| Name::new(n).unwrap();
    let of_web = AccountOwner::Project {
        org: name("acme"),
        project: name("web"),
    };
    let owners = [AccountOwner::Platform {}, of_web];
    let asked = async || {
        for uri in [
            "/v1/platform/nodes",
            PROVIDERS,
            NETWORKS,
            "/v1/orgs/acme/projects/web/operations/1",
            "/v1/platform/operations/1",
        ] {
            for owner in &owners {
                let who = AsAccount::of(owner.clone(), Uuid::from_u128(9), Uuid::from_u128(1));
                let (status, _, body) = e.call(who, "GET", uri, json!({})).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{owner:?} {uri}: {body}");
            }
        }
    };
    asked().await;
    for state in [
        "iam/platform/state",
        state_key(&org()).unwrap().as_str(),
        state_key(&web()).unwrap().as_str(),
    ] {
        e.put(state, json!({"v": 9})).await;
    }
    asked().await;
    e.store.shutdown().await.unwrap();
}

/// Making a node a controller is asked apart from changing it, and no role has it: an operator who
/// may change nodes is refused it for both roles, whichever way the change is written, and may
/// change the rest; the administrator's key may do both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn making_a_controller_is_the_administrator_key_s_alone() {
    let e = Env::new().await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    let olga = || As::operator("olga");
    write_node(&e, &["compute"]).await;
    let uri = "/v1/platform/nodes/n1";
    let patch = async |who: Option<As>, roles: &[&str]| {
        let body = json!({"spec": {"roles": roles}});
        let answer = match who {
            Some(who) => e.call(who, "PATCH", uri, body).await,
            None => e.call(Roles::default(), "PATCH", uri, body).await,
        };
        (answer.0, answer.2)
    };
    for role in ["controller", "standby-controller"] {
        let (status, body) = patch(Some(olga()), &["compute", role]).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role}: {body}");
        assert!(body.contains("platform.nodes.makeController"), "{body}");
    }
    let (status, body) = patch(Some(olga()), &["compute", "storage"]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // What comes after the question, in this store: it was made without members.
    let after = |(status, body): (StatusCode, String)| {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("the store has no Raft id counter"), "{body}");
    };
    for role in ["controller", "standby-controller"] {
        after(patch(None, &["compute", role]).await);
    }
    // Kept, not given: no question.
    write_node(&e, &["compute", "controller"]).await;
    after(patch(Some(olga()), &["compute", "storage", "controller"]).await);
    e.store.shutdown().await.unwrap();
}

/// A caller who holds back the end of the body while their key is removed makes no controller: the
/// second check looks at the list of the keys as it is then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_removed_while_the_body_is_read_makes_no_controller() {
    use crate::admin_keys::AdminKeys;
    let e = Env::new().await;
    write_node(&e, &["compute"]).await;
    let (begun, removed) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    let body = json!({"spec": {"roles": ["compute", "standby-controller"]}});
    let (begins, waits) = (begun.clone(), removed.clone());
    let body = Body::from_stream(futures_util::stream::once(async move {
        begins.add_permits(1);
        waits.acquire().await.unwrap().forget();
        Ok::<_, std::io::Error>(axum::body::Bytes::from(body.to_string()))
    }));
    let r = Request::builder()
        .method("PATCH")
        .uri("/v1/platform/nodes/n1")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(testing::admin())
        .body(body)
        .unwrap();
    let answer = tokio::spawn(crate::testing::both_sides(e.st.clone()).oneshot(r));
    begun.acquire().await.unwrap().forget();
    let other = torngat_pki::admin::AdminFingerprint([9; 32]);
    let other = AdminKeys::one(Name::new("other").unwrap(), other);
    testing::write_keys(&e.store, &other).await;
    removed.add_permits(1);
    let answer = answer.await.unwrap().unwrap();
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    e.store.shutdown().await.unwrap();
}

/// The reads of users, as many as may run and each as slow as it can be, do not hold up the
/// administrator's key: its reads have a bound of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn users_reads_do_not_hold_up_the_administrator_s_key() {
    let mut e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    e.st.loads = Loads::with(1, 1, Duration::from_millis(200));
    let _full = e.st.loads.sets.clone().acquire_owned().await.unwrap();
    let vera = e.status(e.user("vera"), "GET", NETWORKS).await;
    assert_eq!(vera, StatusCode::SERVICE_UNAVAILABLE);
    let key = e.status(Roles::default(), "GET", NETWORKS).await;
    assert_eq!(key, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// A user of another organization, and an operator, get one and the same `403` for a project,
/// whatever is damaged there: only who belongs to the organization can tell a `503` from it. So
/// does a customer's user on the platform.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_is_not_told_what_cannot_be_read() {
    let e = Env::new().await;
    let strangers = [As::of(Uuid::from_u128(99), "vera"), As::operator("vera")];
    let mut told = BTreeSet::new();
    for who in &strangers {
        let (status, _, body) = e.call(who.clone(), "GET", NETWORKS, json!({})).await;
        told.insert((status, body));
    }
    let record = record_key(&web()).unwrap();
    let state = state_key(&web()).unwrap();
    let mut in_folder: Value = {
        let v = e.store.get(&record).await.unwrap().unwrap().value;
        serde_json::from_slice(&v).unwrap()
    };
    in_folder["spec"]["parent"] = json!("eng");
    for (key, value) in [
        (IDP_KEY, json!([])),
        (record.as_str(), in_folder),
        (record.as_str(), json!([])),
        (state.as_str(), json!({"v": 9})),
    ] {
        e.put(key, value).await;
        for who in &strangers {
            let (status, _, body) = e.call(who.clone(), "GET", NETWORKS, json!({})).await;
            told.insert((status, body));
        }
    }
    // An operator is a stranger to every organization, whoever it is.
    e.put(state_key(&org()).unwrap().as_str(), json!({"v": 9}))
        .await;
    let (status, _, body) = e
        .call(As::operator("vera"), "GET", NETWORKS, json!({}))
        .await;
    told.insert((status, body));
    let told: Vec<_> = told.into_iter().collect();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].0, StatusCode::FORBIDDEN);
    e.put("iam/platform/state", json!({"v": 9})).await;
    let vera = e.status(e.user("vera"), "GET", "/v1/platform/nodes").await;
    assert_eq!(vera, StatusCode::FORBIDDEN);
    e.store.shutdown().await.unwrap();
}

/// A node `n1` with these roles.
async fn write_node(e: &Env, roles: &[&str]) {
    e.put(
        "platform/nodes/n1",
        json!({
            "metadata": {
                "name": "n1", "scope": {"kind": "platform"}, "uid": Uuid::from_u128(1),
            },
            "spec": {"roles": roles},
            "status": {},
        }),
    )
    .await;
}

/// No decision, and nothing one was made from, is kept for a later request: what the program holds
/// between requests is the bounds, the names of the organizations being searched and the ids of the
/// log.
#[test]
fn no_decision_is_kept_between_requests() {
    let source = include_str!("../../load.rs");
    let loads = source.split("pub struct Loads {").nth(1).unwrap();
    let fields = loads.split('}').next().unwrap();
    let kept = fields.lines().map(str::trim);
    let kept: Vec<_> = kept
        .filter(|l| !l.is_empty() && !l.starts_with("///"))
        .collect();
    assert_eq!(
        kept,
        [
            "sets: Arc<Semaphore>,",
            "key_sets: Arc<Semaphore>,",
            "folder_sets: Arc<Semaphore>,",
            "given: Arc<Semaphore>,",
            "search: Arc<Mutex<BTreeSet<Option<Name>>>>,",
            "within: Duration,",
            "damaged: Arc<Mutex<(Instant, BTreeSet<String>)>>,",
        ]
    );
    for word in ["static ", "OnceLock", "LazyLock", "thread_local"] {
        let lines = source.lines().filter(|l| l.contains(word));
        let odd: Vec<_> = lines
            .filter(|l| !l.contains("static LAST: Mutex<Option<std::time::Instant>>"))
            .collect();
        assert!(odd.is_empty(), "{odd:?}");
    }
}

mod accounts;
mod administrators;
mod allowed;
mod conditions;
mod constraints;
mod custom;
mod custom_constraints;
mod custom_routes;
mod eligibilities;
mod external;
mod folders;
mod grants;
mod operations;
mod passkey;
mod proof;
mod quotas;
mod rule_routes;
mod rules;
mod suspension;
mod tags;
mod tokens;
mod troubleshoot;
mod trusts;
