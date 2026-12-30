//! The roles that an organization makes for itself: read for a decision, given, and changed while
//! something was decided by them. They are written into the store by hand, as the routes do it
//! (`custom_routes`), with the organization's state key.

use std::sync::Mutex;

use torngat_api::iam::MAX_CUSTOM_ROLES_NAMED;
use torngat_store::Operation;

use super::grants::{ACME, WEB, WEB_STATE, give, parsed, with_granter};
use super::proof::moves;
use super::*;

const NETWORK: &str = "/v1/orgs/acme/projects/web/networks/n1";
const NETWORK_KEY: &str = "network/orgs/acme/projects/web/networks/n1";
const DEV_NETWORKS: &str = "/v1/orgs/acme/projects/dev/networks";
pub(super) const READS: &[&str] = &["network.networks.list", "network.networks.get"];

/// The write of the custom role `name` of `acme`, which holds `permissions`.
fn put_role(name: &str, uid: u128, permissions: &[&str]) -> Operation {
    let time = "2026-12-23T00:00:00Z";
    let role = json!({
        "v": 1, "uid": Uuid::from_u128(uid), "name": name, "title": "", "description": "",
        "permissions": permissions,
        "create_time": time, "created_by": "test", "update_time": time, "updated_by": "test",
    });
    Operation::Put {
        key: at(&format!("iam/orgs/acme/roles/{name}")),
        value: role.to_string().into_bytes(),
    }
}

/// A request for a role binding of `acme`'s own `role` to the user `id`.
pub(super) fn give_own(role: &str, id: &str) -> Value {
    let mut body = give(role, "user", id);
    body["spec"]["role_owner"] = json!("organization");
    body
}

impl Env {
    pub(super) async fn role(&self, name: &str, uid: u128, permissions: &[&str]) {
        let put = put_role(name, uid, permissions);
        self.moves(&org(), vec![put]).await;
    }

    /// `who` asks for a role binding at `uri`: the answer.
    async fn asks(
        &self,
        who: impl Evaluator + 'static,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, _, body) = self.call(who, "POST", uri, body).await;
        (status, parsed(&body))
    }

    /// The administrator's key gives `acme`'s own `role` to the user `id` at `uri`: the id.
    pub(super) async fn give_own(&self, uri: &str, role: &str, id: &str) -> String {
        let (status, made) = self.asks(Roles::default(), uri, give_own(role, id)).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        made["metadata"]["uid"].as_str().unwrap().to_owned()
    }
}

/// Writes something in `acme`, once, right after what a change of role bindings rests on was read:
/// such a read asks for rows, and for no key but an account's.
struct ThenWrites(Store, Mutex<Option<Operation>>);

impl ReadIndexed for ThenWrites {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            let read = self.0.read_set(&set).await?;
            let of_account = |k: &Key| k.as_str().contains("/serviceaccounts/");
            let is_it = !set.prefixes().is_empty() && set.keys().iter().all(of_account);
            let write = is_it.then(|| self.1.lock().unwrap().take()).flatten();
            if let Some(write) = write {
                moves(&self.0, &org(), vec![write]).await;
            }
            Ok(read)
        })
    }
}

impl Env {
    /// Has `write` made as [`ThenWrites`] says.
    pub(super) fn once_read(&mut self, write: Operation) {
        let source = Arc::new(ThenWrites(self.store.clone(), Mutex::new(Some(write))));
        self.st.seam = self.st.seam.clone().with_read_index(source);
    }
}

/// X41: one role of an organization, given to one person on a project and to another on a second
/// one: each has it there, and nowhere else. The answer names its owner and its uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_role_is_granted_where_it_is_needed() {
    let e = Env::new().await;
    let new = "/v1/orgs/acme/projects?project_id=dev";
    let made = e.asks(Roles::default(), new, json!({"spec": {}})).await;
    assert_eq!(made.0, StatusCode::OK, "{}", made.1);
    e.role("billing", 1, READS).await;
    let (status, made) = e
        .asks(Roles::default(), WEB, give_own("billing", "ann"))
        .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let spec = &made["spec"];
    assert_eq!(
        (&spec["role"], &spec["role_owner"]),
        (&json!("billing"), &json!("organization"))
    );
    assert_eq!(spec["role_uid"], json!(Uuid::from_u128(1)));
    assert_eq!(made["status"], json!({"applies": true}));
    e.give_own("/v1/orgs/acme/projects/dev/roleBindings", "billing", "bob")
        .await;
    for (who, theirs, other) in [
        ("ann", NETWORKS, DEV_NETWORKS),
        ("bob", DEV_NETWORKS, NETWORKS),
    ] {
        assert_eq!(e.status(e.user(who), "GET", theirs).await, 200, "{who}");
        assert_eq!(e.status(e.user(who), "GET", other).await, 403, "{who}");
        assert_eq!(e.status(e.user(who), "POST", NEW_NETWORK).await, 403);
    }
    let again = e.asks(Roles::default(), WEB, give_own("billing", "ann"));
    let (status, v) = again.await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    let what = "the role billing of the organization of user";
    assert!(v.to_string().contains(what), "{v}");
    // Another organization has no such role.
    testing::write_project(&e.store, "globex", "web").await;
    let theirs = "/v1/orgs/globex/projects/web/roleBindings";
    let asked = e.asks(Roles::default(), theirs, give_own("billing", "ann"));
    let (status, v) = asked.await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("no custom role billing"), "{v}");
    e.store.shutdown().await.unwrap();
}

/// Who reads a quota: a role on the organization both, one on a project that project's alone, and a custom
/// role only once it has the permission. Who has none is refused before anything is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quota_is_read_by_who_may_and_a_project_s_people_read_theirs_alone() {
    const ORG: &str = "/v1/orgs/acme/quota";
    const WEB_S: &str = "/v1/orgs/acme/projects/web/quota";
    const DEV_S: &str = "/v1/orgs/acme/projects/dev/quota";
    let e = Env::new().await;
    let new = "/v1/orgs/acme/projects?project_id=dev";
    let made = e.asks(Roles::default(), new, json!({"spec": {}})).await;
    assert_eq!(made.0, StatusCode::OK, "{}", made.1);
    e.given(&org(), "auditor", "ann").await;
    e.given(&web(), "admin", "bob").await;
    e.role("reads", 1, READS).await;
    e.give_own(WEB, "reads", "cat").await;
    e.role("quota", 2, &["tenancy.projectQuotas.get"]).await;
    e.give_own(WEB, "quota", "dan").await;
    for (who, organization, web, dev) in [
        ("ann", 200, 200, 200),
        ("bob", 403, 200, 403),
        ("cat", 403, 403, 403),
        ("dan", 403, 200, 403),
        ("eve", 403, 403, 403),
    ] {
        for (uri, want) in [(ORG, organization), (WEB_S, web), (DEV_S, dev)] {
            let (status, _, said) = e.call(e.user(who), "GET", uri, json!({})).await;
            assert_eq!(status, want, "{who} {uri}: {said}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// Who may change an object and not read it learns nothing of it by sending what they guess: right
/// or not, what only the platform sets is refused alike. For who may read it, it is compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_may_not_be_read_is_not_compared() {
    let e = Env::new().await;
    let (status, made) = e.asks(Roles::default(), NEW_NETWORK, network()).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let update = "network.networks.update";
    e.role("blind", 1, &[update]).await;
    e.give_own(WEB, "blind", "ann").await;
    e.role("sees", 2, &[update, "network.networks.get"]).await;
    e.give_own(WEB, "sees", "bob").await;
    let one = format!("{NETWORKS}/{}", made["metadata"]["name"].as_str().unwrap());
    let ask = async |who: &str, metadata: Option<&Value>| {
        let mut body = json!({"labels": {"by": who}});
        if let Some(metadata) = metadata {
            body["metadata"] = metadata.clone();
        }
        let (status, _, said) = e.call(e.user(who), "PATCH", &one, body).await;
        (status, said)
    };
    let (_, _, read) = e.call(e.user("bob"), "GET", &one, json!({})).await;
    let right = parsed(&read)["metadata"].take();
    let wrong = json!({"uid": Uuid::nil()});
    assert_eq!(e.status(e.user("ann"), "GET", &one).await, 403);
    let blind = ask("ann", Some(&right)).await;
    assert_eq!(blind.0, StatusCode::BAD_REQUEST, "{}", blind.1);
    assert!(blind.1.contains("set by the platform"), "{}", blind.1);
    assert_eq!(ask("ann", Some(&wrong)).await, blind);
    let (status, said) = ask("bob", Some(&wrong)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
    let differs = "metadata.uid is not what the object has now";
    assert!(said.contains(differs), "{said}");
    let (status, said) = ask("bob", Some(&right)).await;
    assert_eq!(status, StatusCode::OK, "{said}");
    let (status, said) = ask("ann", None).await;
    assert_eq!(status, StatusCode::OK, "{said}");
    e.store.shutdown().await.unwrap();
}

/// What is wrong with a query is told only to who has the permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_is_looked_at_after_the_permission() {
    let e = Env::new().await;
    e.role("reads", 1, &["network.networks.list"]).await;
    e.give_own(WEB, "reads", "ann").await;
    let asked = format!("{NETWORKS}?request_idd=1");
    assert_eq!(e.status(e.user("bob"), "GET", &asked).await, 403);
    assert_eq!(e.status(e.user("ann"), "GET", &asked).await, 400);
    e.store.shutdown().await.unwrap();
}

/// X6, X7: a stored role that cannot be read gives nothing, one with a permission that is not known
/// gives the rest, and neither stops another: both are told to the log. The binding of the first
/// says why it does not apply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_role_that_cannot_be_read_stops_no_other() {
    let e = Env::new().await;
    for (role, who) in [("ops", "ann"), ("net", "bob"), ("later", "cora")] {
        e.role(role, 1, READS).await;
        e.give_own(WEB, role, who).await;
    }
    e.put("iam/orgs/acme/roles/ops", json!({"v": 9})).await;
    let with_more = [READS, &["network.networks.dance"]].concat();
    e.role("later", 1, &with_more).await;
    for (who, want) in [("ann", 403), ("bob", 200), ("cora", 200)] {
        assert_eq!(e.status(e.user(who), "GET", NETWORKS).await, want, "{who}");
    }
    let (_, _, all) = e.call(Roles::default(), "GET", WEB, json!({})).await;
    let all = parsed(&all);
    let of_ann = all["items"].as_array().unwrap().iter();
    let of_ann: Vec<_> = of_ann
        .filter(|b| b["spec"]["principal"]["id"] == "ann")
        .map(|b| &b["status"])
        .collect();
    let why = json!({"applies": false, "reason": "role_unreadable"});
    assert_eq!(of_ann, [&why], "{all}");

    // One that no role binding names is read, and told, for a refusal alone.
    let logged = |name: &str| {
        let logged = e.st.loads.damaged.lock().unwrap();
        let role = |l: &String| l.starts_with(OF_A_ROLE) && l.ends_with(&format!(" {name}"));
        logged.1.iter().any(role)
    };
    assert!(logged("ops") && logged("later") && !logged("net"));
    e.put("iam/orgs/acme/roles/spare", json!({"v": 9})).await;
    assert_eq!(e.status(e.user("bob"), "GET", NETWORKS).await, 200);
    assert!(!logged("spare"));
    assert_eq!(e.status(e.user("bob"), "POST", NEW_NETWORK).await, 403);
    assert!(logged("spare"));

    // To give the one that cannot be read is refused for that, not as a role that is not there.
    e.grant(&web(), "admin", "pat").await;
    let by_pat = e.asks(e.user("pat"), WEB, give_own("ops", "x")).await;
    let by_key = e.asks(Roles::default(), WEB, give_own("ops", "x")).await;
    for (status, v) in [by_pat, by_key] {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
        let why = "ops of the organization has a record that cannot be read";
        assert!(v.to_string().contains(why), "{v}");
    }
    let mut of_platform = give_own("ops", "x");
    of_platform["spec"]["role_owner"] = json!("platform");
    let (status, v) = e.asks(Roles::default(), WEB, of_platform).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{v}");
    let why = "a role of the platform is granted on the platform only";
    assert!(v.to_string().contains(why), "{v}");
    e.store.shutdown().await.unwrap();
}

/// X9, X10: a role that is narrowed gives the less from then on, also for a write that it let in
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_decided_before_its_role_was_narrowed_is_refused() {
    let e = Env::new().await;
    let made = e.status(Roles::default(), "POST", NEW_NETWORK).await;
    assert_eq!(made, StatusCode::OK);
    let update = [READS, &["network.networks.update"]].concat();
    e.role("ops", 1, &update).await;
    e.give_own(WEB, "ops", "ann").await;
    let labels = || json!({"labels": {"env": "dev"}});
    let asked = || ("PATCH", NETWORK, labels(), NETWORK_KEY);
    let before = e.store.get(&at(NETWORK_KEY)).await.unwrap();
    let narrowed = async || e.role("ops", 1, READS).await;
    let (status, body) = e.call_then(e.user("ann"), asked(), narrowed).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(e.store.get(&at(NETWORK_KEY)).await.unwrap(), before);
    let ann = |method, body| e.call(e.user("ann"), method, NETWORK, body);
    assert_eq!(ann("PATCH", labels()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(ann("GET", json!({})).await.0, StatusCode::OK);
    // Changed, and still with what the write needs.
    e.role("ops", 1, &update).await;
    let changed = async || e.role("ops", 1, &update).await;
    let (status, body) = e.call_then(e.user("ann"), asked(), changed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// X11: nobody gives a role that came to hold more than they do between their check and the commit,
/// before what is there was read or after. While it holds what they do, they give it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_decided_before_its_role_was_widened_is_decided_again() {
    let more = [READS, &["network.networks.delete"]].concat();
    for (wider, want) in [(&more[..], 403), (READS, 200)] {
        for after in [false, true] {
            let mut e = Env::new().await;
            e.role("giver", 1, &["iam.roleBindings.create"]).await;
            e.role("ops", 2, READS).await;
            e.give_own(WEB, "giver", "pat").await;
            e.grant(&web(), "viewer", "pat").await;
            let pat = e.user("pat");
            let asked = ("POST", WEB, give_own("ops", "x"));
            let (status, body) = if after {
                e.once_read(put_role("ops", 2, wider));
                let (status, _, body) = e.call(pat, asked.0, asked.1, asked.2).await;
                (status, body)
            } else {
                let (reached, go) = e.store.pause_next_get(at(WEB_STATE));
                let widened = async {
                    reached.await.unwrap();
                    e.role("ops", 2, wider).await;
                    drop(go);
                };
                e.call_beside(pat, asked, widened).await
            };
            assert_eq!(status, want, "after: {after}: {body}");
            if want == 403 {
                let why = "the role ops of the organization is given only by who holds all of it: \
                           network.networks.delete";
                assert!(body.contains(why), "{body}");
            }
            let made = if want == 200 { 3 } else { 2 };
            assert_eq!(e.ids(&web()).await.len(), made, "after: {after}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// A role deleted, or made again under its name, while it is given: on a project the state key that
/// this moves is the organization's, on which the request is decided again and its write sent as it
/// was. The role binding never has the uid of the role that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_made_again_while_it_is_given_is_not_given_as_the_old_one() {
    for on in [web(), org()] {
        let uri = if on == web() { WEB } else { ACME };
        for again in [true, false] {
            let mut e = Env::new().await;
            e.role("ops", 1, READS).await;
            let write = if again {
                put_role("ops", 2, READS)
            } else {
                Operation::Delete {
                    key: at("iam/orgs/acme/roles/ops"),
                }
            };
            e.once_read(write);
            let asked = e.asks(Roles::default(), uri, give_own("ops", "ann"));
            let (status, v) = asked.await;
            if again {
                assert_eq!(status, StatusCode::OK, "{v}");
                assert_eq!(v["spec"]["role_uid"], json!(Uuid::from_u128(2)), "{v}");
                let read = e.status(e.user("ann"), "GET", NETWORKS).await;
                assert_eq!(read, StatusCode::OK);
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
                assert!(v.to_string().contains("no custom role ops"), "{v}");
                assert!(e.ids(&on).await.is_empty());
            }
            e.store.shutdown().await.unwrap();
        }
    }
}

/// X13: a role made again under its name gives nothing to who had the first, and their role binding
/// says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_made_again_in_the_store_inherits_no_grant() {
    let e = Env::new().await;
    e.role("ops", 1, READS).await;
    let id = e.give_own(WEB, "ops", "ann").await;
    let ann = async || e.status(e.user("ann"), "GET", NETWORKS).await;
    assert_eq!(ann().await, StatusCode::OK);
    e.role("ops", 2, &[READS, &["network.networks.delete"]].concat())
        .await;
    assert_eq!(ann().await, StatusCode::FORBIDDEN);
    let one = format!("{WEB}/{id}");
    let (_, _, one) = e.call(Roles::default(), "GET", &one, json!({})).await;
    let why = json!({"applies": false, "reason": "role_replaced"});
    assert_eq!(parsed(&one)["status"], why, "{one}");
    e.store.shutdown().await.unwrap();
}

/// X19, X20: a refusal names the organization's own roles that would do to its members, 16 at most,
/// the same whether the project is there; and to nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_with_custom_roles_is_the_same_whether_the_project_exists() {
    let e = Env::new().await;
    let creates = &["network.networks.create"];
    let refused = async |who: As, project: &str| {
        let uri = format!("/v1/orgs/acme/projects/{project}/networks?network_id=n1");
        let (status, _, body) = e.call(who, "POST", &uri, network()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        body.replace(&format!("projects/{project}"), "projects/P")
    };
    e.role("other", 99, READS).await;
    for i in 0..MAX_CUSTOM_ROLES_NAMED {
        e.role(&format!("net-{i:02}"), 1 + i as u128, creates).await;
    }
    let vera = || e.user("vera");
    let named = |body: &str| parsed(body)["error"]["details"][0].clone();
    let told = named(&refused(vera(), "web").await);
    let first: Vec<_> = (0..MAX_CUSTOM_ROLES_NAMED)
        .map(|i| format!("net-{i:02}"))
        .collect();
    assert_eq!(told["custom_roles"], json!(first));
    assert_eq!(told.get("more_roles"), None);
    e.role("net-99", 98, creates).await;
    let body = refused(vera(), "web").await;
    let told = named(&body);
    assert_eq!(told["custom_roles"], json!(first));
    assert_eq!(told["more_roles"], json!(true));
    assert_eq!(told["roles"], json!(["editor", "admin"]));
    assert_eq!(refused(vera(), "none").await, body);
    for stranger in [As::of(Uuid::from_u128(99), "vera"), As::operator("vera")] {
        let body = refused(stranger, "web").await;
        assert!(!body.contains("custom_roles"), "{body}");
        assert!(!body.contains("more_roles") && !body.contains("net-"));
    }
    e.store.shutdown().await.unwrap();
}

/// X26: as many custom roles as an organization may have are read, one that cannot be read counted;
/// one more is `503` for its users, not a decision without some. The administrator's key is not
/// concerned, and nobody else is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_roles_than_the_bound_refuses() {
    let e = Env::new().await;
    e.grant(&web(), "viewer", "vera").await;
    for i in 0..MAX_CUSTOM_ROLES_PER_OWNER {
        e.put(&format!("iam/orgs/acme/roles/r{i}"), json!({})).await;
    }
    let read = async |who| e.status(who, "GET", NETWORKS).await;
    assert_eq!(read(e.user("vera")).await, StatusCode::OK);
    e.role("one-more", 1, READS).await;
    let refused = read(e.user("vera")).await;
    assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE);
    let stranger = As::of(Uuid::from_u128(99), "vera");
    assert_eq!(read(stranger).await, StatusCode::FORBIDDEN);
    let by_key = e.status(Roles::default(), "GET", NETWORKS).await;
    assert_eq!(by_key, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// A custom role of the platform gives an operator what it may hold, and nothing on the platform's
/// identity providers but to read them: who writes one decides who operates the platform. Written
/// into the store with such a permission, the role goes on without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_role_of_the_platform_never_writes_its_providers() {
    let e = Env::new().await;
    let holds = [
        "platform.identityProviders.list",
        "platform.identityProviders.create",
        "platform.identityProviders.update",
        "platform.identityProviders.delete",
    ];
    let Operation::Put { value, .. } = put_role("idp-reader", 5, &holds) else {
        unreachable!()
    };
    e.put_raw("iam/platform/roles/idp-reader", value).await;
    let id = Uuid::from_u128(4);
    let mut given = grant(id, &Scope::Platform, None, "idp-reader", "olga");
    given["role_owner"] = json!("platform");
    given["role_uid"] = json!(Uuid::from_u128(5));
    e.put(&format!("iam/platform/bindings/{id}"), given).await;

    const ALL: &str = "/v1/platform/identityProviders";
    let one = format!("{ALL}/idp");
    let of = |method, uri: &str| (method, uri.to_owned());
    let list = e.status(As::operator("olga"), "GET", ALL).await;
    assert_eq!(list, StatusCode::OK);
    for (method, uri) in [
        of("POST", &format!("{ALL}?identity_provider_id=new")),
        of("PATCH", &one),
        of("DELETE", &one),
        of("POST", &format!("{one}:disable")),
        of("POST", &format!("{one}:enable")),
    ] {
        let told = e.status(As::operator("olga"), method, &uri).await;
        assert_eq!(told, StatusCode::FORBIDDEN, "{method} {uri}");
    }
    e.store.shutdown().await.unwrap();
}

/// X43: a role asked for by its name alone is a predefined one: never the organization's own of
/// that name, which the refusal names to who belongs there. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_with_no_owner_is_predefined_never_a_guess() {
    let e = Env::new().await;
    e.grant(&web(), "admin", "pat").await;
    e.role("billing", 1, READS).await;
    let before = e.ids(&web()).await;
    let hint = "which is given with its role_owner, organization";
    for (role, hinted) in [("billing", true), ("other", false)] {
        let ask = || give(role, "user", "x");
        let by_pat = e.asks(e.user("pat"), WEB, ask()).await;
        let by_key = e.asks(Roles::default(), WEB, ask()).await;
        for (status, v) in [by_pat, by_key] {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
            let said = v.to_string();
            assert!(said.contains(&format!("there is no role {role} to")), "{v}");
            assert_eq!(said.contains(hint), hinted, "{v}");
        }
    }
    let stranger = As::of(Uuid::from_u128(99), "pat");
    let (status, v) = e.asks(stranger, WEB, give("billing", "user", "x")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert!(!v.to_string().contains("custom"), "{v}");
    assert_eq!(e.ids(&web()).await, before);
    e.store.shutdown().await.unwrap();
}

/// X39: a role with a permission that is not known here is given by the administrator's key alone:
/// who holds the rest cannot show that they hold it all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_role_with_an_unknown_permission_is_the_key_s_to_give() {
    let e = Env::new().await;
    e.grant(&web(), "admin", "pat").await;
    let with_more = [READS, &["network.networks.dance"]].concat();
    e.role("ops", 1, &with_more).await;
    let (status, v) = e.asks(e.user("pat"), WEB, give_own("ops", "x")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let said = v.to_string();
    assert!(said.contains("the role ops of the organization"), "{v}");
    assert!(
        said.contains("once that permission is taken out of it"),
        "{v}"
    );
    e.give_own(WEB, "ops", "x").await;
    e.store.shutdown().await.unwrap();
}

/// Who may give roles and not see who has them is told that the role is given already, and not by
/// which role binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_id_of_a_role_binding_is_for_who_may_list_them() {
    let e = Env::new().await;
    for role in ["granter", "viewer"] {
        e.grant(&web(), role, "greg").await;
    }
    e.grant(&web(), "admin", "ada").await;
    let greg = As(e.user("greg").0, with_granter());
    let ask = || give("viewer", "user", "ann");
    let (status, made) = e.asks(greg.clone(), WEB, ask()).await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let id = made["metadata"]["uid"].as_str().unwrap();
    let (status, v) = e.asks(greg, WEB, ask()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["status"], "ALREADY_EXISTS", "{v}");
    let detail = &v["error"]["details"][0];
    assert_eq!(detail["reason"], "ROLE_ALREADY_GIVEN", "{v}");
    assert_eq!(detail["metadata"], json!({}), "{v}");
    assert!(!v.to_string().contains(id), "{v}");
    let (status, v) = e.asks(e.user("ada"), WEB, ask()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    let detail = &v["error"]["details"][0];
    assert_eq!(detail["metadata"], json!({"role_binding": id}), "{v}");
    e.store.shutdown().await.unwrap();
}

/// Roles that fill their part of the log leave the role bindings theirs, and the other way around.
#[test]
fn damaged_roles_and_role_bindings_do_not_hide_each_other() {
    let logged = |loads: &Loads, of: &str| {
        let seen = |n: &i32| loads.first_seen(format!("{of}{n}"));
        (0..100).filter(seen).count()
    };
    for (first, then) in [
        (OF_A_ROLE, "orgs/a "),
        ("orgs/a ", OF_A_ROLE),
        (OF_AN_ENTRY, "orgs/a "),
        ("orgs/a ", OF_AN_ENTRY),
    ] {
        let loads = Loads::default();
        assert_eq!(logged(&loads, first), DAMAGED_LOGGED);
        assert_eq!(logged(&loads, then), DAMAGED_LOGGED);
    }
}

/// X50: the name of a role binding's role is put in a text by one function, with its owner: in the
/// files that know such names, every line that could put one in a text is known. The command
/// line has them in one table.
#[test]
fn a_grant_s_role_is_printed_with_its_owner() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut dirs, mut files) = (vec![src.clone(), src.join("../../cli/src")], Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    let mut printed = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        let code = source.split("\nmod tests").next().unwrap();
        let of_tests = path.components().any(|c| c.as_os_str() == "tests");
        if of_tests
            || !["RoleName", "RoleBinding", "/spec/role", "role_as("]
                .iter()
                .any(|t| code.contains(t))
        {
            continue;
        }
        let words = [
            "{role",
            "%role",
            "?role",
            ".role)",
            ".role}",
            ".role:?}",
            ".role,",
            ".role.to_string()",
        ];
        let of_role = |l: &&str| words.iter().any(|w| l.contains(w));
        let file = path.file_name().unwrap().to_string_lossy();
        let lines = code.lines().map(str::trim).filter(of_role);
        printed.extend(lines.map(|l| format!("{file}: {l}")));
    }
    let mut known = vec![
        // From a text that `role_as` made.
        r#"error.rs: "the role {role} is given only by who holds all of it: {}","#,
        r#"auth.rs: "there is no {custom}role {role} to give on {on}{hint}""#,
        // Given to `role_as`.
        "role_bindings.rs: role_as(&new.role, new.role_owner),",
        "role_bindings.rs: let (what, who) = (role_as(&b.role, b.role_owner), shown_as(&b.principal));",
        "eligibilities.rs: role_as(&spec.role, spec.role_owner),",
        "eligibilities.rs: role_as(&spec.role, spec.role_owner)",
        "access_requests.rs: role_as(&asked.role, asked.role_owner),",
        "approve.rs: role_as(&approved.role, made.role_owner),",
        // No text.
        "role_bindings.rs: role: b.role,",
        "access_requests.rs: role: spec.role,",
        "approve.rs: role: made.role,",
        "approve.rs: let (_, role) = given.role(&made.role, asked.role_owner)?;",
        "approve.rs: let role = role_of(&record, less.role)?;",
        "role_bindings.rs: let (role_uid, role) = given.role(&spec.role, spec.role_owner)?;",
        "eligibilities.rs: let (role_uid, role) = given.role(&record.spec.role, record.spec.role_owner)?;",
        "role_bindings.rs: spec.is_some_and(|s| (&s.role, s.role_owner) == (role, q.role_owner))",
        "custom_roles.rs: (&named.role, uid),",
        "custom_roles.rs: let role = catalogue.role(&self.role).cloned();",
        "custom_roles.rs: return Ok(Show(shown(&st, &named.org, named.role, &stored)));",
        // Paths: of a predefined role, of an organization's own, of a role binding.
        r#"access.rs: Ok(format!("/v1/roles/{role}"))"#,
        r#"access.rs: path += &format!("?role={role}");"#,
        r#"access.rs: Ok(format!("/v1/orgs/{org}/roles/{role}"))"#,
        r#"access.rs: let path = format!("{all}?role_id={id}");"#,
        r#"access.rs: let path = format!("{roles}/{}", encode(id));"#,
        r#"custom_roles.rs: format!("orgs/{}/roles/{}", self.org, self.role)"#,
        r#"routes.rs: .add(Get, "/v1/roles/{role}", Reads, signed_in, roles::get_role)"#,
        r#"routes.rs: const CUSTOM_ROLE: &str = "/v1/orgs/{org}/roles/{role}";"#,
        // The same paths in the API's description: the names of the operations, and its tests.
        r#"ids.rs: ("GET /v1/roles/{role}", "iam.predefinedRoles.get"),"#,
        r#"ids.rs: ("GET /v1/orgs/{org}/roles/{role}", "iam.roles.get"),"#,
        "tests.rs: GET /v1/roles/{role} iam.predefinedRoles.get",
        "tests.rs: GET /v1/orgs/{org}/roles/{role} iam.roles.get",
        // The table of role bindings, where one has an owner.
        r#"output.rs: Some(owner) => format!("{role} ({owner}'s)"),"#,
        // From a text that the table's function made.
        r#"output.rs: format!("role binding {id}, {role} to {to} on {on}: {does}")"#,
        // `role_as` itself.
        r#"role_bindings.rs: Some(RoleOwner::Organization) => format!("{role} of the organization"),"#,
        r#"role_bindings.rs: Some(RoleOwner::Platform) => format!("{role} of the platform"),"#,
        r#"role_bindings.rs: Some(RoleOwner::Other) => format!("{role} of an owner that is not known"),"#,
    ];
    printed.sort();
    known.sort();
    assert_eq!(printed, known);
}
