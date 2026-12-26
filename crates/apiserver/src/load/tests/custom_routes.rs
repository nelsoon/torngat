//! The routes of the roles that an organization makes for itself ([`crate::custom_roles`]), called
//! as the users whom they are for.

use torngat_api::iam::{ACCOUNT_KEY_ROLE, MAX_ROLE_PERMISSIONS};
use torngat_store::Operation;

use super::custom::{READS, give_own};
use super::grants::{ACME, WEB, parsed};
use super::proof::moves;
use super::*;
use crate::revision::etag;
use crate::tenancy::race_tests::{Meanwhile, change_state};

pub(super) const ROLES: &str = "/v1/orgs/acme/roles";
pub(super) const OPS: &str = "/v1/orgs/acme/roles/ops";
pub(super) const NEW_OPS: &str = "/v1/orgs/acme/roles?role_id=ops";
const NEW_MAKER: &str = "/v1/orgs/acme/roles?role_id=maker";
pub(super) const OPS_KEY: &str = "iam/orgs/acme/roles/ops";
const ACME_STATE: &str = "tenancy/state/organizations/acme";
const MAKER_KEY: &str = "iam/orgs/acme/roles/maker";
const MANAGES: [&str; 3] = ["iam.roles.create", "iam.roles.update", "iam.roles.delete"];

fn of(permissions: &[&str]) -> Value {
    json!({ "permissions": permissions })
}

impl Env {
    /// The answer to `who`, parsed.
    pub(super) async fn says(
        &self,
        who: impl Evaluator + 'static,
        (method, uri, body): (&str, &str, Value),
    ) -> (StatusCode, Value) {
        let (status, _, body) = self.call(who, method, uri, body).await;
        (status, parsed(&body))
    }

    /// The administrator's key makes a role at `uri`: its uid.
    async fn makes(&self, uri: &str, permissions: &[&str]) -> Value {
        let made = self.says(Roles::default(), ("POST", uri, of(permissions)));
        let (status, v) = made.await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["uid"].clone()
    }

    /// The names of the roles stored for `acme`.
    async fn stored_roles(&self) -> Vec<String> {
        let prefix = given_on(&org(), "roles").unwrap();
        let rows = self.store.list(&prefix, None, 1000).await.unwrap();
        rows.iter().map(|(k, _)| last_segment(k).into()).collect()
    }

    pub(super) async fn raw(&self, key: &str) -> Versioned {
        self.store.get(&at(key)).await.unwrap().unwrap()
    }
}

pub(super) fn refused((code, v): (StatusCode, Value), status: u16, why: &str) {
    assert_eq!(code, status, "{v}");
    let said = v["error"]["message"].as_str().unwrap();
    assert!(said.contains(why), "{why}: {v}");
}

/// X1: who may make roles makes one of what they hold on the organization, and no other: what they
/// hold on a project alone does not count. An administrator makes any that there can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_one_makes_a_role_beyond_what_they_hold() {
    let e = Env::new().await;
    e.makes(NEW_MAKER, &MANAGES).await;
    e.give_own(ACME, "maker", "bob").await;
    e.grant(&org(), "viewer", "bob").await;
    e.grant(&web(), "editor", "bob").await;
    e.grant(&org(), "admin", "ada").await;

    let wide = [READS, &["compute.instances.delete"]].concat();
    let got = e.says(e.user("bob"), ("POST", NEW_OPS, of(&wide))).await;
    let detail = got.1["error"]["details"][0].clone();
    assert_eq!(detail["permission"], "compute.instances.delete");
    assert_eq!(detail["roles"], json!(["editor", "admin"]));
    refused(got, 403, "compute.instances.delete is not granted on");
    // Who may not make roles at all.
    let got = e.says(e.user("eve"), ("POST", NEW_OPS, of(READS))).await;
    refused(got, 403, "iam.roles.create");
    assert_eq!(e.stored_roles().await, ["maker"]);

    let (status, v) = e.says(e.user("bob"), ("POST", NEW_OPS, of(READS))).await;
    assert_eq!(status, 200, "{v}");
    let new = "/v1/orgs/acme/roles?role_id=wide";
    let (status, v) = e.says(e.user("ada"), ("POST", new, of(&wide))).await;
    assert_eq!(status, 200, "{v}");
    e.store.shutdown().await.unwrap();
}

/// X2, X3, X10: who holds a role with which roles are changed adds to none, theirs too, what they do
/// not hold. They take out of any what they like, and from then on it is refused to who has that
/// role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_s_holder_cannot_widen_it_for_themselves() {
    let e = Env::new().await;
    e.makes(NEW_OPS, &MANAGES).await;
    e.give_own(ACME, "ops", "bob").await;
    let before = e.raw(OPS_KEY).await;
    let wider = [&MANAGES[..], &["iam.roleBindings.create"]].concat();
    let got = e.says(e.user("bob"), ("PATCH", OPS, of(&wider))).await;
    refused(got, 403, "iam.roleBindings.create is not granted on");
    assert_eq!(e.raw(OPS_KEY).await, before);

    let nets = "/v1/orgs/acme/roles/nets";
    e.makes("/v1/orgs/acme/roles?role_id=nets", READS).await;
    e.give_own(ACME, "nets", "ann").await;
    assert_eq!(e.status(e.user("ann"), "GET", NETWORKS).await, 200);
    let less: Vec<_> = (READS.iter().copied())
        .filter(|p| *p != "network.networks.list")
        .collect();
    let (status, v) = e.says(e.user("bob"), ("PATCH", nets, of(&less))).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(e.status(e.user("ann"), "GET", NETWORKS).await, 403);
    // Taken out, it is added again only by who holds it.
    let got = e.says(e.user("bob"), ("PATCH", nets, of(READS))).await;
    refused(got, 403, "network.networks.list is not granted on");
    e.store.shutdown().await.unwrap();
}

/// What a maker holds is asked again with the write: who loses it once they were let in, makes and
/// widens nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_not_made_on_an_old_decision() {
    let wider = of(&[&MANAGES[..], READS].concat());
    for asked in [
        ("POST", NEW_OPS, of(READS)),
        ("PATCH", "/v1/orgs/acme/roles/maker", wider),
    ] {
        let e = Env::new().await;
        e.makes(NEW_MAKER, &MANAGES).await;
        e.give_own(ACME, "maker", "bob").await;
        let viewer = e.grant(&org(), "viewer", "bob").await;
        let before = e.raw(MAKER_KEY).await;
        // Read alone by the handler; the decisions read it in a set.
        let state = state_key(&org()).unwrap();
        let (reached, go) = e.store.pause_after_next_get(state);
        let lost = async {
            reached.await.unwrap();
            let gone = Operation::Delete { key: at(&viewer) };
            moves(&e.store, &org(), vec![gone]).await;
            drop(go);
        };
        let (status, body) = e.call_beside(e.user("bob"), asked, lost).await;
        refused((status, parsed(&body)), 403, "is not granted on");
        assert_eq!(e.stored_roles().await, ["maker"]);
        assert_eq!(e.raw(MAKER_KEY).await, before);
        e.store.shutdown().await.unwrap();
    }
}

/// What a change adds is counted on the role as it is when it is written: a permission taken out
/// meanwhile is not put back by who does not hold it, though the role had it when they asked. Nor
/// by a request that changes nothing of the role as it was read: it writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_taken_out_meanwhile_is_not_put_back() {
    let (kept, taken) = ("network.networks.get", "network.networks.list");
    for (title, changes) in [("Ops", true), ("", false)] {
        let e = Env::new().await;
        e.makes(NEW_OPS, &[kept, taken]).await;
        e.makes(NEW_MAKER, &["iam.roles.update", kept]).await;
        e.give_own(ACME, "maker", "bob").await;
        let (reached, go) = e.store.pause_after_next_get(at(OPS_KEY));
        let narrowed = async {
            reached.await.unwrap();
            let less = ("PATCH", OPS, of(&[kept]));
            assert_eq!(e.says(Roles::default(), less).await.0, 200);
            drop(go);
        };
        let same = json!({"permissions": [kept, taken], "title": title});
        let asked = ("PATCH", OPS, same);
        let (status, body) = e.call_beside(e.user("bob"), asked, narrowed).await;
        if changes {
            let lacks = "network.networks.list is not granted on";
            refused((status, parsed(&body)), 403, lacks);
        } else {
            assert_eq!(status, 200, "{body}");
        }
        let (_, v) = e.says(Roles::default(), ("GET", OPS, json!({}))).await;
        assert_eq!(v["permissions"], json!([kept]));
        assert_eq!(v["title"], "");
        e.store.shutdown().await.unwrap();
    }
}

/// A role deleted and made again under its name while a change of it is under way is another one:
/// the change is refused, and the new role stays as it was made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_a_role_does_not_reach_one_made_again() {
    let e = Env::new().await;
    let first = e.makes(NEW_OPS, READS).await;
    let (reached, go) = e.store.pause_after_next_get(at(OPS_KEY));
    let mut made = None;
    let again = async {
        reached.await.unwrap();
        let gone = e.says(Roles::default(), ("DELETE", OPS, json!({}))).await;
        assert_eq!(gone.0, 200, "{}", gone.1);
        assert_ne!(e.makes(NEW_OPS, READS).await, first);
        made = Some(e.raw(OPS_KEY).await);
        drop(go);
    };
    let asked = ("PATCH", OPS, json!({"title": "Operations"}));
    let (status, body) = e.call_beside(Roles::default(), asked, again).await;
    let told = parsed(&body);
    assert_eq!(told["error"]["status"], "ABORTED", "{body}");
    refused((status, told), 409, "the object changed; retry");
    assert_eq!(Some(e.raw(OPS_KEY).await), made);
    e.store.shutdown().await.unwrap();
}

/// A role given once its delete has looked for who has it. On the organization the delete looks
/// again, as the state key moved, and is refused. On a project it goes through: the role binding
/// left there gives nothing, then and once a role of the name is made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_made_while_its_role_is_deleted_gives_nothing() {
    for (on, uri, want) in [(org(), ACME, 400), (web(), WEB, 200)] {
        let e = Env::new().await;
        let ops = e.makes(NEW_OPS, READS).await;
        // One of a project that is gone, for which the search reads the state of `web` once it has
        // read all the role bindings.
        let id = Uuid::from_u128(79);
        let mut old = grant(id, &web(), Some(Uuid::from_u128(80)), "ops", "x");
        old["role_owner"] = json!("organization");
        old["role_uid"] = ops;
        let key = format!("iam/orgs/acme/projects/web/bindings/{id}");
        e.put(&key, old).await;
        let (reached, go) = e.store.pause_after_next_get(at(super::grants::WEB_STATE));
        let given = async {
            reached.await.unwrap();
            let id = e.give_own(uri, "ops", "ann").await;
            assert_eq!(e.status(e.user("ann"), "GET", NETWORKS).await, 200);
            drop(go);
            id
        };
        let deleted = e.says(Roles::default(), ("DELETE", OPS, json!({})));
        let ((status, v), id) = tokio::join!(deleted, given);
        assert_eq!(status, want, "{on:?}: {v}");
        let reads = async || e.status(e.user("ann"), "GET", NETWORKS).await;
        if want == 400 {
            refused((status, v), 400, &format!("roleBindings/{id}"));
            assert_eq!(e.stored_roles().await, ["ops"]);
            assert_eq!(reads().await, 200);
        } else {
            assert_eq!(reads().await, 403);
            e.makes(NEW_OPS, READS).await;
            assert_eq!(reads().await, 403);
            let one = format!("{uri}/{id}");
            let (_, left) = e.says(Roles::default(), ("GET", &one, json!({}))).await;
            assert_eq!(left["status"]["applies"], json!(false), "{left}");
        }
        e.store.shutdown().await.unwrap();
    }
}

/// The refusal of a delete names who has the role also when it was given once the request was
/// decided: whether the caller may list them is then decided again, not left unsaid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_made_before_the_search_is_named() {
    for by_key in [true, false] {
        let e = Env::new().await;
        e.makes(NEW_OPS, READS).await;
        e.grant(&org(), "admin", "ada").await;
        // The handler's first read, after its decision.
        let (reached, go) = e.store.pause_next_get(at(ACME_STATE));
        let given = async {
            reached.await.unwrap();
            let id = e.give_own(ACME, "ops", "ann").await;
            drop(go);
            id
        };
        let call = async {
            let delete = ("DELETE", OPS, json!({}));
            match by_key {
                true => e.says(Roles::default(), delete).await,
                false => e.says(e.user("ada"), delete).await,
            }
        };
        let (got, id) = tokio::join!(call, given);
        refused(got, 400, &format!("roleBindings/{id}"));
        assert_eq!(e.stored_roles().await, ["ops"]);
        e.store.shutdown().await.unwrap();
    }
}

/// One search at a time for who has a role, in each organization: one of another does not wait for
/// it, but for four of others together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_s_search_holds_up_no_other() {
    let e = Env::new().await;
    testing::write_project(&e.store, "globex", "web").await;
    e.makes(NEW_OPS, READS).await;
    let theirs = "/v1/orgs/globex/roles";
    let new = format!("{theirs}?role_id=ops");
    e.makes(&new, READS).await;
    let theirs = format!("{theirs}/ops");
    let delete = async |uri: &str| e.says(Roles::default(), ("DELETE", uri, json!({}))).await;
    let turn = |org: &str| {
        let org = Name::new(org).unwrap();
        e.st.loads.search(&Scope::Organization { org })
    };
    let ours = turn("acme").unwrap();
    assert!(turn("acme").is_none());
    refused(delete(OPS).await, 429, "another delete");
    assert_eq!(delete(&theirs).await.0, 200);
    e.makes(&new, READS).await;
    let others = ["a", "b", "c"].map(|org| turn(org).unwrap());
    // The platform's is none of the four, and takes none of their places.
    let platform = e.st.loads.search(&Scope::Platform).unwrap();
    assert!(e.st.loads.search(&Scope::Platform).is_none());
    refused(delete(&theirs).await, 429, "another delete");
    drop(others);
    let others = ["a", "b"].map(|org| turn(org).unwrap());
    assert_eq!(delete(&theirs).await.0, 200);
    drop((ours, others, platform));
    assert_eq!(delete(OPS).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// X4, X5, X16: what no custom role holds, what is no permission, and what is out of bounds is
/// refused at a create and at a change, to the administrator's key too. A name that is none is not
/// repeated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_role_is_made_only_of_what_one_may_hold() {
    let e = Env::new().await;
    e.makes(NEW_OPS, READS).await;
    let before = e.raw(OPS_KEY).await;
    let with = |field: &str, value: Value| {
        let mut body = of(READS);
        body[field] = value;
        body
    };
    for (body, why) in [
        (
            of(&["iam.identityProviders.update"]),
            "iam.identityProviders.update",
        ),
        (
            of(&["iam.providers.get"]),
            "permissions[0]: there is no such permission",
        ),
        (
            of(&["platform.backup.download"]),
            "platform.backup.download",
        ),
        (of(&["platform.nodes.list"]), "platform.nodes.list"),
        (
            of(&[READS[0], "compute.instance.get"]),
            "permissions[1]: there is no such permission",
        ),
        (of(&[]), "permission"),
        (of(&vec!["x"; MAX_ROLE_PERMISSIONS + 1]), "permission"),
        (of(&[READS[0], READS[0]]), "twice"),
        (with("title", json!("x".repeat(65))), "title"),
        (with("title", json!("a\u{202e}b")), "title"),
        (with("description", json!("x".repeat(257))), "description"),
        (with("title", json!(null)), "invalid request body"),
        (with("uid", json!(IDP)), "invalid request body"),
    ] {
        for (method, uri) in [("POST", "/v1/orgs/acme/roles?role_id=new"), ("PATCH", OPS)] {
            // What the platform sets is told by its name, at a create and at a change.
            let why = match (body.get("uid"), method) {
                (None, _) => why,
                (Some(_), "POST") => "uid is set by the platform",
                (Some(_), _) => "uid is not what the object has now",
            };
            let got = e.says(Roles::default(), (method, uri, body.clone())).await;
            assert!(!got.1.to_string().contains("compute.instance.get"));
            refused(got, 400, why);
        }
    }
    assert_eq!(e.stored_roles().await, ["ops"]);
    assert_eq!(e.raw(OPS_KEY).await, before);
    e.store.shutdown().await.unwrap();
}

/// X17: a name that is taken, by another role of the organization or by a predefined one, is not
/// given to a new role; nor is what is no name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_role_takes_no_name_in_use() {
    let e = Env::new().await;
    e.makes(NEW_OPS, READS).await;
    e.put("iam/orgs/acme/roles/broken", json!({"v": 9})).await;
    for (ids, status, code) in [
        (
            &["ops", "broken", "admin", "editor", "viewer", "auditor"][..],
            409,
            "ALREADY_EXISTS",
        ),
        (
            &["platform.admin", "Billing", "a.b", ""],
            400,
            "INVALID_ARGUMENT",
        ),
    ] {
        for id in ids {
            let uri = format!("{ROLES}?role_id={id}");
            let (got, v) = e.says(Roles::default(), ("POST", &uri, of(READS))).await;
            assert_eq!(got, status, "{id}: {v}");
            assert_eq!(v["error"]["status"], code, "{id}: {v}");
        }
    }
    assert_eq!(e.stored_roles().await, ["broken", "ops"]);
    e.store.shutdown().await.unwrap();
}

/// X15: an organization has 64 roles and never one more, one that cannot be read counted, also when
/// several are made at once: a 65th would refuse everyone there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_role_count_is_exact_and_counts_a_damaged_one() {
    let e = Env::new().await;
    e.put("iam/orgs/acme/roles/broken", json!({"v": 9})).await;
    for n in 0..61 {
        e.role(&format!("r{n}"), n + 1, READS).await;
    }
    let make = async |id: &str| {
        let uri = format!("{ROLES}?role_id={id}");
        e.says(Roles::default(), ("POST", &uri, of(READS))).await
    };
    // The first has read the state key before the two others are written, and there is room for two.
    let state = state_key(&org()).unwrap();
    let (reached, go) = e.store.pause_after_next_get(state);
    let others = async {
        reached.await.unwrap();
        let others = tokio::join!(make("b"), make("c"));
        drop(go);
        others
    };
    let (a, (b, c)) = tokio::join!(make("a"), others);
    assert_eq!((b.0, c.0), (StatusCode::OK, StatusCode::OK));
    refused(a, 400, "has 64 roles of its own");
    assert_eq!(e.stored_roles().await.len(), MAX_CUSTOM_ROLES_PER_OWNER);
    e.grant(&org(), "viewer", "ann").await;
    assert_eq!(e.status(e.user("ann"), "GET", NETWORKS).await, 200);
    // One less, and there is room again, for one.
    let gone = ("DELETE", "/v1/orgs/acme/roles/broken", json!({}));
    assert_eq!(e.says(Roles::default(), gone).await.0, 200);
    assert_eq!(make("d").await.0, 200);
    assert_eq!(make("e").await.0, 400);
    e.store.shutdown().await.unwrap();
}

/// X12, X14: a role that someone has is not deleted, on whichever node they have it. Which role
/// bindings give it is said to who may list them. What gives nothing holds no role back: one of an
/// earlier role of the name, one that cannot be read, one of a project that is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_in_use_is_not_deleted() {
    let e = Env::new().await;
    let ops = e.makes(NEW_OPS, READS).await;
    e.makes(NEW_MAKER, &MANAGES).await;
    e.give_own(ACME, "maker", "bob").await;
    e.grant(&org(), "admin", "ada").await;
    let delete = || ("DELETE", OPS, json!({}));
    for on in [ACME, WEB] {
        let id = e.give_own(on, "ops", "ann").await;
        let got = e.says(e.user("ada"), delete()).await;
        assert_eq!(got.1["error"]["status"], "FAILED_PRECONDITION");
        refused(got, 400, &format!("roleBindings/{id}"));
        let got = e.says(e.user("bob"), delete()).await;
        assert!(!got.1.to_string().contains(&id), "{}", got.1);
        refused(got, 400, "orgs/acme/roles/ops is given to someone");
        let taken = format!("{on}/{id}");
        let taken = e.says(Roles::default(), ("DELETE", &taken, json!({})));
        assert_eq!(taken.await.0, 200, "{on}");
    }
    let own = |id: u128, on: &Scope, node: Uuid, role: Value| {
        let mut record = grant(Uuid::from_u128(id), on, Some(node), "ops", "ann");
        record["role_owner"] = json!("organization");
        record["role_uid"] = role;
        let of = on.segments().join("/");
        (format!("iam/{of}/bindings/{}", Uuid::from_u128(id)), record)
    };
    let earlier = own(77, &org(), e.acme, json!(Uuid::from_u128(78)));
    let of_a_gone_one = own(79, &web(), Uuid::from_u128(80), ops);
    let damaged = "iam/orgs/acme/bindings/broken".to_owned();
    for (key, value) in [
        earlier,
        of_a_gone_one,
        (damaged, json!({"v": 9, "role": "ops"})),
    ] {
        e.put(&key, value).await;
    }
    let (status, v) = e.says(e.user("bob"), delete()).await;
    assert_eq!(status, 200, "{v}");
    refused(e.says(e.user("bob"), delete()).await, 404, "roles/ops");
    e.store.shutdown().await.unwrap();
}

/// X8: the whole way out of a record that cannot be read: it is never changed; it is deleted by its
/// name once no role binding names it, and made again and given again it is another role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_role_is_deleted_by_its_name_and_never_changed() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let first = e.makes(NEW_OPS, READS).await;
    let id = e.give_own(WEB, "ops", "ann").await;
    e.put(OPS_KEY, json!({"v": 9, "title": "secret"})).await;
    assert_eq!(e.status(e.user("ann"), "GET", NETWORKS).await, 403);

    let ada = async |method, uri: &str, body| e.says(e.user("ada"), (method, uri, body)).await;
    let (status, v) = ada("GET", OPS, json!({})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        (&v["name"], &v["unreadable"], &v["owner"]),
        (&json!("ops"), &json!(true), &json!("organization"))
    );
    assert!(!v.to_string().contains("secret"), "{v}");
    let all = ada("GET", ROLES, json!({})).await.1;
    assert_eq!(all["items"].as_array().unwrap().last(), Some(&v));
    for body in [of(READS), json!({"title": "x"})] {
        refused(ada("PATCH", OPS, body).await, 400, "cannot be read");
    }
    refused(ada("POST", NEW_OPS, of(READS)).await, 409, "roles/ops");
    refused(
        ada("POST", WEB, give_own("ops", "ann")).await,
        400,
        "remove the role bindings that name it, delete it, make it again and give it again",
    );
    refused(ada("DELETE", OPS, json!({})).await, 400, &id);
    let binding = format!("{WEB}/{id}");
    assert_eq!(ada("DELETE", &binding, json!({})).await.0, 200);
    assert_eq!(ada("DELETE", OPS, json!({})).await.0, 200);
    let (status, v) = ada("POST", NEW_OPS, of(READS)).await;
    assert_eq!(status, 200, "{v}");
    assert_ne!(v["uid"], first);
    assert_eq!(ada("POST", WEB, give_own("ops", "ann")).await.0, 200);
    assert_eq!(e.status(e.user("ann"), "GET", NETWORKS).await, 200);
    e.store.shutdown().await.unwrap();
}

/// Everyone of the organization reads its roles, also who has none, and nobody else, whether the
/// organization is there or not. Who made one is not said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_reads_the_roles_of_their_organization() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let mut body = of(READS);
    body["title"] = json!("Operations");
    let (status, made) = e.says(e.user("ada"), ("POST", NEW_OPS, body)).await;
    assert_eq!(status, 200, "{made}");
    let stored = String::from_utf8(e.raw(OPS_KEY).await.value).unwrap();
    assert!(stored.contains("\"created_by\""), "{stored}");
    let member = async |uri: &str| e.says(e.user("nobody"), ("GET", uri, json!({}))).await;
    let (status, read) = member(OPS).await;
    assert_eq!((status, &read), (StatusCode::OK, &made));
    let (_, all) = member(ROLES).await;
    assert_eq!(all["items"].as_array().unwrap().last(), Some(&made));
    assert_eq!(read["permissions"].as_array().unwrap().len(), READS.len());
    assert_eq!(read["owner"], "organization");
    for hidden in ["created_by", "updated_by"] {
        assert_eq!(read[hidden], json!(null), "{read}");
    }
    let none = member("/v1/orgs/acme/roles/none").await;
    refused(none, 404, "roles/none");
    // The names in a refusal are of that list.
    let got = member(NETWORKS).await;
    assert_eq!(got.1["error"]["details"][0]["custom_roles"], json!(["ops"]));

    for who in [As::of(Uuid::from_u128(9), "x"), As::operator("olga")] {
        let mut said = Vec::new();
        for org in ["acme", "none"] {
            let uri = format!("/v1/orgs/{org}/roles");
            let (status, v) = e.says(who.clone(), ("GET", &uri, json!({}))).await;
            assert_eq!(status, 403, "{v}");
            said.push(v.to_string().replace(org, ""));
        }
        assert_eq!(said[0], said[1]);
    }
    e.store.shutdown().await.unwrap();
}

/// What a member chooses a role from: the predefined ones that can be given in an organization, and
/// its own, each once whatever the page, also when two have one name. Under that name the one of the
/// organization is read, as it is the one that is changed there; a predefined one never is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_s_roles_are_listed_with_the_predefined_ones() {
    let e = Env::new().await;
    e.role("ops", 1, READS).await;
    e.role("viewer", 2, READS).await;
    let get = async |uri: &str| e.says(e.user("nobody"), ("GET", uri, json!({}))).await;
    let (_, all) = get(ROLES).await;
    let all = all["items"].as_array().unwrap().clone();
    let who: Vec<_> = (all
        .iter()
        .map(|r| (r["name"].as_str().unwrap(), &r["owner"])))
    .collect();
    let (none, own) = (json!(null), json!("organization"));
    let mut predefined = who[..5].to_vec();
    predefined.sort_by_key(|(name, _)| *name);
    let tenant = ["admin", "auditor", "editor", ACCOUNT_KEY_ROLE, "viewer"].map(|n| (n, &none));
    assert_eq!(predefined, tenant);
    assert_eq!(who[5..], [("ops", &own), ("viewer", &own)]);
    for size in 1..=8 {
        let (mut paged, mut token) = (Vec::new(), String::new());
        loop {
            let (status, page) = get(&format!("{ROLES}?page_size={size}{token}")).await;
            assert_eq!(status, 200, "{page}");
            let items = page["items"].as_array().unwrap();
            assert!(items.len() <= size);
            paged.extend(items.clone());
            let Some(next) = page["next_page_token"].as_str() else {
                break;
            };
            token = format!("&page_token={next}");
        }
        assert_eq!(paged, all, "{size}");
    }
    for token in ["none", "platform.admin", "organization:", "organization:A"] {
        let (status, v) = get(&format!("{ROLES}?page_token={token}")).await;
        assert_eq!(status, 400, "{token}: {v}");
    }
    let of_acme = async |name: &str| get(&format!("{ROLES}/{name}")).await;
    let (_, viewer) = of_acme("viewer").await;
    assert_eq!(viewer["owner"], own);
    assert_eq!(viewer["same_name_as_predefined"], json!(true));
    assert_eq!(of_acme("editor").await, get("/v1/roles/editor").await);
    assert_eq!(of_acme("platform.admin").await.0, 400);
    // Given with no owner it is the predefined one, which reads more than the other.
    let given = super::grants::give("viewer", "user", "ann");
    let (status, v) = e.says(Roles::default(), ("POST", WEB, given)).await;
    assert_eq!((status, &v["spec"]["role_owner"]), (StatusCode::OK, &none));
    let instances = "/v1/orgs/acme/projects/web/instances";
    assert_eq!(e.status(e.user("ann"), "GET", instances).await, 200);
    e.give_own(WEB, "viewer", "bob").await;
    assert_eq!(e.status(e.user("bob"), "GET", NETWORKS).await, 200);
    assert_eq!(e.status(e.user("bob"), "GET", instances).await, 403);
    let editor = format!("{ROLES}/editor");
    for method in ["PATCH", "DELETE"] {
        let got = e.says(Roles::default(), (method, &editor, of(READS))).await;
        refused(got, 400, "editor is a predefined role");
    }
    e.store.shutdown().await.unwrap();
}

/// X25: a change on an etag that is no longer the role's is refused, and so is a delete. What is
/// left out stays, with the permissions that are set aside; a list replaces those too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_change_on_a_stale_etag_is_refused() {
    let e = Env::new().await;
    let later = [READS, &["later.things.get"]].concat();
    e.role("ops", 1, &later).await;
    let key = async |method, uri: &str, body| e.says(Roles::default(), (method, uri, body)).await;
    let etag = key("GET", OPS, json!({})).await.1["etag"].clone();
    let titled = json!({"title": "Operations", "etag": etag});
    let (status, v) = key("PATCH", OPS, titled.clone()).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["title"], "Operations");
    assert_eq!(v["uid"], json!(Uuid::from_u128(1)));
    assert_eq!(v["inactive_permissions"], json!(["later.things.get"]));
    let before = e.raw(OPS_KEY).await;
    assert_eq!(key("PATCH", OPS, titled).await.0, 409);
    let stale = etag.as_str().unwrap().replace('"', "%22");
    let stale = format!("{OPS}?etag={stale}");
    assert_eq!(key("DELETE", &stale, json!({})).await.0, 409);
    assert_eq!(e.raw(OPS_KEY).await, before);
    let (_, v) = key("PATCH", OPS, of(READS)).await;
    assert_eq!(v["title"], "Operations");
    assert_eq!(v["inactive_permissions"], json!(null));
    e.store.shutdown().await.unwrap();
}

/// A change that changes nothing writes nothing, as with every other kind: its etag stays the
/// role's, with who changed it last and when. An etag that is no longer the role's is refused all
/// the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_change_that_changes_nothing_writes_nothing() {
    let e = Env::new().await;
    let later = [READS, &["later.things.get"]].concat();
    e.role("ops", 1, &later).await;
    let key = async |method, uri: &str, body| e.says(Roles::default(), (method, uri, body)).await;
    let (_, set) = key(
        "PATCH",
        OPS,
        json!({"title": "Ops", "description": "Nights"}),
    )
    .await;
    let (before, state) = (e.raw(OPS_KEY).await, e.raw(ACME_STATE).await);
    let same = [
        json!({}),
        json!({"title": "Ops"}),
        json!({"description": "Nights", "etag": set["etag"]}),
    ];
    for body in same {
        assert_eq!(key("PATCH", OPS, body).await, (StatusCode::OK, set.clone()));
    }
    let stale = json!({"title": "Ops", "etag": etag(e.st.cluster, before.revision - 1)});
    assert_eq!(key("PATCH", OPS, stale).await.0, 409);
    assert_eq!(e.raw(OPS_KEY).await, before);
    assert_eq!(e.raw(ACME_STATE).await, state);

    // The role as it was read has the names that are set aside too: it changes nothing.
    assert_eq!(set["inactive_permissions"], json!(["later.things.get"]));
    assert_eq!(
        key("PATCH", OPS, set.clone()).await,
        (StatusCode::OK, set.clone())
    );
    let without = json!({"permissions": READS, "inactive_permissions": null});
    let (status, said) = key("PATCH", OPS, without).await;
    assert_eq!(status, 400, "{said}");
    assert!(
        said.to_string()
            .contains("inactive_permissions is not what the object has now")
    );
    assert_eq!(e.raw(OPS_KEY).await, before);

    // The same list drops what was set aside: that is a change, once.
    let (_, listed) = key("PATCH", OPS, of(READS)).await;
    assert_ne!(listed["etag"], set["etag"]);
    let before = e.raw(OPS_KEY).await;
    let again = key("PATCH", OPS, of(READS)).await;
    assert_eq!(again, (StatusCode::OK, listed));
    assert_eq!(e.raw(OPS_KEY).await, before);
    e.store.shutdown().await.unwrap();
}

/// X23: none is made, changed or deleted in an organization that is being deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_not_changed_in_an_organization_being_deleted() {
    let e = Env::new().await;
    e.makes(NEW_OPS, READS).await;
    change_state(&e.st, &org(), e.acme, Meanwhile::DeleteBegan).await;
    for asked in [
        ("POST", NEW_MAKER, of(READS)),
        ("PATCH", OPS, of(READS)),
        ("DELETE", OPS, json!({})),
    ] {
        let got = e.says(Roles::default(), asked).await;
        assert_eq!(got.1["error"]["status"], "FAILED_PRECONDITION");
        refused(got, 400, "being deleted");
    }
    assert_eq!(e.stored_roles().await, ["ops"]);
    e.store.shutdown().await.unwrap();
}

/// X21: a custom role with all that one can hold makes nobody the administrator who must stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_role_is_never_the_last_admin() {
    let e = Env::new().await;
    let admin = torngat_api::iam::RoleName::new("admin").unwrap();
    let all = torngat_iam::Catalogue::predefined();
    let all = &all.role(&admin).unwrap().permissions;
    let open = all.iter().filter(|p| p.class() == torngat_iam::Class::Open);
    let open: Vec<_> = open.map(|p| p.name()).collect();
    e.makes(NEW_OPS, &open).await;
    e.give_own(ACME, "ops", "bob").await;
    let ada = e.grant(&org(), "admin", "ada").await;
    let ada = format!("{ACME}/{}", ada.rsplit('/').next().unwrap());
    for who in [e.user("bob"), e.user("ada")] {
        let (status, v) = e.says(who, ("DELETE", &ada, json!({}))).await;
        assert_eq!(status, 409, "{v}");
        assert_eq!(v["error"]["status"], "WOULD_LOCK_OUT");
    }
    e.store.shutdown().await.unwrap();
}

/// The code of this crate and of the roles, without its tests, by file.
pub(super) fn sources() -> Vec<(String, String)> {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut dirs = vec![here.join("src"), here.join("../iam/src")];
    let mut sources = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() && name != "tests" {
                dirs.push(path);
            } else if path.is_file() && name != "tests.rs" {
                let source = std::fs::read_to_string(&path).unwrap();
                let code = source.split("\nmod tests {").next().unwrap();
                sources.push((name, code.to_owned()));
            }
        }
    }
    assert!(sources.len() > 30);
    sources.sort();
    sources
}

/// Every write of a role puts the organization's state key again as it is, so that whatever was
/// decided by the role is decided again: seen in the store, and in the source, where one function
/// writes there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_write_of_a_role_puts_the_state_key_again() {
    let e = Env::new().await;
    let mut before = e.raw(ACME_STATE).await;
    for asked in [
        ("POST", NEW_OPS, of(READS)),
        ("PATCH", OPS, json!({"title": "x"})),
        ("DELETE", OPS, json!({})),
    ] {
        let (status, v) = e.says(Roles::default(), asked).await;
        assert_eq!(status, 200, "{v}");
        let now = e.raw(ACME_STATE).await;
        assert_eq!(now.value, before.value);
        assert!(now.revision > before.revision);
        before = now;
    }
    e.store.shutdown().await.unwrap();

    let source = include_str!("../../custom_roles.rs");
    let count = |what: &str| source.matches(what).count();
    assert_eq!(count(" write_on("), 1, "one function writes");
    // A create, a change and a delete, each by it.
    let changes = count("Operation::Put {") + count("Operation::Delete {");
    assert_eq!((changes, count(" write(authorized, ")), (3, 3));
    // Nor by the store itself, which the store's scan of its callers holds (`crates/store/tests`).
    for other in ["write_at(", ".put(", ".delete("] {
        assert_eq!(count(other), 0, "{other}");
    }
    // The other files that name them read them only: these lines are all that do.
    let named = sources().into_iter().flat_map(|(file, code)| {
        let lines = code.lines().filter(|l| l.contains("\"roles\""));
        let lines = lines.map(|l| format!("{file}: {}", l.trim()));
        lines.collect::<Vec<_>>()
    });
    let named: Vec<_> = named.collect();
    assert_eq!(
        named,
        [
            r#"custom_roles.rs: store_key("iam", &["orgs", org.as_str(), "roles", role])"#,
            r#"custom_roles.rs: Prefix::new("iam", ["orgs", org.as_str(), "roles"])"#,
            r#"load.rs: let of_root = root.flat_map(|(r, _)| [given_on(r, "providers"), given_on(r, "roles")]);"#,
            r#"role_bindings.rs: let of_roles = given_on(&root, "roles")?;"#,
        ]
    );
}

/// X22: the code decides by permissions. The one role that it asks for by its name is the predefined
/// `admin`, for who must stay and to give it to whom the platform's operator names, and never a custom
/// one of the name.
#[test]
fn no_code_asks_for_a_custom_role_by_name() {
    let mut found = Vec::new();
    for (_, code) in sources() {
        let code: Vec<_> = code.lines().map(|l| l.trim().to_owned()).collect();
        for (n, line) in code.iter().enumerate() {
            let by_name =
                line.contains("role") && line.contains("== \"") && !line.contains("== \"/");
            if by_name || line.contains("RoleName::new(\"") {
                found.push(code[n..].iter().take(2).cloned().collect::<Vec<_>>());
            }
        }
    }
    let admin = ["b.role.as_str() == \"admin\"", "&& b.role_owner.is_none()"];
    let given = ["role: RoleName::new(\"admin\")?,", "role_owner: None,"];
    assert_eq!(found, [admin, given]);
}

/// The grants of a role are asked for by its name and its owner: with no owner they are those of the
/// predefined one, never of both. One that cannot be read says no role, and is in the whole list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_bindings_are_listed_by_the_role_and_its_owner() {
    let e = Env::new().await;
    e.role("viewer", 2, READS).await;
    for id in ["ann", "cy"] {
        e.grant(&org(), "viewer", id).await;
    }
    e.grant(&org(), "editor", "ann").await;
    e.give_own(ACME, "viewer", "bob").await;
    let damaged = json!({"v": 9, "role": "viewer"});
    e.put_given(&org(), Uuid::now_v7(), damaged).await;
    let list = async |query: &str| {
        let uri = format!("{ACME}?{query}");
        e.says(Roles::default(), ("GET", &uri, json!({}))).await
    };
    let who = async |query: &str| {
        let (status, v) = list(query).await;
        assert_eq!(status, 200, "{query}: {v}");
        let items = v["items"].as_array().unwrap().iter();
        let mut who: Vec<_> = items
            .map(|b| {
                b["spec"]["principal"]["id"]
                    .as_str()
                    .unwrap_or("-")
                    .to_owned()
            })
            .collect();
        who.sort();
        (who.join(" "), v["next_page_token"].clone())
    };
    let none = Value::Null;
    assert_eq!(who("").await, ("- ann ann bob cy".into(), none.clone()));
    assert_eq!(who("role=viewer").await, ("ann cy".into(), none.clone()));
    let own = "role=viewer&role_owner=organization";
    assert_eq!(who(own).await, ("bob".into(), none.clone()));
    for nobody in ["role=ops", "role=viewer&role_owner=platform"] {
        assert_eq!(who(nobody).await, (String::new(), none.clone()), "{nobody}");
    }
    // The page is of those asked for, and there is no next one after the last of them.
    let (first, next) = who("role=viewer&page_size=1").await;
    let next = next.as_str().unwrap();
    let (second, end) = who(&format!("role=viewer&page_size=1&page_token={next}")).await;
    let mut both = [first, second];
    both.sort();
    assert_eq!((both, end), (["ann".into(), "cy".into()], none));
    for (bad, why) in [
        ("role_owner=organization", "role_owner is given with role"),
        (
            "role=viewer&role_owner=acme",
            "role_owner is organization or platform",
        ),
        (
            "role=viewer&role_owner=",
            "role_owner is organization or platform",
        ),
        ("role=Viewer", ""),
        ("role=", ""),
    ] {
        refused(list(bad).await, 400, why);
    }
    e.store.shutdown().await.unwrap();
}

/// The roles that would do for something, the organization's own among them, on whichever page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roles_are_listed_by_a_permission() {
    let e = Env::new().await;
    e.role("ops", 1, READS).await;
    e.role("maker", 2, &MANAGES).await;
    let with = async |permission: &str, size: usize| {
        let (mut names, mut token) = (BTreeSet::new(), String::new());
        loop {
            let uri = format!("{ROLES}?permission={permission}&page_size={size}{token}");
            let (status, page) = e.says(e.user("nobody"), ("GET", &uri, json!({}))).await;
            assert_eq!(status, 200, "{page}");
            for role in page["items"].as_array().unwrap() {
                assert!(names.insert(role["name"].as_str().unwrap().to_owned()));
            }
            let Some(next) = page["next_page_token"].as_str() else {
                break names.into_iter().collect::<Vec<_>>().join(" ");
            };
            token = format!("&page_token={next}");
        }
    };
    for size in [1, 2, 5, 100] {
        assert_eq!(with(MANAGES[0], size).await, "admin maker", "{size}");
        assert_eq!(
            with("network.networks.create", size).await,
            "admin editor",
            "{size}"
        );
    }
    for bad in ["", "network.networks", "Admin"] {
        let uri = format!("{ROLES}?permission={bad}");
        let got = e.says(e.user("nobody"), ("GET", &uri, json!({}))).await;
        refused(got, 400, "permission is no permission");
    }
    e.store.shutdown().await.unwrap();
}
