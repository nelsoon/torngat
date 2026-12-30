//! The routes that give and take away roles ([`crate::role_bindings`]), called as the users whom
//! they are for.

use torngat_api::iam::{NodeKind, RoleBinding, RoleName};
use torngat_iam::{Catalogue, Role};

use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

pub(super) const ACME: &str = "/v1/orgs/acme/roleBindings";
pub(super) const WEB: &str = "/v1/orgs/acme/projects/web/roleBindings";
pub(super) const WEB_STATE: &str = "tenancy/state/orgs/acme/projects/web";
const TENANT_ROLES: [&str; 4] = ["viewer", "editor", "auditor", "admin"];

fn collection(on: &Scope) -> &'static str {
    if *on == web() { WEB } else { ACME }
}

/// A request for a role binding.
pub(super) fn give(role: &str, kind: &str, id: &str) -> Value {
    json!({"spec": {
        "role": role,
        "principal": {"kind": kind, "provider": "idp", "id": id},
    }})
}

pub(super) fn parsed(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

/// The roles there are, and `granter`, who may make role bindings and holds nothing else.
pub(super) fn with_granter() -> Roles {
    let granter = Role {
        name: RoleName::new("granter").unwrap(),
        title: String::new(),
        description: String::new(),
        permissions: [Permission::IamRoleBindingsCreate].into(),
        custom: None,
    };
    Roles(Catalogue::predefined().with([granter]).unwrap())
}

impl Env {
    /// The ids of the role bindings stored on `on`.
    pub(super) async fn ids(&self, on: &Scope) -> Vec<String> {
        let prefix = given_on(on, "bindings").unwrap();
        let rows = self.store.list(&prefix, None, 1000).await.unwrap();
        rows.iter().map(|(k, _)| last_segment(k).into()).collect()
    }

    /// `who` gives `role` on `on` to the user `id`.
    async fn gives(
        &self,
        who: impl Evaluator + 'static,
        on: &Scope,
        role: &str,
        id: &str,
    ) -> (StatusCode, Value) {
        let body = give(role, "user", id);
        let (status, _, body) = self.call(who, "POST", collection(on), body).await;
        (status, parsed(&body))
    }

    /// `who` takes the role binding `id` on `on` away.
    async fn takes(
        &self,
        who: impl Evaluator + 'static,
        on: &Scope,
        id: &str,
    ) -> (StatusCode, Value) {
        let uri = format!("{}/{id}", collection(on));
        let (status, _, body) = self.call(who, "DELETE", &uri, json!({})).await;
        (status, parsed(&body))
    }

    /// [`Env::grant`]'s id.
    pub(super) async fn given(&self, on: &Scope, role: &str, id: &str) -> String {
        let key = self.grant(on, role, id).await;
        key.rsplit('/').next().unwrap().to_owned()
    }

    /// Stores `value` as the role binding `id` on `on`.
    pub(super) async fn put_given(&self, on: &Scope, id: impl std::fmt::Display, value: Value) {
        let key = format!("iam/{}/bindings/{id}", on.segments().join("/"));
        self.put(&key, value).await;
    }

    /// A provider `off` of the organization, disabled.
    pub(super) async fn disabled_provider(&self) -> Uuid {
        let uid = Uuid::from_u128(9);
        let mut off = provider(&org(), uid);
        off["metadata"]["name"] = json!("off");
        off["spec"]["disabled"] = json!(true);
        self.put("iam/orgs/acme/providers/off", off).await;
        uid
    }

    pub(super) async fn state(&self, on: &Scope) -> Versioned {
        let read = self.store.get(&state_key(on).unwrap()).await;
        read.unwrap().unwrap()
    }
}

/// I10: whoever gives a role holds all of it there. An administrator gives each of the four roles, on
/// the organization and on its project; one of the project alone not on the organization. An editor
/// gives none, and neither does who may make role bindings and holds nothing else. What is refused
/// writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_one_grants_a_role_they_do_not_hold() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&web(), "admin", "pat").await;
    e.grant(&org(), "editor", "eddy").await;
    e.grant(&org(), "granter", "greg").await;
    let greg = As(e.user("greg").0, with_granter());
    let create = Permission::IamRoleBindingsCreate;
    let before = (e.ids(&org()).await, e.ids(&web()).await);
    for role in TENANT_ROLES {
        for (on, (status, v), may_create) in [
            (
                org(),
                e.gives(e.user("eddy"), &org(), role, "x").await,
                false,
            ),
            (
                web(),
                e.gives(e.user("eddy"), &web(), role, "x").await,
                false,
            ),
            (
                org(),
                e.gives(e.user("pat"), &org(), role, "x").await,
                false,
            ),
            (org(), e.gives(greg.clone(), &org(), role, "x").await, true),
            (web(), e.gives(greg.clone(), &web(), role, "x").await, true),
        ] {
            let what = format!("{role} on {on:?}: {v}");
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}");
            let detail = &v["error"]["details"][0];
            let lacks = Permission::from_name(detail["permission"].as_str().unwrap()).unwrap();
            assert_eq!(lacks != create, may_create, "{what}");
            let holding = Catalogue::predefined().holding(lacks, NodeKind::Project);
            let named = detail["roles"].as_array().unwrap();
            assert!(holding.iter().all(|r| named.contains(&json!(r))), "{what}");
            let said = v["error"]["message"].as_str().unwrap();
            let of_role = said.starts_with(&format!("the role {role} is given only by"));
            assert_eq!(of_role, may_create, "{what}");
        }
    }
    assert_eq!((e.ids(&org()).await, e.ids(&web()).await), before);
    for role in TENANT_ROLES {
        for (who, on) in [("ada", org()), ("ada", web()), ("pat", web())] {
            let to = format!("{who}-s-{role}");
            let (status, v) = e.gives(e.user(who), &on, role, &to).await;
            assert_eq!(status, StatusCode::OK, "{who}, {role} on {on:?}: {v}");
            // And it is what the gate reads.
            let project = "/v1/orgs/acme/projects/web";
            let read = e.status(e.user(&to), "GET", project).await;
            assert_eq!(read, StatusCode::OK, "{to}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// I8, I10: a role given is decided on again with the write. Who loses theirs once they were let in,
/// before or after what is there was read, gives nothing; nor does who is left with a role that
/// gives less.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_not_given_on_an_old_decision() {
    for after in [false, true] {
        for (left, why) in [
            ("editor", "iam.roleBindings.create is not granted"),
            (
                "granter",
                "the role admin is given only by who holds all of it",
            ),
        ] {
            let e = Env::new().await;
            let admin = e.grant(&web(), "admin", "pat").await;
            e.grant(&web(), left, "pat").await;
            let (reached, go) = if after {
                e.store.pause_after_next_get(at(WEB_STATE))
            } else {
                e.store.pause_next_get(at(WEB_STATE))
            };
            let taken = async {
                reached.await.unwrap();
                e.revoke(&web(), &admin).await;
                drop(go);
            };
            let pat = As(e.user("pat").0, with_granter());
            let asked = ("POST", WEB, give("admin", "user", "x"));
            let (status, body) = e.call_beside(pat, asked, taken).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{after}: {body}");
            assert!(body.contains(why), "{after}, {left}: {body}");
            assert_eq!(e.ids(&web()).await.len(), 1, "{after}, {left}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// What is asked for must be there: an identity provider that is not disabled, of which the server
/// sets the uid, and a role that is given on that kind of node. No custom role and no service account
/// is there yet. Nothing refused is written, whoever asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_given_only_to_who_there_is_and_where_it_goes() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.disabled_provider().await;
    let before = e.ids(&org()).await;
    let with = |at: &str, field: &str, value: Value| {
        let mut body = give("viewer", "user", "x");
        body.pointer_mut(at).unwrap()[field] = value;
        body
    };
    let app = |owner: Value| json!({"kind": "service_account", "owner": owner, "account": "app"});
    let acme = app(json!({"kind": "organization", "org": "acme"}));
    let operators = app(json!({"kind": "platform"}));
    let (role, spec, who) = ("role", "/spec", "/spec/principal");
    let unread = "a field that is missing, not known or of another type";
    for (body, why) in [
        (
            with(spec, role, json!("platform.viewer")),
            "on the platform only",
        ),
        (
            with(spec, role, json!("billing")),
            "there is no role billing",
        ),
        (
            with(spec, "role_owner", json!("organization")),
            "no custom role viewer",
        ),
        (with(spec, "role_owner", json!("project")), "role_owner is"),
        (with(spec, "role_uid", json!(IDP)), "set by the server"),
        (with(who, "provider_uid", json!(IDP)), "set by the server"),
        (
            with(who, "provider", json!("none")),
            "no identity provider none",
        ),
        (
            with(who, "provider", json!("off")),
            "identity provider off is disabled",
        ),
        (with(who, "id", json!("a\nb")), "principal.id"),
        (
            with(spec, "principal", acme),
            "no service account orgs/acme/",
        ),
        (with(spec, "principal", operators), "its own organization"),
        (with("", "metadata", json!({})), unread),
        (with(spec, "until", json!(1)), unread),
    ] {
        let by_key = e.call(Roles::default(), "POST", ACME, body.clone()).await;
        let by_admin = e.call(e.user("ada"), "POST", ACME, body.clone()).await;
        for (status, _, said) in [by_key, by_admin] {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {said}");
            let known = why != unread;
            assert!(!known || said.contains(why), "{body}: {said}");
        }
    }
    assert_eq!(e.ids(&org()).await, before);
    e.store.shutdown().await.unwrap();
}

/// The answer to a create, to a get and in a list is the same, with all that the server set; and a
/// create and a removal put the state key of the node again, as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_given_is_read_back_and_moves_the_state_key() {
    let e = Env::new().await;
    for on in [org(), web()] {
        let before = e.state(&on).await;
        let body = give("viewer", "group", "Ops team");
        let made = e
            .call(Roles::default(), "POST", collection(&on), body)
            .await;
        assert_eq!(made.0, StatusCode::OK, "{}", made.2);
        let made: RoleBinding = serde_json::from_str(&made.2).unwrap();
        let id = made.metadata.uid.clone();
        let shown = serde_json::to_value(&made).unwrap();
        let known = json!({
            "metadata": {
                "uid": id, "node": node(&on), "node_uid": uid(&e.store, &on).await,
                "create_time": shown["metadata"]["create_time"],
                // Not the name of the administrator's key.
                "created_by": "platform", "origin": "direct",
            },
            "spec": {"role": "viewer", "principal": {
                "kind": "group", "provider": "idp", "provider_uid": IDP, "id": "Ops team",
            }},
            "status": {"applies": true},
        });
        assert_eq!(shown, known);
        assert!(shown["metadata"]["create_time"].is_string());
        let one = format!("{}/{id}", collection(&on));
        let read = e.call(Roles::default(), "GET", &one, json!({})).await;
        assert_eq!((read.0, parsed(&read.2)), (StatusCode::OK, known.clone()));
        let all = e
            .call(Roles::default(), "GET", collection(&on), json!({}))
            .await;
        assert_eq!(parsed(&all.2), json!({"items": [known]}));
        let given = e.state(&on).await;
        assert_eq!(given.value, before.value);
        assert!(given.revision > before.revision);
        assert_eq!(e.takes(Roles::default(), &on, &id).await.0, StatusCode::OK);
        let taken = e.state(&on).await;
        assert_eq!(taken.value, before.value);
        assert!(taken.revision > given.revision);
        for method in ["GET", "DELETE"] {
            assert_eq!(e.status(Roles::default(), method, &one).await, 404);
        }
    }
    e.store.shutdown().await.unwrap();
}

/// I14: the same role is not given twice to the same user, also when many ask at once; the refusal
/// names the role binding there is. Another kind, identifier, role or node is another one, and what
/// gives nothing is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_made_twice_is_refused() {
    let e = Env::new().await;
    let (old, gone) = (Uuid::now_v7(), Some(Uuid::from_u128(5)));
    let of_an_old_one = grant(old, &web(), gone, "viewer", "ann");
    e.put_given(&web(), old, of_an_old_one).await;
    let on = web();
    let ask = |_| e.gives(Roles::default(), &on, "viewer", "ann");
    let asked = futures_util::future::join_all((0..8).map(ask)).await;
    let made: Vec<_> = asked.iter().filter(|(s, _)| *s == StatusCode::OK).collect();
    assert_eq!(made.len(), 1, "{asked:?}");
    let id = &made[0].1["metadata"]["uid"];
    for (status, v) in asked.iter().filter(|(s, _)| *s != StatusCode::OK) {
        assert_eq!(*status, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["error"]["status"], "ALREADY_EXISTS");
        let detail = &v["error"]["details"][0];
        assert_eq!(detail["reason"], "ROLE_ALREADY_GIVEN");
        assert_eq!(detail["metadata"], json!({"role_binding": id}));
    }
    for (on, role, kind, id) in [
        (web(), "viewer", "group", "ann"),
        (web(), "viewer", "user", "Ann"),
        (web(), "editor", "user", "ann"),
        (org(), "viewer", "user", "ann"),
    ] {
        let asked = give(role, kind, id);
        let made = e.call(Roles::default(), "POST", collection(&on), asked);
        let (status, _, body) = made.await;
        assert_eq!(status, StatusCode::OK, "{role} to {kind} {id}: {body}");
    }
    assert_eq!(e.ids(&web()).await.len(), 5);
    e.store.shutdown().await.unwrap();
}

/// The refusal names the role binding there is also when that was made once the request was decided:
/// whether the caller may list them is then decided again, not left unsaid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_made_meanwhile_is_named() {
    for by_key in [true, false] {
        let e = Env::new().await;
        e.grant(&web(), "admin", "pat").await;
        // The handler's first read, after its decision.
        let (reached, go) = e.store.pause_next_get(at(WEB_STATE));
        let made = async {
            reached.await.unwrap();
            let id = e.given(&web(), "viewer", "ann").await;
            e.moves(&web(), Vec::new()).await;
            drop(go);
            id
        };
        let body = give("viewer", "user", "ann");
        let call = async {
            match by_key {
                true => e.call(Roles::default(), "POST", WEB, body).await,
                false => e.call(e.user("pat"), "POST", WEB, body).await,
            }
        };
        let ((status, _, body), id) = tokio::join!(call, made);
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let error = &parsed(&body)["error"];
        assert_eq!(error["status"], "ALREADY_EXISTS", "{body}");
        let known = json!({"role_binding": id});
        assert_eq!(error["details"][0]["metadata"], known, "{body}");
        e.store.shutdown().await.unwrap();
    }
}

/// I14: 256 on a node, every one stored counted, also what cannot be read and what is an earlier
/// object's: one more would refuse every user there (`a_read_over_its_bound_refuses`). Two that ask
/// for the last place at once do not both get it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_257th_grant_is_refused() {
    let e = Env::new().await;
    let gone = Some(Uuid::from_u128(5));
    for i in 0..MAX_ROLE_BINDINGS_PER_NODE - 2 {
        let id = Uuid::now_v7();
        let value = match i % 2 {
            0 => json!({"v": 9}),
            _ => grant(id, &web(), gone, "viewer", "old"),
        };
        e.put_given(&web(), id, value).await;
    }
    e.grant(&web(), "viewer", "vera").await;
    let on = web();
    let (a, b) = tokio::join!(
        e.gives(Roles::default(), &on, "viewer", "a"),
        e.gives(Roles::default(), &on, "viewer", "b")
    );
    let made = [&a, &b]
        .iter()
        .filter(|(s, _)| *s == StatusCode::OK)
        .count();
    assert_eq!(made, 1, "{a:?} {b:?}");
    let (status, v) = e.gives(Roles::default(), &web(), "viewer", "c").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{v}");
    assert!(v.to_string().contains("has 256 role bindings"), "{v}");
    assert_eq!(e.ids(&web()).await.len(), MAX_ROLE_BINDINGS_PER_NODE);
    let read = e.status(e.user("vera"), "GET", NETWORKS).await;
    assert_eq!(read, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// I11: the last role binding that gives someone `admin` on the organization stays, whoever asks and
/// whatever else is there: another role, `admin` on a project, one that cannot be read, or one
/// through a provider that is disabled. With another it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_admin_grant_is_not_removed() {
    let e = Env::new().await;
    let ada = e.given(&org(), "admin", "ada").await;
    let editor = e.given(&org(), "editor", "eddy").await;
    let on_web = e.given(&web(), "admin", "pat").await;
    e.put_given(&org(), "damaged", json!({"v": 9})).await;
    let (id, off) = (Uuid::now_v7(), e.disabled_provider().await);
    let mut through_off = grant(id, &org(), Some(e.acme), "admin", "olaf");
    through_off["principal"]["provider_uid"] = json!(off);
    e.put_given(&org(), id, through_off).await;
    let before = e.ids(&org()).await;
    let refused = |(status, v): (StatusCode, Value)| {
        assert_eq!(status, StatusCode::CONFLICT, "{v}");
        assert_eq!(v["error"]["status"], "WOULD_LOCK_OUT", "{v}");
    };
    refused(e.takes(e.user("ada"), &org(), &ada).await);
    refused(e.takes(Roles::default(), &org(), &ada).await);
    assert_eq!(e.ids(&org()).await, before);
    // None of the others is the last administrator's.
    for id in [&editor, &id.to_string(), "damaged"] {
        assert_eq!(e.takes(e.user("ada"), &org(), id).await.0, 200, "{id}");
    }
    assert_eq!(e.takes(e.user("pat"), &web(), &on_web).await.0, 200);
    refused(e.takes(e.user("ada"), &org(), &ada).await);
    assert_eq!(e.gives(e.user("ada"), &org(), "admin", "bea").await.0, 200);
    assert_eq!(e.takes(e.user("ada"), &org(), &ada).await.0, 200);
    let left = e.gives(e.user("ada"), &org(), "viewer", "x").await;
    assert_eq!(left.0, StatusCode::FORBIDDEN);
    e.store.shutdown().await.unwrap();
}

/// I11, E16: of two administrators whose roles are taken away at once, one stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_admins_cannot_remove_each_other() {
    for after in [false, true] {
        let e = Env::new().await;
        let ada = e.given(&org(), "admin", "ada").await;
        let bea = e.given(&org(), "admin", "bea").await;
        let (on, state) = (org(), state_key(&org()).unwrap());
        let (reached, go) = if after {
            e.store.pause_after_next_get(state)
        } else {
            e.store.pause_next_get(state)
        };
        // By the administrator's key, so that the rule alone refuses.
        let first = e.takes(Roles::default(), &on, &bea);
        let second = async {
            reached.await.unwrap();
            let taken = e.takes(e.user("bea"), &on, &ada).await;
            drop(go);
            taken
        };
        let (first, second) = tokio::join!(first, second);
        assert_eq!(second.0, StatusCode::OK, "{}", second.1);
        assert_eq!(first.0, StatusCode::CONFLICT, "{}", first.1);
        assert_eq!(first.1["error"]["status"], "WOULD_LOCK_OUT");
        assert_eq!(e.ids(&org()).await, [bea]);
        e.store.shutdown().await.unwrap();
    }
}

/// I7, I8: from the answer of the removal on, the role gives nothing; and a write it let in before,
/// on its way when it is removed through the route, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_binding_is_refused_at_once() {
    const FAST: &str = "platform/volumetypes/fast";
    for on in [org(), web()] {
        let e = Env::new().await;
        let editor = e.given(&on, "editor", "eddy").await;
        let fast = json!({
            "metadata": {"name": "fast", "scope": Scope::Platform, "uid": Uuid::now_v7()},
            "spec": {"pools": []},
        });
        e.put(FAST, fast).await;
        let new = "/v1/orgs/acme/projects/web/volumes?volume_id=v1";
        let body = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
        let taken = async || {
            let (status, v) = e.takes(Roles::default(), &on, &editor).await;
            assert_eq!(status, StatusCode::OK, "{v}");
        };
        let asked = ("POST", new, body, FAST);
        let (status, body) = e.call_then(e.user("eddy"), asked, taken).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{on:?}: {body}");
        let volumes = Prefix::new("storage", []).unwrap();
        let made = e.store.list(&volumes, None, 1).await.unwrap();
        assert!(made.is_empty());
        let read = e.status(e.user("eddy"), "GET", NETWORKS).await;
        assert_eq!(read, StatusCode::FORBIDDEN, "{on:?}");
        e.store.shutdown().await.unwrap();
    }
}

/// While a project is being deleted a role on it can be taken away and none is given. The delete
/// that is under way then looks again, and ends the project, or puts it back when something is in it
/// or a suspension is on it (#552).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_works_in_a_deleting_project() {
    for (meanwhile_put, refused) in [
        (None, ""),
        (
            Some("network/orgs/acme/projects/web/networks/n1"),
            "is not empty",
        ),
        (Some("holds/orgs/acme/projects/web"), "is suspended"),
    ] {
        let e = Env::new().await;
        let web_uid = uid(&e.store, &web()).await;
        let viewer = e.given(&web(), "viewer", "vera").await;
        let (reached, go) = e.store.pause_after_next_put(at(WEB_STATE));
        let meanwhile = async {
            reached.await.unwrap();
            let marked = e.state(&web()).await;
            let (status, v) = e.gives(Roles::default(), &web(), "viewer", "x").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
            assert!(v.to_string().contains("being deleted"), "{v}");
            let (status, v) = e.takes(Roles::default(), &web(), &viewer).await;
            assert_eq!(status, StatusCode::OK, "{v}");
            let now = e.state(&web()).await;
            assert_eq!(now.value, marked.value);
            assert!(now.revision > marked.revision);
            if let Some(key) = meanwhile_put {
                e.put(key, json!({})).await;
            }
            drop(go);
        };
        let uri = format!("/v1/orgs/acme/projects/web?uid={web_uid}");
        let asked = ("DELETE", uri.as_str(), json!({}));
        let (status, body) = e.call_beside(Roles::default(), asked, meanwhile).await;
        let state = e.store.get(&at(WEB_STATE)).await.unwrap();
        if meanwhile_put.is_some() {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains(refused), "{body}");
            let state = read_state(&web(), &state.unwrap()).unwrap().state;
            assert_eq!(state, torngat_api::tenancy::State::Active);
        } else {
            assert_eq!((status, state), (StatusCode::OK, None), "{body}");
        }
        assert!(e.ids(&web()).await.is_empty());
        e.store.shutdown().await.unwrap();
    }
}

/// The same while `Project.End` runs (#555): a role taken away once it looked for a suspension makes its
/// write fail, and the delete asks for the end again. Where the suspension refuses the end, the way back
/// is not at the old revision either, and is made at the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_taken_away_while_a_project_ends() {
    const SUSPENSION: &str = "holds/orgs/acme/projects/web";
    for suspended in [false, true] {
        let e = Env::new().await;
        let web_uid = uid(&e.store, &web()).await;
        let binding = e.grant(&web(), "viewer", "vera").await;
        let viewer = binding.rsplit('/').next().unwrap();
        let (marks, mark) = e.store.pause_after_next_put(at(WEB_STATE));
        let meanwhile = async {
            marks.await.unwrap();
            if suspended {
                e.put(SUSPENSION, json!({})).await;
            }
            let (reached, go) = e.store.pause_after_next_get(at(SUSPENSION));
            drop(mark);
            reached.await.unwrap();
            let marked = e.state(&web()).await;
            let (status, v) = e.takes(Roles::default(), &web(), viewer).await;
            if suspended {
                // Refused since the suspension (#552): this one is as if written just before it.
                assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
                e.revoke(&web(), &binding).await;
            } else {
                assert_eq!(status, StatusCode::OK, "{v}");
            }
            let now = e.state(&web()).await;
            assert_eq!(now.value, marked.value);
            assert!(now.revision > marked.revision);
            drop(go);
        };
        let uri = format!("/v1/orgs/acme/projects/web?uid={web_uid}");
        let asked = ("DELETE", uri.as_str(), json!({}));
        let (status, body) = e.call_beside(Roles::default(), asked, meanwhile).await;
        let state = e.store.get(&at(WEB_STATE)).await.unwrap();
        let key = at(&format!("keys/projects/{web_uid}"));
        let key = e.store.get(&key).await.unwrap();
        if suspended {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains("is suspended"), "{body}");
            let state = read_state(&web(), &state.unwrap()).unwrap().state;
            assert_eq!(state, torngat_api::tenancy::State::Active);
            assert_eq!(key, None);
        } else {
            assert_eq!((status, state), (StatusCode::OK, None), "{body}");
            let key: Value = serde_json::from_slice(&key.unwrap().value).unwrap();
            assert!(key["destroyed"].is_string());
        }
        assert!(e.ids(&web()).await.is_empty());
        e.store.shutdown().await.unwrap();
    }
}

/// A delete whose end is refused every time, for a volume's key, and whose way back is beaten every
/// time by a role taken away: the caller gets the refusal and what to do, not "changed".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_beaten_at_every_way_back_says_why_its_end_was_refused() {
    let e = Env::new().await;
    let web_uid = uid(&e.store, &web()).await;
    let record = json!({"scope": web(), "name": "data", "project_key": Uuid::now_v7(),
                        "wrapped": "c0ffee"});
    let volume = Uuid::now_v7();
    e.put(&format!("keys/volumes/{volume}"), record).await;
    let (marks, mark) = e.store.pause_after_next_put(at(WEB_STATE));
    let meanwhile = async {
        marks.await.unwrap();
        // Each end reads the suspension once, after the state key.
        let pause = || {
            e.store
                .pause_after_next_get(at("holds/orgs/acme/projects/web"))
        };
        let (mut reached, mut go) = pause();
        drop(mark);
        for _ in 0..crate::crud::CAS_RETRIES {
            reached.await.unwrap();
            e.moves(&web(), Vec::new()).await;
            let next = pause();
            reached = next.0;
            drop(std::mem::replace(&mut go, next.1));
        }
    };
    let uri = format!("/v1/orgs/acme/projects/web?uid={web_uid}");
    let asked = ("DELETE", uri.as_str(), json!({}));
    let (status, body) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let why = format!("still has the key of volume {volume}");
    assert!(body.contains(&why), "{body}");
    let state = read_state(&web(), &e.state(&web()).await).unwrap().state;
    assert!(matches!(state, torngat_api::tenancy::State::Deleting(_)));
    e.store.shutdown().await.unwrap();
}

/// A project that is gone, or made again, has none of the old one's role bindings to show or to
/// take away, also when that happens once the request was let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_for_role_bindings_is_about_one_project() {
    for (meanwhile, want) in [
        (Meanwhile::MadeAgain, StatusCode::CONFLICT),
        (Meanwhile::Deleted, StatusCode::NOT_FOUND),
        (Meanwhile::Unreadable, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        for method in ["GET", "POST", "DELETE"] {
            let e = Env::new().await;
            let id = e.given(&web(), "viewer", "vera").await;
            let one = format!("{WEB}/{id}");
            let uri = if method == "POST" { WEB } else { &one };
            let web_uid = uid(&e.store, &web()).await;
            let (reached, go) = e.store.pause_next_get(at(WEB_STATE));
            let change = async {
                reached.await.unwrap();
                change_state(&e.st, &web(), web_uid, meanwhile).await;
                drop(go);
            };
            let asked = (method, uri, give("viewer", "user", "x"));
            let (status, body) = e.call_beside(Roles::default(), asked, change).await;
            assert_eq!(status, want, "{method} {meanwhile:?}: {body}");
            assert_eq!(e.ids(&web()).await, [id], "{method} {meanwhile:?}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// Q720 a: a role binding that cannot be read is in the list like the others, with its id, its node
/// and the reason, and nothing of what is stored; it is removed by that id, a UUID or not. Those that
/// give nothing for another reason are shown whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_role_binding_is_listed_and_removed() {
    let e = Env::new().await;
    let whole = e.given(&org(), "admin", "ada").await;
    let of_none = Uuid::now_v7();
    let mut stored = grant(of_none, &org(), Some(e.acme), "viewer", "vera");
    stored["principal"]["provider_uid"] = json!(Uuid::from_u128(77));
    e.put_given(&org(), of_none, stored).await;
    let under_another_id = grant(Uuid::now_v7(), &org(), Some(e.acme), "admin", "secret");
    for (id, value) in [
        (
            Uuid::now_v7().to_string(),
            json!({"v": 9, "note": "secret"}),
        ),
        ("other".to_owned(), under_another_id),
    ] {
        e.put_given(&org(), &id, value).await;
        let unread = json!({
            "metadata": {"uid": id, "node": node(&org())},
            "status": {"applies": false, "reason": "unreadable"},
        });
        let (status, _, all) = e.call(e.user("ada"), "GET", ACME, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{all}");
        let all = parsed(&all);
        let items = all["items"].as_array().unwrap();
        assert_eq!(items.len(), 3, "{all}");
        assert!(items.contains(&unread), "{all}");
        let by_id = |id: &str| {
            let mut found = items.iter().filter(|b| b["metadata"]["uid"] == id);
            found.next().unwrap()
        };
        assert_eq!(by_id(&whole)["status"], json!({"applies": true}));
        let vera_s = by_id(&of_none.to_string());
        let gone = json!({"applies": false, "reason": "provider_gone"});
        assert_eq!(vera_s["status"], gone);
        assert_eq!(vera_s["spec"]["principal"]["id"], "vera");
        let uri = format!("{ACME}/{id}");
        let (status, _, one) = e.call(e.user("ada"), "GET", &uri, json!({})).await;
        assert_eq!((status, parsed(&one)), (StatusCode::OK, unread));
        let taken = e.takes(e.user("ada"), &org(), &id).await;
        assert_eq!(taken.0, StatusCode::OK, "{}", taken.1);
        assert_eq!(e.ids(&org()).await.len(), 2);
    }
    // Which provider is gone is not known while the record of one cannot be read.
    let bad = "iam/orgs/acme/providers/bad";
    e.put_raw(bad, b"{".to_vec()).await;
    let uri = format!("{ACME}/{of_none}");
    let (status, _, one) = e.call(Roles::default(), "GET", &uri, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(parsed(&one)["status"], json!({}));
    e.store.shutdown().await.unwrap();
}

/// The pages of a list have every role binding once, in the order of the ids, whatever the ids are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_role_bindings_has_pages() {
    let e = Env::new().await;
    for i in 0..3 {
        e.grant(&web(), "viewer", &format!("u{i}")).await;
    }
    e.put_given(&web(), "zz", json!({})).await;
    let (mut seen, mut pages, mut token) = (Vec::new(), 0, String::new());
    loop {
        let uri = format!("{WEB}?page_size=2{token}");
        let (status, _, page) = e.call(Roles::default(), "GET", &uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let page = parsed(&page);
        for b in page["items"].as_array().unwrap() {
            seen.push(b["metadata"]["uid"].as_str().unwrap().to_owned());
        }
        pages += 1;
        match page["next_page_token"].as_str() {
            Some(t) => token = format!("&page_token={t}"),
            None => break,
        }
    }
    assert_eq!((pages, seen), (2, e.ids(&web()).await));
    e.store.shutdown().await.unwrap();
}

impl Env {
    async fn delete_provider(&self) -> (StatusCode, String) {
        let gone = self.call(Roles::default(), "DELETE", PROVIDER, json!({}));
        let (status, _, body) = gone.await;
        (status, body)
    }

    /// Writes `idp` disabled, or not.
    async fn put_provider(&self, disabled: bool) {
        let mut idp = provider(&org(), IDP);
        idp["spec"]["disabled"] = json!(disabled);
        self.put(IDP_KEY, idp).await;
    }
}

/// A provider is not deleted while a role binding names it, on the organization or on a project of
/// it, whatever role it gives; the refusal names them. Once they are removed it goes, the last
/// administrator's too, as nobody administers through a provider that is disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_that_a_role_binding_names_is_not_deleted() {
    let e = Env::new().await;
    let mut given = Vec::new();
    for (on, id) in [(org(), "ada"), (web(), "pat")] {
        // Of a role that this version does not know too: it still names the provider.
        for role in ["admin", "billing"] {
            given.push((on.clone(), e.given(&on, role, id).await));
        }
    }
    e.put_provider(true).await;
    while !given.is_empty() {
        let (status, body) = e.delete_provider().await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let v = parsed(&body);
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        let said = v["error"]["message"].as_str().unwrap();
        let (_, named) = said.split_once("first: ").unwrap();
        let mut named: Vec<_> = named.split(", ").map(str::to_owned).collect();
        let path = |(on, id): &(Scope, String)| {
            let all = collection(on).trim_start_matches("/v1/");
            format!("{all}/{id}")
        };
        let mut want: Vec<_> = given.iter().map(path).collect();
        named.sort();
        want.sort();
        assert_eq!(named, want);
        assert!(e.store.get(&at(IDP_KEY)).await.unwrap().is_some());
        let (on, id) = given.remove(0);
        let (status, v) = e.takes(Roles::default(), &on, &id).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(e.store.get(&at(IDP_KEY)).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

/// The emergency stop asks nothing of the role bindings: the one administrator there is stops the
/// provider that their own role comes through. Then the role gives nothing, none is given for the
/// provider, and its delete is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_is_stopped_whoever_has_a_role_through_it() {
    let e = Env::new().await;
    let ada = e.given(&org(), "admin", "ada").await;
    let stop = format!("{PROVIDER}:disable");
    let (status, _, body) = e.call(e.user("ada"), "POST", &stop, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(parsed(&body)["spec"]["disabled"], true);
    let one = format!("{ACME}/{ada}");
    assert_eq!(e.status(e.user("ada"), "GET", &one).await, 403);
    let (_, _, body) = e.call(Roles::default(), "GET", &one, json!({})).await;
    assert_eq!(parsed(&body)["status"]["applies"], false, "{body}");
    let (status, v) = e.gives(Roles::default(), &org(), "admin", "bea").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains(&ada), "{body}");
    e.store.shutdown().await.unwrap();
}

/// Not in the way of a provider's delete: a role binding of another provider, one that cannot be
/// read, one of an earlier project of the name, and one of a project that is gone. Nobody could
/// find the provider in the second, or remove the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_does_not_name_a_provider_does_not_hold_its_delete_back() {
    let e = Env::new().await;
    e.put_provider(true).await;
    let ids: Vec<_> = (0..4).map(|_| Uuid::now_v7()).collect();
    let there = Some(uid(&e.store, &web()).await);
    let gone = Some(Uuid::from_u128(5));
    let old = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("old").unwrap(),
    };
    let mut of_another = grant(ids[0], &web(), there, "admin", "ada");
    of_another["principal"]["provider_uid"] = json!(Uuid::from_u128(9));
    let of_an_earlier = grant(ids[2], &web(), gone, "admin", "ada");
    let of_none = grant(ids[3], &old, gone, "admin", "ada");
    e.put_given(&web(), ids[0], of_another).await;
    e.put_given(&org(), ids[1], json!({"v": 9})).await;
    e.put_given(&web(), ids[2], of_an_earlier).await;
    e.put_given(&old, ids[3], of_none).await;
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// A provider of the platform is kept by a role binding on the platform that names it. Not by what
/// gives nothing (one that cannot be read, one that states a node with a uid) nor by an
/// organization's, which can only be about its own providers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_provider_that_a_role_binding_names_is_not_deleted() {
    const PLATFORM: Scope = Scope::Platform;
    let e = Env::new().await;
    let mut idp = provider(&PLATFORM, PLATFORM_IDP);
    idp["spec"]["disabled"] = json!(true);
    e.put("iam/platform/providers/idp", idp).await;
    let ids: Vec<_> = (0..4).map(|_| Uuid::now_v7()).collect();
    let there = Some(uid(&e.store, &org()).await);
    let mut of_acme = grant(ids[0], &org(), there, "admin", "ada");
    of_acme["principal"]["provider_uid"] = json!(PLATFORM_IDP);
    let mut with_a_uid = grant(ids[1], &PLATFORM, there, "platform.admin", "ada");
    with_a_uid["principal"]["provider_uid"] = json!(PLATFORM_IDP);
    e.put_given(&org(), ids[0], of_acme).await;
    e.put_given(&PLATFORM, ids[1], with_a_uid).await;
    e.put_given(&PLATFORM, ids[2], json!({"v": 9})).await;
    let names = grant(ids[3], &PLATFORM, None, "platform.admin", "ada");
    e.put_given(&PLATFORM, ids[3], names).await;
    let delete = async || {
        let uri = "/v1/platform/identityProviders/idp";
        let (status, _, body) = e.call(Roles::default(), "DELETE", uri, json!({})).await;
        (status, body)
    };
    // The platform's searches have a turn of their own.
    let turn = e.st.loads.search(&PLATFORM).unwrap();
    let (status, body) = delete().await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    drop(turn);
    let _of_an_organization = e.st.loads.search(&org()).unwrap();
    let (status, body) = delete().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let named = format!("first: platform/roleBindings/{}\"", ids[3]);
    assert!(body.contains(&named), "{body}");
    // No route removes one yet.
    let key = at(&format!("iam/platform/bindings/{}", ids[3]));
    e.store.delete(key, Precondition::None).await.unwrap();
    let (status, body) = delete().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// The search goes on past its first page of rows, and a refusal names ten at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_search_for_who_names_a_provider_is_whole() {
    let e = Env::new().await;
    e.put_provider(true).await;
    let on = web();
    let puts = (0..500).map(|i| e.put_given(&on, format!("{i:04}"), json!({})));
    futures_util::future::join_all(puts).await;
    let id = Uuid::max();
    let there = Some(uid(&e.store, &on).await);
    e.put_given(&on, id, grant(id, &on, there, "viewer", "ann"))
        .await;
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains(&id.to_string()), "{body}");
    assert!(!body.contains("and more"), "{body}");
    for i in 0..9 {
        e.grant(&org(), "viewer", &format!("u{i}")).await;
    }
    let (_, body) = e.delete_provider().await;
    assert_eq!(body.matches("roleBindings/").count(), 10, "{body}");
    assert!(!body.contains("and more"), "{body}");
    e.grant(&org(), "viewer", "u9").await;
    let (_, body) = e.delete_provider().await;
    assert_eq!(body.matches("roleBindings/").count(), 10, "{body}");
    assert!(body.contains(", and more"), "{body}");
    e.store.shutdown().await.unwrap();
}

/// A provider enabled again once its delete read it, and a role given to a user of it, before the
/// delete's search or after it: it is not deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_given_while_its_provider_is_deleted_keeps_the_provider() {
    for (stop, want) in [
        (IDP_KEY, StatusCode::BAD_REQUEST),
        (WEB_STATE, StatusCode::CONFLICT),
    ] {
        let e = Env::new().await;
        e.put_provider(true).await;
        // The search looks up the project of this one, once it has read the project's.
        let (id, earlier) = (Uuid::now_v7(), Some(Uuid::from_u128(5)));
        e.put_given(&web(), id, grant(id, &web(), earlier, "viewer", "ann"))
            .await;
        let (reached, go) = e.store.pause_after_next_get(at(stop));
        let given = async {
            reached.await.unwrap();
            e.put_provider(false).await;
            let (status, v) = e.gives(Roles::default(), &web(), "viewer", "ann").await;
            assert_eq!(status, StatusCode::OK, "{v}");
            drop(go);
        };
        let ((status, body), ()) = tokio::join!(e.delete_provider(), given);
        assert_eq!(status, want, "{stop}: {body}");
        assert!(e.store.get(&at(IDP_KEY)).await.unwrap().is_some());
        e.store.shutdown().await.unwrap();
    }
}

/// One delete at a time looks for the roles that rest on a provider: another is told to come again,
/// and one that comes less than a minute after a change of the organization's providers does not
/// look at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_search_for_who_names_a_provider_at_a_time() {
    let e = Env::new().await;
    e.given(&org(), "viewer", "vera").await;
    e.put_provider(true).await;
    let too_many = StatusCode::TOO_MANY_REQUESTS;
    let search = e.st.loads.search(&org()).unwrap();
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, too_many, "{body}");
    assert!(body.contains("another delete"), "{body}");
    drop(search);
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    let time = crate::handlers::now().format(rfc3339).unwrap();
    let change = json!({"v": 1, "time": time});
    e.put("iam/orgs/acme/providerchange", change).await;
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, too_many, "{body}");
    assert!(body.contains("less than a minute ago"), "{body}");
    e.store.shutdown().await.unwrap();
}

/// A provider whose record cannot be read keeps every user of the organization out: role bindings do
/// not hold back its delete by its etag. They give nothing after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_provider_is_deleted_all_the_same() {
    let e = Env::new().await;
    let id = e.given(&org(), "admin", "ada").await;
    e.put_raw(IDP_KEY, b"{".to_vec()).await;
    let (status, body) = e.delete_provider().await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let v = parsed(&body);
    let said = v["error"]["message"].as_str().unwrap();
    let etag = said.split_once("etag ").unwrap().1.replace('"', "%22");
    let named = format!("{PROVIDER}?etag={etag}");
    let status = e.status(Roles::default(), "DELETE", &named).await;
    assert_eq!(status, StatusCode::OK);
    let one = format!("{ACME}/{id}");
    let (_, _, left) = e.call(Roles::default(), "GET", &one, json!({})).await;
    assert_eq!(parsed(&left)["status"]["reason"], "provider_gone");
    e.store.shutdown().await.unwrap();
}

/// I8, I10: whoever signed in through a provider that is disabled once they were let in gives no
/// role, also not to a user of another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_giver_whose_provider_is_disabled_gives_nothing() {
    let e = Env::new().await;
    e.grant(&web(), "admin", "pat").await;
    let mut other = provider(&org(), Uuid::from_u128(9));
    other["metadata"]["name"] = json!("other");
    e.put("iam/orgs/acme/providers/other", other).await;
    let before = e.ids(&web()).await;
    let (reached, go) = e.store.pause_after_next_get(at(WEB_STATE));
    let disabled = async {
        reached.await.unwrap();
        let mut idp = provider(&org(), IDP);
        idp["spec"]["disabled"] = json!(true);
        let put = torngat_store::Operation::Put {
            key: at(IDP_KEY),
            value: idp.to_string().into_bytes(),
        };
        e.moves(&org(), vec![put]).await;
        drop(go);
    };
    let mut body = give("viewer", "user", "x");
    body["spec"]["principal"]["provider"] = json!("other");
    let (status, body) = e
        .call_beside(e.user("pat"), ("POST", WEB, body), disabled)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(e.ids(&web()).await, before);
    e.store.shutdown().await.unwrap();
}

/// The role bindings of an organization that is being deleted are not changed: refused before
/// anything is written, and they go with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_role_binding_of_a_deleting_organization_changes() {
    let e = Env::new().await;
    let id = e.given(&org(), "viewer", "vera").await;
    change_state(&e.st, &org(), e.acme, Meanwhile::DeleteBegan).await;
    let before = e.state(&org()).await;
    for (status, v) in [
        e.takes(Roles::default(), &org(), &id).await,
        e.gives(Roles::default(), &org(), "viewer", "x").await,
    ] {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
        assert_eq!(v["error"]["message"], "orgs/acme is being deleted");
    }
    assert_eq!(e.state(&org()).await.revision, before.revision);
    assert_eq!(e.ids(&org()).await, [id]);
    e.store.shutdown().await.unwrap();
}

/// I11: while the record of a provider cannot be read, an administrator who may be of that provider
/// is not taken for none: the last is not removed, and one beside another who applies is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_admin_of_an_unreadable_provider_stays() {
    let e = Env::new().await;
    let ada = e.given(&org(), "admin", "ada").await;
    let editor = e.given(&org(), "editor", "eddy").await;
    e.put_raw(IDP_KEY, b"{".to_vec()).await;
    let (status, v) = e.takes(Roles::default(), &org(), &ada).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["status"], "WOULD_LOCK_OUT", "{v}");
    let editor = e.takes(Roles::default(), &org(), &editor).await;
    assert_eq!(editor.0, StatusCode::OK, "{}", editor.1);
    let mut other = provider(&org(), Uuid::from_u128(9));
    other["metadata"]["name"] = json!("other");
    e.put("iam/orgs/acme/providers/other", other).await;
    let id = Uuid::now_v7();
    let mut through_other = grant(id, &org(), Some(e.acme), "admin", "olaf");
    through_other["principal"]["provider_uid"] = json!(Uuid::from_u128(9));
    e.put_given(&org(), id, through_other).await;
    let (status, v) = e.takes(Roles::default(), &org(), &ada).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A node with more role bindings than one read takes, which nothing makes, is not listed; one can
/// still be removed, after which it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_over_its_bound_is_repaired() {
    let e = Env::new().await;
    let on = web();
    let puts = (0..=MAX_ROLE_BINDINGS_PER_NODE)
        .map(|i| e.put_given(&on, format!("{i:03}"), json!({"v": 9})));
    futures_util::future::join_all(puts).await;
    let list = async || e.status(Roles::default(), "GET", WEB).await;
    assert_eq!(list().await, StatusCode::SERVICE_UNAVAILABLE);
    let (status, v) = e.takes(Roles::default(), &on, "000").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(list().await, StatusCode::OK);
    e.store.shutdown().await.unwrap();
}

/// A page token that can be no id of a role binding is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_token_that_is_no_id_is_refused() {
    let e = Env::new().await;
    for (token, want) in [("zz", 200), ("", 400), ("A", 400), ("a%2Fb", 400)] {
        let uri = format!("{WEB}?page_token={token}");
        let (status, _, body) = e.call(Roles::default(), "GET", &uri, json!({})).await;
        assert_eq!(status, want, "{token}: {body}");
    }
    e.store.shutdown().await.unwrap();
}

/// The policy of a project has its own role bindings and those of its organization, each with the
/// node it is on; for a caller who may not list those, only that they are hidden, whether there are
/// any or not. That of an organization has nothing above it. The etag changes with the node's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_has_what_counts_on_a_node() {
    let e = Env::new().await;
    let pat = e.given(&web(), "auditor", "pat").await;
    let policy = async |who: Option<&str>, of: &str| {
        let uri = format!("{of}/policy");
        let (status, _, body) = match who {
            None => e.call(Roles::default(), "GET", &uri, json!({})).await,
            Some(who) => e.call(e.user(who), "GET", &uri, json!({})).await,
        };
        assert_eq!(status, StatusCode::OK, "{who:?} on {of}: {body}");
        let v = parsed(&body);
        let of = |b: &Value| {
            let m = &b["metadata"];
            (m["node"].clone(), m["uid"].as_str().unwrap().to_owned())
        };
        let ids: Vec<_> = v["bindings"].as_array().unwrap().iter().map(of).collect();
        (ids, v)
    };
    let (acme, project) = ("/v1/orgs/acme", "/v1/orgs/acme/projects/web");
    let hidden = json!(true);
    // The organization has none: it is not said.
    let own = (json!(node(&web())), pat);
    let (ids, before) = policy(Some("pat"), project).await;
    assert_eq!(
        (&ids, &before["inherited_hidden"]),
        (&vec![own.clone()], &hidden)
    );
    assert_eq!(before["node"], own.0);
    let (_, by_key) = policy(None, project).await;
    assert_eq!(by_key["inherited_hidden"], json!(false));
    assert_eq!(by_key["etag"], before["etag"]);

    let ada = e.given(&org(), "admin", "ada").await;
    e.put_given(&org(), "zz", json!({"v": 9})).await;
    let above = [ada, "zz".to_owned()].map(|id| (json!(node(&org())), id));
    let (ids, v) = policy(Some("pat"), project).await;
    assert_eq!(
        (&ids, &v["inherited_hidden"]),
        (&vec![own.clone()], &hidden)
    );
    let all = [&[own.clone()][..], &above].concat();
    for who in [None, Some("ada")] {
        let (ids, v) = policy(who, project).await;
        assert_eq!((&ids, &v["inherited_hidden"]), (&all, &json!(false)));
        assert_eq!(v["bindings"][2]["status"]["reason"], "unreadable");
        let (ids, v) = policy(who, acme).await;
        assert_eq!(
            (&ids[..], &v["inherited_hidden"]),
            (&above[..], &json!(false))
        );
    }
    let (status, v) = e.gives(Roles::default(), &web(), "viewer", "x").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (ids, v) = policy(Some("pat"), project).await;
    assert_eq!(ids.len(), 2);
    assert_ne!(v["etag"], before["etag"]);
    // One who holds neither the permission on the organization, nor any role there.
    for (who, of) in [("pat", acme), ("x", project), ("nobody", project)] {
        let uri = format!("{of}/policy");
        let status = e.status(e.user(who), "GET", &uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{who} on {of}");
    }
    e.store.shutdown().await.unwrap();
}

/// The policy of a project that is not there is `404`, that of one being deleted is still read, and
/// one with more role bindings than one read takes is `503`: never a part of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_is_whole_or_refused() {
    let e = Env::new().await;
    let policy = async |of: &str| {
        let uri = format!("/v1/orgs/{of}/policy");
        let (status, _, body) = e.call(Roles::default(), "GET", &uri, json!({})).await;
        (status, parsed(&body))
    };
    for of in ["acme/projects/none", "none", "none/projects/web"] {
        let (status, v) = policy(of).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{of}: {v}");
    }
    let id = e.given(&web(), "viewer", "vera").await;
    let web_uid = uid(&e.store, &web()).await;
    change_state(&e.st, &web(), web_uid, Meanwhile::DeleteBegan).await;
    let (status, v) = policy("acme/projects/web").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["bindings"][0]["metadata"]["uid"], json!(id));
    let acme = org();
    let puts = (0..=MAX_ROLE_BINDINGS_PER_NODE)
        .map(|i| e.put_given(&acme, format!("{i:03}"), json!({"v": 9})));
    futures_util::future::join_all(puts).await;
    for of in ["acme", "acme/projects/web"] {
        let (status, v) = policy(of).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{of}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// A role binding whose condition has no answer: the request that it alone could allow is refused with
/// `503`, and nobody else's is. Nor does it count for what its holder gives to others: that is refused
/// as what they do not hold, naming the roles that would do, never with a `503`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_without_an_answer_refuses_its_holder_alone() {
    let e = Env::new().await;
    for who in ["pat", "eve"] {
        let id = Uuid::now_v7();
        let mut admin = grant(id, &org(), Some(e.acme), "admin", who);
        admin["condition"] = json!({
            "title": "", "formula": {"env": "condition/1", "text": "true", "tags": []},
        });
        e.put_given(&org(), id, admin).await;
    }
    e.grant(&org(), "admin", "ada").await;
    for (who, want) in [("eve", 503), ("nobody", 403), ("ada", 200)] {
        assert_eq!(e.status(e.user(who), "GET", NETWORKS).await, want, "{who}");
    }

    // May make role bindings and roles without a condition, and holds all else under one.
    let pat = As(e.user("pat").0, with_granter());
    e.grant(&org(), "granter", "pat").await;
    e.role("maker", 1, &["iam.roles.create"]).await;
    e.give_own(ACME, "maker", "pat").await;
    let before = e.ids(&org()).await;
    let role = json!({"permissions": ["network.networks.get"]});
    for (uri, body) in [
        ("/v1/orgs/acme/roles?role_id=ops", role),
        (ACME, give("viewer", "user", "x")),
    ] {
        let (status, _, body) = e.call(pat.clone(), "POST", uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        let roles = &parsed(&body)["error"]["details"][0]["roles"];
        let names_admin = roles.as_array().unwrap().contains(&json!("admin"));
        assert!(names_admin, "{uri}: {body}");
    }
    assert_eq!(e.ids(&org()).await, before);
    e.store.shutdown().await.unwrap();
}

/// A condition with the title `title`, as it is stored and as it is shown.
pub(super) fn conditions(title: &str) -> (Value, Value) {
    let tags = json!([{
        "key": "env", "key_uid": Uuid::from_u128(16),
        "values": [{"name": "prod", "uid": Uuid::from_u128(17)}],
    }]);
    let text = "resource.tags['env'] == 'prod'";
    let formula = json!({"env": "condition/1", "text": text, "tags": tags});
    (
        json!({"title": title, "formula": formula}),
        json!({"title": title, "formula": text, "tags": tags}),
    )
}

/// Every answer about a role binding that an approval made names the request. One that does not end is
/// not read: it is shown as damaged, and names nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_s_role_binding_names_its_request() {
    let e = Env::new().await;
    let (id, forever, request) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let mut record = grant(id, &org(), Some(e.acme), "viewer", "ann");
    record["origin"] = json!("approval");
    record["request"] = json!(request);
    record["create_time"] = json!("2026-12-28T10:05:00Z");
    let mut endless = record.clone();
    endless["uid"] = json!(forever);
    let text = "request.time < timestamp('2026-12-28T10:35:00Z')";
    record["condition"] = json!({
        "title": "",
        "formula": {"env": "condition/1", "text": text, "tags": []},
    });
    e.put_given(&org(), id, record).await;
    e.put_given(&org(), forever, endless).await;
    let place = collection(&org());
    let policy = place.replace("/roleBindings", "/policy");
    let ask = async |uri: &str| {
        let (status, _, body) = e.call(Roles::default(), "GET", uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        parsed(&body)
    };
    let one = ask(&format!("{place}/{id}")).await;
    assert_eq!(one["metadata"]["origin"], "approval");
    assert_eq!(one["metadata"]["request"], json!(request));
    assert_eq!(one["spec"]["condition"]["formula"], text);
    let damaged = ask(&format!("{place}/{forever}")).await;
    let unreadable = json!({"applies": false, "reason": "unreadable"});
    assert_eq!(damaged["status"], unreadable);
    assert_eq!(damaged["metadata"].get("request"), None);
    let all = json!([one, damaged]);
    assert_eq!(ask(place).await["items"], all);
    assert_eq!(ask(&policy).await["bindings"], all);
    e.store.shutdown().await.unwrap();
}

/// Every answer that has a role binding has its condition, also when its title was left blank as one
/// that no request could have. It does not say that such a one applies, which only the condition
/// can. One without a condition is as it was, and one whose condition is damaged is not shown as one
/// without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_is_in_every_answer_about_its_role_binding() {
    let e = Env::new().await;
    let off = e.disabled_provider().await;
    let bad = Uuid::from_u128(99);
    e.put_raw("iam/orgs/acme/providers/bad", b"{".to_vec())
        .await;
    let web_uid = uid(&e.store, &web()).await;
    let (titled, whole) = conditions("In production");
    let mut bad_title = titled.clone();
    bad_title["title"] = json!("a\u{202E}b");
    let mut damaged = titled.clone();
    damaged["formula"]["env"] = json!("condition/2");
    let ask = async |uri: &str| {
        let (status, _, body) = e.call(Roles::default(), "GET", uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        parsed(&body)
    };
    let disabled = json!({"applies": false, "reason": "provider_disabled"});
    let unreadable = json!({"applies": false, "reason": "unreadable"});
    let cases = [
        ("idp", Some(&titled), Some(&whole), json!({})),
        ("idp", Some(&bad_title), Some(&conditions("").1), json!({})),
        ("off", Some(&titled), Some(&whole), disabled),
        // Its provider could be the one whose record cannot be read.
        ("bad", Some(&titled), Some(&whole), json!({})),
        ("bad", None, None, json!({})),
        ("idp", None, None, json!({"applies": true})),
        ("idp", Some(&damaged), None, unreadable.clone()),
    ];
    for (on, node_uid) in [(org(), e.acme), (web(), web_uid)] {
        let mut want = Vec::new();
        for (provider, stored, shown, status) in &cases {
            let id = Uuid::now_v7();
            let mut record = grant(id, &on, Some(node_uid), "viewer", "ann");
            if *provider != "idp" {
                let uid = if *provider == "off" { off } else { bad };
                record["principal"]["provider"] = json!(provider);
                record["principal"]["provider_uid"] = json!(uid);
            }
            let mut spec = json!({"role": "viewer", "principal": record["principal"]});
            if let Some(shown) = shown {
                spec["condition"] = (*shown).clone();
            }
            if let Some(stored) = stored {
                record["condition"] = (*stored).clone();
            }
            e.put_given(&on, id, record).await;
            let spec = (*status != unreadable).then_some(spec);
            want.push((id, spec, status));
        }
        let place = collection(&on);
        let policy = place.replace("/roleBindings", "/policy");
        let list = ask(place).await["items"].take();
        let policy = ask(&policy).await["bindings"].take();
        for (id, spec, status) in want {
            let one = ask(&format!("{place}/{id}")).await;
            assert_eq!(one.get("spec"), spec.as_ref(), "{one}");
            assert_eq!(one["status"], *status, "{one}");
            for all in [&list, &policy] {
                assert!(all.as_array().unwrap().contains(&one), "{one}: {all}");
            }
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The log line of a role binding that is removed says when it had a condition, and nothing of what
/// the condition says; that of one without a condition does not.
#[tokio::test]
async fn a_removed_role_binding_s_condition_is_in_the_log() {
    let e = Env::new().await;
    let (_set, lines) = crate::places::tests::logged("removed");
    for (n, stored) in [(1, None), (2, Some(conditions("In production").0))] {
        let id = Uuid::now_v7();
        let mut record = grant(id, &org(), Some(e.acme), "viewer", "ann");
        if let Some(stored) = &stored {
            record["condition"] = stored.clone();
        }
        e.put_given(&org(), id, record).await;
        let taken = e.takes(Roles::default(), &org(), &id.to_string()).await;
        assert_eq!(taken.0, StatusCode::OK, "{}", taken.1);
        let all = lines();
        assert_eq!(all.len(), n, "{all:?}");
        let line = &all[n - 1];
        assert!(line.contains(&id.to_string()), "{line}");
        assert_eq!(
            line.contains("with a condition"),
            stored.is_some(),
            "{line}"
        );
        for part in ["In production", "resource.tags"] {
            assert!(!line.contains(part), "{line}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// On a side without the formula program, as the operators' is (owner's decision Q808 a), a request with
/// a condition, of any form and `null` too, is refused, and no role is given without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_binding_is_not_made_with_a_condition() {
    let e = Env::new().await;
    let before = e.ids(&org()).await;
    let (stored, shown) = conditions("");
    let new = json!({"title": "", "formula": "true"});
    for condition in [new, stored, shown, Value::Null] {
        for at in ["", "/spec"] {
            let mut asked = give("viewer", "user", "ann");
            asked.pointer_mut(at).unwrap()["condition"] = condition.clone();
            let (status, _, body) = e.call(Roles::default(), "POST", ACME, asked).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }
    assert_eq!(e.ids(&org()).await, before);
    // It is the field alone that is refused.
    let (status, v) = e.gives(Roles::default(), &org(), "viewer", "ann").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.store.shutdown().await.unwrap();
}
