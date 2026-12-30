//! A group of local users as role bindings, deny rules and eligibilities name it, and what follows for who
//! administers the organization.

use super::super::super::conditions::{Says, cond};
use super::super::super::grants::WEB;
use super::super::super::troubleshoot::{CREATE, LIST, question};
use super::super::emergency::Emergency;
use super::super::local::{ELIGIBLE, all_of, gives, group, lets_ask, local, rule};
use super::super::users::ANN;
use super::super::web::{cooked, web_app_at};
use super::*;
use torngat_accounts::testing::ORIGIN;

const RESET: &str = "/v1/orgs/acme/users/ann:resetPasskeys";
const DISABLE: &str = "/v1/orgs/acme/users/ann:disable";
const PARTNERS_WEB: &str = "/v1/orgs/partner/projects/web/roleBindings";
const PARTNERS_NETWORK: &str = "/v1/orgs/partner/projects/web/networks/n1";
const NEW_RULE: &str = "/v1/orgs/acme/denyRules?deny_rule_id=r";
const RULE: &str = "/v1/orgs/acme/denyRules/r";

fn zoe() -> Value {
    json!({"kind": "user", "provider": "idp", "id": "zoe"})
}

/// Eligibilities for `role` on `on` that name `who`: as who may ask, and as who approves.
fn naming(on: &Value, role: &str, who: &Value) -> [Value; 2] {
    [
        lets_ask(on.clone(), role, who.clone(), zoe()),
        lets_ask(on.clone(), role, zoe(), who.clone()),
    ]
}

/// Where what was made at `uri` is.
fn at_of(uri: &str, made: &Value) -> String {
    match uri == NEW_RULE {
        true => RULE.to_owned(),
        false => format!("{uri}/{}", uid_of(made)),
    }
}

impl SignedIn {
    /// A new group `ops` of `acme`: its uid.
    async fn ops(&self) -> Uuid {
        uid_of(&self.e.done("POST", NEW_OPS, json!({})).await)
    }

    /// A new user of this name, who is in `ops`.
    async fn member(&self, name: &str) -> Uuid {
        let new = format!("{USERS}?user_id={name}");
        let made = self.e.done("POST", &new, json!({})).await;
        self.e.done("POST", ADD, user(name)).await;
        uid_of(&made["user"])
    }

    async fn session_at(&self, uid: Uuid) -> String {
        self.session_of(&self.user_at(uid).await).await
    }

    /// The answer to the administrator's key.
    async fn keyed(&self, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, v) = self.e.by_key(method, uri, body).await;
        (status.as_u16(), v)
    }
}

fn locks_out((status, v): (u16, Value), why: &str) {
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["error"]["status"], "WOULD_LOCK_OUT", "{v}");
    assert!(message(&v).contains(why), "{v}");
}

fn refused_for_the_account((status, v): &(u16, Value)) {
    assert_eq!(*status, 403, "{v}");
    let reason = &v["error"]["details"][0]["reason"];
    assert_eq!(reason, "EMERGENCY_ACCOUNT_ONLY", "{v}");
}

/// Role bindings, deny rules and eligibilities name a group of local users that is there, by its uid. What is
/// said of a role binding and of an eligibility follows the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_that_is_there_is_named_by_its_uid() {
    let s = SignedIn::new().await;
    let ops = s.ops().await;
    let who = group(None, ops);
    let (nobody, damaged) = (Uuid::now_v7(), Uuid::now_v7());
    s.e.put_raw(&key_of("groups", damaged), b"x".to_vec()).await;
    let before = s.everything().await;
    for (who, why) in [
        (local(None, ops), format!("there is no local user {ops}")),
        (
            group(None, nobody),
            format!("there is no group of local users {nobody}"),
        ),
        (group(None, damaged), "cannot be read".to_owned()),
        (
            group(None, ops.to_string().to_uppercase()),
            "named by its uid".to_owned(),
        ),
    ] {
        let mut bodies = vec![
            (ACME, gives("viewer", who.clone())),
            (WEB, gives("viewer", who.clone())),
            (NEW_RULE, rule("acme", std::slice::from_ref(&who), &[])),
            (NEW_RULE, rule("acme", &[zoe()], std::slice::from_ref(&who))),
        ];
        bodies.extend(naming(&all_of("acme"), "viewer", &who).map(|b| (ELIGIBLE, b)));
        for (uri, body) in bodies {
            let (status, v) = s.keyed("POST", uri, body).await;
            assert_eq!(status, 400, "{uri}: {v}");
            assert!(message(&v).contains(&why), "{uri}: {v}");
        }
    }
    assert_eq!(s.everything().await, before);

    let mut told = Vec::new();
    for uri in [ACME, WEB] {
        let made = s.gives(uri, "viewer", who.clone()).await;
        assert_eq!(made["spec"]["principal"]["provider_uid"], json!(s.e.acme));
        let twice = s.keyed("POST", uri, gives("viewer", who.clone())).await;
        assert_eq!(twice.0, 409, "{}", twice.1);
        told.push((at_of(uri, &made), "/status"));
    }
    let [asks, approves] = naming(&all_of("acme"), "viewer", &who);
    for (body, part) in [
        (asks, "/status/principal"),
        (approves, "/status/approvers/0"),
    ] {
        let made = s.e.done("POST", ELIGIBLE, body).await;
        told.push((at_of(ELIGIBLE, &made), part));
    }
    let record = key_of("groups", ops);
    let applies = json!({"applies": true});
    let gone = json!({"applies": false, "reason": "group_gone"});
    for (value, status) in [
        (None, applies),
        (Some(b"x".to_vec()), json!({})),
        (Some(Vec::new()), gone),
    ] {
        match value {
            None => {}
            Some(value) if value.is_empty() => s.e.delete(&record).await,
            Some(value) => s.e.put_raw(&record, value).await,
        }
        for (uri, part) in &told {
            let one = s.e.done("GET", uri, json!(null)).await;
            assert_eq!(one.pointer(part), Some(&status), "{one}");
        }
    }
    s.end().await;
}

/// Who is in a group has its roles and is denied what it is, from their next sign-in until they are taken out;
/// nobody else is. An exception for it lets them through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_is_in_a_group_has_what_it_is_given() {
    let s = SignedIn::new().await;
    s.e.done("POST", NEW_NETWORK, network()).await;
    let ops = s.ops().await;
    let who = group(None, ops);
    let (ann, bob) = (s.member("ann").await, s.member("bob").await);
    s.e.done("POST", REMOVE, user("bob")).await;
    let role = s.gives(WEB, "editor", who.clone()).await;
    let (as_ann, as_bob) = (s.session_at(ann).await, s.session_at(bob).await);
    let changes = async || {
        let labels = json!({"labels": {"at": Uuid::now_v7()}});
        s.by(&as_ann, "PATCH", NETWORK, labels).await.0
    };
    assert_eq!(changes().await, 200);
    assert_eq!(s.get(NETWORKS, &as_bob).await.0, 403);
    // Why is told by the same groups.
    let told = async |of: Uuid| {
        let about = question(local(None, of), LIST, &web());
        s.e.why(about).await["access"].clone()
    };
    assert_eq!([told(ann).await, told(bob).await], ["allowed", "denied"]);

    let everyone = [json!({"kind": "all"})];
    for (about, except, status) in [
        (vec![who.clone()], vec![], 403),
        (everyone.to_vec(), vec![who.clone()], 200),
        (everyone.to_vec(), vec![zoe()], 403),
    ] {
        s.e.done("POST", NEW_RULE, rule("acme", &about, &except))
            .await;
        assert_eq!(changes().await, status, "{about:?}");
        assert_eq!(s.get(NETWORKS, &as_ann).await.0, 200);
        s.e.done("DELETE", RULE, json!({})).await;
    }
    s.e.done("POST", REMOVE, user("ann")).await;
    let as_ann = s.session_at(ann).await;
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 403);
    assert_eq!(told(ann).await, "denied");

    // A group of the name that is created later is another.
    s.e.done("DELETE", &at_of(WEB, &role), json!({})).await;
    s.e.done("DELETE", OPS, json!({})).await;
    let again = s.ops().await;
    assert_ne!(again, ops);
    s.e.done("POST", ADD, user("ann")).await;
    let as_ann = s.session_at(ann).await;
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 403);
    s.end().await;
}

/// A group has at another organization what that one gives it, as a group of an identity provider does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_has_a_role_at_another_organization() {
    let s = SignedIn::agreed().await;
    let ops = s.ops().await;
    let (ann, bob) = (s.member("ann").await, s.member("bob").await);
    s.e.done("POST", REMOVE, user("bob")).await;
    s.gives(PARTNERS_WEB, "viewer", group(Some("acme"), ops))
        .await;
    for (uid, status) in [(ann, 200), (bob, 403)] {
        let visit = s.visits(&s.session_at(uid).await).await;
        assert_eq!(s.get(PARTNERS_NETWORK, &visit).await.0, status);
    }
    s.end().await;
}

/// A group is not deleted while somebody is in it or something names it, and the refusal says all of that at
/// once. An exception for it holds nothing back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_is_not_deleted_while_something_names_it() {
    let (s, ada) = with_ada().await;
    let ops = s.ops().await;
    s.member("ann").await;
    let who = group(None, ops);
    let mut made = Vec::new();
    let mut bodies = vec![
        (ACME, gives("viewer", who.clone())),
        (WEB, gives("viewer", who.clone())),
        (NEW_RULE, rule("acme", std::slice::from_ref(&who), &[])),
    ];
    for on in [all_of("acme"), json!(node(&web()))] {
        bodies.extend(naming(&on, "viewer", &who).map(|b| (ELIGIBLE, b)));
    }
    for (uri, body) in bodies {
        let one = s.e.done("POST", uri, body).await;
        made.push(at_of(uri, &one));
    }
    let refused = async |all: &[String], members: bool| {
        let was = s.everything().await;
        let (status, v) = s.by(&ada, "DELETE", OPS, json!({})).await;
        assert_eq!(status, 400, "{v}");
        let said = message(&v);
        assert_eq!(said.contains("has 1 member:"), members, "{v}");
        for one in all {
            assert!(said.contains(one.strip_prefix("/v1/").unwrap()), "{v}");
        }
        assert_eq!(s.everything().await, was);
    };
    refused(&made, true).await;
    s.does(&ada, "POST", REMOVE, user("ann")).await;
    while let Some(one) = made.last() {
        refused(&made, false).await;
        s.e.done("DELETE", one, json!({})).await;
        made.pop();
    }
    // The exception then lets nobody through.
    let caller = json!({"kind": "user", "provider": "idp", "id": "ada"});
    let open = rule("acme", &[json!({"kind": "all"})], &[who.clone(), caller]);
    s.e.done("POST", NEW_RULE, open).await;
    s.does(&ada, "DELETE", OPS, json!({})).await;
    // Nor whoever is in a new group of that name.
    assert_ne!(group(None, s.ops().await), who);
    let max = s.member("max").await;
    s.gives(WEB, "editor", local(None, max)).await;
    let as_max = s.session_at(max).await;
    let (status, v) = s.by(&as_max, "POST", NEW_NETWORK, network()).await;
    assert_eq!(status, 403, "{v}");
    s.e.done("DELETE", RULE, json!({})).await;
    s.does(&as_max, "POST", NEW_NETWORK, network()).await;
    s.end().await;
}

/// Of the delete of a group and a write that names it, made once the delete has looked for one, the delete is
/// decided again and refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_named_beside_its_delete_stays() {
    let (s, ada) = with_ada().await;
    let who = group(None, s.ops().await);
    let mut writes = vec![
        (ACME, gives("viewer", who.clone())),
        (WEB, gives("viewer", who.clone())),
        (NEW_RULE, rule("acme", std::slice::from_ref(&who), &[])),
    ];
    writes.extend(naming(&json!(node(&web())), "viewer", &who).map(|b| (ELIGIBLE, b)));
    for (uri, body) in writes {
        // What the delete reads last.
        let eligible = Prefix::new("iam", ["orgs", "acme", "eligible"]).unwrap();
        let (read, go) = s.e.store.pause_after_next_list(eligible);
        let named = async {
            read.await.unwrap();
            let named = s.e.done("POST", uri, body).await;
            drop(go);
            named
        };
        let delete = s.by(&ada, "DELETE", OPS, json!({}));
        let ((status, v), named) = tokio::join!(delete, named);
        assert_eq!(status, 400, "{uri}: {v}");
        assert!(message(&v).contains("first"), "{uri}: {v}");
        s.e.done("DELETE", &at_of(uri, &named), json!({})).await;
    }
    s.end().await;
}

/// The guide's limit: a deny rule on giving roles does not stop who may put somebody into a group that has one. One
/// that names that permission too does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_may_give_no_role_still_adds_members_unless_that_is_denied_too() {
    let (s, ada) = with_ada().await;
    let ops = s.ops().await;
    s.gives(ACME, "admin", group(None, ops)).await;
    let new = format!("{USERS}?user_id=ann");
    let ann = uid_of(&s.does(&ada, "POST", &new, json!({})).await["user"]);
    let denies = |permissions: &[&str]| {
        json!({"node": all_of("acme"), "spec": {
            "principals": [{"kind": "user", "provider": "idp", "id": "ada"}],
            "permissions": permissions,
        }})
    };
    let gives_role = "iam.roleBindings.create";
    s.e.done("POST", NEW_RULE, denies(&[gives_role])).await;
    let role = gives("viewer", local(None, ann));
    assert_eq!(s.by(&ada, "POST", ACME, role).await.0, 403);
    s.does(&ada, "POST", ADD, user("ann")).await;
    s.does(&ada, "POST", REMOVE, user("ann")).await;
    s.e.done("DELETE", RULE, json!({})).await;
    let both = denies(&[gives_role, "iam.groups.addMember"]);
    s.e.done("POST", NEW_RULE, both).await;
    let denied = (403, "iam.groups.addMember");
    s.is_refused(&ada, ("POST", ADD), user("ann"), denied).await;
    s.end().await;
}

/// The guide's limit: no deny rule holds an `admin`. One whom a rule names by their group takes themself out of
/// the group, and is then not held by it. A rule can deny them that, and never the delete of the rule. So does one
/// who has `admin` under a condition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_who_is_denied_by_their_group_leaves_it_or_deletes_the_rule() {
    for under in [None, Some(cond("yes"))] {
        leaves_it_or_deletes_the_rule(under).await;
    }
}

async fn leaves_it_or_deletes_the_rule(under: Option<Value>) {
    let mut s = SignedIn::new().await;
    let _program = s.judged_by(&Says::new());
    let who = group(None, s.ops().await);
    let ann = s.member("ann").await;
    let made = s.gives(ACME, "admin", local(None, ann)).await;
    if let Some(condition) = under {
        let key = format!("iam/orgs/acme/bindings/{}", uid_of(&made));
        let mut stored: Value = serde_json::from_slice(&s.e.raw(&key).await.value).unwrap();
        stored["condition"] = condition;
        s.e.put(&key, stored).await;
    }
    let (creates, removes) = (CREATE, "iam.groups.removeMember");
    let denies = |permissions: &[&str]| {
        json!({"node": all_of("acme"), "spec": {
            "principals": [who], "permissions": permissions,
        }})
    };
    let no_rule = denies(&["iam.denyRules.delete"]);
    let (status, v) = s.keyed("POST", NEW_RULE, no_rule).await;
    assert_eq!(status, 400, "{v}");
    assert!(message(&v).contains("no deny rule can take"), "{v}");

    s.e.done("POST", NEW_RULE, denies(&[creates, removes]))
        .await;
    let as_ann = s.session_at(ann).await;
    s.is_refused(&as_ann, ("POST", NEW_NETWORK), network(), (403, creates))
        .await;
    s.is_refused(&as_ann, ("POST", REMOVE), user("ann"), (403, removes))
        .await;
    s.does(&as_ann, "DELETE", RULE, json!({})).await;

    s.e.done("POST", NEW_RULE, denies(&[creates])).await;
    s.is_refused(&as_ann, ("POST", NEW_NETWORK), network(), (403, creates))
        .await;
    s.does(&as_ann, "POST", REMOVE, user("ann")).await;
    let as_ann = s.session_at(ann).await;
    s.does(&as_ann, "POST", NEW_NETWORK, network()).await;
    s.end().await;
}

/// A group that has the role `admin` administers the organization while somebody who is in it can sign in: its
/// last such member is neither disabled nor taken out before the caller says that they know, and its role is not
/// taken away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_who_administers_by_a_group_is_not_lost_unsaid() {
    let s = SignedIn::new().await;
    let ops = s.ops().await;
    let (ann, bob) = (s.member("ann").await, s.member("bob").await);
    let role = s.gives(ACME, "admin", group(None, ops)).await;
    let role = at_of(ACME, &role);
    let off = async |name: &str| {
        let uri = format!("{USERS}/{name}:disable");
        s.keyed("POST", &uri, json!({})).await
    };
    let out = |name: &str| s.keyed("POST", REMOVE, user(name));
    let (alone, of_group) = ("nobody else has the role admin", "nobody would have");
    // While both are in it, either can go; the other then cannot.
    assert_eq!(off("bob").await.0, 200);
    locks_out(off("ann").await, alone);
    locks_out(out("ann").await, of_group);
    // Who is disabled is not who it stands on.
    assert_eq!(out("bob").await.0, 200);
    locks_out(out("ann").await, of_group);
    locks_out(s.keyed("DELETE", &role, json!({})).await, "the last");

    // By another group that has it, or by themself, they still are one.
    let new = format!("{GROUPS}?group_id=dev");
    let dev = uid_of(&s.e.done("POST", &new, json!({})).await);
    let add = format!("{GROUPS}/dev:addMember");
    s.e.done("POST", &add, user("ann")).await;
    for who in [group(None, dev), local(None, ann)] {
        let other = s.gives(ACME, "admin", who).await;
        assert_eq!(out("ann").await.0, 200);
        locks_out(off("ann").await, alone);
        s.e.done("POST", ADD, user("ann")).await;
        s.e.done("DELETE", &at_of(ACME, &other), json!({})).await;
    }
    // A user who cannot be read may be in it: the group's role stays, as theirs would.
    let record = key_of("users", ann);
    let stored = s.e.raw(&record).await.value;
    s.e.put_raw(&record, b"x".to_vec()).await;
    locks_out(s.keyed("DELETE", &role, json!({})).await, "the last");
    s.e.put_raw(&record, stored).await;

    let knows = json!({"user": "ann", "acknowledge_lock_out": true});
    s.e.done("POST", REMOVE, knows).await;
    assert_eq!(s.user_at(ann).await.groups(), [dev]);
    assert!(s.user_at(bob).await.groups().is_empty());
    // Nobody is in it, so it administers nothing.
    s.e.done("DELETE", &role, json!({})).await;
    s.end().await;
}

/// Of the last two who administer by a group, both taken out at once, one stays. So does one when the other is
/// disabled meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_of_two_who_are_taken_out_at_once_stays() {
    let s = SignedIn::new().await;
    let ops = s.ops().await;
    s.member("ann").await;
    s.member("bob").await;
    s.gives(ACME, "admin", group(None, ops)).await;
    let out = |name: &str| s.keyed("POST", REMOVE, user(name));
    let (a, b) = tokio::join!(out("ann"), out("bob"));
    let (done, left) = if a.0 == 200 { (a, b) } else { (b, a) };
    assert_eq!((done.0, counted(&done.1)), (200, 1), "{}", done.1);
    locks_out(left, "nobody would have");

    for name in ["ann", "bob"] {
        s.e.done("POST", ADD, user(name)).await;
    }
    for round in 0..8 {
        let (removed, disabled) = tokio::join!(out("bob"), s.keyed("POST", DISABLE, json!({})));
        if removed.0 == 200 {
            locks_out(disabled, "nobody else has the role admin");
            s.e.done("POST", ADD, user("bob")).await;
        } else {
            assert_eq!(disabled.0, 200, "{round}: {}", disabled.1);
            locks_out(removed, "nobody would have");
            let ann = s.e.done("GET", ANN, json!(null)).await;
            let etag = json!({"etag": ann["metadata"]["etag"]});
            s.e.done("POST", &format!("{ANN}:enable"), etag).await;
        }
    }
    s.end().await;
}

/// The last who administers by a group is reset only once whoever does it says that they know, which nobody but the
/// emergency account and they themself can.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_of_the_last_who_administers_by_a_group_is_not_unsaid() {
    let mut m = Emergency::new().await;
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let s = &m.s;
    let ops = s.ops().await;
    let ann = s.member("ann").await;
    s.gives(ACME, "admin", group(None, ops)).await;
    let knows = json!({"acknowledge_lock_out": true});
    let cookie = m.cookie().await;
    let by_account = async |body: Value| {
        let (status, _, v) = s.send(cooked("POST", RESET, &cookie, body)).await;
        (status.as_u16(), v)
    };
    let as_ann = s.session_at(ann).await;
    refused_for_the_account(&s.keyed("POST", RESET, knows.clone()).await);
    locks_out(
        by_account(json!({})).await,
        "nobody else has the role admin",
    );
    locks_out(s.by(&as_ann, "POST", RESET, json!({})).await, "this is you");
    assert_eq!(s.get(WHOAMI, &as_ann).await.0, 200);
    let (status, v) = by_account(knows).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.get(WHOAMI, &as_ann).await.0, 401);
    m.s.end().await;
}

/// Owner's decision Q864, by a group: who is in one that has the role `admin`, or that an eligibility lets ask for
/// it or approve it, is reset by the emergency account alone. Another role, another place and a group that they are
/// not in keep nobody from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_alone_resets_who_administers_by_a_group() {
    let m = Emergency::new().await;
    let s = &m.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let (ops, all) = (s.ops().await, all_of("acme"));
    let ann = s.member("ann").await;
    let who = group(None, ops);
    let dev = format!("{GROUPS}?group_id=dev");
    let other = group(None, uid_of(&s.e.done("POST", &dev, json!({})).await));
    let mut harmless = vec![
        (ACME, gives("editor", who.clone())),
        (WEB, gives("admin", who.clone())),
        (ACME, gives("admin", other.clone())),
    ];
    harmless.extend(naming(&all, "viewer", &who).map(|b| (ELIGIBLE, b)));
    harmless.extend(naming(&all, "admin", &other).map(|b| (ELIGIBLE, b)));
    let mut last = Value::Null;
    for (uri, body) in harmless {
        last = s.e.done("POST", uri, body).await;
    }
    s.does(&ada, "POST", RESET, json!({})).await;
    // It says of `zoe` what the last one below does.
    s.e.done("DELETE", &at_of(ELIGIBLE, &last), json!({})).await;

    let [asks, approves] = naming(&all, "admin", &who);
    for (uri, body) in [
        (ACME, gives("admin", who.clone())),
        (ELIGIBLE, asks),
        (ELIGIBLE, approves),
    ] {
        let made = s.e.done("POST", uri, body).await;
        let code = s.e.raw(&key_of("codes", ann)).await;
        refused_for_the_account(&s.by(&ada, "POST", RESET, json!({})).await);
        refused_for_the_account(&s.keyed("POST", RESET, json!({})).await);
        assert_eq!(s.e.raw(&key_of("codes", ann)).await, code);
        // Once they are not in it, they are nobody's administrator.
        s.does(&ada, "POST", REMOVE, user("ann")).await;
        s.does(&ada, "POST", RESET, json!({})).await;
        s.does(&ada, "POST", ADD, user("ann")).await;
        s.e.done("DELETE", &at_of(uri, &made), json!({})).await;
        s.does(&ada, "POST", RESET, json!({})).await;
    }
    s.does(&ada, "POST", DISABLE, json!({})).await;
    m.s.end().await;
}
