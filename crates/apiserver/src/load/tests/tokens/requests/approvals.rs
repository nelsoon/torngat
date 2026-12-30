//! The answers to a request for a role for a time, and what an approval gives: a role binding that ends.

use std::sync::atomic::{AtomicI64, Ordering};

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use super::super::super::accounts::key;
use super::*;
use crate::testing::FormulaProgram;

mod of_local_users;
mod on_folders;

pub(super) const ON_ORG: &str = "/v1/orgs/acme/roleBindings";
pub(super) const ON_WEB: &str = "/v1/orgs/acme/projects/web/roleBindings";
const MOVE_WEB: &str = "/v1/orgs/acme/projects/web:move";
const MOVE_A: &str = "/v1/orgs/acme/folders/a:move";

/// [`SignedIn`] with a formula program that knows `yes` and the one form of an approval's condition, by the time of
/// the request and as much later as `later` says, in seconds.
pub(super) struct Timed {
    pub(super) s: SignedIn,
    pub(super) later: Arc<AtomicI64>,
    _program: FormulaProgram,
}

fn time_of(text: &str) -> OffsetDateTime {
    OffsetDateTime::parse(text, &Rfc3339).unwrap()
}

impl Timed {
    pub(super) async fn new() -> Self {
        let mut s = SignedIn::new().await;
        let later = Arc::<AtomicI64>::default();
        let socket = s.e._dir.path().join("formulas");
        let by = later.clone();
        let program = FormulaProgram::start(socket, move |r| {
            let at = time_of(r["input"]["request"]["time"].as_str()?);
            let at = at + Duration::seconds(by.load(Ordering::SeqCst));
            let formulas = r["formulas"].as_array()?.iter();
            let said = formulas.map(|f| {
                let text = f.as_str()?;
                if text == "yes" {
                    return Some(json!({"value": true}));
                }
                let end = text.strip_prefix("request.time < timestamp('")?;
                Some(json!({"value": at < time_of(end.strip_suffix("')")?)}))
            });
            said.collect::<Option<Vec<_>>>().map(Value::from)
        });
        s.e.st.formulas = program.formulas();
        s.app = customers(&s.e.st, &s.keys);
        Self {
            s,
            later,
            _program: program,
        }
    }
}

impl SignedIn {
    /// The answer of `who`, newly signed in, to the request `id`.
    pub(super) async fn says(
        &self,
        who: &str,
        (id, how): (&str, &str),
        body: Value,
        status: u16,
    ) -> Value {
        let uri = format!("{ALL}/{id}:{how}");
        let by = self.signed(who).await;
        self.has(&by, ("POST", &uri), body, status).await
    }

    async fn approves(&self, who: &str, id: &str, status: u16) -> Value {
        self.says(who, (id, "approve"), json!({}), status).await
    }

    /// The id of a new request of `who` by the eligibility `by`.
    async fn requested(&self, who: &str, by: &str) -> String {
        let made = self.wants(&self.signed(who).await, asked(by), 200).await;
        text(&made, "/uid").to_owned()
    }

    /// The role bindings at `uri` that approvals made.
    pub(super) async fn approved_at(&self, uri: &str) -> Vec<Value> {
        let all = self.e.done("GET", uri, json!(null)).await;
        let all = all["items"].as_array().unwrap().iter();
        let of_one = |b: &&Value| b["metadata"]["origin"] == "approval";
        all.filter(of_one).cloned().collect()
    }

    /// What `who` is answered who asks for the networks of the project `web`.
    pub(super) async fn networks(&self, who: &str) -> u16 {
        let by = self.signed(who).await;
        self.get(NETWORKS, &by).await.0.as_u16()
    }

    /// The eligibility `id` with these approvers in place of its own.
    async fn approved_by(&self, id: &str, approvers: Value) {
        let at = eligible_at(id);
        let mut stored: Value = serde_json::from_slice(&self.e.raw(&at).await.value).unwrap();
        stored["spec"]["approvers"] = approvers;
        self.e.put(&at, stored).await;
    }
}

/// An approver whom the eligibility names approves, themself or by a group, and needs no role for it. Nobody
/// else does, an administrator and the operator's key neither, nor is told that there is such a request. What
/// it gives is a role binding of who asked, that names the request and says when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_named_approver_approves() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    assert_eq!(s.networks("ann").await, 403);
    let refused = s.approves("x", "none", 403).await;
    assert_eq!(refused["error"]["status"], "PERMISSION_DENIED");
    for who in ["x", "ada", "ann"] {
        for how in ["approve", "deny"] {
            let v = s.says(who, (&id, how), json!({}), 403).await;
            assert_eq!(v, refused, "{who} {how}");
        }
    }
    let uri = format!("{ALL}/{id}:approve");
    let (status, _, _) = s.e.call(Roles::default(), "POST", &uri, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    assert_eq!(s.networks("bob").await, 403);
    let given = s.approves("bob", &id, 200).await;
    assert_eq!(given["state"], "active");
    let approved = &given["approved"];
    assert_eq!(approved["who"], person("bob"));
    assert_eq!(approved["role"], "viewer");
    assert_eq!(approved["seconds"], 3600);
    let (from, until) = (
        time_of(text(approved, "/time")),
        time_of(text(approved, "/until")),
    );
    assert_eq!(until - from, Duration::HOUR);
    assert_eq!(s.networks("ann").await, 200);
    assert_eq!(s.networks("bob").await, 403);

    let made = s.approved_at(ON_ORG).await;
    assert_eq!(made.len(), 1);
    assert_eq!(made[0]["metadata"]["uid"], approved["binding"]);
    assert_eq!(made[0]["metadata"]["request"], json!(id));
    assert_eq!(made[0]["metadata"]["create_time"], approved["time"]);
    assert!(text(&made[0], "/metadata/created_by").contains("bob"));
    assert_eq!(made[0]["spec"]["principal"], person("ann"));
    let formula = format!("request.time < timestamp('{}')", text(approved, "/until"));
    assert_eq!(made[0]["spec"]["condition"]["formula"], json!(formula));

    s.approved_by(
        &by,
        json!([{"kind": "group", "provider": "idp", "provider_uid": IDP, "id": "dev"}]),
    )
    .await;
    let id = s.requested("ann", &by).await;
    s.approves("dora", &id, 200).await;
    t.s.end().await;
}

/// Nobody answers their own request, though a group of theirs approves by the eligibility: another of it
/// does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_approves_their_own_request() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&org(), "viewer", named("group", "dev")).await;
    let dev = json!([{"kind": "group", "provider": "idp", "provider_uid": IDP, "id": "dev"}]);
    s.approved_by(&by, dev).await;
    let id = s.requested("ann", &by).await;
    for how in ["approve", "deny"] {
        let v = s.says("ann", (&id, how), json!({}), 403).await;
        assert!(text(&v, "/error/message").contains("themself"), "{v}");
    }
    assert_eq!(s.networks("ann").await, 403);
    s.approves("dora", &id, 200).await;
    // The person alone: `dora` could have asked too, and has nothing.
    assert_eq!(s.networks("ann").await, 200);
    assert_eq!(s.networks("dora").await, 403);
    assert_eq!(
        s.approved_at(ON_ORG).await[0]["spec"]["principal"],
        person("ann")
    );
    t.s.end().await;
}

/// What is approved is what was asked or less: a shorter time, a project in the place. More, another place
/// or another role is refused and gives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_never_gives_more() {
    let t = Timed::new().await;
    let s = &t.s;
    testing::write_project(&s.e.store, "beta", "web").await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    let at = |org: &str, project: &str| json!({"node": {"kind": "project", "org": org, "project": project}});
    for (body, status) in [
        (json!({"seconds": 3601}), 400),
        (json!({"seconds": 299}), 400),
        (json!({"role": "admin"}), 400),
        (at("beta", "web"), 400),
        (at("acme", "none"), 404),
    ] {
        s.says("bob", (&id, "approve"), body, status).await;
    }
    assert_eq!(s.stored_request(&id).await["approved"], json!(null));
    let mut less = at("acme", "web");
    less["seconds"] = json!(300);
    let given = s.says("bob", (&id, "approve"), less, 200).await;
    assert_eq!(given["asked"]["node"], json!(node(&org())));
    assert_eq!(given["approved"]["node"], json!(node(&web())));
    assert_eq!(given["approved"]["seconds"], 300);
    assert_eq!(s.networks("ann").await, 200);
    assert_eq!(s.approved_at(ON_ORG).await.len(), 0);
    assert_eq!(s.approved_at(ON_WEB).await.len(), 1);

    // Of a project, no other and not the organization.
    let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    let wider = json!({"node": node(&org())});
    s.says("bob", (&id, "approve"), wider, 400).await;
    t.s.end().await;
}

/// Of two approvers at once one approves, and the other is told that it was. A request that was denied, or
/// that nobody answered in time, is not approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_approvals_make_one() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let two = ["bob", "carl"].map(person);
    s.approved_by(&by, json!(two)).await;
    let id = s.requested("ann", &by).await;
    let uri = format!("{ALL}/{id}:approve");
    let (bob, carl) = (s.signed("bob").await, s.signed("carl").await);
    let (first, second) = tokio::join!(
        s.send(request("POST", &uri, &bob, json!({}))),
        s.send(request("POST", &uri, &carl, json!({}))),
    );
    let mut told = [first.0.as_u16(), second.0.as_u16()];
    told.sort_unstable();
    assert_eq!(told, [200, 400], "{} {}", first.2, second.2);
    assert_eq!(s.approved_at(ON_ORG).await.len(), 1);

    let denied = s.requested("ann", &by).await;
    let v = s.says("bob", (&denied, "deny"), json!({}), 200).await;
    assert_eq!(v["ended"]["cause"], "denied");
    assert_eq!(v["ended"]["who"], person("bob"));
    s.approves("carl", &denied, 400).await;

    let late = s.requested("ann", &by).await;
    let mut stored = s.stored_request(&late).await;
    stored["request_time"] = json!("2026-01-01T00:00:00Z");
    stored["answer_by"] = json!("2026-01-02T00:00:00Z");
    s.e.put(&stored_at(&late), stored).await;
    s.approves("carl", &late, 400).await;
    assert_eq!(s.approved_at(ON_ORG).await.len(), 1);
    t.s.end().await;
}

/// The role is for the object that was there when it was asked for, and by the role that it was then: one
/// that is gone, or made again with its name, is not approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_gone_before_the_approval_is_not_approved() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    // Both are of a project that was there before this one.
    let mut stored = s.stored_request(&id).await;
    stored["asked"]["node_uid"] = json!(Uuid::from_u128(75));
    s.e.put(&stored_at(&id), stored).await;
    let mut stored: Value =
        serde_json::from_slice(&s.e.raw(&eligible_at(&by)).await.value).unwrap();
    stored["node_uid"] = json!(Uuid::from_u128(75));
    s.e.put(&eligible_at(&by), stored).await;
    let v = s.approves("bob", &id, 400).await;
    assert!(
        text(&v, "/error/message").contains("another has its name"),
        "{v}"
    );

    s.e.role("reader", 41, &["network.networks.list"]).await;
    let body = json!({"node": node(&org()), "spec": {
        "role": "reader", "role_owner": "organization", "principal": named("user", "ann"),
        "max_seconds": 3600, "approvers": [named("user", "bob")],
    }});
    let made = s.e.done("POST", ELIGIBLE, body).await;
    let id = s.requested("ann", text(&made, "/metadata/uid")).await;
    s.e.role("reader", 42, &["network.networks.list"]).await;
    let v = s.approves("bob", &id, 400).await;
    assert!(text(&v, "/error/message").contains("role_replaced"), "{v}");
    assert_eq!(s.approved_at(ON_ORG).await.len(), 0);
    t.s.end().await;
}

/// The role is there until the end that the approval says, and not from then on; its request then says that
/// it expired, though nobody wrote it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_role_ends_at_its_time() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    s.approves("bob", &id, 200).await;
    t.later.store(3500, Ordering::SeqCst);
    assert_eq!(s.networks("ann").await, 200);
    t.later.store(3600, Ordering::SeqCst);
    assert_eq!(s.networks("ann").await, 403);

    let mut stored = s.stored_request(&id).await;
    for (at, to) in [
        ("/request_time", "2026-01-01T00:00:00Z"),
        ("/answer_by", "2026-01-02T00:00:00Z"),
        ("/approved/time", "2026-01-01T01:00:00Z"),
        ("/approved/until", "2026-01-01T02:00:00Z"),
    ] {
        *stored.pointer_mut(at).unwrap() = json!(to);
    }
    s.e.put(&stored_at(&id), stored).await;
    let ann = s.signed("ann").await;
    let over = s.looks(&ann, &of(&id), 200).await;
    assert_eq!(over["state"], "ended");
    let ended = json!({"cause": "expired", "time": "2026-01-01T02:00:00Z"});
    assert_eq!(over["ended"], ended);
    s.says("ann", (&id, "revoke"), json!({}), 400).await;
    t.s.end().await;
}

/// What was approved ends before its time by a revoke, of who asked, an approver or who has the permission,
/// or by the removal of its role binding: both take the role binding away and the request says which. One
/// that is pending is cancelled and not revoked, and the other way round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_removed_marks_its_request() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    for (on, uri) in [(org(), ON_ORG), (web(), ON_WEB)] {
        let by = s.eligible(&on, "viewer", named("user", "ann")).await;
        for who in ["ann", "bob", "ada"] {
            let id = s.requested("ann", &by).await;
            s.says("ada", (&id, "revoke"), json!({}), 400).await;
            s.approves("bob", &id, 200).await;
            s.says(who, (&id, "cancel"), json!({}), 400).await;
            s.says("x", (&id, "revoke"), json!({}), 403).await;
            assert_eq!(s.networks("ann").await, 200);
            let ended = s.says(who, (&id, "revoke"), json!({}), 200).await;
            assert_eq!(ended["ended"]["cause"], "ended");
            assert_eq!(ended["ended"]["who"], person(who));
            assert_eq!(s.networks("ann").await, 403);
            assert_eq!(s.approved_at(uri).await.len(), 0);
        }
        for is_there in [true, false] {
            let id = s.requested("ann", &by).await;
            let given = s.approves("bob", &id, 200).await;
            if !is_there {
                s.e.put(&stored_at(&id), json!({"v": 7})).await;
            }
            let binding = format!("{uri}/{}", text(&given, "/approved/binding"));
            let ada = s.signed("ada").await;
            s.has(&ada, ("DELETE", &binding), json!({}), 200).await;
            assert_eq!(s.networks("ann").await, 403);
            if is_there {
                let over = s.looks(&ada, &of(&id), 200).await;
                assert_eq!(over["ended"]["cause"], "binding_removed");
                assert_eq!(over["ended"]["who"], person("ada"));
            }
        }
    }
    t.s.end().await;
}

/// While the organization is suspended nothing is approved, and a request is still denied, and what was approved
/// revoked, though not by the delete of its role binding. A suspension of the project alone refuses an approval there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_approved_under_a_suspension() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let ids = [
        s.requested("ann", &by).await,
        s.requested("ann", &by).await,
        s.requested("ann", &by).await,
    ];
    let given = s.approves("bob", &ids[0], 200).await;
    s.e.grant(&org(), "admin", "ada").await;
    let suspension = s.e.suspension_to(&org(), "changes").await;
    let refused = s.approves("bob", &ids[1], 403).await;
    assert_eq!(*reason(&refused), "SUSPENDED");
    // By the gate, before the body is read.
    let bad = json!({"seconds": 1});
    let refused = s.says("bob", (&ids[1], "approve"), bad, 403).await;
    assert_eq!(*reason(&refused), "SUSPENDED");
    s.says("bob", (&ids[1], "deny"), json!({}), 200).await;
    // The role binding is removed by the revoke alone: its own delete is a change of roles as any other.
    let binding = format!("{ON_ORG}/{}", text(&given, "/approved/binding"));
    let ada = s.signed("ada").await;
    let refused = s.has(&ada, ("DELETE", &binding), json!({}), 403).await;
    assert_eq!(*reason(&refused), "SUSPENDED");
    assert_eq!(s.approved_at(ON_ORG).await.len(), 1);
    s.says("ann", (&ids[0], "revoke"), json!({}), 200).await;
    assert_eq!(s.networks("ann").await, 403);
    s.e.resume(&suspension).await;
    s.e.suspension_to(&web(), "changes").await;
    let there = json!({"node": node(&web())});
    let refused = s.says("bob", (&ids[2], "approve"), there, 403).await;
    assert_eq!(*reason(&refused), "SUSPENDED");
    s.approves("bob", &ids[2], 200).await;
    t.s.end().await;
}

/// A suspension made after the gate let the approval in, of the organization or of the project that it is for,
/// refuses it all the same; so does the delete of the eligibility. Nothing is given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_racing_a_suspension_gives_nothing() {
    for suspended in [Some(org()), Some(web()), None] {
        let t = Timed::new().await;
        let s = &t.s;
        let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
        let id = s.requested("ann", &by).await;
        let bob = s.signed("bob").await;
        let one = format!("{ELIGIBLE}/{by}");
        let asks_for = match &suspended {
            Some(of) => crate::tenancy::delete::suspension_key(of).unwrap(),
            None => at(&eligible_at(&by)),
        };
        let (reached, go) = s.e.store.pause_after_next_get(asks_for);
        let overtaken = async {
            reached.await.unwrap();
            match &suspended {
                Some(of) => {
                    s.e.suspension_to(of, "changes").await;
                }
                None => {
                    s.e.done("DELETE", &one, json!({})).await;
                }
            }
            drop(go);
        };
        let req = request("POST", &format!("{ALL}/{id}:approve"), &bob, json!({}));
        let ((status, _, v), ()) = tokio::join!(s.send(req), overtaken);
        assert_eq!(status, 403, "{suspended:?}: {v}");
        if suspended.is_some() {
            assert_eq!(*reason(&v), "SUSPENDED", "{v}");
        }
        assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
        assert_eq!(s.stored_request(&id).await["approved"], json!(null));
        t.s.end().await;
    }
}

/// An approver whose provider is disabled cannot come in, so approves nothing; and nothing is approved for
/// somebody whose own is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approver_whose_provider_is_off_does_not_count() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    let bob = s.signed("bob").await;
    s.change(|record| record["spec"]["disabled"] = json!(true))
        .await;
    let uri = format!("{ALL}/{id}:approve");
    s.has(&bob, ("POST", &uri), json!({}), 401).await;
    assert_eq!(s.approved_at(ON_ORG).await.len(), 0);

    // Who asked signed in with another provider than the approver, and that one is off.
    s.change(|record| record["spec"]["disabled"] = json!(false))
        .await;
    let providers = "/v1/orgs/acme/identityProviders";
    let make = json!({"spec": {"issuer": "https://corp.example", "audiences": ["torngat"]}});
    let new = format!("{providers}?identity_provider_id=corp");
    // No identity provider is recorded before it opens.
    testing::open_super_admin(&s.e.store, "acme").await;
    let corp = s.e.done("POST", &new, make).await;
    let who = json!({"kind": "user", "provider": "corp", "id": "ann"});
    let by = s.eligible(&org(), "viewer", who).await;
    let mut stored = s.stored_request(&id).await;
    stored["eligibility"] = json!(by);
    stored["asker"]["provider"] = json!("corp");
    stored["asker"]["provider_uid"] = corp["metadata"]["uid"].clone();
    for (is_off, status) in [(false, 200), (true, 400)] {
        let id = Uuid::now_v7().to_string();
        stored["uid"] = json!(id);
        s.e.put(&stored_at(&id), stored.clone()).await;
        if is_off {
            let uri = format!("{providers}/corp:disable");
            s.e.done("POST", &uri, json!({})).await;
        }
        let v = s.approves("bob", &id, status).await;
        if is_off {
            let said = text(&v, "/error/message");
            assert!(said.contains("provider_disabled"), "{said}");
        } else {
            s.says("bob", (&id, "revoke"), json!({}), 200).await;
        }
        assert_eq!(s.approved_at(ON_ORG).await.len(), 0);
    }
    t.s.end().await;
}

/// The role bindings of approvals that ran out go as others are approved, four at a time, so they never fill
/// the place; one that is a customer's own stays, whatever its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_bindings_that_ran_out_go() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    let given = s.approves("bob", &id, 200).await;
    let binding = text(&given, "/approved/binding").to_owned();
    let stored = s.e.raw(&format!("iam/orgs/acme/bindings/{binding}")).await;
    let mut late: Value = serde_json::from_slice(&stored.value).unwrap();
    late["create_time"] = json!("2026-01-01T01:00:00Z");
    late["condition"]["formula"]["text"] =
        json!("request.time < timestamp('2026-01-01T02:00:00Z')");
    let mut own = late.clone();
    own["origin"] = json!("direct");
    own.as_object_mut().unwrap().remove("request");
    for n in 1..=u128::from(31_u8) {
        let one = if n == 1 { &mut own } else { &mut late };
        let uid = Uuid::from_u128(n);
        one["uid"] = json!(uid);
        s.e.put(&format!("iam/orgs/acme/bindings/{uid}"), one.clone())
            .await;
    }
    let there = uid(&s.e.store, &web()).await;
    // As many as a place can have.
    assert_eq!(s.approved_at(ON_ORG).await.len(), 31);
    let id = s.requested("ann", &by).await;
    s.approves("bob", &id, 200).await;
    assert_eq!(s.approved_at(ON_ORG).await.len(), 28);
    let first = format!("{ON_ORG}/{}", Uuid::from_u128(1));
    s.e.done("GET", &first, json!(null)).await;

    // Those of the customer's own count too, and none of them is removed for an approval.
    for n in 101..=132_u128 {
        let uid = Uuid::from_u128(n);
        own["uid"] = json!(uid);
        let on_web = format!("iam/orgs/acme/projects/web/bindings/{uid}");
        own["node"] = json!(node(&web()));
        own["node_uid"] = json!(there);
        s.e.put(&on_web, own.clone()).await;
    }
    let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    let v = s.approves("bob", &id, 400).await;
    let said = text(&v, "/error/message");
    let why = "there are 32 role bindings with a condition on orgs/acme/projects/web";
    assert!(said.contains(why), "{said}");
    assert_eq!(s.stored_request(&id).await["approved"], json!(null));
    let one = format!("{ON_WEB}/{}", Uuid::from_u128(101));
    s.e.done("DELETE", &one, json!({})).await;
    s.approves("bob", &id, 200).await;
    t.s.end().await;
}

/// What an approval gives on a project, what it clears there and what ends it are each one write with the
/// state key of the project, which every decision there rests on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_role_moves_the_state_of_its_place() {
    let t = Timed::new().await;
    let s = &t.s;
    let state = crate::tenancy::state_key(&web()).unwrap();
    let state_at = || async { s.e.store.get(&state).await.unwrap().unwrap().revision };
    let at = |id: &str| format!("iam/orgs/acme/projects/web/bindings/{id}");
    let by = s.eligible(&web(), "viewer", named("user", "ann")).await;

    let first = s.requested("ann", &by).await;
    let given = s.approves("bob", &first, 200).await;
    let made = s.e.raw(&at(text(&given, "/approved/binding"))).await;
    assert_eq!(state_at().await, made.revision);
    s.says("ann", (&first, "revoke"), json!({}), 200).await;
    let revoked = state_at().await;
    assert!(revoked > made.revision);
    assert_eq!(s.approved_at(ON_WEB).await, [] as [Value; 0]);

    let mut late: Value = serde_json::from_slice(&made.value).unwrap();
    late["create_time"] = json!("2026-01-01T01:00:00Z");
    late["condition"]["formula"]["text"] =
        json!("request.time < timestamp('2026-01-01T02:00:00Z')");
    late["uid"] = json!(Uuid::from_u128(1));
    s.e.put(&at(&Uuid::from_u128(1).to_string()), late).await;
    assert_eq!(state_at().await, revoked);
    let second = s.requested("ann", &by).await;
    let given = s.approves("bob", &second, 200).await;
    let made = s.e.raw(&at(text(&given, "/approved/binding"))).await;
    assert_eq!(state_at().await, made.revision);
    assert_eq!(s.approved_at(ON_WEB).await.len(), 1);
    t.s.end().await;
}

/// The approval reads the eligibility again: a request that says another role, person, place or time than it
/// allows gives nothing, whoever stored it, and can be denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_its_eligibility_does_not_allow_is_not_approved() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    let stored = s.stored_request(&id).await;
    for (at, to) in [
        ("/asked/role", json!("admin")),
        ("/asked/seconds", json!(7200)),
        ("/asked/node_uid", json!(Uuid::from_u128(5))),
        ("/asked/node/project", json!("db")),
        ("/asker/id", json!("zoe")),
        ("/asker/provider_uid", json!(Uuid::from_u128(5))),
    ] {
        let mut other = stored.clone();
        *other.pointer_mut(at).unwrap() = to;
        s.e.put(&stored_at(&id), other).await;
        let v = s.approves("bob", &id, 400).await;
        let said = text(&v, "/error/message");
        assert!(
            said.contains("not what its eligibility allows"),
            "{at}: {said}"
        );
    }
    assert_eq!(s.approved_at(ON_WEB).await, [] as [Value; 0]);
    s.e.put(&stored_at(&id), stored).await;
    s.approves("bob", &id, 200).await;
    t.s.end().await;
}

/// An approval and a cancel at once: one of them counts and the other is told why not. There is a role binding
/// exactly when it was approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_and_a_cancel_at_once_make_one() {
    let t = Timed::new().await;
    let s = &t.s;
    let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let (ann, bob) = (s.signed("ann").await, s.signed("bob").await);
    for _ in 0..4 {
        let id = s.requested("ann", &by).await;
        let approve = format!("{ALL}/{id}:approve");
        let (approved, cancelled) = tokio::join!(
            s.send(request("POST", &approve, &bob, json!({}))),
            s.send(request("POST", &cancel_of(&id), &ann, json!({}))),
        );
        let told = (approved.0.as_u16(), cancelled.0.as_u16());
        let is_approved = told == (200, 400);
        assert!(
            is_approved || told == (400, 200),
            "{approved:?} {cancelled:?}"
        );
        assert_eq!(s.approved_at(ON_WEB).await.len(), usize::from(is_approved));
        if is_approved {
            s.says("ann", (&id, "revoke"), json!({}), 200).await;
        }
    }
    t.s.end().await;
}

/// A request to give `role` to `who`.
fn to(role: &str, who: Value) -> Value {
    json!({"spec": {"role": role, "principal": who}})
}

/// A request for an eligibility on `acme` for `role`.
fn eligibility(role: &str, who: Value, approver: Value) -> Value {
    json!({"node": node(&org()), "spec": {
        "role": role, "principal": who, "max_seconds": 300, "approvers": [approver],
    }})
}

const NEW_ROLE: &str = "/v1/orgs/acme/roles?role_id=reads";

impl SignedIn {
    /// Makes the folders `a` and `b`, with the project `web` in `a`.
    async fn has_web_in_a(&self) {
        for of in ["a", "b"] {
            let new = format!("/v1/orgs/acme/folders?folder_id={of}");
            self.e.done("POST", &new, json!({"spec": {}})).await;
        }
        self.e.done("POST", MOVE_WEB, json!({"parent": "a"})).await;
    }

    /// Gives `ann` the role `admin` of `acme` for an hour, by an approval.
    pub(super) async fn admin_for_an_hour(&self) {
        let by = self.eligible(&org(), "admin", named("user", "ann")).await;
        let id = self.requested("ann", &by).await;
        self.approves("bob", &id, 200).await;
    }
}

/// Q838: whoever has `admin` for a time gives roles to others as an administrator does, on the organization
/// and in a project, by an eligibility and by a new role too. What they gave stays when their time is over;
/// then they give nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_temporary_admin_gave_outlasts_them() {
    let t = Timed::new().await;
    let s = &t.s;
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    let [zoe, bob] = ["zoe", "bob"].map(|id| named("user", id));
    let group = named("group", "ops");
    let own = json!({"permissions": super::custom::READS});
    let mut of_own = to("reads", zoe.clone());
    of_own["spec"]["role_owner"] = json!("organization");
    for (uri, body) in [
        (ON_ORG, to("viewer", zoe.clone())),
        (ON_ORG, to("admin", group.clone())),
        (ON_WEB, to("editor", zoe.clone())),
        (ELIGIBLE, eligibility("admin", zoe, bob.clone())),
        (ELIGIBLE, eligibility("viewer", group, bob)),
        (NEW_ROLE, own),
        (ON_ORG, of_own),
    ] {
        s.has(&ann, ("POST", uri), body, 200).await;
    }
    assert_eq!(s.networks("zoe").await, 200);
    t.later.store(3600, Ordering::SeqCst);
    let late = to("viewer", named("user", "bob"));
    s.has(&ann, ("POST", ON_ORG), late, 403).await;
    assert_eq!(s.networks("zoe").await, 200);
    assert_eq!(s.networks("ann").await, 403);
    t.s.end().await;
}

/// Q838: they give nothing to themself: not by their name nor by a group of theirs, not as who may ask nor as
/// who approves, on the organization or in a project, and they widen no role that is there. Who holds the
/// role for good too, but may give only for a time, is no better.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_holder_names_themself_nowhere() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "viewer", "ann").await;
    s.e.role("there", 43, &["network.networks.list"]).await;
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    let (me, mine) = (named("user", "ann"), named("group", "dev"));
    let zoe = named("user", "zoe");
    let before = s.e.done("GET", ON_ORG, json!(null)).await;
    let mut asked = Vec::new();
    for who in [me, mine] {
        for role in ["viewer", "admin"] {
            asked.extend([
                (ON_ORG, to(role, who.clone())),
                (ON_WEB, to(role, who.clone())),
                (ELIGIBLE, eligibility(role, who.clone(), zoe.clone())),
                (ELIGIBLE, eligibility(role, zoe.clone(), who.clone())),
            ]);
        }
    }
    for (uri, body) in asked {
        let v = s.has(&ann, ("POST", uri), body.clone(), 403).await;
        let said = text(&v, "/error/message");
        assert!(said.contains("only for a time"), "{uri} {body}: {said}");
    }
    let there = "/v1/orgs/acme/roles/there";
    let more = json!({"permissions": super::custom::READS});
    let v = s.has(&ann, ("PATCH", there), more, 403).await;
    let said = text(&v, "/error/message");
    assert!(said.contains("Make a new role"), "{said}");
    // What adds nothing gives nothing.
    let title = json!({"title": "Reads", "permissions": ["network.networks.list"]});
    s.has(&ann, ("PATCH", there), title, 200).await;
    let after = s.e.done("GET", ON_ORG, json!(null)).await;
    assert_eq!(after["items"], before["items"]);
    let all = s.e.done("GET", ELIGIBLE, json!(null)).await;
    assert_eq!(all["items"].as_array().unwrap().len(), 1);
    t.s.end().await;
}

/// An eligibility lets others give its role, so who may give roles only for a time names themself in none,
/// though they may make eligibilities for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_right_to_give_counts_for_an_eligibility() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "viewer", "ann").await;
    s.e.role("makes", 43, &["iam.eligibilities.create"]).await;
    s.e.give_own(ON_ORG, "makes", "ann").await;
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    let zoe = named("user", "zoe");
    let mine = eligibility("viewer", named("user", "ann"), zoe.clone());
    let v = s.has(&ann, ("POST", ELIGIBLE), mine, 403).await;
    let said = text(&v, "/error/message");
    assert!(
        said.contains("iam.roleBindings.create on orgs/acme only for a time"),
        "{said}"
    );
    let theirs = eligibility("viewer", zoe, named("user", "bob"));
    s.has(&ann, ("POST", ELIGIBLE), theirs, 200).await;
    t.s.end().await;
}

/// Who may give roles for good gives what an approval gave them until its end: the end is asked for what is
/// given too, not only for the permission by which they give.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_approval_gave_is_given_until_its_end() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.role("gives", 43, &["iam.roleBindings.create"]).await;
    s.e.give_own(ON_ORG, "gives", "ann").await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    s.approves("bob", &id, 200).await;
    let ann = s.signed("ann").await;
    let theirs = |who| to("viewer", named("user", who));
    s.has(&ann, ("POST", ON_ORG), theirs("zoe"), 200).await;
    t.later.store(3600, Ordering::SeqCst);
    s.has(&ann, ("POST", ON_ORG), theirs("cid"), 403).await;
    assert_eq!(s.networks("zoe").await, 200);
    t.s.end().await;
}

/// Q837, Q851: whoever is `admin` for a time takes away every other `admin`, the last too once the
/// organization's super admin opens. When their time is over, that account alone is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_admin_removes_the_last_admin() {
    let t = Timed::new().await;
    let s = &t.s;
    let key = s.e.grant(&org(), "admin", "ada").await;
    let ada = format!("{ON_ORG}/{}", key.rsplit('/').next().unwrap());
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    // The one that an approval gave does not count as another.
    let v = s.has(&ann, ("DELETE", &ada), json!(null), 409).await;
    assert_eq!(text(&v, "/error/status"), "WOULD_LOCK_OUT");
    s.an_super_admin("acme").await;
    s.has(&ann, ("DELETE", &ada), json!(null), 200).await;
    s.has(&ann, ("GET", ON_ORG), json!(null), 200).await;
    t.later.store(3600, Ordering::SeqCst);
    s.has(&ann, ("GET", ON_ORG), json!(null), 403).await;
    t.s.end().await;
}

/// Q852: a deny rule of the organization's own keeps keys and trusts of service accounts from whoever has
/// `admin` for a time, aimed at everybody but named people, at a person or at a group. It stops a mistake
/// only: they are `admin`, and delete the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_keeps_keys_from_a_temporary_admin_until_they_delete_it() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.new_account("app").await;
    s.e.grant(&org(), "admin", "ada").await;
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    // Everybody else here is in `dev`, a group that one of the rules is about.
    let mut claims = SignedIn::claims("ada");
    claims["groups"] = json!(["leads"]);
    let ada = s.exchanged(&s.idp.token(&claims)).await;
    let keys = "/v1/orgs/acme/serviceAccounts/app/keys";
    let trust = "/v1/orgs/acme/serviceAccounts/app/trusts/partner/prog";
    let rules = "/v1/orgs/acme/denyRules";
    let outlast = ["iam.serviceAccountKeys.create", "iam.serviceAccounts.trust"];
    let (me, dev) = (named("user", "ann"), named("group", "dev"));
    let all = json!({"kind": "all"});
    for (n, about, except) in [
        (1, all, json!([named("user", "ada")])),
        (2, me, json!([])),
        (3, dev, json!([])),
    ] {
        let spec = json!({"principals": [about], "except": except, "permissions": outlast});
        let rule = json!({"node": node(&org()), "spec": spec});
        let make = format!("{rules}?deny_rule_id=lasting");
        s.has(&ada, ("POST", &make), rule, 200).await;
        let made = key(&format!("k{n}"), n);
        let reference = json!({"external_id": "0".repeat(32)});
        for (method, uri, body) in [("POST", keys, made.clone()), ("PUT", trust, reference)] {
            let v = s.has(&ann, (method, uri), body, 403).await;
            let by = &v["error"]["details"][0]["decided_by"];
            assert_eq!(by, &json!(["orgs/acme/denyRules/lasting"]), "{v}");
        }
        // Nor do they give a role that has these permissions, to an account or to anybody.
        let theirs = to("admin", named("user", "zoe"));
        s.has(&ann, ("POST", ON_ORG), theirs, 403).await;
        let hers = key("of-ada", 9);
        s.has(&ada, ("POST", keys), hers, 200).await;
        let one = format!("{keys}/of-ada");
        s.has(&ada, ("DELETE", &one), json!(null), 200).await;

        let rule = format!("{rules}/lasting");
        s.has(&ann, ("DELETE", &rule), json!(null), 200).await;
        s.has(&ann, ("POST", keys), made, 200).await;
        let one = format!("{keys}/k{n}");
        s.has(&ada, ("DELETE", &one), json!(null), 200).await;
    }
    t.s.end().await;
}

/// Of a session that does not state its groups, any group of its provider may be theirs: they name users, or
/// sign in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_admin_without_stated_groups_names_no_group() {
    let t = Timed::new().await;
    let s = &t.s;
    s.admin_for_an_hour().await;
    let mut claims = SignedIn::claims("ann");
    claims.as_object_mut().unwrap().remove("groups");
    let silent = s.exchanged(&s.idp.token(&claims)).await;
    let group = to("viewer", named("group", "ops"));
    let v = s.has(&silent, ("POST", ON_ORG), group.clone(), 403).await;
    let said = text(&v, "/error/message");
    assert!(said.contains("Sign in again"), "{said}");
    let zoe = to("viewer", named("user", "zoe"));
    s.has(&silent, ("POST", ON_ORG), zoe, 200).await;
    let ann = s.signed("ann").await;
    s.has(&ann, ("POST", ON_ORG), group, 200).await;
    t.s.end().await;
}

/// Who is `admin` for good loses nothing by an approval beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lasting_admin_with_an_approval_names_themself() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ann").await;
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    let mine = to("viewer", named("user", "ann"));
    s.has(&ann, ("POST", ON_ORG), mine, 200).await;
    t.s.end().await;
}

/// A move gives roles to whoever has one where something goes, so who has `admin` for a time moves nothing to
/// where they have a role for good, and keeps no access by it: they need a role that does not end on each of the
/// three places. The refusal says on which, but not where a project is that they may not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_admin_moves_nothing() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_web_in_a().await;
    let of_web = node(&web());
    let (web, folder_a) = (MOVE_WEB, MOVE_A);
    let [on_a, on_b] = ["a", "b"].map(|of| format!("/v1/orgs/acme/folders/{of}/roleBindings"));
    let lasting = async |on: &str| {
        let me = to("admin", named("user", "ann"));
        s.e.done("POST", on, me).await;
    };
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    let refused = async |uri: &str, parent: Option<&str>, lacks: &str| {
        let body = json!({ "parent": parent });
        let v = s.has(&ann, ("POST", uri), body, 403).await;
        let said = text(&v, "/error/message");
        let want = format!("{lacks} only for a time");
        assert!(said.contains(&want), "{uri} {parent:?}: {said}");
        assert!(said.contains("a role that does not end"), "{said}");
    };
    let projects = "tenancy.projects.move on";
    lasting(&on_b).await;
    refused(
        web,
        Some("b"),
        &format!("{projects} orgs/acme/projects/web"),
    )
    .await;
    lasting(ON_WEB).await;
    refused(web, Some("b"), &format!("{projects} orgs/acme/folders/a")).await;
    let rule = json!({"node": of_web, "spec": {
        "principals": [named("user", "ann")], "permissions": ["tenancy.projects.get"],
    }});
    let rules = "/v1/orgs/acme/denyRules";
    s.e.done("POST", &format!("{rules}?deny_rule_id=hidden"), rule)
        .await;
    let hidden = format!("{projects} the place of orgs/acme/projects/web");
    for to in [Some("b"), None] {
        refused(web, to, &hidden).await;
    }
    s.e.done("DELETE", &format!("{rules}/hidden"), json!(null))
        .await;
    lasting(&on_a).await;
    refused(web, None, &format!("{projects} orgs/acme")).await;
    refused(folder_a, Some("b"), "tenancy.folders.move on orgs/acme").await;
    // With one on all three, the approval beside them takes nothing away.
    s.has(&ann, ("POST", web), json!({"parent": "b"}), 200)
        .await;
    refused(web, None, &format!("{projects} orgs/acme")).await;
    lasting(ON_ORG).await;
    for (uri, parent) in [(web, None), (folder_a, Some("b"))] {
        s.has(&ann, ("POST", uri), json!({ "parent": parent }), 200)
            .await;
    }
    t.s.end().await;
}

/// Nor does who has it until a time by a condition of the customer's, also with an approval beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_with_an_end_of_the_customer_s_moves_nothing() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_web_in_a().await;
    let end = super::conditions::cond("request.time < timestamp('2999-01-01T00:00:00Z')");
    s.e.grant_under(&org(), "admin", "ann", end).await;
    let on_b = "/v1/orgs/acme/folders/b/roleBindings";
    s.e.done("POST", on_b, to("admin", named("user", "ann")))
        .await;
    let ann = s.signed("ann").await;
    s.has(&ann, ("POST", NEW_NETWORK), network(), 200).await;
    let refused = async || {
        for (uri, on) in [
            (MOVE_WEB, "tenancy.projects.move on orgs/acme/projects/web"),
            (MOVE_A, "tenancy.folders.move on orgs/acme/folders/a"),
        ] {
            let v = s.has(&ann, ("POST", uri), json!({"parent": "b"}), 403);
            let v = v.await;
            let said = text(&v, "/error/message");
            let want = format!("{on} only for a time or under a condition");
            assert!(said.contains(&want), "{uri}: {said}");
        }
    };
    refused().await;
    s.admin_for_an_hour().await;
    refused().await;
    t.s.end().await;
}

/// It is asked again at the write: who loses the lasting role on one of the three places meanwhile moves
/// nothing, though the approval still gives them the permission there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_rests_on_its_three_lasting_roles_until_its_write() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_web_in_a().await;
    s.admin_for_an_hour().await;
    let ann = s.signed("ann").await;
    let lasting = async |on: &str| {
        let me = to("admin", named("user", "ann"));
        let given = s.e.done("POST", on, me).await;
        format!("{on}/{}", text(&given, "/metadata/uid"))
    };
    let place = async || {
        let web = s.e.done("GET", "/v1/orgs/acme/projects/web", json!(null));
        text(&web.await, "/spec/parent").to_owned()
    };
    let tree = "tenancy/orgs/acme/tree";
    let asked = || request("POST", MOVE_WEB, &ann, json!({"parent": "b"}));
    let [on_a, on_b] = ["a", "b"].map(|of| format!("/v1/orgs/acme/folders/{of}/roleBindings"));
    let revoked = async |given: &str| drop(s.e.done("DELETE", given, json!(null)).await);
    let loses = async |given: &str, lost: &str| {
        let (status, v) = s.write(asked(), tree, async || revoked(given).await).await;
        let said = text(&v, "/error/message");
        let want = format!("tenancy.projects.move on {lost} only for a time");
        assert!(status == 403 && said.contains(&want), "{status} {said}");
        assert_eq!(place().await, "a");
    };
    let on_web = lasting(ON_WEB).await;
    let given_a = lasting(&on_a).await;
    loses(&lasting(&on_b).await, "orgs/acme/folders/b").await;
    lasting(&on_b).await;
    // Whom the write refuses is not told the name of where it is.
    loses(&given_a, "the place of orgs/acme/projects/web").await;
    // `web` is in `a`: without a role of its own it is lost with that one.
    let given_a = lasting(&on_a).await;
    revoked(&on_web).await;
    loses(&given_a, "orgs/acme/projects/web").await;
    lasting(&on_a).await;
    // A role of somebody else is another matter: decided again, and moved.
    let other = async || drop(s.e.grant(&web(), "viewer", "zoe").await);
    let (status, v) = s.write(asked(), tree, other).await;
    assert_eq!((status, place().await), (200, "b".to_owned()), "{v}");
    t.s.end().await;
}

/// What somebody has under a condition of the customer's they still give to nobody: only what an approval
/// gave is different. That is so of a role binding and of an eligibility, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_under_a_customer_s_condition_gives_to_nobody() {
    let t = Timed::new().await;
    let s = &t.s;
    let key = s.e.grant(&org(), "admin", "ann").await;
    let mut given: Value = serde_json::from_slice(&s.e.raw(&key).await.value).unwrap();
    given["condition"] = super::conditions::cond("yes");
    s.e.put(&key, given).await;
    let ann = s.signed("ann").await;
    s.has(&ann, ("POST", NEW_NETWORK), network(), 200).await;
    s.eligible(&org(), "viewer", named("user", "eve")).await;
    let all = async |uri: &str| s.e.done("GET", uri, json!(null)).await["items"].clone();
    let stored = async || [all(ON_ORG).await, all(ELIGIBLE).await];
    let before = stored().await;
    assert_eq!(before[0].as_array().unwrap().len(), 1);
    assert_eq!(before[1].as_array().unwrap().len(), 1);
    for who in ["ann", "zoe"] {
        let v = to("viewer", named("user", who));
        let v = s.has(&ann, ("POST", ON_ORG), v, 403).await;
        let said = text(&v, "/error/message");
        assert!(said.contains("given only by who holds all of it"), "{said}");
        let v = eligibility("viewer", named("user", who), named("user", "bob"));
        let v = s.has(&ann, ("POST", ELIGIBLE), v, 403).await;
        let said = text(&v, "/error/message");
        assert!(said.contains("given only by who holds all of it"), "{said}");
    }
    assert_eq!(stored().await, before);
    t.s.end().await;
}

/// A request that was approved and cannot be read any more leaves no role behind: the cancel that removes it
/// finds its role binding and takes it away too, for who may revoke. A revoke says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_cannot_be_read_leaves_no_role() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    s.e.role("ends", 43, &["iam.accessRequests.cancel"]).await;
    s.e.give_own(ON_ORG, "ends", "cid").await;
    for (on, uri) in [(org(), ON_ORG), (web(), ON_WEB)] {
        let by = s.eligible(&on, "viewer", named("user", "ann")).await;
        let id = s.requested("ann", &by).await;
        s.approves("bob", &id, 200).await;
        s.e.put(&stored_at(&id), json!({"v": 7})).await;
        assert_eq!(s.networks("ann").await, 200);
        let v = s.says("ada", (&id, "revoke"), json!({}), 400).await;
        let said = text(&v, "/error/message");
        assert!(said.contains("ends the role that it gave"), "{said}");
        // Who may cancel and not revoke ends no role by it.
        s.says("cid", (&id, "cancel"), json!({}), 403).await;
        assert_eq!(s.networks("ann").await, 200);
        let suspension = s.e.suspension_to(&org(), "changes").await;
        s.says("ada", (&id, "cancel"), json!({}), 200).await;
        s.e.resume(&suspension).await;
        assert_eq!(s.networks("ann").await, 403);
        assert_eq!(s.approved_at(uri).await.len(), 0);
        assert_eq!(s.stored_requests().await.len(), 0);
    }
    t.s.end().await;
}
