//! Local users of the organization (#557) as who asks for a role for a time and who approves it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use torngat_accounts::{Group as LocalGroup, User as LocalUser};
use torngat_api::access::Actor;
use torngat_api::iam::Identity;

use super::super::super::local::{gives, group, local, named as user_of};
use super::super::super::users::UsersUnread;
use super::*;
use crate::access_requests::own_users;

const NEW_ANN: &str = "/v1/orgs/acme/users?user_id=ann";
const ANN: &str = "/v1/orgs/acme/users/ann";

/// `user` as a record has them.
fn recorded(s: &SignedIn, user: &LocalUser) -> Value {
    let mut who = local(None, user.uid());
    who["provider_uid"] = json!(s.e.acme);
    who
}

fn said(v: &Value) -> &str {
    text(v, "/error/message")
}

impl SignedIn {
    /// The id of an eligibility of `who` for `role` on `on`, which `by` approves: both local users.
    async fn eligible_local(
        &self,
        on: &Scope,
        role: &str,
        who: &LocalUser,
        by: &LocalUser,
    ) -> String {
        let mut asked = eligibility(role, local(None, who.uid()), local(None, by.uid()));
        asked["node"] = json!(node(on));
        let made = self.e.done("POST", ELIGIBLE, asked).await;
        text(&made, "/metadata/uid").to_owned()
    }

    /// The id of a new request by the eligibility `by`, by who has the session `who`.
    async fn wanted(&self, who: &str, by: &str) -> String {
        let made = self.wants(who, asked(by), 200).await;
        text(&made, "/uid").to_owned()
    }

    /// The answer to `how` on the request `id`, by who has the session `by`.
    async fn answers(&self, by: &str, id: &str, how: &str, status: u16) -> Value {
        let uri = format!("{ALL}/{id}:{how}");
        self.has(by, ("POST", &uri), json!({}), status).await
    }
}

/// A local user whom an eligibility names asks, and another whom it names approves; nobody else does. Whoever
/// asked never answers it themself, though the eligibility names them as approver too. The role ends at its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_users_ask_and_approve() {
    let t = Timed::new().await;
    let s = &t.s;
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let carl = s.local_user("carl").await;
    let by = s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let both = json!([recorded(s, &ann), recorded(s, &ben)]);
    s.approved_by(&by, both).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let as_carl = s.session_of(&carl).await;
    for other in [&as_ben, &as_carl] {
        s.wants(other, asked(&by), 403).await;
    }
    let made = s.wants(&as_ann, asked(&by), 200).await;
    assert_eq!(made["asker"], recorded(s, &ann));
    let id = text(&made, "/uid");
    for how in ["approve", "deny"] {
        s.answers(&as_carl, id, how, 403).await;
        s.answers(&as_ann, id, how, 403).await;
    }
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    let seen = s.looks(&as_ben, &of(id), 200).await;
    assert_eq!(seen["state"], "pending");
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 403);
    let given = s.answers(&as_ben, id, "approve", 200).await;
    assert_eq!(given["approved"]["who"], recorded(s, &ben));
    let made = s.approved_at(ON_WEB).await;
    assert_eq!(made[0]["spec"]["principal"], recorded(s, &ann));
    // It has a condition, its end: that it applies is not said.
    assert_eq!(made[0]["status"], json!({"user_name": "ann"}));
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 200);
    for other in [&as_ben, &as_carl] {
        assert_eq!(s.get(NETWORKS, other).await.0, 403);
    }
    t.later.store(3600, Ordering::SeqCst);
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 403);
    t.s.end().await;
}

/// A local user who has `admin` by an approval gives roles and eligibilities to others, and none that names
/// themself. So they put others into a group, and not themself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_user_with_admin_for_a_time_gives_themself_nothing() {
    let t = Timed::new().await;
    let s = &t.s;
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let by = s.eligible_local(&org(), "admin", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let id = s.wanted(&as_ann, &by).await;
    s.answers(&as_ben, &id, "approve", 200).await;
    let (me, other) = (local(None, ann.uid()), local(None, ben.uid()));
    for role in ["viewer", "admin"] {
        for (uri, body) in [
            (ON_ORG, gives(role, me.clone())),
            (ON_WEB, gives(role, me.clone())),
            (ELIGIBLE, eligibility(role, me.clone(), other.clone())),
            (ELIGIBLE, eligibility(role, other.clone(), me.clone())),
        ] {
            let v = s.has(&as_ann, ("POST", uri), body, 403).await;
            assert!(said(&v).contains("only for a time"), "{uri} {role}: {v}");
        }
    }
    let zoe = named("user", "zoe");
    for (uri, body) in [
        (ON_ORG, gives("viewer", other.clone())),
        (ELIGIBLE, eligibility("viewer", other.clone(), zoe.clone())),
        (ELIGIBLE, eligibility("viewer", zoe, other)),
    ] {
        s.has(&as_ann, ("POST", uri), body, 200).await;
    }
    let new = "/v1/orgs/acme/groups?group_id=ops";
    s.has(&as_ann, ("POST", new), json!({}), 200).await;
    let add = "/v1/orgs/acme/groups/ops:addMember";
    let v = s
        .has(&as_ann, ("POST", add), json!({"user": "ann"}), 403)
        .await;
    assert!(said(&v).contains("only for a time"), "{v}");
    assert!(s.user_at(ann.uid()).await.groups().is_empty());
    s.has(&as_ann, ("POST", add), json!({"user": "ben"}), 200)
        .await;
    t.s.end().await;
}

/// Who is in a group of local users asks as an eligibility for the group says, and who is in another approves. The
/// role is that one person's. Nothing is approved for one who was taken out of the group since they asked, whom it
/// would not let ask now; what was approved before stays to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_is_in_a_group_asks_and_approves_until_they_are_not() {
    let t = Timed::new().await;
    let s = &t.s;
    let (ops, leads) = (Uuid::now_v7(), Uuid::now_v7());
    for (uid, name) in [(ops, "ops"), (leads, "leads")] {
        let group = LocalGroup::new(s.e.acme, uid, name, "", "test", now()).unwrap();
        let key = format!("iam/orgs/acme/local/groups/{uid}");
        s.e.put_raw(&key, group.encode().unwrap()).await;
    }
    let is_in = async |name: &str, of: Uuid| {
        let user = s.local_user(name).await.added_to(of).unwrap().unwrap();
        s.stores(&user).await;
        user
    };
    let (ann, carl) = (is_in("ann", ops).await, is_in("carl", ops).await);
    let ben = is_in("ben", leads).await;
    let mut asks = eligibility("viewer", group(None, ops), group(None, leads));
    asks["node"] = json!(node(&web()));
    let by = s.e.done("POST", ELIGIBLE, asks).await;
    let by = text(&by, "/metadata/uid");
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let as_carl = s.session_of(&carl).await;
    s.wants(&as_ben, asked(by), 403).await;
    let first = s.wanted(&as_ann, by).await;
    s.answers(&as_carl, &first, "approve", 403).await;
    s.answers(&as_ben, &first, "approve", 200).await;
    let given = s.approved_at(ON_WEB).await;
    assert_eq!(given[0]["spec"]["principal"], recorded(s, &ann));
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 200);
    assert_eq!(s.get(NETWORKS, &as_carl).await.0, 403);

    let id = s.wanted(&as_carl, by).await;
    s.stores(&carl.removed_from(ops).unwrap()).await;
    let v = s.answers(&as_ben, &id, "approve", 400).await;
    assert!(said(&v).contains("no longer in the group"), "{v}");
    // Of one whose record cannot be read nothing says that they were taken out.
    let key = format!("iam/orgs/acme/local/users/{}", carl.uid());
    s.e.put_raw(&key, b"x".to_vec()).await;
    s.answers(&as_ben, &id, "approve", 503).await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 1);
    let back = carl.signed_out();
    s.stores(&back).await;
    s.answers(&as_ben, &id, "approve", 200).await;

    // What she was approved for is hers, and not the group's.
    let ann = ann.removed_from(ops).unwrap();
    s.stores(&ann).await;
    let as_ann = s.session_of(&ann).await;
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 200);
    s.wants(&as_ann, asked(by), 403).await;
    t.s.end().await;
}

/// Who is taken out of their group while an approval is made is out of it for that too: nothing is approved for who
/// asked, nor by who approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_from_a_group_during_an_approval_wins() {
    let mut t = Timed::new().await;
    let s = &mut t.s;
    let mut groups = Vec::new();
    for name in ["ops", "leads"] {
        let new = format!("/v1/orgs/acme/groups?group_id={name}");
        let made = s.e.done("POST", &new, json!({})).await;
        groups.push(text(&made, "/metadata/uid").parse::<Uuid>().unwrap());
    }
    let (ops, leads) = (groups[0], groups[1]);
    let mut asks = eligibility("viewer", group(None, ops), group(None, leads));
    asks["node"] = json!(node(&web()));
    let by = s.e.done("POST", ELIGIBLE, asks).await;
    let by = text(&by, "/metadata/uid");
    let seam = s.e.st.seam.clone();
    for (is_asker, status) in [(true, 400), (false, 401)] {
        let ann = s.local_user("ann").await.added_to(ops).unwrap().unwrap();
        let ben = s.local_user("ben").await.added_to(leads).unwrap().unwrap();
        s.stores(&ann).await;
        s.stores(&ben).await;
        let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
        let id = s.wanted(&as_ann, by).await;
        let after = match is_asker {
            true => ann.removed_from(ops).unwrap(),
            false => ben.removed_from(leads).unwrap(),
        };
        // The approval has then read that she is in the group.
        let key = format!("iam/orgs/acme/local/users/{}", ann.uid());
        let held = s.held_after_reading_of(key.leak());
        s.app = customers(&s.e.st, &s.keys);
        let removal = async {
            held.until_entered(1).await;
            s.stores(&after).await;
            held.go.add_permits(9);
        };
        let approval = s.answers(&as_ben, &id, "approve", status);
        let (v, ()) = tokio::join!(approval, removal);
        if is_asker {
            assert!(said(&v).contains("no longer in the group"), "{v}");
        }
        s.e.st.seam = seam.clone();
        s.app = customers(&s.e.st, &s.keys);
        assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    }
    t.s.end().await;
}

/// Who has `admin` by an approval gives nothing to a group of local users that they are in, as they would have it
/// too; to another they do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_has_admin_for_a_time_gives_their_group_nothing() {
    let t = Timed::new().await;
    let s = &t.s;
    let new = |name: &str| format!("/v1/orgs/acme/groups?group_id={name}");
    let ops = s.e.done("POST", &new("ops"), json!({})).await;
    let dev = s.e.done("POST", &new("dev"), json!({})).await;
    let (ops, dev) = (text(&ops, "/metadata/uid"), text(&dev, "/metadata/uid"));
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let ann = ann.added_to(ops.parse().unwrap()).unwrap().unwrap();
    s.stores(&ann).await;
    let by = s.eligible_local(&org(), "admin", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let id = s.wanted(&as_ann, &by).await;
    s.answers(&as_ben, &id, "approve", 200).await;
    let zoe = named("user", "zoe");
    for (id, status) in [(ops, 403), (dev, 200)] {
        let who = group(None, id);
        for (uri, body) in [
            (ON_ORG, gives("viewer", who.clone())),
            (ON_WEB, gives("viewer", who.clone())),
            (ELIGIBLE, eligibility("viewer", who.clone(), zoe.clone())),
            (ELIGIBLE, eligibility("viewer", zoe.clone(), who.clone())),
        ] {
            let v = s.has(&as_ann, ("POST", uri), body, status).await;
            let is_told = status == 200 || said(&v).contains("only for a time");
            assert!(is_told, "{uri}: {v}");
        }
    }
    t.s.end().await;
}

/// Nothing is approved for a local user who was disabled or is gone since they asked, also when that comes while
/// the approval is made. Once they are enabled the request is approved, if it still waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_approved_for_a_user_who_is_disabled_or_gone() {
    let mut t = Timed::new().await;
    let s = &mut t.s;
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let by = s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let id = s.wanted(&as_ann, &by).await;
    let key = format!("iam/orgs/acme/local/users/{}", ann.uid());
    let off = ann.disabled().unwrap();

    s.stores(&off).await;
    let v = s.answers(&as_ben, &id, "approve", 400).await;
    assert!(said(&v).contains("user_disabled"), "{v}");
    let gone = Operation::Delete { key: at(&key) };
    s.e.moves(&org(), vec![gone]).await;
    let v = s.answers(&as_ben, &id, "approve", 400).await;
    assert!(said(&v).contains("user_gone"), "{v}");

    // They are read for the eligibility, and once more for the role: after that, only the state key of the
    // organization tells the approval.
    s.stores(&ann).await;
    let seam = s.e.st.seam.clone();
    let held = s.held_after_reading_of(key.leak());
    s.app = customers(&s.e.st, &s.keys);
    let disable = async {
        held.until_entered(1).await;
        held.go.add_permits(1);
        held.until_entered(2).await;
        s.stores(&off).await;
        held.go.add_permits(9);
    };
    let (v, ()) = tokio::join!(s.answers(&as_ben, &id, "approve", 400), disable);
    assert!(said(&v).contains("user_disabled"), "{v}");
    s.e.st.seam = seam;
    s.app = customers(&s.e.st, &s.keys);
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);

    s.stores(&off.enabled().unwrap()).await;
    s.answers(&as_ben, &id, "approve", 200).await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 1);
    t.s.end().await;
}

/// Each answer about a request says of the local users who asked, approved and ended it what they are called and
/// whether they are disabled or gone, as it is then. One who cannot be read is left out, and holds up nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_says_who_its_local_users_are() {
    let t = Timed::new().await;
    let s = &t.s;
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let by = s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let says = |v: &Value, want: &[(&LocalUser, Option<&str>, &str)]| {
        let named = want.iter().map(|(user, name, state)| {
            let one = json!({"id": user.uid(), "state": state});
            let named = json!({"id": user.uid(), "name": name, "state": state});
            if name.is_some() { named } else { one }
        });
        let mut want: Vec<_> = named.collect();
        want.sort_by_key(|one| text(one, "/id").to_owned());
        let said = v.get("local_users").cloned().unwrap_or(json!([]));
        assert_eq!(said, json!(want), "{v}");
    };
    let (hers, his) = ((&ann, Some("ann"), "active"), (&ben, Some("ben"), "active"));

    let made = s.wants(&as_ann, asked(&by), 200).await;
    says(&made, &[hers]);
    let id = text(&made, "/uid");
    says(&s.looks(&as_ben, &of(id), 200).await, &[hers]);
    says(&s.answers(&as_ben, id, "approve", 200).await, &[hers, his]);
    says(&s.answers(&as_ann, id, "revoke", 200).await, &[hers, his]);
    // Another, by one of the organization's identity provider: it names no local user.
    let hers = eligibility("viewer", named("user", "zoe"), named("user", "carl"));
    let theirs = s.e.done("POST", ELIGIBLE, hers).await;
    let zoe = s.signed("zoe").await;
    let by = asked(text(&theirs, "/metadata/uid"));
    let made = s.wants(&zoe, by, 200).await;
    says(&made, &[]);
    let of_zoe = text(&made, "/uid");

    let renamed = ann.renamed("anna", "Anna").unwrap().unwrap();
    let key = at(&format!("iam/orgs/acme/local/users/{}", ann.uid()));
    let put = |value: Vec<u8>| Operation::Put {
        key: key.clone(),
        value,
    };
    let gone = Operation::Delete { key: key.clone() };
    let is_now = |name, state| vec![(&ann, name, state), his];
    for (write, want) in [
        (
            put(renamed.encode().unwrap()),
            is_now(Some("anna"), "active"),
        ),
        (
            put(renamed.disabled().unwrap().encode().unwrap()),
            is_now(Some("anna"), "disabled"),
        ),
        (put(b"x".to_vec()), vec![his]),
        (gone, is_now(None, "gone")),
    ] {
        s.e.moves(&org(), vec![write]).await;
        let one = s.e.done("GET", &of(id), json!(null)).await;
        says(&one, &want);
        let all = s.e.done("GET", ALL, json!(null)).await;
        let all = all["items"].as_array().unwrap();
        assert!(all.contains(&one), "{one}");
        let other = all.iter().find(|one| one["uid"] == of_zoe);
        says(other.unwrap(), &[]);
    }
    t.s.end().await;
}

/// When the users' records are not read for their names, an approval that was written is answered as one, and who
/// asks who they are is told the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_cannot_be_read_holds_up_no_answer() {
    let mut t = Timed::new().await;
    let (ann, ben) = (t.s.local_user("ann").await, t.s.local_user("ben").await);
    let by = t.s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let and = t.s.eligible_local(&web(), "editor", &ann, &ben).await;
    let as_ann = t.s.session_of(&ann).await;
    let as_ben = t.s.session_of(&ben).await;
    let (first, second) = (
        t.s.wanted(&as_ann, &by).await,
        t.s.wanted(&as_ann, &and).await,
    );
    let most = 1000;
    let (reads, failed) = (AtomicUsize::new(most), AtomicUsize::new(0));
    let source = Arc::new(UsersUnread(t.s.e.store.clone(), reads, failed));
    t.s.e.st.seam = t.s.e.st.seam.clone().with_read_index(source.clone());
    t.s.app = customers(&t.s.e.st, &t.s.keys);
    let s = &t.s;
    let given = s.answers(&as_ben, &first, "approve", 200).await;
    assert_eq!(given["local_users"].as_array().unwrap().len(), 2);
    // The last read of an approval is the one for the names.
    let reads = most - source.1.load(Ordering::SeqCst);
    source.1.store(reads - 1, Ordering::SeqCst);
    let given = s.answers(&as_ben, &second, "approve", 200).await;
    assert_eq!(source.2.load(Ordering::SeqCst), 1);
    assert_eq!(given["state"], "active");
    assert!(given.get("local_users").is_none(), "{given}");

    let whoami = "/v1/orgs/acme/whoami";
    let who = s.looks(&as_ann, whoami, 200).await;
    assert_eq!(who["subject"], json!(ann.uid()));
    assert!(who.get("user_name").is_none(), "{who}");
    source.1.store(most, Ordering::SeqCst);
    let who = s.looks(&as_ann, whoami, 200).await;
    assert_eq!(who["user_name"], "ann");
    // Both approvals gave their role. The role bindings are not listed while the users cannot be read.
    assert_eq!(s.approved_at(ON_WEB).await.len(), 2);
    t.s.end().await;
}

/// Who may not read a request learns no name from it: neither somebody of the organization whom it does not
/// concern, nor a guest. A guest whom a role there lets read the requests reads them as anybody who may.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_who_may_read_a_request_reads_its_names() {
    let s = SignedIn::agreed().await;
    let (asks, gives) = (
        s.local_user("annabel").await,
        s.local_user("benedict").await,
    );
    let carl = s.local_user("carl").await;
    let by = s.eligible_local(&web(), "viewer", &asks, &gives).await;
    let id = s.wanted(&s.session_of(&asks).await, &by).await;
    let tells = |v: &Value| v.to_string().contains("annabel");
    let as_gives = s.session_of(&gives).await;
    assert!(tells(&s.looks(&as_gives, ALL, 200).await));
    let as_carl = s.session_of(&carl).await;
    let v = s.looks(&as_carl, &of(&id), 403).await;
    assert!(!tells(&v), "{v}");
    assert_eq!(s.looks(&as_carl, ALL, 200).await, json!({"items": []}));

    // The same at `partner`, of a user there.
    let partner = Scope::Organization {
        org: Name::new("partner").unwrap(),
    };
    let there = uid(&s.e.store, &partner).await;
    let theirs = user_of(there, Uuid::now_v7(), "annabel");
    let key = format!("iam/orgs/partner/local/users/{}", theirs.uid());
    s.e.put_raw(&key, theirs.encode().unwrap()).await;
    let mut record = s.stored_request(&id).await;
    record["org_uid"] = json!(there);
    record["asker"]["provider_uid"] = json!(there);
    record["asker"]["id"] = json!(theirs.uid());
    record["asked"]["node"]["org"] = json!("partner");
    s.e.put(&format!("iam/orgs/partner/requests/{id}"), record)
        .await;
    let all = "/v1/orgs/partner/accessRequests";
    let one = format!("{all}/{id}");
    let guest = s.switches(&s.signed("ann").await).await;
    for uri in [all, &one] {
        let v = s.looks(&guest, uri, 403).await;
        assert!(!tells(&v), "{v}");
    }
    s.grant_guest(&partner, "auditor", "ann").await;
    for uri in [all, &one] {
        let v = s.looks(&guest, uri, 200).await;
        assert!(tells(&v), "{v}");
    }
    s.end().await;
}

/// Nothing is said of a local user of another organization, nor of one of this name whose organization is another.
#[test]
fn a_request_says_nothing_of_another_organization_s_users() {
    let (acme, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let local = |org| {
        let id = Uuid::from_u128(3).to_string();
        Identity::at_home(Name::new("local").unwrap(), org, id)
    };
    let mut guest = local(acme);
    guest.organization = Name::new("partner").ok();
    let mut one = torngat_api::view::samples::access_request();
    for (who, is_own) in [(local(acme), true), (local(other), false), (guest, false)] {
        one.asker = Some(Actor::User(who));
        let own = own_users(&one, acme);
        assert_eq!(own.len(), usize::from(is_own), "{own:?}");
    }
}

/// An approver who is disabled while they approve gives nothing: the approval is decided again, and they have no
/// session by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approver_who_is_disabled_meanwhile_approves_nothing() {
    let mut t = Timed::new().await;
    let s = &mut t.s;
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let by = s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let id = s.wanted(&as_ann, &by).await;
    let seam = s.e.st.seam.clone();
    // The one who asked is read once the approver was let in.
    let key = format!("iam/orgs/acme/local/users/{}", ann.uid());
    let held = s.held_after_reading_of(key.leak());
    s.app = customers(&s.e.st, &s.keys);
    let disable = async {
        held.until_entered(1).await;
        s.stores(&ben.disabled().unwrap()).await;
        held.go.add_permits(9);
    };
    let _ = tokio::join!(s.answers(&as_ben, &id, "approve", 401), disable);
    s.e.st.seam = seam;
    s.app = customers(&s.e.st, &s.keys);
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    s.stores(&ben).await;
    s.answers(&as_ben, &id, "approve", 200).await;
    t.s.end().await;
}

/// Nothing is approved for a user whose record cannot be read, and the log says whose it is. It says too when an
/// eligibility that cannot be read is passed over at a delete.
#[tokio::test]
async fn what_names_a_user_and_cannot_be_read_is_logged() {
    let t = Timed::new().await;
    let s = &t.s;
    let (ann, ben) = (s.local_user("ann").await, s.local_user("ben").await);
    let by = s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let id = s.wanted(&as_ann, &by).await;
    let key = format!("iam/orgs/acme/local/users/{}", ann.uid());
    s.e.put(&key, json!({"name": "ann-of-old"})).await;
    let (_set, lines) = crate::places::tests::logged("cannot be read");
    s.answers(&as_ben, &id, "approve", 503).await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    let said = lines();
    assert!(!said.is_empty());
    for line in &said {
        let whose = line.contains("acme") && line.contains(&ann.uid().to_string());
        assert!(whose && !line.contains("ann-of-old"), "{line}");
    }

    s.e.done("POST", "/v1/orgs/acme/users?user_id=bob", json!({}))
        .await;
    let bob = "/v1/orgs/acme/users/bob";
    s.e.done("POST", &format!("{bob}:disable"), json!({})).await;
    s.e.put("iam/orgs/acme/eligible/damaged", json!({"v": 99}))
        .await;
    s.e.done("DELETE", bob, json!(null)).await;
    let passed_over = |l: &String| l.contains("eligibilities that cannot be read");
    let said: Vec<_> = lines().into_iter().filter(passed_over).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("damaged=1"), "{said:?}");
    t.s.end().await;
}

/// A role that was approved ends with its user: nothing is left of it at the next request once they are
/// disabled. They are not deleted while its role binding or an eligibility names them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_role_ends_with_its_user() {
    let t = Timed::new().await;
    let s = &t.s;
    let made = s.e.done("POST", NEW_ANN, json!({})).await;
    let uid: Uuid = text(&made, "/user/metadata/uid").parse().unwrap();
    let (ann, ben) = (s.user_at(uid).await, s.local_user("ben").await);
    let by = s.eligible_local(&web(), "viewer", &ann, &ben).await;
    let (as_ann, as_ben) = (s.session_of(&ann).await, s.session_of(&ben).await);
    let id = s.wanted(&as_ann, &by).await;
    s.answers(&as_ben, &id, "approve", 200).await;
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 200);
    s.e.done("POST", &format!("{ANN}:disable"), json!({})).await;
    assert_eq!(s.get(NETWORKS, &as_ann).await.0, 401);
    let given = s.approved_at(ON_WEB).await;
    let is_off = json!({"applies": false, "reason": "user_disabled", "user_name": "ann"});
    assert_eq!(given[0]["status"], is_off);

    let kept = async |by_what: &str| {
        let (status, v) = s.e.by_key("DELETE", ANN, json!(null)).await;
        assert_eq!(status, 400, "{v}");
        assert!(said(&v).contains(by_what), "{v}");
    };
    kept(text(&given[0], "/metadata/uid")).await;
    s.answers(&as_ben, &id, "revoke", 200).await;
    kept(&format!("orgs/acme/eligibilities/{by}")).await;
    s.e.done("DELETE", &format!("{ELIGIBLE}/{by}"), json!({}))
        .await;
    s.e.done("DELETE", ANN, json!(null)).await;
    t.s.end().await;
}
