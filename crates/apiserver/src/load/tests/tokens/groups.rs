//! An organization's groups of local users as its administrators make and change them (`crate::groups`), and
//! what a change of who is in one does to the user's sessions.

use torngat_accounts::{Group as LocalGroup, MAX_GROUPS};
use torngat_api::group::MAX_GROUPS_PER_ORGANIZATION;

use torngat_iam::LOCAL_PROVIDER;

use super::super::conditions::{Says, cond};
use super::super::troubleshoot::{LIST, question};
use super::users::{ANN, NEW_ANN, USERS, key_of, uid_of, with_ada};
use super::*;

mod named;

const GROUPS: &str = "/v1/orgs/acme/groups";
const NEW_OPS: &str = "/v1/orgs/acme/groups?group_id=ops";
const OPS: &str = "/v1/orgs/acme/groups/ops";
const ADD: &str = "/v1/orgs/acme/groups/ops:addMember";
const REMOVE: &str = "/v1/orgs/acme/groups/ops:removeMember";
const MEMBERS: &str = "/v1/orgs/acme/groups/ops/members";
const NAME_KEY: &str = "iam/orgs/acme/local/groupnames/ops";

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

fn user(name: &str) -> Value {
    json!({ "user": name })
}

fn counted(group: &Value) -> u64 {
    group["status"]["member_count"].as_u64().unwrap()
}

impl SignedIn {
    /// A new user of this name, made by who has the session `by`: their uid.
    async fn new_user(&self, by: &str, name: &str) -> Uuid {
        let new = format!("{USERS}?user_id={name}");
        uid_of(&self.does(by, "POST", &new, json!({})).await["user"])
    }

    /// Refused with `status`, and nothing is written.
    async fn is_refused(
        &self,
        by: &str,
        (method, uri): (&str, &str),
        body: Value,
        (status, why): (u16, &str),
    ) {
        let was = self.everything().await;
        let (found, v) = self.by(by, method, uri, body.clone()).await;
        assert_eq!(found, status, "{method} {uri} {body}: {v}");
        assert!(message(&v).contains(why), "{method} {uri} {body}: {v}");
        assert_eq!(self.everything().await, was, "{method} {uri} {body}");
    }
}

/// An administrator creates a group and says who is in it; an auditor reads both, and nobody else does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_is_created_and_read_with_who_is_in_it() {
    let (s, ada) = with_ada().await;
    s.e.grant(&org(), "auditor", "bob").await;
    s.e.grant(&org(), "editor", "eve").await;
    let (bob, eve) = (s.signed("bob").await, s.signed("eve").await);
    let asked = json!({"spec": {"display_name": "Operations"}});
    for who in [&bob, &eve] {
        let refused = (403, "iam.groups.create");
        s.is_refused(who, ("POST", NEW_OPS), asked.clone(), refused)
            .await;
    }
    let made = s.does(&ada, "POST", NEW_OPS, asked.clone()).await;
    assert_eq!(made["metadata"]["name"], "ops");
    assert_eq!(made["spec"], asked["spec"]);
    assert_eq!(counted(&made), 0);
    let by = made["metadata"]["created_by"].as_str().unwrap();
    assert!(by.contains("ada"), "{by}");

    let mut uids = Vec::new();
    for name in ["marie", "ann", "zoe"] {
        uids.push(s.new_user(&ada, name).await);
        let group = s.does(&ada, "POST", ADD, user(name)).await;
        assert_eq!(counted(&group), uids.len() as u64);
        assert_eq!(group["metadata"], made["metadata"], "it is not changed");
    }
    s.new_user(&ada, "other").await;
    let seen = s.does(&bob, "GET", OPS, json!(null)).await;
    assert_eq!(counted(&seen), 3);
    let list = s.does(&bob, "GET", GROUPS, json!(null)).await;
    assert_eq!(list["items"], json!([seen]));
    // By their names, a page at a time.
    let page = s.does(&bob, "GET", MEMBERS, json!(null)).await;
    let all = [("ann", uids[1]), ("marie", uids[0]), ("zoe", uids[2])];
    let all = all.map(|(name, uid)| json!({"name": name, "uid": uid}));
    assert_eq!(page["items"], json!(all));
    let first = format!("{MEMBERS}?page_size=2");
    let page = s.does(&bob, "GET", &first, json!(null)).await;
    assert_eq!(page["items"], json!(all[..2]));
    let token = page["next_page_token"].as_str().unwrap();
    let rest = format!("{first}&page_token={token}");
    let page = s.does(&bob, "GET", &rest, json!(null)).await;
    assert_eq!(page["items"], json!(all[2..]));
    assert_eq!(page.get("next_page_token"), None);
    let ann = s.does(&bob, "GET", ANN, json!(null)).await;
    assert_eq!(ann["status"]["groups"], json!([made["metadata"]["uid"]]));

    for uri in [GROUPS, OPS, MEMBERS] {
        assert_eq!(s.get(uri, &eve).await.0, 403, "{uri}");
    }
    let hidden = json!({"spec": {"display_name": "a\u{202E}b"}});
    let new = "/v1/orgs/acme/groups?group_id=";
    for (uri, body, refused) in [
        (NEW_OPS, json!({}), (409, "exists")),
        (&format!("{new}Ops"), json!({}), (400, "group")),
        (&format!("{new}dev"), hidden, (400, "display_name")),
    ] {
        s.is_refused(&ada, ("POST", uri), body, refused).await;
    }
    for uri in [
        "/v1/orgs/acme/groups/dev",
        "/v1/orgs/acme/groups/dev/members",
    ] {
        assert_eq!(s.get(uri, &ada).await.0, 404, "{uri}");
    }
    s.end().await;
}

/// The groups are listed by name, in pages, with one that cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_groups_are_listed_in_pages() {
    let (s, ada) = with_ada().await;
    for name in ["dev", "ops", "admins", "net"] {
        let new = format!("{GROUPS}?group_id={name}");
        s.does(&ada, "POST", &new, json!({})).await;
    }
    s.e.put_raw(NAME_KEY, b"x".to_vec()).await;
    let (mut found, mut token) = (Vec::new(), String::new());
    loop {
        let uri = format!("{GROUPS}?page_size=3{token}");
        let page = s.does(&ada, "GET", &uri, json!(null)).await;
        found.extend(page["items"].as_array().unwrap().iter().cloned());
        match page["next_page_token"].as_str() {
            Some(next) => token = format!("&page_token={next}"),
            None => break,
        }
    }
    let names: Vec<_> = found.iter().map(|g| &g["metadata"]["name"]).collect();
    assert_eq!(names, ["admins", "dev", "net", "ops"]);
    for group in &found {
        let is_read = group["metadata"]["name"] != "ops";
        assert_eq!(group.get("spec").is_some(), is_read, "{group}");
        assert_eq!(group["metadata"].get("uid").is_some(), is_read, "{group}");
    }
    s.end().await;
}

/// Who is put into a group, or taken out, is signed out, as their session has the groups of its sign-in, and
/// nobody else is. A call sent again changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_who_is_in_a_group_signs_them_out() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_OPS, json!({})).await;
    let group = uid_of(&made);
    let (ann, bob) = (s.new_user(&ada, "ann").await, s.new_user(&ada, "bob").await);
    let of_bob = s.session_of(&s.user_at(bob).await).await;
    for (uri, groups) in [(ADD, vec![group]), (REMOVE, Vec::new())] {
        let session = s.session_of(&s.user_at(ann).await).await;
        assert_eq!(s.get(WHOAMI, &session).await.0, 200, "{uri}");
        let done = s.does(&ada, "POST", uri, user("ann")).await;
        assert_eq!(counted(&done), groups.len() as u64, "{uri}");
        assert_eq!(s.user_at(ann).await.groups(), groups, "{uri}");
        assert_eq!(s.get(WHOAMI, &session).await.0, 401, "{uri}");
        assert_eq!(s.get(WHOAMI, &of_bob).await.0, 200, "{uri}");

        let was = s.everything().await;
        let again = s.does(&ada, "POST", uri, user("ann")).await;
        assert_eq!(again, done, "{uri}");
        assert_eq!(s.everything().await, was, "{uri}");
        let nobody = (400, "no local user");
        s.is_refused(&ada, ("POST", uri), user("max"), nobody).await;
    }
    // Disabled, they are put into one as well, and have it once they are enabled.
    s.does(&ada, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    s.does(&ada, "POST", ADD, user("ann")).await;
    let after = s.user_at(ann).await;
    assert!(after.is_disabled() && after.groups() == [group]);
    s.end().await;
}

/// A group is known by its uid: under another name it is the same, and one that is created later under the
/// first name is another, that nobody is in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renamed_group_is_the_same_one() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_OPS, json!({})).await;
    let group = uid_of(&made);
    let ann = s.new_user(&ada, "ann").await;
    s.does(&ada, "POST", ADD, user("ann")).await;
    let session = s.session_of(&s.user_at(ann).await).await;
    s.does(&ada, "POST", &format!("{GROUPS}?group_id=dev"), json!({}))
        .await;
    let rename = format!("{OPS}:rename");
    let taken = json!({"name": "dev"});
    s.is_refused(&ada, ("POST", &rename), taken, (409, "groups/dev"))
        .await;
    let was = s.everything().await;
    let same = s.does(&ada, "POST", &rename, json!({"name": "ops"})).await;
    assert_eq!((uid_of(&same), counted(&same)), (group, 1));
    assert_eq!(s.everything().await, was);

    let asked = json!({"name": "net", "etag": made["metadata"]["etag"]});
    let renamed = s.does(&ada, "POST", &rename, asked).await;
    assert_eq!((uid_of(&renamed), counted(&renamed)), (group, 1));
    assert_eq!(renamed["metadata"]["name"], "net");
    assert_eq!(s.get(OPS, &ada).await.0, 404);
    assert_eq!(s.get(WHOAMI, &session).await.0, 200, "nobody is signed out");
    let stale = json!({"name": "web", "etag": made["metadata"]["etag"]});
    let of_net = format!("{GROUPS}/net:rename");
    s.is_refused(&ada, ("POST", &of_net), stale, (409, ""))
        .await;
    let another = s.does(&ada, "POST", NEW_OPS, json!({})).await;
    assert_ne!(uid_of(&another), group);
    assert_eq!(counted(&another), 0);
    s.end().await;
}

/// A change of a group takes the group as it was read, and changes the display name alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_sent_back_as_read_is_taken_and_no_other() {
    let (s, ada) = with_ada().await;
    let group = s.does(&ada, "POST", NEW_OPS, json!({})).await;
    let was = s.everything().await;
    let with = |part: &str, field: &str, value: Value| {
        let mut sent = group.clone();
        sent[part][field] = value;
        sent
    };
    for (body, status) in [
        (group.clone(), 200),
        (json!({"spec": {"display_name": ""}}), 200),
        (with("metadata", "name", json!("dev")), 400),
        (with("metadata", "uid", json!(Uuid::now_v7())), 400),
        (with("status", "member_count", json!(1)), 400),
        (with("spec", "display_name", json!("a\u{202E}b")), 400),
        (with("spec", "members", json!([])), 400),
        (json!({"labels": {"a": "b"}}), 400),
    ] {
        let (found, v) = s.by(&ada, "PATCH", OPS, body.clone()).await;
        assert_eq!(found, status, "{body}: {v}");
        assert_eq!(s.everything().await, was, "{body}");
    }
    let mut asked = json!({"etag": group["metadata"]["etag"]});
    asked["spec"] = json!({"display_name": "Operations"});
    let changed = s.does(&ada, "PATCH", OPS, asked.clone()).await;
    assert_eq!(changed["spec"], asked["spec"]);
    assert_eq!(s.does(&ada, "GET", OPS, json!(null)).await, changed);
    asked["spec"] = json!({"display_name": "Dev"});
    assert_eq!(s.by(&ada, "PATCH", OPS, asked).await.0, 409, "it changed");
    s.end().await;
}

/// A group is deleted once nobody is in it, with all that is stored of it. One that cannot be read is too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_is_deleted_once_nobody_is_in_it() {
    let (s, ada) = with_ada().await;
    for name in ["ann", "bob"] {
        s.new_user(&ada, name).await;
    }
    let was = s.everything().await.len();
    let made = s.does(&ada, "POST", NEW_OPS, json!({})).await;
    for (name, said) in [("ann", "has 1 member:"), ("bob", "has 2 members:")] {
        s.does(&ada, "POST", ADD, user(name)).await;
        s.is_refused(&ada, ("DELETE", OPS), json!({}), (400, said))
            .await;
    }
    s.does(&ada, "POST", REMOVE, user("ann")).await;
    // A user takes their groups with them.
    let bob = format!("{USERS}/bob");
    s.does(&ada, "POST", &format!("{bob}:disable"), json!({}))
        .await;
    s.does(&ada, "DELETE", &bob, json!({})).await;
    let changed = json!({"spec": {"display_name": "Operations"}});
    s.does(&ada, "PATCH", OPS, changed).await;
    let etag = made["metadata"]["etag"].as_str().unwrap();
    let stale = format!("{OPS}?etag={}", etag.replace('"', "%22"));
    assert_eq!(s.by(&ada, "DELETE", &stale, json!({})).await.0, 409);
    s.does(&ada, "DELETE", OPS, json!({})).await;
    assert_eq!(s.get(OPS, &ada).await.0, 404);
    // `bob`, his name and the code that waited for him are gone.
    assert_eq!(s.everything().await.len(), was - 3);

    let record = key_of("groups", uid_of(&made));
    for (key, value) in [(NAME_KEY, None), (NAME_KEY, Some("name")), ("", None)] {
        let made = s.does(&ada, "POST", NEW_OPS, json!({})).await;
        s.does(&ada, "POST", ADD, user("ann")).await;
        let of_it = key_of("groups", uid_of(&made));
        assert_ne!(of_it, record);
        let key = if key.is_empty() { &of_it } else { key };
        let value = match value {
            None => b"x".to_vec(),
            // The name says that it is of a group that is not there.
            Some(_) => {
                let uid = Uuid::now_v7();
                let other = LocalGroup::new(s.e.acme, uid, "ops", "", "", now());
                other.unwrap().at_name().unwrap()
            }
        };
        s.e.put_raw(key, value).await;
        let seen = s.does(&ada, "GET", OPS, json!(null)).await;
        assert_eq!(seen.get("spec"), None, "{key}: {seen}");
        assert_eq!(s.by(&ada, "POST", ADD, user("ann")).await.0, 503, "{key}");
        // Who is in it counts, and is taken out of it as of another.
        assert_eq!(counted(&seen), 1, "{key}: {seen}");
        let said = "has 1 member:";
        s.is_refused(&ada, ("DELETE", OPS), json!({}), (400, said))
            .await;
        let left = s.does(&ada, "POST", REMOVE, user("ann")).await;
        assert_eq!(counted(&left), 0, "{key}: {left}");
        s.does(&ada, "DELETE", OPS, json!({})).await;
        assert_eq!(s.everything().await.len(), was - 3, "{key}");
    }

    // Nothing says of a user whose record cannot be read in which groups they are: they are in none, and are
    // neither put into one nor taken out.
    let cat = s.new_user(&ada, "cat").await;
    s.does(&ada, "POST", NEW_OPS, json!({})).await;
    let with_cat = s.does(&ada, "POST", ADD, user("cat")).await;
    assert_eq!(counted(&with_cat), 1);
    s.e.put_raw(&key_of("users", cat), b"x".to_vec()).await;
    for uri in [ADD, REMOVE] {
        s.is_refused(&ada, ("POST", uri), user("cat"), (503, "unavailable"))
            .await;
    }
    let seen = s.does(&ada, "GET", OPS, json!(null)).await;
    assert_eq!(counted(&seen), 0);
    s.does(&ada, "DELETE", OPS, json!({})).await;
    s.end().await;
}

/// Of somebody put into a group and a delete of it at once, one is refused: no user has the uid of a group that
/// is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_and_a_delete_do_not_both_pass() {
    let (s, ada) = with_ada().await;
    let ann = s.new_user(&ada, "ann").await;
    for round in 0..12 {
        let group = uid_of(&s.does(&ada, "POST", NEW_OPS, json!({})).await);
        let (added, deleted) = tokio::join!(
            s.by(&ada, "POST", ADD, user("ann")),
            s.by(&ada, "DELETE", OPS, json!({}))
        );
        let groups = s.user_at(ann).await.groups().to_vec();
        if added.0 == 200 {
            assert_eq!(deleted.0, 400, "{round}: {}", deleted.1);
            assert_eq!(groups, [group], "{round}");
            s.does(&ada, "POST", REMOVE, user("ann")).await;
            s.does(&ada, "DELETE", OPS, json!({})).await;
        } else {
            assert_eq!((added.0, deleted.0), (404, 200), "{round}: {}", added.1);
            assert!(groups.is_empty(), "{round}: {groups:?}");
        }
    }
    s.end().await;
}

/// Why a local user may do something is told by the groups that their record has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn why_is_told_by_the_groups_of_the_record() {
    let (s, ada) = with_ada().await;
    let ops = uid_of(&s.does(&ada, "POST", NEW_OPS, json!({})).await);
    let ann = s.new_user(&ada, "ann").await;
    // As nothing names a group yet, it is stored.
    let binding = Uuid::now_v7();
    let mut given = grant(binding, &org(), Some(s.e.acme), "viewer", "ops");
    given["principal"] = json!({
        "kind": "group", "provider": LOCAL_PROVIDER, "provider_uid": s.e.acme, "id": ops,
    });
    s.e.put(&format!("iam/orgs/acme/bindings/{binding}"), given)
        .await;
    for (uri, access) in [
        (None, "denied"),
        (Some(ADD), "allowed"),
        (Some(REMOVE), "denied"),
    ] {
        if let Some(uri) = uri {
            s.does(&ada, "POST", uri, user("ann")).await;
        }
        let who = json!({"kind": "user", "provider": LOCAL_PROVIDER, "id": ann});
        let told = s.e.why(question(who, LIST, &web())).await;
        assert_eq!(told["access"], access, "{uri:?}: {told}");
    }
    s.end().await;
}

/// An organization has so many groups, and a user is in so many. Of two who take the last place or one name at
/// once, one gets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_group_is_made_once() {
    let (s, ada) = with_ada().await;
    for _ in 0..MAX_GROUPS_PER_ORGANIZATION - 2 {
        let key = key_of("groups", Uuid::now_v7());
        s.e.put_raw(&key, b"x".to_vec()).await;
    }
    for (names, status, why) in [
        (["ops", "ops"], 409, "exists"),
        (["dev", "net"], 400, "64 groups"),
    ] {
        let [a, b] = names.map(|name| format!("{GROUPS}?group_id={name}"));
        let (a, b) = tokio::join!(
            s.by(&ada, "POST", &a, json!({})),
            s.by(&ada, "POST", &b, json!({}))
        );
        let (made, refused) = if a.0 == 200 { (a, b) } else { (b, a) };
        assert_eq!((made.0, refused.0), (200, status), "{}", refused.1);
        assert!(message(&refused.1).contains(why), "{}", refused.1);
    }
    let ann = s.new_user(&ada, "ann").await;
    let mut user_of = s.user_at(ann).await;
    for _ in 0..MAX_GROUPS {
        user_of = user_of.added_to(Uuid::now_v7()).unwrap().unwrap();
    }
    s.stores(&user_of).await;
    s.is_refused(&ada, ("POST", ADD), user("ann"), (400, "32 groups"))
        .await;
    s.end().await;
}

/// Who has `admin` only under a condition puts nobody into a group, as they give no role: what they give would
/// not have it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_administers_under_a_condition_adds_nobody() {
    let (mut s, ada) = with_ada().await;
    let _program = s.judged_by(&Says::new());
    s.does(&ada, "POST", NEW_OPS, json!({})).await;
    s.does(&ada, "POST", NEW_ANN, json!({})).await;
    s.e.grant_under(&org(), "admin", "eve", cond("yes")).await;
    let eve = s.signed("eve").await;
    s.is_refused(
        &eve,
        ("POST", ADD),
        user("ann"),
        (403, "iam.groups.addMember"),
    )
    .await;
    s.does(&ada, "POST", ADD, user("ann")).await;
    s.does(&eve, "POST", REMOVE, user("ann")).await;
    s.end().await;
}

/// While the organization is frozen its groups are read and stay as they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_group_changes_under_a_freeze() {
    let (s, ada) = with_ada().await;
    s.does(&ada, "POST", NEW_OPS, json!({})).await;
    s.does(&ada, "POST", NEW_ANN, json!({})).await;
    s.does(&ada, "POST", ADD, user("ann")).await;
    s.e.freeze_to(&org(), "stopped").await;
    let rename = format!("{OPS}:rename");
    for (method, uri, body) in [
        ("POST", "/v1/orgs/acme/groups?group_id=dev", json!({})),
        ("POST", ADD, user("ann")),
        ("POST", REMOVE, user("ann")),
        ("POST", &rename, json!({"name": "dev"})),
        ("PATCH", OPS, json!({"spec": {}})),
        ("DELETE", OPS, json!({})),
    ] {
        s.is_refused(&ada, (method, uri), body, (403, "frozen"))
            .await;
    }
    for uri in [GROUPS, OPS, MEMBERS] {
        assert_eq!(s.get(uri, &ada).await.0, 200, "{uri}");
    }
    s.end().await;
}

/// The platform's own organization has no local users, and so no groups of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_s_own_organization_has_no_groups() {
    let (s, _) = with_ada().await;
    let made = crate::ensure_platform_organization(&s.e.store).await;
    made.unwrap();
    let of = |rest: &str| format!("/v1/orgs/system/groups{rest}");
    let (status, v) = s.e.by_key("POST", &of("?group_id=ops"), json!({})).await;
    assert_eq!(status, 400, "{v}");
    assert!(message(&v).contains("has no local users"), "{v}");
    let (status, list) = s.e.by_key("GET", &of(""), Value::Null).await;
    assert_eq!((status.as_u16(), list), (200, json!({"items": []})));
    let add = of("/ops:addMember");
    assert_eq!(s.e.by_key("POST", &add, user("ann")).await.0, 404);
    s.end().await;
}
