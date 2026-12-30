//! A role for a time on a folder (#559): who may ask for it, in what of it, and what an approval gives there.
//!
//! [`SignedIn::has_a_tree`] makes the folders `a`, with `c` in it and the project `web` in that, and `b`.

use super::super::super::super::folders::Between;
use super::*;

const FOLDERS: &str = "/v1/orgs/acme/folders";
const ON_A: &str = "/v1/orgs/acme/folders/a/roleBindings";
const ON_C: &str = "/v1/orgs/acme/folders/c/roleBindings";
const STATE_A: &str = "tenancy/state/orgs/acme/folders/a";
const MOVE_C: &str = "/v1/orgs/acme/folders/c:move";

fn folder(name: &str) -> Value {
    json!({"kind": "folder", "org": "acme", "folder": name})
}

fn project(name: &str) -> Value {
    json!({"kind": "project", "org": "acme", "project": name})
}

/// A request by the eligibility `by` for `on` alone.
fn asked_on(by: &str, on: Value) -> Value {
    let mut asked = asked(by);
    asked["node"] = on;
    asked
}

fn said(v: &Value) -> &str {
    text(v, "/error/message")
}

impl SignedIn {
    async fn has_a_tree(&self) {
        self.has_web_in_a().await;
        let new = format!("{FOLDERS}?folder_id=c&parent=a");
        self.e.done("POST", &new, json!({"spec": {}})).await;
        self.moves(MOVE_WEB, json!("c")).await;
    }

    async fn moves(&self, uri: &str, to: Value) {
        self.e.done("POST", uri, json!({ "parent": to })).await;
    }

    /// The id of an eligibility of `ann` for `role` on `on`, which `bob` approves.
    async fn eligible_in(&self, on: Value, role: &str) -> String {
        let mut asked = eligibility(role, named("user", "ann"), named("user", "bob"));
        asked["node"] = on;
        let made = self.e.done("POST", ELIGIBLE, asked).await;
        text(&made, "/metadata/uid").to_owned()
    }

    /// The id of a new request of `ann` by the eligibility `by`, for `on` alone.
    async fn requested_in(&self, by: &str, on: Value) -> String {
        let ann = self.signed("ann").await;
        let made = self.wants(&ann, asked_on(by, on), 200).await;
        text(&made, "/uid").to_owned()
    }

    async fn uid_of_folder(&self, name: &str) -> Value {
        let one = format!("{FOLDERS}/{name}");
        self.e.done("GET", &one, json!(null)).await["metadata"]["uid"].clone()
    }
}

impl Timed {
    /// The answer to a `POST` of `who`, beside which `web` (`MOVE_WEB`) or `c` is moved to `b`: before all of it,
    /// or after its read `after`. And whether it was moved: it may have made fewer reads.
    async fn beside_a_move(
        &mut self,
        moved: &str,
        after: usize,
        who: &str,
        uri: &str,
        body: Value,
    ) -> (u16, Value, bool) {
        let s = &mut self.s;
        let away = match moved {
            MOVE_WEB => s.e.move_of_web(Some("b")).await,
            _ => s.e.move_of_folder("c", Some("b")).await,
        };
        let mut then = vec![Vec::new(); usize::max(after, 1) - 1];
        then.push(away.clone());
        let between = Between::new(&s.e.store, then);
        let seam = s.e.st.seam.clone();
        if after == 0 {
            s.e.writes(away).await;
        } else {
            s.e.st.seam = seam.clone().with_read_index(between.clone());
        }
        s.app = customers(&s.e.st, &s.keys);
        let by = s.signed(who).await;
        let (status, _, v) = s.send(request("POST", uri, &by, body)).await;
        s.e.st.seam = seam;
        s.app = customers(&s.e.st, &s.keys);
        (status.as_u16(), v, after == 0 || between.reads() >= after)
    }
}

/// What is approved on a folder is a role in all that is below it and nowhere else, until it ends. The folder's
/// state key moves with each write of the role binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_for_a_time_on_a_folder() {
    let t = Timed::new().await;
    let s = &t.s;
    testing::write_project(&s.e.store, "acme", "db").await;
    s.has_a_tree().await;
    let by = s.eligible_in(folder("a"), "viewer").await;
    let db = "/v1/orgs/acme/projects/db/networks";
    for ends in ["revoke", "its time"] {
        let ann = s.signed("ann").await;
        let made = s.wants(&ann, asked(&by), 200).await;
        assert_eq!(made["asked"]["node"], folder("a"));
        assert_eq!(made["asked"]["node_uid"], s.uid_of_folder("a").await);
        assert_eq!(s.networks("ann").await, 403);
        let id = text(&made, "/uid");
        let before = s.e.raw(STATE_A).await;
        let given = s.approves("bob", id, 200).await;
        let after = s.e.raw(STATE_A).await;
        assert_eq!(after.value, before.value);
        assert!(after.revision > before.revision);
        assert_eq!(given["approved"]["node"], folder("a"));
        assert_eq!(s.approved_at(ON_A).await.len(), 1);
        assert_eq!(s.networks("ann").await, 200);
        assert_eq!(s.get(db, &ann).await.0, 403);
        if ends == "revoke" {
            s.says("ann", (id, ends), json!({}), 200).await;
            assert!(s.e.raw(STATE_A).await.revision > after.revision);
            assert_eq!(s.approved_at(ON_A).await.len(), 0);
        } else {
            t.later.store(3600, Ordering::SeqCst);
        }
        assert_eq!(s.networks("ann").await, 403, "{ends}");
    }
    t.s.end().await;
}

/// By an eligibility on a folder somebody asks for what is below it, at any depth. What is beside it or above it
/// is refused, and whether it is there is not said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_stays_in_the_folder_of_its_eligibility() {
    let t = Timed::new().await;
    let s = &t.s;
    testing::write_project(&s.e.store, "acme", "db").await;
    testing::write_project(&s.e.store, "beta", "web").await;
    s.has_a_tree().await;
    let on_a = s.eligible_in(folder("a"), "viewer").await;
    let on_c = s.eligible_in(folder("c"), "viewer").await;
    let ann = s.signed("ann").await;
    let mut answers = BTreeSet::new();
    for (by, on) in [
        (&on_a, folder("b")),
        (&on_a, folder("none")),
        (&on_a, project("db")),
        (&on_a, project("none")),
        (&on_a, json!(node(&org()))),
        (
            &on_a,
            json!({"kind": "project", "org": "beta", "project": "web"}),
        ),
        (&on_c, folder("a")),
    ] {
        let v = s.wants(&ann, asked_on(by, on), 400).await;
        answers.insert(said(&v).to_owned());
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert!(answers.first().unwrap().contains("nor a project"));
    assert_eq!(s.stored_requests().await.len(), 0);
    for (by, on) in [
        (&on_a, folder("c")),
        (&on_a, project("web")),
        (&on_c, project("web")),
    ] {
        let made = s.wants(&ann, asked_on(by, on.clone()), 200).await;
        assert_eq!(made["asked"]["node"], on);
    }
    // One on the organization lets them ask for any folder of it that is there.
    let on_org = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let v = s.wants(&ann, asked_on(&on_org, folder("none")), 404).await;
    assert!(said(&v).contains("folders/none"), "{v}");
    s.wants(&ann, asked_on(&on_org, folder("b")), 200).await;
    t.s.end().await;
}

/// An approver gives less than the folder that was asked for: a folder or a project below it, and nothing that
/// is beside it or above it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_gives_a_part_of_a_folder() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_a_tree().await;
    let by = s.eligible_in(folder("a"), "viewer").await;
    let id = s.requested("ann", &by).await;
    let approve = async |id: &str, on: Value, status: u16| {
        let body = json!({ "node": on });
        s.says("bob", (id, "approve"), body, status).await
    };
    for on in [folder("b"), project("none"), json!(node(&org()))] {
        let v = approve(&id, on, 400).await;
        assert!(said(&v).contains("nor a project"), "{v}");
    }
    let given = approve(&id, folder("c"), 200).await;
    assert_eq!(given["asked"]["node"], folder("a"));
    assert_eq!(given["approved"]["node"], folder("c"));
    let is_at = async |on: &str| s.approved_at(on).await.len();
    assert_eq!((is_at(ON_A).await, is_at(ON_C).await), (0, 1));
    assert_eq!(s.networks("ann").await, 200);
    let id = s.requested("ann", &by).await;
    approve(&id, project("web"), 200).await;
    assert_eq!(is_at(ON_WEB).await, 1);
    // Of the organization, a folder.
    let by = s.eligible(&org(), "editor", named("user", "ann")).await;
    let id = s.requested("ann", &by).await;
    approve(&id, folder("b"), 200).await;
    t.s.end().await;
}

/// What was asked for in a folder and moved out of it since is not approved, also when it is moved while the
/// approval is made: itself, or a folder that it is in. What was approved before stays where it was given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_approved_that_left_the_folder() {
    let mut t = Timed::new().await;
    t.s.has_a_tree().await;
    let by = t.s.eligible_in(folder("a"), "viewer").await;
    for (moved, home) in [(MOVE_WEB, "c"), (MOVE_C, "a")] {
        let mut after = 0;
        loop {
            let id = t.s.requested_in(&by, project("web")).await;
            let uri = format!("{ALL}/{id}:approve");
            let (status, v, is_moved) = t.beside_a_move(moved, after, "bob", &uri, json!({})).await;
            if !is_moved {
                assert_eq!(status, 200, "{v}");
                t.s.says("bob", (&id, "revoke"), json!({}), 200).await;
                break;
            }
            assert_eq!(status, 400, "{moved} after read {after}: {v}");
            assert!(said(&v).contains("eligibility allows"), "{v}");
            assert_eq!(t.s.approved_at(ON_WEB).await.len(), 0);
            t.s.says("bob", (&id, "deny"), json!({}), 200).await;
            t.s.moves(moved, json!(home)).await;
            after += 1;
        }
        assert!(after > 2, "{after}");
    }
    let id = t.s.requested_in(&by, project("web")).await;
    t.s.approves("bob", &id, 200).await;
    t.s.moves(MOVE_WEB, json!("b")).await;
    assert_eq!(t.s.networks("ann").await, 200);
    t.s.end().await;
}

/// Nor is anything asked for that leaves the folder while the request is made: the write rests on where it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_asked_for_that_leaves_the_folder() {
    let mut t = Timed::new().await;
    t.s.has_a_tree().await;
    let by = t.s.eligible_in(folder("a"), "viewer").await;
    for (moved, home) in [(MOVE_WEB, "c"), (MOVE_C, "a")] {
        let mut after = 0;
        loop {
            let before = t.s.stored_requests().await;
            let asks = asked_on(&by, project("web"));
            let (status, v, is_moved) = t.beside_a_move(moved, after, "ann", ALL, asks).await;
            if !is_moved {
                assert_eq!(status, 200, "{v}");
                t.s.says("ann", (text(&v, "/uid"), "cancel"), json!({}), 200)
                    .await;
                break;
            }
            assert_eq!(status, 400, "{moved} after read {after}: {v}");
            assert!(said(&v).contains("nor a project"), "{v}");
            assert_eq!(t.s.stored_requests().await, before);
            t.s.moves(moved, json!(home)).await;
            after += 1;
        }
        assert!(after > 2, "{after}");
    }
    t.s.end().await;
}

/// A folder that was asked for is what may have moved, too: it is not approved outside the eligibility's folder.
/// Once the tree is turned over, so that the eligibility's own folder is in the one that was asked for, that
/// folder is a part of what was asked and what the eligibility is on: it is approved, and no more than it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_asked_for_and_moved_out_is_not_approved() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_a_tree().await;
    let by = s.eligible_in(folder("a"), "viewer").await;
    let id = s.requested_in(&by, folder("c")).await;
    s.moves(MOVE_C, json!("b")).await;
    let refused = s.approves("bob", &id, 400).await;
    assert!(said(&refused).contains("eligibility allows"), "{refused}");

    s.moves(MOVE_A, json!("c")).await;
    for less in [json!({}), json!({"node": project("web")})] {
        let v = s.says("bob", (&id, "approve"), less, 400).await;
        assert_eq!(v, refused);
    }
    assert_eq!(s.approved_at(ON_C).await.len(), 0);
    let on_a = json!({"node": folder("a")});
    let given = s.says("bob", (&id, "approve"), on_a, 200).await;
    assert_eq!(given["asked"]["node"], folder("c"));
    assert_eq!(given["approved"]["node"], folder("a"));
    assert_eq!(s.approved_at(ON_A).await.len(), 1);
    // The project is in `c`, beside `a` now.
    assert_eq!(s.networks("ann").await, 403);
    t.s.end().await;
}

/// A folder that was made again under the name of the eligibility's is another one: what is in it is not
/// approved, also when it was in the first one as it was asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_made_again_is_not_the_eligibility_s() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_a_tree().await;
    s.moves(MOVE_WEB, json!("b")).await;
    let by = s.eligible_in(folder("b"), "viewer").await;
    let id = s.requested_in(&by, project("web")).await;
    s.moves(MOVE_WEB, json!("c")).await;
    let uid = s.uid_of_folder("b").await;
    let one = format!("{FOLDERS}/b?uid={}", uid.as_str().unwrap());
    s.e.done("DELETE", &one, json!(null)).await;
    let new = format!("{FOLDERS}?folder_id=b");
    s.e.done("POST", &new, json!({"spec": {}})).await;
    s.moves(MOVE_WEB, json!("b")).await;
    let v = s.approves("bob", &id, 400).await;
    assert!(said(&v).contains("eligibility allows"), "{v}");
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    t.s.end().await;
}

/// The delete of a folder is not held up by who may ask for a role on it, by a request or by a role that runs,
/// as with a project. The role goes with it, and nothing of it is for a later folder of the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_folder_leaves_no_access_to_the_next_of_its_name() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_a_tree().await;
    let by = s.eligible_in(folder("b"), "viewer").await;
    let runs = s.requested("ann", &by).await;
    s.approves("bob", &runs, 200).await;
    let waits = s.requested("ann", &by).await;
    let uid = s.uid_of_folder("b").await;
    let one = format!("{FOLDERS}/b?uid={}", uid.as_str().unwrap());
    s.e.done("DELETE", &one, json!(null)).await;
    let new = format!("{FOLDERS}?folder_id=b");
    for is_there_again in [false, true] {
        if is_there_again {
            s.e.done("POST", &new, json!({"spec": {}})).await;
            s.moves(MOVE_WEB, json!("b")).await;
        }
        let at = format!("{ELIGIBLE}/{by}");
        let read = s.e.done("GET", &at, json!(null)).await;
        let counts = &read["status"]["principal"];
        let want = json!({"applies": false, "reason": "another_incarnation"});
        assert_eq!(*counts, want);
        let v = s.approves("bob", &waits, 400).await;
        assert!(said(&v).contains("is gone"), "{v}");
        let ann = s.signed("ann").await;
        let status = if is_there_again { 400 } else { 404 };
        s.wants(&ann, asked(&by), status).await;
        assert_eq!(s.networks("ann").await, 403);
    }
    for (id, how) in [(&runs, "revoke"), (&waits, "deny")] {
        s.says("bob", (id, how), json!({}), 200).await;
    }
    t.s.end().await;
}

/// Support is given no folder: not by an approval that names one, nor by a stored request for one, which the
/// operators' program can write. That is a plain refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn support_is_given_no_folder() {
    let t = Timed::new().await;
    let s = &t.s;
    s.has_a_tree().await;
    s.e.grant(&org(), "admin", "ada").await;
    let asks = "/v1/platform/organizations/acme/accessRequests";
    let made =
        s.e.done("POST", asks, json!({"reason": "a look around"}))
            .await;
    let id = text(&made, "/uid");
    let on_a = json!({"node": folder("a")});
    let v = s.says("ada", (id, "approve"), on_a, 400).await;
    assert!(said(&v).contains("never to a folder"), "{v}");
    let at = format!("iam/orgs/acme/supportrequests/{id}");
    let mut stored: Value = serde_json::from_slice(&s.e.raw(&at).await.value).unwrap();
    stored["asked"]["node"] = folder("a");
    stored["asked"]["node_uid"] = s.uid_of_folder("a").await;
    s.e.put(&at, stored).await;
    for less in [json!({}), json!({"node": project("web")})] {
        let v = s.says("ada", (id, "approve"), less, 400).await;
        assert!(said(&v).contains("never to a folder"), "{v}");
    }
    for on in [ON_A, ON_WEB, ON_ORG] {
        assert_eq!(s.approved_at(on).await.len(), 0, "{on}");
    }
    s.says("ada", (id, "deny"), json!({}), 200).await;
    t.s.end().await;
}
