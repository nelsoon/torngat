//! `:move` of a folder and of a project (#559): on what it is decided, what it changes and what it leaves
//! as it is, what is refused, and what comes between its decision and its write.

use super::super::conditions::saved::knows_tags;
use super::super::grants::{WEB, give};
use super::super::suspension::LEVELS;
use super::super::tags::{KEYS, env_key};
use super::*;
use crate::places::tests::logged_from;

const FOLDERS: &str = "/v1/orgs/acme/folders";
const PROJECTS: &str = "/v1/orgs/acme/projects";
const MOVE_WEB: &str = "/v1/orgs/acme/projects/web:move";
const WEB_PLACE: &str = "/v1/orgs/acme/projects/web";
/// The status of what a suspension or the lack of a permission refuses, of what is being deleted or does not
/// fit, and of what changed meanwhile.
const DENIED: u16 = 403;
const UNFIT: u16 = 400;
const CHANGED: u16 = 409;

fn move_of(folder: &str) -> String {
    format!("{FOLDERS}/{folder}:move")
}

fn into(parent: Option<&str>) -> Value {
    json!({ "parent": parent })
}

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap_or_default()
}

impl Env {
    /// The administrator's key moves what is at `uri`: how it is answered.
    async fn done_move(&self, uri: &str, parent: Option<&str>) -> Value {
        self.done("POST", uri, into(parent)).await
    }

    /// The status of `who`'s move of what is at `uri`, and the message of a refusal.
    async fn tries_to_move(&self, who: &str, uri: &str, parent: Option<&str>) -> (u16, String) {
        let asked = ("POST", uri, into(parent));
        let (status, v) = self.says(self.user(who), asked).await;
        (status.as_u16(), message(&v).to_owned())
    }

    /// Makes these folders, each in the one beside it.
    async fn has_folders(&self, folders: &[(&str, Option<&str>)]) {
        for (folder, parent) in folders {
            let parent = parent.map_or_else(String::new, |p| format!("&parent={p}"));
            let new = format!("{FOLDERS}?folder_id={folder}{parent}");
            self.done("POST", &new, json!({"spec": {}})).await;
        }
    }

    /// Makes these folders, each in the one before it, and moves `web` into the last.
    async fn has_web_in(&self, folders: &[&str]) {
        let above = [None].into_iter().chain(folders.iter().copied().map(Some));
        let folders: Vec<_> = folders.iter().copied().zip(above).collect();
        self.has_folders(&folders).await;
        let last = folders.last().map(|(folder, _)| *folder);
        self.done_move(MOVE_WEB, last).await;
    }

    /// The answer to `who`'s move of `web` into `parent`, with `change` made once the place that it goes to
    /// was found to be there, before the write.
    async fn moves_web_then(
        &self,
        who: &str,
        parent: &str,
        change: impl AsyncFnOnce(),
    ) -> (u16, String) {
        let asked = ("POST", MOVE_WEB, into(Some(parent)), TREE);
        let (status, body) = self.call_then(self.user(who), asked, change).await;
        (status.as_u16(), body)
    }

    /// The folder that the tree has `folder` in.
    async fn place_of(&self, folder: &str) -> Option<String> {
        let tree = self.tree().await;
        let chain = tree.down_to(&name(folder)).unwrap();
        let above = chain.iter().rev().nth(1);
        above.map(|(above, _)| above.to_string())
    }
}

/// A move of a project needs `admin` on the project, on where it is and on where it goes: each of the three
/// is refused in turn, and the refusal says which.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_of_a_project_is_asked_on_all_three_places() {
    let e = Env::new().await;
    e.has_folders(&[("eng", None), ("a", Some("eng")), ("b", Some("eng"))])
        .await;
    e.done_move(MOVE_WEB, Some("a")).await;
    e.grant(&org(), "admin", "root").await;
    e.grant(&org(), "editor", "eddy").await;
    e.grant_in("eng", "admin", "ada", None).await;
    e.grant(&web(), "admin", "pat").await;
    e.grant_in("b", "admin", "pat", None).await;
    e.grant_in("a", "admin", "amy", None).await;
    e.grant_in("b", "viewer", "amy", None).await;
    let lacks = |on: &str| format!("tenancy.projects.move is not granted on orgs/acme{on}");
    let before = e.store.export().await.unwrap();
    for (who, to, on) in [
        ("eddy", Some("b"), "/projects/web"),
        ("pat", Some("b"), "/folders/a"),
        ("amy", Some("b"), "/folders/b"),
        ("ada", None, ""),
        // One that is not there is refused as one where they are nobody.
        ("ada", Some("none"), "/folders/none"),
    ] {
        let got = e.tries_to_move(who, MOVE_WEB, to).await;
        assert_eq!(got, (DENIED, lacks(on)), "{who}");
    }
    // The thing itself is asked too, though the place says yes.
    let mut rule = e.rule_on(&web(), "stays").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!(["tenancy.projects.move"]);
    e.put_rule("stays", rule.to_string().into_bytes()).await;
    let (status, why) = e.tries_to_move("ada", MOVE_WEB, Some("b")).await;
    let denied = "denied on orgs/acme/projects/web by orgs/acme/denyRules/stays";
    assert!(status == DENIED && why.contains(denied), "{why}");
    e.no_rule("stays").await;
    let after = e.store.export().await.unwrap();
    let tenancy = |all: &[(Key, Versioned)]| {
        let of = |k: &Key| k.as_str().starts_with("tenancy/orgs/");
        all.iter()
            .filter(|(k, _)| of(k))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(tenancy(&after), tenancy(&before));

    let (status, why) = e.tries_to_move("root", MOVE_WEB, Some("none")).await;
    assert_eq!((status, why.contains("folders/none")), (404, true), "{why}");
    assert_eq!(e.tries_to_move("ada", MOVE_WEB, Some("b")).await.0, 200);
    assert_eq!(e.tries_to_move("root", MOVE_WEB, None).await.0, 200);
    // From directly under the organization the same is asked on that.
    let got = e.tries_to_move("pat", MOVE_WEB, Some("b")).await;
    assert_eq!(got, (DENIED, lacks("")));
    e.store.shutdown().await.unwrap();
}

/// The same of a folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_of_a_folder_is_asked_on_all_three_places() {
    let e = Env::new().await;
    e.has_folders(&[
        ("a", None),
        ("team", Some("a")),
        ("b", None),
        ("c", Some("b")),
    ])
    .await;
    e.grant(&org(), "admin", "root").await;
    e.grant(&org(), "editor", "eddy").await;
    for (of, who) in [("team", "tom"), ("b", "tom"), ("a", "amy")] {
        e.grant_in(of, "admin", who, None).await;
    }
    let lacks = |on: &str| format!("tenancy.folders.move is not granted on orgs/acme{on}");
    let team = &move_of("team");
    for (who, to, on) in [
        ("eddy", Some("b"), "/folders/team"),
        ("nobody", Some("b"), "/folders/team"),
        ("tom", Some("b"), "/folders/a"),
        ("amy", Some("b"), "/folders/b"),
        ("amy", None, ""),
    ] {
        let got = e.tries_to_move(who, team, to).await;
        assert_eq!(got, (DENIED, lacks(on)), "{who}");
    }
    assert_eq!(e.place_of("team").await.as_deref(), Some("a"));
    assert_eq!(e.tries_to_move("root", team, Some("c")).await.0, 200);
    // Its place is below `b` now, where tom is `admin`.
    assert_eq!(e.tries_to_move("tom", team, Some("b")).await.0, 200);
    let got = e.tries_to_move("tom", team, None).await;
    assert_eq!(got, (DENIED, lacks("")));
    assert_eq!(e.tries_to_move("root", team, None).await.0, 200);
    assert_eq!(e.place_of("team").await, None);
    e.store.shutdown().await.unwrap();
}

/// Who may not read a project is not told in a refusal which folder it is in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_names_no_folder_that_the_caller_may_not_see() {
    let e = Env::new().await;
    e.has_folders(&[("secret", None), ("b", None)]).await;
    e.done_move(MOVE_WEB, Some("secret")).await;
    e.grant(&web(), "admin", "pat").await;
    e.grant_in("b", "admin", "pat", None).await;
    let (status, why) = e.tries_to_move("pat", MOVE_WEB, Some("b")).await;
    assert!(status == DENIED && why.contains("folders/secret"), "{why}");

    let mut rule = e.rule_on(&web(), "hidden").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!(["tenancy.projects.get"]);
    e.put_rule("hidden", rule.to_string().into_bytes()).await;
    let ends = "on the place of orgs/acme/projects/web";
    // Nor is a guess confirmed: one that is right is answered as one that is not.
    for to in ["b", "secret", "none"] {
        let asked = ("POST", MOVE_WEB, into(Some(to)));
        let (status, v) = e.says(e.user("pat"), asked).await;
        assert_eq!(status, DENIED);
        assert!(message(&v).ends_with(ends), "{to}: {v}");
        assert!(!v.to_string().contains("folders/"), "{to}: {v}");
    }
    // Nor when the role there is taken away after any of the questions, so also after the one on that place
    // and before the one on where it goes. The organization changes with it, or nothing is decided again.
    let mut refused = 0;
    loop {
        let on_secret = e.grant_in("secret", "admin", "pat", None).await;
        let mut change = e.revoke_in("secret", &on_secret).await;
        change.push(e.state_again(node(&org())).await);
        let who = ChangesAfter {
            who: e.user("pat"),
            left: AtomicUsize::new(refused),
            store: e.store.clone(),
            change,
        };
        let asked = ("POST", MOVE_WEB, into(Some("b")));
        let (status, v) = e.says(who, asked).await;
        let why = message(&v);
        if status == 200 {
            break;
        }
        assert_eq!(status, DENIED, "{refused}: {why}");
        assert!(why.ends_with(ends), "{refused}: {why}");
        refused += 1;
    }
    assert!(refused > 2, "{refused}");
    e.store.shutdown().await.unwrap();
}

/// A deny rule of the organization on what has a tag holds a project that has it, and not the folder around
/// it: a folder is judged by the organization's tags, and what is in it is not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_by_a_project_s_tag_does_not_hold_the_folder_around_it() {
    let mut e = Env::new().await;
    let _program = e.judged_by(knows_tags);
    e.done("POST", KEYS, env_key()).await;
    e.has_web_in(&["eng"]).await;
    e.has_folders(&[("ops", None)]).await;
    e.grant(&org(), "admin", "root").await;
    let tag = |value: &str| json!({"key": "env", "value": value});
    e.done("POST", &format!("{WEB_PLACE}/tagBindings"), tag("prod"))
        .await;
    let eng = &move_of("eng");
    let rule = async |name: &str, permissions: Value| {
        let spec = json!({
            "principals": [{"kind": "all"}], "permissions": permissions,
            "condition": {"formula": "resource.tags.env == 'prod'"},
        });
        let uri = format!("/v1/orgs/acme/denyRules?deny_rule_id={name}");
        let body = json!({"node": node(&org()), "spec": spec});
        e.done("POST", &uri, body).await;
    };
    let moves = async |uri: &str, to| e.tries_to_move("root", uri, to).await.0;
    rule("projects", json!(["tenancy.projects.move"])).await;
    assert_eq!(moves(MOVE_WEB, Some("ops")).await, DENIED);
    assert_eq!(moves(eng, Some("ops")).await, 200);
    // One on both: a folder without the tag is on the safe side, and one with another value is moved.
    let both = json!(["tenancy.projects.move", "tenancy.folders.move"]);
    rule("both", both).await;
    assert_eq!(moves(eng, None).await, DENIED);
    e.done("POST", "/v1/orgs/acme/tagBindings", tag("dev"))
        .await;
    assert_eq!(moves(eng, None).await, 200);
    assert_eq!(moves(MOVE_WEB, None).await, DENIED);
    e.store.shutdown().await.unwrap();
}

/// Who has `admin` where a tag has a value moves nothing by it: they could move something to where they have a
/// role for good, and keep it when the tag is changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_under_a_condition_on_a_tag_moves_nothing() {
    let mut e = Env::filled().await;
    let _program = e.judged_by(knows_tags);
    e.done("POST", KEYS, env_key()).await;
    let dev = json!({"key": "env", "value": "dev"});
    e.done("POST", "/v1/orgs/acme/tagBindings", dev).await;
    e.has_web_in(&["a"]).await;
    e.has_folders(&[("b", None)]).await;
    let mut under = give("admin", "user", "ada");
    under["spec"]["condition"] = json!({"formula": "resource.tags.env == 'dev'"});
    e.done("POST", "/v1/orgs/acme/roleBindings", under).await;
    e.grant_in("b", "admin", "ada", None).await;
    assert_eq!(e.reads_networks("ada").await, 200);
    let folder = &move_of("a");
    for (uri, on) in [
        (MOVE_WEB, "tenancy.projects.move on orgs/acme/projects/web"),
        (folder, "tenancy.folders.move on orgs/acme/folders/a"),
    ] {
        let (status, why) = e.tries_to_move("ada", uri, Some("b")).await;
        let said = why.contains(on) && why.contains("under a condition");
        assert!(status == DENIED && said, "{status} {why}");
    }
    e.grant(&org(), "admin", "ada").await;
    for uri in [MOVE_WEB, folder] {
        assert_eq!(e.tries_to_move("ada", uri, Some("b")).await.0, 200);
    }
    e.store.shutdown().await.unwrap();
}

/// A project that is moved is under the roles of where it is from then on, and not of where it was. Its own
/// role bindings, deny rules and all that is in it stay, under the same paths and as they were written. It is
/// in the list of its new folder alone, and the one it left can be deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_is_moved_and_its_resources_keep_their_paths() {
    let e = Env::filled().await;
    e.has_folders(&[("eng", None), ("team", Some("eng")), ("ops", None)])
        .await;
    e.grant_in("eng", "editor", "eva", None).await;
    e.grant_in("ops", "editor", "olaf", None).await;
    e.grant(&web(), "editor", "wim").await;
    e.done("POST", WEB, give("viewer", "user", "vic")).await;
    e.rule(&web(), "quiet").await;
    let of_web = async || {
        let all = e.store.export().await.unwrap();
        let is_its = |k: &str| {
            !k.starts_with("tenancy/") && (k.contains("/projects/web/") || k.contains("denyrules"))
        };
        let all = all.into_iter().filter(|(k, _)| is_its(k.as_str()));
        all.map(|(k, v)| (k, v.revision)).collect::<Vec<_>>()
    };
    let before = of_web().await;
    assert!(before.len() > 4, "{before:?}");
    let reads = async || {
        let mut all = Vec::new();
        for who in ["eva", "olaf", "wim", "vic"] {
            all.push(e.reads_networks(who).await);
        }
        all
    };
    let uid = e.done("GET", WEB_PLACE, json!({})).await["metadata"]["uid"].clone();
    let steps: [(Option<&str>, &[&str], [u16; 4]); 4] = [
        (Some("team"), &["team", "eng"], [200, 403, 200, 200]),
        (Some("ops"), &["ops"], [403, 200, 200, 200]),
        (None, &[], [403, 403, 200, 200]),
        (Some("eng"), &["eng"], [200, 403, 200, 200]),
    ];
    assert_eq!(reads().await, [403, 403, 200, 200]);
    let mut generation = 1;
    for (to, ancestors, want) in steps {
        let moved = e.done_move(MOVE_WEB, to).await;
        generation += 1;
        assert_eq!(moved["metadata"]["uid"], uid);
        assert_eq!(moved["metadata"]["generation"], generation);
        assert_eq!(moved["spec"]["parent"], json!(to));
        assert_eq!(moved["status"]["ancestors"], json!(ancestors));
        assert_eq!(moved["status"]["phase"], "active");
        assert_eq!(e.done("GET", WEB_PLACE, json!({})).await, moved);
        assert_eq!(reads().await, want, "in {to:?}");
        for folder in ["eng", "team", "ops"] {
            let uri = format!("{PROJECTS}?parent={folder}");
            let all = e.done("GET", &uri, json!({})).await;
            let has = !all["items"].as_array().unwrap().is_empty();
            assert_eq!(has, to == Some(folder), "{folder}, moved into {to:?}");
        }
        // The rule holds in every place.
        let new = format!("{NETWORKS}?network_id=n9");
        let (status, _) = e.says(e.user("wim"), ("POST", &new, network())).await;
        assert_eq!(status, DENIED);
    }
    assert_eq!(of_web().await, before);
    let ops = e.tree().await.down_to(&name("ops")).unwrap()[0].1;
    e.done("DELETE", &format!("{FOLDERS}/ops?uid={ops}"), json!({}))
        .await;
    e.store.shutdown().await.unwrap();
}

/// A folder takes all that is below it along: the roles of the folders that it comes into count there, those
/// of the ones it left do not, and its own do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_moved_with_all_that_is_in_it() {
    let e = Env::new().await;
    e.has_web_in(&["eng", "team", "core"]).await;
    e.has_folders(&[("ops", None)]).await;
    for of in ["eng", "team", "core", "ops"] {
        e.grant_in(of, "viewer", of, None).await;
    }
    let reads = async || {
        let mut may = Vec::new();
        for of in ["eng", "team", "core", "ops"] {
            if e.reads_networks(of).await == 200 {
                may.push(of);
            }
        }
        may
    };
    assert_eq!(reads().await, ["eng", "team", "core"]);
    let moved = e.done_move(&move_of("team"), Some("ops")).await;
    assert_eq!(moved["spec"]["parent"], "ops");
    assert_eq!(moved["status"]["ancestors"], json!(["ops"]));
    assert_eq!(moved["metadata"]["generation"], 2);
    let read = e.done("GET", &format!("{FOLDERS}/team"), json!({})).await;
    assert_eq!(read, moved);
    assert_eq!(reads().await, ["team", "core", "ops"]);
    let project = e.done("GET", WEB_PLACE, json!({})).await;
    assert_eq!(
        project["status"]["ancestors"],
        json!(["core", "team", "ops"])
    );
    e.done_move(&move_of("team"), None).await;
    assert_eq!(reads().await, ["team", "core"]);
    e.store.shutdown().await.unwrap();
}

/// A move to where it is already answers what is there and writes nothing. One with the etag of an earlier
/// read is refused, and one that does not say where to is no request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_to_the_same_parent_writes_nothing() {
    let e = Env::new().await;
    e.has_folders(&[("eng", None), ("team", Some("eng"))]).await;
    for (one, other, at) in [
        (WEB_PLACE.to_owned(), Some("eng"), None),
        (format!("{FOLDERS}/team"), None, Some("eng")),
    ] {
        let uri = &format!("{one}:move");
        let read = e.done("GET", &one, json!({})).await;
        let before = e.store.export().await.unwrap();
        assert_eq!(e.done_move(uri, at).await, read);
        let etag = &read["metadata"]["etag"];
        let with = json!({"parent": at, "etag": etag});
        assert_eq!(e.done("POST", uri, with).await, read);
        for body in [
            json!({}),
            json!({ "etag": etag }),
            json!({"parent": "A"}),
            json!({"parent": other, "etag": null}),
            json!({"parent": other, "x": 1}),
        ] {
            let (status, v) = e.by_key("POST", uri, body.clone()).await;
            assert_eq!(status, UNFIT, "{body}: {v}");
        }
        assert_eq!(e.store.export().await.unwrap(), before);

        let with = json!({"parent": other, "etag": etag});
        let moved = e.done("POST", uri, with.clone()).await;
        assert_eq!(moved["spec"]["parent"], json!(other));
        let (status, v) = e.by_key("POST", uri, with).await;
        assert_eq!(status, CHANGED, "{v}");
    }
    e.store.shutdown().await.unwrap();
}

/// A folder is not moved into itself or into one that is in it, nor to where it or one in it would be deeper
/// than folders go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_not_moved_under_itself() {
    let e = Env::new().await;
    e.has_web_in(&FOUR).await;
    e.has_folders(&[("x", None), ("y", Some("x"))]).await;
    let before = e.store.export().await.unwrap();
    for (folder, to, why) in [
        ("eng", "eng", "into itself"),
        ("eng", "core", "into itself"),
        ("eng", "apps", "into itself"),
        ("x", "team", "4 folders deep there"),
        ("x", "apps", "4 folders deep there"),
        ("y", "apps", "4 folders deep there"),
        ("core", "y", "4 folders deep there"),
    ] {
        let (status, v) = e.by_key("POST", &move_of(folder), into(Some(to))).await;
        assert_eq!(status, UNFIT, "{folder} into {to}: {v}");
        assert!(message(&v).contains(why), "{v}");
    }
    assert_eq!(e.store.export().await.unwrap(), before);
    // As deep as they go.
    e.done_move(&move_of("y"), Some("team")).await;
    e.done_move(&move_of("core"), Some("x")).await;
    e.store.shutdown().await.unwrap();
}

/// Nothing is moved into a folder that is being deleted, also when that began after the decision; and what is
/// being deleted or suspended itself is not moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_into_a_folder_being_deleted_is_refused() {
    let e = Env::new().await;
    e.has_folders(&[("eng", None), ("ops", None)]).await;
    e.grant(&org(), "admin", "root").await;
    let ops = state_at("ops");
    let was = e.value(&ops).await.unwrap();
    let uid = StateKey::decode(TenancyKind::Folder, &was).unwrap().uid;
    let marked = state_of(uid, Life::Deleting(time::OffsetDateTime::now_utc()));
    let begins = async || e.put_raw(&ops, marked.clone()).await;
    let got = e.moves_web_then("root", "ops", begins).await;
    assert_eq!(got.0, UNFIT, "{}", got.1);
    for uri in [MOVE_WEB, &move_of("eng")] {
        let (status, why) = e.tries_to_move("root", uri, Some("ops")).await;
        assert!(status == UNFIT && why.contains("being deleted"), "{why}");
    }
    let (status, why) = e.tries_to_move("root", &move_of("ops"), Some("eng")).await;
    assert!(status == UNFIT && why.contains("being deleted"), "{why}");
    e.put_raw(&ops, was).await;

    for level in LEVELS {
        let suspension = e.suspension_to(&web(), level).await;
        let (status, why) = e.tries_to_move("root", MOVE_WEB, Some("ops")).await;
        assert!(status == DENIED && why.contains("is suspended"), "{why}");
        e.resume(&suspension).await;
        let suspension = e.suspension_to(&org(), level).await;
        for uri in [MOVE_WEB, &move_of("eng")] {
            let (status, why) = e.tries_to_move("root", uri, Some("ops")).await;
            assert!(status == DENIED && why.contains("is suspended"), "{why}");
        }
        e.resume(&suspension).await;
    }
    assert_eq!(e.tries_to_move("root", MOVE_WEB, Some("ops")).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// A role that is taken away on any of the three places between the decision and the write refuses the move.
/// What else is done on them, or to other folders, does not; a change of what is moved does, and it is not
/// done again by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_rests_on_its_three_decisions() {
    let e = Env::new().await;
    e.has_folders(&[("a", None), ("b", None), ("c", None)])
        .await;
    e.done_move(MOVE_WEB, Some("a")).await;
    let on_a = e.grant_in("a", "admin", "ada", None).await;
    let on_b = e.grant_in("b", "admin", "ada", None).await;
    let place = async || e.json_at(WEB_RECORD).await["spec"]["parent"].clone();
    for (of, given) in [("a", &on_a), ("b", &on_b)] {
        let taken = e.revoke_in(of, given).await;
        let got = e
            .moves_web_then("ada", "b", async || e.writes(taken).await)
            .await;
        assert_eq!(got.0, DENIED, "{of}: {}", got.1);
        assert_eq!(place().await, "a");
        e.grant_in(of, "admin", "ada", None).await;
    }
    let label = json!({"labels": {"at": "once"}});
    let changed = async || drop(e.done("PATCH", WEB_PLACE, label).await);
    let got = e.moves_web_then("ada", "b", changed).await;
    assert_eq!(got.0, CHANGED, "{}", got.1);
    // Moved to where they have nothing, and then to where they have the role: the move that they asked is
    // of a place it is not in any more, which the controller program says before the decision is made again,
    // and asked again it is decided on the new one.
    for want in [DENIED, 200] {
        let elsewhere = async || drop(e.done_move(MOVE_WEB, Some("c")).await);
        let got = e.moves_web_then("ada", "b", elsewhere).await;
        assert_eq!((got.0, place().await), (CHANGED, json!("c")), "{}", got.1);
        let again = e.tries_to_move("ada", MOVE_WEB, Some("b")).await;
        assert_eq!(again.0, want, "{}", again.1);
        e.done_move(MOVE_WEB, Some("a")).await;
        e.grant_in("c", "admin", "ada", None).await;
    }
    // Another's role on where it goes, a new folder there, and one elsewhere.
    let beside = async || {
        e.grant_in("b", "viewer", "vera", None).await;
        e.has_folders(&[("d", Some("b")), ("f", None)]).await;
    };
    let got = e.moves_web_then("ada", "b", beside).await;
    assert_eq!((got.0, place().await), (200, json!("b")), "{}", got.1);
    e.store.shutdown().await.unwrap();
}

/// Who was let in by a role on the old place does not write after the move, by the route as by the hand that
/// writes the same in `a_move_above_a_project_stops_only_who_loses_the_role`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_let_in_before_a_move_is_decided_again() {
    for (uri, to, want) in [
        (MOVE_WEB.to_owned(), Some("side"), DENIED),
        (MOVE_WEB.to_owned(), None, DENIED),
        (MOVE_WEB.to_owned(), Some("core"), 200),
        (move_of("core"), Some("side"), 200),
        (move_of("team"), Some("side"), DENIED),
    ] {
        let e = Env::filled().await;
        e.has_web_in(&["eng", "core", "team"]).await;
        e.has_folders(&[("side", None)]).await;
        e.grant_in("core", "editor", "eddy", None).await;
        let asked = in_project()[1].clone();
        let change = async || drop(e.done_move(&uri, to).await);
        let (status, body) = e.call_then(e.user("eddy"), asked, change).await;
        assert_eq!(status, want, "{uri} {to:?}: {body}");
        e.store.shutdown().await.unwrap();
    }
}

/// Of two moves that together would put two folders into each other one is made, whichever is first; and a
/// folder that is made below one while it is moved counts for how deep it comes to be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_moves_that_would_make_a_cycle_end_in_one() {
    let e = Env::new().await;
    e.has_folders(&[("a", None), ("b", None)]).await;
    for _ in 0..10 {
        let (into_b, into_a) = (move_of("a"), move_of("b"));
        let (one, other) = tokio::join!(
            e.by_key("POST", &into_b, into(Some("b"))),
            e.by_key("POST", &into_a, into(Some("a"))),
        );
        let mut got = [one.0.as_u16(), other.0.as_u16()];
        got.sort_unstable();
        assert_eq!(got, [200, UNFIT], "{} {}", one.1, other.1);
        let moved = if one.0 == 200 { into_b } else { into_a };
        e.done_move(&moved, None).await;
    }
    // Each time between the first read of the tree and the write.
    let asked = |to| ("POST", "/v1/orgs/acme/folders/a:move", into(Some(to)), TREE);
    let first = async || drop(e.done_move(&move_of("b"), Some("a")).await);
    let (status, body) = e.call_then(Roles::default(), asked("b"), first).await;
    assert_eq!(status, UNFIT, "{body}");
    assert_eq!(e.place_of("a").await, None);

    e.has_folders(&[("x", None), ("y", Some("x"))]).await;
    let child = async || e.has_folders(&[("c", Some("b"))]).await;
    let (status, body) = e.call_then(Roles::default(), asked("y"), child).await;
    assert_eq!(status, UNFIT, "{body}");
    assert!(body.contains("4 folders deep there"), "{body}");
    e.store.shutdown().await.unwrap();
}

/// A move is one line in the log, with who made it and both places with their uids; what is refused and what
/// changes nothing is none.
#[tokio::test]
async fn a_move_is_logged_with_both_parents() {
    let e = Env::new().await;
    e.has_folders(&[("a", None), ("b", None)]).await;
    e.grant(&org(), "admin", "root").await;
    let (_guard, lines) = logged_from(tracing::Level::INFO, " moved from ");
    let uid = async |of: &str| e.tree().await.down_to(&name(of)).unwrap().pop().unwrap().1;
    let (a, b) = (uid("a").await, uid("b").await);
    e.tries_to_move("root", MOVE_WEB, Some("a")).await;
    e.tries_to_move("root", MOVE_WEB, Some("a")).await;
    e.tries_to_move("root", MOVE_WEB, Some("none")).await;
    e.tries_to_move("root", &move_of("a"), Some("b")).await;
    let lines = lines();
    let acme = e.acme;
    let wants = [
        format!("moved from orgs/acme ({acme}) to orgs/acme/folders/a ({a})"),
        format!("moved from orgs/acme ({acme}) to orgs/acme/folders/b ({b})"),
    ];
    assert_eq!(lines.len(), 2, "{lines:?}");
    for ((line, want), of) in lines.iter().zip(wants).zip(["projects/web", "folders/a"]) {
        assert!(line.contains(&want), "{line}");
        assert!(line.contains(&format!("orgs/acme/{of}")), "{line}");
        assert!(line.contains("by_name="), "{line}");
    }
    e.store.shutdown().await.unwrap();
}

/// A project whose entry in the list of its folder was lost has one again after the next change of it, and
/// after a move. A change that changes nothing writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_entry_is_written_again() {
    let e = Env::new().await;
    e.has_folders(&[("a", None), ("b", None)]).await;
    e.done_move(MOVE_WEB, Some("a")).await;
    let entry = |of: &str| format!("tenancy/orgs/acme/infolder/{of}/web");
    let was = e.value(&entry("a")).await.unwrap();
    e.delete(&entry("a")).await;
    e.done("PATCH", WEB_PLACE, json!({"spec": {}})).await;
    assert_eq!(e.value(&entry("a")).await, None);
    let label = json!({"labels": {"at": "once"}});
    e.done("PATCH", WEB_PLACE, label).await;
    assert_eq!(e.value(&entry("a")).await, Some(was.clone()));
    e.delete(&entry("a")).await;
    e.done_move(MOVE_WEB, Some("b")).await;
    assert_eq!(e.value(&entry("a")).await, None);
    assert_eq!(e.value(&entry("b")).await, Some(was));
    e.done_move(MOVE_WEB, None).await;
    assert_eq!(e.value(&entry("b")).await, None);
    e.store.shutdown().await.unwrap();
}
