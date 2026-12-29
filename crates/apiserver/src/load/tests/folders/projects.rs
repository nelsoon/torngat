//! The projects made in folders (#559): on which folder a create and a list are decided, and what the
//! index of a folder's projects says where it is damaged. What is done otherwise is in `tests/folders.rs`.

use torngat_seam::in_folder::InFolder;

use super::*;
use crate::places::tests::logged_from;

const FOLDERS: &str = "/v1/orgs/acme/folders";
const PROJECTS: &str = "/v1/orgs/acme/projects";
/// What is logged of an entry that no project agrees with.
const OF_NONE: &str = "is of none that is in it";
/// What is logged of a project without an entry.
const NO_ENTRY: &str = "has no entry there";

fn new_in(project: &str, folder: Option<&str>) -> String {
    let parent = folder.map_or_else(String::new, |f| format!("&parent={f}"));
    format!("{PROJECTS}?project_id={project}{parent}")
}

fn entry_at(folder: &str, project: &str) -> String {
    format!("tenancy/orgs/acme/infolder/{folder}/{project}")
}

impl Env {
    async fn make_folders(&self, folders: &[(&str, Option<&str>)]) {
        for (folder, parent) in folders {
            let parent = parent.map_or_else(String::new, |p| format!("&parent={p}"));
            let new = format!("{FOLDERS}?folder_id={folder}{parent}");
            self.done("POST", &new, json!({"spec": {}})).await;
        }
    }

    /// Makes `project` in `folder`: its uid.
    async fn make_in(&self, project: &str, folder: &str) -> Uuid {
        let new = new_in(project, Some(folder));
        let made = self.done("POST", &new, json!({"spec": {}})).await;
        made["metadata"]["uid"].as_str().unwrap().parse().unwrap()
    }

    /// The names in the list of the projects directly in `folder`.
    async fn listed_in(&self, folder: &str) -> Vec<String> {
        let uri = format!("{PROJECTS}?parent={folder}");
        let all = self.done("GET", &uri, json!({})).await;
        assert_eq!(all.get("next_page_token"), None, "{all}");
        let items = all["items"].as_array().unwrap().iter();
        let names = items.map(|p| p["metadata"]["name"].as_str().unwrap().to_owned());
        names.collect()
    }

    /// The delete of `folder` as it is now: the status and the message.
    async fn end_of(&self, folder: &str) -> (u16, String) {
        let state = self.value(&state_at(folder)).await.unwrap();
        let uid = StateKey::decode(TenancyKind::Folder, &state).unwrap().uid;
        let uri = format!("{FOLDERS}/{folder}?uid={uid}");
        let (status, v) = self.by_key("DELETE", &uri, json!({})).await;
        let why = v["error"]["message"].as_str().unwrap_or_default();
        (status.as_u16(), why.to_owned())
    }
}

/// A role on a folder lets its holder make projects in it and in the folders below it, and list them
/// there; and what is made there is theirs to use, as the role holds for it. Beside it and above it
/// nothing is made or listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_on_a_folder_holds_for_the_projects_made_in_it() {
    let e = Env::new().await;
    e.make_folders(&[("eng", None), ("team", Some("eng")), ("ops", None)])
        .await;
    e.grant_in("eng", "admin", "ada", None).await;
    e.grant_in("team", "viewer", "vera", None).await;
    let (spec, none) = (json!({"spec": {}}), json!({}));
    let under = |folder: &str| format!("{PROJECTS}?parent={folder}");
    let networks = |project: &str| format!("{PROJECTS}/{project}/networks");
    for (who, method, uri, body, want) in [
        ("ada", "POST", new_in("a", Some("eng")), &spec, 200),
        ("ada", "POST", new_in("b", Some("team")), &spec, 200),
        ("ada", "POST", new_in("c", Some("ops")), &spec, 403),
        ("ada", "POST", new_in("c", None), &spec, 403),
        // In a folder that is not there, as in one that shows nothing to them.
        ("ada", "POST", new_in("c", Some("none")), &spec, 403),
        ("ada", "GET", under("eng"), &none, 200),
        ("ada", "GET", under("ops"), &none, 403),
        ("ada", "GET", PROJECTS.to_owned(), &none, 403),
        ("ada", "GET", format!("{PROJECTS}/b"), &none, 200),
        ("ada", "GET", networks("b"), &none, 200),
        ("vera", "POST", new_in("c", Some("team")), &spec, 403),
        ("vera", "GET", under("team"), &none, 200),
        ("vera", "GET", under("eng"), &none, 403),
        ("vera", "GET", networks("b"), &none, 200),
        ("vera", "GET", networks("a"), &none, 403),
    ] {
        let (status, v) = e.says(e.user(who), (method, &uri, body.clone())).await;
        assert_eq!(status.as_u16(), want, "{who} {method} {uri}: {v}");
    }
    assert_eq!(e.listed_in("eng").await, ["a"]);
    assert_eq!(e.listed_in("team").await, ["b"]);
    e.store.shutdown().await.unwrap();
}

/// A deny rule of the organization holds for what is made in its folders, by a role on the folder too: no
/// project is made there while the rule is, and the folder's list is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_of_the_organization_refuses_a_project_in_a_folder() {
    let e = Env::new().await;
    e.make_folders(&[("eng", None)]).await;
    e.grant_in("eng", "admin", "ada", None).await;
    e.rule(&org(), "no-changes").await;
    let new = new_in("api", Some("eng"));
    let (status, v) = (e.asked(e.user("ada"), "POST", &new, json!({"spec": {}}))).await;
    assert_eq!(status, 403, "{v}");
    assert!(v.to_string().contains("denyRules/no-changes"), "{v}");
    let under = format!("{PROJECTS}?parent=eng");
    let (status, v) = e.asked(e.user("ada"), "GET", &under, json!({})).await;
    assert_eq!((status.as_u16(), &v["items"]), (200, &json!([])), "{v}");
    e.no_rule("no-changes").await;
    let (status, v) = (e.asked(e.user("ada"), "POST", &new, json!({"spec": {}}))).await;
    assert_eq!(status, 200, "{v}");
    e.store.shutdown().await.unwrap();
}

/// A project whose entry is lost, or is of another project of the name, is not in the list of its folder,
/// which the log says when somebody reads the project. Who may do what in it does not change, and its
/// folder is not deleted: in the next one of the name it would be again.
#[tokio::test]
async fn a_project_without_its_entry_still_keeps_its_folder() {
    let e = Env::new().await;
    e.make_folders(&[("eng", None)]).await;
    e.make_in("api", "eng").await;
    e.make_in("site", "eng").await;
    e.grant_in("eng", "viewer", "vera", None).await;
    let (_set, lines) = logged_from(tracing::Level::ERROR, OF_NONE);
    let entry = entry_at("eng", "api");
    let other = InFolder {
        uid: Uuid::now_v7(),
    }
    .encode()
    .unwrap();
    for lost in [None, Some(other)] {
        match lost {
            None => e.delete(&entry).await,
            Some(other) => e.writes(vec![put(&entry, other)]).await,
        }
        let networks = format!("{PROJECTS}/api/networks");
        assert_eq!(e.status(e.user("vera"), "GET", &networks).await, 200);
        assert_eq!(e.listed_in("eng").await, ["site"]);
        e.done("GET", &format!("{PROJECTS}/api"), json!({})).await;
    }
    assert_eq!(lines().len(), 1, "{:?}", lines());

    // The other one goes, and what the index has of `eng` is of no project that is in it.
    let of = Scope::Project {
        org: name("acme"),
        project: name("site"),
    };
    let site = format!("{PROJECTS}/site?uid={}", uid(&e.store, &of).await);
    e.done("DELETE", &site, json!({})).await;
    assert_eq!(e.listed_in("eng").await, Vec::<String>::new());
    let (status, why) = e.end_of("eng").await;
    assert_eq!(status, 400);
    assert!(
        why.ends_with("delete what is in it first: projects"),
        "{why}"
    );
    let shown = e.done("GET", &format!("{FOLDERS}/eng"), json!({})).await;
    assert_eq!(shown["status"]["phase"], "active");
    e.store.shutdown().await.unwrap();
}

/// The log names the entry that a project in a folder lacks, once it is read alone; a project that has
/// its entry, and one in no folder, are not said to lack one.
#[tokio::test]
async fn a_project_without_its_entry_is_logged() {
    let e = Env::new().await;
    e.make_folders(&[("eng", None)]).await;
    e.make_in("api", "eng").await;
    let (_set, lines) = logged_from(tracing::Level::ERROR, NO_ENTRY);
    for project in ["api", "web"] {
        let one = format!("{PROJECTS}/{project}");
        e.done("GET", &one, json!({})).await;
    }
    assert_eq!(lines(), Vec::<String>::new());
    let entry = entry_at("eng", "api");
    e.delete(&entry).await;
    e.done("GET", &format!("{PROJECTS}/api"), json!({})).await;
    let said = lines();
    assert!(said.len() == 1 && said[0].contains(&entry), "{said:?}");
    e.store.shutdown().await.unwrap();
}

/// An entry of no project, of one that is elsewhere, of an earlier one of the name, or that does not
/// decode: none is in the list, each is logged, none keeps the folder from being deleted, and the delete
/// removes them.
#[tokio::test]
async fn an_entry_that_no_project_agrees_with_is_left_out_and_cleared() {
    let e = Env::new().await;
    e.make_folders(&[("eng", None), ("ops", None)]).await;
    let there = e.make_in("api", "ops").await;
    let of = |uid: Uuid| InFolder { uid }.encode().unwrap();
    let web = uid(&e.store, &web()).await;
    let entries = [
        ("api", of(there)),
        ("gone", of(Uuid::now_v7())),
        ("odd", b"{".to_vec()),
        ("web", of(web)),
    ];
    let entries = entries.map(|(project, v)| put(&entry_at("eng", project), v));
    e.writes(entries.into()).await;
    let (_set, lines) = logged_from(tracing::Level::ERROR, OF_NONE);
    assert_eq!(e.listed_in("eng").await, Vec::<String>::new());
    let said = lines();
    assert_eq!(said.len(), 4, "{said:?}");
    for (line, project) in said.iter().zip(["api", "gone", "odd", "web"]) {
        assert!(line.contains(&entry_at("eng", project)), "{line}");
    }
    // Each once in a while, however often the list is asked for.
    e.listed_in("eng").await;
    assert_eq!(lines(), said);
    assert_eq!(e.end_of("eng").await.0, 200);
    let left = Prefix::new("tenancy", ["orgs", "acme", "infolder", "eng"]).unwrap();
    assert_eq!(e.store.list(&left, None, 10).await.unwrap(), []);
    assert_eq!(e.listed_in("ops").await, ["api"]);
    e.store.shutdown().await.unwrap();
}
