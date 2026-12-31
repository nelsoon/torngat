//! The folders of an organization as objects (#559), and the projects made in them: made in one another,
//! read, listed, changed and deleted through the API, with the administrator's key and against a real
//! single-node store. What a role gives on one is in `src/load/tests/folders/objects.rs` and
//! `projects.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::tenancy::{MAX_FOLDER_DEPTH, MAX_FOLDERS_PER_ORGANIZATION, State, StateKey};
use torngat_apiserver::testing;
use torngat_iam::FolderTree;
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;
use uuid::Uuid;

const FOLDERS: &str = "/v1/orgs/acme/folders";
const PROJECTS: &str = "/v1/orgs/acme/projects";
const TREE: &str = "tenancy/orgs/acme/tree";

fn key(key: &str) -> Key {
    let (keyspace, segs) = key.split_once('/').unwrap();
    Key::new(keyspace, segs.split('/')).unwrap()
}

fn record(folder: &str) -> Key {
    key(&format!("tenancy/orgs/acme/folders/{folder}"))
}

/// Where the list of `folder` has `project`.
fn entry_of(folder: &str, project: &str) -> Key {
    key(&format!("tenancy/orgs/acme/infolder/{folder}/{project}"))
}

fn state(folder: &str) -> Key {
    key(&format!("tenancy/state/orgs/acme/folders/{folder}"))
}

fn name(name: &str) -> Name {
    Name::new(name).unwrap()
}

/// The address that makes `folder` in `parent`.
fn new_in(folder: &str, parent: Option<&str>) -> String {
    let parent = parent.map_or_else(String::new, |p| format!("&parent={p}"));
    format!("{FOLDERS}?folder_id={folder}{parent}")
}

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

impl Env {
    /// The organizations `acme` and `partner`, each with a project `web`.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        for org in ["acme", "partner"] {
            testing::write_project(&store, org, "web").await;
        }
        let app = testing::both_sides(testing::state(&store, dir.path()));
        Self {
            app,
            store,
            _dir: dir,
        }
    }

    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn ok(&self, method: &str, uri: &str, body: Option<Value>) -> Value {
        let (s, v) = self.call(method, uri, body).await;
        assert_eq!(s, 200, "{method} {uri}: {v}");
        v
    }

    async fn get(&self, uri: &str) -> Value {
        self.ok("GET", uri, None).await
    }

    /// The code and the message of a refusal.
    async fn refused(&self, method: &str, uri: &str, body: Option<Value>) -> (u16, String) {
        let (s, v) = self.call(method, uri, body).await;
        assert_ne!(s, 200, "{method} {uri}: {v}");
        (s, v["error"]["message"].as_str().unwrap().to_owned())
    }

    async fn make(&self, folder: &str, parent: Option<&str>) -> Value {
        let body = Some(json!({"spec": {}}));
        self.ok("POST", &new_in(folder, parent), body).await
    }

    /// The refusal of [`Env::make`].
    async fn not_made(&self, folder: &str, parent: Option<&str>) -> (u16, String) {
        let body = Some(json!({"spec": {}}));
        self.refused("POST", &new_in(folder, parent), body).await
    }

    /// The address of the delete of `folder` as it is now.
    async fn delete_of(&self, folder: &str) -> String {
        let v = self.get(&format!("{FOLDERS}/{folder}")).await;
        let uid = v["metadata"]["uid"].as_str().unwrap();
        format!("{FOLDERS}/{folder}?uid={uid}")
    }

    async fn delete(&self, folder: &str) {
        let uri = self.delete_of(folder).await;
        assert_eq!(self.ok("DELETE", &uri, None).await, json!({}), "{uri}");
    }

    async fn value(&self, key: Key) -> Option<Vec<u8>> {
        self.store.get(&key).await.unwrap().map(|v| v.value)
    }

    async fn put(&self, key: Key, value: impl Into<Vec<u8>>) {
        let put = self.store.put(key, value.into(), Precondition::None);
        put.await.unwrap();
    }

    /// Marks `folder` for deletion, as its delete does.
    async fn mark(&self, folder: &str) {
        let v = self.value(state(folder)).await.unwrap();
        let kind = torngat_api::tenancy::TenancyKind::Folder;
        let marked = StateKey {
            uid: StateKey::decode(kind, &v).unwrap().uid,
            state: State::Deleting(time::OffsetDateTime::now_utc()),
        };
        self.put(state(folder), marked.encode().unwrap()).await;
    }

    async fn tree(&self) -> FolderTree {
        let tree = self.value(key(TREE)).await;
        tree.map_or_else(FolderTree::default, |v| FolderTree::decode(&v).unwrap())
    }

    /// All that is stored of the organizations' objects and of who may do what in them.
    async fn stored(&self) -> Vec<(String, u64)> {
        let mut all = Vec::new();
        for keyspace in ["tenancy", "iam", "ops"] {
            let whole = Prefix::new(keyspace, []).unwrap();
            let rows = self.store.list(&whole, None, 10_000).await.unwrap();
            all.extend(
                rows.iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.revision)),
            );
        }
        all
    }

    /// The names in the pages of `uri`, a list, each page with its token.
    async fn pages(&self, uri: &str) -> Vec<(Vec<String>, Option<String>)> {
        let (mut pages, mut after) = (Vec::new(), String::new());
        loop {
            let v = self.get(&format!("{uri}{after}")).await;
            let items = v["items"].as_array().unwrap().iter();
            let names = items.map(|f| f["metadata"]["name"].as_str().unwrap().to_owned());
            let token = v["next_page_token"].as_str().map(str::to_owned);
            pages.push((names.collect(), token.clone()));
            match token {
                Some(token) => after = format!("&page_token={token}"),
                None => return pages,
            }
        }
    }
}

/// A folder is made in another, says where it is, is changed and is listed. The create writes its
/// record, without what is not stored, its state and its place in one write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_made_in_another_read_and_changed() {
    let e = Env::new().await;
    let eng = e.make("eng", None).await;
    assert_eq!(eng["spec"]["parent"], json!(null));
    // What is above it is in the answer to a get alone.
    assert_eq!(eng["status"], json!({"phase": "active"}), "{eng}");
    let read = e.get(&format!("{FOLDERS}/eng")).await;
    let none = json!({"phase": "active", "ancestors": []});
    assert_eq!(read["status"], none);

    let body = json!({
        "labels": {"tier": "gold"},
        "spec": {"display_name": "Core", "description": "the core", "parent": "eng"},
    });
    let core = e.ok("POST", &new_in("core", Some("eng")), Some(body)).await;
    assert_eq!(core["metadata"]["generation"], 1);
    assert_eq!(core["metadata"]["labels"], json!({"tier": "gold"}));
    let spec = json!({"display_name": "Core", "description": "the core", "parent": "eng"});
    assert_eq!(core["spec"], spec);
    let team = e.make("team", Some("core")).await;
    // The answer to a create says the parent also where only the query did.
    assert_eq!(team["spec"]["parent"], "core");

    // One write, with nothing in the record that the tree or the state says.
    let revisions = async |folder: &str| {
        let mut of = Vec::new();
        for key in [record(folder), state(folder), key(TREE)] {
            of.push(e.store.get(&key).await.unwrap().unwrap().revision);
        }
        BTreeSet::from_iter(of)
    };
    assert_eq!(revisions("team").await.len(), 1);
    let kept: Value = serde_json::from_slice(&e.value(record("team")).await.unwrap()).unwrap();
    assert_eq!(kept["status"], json!({}), "{kept}");

    let read = e.get(&format!("{FOLDERS}/team")).await;
    let above = json!({"phase": "active", "ancestors": ["core", "eng"]});
    assert_eq!(read["status"], above);
    assert_eq!(read["metadata"], team["metadata"]);
    // Sent back whole as it was read it is taken, and what the platform says of it is compared.
    let one = format!("{FOLDERS}/team");
    e.ok("PATCH", &one, Some(read.clone())).await;
    assert_eq!(e.get(&one).await, read);
    let mut other = read.clone();
    other["status"]["ancestors"] = json!(["eng"]);
    let (s, why) = e.refused("PATCH", &one, Some(other)).await;
    assert_eq!(s, 400);
    assert!(why.contains("status.ancestors"), "{why}");

    let tree = e.value(key(TREE)).await;
    let state_before = e.store.get(&state("team")).await.unwrap();
    let change = json!({
        "etag": read["metadata"]["etag"],
        "spec": {"display_name": "Team", "description": "", "parent": "core"},
    });
    let changed = e.ok("PATCH", &one, Some(change.clone())).await;
    assert_eq!(changed["spec"]["display_name"], "Team");
    assert_eq!(changed["metadata"]["generation"], 2);
    assert_eq!(e.refused("PATCH", &one, Some(change)).await.0, 409);
    // Only the record: no decision reads what a change can change.
    assert_eq!(e.value(key(TREE)).await, tree);
    assert_eq!(e.store.get(&state("team")).await.unwrap(), state_before);
    e.store.shutdown().await.unwrap();
}

/// A list has every folder, or with `parent` those directly in it. A page of these is full while there
/// are more, and its token is a name that the page shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_with_a_parent_has_what_is_directly_in_it() {
    let e = Env::new().await;
    e.make("m", None).await;
    e.make("z", None).await;
    // Among them in the order of the names, and not in `m`.
    for other in ["a1", "b1", "c1", "d1", "e1"] {
        e.make(other, Some("z")).await;
    }
    for own in ["a2", "b2", "c2", "d2"] {
        e.make(own, Some("m")).await;
    }
    e.make("a3", Some("a2")).await;

    let all: Vec<_> = e.pages(&format!("{FOLDERS}?page_size=3")).await;
    let names: Vec<_> = all.iter().flat_map(|(names, _)| names.clone()).collect();
    let mut want = vec![
        "a1", "a2", "a3", "b1", "b2", "c1", "c2", "d1", "d2", "e1", "m", "z",
    ];
    assert_eq!(names, want);

    let page = |names: &[&str], token: Option<&str>| {
        let names = names.iter().map(|&n| n.to_owned()).collect::<Vec<_>>();
        (names, token.map(str::to_owned))
    };
    let of_m = format!("{FOLDERS}?parent=m");
    want = vec!["a2", "b2", "c2", "d2"];
    assert_eq!(e.pages(&of_m).await, [page(&want, None)]);
    assert_eq!(
        e.pages(&format!("{of_m}&page_size=3")).await,
        [page(&want[..3], Some("c2")), page(&want[3..], None)]
    );
    // Full at its end: no page follows that would have nothing.
    assert_eq!(
        e.pages(&format!("{of_m}&page_size=2")).await,
        [page(&want[..2], Some("b2")), page(&want[2..], None)]
    );
    assert_eq!(
        e.pages(&format!("{FOLDERS}?parent=d2")).await,
        [page(&[], None)]
    );
    // What is not there has no list.
    let (s, why) = e
        .refused("GET", &format!("{FOLDERS}?parent=none"), None)
        .await;
    assert_eq!((s, why.as_str()), (404, "orgs/acme/folders/none not found"));
    e.store.shutdown().await.unwrap();
}

/// What a create refuses, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_create_of_a_folder_refuses() {
    let e = Env::new().await;
    let mut parent = None;
    let deep: Vec<_> = (1..=MAX_FOLDER_DEPTH).map(|i| format!("d{i}")).collect();
    for folder in &deep {
        e.make(folder, parent).await;
        parent = Some(folder);
    }
    e.ok(
        "POST",
        "/v1/orgs/partner/folders?folder_id=theirs",
        Some(json!({"spec": {}})),
    )
    .await;
    let before = e.stored().await;

    let (s, why) = e.not_made("x", parent).await;
    assert_eq!(s, 400);
    assert!(why.contains("4 folders deep, the most"), "{why}");
    assert!(why.contains("create it higher up"), "{why}");
    let (s, why) = e.not_made("d2", None).await;
    assert_eq!(s, 409, "{why}");
    // In one of another organization, which this one has not.
    let (s, why) = e.not_made("x", Some("theirs")).await;
    assert_eq!(
        (s, why.as_str()),
        (404, "orgs/acme/folders/theirs not found")
    );
    assert_eq!(e.not_made("..", None).await.0, 400);
    // The body says another parent than the query, or one that the query does not.
    for asked in [Some("d2"), None] {
        let body = json!({"spec": {"parent": "d1"}});
        let (s, why) = e.refused("POST", &new_in("x", asked), Some(body)).await;
        assert_eq!(s, 400);
        assert!(why.contains("?parent="), "{why}");
    }
    // A project is in none yet.
    let project = "/v1/orgs/acme/projects?project_id=x";
    let body = json!({"spec": {"parent": "d1"}});
    assert_eq!(e.refused("POST", project, Some(body)).await.0, 400);
    assert_eq!(e.stored().await, before);

    // In one that is being deleted.
    let v = e.value(state("d1")).await.unwrap();
    let kind = torngat_api::tenancy::TenancyKind::Folder;
    let uid = StateKey::decode(kind, &v).unwrap().uid;
    let deleting = State::Deleting(time::OffsetDateTime::now_utc());
    let marked = StateKey {
        uid,
        state: deleting,
    }
    .encode()
    .unwrap();
    e.put(state("d1"), marked).await;
    let (s, why) = e.not_made("x", Some("d1")).await;
    assert_eq!(s, 400);
    assert!(why.contains("being deleted"), "{why}");
    e.store.shutdown().await.unwrap();
}

/// An organization has 256 folders and no more, and one that is deleted makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_has_so_many_folders_and_no_more() {
    let e = Env::new().await;
    e.make("first", None).await;
    let mut tree = e.tree().await;
    for i in 1..MAX_FOLDERS_PER_ORGANIZATION {
        tree.add(name(&format!("f{i}")), Uuid::now_v7(), None)
            .unwrap();
    }
    e.put(key(TREE), tree.encode().unwrap().unwrap()).await;
    let before = e.stored().await;
    let (s, why) = e.not_made("x", None).await;
    assert_eq!(s, 400);
    assert!(why.contains("has 256 folders, the most"), "{why}");
    assert_eq!(e.stored().await, before);
    e.delete("first").await;
    e.make("x", None).await;
    e.store.shutdown().await.unwrap();
}

/// A folder is not moved by a change: neither into another, nor out of all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_a_folder_does_not_move_it() {
    let e = Env::new().await;
    e.make("eng", None).await;
    e.make("ops", None).await;
    e.make("team", Some("eng")).await;
    let before = e.stored().await;
    for (folder, spec) in [
        ("team", json!({"parent": "ops"})),
        ("team", json!({"parent": null})),
        ("ops", json!({"parent": "eng"})),
    ] {
        let uri = format!("{FOLDERS}/{folder}");
        let body = Some(json!({"spec": spec}));
        let (s, why) = e.refused("PATCH", &uri, body).await;
        assert_eq!(s, 400, "{spec}");
        assert!(why.contains(":move"), "{why}");
    }
    assert_eq!(e.stored().await, before);
    // One that is not sent stays, as whatever a patch leaves out.
    let body = json!({"spec": {"display_name": "Team"}});
    let team = e.ok("PATCH", &format!("{FOLDERS}/team"), Some(body)).await;
    assert_eq!(team["spec"]["parent"], "eng");
    e.store.shutdown().await.unwrap();
}

/// A folder is deleted only by its uid and when nothing is in it: no folder and no project. With it go
/// its place and its role bindings; the last one takes the tree with it. Made again under its name it
/// is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_deleted_when_nothing_is_in_it() {
    let e = Env::new().await;
    let nothing = e.stored().await;
    e.make("eng", None).await;
    let team = e.make("team", Some("eng")).await;
    let one = format!("{FOLDERS}/eng");
    let (s, why) = e.refused("DELETE", &one, None).await;
    assert_eq!(s, 400);
    assert!(why.contains("the delete of a folder names"), "{why}");
    let other = format!("{one}?uid={}", Uuid::now_v7());
    assert_eq!(e.refused("DELETE", &other, None).await.0, 409);

    // Neither is disturbed by a delete that is refused.
    let of_eng = e.delete_of("eng").await;
    let before = e.stored().await;
    let (s, why) = e.refused("DELETE", &of_eng, None).await;
    let left = "orgs/acme/folders/eng is not empty, delete what is in it first: folders";
    assert_eq!((s, why.as_str()), (400, left));
    assert_eq!(e.stored().await, before);
    e.delete("team").await;

    // A project in it, as a later version makes one.
    let web = key("tenancy/orgs/acme/projects/web");
    let is_in = async |parent: Value| {
        let mut project: Value =
            serde_json::from_slice(&e.value(web.clone()).await.unwrap()).unwrap();
        project["spec"]["parent"] = parent;
        e.put(web.clone(), project.to_string()).await;
    };
    is_in(json!("eng")).await;
    let (s, why) = e.refused("DELETE", &of_eng, None).await;
    let left = "orgs/acme/folders/eng is not empty, delete what is in it first: projects";
    assert_eq!((s, why.as_str()), (400, left));
    is_in(json!(null)).await;

    // More role bindings than one write takes away, which do not decode; one of another folder stays.
    let binding =
        |folder: &str, i: usize| key(&format!("iam/orgs/acme/folders/{folder}/bindings/{i:05}"));
    for i in 0..300 {
        e.put(binding("eng", i), "[").await;
    }
    e.put(binding("eng2", 0), "[").await;
    e.delete("eng").await;
    assert!(e.value(binding("eng2", 0)).await.is_some());
    let deleted = e.store.delete(binding("eng2", 0), Precondition::None);
    deleted.await.unwrap();
    let names = |all: Vec<(String, u64)>| all.into_iter().map(|(k, _)| k).collect::<Vec<_>>();
    assert_eq!(names(e.stored().await), names(nothing));
    assert_eq!(e.refused("DELETE", &of_eng, None).await.0, 404);

    let again = e.make("team", None).await;
    assert_ne!(again["metadata"]["uid"], team["metadata"]["uid"]);
    e.store.shutdown().await.unwrap();
}

/// What a delete that was cut left under the name is gone before a new folder has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_made_again_has_no_role_binding_of_the_old_one() {
    let e = Env::new().await;
    let old = key("iam/orgs/acme/folders/eng/bindings/old");
    e.put(old.clone(), "[").await;
    e.make("eng", None).await;
    assert_eq!(e.value(old.clone()).await, None);
    // One that is there keeps its own, whatever is asked for its name.
    e.put(old.clone(), "[").await;
    assert_eq!(e.not_made("eng", None).await.0, 409);
    assert!(e.value(old).await.is_some());
    e.store.shutdown().await.unwrap();
}

/// While a delete holds its mark nothing is made in the folder, and what another request does then
/// decides its end: a project that is in it by then puts it back, and a folder made elsewhere, which
/// changes the tree, only makes it look at the tree again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_made_during_a_delete_of_a_folder() {
    let e = Env::new().await;
    e.make("ops", None).await;
    for filled in [true, false] {
        e.make("eng", None).await;
        let uri = e.delete_of("eng").await;
        let web = key("tenancy/orgs/acme/projects/web");
        let (reached, release) = e.store.pause_after_next_put(state("eng"));
        let others = async {
            reached.await.unwrap();
            let (s, why) = e.not_made("in-it", Some("eng")).await;
            assert_eq!(s, 400);
            assert!(why.contains("being deleted"), "{why}");
            e.make(&format!("beside-{filled}"), Some("ops")).await;
            if filled {
                let v = e.value(web.clone()).await.unwrap();
                let mut project: Value = serde_json::from_slice(&v).unwrap();
                project["spec"]["parent"] = json!("eng");
                e.put(web.clone(), project.to_string()).await;
            }
            release.send(()).unwrap();
        };
        let (deleted, ()) = tokio::join!(e.call("DELETE", &uri, None), others);
        if filled {
            assert_eq!(deleted.0, 400, "{}", deleted.1);
            let v = e.get(&format!("{FOLDERS}/eng")).await;
            assert_eq!(v["status"]["phase"], "active");
            let v = e.value(web.clone()).await.unwrap();
            let mut project: Value = serde_json::from_slice(&v).unwrap();
            project["spec"]["parent"] = json!(null);
            e.put(web, project.to_string()).await;
            e.delete("eng").await;
        } else {
            assert_eq!(deleted, (200, json!({})));
            assert!(e.tree().await.down_to(&name("eng")).is_none());
            assert!(e.value(record("eng")).await.is_none());
        }
        assert!(e.tree().await.down_to(&name("beside-true")).is_some());
    }
    e.store.shutdown().await.unwrap();
}

/// A create that was allowed and read the tree before its parent's delete lands in no folder that is
/// being deleted, or is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_that_a_delete_of_its_parent_overtakes_makes_nothing() {
    let e = Env::new().await;
    for ended in [false, true] {
        e.make("eng", None).await;
        let uri = e.delete_of("eng").await;
        let (read, write) = e.store.pause_after_next_get(key(TREE));
        let others = async {
            read.await.unwrap();
            if ended {
                e.ok("DELETE", &uri, None).await;
            } else {
                // Only the mark: the tree is as the create read it.
                e.mark("eng").await;
            }
            write.send(()).unwrap();
        };
        let ((s, why), ()) = tokio::join!(e.not_made("in-it", Some("eng")), others);
        assert_eq!(s, if ended { 404 } else { 400 }, "{why}");
        assert!(e.tree().await.down_to(&name("in-it")).is_none());
        for key in [record("in-it"), state("in-it")] {
            assert_eq!(e.value(key).await, None);
        }
        if !ended {
            // The delete sent again goes on from the mark.
            assert_eq!(e.ok("DELETE", &uri, None).await, json!({}));
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The tree changes between the read of a delete's last write and that write: it is read again, and the
/// other folder keeps its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_does_not_undo_what_changed_the_tree() {
    let e = Env::new().await;
    e.make("ops", None).await;
    e.make("eng", None).await;
    let uri = e.delete_of("eng").await;
    let (marked, unmark) = e.store.pause_after_next_put(state("eng"));
    let others = async {
        marked.await.unwrap();
        // The read of the tree for what is in the folder, then the one of the last write.
        let (looked, go) = e.store.pause_after_next_get(key(TREE));
        unmark.send(()).unwrap();
        looked.await.unwrap();
        let (read, write) = e.store.pause_after_next_get(key(TREE));
        go.send(()).unwrap();
        read.await.unwrap();
        e.make("beside", Some("ops")).await;
        write.send(()).unwrap();
    };
    let (deleted, ()) = tokio::join!(e.call("DELETE", &uri, None), others);
    assert_eq!(deleted, (200, json!({})));
    let tree = e.tree().await;
    assert!(tree.down_to(&name("beside")).is_some() && tree.down_to(&name("eng")).is_none());
    e.store.shutdown().await.unwrap();
}

/// Folders made and deleted at the same time, which all write the one tree: each that was answered as
/// made is there, with a record, a state and a place that agree, and nothing else is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_and_deletes_at_once_leave_one_tree() {
    let e = Env::new().await;
    e.make("eng", None).await;
    for gone in ["g0", "g1", "g2"] {
        e.make(gone, None).await;
    }
    let mut calls = Vec::new();
    for i in 0..6 {
        let parent = (i % 2 == 0).then_some("eng");
        calls.push(("POST", new_in(&format!("n{i}"), parent)));
    }
    // Of one name one alone is made.
    calls.extend([
        ("POST", new_in("same", None)),
        ("POST", new_in("same", Some("eng"))),
    ]);
    for gone in ["g0", "g1", "g2"] {
        calls.push(("DELETE", e.delete_of(gone).await));
    }
    let sent = calls.iter().map(async |(method, uri)| {
        // One that met too many others says so, and is sent again.
        for _ in 0..20 {
            let body = (*method == "POST").then(|| json!({"spec": {}}));
            let (s, v) = e.call(method, uri, body).await;
            let why = v["error"]["message"].as_str().unwrap_or_default();
            if !why.contains("send it again") {
                return s;
            }
        }
        panic!("{method} {uri}");
    });
    let answers = futures_util::future::join_all(sent).await;
    assert_eq!(answers[..6], [200; 6]);
    assert_eq!(answers[8..], [200; 3]);
    let same = BTreeSet::from([answers[6], answers[7]]);
    assert_eq!(same, BTreeSet::from([200, 409]));

    let tree = e.tree().await;
    let v = e.get(FOLDERS).await;
    let mut names = Vec::new();
    for f in v["items"].as_array().unwrap() {
        let of = f["metadata"]["name"].as_str().unwrap();
        let place = tree.down_to(&name(of)).unwrap();
        let uid = place.last().unwrap().1.to_string();
        assert_eq!(f["metadata"]["uid"], uid);
        let parent = place.iter().rev().nth(1).map(|(n, _)| n.as_str());
        assert_eq!(f["spec"]["parent"], json!(parent), "{of}");
        names.push(of);
    }
    assert_eq!(names, ["eng", "n0", "n1", "n2", "n3", "n4", "n5", "same"]);
    let placed = tree.children(None).count() + tree.children(Some(&name("eng"))).count();
    assert_eq!(placed, names.len());
    e.store.shutdown().await.unwrap();
}

/// With a tree that cannot be read the key still reads the folders and changes their texts, and is told
/// no ancestors rather than none; nothing is made or deleted on it, and it is not written over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_damaged_tree_nothing_is_made_or_deleted() {
    let e = Env::new().await;
    e.make("eng", None).await;
    e.make("team", Some("eng")).await;
    let of_team = e.delete_of("team").await;
    e.put(key(TREE), r#"{"v":2}"#).await;
    let team = e.get(&format!("{FOLDERS}/team")).await;
    assert_eq!(team["spec"]["parent"], "eng");
    assert_eq!(team["status"], json!({"phase": "active"}));
    let one = format!("{FOLDERS}/team");
    let body = json!({"spec": {"display_name": "T", "parent": "eng"}});
    let changed = e.ok("PATCH", &one, Some(body)).await;
    assert_eq!(changed["spec"]["display_name"], "T");
    assert_eq!(
        e.pages(&format!("{FOLDERS}?page_size=9")).await[0].0.len(),
        2
    );

    let before = e.stored().await;
    for parent in [None, Some("eng")] {
        assert_eq!(e.not_made("x", parent).await.0, 503, "{parent:?}");
    }
    assert_eq!(e.refused("DELETE", &of_team, None).await.0, 503);
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// A tree that is lost is not taken for one without folders: a new one would have only the folder that
/// is made then. Without any folder there is none, and the first is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_that_is_lost_is_not_an_empty_one() {
    let e = Env::new().await;
    e.make("eng", None).await;
    e.make("team", Some("eng")).await;
    let of_team = e.delete_of("team").await;
    let lost = e.store.delete(key(TREE), Precondition::None);
    lost.await.unwrap();
    let before = e.stored().await;
    for parent in [None, Some("eng")] {
        assert_eq!(e.not_made("x", parent).await.0, 503, "{parent:?}");
    }
    assert_eq!(e.refused("DELETE", &of_team, None).await.0, 503);
    let team = e.get(&format!("{FOLDERS}/team")).await;
    assert_eq!(team["status"], json!({"phase": "active"}));
    assert_eq!(e.stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// A name that the tree has and that no folder has: a create of it does not ask for another try for
/// ever, and other folders are made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_only_the_tree_has_is_damage() {
    let e = Env::new().await;
    e.make("eng", None).await;
    for key in [record("eng"), state("eng")] {
        e.store.delete(key, Precondition::None).await.unwrap();
    }
    let before = e.stored().await;
    assert_eq!(e.not_made("eng", None).await.0, 503);
    assert_eq!(e.stored().await, before);
    e.make("ops", None).await;
    e.store.shutdown().await.unwrap();
}

/// A project whose record cannot be read may be in the folder: the delete is refused, and says which one
/// it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_that_cannot_be_read_keeps_every_folder() {
    let e = Env::new().await;
    e.make("eng", None).await;
    let of_eng = e.delete_of("eng").await;
    e.put(key("tenancy/orgs/acme/projects/web"), "[").await;
    // Whether the folder's list has it, or not: it is looked for in every record of the organization.
    for entry in [None, Some("{}")] {
        if let Some(entry) = entry {
            e.put(entry_of("eng", "web"), entry).await;
        }
        let (before, was) = (e.stored().await, e.value(state("eng")).await);
        let (s, why) = e.refused("DELETE", &of_eng, None).await;
        assert_eq!(s, 503);
        assert!(why.contains("orgs/acme/projects/web"), "{why}");
        // Marked and put back: only the revision of its state is another.
        assert_eq!(e.value(state("eng")).await, was);
        let of_eng = state("eng");
        let apart = |all: Vec<(String, u64)>| -> (Vec<_>, Vec<_>) {
            all.into_iter().partition(|(key, _)| key == of_eng.as_str())
        };
        let ((now, others), (then, as_before)) = (apart(e.stored().await), apart(before));
        assert_eq!(others, as_before);
        assert!(now.len() == 1 && now[0].1 > then[0].1, "{then:?} {now:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// A project made in the folder between the first look of its delete, which finds none, and the mark: the
/// delete is refused, and the folder is as it was, with the project in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_made_before_the_mark_keeps_its_folder() {
    let e = Env::new().await;
    e.make("eng", None).await;
    let of_eng = e.delete_of("eng").await;
    let entries = Prefix::new("tenancy", ["orgs", "acme", "infolder", "eng"]).unwrap();
    let (looked, go) = e.store.pause_after_next_list(entries);
    let create = async {
        looked.await.unwrap();
        let new = format!("{PROJECTS}?project_id=api&parent=eng");
        e.ok("POST", &new, Some(json!({"spec": {}}))).await;
        go.send(()).unwrap();
    };
    let ((s, why), ()) = tokio::join!(e.refused("DELETE", &of_eng, None), create);
    let left = "orgs/acme/folders/eng is not empty, delete what is in it first: projects";
    assert_eq!((s, why.as_str()), (400, left));
    let eng = e.get(&format!("{FOLDERS}/eng")).await;
    assert_eq!(eng["status"]["phase"], "active");
    let of_it = e.get(&format!("{PROJECTS}?parent=eng")).await;
    assert_eq!(of_it["items"][0]["metadata"]["name"], "api");
    e.store.shutdown().await.unwrap();
}

/// A project is made in the folder that the query names, says where it is and every folder above it, and
/// stays there when it is changed. Deleted, it is out of the folder's list, and another can have its name
/// elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_is_made_in_a_folder() {
    let e = Env::new().await;
    e.make("eng", None).await;
    e.make("team", Some("eng")).await;
    let api = &format!("{PROJECTS}/api");
    let new = |parent: &str| format!("{PROJECTS}?project_id=api&parent={parent}");
    let empty = || Some(json!({"spec": {}}));

    let before = e.stored().await;
    for (uri, body, code, says) in [
        (new("none"), empty(), 404, "orgs/acme/folders/none"),
        (
            new("team"),
            Some(json!({"spec": {"parent": "eng"}})),
            400,
            "is created in is named in the query, with ?parent=",
        ),
    ] {
        let (s, why) = e.refused("POST", &uri, body).await;
        assert_eq!(s, code, "{uri}: {why}");
        assert!(why.contains(says), "{uri}: {why}");
    }
    assert_eq!(e.stored().await, before);

    // Named in both, as an answer that is sent again has it.
    let both = Some(json!({"spec": {"parent": "team"}}));
    let made = e.ok("POST", &new("team"), both).await;
    assert_eq!(made["spec"]["parent"], "team");
    assert_eq!(made["status"], json!({"phase": "active"}));
    let uid = made["metadata"]["uid"].as_str().unwrap();
    let entry = format!(r#"{{"v":1,"uid":"{uid}"}}"#);
    let stored = e.value(entry_of("team", "api")).await;
    assert_eq!(stored, Some(entry.into_bytes()));
    let shown = e.get(api).await;
    assert_eq!(shown["spec"]["parent"], "team");
    assert_eq!(shown["status"]["ancestors"], json!(["team", "eng"]));

    let text = json!({"spec": {"display_name": "A", "parent": "team"}});
    let changed = e.ok("PATCH", api, Some(text)).await;
    assert_eq!(changed["spec"]["display_name"], "A");
    assert_eq!(changed["spec"]["parent"], "team");
    for to in [json!("eng"), json!(null)] {
        let moved = Some(json!({"spec": {"parent": to}}));
        assert_eq!(e.refused("PATCH", api, moved).await.0, 400, "{to}");
    }

    let gone = format!("{api}?uid={uid}");
    assert_eq!(e.ok("DELETE", &gone, None).await, json!({}));
    assert_eq!(e.value(entry_of("team", "api")).await, None);
    let again = e.ok("POST", &new("eng"), empty()).await;
    assert_ne!(again["metadata"]["uid"], uid);
    assert_eq!(e.get(api).await["status"]["ancestors"], json!(["eng"]));
    e.store.shutdown().await.unwrap();
}

/// The projects of an organization, and those directly in a folder: as many in a page as were asked for
/// while there are more, with the last one shown as the token, so it names none of another folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_projects_with_a_parent_has_what_is_directly_in_it() {
    let e = Env::new().await;
    e.make("m", None).await;
    e.make("m2", None).await;
    e.make("sub", Some("m")).await;
    testing::resume_quotas(&e.store).await;
    // More than are read at once.
    let own: Vec<String> = (0..20).map(|i| format!("p{i:02}")).collect();
    let new = |n: &str, parent: &str| format!("{PROJECTS}?project_id={n}&parent={parent}");
    for n in &own {
        e.ok("POST", &new(n, "m"), Some(json!({"spec": {}}))).await;
    }
    for (n, parent) in [("p05x", "m2"), ("p06x", "sub")] {
        e.ok("POST", &new(n, parent), Some(json!({"spec": {}})))
            .await;
    }
    let all = e.pages(&format!("{PROJECTS}?page_size=100")).await;
    assert_eq!((all.len(), all[0].0.len()), (1, own.len() + 3));

    let page = |names: &[String], token: Option<&str>| (names.to_vec(), token.map(str::to_owned));
    let of_m = format!("{PROJECTS}?parent=m");
    assert_eq!(e.pages(&of_m).await, [page(&own, None)]);
    assert_eq!(
        e.pages(&format!("{of_m}&page_size=9")).await,
        [
            page(&own[..9], Some("p08")),
            page(&own[9..18], Some("p17")),
            page(&own[18..], None),
        ]
    );
    // Full at its end: no page follows that would have nothing.
    assert_eq!(
        e.pages(&format!("{of_m}&page_size=10")).await,
        [page(&own[..10], Some("p09")), page(&own[10..], None)]
    );
    let of_sub = e.get(&format!("{PROJECTS}?parent=sub")).await;
    assert_eq!(of_sub["items"][0]["metadata"]["name"], "p06x");
    assert_eq!(of_sub["items"][0]["spec"]["parent"], "sub");
    // What is not there has no list.
    let none = format!("{PROJECTS}?parent=none");
    assert_eq!(e.refused("GET", &none, None).await.0, 404);
    e.store.shutdown().await.unwrap();
}

/// A folder with a project is not deleted, and the delete that is refused writes nothing: what is in it is
/// known before the mark. Without the project it is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_with_a_project_is_not_disturbed_by_its_delete() {
    let e = Env::new().await;
    e.make("eng", None).await;
    let new = format!("{PROJECTS}?project_id=api&parent=eng");
    let made = e.ok("POST", &new, Some(json!({"spec": {}}))).await;
    let of_eng = e.delete_of("eng").await;
    let before = e.stored().await;
    let (s, why) = e.refused("DELETE", &of_eng, None).await;
    let left = "orgs/acme/folders/eng is not empty, delete what is in it first: projects";
    assert_eq!((s, why.as_str()), (400, left));
    assert_eq!(e.stored().await, before);
    let uid = made["metadata"]["uid"].as_str().unwrap();
    let gone = format!("{PROJECTS}/api?uid={uid}");
    e.ok("DELETE", &gone, None).await;
    e.delete("eng").await;
    e.store.shutdown().await.unwrap();
}

/// A create of a project that was allowed, and whose parent is marked for deletion or gone before it is
/// written, makes nothing: neither the project nor its entry in the folder's list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_is_not_made_in_a_folder_that_a_delete_takes() {
    let e = Env::new().await;
    for ended in [false, true] {
        e.make("eng", None).await;
        let uri = e.delete_of("eng").await;
        let new = format!("{PROJECTS}?project_id=api&parent=eng");
        let create = e.refused("POST", &new, Some(json!({"spec": {}})));
        let (read, write) = e.store.pause_after_next_get(key(TREE));
        let others = async {
            read.await.unwrap();
            if ended {
                e.ok("DELETE", &uri, None).await;
            } else {
                e.mark("eng").await;
            }
            write.send(()).unwrap();
        };
        let ((s, why), ()) = tokio::join!(create, others);
        assert_eq!(s, if ended { 404 } else { 400 }, "{why}");
        for at in ["projects/api", "infolder/eng/api"] {
            assert_eq!(e.value(key(&format!("tenancy/orgs/acme/{at}"))).await, None);
        }
        if !ended {
            assert_eq!(e.ok("DELETE", &uri, None).await, json!({}));
        }
    }
    e.store.shutdown().await.unwrap();
}

/// With a tree that cannot be read no project is made in a folder; one that is there is read, without the
/// folders above it, and directly under the organization projects are made as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_damaged_tree_no_project_is_made_in_a_folder() {
    let e = Env::new().await;
    e.make("eng", None).await;
    let new = |n: &str| format!("{PROJECTS}?project_id={n}");
    let empty = || Some(json!({"spec": {}}));
    e.ok("POST", &format!("{}&parent=eng", new("api")), empty())
        .await;
    e.put(key(TREE), r#"{"v":2}"#).await;
    let made = format!("{}&parent=eng", new("x"));
    assert_eq!(e.refused("POST", &made, empty()).await.0, 503);
    let api = e.get(&format!("{PROJECTS}/api")).await;
    assert_eq!(api["status"], json!({"phase": "active"}));
    e.ok("POST", &new("x"), empty()).await;
    e.store.shutdown().await.unwrap();
}

/// An entry of a folder's list whose folder and project are gone keeps no organization from being deleted,
/// and goes with it; an object in the organization does, behind more of them than one read has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_without_its_project_keeps_no_organization() {
    let e = Env::new().await;
    let new = "/v1/platform/organizations?organization_id=fresh";
    e.ok("POST", new, Some(json!({"spec": {}}))).await;
    let entry = |i: usize| key(&format!("tenancy/orgs/fresh/infolder/eng/p{i:03}"));
    for i in 0..120 {
        e.put(entry(i), "{").await;
    }
    let project = "/v1/orgs/fresh/projects";
    let made = format!("{project}?project_id=web");
    let made = e.ok("POST", &made, Some(json!({"spec": {}}))).await;
    let fresh = "/v1/platform/organizations/fresh";
    let (s, why) = e.refused("DELETE", fresh, None).await;
    assert_eq!(s, 400);
    assert!(
        why.ends_with("delete what is in it first: projects"),
        "{why}"
    );
    let uid = made["metadata"]["uid"].as_str().unwrap();
    e.ok("DELETE", &format!("{project}/web?uid={uid}"), None)
        .await;
    assert_eq!(e.ok("DELETE", fresh, None).await, json!({}));
    for i in [0, 119] {
        assert_eq!(e.value(entry(i)).await, None);
    }
    e.store.shutdown().await.unwrap();
}

/// An organization with a folder is not empty, also where it has no project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_with_a_folder_is_not_deleted() {
    let e = Env::new().await;
    let new = "/v1/platform/organizations?organization_id=fresh";
    e.ok("POST", new, Some(json!({"spec": {}}))).await;
    let folders = "/v1/orgs/fresh/folders";
    let made = format!("{folders}?folder_id=eng");
    let made = e.ok("POST", &made, Some(json!({"spec": {}}))).await;
    let fresh = "/v1/platform/organizations/fresh";
    let (s, why) = e.refused("DELETE", fresh, None).await;
    assert_eq!(s, 400);
    assert!(
        why.contains("not empty") && why.contains("folders"),
        "{why}"
    );
    let uid = made["metadata"]["uid"].as_str().unwrap();
    e.ok("DELETE", &format!("{folders}/eng?uid={uid}"), None)
        .await;
    e.ok("DELETE", fresh, None).await;
    // Nor is one made in an organization that is gone.
    let made = format!("{folders}?folder_id=eng");
    let (s, _) = e.refused("POST", &made, Some(json!({"spec": {}}))).await;
    assert_eq!(s, 404);
    e.store.shutdown().await.unwrap();
}
