//! Projects in a stored tree of folders (#559): what is decided there and answered, and the two reads
//! that it is decided from. The folders, the place of a project, the roles on folders and the moves are
//! written into the store by hand here. [`objects`] has the routes of folders, [`projects`] those that make
//! a project in one, [`given`] those of role bindings, [`moves`] those that move.

use std::collections::VecDeque;

use torngat_api::iam::Policy;
use torngat_api::tenancy::{MAX_FOLDERS_PER_ORGANIZATION, State as Life, TenancyKind};
use torngat_iam::{FolderTree, MAX_FOLDER_TREE_LEN, MAX_SESSION_RECORD_LEN};
use torngat_store::{MAX_SET_KEYS, Operation, Transaction};

use super::conditions::{cond, texts};
use super::proof::{NETWORK, in_project};
use super::rules::rule_key;
use super::tags::named::naming;
use super::*;
use crate::load::visitor::AtHome;
use crate::routes::Verb;

mod given;
mod moves;
mod objects;
mod projects;
mod writers;

const TREE: &str = "tenancy/orgs/acme/tree";
const WEB_RECORD: &str = "tenancy/orgs/acme/projects/web";
/// As deep as folders go, from the top.
const FOUR: [&str; MAX_FOLDER_DEPTH] = ["eng", "core", "team", "apps"];

fn name(name: &str) -> Name {
    Name::new(name).unwrap()
}

fn folder(folder: &str) -> Node {
    Node::Folder {
        org: name("acme"),
        folder: name(folder),
    }
}

pub(super) fn state_of(uid: Uuid, state: Life) -> Vec<u8> {
    StateKey { uid, state }.encode().unwrap()
}

fn state_at(name: &str) -> String {
    state_key(folder(name)).unwrap().as_str().to_owned()
}

fn put(key: &str, value: Vec<u8>) -> Operation {
    let key = at(key);
    Operation::Put { key, value }
}

impl Env {
    pub(super) async fn writes(&self, writes: Vec<Operation>) {
        let written = self.store.transact(Transaction::new(Vec::new(), writes));
        written.await.unwrap();
    }

    /// The state key of `on` as it is, to be written with a change of what is on it.
    async fn state_again(&self, on: impl Into<Node>) -> Operation {
        let key = state_key(on).unwrap();
        let value = self.store.get(&key).await.unwrap().unwrap().value;
        Operation::Put { key, value }
    }

    async fn tree(&self) -> FolderTree {
        let tree = self.value(TREE).await;
        tree.map_or_else(FolderTree::default, |v| FolderTree::decode(&v).unwrap())
    }

    /// Makes the folder `of` in `parent`.
    async fn new_folder(&self, of: &str, parent: Option<&str>) {
        let (mut tree, uid) = (self.tree().await, Uuid::now_v7());
        tree.add(name(of), uid, parent.map(name)).unwrap();
        let tree = put(TREE, tree.encode().unwrap().unwrap());
        let state = put(&state_at(of), state_of(uid, Life::Active));
        self.writes(vec![tree, state]).await;
    }

    /// What moves the folder `of` into `parent`, as the route writes it, but for its record.
    pub(super) async fn move_of_folder(&self, of: &str, parent: Option<&str>) -> Vec<Operation> {
        let mut tree = self.tree().await;
        tree.move_to(&name(of), parent.map(name)).unwrap();
        let tree = put(TREE, tree.encode().unwrap().unwrap());
        vec![self.state_again(folder(of)).await, tree]
    }

    /// The same of the project `web`.
    pub(super) async fn move_of_web(&self, parent: Option<&str>) -> Vec<Operation> {
        let mut record = self.json_at(WEB_RECORD).await;
        record["spec"]["parent"] = json!(parent);
        let record = put(WEB_RECORD, record.to_string().into_bytes());
        vec![self.state_again(&web()).await, record]
    }

    /// Makes these folders, each in the one before it, with `web` in the last.
    async fn in_folders(&self, folders: &[&str]) {
        let mut parent = None;
        for folder in folders {
            self.new_folder(folder, parent).await;
            parent = Some(*folder);
        }
        self.writes(self.move_of_web(parent).await).await;
    }

    /// Gives `role` on the folder `of` to the user `id`: the key of the role binding.
    async fn grant_in(&self, of: &str, role: &str, id: &str, under: Option<Value>) -> String {
        let state = self.value(&state_at(of)).await.unwrap();
        let state = StateKey::decode(TenancyKind::Folder, &state).unwrap();
        let binding = Uuid::now_v7();
        let mut record = grant(binding, &web(), Some(state.uid), role, id);
        record["node"] = json!(folder(of));
        if let Some(condition) = under {
            record["condition"] = condition;
        }
        let key = format!("iam/orgs/acme/folders/{of}/bindings/{binding}");
        let record = put(&key, record.to_string().into_bytes());
        self.writes(vec![self.state_again(folder(of)).await, record])
            .await;
        key
    }

    /// What takes that role binding away.
    async fn revoke_in(&self, of: &str, binding: &str) -> Vec<Operation> {
        let gone = Operation::Delete { key: at(binding) };
        vec![self.state_again(folder(of)).await, gone]
    }

    async fn reads_networks(&self, id: &str) -> u16 {
        let status = self.status(self.user(id), "GET", NETWORKS).await;
        status.as_u16()
    }
}

/// Decides as `who`, and makes `change` once `left` decisions were made before this one.
#[derive(Debug)]
struct ChangesAfter {
    who: As,
    left: AtomicUsize,
    store: Store,
    change: Vec<Operation>,
}

impl Evaluator for ChangesAfter {
    fn who(&self, principal: &Principal) -> Who {
        self.who.who(principal)
    }

    fn decide(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        let decided = self.who.decide(facts, who, permission, scope);
        // Past nothing it goes around, and is at nothing once.
        if self.left.fetch_sub(1, Ordering::SeqCst) == 0 {
            let change = Transaction::new(Vec::new(), self.change.clone());
            tokio::task::block_in_place(|| {
                let written = self.store.transact(change);
                tokio::runtime::Handle::current().block_on(written).unwrap();
            });
        }
        decided
    }

    fn may_give(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        gives: &torngat_iam::Gives,
        scope: torngat_iam::Scope<'_>,
    ) -> Result<torngat_iam::Give, Undecided> {
        self.who.may_give(facts, who, permission, gives, scope)
    }
}

/// Every read of a project answers as it does without a folder above it, to who has the role on a folder
/// and to the administrator's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_read_of_a_project_in_a_folder_answers_as_without_one() {
    const PROJECT: &str = "/v1/orgs/{org}/projects/{project}";
    let (plain, e) = (Env::filled().await, Env::filled().await);
    e.in_folders(&["eng", "team"]).await;
    plain.grant(&web(), "admin", "ada").await;
    e.grant_in("eng", "admin", "ada", None).await;
    let vic_s = [
        plain.given(&web(), "viewer", "vic").await,
        e.given(&web(), "viewer", "vic").await,
    ];
    let none = Uuid::max().to_string();
    let (_, table) = routes::all(None);
    let reads = table.routes().iter().filter(|r| r.verb == Verb::Get);
    let mut asked = 0;
    for route in reads.filter(|r| r.path.starts_with(PROJECT)) {
        let uri = |binding: &str| {
            let names = [
                ("{org}", "acme"),
                ("{project}", "web"),
                ("{network}", "n1"),
                ("{instance}", "vm"),
                ("{binding}", binding),
                // Of these there is none, with a folder or without.
                ("{volume}", "none"),
                ("{image}", "none"),
                ("{operation}", &none),
            ];
            let uri = names
                .iter()
                .fold(route.path.to_owned(), |uri, (part, name)| {
                    uri.replace(part, name)
                });
            assert!(!uri.contains('{'), "{uri}");
            uri
        };
        for by_key in [false, true] {
            let mut got = Vec::new();
            for (e, vic) in [&plain, &e].into_iter().zip(&vic_s) {
                let uri = uri(vic);
                got.push(match by_key {
                    true => e.status(Roles::default(), "GET", &uri).await,
                    false => e.status(e.user("ada"), "GET", &uri).await,
                });
            }
            let what = format!("{}, by the key: {by_key}", route.path);
            assert_eq!(got[0], got[1], "{what}");
            assert_ne!(got[0], StatusCode::FORBIDDEN, "{what}");
            // The instance runs nowhere, and the request opens no stream.
            let streams = route.path.contains("/console");
            assert!(streams || !got[0].is_server_error(), "{} {what}", got[0]);
        }
        asked += 1;
    }
    assert!(asked > 12, "{asked}");
    for e in [plain, e] {
        e.store.shutdown().await.unwrap();
    }
}

/// What the policy of `web` has from above, each with where it is and who has it, and whether something
/// is hidden.
async fn policy(e: &Env, who: impl Evaluator + 'static) -> (Vec<(String, String)>, bool) {
    let uri = "/v1/orgs/acme/projects/web/policy";
    let (status, v) = e.says(who, ("GET", uri, json!({}))).await;
    assert_eq!(status, 200, "{v}");
    let policy: Policy = serde_json::from_value(v.clone()).unwrap();
    let all = v["bindings"].as_array().unwrap().iter();
    let mut above = Vec::new();
    for (shown, b) in all.zip(&policy.bindings) {
        assert_eq!(b.status.applies, Some(true), "{shown}");
        if b.metadata.node != policy.node {
            let id = shown["spec"]["principal"]["id"].as_str().unwrap();
            above.push((b.metadata.node.to_string(), id.to_owned()));
        }
    }
    above.sort();
    (above, policy.inherited_hidden)
}

/// The policy of a project has what is on each folder above it, also for the administrator's key and the
/// emergency account, whose decisions read no folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_has_what_is_on_the_folders_above() {
    let e = Env::new().await;
    let (_, account) = e.emergency().await;
    let account = || As::emergency(e.acme, account.uid());
    e.grant(&org(), "viewer", "olga").await;
    e.grant(&web(), "viewer", "vic").await;
    let of = |on: Node, id: &str| (on.to_string(), id.to_owned());
    let olga = of(node(&org()), "olga");
    let on_none = (vec![olga.clone()], false);
    assert_eq!(policy(&e, Roles::default()).await, on_none);
    assert_eq!(policy(&e, account()).await, on_none);

    e.in_folders(&["eng", "team"]).await;
    e.grant_in("eng", "admin", "ada", None).await;
    e.grant_in("team", "viewer", "tom", None).await;
    let on_folders = vec![of(folder("eng"), "ada"), of(folder("team"), "tom")];
    // A role on a folder does not say what is on the organization.
    assert_eq!(policy(&e, e.user("ada")).await, (on_folders.clone(), true));
    let all = [vec![olga], on_folders].concat();
    assert_eq!(policy(&e, Roles::default()).await, (all.clone(), false));
    assert_eq!(policy(&e, account()).await, (all, false));
    // Not one that leaves out what could not be read: the tree, or which folder the project is in.
    let uri = "/v1/orgs/acme/projects/web/policy";
    for key in [TREE, WEB_RECORD] {
        let was = e.value(key).await.unwrap();
        e.put_raw(key, b"[]".to_vec()).await;
        let by_key = e.status(Roles::default(), "GET", uri).await;
        let by_account = e.status(account(), "GET", uri).await;
        let refused = StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!((by_key, by_account), (refused, refused), "{key}");
        // They are let in all the same.
        let by_key = e.status(Roles::default(), "GET", NETWORKS).await;
        let by_account = e.status(account(), "GET", NETWORKS).await;
        assert_eq!((by_key, by_account), (StatusCode::OK, StatusCode::OK));
        e.put_raw(key, was).await;
    }
    e.store.shutdown().await.unwrap();
}

/// The tags of a project are its own and its organization's: a folder above has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_above_adds_no_tag() {
    let e = Env::new().await;
    let env = e.does("POST", super::tags::KEYS, super::tags::env_key());
    let env = env.await;
    e.tagged(&org(), &env, "prod", None).await;
    e.in_folders(&FOUR).await;
    e.grant_in("eng", "viewer", "vera", None).await;
    let uri = "/v1/orgs/acme/projects/web/tagBindings";
    let (status, v) = e.says(e.user("vera"), ("GET", uri, json!({}))).await;
    assert_eq!(status, 200, "{v}");
    let items = v["items"].as_array().unwrap();
    assert_eq!((items.len(), &items[0]["value"]), (1, &json!("prod")));
    assert_eq!(items[0]["node"], json!(node(&org())));
    e.store.shutdown().await.unwrap();
}

/// A role on a folder is one on the project below it, however deep, and one on a folder beside the chain
/// is none. One given on an earlier folder of the name gives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_on_a_folder_reaches_the_project_below_it() {
    let e = Env::new().await;
    e.in_folders(&FOUR).await;
    e.new_folder("other", Some("eng")).await;
    for of in FOUR.into_iter().chain(["other"]) {
        e.grant_in(of, "viewer", of, None).await;
    }
    let old = e.grant_in("team", "viewer", "old", None).await;
    let mut record = e.json_at(&old).await;
    record["node_uid"] = json!(Uuid::now_v7());
    e.put(&old, record).await;
    for of in FOUR {
        assert_eq!(e.reads_networks(of).await, 200, "{of}");
    }
    for who in ["other", "old"] {
        assert_eq!(e.reads_networks(who).await, 403, "{who}");
    }
    // Directly under the organization none of them counts.
    e.writes(e.move_of_web(None).await).await;
    for of in FOUR {
        assert_eq!(e.reads_networks(of).await, 403, "{of}");
    }
    e.store.shutdown().await.unwrap();
}

/// Nothing is decided about a user without the whole chain: a tree that cannot be read or does not have
/// the project's folder, a folder's state that is not there, cannot be read or is another folder's. The
/// administrator's key and the emergency account need none of it, and a stranger is told nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_broken_chain_is_an_error() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    e.grant(&org(), "viewer", "olga").await;
    e.grant_in("eng", "viewer", "vera", None).await;
    let (_, account) = e.emergency().await;
    let account = As::emergency(e.acme, account.uid());
    let stranger = As::of(Uuid::now_v7(), "vera");
    let told = e.call(stranger.clone(), "GET", NETWORKS, json!({})).await.2;
    let (eng, team) = (state_at("eng"), state_at("team"));
    let only = |of: &str| {
        let mut tree = FolderTree::default();
        tree.add(name(of), Uuid::now_v7(), None).unwrap();
        tree.encode().unwrap()
    };
    let another = state_of(Uuid::now_v7(), Life::Active);
    for (key, value) in [
        (TREE, None),
        (TREE, Some(b"[]".to_vec())),
        (TREE, Some(br#"{"v":2,"folders":{}}"#.to_vec())),
        (TREE, only("other")),
        // Of the name, and another folder than the one there.
        (TREE, only("team")),
        (&team, None),
        (&team, Some(br#"{"v":2}"#.to_vec())),
        (&team, Some(another)),
        (&eng, None),
    ] {
        let what = format!("{key} {:?}", value.as_deref().map(String::from_utf8_lossy));
        let was = e.value(key).await.unwrap();
        for who in ["olga", "vera"] {
            assert_eq!(e.reads_networks(who).await, 200, "{who}, before {what}");
        }
        match value {
            Some(value) => e.put_raw(key, value).await,
            None => e.delete(key).await,
        }
        for who in ["olga", "vera"] {
            let (status, headers, body) = e.call(e.user(who), "GET", NETWORKS, json!({})).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{who}, {what}");
            assert!(headers.contains_key(header::RETRY_AFTER));
            let says = body.contains("tenancy") || body.contains("team");
            assert!(!says, "{body}");
        }
        let by_key = e.status(Roles::default(), "GET", NETWORKS).await;
        let by_account = e.status(account.clone(), "GET", NETWORKS).await;
        assert_eq!((by_key, by_account), (StatusCode::OK, StatusCode::OK));
        let (status, _, body) = e.call(stranger.clone(), "GET", NETWORKS, json!({})).await;
        assert_eq!((status, &body), (StatusCode::FORBIDDEN, &told), "{what}");
        e.put_raw(key, was).await;
    }
    // One that is being deleted is there until it is gone.
    let uid = e.tree().await.down_to(&name("team")).unwrap()[1].1;
    let deleting = Life::Deleting(time::OffsetDateTime::UNIX_EPOCH);
    e.put_raw(&team, state_of(uid, deleting)).await;
    assert_eq!(e.reads_networks("vera").await, 200);
    e.store.shutdown().await.unwrap();
}

/// What is asked about a folder itself is decided from it and the folders above it, and from the tree
/// that says so; without the folder there is no chain above it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_is_decided_on_with_those_above_it() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    e.grant_in("eng", "viewer", "vera", None).await;
    e.grant_in("team", "viewer", "tom", None).await;
    let asked = Permission::TenancyProjectsGet;
    let reads = async |id: &str, of: &str| {
        let who = Who::User(e.user(id).0);
        let read = (e.st.loads).read(&e.st.seam, &who, folder(of), None, false, Some(asked));
        let read = read.await?;
        let on = torngat_iam::Scope::Folder {
            org: "acme",
            folder: of,
        };
        let decided = Roles::default().decide(&read.facts, &who, asked, on);
        let allowed = matches!(decided.unwrap(), Outcome::Allow { .. });
        Ok::<_, ApiError>((read.nodes.len(), allowed))
    };
    assert_eq!(reads("vera", "team").await.unwrap(), (3, true));
    assert_eq!(reads("tom", "team").await.unwrap(), (3, true));
    assert_eq!(reads("vera", "eng").await.unwrap(), (2, true));
    assert_eq!(reads("tom", "eng").await.unwrap(), (2, false));
    assert_eq!(reads("vera", "none").await.unwrap(), (2, false));
    // In the tree and without a state, or the other way.
    let team = state_at("team");
    let was = e.value(&team).await.unwrap();
    e.delete(&team).await;
    let refused = reads("vera", "team").await;
    assert!(matches!(refused, Err(ApiError::PermissionUnchecked)));
    e.put_raw(&team, was).await;
    e.delete(TREE).await;
    let refused = reads("vera", "team").await;
    assert!(matches!(refused, Err(ApiError::PermissionUnchecked)));
    // What is above it is not asked of the organization.
    let nothing = Loads::absent(&Who::Key, &folder("team"), asked).unwrap();
    let above = super::super::folders::above(&e.st.loads, &e.st.seam, &nothing.nodes[0]);
    assert!(matches!(above.await, Err(ApiError::Internal(_))));
    e.store.shutdown().await.unwrap();
}

/// A source of reads that makes the next of these writes once it has read.
pub(super) struct Between {
    store: Store,
    reads: AtomicUsize,
    then: Mutex<VecDeque<Vec<Operation>>>,
}

impl Between {
    pub(super) fn new(store: &Store, then: impl IntoIterator<Item = Vec<Operation>>) -> Arc<Self> {
        Arc::new(Self {
            store: store.clone(),
            reads: AtomicUsize::new(0),
            then: Mutex::new(then.into_iter().collect()),
        })
    }

    /// How many there were.
    pub(super) fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl ReadIndexed for Between {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let read = self.store.read_set(&set).await?;
            let then = self.then.lock().unwrap().pop_front();
            if let Some(writes) = then.filter(|w| !w.is_empty()) {
                let written = self.store.transact(Transaction::new(Vec::new(), writes));
                written.await?;
            }
            Ok(read)
        })
    }
}

impl Env {
    /// What is read for `who` to make a network in `web`, whose check rested on `checked`, with these
    /// writes each made after a read; and how many reads it took.
    async fn read_with(
        &self,
        who: &Who,
        checked: Option<&Stamp>,
        then: impl IntoIterator<Item = Vec<Operation>>,
    ) -> (Result<Loaded, ApiError>, usize) {
        let between = Between::new(&self.store, then);
        let seam = self.st.seam.clone().with_read_index(between.clone());
        let asked = Some(Permission::NetworkNetworksCreate);
        let read = (self.st.loads)
            .read(&seam, who, &web(), checked, false, asked)
            .await;
        (read, between.reads())
    }
}

/// A project that is in no folder takes one read, whatever its organization's tree is, and so do the
/// administrator's key, the emergency account and a stranger wherever it is. One in a folder takes two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_read_is_made_only_below_a_folder() {
    let e = Env::new().await;
    let (_, account) = e.emergency().await;
    let emergency = Who::User(As::emergency(e.acme, account.uid()).0);
    let vera = Who::User(e.user("vera").0);
    let stranger = Who::User(As::of(Uuid::now_v7(), "vera").0);
    let reads = async |who| {
        let (read, reads) = e.read_with(who, None, []).await;
        (read.unwrap().nodes.len(), reads)
    };
    for tree in [None, Some("[]")] {
        if let Some(tree) = tree {
            e.put_raw(TREE, tree.into()).await;
        }
        for who in [&vera, &stranger, &emergency, &Who::Key] {
            assert_eq!(reads(who).await, (2, 1), "{who:?}");
        }
    }
    e.delete(TREE).await;
    e.in_folders(&FOUR).await;
    assert_eq!(reads(&vera).await, (6, 2));
    for who in [&stranger, &emergency, &Who::Key] {
        assert_eq!(reads(who).await, (2, 1), "{who:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// The two reads are one view. Between them comes something that takes access away and, only with it or
/// after it, the grant that would let vera in: she could write at no time, and is not let in. Nor is she
/// by a role on the project that is taken away between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_is_read_from_one_view() {
    let checked = "iam/orgs/acme/sessions/a";
    for what in ["rule", "provider", "project", "folder", "caller", "role"] {
        let e = Env::new().await;
        e.in_folders(&["top", "eng"]).await;
        e.new_folder("side", None).await;
        e.put(checked, json!({})).await;
        let revision = e.store.get(&at(checked)).await.unwrap().unwrap().revision;
        let stamp = Stamp {
            key: at(checked),
            revision: Some(revision),
        };
        // On the folder that is at the top at first.
        let granted = e.grant_in("top", "editor", "vera", None).await;
        let grant = put(&granted, e.value(&granted).await.unwrap());
        e.writes(e.revoke_in("top", &granted).await).await;
        let of_org = e.state_again(&org()).await;
        let mut writes = match what {
            "rule" => {
                let rule = e.rule_on(&org(), "r").await.to_string().into_bytes();
                vec![of_org, put(&rule_key("r"), rule)]
            }
            "provider" => {
                let mut off = provider(&org(), IDP);
                off["spec"]["disabled"] = json!(true);
                vec![of_org, put(IDP_KEY, off.to_string().into_bytes())]
            }
            "project" => e.move_of_web(Some("side")).await,
            "folder" => e.move_of_folder("eng", Some("side")).await,
            "role" => {
                let key = at(&e.grant(&web(), "editor", "vera").await);
                vec![e.state_again(&web()).await, Operation::Delete { key }]
            }
            _ => vec![Operation::Delete { key: at(checked) }],
        };
        if what != "role" {
            writes.extend([e.state_again(folder("top")).await, grant]);
        }

        let vera = Who::User(e.user("vera").0);
        let (read, reads) = e.read_with(&vera, Some(&stamp), [writes]).await;
        let read = read.unwrap();
        assert_eq!(reads, 4, "{what}");
        let (on, asked) = (
            torngat_iam::Scope::Project {
                org: "acme",
                project: "web",
            },
            Permission::NetworkNetworksCreate,
        );
        let decided = Roles::default().decide(&read.facts, &vera, asked, on);
        let allowed = matches!(decided.unwrap(), Outcome::Allow { .. });
        // That a caller is checked against something else now is for the gate to see, in what was read.
        let same_caller = read.checked == Some(stamp);
        assert_eq!(
            (allowed, same_caller),
            match what {
                "caller" => (true, false),
                _ => (false, true),
            }
        );
        e.store.shutdown().await.unwrap();
    }
}

/// While what the first read finds keeps changing both are made again, three times in all, and then
/// nothing is decided. No place is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_view_that_keeps_changing_is_given_up() {
    let e = Env::new().await;
    e.in_folders(&["eng"]).await;
    let vera = Who::User(e.user("vera").0);
    let moved = vec![e.state_again(&org()).await];
    let twice = [moved.clone(), Vec::new(), moved.clone(), Vec::new()];
    let (read, reads) = e.read_with(&vera, None, twice.clone()).await;
    assert_eq!((read.unwrap().nodes.len(), reads), (3, 6));
    let thrice = twice.into_iter().chain([moved]);
    let (read, reads) = e.read_with(&vera, None, thrice).await;
    assert!(matches!(read, Err(ApiError::PermissionUnread)));
    assert_eq!(reads, 6);
    assert_eq!(places(&e.st.loads), (SETS, FOLDER_SETS));
    e.store.shutdown().await.unwrap();
}

/// The places that are free for the first read and for the second.
fn places(loads: &Loads) -> (usize, usize) {
    let [first, second] = [&loads.sets, &loads.folder_sets].map(|of| of.available_permits());
    (first, second)
}

/// A decision holds a place for each of its reads until it is made. When its caller goes away the second
/// read keeps its own until it ends; and when none is free for it, the first is given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_places_of_both_reads_are_given_back() {
    let e = Env::new().await;
    e.in_folders(&["eng"]).await;
    let held = Held::new(&e.store);
    let seam = e.st.seam.clone().with_read_index(held.clone());
    let loads = Loads::with(1, 1, Duration::from_secs(20));
    let vera = Who::User(e.user("vera").0);
    let gone = {
        let (loads, seam, vera) = (loads.clone(), seam.clone(), vera.clone());
        tokio::spawn(async move {
            let read = loads.read(&seam, &vera, &web(), None, false, None).await;
            drop(read);
        })
    };
    held.go.add_permits(1);
    held.until_entered(2).await;
    assert_eq!(places(&loads), (0, FOLDER_SETS - 1));
    gone.abort();
    assert!(gone.await.unwrap_err().is_cancelled());
    assert_eq!(places(&loads), (1, FOLDER_SETS - 1));
    held.go.add_permits(1);
    let back = async {
        while places(&loads).1 < FOLDER_SETS {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let back = tokio::time::timeout(Duration::from_secs(10), back).await;
    back.unwrap();

    held.go.add_permits(2);
    let found = loads.read(&seam, &vera, &web(), None, false, None).await;
    let found = found.unwrap();
    assert_eq!(places(&loads), (0, FOLDER_SETS - 1));
    drop(found);
    assert_eq!(places(&loads), (1, FOLDER_SETS));

    let all = u32::try_from(FOLDER_SETS).unwrap();
    let all = loads.folder_sets.clone().acquire_many_owned(all).await;
    let mut short = loads.clone();
    short.within = Duration::from_millis(200);
    held.go.add_permits(1);
    let refused = short.read(&seam, &vera, &web(), None, false, None).await;
    assert!(matches!(refused, Err(ApiError::PermissionUnread)));
    assert_eq!(places(&loads), (1, 0));
    drop(all);
    e.store.shutdown().await.unwrap();
}

/// What the second read takes at most fits the bounds of a [`ReadSet`], by the bounds of what is read, for
/// a guest in the deepest folder of an organization with as many as there can be.
#[test]
fn the_second_read_s_worst_case_fits_its_bound() {
    // A state key and its key. The caller's record is that of a session or, once, of a provider.
    const STATE: usize = 512;
    const RECORD: usize = 128 << 10;
    let long = |n: usize| name(&format!("n{n:x<62}"));
    let (id, mut tree) = (
        |n: usize| Uuid::from_u128(u128::MAX - n as u128),
        FolderTree::default(),
    );
    for n in 0..MAX_FOLDERS_PER_ORGANIZATION {
        let parent = (0..MAX_FOLDER_DEPTH)
            .contains(&n)
            .then(|| n.checked_sub(1).map(long));
        tree.add(long(n), id(n), parent.unwrap_or(Some(long(0))))
            .unwrap();
    }
    let value = tree.encode().unwrap().unwrap();
    let stamp = |key: Key| Stamp {
        key,
        revision: Some(1),
    };
    let read = |of: Node| NodeRead {
        stamp: stamp(state_key(&of).unwrap()),
        state: None,
        of,
    };
    let project = read(Node::Project {
        org: long(0),
        project: long(0),
    });
    let in_folder = long(MAX_FOLDER_DEPTH - 1);
    let stored = Versioned { value, revision: 1 };
    let above = Above::of(&project, Some(&in_folder), at(TREE), Some(stored));
    let first = Loaded {
        nodes: vec![read(Node::Organization { org: long(0) }), project],
        checked: Some(stamp(at("iam/caller"))),
        at_home: Some(AtHome {
            holds: true,
            stamps: ["iam/home", "iam/session"].map(|key| stamp(at(key))).into(),
            freeze: None,
            outside: None,
        }),
        ..Loaded::default()
    };
    let set = above.unwrap().unwrap().set(&first).unwrap();
    assert_eq!((set.keys().len(), set.prefixes().len()), (10, 4));
    assert!(set.keys().len() <= MAX_SET_KEYS);
    let row = set.prefixes()[0].as_str().len() + 1 + Uuid::max().to_string().len();
    let row = row + MAX_ROLE_BINDING_RECORD_LEN;
    let of_folder = STATE + MAX_ROLE_BINDINGS_PER_NODE * row + MAX_CONDITION_BYTES_PER_NODE;
    let of_guest = STATE + 512 + MAX_SESSION_RECORD_LEN;
    let worst = MAX_FOLDER_DEPTH * of_folder + 2 * STATE + MAX_FOLDER_TREE_LEN + RECORD + of_guest;
    assert!(worst <= MAX_SET_BYTES, "{worst}");
}

impl Env {
    /// The status of eddy's change of a network of `web`, with these writes made between its decision and
    /// its handler's first read. A change that is refused writes nothing.
    async fn eddy_writes(&self, change: impl AsyncFnOnce() -> Vec<Operation>) -> u16 {
        let asked = in_project()[1].clone();
        assert_eq!((asked.0, asked.1), ("PATCH", NETWORK));
        let before = self.values().await;
        let change = async || self.writes(change().await).await;
        let (status, body) = self.call_then(self.user("eddy"), asked, change).await;
        let changed = self.values().await != before;
        assert_eq!(changed, status == StatusCode::OK, "{status}: {body}");
        status.as_u16()
    }
}

/// A role taken away on any folder above between the decision and the commit refuses the write. A change
/// of another's role there does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_taken_away_on_a_folder_stops_a_write() {
    for of in FOUR {
        let e = Env::filled().await;
        e.in_folders(&FOUR).await;
        let given = e.grant_in(of, "editor", "eddy", None).await;
        let taken = async || e.revoke_in(of, &given).await;
        assert_eq!(e.eddy_writes(taken).await, 403, "{of}");
        e.grant_in(of, "editor", "eddy", None).await;
        let other = async || vec![e.state_again(folder(of)).await];
        assert_eq!(e.eddy_writes(other).await, 200, "{of}");
        e.store.shutdown().await.unwrap();
    }
}

/// A move that takes the project out from under the role refuses the write. One that leaves the role where
/// it reaches the project does not, though the chain is another one then, longer or shorter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_above_a_project_stops_only_who_loses_the_role() {
    // The role is on `core`, which is in `eng` and has `team` in it.
    for (moved, into, want) in [
        ("core", None, 200),
        ("core", Some("side"), 200),
        ("team", None, 403),
        ("apps", Some("core"), 200),
        ("web", None, 403),
        ("web", Some("side"), 403),
        ("web", Some("core"), 200),
    ] {
        let e = Env::filled().await;
        e.in_folders(&FOUR).await;
        e.new_folder("side", None).await;
        e.grant_in("core", "editor", "eddy", None).await;
        let change = async || match moved {
            "web" => e.move_of_web(into).await,
            of => e.move_of_folder(of, into).await,
        };
        let status = e.eddy_writes(change).await;
        assert_eq!(status, want, "{moved} into {into:?}");
        e.store.shutdown().await.unwrap();
    }
    // What is done to other folders changes the tree alone. The write is made on the first decision: made
    // again, that would be refused by this tree.
    let e = Env::filled().await;
    e.in_folders(&FOUR).await;
    e.grant_in("core", "editor", "eddy", None).await;
    let elsewhere = async || vec![put(TREE, b"[]".to_vec())];
    assert_eq!(e.eddy_writes(elsewhere).await, 200);
    e.store.shutdown().await.unwrap();
}

/// The conditions on the folders are asked before the project's, in requests of their own: whoever
/// administers the project neither takes the time or the answers of theirs, nor has another tag meant by
/// the names in them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_s_conditions_do_not_hold_up_a_folder_s() {
    let mut e = Env::new().await;
    // Of a request with one that takes long there is no answer in time.
    let program = e.judged_by(|r| {
        let of = texts(r);
        let is_slow = of.contains(&"a slow one");
        (!is_slow).then(|| of.iter().map(|_| json!({"value": true})).collect())
    });
    let env = e.does("POST", super::tags::KEYS, super::tags::env_key());
    let env = env.await;
    e.tagged(&org(), &env, "prod", None).await;
    e.in_folders(&["eng", "team"]).await;
    let mut means = naming(&env, Some("prod"));
    means["formula"]["text"] = json!("of the folder");
    // The same value by another name.
    let mut another = means.clone();
    another["formula"]["text"] = json!("another name");
    another["formula"]["tags"][0]["values"][0]["name"] = json!("dev");
    for (who, on_project) in [("slow", cond("a slow one")), ("tag", another)] {
        e.grant_in("eng", "viewer", who, Some(means.clone())).await;
        e.grant_under(&web(), "viewer", who, on_project).await;
        let (status, v) = e.says(e.user(who), ("GET", NETWORKS, json!({}))).await;
        assert_eq!(status, 200, "{who}: {v}");
        // The project's are not needed then.
        assert_eq!(texts(program.asked().last().unwrap()), ["of the folder"]);
    }
    e.store.shutdown().await.unwrap();
}

/// All the conditions that the chain of a project in four folders can have are asked in one decision, in
/// requests that the program takes: the organization's and the deny rules' together, then each folder's
/// from the top in one of its own, and the project's last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_conditions_on_every_folder_are_asked() {
    let mut e = Env::new().await;
    let program = e.judged_by(|r| {
        let no = texts(r).iter().map(|_| json!({"value": false})).collect();
        Some(no)
    });
    e.in_folders(&FOUR).await;
    let mut n = 0;
    let mut next = || {
        n += 1;
        cond(&format!("{n} == 0"))
    };
    for _ in 0..MAX_CONDITIONS_PER_NODE {
        for on in [org(), web()] {
            e.grant_under(&on, "editor", "eve", next()).await;
        }
        for of in FOUR {
            e.grant_in(of, "editor", "eve", Some(next())).await;
        }
    }
    for i in 0..MAX_DENY_RULES_PER_ORGANIZATION {
        e.rule_naming(&web(), &format!("r{i}"), next()).await;
    }
    let (status, body) = e
        .says(e.user("eve"), ("POST", NEW_NETWORK, network()))
        .await;
    assert_eq!(status, 403, "{body}");
    let asked = program.asked();
    let each: Vec<_> = asked.iter().map(|r| texts(r).len()).collect();
    assert_eq!(each, [32; 7]);
    // The first two are asked at once. In each round above the organization's was made first, the
    // project's next and then the folders'.
    for (request, place) in asked[2..].iter().zip([3, 4, 5, 6, 2]) {
        let its = |round: usize| format!("{} == 0", round * 6 + place);
        let want: BTreeSet<_> = (0..MAX_CONDITIONS_PER_NODE).map(its).collect();
        let got: BTreeSet<_> = texts(request).into_iter().map(str::to_owned).collect();
        assert_eq!(got, want);
    }
    let all: BTreeSet<_> = asked.iter().flat_map(texts).collect();
    assert_eq!(all.len(), MAX_FORMULAS_ASKED);
    e.store.shutdown().await.unwrap();
}
