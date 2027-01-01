//! `Project.End` (#555 R3-3c) on a store of its own: what it checks, its one write, and what it
//! says. With the API's delete: `crates/apiserver/tests/project_guard.rs`; with `Volume.Key` and
//! the leader's pass: `crates/controller/tests/project_key_model.rs`.

use time::OffsetDateTime;
use torngat_api::tenancy::{State, StateKey};

use super::*;
use crate::project_key::{LiveProjectKey, ProjectKeyRecord};

/// The bytes of every wrapped key of these tests, and of a platform key's id.
const WRAPPED: &str = "c0ffee";
const PLATFORM: &str = "5ec4e7";

fn scope(project: &str) -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n(project),
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap()
}

struct World {
    store: Store,
    seam: Seam,
    _dir: TempDir,
}

impl World {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = open(dir.path()).await;
        Self {
            seam: Seam::serving(store.clone(), None).for_customers(),
            store,
            _dir: dir,
        }
    }

    async fn put(&self, at: &str, value: impl Into<Vec<u8>>) -> u64 {
        let put = self.store.put(key(at), value.into(), Precondition::None);
        put.await.unwrap()
    }

    /// The state key of `project`, whose uid is `uid`: its revision.
    async fn state(&self, project: &str, uid: Uuid, state: State) -> u64 {
        let value = StateKey { uid, state }.encode().unwrap();
        self.put(
            &format!("tenancy/state/orgs/acme/projects/{project}"),
            value,
        )
        .await
    }

    /// The project `project`, marked for deletion: its uid and its mark.
    async fn marked(&self, project: &str) -> (Uuid, u64) {
        let uid = Uuid::now_v7();
        self.put(&format!("tenancy/orgs/acme/projects/{project}"), "{}")
            .await;
        (uid, self.state(project, uid, State::Deleting(now())).await)
    }

    /// The live key record of the project `uid`, made for `project`: the key's id.
    async fn project_key(&self, uid: Uuid, project: &str) -> Uuid {
        let id = Uuid::now_v7();
        let live = ProjectKeyRecord::Live(LiveProjectKey {
            scope: scope(project),
            id,
            platform_key: PLATFORM.into(),
            wrapped: serde_json::from_value(json!(WRAPPED)).unwrap(),
        });
        self.put(&format!("keys/projects/{uid}"), live.encode(uid).unwrap())
            .await;
        id
    }

    /// The key record of a volume `v1` of `project` under the project key `id`, live or not: its uid.
    async fn volume_key(&self, project: &str, id: Uuid, live: bool) -> Uuid {
        let uid = Uuid::now_v7();
        self.put(
            &format!("keys/volumes/{uid}"),
            volume_record(project, id, live),
        )
        .await;
        uid
    }

    async fn record(&self, uid: Uuid) -> Option<ProjectKeyRecord> {
        let at = key(&format!("keys/projects/{uid}"));
        let v = self.store.get(&at).await.unwrap()?;
        Some(ProjectKeyRecord::decode(uid, &v.value).unwrap())
    }

    /// Asks the end of `project` and checks that it is refused with nothing written.
    async fn refused(&self, project: &str, uid: Uuid, marked: u64) -> OpError {
        let before = self.store.export().await.unwrap();
        let r = self.seam.end_project(&scope(project), uid, marked).await;
        assert_eq!(self.store.export().await.unwrap(), before, "{r:?}");
        r.unwrap_err()
    }

    async fn end(&self, project: &str, uid: Uuid, marked: u64) {
        let r = self.seam.end_project(&scope(project), uid, marked).await;
        r.unwrap();
        for at in ["tenancy", "tenancy/state"] {
            let at = key(&format!("{at}/orgs/acme/projects/{project}"));
            assert_eq!(self.store.get(&at).await.unwrap(), None, "{at:?}");
        }
    }

    async fn remove(&self, at: &str) {
        let removed = self.store.delete(key(at), Precondition::None);
        removed.await.unwrap();
    }

    async fn is_live(&self, uid: Uuid) -> bool {
        matches!(self.record(uid).await, Some(ProjectKeyRecord::Live(_)))
    }

    /// The end of `web`, with `between` between its reads and its write.
    async fn end_while(
        &self,
        uid: Uuid,
        marked: u64,
        between: impl AsyncFnMut(),
    ) -> Result<(), OpError> {
        operations::end_between(&self.store, &scope("web"), uid, marked, now(), between).await
    }

    async fn close(self) {
        self.store.shutdown().await.unwrap();
    }
}

fn volume_record(project: &str, id: Uuid, live: bool) -> Vec<u8> {
    let wrapped = live.then_some(WRAPPED);
    json!({"scope": scope(project), "name": "v1", "project_key": id, "wrapped": wrapped})
        .to_string()
        .into_bytes()
}

fn text(e: OpError) -> String {
    match e {
        OpError::Refused(why) => why,
        e => panic!("{e:?}"),
    }
}

/// A project with a volume's object is not ended, and the refusal names the volume; another
/// project's volume, of a name that begins as this one's, is no reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_refuses_a_project_with_a_volume() {
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    w.project_key(uid, "web").await;
    w.put("storage/orgs/acme/projects/web2/volumes/other", "{}")
        .await;
    let at = "storage/orgs/acme/projects/web/volumes/data";
    w.put(at, "{}").await;
    let why = text(w.refused("web", uid, marked).await);
    assert_eq!(
        why,
        "orgs/acme/projects/web has the volume data: delete it first"
    );
    w.remove(at).await;
    w.end("web", uid, marked).await;
    w.close().await;
}

/// No project is ended while a volume key record still holds a key that names the project's key, or
/// its path (also one under another project's key, or where the project has no key record): the
/// volume is named, one that is not in the project in the log only, with its place. Once every such
/// record is a tombstone, it is ended; another project's live volume keys are no reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_refuses_a_project_with_a_live_volume_key() {
    keep_the_log();
    let w = World::new().await;
    for (has_key, by_path) in [(true, true), (true, false), (false, true)] {
        let (uid, marked) = w.marked("web").await;
        let id = match has_key {
            true => w.project_key(uid, "web").await,
            false => Uuid::now_v7(),
        };
        w.volume_key("web", id, false).await;
        w.volume_key("api", Uuid::now_v7(), true).await;
        let volume = match by_path {
            true => w.volume_key("web", Uuid::now_v7(), true).await,
            false => w.volume_key("api", id, true).await,
        };
        let why = text(w.refused("web", uid, marked).await);
        let want = match by_path {
            true => format!(
                "orgs/acme/projects/web still has the key of volume {volume} (v1), which is gone: \
                 the controller destroys that key in a minute or so. Send the delete again then."
            ),
            false => "the key of orgs/acme/projects/web still wraps the key of a volume that is \
                      not in it: the controller's log names the volume"
                .into(),
        };
        assert_eq!(why, want);
        let said = logged(&volume.to_string());
        let place = match by_path {
            true => "orgs/acme/projects/web/volumes/v1",
            false => "orgs/acme/projects/api/volumes/v1",
        };
        assert!(
            said.len() == 1 && said[0].contains("WARN") && said[0].contains(place),
            "{said:?}"
        );
        let at = format!("keys/volumes/{volume}");
        w.put(&at, volume_record("web", id, false)).await;
        w.end("web", uid, marked).await;
    }
    w.close().await;
}

/// All volume key records are read, past the first page of a listing: the last one alone keeps the
/// project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_reads_every_volume_key() {
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    let id = w.project_key(uid, "web").await;
    let at = |i: usize| key(&format!("keys/volumes/{}", Uuid::from_u128(i as u128 + 1)));
    let last = torngat_store::MAX_LIST;
    let all: Vec<usize> = (0..=last).collect();
    for page in all.chunks(torngat_store::MAX_OPERATIONS) {
        let put = |i: &usize| Operation::Put {
            key: at(*i),
            value: volume_record("web", id, *i == last),
        };
        let txn = Transaction::new(vec![], page.iter().map(put).collect());
        w.store.transact(txn).await.unwrap();
    }
    let why = text(w.refused("web", uid, marked).await);
    assert!(why.contains(&Uuid::from_u128(last as u128 + 1).to_string()));
    w.put(at(last).as_str(), volume_record("web", id, false))
        .await;
    w.end("web", uid, marked).await;
    w.close().await;
}

/// A mark that is not the state key's any more is a conflict: the state was put back, or marked
/// again, since; a project that is not there is not found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_refuses_a_state_at_another_revision() {
    let w = World::new().await;
    let (uid, first) = w.marked("web").await;
    w.project_key(uid, "web").await;
    let again = w.state("web", uid, State::Deleting(now())).await;
    for marked in [first, 0, again + 1] {
        let e = w.refused("web", uid, marked).await;
        assert!(matches!(e, OpError::Conflict(_)), "{e:?}");
    }
    w.end("web", uid, again).await;
    let e = w.refused("web", uid, again).await;
    assert!(matches!(e, OpError::NotFound(_)), "{e:?}");
    w.close().await;
}

/// A project that is active, or of another uid than the one asked, is not ended, also at the
/// revision its state key has; nor is what is no project.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_refuses_a_project_not_being_deleted() {
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    w.project_key(uid, "web").await;
    let e = w.refused("web", Uuid::now_v7(), marked).await;
    assert!(matches!(e, OpError::Conflict(_)), "{e:?}");
    let active = w.state("web", uid, State::Active).await;
    let e = w.refused("web", uid, active).await;
    assert!(matches!(e, OpError::Conflict(_)), "{e:?}");
    for scope in [Scope::Platform, Scope::Organization { org: n("acme") }] {
        let r = w.seam.end_project(&scope, uid, active).await;
        assert!(matches!(r, Err(OpError::Invalid(_))), "{r:?}");
    }
    w.close().await;
}

/// A suspended project is not ended, whatever the suspension's record holds: neither one suspended before the
/// end nor one suspended between its reads and its write, whose key is still live then. The refusal
/// says so. A suspension resumed again before the end asks why lets it go on, and a suspension of the
/// organization or of another project does not hold it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_project_keeps_its_key() {
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    w.project_key(uid, "web").await;
    let suspension = "holds/orgs/acme/projects/web";
    let is_suspended = "orgs/acme/projects/web is suspended by the platform's operator";
    w.put("holds/orgs/acme", "no record").await;
    w.put("holds/orgs/acme/projects/api", "no record").await;

    let between = async || {
        w.put(suspension, "no record").await;
    };
    let r = w.end_while(uid, marked, between).await;
    assert!(w.is_live(uid).await, "{r:?}");
    assert_eq!(text(r.unwrap_err()), is_suspended);
    let state = key("tenancy/state/orgs/acme/projects/web");
    let now = w.store.get(&state).await.unwrap().unwrap();
    assert_eq!(now.revision, marked);
    assert_eq!(text(w.refused("web", uid, marked).await), is_suspended);
    w.remove(suspension).await;

    let (arm, armed) = tokio::sync::oneshot::channel();
    let mut arm = Some(arm);
    let between = async || {
        if let Some(arm) = arm.take() {
            w.put(suspension, "no record").await;
            let _ = arm.send(w.store.pause_next_get(key(suspension)));
        }
    };
    let end = w.end_while(uid, marked, between);
    let others = async {
        let (reached, release) = armed.await.unwrap();
        reached.await.unwrap();
        w.remove(suspension).await;
        release.send(()).unwrap();
    };
    let (r, ()) = tokio::join!(end, others);
    r.unwrap();
    assert!(!w.is_live(uid).await);
    w.close().await;
}

/// The end is one write: the project's record and its state key are gone, and in the place of its
/// key is a tombstone that says the key's id and the time, and no name, no wrapped key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_writes_the_tombstone_and_removes_the_project_in_one_write() {
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    let id = w.project_key(uid, "web").await;
    let mut others = w.store.export().await.unwrap();
    let mut watch = w.store.watch(prefix("tenancy"));
    operations::end_project(&w.store, &scope("web"), uid, marked, now())
        .await
        .unwrap();
    let at = key(&format!("keys/projects/{uid}"));
    let tombstone = w.store.get(&at).await.unwrap().unwrap();
    assert_eq!(
        String::from_utf8(tombstone.value.clone()).unwrap(),
        format!(
            r#"{{"v":1,"project":"{uid}","id":"{id}","destroyed":"{}"}}"#,
            "2026-12-14T10:00:00Z"
        )
    );
    for _ in 0..2 {
        assert_eq!(watch.next().await.unwrap().revision, tombstone.revision);
    }
    // Nothing else of the store changed.
    others.retain(|(k, _)| k.keyspace() != "tenancy" && *k != at);
    others.push((at, tombstone));
    others.sort_by(|(a, _), (b, _)| a.cmp(b));
    assert_eq!(w.store.export().await.unwrap(), others);
    w.close().await;
}

/// A project that never had a key gets a tombstone too, without a key's id: no key is ever made for
/// its uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_project_without_a_key_gets_a_tombstone() {
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    w.end("web", uid, marked).await;
    let r = w.record(uid).await.unwrap();
    assert!(matches!(r, ProjectKeyRecord::Destroyed { id: None, .. }));
    w.close().await;
}

/// The end takes a project out of the list of its folder (#559), by its record as it is at the write: of
/// the entries of its name, the one of the folder that the record names. When the record cannot be read,
/// or is not there, the project ends all the same, and each entry of its name in the organization goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_takes_a_project_out_of_its_folder() {
    let w = World::new().await;
    let entry = |org: &str, folder: &str, project: &str| {
        format!("tenancy/orgs/{org}/infolder/{folder}/{project}")
    };
    let record = |parent: Option<&str>| {
        let mut project = torngat_api::view::samples::project();
        project.spec.parent = parent.map(n);
        serde_json::to_vec(&project).unwrap()
    };
    let of_others = [
        entry("acme", "eng", "web2"),
        entry("acme2", "eng", "web"),
        entry("acme", "web", "api"),
    ];
    let of_web = ["eng", "ops", "team"].map(|folder| entry("acme", folder, "web"));
    let at = "tenancy/orgs/acme/projects/web";
    let is_there = async |at: &str| w.store.get(&key(at)).await.unwrap().is_some();
    for (stored, ended) in [
        (Some(record(Some("ops"))), [false, true, false]),
        (Some(record(None)), [false; 3]),
        (Some(b"[".to_vec()), [true; 3]),
        (None, [true; 3]),
    ] {
        let (uid, marked) = w.marked("web").await;
        match stored {
            Some(stored) => {
                w.put(at, stored).await;
            }
            None => w.remove(at).await,
        }
        for entry in of_web.iter().chain(&of_others) {
            w.put(entry, "{}").await;
        }
        w.end("web", uid, marked).await;
        for (entry, ended) in of_web.iter().zip(ended) {
            assert_eq!(is_there(entry).await, !ended, "{entry}");
        }
        for entry in &of_others {
            assert!(is_there(entry).await, "{entry}");
        }
    }

    // Put in another folder between the end's reads and its write: it is read again.
    let (uid, marked) = w.marked("web").await;
    w.put(at, record(Some("ops"))).await;
    for entry in &of_web {
        w.put(entry, "{}").await;
    }
    let mut moved = false;
    let between = async || {
        if !std::mem::replace(&mut moved, true) {
            w.put(at, record(Some("team"))).await;
        }
    };
    w.end_while(uid, marked, between).await.unwrap();
    assert!(!is_there(&of_web[2]).await);
    assert!(is_there(&of_web[1]).await);

    // More of them than one write has room for: the project ends all the same, and the others stay.
    let (uid, marked) = w.marked("web").await;
    w.put(at, b"[".to_vec()).await;
    let many: Vec<_> = (10..25)
        .map(|i| entry("acme", &format!("d{i}"), "web"))
        .collect();
    for entry in many.iter().chain(&of_web) {
        w.put(entry, "{}").await;
    }
    w.end("web", uid, marked).await;
    for (i, entry) in many.iter().enumerate() {
        assert_eq!(is_there(entry).await, i >= 13, "{entry}");
    }
    w.close().await;
}

/// #553: a project that carries the uid of one of the platform's own organization, which has no key
/// yet, is ended and leaves no tombstone under it (owner's decision Q665 b), also when that one is on
/// a second page. A state key there that cannot be read stops nobody, and a project of that
/// organization ends as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_leaves_no_tombstone_under_the_uid_of_a_platform_project() {
    let w = World::new().await;
    let system = |p: &str| format!("tenancy/state/orgs/system/projects/{p}");
    let state = |uid, state| StateKey { uid, state }.encode().unwrap();
    w.put(&system("a-damaged"), "{}").await;
    for i in 0..torngat_store::MAX_LIST {
        let one = state(Uuid::now_v7(), State::Active);
        w.put(&system(&format!("p{i}")), one).await;
    }
    let (uid, marked) = w.marked("web").await;
    w.put(&system("tools"), state(uid, State::Active)).await;
    w.end("web", uid, marked).await;
    assert_eq!(w.record(uid).await, None);

    let (other, marked) = w.marked("db").await;
    w.end("db", other, marked).await;
    assert!(w.record(other).await.is_some());
    let marked = state(uid, State::Deleting(now()));
    let marked = w.put(&system("tools"), marked).await;
    let tools = Scope::Project {
        org: n("system"),
        project: n("tools"),
    };
    // The platform's own organization is the operators' program's.
    let operators = operators(&w.store, None);
    operators.end_project(&tools, uid, marked).await.unwrap();
    let record = w.record(uid).await;
    let ended = matches!(record, Some(ProjectKeyRecord::Destroyed { id: None, .. }));
    assert!(ended, "{record:?}");
    w.close().await;
}

/// A tombstone that is there already (a state key put back by hand or by a partial copy) stays as it
/// is, to the revision, and the project goes; the volume keys are read all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_leaves_an_existing_tombstone_as_it_is() {
    let w = World::new().await;
    let (uid, first) = w.marked("web").await;
    let id = w.project_key(uid, "web").await;
    w.end("web", uid, first).await;
    let at = key(&format!("keys/projects/{uid}"));
    let tombstone = w.store.get(&at).await.unwrap();
    let marked = w.state("web", uid, State::Deleting(now())).await;
    let volume = w.volume_key("web", id, true).await;
    text(w.refused("web", uid, marked).await);
    w.remove(&format!("keys/volumes/{volume}")).await;
    w.end("web", uid, marked).await;
    assert_eq!(w.store.get(&at).await.unwrap(), tombstone);
    w.close().await;
}

/// The key of a project is not destroyed by the end of another path that names its uid (which only a
/// taken-over serving program writes): its record stays as it is, live, and the other path is ended
/// alone (Q665 b). Of the volume keys, only those of the path that ends keep it: not those under the
/// key, which are the other project's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_project_key_is_not_destroyed_under_another_path() {
    let w = World::new().await;
    let (uid, _) = w.marked("web").await;
    let id = w.project_key(uid, "web").await;
    w.volume_key("web", id, true).await;
    let at = key(&format!("keys/projects/{uid}"));
    let live = w.store.get(&at).await.unwrap();

    w.put("tenancy/orgs/acme/projects/api", "{}").await;
    let forged = w.state("api", uid, State::Deleting(now())).await;
    let volume = w.volume_key("api", Uuid::now_v7(), true).await;
    let why = text(w.refused("api", uid, forged).await);
    assert!(why.contains(&volume.to_string()), "{why}");
    w.remove(&format!("keys/volumes/{volume}")).await;
    w.end("api", uid, forged).await;
    assert_eq!(w.store.get(&at).await.unwrap(), live);
    w.close().await;
}

/// The project's key record changed between the read and the write: nothing is written on the old
/// reading, and it is read again. One made for another path meanwhile stays, and this project ends
/// without a tombstone (Q665 b); one of the project itself is destroyed. A record that keeps
/// changing ends in a conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_key_record_changed_during_the_end_is_read_again() {
    let w = World::new().await;
    for made_for in ["web", "api"] {
        let (uid, marked) = w.marked("web").await;
        let mut made = None;
        let between = async || {
            if made.is_none() {
                made = Some(w.project_key(uid, made_for).await);
            }
        };
        w.end_while(uid, marked, between).await.unwrap();
        match (made_for, w.record(uid).await) {
            ("web", Some(ProjectKeyRecord::Destroyed { id, .. })) => assert_eq!(id, made),
            ("api", Some(ProjectKeyRecord::Live(k))) => {
                assert_eq!((k.scope, Some(k.id)), (scope("api"), made));
            }
            (_, r) => panic!("{made_for}: {r:?}"),
        }
        let state = key("tenancy/state/orgs/acme/projects/web");
        assert_eq!(w.store.get(&state).await.unwrap(), None);
    }

    let (uid, marked) = w.marked("web").await;
    let between = async || {
        w.project_key(uid, "web").await;
    };
    let r = w.end_while(uid, marked, between).await;
    assert!(matches!(r, Err(OpError::Conflict(_))), "{r:?}");
    assert!(w.is_live(uid).await);
    w.end("web", uid, marked).await;
    w.close().await;
}

/// `Volume.Key` writes a volume's key record on the state key's revision while it says active. So
/// none is made while the end reads, and a state put back to active for one, also when it is marked
/// again before the end's write, stops the end: the revision is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_key_made_during_the_scan_cannot_exist() {
    let w = World::new().await;
    let uid = Uuid::now_v7();
    let active = w.state("web", uid, State::Active).await;
    let marked = w.state("web", uid, State::Deleting(now())).await;
    let id = w.project_key(uid, "web").await;
    let state = key("tenancy/state/orgs/acme/projects/web");
    // As `Volume.Key` writes it, on the state key's revision `on`.
    let volume = key(&format!("keys/volumes/{}", Uuid::now_v7()));
    let make = async |on: u64| {
        let on = Condition::Revision {
            key: state.clone(),
            revision: on,
        };
        let put = Operation::Put {
            key: volume.clone(),
            value: volume_record("web", id, true),
        };
        w.store
            .transact(Transaction::new(vec![on], vec![put]))
            .await
    };
    let between = async || {
        let r = make(active).await;
        assert!(
            matches!(r, Err(StoreError::ConditionFailed { .. })),
            "{r:?}"
        );
        let active = w.state("web", uid, State::Active).await;
        make(active).await.unwrap();
        w.state("web", uid, State::Deleting(now())).await;
    };
    let r = w.end_while(uid, marked, between).await;
    assert!(matches!(r, Err(OpError::Conflict(_))), "{r:?}");
    assert!(w.is_live(uid).await);
    w.close().await;
}

/// A volume key record that does not decode is never taken for a tombstone or for none, also one
/// without its `wrapped`. It refuses the end of a project unless it is damaged in today's form and
/// says both whose key it needs and in which project its volume is, and neither is this one: then it
/// is no reason. What a newer version may have written refuses, wherever its volume is. An error
/// line names the volume each time; the refusal does not, as it may be another organization's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undecodable_volume_key_stops_the_end_and_is_named() {
    keep_the_log();
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    let id = w.project_key(uid, "web").await;
    let (web, api, other) = (scope("web"), scope("api"), Uuid::now_v7());
    let named = |volume: &str| {
        let said = logged(volume);
        assert!(said.iter().any(|l| l.contains("ERROR")), "{said:?}");
        for line in said {
            assert!(!line.contains(&id.to_string()), "{line}");
        }
    };
    let refusing = [
        json!({}),
        json!({"scope": web, "name": "v1", "project_key": other}),
        json!({"scope": web, "name": "v1", "project_key": other, "wrapped": 7}),
        json!({"scope": web, "name": "v1", "project_key": other, "wrapped": null, "v": 2}),
        json!({"scope": api, "name": "v1", "project_key": id}),
        json!({"scope": api, "name": "v1", "project_key": id, "wrapped": null, "v": 2}),
        json!({"name": "v1", "project_key": other, "wrapped": null}),
        json!({"scope": {"kind": "planet"}, "name": "v1", "project_key": other, "wrapped": null}),
        json!({"scope": api, "name": "v1", "wrapped": null}),
        json!({"scope": api, "name": "v1", "project_key": "x", "wrapped": null}),
        // Of another project, but in a form that may say more: that this project's key is needed.
        json!({"scope": api, "name": "v1", "project_key": other, "wrapped": WRAPPED, "v": 2}),
        json!({"scope": api, "name": "v1", "project_key": other, "wrapped": WRAPPED,
               "copies": [{"project_key": id}]}),
        json!({"scope": api, "name": "v1", "project_key": other, "wrapped": {"under": id}}),
        json!({"scope": api, "name": "v1", "project_key": other, "wrapped": [WRAPPED, id]}),
        json!({"scope": api, "name": {"key": id}, "project_key": other, "wrapped": WRAPPED}),
        json!({"scope": api, "name": "v1", "project_key": other, "wrapped": format!("v2:{id}")}),
    ];
    for bad in refusing
        .map(|r| r.to_string())
        .into_iter()
        .chain(["{".into()])
    {
        let volume = Uuid::now_v7().to_string();
        let at = format!("keys/volumes/{volume}");
        w.put(&at, bad.clone()).await;
        let why = text(w.refused("web", uid, marked).await);
        assert!(why.contains("cannot be read"), "{bad}: {why}");
        assert!(!why.contains(&volume), "{why}");
        named(&volume);
        w.remove(&at).await;
    }

    let others = [
        json!({"scope": api, "name": "v1", "project_key": other}),
        json!({"scope": api, "name": "v1", "project_key": other, "wrapped": 7}),
        json!({"scope": api, "project_key": other, "wrapped": WRAPPED}),
    ];
    let mut volumes = Vec::new();
    for bad in others {
        let volume = Uuid::now_v7().to_string();
        w.put(&format!("keys/volumes/{volume}"), bad.to_string())
            .await;
        volumes.push(volume);
    }
    // They hide none that comes after them.
    let live = w.volume_key("web", id, true).await;
    let why = text(w.refused("web", uid, marked).await);
    assert!(why.contains(&live.to_string()), "{why}");
    w.remove(&format!("keys/volumes/{live}")).await;
    w.end("web", uid, marked).await;
    for volume in volumes {
        named(&volume);
    }
    w.close().await;
}

/// A project's key record, or its state key, that does not decode is neither absent nor destroyed:
/// an internal error, with an error line, nothing written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_project_key_stops_the_end() {
    keep_the_log();
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    let at = format!("keys/projects/{uid}");
    for bad in ["{}".to_owned(), format!(r#"{{"v":2,"project":"{uid}"}}"#)] {
        w.put(&at, bad).await;
        let e = w.refused("web", uid, marked).await;
        assert!(matches!(e, OpError::Internal(_)), "{e:?}");
    }
    assert_eq!(logged(&uid.to_string()).len(), 2);
    w.remove(&at).await;
    let state = "tenancy/state/orgs/acme/projects/web";
    let marked = w.put(state, format!(r#"{{"v":2,"uid":"{uid}"}}"#)).await;
    let e = w.refused("web", uid, marked).await;
    assert!(matches!(e, OpError::Internal(_)), "{e:?}");
    assert_eq!(logged(&uid.to_string()).len(), 3);
    w.close().await;
}

/// The audit line of an end says the uid, the key's id, the names and how many volume keys were
/// read; that of a refusal the uid and why. No line, no refusal and no answer holds a wrapped key
/// or the platform key's id, and no refusal the project key's id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_names_no_key_in_its_refusal() {
    keep_the_log();
    let w = World::new().await;
    let (uid, marked) = w.marked("web").await;
    let id = w.project_key(uid, "web").await;
    let volume = w.volume_key("web", id, true).await.to_string();
    let id = id.to_string();
    let why = text(w.refused("web", uid, marked).await);
    let said = logged(&uid.to_string());
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("WARN") && said[0].contains(&volume));
    for text in [&why, &said[0]] {
        assert!(!text.contains(&id), "{text}");
    }
    w.remove(&format!("keys/volumes/{volume}")).await;
    w.volume_key("api", Uuid::now_v7(), true).await;
    w.end("web", uid, marked).await;
    let said = logged(&uid.to_string());
    assert_eq!(said.len(), 2, "{said:?}");
    for part in [
        "INFO",
        "project key destroyed",
        &format!("key_id={id}"),
        "organization=acme",
        "project=web",
        "volume_keys_checked=1",
    ] {
        assert!(said[1].contains(part), "{part}: {}", said[1]);
    }
    let all = logged("");
    assert!(!all.iter().any(|l| l.contains(WRAPPED)), "{all:?}");
    assert!(!all.iter().any(|l| l.contains(PLATFORM)), "{all:?}");
    w.close().await;
}

/// Asked on a replica that does not lead, it answers so and writes nothing; the leader ends the
/// project.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_on_a_controller_that_does_not_lead_writes_nothing() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = scheduling::three(&net, &dirs).await;
    let leader = scheduling::ready_leader(&stores).await;
    let of = |store: &Store| World {
        store: store.clone(),
        seam: Seam::serving(store.clone(), None).for_customers(),
        _dir: TempDir::new().unwrap(),
    };
    let w = of(&leader);
    let (uid, marked) = w.marked("web").await;
    let before = w.store.export().await.unwrap();
    for s in stores.iter().filter(|s| s.id() != leader.id()) {
        let r = of(s).seam.end_project(&scope("web"), uid, marked).await;
        assert!(
            matches!(r, Err(OpError::Store(StoreError::NotLeader { .. }))),
            "{r:?}"
        );
    }
    assert_eq!(w.store.export().await.unwrap(), before);
    w.end("web", uid, marked).await;
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// What these tests logged.
static LOG: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

struct ToLog;

impl std::io::Write for ToLog {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn keep_the_log() {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(|| ToLog)
        .try_init();
}

/// The lines of this module's operation that name `what`.
fn logged(what: &str) -> Vec<String> {
    logged_by("operations::project", what)
}

/// The lines of `module` that name `what`, once [`keep_the_log`] ran.
pub(crate) fn logged_by(module: &str, what: &str) -> Vec<String> {
    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    let lines = log
        .lines()
        .filter(|l| l.contains(module) && l.contains(what));
    lines.map(str::to_owned).collect()
}
