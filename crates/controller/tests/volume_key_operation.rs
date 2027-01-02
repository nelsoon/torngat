//! `Volume.Key`, the controller program's operation that uses the platform key (#144 S2-3b,
//! owner's decisions Q363 a, Q365 c, Q367 a), asked as the control service asks it, on the
//! serving program's handle (`Controller.seam`, given the operation by `Controller::new`): its
//! refusals in the order the endpoint checked them, the count of the writes it proposed (with a
//! refusal too), its leadership guard, the tombstone rules on its own reads, a call cut after its
//! write, and what a taken-over serving program can do with it (S2-N7). Over the control
//! endpoint: `tests/storage.rs` (`each_key_refusal_keeps_its_code_and_its_message` and the key
//! tests before it); the charge of the writes to the node's budget:
//! `src/write_budget_calls.rs` and `tests/write_budget.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env_with, n, node_uid, project_key, set_phase};
use serde::Serialize;
use serde_json::json;
use torngat_api::Scope;
use torngat_api::node::Node;
use torngat_api::storage::{StoragePool, Volume, VolumePhase};
use torngat_controller::keys;
use torngat_controller::volume_keys::VolumeKeyRecord;
use torngat_seam::project_key::ProjectKeyRecord;
use torngat_seam::{OpError, VolumeKeyAnswer};
use torngat_store::{Key, Precondition, Store, StoreError, Versioned};
use uuid::Uuid;

fn web() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

fn api() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("api"),
    }
}

async fn put(store: &Store, key: Key, v: &impl Serialize) {
    store
        .put(key, serde_json::to_vec(v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

async fn get(store: &Store, key: &Key) -> Option<Versioned> {
    store.get(key).await.unwrap()
}

fn object(
    name: &str,
    scope: &Scope,
    spec: serde_json::Value,
    status: serde_json::Value,
) -> serde_json::Value {
    json!({
        "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": spec,
        "status": status,
    })
}

/// A pool of node `node`, on it by its id (as the API makes it) or on no node.
async fn pool(e: &Env, name: &str, node: &str, on_node: bool) -> StoragePool {
    let node_uid = on_node.then(|| node_uid(node));
    let o = object(
        name,
        &Scope::Platform,
        json!({"node": node, "driver": "lvm", "source": "data"}),
        json!({"node_uid": node_uid}),
    );
    put(&e.store, keys::storage_pool(&n(name)).unwrap(), &o).await;
    serde_json::from_value(o).unwrap()
}

/// A placed volume of `pool`, attached to an instance of its own (stopped), or to none.
async fn volume(e: &Env, scope: &Scope, name: &str, pool: &StoragePool, attached: bool) -> Volume {
    let user = format!("user-{name}");
    let i = object(
        &user,
        scope,
        json!({"vcpus": 1, "memory_mib": 64, "power_state": "stopped",
               "disks": [{"volume": name}]}),
        json!({}),
    );
    put(&e.store, keys::instance(scope, &n(&user)).unwrap(), &i).await;
    let attached_to: Option<Uuid> =
        attached.then(|| serde_json::from_value(i["metadata"]["uid"].clone()).unwrap());
    let v = object(
        name,
        scope,
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({
            "phase": "placed",
            "pool": {"name": pool.metadata.name, "uid": pool.metadata.uid},
            "attached_to": attached_to,
            "epoch": 1,
            "grants": common::grants(pool.spec.node.as_str(), attached_to),
        }),
    );
    let v: Volume = serde_json::from_value(v).unwrap();
    save(e, &v).await;
    v
}

async fn save(e: &Env, v: &Volume) {
    let at = keys::volume(&v.metadata.scope, &v.metadata.name).unwrap();
    put(&e.store, at, v).await;
}

/// `Volume.Key` for volume `v`, asked for node `node` (its id: the test node's).
async fn ask(e: &Env, node: &str, v: &Volume) -> VolumeKeyAnswer {
    e.ctl
        .seam
        .volume_key(
            n(node),
            node_uid(node),
            v.metadata.scope.clone(),
            v.metadata.name.clone(),
            v.metadata.uid,
            v.status.epoch,
        )
        .await
}

/// A refusal: the writes counted, its variant and its text.
fn refusal(a: VolumeKeyAnswer) -> (u8, &'static str, String) {
    let (kind, text) = match a.key {
        Ok(_) => panic!("a key was given ({} writes)", a.writes),
        Err(OpError::Denied(m)) => ("denied", m),
        Err(OpError::Refused(m)) => ("refused", m),
        Err(OpError::Lost(m)) => ("lost", m),
        Err(OpError::Conflict(m)) => ("conflict", m),
        Err(e) => panic!("{e:?}"),
    };
    (a.writes, kind, text)
}

/// The key: the writes counted and its 32 bytes.
fn given(a: VolumeKeyAnswer) -> (u8, [u8; 32]) {
    match a.key {
        Ok(k) => (a.writes, *k.expose()),
        Err(e) => panic!("refused ({} writes): {e:?}", a.writes),
    }
}

/// Every record under `keys/`.
async fn key_records(e: &Env) -> Vec<(Key, Versioned)> {
    e.store
        .list(&keys::all_keys().unwrap(), None, 1000)
        .await
        .unwrap()
}

/// A tombstone of volume `v`'s uid, as `Volume.DestroyKey` writes one: a key record without its
/// wrapped key.
fn tombstone(v: &Volume) -> VolumeKeyRecord {
    VolumeKeyRecord {
        scope: v.metadata.scope.clone(),
        name: v.metadata.name.clone(),
        project_key: Uuid::now_v7(),
        wrapped: None,
    }
}

fn not_on_node() -> (u8, &'static str, String) {
    (0, "denied", "volume is not on this node".into())
}

fn refused(text: &str) -> (u8, &'static str, String) {
    (0, "refused", text.into())
}

fn lost() -> (u8, &'static str, String) {
    (
        0,
        "lost",
        "the volume's key is gone: it is not made again".into(),
    )
}

/// Rows 5 to 10 of the re-check's table, each with its variant and its text (the node's code and
/// message through `op_status`), and a request wrong in two ways gets the first. No refusal counts
/// a write, and none leaves a record under `keys/`. Not tested: a formatted volume without a key
/// record whose uid has a tombstone cannot exist (a tombstone is a key record), so rows 9 and 10
/// never meet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operation_refuses_in_the_order_the_endpoint_did() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    set_phase(&e, "n2", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let mut v = volume(&e, &web(), "a", &p, true).await;
    let user = v.status.attached_to;

    // Row 5: another node's volume; a volume that does not exist; another uid.
    assert_eq!(refusal(ask(&e, "n2", &v).await), not_on_node());
    let mut other = v.clone();
    other.metadata.name = n("nope");
    assert_eq!(refusal(ask(&e, "n1", &other).await), not_on_node());
    let mut other = v.clone();
    other.metadata.uid = Uuid::now_v7();
    assert_eq!(refusal(ask(&e, "n1", &other).await), not_on_node());
    // Row 6: a node not in service.
    set_phase(&e, "n1", "decommissioned").await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("node is not active")
    );
    set_phase(&e, "n1", "active").await;
    // Row 7: not in use, by its phase or its deletion.
    v.status.phase = VolumePhase::Pending;
    save(&e, &v).await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("volume is not in use")
    );
    v.status.phase = VolumePhase::Ready;
    v.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    save(&e, &v).await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("volume is not in use")
    );
    v.metadata.delete_time = None;
    // Row 8: no instance uses it.
    common::use_on(&mut v, "n1", None);
    save(&e, &v).await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("no instance uses the volume")
    );
    common::use_on(&mut v, "n1", user);
    // Row 9: formatted, or its format started, without a key record.
    v.status.formatted = true;
    save(&e, &v).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), lost());
    v.status.formatted = false;
    v.status.format_started = true;
    save(&e, &v).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), lost());
    v.status.format_started = false;
    save(&e, &v).await;

    // Wrong in two ways: the first refusal.
    // Another node's volume that is also being deleted: row 5.
    let mut w = v.clone();
    w.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    save(&e, &w).await;
    assert_eq!(refusal(ask(&e, "n2", &w).await), not_on_node());
    // A node not active and a volume not in use: row 6.
    set_phase(&e, "n1", "decommissioned").await;
    assert_eq!(
        refusal(ask(&e, "n1", &w).await),
        refused("node is not active")
    );
    set_phase(&e, "n1", "active").await;
    // Being deleted and not attached: row 7.
    common::use_on(&mut w, "n1", None);
    save(&e, &w).await;
    assert_eq!(
        refusal(ask(&e, "n1", &w).await),
        refused("volume is not in use")
    );
    // Not attached, and formatted without a key record: row 8.
    w.metadata.delete_time = None;
    w.status.formatted = true;
    save(&e, &w).await;
    assert_eq!(
        refusal(ask(&e, "n1", &w).await),
        refused("no instance uses the volume")
    );
    assert!(key_records(&e).await.is_empty(), "no record made");

    // Row 10: a tombstone of its uid.
    save(&e, &v).await;
    let at = keys::volume_key(v.metadata.uid).unwrap();
    put(&e.store, at.clone(), &tombstone(&v)).await;
    let before = key_records(&e).await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("the volume's key is destroyed")
    );
    assert_eq!(
        key_records(&e).await,
        before,
        "the tombstone alone, as it was"
    );
    e.store.shutdown().await.unwrap();
}

/// The key of a volume goes only to the node that has its grant, asked with the grant's epoch, and
/// not once the grant ends: a node that read an older grant, or none, gets nothing, and nothing is
/// written for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_goes_only_to_a_grant_of_this_epoch() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let mut v = volume(&e, &web(), "a", &p, true).await;
    v.status.epoch = 2;
    v.status.grants[0].epoch = 2;
    save(&e, &v).await;
    let asked = async |epoch| {
        let mut with = v.clone();
        with.status.epoch = epoch;
        ask(&e, "n1", &with).await
    };
    let changed = refused("the volume's grant has changed");
    for epoch in [0, 1, 3] {
        assert_eq!(refusal(asked(epoch).await), changed, "{epoch}");
    }
    let mut ends = v.clone();
    ends.status.grants[0].ending = true;
    save(&e, &ends).await;
    assert_eq!(refusal(asked(2).await), changed, "ending");
    // Attached, but not granted; and granted to another node, or at another epoch than the volume's.
    let none = refused("no instance uses the volume");
    let mut not = v.clone();
    not.status.grants.clear();
    save(&e, &not).await;
    assert_eq!(refusal(asked(2).await), none, "not granted");
    not = v.clone();
    not.status.grants[0].node_uid = node_uid("n2");
    save(&e, &not).await;
    assert_eq!(refusal(asked(2).await), none, "another node's");
    not = v.clone();
    not.status.grants[0].epoch = 1;
    save(&e, &not).await;
    for epoch in [1, 2] {
        assert_eq!(refusal(asked(epoch).await), none, "an older grant");
    }
    assert!(key_records(&e).await.is_empty(), "no record made");
    save(&e, &v).await;
    assert_eq!(given(asked(2).await).0, 2, "the control");
    e.store.shutdown().await.unwrap();
}

/// The answer counts the writes the operation proposed: 2 for a project's first key (its
/// project's key record, then the volume's), 1 for another volume of that project, 0 once made.
/// A leader just deposed (it reads and writes, its confirmation is refused) gives no key and
/// counts the two records it made, which stay; confirmed again, it gives the key and writes
/// nothing. The leadership guard, through the operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_count_comes_with_the_key_and_with_a_refusal() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let a = volume(&e, &web(), "a", &p, true).await;
    let b = volume(&e, &web(), "b", &p, true).await;

    let (writes, key_a) = given(ask(&e, "n1", &a).await);
    assert_eq!(writes, 2);
    let (writes, key_b) = given(ask(&e, "n1", &b).await);
    assert_eq!(writes, 1);
    assert_ne!(key_a, key_b);
    assert_eq!(given(ask(&e, "n1", &a).await), (0, key_a));

    // A new project's first volume, on a leader just deposed.
    name_project(&e, &api(), Uuid::now_v7()).await;
    let c = volume(&e, &api(), "c", &p, true).await;
    e.store.refuse_confirmations(true);
    let answer = ask(&e, "n1", &c).await;
    assert_eq!(answer.writes, 2, "the two records it made");
    match answer.key {
        Err(OpError::Store(StoreError::NotLeader { .. })) => {}
        r => panic!("{r:?}"),
    }
    let project = get(&e.store, &project_key(&e.store, &api()).await).await;
    let record = get(&e.store, &keys::volume_key(c.metadata.uid).unwrap()).await;
    assert!(project.is_some() && record.is_some(), "both records stay");
    e.store.refuse_confirmations(false);
    let (writes, _) = given(ask(&e, "n1", &c).await);
    assert_eq!(writes, 0);
    assert_eq!(
        get(&e.store, &keys::volume_key(c.metadata.uid).unwrap()).await,
        record,
        "the record it made"
    );
    e.store.shutdown().await.unwrap();
}

/// A tombstone (a key record without its wrapped key) gives no key: refused, no write counted,
/// the record's revision as it was. The serving program's handle can neither write nor delete it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_key_is_made_for_a_destroyed_uid() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let at = keys::volume_key(v.metadata.uid).unwrap();
    put(&e.store, at.clone(), &tombstone(&v)).await;
    let before = get(&e.store, &at).await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("the volume's key is destroyed")
    );
    assert_eq!(get(&e.store, &at).await, before);
    let seam = &e.ctl.seam;
    let r = seam
        .put(
            at.clone(),
            serde_json::to_vec(&tombstone(&v)).unwrap(),
            Precondition::None,
        )
        .await;
    assert!(matches!(r, Err(StoreError::Refused(_))), "{r:?}");
    let r = seam.delete(at.clone(), Precondition::None).await;
    assert!(matches!(r, Err(StoreError::Refused(_))), "{r:?}");
    assert_eq!(get(&e.store, &at).await, before);
    e.store.shutdown().await.unwrap();
}

/// A volume record under another name, with the uid of a volume that has its key: refused as one that
/// is not on the node, no write counted, and the key record as it was (#571). The volume it was made
/// for still gets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volume_key_is_refused_under_another_volume_s_name() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    let before = key_records(&e).await;
    for (scope, name) in [(web(), "b"), (api(), "a")] {
        let mut other = volume(&e, &scope, name, &p, true).await;
        other.metadata.uid = v.metadata.uid;
        save(&e, &other).await;
        assert_eq!(refusal(ask(&e, "n1", &other).await), not_on_node());
        assert_eq!(key_records(&e).await, before);
    }
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));
    e.store.shutdown().await.unwrap();
}

/// A customers' record with the uid of a volume of the platform, or of its own organization, that has no
/// key yet (#571): a node that asks for that record's key gets none, and its deletion is refused; neither
/// leaves a key record under the uid, so the platform's volume still gets its first key. Also when the
/// platform's record does not decode as a volume. One whose uid cannot be read keeps no customer's
/// volume from its first key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_volume_s_uid_said_elsewhere_still_gets_its_first_key() {
    let (e, p, _) = ready().await;
    let tools = Scope::Project {
        org: n("system"),
        project: n("tools"),
    };
    name_project(&e, &tools, Uuid::now_v7()).await;
    for (i, scope) in [tools, Scope::Platform].into_iter().enumerate() {
        let real = volume(&e, &scope, "real", &p, true).await;
        let at = keys::volume(&scope, &n("real")).unwrap();
        let mut lie = volume(&e, &web(), "lie", &p, true).await;
        lie.metadata.uid = real.metadata.uid;
        let mut deleting = lie.clone();
        deleting.status.phase = VolumePhase::Deleting;
        let before = key_records(&e).await;
        let mut later = json!(real);
        later["status"]["phase"] = json!("resting");
        for record in [json!(real), later] {
            put(&e.store, at.clone(), &record).await;
            save(&e, &lie).await;
            assert_eq!(refusal(ask(&e, "n1", &lie).await), not_on_node());
            save(&e, &deleting).await;
            let seam = &e.ctl.seam;
            let r = seam
                .destroy_volume_key(&web(), &n("lie"), lie.metadata.uid)
                .await;
            assert!(matches!(r, Err(OpError::Refused(_))), "{r:?}");
            assert_eq!(key_records(&e).await, before);
        }
        put(&e.store, at, &"no record").await;
        let own = volume(&e, &web(), &format!("own-{i}"), &p, true).await;
        given(ask(&e, "n1", &own).await);
        save(&e, &real).await;
        given(ask(&e, "n1", &real).await);
    }
    e.store.shutdown().await.unwrap();
}

/// A volume `formatted`, or whose first format began, without a key record: refused with the
/// text the node shows, no write counted, and neither the volume's key record nor its project's
/// made (the check comes before the project's key is read or made).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_key_is_made_again_for_a_formatted_volume() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let mut v = volume(&e, &web(), "a", &p, true).await;
    for (formatted, started) in [(true, false), (false, true)] {
        v.status.formatted = formatted;
        v.status.format_started = started;
        save(&e, &v).await;
        assert_eq!(refusal(ask(&e, "n1", &v).await), lost());
        assert!(
            get(&e.store, &keys::volume_key(v.metadata.uid).unwrap())
                .await
                .is_none()
        );
        assert!(
            get(&e.store, &project_key(&e.store, &web()).await)
                .await
                .is_none(),
            "no project key either"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// A tombstone written between the operation's read of the volume's key record (absent) and its
/// write (here, while it reads its project's key record): its `Absent` write loses, it reads the
/// tombstone and refuses, as `Volume.DestroyKey` (or the leader's pass) left it. The lost write
/// is counted: the project's key was made before, so it is the one write of the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tombstone_written_between_the_read_and_the_write_gives_no_key() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let first = volume(&e, &web(), "first", &p, true).await;
    given(ask(&e, "n1", &first).await);
    let v = volume(&e, &web(), "a", &p, true).await;
    let at = keys::volume_key(v.metadata.uid).unwrap();
    let (reached, release) = e.store.pause_next_get(project_key(&e.store, &web()).await);
    let seam = e.ctl.seam.clone();
    let (scope, name, uid) = (
        v.metadata.scope.clone(),
        v.metadata.name.clone(),
        v.metadata.uid,
    );
    let call = tokio::spawn(async move {
        seam.volume_key(n("n1"), node_uid("n1"), scope, name, uid, 1)
            .await
    });
    reached.await.unwrap();
    e.store
        .put(
            at.clone(),
            serde_json::to_vec(&tombstone(&v)).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let written = get(&e.store, &at).await;
    release.send(()).unwrap();
    assert_eq!(
        refusal(call.await.unwrap()),
        (1, "refused", "the volume's key is destroyed".into())
    );
    assert_eq!(get(&e.store, &at).await, written, "the tombstone as it was");
    e.store.shutdown().await.unwrap();
}

/// A call cut once its write of the volume's key record is made, before it answers (the node
/// went away, the endpoint's bound): the record stays, and the next call gives the key it holds,
/// counting no write and leaving the record's revision as it was (spec E6, in one process).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_cut_after_its_write_leaves_the_record_and_the_next_call_makes_none() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let at = keys::volume_key(v.metadata.uid).unwrap();
    let (reached, release) = e.store.pause_after_next_put(at.clone());
    tokio::select! {
        a = ask(&e, "n1", &v) => panic!("answered: {a:?}"),
        r = reached => r.unwrap(),
    }
    // The call is dropped: its write is made, its answer lost.
    drop(release);
    let made = get(&e.store, &at).await;
    assert!(made.is_some(), "the record was made");
    let (writes, _) = given(ask(&e, "n1", &v).await);
    assert_eq!(writes, 0);
    assert_eq!(get(&e.store, &at).await, made);
    e.store.shutdown().await.unwrap();
}

/// Limit (S2-N7, spec H9): the controller program takes the serving program's word for the
/// caller. A taken-over serving program, through its handle alone, reads a node's name and id
/// from the node records, puts the volume's pool on that node and attaches the volume, and then
/// gets the volume's key. Each call is logged on the controller program's side. It could rewrite
/// the volume's phase and deletion the same way (the whole record is on its write list): any
/// volume whose key record is not a tombstone is in its reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_serving_program_that_writes_the_attachment_gets_the_key() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", false).await;
    let v = volume(&e, &web(), "a", &p, false).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), not_on_node());

    let seam = &e.ctl.seam;
    let node: Node = serde_json::from_slice(
        &seam
            .get(&keys::node(&n("n1")).unwrap())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    let mut pool = p.clone();
    pool.status.node_uid = Some(node.metadata.uid);
    let at = keys::storage_pool(&n("n1-data")).unwrap();
    seam.put(at, serde_json::to_vec(&pool).unwrap(), Precondition::None)
        .await
        .unwrap();
    let mut attached = v.clone();
    common::use_on(&mut attached, "n1", Some(Uuid::now_v7()));
    let at = keys::volume(&web(), &n("a")).unwrap();
    seam.put(
        at,
        serde_json::to_vec(&attached).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    let got = seam
        .volume_key(
            node.metadata.name.clone(),
            node.metadata.uid,
            web(),
            n("a"),
            v.metadata.uid,
            1,
        )
        .await;
    assert_eq!(given(got).0, 2, "the key, made for it");
    e.store.shutdown().await.unwrap();
}

/// Limit (S2-N7): `formatted` and `format_started` are fields of the volume's record, which the
/// serving program writes. For a volume whose key record is missing (a store restored without
/// it), a taken-over serving program clears `formatted` and `format_started` (here `formatted`,
/// the one set) and then has a new key made. The node's format rule does not protect the data by
/// itself (it starts from a `formatted` the controller does not have, which was cleared). What
/// protects a completed format is on the device: its header makes the first 16 MiB not zero, and
/// it has a key slot, so the node never wipes it as a cut format; the new key does not open it
/// (docs/SECURITY-NOTES.md, storage).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_serving_program_that_clears_formatted_has_a_key_made() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let mut v = volume(&e, &web(), "a", &p, true).await;
    v.status.formatted = true;
    save(&e, &v).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), lost());

    v.status.formatted = false;
    let at = keys::volume(&web(), &n("a")).unwrap();
    e.ctl
        .seam
        .put(at, serde_json::to_vec(&v).unwrap(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(given(ask(&e, "n1", &v).await).0, 2, "a key made");
    e.store.shutdown().await.unwrap();
}

// Project keys go by the project's uid (#555).

/// The state key of project `scope`: which project has the name now.
fn state_at(scope: &Scope) -> Key {
    torngat_seam::tenancy_state_key(scope).unwrap()
}

/// Gives the name of `scope` to the project `uid`, as the API's records say it.
async fn name_project(e: &Env, scope: &Scope, uid: Uuid) {
    put(&e.store, state_at(scope), &json!({"v": 1, "uid": uid})).await;
}

async fn key_record(e: &Env, v: &Volume) -> VolumeKeyRecord {
    let at = keys::volume_key(v.metadata.uid).unwrap();
    serde_json::from_slice(&get(&e.store, &at).await.unwrap().value).unwrap()
}

/// A project made under the name of one that is gone is another project: its first volume's key is
/// wrapped by a key of its own, never by the old project's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_project_of_a_deleted_name_has_another_key() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    name_project(&e, &web(), Uuid::now_v7()).await;
    let old = volume(&e, &web(), "a", &p, true).await;
    given(ask(&e, "n1", &old).await);
    let of_the_old = key_record(&e, &old).await.project_key;

    // The project's end: its volume, that volume's key, then its name.
    let at = keys::volume(&web(), &n("a")).unwrap();
    e.store.delete(at, Precondition::None).await.unwrap();
    torngat_controller::destroy_volume_keys_once(&e.store)
        .await
        .unwrap();
    e.store
        .delete(state_at(&web()), Precondition::None)
        .await
        .unwrap();

    name_project(&e, &web(), Uuid::now_v7()).await;
    let new = volume(&e, &web(), "a", &p, true).await;
    given(ask(&e, "n1", &new).await);
    assert_ne!(key_record(&e, &new).await.project_key, of_the_old);
    e.store.shutdown().await.unwrap();
}

/// What a disk is told whose project key cannot be found.
const NO_PROJECT_KEY: &str = "the key that wraps this disk's key is not there: the disk was made \
                              before project keys went by uid, or its project's key record is \
                              gone. This version cannot open it.";

/// The customers' program writes the state keys, so a taken-over one can give a project's name to
/// another uid (the serving program cannot since #571). That opens no volume: neither under a uid
/// that has no key, nor under one whose key is another project's. Nothing is written, and the
/// volume opens again once the state is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_customers_program_that_rewrites_a_state_key_opens_no_other_project_s_volume() {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let (of_web, of_api) = (Uuid::now_v7(), Uuid::now_v7());
    name_project(&e, &web(), of_web).await;
    name_project(&e, &api(), of_api).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    given(ask(&e, "n1", &volume(&e, &api(), "b", &p, true).await).await);
    let before = key_records(&e).await;

    for (uid, text) in [
        (Uuid::now_v7(), NO_PROJECT_KEY),
        (of_api, "the project's key is another project's"),
    ] {
        name_project(&e, &web(), uid).await;
        assert_eq!(refusal(ask(&e, "n1", &v).await), refused(text));
        assert_eq!(key_records(&e).await, before, "nothing written");
    }
    name_project(&e, &web(), of_web).await;
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));
    e.store.shutdown().await.unwrap();
}
/// Begins the delete of project `scope`, whose uid is `uid`.
async fn mark_project(e: &Env, scope: &Scope, uid: Uuid) {
    let state = json!({"v": 1, "uid": uid, "deleting": "2026-12-22T10:00:00Z"});
    put(&e.store, state_at(scope), &state).await;
}

/// The project `uid`'s key record.
async fn project_record(e: &Env, uid: Uuid) -> Option<ProjectKeyRecord> {
    let at = keys::project_key(uid).unwrap();
    let v = get(&e.store, &at).await?;
    Some(ProjectKeyRecord::decode(uid, &v.value).unwrap())
}

/// Destroys the project `uid`'s key, as the project's end will: its tombstone.
async fn end_project_key(e: &Env, uid: Uuid) {
    let at = time::OffsetDateTime::now_utc();
    let tombstone = ProjectKeyRecord::Destroyed { id: None, at };
    let value = tombstone.encode(uid).unwrap();
    let at = keys::project_key(uid).unwrap();
    e.store.put(at, value, Precondition::None).await.unwrap();
}

/// `Volume.Key` for `v`, asked by a task of its own.
fn asked(e: &Env, v: &Volume) -> tokio::task::JoinHandle<VolumeKeyAnswer> {
    let (seam, m) = (e.ctl.seam.clone(), v.metadata.clone());
    tokio::spawn(async move {
        seam.volume_key(n("n1"), node_uid("n1"), m.scope, m.name, m.uid, 1)
            .await
    })
}

/// `Volume.Key` for `v`, with `meanwhile` run between its read of the state key and its read of the
/// key record of the project `uid`.
async fn ask_while(
    e: &Env,
    v: &Volume,
    uid: Uuid,
    meanwhile: impl Future<Output = ()>,
) -> VolumeKeyAnswer {
    let at = keys::project_key(uid).unwrap();
    let (reached, release) = e.store.pause_next_get(at);
    let call = asked(e, v);
    reached.await.unwrap();
    meanwhile.await;
    release.send(()).unwrap();
    call.await.unwrap()
}

/// An environment with node `n1` active, its pool, and the project `web` under a uid of its own.
async fn ready() -> (Env, StoragePool, Uuid) {
    let e = env_with(Vec::new(), false, false).await;
    set_phase(&e, "n1", "active").await;
    let p = pool(&e, "n1-data", "n1", true).await;
    let uid = Uuid::now_v7();
    name_project(&e, &web(), uid).await;
    (e, p, uid)
}

/// The project's key is under its uid, with the project it was made for, and the volume's key
/// record names its id; nothing is under the project's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_key_is_found_by_uid() {
    let (e, p, uid) = ready().await;
    let v = volume(&e, &web(), "a", &p, true).await;
    given(ask(&e, "n1", &v).await);
    let Some(ProjectKeyRecord::Live(rec)) = project_record(&e, uid).await else {
        panic!("no live record");
    };
    assert_eq!(rec.scope, web());
    assert_eq!(rec.id, key_record(&e, &v).await.project_key);
    let mut want = vec![
        keys::project_key(uid).unwrap(),
        keys::volume_key(v.metadata.uid).unwrap(),
    ];
    want.sort();
    let found: Vec<Key> = key_records(&e).await.into_iter().map(|(k, _)| k).collect();
    assert_eq!(found, want);
    e.store.shutdown().await.unwrap();
}

/// The wrapped key is bound to the project's uid: a live record copied to another uid's place, its
/// `project` made to match, does not open there, not even for the volume that names its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_key_copied_to_another_uid_opens_nothing() {
    let (e, p, uid) = ready().await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    let live = get(&e.store, &keys::project_key(uid).unwrap()).await;
    let mut copy: serde_json::Value = serde_json::from_slice(&live.unwrap().value).unwrap();
    let other = Uuid::now_v7();
    copy["project"] = json!(other);
    put(&e.store, keys::project_key(other).unwrap(), &copy).await;
    // Every check before the unwrapping passes: a live record, of this scope, with the id needed.
    let id = key_record(&e, &v).await.project_key;
    match project_record(&e, other).await {
        Some(ProjectKeyRecord::Live(rec)) => assert_eq!((rec.scope, rec.id), (web(), id)),
        r => panic!("{r:?}"),
    }
    let before = key_records(&e).await;
    name_project(&e, &web(), other).await;
    let r = ask(&e, "n1", &v).await;
    assert!(matches!(r.key, Err(OpError::Internal(_))), "{r:?}");
    assert_eq!(r.writes, 0);
    assert_eq!(key_records(&e).await, before);
    name_project(&e, &web(), uid).await;
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));
    e.store.shutdown().await.unwrap();
}

/// Two first volumes of a project at once, whichever write comes first: one project key, both
/// volumes under it. In a few projects one after the other, as the race may go either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_first_volumes_make_one_project_key() {
    let (e, p, _) = ready().await;
    for i in 0..8 {
        let uid = Uuid::now_v7();
        name_project(&e, &web(), uid).await;
        let a = volume(&e, &web(), &format!("a{i}"), &p, true).await;
        let b = volume(&e, &web(), &format!("b{i}"), &p, true).await;
        let (ra, rb) = (asked(&e, &a), asked(&e, &b));
        let writes = given(ra.await.unwrap()).0 + given(rb.await.unwrap()).0;
        assert!((3..=4).contains(&writes), "three made, one lost at most");
        let Some(ProjectKeyRecord::Live(rec)) = project_record(&e, uid).await else {
            panic!("no live record");
        };
        assert_eq!(key_record(&e, &a).await.project_key, rec.id);
        assert_eq!(key_record(&e, &b).await.project_key, rec.id);
    }
    e.store.shutdown().await.unwrap();
}

/// A project being deleted gets no new key, neither its first nor another volume's; nothing is
/// written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_key_is_made_in_a_project_being_deleted() {
    let (e, p, uid) = ready().await;
    let a = volume(&e, &web(), "a", &p, true).await;
    let b = volume(&e, &web(), "b", &p, true).await;
    let deleting = refused("the volume's project is being deleted");
    mark_project(&e, &web(), uid).await;
    assert_eq!(refusal(ask(&e, "n1", &a).await), deleting);
    assert!(key_records(&e).await.is_empty());

    name_project(&e, &web(), uid).await;
    given(ask(&e, "n1", &a).await);
    let before = key_records(&e).await;
    mark_project(&e, &web(), uid).await;
    assert_eq!(refusal(ask(&e, "n1", &b).await), deleting);
    assert_eq!(key_records(&e).await, before);

    // Nor one that nobody made, or whose state cannot be read.
    for state in [None, Some(json!({"v": 2, "uid": uid}))] {
        match state {
            None => drop(e.store.delete(state_at(&web()), Precondition::None).await),
            Some(s) => put(&e.store, state_at(&web()), &s).await,
        }
        let not_found = refused("the volume's project is not found");
        assert_eq!(refusal(ask(&e, "n1", &b).await), not_found);
        assert_eq!(key_records(&e).await, before);
    }
    e.store.shutdown().await.unwrap();
}

/// A volume that has its key gets it in a project being deleted too: a delete cut short must not
/// keep a restarted node from its disks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_existing_key_is_given_in_a_project_being_deleted() {
    let (e, p, uid) = ready().await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    mark_project(&e, &web(), uid).await;
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));
    e.store.shutdown().await.unwrap();
}

/// A delete marked after the operation read the project active: its write is on the state key as
/// read, so no record is made, the project's or a volume's. The lost write is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_marked_between_the_read_and_the_write_gives_no_key() {
    let (e, p, uid) = ready().await;
    let a = volume(&e, &web(), "a", &p, true).await;
    let b = volume(&e, &web(), "b", &p, true).await;
    let deleting = (1, "refused", "the volume's project is being deleted".into());
    let r = ask_while(&e, &a, uid, mark_project(&e, &web(), uid)).await;
    assert_eq!(refusal(r), deleting);
    assert!(key_records(&e).await.is_empty(), "no project key");

    name_project(&e, &web(), uid).await;
    given(ask(&e, "n1", &a).await);
    let before = key_records(&e).await;
    let r = ask_while(&e, &b, uid, mark_project(&e, &web(), uid)).await;
    assert_eq!(refusal(r), deleting);
    assert_eq!(key_records(&e).await, before, "no volume key");
    e.store.shutdown().await.unwrap();
}

/// Writes that lose their race are counted, and two are the most one call proposes: then it answers
/// that the caller asks again, with nothing written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_proposes_two_writes_at_most() {
    let (e, p, uid) = ready().await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let at = keys::project_key(uid).unwrap();
    let (reached, release) = e.store.pause_next_get(at.clone());
    let call = asked(&e, &v);
    reached.await.unwrap();
    // The state key written again, twice: the same project, at another revision.
    name_project(&e, &web(), uid).await;
    let (again, release_again) = e.store.pause_next_get(at.clone());
    release.send(()).unwrap();
    again.await.unwrap();
    name_project(&e, &web(), uid).await;
    release_again.send(()).unwrap();
    let conflict = (2, "conflict", "concurrent change, retry".into());
    assert_eq!(refusal(call.await.unwrap()), conflict);
    assert!(key_records(&e).await.is_empty());
    assert_eq!(given(ask(&e, "n1", &v).await).0, 2);
    e.store.shutdown().await.unwrap();
}

/// A destroyed project key is never made again for its uid, and no volume gets a key under it,
/// also when it is destroyed after the operation read the key live. The tombstone stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_destroyed_project_key_is_never_made_again() {
    let (e, p, uid) = ready().await;
    let a = volume(&e, &web(), "a", &p, true).await;
    let b = volume(&e, &web(), "b", &p, true).await;
    end_project_key(&e, uid).await;
    let before = key_records(&e).await;
    let destroyed = refused("the project's key is destroyed");
    assert_eq!(refusal(ask(&e, "n1", &a).await), destroyed);
    assert_eq!(key_records(&e).await, before);

    // Another project's, destroyed while a volume's key is being made: held once the project's
    // key is made, before the volume's is written.
    let uid = Uuid::now_v7();
    name_project(&e, &web(), uid).await;
    let at = keys::project_key(uid).unwrap();
    let (reached, release) = e.store.pause_after_next_put(at);
    let call = asked(&e, &b);
    reached.await.unwrap();
    end_project_key(&e, uid).await;
    let before = key_records(&e).await;
    release.send(()).unwrap();
    let r = refusal(call.await.unwrap());
    assert_eq!(r, (2, "refused", "the project's key is destroyed".into()));
    assert_eq!(key_records(&e).await, before, "no volume key");
    e.store.shutdown().await.unwrap();
}

/// A project key record that cannot be read is an internal error: neither absent (a key would be
/// made again) nor destroyed. It stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_project_key_record_is_never_replaced() {
    let (e, p, uid) = ready().await;
    let a = volume(&e, &web(), "a", &p, true).await;
    given(ask(&e, "n1", &a).await);
    let b = volume(&e, &web(), "b", &p, true).await;
    let at = keys::project_key(uid).unwrap();
    let live = get(&e.store, &at).await.unwrap();
    let mut later: serde_json::Value = serde_json::from_slice(&live.value).unwrap();
    later["v"] = json!(2);
    for bad in [json!({}), later] {
        put(&e.store, at.clone(), &bad).await;
        let before = key_records(&e).await;
        for v in [&a, &b] {
            let r = ask(&e, "n1", v).await;
            assert!(matches!(r.key, Err(OpError::Internal(_))), "{r:?}");
            assert_eq!(r.writes, 0);
        }
        assert_eq!(key_records(&e).await, before);
    }
    e.store.shutdown().await.unwrap();
}

/// What this program logged, by every test of it.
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

fn keep_the_log() {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(|| ToLog)
        .with_env_filter("torngat_controller=info")
        .try_init();
}

/// A volume that has a key, whose project's state key is gone or cannot be read: refused, with an
/// error line that names the volume and the key's id; for a volume without a key there is none.
/// Nothing is written, and the volume opens again once the state key is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_state_key_of_a_volume_that_has_a_key_is_logged() {
    keep_the_log();
    let (e, p, uid) = ready().await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let new = volume(&e, &web(), "b", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    let id = key_record(&e, &v).await.project_key.to_string();
    let before = key_records(&e).await;
    let of = |v: &Volume| {
        let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
        let disk = v.metadata.uid.to_string();
        let lines = log.lines().filter(|l| {
            l.contains("the project of a volume that has a key is not found") && l.contains(&disk)
        });
        lines.map(str::to_owned).collect::<Vec<_>>()
    };
    let not_found = refused("the volume's project is not found");
    let gone = e.store.delete(state_at(&web()), Precondition::None).await;
    gone.unwrap();
    assert_eq!(refusal(ask(&e, "n1", &v).await), not_found);
    let unreadable = json!({"v": 2, "uid": uid});
    put(&e.store, state_at(&web()), &unreadable).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), not_found);
    assert_eq!(refusal(ask(&e, "n1", &new).await), not_found);
    let lines = of(&v);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines.iter().all(|l| l.contains("ERROR") && l.contains(&id)));
    assert!(of(&new).is_empty());
    assert_eq!(key_records(&e).await, before);
    name_project(&e, &web(), uid).await;
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));
    e.store.shutdown().await.unwrap();
}

/// A disk made before project keys went by uid: its key record names a project key that is under
/// the project's name, which nothing reads. It is refused with the one text, whatever its project
/// is now (active, being deleted, with a key of its own), with an error line that names the disk;
/// nothing is made for it, and nothing it had is touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_made_before_keys_went_by_uid_is_refused_with_its_text() {
    keep_the_log();
    let (e, p, uid) = ready().await;
    let mut old = volume(&e, &web(), "old", &p, true).await;
    old.status.formatted = true;
    save(&e, &old).await;
    // As the version before left them.
    let id = Uuid::now_v7();
    let by_name = Key::new("keys", ["projects", "orgs", "acme", "projects", "web"]).unwrap();
    let wrapped = "ab".repeat(60);
    let rec = json!({"id": id, "platform_key": "0".repeat(32), "wrapped": wrapped});
    put(&e.store, by_name.clone(), &rec).await;
    let rec = json!({"scope": web(), "name": "old", "project_key": id, "wrapped": wrapped});
    let at = keys::volume_key(old.metadata.uid).unwrap();
    put(&e.store, at, &rec).await;

    let refused_as_it_is = async |state: &str| {
        let before = key_records(&e).await;
        let r = refusal(ask(&e, "n1", &old).await);
        assert_eq!(r, refused(NO_PROJECT_KEY), "{state}");
        assert_eq!(key_records(&e).await, before, "{state}");
    };
    refused_as_it_is("active").await;
    assert!(project_record(&e, uid).await.is_none(), "none made for it");
    mark_project(&e, &web(), uid).await;
    refused_as_it_is("being deleted").await;
    name_project(&e, &web(), uid).await;
    given(ask(&e, "n1", &volume(&e, &web(), "new", &p, true).await).await);
    refused_as_it_is("with a key by uid").await;

    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    let disk = old.metadata.uid.to_string();
    let lines = log.lines().filter(|l| {
        l.contains("ERROR")
            && l.contains("the key that wraps a volume's key is not there")
            && l.contains(&disk)
            && l.contains(&uid.to_string())
            && l.contains(&id.to_string())
    });
    assert_eq!(lines.count(), 3, "{log}");
    assert!(!log.contains(&wrapped), "a wrapped key in the log");
    e.store.shutdown().await.unwrap();
}

/// A volume is a project's or the platform's: an organization gets no key record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_scope_gets_no_key() {
    let (e, p, _) = ready().await;
    let org = Scope::Organization { org: n("acme") };
    let v = volume(&e, &org, "a", &p, true).await;
    let r = ask(&e, "n1", &v).await;
    assert!(matches!(r.key, Err(OpError::Invalid(_))), "{r:?}");
    assert_eq!(r.writes, 0);
    assert!(key_records(&e).await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// The key of the platform's own volumes is as before #555: one record by name, in its old shape,
/// needing no organization or project; and never replaced once a volume needs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_platform_scope_s_key_is_as_before() {
    let (e, p, _) = ready().await;
    let a = volume(&e, &Scope::Platform, "a", &p, true).await;
    let b = volume(&e, &Scope::Platform, "b", &p, true).await;
    let (writes, key) = given(ask(&e, "n1", &a).await);
    assert_eq!(writes, 2);
    assert_eq!(given(ask(&e, "n1", &b).await).0, 1);
    assert_eq!(given(ask(&e, "n1", &a).await), (0, key));
    let at = Key::new("keys", ["projects", "platform"]).unwrap();
    let rec = get(&e.store, &at).await.unwrap();
    let rec: serde_json::Value = serde_json::from_slice(&rec.value).unwrap();
    let fields: Vec<&String> = rec.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["id", "platform_key", "wrapped"]);
    let id = key_record(&e, &a).await.project_key;
    assert_eq!(rec["id"], json!(id));
    assert_eq!(key_record(&e, &b).await.project_key, id);

    // Gone, then another's: not made again for a volume that needs it, not used for it.
    e.store
        .delete(at.clone(), Precondition::None)
        .await
        .unwrap();
    let not_given = async || {
        let r = ask(&e, "n1", &a).await;
        assert!(matches!(r.key, Err(OpError::Internal(_))), "{r:?}");
        assert_eq!(r.writes, 0);
    };
    not_given().await;
    assert!(get(&e.store, &at).await.is_none());
    given(ask(&e, "n1", &volume(&e, &Scope::Platform, "c", &p, true).await).await);
    not_given().await;
    e.store.shutdown().await.unwrap();
}

/// A state key forged elsewhere with a project's uid gets that project's key for no volume: the
/// record names the project it was made for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_key_is_not_used_under_another_path() {
    let (e, p, uid) = ready().await;
    given(ask(&e, "n1", &volume(&e, &web(), "a", &p, true).await).await);
    let before = key_records(&e).await;
    name_project(&e, &api(), uid).await;
    let v = volume(&e, &api(), "b", &p, true).await;
    let another = refused("the project's key is another project's");
    assert_eq!(refusal(ask(&e, "n1", &v).await), another);
    assert_eq!(key_records(&e).await, before);
    e.store.shutdown().await.unwrap();
}

/// Limit: a taken-over customers' program that names a project's uid under another path, and has a
/// key made there before the project's first one, takes the uid's one key record: the project gets
/// no key from then on, as the record is another path's. No data is lost, as no disk of the project
/// had a key, and no key of it is given out. The remedy: the project is ended and made again (owner's
/// decision Q665 b), and the new one has a key of its own; the other path's key stays as it is.
/// Preventing it is #643.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_customers_program_that_uses_a_project_s_uid_first_denies_it_its_keys() {
    let (e, p, uid) = ready().await;
    name_project(&e, &api(), uid).await;
    given(ask(&e, "n1", &volume(&e, &api(), "b", &p, true).await).await);
    let before = key_records(&e).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let another = refused("the project's key is another project's");
    assert_eq!(refusal(ask(&e, "n1", &v).await), another);
    assert_eq!(key_records(&e).await, before);
    let of_v = keys::volume(&web(), &v.metadata.name).unwrap();
    e.store.delete(of_v, Precondition::None).await.unwrap();
    end(&e, &web(), uid).await.unwrap();
    assert_eq!(get(&e.store, &state_at(&web())).await, None);
    assert_eq!(key_records(&e).await, before);
    name_project(&e, &web(), Uuid::now_v7()).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    assert_eq!(given(ask(&e, "n1", &v).await).0, 2);
    e.store.shutdown().await.unwrap();
}

/// Marks the project `scope`, of `uid`, and asks for its end, as the API does.
async fn end(e: &Env, scope: &Scope, uid: Uuid) -> Result<(), OpError> {
    mark_project(e, scope, uid).await;
    let marked = get(&e.store, &state_at(scope)).await.unwrap().revision;
    let customers = e.ctl.seam.for_customers();
    customers.end_project(scope, uid, marked).await
}

/// What a taken-over customers' program can do with `Project.End`: nothing to a project with a disk
/// that has its key, though it hides the disk's object, nor through another path that names the
/// project's uid; a project without such a disk is ended for good: no key is made under its uid
/// again, though the program writes its state key back, and no other project is touched. One that
/// has no key yet can be denied one so through a made-up path, and stays listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_customers_program_that_ends_a_project_without_live_keys_denies_it_for_good() {
    let (e, p, uid) = ready().await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    let before = key_records(&e).await;
    let of_v = keys::volume(&web(), &v.metadata.name).unwrap();
    let object = get(&e.store, &of_v).await.unwrap();
    e.store
        .delete(of_v.clone(), Precondition::None)
        .await
        .unwrap();
    let r = end(&e, &web(), uid).await;
    assert!(matches!(r, Err(OpError::Refused(_))), "{r:?}");
    // Under another path: that path ends, the project's key stays.
    end(&e, &api(), uid).await.unwrap();
    assert_eq!(key_records(&e).await, before);
    name_project(&e, &web(), uid).await;
    let put = e.store.put(of_v.clone(), object.value, Precondition::None);
    put.await.unwrap();
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));

    // Its one disk's key destroyed, it can be ended, at any time.
    let mut deleting = v.clone();
    deleting.status.phase = VolumePhase::Deleting;
    save(&e, &deleting).await;
    let (scope, name) = (web(), &v.metadata.name);
    let destroyed = e.ctl.seam.destroy_volume_key(&scope, name, v.metadata.uid);
    destroyed.await.unwrap();
    e.store.delete(of_v, Precondition::None).await.unwrap();
    end(&e, &web(), uid).await.unwrap();
    let after = key_records(&e).await;
    name_project(&e, &web(), uid).await;
    let v = volume(&e, &web(), "b", &p, true).await;
    let destroyed = refused("the project's key is destroyed");
    assert_eq!(refusal(ask(&e, "n1", &v).await), destroyed);
    assert_eq!(key_records(&e).await, after);

    // One without a key yet, through a path that nobody made.
    let uid = Uuid::now_v7();
    name_project(&e, &api(), uid).await;
    let made_up = Scope::Project {
        org: n("acme"),
        project: n("made-up"),
    };
    end(&e, &made_up, uid).await.unwrap();
    let record = project_record(&e, uid).await;
    assert!(matches!(
        record,
        Some(ProjectKeyRecord::Destroyed { id: None, .. })
    ));
    assert!(get(&e.store, &state_at(&api())).await.is_some());
    let v = volume(&e, &api(), "c", &p, true).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), destroyed);
    e.store.shutdown().await.unwrap();
}

/// #553: a customer's project that names the uid of a project of the platform's own organization,
/// which has no key yet, takes nothing from it: it gets no key under that uid, its end leaves no
/// tombstone there, and the uid's own project gets its first key afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_project_s_uid_named_elsewhere_still_gets_its_first_key() {
    let (e, p, uid) = ready().await;
    let tools = Scope::Project {
        org: n("system"),
        project: n("tools"),
    };
    name_project(&e, &tools, uid).await;
    let before = key_records(&e).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let another = refused("the project's uid is another project's");
    assert_eq!(refusal(ask(&e, "n1", &v).await), another);
    assert_eq!(key_records(&e).await, before);
    let of_v = keys::volume(&web(), &v.metadata.name).unwrap();
    e.store.delete(of_v, Precondition::None).await.unwrap();
    end(&e, &web(), uid).await.unwrap();
    assert_eq!(get(&e.store, &state_at(&web())).await, None);
    assert_eq!(key_records(&e).await, before);
    let v = volume(&e, &tools, "b", &p, true).await;
    assert_eq!(given(ask(&e, "n1", &v).await).0, 2);
    e.store.shutdown().await.unwrap();
}

/// Limit: a disk made while a taken-over customers' program has the project's state name another uid
/// is under that uid's key. Once the state is put right it is refused with the one text: nothing is
/// made for it and nothing destroyed, and it opens again only under the wrong uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disk_made_under_a_wrong_uid_is_refused_once_the_state_is_put_right() {
    let (e, p, uid) = ready().await;
    let wrong = Uuid::now_v7();
    name_project(&e, &web(), wrong).await;
    let v = volume(&e, &web(), "a", &p, true).await;
    let (_, key) = given(ask(&e, "n1", &v).await);
    let before = key_records(&e).await;
    name_project(&e, &web(), uid).await;
    assert_eq!(refusal(ask(&e, "n1", &v).await), refused(NO_PROJECT_KEY));
    assert_eq!(key_records(&e).await, before);
    name_project(&e, &web(), wrong).await;
    assert_eq!(given(ask(&e, "n1", &v).await), (0, key));
    e.store.shutdown().await.unwrap();
}

/// What a project's wrapped key is bound to is made by one function, which takes the project's uid
/// (`project_purpose`), and the platform's by another: the type takes any text, so a name in the
/// uid's place would not be noticed. A source check of every crate but `crates/keys`; a variant
/// reached under another name would pass it.
#[test]
fn only_one_function_builds_a_project_s_purpose() {
    fn walk(dir: &std::path::Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let mut function = String::new();
                for line in std::fs::read_to_string(&path).unwrap().lines() {
                    if let Some((_, f)) = line.split_once("fn ") {
                        function = f.split(['(', '<']).next().unwrap().to_owned();
                    }
                    if line.contains("Purpose::Project") {
                        let file = path.file_name().unwrap().to_string_lossy().into_owned();
                        found.push((file, function.clone()));
                    }
                }
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(crates).unwrap() {
        let entry = entry.unwrap();
        let src = entry.path().join("src");
        if entry.file_name() != "keys" && src.is_dir() {
            walk(&src, &mut found);
        }
    }
    found.sort();
    let of = |f: &str| ("volume_keys.rs".to_owned(), f.to_owned());
    assert_eq!(found, [of("platform_scope_key"), of("project_purpose")]);
}
