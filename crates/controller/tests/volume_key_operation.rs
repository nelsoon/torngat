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

use common::{Env, env_with, n, node_uid, set_phase};
use serde::Serialize;
use serde_json::json;
use torngat_api::Scope;
use torngat_api::node::Node;
use torngat_api::storage::{StoragePool, Volume, VolumePhase};
use torngat_controller::keys;
use torngat_controller::volume_keys::VolumeKeyRecord;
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
    let attached_to = attached.then(|| i["metadata"]["uid"].clone());
    let v = object(
        name,
        scope,
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({
            "phase": "placed",
            "pool": {"name": pool.metadata.name, "uid": pool.metadata.uid},
            "attached_to": attached_to,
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
    v.status.attached_to = None;
    save(&e, &v).await;
    assert_eq!(
        refusal(ask(&e, "n1", &v).await),
        refused("no instance uses the volume")
    );
    v.status.attached_to = user;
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
    w.status.attached_to = None;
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
    let c = volume(&e, &api(), "c", &p, true).await;
    e.store.refuse_confirmations(true);
    let answer = ask(&e, "n1", &c).await;
    assert_eq!(answer.writes, 2, "the two records it made");
    match answer.key {
        Err(OpError::Store(StoreError::NotLeader { .. })) => {}
        r => panic!("{r:?}"),
    }
    let project = get(&e.store, &keys::project_key(&api()).unwrap()).await;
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
            get(&e.store, &keys::project_key(&web()).unwrap())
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
    let (reached, release) = e.store.pause_next_get(keys::project_key(&web()).unwrap());
    let seam = e.ctl.seam.clone();
    let (scope, name, uid) = (
        v.metadata.scope.clone(),
        v.metadata.name.clone(),
        v.metadata.uid,
    );
    let call = tokio::spawn(async move {
        seam.volume_key(n("n1"), node_uid("n1"), scope, name, uid)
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
    attached.status.attached_to = Some(Uuid::now_v7());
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
    let mut segs = vec!["state"];
    segs.extend(scope.segments());
    Key::new("tenancy", segs).unwrap()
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

/// The serving program writes the state keys, so a taken-over one can give a project's name to
/// another uid. That opens no volume: neither under a uid that has no key, nor under one whose key
/// is another project's. Nothing is written, and the volume opens again once the state is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_serving_program_that_rewrites_a_state_key_opens_no_other_project_s_volume() {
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
