//! The operations of S2-3c on the store alone (#144): the six on member records,
//! `AdminKeys.Replace` and `Level.Hold`, each checking again on its own reads; the races between
//! the API's read and the operation's; the stated limit (S2-N7), pinned. Its helpers also prepare
//! the store a test serves over the seam's socket (`crate::server`'s tests, #144 S2-5d).

use std::net::SocketAddr;

use serde_json::{Value, json};
use tempfile::TempDir;
use time::OffsetDateTime;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::cleared::How;
use torngat_members::level::{self, Level};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Key, Precondition, Store, StoreError};

use super::{n, open};
use crate::operations::{AdminKey, AdminKeys, admin_keys_key};
use crate::{EndWait, OpError, Seam};

/// The address a candidate's spec asks for.
pub(crate) const ADDRESS: &str = "10.0.0.5:7445";
/// The key of a candidate's identity.
fn identity_key() -> String {
    "cd".repeat(32)
}

pub(crate) fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn node_key(node: &str) -> Key {
    Key::new("platform", ["nodes", node]).unwrap()
}

async fn put(store: &Store, key: Key, v: Value) {
    store
        .put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

/// A store of one node with the first member (`c0`, a controller voter), TPMs not required, and a
/// boot setting that accepts a signer (a controller's checks can pass), and a handle of the
/// operators' program, which alone asks these operations (#571).
async fn env() -> (TempDir, Store, Seam) {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    prepare(&store).await;
    let seam = Seam::serving(store.clone(), None).for_operators();
    (dir, store, seam)
}

/// `store` as [`env`] prepares it.
pub(crate) async fn prepare(store: &Store) {
    torngat_members::init_first(
        store,
        torngat_members::NewMember {
            node: n("c0"),
            kind: MemberKind::Controller,
            address: Some(addr("10.0.0.1:7445")),
            spki_sha256: "00".repeat(32),
        },
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    tpm_required(store, false).await;
    boot_signers(store, true).await;
}

async fn tpm_required(store: &Store, required: bool) {
    put(
        store,
        Key::new("platform", ["settings", "tpm"]).unwrap(),
        json!({ "required": required }),
    )
    .await;
}

/// The boot setting, with a signer in each list or with none.
async fn boot_signers(store: &Store, some: bool) {
    let list = if some { vec!["ab".repeat(32)] } else { vec![] };
    put(
        store,
        Key::new("platform", ["settings", "boot"]).unwrap(),
        json!({"version": 1, "required": false, "pk": list, "kek": list, "db": list,
            "boot": list}),
    )
    .await;
}

/// Node `node`'s record: `roles`, `phase`, the spec's peer address, reporting no membership held.
fn node_value(node: &str, roles: Value, phase: &str, peer: Option<&str>) -> Value {
    json!({
        "metadata": {"name": node, "scope": {"kind": "platform"}},
        "spec": {"roles": roles, "peer_address": peer},
        "status": {"phase": phase, "membership": {}},
    })
}

pub(crate) async fn set_node(
    store: &Store,
    node: &str,
    roles: Value,
    phase: &str,
    peer: Option<&str>,
) {
    put(store, node_key(node), node_value(node, roles, phase, peer)).await;
}

pub(crate) async fn enroll(store: &Store, node: &str, storage: &str) {
    put(
        store,
        Key::new("platform", ["nodeidentities", node]).unwrap(),
        json!({"spki_sha256": identity_key(), "key_storage": storage,
            "issue_time": "2027-01-01T00:00:00Z", "not_after": "2028-01-01T00:00:00Z"}),
    )
    .await;
}

/// A node that passes a standby's grant: active, enrolled with `storage`, with the role.
pub(crate) async fn standby(store: &Store, node: &str, storage: &str) {
    set_node(
        store,
        node,
        json!(["standby-controller"]),
        "active",
        Some(ADDRESS),
    )
    .await;
    enroll(store, node, storage).await;
}

/// The counter of ids, as stored.
async fn counter(store: &Store) -> u64 {
    torngat_members::read(store)
        .await
        .unwrap()
        .counter()
        .unwrap()
        .0
}

/// Node `node`'s record that is not removed, as stored.
pub(crate) async fn current(store: &Store, node: &str) -> Option<(u64, torngat_members::Record)> {
    torngat_members::read(store)
        .await
        .unwrap()
        .current(&n(node))
        .unwrap()
        .map(|(id, _, r)| (id, r.clone()))
}

/// A record for `node` made straight in the store, in state `state`.
pub(crate) async fn record(store: &Store, node: &str, kind: MemberKind, state: MemberState) -> u64 {
    let now = OffsetDateTime::now_utc();
    let id = torngat_members::create(
        store,
        &torngat_members::NewMember {
            node: n(node),
            kind,
            address: Some(addr("10.0.0.9:7445")),
            spki_sha256: identity_key(),
        },
        now,
    )
    .await
    .unwrap();
    if state != MemberState::Adding {
        torngat_members::set_state(store, id, &[MemberState::Adding], state, now)
            .await
            .unwrap();
    }
    id
}

pub(crate) async fn record_bytes(store: &Store, id: u64) -> Vec<u8> {
    store
        .get(&torngat_members::record_key(id).unwrap())
        .await
        .unwrap()
        .unwrap()
        .value
}

fn conflict<T: std::fmt::Debug>(r: &Result<T, OpError>) -> bool {
    matches!(r, Err(OpError::Conflict(_)))
}

fn refused_with<T: std::fmt::Debug>(r: &Result<T, OpError>, words: &str) -> bool {
    matches!(r, Err(OpError::Refused(m)) if m.contains(words))
}

/// `Members.Create` runs the grant's checks and the member gate on its own reads: no node, a
/// node being removed, one whose roles make no member (or another kind), not enrolled, a file key
/// while TPMs are required, a removed record without its mark: each refused, no record made and
/// the counter unchanged. Then made, with the identity's key and the node's address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_is_made_only_for_a_node_that_passes_the_grant_on_the_operation_s_reads() {
    let (_dir, store, seam) = env().await;
    let n1 = n("n1");
    let refuses = async |what: &str, check: &dyn Fn(&Result<u64, OpError>) -> bool| {
        let before = counter(&store).await;
        let r = seam
            .member_create(&n1, MemberKind::NonVoting, crate::Proof::default())
            .await;
        assert!(check(&r), "{what}: {r:?}");
        assert_eq!(current(&store, "n1").await, None, "{what}");
        assert_eq!(counter(&store).await, before, "{what}");
    };
    refuses("no node", &conflict).await;
    let roles = json!(["standby-controller"]);
    set_node(&store, "n1", roles.clone(), "decommissioned", Some(ADDRESS)).await;
    refuses("being removed", &conflict).await;
    set_node(&store, "n1", json!(["compute"]), "active", Some(ADDRESS)).await;
    refuses("no role", &conflict).await;
    set_node(&store, "n1", json!(["controller"]), "active", Some(ADDRESS)).await;
    refuses("another kind", &conflict).await;
    set_node(&store, "n1", roles.clone(), "active", Some(ADDRESS)).await;
    refuses("not enrolled", &|r| refused_with(r, "is not enrolled")).await;
    enroll(&store, "n1", "file").await;
    tpm_required(&store, true).await;
    refuses("file key", &|r| refused_with(r, "holds its key in a file")).await;
    tpm_required(&store, false).await;
    // A removed record of the node without its cleared mark: the member gate.
    let old = record(&store, "n1", MemberKind::NonVoting, MemberState::Removed).await;
    refuses("not cleared", &|r| refused_with(r, "has not reported")).await;
    torngat_members::cleared::mark(
        &store,
        old,
        &torngat_members::cleared::Mark::new(How::Reported, OffsetDateTime::now_utc()),
    )
    .await
    .unwrap();
    let id = seam
        .member_create(&n1, MemberKind::NonVoting, crate::Proof::default())
        .await
        .unwrap();
    let (cur, r) = current(&store, "n1").await.unwrap();
    assert_eq!(cur, id);
    assert!(id > old);
    assert_eq!(
        (r.kind, r.state, r.address, r.spki_sha256),
        (
            MemberKind::NonVoting,
            MemberState::Adding,
            Some(addr(ADDRESS)),
            identity_key()
        )
    );
    store.shutdown().await.unwrap();
}

/// The operation takes no key: the record's is the identity's, which the serving program cannot
/// write. A node record it rewrote after the node was enrolled changes nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_new_member_s_key_is_the_identity_s_never_the_caller_s() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "file").await;
    let identity = Key::new("platform", ["nodeidentities", "n1"]).unwrap();
    let mine = json!({"spki_sha256": "ee".repeat(32), "key_storage": "tpm",
        "issue_time": "2027-01-01T00:00:00Z", "not_after": "2028-01-01T00:00:00Z"});
    let r = seam
        .put(
            identity.clone(),
            serde_json::to_vec(&mine).unwrap(),
            Precondition::None,
        )
        .await;
    assert!(matches!(r, Err(StoreError::Refused(_))), "{r:?}");
    // Written by the serving program after the enrollment, with an address of its choice.
    let rewritten = node_value(
        "n1",
        json!(["standby-controller"]),
        "active",
        Some("10.0.0.7:7445"),
    );
    seam.put(
        node_key("n1"),
        serde_json::to_vec(&rewritten).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    seam.member_create(&n("n1"), MemberKind::NonVoting, crate::Proof::default())
        .await
        .unwrap();
    let (_, r) = current(&store, "n1").await.unwrap();
    assert_eq!(r.spki_sha256, identity_key());
    assert_eq!(r.address, Some(addr("10.0.0.7:7445")));
    store.shutdown().await.unwrap();
}

/// `Members.MarkRemoving` marks a record only when its node no longer holds the record's role (or
/// is gone or being removed): a standby's while its node holds any member role, a controller's
/// while its node holds `controller`, are refused (`Conflict`), the record byte for byte as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_is_marked_removing_only_when_its_node_no_longer_holds_its_role() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let s = record(&store, "n1", MemberKind::NonVoting, MemberState::Ready).await;
    standby(&store, "n2", "tpm").await;
    set_node(&store, "n2", json!(["controller"]), "active", Some(ADDRESS)).await;
    let c = record(&store, "n2", MemberKind::Controller, MemberState::Learner).await;
    for (id, kind, roles) in [
        (s, MemberKind::NonVoting, json!(["standby-controller"])),
        (s, MemberKind::NonVoting, json!(["controller"])),
        (c, MemberKind::Controller, json!(["controller"])),
    ] {
        let node = if id == s { "n1" } else { "n2" };
        set_node(&store, node, roles.clone(), "active", Some(ADDRESS)).await;
        let before = record_bytes(&store, id).await;
        let r = seam
            .member_mark_removing(id, kind, crate::Proof::default())
            .await;
        assert!(conflict(&r), "{roles}: {r:?}");
        assert_eq!(record_bytes(&store, id).await, before, "{roles}");
    }
    // A controller's record whose node holds the standby's role instead, and a standby's whose
    // node holds none: marked.
    set_node(
        &store,
        "n2",
        json!(["standby-controller"]),
        "active",
        Some(ADDRESS),
    )
    .await;
    let r = seam
        .member_mark_removing(c, MemberKind::Controller, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r.state, MemberState::Removing);
    set_node(&store, "n1", json!(["compute"]), "active", Some(ADDRESS)).await;
    let r = seam
        .member_mark_removing(s, MemberKind::NonVoting, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r.state, MemberState::Removing);
    // A node being removed, still holding the role.
    standby(&store, "n3", "tpm").await;
    let d = record(&store, "n3", MemberKind::NonVoting, MemberState::Adding).await;
    set_node(
        &store,
        "n3",
        json!(["standby-controller"]),
        "decommissioned",
        Some(ADDRESS),
    )
    .await;
    let r = seam
        .member_mark_removing(d, MemberKind::NonVoting, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r.state, MemberState::Removing);
    // No such record.
    let r = seam
        .member_mark_removing(99, MemberKind::NonVoting, crate::Proof::default())
        .await;
    assert!(
        matches!(
            r,
            Err(OpError::Member(torngat_members::MemberError::NoRecord(99)))
        ),
        "{r:?}"
    );
    store.shutdown().await.unwrap();
}

/// #144: whether the node still holds the role is decided by the record's kind, not the kind the
/// caller asked with. A standby's record whose node still holds `standby-controller`, asked as a
/// controller's: not released (`Conflict`). A controller's record whose node holds only
/// `standby-controller`, asked as a standby's: released by its own kind, then refused by the
/// write's check of the kind asked (`State`). Neither record changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mark_is_decided_by_the_record_s_kind_not_the_kind_asked() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let s = record(&store, "n1", MemberKind::NonVoting, MemberState::Ready).await;
    let before = record_bytes(&store, s).await;
    let r = seam
        .member_mark_removing(s, MemberKind::Controller, crate::Proof::default())
        .await;
    assert!(conflict(&r), "{r:?}");
    assert_eq!(record_bytes(&store, s).await, before);
    standby(&store, "n2", "tpm").await;
    let c = record(&store, "n2", MemberKind::Controller, MemberState::Learner).await;
    let before = record_bytes(&store, c).await;
    let r = seam
        .member_mark_removing(c, MemberKind::NonVoting, crate::Proof::default())
        .await;
    assert!(
        matches!(
            r,
            Err(OpError::Member(torngat_members::MemberError::State {
                state: MemberState::Learner,
                ..
            }))
        ),
        "{r:?}"
    );
    assert_eq!(record_bytes(&store, c).await, before);
    store.shutdown().await.unwrap();
}

/// `Members.SetAddress` sets only the address the record's node asks for (`spec.peer_address`),
/// while the node holds the record's role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_is_set_only_while_the_node_s_spec_asks_for_it() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Adding).await;
    let before = record_bytes(&store, id).await;
    let r = seam
        .member_set_address(id, addr("10.0.0.8:7445"), crate::Proof::default())
        .await;
    assert!(conflict(&r), "{r:?}");
    assert_eq!(record_bytes(&store, id).await, before);
    set_node(&store, "n1", json!(["compute"]), "active", Some(ADDRESS)).await;
    let r = seam
        .member_set_address(id, addr(ADDRESS), crate::Proof::default())
        .await;
    assert!(conflict(&r), "the role taken away: {r:?}");
    assert_eq!(record_bytes(&store, id).await, before);
    standby(&store, "n1", "tpm").await;
    let r = seam
        .member_set_address(id, addr(ADDRESS), crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(r.address, Some(addr(ADDRESS)));
    store.shutdown().await.unwrap();
}

/// A race: the node's address changed again between the operation's read of the record and its
/// read of the node. The address first asked for is not set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_changed_again_before_the_operation_is_not_set() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Adding).await;
    let before = record_bytes(&store, id).await;
    let (reached, release) = store.pause_next_get(torngat_members::record_key(id).unwrap());
    let asked = tokio::spawn({
        let seam = seam.clone();
        async move {
            seam.member_set_address(id, addr(ADDRESS), crate::Proof::default())
                .await
        }
    });
    reached.await.unwrap();
    set_node(
        &store,
        "n1",
        json!(["standby-controller"]),
        "active",
        Some("10.0.0.8:7445"),
    )
    .await;
    drop(release);
    let r = asked.await.unwrap();
    assert!(conflict(&r), "{r:?}");
    assert_eq!(record_bytes(&store, id).await, before);
    store.shutdown().await.unwrap();
}

/// `Members.MakeController` runs a controller's checks of the grant again: a node key in a file,
/// a boot setting that accepts no signer, each refused, the record still a standby's; a node that
/// does not hold `controller`: `Conflict`. Then the record is a controller's `learner`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_s_record_becomes_a_controller_s_only_under_a_controller_s_checks() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "file").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Learner).await;
    let before = record_bytes(&store, id).await;
    let r = seam
        .member_make_controller(id, crate::Proof::default())
        .await;
    assert!(conflict(&r), "the standby's role: {r:?}");
    set_node(&store, "n1", json!(["controller"]), "active", Some(ADDRESS)).await;
    let r = seam
        .member_make_controller(id, crate::Proof::default())
        .await;
    assert!(refused_with(&r, "holds its key in a file"), "{r:?}");
    assert_eq!(record_bytes(&store, id).await, before);
    enroll(&store, "n1", "tpm").await;
    boot_signers(&store, false).await;
    let r = seam
        .member_make_controller(id, crate::Proof::default())
        .await;
    assert!(refused_with(&r, "accepts no certificate"), "{r:?}");
    assert_eq!(record_bytes(&store, id).await, before);
    boot_signers(&store, true).await;
    let r = seam
        .member_make_controller(id, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(
        (r.kind, r.state),
        (MemberKind::Controller, MemberState::Learner)
    );
    store.shutdown().await.unwrap();
}

/// `Members.Renew` refuses on its own reads what the API refuses: no node, one being removed,
/// without the role, not reporting its membership, one that would not pass the grant now, a
/// controller's record. Nothing written; then the record is marked `removing`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_is_refused_by_the_operation_s_own_reads() {
    let (_dir, store, seam) = env().await;
    let n1 = n("n1");
    let r = seam.member_renew(&n1, crate::Proof::default()).await;
    assert!(refused_with(&r, "there is no node n1"), "{r:?}");
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Ready).await;
    let before = record_bytes(&store, id).await;
    let roles = json!(["standby-controller"]);
    let mut silent = node_value("n1", roles.clone(), "active", Some(ADDRESS));
    silent["status"]
        .as_object_mut()
        .unwrap()
        .remove("membership");
    for (value, words) in [
        (
            node_value("n1", roles.clone(), "decommissioned", Some(ADDRESS)),
            "is being removed",
        ),
        (
            node_value("n1", json!(["compute"]), "active", Some(ADDRESS)),
            "does not hold the role standby-controller",
        ),
        (silent, "does not report its membership"),
        (
            node_value("n1", roles.clone(), "provisioning", Some(ADDRESS)),
            "could not be made a member again: node n1 is not active",
        ),
    ] {
        put(&store, node_key("n1"), value).await;
        let r = seam.member_renew(&n1, crate::Proof::default()).await;
        assert!(refused_with(&r, words), "{words}: {r:?}");
        assert_eq!(record_bytes(&store, id).await, before, "{words}");
    }
    standby(&store, "n1", "tpm").await;
    let (same, r) = seam
        .member_renew(&n1, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!((same, r.state), (id, MemberState::Removing));
    // A controller's record.
    standby(&store, "n2", "tpm").await;
    record(&store, "n2", MemberKind::Controller, MemberState::Learner).await;
    let r = seam.member_renew(&n("n2"), crate::Proof::default()).await;
    assert!(
        matches!(
            r,
            Err(OpError::Member(torngat_members::MemberError::Controller(_)))
        ),
        "{r:?}"
    );
    store.shutdown().await.unwrap();
}

/// `Members.EndWait` writes the mark with the `by` it is given (the serving program's word), and
/// refuses through `end_wait_as`'s rules (a record still `removing`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wait_is_ended_through_the_operation_with_the_mark_s_by() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Removing).await;
    let by = torngat_members::Author::from(AdminFingerprint([7; 32]));
    let ending = EndWait {
        how: How::Forgotten,
        kind: None,
        by: Some(by.clone()),
        drop_report_time: false,
    };
    let r = seam
        .member_end_wait(&n("n1"), id, ending.clone(), crate::Proof::default())
        .await;
    assert!(
        matches!(
            r,
            Err(OpError::Member(
                torngat_members::MemberError::NotEnded { .. }
            ))
        ),
        "{r:?}"
    );
    torngat_members::set_state(
        &store,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let (record, mark) = seam
        .member_end_wait(&n("n1"), id, ending, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!(record.state, MemberState::Removed);
    assert_eq!((mark.how, mark.by.clone()), (How::Forgotten, Some(by)));
    let members = torngat_members::read(&store).await.unwrap();
    assert_eq!(members.cleared(id).unwrap(), Some(&mark));
    store.shutdown().await.unwrap();
}

/// #144 S2-3c, owner's decision on review round 1: a member error becomes an operation's error by
/// its kind. The store's is `Store`; what cannot be read or made is `Internal`; only a refusal stays
/// `Member`.
#[test]
fn a_member_error_becomes_an_operation_s_error_by_its_kind() {
    use torngat_members::MemberError as E;
    assert!(matches!(
        OpError::from(E::Store(StoreError::Unavailable)),
        OpError::Store(StoreError::Unavailable)
    ));
    for e in [
        E::Duplicate(n("n1")),
        E::Key(Key::new("platform", ["a/b"]).unwrap_err()),
        E::NoPeerAddress,
    ] {
        let r = OpError::from(e);
        assert!(matches!(r, OpError::Internal(_)), "{r:?}");
    }
    for e in [
        E::NoCounter,
        E::Removed(2),
        E::NotCleared {
            node: n("n1"),
            id: 2,
        },
    ] {
        let r = OpError::from(e);
        assert!(matches!(r, OpError::Member(_)), "{r:?}");
    }
}

/// `Members.EndWait` for a node with a member record that cannot be read (it could be that
/// node's current one) is refused (`Refused`, the API's `FAILED_PRECONDITION`, as before #144
/// S2-3c), not an internal error: it decides nothing. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wait_is_not_ended_while_a_record_cannot_be_read() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Removing).await;
    torngat_members::set_state(
        &store,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    store
        .put(
            torngat_members::record_key(99).unwrap(),
            b"not a record".to_vec(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let ending = EndWait {
        how: How::Forgotten,
        kind: None,
        by: None,
        drop_report_time: false,
    };
    let r = seam
        .member_end_wait(&n("n1"), id, ending, crate::Proof::default())
        .await;
    assert!(
        matches!(&r, Err(OpError::Refused(m)) if m.contains("cannot be read")),
        "{r:?}"
    );
    let members = torngat_members::read(&store).await.unwrap();
    assert_eq!(members.cleared(id).unwrap(), None);
    store.shutdown().await.unwrap();
}

/// `Members.EndWait` for a node with two member records that are not removed (rule 3 broken by
/// something else) is refused (`Refused`, the API's `FAILED_PRECONDITION`), as a record that
/// cannot be read is, not an internal error: nothing is decided for that node (#144 S2-3c).
/// Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wait_is_not_ended_for_a_node_with_two_current_records() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Removing).await;
    // Two copies of it while it is current, then it is removed: two current records remain.
    let current = record_bytes(&store, id).await;
    for copy in [98, 99] {
        store
            .put(
                torngat_members::record_key(copy).unwrap(),
                current.clone(),
                Precondition::Absent,
            )
            .await
            .unwrap();
    }
    torngat_members::set_state(
        &store,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let ending = EndWait {
        how: How::Forgotten,
        kind: None,
        by: None,
        drop_report_time: false,
    };
    let r = seam
        .member_end_wait(&n("n1"), id, ending, crate::Proof::default())
        .await;
    assert!(
        matches!(&r, Err(OpError::Refused(m)) if m.contains("more than one member record")),
        "{r:?}"
    );
    let members = torngat_members::read(&store).await.unwrap();
    assert_eq!(members.cleared(id).unwrap(), None);
    store.shutdown().await.unwrap();
}

pub(crate) fn admin(name: &str, b: u8) -> AdminKey {
    AdminKey {
        name: n(name),
        fingerprint: AdminFingerprint([b; 32]),
    }
}

/// `AdminKeys.Replace` writes only over the revision it is given: a stale one is `Conflict` and
/// the value stays; with no value stored, nothing is made (it never makes the first keys).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_administrator_keys_are_replaced_only_over_the_revision_read() {
    let (_dir, store, seam) = env().await;
    let key = admin_keys_key().unwrap();
    let first = AdminKeys::one(n("admin"), AdminFingerprint([1; 32]));
    let r = seam.replace_admin_keys(&first, 0).await;
    assert!(conflict(&r), "{r:?}");
    assert_eq!(store.get(&key).await.unwrap(), None);
    let stale = store
        .put(key.clone(), first.encode().unwrap(), Precondition::Absent)
        .await
        .unwrap();
    let two = first.with(admin("spare", 2)).unwrap();
    seam.replace_admin_keys(&two, stale).await.unwrap();
    let three = two.with(admin("third", 3)).unwrap();
    let r = seam.replace_admin_keys(&three, stale).await;
    assert!(
        matches!(&r, Err(OpError::Conflict(m)) if m.contains("changed meanwhile")),
        "{r:?}"
    );
    let stored = store.get(&key).await.unwrap().unwrap();
    assert_eq!(AdminKeys::decode(&stored.value), Some(two));
    store.shutdown().await.unwrap();
}

/// `Level.Hold` sets and clears the hold and keeps the level; a store without a level is an
/// internal error, nothing made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hold_is_set_through_the_operation_and_keeps_the_level() {
    let (_dir, store, seam) = env().await;
    let r = seam.set_level_hold(true, crate::Proof::default()).await;
    assert!(matches!(r, Err(OpError::Internal(_))), "{r:?}");
    assert_eq!(level::read(&store).await.unwrap(), None);
    let at = Level::new(2026, 1).unwrap();
    level::write_first(&store, at).await.unwrap();
    let held = seam
        .set_level_hold(true, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!((held.level, held.hold), (at, true));
    let stored = level::read(&store).await.unwrap().unwrap().0;
    assert_eq!(stored, held);
    let free = seam
        .set_level_hold(false, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!((free.level, free.hold), (at, false));
    store.shutdown().await.unwrap();
}

/// A property, not a race: two creates for one node, in whatever order they run, leave one record,
/// and the other is told it is a member already. `join!` polls both on one task, so they meet
/// only at their awaits; this does not show that they overlapped in the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_creates_for_one_node_in_any_order_leave_one_current_record() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let n1 = n("n1");
    let (a, b) = tokio::join!(
        seam.member_create(&n1, MemberKind::NonVoting, crate::Proof::default()),
        seam.member_create(&n1, MemberKind::NonVoting, crate::Proof::default())
    );
    let made: Vec<_> = [&a, &b]
        .into_iter()
        .filter_map(|r| r.as_ref().ok())
        .collect();
    assert_eq!(made.len(), 1, "{a:?} {b:?}");
    assert!(
        [&a, &b].iter().any(|r| matches!(
            r,
            Err(OpError::Member(
                torngat_members::MemberError::AlreadyMember { .. }
            ))
        )),
        "{a:?} {b:?}"
    );
    let (id, _) = current(&store, "n1").await.unwrap();
    assert_eq!(Some(&id), made.first().copied());
    store.shutdown().await.unwrap();
}

/// The stated limit (S2-N7), pinned: an operators' program that writes a node's roles has a member
/// made for it, with the identity's key (H13).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_program_that_writes_the_role_has_a_member_made() {
    let (_dir, store, seam) = env().await;
    set_node(&store, "n1", json!(["compute"]), "active", Some(ADDRESS)).await;
    enroll(&store, "n1", "tpm").await;
    let v = node_value(
        "n1",
        json!(["compute", "standby-controller"]),
        "active",
        Some(ADDRESS),
    );
    seam.put(
        node_key("n1"),
        serde_json::to_vec(&v).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    let id = seam
        .member_create(&n("n1"), MemberKind::NonVoting, crate::Proof::default())
        .await
        .unwrap();
    let (cur, r) = current(&store, "n1").await.unwrap();
    assert_eq!((cur, r.spki_sha256), (id, identity_key()));
    store.shutdown().await.unwrap();
}

/// The stated limit (S2-N7), pinned: an operators' program can replace the administrator keys with
/// any list that keeps the rules (one it holds the key of included), over the revision it reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_program_can_replace_the_administrator_keys() {
    let (_dir, store, seam) = env().await;
    let key = admin_keys_key().unwrap();
    store
        .put(
            key.clone(),
            AdminKeys::one(n("admin"), AdminFingerprint([1; 32]))
                .encode()
                .unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let read = seam.get(&key).await.unwrap().unwrap();
    let theirs = AdminKeys::one(n("theirs"), AdminFingerprint([0xee; 32]));
    seam.replace_admin_keys(&theirs, read.revision)
        .await
        .unwrap();
    let stored = store.get(&key).await.unwrap().unwrap();
    assert_eq!(AdminKeys::decode(&stored.value), Some(theirs));
    store.shutdown().await.unwrap();
}

/// The stated limit (S2-N7), pinned: the administrator a forced end names is the operators'
/// program's word, a fingerprint of no administrator key included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operators_program_names_the_administrator_of_a_forced_end() {
    let (_dir, store, seam) = env().await;
    standby(&store, "n1", "tpm").await;
    let id = record(&store, "n1", MemberKind::NonVoting, MemberState::Removing).await;
    torngat_members::set_state(
        &store,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let anyone = torngat_members::Author::from(AdminFingerprint([0x5a; 32]));
    let ending = EndWait {
        how: How::Forced,
        kind: Some(MemberKind::NonVoting),
        by: Some(anyone.clone()),
        drop_report_time: false,
    };
    let (_, mark) = seam
        .member_end_wait(&n("n1"), id, ending, crate::Proof::default())
        .await
        .unwrap();
    assert_eq!((mark.how, mark.by), (How::Forced, Some(anyone)));
    store.shutdown().await.unwrap();
}
