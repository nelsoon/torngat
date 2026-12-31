//! A controller whose index lost its watch and was built again, while its nodes took their
//! streams from another controller (#663): what it would send a node at a revision of the index's
//! own (the node's roles, its networks, the list of controllers; the suspensions: see `suspension`).

use std::sync::atomic::Ordering::SeqCst;

use serde_json::json;
use torngat_store::Key;

use super::*;
use crate::node_index::tests::{provider, record};

/// The object of `kind` the node holds now.
fn holds(p: &Peer, kind: Kind) -> Vec<u8> {
    let lists = p.synced.lists().expect("compared");
    match kind {
        Kind::Roles => lists.roles,
        Kind::Networks => lists.networks,
        Kind::Controllers => lists.controllers,
        other => panic!("{other:?}"),
    }
    .expect("sent")
}

/// `index` tells the nodes the list of controllers, as a serving controller's does.
fn list_controllers(fx: &Fx, index: &NodeIndex) {
    let seam = torngat_seam::Seam::serving(fx.store.clone(), None);
    index.follow_leader(crate::leader::Leader::unnamed(seam));
}

/// What a node is told of `kind`, decided by the record at `key`, is `values[0]`, then
/// `values[1]`, then `values[0]` again. This controller sent the first, hears nothing of the two
/// changes, and is built again after them: it finds what it had last sent. The node took the
/// second from another controller. It is sent the first again: the revision it lists is not taken
/// for this controller's.
async fn missed_by_a_rebuilt_index(kind: Kind, key: Key, values: [Vec<u8>; 2]) {
    let faults = Arc::new(Faults::default());
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let put = async |k: Key, v: &[u8]| {
        let put = fx.store.put(k, v.to_vec(), Precondition::None);
        put.await.unwrap();
    };
    put(
        keys::provider_network(&n("pr0")).unwrap(),
        &provider(true, &[], &[]),
    )
    .await;
    put(key.clone(), &values[0]).await;
    list_controllers(&fx, &fx.index);
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let at_first = holds(&p, kind);
    // From here this controller's index hears nothing.
    faults.deaf.store(true, SeqCst);
    put(key.clone(), &values[1]).await;
    let other = NodeIndex::start_faulty(fx.store.clone(), Arc::default());
    list_controllers(&fx, &other);
    assert!(other.sync().await);
    let seam = torngat_seam::Seam::serving(fx.store.clone(), None);
    let other = SyncCtx::new(other, seam);
    let mut p = Peer::open(&other, "n1", &cert, p.synced);
    p.compared().await;
    assert_ne!(holds(&p, kind), at_first);
    let synced = p.synced;
    put(key, &values[0]).await;
    faults.deaf.store(false, SeqCst);
    faults.lagged.store(true, SeqCst);
    faults.wake.notify_one();
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    p.compared().await;
    let text = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    assert_eq!(text(&holds(&p, kind)), text(&at_first));
    p.quiet(Duration::from_millis(300)).await;
    fx.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_missed_by_a_rebuilt_index_are_sent_again() {
    let node = |roles: &[&str]| {
        let node = json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": node_uid("n1"),
                         "generation": 1},
            "spec": {"roles": roles}, "status": {"phase": "active"},
        });
        serde_json::to_vec(&node).unwrap()
    };
    let key = keys::node(&n("n1")).unwrap();
    let values = [node(&["compute"]), node(&[])];
    missed_by_a_rebuilt_index(Kind::Roles, key, values).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn networks_missed_by_a_rebuilt_index_are_sent_again() {
    let egress = |ip| record(&[(ip, node_uid("n1"))]);
    let key = keys::provider_allocations(&n("pr0")).unwrap();
    let values = [egress("203.0.113.10"), egress("203.0.113.13")];
    missed_by_a_rebuilt_index(Kind::Networks, key, values).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controllers_missed_by_a_rebuilt_index_are_sent_again() {
    let member = |last: u8| {
        let member = torngat_members::Record {
            node: n("ctl"),
            kind: torngat_api::node::MemberKind::Controller,
            state: torngat_api::node::MemberState::Voter,
            address: Some(([192, 0, 2, last], 7445).into()),
            spki_sha256: "ab".repeat(32),
            since: time::OffsetDateTime::UNIX_EPOCH,
            keys_sent: None,
        };
        torngat_members::encode(&member).unwrap()
    };
    let key = torngat_members::record_key(2).unwrap();
    missed_by_a_rebuilt_index(Kind::Controllers, key, [member(1), member(2)]).await;
}
