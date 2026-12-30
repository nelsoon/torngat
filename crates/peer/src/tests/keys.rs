//! The keys a leader needs, on a controller member's own peer connection
//! (`Cluster.TakeControllerKeys`, #144 S1-4): who may ask, that the leader's giver hears the caller as
//! the gate admitted it (its id and the key it presented), and a listener that does not answer it.

use std::sync::Mutex;

use futures::FutureExt;
use torngat_proto::peer::v1::ControllerKeysReply;

use super::*;
use crate::auth::{Caller, Refusal};
use crate::dial::CallError;
use crate::keys::{Giver, TakeError, take};

const WAIT: Duration = Duration::from_secs(10);

/// Whom a recording giver was asked for.
type Asked = Arc<Mutex<Vec<Caller>>>;

/// A giver that records whom it was asked for, and answers two stand-in keys.
fn recording() -> (Giver, Asked) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let giver: Giver = Arc::new(move |caller| {
        s.lock().unwrap().push(caller);
        async {
            Ok(ControllerKeysReply {
                envelope: None,
                ca_key_pem: b"ca key".to_vec(),
                platform_key: b"platform key".to_vec(),
            })
        }
        .boxed()
    });
    (giver, seen)
}

/// The refusal `r` as the caller gets it.
fn refused(r: Result<ControllerKeysReply, TakeError>, want: &tonic::Status) {
    match r {
        Err(TakeError::Call(CallError::Status { code, message, .. })) => {
            assert_eq!((code, message.as_str()), (want.code(), want.message()));
        }
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("given"),
    }
}

/// Member 1 (a controller, the one voter, leading) and member 2 (a controller's record, added as
/// a learner: a controller member that does not vote yet), with `giver` on their listeners.
async fn leader_and_controller_learner(c: &mut Cluster, giver: Option<Giver>) -> (NodeId, NodeId) {
    c.keys = giver;
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    c.store(1)
        .raft()
        .add_learner(2, Node::default(), true)
        .await
        .unwrap();
    assert_eq!(leader_of(&[c.store(1), c.store(2)], None).await, 1);
    (1, 2)
}

/// A controller learner takes the keys on its peer connection to the leader: the leader's giver
/// hears the caller's id and the key of the certificate it presented (its pinned key, never a
/// value of the request), and the keys come back in an answer whose envelope names the leader and
/// the caller. The leader asks no one. A standby in the membership, a member outside it and a
/// removed one are refused by the gate, and the giver hears nothing of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_member_takes_the_keys_on_its_peer_connection() {
    let mut c = Cluster::new();
    let (giver, seen) = recording();
    let (leader, other) = leader_and_controller_learner(&mut c, Some(giver)).await;
    c.add(3, Kind::Standby).await;
    c.add(4, Kind::Controller).await;
    c.add(5, Kind::Controller).await;
    c.start(
        3,
        Some(Bootstrap {
            leader: c.record(1),
        }),
    )
    .await;
    c.store(1)
        .raft()
        .add_learner(3, Node::default(), true)
        .await
        .unwrap();

    let mut got = take(&c.dialer(other), c.store(other), WAIT).await.unwrap();
    assert_eq!(
        (
            std::mem::take(&mut got.ca_key_pem),
            std::mem::take(&mut got.platform_key)
        ),
        (b"ca key".to_vec(), b"platform key".to_vec())
    );
    let e = got.envelope.clone().unwrap();
    assert_eq!((e.from_id, e.to_id), (leader, other));
    assert_eq!(format!("{got:?}"), "ControllerKeysReply(<redacted>)");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[Caller {
            id: other,
            spki_sha256: c.record(other).spki_sha256,
        }]
    );

    // The leader holds them already.
    assert!(matches!(
        take(&c.dialer(leader), c.store(leader), WAIT).await,
        Err(TakeError::Leading)
    ));
    // A standby in the membership (a learner): refused by the gate.
    refused(
        take(&c.dialer(3), c.store(other), WAIT).await,
        &Refusal::NotAllowed.status(),
    );
    // A controller record outside the membership (never a learner), then a removed one.
    refused(
        take(&c.dialer(4), c.store(other), WAIT).await,
        &Refusal::NotInMembership.status(),
    );
    c.take_localhost();
    c.change(5, |m| m.removed = true);
    refused(
        take(&c.dialer(5), c.store(other), WAIT).await,
        &Refusal::Removed.status(),
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "only the controller was heard"
    );
    c.stop_all().await;
}

/// A member that presents a peer certificate for another key than the one pinned for it (its
/// node's key, say) is refused by the gate before the giver hears anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_refused_to_a_certificate_for_another_key() {
    let mut c = Cluster::new();
    let (giver, seen) = recording();
    let (_, other) = leader_and_controller_learner(&mut c, Some(giver)).await;
    c.change(other, |m| m.spki_sha256 = "11".repeat(32));
    refused(
        take(&c.dialer(other), c.store(other), WAIT).await,
        &Refusal::KeyChanged.status(),
    );
    assert!(seen.lock().unwrap().is_empty());
    c.stop_all().await;
}

/// #144 step 1, S1-6b: a member renewed (its record removed, its node a new member under a key of
/// its own) that calls with its old key is refused as removed, the refusal its replica takes for
/// the end of its membership, not as one that presents another key; a key pinned for none of the
/// node's records is still refused as another key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_membership_s_key_is_refused_as_removed_after_a_renewal() {
    let mut c = Cluster::new();
    let (giver, seen) = recording();
    let (_, other) = leader_and_controller_learner(&mut c, Some(giver)).await;
    let renewed = Member {
        id: 9,
        spki_sha256: "22".repeat(32),
        ..c.record(other)
    };
    c.take_localhost();
    c.change(other, |m| m.removed = true);
    c.roster.update(|ms| ms.push(renewed));
    refused(
        take(&c.dialer(other), c.store(other), WAIT).await,
        &Refusal::Removed.status(),
    );
    c.change(other, |m| m.spki_sha256 = "33".repeat(32));
    refused(
        take(&c.dialer(other), c.store(other), WAIT).await,
        &Refusal::KeyChanged.status(),
    );
    assert!(seen.lock().unwrap().is_empty());
    c.stop_all().await;
}

/// #144 step 1, S1-6b fix round 1 (B1): a leader whose records lag (it holds the node's earlier,
/// removed record and not yet the record the caller is a member under) refuses a key pinned for
/// none of the node's removed records as another key, never as removed: a refusal as removed
/// is a removal of the caller's own key, which no later record undoes, the only one its replica
/// may keep for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lagging_leader_refuses_a_key_of_no_removed_record_as_another_key() {
    let mut c = Cluster::new();
    let (giver, seen) = recording();
    let (_, other) = leader_and_controller_learner(&mut c, Some(giver)).await;
    c.take_localhost();
    c.change(other, |m| {
        m.removed = true;
        m.spki_sha256 = "44".repeat(32);
    });
    refused(
        take(&c.dialer(other), c.store(other), WAIT).await,
        &Refusal::KeyChanged.status(),
    );
    assert!(seen.lock().unwrap().is_empty());
    c.stop_all().await;
}

/// The giver's refusal reaches the caller as it was given (the leader's checks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_of_the_giver_reaches_the_caller() {
    let mut c = Cluster::new();
    let giver: Giver =
        Arc::new(|_| async { Err(tonic::Status::permission_denied("not a learner")) }.boxed());
    let (_, other) = leader_and_controller_learner(&mut c, Some(giver)).await;
    refused(
        take(&c.dialer(other), c.store(other), WAIT).await,
        &tonic::Status::permission_denied("not a learner"),
    );
    c.stop_all().await;
}

/// A listener given no giver (a member that does not hold the keys, or one of an earlier
/// release) refuses the call as unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_without_a_giver_refuses_the_keys_as_unknown() {
    let mut c = Cluster::new();
    let (_, other) = leader_and_controller_learner(&mut c, None).await;
    refused(
        take(&c.dialer(other), c.store(other), WAIT).await,
        &Refusal::UnknownCall.status(),
    );
    c.stop_all().await;
}
