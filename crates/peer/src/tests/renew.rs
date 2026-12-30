//! The renewal of a member's peer certificate on its own peer connection (`Cluster.RenewPeer`,
//! #144 S1-3): who may ask, that the leader's signer hears the caller as the gate admitted it, and
//! a listener that does not answer it.

use std::sync::Mutex;

use futures::FutureExt;

use super::*;
use crate::auth::Refusal;
use crate::dial::CallError;
use crate::renew::{RenewError, Signer, renew};

const WAIT: Duration = Duration::from_secs(10);

/// What a recording signer was asked: the caller's id and its CSR.
type Asked = Arc<Mutex<Vec<(NodeId, Vec<u8>)>>>;

/// A signer that records whom it was asked for and with what, and answers `chain`.
fn recording(chain: &str) -> (Signer, Asked) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let chain = chain.to_owned();
    let signer: Signer = Arc::new(move |id, csr| {
        s.lock().unwrap().push((id, csr));
        let chain = chain.clone();
        async move { Ok(chain) }.boxed()
    });
    (signer, seen)
}

/// The refusal `r` as the caller gets it.
fn refused(r: Result<String, RenewError>, want: &tonic::Status) {
    match r {
        Err(RenewError::Call(CallError::Status { code, message, .. })) => {
            assert_eq!((code, message.as_str()), (want.code(), want.message()));
        }
        other => panic!("{other:?}"),
    }
}

/// Member 1 (a controller, the one voter) and member 2 (a learner, as a standby is: the call is
/// any member's) started, with `signer` on their listeners: the leader and the other, once both
/// agree on the leader.
async fn leader_and_learner(c: &mut Cluster, signer: Option<Signer>) -> (NodeId, NodeId) {
    c.renewal = signer;
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Standby).await;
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

/// A member renews on its peer connection to the leader: the leader's signer hears the caller's
/// id as the gate admitted it and the CSR as sent, and its chain comes back. A member outside the
/// membership and a removed one are refused by the gate, and the signer hears nothing of them; the
/// leader asks no one (it signs its own).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_renews_on_its_peer_connection() {
    let mut c = Cluster::new();
    let (signer, seen) = recording("a chain");
    let (leader, other) = leader_and_learner(&mut c, Some(signer)).await;
    c.add(3, Kind::Standby).await;
    c.add(4, Kind::Standby).await;

    let got = renew(&c.dialer(other), c.store(other), b"csr".to_vec(), WAIT)
        .await
        .unwrap();
    assert_eq!(got, "a chain");
    assert_eq!(seen.lock().unwrap().as_slice(), &[(other, b"csr".to_vec())]);

    // The leader signs its own.
    assert!(matches!(
        renew(&c.dialer(leader), c.store(leader), Vec::new(), WAIT).await,
        Err(RenewError::Leading)
    ));
    // Outside the membership (a record, never a learner), then removed: refused by the gate.
    // (Their dialers ask the leader that member 2's replica knows.)
    refused(
        renew(&c.dialer(3), c.store(other), b"csr".to_vec(), WAIT).await,
        &Refusal::NotInMembership.status(),
    );
    c.take_localhost();
    c.change(4, |m| m.removed = true);
    refused(
        renew(&c.dialer(4), c.store(other), b"csr".to_vec(), WAIT).await,
        &Refusal::Removed.status(),
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "only the member was heard");
    c.stop_all().await;
}

/// The signer's refusal reaches the caller as it was given (the leader's checks: its pinned key,
/// a current record, the confirmed leader).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_of_the_signer_reaches_the_caller() {
    let mut c = Cluster::new();
    let signer: Signer =
        Arc::new(|_, _| async { Err(tonic::Status::permission_denied("not pinned")) }.boxed());
    let (_, other) = leader_and_learner(&mut c, Some(signer)).await;
    refused(
        renew(&c.dialer(other), c.store(other), Vec::new(), WAIT).await,
        &tonic::Status::permission_denied("not pinned"),
    );
    c.stop_all().await;
}

/// A listener given no signer (a member that does not hold the CA, or one of an earlier release)
/// refuses the call as unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_without_a_signer_refuses_the_renewal_as_unknown() {
    let mut c = Cluster::new();
    let (_, other) = leader_and_learner(&mut c, None).await;
    refused(
        renew(&c.dialer(other), c.store(other), Vec::new(), WAIT).await,
        &Refusal::UnknownCall.status(),
    );
    c.stop_all().await;
}
