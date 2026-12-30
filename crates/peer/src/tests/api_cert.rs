//! The certificate of a member's API listeners on its own peer connection
//! (`Cluster.IssueApiCertificate`, #144 8c): who may ask, that the leader's signer hears the caller
//! as the gate admitted it (its id and the key it presented) and the CSR as sent, a refusal that
//! reaches the caller, a listener that does not answer it (an older leader), and the call's
//! envelope and size checks.

use std::sync::Mutex;

use futures::FutureExt;
use tonic::Code;
use torngat_proto::peer::v1::{ApiCertificateRequest, MemberApiRole};

use super::sockets::{dial, peer_config, sized};
use super::*;
use crate::MAX_CLUSTER_MESSAGE_BYTES;
use crate::api_cert::{AskError, Signer, ask};
use crate::auth::{Caller, Refusal};
use crate::dial::CallError;

const WAIT: Duration = Duration::from_secs(10);

/// What a recording signer was asked: the caller as the gate admitted it, and its CSR.
type Asked = Arc<Mutex<Vec<(Caller, Vec<u8>)>>>;

/// A signer that records whom it was asked for and with what, and answers `chain`.
fn recording(chain: &str) -> (Signer, Asked) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let chain = chain.to_owned();
    let signer: Signer = Arc::new(move |caller, csr| {
        s.lock().unwrap().push((caller, csr));
        let chain = chain.clone();
        async move { Ok(chain) }.boxed()
    });
    (signer, seen)
}

/// The refusal `r` as the caller gets it.
fn refused(r: Result<String, AskError>, want: &tonic::Status) {
    match r {
        Err(AskError::Call(CallError::Status { code, message, .. })) => {
            assert_eq!((code, message.as_str()), (want.code(), want.message()));
        }
        other => panic!("{other:?}"),
    }
}

/// Member 1 (a controller, the one voter) and member 2 (a learner whose record is `kind`'s)
/// started, with `signer` on their listeners: the leader and the other, once both agree on the
/// leader.
async fn leader_and_learner(
    c: &mut Cluster,
    kind: Kind,
    signer: Option<Signer>,
) -> (NodeId, NodeId) {
    c.api = signer;
    c.add(1, Kind::Controller).await;
    c.add(2, kind).await;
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

/// A member asks on its peer connection to the leader: the leader's signer hears the caller's id
/// and the key of the peer certificate it presented (its pinned key), and the CSR as sent; its
/// chain comes back. A standby and a controller member alike. A member outside the membership
/// and a removed one are refused by the gate, and the signer hears nothing of them; the leader
/// asks no one (it signs its own).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_asks_its_api_certificate_on_its_peer_connection() {
    for kind in [Kind::Standby, Kind::Controller] {
        let mut c = Cluster::new();
        let (signer, seen) = recording("an API chain");
        let (leader, other) = leader_and_learner(&mut c, kind, Some(signer)).await;
        c.add(3, Kind::Standby).await;
        c.add(4, Kind::Standby).await;

        let got = ask(&c.dialer(other), c.store(other), b"csr".to_vec(), WAIT)
            .await
            .unwrap();
        assert_eq!(got, "an API chain");
        let want = Caller {
            id: other,
            spki_sha256: c.creds[&other].spki(),
        };
        assert_eq!(seen.lock().unwrap().as_slice(), &[(want, b"csr".to_vec())]);

        assert!(matches!(
            ask(&c.dialer(leader), c.store(leader), Vec::new(), WAIT).await,
            Err(AskError::Leading)
        ));
        refused(
            ask(&c.dialer(3), c.store(other), b"csr".to_vec(), WAIT).await,
            &Refusal::NotInMembership.status(),
        );
        c.take_localhost();
        c.change(4, |m| m.removed = true);
        refused(
            ask(&c.dialer(4), c.store(other), b"csr".to_vec(), WAIT).await,
            &Refusal::Removed.status(),
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "only the member was heard");
        c.stop_all().await;
    }
}

/// The signer's refusal reaches the caller as it was given (the leader's checks).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_of_the_api_signer_reaches_the_caller() {
    let mut c = Cluster::new();
    let signer: Signer =
        Arc::new(|_, _| async { Err(tonic::Status::permission_denied("not a learner")) }.boxed());
    let (_, other) = leader_and_learner(&mut c, Kind::Standby, Some(signer)).await;
    let r = ask(&c.dialer(other), c.store(other), Vec::new(), WAIT).await;
    let unknown = r.as_ref().is_err_and(AskError::unknown_call);
    refused(r, &tonic::Status::permission_denied("not a learner"));
    assert!(!unknown, "a refusal is not an unknown call");
    c.stop_all().await;
}

/// A listener given no signer (a member that does not hold the CA, or a leader of an earlier
/// release) refuses the call as unknown, which the caller tells apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_without_an_api_signer_refuses_the_call_as_unknown() {
    let mut c = Cluster::new();
    let (_, other) = leader_and_learner(&mut c, Kind::Standby, None).await;
    let r = ask(&c.dialer(other), c.store(other), Vec::new(), WAIT).await;
    assert!(r.as_ref().is_err_and(AskError::unknown_call), "{r:?}");
    refused(r, &Refusal::UnknownCall.status());
    c.stop_all().await;
}

/// The call's envelope names this cluster, its caller as sender and this replica as receiver, and
/// the call names the operators' API as the role
/// (the signer hears nothing otherwise); a request at the `Cluster` service's bound is decoded and
/// one byte more is refused before it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_api_certificate_call_checks_its_envelope_and_its_size() {
    let mut c = Cluster::new();
    let (signer, seen) = recording("chain");
    c.api = Some(signer);
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    let call = |r: ApiCertificateRequest| {
        let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
        async move {
            ClusterClient::new(ch)
                .max_encoding_message_size(usize::MAX)
                .issue_api_certificate(r)
                .await
                .map(tonic::Response::into_inner)
        }
    };
    let with = |e: Option<Envelope>| ApiCertificateRequest {
        envelope: e,
        csr_der: b"csr".to_vec(),
        role: MemberApiRole::Platform.into(),
    };
    let other = ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap());
    for (e, refusal) in [
        (Some(envelope(&other, 2, 1)), Refusal::OtherCluster),
        (Some(envelope(&c.uid, 3, 1)), Refusal::WrongSender),
        (Some(envelope(&c.uid, 2, 9)), Refusal::WrongReceiver),
        (None, Refusal::NoEnvelope),
    ] {
        let s = call(with(e)).await.unwrap_err();
        let want = refusal.status();
        assert_eq!((s.code(), s.message()), (want.code(), want.message()));
    }
    // #571: no role (a member of an earlier release, which wants `api.torngat`), or one unknown.
    for role in [MemberApiRole::Unstated.into(), 7] {
        let s = call(ApiCertificateRequest {
            role,
            ..with(Some(envelope(&c.uid, 2, 1)))
        })
        .await
        .unwrap_err();
        assert_eq!(s.code(), Code::InvalidArgument, "{role}: {s}");
        assert!(s.message().contains("platform.torngat"), "{s}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "the signer heard a refused call"
    );
    let a = call(with(Some(envelope(&c.uid, 2, 1)))).await.unwrap();
    assert_eq!(a.chain_pem, "chain");
    assert_eq!(a.envelope, Some(envelope(&c.uid, 1, 2)));

    let of = |size| {
        sized(with(Some(envelope(&c.uid, 2, 1))), size, |r, n| {
            r.csr_der.extend(std::iter::repeat_n(1, n))
        })
    };
    call(of(MAX_CLUSTER_MESSAGE_BYTES)).await.unwrap();
    let s = call(of(MAX_CLUSTER_MESSAGE_BYTES + 1)).await.unwrap_err();
    assert_eq!(s.code(), Code::OutOfRange, "{s:?}");
    assert_eq!(seen.lock().unwrap().len(), 2);
    c.stop_all().await;
}
