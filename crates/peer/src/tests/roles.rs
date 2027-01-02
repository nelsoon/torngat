//! Who may make which Raft call, through the listener's gate and its handlers: the body of a Raft
//! call must name its caller; a learner and a standby send nothing a leader or a candidate sends.

use openraft::alias::VoteOf;
use openraft::raft::{AppendEntriesRequest, TransferLeaderRequest, VoteRequest};
use tonic::Request;
use torngat_proto::peer::v1::election_client::ElectionClient;
use torngat_proto::peer::v1::replication_client::ReplicationClient;
use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
use torngat_proto::peer::v1::{RaftReply, RaftRequest, SnapshotChunk};
use torngat_store::TypeConfig;

use super::sockets::{authorized, dial, get, peer_config, solo};
use super::*;
use crate::auth::{Call, Refusal};
use crate::*;

/// A Raft call `call` from member `from` to member 1 with `body`, over `ch`.
async fn raft_call(
    c: &Cluster,
    ch: &Channel,
    from: NodeId,
    call: Call,
    body: Vec<u8>,
) -> Result<RaftReply, tonic::Status> {
    let req = || {
        Request::new(RaftRequest {
            envelope: Some(envelope(&c.uid, from, 1)),
            body: body.clone(),
        })
    };
    let r = match call {
        Call::Append => {
            ReplicationClient::new(ch.clone())
                .append_entries(req())
                .await
        }
        Call::Vote => ElectionClient::new(ch.clone()).vote(req()).await,
        Call::PreVote => ElectionClient::new(ch.clone()).pre_vote(req()).await,
        Call::TransferLeader => ElectionClient::new(ch.clone()).transfer_leader(req()).await,
        Call::Snapshot => {
            let first = SnapshotChunk {
                envelope: Some(envelope(&c.uid, from, 1)),
                head: body.clone(),
                data: vec![0],
                total_len: 1,
                sha256: vec![0; 32],
            };
            SnapshotClient::new(ch.clone())
                .install_snapshot(Request::new(tokio_stream::iter([first])))
                .await
        }
        Call::ReadIndex
        | Call::Recovered
        | Call::RenewPeer
        | Call::ControllerKeys
        | Call::ApiCertificate
        | Call::Leader
        | Call::Customers => {
            unreachable!("not a Raft call")
        }
    };
    r.map(tonic::Response::into_inner)
}

fn append(leader: NodeId) -> Vec<u8> {
    crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &AppendEntriesRequest::<TypeConfig> {
            vote: VoteOf::<TypeConfig>::new_committed(1, leader),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        },
    )
    .unwrap()
}

fn vote(candidate: NodeId) -> Vec<u8> {
    crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &VoteRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new(1, candidate), None),
    )
    .unwrap()
}

fn transfer(from: NodeId, to: NodeId) -> Vec<u8> {
    crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &TransferLeaderRequest::<TypeConfig>::new(
            VoteOf::<TypeConfig>::new_committed(1, from),
            to,
            None,
        ),
    )
    .unwrap()
}

fn names_another(r: Result<RaftReply, tonic::Status>, refusal: Refusal) {
    let s = r.unwrap_err();
    let want = refusal.status();
    assert_eq!(
        (s.code(), s.message()),
        (want.code(), want.message()),
        "{s:?}"
    );
}

/// An authorized voter's append, vote, pre-vote and hand-over reach Raft only when their body
/// names the caller as leader or candidate (and a hand-over this replica as its target); the
/// same calls naming another member are refused. Each refusal here fails if the check goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_raft_body_must_name_its_caller() {
    let c = solo(Limits::DEFAULT).await;
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    for (call, own, other) in [
        (Call::Append, append(2), append(3)),
        (Call::Vote, vote(2), vote(3)),
        (Call::PreVote, vote(2), vote(3)),
        (Call::TransferLeader, transfer(2, 1), transfer(3, 1)),
    ] {
        raft_call(&c, &ch, 2, call, own)
            .await
            .unwrap_or_else(|s| panic!("{call:?} naming its caller: {s:?}"));
        names_another(
            raft_call(&c, &ch, 2, call, other).await,
            Refusal::WrongSender,
        );
    }
    // A hand-over for another member is the leader's broadcast: every voter takes it (owner's
    // decision; openraft acts on it only if it holds that leader's vote).
    raft_call(&c, &ch, 2, Call::TransferLeader, transfer(2, 3))
        .await
        .unwrap();
}

/// A vote or a pre-vote carries a candidate's vote (not committed), a hand-over a leader's
/// (committed); the other form is refused before Raft sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_raft_call_carries_the_vote_of_its_role() {
    let c = solo(Limits::DEFAULT).await;
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    let leaders_vote = crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &VoteRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new_committed(1, 2), None),
    )
    .unwrap();
    for call in [Call::Vote, Call::PreVote] {
        let s = raft_call(&c, &ch, 2, call, leaders_vote.clone())
            .await
            .unwrap_err();
        assert_eq!(
            s.message(),
            "a vote request with a leader's vote",
            "{call:?}"
        );
    }
    let candidates_hand_over = crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &TransferLeaderRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new(1, 2), 1, None),
    )
    .unwrap();
    let s = raft_call(&c, &ch, 2, Call::TransferLeader, candidates_hand_over)
        .await
        .unwrap_err();
    assert_eq!(s.message(), "a hand-over whose vote is not a leader's");
    assert!(get(&c.stats(1).refused_in_handlers) >= 3);
}

/// The append check is wired into the listener: an authorized voter's append of one entry more
/// than the store sends, or of entries at an index that does not follow, is refused with the
/// check's text, and this replica's log does not move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_append_is_checked_before_raft_sees_it() {
    use openraft::EntryPayload;
    use openraft::alias::{EntryOf, LogIdOf};
    use openraft::async_runtime::WatchReceiver;
    let c = solo(Limits::DEFAULT).await;
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    let last = || c.store(1).raft().metrics().borrow_watched().last_log_index;
    let before = last();
    let id = |i| {
        LogIdOf::<TypeConfig>::new(
            openraft::impls::leader_id_adv::LeaderId {
                term: 7,
                node_id: 2,
            },
            i,
        )
    };
    let blanks = |from: u64, n: u64| {
        (from..from + n)
            .map(|i| EntryOf::<TypeConfig> {
                log_id: id(i),
                payload: EntryPayload::Blank,
            })
            .collect::<Vec<_>>()
    };
    let body = |entries| {
        crate::service::encode(
            Form::MsgpackOpenraft0_10,
            &AppendEntriesRequest::<TypeConfig> {
                vote: VoteOf::<TypeConfig>::new_committed(7, 2),
                prev_log_id: None,
                entries,
                leader_commit: None,
            },
        )
        .unwrap()
    };
    let n = torngat_store::MAX_PAYLOAD_ENTRIES;
    let s = raft_call(&c, &ch, 2, Call::Append, body(blanks(0, n + 1)))
        .await
        .unwrap_err();
    assert_eq!(s.message(), format!("an append of more than {n} entries"));
    let s = raft_call(&c, &ch, 2, Call::Append, body(blanks(5, 2)))
        .await
        .unwrap_err();
    assert_eq!(s.message(), "entries not at consecutive indexes");
    assert_eq!(last(), before, "the replica's log moved");
}

/// Every Raft call, through the gate, is refused for `from`; a read index is not.
async fn sends_nothing_raft(c: &Cluster, from: NodeId, calls: &[Call]) {
    let ch = dial(c, &peer_config(c, from, 1), 1, from as u8);
    for call in calls {
        let body = match call {
            Call::Append => append(from),
            Call::Vote | Call::PreVote => vote(from),
            Call::TransferLeader => transfer(from, 1),
            Call::Snapshot
            | Call::ReadIndex
            | Call::Recovered
            | Call::RenewPeer
            | Call::ControllerKeys
            | Call::ApiCertificate
            | Call::Leader
            | Call::Customers => vec![],
        };
        let s = raft_call(c, &ch, from, *call, body).await.unwrap_err();
        let want = Refusal::NotAllowed.status();
        assert_eq!(
            (s.code(), s.message()),
            (want.code(), want.message()),
            "{call:?}"
        );
    }
}

/// A learner (here a controller's record, added as a learner) can vote, append, send a snapshot
/// or hand over nothing; it may ask the leader for a read index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_makes_no_raft_call() {
    let mut c = Cluster::new();
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    c.store(1)
        .raft()
        .add_learner(3, torngat_store::Node::default(), false)
        .await
        .unwrap();
    c.store(1)
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .metrics(
            |m| m.membership_config.membership().get_node(&3).is_some(),
            "learner 3",
        )
        .await
        .unwrap();
    sends_nothing_raft(
        &c,
        3,
        &[
            Call::Append,
            Call::Vote,
            Call::PreVote,
            Call::Snapshot,
            Call::TransferLeader,
        ],
    )
    .await;
    let ch = dial(&c, &peer_config(&c, 3, 1), 1, 3);
    ask_read_index(ch, envelope(&c.uid, 3, 1)).await.unwrap();
}

/// A standby never leads nor votes: even listed among Raft's voters, its record makes every
/// Raft call it sends refused; its read index call is authorized.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_makes_no_raft_call_even_as_a_voter() {
    let mut c = Cluster::new();
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Standby).await;
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    sends_nothing_raft(
        &c,
        2,
        &[
            Call::Append,
            Call::Vote,
            Call::PreVote,
            Call::Snapshot,
            Call::TransferLeader,
        ],
    )
    .await;
    authorized(
        ask_read_index(
            dial(&c, &peer_config(&c, 2, 1), 1, 2),
            envelope(&c.uid, 2, 1),
        )
        .await,
    );
}
