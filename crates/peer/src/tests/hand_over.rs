//! #205 205-A: a vote's claim of a hand-over (`leadership_transfer_from`) is honoured only once
//! this replica has noted the hand-over of the leader it names, for that candidate; a claim not
//! noted waits for it up to [`crate::HAND_OVER_WAIT`], then is dropped and the vote is ordinary.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use openraft::alias::{LogIdOf, VoteOf};
use openraft::async_runtime::WatchReceiver;
use openraft::impls::leader_id_adv::LeaderId;
use openraft::raft::{TransferLeaderRequest, VoteRequest, VoteResponse};
use tokio::time::Instant;
use tonic::Code;
use torngat_proto::peer::v1::RaftRequest;
use torngat_proto::peer::v1::election_client::ElectionClient;
use torngat_store::TypeConfig;

use super::cluster::{form_three, stores};
use super::sockets::{dial, get, peer_config};
use super::*;
use crate::trust::HandOvers;
use crate::{Form, HAND_OVER_WAIT, MAX_HAND_OVERS_NOTED};

/// Three voters formed: the cluster, its leader and its two followers.
async fn three() -> (Cluster, NodeId, NodeId, NodeId) {
    let mut c = Cluster::new();
    form_three(&mut c).await;
    let all = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = all.iter().collect();
    let leader = leader_of(&refs, None).await;
    let x = (1..=3).find(|i| *i != leader).unwrap();
    let f = 6 - leader - x;
    (c, leader, x, f)
}

/// Member `id`'s vote, as its metrics show it.
fn vote_of(c: &Cluster, id: NodeId) -> VoteOf<TypeConfig> {
    c.store(id).raft().metrics().borrow_watched().vote
}

/// A vote request as `from` to `to`, one term above `to`'s, with a last log id past `to`'s and
/// `claim` as its hand-over: what `to`'s log check takes, so that only the lease decides.
fn vote_past(
    c: &Cluster,
    from: NodeId,
    to: NodeId,
    claim: Option<VoteOf<TypeConfig>>,
) -> VoteRequest<TypeConfig> {
    let m = c.store(to).raft().metrics().borrow_watched().clone();
    let last = LogIdOf::<TypeConfig>::new(
        LeaderId {
            term: m.current_term,
            node_id: m.vote.leader_id.node_id,
        },
        m.last_log_index.unwrap_or(0) + 10,
    );
    let mut rpc = VoteRequest::<TypeConfig>::new(
        VoteOf::<TypeConfig>::new(m.current_term + 1, from),
        Some(last),
    );
    rpc.leadership_transfer_from = claim;
    rpc
}

/// `body` as member `from` to member `to`, in an envelope of this release.
fn message<T: serde::Serialize>(c: &Cluster, from: NodeId, to: NodeId, body: &T) -> RaftRequest {
    RaftRequest {
        envelope: Some(envelope(&c.uid, from, to)),
        body: crate::service::encode(Form::MsgpackOpenraft0_10, body).unwrap(),
    }
}

/// An election client of member `from` (its own credentials) to member `to`.
fn client(c: &Cluster, from: NodeId, to: NodeId) -> ElectionClient<tonic::transport::Channel> {
    ElectionClient::new(dial(c, &peer_config(c, from, to), to, from as u8))
}

/// `rpc` sent as member `from` to member `to` (a vote, or a pre-vote when `pre`); the answer.
async fn send(
    c: &Cluster,
    from: NodeId,
    to: NodeId,
    rpc: &VoteRequest<TypeConfig>,
    pre: bool,
) -> VoteResponse<TypeConfig> {
    let mut client = client(c, from, to);
    let m = message(c, from, to, rpc);
    let reply = if pre {
        client.pre_vote(m).await
    } else {
        client.vote(m).await
    }
    .unwrap()
    .into_inner();
    crate::service::decode(Form::MsgpackOpenraft0_10, &reply.body).unwrap()
}

/// A hand-over under `vote` naming `named`, sent as member `from` to member `to`.
async fn hand_over(
    c: &Cluster,
    from: NodeId,
    to: NodeId,
    vote: VoteOf<TypeConfig>,
    named: NodeId,
) -> Result<(), tonic::Status> {
    let rpc = TransferLeaderRequest::<TypeConfig>::new(vote, named, None);
    client(c, from, to)
        .transfer_leader(message(c, from, to, &rpc))
        .await
        .map(drop)
}

/// [F] A follower forges a hand-over: it claims its leader's vote, which every follower knows, in
/// a vote to the other follower while the leader's lease holds. No hand-over was ordered: the
/// claim waits [`HAND_OVER_WAIT`], is dropped, the lease refuses the vote, and the leader still
/// leads at its term.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_claims_a_hand_over_only_after_its_leader_ordered_it() {
    let (mut c, leader, x, f) = three().await;
    let led = vote_of(&c, f);
    let term = led.leader_id.term;
    assert_eq!(led.leader_id.node_id, leader);
    let rpc = vote_past(&c, x, f, Some(led));
    let started = Instant::now();
    let answer = send(&c, x, f, &rpc, false).await;
    assert!(!answer.vote_granted, "a forged hand-over was granted");
    assert!(
        started.elapsed() >= HAND_OVER_WAIT,
        "the claim did not wait"
    );
    assert_eq!(get(&c.stats(f).unordered_transfers), 1);
    assert_eq!(
        get(&c.stats(f).refused_in_handlers),
        0,
        "dropped, not refused"
    );
    // The leader keeps leading, at its term: nothing reached it from the voter it leads.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(c.store(leader).believes_leader(), "the leader was deposed");
    assert_eq!(
        c.store(f).raft().metrics().borrow_watched().current_term,
        term
    );
    c.stop_all().await;
}

/// The same claim sent to the leader itself, whose quorum lease refuses an ordinary vote: with no
/// note within [`HAND_OVER_WAIT`] it is dropped and the leader leads on; with the leader's note
/// made during the wait (as sending a hand-over makes it), the claim holds and the leader grants
/// the vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_waits_for_its_note_and_holds_only_if_it_comes() {
    let (mut c, leader, x, _) = three().await;
    let own = vote_of(&c, leader);
    // No note: refused by the lease, after the whole wait.
    let rpc = vote_past(&c, x, leader, Some(own));
    let started = Instant::now();
    let answer = send(&c, x, leader, &rpc, false).await;
    assert!(!answer.vote_granted, "an unnoted claim was granted");
    assert!(started.elapsed() >= HAND_OVER_WAIT);
    assert_eq!(get(&c.stats(leader).unordered_transfers), 1);
    assert!(c.store(leader).believes_leader());
    assert_eq!(vote_of(&c, leader), own, "the leader's vote moved");
    // Noted 50 ms into the wait: granted. One client, connected by a pre-vote (which does not
    // wait), and the note made only once the vote has passed the gate, so that it comes during
    // the wait.
    let mut client = client(&c, x, leader);
    client
        .pre_vote(message(&c, x, leader, &vote_past(&c, x, leader, None)))
        .await
        .unwrap();
    let rpc = vote_past(&c, x, leader, Some(own));
    let admitted = get(&c.stats(leader).admitted_calls);
    let noted = c.nodes[&leader].dialer.hand_overs().clone();
    let stats = c.nodes[&leader].stats.clone();
    let note = async move {
        while get(&stats.admitted_calls) == admitted {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        noted.note(own, x);
    };
    let started = Instant::now();
    let (reply, ()) = tokio::join!(client.vote(message(&c, x, leader, &rpc)), note);
    assert!(
        started.elapsed() >= Duration::from_millis(50),
        "not noted during the wait"
    );
    let answer: VoteResponse<TypeConfig> =
        crate::service::decode(Form::MsgpackOpenraft0_10, &reply.unwrap().into_inner().body)
            .unwrap();
    assert!(
        answer.vote_granted,
        "a claim noted during its wait was not granted"
    );
    assert_eq!(get(&c.stats(leader).unordered_transfers), 1, "not dropped");
    c.stop_all().await;
}

/// The leader's hand-over, sent by its own dialer as Raft sends one, names another member than
/// the caller: the leader has noted it, and the caller's claim of it is still dropped and refused
/// by the leader's lease. The hand-over goes to the caller, which is not named and so does not
/// campaign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_of_a_hand_over_to_another_member_is_dropped() {
    use openraft::RaftNetworkFactory;
    use openraft::network::RPCOption;
    use openraft::network::v2::RaftNetworkV2;

    let (mut c, leader, x, f) = three().await;
    let own = vote_of(&c, leader);
    let mut network = crate::network::PeerNetwork::new(c.nodes[&leader].dialer.clone());
    let mut conn = network.new_client(x, &Node::default()).await;
    conn.transfer_leader(
        TransferLeaderRequest::<TypeConfig>::new(own, f, None),
        RPCOption::new(Duration::from_secs(5)),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(c.nodes[&leader].dialer.hand_overs().ordered(&own, f));
    let rpc = vote_past(&c, x, leader, Some(own));
    let answer = send(&c, x, leader, &rpc, false).await;
    assert!(
        !answer.vote_granted,
        "a claim naming another member was granted"
    );
    assert_eq!(get(&c.stats(leader).unordered_transfers), 1);
    assert!(c.store(leader).believes_leader());
    c.stop_all().await;
}

/// A vote that claims the hand-over its leader sent this replica, naming its caller, holds; a
/// hand-over under another member's vote is refused before it is noted. The proof is
/// `unordered_transfers == 0`, not the grant: `f`'s lease is already off after the hand-over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_named_candidate_is_granted_after_the_hand_over() {
    let (mut c, leader, x, f) = three().await;
    let led = vote_of(&c, f);
    // The follower cannot hand over in its leader's name.
    let forged = hand_over(&c, x, f, led, x).await.unwrap_err();
    assert_eq!(forged.code(), Code::InvalidArgument, "{forged:?}");
    // The leader's hand-over naming `x`, then `x`'s claim of it.
    hand_over(&c, leader, f, led, x).await.unwrap();
    let rpc = vote_past(&c, x, f, Some(led));
    let answer = send(&c, x, f, &rpc, false).await;
    assert!(
        answer.vote_granted,
        "the named candidate's claim was not granted"
    );
    assert_eq!(get(&c.stats(f).unordered_transfers), 0);
    c.stop_all().await;
}

/// F3: a voter that sends hand-overs of its own, more than the notes hold, writes only its own
/// entry: the leader's note for the candidate it named is kept and honoured. The proof is
/// `unordered_transfers == 0`, not the grant: `f`'s lease is already off after the hand-over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_cannot_empty_another_leaders_note() {
    let (mut c, leader, x, f) = three().await;
    let led = vote_of(&c, f);
    hand_over(&c, leader, f, led, x).await.unwrap();
    // Its own vote as a leader's at this term: the handler takes them; openraft ignores them.
    let mine = VoteOf::<TypeConfig>::new_committed(led.leader_id.term, x);
    for named in 1..=(MAX_HAND_OVERS_NOTED as NodeId + 1) {
        hand_over(&c, x, f, mine, named).await.unwrap();
    }
    let rpc = vote_past(&c, x, f, Some(led));
    let answer = send(&c, x, f, &rpc, false).await;
    assert!(answer.vote_granted, "the leader's note was pushed out");
    assert_eq!(get(&c.stats(f).unordered_transfers), 0);
    c.stop_all().await;
}

/// A pre-vote's claim is not read (openraft ignores it there): it is neither dropped nor counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pre_vote_keeps_its_claim_untouched() {
    let (mut c, _, x, f) = three().await;
    let rpc = vote_past(&c, x, f, Some(vote_of(&c, f)));
    let answer = send(&c, x, f, &rpc, true).await;
    assert!(!answer.vote_granted, "a pre-vote passed the lease");
    assert_eq!(get(&c.stats(f).unordered_transfers), 0);
    c.stop_all().await;
}

/// A call given up by its caller during the wait ends its wait: its claim is never dropped, as
/// it would be at the wait's end had the wait gone on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_call_ends_its_wait() {
    // Sent to the leader: no other member calls it while the cluster is idle, so its count of
    // calls admitted is the test's alone.
    let (mut c, leader, x, _) = three().await;
    let rpc = vote_past(&c, x, leader, Some(vote_of(&c, leader)));
    // Connected first (a pre-vote, which does not wait), so that each vote reaches the handler
    // well within its 90 ms.
    let mut client = client(&c, x, leader);
    client
        .pre_vote(message(&c, x, leader, &vote_past(&c, x, leader, None)))
        .await
        .unwrap();
    // Given up by its deadline (`grpc-timeout`, as openraft's calls carry one).
    let admitted = get(&c.stats(leader).admitted_calls);
    let mut req = tonic::Request::new(message(&c, x, leader, &rpc));
    req.set_timeout(Duration::from_millis(90));
    let gone = client.vote(req).await.unwrap_err();
    assert!(
        matches!(gone.code(), Code::DeadlineExceeded | Code::Cancelled),
        "{gone:?}"
    );
    assert_eq!(
        get(&c.stats(leader).admitted_calls),
        admitted + 1,
        "never reached"
    );
    // Given up by the client alone, with no deadline sent: its stream is reset.
    let reset = tokio::time::timeout(
        Duration::from_millis(90),
        client.vote(message(&c, x, leader, &rpc)),
    )
    .await;
    assert!(reset.is_err(), "answered within 90 ms");
    assert_eq!(
        get(&c.stats(leader).admitted_calls),
        admitted + 2,
        "never reached"
    );
    tokio::time::sleep(HAND_OVER_WAIT * 3).await;
    assert_eq!(
        get(&c.stats(leader).unordered_transfers),
        0,
        "the wait went on"
    );
    c.stop_all().await;
}

/// [F] A real hand-over between three voters: the leader grants the vote of the member it named
/// only because it noted its own order when it sent it (it never receives its own broadcast),
/// and no voter drops the claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_grants_the_candidate_it_named() {
    let (mut c, leader, x, f) = three().await;
    let term = vote_of(&c, leader).leader_id.term;
    c.store(leader)
        .raft()
        .trigger()
        .transfer_leader(x)
        .await
        .unwrap();
    let all = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = all.iter().collect();
    let deadline = Instant::now() + Duration::from_secs(20);
    while leader_of(&refs, None).await != x {
        assert!(Instant::now() < deadline, "no hand-over");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A claim dropped is counted at the end of its wait: past it, every vote of the hand-over
    // has been judged.
    tokio::time::sleep(HAND_OVER_WAIT * 2).await;
    assert!(vote_of(&c, leader).leader_id.term > term);
    for id in [leader, x, f] {
        assert_eq!(
            get(&c.stats(id).unordered_transfers),
            0,
            "member {id} dropped a claim"
        );
    }
    c.stop_all().await;
}

/// One note per ordering leader, the last one kept; at most [`MAX_HAND_OVERS_NOTED`], the oldest
/// dropped for one more; a note names one vote and one candidate.
#[test]
fn a_note_is_kept_per_leader_and_bounded() {
    let h = HandOvers::default();
    let v = |term, leader| VoteOf::<TypeConfig>::new_committed(term, leader);
    h.note(v(3, 1), 2);
    assert!(h.ordered(&v(3, 1), 2));
    assert!(!h.ordered(&v(3, 1), 3), "another candidate");
    assert!(!h.ordered(&v(4, 1), 2), "another vote of that leader");
    assert!(
        !h.ordered(&VoteOf::<TypeConfig>::new(3, 1), 2),
        "not a leader's"
    );
    // The leader's second order replaces its first.
    h.note(v(3, 1), 3);
    assert!(!h.ordered(&v(3, 1), 2));
    assert!(h.ordered(&v(3, 1), 3));
    // Seven more leaders: all eight kept. A ninth drops the oldest, leader 1's.
    for leader in 2..=MAX_HAND_OVERS_NOTED as NodeId {
        h.note(v(3, leader), 1);
    }
    assert!(h.ordered(&v(3, 1), 3));
    h.note(v(3, 100), 1);
    assert!(!h.ordered(&v(3, 1), 3), "the oldest was kept");
    for leader in (2..=MAX_HAND_OVERS_NOTED as NodeId).chain([100]) {
        assert!(h.ordered(&v(3, leader), 1), "leader {leader}");
    }
}

/// The wait, on a paused clock: false at exactly [`HAND_OVER_WAIT`] without the note; true as
/// soon as it is noted, other notes waking it without ending it; at once when noted already.
#[tokio::test(start_paused = true)]
async fn a_claim_waits_for_its_note_up_to_the_wait() {
    let h = Arc::new(HandOvers::default());
    let v = VoteOf::<TypeConfig>::new_committed(3, 1);
    let started = Instant::now();
    assert!(!h.wait_ordered(&v, 2, HAND_OVER_WAIT).await);
    assert_eq!(started.elapsed(), HAND_OVER_WAIT);

    let started = Instant::now();
    let waiting = tokio::spawn({
        let h = h.clone();
        async move { h.wait_ordered(&v, 2, HAND_OVER_WAIT).await }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    h.note(v, 3);
    h.note(VoteOf::<TypeConfig>::new_committed(3, 4), 2);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!waiting.is_finished(), "another note ended the wait");
    h.note(v, 2);
    assert!(waiting.await.unwrap());
    assert_eq!(started.elapsed(), Duration::from_millis(80));

    let started = Instant::now();
    assert!(h.wait_ordered(&v, 2, HAND_OVER_WAIT).await);
    assert_eq!(started.elapsed(), Duration::ZERO);
}

/// A pending wait holds no lock (the notes are read and written meanwhile, on the same thread)
/// and a dropped one leaves nothing behind.
#[tokio::test(start_paused = true)]
async fn a_wait_holds_no_lock() {
    let h = HandOvers::default();
    let v = VoteOf::<TypeConfig>::new_committed(3, 1);
    {
        let mut dropped = pin!(h.wait_ordered(&v, 3, HAND_OVER_WAIT));
        assert!(futures::poll!(dropped.as_mut()).is_pending());
    }
    let mut wait = pin!(h.wait_ordered(&v, 2, HAND_OVER_WAIT));
    assert!(futures::poll!(wait.as_mut()).is_pending());
    h.note(v, 2);
    assert!(h.ordered(&v, 2));
    assert!(wait.await);
}
