//! Over the sockets: the envelope and protocol checks of a call, the listener's own sessions, the
//! dialer's configurations, and three stores (and a learner) running Raft.

use std::time::Duration;

use openraft::async_runtime::WatchReceiver;
use time::OffsetDateTime;
use tonic::{Code, Request};
use torngat_members::leader::ReadIndexed as _;
use torngat_proto::peer::v1::ReadIndexRequest;
use torngat_store::{Precondition, StoreError};

use super::sockets::{authorized, dial, get, peer_config, refused_with, solo, solo_at, until};
use super::*;
use crate::auth::Refusal;
use crate::read::ReadIndexClient;
use crate::*;

/// The envelope of every call names this cluster, its caller as sender and this replica as
/// receiver; a call of no service of the listener is refused by its gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_call_names_this_cluster_its_caller_and_this_replica() {
    let c = solo(Limits::DEFAULT).await;
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    let ask = |e: Option<Envelope>| {
        let mut client = ClusterClient::new(ch.clone());
        async move {
            client
                .read_index(ReadIndexRequest {
                    envelope: e,
                    nonce: vec![7; 16],
                })
                .await
                .map(tonic::Response::into_inner)
        }
    };
    authorized(ask(Some(envelope(&c.uid, 2, 1))).await);
    let other = ClusterUid::from_bytes(torngat_pki::random::<16>().unwrap());
    refused_with(
        ask(Some(envelope(&other, 2, 1))).await,
        Refusal::OtherCluster,
    );
    refused_with(
        ask(Some(envelope(&c.uid, 3, 1))).await,
        Refusal::WrongSender,
    );
    refused_with(
        ask(Some(envelope(&c.uid, 2, 9))).await,
        Refusal::WrongReceiver,
    );
    refused_with(ask(None).await, Refusal::NoEnvelope);

    // A path of no service: refused by the gate, before anything is read.
    let mut grpc = tonic::client::Grpc::new(ch.clone());
    grpc.ready().await.unwrap();
    let codec = tonic_prost::ProstCodec::<ReadIndexRequest, ReadIndexReply>::default();
    let s = grpc
        .unary(
            Request::new(ReadIndexRequest::default()),
            http::uri::PathAndQuery::from_static("/torngat.peer.v1.Cluster/AgentCall"),
            codec,
        )
        .await
        .unwrap_err();
    assert_eq!(
        (s.code(), s.message()),
        (Code::Unimplemented, "unknown call")
    );
}

/// A listener whose own number is 5 accepts requests in 5 and 4, and refuses 3 and 6 with a
/// message that names both numbers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_accepts_its_own_protocol_and_the_previous_one_only() {
    let c = solo_at(Limits::DEFAULT, 5).await;
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    let at = |protocol| {
        let mut e = envelope(&c.uid, 2, 1);
        e.protocol = protocol;
        ask_read_index(ch.clone(), e)
    };
    authorized(at(5).await);
    authorized(at(4).await);
    for theirs in [3, 6] {
        refused_with(
            at(theirs).await,
            Refusal::Protocol(ProtocolGap { own: 5, theirs }),
        );
    }
}

/// Members of two versions, 5 and 4, in one cluster whose active number is 4: Raft runs both ways
/// (appends to the new learner, a hand-over each way, so votes and appends from each side), a
/// write reaches both, and each reads behind the other's read index. Once the member at 5 speaks
/// 5, the member at 4 refuses its requests with a message that names both numbers, and the
/// member at 5 still accepts the requests of the member at 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_versions_speak_the_active_number_both_ways() {
    let mut c = Cluster::new();
    let (newer, older) = (Protocol::new(5).unwrap(), Protocol::new(4).unwrap());
    newer.set_active(4).unwrap();
    c.protocols.insert(1, newer.clone());
    c.protocols.insert(2, older);
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    c.store(1)
        .raft()
        .add_learner(2, Node::default(), true)
        .await
        .unwrap();
    c.store(1)
        .raft()
        .change_membership([1u64, 2], false)
        .await
        .unwrap();
    let both = stores(&c, &[1, 2]);
    let refs: Vec<&Store> = both.iter().collect();
    // A hand-over each way: each side votes for the other and appends to it.
    for target in [2, 1] {
        let leader = leader_of(&refs, None).await;
        if leader != target {
            c.store(leader)
                .raft()
                .trigger()
                .transfer_leader(target)
                .await
                .unwrap();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while leader_of(&refs, None).await != target {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no hand-over to {target}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let r = put(&refs, &format!("to{target}")).await;
        for s in &both {
            applied(s, r).await;
        }
        // The follower reads behind the leader's read index.
        let follower = 3 - target;
        let read =
            ReadIndexClient::new(c.nodes[&follower].dialer.clone(), c.store(follower).clone())
                .read(tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
        assert_eq!(
            read.get(&key(&format!("to{target}")))
                .unwrap()
                .unwrap()
                .revision,
            r
        );
        // And a set, whole, behind one of its own (#556 R3-5b).
        let name = key(&format!("to{target}"));
        let set = torngat_store::ReadSet::new(vec![name.clone()], vec![(&name).into()]).unwrap();
        let read =
            ReadIndexClient::new(c.nodes[&follower].dialer.clone(), c.store(follower).clone())
                .read_set(set, tokio::time::Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
        assert!(read.index >= r);
        assert_eq!(read.keys[0].as_ref().unwrap().revision, r);
        assert_eq!(read.prefixes, [vec![(name, read.keys[0].clone().unwrap())]]);
    }
    assert_eq!(
        get(&c.stats(1).refused_calls) + get(&c.stats(2).refused_calls),
        0
    );

    // The member at 5 switches to 5: the member at 4 refuses it; it still takes 4.
    newer.set_active(5).unwrap();
    let from_newer = c.nodes[&1].dialer.clone();
    let s = ClusterClient::new(from_newer.channel(2).unwrap())
        .read_index(ReadIndexRequest {
            envelope: Some(from_newer.envelope(2)),
            nonce: vec![7; 16],
        })
        .await
        .unwrap_err();
    let want = Refusal::Protocol(ProtocolGap { own: 4, theirs: 5 }).status();
    assert_eq!((s.code(), s.message()), (want.code(), want.message()));
    assert!(s.message().contains("protocol 5") && s.message().contains("protocol is 4"));
    let from_older = c.nodes[&2].dialer.clone();
    let r = ClusterClient::new(from_older.channel(1).unwrap())
        .read_index(ReadIndexRequest {
            envelope: Some(from_older.envelope(1)),
            nonce: vec![7; 16],
        })
        .await;
    // Accepted in 4: answered, or past its authorization and envelope (member 1 leads and, its
    // own requests now refused by member 2, has no quorum for a read index).
    match r {
        Ok(reply) => assert_eq!(reply.into_inner().envelope.unwrap().protocol, 4),
        Err(s) => assert!(
            ["not the leader", "no read index in time"].contains(&s.message()),
            "{s:?}"
        ),
    }
    c.stop_all().await;
}

/// Sessions resumed by a listener are its own: a session of another listener, for the same
/// member's certificate, is not resumed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_resumes_only_its_own_sessions() {
    let mut c = solo(Limits::DEFAULT).await;
    let config = peer_config(&c, 2, 1);
    authorized(ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await);
    authorized(ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await);
    assert_eq!(get(&c.stats(1).resumed_handshakes), 1);
    // A second listener of member 1, on the same store and certificate.
    let tcp = tokio::net::TcpListener::bind(SocketAddr::new(c.ip(1), 0))
        .await
        .unwrap();
    let second = tcp.local_addr().unwrap();
    let store = c.store(1).clone();
    let authority = Arc::new(c.authority(&store));
    let listener = PeerListener::new(authority, c.ca.cert_der(), c.creds[&1].cert(&c.ca));
    let stats = listener.stats();
    let task = tokio::spawn(listener.serve(tcp, std::future::pending()));
    let ch = channel(config.clone(), &c.creds[&1].node, second, Some(c.ip(2)));
    authorized(ask_read_index(ch, envelope(&c.uid, 2, 1)).await);
    assert_eq!(
        (get(&stats.full_handshakes), get(&stats.resumed_handshakes)),
        (1, 0)
    );
    task.abort();
}

/// The dialer keeps one configuration per member and recorded key: when the record's key
/// changes, it dials again with a configuration for the new key, which refuses the old
/// certificate; a removed member is not dialed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dialer_follows_the_recorded_key_and_dials_no_removed_member() {
    let mut c = solo(Limits::DEFAULT).await;
    let d = c.dialer(2);
    let ask = || ask_read_index(d.channel(1).unwrap(), envelope(&c.uid, 2, 1));
    authorized(ask().await);
    authorized(ask().await);
    let stats = c.stats(1);
    assert_eq!(get(&stats.full_handshakes), 1, "one connection, kept");
    let spki = c.record(1).spki_sha256;
    let other = Cred::new(&c.ca, "m1", OffsetDateTime::now_utc()).spki();
    c.change(1, |m| m.spki_sha256 = other);
    let s = ask().await.unwrap_err();
    assert_ne!(s.message(), "not the leader", "{s:?}");
    until("the dialer refused the old key", || {
        get(&stats.handshakes_failed) == 1
    })
    .await;
    c.change(1, |m| m.spki_sha256 = spki);
    authorized(ask().await);
    assert_eq!(
        get(&stats.full_handshakes),
        2,
        "a new configuration: a full handshake"
    );
    c.change(1, |m| m.removed = true);
    assert_eq!(
        d.channel(1).unwrap_err(),
        crate::dial::CallError::Removed(1)
    );
}

/// Writes `k` through whichever of `stores` leads, again while a leader change (a loaded machine
/// can make one) answers "not the leader" or "unavailable"; the revision written.
async fn put(stores: &[&Store], k: &str) -> u64 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let leader = leader_of(stores, None).await;
        let s = stores.iter().find(|s| s.id() == leader).unwrap();
        match s
            .put(key(k), k.as_bytes().to_vec(), Precondition::None)
            .await
        {
            Ok(r) => return r,
            Err(e @ (StoreError::NotLeader { .. } | StoreError::Unavailable)) => {
                assert!(tokio::time::Instant::now() < deadline, "{e}");
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// Three controllers formed as the design does it: the first initialized alone, the others
/// started empty (each taking its first data only from that leader), added as learners, then
/// made voters in one change.
pub(super) async fn form_three(c: &mut Cluster) {
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    let first = c.record(1);
    for id in 2..=3 {
        c.start(
            id,
            Some(Bootstrap {
                leader: first.clone(),
            }),
        )
        .await;
        c.store(1)
            .raft()
            .add_learner(id, Node::default(), true)
            .await
            .unwrap();
    }
    c.store(1)
        .raft()
        .change_membership([1u64, 2, 3], false)
        .await
        .unwrap();
}

pub(super) fn stores(c: &Cluster, ids: &[NodeId]) -> Vec<Store> {
    ids.iter().map(|i| c.store(*i).clone()).collect()
}

/// Three stores over the sockets: they elect a leader, replicate its writes, hand leadership over
/// on request (the leader's hand-over broadcast taken by both other voters, the one not named
/// included), and elect another leader when the leader stops; no call is refused meanwhile,
/// neither by a listener's gate nor by a handler, and no vote's claim of the hand-over is dropped
/// (#205 205-A).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_members_elect_replicate_and_hand_over_leadership() {
    let mut c = Cluster::new();
    form_three(&mut c).await;
    let all = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = all.iter().collect();
    let leader = leader_of(&refs, None).await;
    let r = put(&refs, "a").await;
    for s in &all {
        applied(s, r).await;
    }
    // Hand-over to a follower.
    let target = (1..=3).find(|i| *i != leader).unwrap();
    c.store(leader)
        .raft()
        .trigger()
        .transfer_leader(target)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while leader_of(&refs, None).await != target {
        assert!(tokio::time::Instant::now() < deadline, "no hand-over");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let r = put(&refs, "b").await;
    for s in &all {
        applied(s, r).await;
    }
    // The voter not named took the broadcast too.
    let bystander = 6 - leader - target;
    until("the voter not named took the hand-over", || {
        get(&c.stats(bystander).transfers_handled) >= 1
    })
    .await;
    // The leader stops: the other two elect one of them.
    c.nodes.get_mut(&target).unwrap().stop().await;
    let rest: Vec<NodeId> = (1..=3).filter(|i| *i != target).collect();
    let left = stores(&c, &rest);
    let refs: Vec<&Store> = left.iter().collect();
    leader_of(&refs, Some(target)).await;
    let r = put(&refs, "c").await;
    for s in &left {
        applied(s, r).await;
    }
    for id in 1..=3 {
        assert_eq!(
            get(&c.stats(id).refused_calls) + get(&c.stats(id).refused_in_handlers),
            0,
            "member {id} refused a call"
        );
        assert_eq!(
            get(&c.stats(id).unordered_transfers),
            0,
            "member {id} dropped a hand-over's claim"
        );
    }
    c.stop_all().await;
}

/// #144 8d, the follower half of `Current` over the sockets: a follower's recorder, given this
/// crate's read index, keeps its copy fresh while the leader answers; once the other two members
/// stop, no read index is applied and the copy is not fresh past the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follower_is_fresh_only_while_it_applies_the_leaders_read_index() {
    use torngat_members::leader::{Current, Follow, follow_leader};
    let mut c = Cluster::new();
    form_three(&mut c).await;
    let all = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = all.iter().collect();
    let leader = leader_of(&refs, None).await;
    let follower = (1..=3).find(|i| *i != leader).unwrap();
    let bound = Duration::from_secs(1);
    let current = Current::with_bounds(c.store(follower).clone(), bound, 3 * bound);
    assert!(current.read_from(Arc::new(ReadIndexClient::new(
        c.nodes[&follower].dialer.clone(),
        c.store(follower).clone(),
    ))));
    let task = tokio::spawn(follow_leader(current.clone(), Duration::from_millis(200)));
    until("the follower's copy is fresh", || {
        current.follow() == Follow::Fresh
    })
    .await;
    for id in (1..=3).filter(|i| *i != follower) {
        c.nodes.get_mut(&id).unwrap().stop().await;
    }
    tokio::time::sleep(bound + Duration::from_millis(300)).await;
    assert_ne!(current.follow(), Follow::Fresh, "no leader answers");
    task.abort();
    c.stop_all().await;
}

/// A standby added as a learner to three voters whose logs were compacted gets a snapshot over
/// the sockets (from the leader its promotion named), then reads behind the leader's read index
/// and sees a write acknowledged before; a follower asked for a read index refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learner_installs_a_snapshot_and_reads_behind_the_leaders_read_index() {
    let mut c = Cluster::new();
    c.config = openraft::Config {
        max_in_snapshot_log_to_keep: 0,
        ..torngat_store::default_config()
    };
    form_three(&mut c).await;
    let voters_ = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = voters_.iter().collect();
    let mut last = 0;
    for i in 0..50 {
        last = put(&refs, &format!("k{i}")).await;
    }
    for s in &voters_ {
        applied(s, last).await;
        s.raft().trigger().snapshot().await.unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(20)))
            .metrics(
                |m| m.snapshot.map(|l| l.index) >= Some(last),
                "snapshot built",
            )
            .await
            .unwrap();
        s.raft().trigger().purge_log(last).await.unwrap();
    }
    c.add(4, Kind::Standby).await;
    let leader = leader_of(&refs, None).await;
    let named = c.record(leader);
    c.start(4, Some(Bootstrap { leader: named })).await;
    c.store(leader)
        .raft()
        .add_learner(4, Node::default(), true)
        .await
        .unwrap();
    let learner = c.store(4).clone();
    applied(&learner, last).await;
    let (_, _, snapshot) = learner.progress();
    assert!(
        snapshot >= last,
        "caught up by a snapshot: {snapshot} < {last}"
    );
    assert_eq!(get(&c.stats(4).refused_calls), 0);

    let r = put(&refs, "after").await;
    let read = ReadIndexClient::new(c.nodes[&4].dialer.clone(), learner.clone())
        .read(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let got = read.get(&key("after")).unwrap().unwrap();
    assert_eq!((got.revision, got.value.as_slice()), (r, &b"after"[..]));

    // A follower does not give read indexes. It is asked once it has the write that came after
    // member 4: until it knows that member, it refuses it as not in its membership (#139).
    let follower = (1..=3).find(|i| *i != leader).unwrap();
    applied(c.store(follower), r).await;
    let ch = c.nodes[&4].dialer.channel(follower).unwrap();
    let s = ask_read_index(ch, envelope(&c.uid, 4, follower))
        .await
        .unwrap_err();
    assert_eq!(
        (s.code(), s.message()),
        (Code::FailedPrecondition, "not the leader")
    );
    c.stop_all().await;
}
/// Q10-2 a′, the probe (`ReadIndexClient::removed_at`): standby 4, a learner of voters 1 to 3
/// whose listeners are voters' (they take a former member's address), asks one voter at a time.
/// Its own records (its dialer's) hold it as a member throughout; the voters' records change.
/// - Refused before any dial: itself, a learner, an id of no voter, a voter whose record here is
///   removed.
/// - `false` while the voters have not applied its removal (the leader answers an index, a
///   follower "not the leader"), for another key of its node (refused as another key), and for a
///   voter that is off.
/// - `true` from the leader and from a follower once they hold it removed.
/// - No connection kept: none in its dialer, and each voter takes one connection per member at
///   most, which the next probe needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_takes_only_a_refusal_as_removed() {
    let mut c = Cluster::new();
    c.formers = true;
    c.limits.connections_per_member = 1;
    form_three(&mut c).await;
    let voters_ = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = voters_.iter().collect();
    let leader = leader_of(&refs, None).await;
    c.add(4, Kind::Standby).await;
    c.add(5, Kind::Standby).await;
    let named = c.record(leader);
    c.start(4, Some(Bootstrap { leader: named })).await;
    for id in [4, 5] {
        c.store(leader)
            .raft()
            .add_learner(id, Node::default(), id == 4)
            .await
            .unwrap();
    }
    let r = put(&refs, "learners").await;
    applied(c.store(4), r).await;
    let follower = (1..=3).find(|i| *i != leader).unwrap();
    let off = 6 - leader - follower;

    // Standby 4's own records, which hold it as a member.
    let own = StaticRoster::new(c.roster.members().unwrap().to_vec());
    let asker = |cert: Arc<PeerCert>| {
        let dialer = Arc::new(Dialer::new(4, c.uid, c.ca.cert_der(), cert, own.clone()));
        (
            ReadIndexClient::new(dialer.clone(), c.store(4).clone()),
            dialer,
        )
    };
    let (probe, dialer) = asker(c.creds[&4].cert(&c.ca));
    let soon = || tokio::time::Instant::now() + Duration::from_secs(5);

    // Refused before any dial.
    for (id, why) in [
        (4, "this replica"),
        (5, "not a voter of this replica's committed membership"),
        (9, "not a voter of this replica's committed membership"),
    ] {
        match probe.removed_at(id, soon()).await {
            Err(crate::read::ReadError::NotAsked(i, w)) => assert_eq!((i, w), (id, why)),
            r => panic!("{id}: {r:?}"),
        }
    }
    let set_removed = |removed: bool| {
        own.update(|ms| {
            for m in ms.iter_mut().filter(|m| m.id == follower) {
                m.removed = removed;
            }
        })
    };
    set_removed(true);
    assert!(matches!(
        probe.removed_at(follower, soon()).await,
        Err(crate::read::ReadError::Call(crate::dial::CallError::Removed(i))) if i == follower
    ));
    set_removed(false);

    // The voters have not applied its removal: an index, "not the leader".
    for v in [leader, follower] {
        assert!(!probe.removed_at(v, soon()).await.unwrap(), "{v}");
    }

    // Removed on the voters' side.
    c.change(4, |m| m.removed = true);
    for v in [leader, follower, leader, follower] {
        assert!(probe.removed_at(v, soon()).await.unwrap(), "{v}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Another key of its node: refused as another key, not as removed.
    let other = Cred::new(&c.ca, "m4", OffsetDateTime::now_utc());
    let (probe_other, _) = asker(other.cert(&c.ca));
    assert!(!probe_other.removed_at(leader, soon()).await.unwrap());
    // A voter that is off.
    c.nodes.get_mut(&off).unwrap().stop().await;
    assert!(!probe.removed_at(off, soon()).await.unwrap());

    assert!(
        dialer.dialed().is_empty(),
        "a connection kept by the dialer"
    );
    for v in [leader, follower] {
        assert_eq!(
            get(&c.stats(v).refused_connections),
            0,
            "{v}: a connection kept"
        );
    }
    c.stop_all().await;
}

/// #205 item 2, on the listener: a vote, a pre-vote, an append, a hand-over and a snapshot's head
/// whose vote is more than the bound (here 3) above this replica's term are refused before Raft
/// sees them, and the replica's term is unchanged; at the bound, none is refused for its term.
/// Member `x`, a voter whose own store is stopped, sends them to a follower.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_far_above_this_replicas_term_is_refused() {
    use openraft::alias::{SnapshotMetaOf, VoteOf};
    use openraft::raft::{AppendEntriesRequest, TransferLeaderRequest, VoteRequest};
    use torngat_proto::peer::v1::election_client::ElectionClient;
    use torngat_proto::peer::v1::replication_client::ReplicationClient;
    use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
    use torngat_proto::peer::v1::{RaftReply, RaftRequest};
    use torngat_store::TypeConfig;

    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    form_three(&mut c).await;
    let all = stores(&c, &[1, 2, 3]);
    let refs: Vec<&Store> = all.iter().collect();
    let leader = leader_of(&refs, None).await;
    let x = (1..=3).find(|i| *i != leader).unwrap();
    let f = 6 - leader - x;
    c.nodes.get_mut(&x).unwrap().stop().await;
    let ch = dial(&c, &peer_config(&c, x, f), f, x as u8);
    let term = || c.store(f).raft().metrics().borrow_watched().current_term;
    let body = |v: Vec<u8>| RaftRequest {
        envelope: Some(envelope(&c.uid, x, f)),
        body: v,
    };
    fn enc<T: serde::Serialize>(v: &T) -> Vec<u8> {
        crate::service::encode(Form::MsgpackOpenraft0_10, v).unwrap()
    }
    // Each call with its vote at `t`, as `x`.
    let send = |what: &'static str, t: u64| {
        let ch = ch.clone();
        let candidate = VoteOf::<TypeConfig>::new(t, x);
        let leads = VoteOf::<TypeConfig>::new_committed(t, x);
        let request = match what {
            "vote" | "pre-vote" => enc(&VoteRequest::<TypeConfig>::new(candidate, None)),
            "append" => enc(&AppendEntriesRequest::<TypeConfig> {
                vote: leads,
                prev_log_id: None,
                entries: vec![],
                leader_commit: None,
            }),
            "hand-over" => enc(&TransferLeaderRequest::<TypeConfig>::new(leads, f, None)),
            _ => enc(&(
                &leads,
                &SnapshotMetaOf::<TypeConfig> {
                    last_log_id: None,
                    last_membership: Default::default(),
                },
            )),
        };
        let message = body(request);
        async move {
            let r: Result<tonic::Response<RaftReply>, tonic::Status> = match what {
                "vote" => ElectionClient::new(ch).vote(message).await,
                "pre-vote" => ElectionClient::new(ch).pre_vote(message).await,
                "hand-over" => ElectionClient::new(ch).transfer_leader(message).await,
                "append" => ReplicationClient::new(ch).append_entries(message).await,
                _ => {
                    // Data that is no snapshot: refused after the head, should the head pass.
                    let chunks =
                        crate::network::chunks(message.envelope.unwrap(), message.body, vec![0; 8]);
                    SnapshotClient::new(ch)
                        .install_snapshot(tokio_stream::iter(chunks))
                        .await
                }
            };
            r.err().map(|s| (s.code(), s.message().to_owned()))
        }
    };
    let far = (
        Code::InvalidArgument,
        crate::trust::REQUEST_TERM_TOO_FAR.to_owned(),
    );
    let calls = ["vote", "pre-vote", "append", "hand-over", "snapshot"];
    let t = term();
    assert!(t > 0);
    for what in calls {
        assert_eq!(send(what, t + 4).await, Some(far.clone()), "{what}");
        assert_eq!(term(), t, "{what}: the term moved");
    }
    for what in calls {
        let r = send(what, term() + 3).await;
        assert_ne!(r, Some(far.clone()), "{what}");
    }
    c.stop_all().await;
}

/// An append at the term `term`, sent as member `from` to member `to` over a connection made with
/// `config` (another certificate than `from`'s own).
async fn send_at_with(
    c: &Cluster,
    config: &std::sync::Arc<rustls::ClientConfig>,
    from: NodeId,
    to: NodeId,
    term: u64,
) -> Option<String> {
    use openraft::alias::VoteOf;
    use openraft::raft::AppendEntriesRequest;
    use torngat_proto::peer::v1::RaftRequest;
    use torngat_proto::peer::v1::replication_client::ReplicationClient;
    use torngat_store::TypeConfig;

    let rpc = AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(term, from),
        prev_log_id: None,
        entries: vec![],
        leader_commit: None,
    };
    ReplicationClient::new(dial(c, config, to, from as u8))
        .append_entries(RaftRequest {
            envelope: Some(envelope(&c.uid, from, to)),
            body: crate::service::encode(Form::MsgpackOpenraft0_10, &rpc).unwrap(),
        })
        .await
        .err()
        .map(|s| s.message().to_owned())
}

/// A vote request (`vote`) or an append at the term `term`, sent by member `from` to member `to`.
async fn send_at(c: &Cluster, from: NodeId, to: NodeId, term: u64, vote: bool) -> Option<String> {
    use openraft::alias::VoteOf;
    use openraft::raft::{AppendEntriesRequest, VoteRequest};
    use torngat_proto::peer::v1::RaftRequest;
    use torngat_proto::peer::v1::election_client::ElectionClient;
    use torngat_proto::peer::v1::replication_client::ReplicationClient;
    use torngat_store::TypeConfig;

    let ch = dial(c, &peer_config(c, from, to), to, from as u8);
    let message = |body| RaftRequest {
        envelope: Some(envelope(&c.uid, from, to)),
        body,
    };
    let r = if vote {
        let rpc = VoteRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new(term, from), None);
        let body = crate::service::encode(Form::MsgpackOpenraft0_10, &rpc).unwrap();
        ElectionClient::new(ch).vote(message(body)).await
    } else {
        let rpc = AppendEntriesRequest::<TypeConfig> {
            vote: VoteOf::<TypeConfig>::new_committed(term, from),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        };
        let body = crate::service::encode(Form::MsgpackOpenraft0_10, &rpc).unwrap();
        ReplicationClient::new(ch)
            .append_entries(message(body))
            .await
    };
    r.err().map(|s| s.message().to_owned())
}

/// #205 item 2, round 2: a joining replica that already knows voters (its first data, from its
/// named leader 1, is a membership of voters 1 and 3) takes any term from its named leader alone.
/// Member 3, a voter of that membership the gate admits, is refused a vote and an append at the
/// term's end, and the replica's term does not move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_replica_bounds_the_term_of_a_voter_that_is_not_its_named_leader() {
    use std::collections::BTreeSet;

    use openraft::alias::{EntryOf, LogIdOf, MembershipOf, VoteOf};
    use openraft::impls::leader_id_adv::LeaderId;
    use openraft::raft::AppendEntriesRequest;
    use torngat_proto::peer::v1::RaftRequest;
    use torngat_proto::peer::v1::replication_client::ReplicationClient;
    use torngat_store::TypeConfig;

    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    let membership = MembershipOf::<TypeConfig>::new_with_defaults(
        vec![BTreeSet::from([1u64, 3])],
        [] as [u64; 0],
    );
    let rpc = AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(1, 1),
        prev_log_id: None,
        entries: vec![EntryOf::<TypeConfig> {
            log_id: LogIdOf::<TypeConfig>::new(
                LeaderId {
                    term: 1,
                    node_id: 1,
                },
                0,
            ),
            payload: openraft::EntryPayload::Membership(membership),
        }],
        leader_commit: None,
    };
    ReplicationClient::new(dial(&c, &peer_config(&c, 1, 2), 2, 1))
        .append_entries(RaftRequest {
            envelope: Some(envelope(&c.uid, 1, 2)),
            body: crate::service::encode(Form::MsgpackOpenraft0_10, &rpc).unwrap(),
        })
        .await
        .unwrap();
    let store = c.store(2).clone();
    until("the joining replica knows voters 1 and 3", || {
        let m = store.raft().metrics().borrow_watched().clone();
        m.membership_config
            .membership()
            .voter_ids()
            .collect::<Vec<_>>()
            == [1, 3]
    })
    .await;
    let term = || store.raft().metrics().borrow_watched().current_term;
    assert_eq!(term(), 1);
    assert!(
        !crate::wired::applied_own_addition(&store.raft().metrics().borrow_watched()),
        "still joining"
    );
    let far = Some(crate::trust::REQUEST_TERM_TOO_FAR.to_owned());
    assert_eq!(send_at(&c, 3, 2, u64::MAX, true).await, far, "a vote");
    assert_eq!(send_at(&c, 3, 2, u64::MAX, false).await, far, "an append");
    assert_eq!(term(), 1, "the term moved");
    // Inside the bound, member 3's vote reaches Raft (the gate admits it), which answers it.
    assert_eq!(send_at(&c, 3, 2, 4, true).await, None);
    c.stop_all().await;
}

/// #205 item 2, round 2 (A1), the listener's wiring of the bound: a replica that is not joining
/// (no bootstrap), at a small term (its only other voter is off: after the election its
/// initialization starts, pre-votes fail and its term stays), refuses a vote at 2^40 and its term
/// does not move; a vote inside the bound reaches Raft. Term 0 itself is not reached here: the
/// initialization's election makes it 1, and a restart shows 0 only until the core has read its
/// vote (the pure function's test covers it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_that_is_not_joining_refuses_a_far_vote_at_a_small_term() {
    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    c.start(2, None).await;
    init_voters(c.store(2), &[1, 2]).await;
    let term = || c.store(2).raft().metrics().borrow_watched().current_term;
    let t = term();
    assert!(t <= 1, "{t}");
    let far = Some(crate::trust::REQUEST_TERM_TOO_FAR.to_owned());
    assert_eq!(send_at(&c, 1, 2, 1 << 40, true).await, far);
    assert_eq!(term(), t, "the term moved");
    // Inside the bound the vote reaches Raft, which answers it (granted or not).
    assert_eq!(send_at(&c, 1, 2, t + 3, true).await, None);
    c.stop_all().await;
}

/// #205 item 2, round 3: once a replica has applied its own addition, its named leader's term is
/// bounded like any voter's: a far append from it is refused and the term does not move. Without
/// the joining guard of `Authority::leads_joining`, it would be taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_replica_bounds_its_named_leaders_term() {
    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    c.store(1)
        .raft()
        .add_learner(2, Node::default(), true)
        .await
        .unwrap();
    let store = c.store(2).clone();
    until("the replica applied its own addition", || {
        crate::wired::applied_own_addition(&store.raft().metrics().borrow_watched())
    })
    .await;
    let term = || store.raft().metrics().borrow_watched().current_term;
    let t = term();
    assert_eq!(
        send_at(&c, 1, 2, 1 << 40, false).await,
        Some(crate::trust::REQUEST_TERM_TOO_FAR.to_owned())
    );
    assert_eq!(term(), t, "the term moved");
    c.stop_all().await;
}

/// #205 item 2, round 3: a joining replica takes any term from the leader introduced to it, under
/// the key it was introduced with: member 3, introduced (its node and key), has its far append
/// taken. Under another key the same id is refused (here by the gate: no record, no introduction
/// takes that key) and its term is not taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_replica_takes_any_term_from_its_introduced_leader_under_its_key() {
    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    let store = c.store(2).clone();
    let term = || store.raft().metrics().borrow_watched().current_term;
    assert_eq!(term(), 0);
    assert!(c.introductions.hold(c.record(3), std::time::Instant::now()));
    // Under another key: a certificate for member 3's node, another key.
    let other = Cred::new(&c.ca, "m3", OffsetDateTime::now_utc());
    let config = h2(torngat_pki::member::peer_client_config(
        c.ca.cert_der(),
        other.cert(&c.ca),
        &c.creds[&2].node,
        &c.creds[&2].spki(),
    )
    .unwrap());
    assert_eq!(
        send_at_with(&c, &config, 3, 2, 1 << 40).await,
        Some(Refusal::KeyChanged.to_string())
    );
    assert_eq!(term(), 0, "taken under another key");
    // The rule itself, whatever the gate does first: the introduced id under another key does
    // not lead this joining replica.
    let first = c.record(1);
    let joining = c
        .authority(&store)
        .with_bootstrap(Bootstrap { leader: first });
    let as_3 = |spki_sha256: String| crate::auth::Caller { id: 3, spki_sha256 };
    assert!(joining.leads_joining(&as_3(c.creds[&3].spki())));
    assert!(!joining.leads_joining(&as_3(other.spki())));
    assert_eq!(send_at(&c, 3, 2, 1 << 40, false).await, None);
    until("the introduced leader's term taken", || term() == 1 << 40).await;
    c.stop_all().await;
}

/// A joining replica (bootstrap not ended) takes its named leader's append at any term, here
/// 2^40 (at term 0: it has heard no leader before its first data).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_replica_takes_its_named_leaders_append_at_any_term() {
    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    let first = c.record(1);
    c.start(2, Some(Bootstrap { leader: first })).await;
    assert_eq!(c.store(2).raft().metrics().borrow_watched().current_term, 0);
    assert_eq!(send_at(&c, 1, 2, 1 << 40, false).await, None);
    until("the joining replica took the term", || {
        c.store(2).raft().metrics().borrow_watched().current_term == 1 << 40
    })
    .await;
    c.stop_all().await;
}
