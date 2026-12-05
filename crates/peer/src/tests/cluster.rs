//! Over the sockets: the envelope and protocol checks of a call, the listener's own sessions, the
//! dialer's configurations, and three stores (and a learner) running Raft.

use std::time::Duration;

use time::OffsetDateTime;
use tonic::{Code, Request};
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

/// A listener that speaks protocol 5 serves 5 and 4, and refuses 3 and 6 with a message that
/// names both numbers; a dialer at 4 is served, in 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_protocol_number_is_served_at_n_and_n_minus_one_only() {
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
    let d = c.dialer(2).with_protocol(4);
    let reply = ClusterClient::new(d.channel(1).unwrap())
        .read_index(ReadIndexRequest {
            envelope: Some(d.envelope(1)),
            nonce: vec![7; 16],
        })
        .await;
    authorized(reply.map(tonic::Response::into_inner));
}

/// Sessions resumed by a listener are its own: a session of another listener, for the same
/// member's certificate, is not resumed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_resumes_only_its_own_sessions() {
    let c = solo(Limits::DEFAULT).await;
    let config = peer_config(&c, 2, 1);
    authorized(ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await);
    authorized(ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await);
    assert_eq!(get(&c.stats(1).resumed_handshakes), 1);
    // A second listener of member 1, on the same store and certificate.
    let tcp = tokio::net::TcpListener::bind(SocketAddr::new(ip(1), 0))
        .await
        .unwrap();
    let second = tcp.local_addr().unwrap();
    let authority = Arc::new(c.authority(c.store(1)));
    let listener = PeerListener::new(authority, c.ca.cert_der(), c.creds[&1].cert(&c.ca));
    let stats = listener.stats();
    let task = tokio::spawn(listener.serve(tcp, std::future::pending()));
    let ch = channel(config.clone(), &c.creds[&1].node, second, Some(ip(2)));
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
    let c = solo(Limits::DEFAULT).await;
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
async fn form_three(c: &mut Cluster) {
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    c.store(1).initialize(voters(&[1])).await.unwrap();
    leader_of(&[c.store(1)], None).await;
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

fn stores(c: &Cluster, ids: &[NodeId]) -> Vec<Store> {
    ids.iter().map(|i| c.store(*i).clone()).collect()
}

/// Three stores over the sockets: they elect a leader, replicate its writes, hand leadership over
/// on request, and elect another leader when the leader stops; no call is refused meanwhile.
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
            get(&c.stats(id).refused_calls),
            0,
            "member {id} refused a call"
        );
    }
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

    // A follower does not give read indexes.
    let follower = (1..=3).find(|i| *i != leader).unwrap();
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
