//! Real TLS 1.3 on loopback sockets, between stores in this process, with software keys. Each
//! refusal has its own test; the positive ones run three stores (and a learner) over the sockets.

use std::time::Duration;

use futures::StreamExt;
use futures::stream::BoxStream;
use openraft::alias::{LogIdOf, SnapshotMetaOf, VoteOf};
use openraft::impls::leader_id_adv::LeaderId;
use rustls::pki_types::CertificateDer;
use sha2::Digest;
use time::OffsetDateTime;
use tonic::{Code, Request};
use torngat_pki::MemberServer;
use torngat_proto::peer::v1::election_client::ElectionClient;
use torngat_proto::peer::v1::replication_client::ReplicationClient;
use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
use torngat_proto::peer::v1::{RaftReply, RaftRequest, ReadIndexRequest, SnapshotChunk};
use torngat_store::TypeConfig;

use super::*;
use crate::auth::Refusal;
use crate::*;

/// Member 1 listening alone. Its store's voters are 1 and 2 (no quorum: never the leader, so a
/// read index it is asked for answers "not the leader" once the call was authorized). Members 2
/// and 3 have records; 3 is not in Raft's membership.
pub(super) async fn solo(limits: Limits) -> Cluster {
    solo_at(limits, PEER_PROTOCOL).await
}

pub(super) async fn solo_at(limits: Limits, protocol: u32) -> Cluster {
    let mut c = Cluster::new();
    c.limits = limits;
    c.protocols.insert(1, Protocol::new(protocol).unwrap());
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    c
}

/// What member `id` uses to dial member `to`: the pki crate's peer configuration.
pub(super) fn peer_config(c: &Cluster, id: NodeId, to: NodeId) -> Arc<rustls::ClientConfig> {
    h2(torngat_pki::member::peer_client_config(
        c.ca.cert_der(),
        c.creds[&id].cert(&c.ca),
        &c.creds[&to].node,
        &c.creds[&to].spki(),
    )
    .unwrap())
}

/// A connection to member `to`'s listener with `config`, from member `source`'s address.
pub(super) fn dial(
    c: &Cluster,
    config: &Arc<rustls::ClientConfig>,
    to: NodeId,
    source: u8,
) -> Channel {
    channel(
        config.clone(),
        &c.creds[&to].node,
        c.record(to).address,
        Some(c.ip(source)),
    )
}

/// What an authorized read index request to member 1 (which never leads) gets.
pub(super) fn authorized(r: Result<ReadIndexReply, tonic::Status>) {
    let s = r.unwrap_err();
    assert_eq!(
        (s.code(), s.message()),
        (Code::FailedPrecondition, "not the leader"),
        "{s:?}"
    );
}

pub(super) fn refused_with(r: Result<ReadIndexReply, tonic::Status>, refusal: Refusal) {
    let s = r.unwrap_err();
    let want = refusal.status();
    assert_eq!(
        (s.code(), s.message()),
        (want.code(), want.message()),
        "{s:?}"
    );
}

/// Waits (up to 5 s) for `cond`.
pub(super) async fn until(what: &str, cond: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A listener's count, read with `Acquire`: what was written before it counted (the last
/// handshake's error) is seen with it.
pub(super) fn get(c: &std::sync::atomic::AtomicU64) -> u64 {
    c.load(Ordering::Acquire)
}

/// What a refused client presents (a description, its chain and key or none) and why the listener
/// refuses it.
type Case<'a> = (
    &'static str,
    Option<(Vec<CertificateDer<'static>>, &'a KeyPair)>,
    &'static str,
);

/// The TLS of the peer listener takes only a peer certificate of this cluster's CA, valid on the
/// clock, with client authentication: no certificate, a node certificate (for the member's own
/// key), a member's controller or API certificate, another cluster's peer certificate and an
/// expired peer certificate are each refused in the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_listener_takes_only_a_valid_peer_certificate_of_its_cluster() {
    let c = solo(Limits::DEFAULT).await;
    let stats = &c.nodes[&1].stats;
    authorized(
        ask_read_index(
            dial(&c, &peer_config(&c, 2, 1), 1, 2),
            envelope(&c.uid, 2, 1),
        )
        .await,
    );
    let m2 = &c.creds[&2];
    let now = OffsetDateTime::now_utc();
    let own = torngat_pki::ca::node_key().unwrap();
    let csr = |k: &KeyPair| torngat_pki::ca::node_csr(k).unwrap();
    let node = c.ca.sign_node_csr(&csr(&m2.key), &m2.node).unwrap();
    let controller =
        c.ca.sign_member_csr(MemberServer::Controller, &m2.node, &csr(&own), now)
            .unwrap();
    let api =
        c.ca.sign_member_csr(MemberServer::Platform, &m2.node, &csr(&own), now)
            .unwrap();
    let other_ca = Ca::generate().unwrap();
    let other = other_ca
        .sign_peer(&m2.node, &m2.key.subject_public_key_info(), now)
        .unwrap();
    let expired =
        c.ca.sign_peer(
            &m2.node,
            &m2.key.subject_public_key_info(),
            now - time::Duration::days(31),
        )
        .unwrap();
    let cases: Vec<Case<'_>> = vec![
        ("no certificate", None, "peer sent no certificates"),
        (
            "a node certificate",
            Some((chain(&c.ca, &node), &m2.key)),
            "NotValidForName",
        ),
        (
            "a controller certificate",
            Some((chain(&c.ca, &controller), &own)),
            "extended key usage",
        ),
        (
            "an operators' API certificate",
            Some((chain(&c.ca, &api), &own)),
            "extended key usage",
        ),
        (
            "another cluster's",
            Some((chain(&other_ca, &other), &m2.key)),
            "BadSignature",
        ),
        (
            "an expired one",
            Some((chain(&c.ca, &expired), &m2.key)),
            "certificate expired",
        ),
    ];
    for (what, client, why) in cases {
        let (failed, full) = (get(&stats.handshakes_failed), get(&stats.full_handshakes));
        let config = h2(any_client(&c.ca, client));
        let r = ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await;
        assert!(r.is_err(), "{what}");
        until(what, || get(&stats.handshakes_failed) == failed + 1).await;
        assert_eq!(get(&stats.full_handshakes), full, "{what}");
        let error = stats.last_handshake_error().unwrap_or_default();
        assert!(error.contains(why), "{what}: {error}");
    }
    assert_eq!(get(&stats.refused_calls), 0, "nothing reached a call");
}

/// Every call checks the certificate its connection presented, on this replica's clock: an
/// expired one is refused on the connection it was valid on, on a session resumed with it, and on
/// a full handshake that rustls' clock still takes; a member whose recorded key changed is refused
/// on its open connection; a member outside Raft's membership is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_call_checks_the_certificate_its_member_and_its_key() {
    let c = solo(Limits::DEFAULT).await;
    let stats = &c.nodes[&1].stats;
    let config = peer_config(&c, 2, 1);
    let open = dial(&c, &config, 1, 2);
    let ask = |ch: &Channel| ask_read_index(ch.clone(), envelope(&c.uid, 2, 1));
    authorized(ask(&open).await);
    assert_eq!(get(&stats.full_handshakes), 1);

    // Past the certificate's end on this replica's clock.
    c.skew
        .set(torngat_pki::MEMBER_LIFETIME + time::Duration::hours(1));
    refused_with(ask(&open).await, Refusal::Expired);
    let resumed = dial(&c, &config, 1, 2);
    refused_with(ask(&resumed).await, Refusal::Expired);
    assert_eq!(get(&stats.resumed_handshakes), 1, "a resumed session");
    let full = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    refused_with(ask(&full).await, Refusal::Expired);
    assert_eq!(
        get(&stats.full_handshakes),
        2,
        "a full handshake, which rustls took"
    );
    // And before its start.
    c.skew.set(-time::Duration::hours(1));
    refused_with(ask(&open).await, Refusal::Expired);
    c.skew.set(time::Duration::ZERO);
    authorized(ask(&open).await);

    // The recorded key changes: the open connection is refused at its next call.
    let spki = c.record(2).spki_sha256;
    let new_key = Cred::new(&c.ca, "m2", OffsetDateTime::now_utc()).spki();
    c.change(2, |m| m.spki_sha256 = new_key);
    refused_with(ask(&open).await, Refusal::KeyChanged);
    c.change(2, |m| m.spki_sha256 = spki.clone());
    authorized(ask(&open).await);

    // Member 3 has a record but is not in Raft's membership.
    let m3 = dial(&c, &peer_config(&c, 3, 1), 1, 3);
    refused_with(
        ask_read_index(m3, envelope(&c.uid, 3, 1)).await,
        Refusal::NotInMembership,
    );

    // A member with no record at all (a valid peer certificate of this CA).
    let stranger = Cred::new(&c.ca, "m7", OffsetDateTime::now_utc());
    let config7 = h2(torngat_pki::member::peer_client_config(
        c.ca.cert_der(),
        stranger.cert(&c.ca),
        &c.creds[&1].node,
        &c.creds[&1].spki(),
    )
    .unwrap());
    refused_with(
        ask_read_index(dial(&c, &config7, 1, 2), envelope(&c.uid, 7, 1)).await,
        Refusal::NotMember,
    );
}

/// A removed member is refused at its next call: on its open connection, on a session resumed
/// from another member's address (its own is no longer taken before TLS), and on a full
/// handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_is_refused_on_new_and_resumed_sessions() {
    let c = solo(Limits::DEFAULT).await;
    let stats = &c.nodes[&1].stats;
    let config = peer_config(&c, 2, 1);
    let open = dial(&c, &config, 1, 2);
    let ask = |ch: Channel| ask_read_index(ch, envelope(&c.uid, 2, 1));
    authorized(ask(open.clone()).await);
    c.change(2, |m| m.removed = true);
    refused_with(ask(open).await, Refusal::Removed);
    // Its own address is closed before TLS.
    let refused = get(&stats.refused_source);
    assert!(ask(dial(&c, &config, 1, 2)).await.is_err());
    until("closed before TLS", || {
        get(&stats.refused_source) == refused + 1
    })
    .await;
    // From member 3's address: resumed, then a full handshake.
    let resumed_before = get(&stats.resumed_handshakes);
    refused_with(ask(dial(&c, &config, 1, 3)).await, Refusal::Removed);
    assert_eq!(get(&stats.resumed_handshakes), resumed_before + 1);
    let full_before = get(&stats.full_handshakes);
    refused_with(
        ask(dial(&c, &peer_config(&c, 2, 1), 1, 3)).await,
        Refusal::Removed,
    );
    assert_eq!(get(&stats.full_handshakes), full_before + 1);
}

/// A connection from an address that is no member's is closed before TLS: the listener's key
/// signs nothing for it. From a member's address the handshake runs (one signature).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_members_addresses_reach_the_handshake() {
    let mut c = Cluster::new();
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    let (cert, signed) = c.creds[&1].counting_cert(&c.ca);
    c.start_with_cert(1, None, cert).await;
    init_voters(c.store(1), &[1, 2]).await;
    let stats = c.stats(1);
    let config = peer_config(&c, 2, 1);
    assert!(
        ask_read_index(dial(&c, &config, 1, 9), envelope(&c.uid, 2, 1))
            .await
            .is_err()
    );
    until("closed before TLS", || get(&stats.refused_source) == 1).await;
    assert_eq!(
        signed.load(Ordering::SeqCst),
        0,
        "the key signed for a stranger"
    );
    assert_eq!(get(&stats.handshakes_failed), 0);
    authorized(ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await);
    assert_eq!(signed.load(Ordering::SeqCst), 1);
}

/// Q10-2 a′: on a voter's listener (`Wired::controller_listener`'s authority), a removed member's
/// own address reaches the handshake, and its call is refused there as removed (before: closed
/// before TLS). An address of no record is still closed before TLS, the key signing nothing for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voter_s_listener_takes_a_former_member_s_address_and_refuses_it_as_removed() {
    let mut c = Cluster::new();
    c.formers = true;
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    let (cert, signed) = c.creds[&1].counting_cert(&c.ca);
    c.start_with_cert(1, None, cert).await;
    init_voters(c.store(1), &[1, 2]).await;
    let stats = c.stats(1);
    c.change(2, |m| m.removed = true);
    let config = peer_config(&c, 2, 1);
    refused_with(
        ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await,
        Refusal::Removed,
    );
    assert_eq!(get(&stats.refused_source), 0, "its own address taken");
    assert_eq!(get(&stats.full_handshakes), 1);
    assert_eq!(signed.load(Ordering::SeqCst), 1);
    // Guard: an address of no record, current or removed.
    assert!(
        ask_read_index(dial(&c, &config, 1, 9), envelope(&c.uid, 2, 1))
            .await
            .is_err()
    );
    until("closed before TLS", || get(&stats.refused_source) == 1).await;
    assert_eq!(
        signed.load(Ordering::SeqCst),
        1,
        "the key signed for a stranger"
    );
}

/// Whether the server has closed `s` within `within`.
pub(super) async fn closed(s: &mut tokio::net::TcpStream, within: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut b = [0u8; 64];
    matches!(
        tokio::time::timeout(within, s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// A TCP connection to `to` from member `source`'s address, in the network of `to`.
pub(super) async fn connect_from(source: u8, to: SocketAddr) -> tokio::net::TcpStream {
    let IpAddr::V4(at) = to.ip() else {
        panic!("not a member's address: {to}");
    };
    let [a, b, c, _] = at.octets();
    let from = Ipv4Addr::new(a, b, c, source);
    crate::dial::tcp_connect(to, Some(from.into()))
        .await
        .unwrap()
}

/// Silent connections from members' addresses are held, [`MAX_HANDSHAKES_PER_ADDRESS`] from each
/// current member's and [`MAX_HANDSHAKES_SHARED`] from the two former members' together (#205
/// 205-C, Q476 b); one more, from whichever of them, is closed at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshakes_in_progress_are_capped_at_n() {
    let mut c = super::places::voter_solo(Limits::DEFAULT).await;
    for id in 4..=7 {
        c.add(id, Kind::Controller).await;
    }
    for former in [6, 7] {
        c.change(former, |m| m.removed = true);
    }
    let stats = c.stats(1);
    let to = c.record(1).address;
    let mut held = Vec::new();
    for member in 2..=5 {
        for _ in 0..MAX_HANDSHAKES_PER_ADDRESS {
            held.push(connect_from(member, to).await);
        }
    }
    for i in 0..MAX_HANDSHAKES_SHARED {
        held.push(connect_from(6 + (i % 2) as u8, to).await);
    }
    assert_eq!(held.len(), 4 * 4 + 4);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(get(&stats.shed), 0);
    for (n, source) in (2..=7).enumerate() {
        let mut one_more = connect_from(source, to).await;
        assert!(
            closed(&mut one_more, Duration::from_secs(2)).await,
            "n + 1 closed, from {source}"
        );
        assert_eq!(get(&stats.shed), n as u64 + 1);
    }
    for s in &mut held {
        assert!(!closed(s, Duration::from_millis(50)).await, "n held");
    }
    // Once they end, a member gets through again.
    drop(held);
    let config = peer_config(&c, 2, 1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match ask_read_index(dial(&c, &config, 1, 2), envelope(&c.uid, 2, 1)).await {
            Err(s) if s.message() == "not the leader" => break,
            r => assert!(tokio::time::Instant::now() < deadline, "{r:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A handshake that has not ended at its timeout is closed then, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handshake_is_closed_at_its_timeout() {
    let c = solo(Limits {
        handshake_timeout: Duration::from_secs(2),
        ..Limits::DEFAULT
    })
    .await;
    let mut silent = connect_from(2, c.record(1).address).await;
    assert!(
        !closed(&mut silent, Duration::from_millis(500)).await,
        "closed before"
    );
    assert!(
        closed(&mut silent, Duration::from_secs(6)).await,
        "not closed at its timeout"
    );
    assert_eq!(get(&c.stats(1).handshakes_timed_out), 1);
}

/// Clients of member 2's, over its peer certificate (one connection each).
fn replication(c: &Cluster) -> ReplicationClient<Channel> {
    ReplicationClient::new(dial(c, &peer_config(c, 2, 1), 1, 2))
        .max_encoding_message_size(usize::MAX)
}

pub(super) fn snapshots(c: &Cluster) -> SnapshotClient<Channel> {
    SnapshotClient::new(dial(c, &peer_config(c, 2, 1), 1, 2)).max_encoding_message_size(usize::MAX)
}

/// `r` grown by `grow` until its encoded form is exactly `size` bytes.
pub(super) fn sized<M: prost::Message>(mut r: M, size: usize, grow: impl Fn(&mut M, usize)) -> M {
    let base = r.encoded_len();
    grow(&mut r, size.saturating_sub(base + 8));
    while r.encoded_len() < size {
        grow(&mut r, 1);
    }
    assert_eq!(r.encoded_len(), size);
    r
}

fn request_of(uid: &ClusterUid, size: usize) -> RaftRequest {
    let r = RaftRequest {
        envelope: Some(envelope(uid, 2, 1)),
        body: Vec::new(),
    };
    sized(r, size, |r, n| r.body.extend(std::iter::repeat_n(0, n)))
}

/// Each service decodes a message at its bound (then refuses its body, malformed) and refuses
/// one byte more before decoding it: `Replication` at [`MAX_MESSAGE_BYTES`], `Election` at
/// [`MAX_ELECTION_MESSAGE_BYTES`], `Snapshot` at a chunk and its head room, `Cluster` at
/// [`MAX_CLUSTER_MESSAGE_BYTES`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_sizes_are_bounded_at_n() {
    let c = solo(Limits::DEFAULT).await;
    let malformed = |r: Result<tonic::Response<RaftReply>, tonic::Status>| {
        let s = r.unwrap_err();
        assert_eq!(
            (s.code(), s.message()),
            (Code::InvalidArgument, "malformed body")
        );
    };
    let over = |r: Result<tonic::Response<RaftReply>, tonic::Status>| {
        assert_eq!(r.unwrap_err().code(), Code::OutOfRange);
    };
    malformed(
        replication(&c)
            .append_entries(request_of(&c.uid, MAX_MESSAGE_BYTES))
            .await,
    );
    over(
        replication(&c)
            .append_entries(request_of(&c.uid, MAX_MESSAGE_BYTES + 1))
            .await,
    );

    let election = || {
        ElectionClient::new(dial(&c, &peer_config(&c, 2, 1), 1, 2))
            .max_encoding_message_size(usize::MAX)
    };
    malformed(
        election()
            .vote(request_of(&c.uid, MAX_ELECTION_MESSAGE_BYTES))
            .await,
    );
    over(
        election()
            .vote(request_of(&c.uid, MAX_ELECTION_MESSAGE_BYTES + 1))
            .await,
    );

    let chunk_message = |size: usize| {
        let first = SnapshotChunk {
            envelope: Some(envelope(&c.uid, 2, 1)),
            ..Default::default()
        };
        sized(first, size, |m, n| m.head.extend(std::iter::repeat_n(0, n)))
    };
    let bound = MAX_SNAPSHOT_CHUNK_BYTES + SNAPSHOT_HEAD_ROOM;
    for (size, ok) in [(bound, true), (bound + 1, false)] {
        let m = chunk_message(size);
        let r = snapshots(&c)
            .install_snapshot(Request::new(tokio_stream::iter([m])))
            .await;
        if ok {
            // Decoded: then refused for what it lacks (its SHA-256), not for its size.
            let s = r.unwrap_err();
            assert_eq!(
                (s.code(), s.message()),
                (Code::InvalidArgument, "a snapshot without its SHA-256")
            );
        } else {
            over(r)
        }
    }

    let read = |size: usize| {
        let r = ReadIndexRequest {
            envelope: Some(envelope(&c.uid, 2, 1)),
            nonce: Vec::new(),
        };
        let r = sized(r, size, |r, n| r.nonce.extend(std::iter::repeat_n(1, n)));
        let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
        async move { ClusterClient::new(ch).read_index(r).await }
    };
    let s = read(MAX_CLUSTER_MESSAGE_BYTES).await.unwrap_err();
    assert_eq!(
        (s.code(), s.message()),
        (Code::InvalidArgument, "a nonce of another length")
    );
    let s = read(MAX_CLUSTER_MESSAGE_BYTES + 1).await.unwrap_err();
    assert_eq!(s.code(), Code::OutOfRange, "{s:?}");
}

/// A snapshot's head from member `from`, as leader of term 1, up to index 5.
pub(super) fn head(from: NodeId) -> Vec<u8> {
    let vote = VoteOf::<TypeConfig>::new_committed(1, from);
    let meta = SnapshotMetaOf::<TypeConfig> {
        last_log_id: Some(LogIdOf::<TypeConfig>::new(
            LeaderId {
                term: 1,
                node_id: from,
            },
            5,
        )),
        last_membership: Default::default(),
    };
    crate::service::encode(Form::MsgpackOpenraft0_10, &(&vote, &meta)).unwrap()
}

/// A declared length and SHA-256, from the real ones.
type Declare = fn(u64, Vec<u8>) -> (u64, Vec<u8>);

/// A snapshot transfer from member 2 of chunks (zeros) of `sizes` bytes, `gap` apart. The first
/// message declares what `declare` makes of the real length and SHA-256.
fn transfer_declaring(
    uid: &ClusterUid,
    sizes: &[usize],
    gap: Duration,
    declare: Declare,
) -> BoxStream<'static, SnapshotChunk> {
    let data = vec![0u8; sizes.iter().sum()];
    let (total_len, sha256) = declare(data.len() as u64, sha2::Sha256::digest(&data).to_vec());
    let mut first = Some((envelope(uid, 2, 1), head(2), total_len, sha256));
    let msgs: Vec<SnapshotChunk> = sizes
        .iter()
        .map(|n| {
            let (e, h, total_len, sha256) = first
                .take()
                .map_or((None, vec![], 0, vec![]), |(e, h, l, d)| (Some(e), h, l, d));
            SnapshotChunk {
                envelope: e,
                head: h,
                data: vec![0; *n],
                total_len,
                sha256,
            }
        })
        .collect();
    futures::stream::iter(msgs)
        .then(move |m| async move {
            tokio::time::sleep(gap).await;
            m
        })
        .boxed()
}

/// A transfer that declares its real length and SHA-256.
pub(super) fn transfer(
    uid: &ClusterUid,
    sizes: &[usize],
    gap: Duration,
) -> BoxStream<'static, SnapshotChunk> {
    transfer_declaring(uid, sizes, gap, |l, d| (l, d))
}

fn is(s: tonic::Status, code: Code, text: &str) {
    assert_eq!(s.code(), code, "{s:?}");
    assert!(s.message().contains(text), "{s:?}");
}

/// Snapshot transfers: a chunk of [`MAX_SNAPSHOT_CHUNK_BYTES`] is taken and one byte more is not;
/// a snapshot at its bound is taken (then refused for its data, which is no snapshot) and one
/// byte more is not; one shorter or longer than it declares, or altered, is refused before the
/// store sees it; a head that names another leader is refused; one transfer at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_transfers_are_bounded_at_n() {
    let mib = MAX_SNAPSHOT_CHUNK_BYTES;
    let c = solo(Limits {
        max_snapshot: 3 * mib,
        ..Limits::DEFAULT
    })
    .await;
    let zero = Duration::ZERO;
    let send = |s| {
        let mut client = snapshots(&c);
        async move { client.install_snapshot(Request::new(s)).await.unwrap_err() }
    };
    let bad = Code::InvalidArgument;
    let data_refused = "not torngat snapshot data";
    is(
        send(transfer(&c.uid, &[mib, mib, mib], zero)).await,
        bad,
        data_refused,
    );
    is(
        send(transfer(&c.uid, &[mib + 1], zero)).await,
        bad,
        "a snapshot chunk of more than",
    );
    is(
        send(transfer(&c.uid, &[mib, mib, mib, 1], zero)).await,
        bad,
        "a snapshot of more than",
    );
    is(
        send(transfer(&c.uid, &[], zero)).await,
        bad,
        "an empty snapshot transfer",
    );
    // Its declared length and SHA-256.
    let declaring = |declare: Declare| transfer_declaring(&c.uid, &[10, 10], zero, declare);
    is(
        send(declaring(|l, d| (l + 1, d))).await,
        bad,
        "shorter than its declared length",
    );
    is(
        send(declaring(|l, d| (l - 1, d))).await,
        bad,
        "longer than its declared length",
    );
    let altered: Declare = |l, mut d| {
        d[0] ^= 1;
        (l, d)
    };
    is(
        send(declaring(altered)).await,
        bad,
        "SHA-256 is not the one declared",
    );
    is(
        send(declaring(|l, _| (l, vec![0; 31]))).await,
        bad,
        "without its SHA-256",
    );
    // A head that names another leader than the caller.
    let renamed = transfer(&c.uid, &[1], zero)
        .map(|mut m| {
            if !m.head.is_empty() {
                m.head = head(3);
            }
            m
        })
        .boxed();
    is(send(renamed).await, bad, "names another sender");

    // One transfer at a time: a second is refused while the first holds the slot (seen taken by
    // the listener), and taken once the first has ended.
    let started = &c.stats(1).snapshots_started;
    let before = get(started);
    let mut held = snapshots(&c);
    // Its first message, then nothing (a stream of a concrete type: tonic's client needs one).
    let first_message = SnapshotChunk {
        envelope: Some(envelope(&c.uid, 2, 1)),
        head: head(2),
        data: vec![0],
        total_len: 1,
        sha256: sha2::Sha256::digest([0u8]).to_vec(),
    };
    let s = futures::stream::iter([first_message]).chain(futures::stream::pending());
    let first = tokio::spawn(async move { held.install_snapshot(Request::new(s)).await });
    until("the first transfer took the slot", || {
        get(started) == before + 1
    })
    .await;
    is(
        send(transfer(&c.uid, &[1], zero)).await,
        Code::ResourceExhausted,
        "being received already",
    );
    first.abort();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let s = send(transfer(&c.uid, &[1], zero)).await;
        if s.code() == bad {
            is(s, bad, data_refused);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The wait for a snapshot's next chunk is bounded, and so is the whole transfer: the larger of
/// that wait and its length at the slowest rate taken. Each bound well apart from what passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_transfer_is_bounded_in_time() {
    let send = |c: &Cluster, sizes: &[usize], gap| {
        let mut client = snapshots(c);
        let s = transfer(&c.uid, sizes, gap);
        async move { client.install_snapshot(Request::new(s)).await.unwrap_err() }
    };
    let late = "no snapshot data in time";
    // The wait for a chunk, 1 s: chunks 100 ms apart pass, one 3 s late is refused.
    let c = solo(Limits {
        snapshot_idle: Duration::from_secs(1),
        ..Limits::DEFAULT
    })
    .await;
    let ms = Duration::from_millis;
    is(
        send(&c, &[1, 1, 1], ms(100)).await,
        Code::InvalidArgument,
        "not torngat",
    );
    is(
        send(&c, &[1, 1], ms(3000)).await,
        Code::DeadlineExceeded,
        late,
    );

    // The whole transfer: 6 bytes at 2 bytes a second is 3 s, under the 4 s wait for a chunk, so
    // 4 s in all; six chunks 100 ms apart pass, six 1 s apart (each well within its own wait)
    // are cut at 4 s.
    let c = solo(Limits {
        snapshot_idle: Duration::from_secs(4),
        min_snapshot_rate: 2,
        ..Limits::DEFAULT
    })
    .await;
    assert_eq!(c.limits.snapshot_time(6), Duration::from_secs(4));
    is(
        send(&c, &[1; 6], ms(100)).await,
        Code::InvalidArgument,
        "not torngat",
    );
    let started = tokio::time::Instant::now();
    is(
        send(&c, &[1; 6], ms(1000)).await,
        Code::DeadlineExceeded,
        late,
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(6),
        "{took:?}"
    );
    // At the default rate, the largest snapshot has 64 s.
    assert_eq!(
        Limits::DEFAULT.snapshot_time(MAX_SNAPSHOT_BYTES),
        Duration::from_secs(64)
    );
}

/// A member's dialer makes at most as many calls at once on a connection as the other's listener
/// takes of it: a ninth waits there until one of the eight ended, and is not refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ninth_call_on_a_dialer_s_connection_waits() {
    use torngat_proto::peer::v1::SnapshotChunk;
    use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
    let mut c = solo(Limits::DEFAULT).await;
    let ch = c.dialer(2).channel(1).unwrap();
    let mut eight = Vec::new();
    for _ in 0..MAX_IN_FLIGHT_PER_MEMBER {
        let mut client = SnapshotClient::new(ch.clone());
        eight.push(tokio::spawn(async move {
            let nothing = futures::stream::pending::<SnapshotChunk>();
            client.install_snapshot(nothing).await
        }));
    }
    let stats = c.stats(1);
    let n = MAX_IN_FLIGHT_PER_MEMBER as u64;
    until("the eight", || get(&stats.admitted_calls) == n).await;
    let ninth = ask_read_index(ch, envelope(&c.uid, 2, 1));
    tokio::pin!(ninth);
    let waits = tokio::time::timeout(Duration::from_millis(500), &mut ninth).await;
    assert!(waits.is_err(), "{waits:?}");
    eight.pop().unwrap().abort();
    let ninth = tokio::time::timeout(Duration::from_secs(10), ninth).await;
    authorized(ninth.expect("it waits on"));
    assert_eq!(get(&stats.refused_calls), 0);
    eight.iter().for_each(|call| call.abort());
}

/// [`MAX_IN_FLIGHT_PER_MEMBER`] calls of one member are in progress at once over its
/// connections (here eight snapshot transfers that send nothing, on one connection, which has
/// streams for more: [`Limits::streams`]); one more, on another connection, is refused; once they
/// end, it is taken. A member's dialer keeps a ninth on one connection to itself meanwhile
/// (`a_ninth_call_on_a_dialer_s_connection_waits`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_in_progress_per_member_are_capped_at_n() {
    let c = solo(Limits::DEFAULT).await;
    let stats = c.stats(1);
    let admitted = get(&stats.admitted_calls);
    let channel = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    let mut calls = Vec::new();
    for _ in 0..MAX_IN_FLIGHT_PER_MEMBER {
        let mut client = SnapshotClient::new(channel.clone());
        calls.push(tokio::spawn(async move {
            client
                .install_snapshot(Request::new(futures::stream::pending::<SnapshotChunk>()))
                .await
        }));
    }
    let n = MAX_IN_FLIGHT_PER_MEMBER as u64;
    until("n taken", || get(&stats.admitted_calls) == admitted + n).await;
    assert_eq!(get(&stats.refused_calls), 0);
    let other = peer_config(&c, 2, 1);
    refused_with(
        ask_read_index(dial(&c, &other, 1, 2), envelope(&c.uid, 2, 1)).await,
        Refusal::Busy,
    );
    for call in &calls {
        call.abort();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        match ask_read_index(dial(&c, &other, 1, 2), envelope(&c.uid, 2, 1)).await {
            Err(s) if s.message() == "not the leader" => break,
            r => assert!(tokio::time::Instant::now() < deadline, "{r:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

type Held = tokio::task::JoinHandle<Result<tonic::Response<RaftReply>, tonic::Status>>;

/// An append of member 2's whose request does not arrive (headers sent, no message), held open.
fn held_append(c: &Cluster) -> Held {
    let ch = dial(c, &peer_config(c, 2, 1), 1, 2);
    tokio::spawn(async move {
        let mut grpc = tonic::client::Grpc::new(ch);
        grpc.ready()
            .await
            .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
        grpc.client_streaming(
            Request::new(futures::stream::pending::<RaftRequest>()),
            http::uri::PathAndQuery::from_static("/torngat.peer.v1.Replication/AppendEntries"),
            tonic_prost::ProstCodec::<RaftRequest, RaftReply>::default(),
        )
        .await
    })
}

/// [`MAX_APPENDS_PER_MEMBER`] appends of one member are in progress at once; one more is refused
/// while other calls of that member are still taken; once they end, it is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn appends_in_progress_per_member_are_capped_at_n() {
    let c = solo(Limits::DEFAULT).await;
    let stats = c.stats(1);
    let admitted = get(&stats.admitted_calls);
    let held: Vec<Held> = (0..MAX_APPENDS_PER_MEMBER)
        .map(|_| held_append(&c))
        .collect();
    let n = MAX_APPENDS_PER_MEMBER as u64;
    until("n taken", || get(&stats.admitted_calls) == admitted + n).await;
    let s = replication(&c)
        .append_entries(request_of(&c.uid, 100))
        .await
        .unwrap_err();
    let want = Refusal::BusyAppends.status();
    assert_eq!((s.code(), s.message()), (want.code(), want.message()));
    authorized(
        ask_read_index(
            dial(&c, &peer_config(&c, 2, 1), 1, 2),
            envelope(&c.uid, 2, 1),
        )
        .await,
    );
    for h in &held {
        h.abort();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let s = replication(&c)
            .append_entries(request_of(&c.uid, 100))
            .await
            .unwrap_err();
        if s.message() == "malformed body" {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A unary call's request must arrive whole within [`Limits::request_timeout`]: headers alone
/// hold a place until then, and not longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_does_not_arrive_ends_at_its_timeout() {
    let c = solo(Limits {
        request_timeout: Duration::from_secs(1),
        ..Limits::DEFAULT
    })
    .await;
    let started = tokio::time::Instant::now();
    let s = held_append(&c).await.unwrap().unwrap_err();
    let took = started.elapsed();
    assert_eq!(s.code(), Code::DeadlineExceeded, "{s:?}");
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_secs(8),
        "{took:?}"
    );
}

/// Established connections: [`Limits::connections_per_member`] of one member and
/// [`Limits::connections`] in all are kept, one more is closed after its handshake; a closed one
/// gives its place back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn established_connections_are_capped_per_member_and_in_all() {
    let c = solo(Limits {
        connections_per_member: 2,
        connections: 3,
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let as_m2 = || dial(&c, &peer_config(&c, 2, 1), 1, 2);
    let as_m3 = || dial(&c, &peer_config(&c, 3, 1), 1, 3);
    let (a, b) = (as_m2(), as_m2());
    authorized(ask_read_index(a.clone(), envelope(&c.uid, 2, 1)).await);
    authorized(ask_read_index(b.clone(), envelope(&c.uid, 2, 1)).await);
    let r = ask_read_index(as_m2(), envelope(&c.uid, 2, 1)).await;
    assert!(r.is_err(), "n + 1 of a member: {r:?}");
    until("closed after TLS", || get(&stats.refused_connections) == 1).await;
    // Member 3 (a record, no Raft membership): its connection is the third in all.
    let d = as_m3();
    refused_with(
        ask_read_index(d.clone(), envelope(&c.uid, 3, 1)).await,
        Refusal::NotInMembership,
    );
    let r = ask_read_index(as_m3(), envelope(&c.uid, 3, 1)).await;
    assert!(r.is_err(), "n + 1 in all: {r:?}");
    until("closed after TLS", || get(&stats.refused_connections) == 2).await;
    // One of member 2's closes: member 2 gets a place again.
    drop(a);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match ask_read_index(as_m2(), envelope(&c.uid, 2, 1)).await {
            Err(s) if s.message() == "not the leader" => break,
            r => assert!(tokio::time::Instant::now() < deadline, "{r:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop((b, d));
}
