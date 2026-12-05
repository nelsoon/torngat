//! Decisions without a network: the protocol rule, the bounds, who may make which call, the
//! checks of an envelope, an answer, a read index answer and a snapshot before Raft sees it.

use std::net::SocketAddr;

use openraft::alias::{LogIdOf, SnapshotMetaOf, VoteOf};
use openraft::impls::leader_id_adv::LeaderId;
use torngat_proto::peer::v1::{RaftRequest, ReadIndexReply};
use torngat_store::TypeConfig;

use super::*;
use crate::auth::{Call, Membership, Refusal, may_call};
use crate::service::{AppendAnswer, check_snapshot};
use crate::*;

/// Each side accepts its own number and the one before it; a newer one, or a wider gap, is
/// refused with a message that names both. Today there is one number: the rule is checked on
/// synthetic ones.
#[test]
fn a_member_serves_its_own_protocol_and_the_previous_one() {
    assert_eq!(PEER_PROTOCOL, 1);
    accepts(5, 5).unwrap();
    accepts(5, 4).unwrap();
    for theirs in [3, 6, 0, u32::MAX] {
        let e = accepts(5, theirs).unwrap_err();
        assert_eq!(e, ProtocolGap { own: 5, theirs });
        let text = e.to_string();
        assert!(
            text.contains(&format!("protocol {theirs}")) && text.contains("speaks 5"),
            "{text}"
        );
    }
    // The first number has no previous one.
    accepts(0, 0).unwrap();
    assert!(accepts(0, u32::MAX).is_err());
    assert!(accepts(1, 0).is_ok());
}

/// Every bound, pinned, and how they hold together.
#[test]
fn the_bounds_are_pinned() {
    assert_eq!(MAX_MESSAGE_BYTES, 40 << 20);
    assert_eq!(MAX_CLUSTER_MESSAGE_BYTES, 4 << 10);
    assert_eq!(MAX_REPLY_BYTES, 64 << 10);
    assert_eq!(MAX_SNAPSHOT_CHUNK_BYTES, 1 << 20);
    assert_eq!(MAX_SNAPSHOT_BYTES, 256 << 20);
    assert_eq!(MAX_SNAPSHOTS_RECEIVING, 1);
    assert_eq!(SNAPSHOT_IDLE, Duration::from_secs(10));
    assert_eq!(MAX_HANDSHAKES, 16);
    assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(10));
    assert_eq!(MAX_IN_FLIGHT_PER_MEMBER, 8);
    assert_eq!(MAX_STREAMS_PER_CONNECTION, 8);
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(1));
    assert_eq!(KEEPALIVE_INTERVAL, Duration::from_secs(1));
    assert_eq!(KEEPALIVE_TIMEOUT, Duration::from_secs(3));
    // The largest append the store makes fits, in its MessagePack form (a byte vector at up to
    // two bytes a byte), with 64 bytes of framing an entry.
    let config = torngat_store::default_config();
    let entry = 2 * (torngat_store::MAX_VALUE_LEN + torngat_store::key::MAX_KEY_LEN) + 64;
    assert!(config.max_payload_entries as usize * entry < MAX_MESSAGE_BYTES);
    // A chunk and its head fit in a message; a snapshot is many chunks.
    const { assert!(MAX_SNAPSHOT_CHUNK_BYTES + (64 << 10) < MAX_MESSAGE_BYTES) };
    const { assert!(MAX_SNAPSHOT_BYTES > 100 * MAX_SNAPSHOT_CHUNK_BYTES) };
    // openraft's wait for a snapshot transfer outlasts the receiver's wait for a chunk.
    assert!(Duration::from_millis(config.install_snapshot_timeout) >= SNAPSHOT_IDLE);
    // A dead member is noticed within a few election timeouts.
    assert!(
        KEEPALIVE_INTERVAL + KEEPALIVE_TIMEOUT
            <= Duration::from_millis(4 * config.election_timeout_max)
    );
}

fn member(id: NodeId, kind: Kind) -> Member {
    Member {
        id,
        node: name(&format!("m{id}")),
        address: SocketAddr::new(ip(id as u8), 7445),
        spki_sha256: "00".repeat(32),
        kind,
        removed: false,
    }
}

/// Who may make which call: votes from voters, Raft's leader calls from controller voters, a read
/// index from any member; nothing from one outside this replica's membership; and, while this
/// replica knows no voter, appends and snapshots from the bootstrap leader alone.
#[test]
fn who_may_make_which_call() {
    use Call::*;
    let membership = Membership {
        voters: vec![1, 2],
        learners: vec![3, 4],
    };
    let all = [Append, Vote, PreVote, TransferLeader, Snapshot, ReadIndex];
    let may = |m: &Member, c| may_call(m, &membership, None, c);
    // A controller voter: everything.
    for c in all {
        may(&member(1, Kind::Controller), c).unwrap();
    }
    // A standby voter: votes and reads, never what a leader sends.
    let standby = member(2, Kind::Standby);
    for c in [Vote, PreVote, ReadIndex] {
        may(&standby, c).unwrap();
    }
    for c in [Append, TransferLeader, Snapshot] {
        assert_eq!(may(&standby, c), Err(Refusal::NotAllowed), "{c:?}");
    }
    // Learners of either kind: a read index only.
    for m in [member(3, Kind::Controller), member(4, Kind::Standby)] {
        may(&m, ReadIndex).unwrap();
        for c in [Append, Vote, PreVote, TransferLeader, Snapshot] {
            assert_eq!(may(&m, c), Err(Refusal::NotAllowed), "{c:?}");
        }
    }
    // A member not in the membership: nothing.
    for c in all {
        assert_eq!(
            may(&member(5, Kind::Controller), c),
            Err(Refusal::NotInMembership)
        );
    }

    // Bootstrap: no voter known; only the named leader, for appends and snapshots.
    let none = Membership::default();
    let leader = member(1, Kind::Controller);
    for c in all {
        let r = may_call(&leader, &none, Some(&leader), c);
        assert_eq!(r.is_ok(), matches!(c, Append | Snapshot), "{c:?}");
        let other = member(2, Kind::Controller);
        assert_eq!(
            may_call(&other, &none, Some(&leader), c),
            Err(Refusal::NotAllowed)
        );
    }
    // The same name with another id or key is not the leader named.
    let mut moved = leader.clone();
    moved.id = 9;
    assert_eq!(
        may_call(&moved, &none, Some(&leader), Append),
        Err(Refusal::NotAllowed)
    );
    // Without a bootstrap leader, a replica that knows no membership takes nothing.
    assert_eq!(
        may_call(&leader, &none, None, Append),
        Err(Refusal::NotInMembership)
    );
}

#[test]
fn every_path_of_both_services_is_a_call_and_no_other_is() {
    for (path, call) in [
        ("/torngat.peer.v1.Peer/AppendEntries", Call::Append),
        ("/torngat.peer.v1.Peer/Vote", Call::Vote),
        ("/torngat.peer.v1.Peer/PreVote", Call::PreVote),
        ("/torngat.peer.v1.Peer/TransferLeader", Call::TransferLeader),
        ("/torngat.peer.v1.Peer/InstallSnapshot", Call::Snapshot),
        ("/torngat.peer.v1.Cluster/ReadIndex", Call::ReadIndex),
    ] {
        assert_eq!(Call::from_path(path), Some(call));
    }
    for path in [
        "/torngat.peer.v1.Peer/Other",
        "/",
        "",
        "/torngat.peer.v1.Cluster/AgentCall",
    ] {
        assert_eq!(Call::from_path(path), None);
    }
    // Every method of the wire definition has its path above (a new one must be added there, or
    // the gate refuses it as unknown).
    let proto = include_str!("../../../proto/proto/peer.proto");
    let rpcs = proto
        .lines()
        .filter(|l| l.trim_start().starts_with("rpc "))
        .count();
    assert_eq!(rpcs, 6);
}

/// The refusals' status codes: a caller can tell who it is not from what it may not do.
#[test]
fn refusals_have_their_codes() {
    use tonic::Code;
    for (r, code) in [
        (Refusal::NoCertificate, Code::Unauthenticated),
        (Refusal::Expired, Code::Unauthenticated),
        (Refusal::NotMember, Code::PermissionDenied),
        (Refusal::Removed, Code::PermissionDenied),
        (Refusal::KeyChanged, Code::PermissionDenied),
        (Refusal::OtherCluster, Code::PermissionDenied),
        (Refusal::Busy, Code::ResourceExhausted),
        (Refusal::WrongSender, Code::InvalidArgument),
        (
            Refusal::Protocol(ProtocolGap { own: 2, theirs: 0 }),
            Code::FailedPrecondition,
        ),
    ] {
        let s = r.status();
        assert_eq!((s.code(), s.message()), (code, r.to_string().as_str()));
    }
}

fn log_id(term: u64, node_id: u64, index: u64) -> LogIdOf<TypeConfig> {
    LogIdOf::<TypeConfig>::new(LeaderId { term, node_id }, index)
}

/// What would stop this replica's Raft core is refused before Raft sees it.
#[test]
fn a_snapshot_is_checked_before_raft_sees_it() {
    let data = [
        torngat_store::snapshot::MAGIC.as_slice(),
        &[torngat_store::snapshot::VERSION],
    ]
    .concat();
    let meta = |last| SnapshotMetaOf::<TypeConfig> {
        last_log_id: last,
        last_membership: Default::default(),
    };
    let vote = VoteOf::<TypeConfig>::new_committed(3, 1);
    let c8 = log_id(2, 2, 8);
    let ok = |m, c| check_snapshot(&m, &vote, &data, c);
    ok(meta(Some(log_id(3, 1, 10))), None).unwrap();
    ok(meta(Some(log_id(2, 2, 10))), Some(&c8)).unwrap();
    // At or below what is committed: openraft ignores it.
    ok(meta(Some(log_id(2, 2, 8))), Some(&c8)).unwrap();
    let refused = |m, c, d: &[u8]| {
        check_snapshot(&m, &vote, d, c)
            .unwrap_err()
            .message()
            .to_owned()
    };
    assert!(
        refused(meta(Some(log_id(3, 1, 10))), None, b"junk").contains("not torngat snapshot data")
    );
    assert!(
        refused(
            meta(Some(log_id(3, 1, 10))),
            None,
            &[b"TGSNAP".as_slice(), &[2]].concat()
        )
        .contains("format 2")
    );
    assert!(refused(meta(None), None, &data).contains("without a last log id"));
    // A log id of a later leader than the vote that carries it.
    assert!(refused(meta(Some(log_id(4, 1, 10))), None, &data).contains("past the vote"));
    assert!(refused(meta(Some(log_id(3, 2, 10))), None, &data).contains("past the vote"));
    // Later than what is committed, at an index not past it.
    assert!(refused(meta(Some(log_id(3, 1, 8))), Some(&c8), &data).contains("contradicts"));
    assert!(refused(meta(Some(log_id(3, 1, 7))), Some(&c8), &data).contains("contradicts"));
}

/// openraft's answer to an append crosses whole, each of its three forms.
#[test]
fn an_append_answer_survives_its_encoding() {
    use openraft::raft::{AppendError, AppendResult, ConflictHint};
    let answers: Vec<AppendResult<TypeConfig>> = vec![
        Ok(None),
        Ok(Some(log_id(2, 1, 9))),
        Err(AppendError::Conflict {
            log_id: log_id(2, 1, 9),
            hint: None,
        }),
        Err(AppendError::Conflict {
            log_id: log_id(2, 1, 9),
            hint: Some(ConflictHint::new(vec![log_id(1, 1, 3), log_id(2, 1, 7)])),
        }),
        Err(AppendError::HigherVote(VoteOf::<TypeConfig>::new(4, 2))),
    ];
    for a in answers {
        let bytes = crate::service::encode(&AppendAnswer::from(a.clone())).unwrap();
        let back: AppendAnswer = crate::service::decode(&bytes).unwrap();
        assert_eq!(AppendResult::<TypeConfig>::from(back), a);
    }
}

/// A snapshot's messages: the envelope and the head in the first only, chunks at their bound.
#[test]
fn a_snapshot_is_sent_in_chunks_at_their_bound() {
    let uid = ClusterUid::from_bytes([1; 16]);
    let sizes = |len: usize| {
        let msgs: Vec<_> =
            crate::network::chunks(envelope(&uid, 1, 2), vec![9; 3], vec![5; len]).collect();
        assert!(msgs[0].envelope.is_some() && msgs[0].head == [9; 3]);
        assert!(
            msgs[1..]
                .iter()
                .all(|m| m.envelope.is_none() && m.head.is_empty())
        );
        msgs.iter().map(|m| m.data.len()).collect::<Vec<_>>()
    };
    let c = MAX_SNAPSHOT_CHUNK_BYTES;
    assert_eq!(sizes(0), [0]);
    assert_eq!(sizes(c), [c]);
    assert_eq!(sizes(c + 1), [c, 1]);
    assert_eq!(sizes(2 * c), [c, c]);
}

#[test]
fn text_from_a_peer_is_shown_bounded() {
    assert_eq!(shown("not the leader"), "not the leader");
    assert_eq!(shown(&"x".repeat(100)), format!("{}...", "x".repeat(64)));
    assert_eq!(shown("a\u{202e}b"), "<not shown: hidden characters>");
    assert_eq!(shown("a\nb"), "<not shown: hidden characters>");
}

/// A dialer that needs no network: its checks of answers.
fn dialer(uid: ClusterUid) -> Dialer {
    let ca = Ca::generate().unwrap();
    let cred = Cred::new(&ca, "m2", OffsetDateTime::now_utc());
    Dialer::new(
        2,
        uid,
        ca.cert_der(),
        cred.cert(&ca),
        StaticRoster::new(vec![]),
    )
}

/// An answer is taken only from the member asked, for this one, of this cluster, in the protocol
/// of the request.
#[test]
fn an_answer_is_checked_before_its_body_is_read() {
    let uid = ClusterUid::from_bytes([1; 16]);
    let d = dialer(uid);
    d.check_answer(1, Some(&envelope(&uid, 1, 2))).unwrap();
    let refused = |e: Option<Envelope>| d.check_answer(1, e.as_ref()).unwrap_err().to_string();
    assert!(refused(None).contains("no envelope"));
    assert!(
        refused(Some(envelope(&ClusterUid::from_bytes([2; 16]), 1, 2))).contains("another cluster")
    );
    assert!(refused(Some(envelope(&uid, 3, 2))).contains("another sender"));
    assert!(refused(Some(envelope(&uid, 1, 3))).contains("another sender or receiver"));
    let mut newer = envelope(&uid, 1, 2);
    newer.protocol = PEER_PROTOCOL + 1;
    assert!(refused(Some(newer)).contains("protocol"));
}

/// A read index answers one request: the one of its nonce, from the leader asked, of this
/// cluster. An answer given again for another request (reused) is refused.
#[tokio::test]
async fn a_read_index_answer_serves_the_request_it_answers_only() {
    let uid = ClusterUid::from_bytes([1; 16]);
    // A real index, from a store that leads alone.
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    store.initialize(voters(&[1])).await.unwrap();
    leader_of(&[&store], None).await;
    let index = crate::service::encode(&store.read_index().await.unwrap()).unwrap();
    let reply = |env: Envelope, nonce: [u8; 16]| ReadIndexReply {
        envelope: Some(env),
        nonce: nonce.to_vec(),
        index: index.clone(),
    };
    let d = dialer(uid);
    let (n1, n2) = ([1; 16], [2; 16]);
    d.accept_read_index(1, &n1, reply(envelope(&uid, 1, 2), n1))
        .unwrap();
    // The same answer for a second request.
    let e = d
        .accept_read_index(1, &n2, reply(envelope(&uid, 1, 2), n1))
        .unwrap_err();
    assert!(e.to_string().contains("another request"), "{e}");
    // From a leader of another cluster, or from another member than the one asked.
    let other = ClusterUid::from_bytes([2; 16]);
    assert!(
        d.accept_read_index(1, &n1, reply(envelope(&other, 1, 2), n1))
            .is_err()
    );
    assert!(
        d.accept_read_index(1, &n1, reply(envelope(&uid, 3, 2), n1))
            .is_err()
    );
    // A malformed index.
    let mut bad = reply(envelope(&uid, 1, 2), n1);
    bad.index = vec![0xc1];
    assert!(d.accept_read_index(1, &n1, bad).is_err());
    store.shutdown().await.unwrap();
}

/// A handler reached without the gate (a server built without it) refuses.
#[tokio::test]
async fn a_handler_without_its_authorization_refuses() {
    use torngat_proto::peer::v1::peer_server::Peer;
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    let uid = ClusterUid::from_bytes([1; 16]);
    let authority = Arc::new(Authority::new(
        store.clone(),
        uid,
        StaticRoster::new(vec![]),
    ));
    let svc = crate::service::PeerService::new(authority, Limits::DEFAULT);
    let req = tonic::Request::new(RaftRequest {
        envelope: Some(envelope(&uid, 2, 1)),
        body: vec![],
    });
    let e = svc.vote(req).await.unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (tonic::Code::Internal, "call not authorized")
    );
    store.shutdown().await.unwrap();
}

/// The records: a name's record that is not removed comes first (ids are never reused, a removed
/// record stays); only members that are not removed are taken as sources, an IPv4 address also
/// in its IPv6-mapped form.
#[test]
fn records_are_found_by_name_id_and_address() {
    use crate::members::Records;
    let mut old = member(1, Kind::Controller);
    old.removed = true;
    let new = Member {
        id: 4,
        ..member(1, Kind::Controller)
    };
    let gone = Member {
        removed: true,
        ..member(2, Kind::Controller)
    };
    let records = [old.clone(), new.clone(), gone.clone()];
    assert_eq!(records.by_name(&name("m1")), Some(&new));
    assert_eq!(records.by_name(&name("m2")), Some(&gone));
    assert_eq!(records.by_name(&name("m3")), None);
    assert_eq!(records.by_id(1), Some(&old));
    assert!(records.admits(ip(1)));
    let mapped = match ip(1) {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V6(v4.to_ipv6_mapped()),
        v6 => v6,
    };
    assert!(records.admits(mapped));
    assert!(!records.admits(ip(2)), "a removed member's address");
    assert!(!records.admits(ip(9)));
}
