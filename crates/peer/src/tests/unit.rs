//! Decisions without a network: the protocol rule, the bounds, who may make which call, the
//! checks of an envelope, an answer, a read index answer and a snapshot before Raft sees it.

use std::net::SocketAddr;

use openraft::alias::{LogIdOf, SnapshotMetaOf, VoteOf};
use openraft::impls::leader_id_adv::LeaderId;
use torngat_proto::peer::v1::{RaftRequest, ReadIndexReply};
use torngat_store::TypeConfig;

use super::*;
use crate::auth::{Call, Refusal, Standing, may_call};
use crate::service::{AppendAnswer, check_snapshot};
use crate::*;

/// A member supports its own number and the one before it; a newer one, a wider gap and 0 are
/// refused with a message that names both. Today there is one number: the rule is checked on
/// synthetic ones. With this release's own number (1), 1 alone is accepted and spoken.
#[test]
fn a_member_supports_its_own_protocol_and_the_previous_one() {
    assert_eq!(PEER_PROTOCOL, 1);
    accepts(5, 5).unwrap();
    accepts(5, 4).unwrap();
    for theirs in [3, 6, 0, u32::MAX] {
        let e = accepts(5, theirs).unwrap_err();
        assert_eq!(e, ProtocolGap { own: 5, theirs });
        let text = e.to_string();
        assert!(
            text.contains(&format!("protocol {theirs}")) && text.contains("protocol is 5"),
            "{text}"
        );
    }
    // 0 is never a number: not as the previous one of 1, not as a member's own.
    accepts(1, 1).unwrap();
    assert!(accepts(1, 0).is_err());
    assert!(accepts(0, 0).is_err());
    assert!(accepts(2, 0).is_err() && accepts(2, 1).is_ok());
    assert!(Protocol::new(0).is_err());
    let current = Protocol::current();
    assert_eq!((current.own(), current.active()), (1, 1));
    assert!(current.set_active(0).is_err() && current.set_active(2).is_err());
    // Every supported number has today's one wire form.
    assert_eq!(Form::of(1), Form::MsgpackOpenraft0_10);
}

/// A sender's active number is its own or the previous one, and nothing else: a number it does
/// not support is refused at the setter, and the active number stays.
#[test]
fn a_sender_is_set_only_to_a_number_it_supports() {
    let p = Protocol::new(5).unwrap();
    assert_eq!(p.active(), 5);
    p.set_active(4).unwrap();
    assert_eq!(p.active(), 4);
    for n in [3, 6, 0] {
        assert_eq!(p.set_active(n), Err(ProtocolGap { own: 5, theirs: n }));
        assert_eq!(p.active(), 4, "unchanged");
    }
    // Clones share it: the listener's and the dialers' value of one member.
    let shared = p.clone();
    p.set_active(5).unwrap();
    assert_eq!(shared.active(), 5);
}

/// Every bound, pinned, and how they hold together.
#[test]
fn the_bounds_are_pinned() {
    assert_eq!(MAX_MESSAGE_BYTES, 40 << 20);
    assert_eq!(MAX_ELECTION_MESSAGE_BYTES, 64 << 10);
    assert_eq!(MAX_CLUSTER_MESSAGE_BYTES, 4 << 10);
    assert_eq!(MAX_REPLY_BYTES, 64 << 10);
    assert_eq!(MAX_SNAPSHOT_CHUNK_BYTES, 1 << 20);
    assert_eq!(SNAPSHOT_HEAD_ROOM, 64 << 10);
    assert_eq!(MAX_SNAPSHOT_BYTES, 256 << 20);
    assert_eq!(MAX_SNAPSHOTS_RECEIVING, 1);
    assert_eq!(SNAPSHOT_IDLE, Duration::from_secs(10));
    assert_eq!(MIN_SNAPSHOT_RATE, 4 << 20);
    assert_eq!(MAX_HANDSHAKES_SHARED, 4);
    assert_eq!(MAX_HANDSHAKES_SHARED_PER_ADDRESS, 2);
    assert_eq!(Limits::DEFAULT.handshakes_shared, MAX_HANDSHAKES_SHARED);
    assert_eq!(
        Limits::DEFAULT.handshakes_shared_per_address,
        MAX_HANDSHAKES_SHARED_PER_ADDRESS
    );
    assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(10));
    assert_eq!(REQUEST_TIMEOUT, Duration::from_secs(10));
    assert_eq!(MAX_IN_FLIGHT_PER_MEMBER, 8);
    assert_eq!(MAX_APPENDS_PER_MEMBER, 3);
    assert_eq!(MAX_HEADER_LIST_BYTES, 16 << 10);
    assert_eq!(MAX_LOCAL_ERROR_RESETS, 1024);
    assert_eq!(MAX_PENDING_ACCEPT_RESETS, 20);
    assert_eq!(crate::append::MAX_MEMBERSHIP_CONFIGS, 2);
    assert_eq!(MAX_CONNECTIONS_PER_MEMBER, 8);
    assert_eq!(MAX_CONNECTIONS, 64);
    assert_eq!(MAX_STREAMS_PER_CONNECTION, 8);
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(1));
    assert_eq!(MAX_CALLS_QUEUED, 2);
    assert_eq!(KEEPALIVE_INTERVAL, Duration::from_secs(1));
    assert_eq!(KEEPALIVE_TIMEOUT, Duration::from_secs(3));
    assert_eq!(crate::append::MAX_MEMBERSHIP_NODES, 64);
    assert_eq!(CONNECTION_CHECK_EVERY, Duration::from_secs(5));
    assert_eq!(DIAL_CONNECTION_AGE, Duration::from_secs(3600));
    assert_eq!(RENEW_RETRY, Duration::from_secs(5));
    assert!(RENEW_RETRY < DIAL_CONNECTION_AGE);
    assert_eq!(MAX_CONNECTION_AGE, Duration::from_secs(7200));
    assert_eq!(CONNECTION_AGE_GRACE, Duration::from_secs(90));
    assert_eq!(REMOVED_GRACE, Duration::from_secs(60));
    assert_eq!(MAX_HANDSHAKES_PER_ADDRESS, 4);
    assert_eq!(MAX_HAND_OVERS_NOTED, 8);
    assert_eq!(HAND_OVER_WAIT, Duration::from_millis(150));
    // The dialer replaces its connection before the listener closes it, jitter included.
    assert!(jittered(DIAL_CONNECTION_AGE, u64::MAX) < jittered(MAX_CONNECTION_AGE, 0));
    // The grace outlasts the longest call, a snapshot transfer at its bound.
    assert!(CONNECTION_AGE_GRACE > Limits::DEFAULT.snapshot_time(MAX_SNAPSHOT_BYTES));
    // No connection outlives its certificate: the listener's age, jitter included, is under a
    // third of its life (a certificate is renewed at two thirds).
    assert!(
        jittered(MAX_CONNECTION_AGE, u64::MAX).as_secs()
            < torngat_pki::member::MEMBER_LIFETIME
                .whole_seconds()
                .unsigned_abs()
                / 3
    );
    // Each handshake holds a blocking thread: with as many members as a membership may have, they
    // leave about half of the 512 tokio gives a runtime by default to the store's reads and writes.
    const {
        let threads = MAX_HANDSHAKES_PER_ADDRESS * crate::append::MAX_MEMBERSHIP_NODES
            + MAX_HANDSHAKES_SHARED;
        assert!(threads == 260);
    };
    assert_eq!(MAX_TERM_JUMP, 1 << 20);
    assert_eq!(Limits::DEFAULT.term_jump, MAX_TERM_JUMP);
    // The largest append the store makes fits, in its MessagePack form (a byte vector at up to
    // two bytes a byte), with 64 bytes of framing an entry; and the transport takes as many
    // entries as the store sends at most, by the store's own constant.
    let config = torngat_store::default_config();
    assert_eq!(
        config.max_payload_entries,
        torngat_store::MAX_PAYLOAD_ENTRIES
    );
    let entry = 2 * (torngat_store::MAX_VALUE_LEN + torngat_store::key::MAX_KEY_LEN) + 64;
    assert!(config.max_payload_entries as usize * entry < MAX_MESSAGE_BYTES);
    // A chunk and its head fit in a snapshot message; a snapshot is many chunks.
    const { assert!(MAX_SNAPSHOT_CHUNK_BYTES + SNAPSHOT_HEAD_ROOM < MAX_MESSAGE_BYTES) };
    const { assert!(MAX_SNAPSHOT_BYTES > 100 * MAX_SNAPSHOT_CHUNK_BYTES) };
    // Appends are among the calls in progress.
    const { assert!(MAX_APPENDS_PER_MEMBER < MAX_IN_FLIGHT_PER_MEMBER) };
    // openraft's wait for a snapshot's first answer outlasts the receiver's wait for a chunk.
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
        learns: false,
        removing: false,
    }
}

const VOTER: Standing = Standing {
    voter: true,
    learner: false,
};
const LEARNER: Standing = Standing {
    voter: false,
    learner: true,
};
const OUTSIDE: Standing = Standing {
    voter: false,
    learner: false,
};

/// Who may make which call: votes and what a leader sends from controller voters only (a standby
/// never votes nor leads, even listed among Raft's voters), a read index from any member; nothing
/// from one outside this replica's membership; and, while this replica knows no voter, appends
/// and snapshots from the bootstrap leader alone, recognized by its id and recorded key.
#[test]
fn who_may_make_which_call() {
    use Call::*;
    let all = [Append, Vote, PreVote, TransferLeader, Snapshot, ReadIndex];
    let raft = [Append, Vote, PreVote, TransferLeader, Snapshot];
    // A controller voter: everything.
    for c in all {
        may_call(&member(1, Kind::Controller), VOTER, None, c).unwrap();
    }
    // A standby, voter or learner, and a controller learner: a read index only.
    for (m, standing) in [
        (member(2, Kind::Standby), VOTER),
        (member(3, Kind::Controller), LEARNER),
        (member(4, Kind::Standby), LEARNER),
    ] {
        may_call(&m, standing, None, ReadIndex).unwrap();
        for c in raft {
            assert_eq!(
                may_call(&m, standing, None, c),
                Err(Refusal::NotAllowed),
                "{c:?}"
            );
        }
    }
    // A member not in the membership: nothing.
    for c in all {
        assert_eq!(
            may_call(&member(5, Kind::Controller), OUTSIDE, None, c),
            Err(Refusal::NotInMembership)
        );
    }

    // Bootstrap: no voter known; only the named leader, for appends and snapshots.
    let leader = member(1, Kind::Controller);
    for c in all {
        let r = may_call(&leader, OUTSIDE, Some(&leader), c);
        assert_eq!(r.is_ok(), matches!(c, Append | Snapshot), "{c:?}");
        let other = member(2, Kind::Controller);
        assert_eq!(
            may_call(&other, OUTSIDE, Some(&leader), c),
            Err(Refusal::NotAllowed)
        );
    }
    // Its record here may differ in what does not name it (its address): still the leader.
    let mut readdressed = leader.clone();
    readdressed.address = SocketAddr::new(ip(9), 7446);
    may_call(&readdressed, OUTSIDE, Some(&leader), Append).unwrap();
    // The same name with another id, or another key, is not the leader named.
    let mut moved = leader.clone();
    moved.id = 9;
    assert_eq!(
        may_call(&moved, OUTSIDE, Some(&leader), Append),
        Err(Refusal::NotAllowed)
    );
    let mut rekeyed = leader.clone();
    rekeyed.spki_sha256 = "11".repeat(32);
    assert_eq!(
        may_call(&rekeyed, OUTSIDE, Some(&leader), Append),
        Err(Refusal::NotAllowed)
    );
    // A bootstrap leader whose record says standby is no leader.
    let standby_leader = member(1, Kind::Standby);
    assert_eq!(
        may_call(&standby_leader, OUTSIDE, Some(&standby_leader), Append),
        Err(Refusal::NotAllowed)
    );
    // Without a bootstrap leader, a replica that knows no membership takes nothing.
    assert_eq!(
        may_call(&leader, OUTSIDE, None, Append),
        Err(Refusal::NotInMembership)
    );
    // Which leader a member follows (#141): asked by any member of the membership, a controller
    // or a standby, a voter or a learner; by no one outside it, nor by a bootstrap leader.
    for (m, standing) in [
        (member(1, Kind::Controller), VOTER),
        (member(2, Kind::Standby), VOTER),
        (member(3, Kind::Controller), LEARNER),
        (member(4, Kind::Standby), LEARNER),
    ] {
        may_call(&m, standing, None, Leader).unwrap();
    }
    assert_eq!(
        may_call(&member(5, Kind::Controller), OUTSIDE, None, Leader),
        Err(Refusal::NotInMembership)
    );
    assert_eq!(
        may_call(&leader, OUTSIDE, Some(&leader), Leader),
        Err(Refusal::NotAllowed)
    );
}
#[test]
fn every_path_of_both_services_is_a_call_and_no_other_is() {
    for (path, call) in [
        ("/torngat.peer.v1.Replication/AppendEntries", Call::Append),
        ("/torngat.peer.v1.Election/Vote", Call::Vote),
        ("/torngat.peer.v1.Election/PreVote", Call::PreVote),
        (
            "/torngat.peer.v1.Election/TransferLeader",
            Call::TransferLeader,
        ),
        ("/torngat.peer.v1.Snapshot/InstallSnapshot", Call::Snapshot),
        ("/torngat.peer.v1.Cluster/ReadIndex", Call::ReadIndex),
        ("/torngat.peer.v1.Cluster/Recovered", Call::Recovered),
        ("/torngat.peer.v1.Cluster/RenewPeer", Call::RenewPeer),
        (
            "/torngat.peer.v1.Cluster/TakeControllerKeys",
            Call::ControllerKeys,
        ),
        (
            "/torngat.peer.v1.Cluster/IssueApiCertificate",
            Call::ApiCertificate,
        ),
        ("/torngat.peer.v1.Cluster/Leader", Call::Leader),
        ("/torngat.peer.v1.Customers/PassOn", Call::Customers),
    ] {
        assert_eq!(Call::from_path(path), Some(call));
    }
    for path in [
        "/torngat.peer.v1.Peer/AppendEntries",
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
    assert_eq!(rpcs, 12);
}

/// #144 8c: the API certificate is asked by any member of this replica's membership, voter or
/// learner, of either kind (the leader checks its record's state); no one outside the membership,
/// and not the bootstrap leader (it sends only appends and snapshots).
#[test]
fn an_api_certificate_is_asked_by_any_member_and_no_one_else() {
    use Call::ApiCertificate;
    for kind in [Kind::Controller, Kind::Standby] {
        for standing in [VOTER, LEARNER] {
            may_call(&member(3, kind), standing, None, ApiCertificate).unwrap();
        }
        assert_eq!(
            may_call(&member(5, kind), OUTSIDE, None, ApiCertificate),
            Err(Refusal::NotInMembership)
        );
    }
    let leader = member(1, Kind::Controller);
    assert_eq!(
        may_call(&leader, OUTSIDE, Some(&leader), ApiCertificate),
        Err(Refusal::NotAllowed)
    );
}

/// The keys a leader needs are asked only by a member whose record is a controller's and that is
/// a learner in this replica's membership; a controller voter (it holds them already) is refused,
/// a standby, voter or learner, too, and so is anyone while this replica knows no voter (the
/// bootstrap leader included: it sends only appends and snapshots).
#[test]
fn the_keys_are_asked_only_by_a_controller_member() {
    use Call::ControllerKeys;
    may_call(&member(3, Kind::Controller), LEARNER, None, ControllerKeys).unwrap();
    assert_eq!(
        may_call(&member(1, Kind::Controller), VOTER, None, ControllerKeys),
        Err(Refusal::NotAllowed)
    );
    for standing in [VOTER, LEARNER] {
        assert_eq!(
            may_call(&member(2, Kind::Standby), standing, None, ControllerKeys),
            Err(Refusal::NotAllowed)
        );
    }
    assert_eq!(
        may_call(&member(5, Kind::Controller), OUTSIDE, None, ControllerKeys),
        Err(Refusal::NotInMembership)
    );
    let leader = member(1, Kind::Controller);
    assert_eq!(
        may_call(&leader, OUTSIDE, Some(&leader), ControllerKeys),
        Err(Refusal::NotAllowed)
    );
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
    // A membership of one voter, as a cluster's always is.
    let one_voter = || {
        openraft::StoredMembership::new(
            None,
            openraft::alias::MembershipOf::<TypeConfig>::new_with_defaults(
                vec![[1u64].into()],
                Vec::<u64>::new(),
            ),
        )
    };
    let meta = |last| SnapshotMetaOf::<TypeConfig> {
        last_log_id: last,
        last_membership: one_voter(),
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
    // A vote that is not a leader's.
    let candidate = VoteOf::<TypeConfig>::new(3, 1);
    let e = check_snapshot(&meta(Some(log_id(3, 1, 10))), &candidate, &data, None).unwrap_err();
    assert_eq!(e.message(), "a snapshot whose vote is not a leader's");
    // A membership after which this replica would know no voter: none at all, or an empty
    // configuration.
    for configs in [vec![], vec![std::collections::BTreeSet::new()]] {
        let m = SnapshotMetaOf::<TypeConfig> {
            last_log_id: Some(log_id(3, 1, 10)),
            last_membership: openraft::StoredMembership::new(
                None,
                openraft::alias::MembershipOf::<TypeConfig>::new_with_defaults(
                    configs,
                    Vec::<u64>::new(),
                ),
            ),
        };
        let e = check_snapshot(&m, &vote, &data, None).unwrap_err();
        assert!(e.message().contains("no voter"), "{e:?}");
    }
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
        let bytes =
            crate::service::encode(Form::MsgpackOpenraft0_10, &AppendAnswer::from(a.clone()))
                .unwrap();
        let back: AppendAnswer = crate::service::decode(Form::MsgpackOpenraft0_10, &bytes).unwrap();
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
        // The first declares the whole data's length and SHA-256.
        use sha2::Digest;
        assert_eq!(msgs[0].total_len, len as u64);
        assert_eq!(
            msgs[0].sha256,
            sha2::Sha256::digest(vec![5u8; len]).to_vec()
        );
        assert!(msgs[1..].iter().all(|m| m.envelope.is_none()
            && m.head.is_empty()
            && m.total_len == 0
            && m.sha256.is_empty()));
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
    d.check_answer(1, PEER_PROTOCOL, Some(&envelope(&uid, 1, 2)))
        .unwrap();
    let refused = |e: Option<Envelope>| {
        d.check_answer(1, PEER_PROTOCOL, e.as_ref())
            .unwrap_err()
            .to_string()
    };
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
    let index = crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &store.read_index().await.unwrap(),
    )
    .unwrap();
    let reply = |env: Envelope, nonce: [u8; 16]| ReadIndexReply {
        envelope: Some(env),
        nonce: nonce.to_vec(),
        index: index.clone(),
    };
    let d = dialer(uid);
    // Random, as a request's nonce is in `read`: two requests never share one.
    let n1 = torngat_pki::random::<16>().unwrap();
    let n2 = torngat_pki::random::<16>().unwrap();
    d.accept_read_index(1, PEER_PROTOCOL, &n1, reply(envelope(&uid, 1, 2), n1))
        .unwrap();
    // The same answer for a second request.
    let e = d
        .accept_read_index(1, PEER_PROTOCOL, &n2, reply(envelope(&uid, 1, 2), n1))
        .unwrap_err();
    assert!(e.to_string().contains("another request"), "{e}");
    // From a leader of another cluster, or from another member than the one asked.
    let other = ClusterUid::from_bytes([2; 16]);
    assert!(
        d.accept_read_index(1, PEER_PROTOCOL, &n1, reply(envelope(&other, 1, 2), n1))
            .is_err()
    );
    assert!(
        d.accept_read_index(1, PEER_PROTOCOL, &n1, reply(envelope(&uid, 3, 2), n1))
            .is_err()
    );
    // A malformed index.
    let mut bad = reply(envelope(&uid, 1, 2), n1);
    bad.index = vec![0xc1];
    assert!(d.accept_read_index(1, PEER_PROTOCOL, &n1, bad).is_err());
    store.shutdown().await.unwrap();
}

/// Q121: a read behind a read index on a replica that knows no leader fails at once, with
/// `NoLeader`, also while the member's copy is fresh (the follower half of `Current`): a read of
/// the current state is never served from a copy without a leader.
#[tokio::test]
async fn a_read_behind_a_read_index_fails_at_once_with_no_leader_known() {
    use torngat_members::leader::{Current, Follow, ReadIndexError, ReadIndexed};
    /// A read index that applies at once.
    struct Applied;
    impl ReadIndexed for Applied {
        fn apply_read_index(
            &self,
            _deadline: tokio::time::Instant,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<u64, ReadIndexError>> + Send + '_>>
        {
            Box::pin(async { Ok(1) })
        }
    }
    let dir = TempDir::new().unwrap();
    // Not initialized: it knows no leader.
    let store = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    assert_eq!(store.known_leader(), None);
    let current = Current::with_bounds(
        store.clone(),
        Duration::from_secs(60),
        Duration::from_secs(120),
    );
    assert!(current.read_from(Arc::new(Applied)));
    current.catch_up().await.unwrap();
    assert_eq!(current.follow(), Follow::Fresh);
    let read = crate::read::ReadIndexClient::new(
        Arc::new(dialer(ClusterUid::from_bytes([1; 16]))),
        store.clone(),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let asked = tokio::time::Instant::now();
    let e = read.read(deadline).await.unwrap_err();
    assert!(matches!(e, crate::read::ReadError::NoLeader), "{e}");
    assert!(asked.elapsed() < Duration::from_secs(1), "not at once");
    store.shutdown().await.unwrap();
}

/// A handler reached without the gate (a server built without it) refuses.
#[tokio::test]
async fn a_handler_without_its_authorization_refuses() {
    use torngat_proto::peer::v1::election_server::Election;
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
    let svc = crate::service::PeerService::new(authority, Limits::DEFAULT, Arc::default());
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

/// Q10-2 a′: the address of a removed record is found by its own lookup, asked for only on a
/// voter's listener; `admits` still refuses it. An IPv4 address also in its IPv6-mapped form; an
/// address of no record, or of a member that is not removed only, is no former one.
#[test]
fn records_admit_a_former_address_only_when_asked() {
    use crate::members::Records;
    let current = member(1, Kind::Controller);
    let gone = Member {
        removed: true,
        ..member(2, Kind::Standby)
    };
    let records = [current, gone];
    assert!(!records.admits(ip(2)), "still refused by `admits`");
    assert!(records.admits_former(ip(2)));
    let mapped = match ip(2) {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V6(v4.to_ipv6_mapped()),
        v6 => v6,
    };
    assert!(records.admits_former(mapped));
    assert!(
        !records.admits_former(ip(1)),
        "a current member's address only"
    );
    assert!(!records.admits_former(ip(9)), "no record's");
}

/// Two records of one node that are not removed (which this crate's writers never make): the
/// node is found by neither, so every call of it is refused, as `IssueMemberCertificates` refuses
/// it; a removed record beside them changes nothing.
#[test]
fn a_node_with_two_current_records_is_found_by_neither() {
    use crate::members::Records;
    let one = member(1, Kind::Controller);
    let two = Member {
        id: 5,
        ..member(1, Kind::Standby)
    };
    let gone = Member {
        id: 7,
        removed: true,
        ..member(1, Kind::Controller)
    };
    for records in [vec![one.clone(), two.clone()], vec![gone, two, one]] {
        assert_eq!(records.by_name(&name("m1")), None);
    }
}

/// A log line about a member that no retry repairs goes out once a minute per cause and member.
#[test]
fn a_repeated_log_line_goes_out_once_a_minute() {
    use crate::Who;
    let log = crate::LogLimit::default();
    assert_eq!(log.due("removed", Who::Member(2)), Some(0));
    assert_eq!(
        log.due("removed", Who::Member(2)),
        None,
        "the same cause and member again"
    );
    assert_eq!(
        log.due("removed", Who::Member(2)),
        None,
        "held back, counted"
    );
    assert_eq!(
        log.due("removed", Who::Member(3)),
        Some(0),
        "another member"
    );
    assert_eq!(
        log.due("protocol", Who::Member(2)),
        Some(0),
        "another cause"
    );
    // A node known by its certificate only is its own key: one member's refusals do not hide
    // another's.
    assert_eq!(log.due("removed", Who::Node(name("m9"))), Some(0));
    assert_eq!(log.due("removed", Who::Node(name("m8"))), Some(0));
    assert_eq!(log.due("removed", Who::Node(name("m9"))), None);
}

/// The dialer drops the connection it keeps for a member that is removed or gone, at its next
/// call for any member.
#[tokio::test]
async fn the_dialer_drops_connections_of_members_removed_or_gone() {
    let ca = Ca::generate().unwrap();
    let cred = Cred::new(&ca, "m1", OffsetDateTime::now_utc());
    let roster = StaticRoster::new((1..=3).map(|id| member(id, Kind::Controller)).collect());
    let d = Dialer::new(
        1,
        ClusterUid::from_bytes([1; 16]),
        ca.cert_der(),
        cred.cert(&ca),
        roster.clone(),
    );
    // Connections are made at their first call: none is attempted here.
    d.channel(2).unwrap();
    d.channel(3).unwrap();
    assert_eq!(d.dialed(), [2, 3]);
    roster.update(|ms| ms.retain(|m| m.id != 3));
    d.channel(2).unwrap();
    assert_eq!(d.dialed(), [2], "a member gone");
    roster.update(|ms| ms.iter_mut().for_each(|m| m.removed = m.id == 2));
    assert_eq!(
        d.channel(2).unwrap_err(),
        crate::dial::CallError::Removed(2)
    );
    assert_eq!(d.dialed(), Vec::<NodeId>::new(), "a member removed");
}

/// Bootstrap is a one-way latch: once this replica has applied its own addition, its bootstrap
/// leader is not taken again, whatever its membership comes to show (Q125 a; until then the latch
/// closed on the first voter known, and this test was named
/// `bootstrap_ends_for_good_once_a_voter_is_known`).
#[test]
fn bootstrap_ends_for_good_once_its_addition_is_applied() {
    let ended = crate::auth::BootstrapEnded::default();
    assert!(
        !ended.ends(false),
        "its addition not applied yet: bootstrap"
    );
    assert!(!ended.ends(false));
    assert!(ended.ends(true), "its addition applied: ended");
    assert!(ended.ends(false), "and it stays ended");
    // Ended by its owner (`Wired::end_bootstrap`): for good as well.
    let ended = crate::auth::BootstrapEnded::default();
    ended.end();
    assert!(ended.ends(false));
}

/// Q141 a. A pinned key that cannot be read is no pin for the records (no key matches it), and
/// the bootstrap rule takes it as a record it cannot read; one that can be read is neither.
#[test]
fn a_pin_that_cannot_be_read_counts_as_unreadable() {
    use torngat_api::node::{MemberKind, MemberState};
    let record = torngat_members::Record {
        node: torngat_api::Name::new("c1").unwrap(),
        kind: MemberKind::Controller,
        state: MemberState::Voter,
        address: Some("127.0.0.1:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    };
    let rows = |pin: Vec<u8>| {
        let v = |value| torngat_store::Versioned { revision: 1, value };
        vec![
            (
                torngat_members::record_key(1).unwrap(),
                v(torngat_members::encode(&record).unwrap()),
            ),
            (torngat_members::peerkeys::pin_key(1).unwrap(), v(pin)),
        ]
    };
    let (members, left_out) = crate::stored::members(rows(b"junk".to_vec()));
    assert_eq!(members[0].spki_sha256, "");
    assert!(left_out.unreadable);
    let pin = "cd".repeat(32);
    let (members, left_out) =
        crate::stored::members(rows(torngat_members::peerkeys::encode_pin(&pin).unwrap()));
    assert_eq!(members[0].spki_sha256, pin);
    assert!(!left_out.unreadable);
}

/// Q132 a. The addition counts as applied when the effective or the committed membership names
/// this replica (2) and its entry is applied: a later change appended and not applied yet (here
/// its removal) does not hide it.
#[test]
fn an_addition_applied_is_seen_under_a_later_change_not_applied() {
    let config = |learners: Vec<u64>, index| {
        std::sync::Arc::new(openraft::StoredMembership::new(
            Some(log_id(1, 1, index)),
            openraft::alias::MembershipOf::<TypeConfig>::new_with_defaults(
                vec![[1u64].into()],
                learners,
            ),
        ))
    };
    let mut m = openraft::RaftMetrics::<TypeConfig>::new_initial(2);
    // Added at 5 (committed), removed at 9 (effective, not applied).
    m.committed_membership_config = config(vec![2], 5);
    m.membership_config = config(vec![], 9);
    m.last_applied = Some(log_id(1, 1, 4));
    assert!(!crate::wired::applied_own_addition(&m), "5 not applied");
    m.last_applied = Some(log_id(1, 1, 5));
    assert!(crate::wired::applied_own_addition(&m), "5 applied");
    // The effective membership alone names it.
    m.committed_membership_config = config(vec![], 3);
    m.membership_config = config(vec![2], 5);
    assert!(crate::wired::applied_own_addition(&m));
    m.last_applied = Some(log_id(1, 1, 4));
    assert!(!crate::wired::applied_own_addition(&m));
    // Neither names it.
    m.membership_config = config(vec![], 5);
    m.last_applied = Some(log_id(1, 1, 9));
    assert!(!crate::wired::applied_own_addition(&m));
}

/// The limiter's map is bounded: past its keys, a new key whose cause has many shares one key of
/// that cause (no key is old enough to drop within a test).
#[test]
fn the_log_limiter_keeps_a_bounded_number_of_keys() {
    use crate::Who;
    let log = crate::LogLimit::default();
    for id in 0..2000 {
        let _ = log.due("busy", Who::Member(id));
    }
    // The 1025th and later members share the cause's one shared key: only the first is let through.
    assert_eq!(log.due("busy", Who::Member(5000)), None);
    assert_eq!(log.keys(), 1025);
}

/// A read the leader refused because this member is removed there is told apart from every other
/// refusal and from a read not made now: only the first is what a controller takes as the end of its
/// membership; the others it tries again.
#[test]
fn a_read_refused_by_the_leader_is_told_apart_from_one_not_made_now() {
    use crate::read::ReadError;
    let status = |s: tonic::Status| ReadError::Call(crate::dial::CallError::status(2, &s));
    assert!(status(Refusal::Removed.status()).removed());
    for not_removed in [
        Refusal::NotMember,
        Refusal::KeyChanged,
        Refusal::NotInMembership,
        Refusal::NotAllowed,
        Refusal::OtherCluster,
        Refusal::Unavailable,
        Refusal::Busy,
    ] {
        assert!(!status(not_removed.status()).removed(), "{not_removed:?}");
    }
    // The leader's answer that it no longer leads (#564), and only it.
    assert!(status(tonic::Status::failed_precondition("not the leader")).not_leader());
    assert!(status(crate::read::not_leader_answer()).not_leader());
    let gap = Refusal::Protocol(crate::ProtocolGap { own: 2, theirs: 9 }).status();
    assert_eq!(gap.code(), tonic::Code::FailedPrecondition);
    assert!(!status(gap).not_leader());
    assert!(!status(tonic::Status::failed_precondition("another text")).not_leader());
    assert!(!status(tonic::Status::unavailable("not the leader")).not_leader());
    assert!(!ReadError::NoLeader.not_leader());
    for not_now in [
        status(tonic::Status::unavailable("raft cannot answer")),
        status(tonic::Status::failed_precondition("not the leader")),
        status(tonic::Status::permission_denied("another text")),
        ReadError::NoLeader,
        ReadError::NotVoter(2),
        ReadError::Call(crate::dial::CallError::Timeout(2)),
        ReadError::Call(crate::dial::CallError::Unavailable),
    ] {
        assert!(!not_now.removed(), "{not_now:?}");
    }
}
