//! Known answers for peer protocol 1: the bytes of each message the listener and the dialer
//! exchange, as openraft 0.10.2 and rmp-serde 1.3 give them today, encoded and decoded by the
//! code they use (`crate::service::encode`, `crate::append::decode`, `crate::service::decode`,
//! `crate::service::decode_head`). An upgrade that changes one byte fails here and takes the next
//! protocol number (`PEER_PROTOCOL`). The read index's answer is pinned beside its type, whose
//! fields are the store's own (`a_read_index_known_answer`, `crates/store/src/lib.rs`), and a log
//! entry's own frame in the store too (`transaction_log_entry_known_answer`).
//!
//! Fixed values: terms 7 and 8, node ids 1 and 2, log index 42 (and the two after it for the
//! entries that follow it), cluster uid `00 01 .. 0f`. Vectors are only ever added, never edited
//! or deleted.
//!
//! These vectors pin `Form::MsgpackOpenraft0_10` for as long as a supported protocol number uses
//! it; when an openraft upgrade changes a byte, protocol 1 keeps these bytes through mirror types.
//! They are removed only when no supported protocol number uses this form (a peer of that number
//! is then refused by `accepts`), and only by the owner's decision in that PR.

use std::collections::BTreeSet;
use std::fmt::Debug;

use openraft::EntryPayload;
use openraft::alias::{EntryOf, LogIdOf, MembershipOf, SnapshotMetaOf, StoredMembershipOf, VoteOf};
use openraft::impls::leader_id_adv::LeaderId;
use openraft::raft::{
    AppendEntriesRequest, SnapshotResponse, TransferLeaderError, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use torngat_proto::peer::v1::{Envelope, RaftRequest};
use torngat_store::{Command, Condition, Key, Operation, Precondition, Transaction, TypeConfig};

use crate::Form;
use crate::service::{AppendAnswer, decode, decode_head, encode};

const FORM: Form = Form::MsgpackOpenraft0_10;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `v` is encoded as a member sends it to exactly `known`, and `known` decodes, as a member reads
/// it, to `v`.
fn known_answer<T: Serialize + DeserializeOwned + PartialEq + Debug>(v: &T, known: &str) {
    assert_eq!(hex(&encode(FORM, v).unwrap()), known);
    assert_eq!(&decode::<T>(FORM, &unhex(known)).unwrap(), v);
}

/// The same for an append, read by the listener's bounded decoding (the request has no
/// `PartialEq`: its four fields are compared).
fn known_append(rpc: &AppendEntriesRequest<TypeConfig>, known: &str) {
    assert_eq!(hex(&encode(FORM, rpc).unwrap()), known);
    let read = crate::append::decode(FORM, &unhex(known)).unwrap();
    assert_eq!(read.vote, rpc.vote);
    assert_eq!(read.prev_log_id, rpc.prev_log_id);
    assert_eq!(read.entries, rpc.entries);
    assert_eq!(read.leader_commit, rpc.leader_commit);
}

fn log_id(term: u64, node_id: u64, index: u64) -> LogIdOf<TypeConfig> {
    LogIdOf::<TypeConfig>::new(LeaderId { term, node_id }, index)
}

fn entry(
    log_id: LogIdOf<TypeConfig>,
    payload: EntryPayload<Command, MembershipOf<TypeConfig>>,
) -> EntryOf<TypeConfig> {
    EntryOf::<TypeConfig> { log_id, payload }
}

fn key(name: &str) -> Key {
    Key::new("compute", ["orgs", name]).unwrap()
}

/// The store's own sample transaction (`crates/store/src/types.rs`, `transaction_entry_known_answer`):
/// each kind of condition and of operation.
fn sample() -> Transaction {
    Transaction::new(
        vec![
            Condition::Exists { key: key("a") },
            Condition::Absent { key: key("b") },
            Condition::Revision {
                key: key("c"),
                revision: 7,
            },
        ],
        vec![
            Operation::Put {
                key: key("a"),
                value: b"v1".to_vec(),
            },
            Operation::Delete { key: key("b") },
        ],
    )
}

/// The voters `configs`, every one a node with `BasicNode`'s default address ("localhost").
fn membership(configs: Vec<BTreeSet<u64>>) -> MembershipOf<TypeConfig> {
    MembershipOf::<TypeConfig>::new_with_defaults(configs, [])
}

/// An append with entries: `{vote: {leader_id: {term: 8, node_id: 1}, committed: true},
/// prev_log_id: {leader_id: {term: 7, node_id: 2}, index: 42}, entries: [{log_id: {term 8, node 1,
/// index 43}, payload: {Normal: {Put: {key: "compute/orgs/acme", value: [0x76, 0x31],
/// precondition: {Revision: 7}}}}}, {log_id: {term 8, node 1, index 44}, payload: {Normal:
/// <the store's transaction entry of version 1>}}], leader_commit: {term 7, node 2, index 42}}`.
/// Both payloads are byte for byte the store's `put_entry_known_answer` (its key) and
/// `transaction_entry_known_answer`. Added, never edited.
#[test]
fn an_append_known_answer() {
    let rpc = AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(8, 1),
        prev_log_id: Some(log_id(7, 2, 42)),
        entries: vec![
            entry(
                log_id(8, 1, 43),
                EntryPayload::Normal(Command::Put {
                    key: key("acme"),
                    value: b"v1".to_vec(),
                    precondition: Precondition::Revision(7),
                }),
            ),
            entry(
                log_id(8, 1, 44),
                EntryPayload::Normal(Command::Transaction(sample())),
            ),
        ],
        leader_commit: Some(log_id(7, 2, 42)),
    };
    known_append(
        &rpc,
        "84a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3ab707265765f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa7656e74726965739282a66c6f675f696482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ba77061796c6f616481a64e6f726d616c81a350757483a36b6579b1636f6d707574652f6f7267732f61636d65a576616c7565927631ac707265636f6e646974696f6e81a85265766973696f6e0782a66c6f675f696482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ca77061796c6f616481a64e6f726d616c81ab5472616e73616374696f6e83a776657273696f6e01aa636f6e646974696f6e739381a645786973747381a36b6579ae636f6d707574652f6f7267732f6181a6416273656e7481a36b6579ae636f6d707574652f6f7267732f6281a85265766973696f6e82a36b6579ae636f6d707574652f6f7267732f63a87265766973696f6e07aa6f7065726174696f6e739281a350757482a36b6579ae636f6d707574652f6f7267732f61a576616c756592763181a644656c65746581a36b6579ae636f6d707574652f6f7267732f62ad6c65616465725f636f6d6d697482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a",
    );
}

/// An append without entries, as a heartbeat sends it: `{vote: {leader_id: {term: 8, node_id:
/// 1}, committed: true}, prev_log_id: {term 7, node 2, index 42}, entries: [], leader_commit:
/// {term 7, node 2, index 42}}`. Added, never edited.
#[test]
fn a_heartbeat_append_known_answer() {
    let rpc = AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(8, 1),
        prev_log_id: Some(log_id(7, 2, 42)),
        entries: vec![],
        leader_commit: Some(log_id(7, 2, 42)),
    };
    known_append(
        &rpc,
        "84a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3ab707265765f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa7656e747269657390ad6c65616465725f636f6d6d697482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a",
    );
}

/// An append of one blank entry, heartbeat-shaped (a new leader's first entry): `{vote: {term 8,
/// node 1, committed: true}, prev_log_id: {term 7, node 2, index 42}, entries: [{log_id: {term 8,
/// node 1, index 43}, payload: "Blank"}], leader_commit: {term 7, node 2, index 42}}`. The blank
/// payload, a unit variant, is its name as a string (`a5 "Blank"`): the one payload kind no other
/// vector pins. Added, never edited.
#[test]
fn an_append_of_a_blank_known_answer() {
    let rpc = AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(8, 1),
        prev_log_id: Some(log_id(7, 2, 42)),
        entries: vec![entry(log_id(8, 1, 43), EntryPayload::Blank)],
        leader_commit: Some(log_id(7, 2, 42)),
    };
    known_append(
        &rpc,
        "84a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3ab707265765f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa7656e74726965739182a66c6f675f696482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ba77061796c6f6164a5426c616e6bad6c65616465725f636f6d6d697482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a",
    );
}

/// An append of one membership entry, a joint configuration: `{vote: {term 8, node 1,
/// committed: true}, prev_log_id: {term 7, node 2, index 42}, entries: [{log_id: {term 8, node 1,
/// index 43}, payload: {Membership: {configs: [[1], [1, 2]], nodes: {1: {addr: "localhost"}, 2:
/// {addr: "localhost"}}}}}], leader_commit: {term 7, node 2, index 42}}` (a node with no address
/// set is `BasicNode`'s default, "localhost"). Added, never edited.
#[test]
fn an_append_of_a_membership_known_answer() {
    let joint = membership(vec![BTreeSet::from([1]), BTreeSet::from([1, 2])]);
    let rpc = AppendEntriesRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new_committed(8, 1),
        prev_log_id: Some(log_id(7, 2, 42)),
        entries: vec![entry(log_id(8, 1, 43), EntryPayload::Membership(joint))],
        leader_commit: Some(log_id(7, 2, 42)),
    };
    known_append(
        &rpc,
        "84a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3ab707265765f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa7656e74726965739182a66c6f675f696482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ba77061796c6f616481aa4d656d6265727368697082a7636f6e66696773929101920102a56e6f646573820181a461646472a96c6f63616c686f73740281a461646472a96c6f63616c686f7374ad6c65616465725f636f6d6d697482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a",
    );
}

/// A vote request (a pre-vote's is the same type): `{vote: {leader_id: {term: 8, node_id: 2},
/// committed: false}, last_log_id: {term 7, node 2, index 42}, leadership_transfer_from: nil}`,
/// then the same with `leadership_transfer_from: {leader_id: {term: 7, node_id: 1}, committed:
/// true}`. Added, never edited.
#[test]
fn a_vote_request_known_answers() {
    let mut rpc = VoteRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new(8, 2),
        last_log_id: Some(log_id(7, 2, 42)),
        leadership_transfer_from: None,
    };
    known_answer(
        &rpc,
        "83a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696402a9636f6d6d6974746564c2ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782ab86c6561646572736869705f7472616e736665725f66726f6dc0",
    );
    rpc.leadership_transfer_from = Some(VoteOf::<TypeConfig>::new_committed(7, 1));
    known_answer(
        &rpc,
        "83a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696402a9636f6d6d6974746564c2ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782ab86c6561646572736869705f7472616e736665725f66726f6d82a96c65616465725f696482a47465726d07a76e6f64655f696401a9636f6d6d6974746564c3",
    );
}

/// A vote request whose numbers need eight bytes (above 2^32): `{vote: {leader_id: {term:
/// 2^33 + 1, node_id: 2}, committed: false}, last_log_id: {term 2^33, node 2, index 2^32 + 42},
/// leadership_transfer_from: nil}`; MessagePack's `uint 64` (`cf` and eight bytes, big-endian),
/// written by hand from the first vote request's bytes. Added, never edited.
#[test]
fn a_vote_request_of_wide_numbers_known_answer() {
    let rpc = VoteRequest::<TypeConfig> {
        vote: VoteOf::<TypeConfig>::new((1 << 33) + 1, 2),
        last_log_id: Some(log_id(1 << 33, 2, (1 << 32) + 42)),
        leadership_transfer_from: None,
    };
    known_answer(
        &rpc,
        "83a4766f746582a96c65616465725f696482a47465726dcf0000000200000001a76e6f64655f696402a9636f6d6d6974746564c2ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726dcf0000000200000000a76e6f64655f696402a5696e646578cf000000010000002ab86c6561646572736869705f7472616e736665725f66726f6dc0",
    );
}

/// A read index as a voter answers it, read through this crate's codec: the store's vector
/// (`a_read_index_known_answer`, `crates/store/src/lib.rs`), `{noop: {term 8, node 1, index 43},
/// committed: {term 7, node 1, index 42}}`, decodes to index 43 and encodes back to the same
/// bytes (its fields are the store's: this crate cannot build one). Added, never edited.
#[test]
fn a_read_index_through_the_peer_codec_known_answer() {
    let known = "82a46e6f6f7082a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ba9636f6d6d697474656482a96c65616465725f696482a47465726d07a76e6f64655f696401a5696e6465782a";
    let ri = decode::<torngat_store::ReadIndex>(FORM, &unhex(known)).unwrap();
    assert_eq!(ri.index(), 43);
    assert_eq!(hex(&encode(FORM, &ri).unwrap()), known);
}

/// A hand-over: `{from_leader: {leader_id: {term: 8, node_id: 1}, committed: true}, to_node_id:
/// 2, last_log_id: {term 8, node 1, index 44}}`. Added, never edited.
#[test]
fn a_hand_over_known_answer() {
    let rpc = TransferLeaderRequest::<TypeConfig>::new(
        VoteOf::<TypeConfig>::new_committed(8, 1),
        2,
        Some(log_id(8, 1, 44)),
    );
    known_answer(
        &rpc,
        "83ab66726f6d5f6c656164657282a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3aa746f5f6e6f64655f696402ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782c",
    );
}

/// A snapshot's head, the vote and the meta as a two-element array: `[{leader_id: {term: 8,
/// node_id: 1}, committed: true}, {last_log_id: {term 7, node 2, index 42}, last_membership:
/// {log_id: {term 7, node 1, index 42}, membership: {configs: [[1, 2]], nodes: {1: {addr:
/// "localhost"}, 2: {addr: "localhost"}}}}, snapshot_id: ""}]`. openraft 0.10 keeps the empty
/// `snapshot_id` of 0.9 on the wire and ignores it on read. Added, never edited.
#[test]
fn a_snapshot_head_known_answer() {
    let vote = VoteOf::<TypeConfig>::new_committed(8, 1);
    let meta = SnapshotMetaOf::<TypeConfig> {
        last_log_id: Some(log_id(7, 2, 42)),
        last_membership: StoredMembershipOf::<TypeConfig>::new(
            Some(log_id(7, 1, 42)),
            membership(vec![BTreeSet::from([1, 2])]),
        ),
    };
    let known = "9282a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c383ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aaf6c6173745f6d656d6265727368697082a66c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696401a5696e6465782aaa6d656d6265727368697082a7636f6e6669677391920102a56e6f646573820181a461646472a96c6f63616c686f73740281a461646472a96c6f63616c686f7374ab736e617073686f745f6964a0";
    assert_eq!(hex(&encode(FORM, &(&vote, &meta)).unwrap()), known);
    assert_eq!(decode_head(FORM, &unhex(known)).unwrap(), (vote, meta));
}

/// The append answer's three outcomes, in this crate's mirror of openraft's: `{Accepted: nil}`,
/// `{Accepted: {leader_id: {term: 8, node_id: 1}, index: 44}}`, `{Conflict: {log_id: {term 7,
/// node 2, index 42}, hint: nil}}`, the same with `hint: [{term 7, node 1, index 42}]`, and
/// `{HigherVote: {leader_id: {term: 8, node_id: 2}, committed: true}}`. Added, never edited.
#[test]
fn the_append_answers_known_answers() {
    for (answer, known) in [
        (AppendAnswer::Accepted(None), "81a84163636570746564c0"),
        (
            AppendAnswer::Accepted(Some(log_id(8, 1, 44))),
            "81a8416363657074656482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782c",
        ),
        (
            AppendAnswer::Conflict {
                log_id: log_id(7, 2, 42),
                hint: None,
            },
            "81a8436f6e666c69637482a66c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa468696e74c0",
        ),
        (
            AppendAnswer::Conflict {
                log_id: log_id(7, 2, 42),
                hint: Some(vec![log_id(7, 1, 42)]),
            },
            "81a8436f6e666c69637482a66c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782aa468696e749182a96c65616465725f696482a47465726d07a76e6f64655f696401a5696e6465782a",
        ),
        (
            AppendAnswer::HigherVote(VoteOf::<TypeConfig>::new_committed(8, 2)),
            "81aa486967686572566f746582a96c65616465725f696482a47465726d08a76e6f64655f696402a9636f6d6d6974746564c3",
        ),
    ] {
        known_answer(&answer, known);
    }
}

/// The answers to a vote: `{vote: {term 8, node 2, committed: false}, vote_granted: true,
/// last_log_id: {term 7, node 2, index 42}}` and `{vote: {term 8, node 1, committed: true},
/// vote_granted: false, last_log_id: {term 8, node 1, index 44}}`; to a snapshot: `{vote: {term
/// 8, node 1, committed: true}}`; to a hand-over: `{Ok: nil}`, `{Err: {VoteChanged: {expected:
/// {term 7, node 1, committed: true}, actual: {term 8, node 1, committed: true}}}}` and `{Err:
/// {LogNotFlushed: {expected: {term 8, node 1, index 44}, actual: {term 7, node 2, index
/// 42}}}}` (the two errors openraft 0.10.2 has). Added, never edited.
#[test]
fn the_other_answers_known_answers() {
    known_answer(
        &VoteResponse::<TypeConfig>::new(
            VoteOf::<TypeConfig>::new(8, 2),
            Some(log_id(7, 2, 42)),
            true,
        ),
        "83a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696402a9636f6d6d6974746564c2ac766f74655f6772616e746564c3ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a",
    );
    known_answer(
        &VoteResponse::<TypeConfig>::new(
            VoteOf::<TypeConfig>::new_committed(8, 1),
            Some(log_id(8, 1, 44)),
            false,
        ),
        "83a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3ac766f74655f6772616e746564c2ab6c6173745f6c6f675f696482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782c",
    );
    known_answer(
        &SnapshotResponse::<TypeConfig>::new(VoteOf::<TypeConfig>::new_committed(8, 1)),
        "81a4766f746582a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3",
    );
    let answers: [(TransferLeaderResponse<TypeConfig>, &str); 3] = [
        (Ok(()), "81a24f6bc0"),
        (
            Err(TransferLeaderError::VoteChanged {
                expected: VoteOf::<TypeConfig>::new_committed(7, 1),
                actual: VoteOf::<TypeConfig>::new_committed(8, 1),
            }),
            "81a345727281ab566f74654368616e67656482a8657870656374656482a96c65616465725f696482a47465726d07a76e6f64655f696401a9636f6d6d6974746564c3a661637475616c82a96c65616465725f696482a47465726d08a76e6f64655f696401a9636f6d6d6974746564c3",
        ),
        (
            Err(TransferLeaderError::LogNotFlushed {
                expected: Some(log_id(8, 1, 44)),
                actual: Some(log_id(7, 2, 42)),
            }),
            "81a345727281ad4c6f674e6f74466c757368656482a8657870656374656482a96c65616465725f696482a47465726d08a76e6f64655f696401a5696e6465782ca661637475616c82a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a",
        ),
    ];
    for (answer, known) in answers {
        known_answer(&answer, known);
    }
}

/// A request as prost encodes it: field 1 (the envelope, 24 bytes: protocol 1, cluster uid
/// `00 01 .. 0f`, from 1, to 2), field 2 (the body `01 02 03`). Added, never edited.
#[test]
fn the_envelope_known_answer() {
    let request = RaftRequest {
        envelope: Some(Envelope {
            protocol: 1,
            cluster_uid: (0u8..16).collect(),
            from_id: 1,
            to_id: 2,
        }),
        body: vec![1, 2, 3],
    };
    let known = "0a1808011210000102030405060708090a0b0c0d0e0f180120021203010203";
    assert_eq!(hex(&prost::Message::encode_to_vec(&request)), known);
    assert_eq!(
        <RaftRequest as prost::Message>::decode(unhex(known).as_slice()).unwrap(),
        request
    );
}
