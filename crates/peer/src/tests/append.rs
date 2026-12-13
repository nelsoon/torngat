//! An append from an authorized voter, checked after its body is decoded and before Raft sees it
//! (`crate::append`): one test per refusal, at n and n+1 where it is a bound.

use std::collections::BTreeSet;

use openraft::EntryPayload;
use openraft::alias::{EntryOf, LogIdOf, MembershipOf, VoteOf};
use openraft::impls::leader_id_adv::LeaderId;
use openraft::raft::AppendEntriesRequest;
use torngat_store::{
    Command, Condition, MAX_CONDITIONS, MAX_OPERATIONS, MAX_PAYLOAD_ENTRIES, MAX_TRANSACTION_BYTES,
    MAX_VALUE_LEN, Operation, Precondition, Transaction, TypeConfig,
};

use super::key;
use crate::Form;
use crate::append::{MAX_MEMBERSHIP_NODES, check, decode};

fn log_id(term: u64, index: u64) -> LogIdOf<TypeConfig> {
    LogIdOf::<TypeConfig>::new(LeaderId { term, node_id: 1 }, index)
}

fn entry(
    term: u64,
    index: u64,
    payload: EntryPayload<Command, MembershipOf<TypeConfig>>,
) -> EntryOf<TypeConfig> {
    EntryOf::<TypeConfig> {
        log_id: log_id(term, index),
        payload,
    }
}

fn blank(term: u64, index: u64) -> EntryOf<TypeConfig> {
    entry(term, index, EntryPayload::Blank)
}

fn put(term: u64, index: u64, len: usize) -> EntryOf<TypeConfig> {
    entry(
        term,
        index,
        EntryPayload::Normal(Command::Put {
            key: key("a"),
            value: vec![7; len],
            precondition: Precondition::None,
        }),
    )
}

/// A membership of `n` voters.
fn membership(term: u64, index: u64, n: u64) -> EntryOf<TypeConfig> {
    configs(term, index, vec![(1..=n).collect()], 0)
}

/// A membership of the voter configurations `configs` and `learners` more nodes.
fn configs(
    term: u64,
    index: u64,
    configs: Vec<BTreeSet<u64>>,
    learners: u64,
) -> EntryOf<TypeConfig> {
    let m = MembershipOf::<TypeConfig>::new_with_defaults(configs, 1000..1000 + learners);
    entry(term, index, EntryPayload::Membership(m))
}

/// `rpc` encoded as a sender does, then decoded by the listener's bounded decoding.
fn roundtrip(
    rpc: &AppendEntriesRequest<TypeConfig>,
) -> Result<AppendEntriesRequest<TypeConfig>, tonic::Status> {
    let body = crate::service::encode(Form::MsgpackOpenraft0_10, rpc).unwrap();
    decode(Form::MsgpackOpenraft0_10, &body)
}

/// An append from the leader of term 3 (node 1), after `prev`.
fn append(
    prev: Option<LogIdOf<TypeConfig>>,
    entries: Vec<EntryOf<TypeConfig>>,
) -> AppendEntriesRequest<TypeConfig> {
    AppendEntriesRequest {
        vote: VoteOf::<TypeConfig>::new_committed(3, 1),
        prev_log_id: prev,
        entries,
        leader_commit: None,
    }
}

fn why(r: Result<(), tonic::Status>) -> String {
    r.unwrap_err().message().to_owned()
}

/// The store's own cap on entries per append, shared by name: an append of that many decodes,
/// one more is refused while it is decoded (and by the check, should one reach it).
#[test]
fn an_append_has_at_most_the_stores_entries() {
    let n = MAX_PAYLOAD_ENTRIES;
    let entries = |k: u64| (1..=k).map(|i| blank(3, i)).collect::<Vec<_>>();
    let body = |k| {
        crate::service::encode(
            Form::MsgpackOpenraft0_10,
            &append(Some(log_id(3, 0)), entries(k)),
        )
        .unwrap()
    };
    let decoded = decode(Form::MsgpackOpenraft0_10, &body(n)).unwrap();
    assert_eq!(decoded.entries.len() as u64, n);
    check(&decoded, None).unwrap();
    let e = decode(Form::MsgpackOpenraft0_10, &body(n + 1)).unwrap_err();
    assert_eq!(e.message(), format!("an append of more than {n} entries"));
    assert!(why(check(&append(Some(log_id(3, 0)), entries(n + 1)), None)).contains("more than"));
    // Anything else that does not decode is malformed, its bytes not quoted.
    let e = decode(Form::MsgpackOpenraft0_10, &[0xc1]).unwrap_err();
    assert_eq!(e.message(), "malformed body");
}

/// Entries at consecutive indexes from the one after `prev_log_id` (from 0 without one).
#[test]
fn entries_are_at_consecutive_indexes() {
    check(
        &append(Some(log_id(3, 4)), vec![blank(3, 5), blank(3, 6)]),
        None,
    )
    .unwrap();
    check(&append(None, vec![blank(3, 0), blank(3, 1)]), None).unwrap();
    for entries in [
        vec![blank(3, 6)],
        vec![blank(3, 4)],
        vec![blank(3, 5), blank(3, 7)],
        vec![blank(3, 5), blank(3, 5)],
    ] {
        let r = check(&append(Some(log_id(3, 4)), entries), None);
        assert_eq!(why(r), "entries not at consecutive indexes");
    }
    assert_eq!(
        why(check(&append(None, vec![blank(3, 1)]), None)),
        "entries not at consecutive indexes"
    );
}

/// Log ids increase: a later entry of an earlier leader than the one before it is refused; and no
/// entry is of a later leader than the vote that sends it.
#[test]
fn log_ids_increase_and_stay_within_the_vote() {
    check(
        &append(Some(log_id(2, 4)), vec![blank(2, 5), blank(3, 6)]),
        None,
    )
    .unwrap();
    let r = check(&append(Some(log_id(3, 4)), vec![blank(2, 5)]), None);
    assert_eq!(why(r), "log ids not increasing");
    let r = check(
        &append(Some(log_id(2, 4)), vec![blank(3, 5), blank(2, 6)]),
        None,
    );
    assert_eq!(why(r), "log ids not increasing");
    let r = check(&append(Some(log_id(3, 4)), vec![blank(4, 5)]), None);
    assert_eq!(why(r), "an entry past the vote of the leader that sends it");
}

/// A `Put` value of at most the store's `MAX_VALUE_LEN`, by the store's constant.
#[test]
fn a_value_is_at_most_the_stores_bound() {
    check(
        &append(Some(log_id(3, 4)), vec![put(3, 5, MAX_VALUE_LEN)]),
        None,
    )
    .unwrap();
    let r = check(
        &append(Some(log_id(3, 4)), vec![put(3, 5, MAX_VALUE_LEN + 1)]),
        None,
    );
    assert_eq!(
        why(r),
        format!("a value of more than {MAX_VALUE_LEN} bytes")
    );
}

/// A membership entry of at most `MAX_MEMBERSHIP_NODES` nodes.
#[test]
fn a_membership_entry_is_bounded() {
    let n = MAX_MEMBERSHIP_NODES as u64;
    check(&append(Some(log_id(3, 4)), vec![membership(3, 5, n)]), None).unwrap();
    let r = check(
        &append(Some(log_id(3, 4)), vec![membership(3, 5, n + 1)]),
        None,
    );
    assert!(why(r).contains(&format!("more than {MAX_MEMBERSHIP_NODES} nodes")));
}

/// Nothing at or below this replica's commit of a later leader than its commit: openraft 0.10.1
/// takes any index below its commit as present without comparing (a `debug_assert` only), so it
/// would ignore it in a release build and stop its core in a debug build.
#[test]
fn an_append_does_not_rewrite_what_this_replica_committed() {
    let committed = log_id(2, 10);
    // At or below the commit, of that leader or an earlier one; past it, any later leader.
    check(
        &append(Some(log_id(2, 9)), vec![blank(2, 10), blank(3, 11)]),
        Some(&committed),
    )
    .unwrap();
    check(
        &append(Some(log_id(1, 5)), vec![blank(1, 6)]),
        Some(&committed),
    )
    .unwrap();
    // A later leader at or below the commit's index: in `prev_log_id`, or in an entry.
    let r = check(
        &append(Some(log_id(3, 9)), vec![blank(3, 10)]),
        Some(&committed),
    );
    assert_eq!(
        why(r),
        "an entry that contradicts what this replica committed"
    );
    let r = check(
        &append(Some(log_id(2, 9)), vec![blank(3, 10)]),
        Some(&committed),
    );
    assert_eq!(
        why(r),
        "an entry that contradicts what this replica committed"
    );
    let r = check(&append(Some(log_id(3, 10)), vec![]), Some(&committed));
    assert_eq!(
        why(r),
        "an entry that contradicts what this replica committed"
    );
}

/// A membership entry is bounded while it is decoded: a joint configuration (2) passes and 3
/// configurations are refused; 64 nodes pass and 65 are refused; 64 ids in a configuration pass
/// and 65 are refused. None of them is held whole in memory past its bound.
#[test]
fn a_membership_is_bounded_while_it_is_decoded() {
    let one = |e: EntryOf<TypeConfig>| roundtrip(&append(Some(log_id(3, 4)), vec![e]));
    let set = |r: std::ops::RangeInclusive<u64>| r.collect::<BTreeSet<u64>>();
    let joint = one(configs(3, 5, vec![set(1..=3), set(2..=4)], 0)).unwrap();
    check(&joint, None).unwrap();
    let e = one(configs(3, 5, vec![set(1..=1), set(1..=1), set(1..=1)], 0)).unwrap_err();
    assert!(
        e.message()
            .contains("more than 64 nodes or 2 configurations"),
        "{e:?}"
    );
    one(configs(3, 5, vec![set(1..=1)], 63)).unwrap();
    let e = one(configs(3, 5, vec![set(1..=1)], 64)).unwrap_err();
    assert!(e.message().contains("more than 64 nodes"), "{e:?}");
    one(configs(3, 5, vec![set(1..=64)], 0)).unwrap();
    let e = one(configs(3, 5, vec![set(1..=65)], 0)).unwrap_err();
    assert!(e.message().contains("more than 64 nodes"), "{e:?}");
}

/// A membership after which a replica would know no voter is refused: no configuration, or an
/// empty one.
#[test]
fn a_membership_without_a_voter_is_refused() {
    for c in [
        vec![],
        vec![BTreeSet::new()],
        vec![[1u64].into(), BTreeSet::new()],
    ] {
        let r = check(&append(Some(log_id(3, 4)), vec![configs(3, 5, c, 1)]), None);
        assert_eq!(why(r), "a membership with a configuration of no voter");
    }
}

/// The vote of an append is a leader's (committed): a candidate's is refused.
#[test]
fn an_append_comes_with_a_leaders_vote() {
    let mut rpc = append(Some(log_id(3, 4)), vec![blank(3, 5)]);
    check(&rpc, None).unwrap();
    rpc.vote = VoteOf::<TypeConfig>::new(3, 1);
    assert_eq!(
        why(check(&rpc, None)),
        "an append whose vote is not a leader's"
    );
}

/// An entry of an earlier leader than the commit, above its index, would be appended after it out
/// of order: refused at the commit's index + 1, taken when it is of the commit's leader.
#[test]
fn an_append_does_not_put_the_log_out_of_order_past_the_commit() {
    let committed = log_id(3, 10);
    let r = check(
        &append(Some(log_id(2, 9)), vec![blank(2, 10), blank(2, 11)]),
        Some(&committed),
    );
    assert_eq!(
        why(r),
        "an entry that contradicts what this replica committed"
    );
    check(
        &append(Some(log_id(3, 10)), vec![blank(3, 11)]),
        Some(&committed),
    )
    .unwrap();
}

/// A `leader_commit` past the vote is refused; one of an earlier leader than the request's last
/// log id is refused one index past it and taken at it; one of that leader, past it, is taken (a
/// leader's commit can be ahead of what one request carries).
#[test]
fn a_leader_commit_matches_the_entries_it_comes_with() {
    let with = |commit| {
        let mut rpc = append(Some(log_id(3, 19)), vec![blank(3, 20)]);
        rpc.leader_commit = Some(commit);
        check(&rpc, None)
    };
    with(log_id(2, 20)).unwrap();
    assert_eq!(
        why(with(log_id(2, 21))),
        "a commit that contradicts the entries it comes with"
    );
    with(log_id(3, 999)).unwrap();
    assert_eq!(
        why(with(log_id(4, 5))),
        "a commit past the vote of the leader that sends it"
    );
    // A heartbeat: the request's last log id is its `prev_log_id`.
    let mut heartbeat = append(Some(log_id(3, 19)), vec![]);
    heartbeat.leader_commit = Some(log_id(2, 999));
    assert_eq!(
        why(check(&heartbeat, None)),
        "a commit that contradicts the entries it comes with"
    );
}

/// What an honest leader sends passes: a heartbeat whose `prev_log_id` is below the commit, in
/// the commit's term; the first append after a snapshot (its `prev_log_id` the snapshot's last
/// log id, which is the commit).
#[test]
fn an_honest_leaders_appends_pass() {
    let committed = log_id(3, 10);
    let mut heartbeat = append(Some(log_id(3, 8)), vec![]);
    heartbeat.leader_commit = Some(committed);
    check(&heartbeat, Some(&committed)).unwrap();
    let after_snapshot = append(Some(committed), vec![blank(3, 11), put(3, 12, 10)]);
    check(&roundtrip(&after_snapshot).unwrap(), Some(&committed)).unwrap();
}

/// The bounded decoding gives back exactly what the sender encoded: a uniform and a joint
/// membership, a `Put`, a blank, the vote, `prev_log_id` and `leader_commit`.
#[test]
fn the_bounded_decoding_gives_back_what_was_sent() {
    let set = |r: std::ops::RangeInclusive<u64>| r.collect::<BTreeSet<u64>>();
    let mut rpc = append(
        Some(log_id(3, 4)),
        vec![
            configs(3, 5, vec![set(1..=3)], 2),
            configs(3, 6, vec![set(1..=3), set(2..=4)], 1),
            put(3, 7, 100),
            blank(3, 8),
        ],
    );
    rpc.leader_commit = Some(log_id(3, 6));
    let back = roundtrip(&rpc).unwrap();
    assert_eq!(back.vote, rpc.vote);
    assert_eq!(back.prev_log_id, rpc.prev_log_id);
    assert_eq!(back.leader_commit, rpc.leader_commit);
    assert_eq!(back.entries, rpc.entries);
}

/// A snapshot's head decoded through the bounded mirror equals what openraft's own `Serialize`
/// wrote (its meta carries the empty `snapshot_id` the mirror leaves out).
#[test]
fn a_snapshot_head_decodes_to_what_openraft_wrote() {
    use openraft::alias::SnapshotMetaOf;
    let set = |r: std::ops::RangeInclusive<u64>| r.collect::<BTreeSet<u64>>();
    let membership =
        MembershipOf::<TypeConfig>::new_with_defaults(vec![set(1..=3), set(2..=4)], [9u64]);
    let meta = SnapshotMetaOf::<TypeConfig> {
        last_log_id: Some(log_id(3, 40)),
        last_membership: openraft::StoredMembership::new(Some(log_id(3, 30)), membership),
    };
    let vote = VoteOf::<TypeConfig>::new_committed(3, 1);
    let bytes = rmp_serde::to_vec_named(&(&vote, &meta)).unwrap();
    let (v, m) = crate::service::decode_head(Form::MsgpackOpenraft0_10, &bytes).unwrap();
    assert_eq!((v, m), (vote, meta));
}

fn transaction(term: u64, index: u64, t: Transaction) -> EntryOf<TypeConfig> {
    entry(term, index, EntryPayload::Normal(Command::Transaction(t)))
}

fn deletes(n: usize) -> Vec<Operation> {
    (0..n)
        .map(|i| Operation::Delete {
            key: key(&format!("d{i}")),
        })
        .collect()
}

/// A transaction entry that breaks a rule of its version is refused before Raft sees it: a
/// version this release does not know (it would stop this replica when applied), a key twice, no
/// operation, over a limit. A valid one passes, also after the bounded decoding.
#[test]
fn an_append_with_an_invalid_transaction_is_refused_before_raft() {
    let valid = Transaction::new(
        vec![Condition::Revision {
            key: key("node"),
            revision: 4,
        }],
        vec![Operation::Put {
            key: key("placed"),
            value: vec![7; 100],
        }],
    );
    let rpc = append(Some(log_id(3, 4)), vec![transaction(3, 5, valid.clone())]);
    check(&rpc, None).unwrap();
    assert_eq!(roundtrip(&rpc).unwrap().entries, rpc.entries);

    let refused = |t: Transaction| {
        why(check(
            &append(Some(log_id(3, 4)), vec![transaction(3, 5, t)]),
            None,
        ))
    };
    let mut later = valid.clone();
    later.version = 2;
    assert_eq!(
        refused(later),
        "a transaction entry: transaction version 2 is unknown to this release; refused"
    );
    let mut twice = valid.clone();
    twice.operations.push(twice.operations[0].clone());
    assert_eq!(
        refused(twice),
        "a transaction entry: a key twice among a transaction's operations"
    );
    let mut twice = valid.clone();
    twice.conditions.push(twice.conditions[0].clone());
    assert_eq!(
        refused(twice),
        "a transaction entry: a key twice among a transaction's conditions"
    );
    assert_eq!(
        refused(Transaction::new(valid.conditions.clone(), vec![])),
        "a transaction entry: a transaction with no operation"
    );
    let too_large = |t| {
        assert!(refused(t).starts_with("a transaction entry: a transaction of more than"));
    };
    too_large(Transaction::new(vec![], deletes(MAX_OPERATIONS + 1)));
    let conditions = (0..=MAX_CONDITIONS)
        .map(|i| Condition::Exists {
            key: key(&format!("c{i}")),
        })
        .collect();
    too_large(Transaction::new(conditions, deletes(1)));
    let room = MAX_TRANSACTION_BYTES - key("placed").as_str().len();
    let put = |len| Operation::Put {
        key: key("placed"),
        value: vec![7; len],
    };
    too_large(Transaction::new(vec![], vec![put(room + 1)]));
    check(
        &append(
            Some(log_id(3, 4)),
            vec![transaction(3, 5, Transaction::new(vec![], vec![put(room)]))],
        ),
        None,
    )
    .unwrap();
}

/// A transaction's lists are bounded while they are decoded, by the store's own type: one past
/// its limit ends the decoding of the append; at the limit it decodes.
#[test]
fn a_transactions_lists_are_bounded_while_decoding() {
    let body = |n: usize| {
        let t = Transaction::new(vec![], deletes(n));
        crate::service::encode(
            Form::MsgpackOpenraft0_10,
            &append(Some(log_id(3, 4)), vec![transaction(3, 5, t)]),
        )
        .unwrap()
    };
    decode(Form::MsgpackOpenraft0_10, &body(MAX_OPERATIONS)).unwrap();
    let e = decode(Form::MsgpackOpenraft0_10, &body(MAX_OPERATIONS + 1)).unwrap_err();
    assert_eq!(
        e.message(),
        format!(
            "a transaction of more than {MAX_CONDITIONS} conditions or {MAX_OPERATIONS} operations"
        )
    );
}

/// The largest valid transaction (every list full, keys of the longest form, the rest of the
/// bytes in one value of bytes that MessagePack encodes in two each) fits the room the message
/// bound leaves per entry, so an append of the most entries of it fits the bound, and passes.
#[test]
fn the_largest_transactions_fit_the_message_bound() {
    use torngat_store::key::{MAX_KEY_LEN, MAX_SEGMENT_LEN};
    // Distinct keys of about `MAX_KEY_LEN` bytes.
    let long = |i: usize| {
        let seg = "x".repeat(MAX_SEGMENT_LEN);
        let mut segs = vec![format!("k{i}")];
        let mut len = "compute".len() + 1 + segs[0].len();
        while len + 1 + MAX_SEGMENT_LEN <= MAX_KEY_LEN {
            segs.push(seg.clone());
            len += 1 + MAX_SEGMENT_LEN;
        }
        torngat_store::Key::new("compute", segs.iter().map(String::as_str)).unwrap()
    };
    let conditions: Vec<Condition> = (0..MAX_CONDITIONS)
        .map(|i| Condition::Revision {
            key: long(i),
            revision: u64::MAX,
        })
        .collect();
    let mut operations: Vec<Operation> = (1..MAX_OPERATIONS)
        .map(|i| Operation::Delete { key: long(100 + i) })
        .collect();
    let keys: usize = conditions
        .iter()
        .map(|c| c.key().as_str().len())
        .chain(operations.iter().map(|o| o.key().as_str().len()))
        .sum::<usize>()
        + long(100).as_str().len();
    operations.push(Operation::Put {
        key: long(100),
        value: vec![0xff; MAX_TRANSACTION_BYTES - keys],
    });
    let largest = Transaction::new(conditions, operations);
    assert_eq!(largest.size(), MAX_TRANSACTION_BYTES);
    largest.check().unwrap();
    let one = crate::service::encode(
        Form::MsgpackOpenraft0_10,
        &transaction(3, 5, largest.clone()),
    )
    .unwrap();
    let n = MAX_PAYLOAD_ENTRIES as usize;
    assert!(
        one.len() <= crate::MAX_MESSAGE_BYTES / n,
        "{} bytes",
        one.len()
    );
    let rpc = append(
        Some(log_id(3, 4)),
        (0..n as u64)
            .map(|i| transaction(3, 5 + i, largest.clone()))
            .collect(),
    );
    let body = crate::service::encode(Form::MsgpackOpenraft0_10, &rpc).unwrap();
    assert!(
        body.len() <= crate::MAX_MESSAGE_BYTES,
        "{} bytes",
        body.len()
    );
    let back = decode(Form::MsgpackOpenraft0_10, &body).unwrap();
    check(&back, None).unwrap();
}
