//! An append from an authorized voter, checked after its body is decoded and before Raft sees it
//! (`crate::append`): one test per refusal, at n and n+1 where it is a bound.

use std::collections::BTreeSet;

use openraft::EntryPayload;
use openraft::alias::{EntryOf, LogIdOf, MembershipOf, VoteOf};
use openraft::impls::leader_id_adv::LeaderId;
use openraft::raft::AppendEntriesRequest;
use torngat_store::{Command, MAX_PAYLOAD_ENTRIES, MAX_VALUE_LEN, Precondition, TypeConfig};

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
    let voters: BTreeSet<u64> = (1..=n).collect();
    let m = MembershipOf::<TypeConfig>::new_with_defaults(vec![voters], BTreeSet::<u64>::new());
    entry(term, index, EntryPayload::Membership(m))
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
    assert_eq!(why(r), "an entry that rewrites what this replica committed");
    let r = check(
        &append(Some(log_id(2, 9)), vec![blank(3, 10)]),
        Some(&committed),
    );
    assert_eq!(why(r), "an entry that rewrites what this replica committed");
    let r = check(&append(Some(log_id(3, 10)), vec![]), Some(&committed));
    assert_eq!(why(r), "an entry that rewrites what this replica committed");
}
