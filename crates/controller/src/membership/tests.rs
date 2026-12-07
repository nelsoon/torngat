//! The reconciler's plan, without a store: what each member's next step is, from records and
//! Raft's membership as given.

#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use torngat_api::Name;
use torngat_store::{Key, Versioned};

use super::*;

fn record(node: &str, kind: MemberKind, state: MemberState) -> Record {
    Record {
        node: Name::new(node).unwrap(),
        kind,
        state,
        address: Some(SocketAddr::from(([192, 0, 2, 9], 7445))),
        spki_sha256: "ab".repeat(32),
        since: OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    }
}

fn standby(node: &str, state: MemberState) -> Record {
    record(node, MemberKind::NonVoting, state)
}

/// The counter, member 1 (a controller voter) and `others`.
fn members(others: &[(NodeId, Record)]) -> Members {
    let mut rows: Vec<(Key, Versioned)> = vec![(
        torngat_members::next_id_key().unwrap(),
        Versioned {
            revision: 1,
            value: torngat_members::encode_next_id(20).unwrap(),
        },
    )];
    let first = record("ctl", MemberKind::Controller, MemberState::Voter);
    for (id, r) in std::iter::once((1, first)).chain(others.iter().cloned()) {
        rows.push((
            torngat_members::record_key(id).unwrap(),
            Versioned {
                revision: id + 1,
                value: torngat_members::encode(&r).unwrap(),
            },
        ));
    }
    Members::from_rows(rows)
}

/// Voter 1, `learners`, settled, everyone matched up to the last log 100, the learners heard from
/// just now.
fn raft(learners: &[NodeId]) -> RaftView {
    RaftView {
        voters: BTreeSet::from([1]),
        learners: learners.iter().copied().collect(),
        settled: true,
        matched: learners
            .iter()
            .map(|l| (*l, 100))
            .chain([(1, 100)])
            .collect(),
        last_log: 100,
        contact: learners.iter().map(|l| (*l, Duration::ZERO)).collect(),
    }
}

fn yes(_: NodeId, _: &Record) -> bool {
    true
}

fn no(_: NodeId, _: &Record) -> bool {
    false
}

/// Each sequence step by step: a member moves one step from what its record and Raft say, and a
/// step done is planned no more.
#[test]
fn each_member_moves_one_step_from_what_the_records_and_raft_say() {
    use MemberState::*;
    // Adding: added once its node may join (and it has an address); then `learner` once Raft has
    // it; then `ready` once caught up.
    let m = members(&[(2, standby("s2", Adding))]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Add(2)]);
    assert_eq!(plan(&m, &raft(&[]), no), vec![]);
    let mut no_address = standby("s2", Adding);
    no_address.address = None;
    assert_eq!(plan(&members(&[(2, no_address)]), &raft(&[]), yes), vec![]);
    assert_eq!(plan(&m, &raft(&[2]), yes), vec![Step::Learner(2)]);
    let m = members(&[(2, standby("s2", Learner))]);
    assert_eq!(plan(&m, &raft(&[2]), yes), vec![Step::Ready(2)]);
    let mut behind = raft(&[2]);
    behind.matched.insert(2, 100 - READY_LAG - 1);
    assert_eq!(plan(&m, &behind, yes), vec![]);
    behind.matched.insert(2, 100 - READY_LAG);
    assert_eq!(plan(&m, &behind, yes), vec![Step::Ready(2)]);
    let m = members(&[(2, standby("s2", Ready))]);
    assert_eq!(plan(&m, &raft(&[2]), yes), vec![]);

    // Removing: out of Raft first, then `removed`; a removed record stays as it is.
    let m = members(&[(2, standby("s2", Removing))]);
    assert_eq!(plan(&m, &raft(&[2]), yes), vec![Step::Remove(2)]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Removed(2)]);
    let m = members(&[(2, standby("s2", Removed))]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![]);
}

/// A member a restore marked `removing` (it never was in this cluster's Raft group) goes to
/// `removed` and is never added, whatever its node.
#[test]
fn a_member_marked_removing_is_never_added() {
    let m = members(&[(2, standby("s2", MemberState::Removing))]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Removed(2)]);
}

/// What Raft has and the records do not: a learner of a removed record or of none is taken out;
/// a voter is never changed here. A controller record is added as a learner as a standby's is,
/// and stays `learner` however far it caught up (it is `ready` once it holds the keys).
#[test]
fn raft_follows_the_records_and_voters_are_left_alone() {
    let m = members(&[(2, standby("s2", MemberState::Removed))]);
    assert_eq!(plan(&m, &raft(&[2, 7]), yes), vec![Step::Remove(2)]);
    let m = members(&[]);
    assert_eq!(plan(&m, &raft(&[7]), yes), vec![Step::Remove(7)]);
    // A voter being removed: not this release's step.
    let mut voters = raft(&[]);
    voters.voters.insert(3);
    let m = members(&[(
        3,
        record("c3", MemberKind::Controller, MemberState::Removing),
    )]);
    assert_eq!(plan(&m, &voters, yes), vec![]);
    // A controller that does not vote yet: added as a learner, then `learner`, and no further.
    let m = members(&[(3, record("c3", MemberKind::Controller, MemberState::Adding))]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Add(3)]);
    assert_eq!(plan(&m, &raft(&[3]), yes), vec![Step::Learner(3)]);
    let m = members(&[(
        3,
        record("c3", MemberKind::Controller, MemberState::Learner),
    )]);
    assert_eq!(plan(&m, &raft(&[3]), yes), vec![]);
}

/// At most one change of Raft's membership per pass, removals first, and none while a change is
/// in progress; the record steps go on meanwhile.
#[test]
fn one_membership_change_at_a_time() {
    use MemberState::*;
    let m = members(&[
        (2, standby("s2", Adding)),
        (3, standby("s3", Removing)),
        (4, standby("s4", Adding)),
        (5, standby("s5", Learner)),
    ]);
    let r = raft(&[3, 5]);
    assert_eq!(plan(&m, &r, yes), vec![Step::Ready(5), Step::Remove(3)]);
    let r = RaftView {
        settled: false,
        ..r
    };
    assert_eq!(plan(&m, &r, yes), vec![Step::Ready(5)]);
    let m = members(&[(2, standby("s2", Adding)), (4, standby("s4", Adding))]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Add(2)]);
}

/// A record this version cannot read stops every step: it could be any member's.
#[test]
fn an_unreadable_record_stops_every_step() {
    let mut rows = vec![(
        torngat_members::record_key(9).unwrap(),
        Versioned {
            revision: 3,
            value: b"{}".to_vec(),
        },
    )];
    rows.push((
        torngat_members::record_key(2).unwrap(),
        Versioned {
            revision: 2,
            value: torngat_members::encode(&standby("s2", MemberState::Removing)).unwrap(),
        },
    ));
    let m = Members::from_rows(rows);
    assert_eq!(plan(&m, &raft(&[2]), yes), vec![]);
}

/// A record goes to `removed` only while no change of Raft's membership is in progress: an add of
/// that member still in flight could commit after it.
#[test]
fn a_member_is_marked_removed_only_once_no_change_is_in_progress() {
    let m = members(&[(2, standby("s2", MemberState::Removing))]);
    let unsettled = RaftView {
        settled: false,
        ..raft(&[])
    };
    assert_eq!(plan(&m, &unsettled, yes), vec![]);
    assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Removed(2)]);
}

/// A `learner` or `ready` record whose member Raft no longer has is added again, under the same
/// checks as a new member; its record is not moved.
#[test]
fn a_learner_raft_no_longer_has_is_added_again() {
    for state in [MemberState::Learner, MemberState::Ready] {
        let m = members(&[(2, standby("s2", state))]);
        assert_eq!(plan(&m, &raft(&[]), yes), vec![Step::Add(2)], "{state:?}");
        assert_eq!(plan(&m, &raft(&[]), no), vec![], "{state:?}");
        let unsettled = RaftView {
            settled: false,
            ..raft(&[])
        };
        assert_eq!(plan(&m, &unsettled, yes), vec![], "{state:?}");
    }
}

/// A node that holds the role and cannot become a member is logged when its refusal is new to the
/// previous pass's set: once while it stays refused for the same reason, again for another reason,
/// and again after a pass in which it was not refused (it became a member, or its role went).
#[test]
fn a_refused_member_is_logged_once_while_it_stays_refused() {
    let n = Name::new("refused-node").unwrap();
    let pass = |w: Option<&str>| {
        w.map(|w| BTreeMap::from([(n.clone(), w.to_owned())]))
            .unwrap_or_default()
    };
    let logged = |before: &BTreeMap<Name, String>, now: &BTreeMap<Name, String>| {
        new_refusals(before, now).len()
    };
    let (p0, p1, p2, p3, p4) = (
        pass(None),
        pass(Some("not active")),
        pass(Some("not active")),
        pass(Some("not enrolled")),
        pass(None),
    );
    assert_eq!(logged(&p0, &p1), 1, "new");
    assert_eq!(logged(&p1, &p2), 0, "still refused, same reason");
    assert_eq!(logged(&p2, &p3), 1, "another reason");
    assert_eq!(logged(&p3, &p4), 0, "no longer refused");
    assert_eq!(logged(&p4, &p3), 1, "refused again later");
}

fn controller(node: &str, state: MemberState) -> Record {
    record(node, MemberKind::Controller, state)
}

/// A `ready` controller that is a learner is made a voter (one voter at a time, only while no
/// change is in progress, only in reach, only when its node may vote); once Raft has it as a voter,
/// its record follows (`voter`), and nothing more is planned for it.
#[test]
fn a_ready_controller_is_made_a_voter_then_its_record_follows() {
    use MemberState::*;
    let soon = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1);
    let m = members(&[(3, controller("c3", Ready))]);
    let r = raft(&[3]);
    // The leader alone votes: it has the `ready` write, no wait.
    assert_eq!(promotion(&m, &r, 1, soon, yes), Some(Step::Promote(3)));
    assert!(Step::Promote(3).changes_raft());
    assert_eq!(plan(&m, &r, yes), vec![]);
    assert_eq!(promotion(&m, &r, 1, soon, no), None);
    let unsettled = RaftView {
        settled: false,
        ..r.clone()
    };
    assert_eq!(promotion(&m, &unsettled, 1, soon, yes), None);
    // Out of reach: never heard from, heard from too long ago, or behind.
    for change in [
        |r: &mut RaftView| {
            r.contact.remove(&3);
        },
        |r: &mut RaftView| {
            r.contact.insert(3, CONTACT + Duration::from_secs(1));
        },
        |r: &mut RaftView| {
            r.matched.insert(3, 100 - READY_LAG - 1);
        },
    ] {
        let mut far = r.clone();
        change(&mut far);
        assert_eq!(promotion(&m, &far, 1, soon, yes), None, "{far:?}");
    }
    let mut near = r.clone();
    near.matched.insert(3, 100 - READY_LAG);
    near.contact.insert(3, CONTACT);
    assert_eq!(promotion(&m, &near, 1, soon, yes), Some(Step::Promote(3)));
    // Only a controller's record, and only `ready` (it holds the keys).
    for other in [controller("c3", Learner), standby("c3", Ready)] {
        let m = members(&[(3, other)]);
        assert_eq!(promotion(&m, &r, 1, soon, yes), None);
    }
    // Raft has it as a voter: its record follows once no change is in progress.
    let voted = RaftView {
        voters: BTreeSet::from([1, 3]),
        learners: BTreeSet::new(),
        ..r.clone()
    };
    assert_eq!(plan(&m, &voted, yes), vec![Step::Voter(3)]);
    assert_eq!(promotion(&m, &voted, 1, soon, yes), None);
    let unsettled = RaftView {
        settled: false,
        ..voted.clone()
    };
    assert_eq!(plan(&m, &unsettled, yes), vec![]);
    let m = members(&[(3, controller("c3", Voter))]);
    assert_eq!(plan(&m, &voted, yes), vec![]);
    assert_eq!(promotion(&m, &voted, 1, soon, yes), None);
}

/// "Does not lead too early": a member is made a voter only once every voter has its record's
/// `ready` write (its revision); after [`READY_WAIT`] from the record's time, a majority of the
/// voters will do (the leader counts).
#[test]
fn every_voter_has_the_ready_write_or_a_majority_after_the_wait() {
    // Member 3's record is at revision 4 (`members`: id + 1).
    let m = members(&[(3, controller("c3", MemberState::Ready))]);
    let early = OffsetDateTime::UNIX_EPOCH + READY_WAIT - time::Duration::seconds(1);
    let late = OffsetDateTime::UNIX_EPOCH + READY_WAIT;
    let with = |voters: &[(NodeId, u64)]| {
        let mut r = raft(&[3]);
        for (v, matched) in voters {
            r.voters.insert(*v);
            r.matched.insert(*v, *matched);
        }
        r
    };
    // Two voters: the other one lacks it; a majority of two is both.
    let r = with(&[(2, 3)]);
    assert_eq!(promotion(&m, &r, 1, early, yes), None);
    assert_eq!(promotion(&m, &r, 1, late, yes), None);
    let r = with(&[(2, 4)]);
    assert_eq!(promotion(&m, &r, 1, early, yes), Some(Step::Promote(3)));
    // Three voters, one lacks it: only after the wait.
    let r = with(&[(2, 4), (5, 3)]);
    assert_eq!(promotion(&m, &r, 1, early, yes), None);
    assert_eq!(promotion(&m, &r, 1, late, yes), Some(Step::Promote(3)));
    // Three voters, two lack it: never a majority.
    let r = with(&[(2, 3), (5, 0)]);
    assert_eq!(promotion(&m, &r, 1, late, yes), None);
    // The leader counts as having it whatever its own replication entry says.
    assert!(with(&[]).voters_have(1, 1_000, false));
}

/// A joint membership is never left by this reconciler, but one found counts as a change in
/// progress: nothing that waits for a settled membership is planned. (`settled` is read from
/// Raft's metrics; here only its effect on the plan.)
#[test]
fn nothing_is_promoted_or_recorded_as_a_voter_while_a_change_is_in_progress() {
    let m = members(&[
        (3, controller("c3", MemberState::Ready)),
        (4, controller("c4", MemberState::Ready)),
    ]);
    let r = RaftView {
        voters: BTreeSet::from([1, 4]),
        settled: false,
        ..raft(&[3])
    };
    let soon = OffsetDateTime::UNIX_EPOCH;
    assert_eq!(plan(&m, &r, yes), vec![]);
    assert_eq!(promotion(&m, &r, 1, soon, yes), None);
}
