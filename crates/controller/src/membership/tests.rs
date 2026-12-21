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

/// The counter, member 1 (a controller voter) and `others`; no first controller stored (the
/// planning never reads it).
fn members(others: &[(NodeId, Record)]) -> Members {
    with_first(others, None)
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

/// A learner that has matched nothing has received no data: it is not `ready`, however short the
/// leader's log (Q126 a; the lab saw a standby `ready` within 4 s and 37 entries behind, never
/// caught up). Once it has matched an entry within [`READY_LAG`] of the last, it is.
#[test]
fn a_learner_that_matched_nothing_is_not_ready_even_on_a_short_log() {
    let m = members(&[(2, standby("s2", MemberState::Learner))]);
    let mut short = raft(&[2]);
    short.last_log = 37;
    short.matched.remove(&2);
    assert_eq!(plan(&m, &short, yes), vec![]);
    short.matched.insert(2, 0);
    assert_eq!(plan(&m, &short, yes), vec![Step::Ready(2)]);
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
    // A voter being removed: not `plan`'s step (`demotion` plans it, under its own checks).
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

/// The counter, member 1 (a controller voter) and `others`, with the first controller's id stored
/// as `first` (`None`: not stored), or a value that cannot be read (`Some(None)`).
fn with_first(others: &[(NodeId, Record)], first: Option<Option<NodeId>>) -> Members {
    let row = |key: Key, revision: u64, value: Vec<u8>| (key, Versioned { revision, value });
    let first_row = first.map(|first| {
        let value = match first {
            Some(id) => torngat_members::encode_first(id).unwrap(),
            None => b"{".to_vec(),
        };
        row(torngat_members::first_key().unwrap(), 50, value)
    });
    let ctl = record("ctl", MemberKind::Controller, MemberState::Voter);
    let records = std::iter::once((1, ctl))
        .chain(others.iter().cloned())
        .map(|(id, r)| {
            let value = torngat_members::encode(&r).unwrap();
            row(torngat_members::record_key(id).unwrap(), id + 1, value)
        });
    let counter = torngat_members::encode_next_id(20).unwrap();
    Members::from_rows(
        std::iter::once(row(torngat_members::next_id_key().unwrap(), 1, counter))
            .chain(records)
            .chain(first_row),
    )
}

/// Voters `voters` (all heard from just now but those in `silent`), no learner, settled.
fn voters(voters: &[NodeId], silent: &[NodeId]) -> RaftView {
    RaftView {
        voters: voters.iter().copied().collect(),
        learners: BTreeSet::new(),
        settled: true,
        matched: voters.iter().map(|v| (*v, 100)).collect(),
        last_log: 100,
        contact: voters
            .iter()
            .filter(|v| !silent.contains(v))
            .map(|v| (*v, Duration::ZERO))
            .collect(),
    }
}

/// A voter whose controller record is `removing` is taken out of the voters (it stays a learner,
/// which `plan` then removes, then `removed`); the leader being removed hands leadership over
/// first, to the voter of the lowest id in reach. Any voter, the first controller included, and
/// whatever the store records as the first controller (nothing, a value that cannot be read, that
/// voter itself); never the last voter, nor without a majority of the voters that remain in reach;
/// nothing while a change is in progress or a record cannot be read.
#[test]
fn a_voter_being_removed_is_taken_out_only_under_its_checks() {
    use MemberState::*;
    use torngat_members::VoterRemoval;
    let m = with_first(
        &[
            (2, controller("c2", Removing)),
            (3, controller("c3", Voter)),
        ],
        Some(Some(1)),
    );
    let r = voters(&[1, 2, 3], &[]);
    assert_eq!(demotion(&m, &r, 1, |_| true), Some(Ok(Step::Demote(2))));
    assert!(Step::Demote(2).changes_raft() && Step::HandOver(1).changes_raft());
    // It answers nothing: the two others are a majority.
    assert_eq!(
        demotion(&m, &voters(&[1, 2, 3], &[2]), 1, |_| true),
        Some(Ok(Step::Demote(2)))
    );
    // Another voter does not answer: refused.
    assert_eq!(
        demotion(&m, &voters(&[1, 2, 3], &[3]), 1, |_| true),
        Some(Err(vec![(
            2,
            VoterRemoval::NoMajority {
                remaining: 2,
                reachable: 1
            }
        )]))
    );
    // On member 2 leading: leadership to the lowest id in reach, member 1, or else (of four voters,
    // member 1 down) to the next lowest in reach.
    assert_eq!(demotion(&m, &r, 2, |_| true), Some(Ok(Step::HandOver(1))));
    assert_eq!(
        demotion(&m, &voters(&[1, 2, 3, 4], &[1]), 2, |_| true),
        Some(Ok(Step::HandOver(3)))
    );
    // Taken out: a learner, which `plan` removes, then `removed`.
    let mut out = voters(&[1, 3], &[]);
    out.learners.insert(2);
    assert_eq!(demotion(&m, &out, 1, |_| true), None);
    assert_eq!(plan(&m, &out, yes), vec![Step::Remove(2)]);
    assert_eq!(plan(&m, &voters(&[1, 3], &[]), yes), vec![Step::Removed(2)]);
    // Nothing while a change is in progress, or a record cannot be read.
    let mut busy = r.clone();
    busy.settled = false;
    assert_eq!(demotion(&m, &busy, 1, |_| true), None);
    let unreadable = Members::from_rows(vec![
        (
            torngat_members::record_key(2).unwrap(),
            Versioned {
                revision: 3,
                value: torngat_members::encode(&controller("c2", Removing)).unwrap(),
            },
        ),
        (
            torngat_members::record_key(9).unwrap(),
            Versioned {
                revision: 60,
                value: b"{".to_vec(),
            },
        ),
    ]);
    assert_eq!(demotion(&unreadable, &r, 1, |_| true), None);

    // The first controller not known or not readable, or the one removed: taken out as any voter.
    let removing = [(2, controller("c2", Removing))];
    let two = voters(&[1, 2], &[]);
    for first in [None, Some(None), Some(Some(2))] {
        assert_eq!(
            demotion(&with_first(&removing, first), &two, 1, |_| true),
            Some(Ok(Step::Demote(2))),
            "{first:?}"
        );
    }
    // Member 1, the first controller, being removed: taken out by another leader, or, leading,
    // it hands leadership to the lowest id in reach first.
    let first_removing = Members::from_rows(vec![
        (
            torngat_members::record_key(1).unwrap(),
            Versioned {
                revision: 2,
                value: torngat_members::encode(&controller("ctl", Removing)).unwrap(),
            },
        ),
        (
            torngat_members::first_key().unwrap(),
            Versioned {
                revision: 50,
                value: torngat_members::encode_first(1).unwrap(),
            },
        ),
    ]);
    assert_eq!(
        demotion(&first_removing, &two, 2, |_| true),
        Some(Ok(Step::Demote(1)))
    );
    assert_eq!(
        demotion(&first_removing, &two, 1, |_| true),
        Some(Ok(Step::HandOver(2)))
    );
    // Of four voters, member 2 down: the next lowest in reach. Of three, member 2 down: the two
    // that would remain have no majority in reach, refused as for any voter.
    assert_eq!(
        demotion(&first_removing, &voters(&[1, 2, 3, 4], &[2]), 1, |_| true),
        Some(Ok(Step::HandOver(3)))
    );
    assert_eq!(
        demotion(&first_removing, &voters(&[1, 2, 3], &[2]), 1, |_| true),
        Some(Err(vec![(
            1,
            VoterRemoval::NoMajority {
                remaining: 2,
                reachable: 1
            }
        )]))
    );
    // The last voter.
    let named = with_first(&removing, Some(Some(1)));
    assert_eq!(
        demotion(&named, &voters(&[2], &[]), 2, |_| true),
        Some(Err(vec![(2, VoterRemoval::Last(2))]))
    );
    // A controller record `removing` that is not a voter is `plan`'s, as before.
    assert_eq!(demotion(&named, &voters(&[1], &[]), 1, |_| true), None);
}

/// Of several voters being removed, each is judged in id order and the first that passes is taken
/// out: one refused does not hold back another that passes. Refusals come back only when none
/// passes, every one of them.
#[test]
fn a_refused_removal_does_not_hold_back_another_voter_that_passes() {
    use MemberState::*;
    use torngat_members::VoterRemoval;
    let m = with_first(
        &[
            (2, controller("c2", Removing)),
            (3, controller("c3", Removing)),
        ],
        Some(Some(1)),
    );
    // Member 3 does not answer: without 2, only 1 of the 2 that remain is in reach (refused);
    // without 3, both that remain are (it passes).
    assert_eq!(
        demotion(&m, &voters(&[1, 2, 3], &[3]), 1, |_| true),
        Some(Ok(Step::Demote(3)))
    );
    // Members 2 and 3 do not answer: each is refused, and both refusals come back.
    assert_eq!(
        demotion(&m, &voters(&[1, 2, 3], &[2, 3]), 1, |_| true),
        Some(Err(vec![
            (
                2,
                VoterRemoval::NoMajority {
                    remaining: 2,
                    reachable: 1
                }
            ),
            (
                3,
                VoterRemoval::NoMajority {
                    remaining: 2,
                    reachable: 1
                }
            ),
        ]))
    );
}

/// The leader being removed hands leadership to a voter that can lead at once: in reach, caught up
/// as well as heard from (the voter of the lowest id that is; the first controller counts as any
/// other); only when none is caught up, to one heard from, in the same order.
#[test]
fn leadership_is_handed_to_a_voter_that_caught_up() {
    use MemberState::*;
    let m = with_first(
        &[
            (2, controller("c2", Removing)),
            (3, controller("c3", Voter)),
            (4, controller("c4", Voter)),
        ],
        Some(Some(1)),
    );
    let mut r = voters(&[1, 2, 3, 4], &[]);
    // Members 1 (the first controller) and 3 are heard from but far behind.
    r.matched.insert(1, 0);
    r.matched.insert(3, 0);
    assert_eq!(demotion(&m, &r, 2, |_| true), Some(Ok(Step::HandOver(4))));
    // None caught up: the lowest id heard from, member 1.
    r.matched.insert(4, 0);
    assert_eq!(demotion(&m, &r, 2, |_| true), Some(Ok(Step::HandOver(1))));
}

/// #564, owner question Q517 (open): within a group, a voter whose node runs the controller's
/// services comes before a staying one whose node does not, even when it is itself being removed
/// (it then hands leadership over in turn). This pins the current order: the other one is a
/// one-token change in `hand_over_to`'s key and this test's expectation, made with the owner's
/// answer.
#[test]
fn a_running_voter_being_removed_comes_before_a_staying_one_without_the_services() {
    use MemberState::*;
    let m = members(&[
        (2, controller("c2", Removing)),
        (3, controller("c3", Removing)),
    ]);
    let r = voters(&[1, 2, 3], &[]);
    // Member 1 stays and does not run them; member 3 is being removed and runs them.
    assert_eq!(
        demotion(&m, &r, 2, |id| id == 3),
        Some(Ok(Step::HandOver(3)))
    );
}

/// #564: the leader being removed hands leadership to a voter whose node reports that it runs
/// the controller's services before one of the same group whose node does not (its controller
/// program restarted, its services not started yet: as the leader it would serve no API and no
/// control endpoint until they start). A preference only: with none that runs them it still hands
/// over, and a voter that can lead at once still comes before one that runs them and is behind.
#[test]
fn leadership_is_handed_to_a_voter_that_runs_the_services() {
    use MemberState::*;
    let m = members(&[
        (2, controller("c2", Removing)),
        (3, controller("c3", Voter)),
    ]);
    let r = voters(&[1, 2, 3], &[]);
    assert!(r.in_reach(1) && r.in_reach(3));
    // Member 1, the lowest id, caught up and heard from, but its services have not started.
    assert_eq!(
        demotion(&m, &r, 2, |id| id != 1),
        Some(Ok(Step::HandOver(3)))
    );
    // None runs them: the order of before.
    assert_eq!(demotion(&m, &r, 2, |_| false), Some(Ok(Step::HandOver(1))));
    // Member 3, which runs them, is behind: member 1, which can lead at once.
    let mut behind = r.clone();
    behind.matched.insert(3, 0);
    assert_eq!(
        demotion(&m, &behind, 2, |id| id != 1),
        Some(Ok(Step::HandOver(1)))
    );
}

/// The leader being removed hands leadership to a voter in reach before one only heard from, and
/// within each group to a voter that is not itself `removing` before one that is (#235), then the
/// lowest id. A caught-up voter being removed still wins over a staying voter that is behind, and
/// hands leadership over in turn: the hand-overs are bounded by the number of caught-up voters
/// being removed.
#[test]
fn the_hand_over_prefers_a_voter_that_is_not_being_removed() {
    use MemberState::*;
    let m = |states: [MemberState; 4]| {
        Members::from_rows((1..=4).zip(states).map(|(id, s)| {
            (
                torngat_members::record_key(id).unwrap(),
                Versioned {
                    revision: id + 1,
                    value: torngat_members::encode(&controller("c", s)).unwrap(),
                },
            )
        }))
    };
    let r = voters(&[1, 2, 3, 4], &[]);
    // Member 1 leads and is removed; member 2, the lowest id in reach, is being removed too.
    let two_removing = m([Removing, Removing, Voter, Voter]);
    assert_eq!(
        demotion(&two_removing, &r, 1, |_| true),
        Some(Ok(Step::HandOver(3)))
    );
    // None caught up: of those heard from, the lowest id not being removed.
    let mut behind = r.clone();
    for v in [2, 3, 4] {
        behind.matched.insert(v, 0);
    }
    assert_eq!(
        demotion(&two_removing, &behind, 1, |_| true),
        Some(Ok(Step::HandOver(3)))
    );
    // Every other voter is being removed: the lowest id in reach, as before.
    let all_removing = m([Removing; 4]);
    assert_eq!(
        demotion(&all_removing, &r, 1, |_| true),
        Some(Ok(Step::HandOver(2)))
    );
    assert_eq!(
        demotion(&all_removing, &behind, 1, |_| true),
        Some(Ok(Step::HandOver(2)))
    );
    // The only staying voter, 4, is behind; 2 and 3, being removed, are caught up: the caught-up
    // one gets leadership, and each hands it on in turn: 1, 2, 3, then 4.
    let three_removing = m([Removing, Removing, Removing, Voter]);
    let mut four_behind = r.clone();
    four_behind.matched.insert(4, 0);
    assert_eq!(
        demotion(&three_removing, &four_behind, 1, |_| true),
        Some(Ok(Step::HandOver(2)))
    );
    let mut without_1 = voters(&[2, 3, 4], &[]);
    without_1.matched.insert(4, 0);
    assert_eq!(
        demotion(&three_removing, &without_1, 2, |_| true),
        Some(Ok(Step::HandOver(3)))
    );
    let mut only_3_and_4 = voters(&[3, 4], &[]);
    only_3_and_4.matched.insert(4, 0);
    assert_eq!(
        demotion(&three_removing, &only_3_and_4, 3, |_| true),
        Some(Ok(Step::HandOver(4)))
    );
}

/// A leader being removed that passes the rule always has a voter to hand leadership to (the rule
/// needs a majority of the other voters heard from, and a heard voter is a target), so its removal
/// never ends the pass without a step while another voter being removed could go: checked over
/// every leader, removing set (member 1, the first controller, included) and silent set of five
/// voters. This checks that assumption of
/// [`demotion`] (that no such leader lacks a target), not the `continue` past one that would: that
/// branch is not reached by any input here.
#[test]
fn a_leader_that_may_be_removed_always_has_someone_to_hand_over_to() {
    use MemberState::*;
    let ids: Vec<NodeId> = (1..=5).collect();
    for removing in 1u32..(1 << 5) {
        let all: Vec<(NodeId, Record)> = ids
            .iter()
            .map(|id| {
                let state = if removing & (1 << (id - 1)) != 0 {
                    Removing
                } else {
                    Voter
                };
                (*id, controller("c", state))
            })
            .collect();
        let m = Members::from_rows(all.iter().map(|(id, r)| {
            let value = torngat_members::encode(r).unwrap();
            (
                torngat_members::record_key(*id).unwrap(),
                Versioned {
                    revision: id + 1,
                    value,
                },
            )
        }));
        for silent in 0u32..(1 << 5) {
            let silent: Vec<NodeId> = ids
                .iter()
                .copied()
                .filter(|id| silent & (1 << (id - 1)) != 0)
                .collect();
            for leader in &ids {
                let mut r = voters(&ids, &silent);
                r.contact.insert(*leader, Duration::ZERO);
                // Some voters heard from but behind: the hand-over falls back to them.
                r.matched.insert(3, 0);
                let refused_all =
                    matches!(demotion(&m, &r, *leader, |_| true), Some(Err(_)) | None);
                let any_passes = all.iter().any(|(id, rec)| {
                    rec.state == Removing
                        && torngat_members::voter_removal(
                            &r.voters,
                            |v| v == *leader || r.heard(v),
                            *id,
                        )
                        .is_ok()
                });
                assert!(
                    !(any_passes && refused_all),
                    "leader {leader}, removing {removing:b}, silent {silent:?}"
                );
            }
        }
    }
}

/// The leader being removed hands leadership to the voter of the lowest id in reach, whatever the
/// store records as the first controller (another voter, nothing, a value that cannot be read):
/// the first controller is not preferred any more.
#[test]
fn the_hand_over_goes_to_the_lowest_id_in_reach_whatever_the_first_controller() {
    use MemberState::*;
    let others = [
        (2, controller("c2", Removing)),
        (3, controller("c3", Voter)),
        (4, controller("c4", Voter)),
    ];
    let r = voters(&[1, 2, 3, 4], &[]);
    for first in [Some(Some(3)), Some(Some(4)), None, Some(None)] {
        let m = with_first(&others, first);
        assert_eq!(
            demotion(&m, &r, 2, |_| true),
            Some(Ok(Step::HandOver(1))),
            "{first:?}"
        );
        // Member 1 out of reach: the next lowest, 3.
        assert_eq!(
            demotion(&m, &voters(&[1, 2, 3, 4], &[1]), 2, |_| true),
            Some(Ok(Step::HandOver(3))),
            "{first:?}"
        );
    }
}

/// A member heard from that has matched nothing has received no data: it is not in reach, however
/// short the leader's log (Q129; the flaw Q126 a took out of `ready`). So it is neither promoted
/// nor handed leadership; once it has matched an entry within [`READY_LAG`] of the last, it is.
#[test]
fn a_member_that_matched_nothing_is_not_in_reach_even_on_a_short_log() {
    use MemberState::*;
    let soon = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1);
    // Promotion: learner 3, `ready`, heard from just now, matched nothing on a log of 37.
    let m = members(&[(3, controller("c3", Ready))]);
    let mut short = raft(&[3]);
    short.last_log = 37;
    short.matched.remove(&3);
    assert!(short.heard(3));
    assert_eq!(promotion(&m, &short, 1, soon, yes), None);
    assert!(!short.in_reach(3));
    short.matched.insert(3, 0);
    assert!(short.in_reach(3));
    assert_eq!(promotion(&m, &short, 1, soon, yes), Some(Step::Promote(3)));

    // Hand-over: leader 2 being removed; voter 1 heard from but matched nothing, voter 3 caught
    // up. Leadership goes to 3, not to the lower id that has no data.
    let m = with_first(
        &[
            (2, controller("c2", Removing)),
            (3, controller("c3", Voter)),
        ],
        Some(Some(1)),
    );
    let mut r = voters(&[1, 2, 3], &[]);
    r.last_log = 37;
    r.matched.remove(&1);
    assert!(r.heard(1));
    assert_eq!(demotion(&m, &r, 2, |_| true), Some(Ok(Step::HandOver(3))));
    assert!(!r.in_reach(1));
    r.matched.insert(1, 0);
    assert_eq!(demotion(&m, &r, 2, |_| true), Some(Ok(Step::HandOver(1))));
}
