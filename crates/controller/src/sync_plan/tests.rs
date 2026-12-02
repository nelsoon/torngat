//! Tests of the controller's decisions, rule by rule. The random test against the node's real
//! state machine is in `sim.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn key(kind: Kind, id: &str) -> ObjectKey {
    (kind, id.to_owned())
}

fn held(kind: Kind, id: &str, revision: u64) -> Held {
    Held {
        kind: kind as i32,
        id: id.into(),
        revision,
        removing: false,
    }
}

fn removing(kind: Kind, id: &str, revision: u64) -> Held {
    Held {
        removing: true,
        ..held(kind, id, revision)
    }
}

fn put(kind: Kind, id: &str, revision: u64) -> Msg {
    Msg::Put(Put {
        kind: kind as i32,
        id: id.into(),
        revision,
        json: format!("{id}@{revision}").into_bytes(),
    })
}

fn remove(kind: Kind, id: &str, revision: u64, reason: Reason) -> Msg {
    Msg::Remove(Remove {
        kind: kind as i32,
        id: id.into(),
        revision,
        reason: reason as i32,
    })
}

fn unknown(kind: Kind, id: &str) -> Msg {
    Msg::Unknown(Unknown {
        kind: kind as i32,
        id: id.into(),
    })
}

type WantedSet = BTreeMap<ObjectKey, Wanted<Vec<u8>>>;
type Records = BTreeMap<ObjectKey, RemovalRecord>;

fn wanted(items: &[(Kind, &str, u64)]) -> WantedSet {
    items
        .iter()
        .map(|(k, id, rev)| {
            (
                key(*k, id),
                Wanted {
                    revision: *rev,
                    json: format!("{id}@{rev}").into_bytes(),
                },
            )
        })
        .collect()
}

fn records(items: &[(Kind, &str, u64, Reason)]) -> Records {
    items
        .iter()
        .map(|(k, id, revision, reason)| {
            (
                key(*k, id),
                RemovalRecord {
                    revision: *revision,
                    reason: *reason,
                },
            )
        })
        .collect()
}

fn run(w: &WantedSet, r: &Records, inv: &[Held], rebase: bool) -> Plan {
    plan(w, r, inv, rebase).unwrap()
}

#[test]
fn a_node_with_nothing_gets_everything_wanted() {
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Networks, "", 7)]);
    let p = run(&w, &Records::new(), &[], false);
    assert_eq!(
        p.messages,
        vec![put(Kind::Instance, "a", 5), put(Kind::Networks, "", 7)]
    );
    assert!(p.faults.is_empty() && p.unclaimed.is_empty() && p.gone.is_empty());
}

#[test]
fn wanted_older_or_missing_is_put_same_is_nothing() {
    let w = wanted(&[
        (Kind::Instance, "old", 5),
        (Kind::Instance, "same", 5),
        (Kind::Instance, "missing", 5),
    ]);
    let inv = [
        held(Kind::Instance, "old", 3),
        held(Kind::Instance, "same", 5),
    ];
    let p = run(&w, &Records::new(), &inv, false);
    assert_eq!(
        p.messages,
        vec![
            put(Kind::Instance, "old", 5),
            put(Kind::Instance, "missing", 5)
        ]
    );
}

#[test]
fn wanted_and_listed_as_removing_is_put_whatever_the_revisions() {
    let w = wanted(&[
        (Kind::Instance, "lower", 5),
        (Kind::Instance, "same", 5),
        (Kind::Instance, "higher", 5),
    ]);
    let inv = [
        removing(Kind::Instance, "lower", 3),
        removing(Kind::Instance, "same", 5),
        removing(Kind::Instance, "higher", 9),
    ];
    for rebase in [false, true] {
        let p = run(&w, &Records::new(), &inv, rebase);
        assert_eq!(
            p.messages,
            vec![
                put(Kind::Instance, "higher", 5),
                put(Kind::Instance, "lower", 5),
                put(Kind::Instance, "same", 5),
            ]
        );
        assert!(p.faults.is_empty(), "removing is not a fault");
    }
}

#[test]
fn a_higher_revision_on_the_node_is_a_put_in_a_rebase_and_a_fault_otherwise() {
    let w = wanted(&[(Kind::Volume, "v", 5), (Kind::Volume, "w", 5)]);
    let inv = [held(Kind::Volume, "v", 9), held(Kind::Volume, "w", 2)];
    let p = run(&w, &Records::new(), &inv, false);
    assert_eq!(p.messages, vec![put(Kind::Volume, "w", 5)]);
    assert_eq!(
        p.faults,
        vec![Fault::HigherOnNode {
            kind: Kind::Volume,
            id: "v".into(),
            held: 9,
            wanted: 5
        }]
    );
    let p = run(&w, &Records::new(), &inv, true);
    assert_eq!(
        p.messages,
        vec![put(Kind::Volume, "v", 5), put(Kind::Volume, "w", 5)]
    );
    assert!(p.faults.is_empty());
    // In a rebase the same revision still sends nothing.
    let same = [held(Kind::Volume, "v", 5), held(Kind::Volume, "w", 5)];
    assert!(run(&w, &Records::new(), &same, true).messages.is_empty());
}

#[test]
fn not_wanted_with_a_record_is_a_remove_with_its_reason_and_revision() {
    let r = records(&[
        (Kind::Instance, "d", 8, Reason::Deleted),
        (Kind::Instance, "m", 9, Reason::Moved),
        (Kind::Instance, "o", 10, Reason::Operator),
        (Kind::Instance, "r", 11, Reason::Deleted),
    ]);
    let inv = [
        held(Kind::Instance, "d", 2),
        held(Kind::Instance, "m", 3),
        held(Kind::Instance, "o", 4),
        // Already removing: the node treats the repeat as a no-op, and it is still sent.
        removing(Kind::Instance, "r", 5),
    ];
    let p = run(&WantedSet::new(), &r, &inv, false);
    assert_eq!(
        p.messages,
        vec![
            remove(Kind::Instance, "d", 8, Reason::Deleted),
            remove(Kind::Instance, "m", 9, Reason::Moved),
            remove(Kind::Instance, "o", 10, Reason::Operator),
            remove(Kind::Instance, "r", 11, Reason::Deleted),
        ]
    );
    assert!(p.unclaimed.is_empty() && p.gone.is_empty());
}

#[test]
fn not_wanted_without_a_record_is_unknown_and_unclaimed_unless_it_is_being_removed() {
    let inv = [
        held(Kind::Instance, "x", 2),
        removing(Kind::Instance, "y", 3),
        held(Kind::Networks, "", 4),
    ];
    let p = run(&WantedSet::new(), &Records::new(), &inv, false);
    assert_eq!(
        p.messages,
        vec![
            unknown(Kind::Instance, "x"),
            unknown(Kind::Instance, "y"),
            unknown(Kind::Networks, "")
        ]
    );
    assert_eq!(
        p.unclaimed,
        vec![key(Kind::Instance, "x"), key(Kind::Networks, "")]
    );
}

#[test]
fn a_record_for_an_object_the_node_does_not_list_is_gone_and_sends_nothing() {
    let r = records(&[
        (Kind::Instance, "a", 8, Reason::Deleted),
        (Kind::Pool, "p", 9, Reason::Moved),
    ]);
    let inv = [held(Kind::Pool, "p", 1)];
    let p = run(&WantedSet::new(), &r, &inv, false);
    assert_eq!(p.gone, vec![key(Kind::Instance, "a")]);
    assert_eq!(p.messages, vec![remove(Kind::Pool, "p", 9, Reason::Moved)]);
    // A wanted object is not "gone" for a record that is still lying around.
    let w = wanted(&[(Kind::Instance, "a", 12)]);
    let p = run(&w, &r, &[], false);
    assert_eq!(p.gone, vec![key(Kind::Pool, "p")]);
    assert_eq!(p.messages, vec![put(Kind::Instance, "a", 12)]);
}

#[test]
fn wanted_beats_a_record() {
    let w = wanted(&[(Kind::Instance, "a", 12)]);
    let r = records(&[(Kind::Instance, "a", 8, Reason::Deleted)]);
    let p = run(&w, &r, &[held(Kind::Instance, "a", 12)], false);
    assert!(p.messages.is_empty() && p.gone.is_empty());
}

#[test]
fn a_kind_this_controller_does_not_know_sends_nothing_and_is_counted() {
    let inv = [
        Held {
            kind: 99,
            id: "x".into(),
            revision: 3,
            removing: false,
        },
        Held {
            kind: 0,
            id: "y".into(),
            revision: 3,
            removing: true,
        },
        held(Kind::Instance, "a", 1),
    ];
    let p = run(&WantedSet::new(), &Records::new(), &inv, false);
    assert_eq!(p.unknown_kinds, 2);
    assert_eq!(p.messages, vec![unknown(Kind::Instance, "a")]);
    assert_eq!(p.unclaimed, vec![key(Kind::Instance, "a")]);
}

#[test]
fn the_order_is_the_inventory_by_kind_and_id_then_what_the_node_lacks() {
    let w = wanted(&[
        (Kind::Image, "z", 1),
        (Kind::Instance, "b", 1),
        (Kind::Instance, "a", 1),
    ]);
    let inv = [held(Kind::Instance, "b", 0), held(Kind::Instance, "a", 0)];
    let p = run(&w, &Records::new(), &inv, false);
    assert_eq!(
        p.messages,
        vec![
            put(Kind::Instance, "a", 1),
            put(Kind::Instance, "b", 1),
            put(Kind::Image, "z", 1)
        ]
    );
}

fn refused(inv: &[Held]) -> InventoryError {
    // Whatever is wanted, a bad inventory plans nothing.
    let w = wanted(&[(Kind::Instance, "a", 1)]);
    plan(&w, &Records::new(), inv, false).unwrap_err()
}

#[test]
fn a_bad_inventory_is_refused() {
    assert_eq!(
        refused(&[held(Kind::Instance, "a", 1), held(Kind::Instance, "a", 2)]),
        InventoryError::Duplicate
    );
    assert_eq!(
        refused(&[held(Kind::Networks, "", 1), removing(Kind::Networks, "", 1)]),
        InventoryError::Duplicate
    );
    let dup_unknown = Held {
        kind: 99,
        id: "x".into(),
        revision: 1,
        removing: false,
    };
    assert_eq!(
        refused(&[dup_unknown.clone(), dup_unknown]),
        InventoryError::Duplicate
    );
    assert_eq!(
        refused(&[held(Kind::Instance, &"x".repeat(MAX_ID_BYTES + 1), 1)]),
        InventoryError::IdTooLong
    );
    assert_eq!(
        refused(&[held(Kind::Instance, "", 1)]),
        InventoryError::EmptyId
    );
    assert_eq!(
        refused(&[held(Kind::Networks, "n", 1)]),
        InventoryError::IdForSingleObject
    );
    assert_eq!(
        refused(&[held(Kind::ImageSettings, "n", 1)]),
        InventoryError::IdForSingleObject
    );
}

#[test]
fn the_edges_of_a_good_inventory_are_accepted() {
    let long = "x".repeat(MAX_ID_BYTES);
    let inv: Vec<Held> = (0..MAX_OBJECTS_PER_KIND)
        .map(|i| held(Kind::Volume, &format!("v{i}"), 1))
        .chain([held(Kind::Instance, &long, 1)])
        .chain([
            held(Kind::ImageSettings, "", 1),
            held(Kind::Networks, "", 1),
        ])
        .collect();
    let p = run(&WantedSet::new(), &Records::new(), &inv, false);
    assert_eq!(p.messages.len(), inv.len());
}

#[test]
fn more_than_the_bound_of_one_kind_is_refused() {
    let inv: Vec<Held> = (0..=MAX_OBJECTS_PER_KIND)
        .map(|i| held(Kind::Volume, &format!("v{i}"), 1))
        .collect();
    assert_eq!(refused(&inv), InventoryError::TooMany);
    // The bound is per kind, also for kinds this controller does not know.
    let inv: Vec<Held> = (0..=MAX_OBJECTS_PER_KIND)
        .map(|i| Held {
            kind: 99,
            id: format!("v{i}"),
            revision: 1,
            removing: false,
        })
        .collect();
    assert_eq!(refused(&inv), InventoryError::TooMany);
}

// ---- Outgoing ----

fn msg(d: &SyncDown) -> &Msg {
    d.msg.as_ref().unwrap()
}

fn recompute(w: &[(Kind, &str, u64)]) -> [u8; 16] {
    let mut d = [0; 16];
    for (k, id, r) in w {
        xor(&mut d, &leaf(*k, id, *r));
    }
    d
}

fn put_change(kind: Kind, id: &str, revision: u64) -> Change {
    Change::Put {
        kind,
        id: id.into(),
        revision,
        json: b"{}".to_vec(),
    }
}

fn remove_change(kind: Kind, id: &str, revision: u64) -> Change {
    Change::Remove {
        kind,
        id: id.into(),
        revision,
        reason: Reason::Deleted,
    }
}

#[test]
fn numbering_starts_with_start_at_one() {
    let mut o = Outgoing::new(8, 3);
    let s = o.begin(&[1], [(key(Kind::Instance, "a"), 3)]).unwrap();
    assert_eq!(s.seq, 1);
    assert!(matches!(msg(&s), Msg::Start(st) if st.epoch == [1]));
    let answer = o.answer(
        vec![put(Kind::Instance, "b", 4), unknown(Kind::Pool, "p")],
        9,
    );
    assert_eq!(
        answer.iter().map(|d| d.seq).collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
    assert!(matches!(msg(&answer[2]), Msg::Compared(c) if c.revision == 9));
    assert_eq!(
        o.enqueue(put_change(Kind::Instance, "a", 5)),
        Enqueued::Queued
    );
    assert_eq!(o.take_next().unwrap().seq, 5);
    assert_eq!(o.seq(), 5);
    assert!(o.take_next().is_none());
    // A new stream starts again, and drops the queue.
    o.enqueue(put_change(Kind::Instance, "a", 6));
    let s = o.begin(&[2], []).unwrap();
    assert_eq!((s.seq, o.pending(), o.digest()), (1, 0, [0; 16]));
}

#[test]
fn the_epoch_must_be_one_to_thirty_two_bytes() {
    let mut o = Outgoing::new(8, 3);
    assert_eq!(o.begin(&[], []).unwrap_err(), BadEpoch);
    assert_eq!(o.begin(&[7; 33], []).unwrap_err(), BadEpoch);
    assert!(o.begin(&[7; 32], []).is_ok());
}

#[test]
fn nothing_goes_out_before_the_answer() {
    let mut o = Outgoing::new(8, 3);
    o.begin(&[1], []).unwrap();
    o.enqueue(put_change(Kind::Instance, "a", 5));
    assert!(o.take_next().is_none());
    o.answer(vec![], 1);
    assert!(o.take_next().is_some());
}

#[test]
fn the_digest_follows_the_messages_sent() {
    let mut o = Outgoing::new(8, 3);
    o.begin(
        &[1],
        [(key(Kind::Instance, "a"), 3), (key(Kind::Pool, "p"), 4)],
    )
    .unwrap();
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 3), (Kind::Pool, "p", 4)])
    );
    // The comparison does not move it.
    o.answer(vec![put(Kind::Instance, "a", 3)], 4);
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 3), (Kind::Pool, "p", 4)])
    );
    // It moves when a message goes out, not when the change is queued.
    o.enqueue(put_change(Kind::Instance, "a", 6));
    o.enqueue(remove_change(Kind::Pool, "p", 7));
    o.enqueue(put_change(Kind::Volume, "v", 8));
    o.enqueue(remove_change(Kind::Image, "never", 9));
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 3), (Kind::Pool, "p", 4)])
    );
    o.take_next().unwrap();
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 6), (Kind::Pool, "p", 4)])
    );
    o.take_next().unwrap();
    assert_eq!(o.digest(), recompute(&[(Kind::Instance, "a", 6)]));
    o.take_next().unwrap();
    o.take_next().unwrap();
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 6), (Kind::Volume, "v", 8)])
    );
}

#[test]
fn the_queue_is_bounded_and_overflow_clears_it() {
    let mut o = Outgoing::new(2, 3);
    o.begin(&[1], []).unwrap();
    o.answer(vec![], 1);
    assert_eq!(o.enqueue(put_change(Kind::Pool, "a", 2)), Enqueued::Queued);
    assert_eq!(o.enqueue(put_change(Kind::Pool, "b", 3)), Enqueued::Queued);
    assert_eq!(o.pending(), 2);
    assert_eq!(
        o.enqueue(put_change(Kind::Pool, "c", 4)),
        Enqueued::CompareAgain
    );
    assert_eq!(o.pending(), 0);
    assert!(o.take_next().is_none());
}

#[test]
fn heartbeats_agree_differ_or_say_not_yet() {
    let mut o = Outgoing::new(8, 3);
    // No stream yet.
    assert_eq!(o.check(0, &[0; 16]), Verdict::NotYet);
    o.begin(&[1], [(key(Kind::Instance, "a"), 3)]).unwrap();
    let d = o.digest();
    // The comparison is not answered: no verdict, even at the same seq.
    assert_eq!(o.check(1, &d), Verdict::NotYet);
    o.answer(vec![], 3);
    assert_eq!(o.seq(), 2);
    assert_eq!(o.check(2, &d), Verdict::Agree);
    assert_eq!(o.check(2, &[0; 16]), Verdict::Differ);
    assert_eq!(o.check(2, &d[..8]), Verdict::Differ);
    assert_eq!(o.check(2, &[]), Verdict::NotYet, "no digest sent");
    // The node is behind, or ahead (a heartbeat of another stream): no verdict.
    o.enqueue(put_change(Kind::Instance, "a", 5));
    o.take_next().unwrap();
    assert_eq!(o.check(2, &d), Verdict::NotYet);
    assert_eq!(o.check(1, &d), Verdict::NotYet);
    assert_eq!(o.check(4, &d), Verdict::NotYet);
    let now = o.digest();
    assert_eq!(o.check(3, &now), Verdict::Agree);
    assert_eq!(o.check(3, &d), Verdict::Differ);
}

// ---- pruning ----

const GONE: Settled = Settled {
    never_held: false,
    reported_gone: true,
    absent_from_inventory: false,
};

#[test]
fn a_record_is_pruned_only_past_a_trusted_cursor_and_with_the_node_done() {
    assert!(may_prune(10, 10, true, GONE), "the cursor has reached it");
    assert!(may_prune(10, 11, true, GONE));
    assert!(
        !may_prune(10, 9, true, GONE),
        "the cursor has not passed it"
    );
    assert!(
        !may_prune(10, 99, false, GONE),
        "never from an untrusted cursor"
    );
    let nothing = Settled {
        never_held: false,
        reported_gone: false,
        absent_from_inventory: false,
    };
    assert!(
        !may_prune(10, 99, true, nothing),
        "the node may still hold it"
    );
    for s in [
        Settled {
            never_held: true,
            ..nothing
        },
        Settled {
            absent_from_inventory: true,
            ..nothing
        },
    ] {
        assert!(may_prune(10, 10, true, s));
        assert!(!may_prune(10, 10, false, s));
        assert!(!may_prune(10, 9, true, s));
    }
}

// ---- the node's side agrees ----

/// The messages of a plan are accepted by the real node, and bring it to what is wanted.
#[test]
fn the_node_accepts_what_a_plan_sends() {
    use torngat_agent::sync::{Action, SyncState};
    let mut node = SyncState::new();
    let mut o = Outgoing::new(8, 3);
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Pool, "p", 6)]);
    let start = o
        .begin(&[1], w.iter().map(|(k, v)| (k.clone(), v.revision)))
        .unwrap();
    let p = run(&w, &Records::new(), &[], false);
    let mut all = vec![start];
    all.extend(o.answer(p.messages, 6));
    for d in all {
        node.apply(d).unwrap();
    }
    assert!(node.compared());
    assert_eq!(node.digest(), o.digest());
    assert_eq!(node.seq(), o.seq());
    assert_eq!(o.check(node.seq(), &node.digest()), Verdict::Agree);
    o.enqueue(remove_change(Kind::Pool, "p", 7));
    let actions = node.apply(o.take_next().unwrap()).unwrap();
    assert!(matches!(actions.as_slice(), [Action::StartRemoval(Kind::Pool, id, _)] if id == "p"));
    assert_eq!(node.digest(), o.digest());
}

// ---- faults, stalls and spacing ----

#[test]
fn a_record_below_the_held_revision_is_a_fault_in_the_same_epoch_and_a_remove_in_a_rebase() {
    let r = records(&[(Kind::Instance, "a", 5, Reason::Deleted)]);
    let inv = [held(Kind::Instance, "a", 9)];
    let p = run(&WantedSet::new(), &r, &inv, false);
    assert!(p.messages.is_empty());
    assert!(p.gone.is_empty() && p.unclaimed.is_empty());
    assert_eq!(
        p.faults,
        vec![Fault::RecordBelowHeld {
            kind: Kind::Instance,
            id: "a".into(),
            held: 9,
            record: 5
        }]
    );
    let p = run(&WantedSet::new(), &r, &inv, true);
    assert_eq!(
        p.messages,
        vec![remove(Kind::Instance, "a", 5, Reason::Deleted)]
    );
    assert!(p.faults.is_empty());
    // Already removing: the node treats the repeat as a no-op, so it is sent.
    let inv = [removing(Kind::Instance, "a", 9)];
    let p = run(&WantedSet::new(), &r, &inv, false);
    assert_eq!(
        p.messages,
        vec![remove(Kind::Instance, "a", 5, Reason::Deleted)]
    );
    assert!(p.faults.is_empty());
    // The same revision is not below.
    let inv = [held(Kind::Instance, "a", 5)];
    assert_eq!(run(&WantedSet::new(), &r, &inv, false).messages.len(), 1);
}

fn answered(limit: u32) -> Outgoing {
    let mut o = Outgoing::new(8, limit);
    o.begin(&[1], []).unwrap();
    o.answer(vec![], 1);
    for i in 0..3 {
        o.enqueue(put_change(Kind::Pool, &format!("p{i}"), 2 + i));
        o.take_next().unwrap();
    }
    assert_eq!(o.seq(), 5);
    o
}

#[test]
fn a_node_that_stays_behind_is_stalled_after_the_limit() {
    let mut o = answered(3);
    let d = [0; 16];
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    assert_eq!(o.check(3, &d), Verdict::Stalled);
    // The count starts again afterwards.
    assert_eq!(o.check(3, &d), Verdict::NotYet);
}

#[test]
fn a_node_that_advances_or_has_work_queued_or_is_ahead_is_never_stalled() {
    let d = [0; 16];
    let mut o = answered(3);
    for seq in [2, 3, 3, 4, 4, 3, 3, 2, 2, 4, 4] {
        assert_eq!(o.check(seq, &d), Verdict::NotYet, "at {seq}");
    }
    // Queued work: the node is behind for a good reason.
    let mut o = answered(3);
    o.enqueue(put_change(Kind::Pool, "q", 9));
    for _ in 0..10 {
        assert_eq!(o.check(3, &d), Verdict::NotYet);
    }
    // Ahead does not count and does not reset.
    let mut o = answered(3);
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    assert_eq!(o.check(9, &d), Verdict::NotYet);
    assert_eq!(o.check(3, &d), Verdict::Stalled);
    // A caught-up heartbeat resets the count.
    let mut o = answered(3);
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    let now = o.digest();
    assert_eq!(o.check(5, &now), Verdict::Agree);
    assert_eq!(o.check(3, &d), Verdict::NotYet);
    // Before the answer nothing is judged.
    let mut o = Outgoing::new(8, 1);
    o.begin(&[1], []).unwrap();
    assert_eq!(o.check(0, &d), Verdict::NotYet);
}

#[test]
fn comparisons_ordered_by_the_controller_are_spaced_and_reset_on_agreement() {
    let s = Duration::from_secs;
    let mut c = CompareSpacing::new();
    let mut at = s(100);
    assert!(c.allow(at), "the first is allowed at once");
    assert!(!c.allow(at));
    // The wait doubles from 5 s up to 10 minutes and stays there.
    for wait in [5, 10, 20, 40, 80, 160, 320, 600, 600, 600] {
        assert!(!c.allow(at + s(wait) - s(1)), "too early for {wait} s");
        at += s(wait);
        assert!(c.allow(at), "allowed after {wait} s");
    }
    c.agreed();
    assert!(c.allow(at + s(1)), "reset: at once");
    assert!(!c.allow(at + s(5)));
    assert!(c.allow(at + s(6)), "and the wait starts from 5 s again");
    assert!(!c.allow(at + s(15)));
    assert!(c.allow(at + s(16)));
}
