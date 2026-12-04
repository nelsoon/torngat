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
    plan(w, r, inv, &Declared::all_kinds(rebase)).unwrap()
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
    // In a rebase every difference is a Put, removing or not.
    let p = run(&w, &Records::new(), &inv, true);
    assert_eq!(
        p.messages,
        vec![
            put(Kind::Instance, "higher", 5),
            put(Kind::Instance, "lower", 5),
            put(Kind::Instance, "same", 5),
        ]
    );
    assert!(p.faults.is_empty());
    // In the same history a removing object held above the wanted revision is a fault, not a Put
    // the node would refuse.
    let p = run(&w, &Records::new(), &inv, false);
    assert_eq!(
        p.messages,
        vec![
            put(Kind::Instance, "lower", 5),
            put(Kind::Instance, "same", 5)
        ]
    );
    assert_eq!(
        p.faults,
        vec![Fault::HigherOnNode {
            kind: Kind::Instance,
            id: "higher".into(),
            held: 9,
            wanted: 5
        }]
    );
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
    // In a rebase the same revision is sent again too: the two histories may differ.
    let same = [held(Kind::Volume, "v", 5), held(Kind::Volume, "w", 5)];
    assert_eq!(
        run(&w, &Records::new(), &same, true).messages,
        vec![put(Kind::Volume, "v", 5), put(Kind::Volume, "w", 5)]
    );
    // Not in the same history.
    assert!(run(&w, &Records::new(), &same, false).messages.is_empty());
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
    assert_eq!(p.gone, vec![(key(Kind::Instance, "a"), 8)]);
    assert_eq!(p.messages, vec![remove(Kind::Pool, "p", 9, Reason::Moved)]);
    // A wanted object is not "gone" for a record that is still lying around.
    let w = wanted(&[(Kind::Instance, "a", 12)]);
    let p = run(&w, &r, &[], false);
    assert_eq!(p.gone, vec![(key(Kind::Pool, "p"), 9)]);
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
    plan(&w, &Records::new(), inv, &Declared::all_kinds(false)).unwrap_err()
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

fn begin(
    o: &mut Outgoing,
    history: &[u8],
    items: impl IntoIterator<Item = (ObjectKey, u64)>,
) -> Result<SyncDown, BadStart> {
    let w: WantedSet = items
        .into_iter()
        .map(|(k, revision)| {
            (
                k,
                Wanted {
                    revision,
                    json: Vec::new(),
                },
            )
        })
        .collect();
    let stream = history.first().copied().map_or(1, u64::from);
    o.begin(history, stream, &w, &Declared::all_kinds(false))
}

/// The next queued message, the stream not being broken.
fn tn(o: &mut Outgoing) -> Option<SyncDown> {
    o.take_next().unwrap()
}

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
    let mut o = Outgoing::new(8, 1 << 20, 3);
    let s = begin(&mut o, &[1], [(key(Kind::Instance, "a"), 3)]).unwrap();
    assert_eq!(s.seq, 1);
    assert!(matches!(msg(&s), Msg::Start(st) if st.history == [1]));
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
    assert_eq!(tn(&mut o).unwrap().seq, 5);
    assert_eq!(o.seq(), 5);
    assert!(tn(&mut o).is_none());
    // A new stream starts again, and drops the queue.
    o.enqueue(put_change(Kind::Instance, "a", 6));
    let s = begin(&mut o, &[2], []).unwrap();
    assert_eq!((s.seq, o.pending(), o.digest()), (1, 0, [0; 16]));
}

#[test]
fn the_history_must_be_one_to_thirty_two_bytes() {
    let mut o = Outgoing::new(8, 1 << 20, 3);
    assert_eq!(begin(&mut o, &[], []).unwrap_err(), BadStart::History);
    assert_eq!(begin(&mut o, &[7; 33], []).unwrap_err(), BadStart::History);
    assert!(begin(&mut o, &[7; 32], []).is_ok());
}

#[test]
fn nothing_goes_out_before_the_answer() {
    let mut o = Outgoing::new(8, 1 << 20, 3);
    begin(&mut o, &[1], []).unwrap();
    o.enqueue(put_change(Kind::Instance, "a", 5));
    assert!(tn(&mut o).is_none());
    o.answer(vec![], 1);
    assert!(tn(&mut o).is_some());
}

#[test]
fn the_digest_follows_the_messages_sent() {
    let mut o = Outgoing::new(8, 1 << 20, 3);
    begin(
        &mut o,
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
    tn(&mut o).unwrap();
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 6), (Kind::Pool, "p", 4)])
    );
    tn(&mut o).unwrap();
    assert_eq!(o.digest(), recompute(&[(Kind::Instance, "a", 6)]));
    tn(&mut o).unwrap();
    tn(&mut o).unwrap();
    assert_eq!(
        o.digest(),
        recompute(&[(Kind::Instance, "a", 6), (Kind::Volume, "v", 8)])
    );
}

#[test]
fn the_byte_bound_is_at_least_one_largest_change() {
    let mut o = Outgoing::new(8, 10, 3);
    begin(&mut o, &[1], []).unwrap();
    o.answer(vec![], 1);
    let big = Change::Put {
        kind: Kind::Image,
        id: "x".repeat(MAX_ID_BYTES),
        revision: 2,
        json: vec![0; MAX_OBJECT_BYTES],
    };
    assert_eq!(big.size(), MIN_PENDING_BYTES);
    assert_eq!(o.enqueue(big), Enqueued::Queued);
    assert!(o.take_next().is_ok());
}

#[test]
fn the_queue_is_bounded_and_overflow_clears_it() {
    let mut o = Outgoing::new(2, 1 << 20, 3);
    begin(&mut o, &[1], []).unwrap();
    o.answer(vec![], 1);
    assert_eq!(o.enqueue(put_change(Kind::Pool, "a", 2)), Enqueued::Queued);
    assert_eq!(o.enqueue(put_change(Kind::Pool, "b", 3)), Enqueued::Queued);
    assert_eq!(o.pending(), 2);
    assert_eq!(
        o.enqueue(put_change(Kind::Pool, "c", 4)),
        Enqueued::CompareAgain
    );
    assert_eq!(o.pending(), 0);
    assert_eq!(o.take_next().unwrap_err(), Broken);
}

#[test]
fn heartbeats_agree_differ_or_say_not_yet() {
    let mut o = Outgoing::new(8, 1 << 20, 3);
    // No stream yet.
    assert_eq!(o.check(1, 0, &[0; 16]), Verdict::NotYet);
    begin(&mut o, &[1], [(key(Kind::Instance, "a"), 3)]).unwrap();
    let d = o.digest();
    // The comparison is not answered: no verdict, even at the same seq.
    assert_eq!(o.check(1, 1, &d), Verdict::NotYet);
    o.answer(vec![], 3);
    assert_eq!(o.seq(), 2);
    assert_eq!(o.check(1, 2, &d), Verdict::Agree);
    assert_eq!(o.check(1, 2, &[0; 16]), Verdict::Differ);
    assert_eq!(o.check(1, 2, &d[..8]), Verdict::Differ);
    assert_eq!(o.check(1, 2, &[]), Verdict::NotYet, "no digest sent");
    // The node is behind, or ahead (a heartbeat of another stream): no verdict.
    o.enqueue(put_change(Kind::Instance, "a", 5));
    tn(&mut o).unwrap();
    assert_eq!(o.check(1, 2, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 1, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 4, &d), Verdict::NotYet);
    let now = o.digest();
    assert_eq!(o.check(1, 3, &now), Verdict::Agree);
    assert_eq!(o.check(1, 3, &d), Verdict::Differ);
}

// ---- pruning ----

const GONE: Settled = Settled {
    never_held: false,
    reported_gone: Some(12),
    absent_from_inventory: None,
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
        reported_gone: None,
        absent_from_inventory: None,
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
            absent_from_inventory: Some(10),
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
    let mut o = Outgoing::new(8, 1 << 20, 3);
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Pool, "p", 6)]);
    let start = o.begin(&[1], 1, &w, &Declared::all_kinds(false)).unwrap();
    let p = run(&w, &Records::new(), &[], false);
    let mut all = vec![start];
    all.extend(o.answer(p.messages, 6));
    for d in all {
        node.apply(d).unwrap();
    }
    assert!(node.compared());
    assert_eq!(node.digest(), o.digest());
    assert_eq!(node.seq(), o.seq());
    assert_eq!(o.check(1, node.seq(), &node.digest()), Verdict::Agree);
    o.enqueue(remove_change(Kind::Pool, "p", 7));
    let actions = node.apply(tn(&mut o).unwrap()).unwrap();
    assert!(matches!(actions.as_slice(), [Action::StartRemoval(Kind::Pool, id, _)] if id == "p"));
    assert_eq!(node.digest(), o.digest());
}

/// An object the node holds that the controller refuses to send (here too large) stays on the
/// node and in its digest: the stream counts it too, so the digests agree (no "compare again"
/// loop), and they still agree after a later `Put` and `Remove` of it.
#[test]
fn what_the_node_holds_and_is_refused_counts_in_both_digests() {
    use torngat_agent::sync::SyncState;
    let mut node = SyncState::new();
    // The node got `a` small, earlier.
    let mut first = Outgoing::new(8, 1 << 20, 3);
    let w = wanted(&[(Kind::Instance, "a", 3)]);
    let start = first
        .begin(&[1], 1, &w, &Declared::all_kinds(false))
        .unwrap();
    let p = run(&w, &Records::new(), &[], false);
    for d in std::iter::once(start).chain(first.answer(p.messages, 3)) {
        node.apply(d).unwrap();
    }
    // Now `a` is too large to send.
    let mut w = WantedSet::new();
    w.insert(
        key(Kind::Instance, "a"),
        Wanted {
            revision: 5,
            json: vec![b' '; MAX_OBJECT_BYTES + 1],
        },
    );
    node.begin_stream();
    let mut o = Outgoing::new(8, 1 << 20, 3);
    let start = o.begin(&[1], 2, &w, &Declared::all_kinds(false)).unwrap();
    let p = run(&w, &Records::new(), &[held(Kind::Instance, "a", 3)], false);
    assert!(p.messages.is_empty());
    assert_eq!(p.refused_held, vec![(key(Kind::Instance, "a"), 3)]);
    for (k, rev) in &p.refused_held {
        o.hold(k.0, &k.1, *rev);
    }
    for d in std::iter::once(start).chain(o.answer(p.messages, 6)) {
        node.apply(d).unwrap();
    }
    assert_eq!(node.digest(), o.digest());
    assert_eq!(o.check(2, node.seq(), &node.digest()), Verdict::Agree);
    o.enqueue(put_change(Kind::Instance, "a", 7));
    node.apply(tn(&mut o).unwrap()).unwrap();
    assert_eq!(node.digest(), o.digest());
    o.enqueue(remove_change(Kind::Instance, "a", 8));
    node.apply(tn(&mut o).unwrap()).unwrap();
    assert_eq!(node.digest(), o.digest());
    // One the node is removing is not in its digest: not held.
    let p = run(
        &w,
        &Records::new(),
        &[removing(Kind::Instance, "a", 3)],
        false,
    );
    assert!(p.refused_held.is_empty());
}

// ---- faults, stalls and spacing ----

#[test]
fn a_record_below_the_held_revision_is_a_fault_in_the_same_history_and_a_remove_in_a_rebase() {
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
    let mut o = Outgoing::new(8, 1 << 20, limit);
    begin(&mut o, &[1], []).unwrap();
    o.answer(vec![], 1);
    for i in 0..3 {
        o.enqueue(put_change(Kind::Pool, &format!("p{i}"), 2 + i));
        tn(&mut o).unwrap();
    }
    assert_eq!(o.seq(), 5);
    o
}

#[test]
fn a_node_that_stays_behind_is_stalled_after_the_limit() {
    let mut o = answered(3);
    let d = [0; 16];
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 3, &d), Verdict::Stalled);
    // The count starts again afterwards.
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
}

#[test]
fn a_node_that_advances_or_has_work_queued_or_is_ahead_is_never_stalled() {
    let d = [0; 16];
    let mut o = answered(3);
    for seq in [2, 3, 3, 4, 4, 3, 3, 2, 2, 4, 4] {
        assert_eq!(o.check(1, seq, &d), Verdict::NotYet, "at {seq}");
    }
    // Queued work: the node is behind for a good reason.
    let mut o = answered(3);
    o.enqueue(put_change(Kind::Pool, "q", 9));
    for _ in 0..10 {
        assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    }
    // Ahead does not count and does not reset.
    let mut o = answered(3);
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 9, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 3, &d), Verdict::Stalled);
    // A caught-up heartbeat resets the count.
    let mut o = answered(3);
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    let now = o.digest();
    assert_eq!(o.check(1, 5, &now), Verdict::Agree);
    assert_eq!(o.check(1, 3, &d), Verdict::NotYet);
    // Before the answer nothing is judged.
    let mut o = Outgoing::new(8, 1 << 20, 1);
    begin(&mut o, &[1], []).unwrap();
    assert_eq!(o.check(1, 0, &d), Verdict::NotYet);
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

#[test]
fn evidence_counts_only_for_the_record_it_was_made_for() {
    let none = Settled {
        never_held: false,
        reported_gone: None,
        absent_from_inventory: None,
    };
    // A report accepted below the record's revision, or an absence for another record: no.
    assert!(!may_prune(
        40,
        99,
        true,
        Settled {
            reported_gone: Some(39),
            ..none
        }
    ));
    assert!(may_prune(
        40,
        99,
        true,
        Settled {
            reported_gone: Some(40),
            ..none
        }
    ));
    for absent in [20, 39, 41] {
        assert!(!may_prune(
            40,
            99,
            true,
            Settled {
                absent_from_inventory: Some(absent),
                ..none
            }
        ));
    }
    assert!(may_prune(
        40,
        99,
        true,
        Settled {
            absent_from_inventory: Some(40),
            ..none
        }
    ));
}

/// Moved away at 20 and reported gone (accepted at 25), moved back at 30, deleted at 40: the old
/// report must not prune the record of 40, whose removal the node has not done.
#[test]
fn an_old_report_does_not_prune_a_later_record() {
    let old_report = Settled {
        never_held: false,
        reported_gone: Some(25),
        absent_from_inventory: None,
    };
    assert!(may_prune(20, 99, true, old_report), "it was good for 20");
    assert!(!may_prune(40, 99, true, old_report), "but not for 40");
}

// ---- what the node declared, and what it can take ----

fn first_page(history: &[u8], kinds: &[i32]) -> SyncUp {
    SyncUp {
        api_version: "v".into(),
        held: Vec::new(),
        last: true,
        history: history.to_vec(),
        kinds: kinds.to_vec(),
    }
}

#[test]
fn the_rebase_and_the_kinds_come_from_the_first_page() {
    let cur = b"cur".as_slice();
    let k = [Kind::Instance as i32, 99];
    for (history, rebase) in [
        (b"".as_slice(), false),
        (cur, false),
        (b"old".as_slice(), true),
    ] {
        let d = Declared::from_first_page(&first_page(history, &k), cur);
        assert_eq!(d.rebase, rebase, "{history:?}");
        assert_eq!(d.kinds, BTreeSet::from([Kind::Instance]), "unknown dropped");
    }
}

fn declared(kinds: &[Kind]) -> Declared {
    Declared {
        rebase: false,
        kinds: kinds.iter().copied().collect(),
    }
}

#[test]
fn kinds_the_node_did_not_declare_are_left_out_of_the_plan_and_the_digest() {
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Pool, "p", 6)]);
    let r = records(&[(Kind::Pool, "q", 7, Reason::Deleted)]);
    let d = declared(&[Kind::Instance]);
    let p = plan(&w, &r, &[], &d).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "a", 5)]);
    assert_eq!(p.undeclared, 2, "an object and a record");
    assert!(p.gone.is_empty());
    // An entry of an undeclared kind in the inventory is not decided on; it is counted.
    let p = plan(&w, &r, &[held(Kind::Pool, "p", 1)], &d).unwrap();
    assert_eq!(p.unknown_kinds, 1);
    assert_eq!(p.messages, vec![put(Kind::Instance, "a", 5)]);
    // The digest is that of the declared kinds only, and changes of the others are ignored.
    let mut o = Outgoing::new(8, 1 << 20, 3);
    o.begin(b"e", 1, &w, &d).unwrap();
    assert_eq!(o.digest(), recompute(&[(Kind::Instance, "a", 5)]));
    o.answer(vec![], 9);
    assert_eq!(o.enqueue(put_change(Kind::Pool, "p", 8)), Enqueued::Ignored);
    assert_eq!(o.pending(), 0);
}

fn faults_of(w: &WantedSet, r: &Records) -> Vec<(Kind, String, Undeliverable)> {
    plan(w, r, &[], &Declared::all_kinds(false))
        .unwrap()
        .faults
        .into_iter()
        .map(|f| match f {
            Fault::Undeliverable { kind, id, why } => (kind, id, why),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn what_the_node_would_refuse_is_not_sent_and_not_in_the_digest() {
    let mut w = wanted(&[
        (Kind::Instance, "ok", 5),
        (Kind::Instance, "max", u64::MAX),
        (Kind::Networks, "n", 5),
        (Kind::Pool, "", 5),
    ]);
    w.insert(
        key(Kind::Volume, &"x".repeat(MAX_ID_BYTES + 1)),
        Wanted {
            revision: 5,
            json: Vec::new(),
        },
    );
    w.insert(
        key(Kind::Image, "big"),
        Wanted {
            revision: 5,
            json: vec![0; MAX_OBJECT_BYTES + 1],
        },
    );
    let r = records(&[
        (Kind::Instance, "noreason", 8, Reason::Unspecified),
        (Kind::Instance, "fine", 8, Reason::Deleted),
    ]);
    let mut f = faults_of(&w, &r);
    f.sort_by_key(|(k, id, _)| (*k as i32, id.clone()));
    assert_eq!(
        f,
        vec![
            (
                Kind::Instance,
                "max".into(),
                Undeliverable::RevisionOutOfRange
            ),
            (
                Kind::Instance,
                "noreason".into(),
                Undeliverable::UnspecifiedReason
            ),
            (Kind::Pool, "".into(), Undeliverable::EmptyId),
            (
                Kind::Volume,
                "x".repeat(MAX_ID_BYTES + 1),
                Undeliverable::IdTooLong
            ),
            (Kind::Image, "big".into(), Undeliverable::TooLarge),
            (Kind::Networks, "n".into(), Undeliverable::IdForSingleObject),
        ]
    );
    let p = plan(&w, &r, &[], &Declared::all_kinds(false)).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "ok", 5)]);
    assert_eq!(p.gone, vec![(key(Kind::Instance, "fine"), 8)]);
    let mut o = Outgoing::new(8, 1 << 20, 3);
    o.begin(b"e", 1, &w, &Declared::all_kinds(false)).unwrap();
    assert_eq!(o.digest(), recompute(&[(Kind::Instance, "ok", 5)]));
    // A refused object the node holds is left alone: not even `Unknown`.
    let inv = [
        held(Kind::Instance, "max", 3),
        held(Kind::Instance, "noreason", 2),
    ];
    let p = plan(&w, &r, &inv, &Declared::all_kinds(false)).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "ok", 5)]);
    assert!(p.unclaimed.is_empty());
}

#[test]
fn a_record_at_the_largest_revision_is_out_of_range() {
    let r = records(&[(Kind::Instance, "max", u64::MAX, Reason::Deleted)]);
    assert_eq!(
        faults_of(&WantedSet::new(), &r),
        vec![(
            Kind::Instance,
            "max".into(),
            Undeliverable::RevisionOutOfRange
        )]
    );
}

#[test]
fn a_bad_record_does_not_hide_a_wanted_object() {
    let w = wanted(&[(Kind::Instance, "a", 5)]);
    let r = records(&[(Kind::Instance, "a", 4, Reason::Unspecified)]);
    for inv in [vec![held(Kind::Instance, "a", 3)], vec![]] {
        let p = run(&w, &r, &inv, false);
        assert_eq!(p.messages, vec![put(Kind::Instance, "a", 5)]);
        assert_eq!(
            p.faults,
            vec![Fault::Undeliverable {
                kind: Kind::Instance,
                id: "a".into(),
                why: Undeliverable::UnspecifiedReason
            }]
        );
    }
}

#[test]
fn over_the_count_or_the_total_the_highest_keys_are_refused() {
    let mut w = WantedSet::new();
    for i in 0..MAX_OBJECTS_PER_KIND + 3 {
        w.insert(
            key(Kind::Volume, &format!("v{i:06}")),
            Wanted {
                revision: 1,
                json: Vec::new(),
            },
        );
    }
    let f = faults_of(&w, &Records::new());
    let ids: Vec<&str> = f.iter().map(|(_, id, _)| id.as_str()).collect();
    assert_eq!(ids, ["v020000", "v020001", "v020002"]);
    assert!(
        f.iter()
            .all(|(_, _, why)| *why == Undeliverable::TooManyOfKind)
    );
    // The total: objects of 1 MiB until the bound.
    let mut w = WantedSet::new();
    let fit = MAX_TOTAL_BYTES / MAX_OBJECT_BYTES;
    for i in 0..fit + 2 {
        w.insert(
            key(Kind::Image, &format!("i{i:04}")),
            Wanted {
                revision: 1,
                json: vec![0; MAX_OBJECT_BYTES],
            },
        );
    }
    let f = faults_of(&w, &Records::new());
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].1, format!("i{fit:04}"));
    assert!(
        f.iter()
            .all(|(_, _, why)| *why == Undeliverable::TooMuchData)
    );
}

#[test]
fn an_inventory_over_the_total_bound_is_refused() {
    // 1,000 entries of unknown kinds are accepted, 1,001 are not.
    let unknown_entries = |n: usize| -> Vec<Held> {
        (0..n)
            .map(|i| Held {
                kind: 99,
                id: i.to_string(),
                revision: 1,
                removing: false,
            })
            .collect()
    };
    let ok = plan(
        &WantedSet::new(),
        &Records::new(),
        &unknown_entries(MAX_UNKNOWN_ENTRIES),
        &Declared::all_kinds(false),
    )
    .unwrap();
    assert_eq!(ok.unknown_kinds, MAX_UNKNOWN_ENTRIES as u64);
    assert_eq!(
        refused(&unknown_entries(MAX_UNKNOWN_ENTRIES + 1)),
        InventoryError::TooMany
    );
    // Entries of known kinds that make up more than the sum of the bounds.
    let too_many: Vec<Held> =
        (0..KNOWN_KINDS.len() * MAX_OBJECTS_PER_KIND + MAX_UNKNOWN_ENTRIES + 1)
            .map(|i| held(Kind::Volume, &i.to_string(), 1))
            .collect();
    assert_eq!(refused(&too_many), InventoryError::TooMany);
}

// ---- streams, trust and a broken stream ----

fn compared_stream(stream: u64) -> Outgoing {
    let mut o = Outgoing::new(4, 1 << 20, 3);
    o.begin(b"e", stream, &WantedSet::new(), &Declared::all_kinds(false))
        .unwrap();
    o.answer(vec![unknown(Kind::Pool, "p")], 9);
    o
}

#[test]
fn a_stream_starts_with_its_number_and_never_0() {
    let mut o = Outgoing::new(4, 1 << 20, 3);
    let none = WantedSet::new();
    let all = Declared::all_kinds(false);
    assert_eq!(o.begin(b"e", 0, &none, &all).unwrap_err(), BadStart::Stream);
    let s = o.begin(b"e", 77, &none, &all).unwrap();
    assert!(matches!(msg(&s), Msg::Start(st) if st.stream == 77 && st.history == b"e"));
    assert_eq!(o.stream(), 77);
}

#[test]
fn a_heartbeat_of_another_stream_says_nothing_and_counts_for_nothing() {
    let mut o = compared_stream(5);
    // seq: Start 1, Unknown 2, Compared 3.
    let d = o.digest();
    for stream in [0, 4, 6] {
        assert_eq!(o.check(stream, 3, &d), Verdict::NotYet);
        assert_eq!(o.check(stream, 3, &[9; 16]), Verdict::NotYet);
    }
    assert_eq!(o.check(5, 3, &d), Verdict::Agree);
    // And they do not count towards a stall: two of this stream, many of another, one more.
    assert_eq!(o.check(5, 1, &d), Verdict::NotYet);
    for _ in 0..10 {
        assert_eq!(o.check(4, 1, &d), Verdict::NotYet);
    }
    assert_eq!(o.check(5, 1, &d), Verdict::NotYet);
    assert_eq!(o.check(5, 1, &d), Verdict::Stalled);
}

#[test]
fn the_cursor_is_trusted_only_for_this_stream_at_or_past_compared() {
    let mut o = Outgoing::new(4, 1 << 20, 3);
    assert!(!o.cursor_trusted(0, 0));
    o.begin(b"e", 5, &WantedSet::new(), &Declared::all_kinds(false))
        .unwrap();
    assert!(!o.cursor_trusted(5, 99), "no Compared yet");
    o.answer(vec![unknown(Kind::Pool, "p")], 9);
    // Compared is seq 3.
    assert!(!o.cursor_trusted(5, 2));
    assert!(o.cursor_trusted(5, 3));
    assert!(o.cursor_trusted(5, 8));
    assert!(!o.cursor_trusted(4, 8), "another stream");
    assert!(!o.cursor_trusted(0, 8));
}

#[test]
fn an_overflow_breaks_the_stream_until_the_next_begin() {
    let mut o = compared_stream(5);
    for i in 0..4 {
        assert_eq!(
            o.enqueue(put_change(Kind::Pool, &format!("p{i}"), 10 + i)),
            Enqueued::Queued
        );
    }
    assert_eq!(
        o.enqueue(put_change(Kind::Pool, "x", 20)),
        Enqueued::CompareAgain
    );
    assert!(o.is_broken());
    assert_eq!(o.pending(), 0);
    assert_eq!(o.enqueue(put_change(Kind::Pool, "y", 21)), Enqueued::Broken);
    assert_eq!(o.take_next().unwrap_err(), Broken);
    let d = o.digest();
    assert_eq!(o.check(5, o.seq(), &d), Verdict::NotYet);
    assert_eq!(o.check(5, o.seq() - 1, &d), Verdict::NotYet);
    // The next stream is whole again.
    o.begin(b"e", 6, &WantedSet::new(), &Declared::all_kinds(false))
        .unwrap();
    o.answer(vec![], 1);
    assert!(!o.is_broken());
    assert_eq!(o.enqueue(put_change(Kind::Pool, "z", 22)), Enqueued::Queued);
    assert!(o.take_next().unwrap().is_some());
}

#[test]
fn the_queue_has_a_byte_bound_too() {
    let mut o = Outgoing::new(100, MIN_PENDING_BYTES, 3);
    o.begin(b"e", 1, &WantedSet::new(), &Declared::all_kinds(false))
        .unwrap();
    o.answer(vec![], 1);
    // Each change is 60% of the bound: one fits, two do not.
    const SIX_TENTHS: usize = MIN_PENDING_BYTES * 6 / 10;
    let big = |id: &str, n: usize| Change::Put {
        kind: Kind::Pool,
        id: id.into(),
        revision: 2,
        json: vec![0; n],
    };
    assert_eq!(o.enqueue(big("a", SIX_TENTHS)), Enqueued::Queued);
    assert_eq!(o.enqueue(big("b", SIX_TENTHS)), Enqueued::CompareAgain);
    assert!(o.is_broken());
    // Taking messages out frees the bytes.
    let mut o = Outgoing::new(100, MIN_PENDING_BYTES, 3);
    o.begin(b"e", 1, &WantedSet::new(), &Declared::all_kinds(false))
        .unwrap();
    o.answer(vec![], 1);
    for _ in 0..5 {
        assert_eq!(o.enqueue(big("a", SIX_TENTHS)), Enqueued::Queued);
        assert!(o.take_next().unwrap().is_some());
    }
}

#[test]
fn a_change_the_node_would_refuse_is_not_queued() {
    let mut o = compared_stream(5);
    assert_eq!(
        o.enqueue(put_change(Kind::Pool, &"x".repeat(MAX_ID_BYTES + 1), 10)),
        Enqueued::Undeliverable(Undeliverable::IdTooLong)
    );
    assert_eq!(
        o.enqueue(put_change(Kind::Pool, "a", u64::MAX)),
        Enqueued::Undeliverable(Undeliverable::RevisionOutOfRange)
    );
    assert_eq!(
        o.enqueue(Change::Remove {
            kind: Kind::Pool,
            id: "a".into(),
            revision: 10,
            reason: Reason::Unspecified
        }),
        Enqueued::Undeliverable(Undeliverable::UnspecifiedReason)
    );
    assert_eq!(o.pending(), 0);
    assert!(!o.is_broken());
}
