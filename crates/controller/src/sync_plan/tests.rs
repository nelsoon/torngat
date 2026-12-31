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
    }
}

fn put(kind: Kind, id: &str, revision: u64) -> Change {
    Change::Put {
        kind,
        id: id.into(),
        revision,
        json: format!("{id}@{revision}").into_bytes().into(),
    }
}

fn remove(kind: Kind, id: &str, revision: u64) -> Change {
    Change::Remove {
        kind,
        id: id.into(),
        revision,
    }
}

type WantedSet = BTreeMap<ObjectKey, Wanted<Vec<u8>>>;

/// The revision of the comparisons of these tests (the `Compared` revision).
const AT: u64 = 100;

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

fn run(w: &WantedSet, inv: &[Held], rebase: bool) -> Plan {
    plan(w, inv, &Declared::all_kinds(rebase), AT).unwrap()
}

/// The node's suspensions (#552) are the first message, though their kind is the last of the wanted
/// map's order: new to the node, older there, or sent again in a rebase; and before a `Remove`.
#[test]
fn the_suspensions_are_the_first_message_of_a_comparison() {
    let w = wanted(&[
        (Kind::Instance, "a", 5),
        (Kind::Roles, "", 6),
        (Kind::Holds, "", 7),
    ]);
    assert_eq!(w.keys().next_back(), Some(&key(Kind::Holds, "")));
    let gone = held(Kind::Instance, "gone", 1);
    let older = held(Kind::Holds, "", 3);
    let same = held(Kind::Holds, "", 7);
    for (inventory, rebase) in [
        (vec![], false),
        (vec![gone.clone()], false),
        (vec![gone.clone(), older], false),
        (vec![gone.clone(), same.clone()], true),
    ] {
        let p = run(&w, &inventory, rebase);
        assert_eq!(p.messages[0], put(Kind::Holds, "", 7), "{inventory:?}");
        assert_eq!(p.messages.len(), 3 + usize::from(!inventory.is_empty()));
    }
    let p = run(&w, &[gone, same], false);
    assert!(p.messages.iter().all(|m| m.key().0 != Kind::Holds));
}

#[test]
fn a_node_with_nothing_gets_everything_wanted() {
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Networks, "", 7)]);
    let p = run(&w, &[], false);
    assert_eq!(
        p.messages,
        vec![put(Kind::Instance, "a", 5), put(Kind::Networks, "", 7)]
    );
    assert!(p.faults.is_empty());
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
    let p = run(&w, &inv, false);
    assert_eq!(
        p.messages,
        vec![
            put(Kind::Instance, "old", 5),
            put(Kind::Instance, "missing", 5)
        ]
    );
}

#[test]
fn a_higher_revision_on_the_node_is_a_put_in_a_rebase_and_a_fault_otherwise() {
    let w = wanted(&[(Kind::Volume, "v", 5), (Kind::Volume, "w", 5)]);
    let inv = [held(Kind::Volume, "v", 9), held(Kind::Volume, "w", 2)];
    let p = run(&w, &inv, false);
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
    let p = run(&w, &inv, true);
    assert_eq!(
        p.messages,
        vec![put(Kind::Volume, "v", 5), put(Kind::Volume, "w", 5)]
    );
    assert!(p.faults.is_empty());
    // In a rebase the same revision is sent again too: the two histories may differ.
    let same = [held(Kind::Volume, "v", 5), held(Kind::Volume, "w", 5)];
    assert_eq!(
        run(&w, &same, true).messages,
        vec![put(Kind::Volume, "v", 5), put(Kind::Volume, "w", 5)]
    );
    // Not in the same history.
    assert!(run(&w, &same, false).messages.is_empty());
}

/// Replaces `not_wanted_with_a_record_is_a_remove_with_its_reason_and_revision` and
/// `not_wanted_without_a_record_is_unknown_and_unclaimed_unless_it_is_being_removed`: there are no
/// records and no unclaimed objects any more. Whatever the node holds that is not wanted there is
/// a `Remove` at the comparison's revision, of every kind.
#[test]
fn not_wanted_is_a_remove_at_the_comparison_s_revision() {
    let inv = [
        held(Kind::Instance, "x", 2),
        held(Kind::Instance, "y", AT),
        held(Kind::Volume, "v", 3),
        held(Kind::Networks, "", 4),
    ];
    let p = run(&WantedSet::new(), &inv, false);
    assert_eq!(
        p.messages,
        vec![
            remove(Kind::Instance, "x", AT),
            remove(Kind::Instance, "y", AT),
            remove(Kind::Volume, "v", AT),
            remove(Kind::Networks, "", AT),
        ]
    );
    assert!(p.faults.is_empty());
}

#[test]
fn a_kind_this_controller_does_not_know_sends_nothing_and_is_counted() {
    let inv = [
        Held {
            kind: 99,
            id: "x".into(),
            revision: 3,
        },
        Held {
            kind: 0,
            id: "y".into(),
            revision: 3,
        },
        held(Kind::Instance, "a", 1),
    ];
    let p = run(&WantedSet::new(), &inv, false);
    assert_eq!(p.unknown_kinds, 2);
    assert_eq!(p.messages, vec![remove(Kind::Instance, "a", AT)]);
}

#[test]
fn the_order_is_the_inventory_by_kind_and_id_then_what_the_node_lacks() {
    let w = wanted(&[
        (Kind::Image, "z", 1),
        (Kind::Instance, "b", 1),
        (Kind::Instance, "a", 1),
    ]);
    let inv = [held(Kind::Instance, "b", 0), held(Kind::Instance, "a", 0)];
    let p = run(&w, &inv, false);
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
    plan(&w, inv, &Declared::all_kinds(false), AT).unwrap_err()
}

#[test]
fn a_bad_inventory_is_refused() {
    assert_eq!(
        refused(&[held(Kind::Instance, "a", 1), held(Kind::Instance, "a", 2)]),
        InventoryError::Duplicate
    );
    assert_eq!(
        refused(&[held(Kind::Networks, "", 1), held(Kind::Networks, "", 2)]),
        InventoryError::Duplicate
    );
    let dup_unknown = Held {
        kind: 99,
        id: "x".into(),
        revision: 1,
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
    let p = run(&WantedSet::new(), &inv, false);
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
        json: Json::from(b"{}".as_slice()),
    }
}

fn remove_change(kind: Kind, id: &str, revision: u64) -> Change {
    Change::Remove {
        kind,
        id: id.into(),
        revision,
    }
}

/// A plan holds each wanted object's JSON as the caller's own bytes: the same allocation, not a
/// copy.
#[test]
fn a_plan_holds_the_wanted_json_not_a_copy() {
    let w: BTreeMap<ObjectKey, Wanted<Json>> = [("a", 5), ("b", 6)]
        .into_iter()
        .map(|(id, revision)| {
            let json = Json::from(format!("{id}@{revision}").as_bytes());
            (key(Kind::Instance, id), Wanted { revision, json })
        })
        .collect();
    let p = plan(
        &w,
        &[held(Kind::Instance, "a", 1)],
        &Declared::all_kinds(false),
        AT,
    )
    .unwrap();
    assert_eq!(p.messages.len(), 2);
    for m in &p.messages {
        let Change::Put { kind, id, json, .. } = m else {
            panic!("{m:?}")
        };
        assert!(Arc::ptr_eq(json, &w[&(*kind, id.clone())].json), "{id}");
    }
}

/// An answer builds each message when it is taken: until then it holds the change (a reference
/// to the JSON), and a message taken drops that reference and carries its own copy. Numbers are
/// those of an answer built whole.
#[test]
fn an_answer_builds_each_message_as_it_is_taken() {
    let mut o = Outgoing::new(8, 1 << 20, 3);
    begin(&mut o, &[1], []).unwrap();
    let json = Json::from(b"{\"a\":1}".as_slice());
    let put = |id: &str| Change::Put {
        kind: Kind::Instance,
        id: id.into(),
        revision: 4,
        json: json.clone(),
    };
    let mut answer = o.answer(vec![put("a"), put("b")], 9);
    assert_eq!(o.seq(), 4, "the answer's numbers are taken at once");
    assert_eq!(Arc::strong_count(&json), 3, "two references, no message");
    let first = answer.next().unwrap();
    assert_eq!(first.seq, 2);
    assert!(matches!(msg(&first), Msg::Put(p) if p.id == "a" && p.json == *json));
    assert_eq!(
        Arc::strong_count(&json),
        2,
        "the message taken holds a copy"
    );
    assert_eq!(answer.bodies().len(), 1);
    let rest: Vec<SyncDown> = answer.collect();
    assert_eq!(rest.iter().map(|d| d.seq).collect::<Vec<_>>(), vec![3, 4]);
    assert!(matches!(msg(&rest[1]), Msg::Compared(c) if c.revision == 9));
    assert_eq!(Arc::strong_count(&json), 1);
}

/// What `Change::size` counts for a change besides its id and JSON (64 bytes) is at least what
/// it takes.
#[test]
fn a_change_is_at_most_64_bytes_besides_its_id_and_json() {
    assert!(std::mem::size_of::<Change>() <= 64);
    assert_eq!(remove(Kind::Pool, "p", 1).size(), 64 + 1);
    assert_eq!(put(Kind::Pool, "p", 1).size(), 64 + 1 + "p@1".len());
}

#[test]
fn numbering_starts_with_start_at_one() {
    let mut o = Outgoing::new(8, 1 << 20, 3);
    let s = begin(&mut o, &[1], [(key(Kind::Instance, "a"), 3)]).unwrap();
    assert_eq!(s.seq, 1);
    assert!(matches!(msg(&s), Msg::Start(st) if st.history == [1]));
    let answer: Vec<SyncDown> = o
        .answer(
            vec![put(Kind::Instance, "b", 4), remove(Kind::Pool, "p", 9)],
            9,
        )
        .collect();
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
        json: vec![0; MAX_OBJECT_BYTES].into(),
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

// ---- the node's side agrees ----

/// The messages of a plan are accepted by the real node, and bring it to what is wanted.
#[test]
fn the_node_accepts_what_a_plan_sends() {
    use torngat_agent::sync::{Action, SyncState};
    let mut node = SyncState::new();
    let mut o = Outgoing::new(8, 1 << 20, 3);
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Pool, "p", 6)]);
    let start = o.begin(&[1], 1, &w, &Declared::all_kinds(false)).unwrap();
    let p = run(&w, &[], false);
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
    assert!(matches!(actions.as_slice(), [Action::Removed(Kind::Pool, id)] if id == "p"));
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
    let p = run(&w, &[], false);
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
    let p = run(&w, &[held(Kind::Instance, "a", 3)], false);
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
}

// ---- faults, stalls and spacing ----

/// Replaces `a_record_below_the_held_revision_is_a_fault_in_the_same_history_and_a_remove_in_a_rebase`:
/// the `Remove` of an object not wanted carries the comparison's revision; one the node holds
/// above it (no controller serving at that revision sent it) is a fault in the same history, and
/// a `Remove` in a rebase.
#[test]
fn an_object_not_wanted_above_the_comparison_is_a_fault_in_the_same_history_and_a_remove_in_a_rebase()
 {
    let inv = [held(Kind::Instance, "a", AT + 1)];
    let p = run(&WantedSet::new(), &inv, false);
    assert!(p.messages.is_empty());
    assert_eq!(
        p.faults,
        vec![Fault::AboveComparison {
            kind: Kind::Instance,
            id: "a".into(),
            held: AT + 1,
            compared: AT
        }]
    );
    let p = run(&WantedSet::new(), &inv, true);
    assert_eq!(p.messages, vec![remove(Kind::Instance, "a", AT)]);
    assert!(p.faults.is_empty());
    // The same revision is not above.
    let inv = [held(Kind::Instance, "a", AT)];
    assert_eq!(run(&WantedSet::new(), &inv, false).messages.len(), 1);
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

/// The bound on a change that does not reach the node does not depend on how long its stream was
/// up: after a long life of changes the node took and agreed on (as for days of heartbeats), a
/// `Remove` lost on its way is a stall after the limit, and one the node applied otherwise (it
/// still holds the object) is a digest that differs at once.
#[test]
fn a_lost_change_is_found_however_long_the_stream_was_up() {
    use torngat_agent::sync::SyncState;
    let mut node = SyncState::new();
    let mut o = Outgoing::new(8, 1 << 20, 3);
    let start = o
        .begin(&[1], 1, &WantedSet::new(), &Declared::all_kinds(false))
        .unwrap();
    for d in std::iter::once(start).chain(o.answer(Vec::new(), 1)) {
        node.apply(d).unwrap();
    }
    for i in 0..10_000u64 {
        o.enqueue(put_change(Kind::Instance, &format!("i{}", i % 50), 2 + i));
        node.apply(tn(&mut o).unwrap()).unwrap();
        assert_eq!(o.check(1, node.seq(), &node.digest()), Verdict::Agree);
    }
    // Lost: taken, never applied.
    o.enqueue(remove_change(Kind::Instance, "i7", 20_000));
    tn(&mut o).unwrap();
    let digest = node.digest();
    assert_eq!(o.check(1, node.seq(), &digest), Verdict::NotYet);
    assert_eq!(o.check(1, node.seq(), &digest), Verdict::NotYet);
    assert_eq!(o.check(1, node.seq(), &digest), Verdict::Stalled);
    // Applied as if it said nothing (the node's seq moves, the object stays): it differs.
    assert_eq!(o.check(1, node.seq() + 1, &digest), Verdict::Differ);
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

// ---- what the node declared, and what it can take ----

fn first_page(history: &[u8], kinds: &[i32]) -> SyncUp {
    SyncUp {
        api_version: "v".into(),
        held: Vec::new(),
        last: true,
        history: history.to_vec(),
        kinds: kinds.to_vec(),
        ..Default::default()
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
        unreadable: BTreeSet::new(),
    }
}

/// Entries of a kind the node declared and this controller cannot read now are left alone and
/// bounded per kind, not by the cap of unknown entries: more than that cap are accepted (and
/// neither compared nor counted as unknown), the per-kind bound is accepted, one more is refused.
#[test]
fn a_kind_that_cannot_be_read_now_is_bounded_per_kind_not_as_unknown() {
    let d = Declared {
        unreadable: BTreeSet::from([Kind::Volume]),
        ..declared(&[Kind::Instance])
    };
    let w = wanted(&[(Kind::Instance, "a", 5)]);
    let volumes = |n: usize| -> Vec<Held> {
        (0..n)
            .map(|i| held(Kind::Volume, &format!("v{i}"), 1))
            .collect()
    };
    let p = plan(&w, &volumes(MAX_UNKNOWN_ENTRIES + 1), &d, AT).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "a", 5)]);
    assert_eq!(p.unknown_kinds, 0);
    assert!(plan(&w, &volumes(MAX_OBJECTS_PER_KIND), &d, AT).is_ok());
    assert_eq!(
        plan(&w, &volumes(MAX_OBJECTS_PER_KIND + 1), &d, AT).unwrap_err(),
        InventoryError::TooMany
    );
    // Entries of a kind the node did not declare still count towards the cap of unknown ones.
    let undeclared = declared(&[Kind::Instance]);
    assert!(plan(&w, &volumes(MAX_UNKNOWN_ENTRIES), &undeclared, AT).is_ok());
    assert_eq!(
        plan(&w, &volumes(MAX_UNKNOWN_ENTRIES + 1), &undeclared, AT).unwrap_err(),
        InventoryError::TooMany
    );
}

#[test]
fn kinds_the_node_did_not_declare_are_left_out_of_the_plan_and_the_digest() {
    let w = wanted(&[(Kind::Instance, "a", 5), (Kind::Pool, "p", 6)]);
    let d = declared(&[Kind::Instance]);
    let p = plan(&w, &[], &d, AT).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "a", 5)]);
    assert_eq!(p.undeclared, 1);
    // An entry of an undeclared kind in the inventory is not decided on: it is counted, and not
    // removed.
    let p = plan(&w, &[held(Kind::Pool, "p", 1)], &d, AT).unwrap();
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

fn faults_of(w: &WantedSet) -> Vec<(Kind, String, Undeliverable)> {
    plan(w, &[], &Declared::all_kinds(false), AT)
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
    let mut f = faults_of(&w);
    f.sort_by_key(|(k, id, _)| (*k as i32, id.clone()));
    assert_eq!(
        f,
        vec![
            (
                Kind::Instance,
                "max".into(),
                Undeliverable::RevisionOutOfRange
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
    let p = plan(&w, &[], &Declared::all_kinds(false), AT).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "ok", 5)]);
    let mut o = Outgoing::new(8, 1 << 20, 3);
    o.begin(b"e", 1, &w, &Declared::all_kinds(false)).unwrap();
    assert_eq!(o.digest(), recompute(&[(Kind::Instance, "ok", 5)]));
    // A refused object the node holds is left alone: not removed.
    let inv = [held(Kind::Instance, "max", 3)];
    let p = plan(&w, &inv, &Declared::all_kinds(false), AT).unwrap();
    assert_eq!(p.messages, vec![put(Kind::Instance, "ok", 5)]);
    assert_eq!(p.refused_held, vec![(key(Kind::Instance, "max"), 3)]);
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
    let f = faults_of(&w);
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
    let f = faults_of(&w);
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
            })
            .collect()
    };
    let ok = plan(
        &WantedSet::new(),
        &unknown_entries(MAX_UNKNOWN_ENTRIES),
        &Declared::all_kinds(false),
        AT,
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
    o.answer(vec![remove(Kind::Pool, "p", 9)], 9);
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
    // seq: Start 1, Remove 2, Compared 3.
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
        json: vec![0; n].into(),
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
            id: String::new(),
            revision: 10,
        }),
        Enqueued::Undeliverable(Undeliverable::EmptyId)
    );
    assert_eq!(o.pending(), 0);
    assert!(!o.is_broken());
}
