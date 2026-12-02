//! Tests of the sync state machine: each rule, then random operations against a model controller.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{
    Compared, Held, Kind, Put, Remove, Start, SyncDown, Unknown, remove::Reason,
};

use super::*;

/// A kind number this code does not know.
const FUTURE_KIND: i32 = 99;

fn down(seq: u64, msg: Msg) -> SyncDown {
    SyncDown {
        seq,
        msg: Some(msg),
    }
}
fn put_raw(kind: i32, id: &str, revision: u64, json: &[u8]) -> Msg {
    Msg::Put(Put {
        kind,
        id: id.into(),
        revision,
        json: json.to_vec(),
    })
}
fn put(kind: Kind, id: &str, revision: u64) -> Msg {
    put_raw(
        kind as i32,
        id,
        revision,
        format!("{id}@{revision}").as_bytes(),
    )
}
fn remove_raw(kind: i32, id: &str, revision: u64, reason: Reason) -> Msg {
    Msg::Remove(Remove {
        kind,
        id: id.into(),
        revision,
        reason: reason as i32,
    })
}
fn remove(kind: Kind, id: &str, revision: u64) -> Msg {
    remove_raw(kind as i32, id, revision, Reason::Deleted)
}
fn unknown(kind: Kind, id: &str) -> Msg {
    Msg::Unknown(Unknown {
        kind: kind as i32,
        id: id.into(),
    })
}
fn compared(revision: u64) -> Msg {
    Msg::Compared(Compared { revision })
}

fn start(history: &[u8]) -> Msg {
    Msg::Start(Start {
        history: history.to_vec(),
        stream: 1,
    })
}

/// Applies `msgs` as the next seq numbers and returns the last result (or the first error). A
/// stream's first message, `Start` with history 1, is added when the stream has none yet.
fn feed(s: &mut SyncState, msgs: Vec<Msg>) -> Result<Vec<Action>, SyncError> {
    feed_history(s, b"\x01", msgs)
}

fn feed_history(
    s: &mut SyncState,
    history: &[u8],
    msgs: Vec<Msg>,
) -> Result<Vec<Action>, SyncError> {
    let mut last = Vec::new();
    let first = (s.seq() == 0).then(|| start(history));
    for m in first.into_iter().chain(msgs) {
        let seq = s.seq() + 1;
        last = s.apply(down(seq, m))?;
    }
    Ok(last)
}

#[test]
fn put_stores_and_asks_the_handler_to_apply() {
    let mut s = SyncState::new();
    let a = feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    assert_eq!(a, vec![Action::Apply(Kind::Instance, "a".into())]);
    let o = s.get(Kind::Instance, "a").unwrap();
    assert_eq!((o.revision, o.json.as_slice()), (5, b"a@5".as_slice()));
    assert_eq!(o.standing, Standing::Wanted);
    // The same id under another kind is another object.
    assert!(s.get(Kind::Volume, "a").is_none());
    // An equal and a newer revision are taken.
    feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    feed(&mut s, vec![put(Kind::Instance, "a", 9)]).unwrap();
    assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 9);
}

#[test]
fn a_gap_or_a_repeat_applies_nothing() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    let before = s.clone();
    for seq in [0, 1, 2, 4, 100] {
        let e = s.apply(down(seq, put(Kind::Instance, "b", 6))).unwrap_err();
        assert_eq!(
            e,
            SyncError::CompareAgain {
                expected: 3,
                got: seq
            }
        );
        assert_eq!(s, before);
    }
    // The first message of a stream must be 1.
    let mut fresh = SyncState::new();
    assert!(fresh.apply(down(2, start(b"e"))).is_err());
    assert!(fresh.apply(down(1, start(b"e"))).is_ok());
    assert!(fresh.apply(down(2, compared(1))).is_ok());
    // A new stream starts again at 1.
    fresh.begin_stream();
    assert!(fresh.apply(down(1, start(b"e"))).is_ok());
}

#[test]
fn a_lower_revision_is_refused_and_changes_nothing() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5), compared(5)]).unwrap();
    let before = s.clone();
    let e = s.apply(down(4, put(Kind::Instance, "a", 4))).unwrap_err();
    assert_eq!(e, SyncError::Stale { held: 5, got: 4 });
    assert_eq!(s, before, "not even seq moves");
    let e = s
        .apply(down(4, remove(Kind::Instance, "a", 4)))
        .unwrap_err();
    assert_eq!(e, SyncError::Stale { held: 5, got: 4 });
    assert_eq!(s, before);
}

#[test]
fn remove_marks_and_holds_until_removed() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    assert_ne!(s.digest(), [0; 16]);
    let a = feed(
        &mut s,
        vec![remove_raw(Kind::Instance as i32, "a", 7, Reason::Moved)],
    )
    .unwrap();
    assert_eq!(
        a,
        vec![Action::StartRemoval(
            Kind::Instance,
            "a".into(),
            Reason::Moved
        )]
    );
    let o = s.get(Kind::Instance, "a").unwrap();
    assert_eq!(
        o.standing,
        Standing::Removing {
            reason: Reason::Moved,
            revision: 7
        }
    );
    assert_eq!(o.revision, 5, "the held revision is the object's");
    assert_eq!(s.digest(), [0; 16], "out of the digest at the Remove");
    assert_eq!(s.inventory_pages()[0].len(), 1, "still listed");
    // A second Remove (the comparison of a new stream) starts nothing again.
    assert!(
        feed(&mut s, vec![remove(Kind::Instance, "a", 7)])
            .unwrap()
            .is_empty()
    );
    // A Put that is not newer than the removal is refused.
    for rev in [5, 6, 7] {
        assert_eq!(
            feed(&mut s, vec![put(Kind::Instance, "a", rev)]).unwrap_err(),
            SyncError::Stale { held: 8, got: rev }
        );
    }
    assert_eq!(s.digest(), s.recompute_digest());
    assert!(s.removed(Kind::Instance, "a"));
    assert!(s.get(Kind::Instance, "a").is_none());
    assert_eq!(s.digest(), [0; 16], "`removed` changes nothing in it");
    assert!(!s.removed(Kind::Instance, "a"));
}

#[test]
fn a_newer_put_cancels_a_removal() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    let wanted = s.digest();
    feed(&mut s, vec![remove(Kind::Instance, "a", 7)]).unwrap();
    let a = feed(&mut s, vec![put(Kind::Instance, "a", 8)]).unwrap();
    assert_eq!(
        a,
        vec![
            Action::CancelRemoval(Kind::Instance, "a".into()),
            Action::Apply(Kind::Instance, "a".into())
        ]
    );
    let o = s.get(Kind::Instance, "a").unwrap();
    assert_eq!((o.revision, o.standing), (8, Standing::Wanted));
    assert_ne!(s.digest(), [0; 16], "back in the digest");
    assert_ne!(s.digest(), wanted, "at its new revision");
    assert_eq!(s.digest(), s.recompute_digest());
    // Nothing is left to finish.
    assert!(!s.removed(Kind::Instance, "a"));
    // The same from unclaimed is a plain Apply.
    feed(&mut s, vec![unknown(Kind::Instance, "a")]).unwrap();
    assert_eq!(s.digest(), [0; 16], "unclaimed is out of the digest");
    let a = feed(&mut s, vec![put(Kind::Instance, "a", 9)]).unwrap();
    assert_eq!(a, vec![Action::Apply(Kind::Instance, "a".into())]);
    assert_eq!(s.digest(), s.recompute_digest());
    assert_ne!(s.digest(), [0; 16]);
}

#[test]
fn removed_does_nothing_without_a_remove() {
    let mut s = SyncState::new();
    feed(
        &mut s,
        vec![put(Kind::Volume, "v", 1), unknown(Kind::Volume, "v")],
    )
    .unwrap();
    let before = s.clone();
    assert!(!s.removed(Kind::Volume, "v"));
    assert!(!s.removed(Kind::Volume, "nope"));
    assert!(!s.removed(Kind::Pool, "v"));
    assert_eq!(s, before);
}

#[test]
fn remove_of_something_not_held_is_nothing() {
    let mut s = SyncState::new();
    let a = feed(&mut s, vec![remove(Kind::Instance, "ghost", 3)]).unwrap();
    assert!(a.is_empty());
    assert!(s.is_empty());
}

#[test]
fn unknown_keeps_and_marks_unclaimed() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    let a = feed(&mut s, vec![unknown(Kind::Instance, "a")]).unwrap();
    assert_eq!(a, vec![Action::MarkUnclaimed(Kind::Instance, "a".into())]);
    let o = s.get(Kind::Instance, "a").unwrap();
    assert_eq!((o.standing, o.revision), (Standing::Unclaimed, 5));
    // Again: nothing new. For an object not held: nothing.
    assert!(
        feed(&mut s, vec![unknown(Kind::Instance, "a")])
            .unwrap()
            .is_empty()
    );
    assert!(
        feed(&mut s, vec![unknown(Kind::Instance, "zz")])
            .unwrap()
            .is_empty()
    );
    assert_eq!(s.len(), 1);
    // The controller knows it again: wanted.
    feed(&mut s, vec![put(Kind::Instance, "a", 6)]).unwrap();
    assert_eq!(
        s.get(Kind::Instance, "a").unwrap().standing,
        Standing::Wanted
    );
    // An unclaimed object can be removed by an operator.
    feed(&mut s, vec![unknown(Kind::Instance, "a")]).unwrap();
    let a = feed(
        &mut s,
        vec![remove_raw(Kind::Instance as i32, "a", 9, Reason::Operator)],
    )
    .unwrap();
    assert_eq!(
        a,
        vec![Action::StartRemoval(
            Kind::Instance,
            "a".into(),
            Reason::Operator
        )]
    );
}

// Replaces `an_unknown_removal_reason_is_still_a_removal`: the agreed behaviour changed. A
// removal whose reason the node does not know is not a removal.
#[test]
fn a_removal_with_an_unspecified_or_unknown_reason_is_skipped() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5), compared(5)]).unwrap();
    let before = s.clone();
    for (i, reason) in [0, 77, -1].into_iter().enumerate() {
        let m = Msg::Remove(Remove {
            kind: Kind::Instance as i32,
            id: "a".into(),
            revision: 9,
            reason,
        });
        assert!(feed(&mut s, vec![m]).unwrap().is_empty());
        assert_eq!(s.skipped(), i as u64 + 1);
    }
    assert_eq!(s.seq(), before.seq() + 3, "seq moves on");
    assert_eq!(s.cursor(), 5, "the cursor does not move for it");
    assert!(s.iter().eq(before.iter()), "nothing is removed");
    assert_eq!(s.digest(), before.digest());
}

#[test]
fn a_kind_the_node_does_not_know_is_skipped() {
    let mut s = SyncState::new();
    feed(
        &mut s,
        vec![put(Kind::Instance, "a", 1), put(Kind::Volume, "v", 2)],
    )
    .unwrap();
    let before = s.clone();
    // The same ids as held objects, so a wrong lookup would show.
    let msgs = [
        put_raw(FUTURE_KIND, "a", 10, b"{}"),
        remove_raw(FUTURE_KIND, "a", 11, Reason::Deleted),
        Msg::Unknown(Unknown {
            kind: FUTURE_KIND,
            id: "v".into(),
        }),
        put_raw(Kind::Unspecified as i32, "a", 12, b"{}"),
        remove_raw(0, "v", 13, Reason::Deleted),
    ];
    for m in msgs {
        assert!(feed(&mut s, vec![m]).unwrap().is_empty());
    }
    // A message with no body at all (a message type of a newer controller).
    let seq = s.seq() + 1;
    assert!(s.apply(SyncDown { seq, msg: None }).unwrap().is_empty());
    assert_eq!(s.skipped(), 6);
    assert_eq!(s.seq(), before.seq() + 6, "seq moved on");
    assert!(s.iter().eq(before.iter()), "nothing changed or removed");
    assert_eq!(s.digest(), before.digest());
    // The others still work.
    let a = feed(&mut s, vec![put(Kind::Instance, "b", 20)]).unwrap();
    assert_eq!(a, vec![Action::Apply(Kind::Instance, "b".into())]);
}

#[test]
fn what_the_inventory_lists_and_the_controller_does_not_mention_stays() {
    let mut s = SyncState::new();
    feed(
        &mut s,
        vec![
            put(Kind::Instance, "a", 5),
            put(Kind::Instance, "b", 6),
            put(Kind::Volume, "v", 7),
            compared(7),
        ],
    )
    .unwrap();
    s.begin_stream();
    let listed = s.inventory_pages().concat();
    assert_eq!(listed.len(), 3);
    assert!(!s.compared());
    // The controller changes "b" and says nothing of "a" and "v": same revision on both sides.
    feed(&mut s, vec![put(Kind::Instance, "b", 8), compared(9)]).unwrap();
    assert!(s.compared());
    assert_eq!(s.len(), 3);
    for h in &listed {
        let o = s.get(Kind::try_from(h.kind).unwrap(), &h.id).unwrap();
        assert_eq!(o.standing, Standing::Wanted);
        if h.id != "b" {
            assert_eq!(o.revision, h.revision);
        }
    }
}

#[test]
fn inventory_pages_hold_at_most_a_thousand() {
    let mut s = SyncState::new();
    assert_eq!(s.inventory_pages(), vec![Vec::<Held>::new()]);
    let n = INVENTORY_PAGE * 2 + 5;
    for i in 0..n {
        let m = put(Kind::Instance, &format!("i{i:05}"), i as u64 + 1);
        feed(&mut s, vec![m]).unwrap();
    }
    let pages = s.inventory_pages();
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![INVENTORY_PAGE, INVENTORY_PAGE, 5]
    );
    let flat = pages.concat();
    assert_eq!(flat.len(), n);
    assert_eq!((flat[0].id.as_str(), flat[0].revision), ("i00000", 1));
}

#[test]
fn cursor_moves_only_as_defined() {
    let mut s = SyncState::new();
    assert_eq!(s.cursor(), 0);
    // During the comparison, revisions arrive in any order: the cursor waits.
    feed(
        &mut s,
        vec![
            put(Kind::Instance, "a", 50),
            remove(Kind::Instance, "a", 60),
            put(Kind::Volume, "v", 40),
        ],
    )
    .unwrap();
    assert_eq!(s.cursor(), 0);
    // Compared says everything up to its revision is here.
    feed(&mut s, vec![compared(100)]).unwrap();
    assert_eq!(s.cursor(), 100);
    // Then changes, in store order, move it to the revision of each.
    feed(&mut s, vec![put(Kind::Volume, "w", 101)]).unwrap();
    assert_eq!(s.cursor(), 101);
    // A removal moves it at once: recorded, not finished.
    feed(&mut s, vec![remove(Kind::Volume, "v", 110)]).unwrap();
    assert_eq!(s.cursor(), 110);
    assert!(s.get(Kind::Volume, "v").is_some(), "the work is not done");
    // A skipped message of an unknown kind counts; an Unknown has no revision.
    feed(&mut s, vec![put_raw(FUTURE_KIND, "x", 120, b"")]).unwrap();
    assert_eq!(s.cursor(), 120);
    // An Unknown is only for the comparison.
    assert_eq!(
        feed(&mut s, vec![unknown(Kind::Volume, "w")]).unwrap_err(),
        SyncError::Protocol("Unknown after Compared")
    );
    // A skipped removal does not move it.
    feed(
        &mut s,
        vec![remove_raw(FUTURE_KIND, "x", 130, Reason::Deleted)],
    )
    .unwrap();
    feed(
        &mut s,
        vec![remove_raw(
            Kind::Volume as i32,
            "v",
            131,
            Reason::Unspecified,
        )],
    )
    .unwrap();
    assert_eq!(s.cursor(), 120);
    // A refused message does not move it: a gap, and a revision below the held one.
    assert!(
        s.apply(down(s.seq() + 2, put(Kind::Volume, "q", 500)))
            .is_err()
    );
    assert!(
        s.apply(down(s.seq() + 1, put(Kind::Volume, "w", 100)))
            .is_err()
    );
    assert_eq!(s.cursor(), 120);
    // A new stream: the cursor waits for Compared again, and never goes down.
    s.begin_stream();
    feed(&mut s, vec![put(Kind::Instance, "z", 999)]).unwrap();
    assert_eq!(s.cursor(), 120);
    feed(&mut s, vec![compared(10)]).unwrap();
    assert_eq!(s.cursor(), 120);
}

#[test]
fn the_digest_follows_each_change_and_is_unambiguous() {
    let mut s = SyncState::new();
    assert_eq!(s.digest(), [0; 16]);
    let steps = vec![
        put(Kind::Instance, "a", 1),
        put(Kind::Instance, "b", 2),
        put(Kind::Volume, "a", 3),
        put(Kind::Instance, "a", 4),
        unknown(Kind::Instance, "b"),
        remove(Kind::Instance, "b", 5),
    ];
    for m in steps {
        feed(&mut s, vec![m]).unwrap();
        assert_eq!(s.digest(), s.recompute_digest());
    }
    let before = s.digest();
    assert!(s.removed(Kind::Instance, "b"));
    assert_eq!(s.digest(), before, "`removed` does not change it");
    assert_eq!(s.digest(), s.recompute_digest());
    assert_ne!(s.digest(), [0; 16]);
    // Revision, kind and id each matter, and so does where an id ends.
    let d = |kind, id: &str, rev| leaf(kind, id, rev);
    assert_ne!(d(Kind::Instance, "a", 1), d(Kind::Instance, "a", 2));
    assert_ne!(d(Kind::Instance, "a", 1), d(Kind::Volume, "a", 1));
    assert_ne!(d(Kind::Instance, "a", 1), d(Kind::Instance, "b", 1));
    assert_ne!(d(Kind::Instance, "ab", 1), d(Kind::Instance, "a", 1));
    // Only wanted objects count: "b" is gone from it, "a" is in it.
    let mut only_a = SyncState::new();
    feed(
        &mut only_a,
        vec![put(Kind::Instance, "a", 4), put(Kind::Volume, "a", 3)],
    )
    .unwrap();
    assert_eq!(s.digest(), only_a.digest());
    // Two nodes that hold the same set agree, whatever the order.
    let mut t = SyncState::new();
    feed(
        &mut t,
        vec![put(Kind::Volume, "a", 3), put(Kind::Instance, "a", 4)],
    )
    .unwrap();
    assert_eq!(s.digest(), t.digest());
}

#[test]
fn limits_refuse_a_put_with_their_own_errors() {
    let mut s = SyncState::new();
    let big = vec![0u8; MAX_OBJECT_BYTES + 1];
    assert_eq!(
        feed(&mut s, vec![put_raw(Kind::Instance as i32, "a", 1, &big)]).unwrap_err(),
        SyncError::TooLarge
    );
    assert!(s.is_empty());
    assert_eq!(s.seq(), 1, "only the Start was applied");
    let ok = vec![0u8; MAX_OBJECT_BYTES];
    feed(&mut s, vec![put_raw(Kind::Instance as i32, "a", 1, &ok)]).unwrap();
    // Fill one kind to its bound.
    for i in 0..MAX_OBJECTS_PER_KIND {
        let m = put_raw(Kind::Pool as i32, &i.to_string(), 1, b"");
        feed(&mut s, vec![m]).unwrap();
    }
    let before = s.clone();
    assert_eq!(
        feed(&mut s, vec![put_raw(Kind::Pool as i32, "extra", 2, b"")]).unwrap_err(),
        SyncError::TooManyObjects
    );
    assert_eq!(s, before);
    // Another kind has its own bound, and a held object can still change.
    feed(&mut s, vec![put_raw(Kind::Volume as i32, "v", 2, b"")]).unwrap();
    feed(&mut s, vec![put_raw(Kind::Pool as i32, "7", 3, b"x")]).unwrap();
    assert_eq!(s.digest(), s.recompute_digest());
}

#[test]
fn interval_and_retry_hint_are_clamped() {
    let cur = Duration::from_secs(2);
    assert_eq!(accepted_interval(cur, 0), cur);
    assert_eq!(accepted_interval(cur, 999), cur);
    assert_eq!(accepted_interval(cur, 30_001), cur);
    assert_eq!(accepted_interval(cur, u32::MAX), cur);
    assert_eq!(accepted_interval(cur, 1_000), Duration::from_secs(1));
    assert_eq!(accepted_interval(cur, 30_000), Duration::from_secs(30));
    assert_eq!(accepted_interval(cur, 5_000), Duration::from_secs(5));
    assert_eq!(accepted_retry_hint(0), Duration::ZERO);
    assert_eq!(accepted_retry_hint(1_500), Duration::from_millis(1_500));
    assert_eq!(accepted_retry_hint(60_000), Duration::from_secs(60));
    assert_eq!(accepted_retry_hint(60_001), Duration::from_secs(60));
    assert_eq!(accepted_retry_hint(u64::MAX), Duration::from_secs(60));
}

#[test]
fn a_removal_goes_on_when_the_comparison_sends_nothing_or_unknown() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5), compared(5)]).unwrap();
    feed(&mut s, vec![remove(Kind::Instance, "a", 7)]).unwrap();
    s.begin_stream();
    feed(&mut s, vec![put(Kind::Instance, "b", 6)]).unwrap();
    s.begin_stream();
    // The inventory says which one is being removed.
    let held = s.inventory_pages().concat();
    assert_eq!(
        held.iter()
            .map(|h| (h.id.as_str(), h.removing))
            .collect::<Vec<_>>(),
        vec![("a", true), ("b", false)]
    );
    // Unknown (or nothing at all) for it: the removal continues, it is not unclaimed.
    let a = feed(&mut s, vec![unknown(Kind::Instance, "a"), compared(9)]).unwrap();
    assert!(a.is_empty());
    let standing = Standing::Removing {
        reason: Reason::Deleted,
        revision: 7,
    };
    assert_eq!(s.get(Kind::Instance, "a").unwrap().standing, standing);
    assert_eq!(s.digest(), s.recompute_digest());
    assert!(s.removed(Kind::Instance, "a"));
}

#[test]
fn unclaimed_does_not_stick_across_streams() {
    let mut s = SyncState::new();
    feed(
        &mut s,
        vec![
            put(Kind::Instance, "a", 5),
            put(Kind::Instance, "b", 6),
            compared(6),
        ],
    )
    .unwrap();
    let wanted_both = s.digest();
    // Stream 2: the controller does not know "a".
    s.begin_stream();
    feed(&mut s, vec![unknown(Kind::Instance, "a"), compared(6)]).unwrap();
    assert_eq!(
        s.get(Kind::Instance, "a").unwrap().standing,
        Standing::Unclaimed
    );
    assert_ne!(s.digest(), wanted_both);
    // Stream 3: it knows it again at the same revision and sends nothing for it.
    s.begin_stream();
    assert_eq!(
        s.get(Kind::Instance, "a").unwrap().standing,
        Standing::Wanted
    );
    assert_eq!(s.digest(), wanted_both, "back in the digest, no action");
    feed(&mut s, vec![compared(6)]).unwrap();
    let o = s.get(Kind::Instance, "a").unwrap();
    assert_eq!((o.revision, o.standing), (5, Standing::Wanted));
    assert_eq!(s.digest(), s.recompute_digest());
    // Removing is not reset by a new stream.
    feed(&mut s, vec![remove(Kind::Instance, "b", 7)]).unwrap();
    s.begin_stream();
    assert!(matches!(
        s.get(Kind::Instance, "b").unwrap().standing,
        Standing::Removing { .. }
    ));
}

#[test]
fn a_message_malformed_for_the_stream_is_a_protocol_error() {
    let mut s = SyncState::new();
    // The first message must be Start, also before any begin_stream.
    for m in [
        put(Kind::Instance, "a", 1),
        compared(1),
        unknown(Kind::Instance, "a"),
    ] {
        assert!(matches!(s.apply(down(1, m)), Err(SyncError::Protocol(_))));
    }
    assert!(matches!(
        s.apply(SyncDown { seq: 1, msg: None }),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(s, SyncState::new(), "nothing changed, seq not used");
    // A bad history.
    assert!(matches!(
        s.apply(down(1, start(b""))),
        Err(SyncError::Protocol(_))
    ));
    assert!(matches!(
        s.apply(down(1, start(&[7; MAX_HISTORY_BYTES + 1]))),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(s, SyncState::new());
    s.apply(down(1, start(&[7; MAX_HISTORY_BYTES]))).unwrap();
    // A second Start.
    let before = s.clone();
    assert!(matches!(
        s.apply(down(2, start(b"x"))),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(s, before);
    // A second Compared, and an Unknown after Compared.
    s.apply(down(2, compared(5))).unwrap();
    let before = s.clone();
    assert!(matches!(
        s.apply(down(3, compared(6))),
        Err(SyncError::Protocol(_))
    ));
    assert!(matches!(
        s.apply(down(3, unknown(Kind::Instance, "a"))),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(s, before, "nothing changed, seq not used");
    // A new stream may do each once more.
    s.begin_stream();
    feed(&mut s, vec![compared(5)]).unwrap();
}

#[test]
fn edge_inputs() {
    let mut s = SyncState::new();
    // Revision 0 is a revision.
    feed(&mut s, vec![put(Kind::Instance, "a", 0), compared(0)]).unwrap();
    assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 0);
    feed(&mut s, vec![remove(Kind::Instance, "a", 0)]).unwrap();
    assert_eq!(s.cursor(), 0);
    // u64::MAX is out of range in every message, also for a kind the node does not know.
    let before = s.clone();
    for m in [
        put(Kind::Instance, "b", u64::MAX),
        put_raw(FUTURE_KIND, "b", u64::MAX, b""),
        remove(Kind::Instance, "a", u64::MAX),
        remove_raw(FUTURE_KIND, "a", u64::MAX, Reason::Deleted),
    ] {
        let seq = s.seq() + 1;
        assert!(matches!(s.apply(down(seq, m)), Err(SyncError::Protocol(_))));
    }
    let mut c = SyncState::new();
    feed(&mut c, vec![]).unwrap();
    assert!(matches!(
        c.apply(down(2, compared(u64::MAX))),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(s, before);
    // The highest allowed one.
    feed(
        &mut c,
        vec![
            put(Kind::Instance, "b", u64::MAX - 1),
            compared(u64::MAX - 1),
        ],
    )
    .unwrap();
    assert_eq!(c.cursor(), u64::MAX - 1);
    // An empty id is refused for a normal kind, and an id is refused for a kind of one object.
    for m in [
        put(Kind::Instance, "", 1),
        remove(Kind::Volume, "", 1),
        put(Kind::Networks, "x", 1),
        put(Kind::ImageSettings, "x", 1),
        remove(Kind::Networks, "x", 1),
    ] {
        let seq = c.seq() + 1;
        let before = c.clone();
        assert!(matches!(c.apply(down(seq, m)), Err(SyncError::Protocol(_))));
        assert_eq!(c, before);
    }
    // The same for an Unknown, which is only valid in a comparison.
    c.begin_stream();
    feed(&mut c, vec![]).unwrap();
    assert!(matches!(
        c.apply(down(2, unknown(Kind::Pool, ""))),
        Err(SyncError::Protocol(_))
    ));
    // Ids: 256 bytes are fine, 257 are not. One object per node for the others.
    let mut d = SyncState::new();
    feed(
        &mut d,
        vec![put(Kind::Instance, &"x".repeat(MAX_ID_BYTES), 1)],
    )
    .unwrap();
    let seq = d.seq() + 1;
    assert!(matches!(
        d.apply(down(
            seq,
            put(Kind::Instance, &"x".repeat(MAX_ID_BYTES + 1), 1)
        )),
        Err(SyncError::Protocol(_))
    ));
    let a = feed(
        &mut d,
        vec![put(Kind::Networks, "", 1), put(Kind::ImageSettings, "", 1)],
    )
    .unwrap();
    assert_eq!(a, vec![Action::Apply(Kind::ImageSettings, String::new())]);
    assert_eq!(d.len(), 3);
    // A second Put replaces the one object; there is never a second.
    feed(&mut d, vec![put(Kind::Networks, "", 2)]).unwrap();
    assert_eq!(d.len(), 3);
}

#[test]
fn removing_and_unclaimed_objects_count_toward_the_limits() {
    let mut s = SyncState::new();
    for i in 0..MAX_OBJECTS_PER_KIND {
        feed(
            &mut s,
            vec![put_raw(Kind::Pool as i32, &i.to_string(), 1, b"")],
        )
        .unwrap();
    }
    feed(
        &mut s,
        vec![unknown(Kind::Pool, "0"), remove(Kind::Pool, "1", 2)],
    )
    .unwrap();
    let extra = put_raw(Kind::Pool as i32, "extra", 3, b"");
    assert_eq!(
        feed(&mut s, vec![extra.clone()]).unwrap_err(),
        SyncError::TooManyObjects
    );
    assert!(s.removed(Kind::Pool, "1"));
    feed(&mut s, vec![extra]).unwrap();
    // Bytes: the total counts every standing, and `removed` gives it back.
    let mut s = SyncState::new();
    let big = vec![0u8; MAX_OBJECT_BYTES];
    let n = MAX_TOTAL_BYTES / MAX_OBJECT_BYTES;
    for i in 0..n {
        feed(
            &mut s,
            vec![put_raw(Kind::Volume as i32, &i.to_string(), 1, &big)],
        )
        .unwrap();
    }
    feed(
        &mut s,
        vec![unknown(Kind::Volume, "0"), remove(Kind::Volume, "1", 2)],
    )
    .unwrap();
    let more = put_raw(Kind::Image as i32, "i", 3, b"x");
    let before = s.clone();
    assert_eq!(
        feed(&mut s, vec![more.clone()]).unwrap_err(),
        SyncError::TooMuchData
    );
    assert!(s == before, "a refused Put changed the state");
    // Replacing an object by a smaller one is fine.
    feed(&mut s, vec![put_raw(Kind::Volume as i32, "2", 3, b"")]).unwrap();
    feed(&mut s, vec![more]).unwrap();
}

#[test]
fn a_rebase_takes_lower_revisions_and_resets_the_cursor() {
    let (e1, e2) = (b"history-1".as_slice(), b"history-2".as_slice());
    let mut s = SyncState::new();
    feed_history(
        &mut s,
        e1,
        vec![
            put(Kind::Instance, "a", 50),
            put(Kind::Instance, "b", 60),
            put(Kind::Instance, "c", 70),
            compared(100),
        ],
    )
    .unwrap();
    assert_eq!(s.cursor(), 100);
    // The same sequence in the same history is refused.
    let mut same = s.clone();
    same.begin_stream();
    assert_eq!(
        feed_history(&mut same, e1, vec![put(Kind::Instance, "a", 10)]).unwrap_err(),
        SyncError::Stale { held: 50, got: 10 }
    );
    assert_eq!(
        feed_history(&mut same, e1, vec![remove(Kind::Instance, "b", 5)]).unwrap_err(),
        SyncError::Stale { held: 60, got: 5 }
    );
    // A stream of another history that ends before Compared changes nothing about the history.
    let mut cut = s.clone();
    cut.begin_stream();
    feed_history(&mut cut, e2, vec![put(Kind::Instance, "a", 10)]).unwrap();
    assert_eq!(cut.cursor(), 100, "the cursor waits for Compared");
    cut.begin_stream();
    assert!(feed_history(&mut cut, e1, vec![put(Kind::Instance, "a", 5)]).is_err());
    // The rebase: lower revisions in, the cursor goes down at Compared.
    s.begin_stream();
    feed_history(
        &mut s,
        e2,
        vec![
            put(Kind::Instance, "a", 10),
            remove(Kind::Instance, "b", 5),
            unknown(Kind::Instance, "c"),
        ],
    )
    .unwrap();
    assert_eq!(s.cursor(), 100);
    feed_history(&mut s, e2, vec![compared(20)]).unwrap();
    assert_eq!(s.cursor(), 20);
    assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 10);
    // Nothing was removed but what a Remove marked.
    assert_eq!(s.len(), 3);
    assert!(matches!(
        s.get(Kind::Instance, "b").unwrap().standing,
        Standing::Removing { .. }
    ));
    assert_eq!(s.digest(), s.recompute_digest());
    // Afterwards the normal rules apply again, and e2 is the history.
    assert!(feed_history(&mut s, e2, vec![put(Kind::Instance, "a", 9)]).is_err());
    feed_history(&mut s, e2, vec![put(Kind::Instance, "a", 21)]).unwrap();
    assert_eq!(s.cursor(), 21);
    s.begin_stream();
    assert!(feed_history(&mut s, e2, vec![put(Kind::Instance, "a", 5)]).is_err());
}

#[test]
fn a_rebase_zeroes_the_revisions_of_what_is_not_wanted() {
    let (e1, e2) = (b"history-1".as_slice(), b"history-2".as_slice());
    let mut s = SyncState::new();
    feed_history(
        &mut s,
        e1,
        vec![
            put(Kind::Instance, "u", 1000),
            put(Kind::Instance, "r", 900),
            put(Kind::Instance, "w", 800),
            compared(1000),
        ],
    )
    .unwrap();
    s.begin_stream();
    feed_history(
        &mut s,
        e2,
        vec![
            unknown(Kind::Instance, "u"),
            remove(Kind::Instance, "r", 5),
            put(Kind::Instance, "w", 10),
            compared(20),
        ],
    )
    .unwrap();
    let u = s.get(Kind::Instance, "u").unwrap();
    assert_eq!((u.revision, u.standing), (0, Standing::Unclaimed));
    let r = s.get(Kind::Instance, "r").unwrap();
    assert_eq!(r.revision, 0);
    assert!(matches!(r.standing, Standing::Removing { revision: 0, .. }));
    assert_eq!(s.get(Kind::Instance, "w").unwrap().revision, 10);
    assert_eq!(s.digest(), s.recompute_digest());
    // The inventory of the next stream lists what the node holds, revision 0 included.
    let listed: Vec<u64> = s
        .inventory_pages()
        .concat()
        .iter()
        .map(|h| h.revision)
        .collect();
    assert_eq!(listed, vec![0, 0, 10]);
    // The next stream makes the unclaimed object wanted again at 0 (the digest follows), and a
    // Put of the new history at 600, below the old 1000, is accepted. It would be refused
    // without the zeroing.
    s.begin_stream();
    assert_eq!(s.digest(), s.recompute_digest());
    feed_history(&mut s, e2, vec![put(Kind::Instance, "u", 600)]).unwrap();
    assert_eq!(s.get(Kind::Instance, "u").unwrap().revision, 600);
    // The same for an object that was being removed: a Put above the removal (revision 0).
    feed_history(&mut s, e2, vec![put(Kind::Instance, "r", 7)]).unwrap();
    assert_eq!(
        s.get(Kind::Instance, "r").unwrap().standing,
        Standing::Wanted
    );
    assert_eq!(s.digest(), s.recompute_digest());
    // Without a rebase nothing is zeroed.
    let mut t = SyncState::new();
    feed_history(
        &mut t,
        e1,
        vec![put(Kind::Instance, "u", 1000), compared(1000)],
    )
    .unwrap();
    t.begin_stream();
    feed_history(
        &mut t,
        e1,
        vec![unknown(Kind::Instance, "u"), compared(1000)],
    )
    .unwrap();
    assert_eq!(t.get(Kind::Instance, "u").unwrap().revision, 1000);
}

#[test]
fn the_stream_number_the_history_and_the_kinds_are_exposed() {
    let mut s = SyncState::new();
    assert_eq!((s.stream(), s.history()), (0, b"".as_slice()));
    assert_eq!(SyncState::handled_kinds().len(), 7);
    assert!(SyncState::handled_kinds().contains(&Kind::Networks));
    // A stream number of 0 is refused, and nothing changes.
    let zero = Msg::Start(Start {
        history: b"e".to_vec(),
        stream: 0,
    });
    let before = s.clone();
    assert!(matches!(
        s.apply(down(1, zero)),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(s, before);
    let ok = Msg::Start(Start {
        history: b"e".to_vec(),
        stream: 41,
    });
    s.apply(down(1, ok)).unwrap();
    assert_eq!(s.stream(), 41);
    assert_eq!(
        s.history(),
        b"".as_slice(),
        "the history is of the last Compared"
    );
    s.apply(down(2, compared(3))).unwrap();
    assert_eq!(s.history(), b"e".as_slice());
    s.begin_stream();
    assert_eq!(s.stream(), 0);
    assert_eq!(s.history(), b"e".as_slice());
}

// ---- random operations ----

struct Rng(u64);
impl Rng {
    /// splitmix64.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

type Key = (Kind, String);
type Wanted = BTreeMap<Key, (u64, Vec<u8>)>;
type Records = BTreeMap<Key, (u64, Reason)>;

const KINDS: [Kind; 4] = [Kind::Instance, Kind::Volume, Kind::Pool, Kind::Image];

/// A model controller for one node, and the node it talks to.
struct Sim {
    rng: Rng,
    node: SyncState,
    /// The store's revision.
    rev: u64,
    /// The last `seq` the controller numbered on this stream.
    seq: u64,
    wanted: Wanted,
    /// Removal records, kept until the node no longer holds the object.
    records: Records,
    /// Objects the controller lost its record of without a message, since the last comparison.
    forgotten: BTreeSet<Key>,
    /// What the last comparison found the node holding that nobody wants, with no record.
    orphans: BTreeSet<Key>,
    /// What the node was removing in the last comparison, that the controller does not know.
    lingering: BTreeSet<Key>,
    /// A message was lost or refused since the last comparison: the node may differ.
    diverged: bool,
    /// Messages of an unknown kind the node accepted.
    skipped: u64,
    last_cursor: u64,
    /// The identifier of the controller's store history; a restore changes it.
    history: u8,
    /// The history of the last comparison the node completed.
    compared_history: Option<u8>,
    /// A rebase comparison is running: revisions and the cursor may go down.
    rebasing: bool,
    /// An older state of the store, for a restore.
    snapshot: Option<(u64, Wanted, Records)>,
}

impl Sim {
    fn new(seed: u64) -> Self {
        Self {
            rng: Rng(seed),
            node: SyncState::new(),
            rev: 1,
            seq: 0,
            wanted: BTreeMap::new(),
            records: BTreeMap::new(),
            forgotten: BTreeSet::new(),
            orphans: BTreeSet::new(),
            lingering: BTreeSet::new(),
            diverged: false,
            skipped: 0,
            last_cursor: 0,
            history: 1,
            compared_history: None,
            rebasing: false,
            snapshot: None,
        }
    }

    fn held(&self) -> BTreeMap<Key, Object> {
        self.node
            .iter()
            .map(|(k, id, o)| ((k, id.to_owned()), o.clone()))
            .collect()
    }

    fn marked(&self) -> Vec<Key> {
        self.node
            .iter()
            .filter(|(_, _, o)| matches!(o.standing, Standing::Removing { .. }))
            .map(|(k, id, _)| (k, id.to_owned()))
            .collect()
    }

    fn bytes(&mut self) -> Vec<u8> {
        let n = self.rng.below(40);
        (0..n).map(|_| self.rng.next() as u8).collect()
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> Option<T> {
        (!from.is_empty()).then(|| from[self.rng.below(from.len())].clone())
    }

    fn wanted_key(&mut self) -> Option<Key> {
        let keys: Vec<Key> = self.wanted.keys().cloned().collect();
        self.pick(&keys)
    }

    /// Delivers one message and checks what must hold after any delivery, good or refused.
    fn deliver(&mut self, d: SyncDown) -> Result<Vec<Action>, SyncError> {
        let before = self.held();
        let (seq, cursor, skipped) = (self.node.seq(), self.node.cursor(), self.node.skipped());
        let r = self.node.apply(d);
        let after = self.held();
        match &r {
            Err(_) => {
                assert_eq!(before, after, "a refused message changed the state");
                assert_eq!(
                    (seq, cursor, skipped),
                    (self.node.seq(), self.node.cursor(), self.node.skipped())
                );
            }
            Ok(actions) => {
                for a in actions {
                    if let Action::CancelRemoval(k, id) = a {
                        assert!(
                            matches!(
                                self.node.get(*k, id).map(|o| o.standing),
                                Some(Standing::Wanted)
                            ),
                            "CancelRemoval for something not wanted again"
                        );
                        assert!(actions.contains(&Action::Apply(*k, id.clone())));
                    }
                    if let Action::StartRemoval(k, id, _) = a {
                        assert!(
                            matches!(
                                self.node.get(*k, id).map(|o| o.standing),
                                Some(Standing::Removing { .. })
                            ),
                            "StartRemoval for something not marked"
                        );
                    }
                }
            }
        }
        // Nothing leaves without `removed`, and no revision goes back.
        for (k, o) in &before {
            let n = after
                .get(k)
                .unwrap_or_else(|| panic!("{k:?} left the state without `removed`"));
            assert!(
                self.rebasing || n.revision >= o.revision,
                "revision of {k:?} went back"
            );
        }
        assert_eq!(
            self.node.digest(),
            self.node.recompute_digest(),
            "digest drifted"
        );
        if !self.rebasing {
            assert!(self.node.cursor() >= self.last_cursor, "cursor went back");
            self.check_cursor();
        }
        self.last_cursor = self.node.cursor();
        r
    }

    /// What the cursor claims: all the controller wanted or removed up to it is recorded.
    fn check_cursor(&self) {
        let c = self.node.cursor();
        for (k, (rev, _)) in &self.wanted {
            if *rev <= c {
                let held = self.node.get(k.0, &k.1).map(|o| o.revision);
                assert_eq!(held, Some(*rev), "{k:?} is under the cursor {c}");
            }
        }
        for (k, (rev, _)) in &self.records {
            if *rev <= c
                && let Some(o) = self.node.get(k.0, &k.1)
            {
                assert!(
                    matches!(o.standing, Standing::Removing { .. }) || o.revision > *rev,
                    "removal {k:?} is under the cursor {c} but not recorded"
                );
            }
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// Sends one change on the open stream, with a chance of a fault.
    fn send(&mut self, msg: Msg) {
        let seq = self.next_seq();
        let d = down(seq, msg);
        match self.rng.below(100) {
            // Lost: the next one shows the gap.
            0..=2 => self.diverged = true,
            // Delivered twice: the copy is refused.
            3..=5 if !self.diverged => {
                self.deliver(d.clone()).expect("first delivery");
                assert!(matches!(
                    self.deliver(d),
                    Err(SyncError::CompareAgain { .. })
                ));
                self.reconnect();
            }
            // Its successor arrives first.
            6..=7 if !self.diverged => {
                let later = put_raw(Kind::Volume as i32, "late", self.rev + 1000, b"");
                assert!(matches!(
                    self.deliver(down(seq + 1, later)),
                    Err(SyncError::CompareAgain { .. })
                ));
                self.reconnect();
            }
            _ if self.diverged => {
                assert!(matches!(
                    self.deliver(d),
                    Err(SyncError::CompareAgain { .. })
                ));
                self.reconnect();
            }
            _ => {
                self.deliver(d).expect("an in-order message is accepted");
            }
        }
    }

    /// A new stream: the node lists what it holds, the controller answers with differences.
    fn reconnect(&mut self) {
        self.node.begin_stream();
        self.seq = 0;
        self.diverged = false;
        self.forgotten.clear();
        let rebase = self.compared_history.is_some_and(|e| e != self.history);
        self.rebasing = rebase;
        let pages = self.node.inventory_pages();
        assert!(pages.iter().all(|p| p.len() <= INVENTORY_PAGE));
        let mut msgs = Vec::new();
        let mut listed = BTreeSet::new();
        self.orphans.clear();
        self.lingering.clear();
        for h in pages.concat() {
            let kind = Kind::try_from(h.kind).expect("a known kind");
            let key = (kind, h.id.clone());
            if let Some((rev, json)) = self.wanted.get(&key) {
                // After a restore the controller's revisions are lower: any difference counts.
                if *rev > h.revision || (rebase && *rev != h.revision) || h.removing {
                    msgs.push(put_raw(h.kind, &h.id, *rev, json));
                }
            } else if let Some((rev, reason)) = self.records.get(&key) {
                msgs.push(remove_raw(h.kind, &h.id, *rev, *reason));
            } else {
                msgs.push(unknown(kind, &h.id));
                if h.removing {
                    self.lingering.insert(key.clone());
                } else {
                    self.orphans.insert(key.clone());
                }
            }
            listed.insert(key);
        }
        for (key, (rev, json)) in &self.wanted {
            if !listed.contains(key) {
                msgs.push(put_raw(key.0 as i32, &key.1, *rev, json));
            }
        }
        // The node does not list it: it is gone, and the record is done.
        self.records.retain(|k, _| listed.contains(k));
        // The differences come in any order.
        for i in (1..msgs.len()).rev() {
            let j = self.rng.below(i + 1);
            msgs.swap(i, j);
        }
        if self.rng.below(3) == 0 {
            let at = self.rng.below(msgs.len() + 1);
            msgs.insert(at, put_raw(FUTURE_KIND, "x", self.rev, b"{}"));
        }
        msgs.push(compared(self.rev));
        msgs.insert(0, start(&[self.history]));
        for m in msgs {
            let future = matches!(&m, Msg::Put(p) if p.kind == FUTURE_KIND);
            let seq = self.next_seq();
            let shown = format!("{m:?} (rebase: {rebase})");
            self.deliver(down(seq, m)).unwrap_or_else(|e| {
                panic!("the answer to an inventory is accepted: {e:?} on {shown}")
            });
            self.skipped += u64::from(future);
        }
        assert!(self.node.compared());
        if rebase {
            assert_eq!(self.node.cursor(), self.rev, "a rebase sets the cursor");
        } else {
            assert!(self.node.cursor() >= self.rev, "Compared moves the cursor");
        }
        self.rebasing = false;
        self.compared_history = Some(self.history);
        self.check_cursor();
    }

    /// The store is restored from an older backup: its revisions are lower and its history new.
    /// Removals may be pending on the node; then the node compares again.
    fn restore(&mut self) {
        let Some((rev, wanted, records)) = self.snapshot.clone() else {
            return;
        };
        self.rev = rev;
        self.wanted = wanted;
        self.records = records;
        self.history += 1;
        self.reconnect();
    }

    /// Can the controller send a message at the next revision for this key: nothing the node
    /// holds for it is newer (after a restore, orphans can be).
    fn fresh(&self, key: &Key) -> bool {
        self.node.get(key.0, &key.1).is_none_or(|o| {
            let floor = match o.standing {
                Standing::Removing { revision, .. } => revision.max(o.revision),
                _ => o.revision,
            };
            floor <= self.rev
        })
    }

    fn step(&mut self) {
        match self.rng.below(100) {
            // Create.
            0..=29 => {
                let kind = KINDS[self.rng.below(KINDS.len())];
                let key = (kind, format!("o{}", self.rng.below(16)));
                if self.wanted.contains_key(&key)
                    || self.records.contains_key(&key)
                    || !self.fresh(&key)
                {
                    return;
                }
                self.rev += 1;
                let json = self.bytes();
                self.forgotten.remove(&key);
                self.wanted.insert(key.clone(), (self.rev, json.clone()));
                self.send(put_raw(kind as i32, &key.1, self.rev, &json));
            }
            // Change.
            30..=49 => {
                if let Some(key) = self.wanted_key().filter(|k| self.fresh(k)) {
                    self.rev += 1;
                    let json = self.bytes();
                    self.wanted.insert(key.clone(), (self.rev, json.clone()));
                    self.send(put_raw(key.0 as i32, &key.1, self.rev, &json));
                }
            }
            // Delete or move.
            50..=64 => {
                if let Some(key) = self.wanted_key().filter(|k| self.fresh(k)) {
                    self.rev += 1;
                    let reason =
                        [Reason::Deleted, Reason::Moved, Reason::Operator][self.rng.below(3)];
                    self.wanted.remove(&key);
                    self.records.insert(key.clone(), (self.rev, reason));
                    self.send(remove_raw(key.0 as i32, &key.1, self.rev, reason));
                }
            }
            // The controller loses its record of an object, without a word.
            65..=69 => {
                if let Some(key) = self.wanted_key() {
                    self.wanted.remove(&key);
                    self.forgotten.insert(key);
                }
            }
            // A removal finishes on the node, long after it began.
            70..=84 => {
                let marked = self.marked();
                if let Some(key) = self.pick(&marked) {
                    assert!(self.node.removed(key.0, &key.1));
                    self.records.remove(&key);
                    assert_eq!(self.node.digest(), self.node.recompute_digest());
                }
            }
            // `removed` for an object that nothing marked does nothing.
            // An object the controller did not know is known again, at the revision the node holds.
            87 => {
                let orphans: Vec<Key> = self
                    .orphans
                    .iter()
                    .filter(|k| !self.wanted.contains_key(*k) && !self.records.contains_key(*k))
                    .cloned()
                    .collect();
                if let Some(key) = self.pick(&orphans)
                    && let Some(o) = self.node.get(key.0, &key.1)
                {
                    self.wanted
                        .insert(key.clone(), (o.revision, o.json.clone()));
                    // No message: the next stream starts with it wanted again.
                    self.reconnect();
                    let o = self.node.get(key.0, &key.1).expect("still held");
                    assert_eq!(o.standing, Standing::Wanted);
                }
            }
            85..=86 => {
                let kind = KINDS[self.rng.below(KINDS.len())];
                let id = format!("o{}", self.rng.below(16));
                if !self.marked().contains(&(kind, id.clone())) {
                    let before = self.held();
                    assert!(!self.node.removed(kind, &id));
                    assert_eq!(before, self.held());
                }
            }
            // A kind the node does not know: skipped, whatever it says.
            88..=91 => {
                let seq = self.next_seq();
                let id = format!("o{}", self.rng.below(16));
                let rev = self.rev + 1;
                let m = if self.rng.below(2) == 0 {
                    put_raw(FUTURE_KIND, &id, rev, b"{}")
                } else {
                    remove_raw(FUTURE_KIND, &id, rev, Reason::Deleted)
                };
                if self.diverged {
                    assert!(self.deliver(down(seq, m)).is_err());
                    self.reconnect();
                } else {
                    self.rev = rev;
                    assert!(self.deliver(down(seq, m)).expect("in order").is_empty());
                    self.skipped += 1;
                }
            }
            // A put below the held revision.
            92..=94 => {
                let held: Vec<(Key, u64)> = self
                    .held()
                    .into_iter()
                    .filter(|(_, o)| o.revision > 0)
                    .map(|(k, o)| (k, o.revision))
                    .collect();
                if let Some((key, rev)) = self.pick(&held) {
                    let seq = self.next_seq();
                    let e = self.deliver(down(seq, put_raw(key.0 as i32, &key.1, rev - 1, b"old")));
                    assert!(
                        matches!(
                            e,
                            Err(SyncError::Stale { .. } | SyncError::CompareAgain { .. })
                        ),
                        "{e:?}"
                    );
                    self.reconnect();
                }
            }
            // An object being removed is wanted again, at a newer revision.
            95..=97 => {
                let marked = self.marked();
                if let Some(key) = self.pick(&marked).filter(|k| self.fresh(k)) {
                    self.rev += 1;
                    let json = self.bytes();
                    self.records.remove(&key);
                    self.wanted.insert(key.clone(), (self.rev, json.clone()));
                    self.send(put_raw(key.0 as i32, &key.1, self.rev, &json));
                }
            }
            // The connection drops and comes back, or the store is restored from a backup.
            98 => self.restore(),
            _ => self.reconnect(),
        }
    }

    /// Node and model agree. `settled`: every removal is done.
    fn agree(&self, settled: bool) {
        let held = self.held();
        for (key, (rev, json)) in &self.wanted {
            let o = held
                .get(key)
                .unwrap_or_else(|| panic!("{key:?} wanted, not held"));
            assert_eq!((o.revision, &o.json), (*rev, json), "{key:?}");
            assert_eq!(o.standing, Standing::Wanted, "{key:?}");
        }
        for (key, o) in &held {
            if self.wanted.contains_key(key) {
                continue;
            }
            if self.records.contains_key(key) || self.lingering.contains(key) {
                // Being removed: by a record, or from before a restore that has no record of it.
                assert!(!settled, "{key:?} still held after its removal");
                assert!(matches!(o.standing, Standing::Removing { .. }), "{key:?}");
            } else if self.forgotten.contains(key) {
                // Not told yet.
                assert_eq!(o.standing, Standing::Wanted, "{key:?}");
            } else {
                assert!(self.orphans.contains(key), "{key:?} held, nobody wants it");
                assert_eq!(o.standing, Standing::Unclaimed, "{key:?}");
            }
        }
        assert_eq!(self.node.skipped(), self.skipped);
        assert_eq!(self.node.digest(), self.node.recompute_digest());
        // The controller's own digest: what it wants, whatever the node is still finishing or
        // holds unclaimed. Before the first comparison after a silent loss it cannot agree.
        if self.forgotten.is_empty() {
            let mut d = [0; 16];
            for ((kind, id), (rev, _)) in &self.wanted {
                xor(&mut d, &leaf(*kind, id, *rev));
            }
            assert_eq!(self.node.digest(), d, "the model's digest");
        }
    }

    /// A quiet point: where nothing was lost the node already agrees; after a comparison it
    /// always does; and once every removal is done nothing is left to remove.
    fn quiet(&mut self) {
        if !self.diverged {
            self.agree(false);
        }
        self.reconnect();
        self.agree(false);
        for key in self.marked() {
            assert!(self.node.removed(key.0, &key.1));
            self.records.remove(&key);
        }
        self.reconnect();
        self.agree(true);
    }
}

fn run_seed(seed: u64) {
    let mut sim = Sim::new(seed);
    sim.reconnect();
    for i in 0..600 {
        sim.step();
        if i % 40 == 20 {
            sim.snapshot = Some((sim.rev, sim.wanted.clone(), sim.records.clone()));
        }
        if i % 40 == 39 {
            sim.quiet();
        }
    }
    sim.quiet();
}

#[test]
fn random_operations_keep_node_and_controller_in_agreement() {
    for seed in 1..=32u64 {
        if let Err(e) = std::panic::catch_unwind(|| run_seed(seed)) {
            eprintln!("random operations failed with seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
}
