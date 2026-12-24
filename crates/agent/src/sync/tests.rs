//! Tests of the sync state machine: each rule, then random operations against a model controller.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{Compared, Held, Kind, Put, Remove, Start, SyncDown};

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
fn remove_raw(kind: i32, id: &str, revision: u64) -> Msg {
    Msg::Remove(Remove {
        kind,
        id: id.into(),
        revision,
    })
}
fn remove(kind: Kind, id: &str, revision: u64) -> Msg {
    remove_raw(kind as i32, id, revision)
}
fn compared(revision: u64) -> Msg {
    Msg::Compared(Compared { revision })
}

fn start(history: &[u8]) -> Msg {
    Msg::Start(Start {
        history: history.to_vec(),
        stream: 1,
        ..Default::default()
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

/// Replaces `remove_marks_and_holds_until_removed`: a `Remove` no longer marks an object to be
/// held until its work is reported done; it drops it at once.
#[test]
fn a_remove_drops_the_object() {
    let mut s = SyncState::new();
    feed(
        &mut s,
        vec![put(Kind::Instance, "a", 5), put(Kind::Volume, "v", 6)],
    )
    .unwrap();
    let with_v = s.digest();
    let a = feed(&mut s, vec![remove(Kind::Instance, "a", 7)]).unwrap();
    assert_eq!(a, vec![Action::Removed(Kind::Instance, "a".into())]);
    assert!(s.get(Kind::Instance, "a").is_none(), "no longer held");
    assert_eq!(s.inventory_pages()[0].len(), 1, "no longer listed");
    assert_eq!(s.digest(), s.recompute_digest());
    assert_ne!(s.digest(), with_v, "out of the digest");
    // A second Remove finds nothing to do.
    assert!(
        feed(&mut s, vec![remove(Kind::Instance, "a", 8)])
            .unwrap()
            .is_empty()
    );
    // Wanted again later: a plain Put.
    let a = feed(&mut s, vec![put(Kind::Instance, "a", 9)]).unwrap();
    assert_eq!(a, vec![Action::Apply(Kind::Instance, "a".into())]);
    assert_eq!(s.digest(), s.recompute_digest());
    // Dropping the last object of a kind leaves no empty map behind.
    feed(&mut s, vec![remove(Kind::Volume, "v", 10)]).unwrap();
    let mut only_a = SyncState::new();
    feed(&mut only_a, vec![put(Kind::Instance, "a", 9)]).unwrap();
    assert_eq!(s.iter().count(), 1);
    assert_eq!(s.digest(), only_a.digest());
}

#[test]
fn remove_of_something_not_held_is_nothing() {
    let mut s = SyncState::new();
    let a = feed(&mut s, vec![remove(Kind::Instance, "ghost", 3)]).unwrap();
    assert!(a.is_empty());
    assert!(s.is_empty());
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
        remove_raw(FUTURE_KIND, "a", 11),
        put_raw(Kind::Unspecified as i32, "a", 12, b"{}"),
        remove_raw(0, "v", 13),
    ];
    for m in msgs {
        assert!(feed(&mut s, vec![m]).unwrap().is_empty());
    }
    // A message with no body at all (a message type of a newer controller).
    let seq = s.seq() + 1;
    assert!(s.apply(SyncDown { seq, msg: None }).unwrap().is_empty());
    assert_eq!(s.skipped(), 5);
    assert_eq!(s.seq(), before.seq() + 5, "seq moved on");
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
fn the_digest_follows_each_change_and_is_unambiguous() {
    let mut s = SyncState::new();
    assert_eq!(s.digest(), [0; 16]);
    let steps = vec![
        put(Kind::Instance, "a", 1),
        put(Kind::Instance, "b", 2),
        put(Kind::Volume, "a", 3),
        put(Kind::Instance, "a", 4),
        remove(Kind::Instance, "b", 5),
    ];
    for m in steps {
        feed(&mut s, vec![m]).unwrap();
        assert_eq!(s.digest(), s.recompute_digest());
    }
    assert_ne!(s.digest(), [0; 16]);
    // Revision, kind and id each matter, and so does where an id ends.
    let d = |kind, id: &str, rev| leaf(kind, id, rev);
    assert_ne!(d(Kind::Instance, "a", 1), d(Kind::Instance, "a", 2));
    assert_ne!(d(Kind::Instance, "a", 1), d(Kind::Volume, "a", 1));
    assert_ne!(d(Kind::Instance, "a", 1), d(Kind::Instance, "b", 1));
    assert_ne!(d(Kind::Instance, "ab", 1), d(Kind::Instance, "a", 1));
    // Only what is held counts: "b" is gone from it, "a" is in it.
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
fn a_message_malformed_for_the_stream_is_a_protocol_error() {
    let mut s = SyncState::new();
    // The first message must be Start, also before any begin_stream.
    for m in [
        put(Kind::Instance, "a", 1),
        compared(1),
        remove(Kind::Instance, "a", 1),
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
    // A second Compared.
    s.apply(down(2, compared(5))).unwrap();
    let before = s.clone();
    assert!(matches!(
        s.apply(down(3, compared(6))),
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
    assert!(s.is_empty());
    // u64::MAX is out of range in every message, also for a kind the node does not know.
    let before = s.clone();
    for m in [
        put(Kind::Instance, "b", u64::MAX),
        put_raw(FUTURE_KIND, "b", u64::MAX, b""),
        remove(Kind::Instance, "a", u64::MAX),
        remove_raw(FUTURE_KIND, "a", u64::MAX),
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
    assert_eq!(c.get(Kind::Instance, "b").unwrap().revision, u64::MAX - 1);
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

/// Replaces `removing_and_unclaimed_objects_count_toward_the_limits`: nothing is held as being
/// removed or unclaimed any more; a `Remove` gives its object's room back at once.
#[test]
fn a_remove_gives_its_room_back() {
    let mut s = SyncState::new();
    for i in 0..MAX_OBJECTS_PER_KIND {
        feed(
            &mut s,
            vec![put_raw(Kind::Pool as i32, &i.to_string(), 1, b"")],
        )
        .unwrap();
    }
    let extra = put_raw(Kind::Pool as i32, "extra", 3, b"");
    assert_eq!(
        feed(&mut s, vec![extra.clone()]).unwrap_err(),
        SyncError::TooManyObjects
    );
    feed(&mut s, vec![remove(Kind::Pool, "1", 2)]).unwrap();
    feed(&mut s, vec![extra]).unwrap();
    // Bytes: the total counts what is held, and a `Remove` gives it back.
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
    let more = put_raw(Kind::Image as i32, "i", 3, b"x");
    let before = s.clone();
    assert_eq!(
        feed(&mut s, vec![more.clone()]).unwrap_err(),
        SyncError::TooMuchData
    );
    assert!(s == before, "a refused Put changed the state");
    feed(&mut s, vec![remove(Kind::Volume, "1", 2)]).unwrap();
    feed(&mut s, vec![more]).unwrap();
    // Replacing an object by a smaller one is fine too.
    feed(&mut s, vec![put_raw(Kind::Volume as i32, "2", 3, b"")]).unwrap();
}

#[test]
fn a_rebase_takes_lower_revisions() {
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
    assert!(!cut.compared());
    cut.begin_stream();
    assert!(feed_history(&mut cut, e1, vec![put(Kind::Instance, "a", 5)]).is_err());
    // The rebase: lower revisions in; what the restored store does not want is removed, at any
    // revision (the controller sends a Remove for each).
    s.begin_stream();
    feed_history(
        &mut s,
        e2,
        vec![
            put(Kind::Instance, "a", 10),
            remove(Kind::Instance, "b", 5),
            remove(Kind::Instance, "c", 20),
            compared(20),
        ],
    )
    .unwrap();
    assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 10);
    assert_eq!(s.len(), 1, "only what the restored store wants");
    assert_eq!(s.digest(), s.recompute_digest());
    assert_eq!(s.history(), e2);
    // Afterwards the normal rules apply again, and e2 is the history.
    assert!(feed_history(&mut s, e2, vec![put(Kind::Instance, "a", 9)]).is_err());
    feed_history(&mut s, e2, vec![put(Kind::Instance, "a", 21)]).unwrap();
    s.begin_stream();
    assert!(feed_history(&mut s, e2, vec![put(Kind::Instance, "a", 5)]).is_err());
}

/// A node whose first comparison was cut holds objects and no history: its next stream is a
/// rebase, whatever history it names (its objects may be of a history the store no longer has),
/// so a lower revision is taken. A node that holds nothing and has no history is no rebase.
#[test]
fn a_node_whose_first_comparison_was_cut_takes_its_next_one_as_a_rebase() {
    let mut s = SyncState::new();
    feed_history(&mut s, b"old", vec![put(Kind::Instance, "a", 500)]).unwrap();
    assert!(s.history().is_empty(), "cut before Compared");
    s.begin_stream();
    feed_history(
        &mut s,
        b"new",
        vec![put(Kind::Instance, "a", 5), compared(5)],
    )
    .unwrap();
    assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 5);
    // Afterwards the normal rules apply.
    assert!(feed_history(&mut s, b"new", vec![put(Kind::Instance, "a", 4)]).is_err());
    // Holding nothing: no rebase (the revision rules of one history from the start).
    let mut fresh = SyncState::new();
    feed_history(&mut fresh, b"new", vec![put(Kind::Instance, "a", 5)]).unwrap();
    assert!(feed_history(&mut fresh, b"new", vec![put(Kind::Instance, "a", 4)]).is_err());
}

/// A stream that ends before its `Compared` is not a complete comparison: the caller hands
/// nothing to the handlers from it, and the next stream compares again from what is held.
#[test]
fn a_comparison_is_complete_only_at_its_compared() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5), compared(5)]).unwrap();
    assert!(s.compared());
    s.begin_stream();
    assert!(!s.compared(), "a new stream is not compared yet");
    feed(&mut s, vec![remove(Kind::Instance, "a", 6)]).unwrap();
    assert!(!s.compared(), "its answer is not complete");
    // It ends there; the next one starts over.
    s.begin_stream();
    assert!(!s.compared());
    feed(&mut s, vec![put(Kind::Instance, "a", 6), compared(6)]).unwrap();
    assert!(s.compared());
    assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 6);
}

#[test]
fn the_stream_number_the_history_and_the_kinds_are_exposed() {
    let mut s = SyncState::new();
    assert_eq!((s.stream(), s.history()), (0, b"".as_slice()));
    assert_eq!(SyncState::handled_kinds().len(), 11);
    assert!(SyncState::handled_kinds().contains(&Kind::Holds));
    assert!(SyncState::handled_kinds().contains(&Kind::Controllers));
    assert!(SyncState::handled_kinds().contains(&Kind::Roles));
    assert!(SyncState::handled_kinds().contains(&Kind::Networks));
    assert!(SyncState::handled_kinds().contains(&Kind::Member));
    // A stream number of 0 is refused, and nothing changes.
    let zero = Msg::Start(Start {
        history: b"e".to_vec(),
        stream: 0,
        ..Default::default()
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
        ..Default::default()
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

/// A `Start` whose control protocol numbers share none with this node's, or are not of their
/// form, ends the stream before anything is applied: nothing changes (not even the numbering), and
/// the handlers get nothing from it. "None" and the numbers one apart are taken.
#[test]
fn a_start_of_no_common_number_ends_the_stream_before_anything_is_applied() {
    let numbered = |protocol, protocol_oldest| {
        Msg::Start(Start {
            history: b"\x01".to_vec(),
            stream: 7,
            protocol,
            protocol_oldest,
        })
    };
    // A node that holds something from an earlier comparison.
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5), compared(5)]).unwrap();
    for (own, oldest, form) in [
        (3, 2, false),
        (1025, 0, true),
        (1, 2, true),
        (u32::MAX, 0, true),
    ] {
        s.begin_stream();
        let before = s.clone();
        let got = s.apply(down(1, numbered(own, oldest)));
        match got {
            Err(SyncError::ControlProtocol(m)) => {
                assert_eq!(matches!(m, Mismatch::Form(_)), form, "{own} {oldest}: {m}");
            }
            other => panic!("{own} {oldest}: {other:?}"),
        }
        assert_eq!(s, before, "nothing applied");
        assert!(!s.compared(), "the handlers get nothing");
        // The rest of that stream is refused too: it must start again.
        assert!(s.apply(down(2, put(Kind::Instance, "a", 9))).is_err());
        assert_eq!(s.get(Kind::Instance, "a").unwrap().revision, 5);
    }
    for (own, oldest) in [(0, 0), (1, 0), (2, 1)] {
        s.begin_stream();
        s.apply(down(1, numbered(own, oldest))).unwrap();
        assert_eq!(s.stream(), 7, "{own} {oldest}");
    }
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
    /// Objects the controller stopped wanting without sending their `Remove` (a missed change),
    /// since the last comparison: the node still holds them until it compares again.
    forgotten: BTreeSet<Key>,
    /// A message was lost or refused since the last comparison: the node may differ.
    diverged: bool,
    /// Messages of an unknown kind the node accepted.
    skipped: u64,
    /// The identifier of the controller's store history; a restore changes it.
    history: u8,
    /// The history of the last comparison the node completed.
    compared_history: Option<u8>,
    /// A rebase comparison is running: revisions may go down.
    rebasing: bool,
    /// An older state of the store, for a restore.
    snapshot: Option<(u64, Wanted)>,
}

impl Sim {
    fn new(seed: u64) -> Self {
        Self {
            rng: Rng(seed),
            node: SyncState::new(),
            rev: 1,
            seq: 0,
            wanted: BTreeMap::new(),
            forgotten: BTreeSet::new(),
            diverged: false,
            skipped: 0,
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
        let (seq, skipped) = (self.node.seq(), self.node.skipped());
        let r = self.node.apply(d);
        let after = self.held();
        match &r {
            Err(_) => {
                assert_eq!(before, after, "a refused message changed the state");
                assert_eq!((seq, skipped), (self.node.seq(), self.node.skipped()));
            }
            Ok(actions) => {
                for a in actions {
                    match a {
                        Action::Apply(k, id) => {
                            assert!(after.contains_key(&(*k, id.clone())), "Apply, not held");
                        }
                        Action::Removed(k, id) => {
                            let key = (*k, id.clone());
                            assert!(before.contains_key(&key), "Removed, was not held");
                            assert!(!after.contains_key(&key), "Removed, still held");
                        }
                    }
                }
            }
        }
        // Nothing leaves without a `Remove` (its action), and no revision goes back.
        for (k, o) in &before {
            match after.get(k) {
                None => assert!(
                    matches!(&r, Ok(a) if a.contains(&Action::Removed(k.0, k.1.clone()))),
                    "{k:?} left the state without a Remove"
                ),
                Some(n) => assert!(
                    self.rebasing || n.revision >= o.revision,
                    "revision of {k:?} went back"
                ),
            }
        }
        assert_eq!(
            self.node.digest(),
            self.node.recompute_digest(),
            "digest drifted"
        );
        r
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

    /// The answer to the node's inventory: a `Put` for what the controller wants and the node
    /// lacks or holds older, a `Remove` (at the comparison's revision) for what the node holds
    /// and the controller does not want there; in any order, sometimes with a message of a kind
    /// the node does not know.
    fn answer(&mut self, rebase: bool) -> Vec<Msg> {
        let mut msgs = Vec::new();
        let mut listed = BTreeSet::new();
        let pages = self.node.inventory_pages();
        assert!(pages.iter().all(|p| p.len() <= INVENTORY_PAGE));
        for h in pages.concat() {
            let kind = Kind::try_from(h.kind).expect("a known kind");
            let key = (kind, h.id.clone());
            match self.wanted.get(&key) {
                // After a restore the controller's revisions are lower: any difference counts.
                Some((rev, json)) => {
                    if *rev > h.revision || (rebase && *rev != h.revision) {
                        msgs.push(put_raw(h.kind, &h.id, *rev, json));
                    }
                }
                None => msgs.push(remove_raw(h.kind, &h.id, self.rev)),
            }
            listed.insert(key);
        }
        for (key, (rev, json)) in &self.wanted {
            if !listed.contains(key) {
                msgs.push(put_raw(key.0 as i32, &key.1, *rev, json));
            }
        }
        for i in (1..msgs.len()).rev() {
            let j = self.rng.below(i + 1);
            msgs.swap(i, j);
        }
        if self.rng.below(3) == 0 {
            let at = self.rng.below(msgs.len() + 1);
            msgs.insert(at, put_raw(FUTURE_KIND, "x", self.rev, b"{}"));
        }
        msgs.insert(0, start(&[self.history]));
        msgs
    }

    /// Delivers the messages of an answer, each of which the node must accept.
    fn deliver_answer(&mut self, msgs: Vec<Msg>, rebase: bool) {
        for m in msgs {
            let future = matches!(&m, Msg::Put(p) if p.kind == FUTURE_KIND);
            let seq = self.next_seq();
            let shown = format!("{m:?} (rebase: {rebase})");
            self.deliver(down(seq, m)).unwrap_or_else(|e| {
                panic!("the answer to an inventory is accepted: {e:?} on {shown}")
            });
            self.skipped += u64::from(future);
        }
    }

    /// A new stream: the node lists what it holds, the controller answers with the differences.
    /// Sometimes the stream ends before its `Compared` (not complete), and the node opens another.
    fn reconnect(&mut self) {
        self.node.begin_stream();
        self.seq = 0;
        self.diverged = false;
        // As both sides decide it: another history, or none yet while holding something.
        let rebase = match self.compared_history {
            Some(e) => e != self.history,
            None => !self.node.is_empty(),
        };
        self.rebasing = rebase;
        let mut msgs = self.answer(rebase);
        if self.rng.below(10) == 0 {
            let cut = 1 + self.rng.below(msgs.len());
            msgs.truncate(cut);
            self.deliver_answer(msgs, rebase);
            assert!(!self.node.compared(), "an answer cut short is not complete");
            return self.reconnect();
        }
        msgs.push(compared(self.rev));
        self.deliver_answer(msgs, rebase);
        assert!(self.node.compared());
        self.rebasing = false;
        self.forgotten.clear();
        self.compared_history = Some(self.history);
        self.agree();
    }

    /// The store is restored from an older backup: its revisions are lower and its history new.
    fn restore(&mut self) {
        let Some((rev, wanted)) = self.snapshot.clone() else {
            return;
        };
        self.rev = rev;
        self.wanted = wanted;
        self.history += 1;
        self.reconnect();
    }

    fn step(&mut self) {
        match self.rng.below(100) {
            // Create.
            0..=29 => {
                let kind = KINDS[self.rng.below(KINDS.len())];
                let key = (kind, format!("o{}", self.rng.below(16)));
                if self.wanted.contains_key(&key) || self.forgotten.contains(&key) {
                    return;
                }
                self.rev += 1;
                let json = self.bytes();
                self.wanted.insert(key.clone(), (self.rev, json.clone()));
                self.send(put_raw(kind as i32, &key.1, self.rev, &json));
            }
            // Change.
            30..=49 => {
                if let Some(key) = self.wanted_key() {
                    self.rev += 1;
                    let json = self.bytes();
                    self.wanted.insert(key.clone(), (self.rev, json.clone()));
                    self.send(put_raw(key.0 as i32, &key.1, self.rev, &json));
                }
            }
            // Delete or move away.
            50..=64 => {
                if let Some(key) = self.wanted_key() {
                    self.rev += 1;
                    self.wanted.remove(&key);
                    self.send(remove_raw(key.0 as i32, &key.1, self.rev));
                }
            }
            // The controller stops wanting an object without a word (a missed change).
            65..=69 => {
                if let Some(key) = self.wanted_key() {
                    self.rev += 1;
                    self.wanted.remove(&key);
                    self.forgotten.insert(key);
                }
            }
            // A kind the node does not know: skipped, whatever it says.
            70..=79 => {
                let seq = self.next_seq();
                let id = format!("o{}", self.rng.below(16));
                let rev = self.rev + 1;
                let m = if self.rng.below(2) == 0 {
                    put_raw(FUTURE_KIND, &id, rev, b"{}")
                } else {
                    remove_raw(FUTURE_KIND, &id, rev)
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
            // A Put or a Remove below the held revision.
            80..=89 => {
                let held: Vec<(Key, u64)> = self
                    .held()
                    .into_iter()
                    .filter(|(_, o)| o.revision > 0)
                    .map(|(k, o)| (k, o.revision))
                    .collect();
                if let Some((key, rev)) = self.pick(&held) {
                    let seq = self.next_seq();
                    let m = if self.rng.below(2) == 0 {
                        put_raw(key.0 as i32, &key.1, rev - 1, b"old")
                    } else {
                        remove_raw(key.0 as i32, &key.1, rev - 1)
                    };
                    let e = self.deliver(down(seq, m));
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
            // The store is restored from a backup, or the connection drops and comes back.
            90..=93 => self.restore(),
            _ => self.reconnect(),
        }
    }

    /// After a complete comparison the node holds exactly what the controller wants there, and
    /// both digests agree.
    fn agree(&self) {
        let held = self.held();
        assert_eq!(
            held.keys().collect::<Vec<_>>(),
            self.wanted.keys().collect::<Vec<_>>(),
            "the node holds exactly what is wanted"
        );
        for (key, (rev, json)) in &self.wanted {
            let o = &held[key];
            assert_eq!((o.revision, &o.json), (*rev, json), "{key:?}");
        }
        assert_eq!(self.node.skipped(), self.skipped);
        let mut d = [0; 16];
        for ((kind, id), (rev, _)) in &self.wanted {
            xor(&mut d, &leaf(*kind, id, *rev));
        }
        assert_eq!(self.node.digest(), d, "the model's digest");
    }

    /// A quiet point: where nothing was lost the node holds what was sent (the wanted set and
    /// the missed changes); a comparison then brings it to exactly the wanted set.
    fn quiet(&mut self) {
        if !self.diverged {
            let held: BTreeSet<Key> = self.held().into_keys().collect();
            let sent: BTreeSet<Key> = self.wanted.keys().chain(&self.forgotten).cloned().collect();
            assert_eq!(held, sent, "what was sent is held");
        }
        self.reconnect();
        assert!(self.forgotten.is_empty());
    }
}

fn run_seed(seed: u64) {
    let mut sim = Sim::new(seed);
    sim.reconnect();
    for i in 0..600 {
        sim.step();
        if i % 40 == 20 {
            sim.snapshot = Some((sim.rev, sim.wanted.clone()));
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
