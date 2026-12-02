//! Tests of the sync state machine: each rule, then random operations against a model controller.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{Compared, Held, Kind, Put, Remove, SyncDown, Unknown, remove::Reason};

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

/// Applies `msgs` as the next seq numbers and returns the last result (or the first error).
fn feed(s: &mut SyncState, msgs: Vec<Msg>) -> Result<Vec<Action>, SyncError> {
    let mut last = Vec::new();
    for m in msgs {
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
    for seq in [0, 1, 3, 100] {
        let e = s.apply(down(seq, put(Kind::Instance, "b", 6))).unwrap_err();
        assert_eq!(
            e,
            SyncError::CompareAgain {
                expected: 2,
                got: seq
            }
        );
        assert_eq!(s, before);
    }
    // The first message of a stream must be 1.
    let mut fresh = SyncState::new();
    assert!(fresh.apply(down(2, compared(1))).is_err());
    assert!(fresh.apply(down(1, compared(1))).is_ok());
    // A new stream starts again at 1.
    fresh.begin_stream();
    assert!(fresh.apply(down(1, compared(1))).is_ok());
}

#[test]
fn a_lower_revision_is_refused_and_changes_nothing() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5), compared(5)]).unwrap();
    let before = s.clone();
    let e = s.apply(down(3, put(Kind::Instance, "a", 4))).unwrap_err();
    assert_eq!(e, SyncError::Stale { held: 5, got: 4 });
    assert_eq!(s, before, "not even seq moves");
    let e = s
        .apply(down(3, remove(Kind::Instance, "a", 4)))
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

#[test]
fn an_unknown_removal_reason_is_still_a_removal() {
    let mut s = SyncState::new();
    feed(&mut s, vec![put(Kind::Instance, "a", 5)]).unwrap();
    let m = Msg::Remove(Remove {
        kind: Kind::Instance as i32,
        id: "a".into(),
        revision: 6,
        reason: 77,
    });
    let a = feed(&mut s, vec![m]).unwrap();
    assert_eq!(
        a,
        vec![Action::StartRemoval(
            Kind::Instance,
            "a".into(),
            Reason::Unspecified
        )]
    );
}

#[test]
fn a_kind_the_node_does_not_know_is_skipped() {
    let mut s = SyncState::new();
    feed(
        &mut s,
        vec![
            put(Kind::Instance, "a", 1),
            put(Kind::Volume, "v", 2),
            compared(2),
        ],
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
    feed(&mut s, vec![unknown(Kind::Volume, "w")]).unwrap();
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
    assert_eq!(s.seq(), 0);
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

const KINDS: [Kind; 4] = [Kind::Instance, Kind::Volume, Kind::Pool, Kind::Networks];

/// A model controller for one node, and the node it talks to.
struct Sim {
    rng: Rng,
    node: SyncState,
    /// The store's revision.
    rev: u64,
    /// The last `seq` the controller numbered on this stream.
    seq: u64,
    wanted: BTreeMap<Key, (u64, Vec<u8>)>,
    /// Removal records, kept until the node no longer holds the object.
    records: BTreeMap<Key, (u64, Reason)>,
    /// Objects the controller lost its record of without a message, since the last comparison.
    forgotten: BTreeSet<Key>,
    /// What the last comparison found the node holding that nobody wants, with no record.
    orphans: BTreeSet<Key>,
    /// A message was lost or refused since the last comparison: the node may differ.
    diverged: bool,
    /// Messages of an unknown kind the node accepted.
    skipped: u64,
    last_cursor: u64,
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
            diverged: false,
            skipped: 0,
            last_cursor: 0,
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
            assert!(n.revision >= o.revision, "revision of {k:?} went back");
        }
        assert_eq!(
            self.node.digest(),
            self.node.recompute_digest(),
            "digest drifted"
        );
        assert!(self.node.cursor() >= self.last_cursor, "cursor went back");
        self.last_cursor = self.node.cursor();
        self.check_cursor();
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
        let pages = self.node.inventory_pages();
        assert!(pages.iter().all(|p| p.len() <= INVENTORY_PAGE));
        let mut msgs = Vec::new();
        let mut listed = BTreeSet::new();
        self.orphans.clear();
        for h in pages.concat() {
            let kind = Kind::try_from(h.kind).expect("a known kind");
            let key = (kind, h.id.clone());
            if let Some((rev, json)) = self.wanted.get(&key) {
                if *rev > h.revision {
                    msgs.push(put_raw(h.kind, &h.id, *rev, json));
                }
            } else if let Some((rev, reason)) = self.records.get(&key) {
                msgs.push(remove_raw(h.kind, &h.id, *rev, *reason));
            } else {
                msgs.push(unknown(kind, &h.id));
                self.orphans.insert(key.clone());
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
        for m in msgs {
            let future = matches!(&m, Msg::Put(p) if p.kind == FUTURE_KIND);
            let seq = self.next_seq();
            self.deliver(down(seq, m))
                .expect("the answer to an inventory is accepted");
            self.skipped += u64::from(future);
        }
        assert!(self.node.compared());
        assert!(self.node.cursor() >= self.rev, "Compared moves the cursor");
    }

    fn step(&mut self) {
        match self.rng.below(100) {
            // Create.
            0..=29 => {
                let kind = KINDS[self.rng.below(KINDS.len())];
                let key = (kind, format!("o{}", self.rng.below(16)));
                if self.wanted.contains_key(&key) || self.records.contains_key(&key) {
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
                if let Some(key) = self.wanted_key() {
                    self.rev += 1;
                    let json = self.bytes();
                    self.wanted.insert(key.clone(), (self.rev, json.clone()));
                    self.send(put_raw(key.0 as i32, &key.1, self.rev, &json));
                }
            }
            // Delete or move.
            50..=64 => {
                if let Some(key) = self.wanted_key() {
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
            85..=87 => {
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
                if let Some(key) = self.pick(&marked) {
                    self.rev += 1;
                    let json = self.bytes();
                    self.records.remove(&key);
                    self.wanted.insert(key.clone(), (self.rev, json.clone()));
                    self.send(put_raw(key.0 as i32, &key.1, self.rev, &json));
                }
            }
            // The connection drops and comes back.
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
            if let Some((rev, reason)) = self.records.get(key) {
                assert!(!settled, "{key:?} still held after its removal");
                let standing = Standing::Removing {
                    reason: *reason,
                    revision: *rev,
                };
                assert_eq!(o.standing, standing, "{key:?}");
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
