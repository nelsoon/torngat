//! Role removal, RR-1: the cleared mark and the removal record, their write rules, the time
//! limits and the state of a removal; and the readers of `platform/raft` with marks there.

use torngat_api::node::Role;

use super::*;
use crate::cleared::{self, How, Mark};
use crate::removal::{self, End, Removal, State};

fn mark_of(how: How, t: i64) -> Mark {
    Mark::new(how, at(t))
}

/// The fingerprint of an administrator's key, as the API writes it (#141).
fn admin(byte: &str) -> crate::Author {
    torngat_pki::admin::AdminFingerprint::parse(&format!("torngatk1-sha256:{}", byte.repeat(32)))
        .unwrap()
        .into()
}

/// A new member record of `node`, moved on to `to` (`removing`, or `removing` then `removed`).
async fn ended(s: &Store, node: &str, to: MemberState) -> NodeId {
    let id = create(s, &new(node), at(1)).await.unwrap();
    set_state(s, id, &[MemberState::Adding], MemberState::Removing, at(2))
        .await
        .unwrap();
    if to == MemberState::Removed {
        set_state(s, id, &[MemberState::Removing], MemberState::Removed, at(3))
            .await
            .unwrap();
    }
    id
}

/// Known answers: only ever added to. The cleared mark, one per `how`, its key, and what is
/// refused.
#[test]
fn cleared_marks_known_answers() {
    assert_eq!(
        cleared::mark_key(12).unwrap().as_str(),
        "platform/raft/cleared/12"
    );
    for (how, name) in [
        (How::Reported, "reported"),
        (How::NeverJoined, "never_joined"),
        (How::Forgotten, "forgotten"),
        (How::Forced, "forced"),
        (How::Restore, "restore"),
    ] {
        let text = format!(r#"{{"version":1,"how":"{name}","time":"2027-01-01T00:00:00Z"}}"#);
        let m = mark_of(how, 1_798_761_600);
        assert_eq!(
            String::from_utf8(cleared::encode_mark(&m).unwrap()).unwrap(),
            text
        );
        assert_eq!(cleared::decode_mark(text.as_bytes()), Ok(m), "{text}");
    }
    for bad in [
        r#"{"version":2,"how":"reported","time":"2027-01-01T00:00:00Z"}"#,
        r#"{"version":0,"how":"reported","time":"2027-01-01T00:00:00Z"}"#,
        r#"{"version":1,"how":"wiped","time":"2027-01-01T00:00:00Z"}"#,
        r#"{"version":1,"how":"Reported","time":"2027-01-01T00:00:00Z"}"#,
        r#"{"version":1,"how":"reported","time":"2027-01-01T00:00:00Z","id":3}"#,
        r#"{"version":1,"how":"reported","time":"yesterday"}"#,
        r#"{"version":1,"how":"reported"}"#,
        r#"{"version":1,"time":"2027-01-01T00:00:00Z"}"#,
        r#"{"how":"reported","time":"2027-01-01T00:00:00Z"}"#,
        "",
    ] {
        assert_eq!(
            cleared::decode_mark(bad.as_bytes()),
            Err(FormatError),
            "{bad}"
        );
    }
    for (key, id) in [
        ("platform/raft/cleared/7", Some(7)),
        ("platform/raft/cleared/07", None),
        ("platform/raft/cleared/7/x", None),
        ("platform/raft/cleared", None),
        ("platform/raft/members/7", None),
        ("platform/raft/peerkeys/7", None),
    ] {
        assert_eq!(
            cleared::mark_id_of(&Key::try_from(key.to_owned()).unwrap()),
            id,
            "{key}"
        );
    }
}

/// Known answers: only ever added to. The removal record open, forced and pending, and each end;
/// its key; what is refused, in reading and in writing.
#[test]
fn role_removal_known_answers() {
    let n2 = name("n2");
    assert_eq!(
        removal::removal_key(&n2, Role::Compute).unwrap().as_str(),
        "platform/roleremovals/n2/compute"
    );
    let open = Removal::open(3, at(1_798_761_600));
    let forced = Removal {
        forced: Some(at(1_798_765_200)),
        ..open.clone()
    };
    let ended = |r: &Removal, how| Removal {
        ended: Some((at(1_798_768_800), how)),
        ..r.clone()
    };
    let req = r#""version":1,"number":3,"requested":"2027-01-01T00:00:00Z""#;
    let frc = r#""forced":"2027-01-01T01:00:00Z""#;
    let end = r#""ended":"2027-01-01T02:00:00Z""#;
    for (r, text) in [
        (open.clone(), format!("{{{req}}}")),
        (forced.clone(), format!("{{{req},{frc}}}")),
        (
            ended(&open, End::Done),
            format!(r#"{{{req},{end},"how":"done"}}"#),
        ),
        (
            ended(&open, End::Cancelled),
            format!(r#"{{{req},{end},"how":"cancelled"}}"#),
        ),
        (
            ended(&forced, End::Forced),
            format!(r#"{{{req},{frc},{end},"how":"forced"}}"#),
        ),
        (
            ended(&forced, End::Done),
            format!(r#"{{{req},{frc},{end},"how":"done"}}"#),
        ),
    ] {
        // Written as version 2 (owner's decision Q247 b); a force without a due moment is no
        // longer written. Each version 1 text is still read.
        let written = removal::encode_removal(&r).map(|v| String::from_utf8(v).unwrap());
        if r.forced.is_some() {
            assert_eq!(written, Err(FormatError), "{text}");
        } else {
            assert_eq!(
                written,
                Ok(text.replacen(r#""version":1"#, r#""version":2"#, 1)),
                "{text}"
            );
        }
        assert_eq!(removal::decode_removal(text.as_bytes()), Ok(r), "{text}");
    }
    // Version 2, open: a known answer since RR-6 (it was refused before).
    assert_eq!(
        removal::decode_removal(
            r#"{"version":2,"number":3,"requested":"2027-01-01T00:00:00Z"}"#.as_bytes()
        ),
        Ok(open.clone())
    );
    for bad in [
        r#"{"version":3,"number":3,"requested":"2027-01-01T00:00:00Z"}"#.to_owned(),
        format!(r#"{{{req},"more":1}}"#),
        r#"{"version":1,"number":0,"requested":"2027-01-01T00:00:00Z"}"#.to_owned(),
        r#"{"version":1,"number":-1,"requested":"2027-01-01T00:00:00Z"}"#.to_owned(),
        r#"{"version":1,"requested":"2027-01-01T00:00:00Z"}"#.to_owned(),
        r#"{"version":1,"number":3}"#.to_owned(),
        // `ended` and `how` together or neither.
        format!("{{{req},{end}}}"),
        format!(r#"{{{req},"how":"done"}}"#),
        format!(r#"{{{req},{end},"how":"gone"}}"#),
        // Ended `forced` without being forced; cancelled once forced.
        format!(r#"{{{req},{end},"how":"forced"}}"#),
        format!(r#"{{{req},{frc},{end},"how":"cancelled"}}"#),
    ] {
        assert_eq!(
            removal::decode_removal(bad.as_bytes()),
            Err(FormatError),
            "{bad}"
        );
    }
    for bad in [
        Removal::open(0, at(0)),
        ended(&open, End::Forced),
        ended(&forced, End::Cancelled),
    ] {
        assert_eq!(removal::encode_removal(&bad), Err(FormatError), "{bad:?}");
    }
}

/// A mark is written once: a second write, of any `how`, reads the first and changes nothing,
/// byte for byte; one view of the members reads it; a mark that does not decode is an error there
/// (it decides nothing) and is never written over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cleared_mark_is_written_once() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let id = ended(&s, "n2", MemberState::Removed).await;
    let k = cleared::mark_key(id).unwrap();
    let first = mark_of(How::Reported, 5);
    assert_eq!(
        cleared::mark(&s, id, &first).await.unwrap(),
        (first.clone(), true)
    );
    let stored = s.get(&k).await.unwrap().unwrap();
    for how in [How::Forced, How::Forgotten, How::Reported, How::Restore] {
        assert_eq!(
            cleared::mark(&s, id, &mark_of(how, 9)).await.unwrap(),
            (first.clone(), false),
            "{how:?}"
        );
        let after = s.get(&k).await.unwrap().unwrap();
        assert_eq!(
            (after.revision, &after.value),
            (stored.revision, &stored.value)
        );
    }
    let m = read(&s).await.unwrap();
    assert_eq!(m.cleared(id).unwrap(), Some(&first));
    assert_eq!(m.cleared(1).unwrap(), None);
    // A mark that does not decode, of another removed record.
    let other = ended(&s, "n3", MemberState::Removed).await;
    let k3 = cleared::mark_key(other).unwrap();
    s.put(k3.clone(), b"{}".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    assert!(matches!(
        read(&s).await.unwrap().cleared(other),
        Err(MemberError::BadForm { .. })
    ));
    assert!(matches!(
        cleared::mark(&s, other, &first).await,
        Err(MemberError::BadForm { .. })
    ));
    assert_eq!(s.get(&k3).await.unwrap().unwrap().value, b"{}".to_vec());
    s.shutdown().await.unwrap();
}

/// Writers at once leave one mark, whichever wins, and each is answered with that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn marks_written_at_once_leave_one() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let id = ended(&s, "n2", MemberState::Removed).await;
    let hows = [How::Reported, How::Forced, How::Forgotten, How::Restore];
    let tasks: Vec<_> = hows
        .iter()
        .zip(0..)
        .map(|(how, t)| {
            let (s, m) = (s.clone(), mark_of(*how, t));
            tokio::spawn(async move { cleared::mark(&s, id, &m).await.unwrap() })
        })
        .collect();
    let mut answers = Vec::new();
    for t in tasks {
        answers.push(t.await.unwrap());
    }
    let stored = read(&s)
        .await
        .unwrap()
        .cleared(id)
        .unwrap()
        .cloned()
        .unwrap();
    assert!(
        answers.iter().all(|(a, _)| *a == stored),
        "{answers:?} {stored:?}"
    );
    let written = answers.iter().filter(|(_, w)| *w).count();
    assert_eq!(written, 1, "one writer wrote it: {answers:?}");
    s.shutdown().await.unwrap();
}

/// A removal record changes only by its steps: the first removal is 1; a removal keeps its number
/// and its `requested` until it ends; its force is replaced or cleared until it started, never
/// after (owner's decision Q239 c); nothing follows an ended one but a new one, with its number
/// plus 1. A refused step writes nothing; a record that does not decode is never written over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_record_changes_only_by_its_steps() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let n2 = name("n2");
    let k = removal::removal_key(&n2, Role::Compute).unwrap();
    let write = |r: Removal| removal::change(&s, &n2, Role::Compute, move |_| Some(r.clone()));
    let refused = |r: Result<Option<Removal>, MemberError>| {
        assert!(matches!(r, Err(MemberError::Removal(_))), "{r:?}");
    };
    // The first is 1, open.
    refused(write(Removal::open(2, at(1))).await);
    refused(
        write(Removal {
            forced: Some(at(1)),
            force_at: Some(at(1)),
            ..Removal::open(1, at(1))
        })
        .await,
    );
    assert!(s.get(&k).await.unwrap().is_none());
    let open = Removal::open(1, at(1));
    assert_eq!(write(open.clone()).await.unwrap(), Some(open.clone()));
    let written = s.get(&k).await.unwrap().unwrap();
    // Writing what is there writes nothing.
    assert_eq!(write(open.clone()).await.unwrap(), Some(open.clone()));
    assert_eq!(s.get(&k).await.unwrap().unwrap().revision, written.revision);
    // Open: no other number, no other `requested`, no new one.
    refused(write(Removal::open(2, at(1))).await);
    refused(write(Removal::open(1, at(2))).await);
    let forced = Removal {
        forced: Some(at(3)),
        force_at: Some(at(4)),
        ..open.clone()
    };
    assert_eq!(write(forced.clone()).await.unwrap(), Some(forced.clone()));
    // Replaced or cleared until started (Q239 c), never after.
    assert_eq!(write(open.clone()).await.unwrap(), Some(open.clone()));
    let again = Removal {
        forced: Some(at(4)),
        force_at: Some(at(4)),
        ..open.clone()
    };
    assert_eq!(write(again.clone()).await.unwrap(), Some(again.clone()));
    assert_eq!(write(forced.clone()).await.unwrap(), Some(forced.clone()));
    let forced = Removal {
        force_started: Some(at(4)),
        ..forced
    };
    assert_eq!(write(forced.clone()).await.unwrap(), Some(forced.clone()));
    refused(write(open.clone()).await);
    refused(write(again.clone()).await);
    refused(
        write(Removal {
            forced: Some(at(4)),
            force_at: Some(at(4)),
            force_started: Some(at(4)),
            ..open.clone()
        })
        .await,
    );
    let ended = Removal {
        ended: Some((at(5), End::Forced)),
        ..forced.clone()
    };
    assert_eq!(write(ended.clone()).await.unwrap(), Some(ended.clone()));
    // Ended: never changed; only a new one, with the next number, open.
    refused(write(forced.clone()).await);
    refused(
        write(Removal {
            ended: Some((at(6), End::Done)),
            ..forced.clone()
        })
        .await,
    );
    refused(write(Removal::open(1, at(7))).await);
    refused(write(Removal::open(3, at(7))).await);
    refused(
        write(Removal {
            forced: Some(at(7)),
            force_at: Some(at(7)),
            ..Removal::open(2, at(7))
        })
        .await,
    );
    let before = s.get(&k).await.unwrap().unwrap();
    assert_eq!(removal::decode_removal(&before.value), Ok(ended.clone()));
    let next = Removal::open(2, at(7));
    assert_eq!(write(next.clone()).await.unwrap(), Some(next.clone()));
    // A step that gives nothing writes nothing and answers what is there.
    let kept = removal::change(&s, &n2, Role::Compute, |_| None).await;
    assert_eq!(kept.unwrap(), Some(next));
    // A record that does not decode decides nothing and is never written over.
    let n3 = name("n3");
    let k3 = removal::removal_key(&n3, Role::Compute).unwrap();
    s.put(k3.clone(), b"{}".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    let r = removal::change(&s, &n3, Role::Compute, |_| Some(Removal::open(1, at(1)))).await;
    assert!(matches!(r, Err(MemberError::BadForm { .. })), "{r:?}");
    assert_eq!(s.get(&k3).await.unwrap().unwrap().value, b"{}".to_vec());
    s.shutdown().await.unwrap();
}

/// Writers at once, each opening a removal when the last one ended and ending it when it is open,
/// each change by compare-and-swap: no step is lost, so after every writer's steps the number
/// counts every one of them. A change that other writers kept from happening (`Contended`) wrote
/// nothing: its writer makes that step again, at most `TRIES` times.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn removal_steps_made_at_once_are_never_lost() {
    const WRITERS: u64 = 6;
    const STEPS: u64 = 4;
    const TRIES: usize = 20;
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let step = |last: Option<&Removal>| {
        Some(match last {
            None => Removal::open(1, at(1)),
            Some(l) if l.is_over() => Removal::open(l.number + 1, at(1)),
            Some(l) => Removal {
                ended: Some((at(2), End::Done)),
                ..l.clone()
            },
        })
    };
    let tasks: Vec<_> = (0..WRITERS)
        .map(|_| {
            let s = s.clone();
            tokio::spawn(async move {
                for _ in 0..STEPS {
                    let mut tries = 0..TRIES;
                    loop {
                        assert!(tries.next().is_some(), "a step never made");
                        match removal::change(&s, &name("n2"), Role::Compute, step).await {
                            Err(MemberError::Contended) => continue,
                            r => {
                                r.unwrap();
                                break;
                            }
                        }
                    }
                }
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    let k = removal::removal_key(&name("n2"), Role::Compute).unwrap();
    let last = removal::decode_removal(&s.get(&k).await.unwrap().unwrap().value).unwrap();
    // Two steps per removal: opened, then ended.
    assert_eq!(
        (last.number, last.is_over()),
        (WRITERS * STEPS / 2, true),
        "{last:?}"
    );
    s.shutdown().await.unwrap();
}

/// The time limits (owner's decision Q26 a): 10 minutes for a member role, 60 for compute.
#[test]
fn the_removal_limits_are_pinned() {
    assert_eq!(removal::MEMBER_LIMIT, time::Duration::minutes(10));
    assert_eq!(removal::COMPUTE_LIMIT, time::Duration::minutes(60));
}

/// The state of a member role's removal: none for a record not being removed; requested while
/// `removing`, with no limit; in progress once removed, failed past the limit (not an end); a mark
/// ends it, done or forced by how it was written.
#[test]
fn the_state_of_a_member_removal() {
    let since = 1_000;
    let limit = removal::MEMBER_LIMIT.whole_seconds();
    let record = |state| Record {
        node: name("n2"),
        kind: MemberKind::NonVoting,
        state,
        address: None,
        spki_sha256: "ab".repeat(32),
        since: at(since),
        keys_sent: None,
    };
    let state = |r: &Record, mark: Option<How>, now| {
        removal::member_state(r, mark.map(|h| mark_of(h, 0)).as_ref(), at(now))
    };
    for current in [
        MemberState::Adding,
        MemberState::Learner,
        MemberState::Ready,
        MemberState::Voter,
    ] {
        for mark in [None, Some(How::Restore)] {
            let r = record(current);
            assert_eq!(state(&r, mark, since + limit + 1), None, "{current:?}");
        }
    }
    let removing = record(MemberState::Removing);
    let removed = record(MemberState::Removed);
    assert_eq!(
        state(&removing, None, since + 10 * limit),
        Some(State::Requested)
    );
    assert_eq!(state(&removed, None, since), Some(State::InProgress));
    assert_eq!(
        state(&removed, None, since + limit),
        Some(State::InProgress)
    );
    assert_eq!(
        state(&removed, None, since + limit + 1),
        Some(State::Failed)
    );
    for r in [&removing, &removed] {
        for (how, want) in [
            (How::Reported, State::Done),
            (How::NeverJoined, State::Done),
            (How::Restore, State::Done),
            (How::Forced, State::Forced),
            (How::Forgotten, State::Forced),
        ] {
            for now in [since, since + limit + 1] {
                assert_eq!(state(r, Some(how), now), Some(want), "{how:?}");
            }
        }
    }
}

/// The state of a compute removal: requested until the node carries its number (another number is
/// not it), in progress after; failed past the limit either way (not an end); forced from the
/// moment it is, pending or ended; done by its end; a cancelled one shows nothing.
#[test]
fn the_state_of_a_compute_removal() {
    let requested = 1_000;
    let limit = removal::COMPUTE_LIMIT.whole_seconds();
    let open = Removal::open(3, at(requested));
    let state = |r: &Removal, reported, now| removal::compute_state(r, reported, at(now));
    assert_eq!(state(&open, None, requested), Some(State::Requested));
    assert_eq!(state(&open, Some(2), requested), Some(State::Requested));
    assert_eq!(
        state(&open, Some(3), requested + limit),
        Some(State::InProgress)
    );
    for reported in [None, Some(3)] {
        assert_eq!(
            state(&open, reported, requested + limit + 1),
            Some(State::Failed)
        );
    }
    let forced = Removal {
        forced: Some(at(requested + 1)),
        ..open.clone()
    };
    let ended = |r: &Removal, how| Removal {
        ended: Some((at(requested + 2), how)),
        ..r.clone()
    };
    for now in [requested, requested + limit + 1] {
        for reported in [None, Some(3)] {
            for (r, want) in [
                (forced.clone(), Some(State::Forced)),
                (ended(&forced, End::Forced), Some(State::Forced)),
                (ended(&forced, End::Done), Some(State::Done)),
                (ended(&open, End::Done), Some(State::Done)),
                (ended(&open, End::Cancelled), None),
            ] {
                assert_eq!(state(&r, reported, now), want, "{r:?}");
            }
        }
    }
}

/// The rows of a store with members and a pin; and, apart, cleared marks (one readable, one not,
/// one for a current record) and a removal record.
fn rows_with_marks() -> (torngat_store::Rows, torngat_store::Rows) {
    let row = |k: Key, value: Vec<u8>| (k, Versioned { revision: 4, value });
    let record = |node: &str, kind, state| Record {
        node: name(node),
        kind,
        state,
        address: Some("10.0.0.2:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
        since: at(1),
        keys_sent: None,
    };
    let members = vec![
        row(next_id_key().unwrap(), encode_next_id(4).unwrap()),
        row(first_key().unwrap(), encode_first(1).unwrap()),
        row(
            record_key(1).unwrap(),
            encode(&record("c1", MemberKind::Controller, MemberState::Voter)).unwrap(),
        ),
        row(
            record_key(2).unwrap(),
            encode(&record("n2", MemberKind::NonVoting, MemberState::Removed)).unwrap(),
        ),
        row(
            record_key(3).unwrap(),
            encode(&record("n2", MemberKind::NonVoting, MemberState::Ready)).unwrap(),
        ),
        row(
            pin_key(1).unwrap(),
            peerkeys::encode_pin(&"cd".repeat(32)).unwrap(),
        ),
    ];
    let others = vec![
        row(
            cleared::mark_key(2).unwrap(),
            cleared::encode_mark(&mark_of(How::Reported, 2)).unwrap(),
        ),
        row(cleared::mark_key(3).unwrap(), b"not a mark".to_vec()),
        row(
            cleared::mark_key(1).unwrap(),
            cleared::encode_mark(&mark_of(How::Forced, 2)).unwrap(),
        ),
        row(
            removal::removal_key(&name("n2"), Role::Compute).unwrap(),
            removal::encode_removal(&Removal::open(1, at(2))).unwrap(),
        ),
    ];
    (members, others)
}

/// What the readers of the members make of `m`, as text.
fn reading(m: &Members) -> String {
    let records: Vec<_> = m.records().map(|(id, r)| (id, r.clone())).collect();
    let current = ["c1", "n2"].map(|n| {
        m.current(&name(n))
            .map(|c| c.map(|(id, rev, r)| (id, rev, r.clone())))
            .map_err(|e| e.to_string())
    });
    format!(
        "{records:?} {:?} {:?} {:?} {:?} {current:?} {:?} {:?} {:?} {:?} {:?}",
        m.counter().map_err(|e| e.to_string()),
        m.first().map_err(|e| e.to_string()),
        [1, 2, 3].map(|id| m.pin(id).map(str::to_owned)),
        m.unreadable().collect::<Vec<_>>(),
        m.restorable(&name("c1")).map_err(|e| e.to_string()),
        m.standbys(),
        m.controllers(),
        [1, 2, 3].map(|id| m.revision(id)),
        m.recoverable(1, &BTreeSet::new())
            .map(|r| r.node)
            .map_err(|e| e.to_string()),
    )
}

/// Cleared marks, readable or not, and a removal record change nothing of what the members'
/// readers make of the records (`Members::from_rows`, which every reader of `platform/raft` that
/// decodes it goes through: the controller's, the peer transport's roster, a controller's start,
/// the recovery's meeting, `restore` and `recover-store`): the marks are read apart, and a mark
/// that does not decode is not a record that does not decode.
///
/// One exception since role removal's restore marks (RR-3): a restore writes a mark for every
/// record of the backup that has none, so it refuses a backup holding a mark it cannot read, before
/// it writes anything (`restorable`); readable marks change nothing of it.
#[test]
fn marks_change_no_reading_of_the_members() {
    let (members, others) = rows_with_marks();
    let unreadable = cleared::mark_key(3).unwrap();
    let readable = others.iter().filter(|(k, _)| *k != unreadable).cloned();
    let without = Members::from_rows(members.clone());
    let with = Members::from_rows(members.iter().cloned().chain(readable));
    assert_eq!(reading(&with), reading(&without));
    assert!(with.restorable(&name("c1")).is_ok());
    let all = Members::from_rows(members.into_iter().chain(others));
    assert!(all.unreadable().next().is_none());
    assert!(matches!(
        all.restorable(&name("c1")),
        Err(MemberError::BadForm { key, .. }) if key == unreadable.as_str()
    ));
    assert_eq!(all.cleared(2).unwrap(), Some(&mark_of(How::Reported, 2)));
    assert!(all.cleared(3).is_err());
    assert_eq!(without.cleared(2).unwrap(), None);
}

/// A store holding cleared marks (one that does not decode) and a removal record recovers and
/// restores: a recovery leaves them as they are, and a restore keeps them as the backup has them,
/// byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_with_marks_recovers_and_restores() {
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    let gone = create(&old, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&old, gone, &[from], to, at(2)).await.unwrap();
    }
    create(&old, &new("n3"), at(3)).await.unwrap();
    cleared::mark(&old, gone, &mark_of(How::Reported, 4))
        .await
        .unwrap();
    let marks = [
        cleared::mark_key(gone).unwrap(),
        cleared::mark_key(gone + 10).unwrap(),
    ];
    old.put(
        marks[1].clone(),
        b"not a mark".to_vec(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    let removal_key = removal::removal_key(&name("n2"), Role::Compute).unwrap();
    removal::change(&old, &name("n2"), Role::Compute, |_| {
        Some(Removal::open(1, at(4)))
    })
    .await
    .unwrap();
    let backup = raft_values(&old).await;
    let removal_value = old.get(&removal_key).await.unwrap().unwrap().value;

    // A recovery of the store as it is.
    recovery::recover(&old, FIRST_ID, &BTreeSet::new(), at(5))
        .await
        .unwrap();
    let after = raft_values(&old).await;
    for k in &marks {
        assert_eq!(after[k.as_str()], backup[k.as_str()], "{k}");
    }
    let m = read(&old).await.unwrap();
    assert!(m.current(&name("n3")).unwrap().is_none(), "ended");
    assert_eq!(
        old.get(&removal_key).await.unwrap().unwrap().value,
        removal_value
    );
    old.shutdown().await.unwrap();

    // A restore of the backup, the removal record with it. Since role removal's restore marks
    // (RR-3), a backup holding a mark that cannot be read is refused before anything is written;
    // without it, the readable mark is kept byte for byte.
    let restore_into = |s: Store| async move {
        let r = restore(
            &s,
            &name("c1"),
            &"ef".repeat(32),
            &"9a".repeat(32),
            None,
            &BTreeSet::new(),
            at(6),
        )
        .await;
        (s, r)
    };
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    let (s, refused) = restore_into(s).await;
    assert!(
        matches!(&refused, Err(MemberError::BadForm { key, .. }) if key == marks[1].as_str()),
        "{refused:?}"
    );
    assert_eq!(raft_values(&s).await, backup, "nothing written");
    s.shutdown().await.unwrap();
    let mut backup = backup;
    backup.remove(marks[1].as_str());
    let marks = &marks[..1];
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    s.put(
        removal_key.clone(),
        removal_value.clone(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    let (s, restored) = restore_into(s).await;
    let restored = restored.unwrap();
    let after = raft_values(&s).await;
    for k in marks {
        assert_eq!(after[k.as_str()], backup[k.as_str()], "{k}");
    }
    let m = read(&s).await.unwrap();
    assert_eq!(m.current(&name("c1")).unwrap().unwrap().0, restored.id);
    assert!(m.current(&name("n3")).unwrap().is_none(), "ended");
    assert_eq!(
        s.get(&removal_key).await.unwrap().unwrap().value,
        removal_value
    );
    s.shutdown().await.unwrap();
}

/// Known answers: only ever added to. A mark of an administrator's act with the fingerprint of the
/// administrator's key, as the API writes it (#141, `torngatk1-sha256:<64 lowercase hex>`); a
/// `by` that is empty, of another form, or on a mark no administrator made, is refused.
#[test]
fn cleared_marks_with_their_administrator_known_answers() {
    let by = format!("torngatk1-sha256:{}", "ab".repeat(32));
    for (how, name) in [(How::Forced, "forced"), (How::Forgotten, "forgotten")] {
        let text =
            format!(r#"{{"version":1,"how":"{name}","time":"2027-01-01T00:00:00Z","by":"{by}"}}"#);
        let m = Mark {
            by: Some(admin("ab")),
            ..mark_of(how, 1_798_761_600)
        };
        assert_eq!(
            String::from_utf8(cleared::encode_mark(&m).unwrap()).unwrap(),
            text
        );
        assert_eq!(cleared::decode_mark(text.as_bytes()), Ok(m), "{text}");
    }
    let t = r#""time":"2027-01-01T00:00:00Z""#;
    for bad in [
        format!(r#"{{"version":1,"how":"forced",{t},"by":""}}"#),
        format!(
            r#"{{"version":1,"how":"forced",{t},"by":"{}"}}"#,
            "ab".repeat(32)
        ),
        format!(
            r#"{{"version":1,"how":"forced",{t},"by":"torngatk1-sha256:{}"}}"#,
            "AB".repeat(32)
        ),
        format!(
            r#"{{"version":1,"how":"forced",{t},"by":"torngatk1-sha256:{}"}}"#,
            "ab".repeat(31)
        ),
        format!(
            r#"{{"version":1,"how":"forced",{t},"by":"sha256:{}"}}"#,
            "ab".repeat(32)
        ),
        format!(r#"{{"version":1,"how":"forced",{t},"by":7}}"#),
        format!(r#"{{"version":1,"how":"reported",{t},"by":"{by}"}}"#),
        format!(r#"{{"version":1,"how":"never_joined",{t},"by":"{by}"}}"#),
        format!(r#"{{"version":1,"how":"restore",{t},"by":"{by}"}}"#),
    ] {
        assert_eq!(
            cleared::decode_mark(bad.as_bytes()),
            Err(FormatError),
            "{bad}"
        );
    }
    // A `null` is no `by`, as for every optional field of these formats.
    assert_eq!(
        cleared::decode_mark(format!(r#"{{"version":1,"how":"forced",{t},"by":null}}"#).as_bytes()),
        Ok(mark_of(How::Forced, 1_798_761_600))
    );
    for how in [How::Reported, How::NeverJoined, How::Restore] {
        let m = Mark {
            by: Some(admin("ab")),
            ..mark_of(how, 0)
        };
        assert_eq!(cleared::encode_mark(&m), Err(FormatError), "{how:?}");
    }
}

/// Known answers: only ever added to. A removal forced with the fingerprint of the
/// administrator's key (#141), pending and ended; a `by` that is empty, of another form, or
/// without `forced`, is refused.
#[test]
fn role_removal_with_its_administrator_known_answers() {
    let by = format!("torngatk1-sha256:{}", "cd".repeat(32));
    let forced = Removal {
        forced: Some(at(1_798_765_200)),
        by: Some(admin("cd")),
        ..Removal::open(3, at(1_798_761_600))
    };
    let req = r#""version":1,"number":3,"requested":"2027-01-01T00:00:00Z""#;
    let frc = r#""forced":"2027-01-01T01:00:00Z""#;
    let end = r#""ended":"2027-01-01T02:00:00Z""#;
    for (r, text) in [
        (forced.clone(), format!(r#"{{{req},{frc},"by":"{by}"}}"#)),
        (
            Removal {
                ended: Some((at(1_798_768_800), End::Forced)),
                ..forced.clone()
            },
            format!(r#"{{{req},{frc},"by":"{by}",{end},"how":"forced"}}"#),
        ),
    ] {
        // Still read; no longer written: version 2 has no force without a due moment (Q247 b).
        assert_eq!(removal::encode_removal(&r), Err(FormatError), "{text}");
        assert_eq!(removal::decode_removal(text.as_bytes()), Ok(r), "{text}");
    }
    for bad in [
        format!(r#"{{{req},{frc},"by":""}}"#),
        format!(r#"{{{req},{frc},"by":"{}"}}"#, "cd".repeat(32)),
        format!(
            r#"{{{req},{frc},"by":"torngatk1-sha256:{}"}}"#,
            "CD".repeat(32)
        ),
        format!(r#"{{{req},"by":"{by}"}}"#),
        format!(r#"{{{req},"by":"{by}",{end},"how":"done"}}"#),
    ] {
        assert_eq!(
            removal::decode_removal(bad.as_bytes()),
            Err(FormatError),
            "{bad}"
        );
    }
    let unforced = Removal {
        by: Some(admin("cd")),
        ..Removal::open(3, at(0))
    };
    assert_eq!(removal::encode_removal(&unforced), Err(FormatError));
}

/// Known answers: only ever added to. What a person asked is in a version of its own, with
/// what they are called and their provider's uid beside it, and shown as both. A label of another
/// kind, too long or with something hidden in it, a nil uid, a field more, and an author of the
/// other version's form are refused: a key is never read in this version, nor a name in the
/// earlier ones.
#[test]
fn what_a_person_asked_known_answers() {
    let uid = "00000000-0000-0000-0000-000000000007";
    let person = r#"user:platform/corp/"ann \"x\"""#;
    let removal_of = |version, by: &str| {
        format!(
            r#"{{"version":{version},"number":3,"requested":"2027-01-01T00:00:00Z","forced":"2027-01-01T01:00:00Z","by":{by},"force_at":"2027-01-01T02:00:00Z"}}"#
        )
    };
    let mark_text = |version, by: &str| {
        format!(r#"{{"version":{version},"how":"forced","time":"2027-01-01T00:00:00Z","by":{by}}}"#)
    };
    let named = |label: &str, uid: &str| {
        format!(
            r#"{{"label":{},"provider_uid":"{uid}"}}"#,
            serde_json::json!(label)
        )
    };
    let known = r#"{"label":"user:platform/corp/\"ann \\\"x\\\"\"","provider_uid":"00000000-0000-0000-0000-000000000007"}"#;
    assert_eq!(named(person, uid), known);
    let by = crate::Author::person(person.to_owned(), uid.parse().unwrap()).unwrap();
    assert_eq!(by.to_string(), format!("{person} ({uid})"));
    let r = Removal::open(3, at(1_798_761_600))
        .with_force(
            at(1_798_765_200),
            Some(by.clone()),
            removal::FORCE_WAIT_DEFAULT,
        )
        .unwrap();
    let text = removal_of(3, known);
    let written = removal::encode_removal(&r).unwrap();
    assert_eq!(String::from_utf8(written).unwrap(), text);
    assert_eq!(removal::decode_removal(text.as_bytes()), Ok(r.clone()));
    let shown = removal::compute_shown(&r, None, Vec::new(), at(1_798_765_201)).unwrap();
    assert_eq!(shown.by, Some(by.to_string()));
    // Withdrawn, it names nobody and is version 2 again.
    let withdrawn = removal::encode_removal(&r.without_force()).unwrap();
    assert!(withdrawn.starts_with(br#"{"version":2,"#));

    let m = Mark {
        by: Some(by),
        ..mark_of(How::Forced, 1_798_761_600)
    };
    let text = mark_text(2, known);
    let written = cleared::encode_mark(&m).unwrap();
    assert_eq!(String::from_utf8(written).unwrap(), text);
    assert_eq!(cleared::decode_mark(text.as_bytes()), Ok(m));

    let key = format!(r#""torngatk1-sha256:{}""#, "ab".repeat(32));
    let good = named(person, uid);
    let long = format!("user:{}", "a".repeat(1020));
    let more = good.replace(r#""provider_uid""#, r#""key":"x","provider_uid""#);
    let bad = [
        key.clone(),
        named("laptop", uid),
        named("serviceAccount:platform/serviceAccounts/app", uid),
        named("", uid),
        named(&long, uid),
        named("user:a\u{202e}b", uid),
        named(person, "00000000-0000-0000-0000-000000000000"),
        named(person, "7"),
        more,
        r#"{"label":"user:a"}"#.to_owned(),
        // The two values without their names.
        format!(r#"["user:a","{uid}"]"#),
        "null".to_owned(),
    ];
    let texts = |removal_version, mark_version, by: &str| {
        (removal_of(removal_version, by), mark_text(mark_version, by))
    };
    let mut wrong: Vec<_> = bad.iter().map(|by| texts(3, 2, by)).collect();
    // The author of one version in another, and a version there is not.
    wrong.extend([texts(2, 1, &good), texts(1, 0, &good), texts(4, 3, &good)]);
    wrong.push(texts(4, 3, &key));
    for (r, m) in wrong {
        assert_eq!(
            removal::decode_removal(r.as_bytes()),
            Err(FormatError),
            "{r}"
        );
        assert_eq!(cleared::decode_mark(m.as_bytes()), Err(FormatError), "{m}");
    }
    let v1 = format!(
        r#"{{"version":1,"number":3,"requested":"2027-01-01T00:00:00Z","forced":"2027-01-01T01:00:00Z","by":{good}}}"#
    );
    assert_eq!(removal::decode_removal(v1.as_bytes()), Err(FormatError));
    // Only an administrator's act names anyone, in this version too.
    let reported = mark_text(2, &good).replace("forced", "reported");
    assert_eq!(cleared::decode_mark(reported.as_bytes()), Err(FormatError));
}

/// A mark is written only for a member record that ended: refused, writing nothing, for an id
/// without a record, a current record (whatever its state), and one `removing` but by a restore;
/// taken for one removed (any `how`), and for one `removing` by a restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cleared_mark_is_written_only_for_a_record_that_ended() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let current = create(&s, &new("n2"), at(1)).await.unwrap();
    let removing = ended(&s, "n3", MemberState::Removing).await;
    let removed = ended(&s, "n4", MemberState::Removed).await;
    let unused = removed + 10;
    let all = [
        How::Reported,
        How::NeverJoined,
        How::Forgotten,
        How::Forced,
        How::Restore,
    ];
    let absent = |id| {
        let s = s.clone();
        async move {
            s.get(&cleared::mark_key(id).unwrap())
                .await
                .unwrap()
                .is_none()
        }
    };
    for how in all {
        let r = cleared::mark(&s, unused, &mark_of(how, 5)).await;
        assert!(
            matches!(r, Err(MemberError::NoRecord(id)) if id == unused),
            "{how:?} {r:?}"
        );
        for id in [FIRST_ID, current] {
            let r = cleared::mark(&s, id, &mark_of(how, 5)).await;
            assert!(
                matches!(r, Err(MemberError::NotEnded { .. })),
                "{how:?} {r:?}"
            );
        }
    }
    for how in [How::Reported, How::NeverJoined, How::Forgotten, How::Forced] {
        let r = cleared::mark(&s, removing, &mark_of(how, 5)).await;
        assert!(
            matches!(r, Err(MemberError::NotEnded { .. })),
            "{how:?} {r:?}"
        );
    }
    for id in [unused, FIRST_ID, current, removing] {
        assert!(absent(id).await, "member {id}: nothing written");
    }
    let restore = mark_of(How::Restore, 6);
    assert_eq!(
        cleared::mark(&s, removing, &restore).await.unwrap(),
        (restore, true)
    );
    let forced = Mark {
        by: Some(admin("ab")),
        ..mark_of(How::Forced, 7)
    };
    assert_eq!(
        cleared::mark(&s, removed, &forced).await.unwrap(),
        (forced.clone(), true)
    );
    assert_eq!(
        read(&s).await.unwrap().cleared(removed).unwrap(),
        Some(&forced)
    );
    // A mark that names an administrator for an act that is not one is not written.
    let wrong = Mark {
        by: Some(admin("ab")),
        ..mark_of(How::Reported, 8)
    };
    let other = ended(&s, "n5", MemberState::Removed).await;
    let r = cleared::mark(&s, other, &wrong).await;
    assert!(matches!(r, Err(MemberError::BadForm { .. })), "{r:?}");
    assert!(absent(other).await);
    s.shutdown().await.unwrap();
}

/// Only `compute` has a removal record: any other role is refused, by its key and by a change, and
/// nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_compute_has_a_removal_record() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let n2 = name("n2");
    for (role, text) in [
        (Role::Controller, "controller"),
        (Role::StandbyController, "standby-controller"),
        (Role::Storage, "storage"),
        (Role::Gateway, "gateway"),
    ] {
        let r = removal::removal_key(&n2, role);
        assert!(
            matches!(&r, Err(MemberError::NoRemovalRecord(n)) if n == text),
            "{role:?} {r:?}"
        );
        let r = removal::change(&s, &n2, role, |_| Some(Removal::open(1, at(1)))).await;
        assert!(
            matches!(r, Err(MemberError::NoRemovalRecord(_))),
            "{role:?} {r:?}"
        );
        let key = Key::new("platform", ["roleremovals", "n2", text]).unwrap();
        assert!(s.get(&key).await.unwrap().is_none(), "{text}");
    }
    s.shutdown().await.unwrap();
}

/// A step whose own fields do not agree is not a step, whatever it follows, and writes nothing:
/// `by` without `forced`, an end `cancelled` of a removal it forces, an end `forced` of one not
/// forced; and once forced, its `by` is kept as its `forced` is (replaced only with them, by a new
/// request, and never once started).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_whose_fields_do_not_agree_is_not_a_step() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let n2 = name("n2");
    let k = removal::removal_key(&n2, Role::Compute).unwrap();
    let write = |r: Removal| removal::change(&s, &n2, Role::Compute, move |_| Some(r.clone()));
    let refused = |r: Result<Option<Removal>, MemberError>| {
        assert!(matches!(r, Err(MemberError::Removal(_))), "{r:?}");
    };
    let open = Removal::open(1, at(1));
    write(open.clone()).await.unwrap();
    let before = s.get(&k).await.unwrap().unwrap();
    refused(
        write(Removal {
            by: Some(admin("ab")),
            ..open.clone()
        })
        .await,
    );
    refused(
        write(Removal {
            forced: Some(at(2)),
            force_at: Some(at(2)),
            ended: Some((at(3), End::Cancelled)),
            ..open.clone()
        })
        .await,
    );
    refused(
        write(Removal {
            ended: Some((at(3), End::Forced)),
            ..open.clone()
        })
        .await,
    );
    assert_eq!(s.get(&k).await.unwrap().unwrap().revision, before.revision);
    let forced = Removal {
        forced: Some(at(2)),
        by: Some(admin("ab")),
        force_at: Some(at(2)),
        ..open.clone()
    };
    write(forced.clone()).await.unwrap();
    for by in [None, Some(admin("cd"))] {
        refused(
            write(Removal {
                by,
                ..forced.clone()
            })
            .await,
        );
    }
    let forced = Removal {
        force_started: Some(at(3)),
        ..forced
    };
    write(forced.clone()).await.unwrap();
    for by in [None, Some(admin("cd"))] {
        refused(
            write(Removal {
                by,
                ..forced.clone()
            })
            .await,
        );
    }
    let ended = Removal {
        ended: Some((at(4), End::Forced)),
        ..forced.clone()
    };
    assert_eq!(write(ended.clone()).await.unwrap(), Some(ended));
    s.shutdown().await.unwrap();
}
/// Known answers: only ever added to. The removal record version 2 (#240 RR-6, owner's decision
/// Q247 b): open; a force that waits, with its administrator; one started; one started and ended
/// `forced`; one that waited and ended `done`; one open and ended `cancelled`; and each refused
/// shape, in reading and in writing.
#[test]
fn the_removal_record_version_2_known_answers() {
    let by = format!("torngatk1-sha256:{}", "cd".repeat(32));
    let open = Removal::open(3, at(1_798_761_600));
    let waits = Removal {
        forced: Some(at(1_798_765_200)),
        by: Some(admin("cd")),
        force_at: Some(at(1_798_768_800)),
        ..open.clone()
    };
    let started = Removal {
        force_started: Some(at(1_798_768_801)),
        ..waits.clone()
    };
    let ended = |r: &Removal, how| Removal {
        ended: Some((at(1_798_772_400), how)),
        ..r.clone()
    };
    let req = r#""version":2,"number":3,"requested":"2027-01-01T00:00:00Z""#;
    let frc =
        format!(r#""forced":"2027-01-01T01:00:00Z","by":"{by}","force_at":"2027-01-01T02:00:00Z""#);
    let sta = r#""force_started":"2027-01-01T02:00:01Z""#;
    let end = r#""ended":"2027-01-01T03:00:00Z""#;
    for (r, text) in [
        (open.clone(), format!("{{{req}}}")),
        (waits.clone(), format!("{{{req},{frc}}}")),
        (started.clone(), format!("{{{req},{frc},{sta}}}")),
        (
            ended(&started, End::Forced),
            format!(r#"{{{req},{frc},{sta},{end},"how":"forced"}}"#),
        ),
        (
            ended(&waits, End::Done),
            format!(r#"{{{req},{frc},{end},"how":"done"}}"#),
        ),
        (
            ended(&open, End::Cancelled),
            format!(r#"{{{req},{end},"how":"cancelled"}}"#),
        ),
    ] {
        assert_eq!(
            String::from_utf8(removal::encode_removal(&r).unwrap()).unwrap(),
            text
        );
        assert_eq!(removal::decode_removal(text.as_bytes()), Ok(r), "{text}");
    }
    let f = r#""forced":"2027-01-01T01:00:00Z""#;
    let a = r#""force_at":"2027-01-01T02:00:00Z""#;
    let v1 = r#""version":1,"number":3,"requested":"2027-01-01T00:00:00Z""#;
    for bad in [
        // `forced` and `force_at` together or neither; `by` only with them.
        format!("{{{req},{f}}}"),
        format!("{{{req},{a}}}"),
        format!(r#"{{{req},"by":"{by}"}}"#),
        format!(r#"{{{req},"by":"{by}",{a}}}"#),
        // `force_at` not before `forced`, at most 24 hours after it.
        format!(r#"{{{req},"forced":"2027-01-01T03:00:00Z",{a}}}"#),
        format!(r#"{{{req},{f},"force_at":"2027-01-02T01:00:01Z"}}"#),
        // `force_started` only with `force_at`, not before it.
        format!("{{{req},{sta}}}"),
        format!(r#"{{{req},{f},{a},"force_started":"2027-01-01T01:59:59Z"}}"#),
        // An end `forced` only once started; `done` only without a start; `cancelled` only
        // with no force at all (Q248 a).
        format!(r#"{{{req},{f},{a},{end},"how":"forced"}}"#),
        format!(r#"{{{req},{end},"how":"forced"}}"#),
        format!(r#"{{{req},{f},{a},{sta},{end},"how":"done"}}"#),
        format!(r#"{{{req},{f},{a},{end},"how":"cancelled"}}"#),
        format!(r#"{{{req},{f},{a},{sta},{end},"how":"cancelled"}}"#),
        // Version 1 has no due moment nor start.
        format!("{{{v1},{f},{a}}}"),
        format!("{{{v1},{f},{a},{sta}}}"),
        // Number 0; an unknown field.
        r#"{"version":2,"number":0,"requested":"2027-01-01T00:00:00Z"}"#.to_owned(),
        format!(r#"{{{req},"wait":60}}"#),
    ] {
        assert_eq!(
            removal::decode_removal(bad.as_bytes()),
            Err(FormatError),
            "{bad}"
        );
    }
    let twenty_five = Removal {
        force_at: Some(at(1_798_765_200 + 25 * 3_600)),
        ..waits.clone()
    };
    let early = Removal {
        force_started: Some(at(1_798_768_799)),
        ..waits.clone()
    };
    for bad in [
        twenty_five,
        early,
        ended(&waits, End::Forced),
        ended(&started, End::Done),
        ended(&waits, End::Cancelled),
        Removal {
            force_at: None,
            ..waits.clone()
        },
    ] {
        assert_eq!(removal::encode_removal(&bad), Err(FormatError), "{bad:?}");
    }
}

/// Every removal record that names no person is written as version 2 (Q247 b): an open one, a
/// force, its start, its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_removal_record_is_written_as_version_2() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let n2 = name("n2");
    let k = removal::removal_key(&n2, Role::Compute).unwrap();
    let open = Removal::open(1, at(1));
    let waits = Removal {
        forced: Some(at(2)),
        force_at: Some(at(3)),
        ..open.clone()
    };
    let started = Removal {
        force_started: Some(at(3)),
        ..waits.clone()
    };
    let ended = Removal {
        ended: Some((at(4), End::Forced)),
        ..started.clone()
    };
    for r in [open, waits, started, ended] {
        removal::change(&s, &n2, Role::Compute, |_| Some(r.clone()))
            .await
            .unwrap();
        let v = s.get(&k).await.unwrap().unwrap().value;
        let stored: serde_json::Value = serde_json::from_slice(&v).unwrap();
        assert_eq!(stored["version"], serde_json::json!(2), "{r:?}");
    }
    s.shutdown().await.unwrap();
}

/// Version 1 is still read, by its own rules: every version 1 text of the two earlier known-answer
/// tests decodes to the same record as before (their decode vectors are kept there too).
#[test]
fn a_version_1_removal_record_is_still_read() {
    let req = r#""version":1,"number":3,"requested":"2027-01-01T00:00:00Z""#;
    let frc = r#""forced":"2027-01-01T01:00:00Z""#;
    let end = r#""ended":"2027-01-01T02:00:00Z""#;
    let by = format!("torngatk1-sha256:{}", "cd".repeat(32));
    let open = Removal::open(3, at(1_798_761_600));
    let forced = Removal {
        forced: Some(at(1_798_765_200)),
        ..open.clone()
    };
    let with_by = Removal {
        by: Some(admin("cd")),
        ..forced.clone()
    };
    let ended = |r: &Removal, how| Removal {
        ended: Some((at(1_798_768_800), how)),
        ..r.clone()
    };
    for (text, r) in [
        (format!("{{{req}}}"), open.clone()),
        (format!("{{{req},{frc}}}"), forced.clone()),
        (
            format!(r#"{{{req},{end},"how":"done"}}"#),
            ended(&open, End::Done),
        ),
        (
            format!(r#"{{{req},{end},"how":"cancelled"}}"#),
            ended(&open, End::Cancelled),
        ),
        (
            format!(r#"{{{req},{frc},{end},"how":"forced"}}"#),
            ended(&forced, End::Forced),
        ),
        (
            format!(r#"{{{req},{frc},{end},"how":"done"}}"#),
            ended(&forced, End::Done),
        ),
        (format!(r#"{{{req},{frc},"by":"{by}"}}"#), with_by.clone()),
        (
            format!(r#"{{{req},{frc},"by":"{by}",{end},"how":"forced"}}"#),
            ended(&with_by, End::Forced),
        ),
    ] {
        assert_eq!(removal::decode_removal(text.as_bytes()), Ok(r), "{text}");
    }
}

/// A version 1 record that changes is written back as version 2: an open one ended, a forced one
/// given its due moment by a new request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_1_record_is_written_back_as_version_2_at_its_next_change() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let v1 = r#""version":1,"number":3,"requested":"1970-01-01T00:00:01Z""#;
    for (node, text, next) in [
        (
            "n2",
            format!("{{{v1}}}"),
            Removal {
                ended: Some((at(5), End::Done)),
                ..Removal::open(3, at(1))
            },
        ),
        (
            "n3",
            format!(r#"{{{v1},"forced":"1970-01-01T00:00:02Z"}}"#),
            Removal {
                forced: Some(at(5)),
                force_at: Some(at(65)),
                ..Removal::open(3, at(1))
            },
        ),
    ] {
        let k = removal::removal_key(&name(node), Role::Compute).unwrap();
        s.put(k.clone(), text.into_bytes(), Precondition::Absent)
            .await
            .unwrap();
        removal::change(&s, &name(node), Role::Compute, |_| Some(next.clone()))
            .await
            .unwrap();
        let stored = s.get(&k).await.unwrap().unwrap().value;
        assert_eq!(stored, removal::encode_removal(&next).unwrap(), "{node}");
        assert!(
            String::from_utf8(stored)
                .unwrap()
                .starts_with(r#"{"version":2,"#)
        );
    }
    s.shutdown().await.unwrap();
}

/// A force read from version 1 has no due moment: it is never due, so it never starts, and it
/// cannot be started nor ended `done` as it is; a new request (which gives it its due moment) or
/// a withdrawal is its next step.
#[test]
fn a_version_1_force_without_a_due_moment_never_starts() {
    let text = r#"{"version":1,"number":3,"requested":"1970-01-01T00:00:01Z","forced":"1970-01-01T00:00:02Z"}"#;
    let v1 = removal::decode_removal(text.as_bytes()).unwrap();
    assert!(v1.force_waits());
    for now in [0, 2, 3_600, 86_400 * 365] {
        assert!(!v1.force_due(at(now)), "{now}");
    }
    let started = Removal {
        force_started: Some(at(3)),
        ..v1.clone()
    };
    let done = Removal {
        ended: Some((at(3), End::Done)),
        ..v1.clone()
    };
    let k = removal::removal_key(&name("n2"), Role::Compute).unwrap();
    for next in [started, done] {
        assert!(
            matches!(
                removal::next_value(&k, Some(&v1), &next),
                Err(MemberError::Removal(_))
            ),
            "{next:?}"
        );
    }
    let asked = v1
        .with_force(at(10), None, time::Duration::minutes(5))
        .unwrap();
    assert!(removal::next_value(&k, Some(&v1), &asked).is_ok());
    assert!(removal::next_value(&k, Some(&v1), &v1.without_force()).is_ok());
}

/// No force is written without its due moment: `forced` alone, or with `by` alone, is refused by
/// the encoder and by every step; a force is asked only with a wait in bounds.
#[test]
fn no_force_is_written_without_its_due_moment() {
    let open = Removal::open(1, at(1));
    let k = removal::removal_key(&name("n2"), Role::Compute).unwrap();
    for bad in [
        Removal {
            forced: Some(at(2)),
            ..open.clone()
        },
        Removal {
            forced: Some(at(2)),
            by: Some(admin("ab")),
            ..open.clone()
        },
    ] {
        assert_eq!(removal::encode_removal(&bad), Err(FormatError), "{bad:?}");
        assert!(matches!(
            removal::next_value(&k, Some(&open), &bad),
            Err(MemberError::Removal(_))
        ));
    }
    let asked = open
        .with_force(at(2), Some(admin("ab")), removal::FORCE_WAIT_DEFAULT)
        .unwrap();
    assert_eq!(
        (asked.forced, asked.force_at),
        (Some(at(2)), Some(at(2 + 3_600)))
    );
    assert!(removal::next_value(&k, Some(&open), &asked).is_ok());
}

/// The bounds of a force's wait (owner's decision Q238): 0 to 24 hours, 60 minutes when none is
/// given; the API's constants in seconds agree. A wait outside them gives no force.
#[test]
fn the_force_wait_bounds_are_pinned() {
    use torngat_api::node::{FORCE_WAIT_DEFAULT_SECONDS, FORCE_WAIT_MAX_SECONDS};
    assert_eq!(removal::FORCE_WAIT_MIN, time::Duration::ZERO);
    assert_eq!(removal::FORCE_WAIT_MAX, time::Duration::hours(24));
    assert_eq!(removal::FORCE_WAIT_DEFAULT, time::Duration::minutes(60));
    assert_eq!(
        removal::FORCE_WAIT_MAX.whole_seconds(),
        i64::try_from(FORCE_WAIT_MAX_SECONDS).unwrap()
    );
    assert_eq!(
        removal::FORCE_WAIT_DEFAULT.whole_seconds(),
        i64::try_from(FORCE_WAIT_DEFAULT_SECONDS).unwrap()
    );
    let open = Removal::open(1, at(1));
    for wait in [
        time::Duration::seconds(-1),
        time::Duration::hours(24) + time::Duration::seconds(1),
    ] {
        assert_eq!(open.with_force(at(2), None, wait), None, "{wait}");
    }
    for wait in [time::Duration::ZERO, time::Duration::hours(24)] {
        assert!(open.with_force(at(2), None, wait).is_some(), "{wait}");
    }
}

/// Once the force has started nothing changes it: no new request, no withdrawal, no change of
/// its fields; only its end follows (owner's decision Q239 c).
#[test]
fn nothing_changes_a_force_that_has_started() {
    let k = removal::removal_key(&name("n2"), Role::Compute).unwrap();
    let started = Removal {
        forced: Some(at(2)),
        by: Some(admin("ab")),
        force_at: Some(at(3)),
        force_started: Some(at(4)),
        ..Removal::open(1, at(1))
    };
    let asked = started
        .with_force(at(5), Some(admin("cd")), time::Duration::ZERO)
        .unwrap();
    for next in [
        started.without_force(),
        asked,
        Removal {
            force_started: Some(at(5)),
            ..started.clone()
        },
        Removal {
            force_started: None,
            ..started.clone()
        },
        Removal {
            ended: Some((at(5), End::Done)),
            ..started.clone()
        },
        Removal {
            ended: Some((at(5), End::Cancelled)),
            ..started.without_force()
        },
    ] {
        assert!(
            matches!(
                removal::next_value(&k, Some(&started), &next),
                Err(MemberError::Removal(_))
            ),
            "{next:?}"
        );
    }
    let end = Removal {
        ended: Some((at(5), End::Forced)),
        ..started.clone()
    };
    assert!(removal::next_value(&k, Some(&started), &end).is_ok());
}

/// A change and the start that cross are decided once, on the record as read again: the start
/// writes only on the force it read; a withdrawal or a new request that landed first leaves
/// nothing to start, and once started a withdrawal is refused (both orders).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_crosses_the_start_is_decided_once() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let n2 = name("n2");
    let waits = Removal {
        forced: Some(at(2)),
        force_at: Some(at(3)),
        ..Removal::open(1, at(1))
    };
    // The leader's start, as its round makes it: on the record as read again, if still due.
    let start = async |now| {
        removal::change(&s, &n2, Role::Compute, |last| {
            let l = last.filter(|l| l.force_due(at(now)))?;
            Some(Removal {
                force_started: Some(at(now)),
                ..l.clone()
            })
        })
        .await
        .unwrap()
        .unwrap()
    };
    let write = async |r: Removal| {
        removal::change(&s, &n2, Role::Compute, |_| Some(r.clone()))
            .await
            .unwrap();
    };
    // The withdrawal first: nothing to start.
    write(Removal::open(1, at(1))).await;
    write(waits.clone()).await;
    write(waits.without_force()).await;
    let after = start(10).await;
    assert_eq!((after.forced, after.force_started), (None, None));
    // A new request first, due later: not started at the old due moment.
    let later = after
        .with_force(at(11), None, time::Duration::hours(1))
        .unwrap();
    write(later.clone()).await;
    assert_eq!(start(12).await.force_started, None);
    // The start first: the withdrawal is refused, the start stays.
    let started = start(11 + 3_600).await;
    assert_eq!(started.force_started, Some(at(11 + 3_600)));
    let r = removal::change(&s, &n2, Role::Compute, |l| l.map(Removal::without_force)).await;
    assert!(matches!(r, Err(MemberError::Removal(_))), "{r:?}");
    let k = removal::removal_key(&n2, Role::Compute).unwrap();
    assert_eq!(
        removal::decode_removal(&s.get(&k).await.unwrap().unwrap().value).unwrap(),
        started
    );
    s.shutdown().await.unwrap();
}

/// What the API shows of a removal of compute: its number and force, the instances that hold
/// the node while it is not over, `failed` past 60 minutes only while no force is asked (a
/// display); how and when once ended; nothing for one cancelled.
#[test]
fn a_compute_removal_as_the_api_shows_it() {
    use torngat_api::node::{RemovalHolder, RemovalState};
    let holders = vec![RemovalHolder {
        instance: "acme/web/vm".into(),
        disks: true,
    }];
    let open = Removal::open(2, at(0));
    let shown = |r: &Removal, now| removal::compute_shown(r, Some(2), holders.clone(), at(now));
    let e = shown(&open, 10).unwrap();
    assert_eq!(e.state, RemovalState::InProgress);
    assert_eq!(e.limit, Some(at(3_600)));
    let c = e.compute.unwrap();
    assert_eq!((c.number, &c.holders), (2, &holders));
    assert_eq!(shown(&open, 3_601).unwrap().state, RemovalState::Failed);
    let waits = open
        .with_force(at(5), Some(admin("ab")), time::Duration::minutes(5))
        .unwrap();
    let e = shown(&waits, 3_601).unwrap();
    assert_eq!((e.state, e.limit), (RemovalState::Forced, None));
    assert_eq!(e.by, Some(format!("torngatk1-sha256:{}", "ab".repeat(32))));
    assert_eq!(e.compute.unwrap().force_at, Some(at(305)));
    let done = Removal {
        ended: Some((at(20), End::Done)),
        ..open.clone()
    };
    let e = shown(&done, 30).unwrap();
    assert_eq!(
        (e.state, e.how.as_deref(), e.ended),
        (RemovalState::Done, Some("done"), Some(at(20)))
    );
    assert!(e.compute.unwrap().holders.is_empty());
    let cancelled = Removal {
        ended: Some((at(20), End::Cancelled)),
        ..open
    };
    assert_eq!(shown(&cancelled, 30), None);
}
