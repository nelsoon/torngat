#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{Compared, Kind, Put, Start, SyncDown};

use super::*;
use crate::sync::{SyncError, SyncState};

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// A list's JSON of the controllers at `addrs` (ids 1, 2, ...).
fn list_json(addrs: &[&str]) -> Vec<u8> {
    let controllers: Vec<String> = addrs
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            format!(
                r#"{{"node":"ctl-{n}","id":{n},"kind":"controller","address":"{addr}"}}"#,
                n = i + 1
            )
        })
        .collect();
    format!(
        r#"{{"version":1,"controllers":[{}]}}"#,
        controllers.join(",")
    )
    .into_bytes()
}

fn follow(dir: &Path) -> Follow {
    Follow {
        node: "n1".into(),
        dir: dir.to_path_buf(),
        own: None,
        loopback: false,
        member: false,
        speaks: torngat_proto::protocol::Speaks::THIS_RELEASE,
    }
}

fn all(mut r: Round) -> Vec<String> {
    std::iter::from_fn(|| r.next()).collect()
}

/// Case 1 of the spec's 4.6: a node that stops while it writes its list keeps the old file or the
/// new one, never part of one. The write goes to a temporary file renamed into place; a temporary
/// file a stop left half-written is never read, and the next write replaces it.
#[test]
fn the_list_file_is_replaced_whole() {
    let dir = tempfile::tempdir().unwrap();
    let old = list_json(&["192.0.2.1:7443"]);
    write_list(dir.path(), &old).unwrap();
    // A stop in the middle of the next write: half a list in the temporary file.
    let new = list_json(&["192.0.2.1:7443", "192.0.2.2:7443"]);
    let tmp = dir.path().join(format!("{LIST_FILE}.tmp"));
    std::fs::write(&tmp, &new[..new.len() / 2]).unwrap();
    assert_eq!(read_list(dir.path(), false), vec![a("192.0.2.1:7443")]);
    // The next write, over the leftover.
    write_list(dir.path(), &new).unwrap();
    assert_eq!(
        read_list(dir.path(), false),
        vec![a("192.0.2.1:7443"), a("192.0.2.2:7443")]
    );
    assert!(!tmp.exists());
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.path().join(LIST_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // A file that is not a list (cut by something else than this writer) is not used.
    std::fs::write(dir.path().join(LIST_FILE), &new[..new.len() / 2]).unwrap();
    assert!(read_list(dir.path(), false).is_empty());
}

/// Case 2: a restarted node starts from the list it kept: its candidates are the list's, from the
/// place its name gives, then its `node.json` address when the list lacks it; its own endpoint
/// first while it runs the controller's services; the controller of its last comparison after it.
#[test]
fn a_restarted_node_starts_from_its_list() {
    let dir = tempfile::tempdir().unwrap();
    let addrs = ["192.0.2.1:7443", "192.0.2.2:7443", "192.0.2.3:7443"];
    write_list(dir.path(), &list_json(&addrs)).unwrap();
    // The restart: the list read again.
    let list = read_list(dir.path(), false);
    assert_eq!(list.len(), 3);
    let start = start_of("n1", 3);
    let from_list: Vec<String> = (0..3).map(|i| addrs[(start + i) % 3].to_owned()).collect();
    let mut want = from_list.clone();
    want.push("ctl.example:7443".into());
    assert_eq!(
        all(Round::new(
            "n1",
            None,
            None,
            &list,
            Some("ctl.example:7443")
        )),
        want
    );
    // The configured address once only when the list has it.
    assert_eq!(
        all(Round::new("n1", None, None, &list, Some(addrs[1]))),
        from_list
    );
    // Its own endpoint first, then the last controller, then the rest.
    let last = addrs[2];
    let round = all(Round::new(
        "n1",
        Some("127.0.0.1:7443"),
        Some(last),
        &list,
        None,
    ));
    assert_eq!(round[0], "127.0.0.1:7443");
    assert_eq!(round[1], last);
    assert_eq!(round.len(), 4, "each address once: {round:?}");
    // Nothing kept: the configured address alone, as before lists.
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(
        all(Round::new(
            "n1",
            None,
            None,
            &read_list(empty.path(), false),
            Some("ctl.example:7443")
        )),
        vec!["ctl.example:7443".to_owned()]
    );
}

/// Where a node starts in its list: stable (pinned, as nodes spread by it across releases), and
/// spread over the controllers for many names.
#[test]
fn nodes_start_their_rounds_spread_over_the_list() {
    assert_eq!(start_of("n1", 0), 0);
    assert_eq!(start_of("n1", 1), 0);
    assert_eq!(
        (0..6)
            .map(|n| start_of(&format!("n{n}"), 3))
            .collect::<Vec<_>>(),
        vec![1, 0, 0, 2, 2, 1],
    );
    let mut counts = [0usize; 3];
    for n in 0..300 {
        counts[start_of(&format!("node-{n}"), 3)] += 1;
    }
    assert!(counts.iter().all(|c| *c > 50), "{counts:?}");
}

fn refused(leader: Option<&str>, address: Option<&str>) -> tonic::Status {
    let mut s = tonic::Status::unavailable("this controller does not lead: retry at the leader");
    let md = s.metadata_mut();
    md.insert(NOT_LEADER, "1".parse().unwrap());
    if let Some(l) = leader {
        md.insert(LEADER, l.parse().unwrap());
    }
    if let Some(x) = address {
        md.insert(LEADER_ADDRESS, x.parse().unwrap());
    }
    s
}

/// Case 16: an earlier release's controller (or one of this release that knows no leader) refuses
/// without a marker or without an address: nothing to follow, the round goes on to its next
/// candidate at once.
#[test]
fn a_refusal_without_a_marker_moves_on_within_the_round() {
    let list = [a("192.0.2.1:7443"), a("192.0.2.2:7443")];
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    // An earlier release's follower: UNAVAILABLE "retry", no marker.
    let old = tonic::Status::unavailable("retry");
    assert_eq!(refusal(&old, false), None);
    // This release, no leader known: marked, nothing to follow.
    let unknown = refusal(&refused(None, None), false).unwrap();
    assert_eq!(unknown.address, None);
    // Another code with the marker is not a refusal of this kind.
    let mut other = tonic::Status::permission_denied("no");
    other
        .metadata_mut()
        .insert(NOT_LEADER, "1".parse().unwrap());
    assert_eq!(refusal(&other, false), None);
    let second = round.next().unwrap();
    assert_ne!(first, second);
    assert_eq!(round.next(), None, "then the round is over: it waits");
}

/// Case 18, the hint: a wrong or hostile hint is dialed once, at once, never written (not to the
/// list file, so not in a round made from it); a round follows at most as many hints as it has
/// candidates; a hint that no controller can have (loopback, multicast, unspecified, port 0, not
/// an address) is not followed at all.
#[test]
fn a_hint_is_followed_once_and_never_written() {
    let dir = tempfile::tempdir().unwrap();
    let addrs = ["192.0.2.1:7443", "192.0.2.2:7443"];
    let json = list_json(&addrs);
    write_list(dir.path(), &json).unwrap();
    let list = read_list(dir.path(), false);
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    let r = refusal(&refused(Some("ctl-9"), Some("198.51.100.9:7443")), false).unwrap();
    assert_eq!(r.leader.as_ref().map(|n| n.as_str()), Some("ctl-9"));
    let hint = r.address.unwrap();
    assert!(round.follow(hint));
    assert_eq!(
        round.next().as_deref(),
        Some("198.51.100.9:7443"),
        "at once"
    );
    // The rest of the round as it was.
    let rest = all(round.clone());
    assert_eq!(rest.len(), 1);
    assert!(!rest.contains(&first));
    // At most as many hints as candidates (two), whatever they say.
    assert!(round.follow(hint));
    assert!(!round.follow(hint), "a third hint is not followed");
    // Never written: the file, and a round made from it, are the list's.
    assert_eq!(std::fs::read(dir.path().join(LIST_FILE)).unwrap(), json);
    assert!(
        !all(Round::new(
            "n1",
            None,
            None,
            &read_list(dir.path(), false),
            None
        ))
        .contains(&"198.51.100.9:7443".to_owned())
    );
    for bad in [
        "127.0.0.1:7443",
        "[::1]:7443",
        "224.0.0.1:7443",
        "0.0.0.0:7443",
        "192.0.2.1:0",
        "198.51.100.9:7444",
        "198.51.100.9:443",
        "ctl.example:7443",
        "192.0.2.1",
    ] {
        let r = refusal(&refused(Some("ctl-9"), Some(bad)), false).unwrap();
        assert_eq!(r.address, None, "{bad}");
    }
    // A leader that is not a name is left out, the address kept.
    let r = refusal(
        &refused(Some("Not A Name"), Some("198.51.100.9:7443")),
        false,
    )
    .unwrap();
    assert_eq!((r.leader, r.address), (None, Some(hint)));
    // Loopback in tests only.
    let r = refusal(&refused(None, Some("127.0.0.2:7443")), true).unwrap();
    assert_eq!(r.address, Some(a("127.0.0.2:7443")));
}

/// Case 18, the list: a list that fails its check is ignored whole: the node's file and the list
/// it uses stay as they were. One that passes replaces both.
#[test]
fn a_list_that_fails_its_check_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = crate::Kept::with_host_root(dir.path().join("host"));
    let good = list_json(&["192.0.2.1:7443"]);
    kept.take_list(&f, Some(&good));
    assert_eq!(kept.list(), vec![a("192.0.2.1:7443")]);
    let on_disk = std::fs::read(dir.path().join(LIST_FILE)).unwrap();
    assert_eq!(on_disk, good);
    for bad in [
        // Not a list, another version, no entry, loopback, a duplicate, multicast.
        b"{".to_vec(),
        String::from_utf8(list_json(&["192.0.2.9:7443"]))
            .unwrap()
            .replace(r#""version":1"#, r#""version":2"#)
            .into_bytes(),
        br#"{"version":1,"controllers":[]}"#.to_vec(),
        list_json(&["127.0.0.1:7443"]),
        list_json(&["192.0.2.9:7443", "192.0.2.9:7443"]),
        list_json(&["224.0.0.9:7443"]),
    ] {
        kept.take_list(&f, Some(&bad));
        assert_eq!(kept.list(), vec![a("192.0.2.1:7443")]);
        assert_eq!(std::fs::read(dir.path().join(LIST_FILE)).unwrap(), good);
    }
    // None sent: the list stays.
    kept.take_list(&f, None);
    assert_eq!(kept.list(), vec![a("192.0.2.1:7443")]);
    let next = list_json(&["192.0.2.1:7443", "192.0.2.2:7443"]);
    kept.take_list(&f, Some(&next));
    assert_eq!(kept.list().len(), 2);
    assert_eq!(std::fs::read(dir.path().join(LIST_FILE)).unwrap(), next);
}

/// Case 21: a node that reaches only followers is not served, and says which leader it cannot
/// reach at most once a minute.
#[test]
fn a_leader_out_of_reach_is_said_once_a_minute() {
    let mut said = OutOfReach::default();
    let t0 = Instant::now();
    assert!(said.due(t0));
    assert!(!said.due(t0 + Duration::from_secs(1)));
    assert!(!said.due(t0 + SAY_EVERY - Duration::from_millis(1)));
    assert!(said.due(t0 + SAY_EVERY));
    assert!(!said.due(t0 + SAY_EVERY + Duration::from_secs(30)));
    assert!(said.due(t0 + 2 * SAY_EVERY));
    assert_eq!(SAY_EVERY, Duration::from_secs(60));
}

fn down(seq: u64, msg: Msg) -> SyncDown {
    SyncDown {
        seq,
        msg: Some(msg),
    }
}

fn start(history: &[u8]) -> Msg {
    Msg::Start(Start {
        history: history.to_vec(),
        stream: 7,
        ..Default::default()
    })
}

/// One stream of `history`, compared at `revision`, with an instance at `revision`.
fn compare(s: &mut SyncState, history: &[u8], revision: u64) -> Result<(), SyncError> {
    s.begin_stream();
    s.apply(down(1, start(history)))?;
    s.apply(down(
        2,
        Msg::Put(Put {
            kind: Kind::Instance as i32,
            id: "i1".into(),
            revision,
            json: b"{}".to_vec(),
        }),
    ))?;
    s.apply(down(3, Msg::Compared(Compared { revision })))?;
    Ok(())
}

/// Case 22 (the node's side): after a restart the node refuses a comparison of the history it
/// acted on made below what it acted on: its handlers get nothing from it (the comparison is not
/// complete), and its fence stays.
#[test]
fn a_comparison_below_the_fence_is_refused() {
    let mut s = SyncState::new();
    s.set_fence(Some(Fence {
        history: b"h1".to_vec(),
        revision: 100,
    }));
    assert_eq!(
        compare(&mut s, b"h1", 90),
        Err(SyncError::BelowFence {
            fence: 100,
            got: 90
        })
    );
    assert!(!s.compared(), "the handlers get nothing");
    assert_eq!(s.fence().map(|f| f.revision), Some(100));
    // At the fence or above: taken, and the fence follows what it acts on.
    compare(&mut s, b"h1", 100).unwrap();
    assert!(s.compared());
    s.apply(down(
        4,
        Msg::Put(Put {
            kind: Kind::Instance as i32,
            id: "i1".into(),
            revision: 130,
            json: b"{}".to_vec(),
        }),
    ))
    .unwrap();
    assert_eq!(s.fence().map(|f| f.revision), Some(130));
}

/// Case 13 (the node's side): a restore starts another history; its comparison is taken whatever
/// its revision (a rebase), and the fence starts again from it.
#[test]
fn a_new_history_starts_the_fence_again() {
    let mut s = SyncState::new();
    s.set_fence(Some(Fence {
        history: b"h1".to_vec(),
        revision: 100,
    }));
    compare(&mut s, b"h2", 5).unwrap();
    assert!(s.compared());
    assert_eq!(
        s.fence(),
        Some(&Fence {
            history: b"h2".to_vec(),
            revision: 5
        })
    );
    // The old history is now the other one: a comparison of it at any revision starts the fence
    // again too (it is what the controller serves).
    assert_eq!(
        Fence::after(s.fence(), b"h1", 3),
        Fence {
            history: b"h1".to_vec(),
            revision: 3
        }
    );
    assert!(!s.fence().unwrap().refuses(b"h1", 3));
}

/// The fence file: a small versioned value, known answer (only ever added to); any other version
/// or shape is not read, and a write replaces it whole.
#[test]
fn the_fence_file_known_answer() {
    let f = Fence {
        history: vec![0x00, 0x1f, 0xa0, 0xff],
        revision: 42,
    };
    let known = br#"{"version":1,"history":"001fa0ff","revision":42}"#;
    assert_eq!(f.encode(), known.to_vec());
    assert_eq!(Fence::decode(known), Some(f.clone()));
    for bad in [
        r#"{"version":2,"history":"001fa0ff","revision":42}"#,
        r#"{"version":1,"history":"001FA0FF","revision":42}"#,
        r#"{"version":1,"history":"001fa0f","revision":42}"#,
        r#"{"version":1,"history":"","revision":42}"#,
        r#"{"version":1,"history":"001fa0ff","revision":42,"x":1}"#,
        r#"{"version":1,"history":"001fa0ff"}"#,
        r#"{"version":1,"history":"0g","revision":42}"#,
    ] {
        assert_eq!(Fence::decode(bad.as_bytes()), None, "{bad}");
    }
    let long = format!(
        r#"{{"version":1,"history":"{}","revision":1}}"#,
        "ab".repeat(33)
    );
    assert_eq!(Fence::decode(long.as_bytes()), None);
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(read_fence(dir.path()), None);
    write_fence(dir.path(), &f).unwrap();
    assert_eq!(read_fence(dir.path()), Some(f));
    std::fs::write(dir.path().join(FENCE_FILE), b"{").unwrap();
    assert_eq!(read_fence(dir.path()), None);
}
/// A list that cannot be written (here: its directory is missing) is not taken, and is tried
/// again with the next message: once it can be written, the same list is taken (round 2, item 10).
#[test]
fn a_list_that_cannot_be_kept_is_tried_again() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("later");
    let f = follow(&missing);
    let kept = crate::Kept::with_host_root(dir.path().join("host"));
    let json = list_json(&["192.0.2.1:7443"]);
    kept.take_list(&f, Some(&json));
    assert!(kept.list().is_empty(), "not kept: not used");
    std::fs::create_dir(&missing).unwrap();
    kept.take_list(&f, Some(&json));
    assert_eq!(kept.list(), vec![a("192.0.2.1:7443")]);
    assert_eq!(std::fs::read(missing.join(LIST_FILE)).unwrap(), json);
}

/// On a controller, its own entry of the list is left out: its own endpoint stands for it, so a
/// round does not dial it twice (round 2, item 11). A plain node keeps every entry.
#[test]
fn a_controller_leaves_its_own_entry_out_of_its_list() {
    let dir = tempfile::tempdir().unwrap();
    let own = Follow {
        node: "ctl-1".into(),
        own: Some("127.0.0.1:7443".into()),
        ..follow(dir.path())
    };
    let kept = crate::Kept::with_host_root(dir.path().join("host"));
    let json = list_json(&["192.0.2.1:7443", "192.0.2.2:7443"]);
    kept.take_list(&own, Some(&json));
    assert_eq!(kept.list(), vec![a("192.0.2.2:7443")]);
    assert_eq!(
        read_list_but(dir.path(), false, own.but()),
        vec![a("192.0.2.2:7443")]
    );
    // The file keeps the list as sent.
    assert_eq!(std::fs::read(dir.path().join(LIST_FILE)).unwrap(), json);
    assert_eq!(read_list(dir.path(), false).len(), 2);
    assert_eq!(follow(dir.path()).but(), None);
}

/// The fence rises only with what the node acts on: a comparison's revision, and changes after
/// it. A `Put` above the fence inside a comparison that never completes leaves it as it was
/// (round 2, item 6).
#[test]
fn a_put_in_an_open_comparison_does_not_raise_the_fence() {
    let mut s = SyncState::new();
    let fence = Fence {
        history: b"h1".to_vec(),
        revision: 100,
    };
    s.set_fence(Some(fence.clone()));
    s.begin_stream();
    s.apply(down(1, start(b"h1"))).unwrap();
    s.apply(down(
        2,
        Msg::Put(Put {
            kind: Kind::Instance as i32,
            id: "i1".into(),
            revision: 1_000,
            json: b"{}".to_vec(),
        }),
    ))
    .unwrap();
    assert_eq!(s.fence(), Some(&fence), "no Compared: unchanged");
    // Another history's comparison that never completes leaves it too.
    s.begin_stream();
    s.apply(down(1, start(b"h2"))).unwrap();
    s.apply(down(
        2,
        Msg::Put(Put {
            kind: Kind::Instance as i32,
            id: "i2".into(),
            revision: 5,
            json: b"{}".to_vec(),
        }),
    ))
    .unwrap();
    assert_eq!(s.fence(), Some(&fence));
}

/// A served node follows a moved leader's hint at once only once per 15 s
/// ([`QUICK_SPACING`]): a second move within that waits as usual, so a flapping
/// leader cannot make every node dial again at once, again and again (round 3, item 1).
#[test]
fn a_move_is_followed_at_once_at_most_once_per_spacing() {
    let every = QUICK_SPACING;
    let t0 = Instant::now();
    let mut last = None;
    assert!(spaced(&mut last, t0, every), "the first move: at once");
    assert!(!spaced(&mut last, t0 + Duration::from_secs(1), every));
    assert!(!spaced(
        &mut last,
        t0 + every - Duration::from_millis(1),
        every
    ));
    assert_eq!(
        last,
        Some(t0),
        "a move that waited does not move the spacing"
    );
    assert!(spaced(&mut last, t0 + every, every));
    assert_eq!(last, Some(t0 + every));
}

/// A node whose sessions end with both a moved leader and a request for a new comparison, twice
/// in a row, opens the next session at once only once per 15 s ([`QUICK_SPACING`]): a spent move
/// does not fall through to the comparison's turn (#250, PR 7a round-3 review). Whatever the
/// reason, one session at once per spacing.
#[test]
fn a_move_with_a_comparison_asked_is_followed_at_once_at_most_once_per_spacing() {
    let every = QUICK_SPACING;
    let t0 = Instant::now();
    let mut quick = QuickWait::default();
    let both = asked(true, true);
    assert!(quick.at_once(both, t0), "the first: at once");
    assert!(
        !quick.at_once(both, t0 + Duration::from_secs(1)),
        "the second within 15 s waits as usual"
    );
    assert!(!quick.at_once(asked(false, true), t0 + Duration::from_secs(2)));
    assert!(!quick.at_once(asked(true, false), t0 + every - Duration::from_millis(1)));
    assert!(quick.at_once(both, t0 + every), "15 s on: at once again");
    assert!(
        !quick.at_once(asked(false, false), t0 + every * 3),
        "neither: as usual"
    );

    // One reason after the other is still one session at once per spacing.
    let mut quick = QuickWait::default();
    assert!(quick.at_once(asked(true, false), t0));
    assert!(!quick.at_once(asked(false, true), t0 + Duration::from_secs(1)));
}

/// #144 7d-2, case 40 (Q173 a): a voter's "compare again" shares the node's one allowance with
/// a moved leader and the leader's "compare again". The first opens a new stream on the same
/// voter at once; a second within 15 s takes the stream from the leader; a moved leader right
/// after is followed after the usual wait, not at once; 15 s on, at once again. Any other end of
/// a voter's stream is a fall-back to the leader and spends nothing.
#[test]
fn a_followers_compare_again_shares_the_one_timer() {
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let mut quick = QuickWait::default();
    assert_eq!(after_voter(false, &mut quick, t0), AfterVoter::Leader);
    assert_eq!(
        after_voter(true, &mut quick, t0),
        AfterVoter::Again,
        "spent nothing"
    );
    assert_eq!(after_voter(true, &mut quick, t0 + s(5)), AfterVoter::Leader);
    assert!(
        !quick.at_once(asked(true, false), t0 + s(10)),
        "a move within 15 s waits as usual"
    );
    assert_eq!(
        after_voter(true, &mut quick, t0 + QUICK_SPACING),
        AfterVoter::Again
    );
    // A move first spends it for the voter too.
    let mut quick = QuickWait::default();
    assert!(quick.at_once(asked(true, false), t0));
    assert_eq!(after_voter(true, &mut quick, t0 + s(1)), AfterVoter::Leader);
}

/// A list's JSON of the controllers at `addrs` (ids 1, 2, ...), those of `marked` marked as
/// serving streams.
fn marked_json(addrs: &[&str], marked: &[usize]) -> Vec<u8> {
    let controllers: Vec<String> = addrs
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            let streams = if marked.contains(&i) {
                r#","streams":true"#
            } else {
                ""
            };
            format!(
                r#"{{"node":"ctl-{n}","id":{n},"kind":"controller","address":"{addr}"{streams}}}"#,
                n = i + 1
            )
        })
        .collect();
    format!(
        r#"{{"version":1,"controllers":[{}]}}"#,
        controllers.join(",")
    )
    .into_bytes()
}

/// #144 7d-2: the node keeps each entry's mark with the list, taken from a stream and read again
/// from its file (the JSON as sent), its own entry left out as before; a list of the release
/// before has no mark.
#[test]
fn a_kept_list_keeps_its_marks() {
    let addrs = ["192.0.2.1:7443", "192.0.2.2:7443", "192.0.2.3:7443"];
    let json = marked_json(&addrs, &[0, 2]);
    let marked = |list: &[Listed]| -> Vec<bool> { list.iter().map(|c| c.streams).collect() };
    let taken = take_marked_but(&json, false, None).unwrap();
    assert_eq!(addresses(&taken), addrs.map(a).to_vec());
    assert_eq!(marked(&taken), vec![true, false, true]);
    assert_eq!(take_list(&json, false).unwrap(), addrs.map(a).to_vec());
    let but = take_marked_but(&json, false, Some("ctl-1")).unwrap();
    assert_eq!(marked(&but), vec![false, true]);
    let dir = tempfile::TempDir::new().unwrap();
    write_list(dir.path(), &json).unwrap();
    assert_eq!(read_marked_but(dir.path(), false, None), taken);
    let old = list_json(&addrs);
    assert!(
        take_marked_but(&old, false, None)
            .unwrap()
            .iter()
            .all(|c| !c.streams)
    );
}

/// #144 7d-2, case 41 (pure): the voter a node takes its stream from. No mark: none (the
/// leader's session). Among the marked entries, in the list's order, the one its name gives
/// (`start_of` over the marked ones only): the same for one node every time, spread over the
/// marked entries for many; none when that one is the session's controller or held back (not
/// the next one); an entry not marked (a controller being removed, or a learner) never.
#[test]
fn a_node_chooses_its_voter_from_its_name() {
    let addrs = ["192.0.2.1:7443", "192.0.2.2:7443", "192.0.2.3:7443"];
    let free = |_: SocketAddr| false;
    let session = a("192.0.2.1:7443");
    let other = a("192.0.2.9:7443");
    let none = take_marked_but(&marked_json(&addrs, &[]), false, None).unwrap();
    assert_eq!(choose("n1", &none, other, free), None);
    assert_eq!(choose("n1", &[], other, free), None);

    // Two marked of three (the third, not marked, is never chosen).
    let list = take_marked_but(&marked_json(&addrs, &[0, 1]), false, None).unwrap();
    let marked = [a(addrs[0]), a(addrs[1])];
    let mut counts = [0_usize; 2];
    for i in 0..200 {
        let name = format!("node-{i}");
        let expected = marked[start_of(&name, 2)];
        let got = choose(&name, &list, other, free);
        assert_eq!(got, Some(expected), "{name}");
        assert_eq!(choose(&name, &list, other, free), got, "stable");
        assert_ne!(got, Some(a(addrs[2])), "not marked");
        counts[start_of(&name, 2)] += 1;
        // The session's own controller, or one held back: the leader's session, never the next.
        assert_eq!(
            choose(&name, &list, expected, free),
            None,
            "{name}: its session's"
        );
        assert_eq!(
            choose(&name, &list, other, |x| x == expected),
            None,
            "{name}: held back"
        );
    }
    assert!(counts.iter().all(|c| *c > 50), "spread: {counts:?}");
    // The session's controller is not chosen even when it is the only one marked.
    let one = take_marked_but(&marked_json(&addrs, &[0]), false, None).unwrap();
    assert_eq!(choose("n1", &one, session, free), None);
    // Compared as a socket address: another spelling of it is the same controller (N1).
    let v6 = take_marked_but(&marked_json(&["[2001:db8::1]:7443"], &[0]), false, None).unwrap();
    let spelled: SocketAddr = "[2001:db8:0:0:0:0:0:1]:7443".parse().unwrap();
    assert_eq!(choose("n1", &v6, spelled, free), None);
    assert_eq!(
        choose("n1", &v6, a("192.0.2.9:7443"), free),
        Some(spelled),
        "a session with another controller"
    );
}

/// Round 1, S4 and Q206 b: a member of the store chooses no voter, whatever its list marks: a
/// node the daemon says is one (a controller's or a standby's member section), one whose list
/// leaves its own entry out (a controller's), or one the leader told to join since; another node
/// of the same list does.
#[test]
fn a_members_node_chooses_no_voter() {
    let addrs = ["192.0.2.1:7443", "192.0.2.2:7443"];
    let list = take_marked_but(&marked_json(&addrs, &[0, 1]), false, None).unwrap();
    let dir = tempfile::TempDir::new().unwrap();
    let free = |_: SocketAddr| false;
    let elsewhere = a("192.0.2.9:7443");
    let f = follow(dir.path());
    assert!(
        voter_of(&f, false, &list, elsewhere, free).is_some(),
        "a node of no member"
    );
    assert_eq!(
        voter_of(&f, true, &list, elsewhere, free),
        None,
        "told to join"
    );
    let standby = Follow {
        member: true,
        ..follow(dir.path())
    };
    assert_eq!(
        voter_of(&standby, false, &list, elsewhere, free),
        None,
        "a standby's"
    );
    let controller = Follow {
        own: Some("192.0.2.7:7443".into()),
        ..follow(dir.path())
    };
    assert_eq!(voter_of(&controller, false, &list, elsewhere, free), None);
}

/// Q206 b: the member instruction the leader sends tells the node it is a member when it says
/// `join`, or when it does not decode (in doubt); `leave`, or none, does not.
#[test]
fn a_join_instruction_makes_the_node_a_member() {
    let instruction = |action: &str| {
        format!(
            r#"{{"id":4,"cluster_uid":"{}","kind":"non_voting","action":"{action}"}}"#,
            "ab".repeat(16)
        )
        .into_bytes()
    };
    assert!(told_to_join(Some(&instruction("join"))));
    assert!(!told_to_join(Some(&instruction("leave"))));
    assert!(!told_to_join(None));
    assert!(told_to_join(Some(b"not an instruction")));
}

/// #144 7d-2: a voter that gave no stream is held back for 60 s and a part of 30 s drawn at
/// random, each voter on its own; held again, its time starts over.
#[test]
fn a_voter_that_gave_no_stream_is_held_back() {
    let t0 = Instant::now();
    let (v1, v2) = (a("192.0.2.1:7443"), a("192.0.2.2:7443"));
    let mut held = HoldBack::default();
    assert!(!held.held(v1, t0));
    held.hold(v1, t0, 0);
    assert!(held.held(v1, t0 + HOLD_BACK - Duration::from_millis(1)));
    assert!(!held.held(v1, t0 + HOLD_BACK), "no random part: 60 s");
    assert!(!held.held(v2, t0), "each on its own");
    held.hold(v2, t0, u64::MAX);
    let most = HOLD_BACK + HOLD_BACK_SPREAD;
    assert!(held.held(v2, t0 + most - Duration::from_millis(1)));
    assert!(!held.held(v2, t0 + most));
    held.hold(v1, t0 + Duration::from_secs(50), 0);
    assert!(held.held(v1, t0 + Duration::from_secs(100)), "started over");
}

/// A session asks for the next one at once when it ended with a moved leader, a request for a
/// new comparison, or both; not when it ended with neither.
#[test]
fn a_move_or_a_comparison_asked_each_asks_for_a_session_at_once() {
    assert!(asked(true, true));
    assert!(asked(true, false), "a move alone");
    assert!(asked(false, true), "a comparison alone");
    assert!(!asked(false, false), "neither");
}

/// The hint of a refused heartbeat is cleared by one that succeeds (the controller serves: the
/// hint is stale), and kept by one that fails without a hint (round 3, item 2).
#[test]
fn a_heartbeat_that_succeeds_clears_the_hint() {
    let hint = BeatHint::default();
    let refused_by = |addr: &str| Err::<(), _>(refused(Some("ctl-9"), Some(addr)));
    hint.note(&refused_by("198.51.100.9:7443"), false);
    assert_eq!(hint.get(), Some(a("198.51.100.9:7443")));
    hint.note(&Err::<(), _>(tonic::Status::unavailable("timeout")), false);
    assert_eq!(hint.get(), Some(a("198.51.100.9:7443")), "no hint: kept");
    hint.note(&refused_by("198.51.100.8:7443"), false);
    assert_eq!(hint.get(), Some(a("198.51.100.8:7443")), "the latest");
    hint.note(&Ok::<(), tonic::Status>(()), false);
    assert_eq!(hint.get(), None, "served: cleared");
}
/// A not-ready answer of a controller (`UNAVAILABLE`, "retry", with a retry hint of `ms`).
fn not_ready(ms: u64) -> tonic::Status {
    let mut s = tonic::Status::unavailable("sync is unavailable, retry");
    s.metadata_mut()
        .insert(RETRY_AFTER, ms.to_string().parse().unwrap());
    s
}

/// The most times a hinted leader that is not ready yet is dialed again, whatever the spread: at
/// the bottom of it, 0.25 + 0.5 + 1 + 2 + 4 = 7.75 s, and the next wait (4 s at least) would pass
/// 10 s. The tests' loops stop on it: a wait that does not move time on (zero) fails them, it does
/// not grow their lists without end (a mutation that did took 10 GB, 2026-12-10).
const MOST_HINTED_RETRIES: usize = 5;

/// Q9-5 (owner, 2026-12-10): a hinted leader that cannot serve yet (its index is not ready just
/// after it took over) is dialed again within its retry hint, at 0.5 s doubling, before the round
/// goes on to its other candidates, the old leader among them. Only the hint followed last, and
/// only for a not-ready answer with a retry hint; at most 10 s whatever the hint says. Q9-6
/// (owner, 2026-12-10): each wait is spread over the upper half of its step, so the exact waits
/// are checked at the top and the bottom of the spread, and the bounds for any spread.
#[test]
fn a_hinted_leader_not_ready_yet_is_dialed_again_within_its_retry_hint() {
    let list = [a("192.0.2.1:7443"), a("192.0.2.2:7443")];
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    let hint = a("198.51.100.9:7443");
    assert!(round.follow(hint));
    assert_eq!(round.next(), Some(hint.to_string()));
    // Not ready, hint 10 s, at the top of the spread: dialed again after 0.5, 1, 2 and 4 s (less
    // a nanosecond each, 7.5 s in all; about 8 more would pass the hint), then the round goes on.
    let mut t = Instant::now();
    let mut waits = Vec::new();
    while let Some(w) = round.retry_hinted(&hint.to_string(), &not_ready(10_000), t, u64::MAX) {
        waits.extend([w]);
        assert!(waits.len() <= MOST_HINTED_RETRIES, "{waits:?}");
        t += w;
        assert_eq!(round.next(), Some(hint.to_string()), "dialed again next");
    }
    let s = Duration::from_millis;
    let ns = Duration::from_nanos(1);
    assert_eq!(
        waits,
        [s(500) - ns, s(1000) - ns, s(2000) - ns, s(4000) - ns]
    );
    let rest = all(round);
    assert_eq!(rest.len(), 1);
    assert!(!rest.contains(&first));

    let fresh = || {
        let mut r = Round::new("n1", None, None, &list, None);
        r.next();
        assert!(r.follow(hint));
        r.next();
        r
    };
    let now = Instant::now();
    let any = crate::backoff::spread_seed();
    // Another candidate than the hint, another answer, or no retry hint: the round goes on.
    assert_eq!(
        fresh().retry_hinted(&first, &not_ready(10_000), now, any),
        None
    );
    let mut not_leader = refused(Some("ctl-9"), Some("198.51.100.8:7443"));
    not_leader
        .metadata_mut()
        .insert(RETRY_AFTER, "10000".parse().unwrap());
    let other = fresh().retry_hinted(&hint.to_string(), &not_leader, now, any);
    assert_eq!(
        other, None,
        "the refusal of a controller that does not lead"
    );
    let plain = tonic::Status::unavailable("sync is unavailable, retry");
    assert_eq!(
        fresh().retry_hinted(&hint.to_string(), &plain, now, any),
        None
    );
    let mut gone = tonic::Status::permission_denied("no");
    gone.metadata_mut()
        .insert(RETRY_AFTER, "10000".parse().unwrap());
    assert_eq!(
        fresh().retry_hinted(&hint.to_string(), &gone, now, any),
        None
    );
    // A short hint (1 s), at the top of the spread: once.
    let mut r = fresh();
    assert_eq!(
        r.retry_hinted(&hint.to_string(), &not_ready(1000), now, u64::MAX),
        Some(s(500) - ns)
    );
    assert_eq!(
        r.retry_hinted(&hint.to_string(), &not_ready(1000), now + s(500), u64::MAX),
        None
    );
    // The waits of a fresh round answered not ready with a hint of `hint_ms` each time, all
    // drawn from `random`.
    let waits_of = |hint_ms: u64, random: u64| {
        let mut r = fresh();
        let mut t = now;
        let mut waits = Vec::new();
        while let Some(w) = r.retry_hinted(&hint.to_string(), &not_ready(hint_ms), t, random) {
            t += w;
            waits.extend([w]);
            assert!(
                waits.len() <= MOST_HINTED_RETRIES,
                "{hint_ms} ms: {waits:?}"
            );
        }
        waits
    };
    // A long one: 10 s at most (0.5 + 1 + 2 + 4 = 7.5; about 8 more would pass 10).
    assert_eq!(waits_of(3_600_000, u64::MAX).len(), 4);
    // At the bottom of the spread: half of each step, one more within 10 s (3.75 s, then 4).
    assert_eq!(
        waits_of(3_600_000, 0),
        [s(250), s(500), s(1000), s(2000), s(4000)]
    );
    // Whatever the spread: each wait in the upper half of its step (0.5 s doubling), at least one,
    // all of them within the hint and within 10 s.
    let mut randoms: Vec<u64> = vec![0, 1, 1 << 63, u64::MAX];
    randoms.extend((0..50).map(|_| crate::backoff::spread_seed()));
    for random in randoms {
        for hint_ms in [1000, 2500, 10_000, 3_600_000] {
            let waits = waits_of(hint_ms, random);
            assert!(!waits.is_empty(), "{hint_ms} ms, {random}");
            let mut step = HINTED_FIRST_WAIT;
            for w in &waits {
                assert!(*w >= step / 2 && *w < step, "{w:?} of {step:?}, {random}");
                step *= 2;
            }
            let total: Duration = waits.iter().sum();
            assert!(
                total <= s(hint_ms).min(HINTED_RETRY_MAX),
                "{total:?} for {hint_ms} ms, {random}"
            );
        }
    }
}

/// #250 item 3: a hint back to a candidate that answered an
/// `UNAVAILABLE` other than a refusal in the round is not followed (no hint is spent on it); a
/// hint to another controller still is, within the round's budget.
#[test]
fn a_hint_back_to_a_controller_that_answered_is_not_followed() {
    let list = [
        a("192.0.2.1:7443"),
        a("192.0.2.2:7443"),
        a("192.0.2.3:7443"),
    ];
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    let unavailable = tonic::Status::unavailable("store unavailable, retry");
    assert!(round.after_answer(&first, &unavailable, false), "moves on");
    let back: SocketAddr = first.parse().unwrap();
    assert!(!round.follow(back), "the controller that answered");
    let second = round.next().unwrap();
    assert_ne!(second, first);
    assert!(!round.follow(back), "again, from the next one");
    // Another hint is followed, and the whole budget of hints is still there (three).
    let other = a("198.51.100.9:7443");
    assert!(round.follow(other));
    assert_eq!(round.next(), Some(other.to_string()));
    assert!(round.follow(other));
    assert!(round.follow(other));
    assert!(!round.follow(other), "the budget, as before");
    // Each candidate of the list dialed once: nothing went back to the first.
    let rest = all(round);
    assert!(!rest.contains(&first), "{rest:?}");
}

/// #250, round 2: a refusal of a controller that does not lead is never noted, so a hint back
/// to the controller that refused is still followed (it may lead now, or have learned the
/// leader). Both legs of A, then B, then A: A names B, B (no longer the leader) names A back, and
/// A is followed. The same for a refusal without a usable address (no leader known, or an
/// address left out): a later hint to it is followed. Another answer than `UNAVAILABLE` ends the
/// round's walk: it is the call's.
#[test]
fn a_hint_back_to_a_controller_that_gave_a_hint_is_followed() {
    let list = [a("192.0.2.1:7443"), a("192.0.2.2:7443")];
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    let l = "198.51.100.9:7443";
    assert!(round.after_answer(&first, &refused(Some("ctl-9"), Some(l)), false));
    assert_eq!(round.next().as_deref(), Some(l), "the hint, at once");
    assert!(round.after_answer(l, &refused(Some("ctl-1"), Some(&first)), false));
    assert_eq!(round.next(), Some(first.clone()), "followed back");
    let denied = tonic::Status::permission_denied("no");
    assert!(
        !round.after_answer(&first, &denied, false),
        "the call's answer"
    );

    // A refusal that names no usable leader: not noted either.
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    for unknown in [
        refused(None, None),
        refused(Some("ctl-9"), Some("127.0.0.1:7443")),
    ] {
        assert!(round.after_answer(&first, &unknown, false), "moves on");
    }
    let second = round.next().unwrap();
    assert!(round.after_answer(&second, &refused(Some("ctl-1"), Some(&first)), false));
    assert_eq!(
        round.next(),
        Some(first),
        "followed: it may know the leader now"
    );
}

/// S1 (pre-PR review): a hint named again right after keeps its wait. A hinted leader whose
/// retries ran out, hinted again by another candidate in the same round, is dialed once more at
/// once (a hint is followed as before) but not dialed again on its not-ready answer: its wait is
/// over, it does not start another one.
#[test]
fn a_hinted_leader_followed_again_in_the_same_round_gets_no_second_wait() {
    let list = [
        a("192.0.2.1:7443"),
        a("192.0.2.2:7443"),
        a("192.0.2.3:7443"),
    ];
    let mut round = Round::new("n1", None, None, &list, None);
    round.next();
    let hint = a("198.51.100.9:7443");
    assert!(round.follow(hint));
    assert_eq!(round.next(), Some(hint.to_string()));
    let mut t = Instant::now();
    let mut retries = 0;
    while let Some(w) = round.retry_hinted(&hint.to_string(), &not_ready(10_000), t, u64::MAX) {
        retries += 1;
        assert!(retries <= MOST_HINTED_RETRIES);
        t += w;
        assert_eq!(round.next(), Some(hint.to_string()));
    }
    assert_eq!(retries, 4);
    // The round goes on; the next candidate names the same leader again.
    assert!(round.next().is_some());
    assert!(round.follow(hint));
    assert_eq!(round.next(), Some(hint.to_string()), "followed at once");
    assert_eq!(
        round.retry_hinted(&hint.to_string(), &not_ready(10_000), t, u64::MAX),
        None,
        "no second wait in the same round"
    );
    // Another hint followed meanwhile is a wait of its own.
    let other = a("198.51.100.8:7443");
    assert!(round.follow(other));
    assert_eq!(round.next(), Some(other.to_string()));
    assert_eq!(
        round.retry_hinted(&other.to_string(), &not_ready(10_000), t, u64::MAX),
        Some(Duration::from_millis(500) - Duration::from_nanos(1))
    );
}

/// Q9-6: nodes that a leader change sends to the same hinted leader, not ready yet, do not dial it
/// again at the same time: the waits differ with the random value, within their bounds.
#[test]
fn the_waits_before_a_hinted_leader_is_dialed_again_differ_from_node_to_node() {
    let list = [a("192.0.2.1:7443")];
    let hint = a("198.51.100.9:7443");
    let now = Instant::now();
    let first_wait = |random: u64| {
        let mut r = Round::new("n1", None, None, &list, None);
        r.next();
        assert!(r.follow(hint));
        r.next();
        r.retry_hinted(&hint.to_string(), &not_ready(10_000), now, random)
            .unwrap()
    };
    let s = Duration::from_millis;
    let (low, high) = (first_wait(0), first_wait(u64::MAX));
    assert_ne!(low, high);
    for w in [low, high] {
        assert!(w >= s(250) && w < s(500), "{w:?}");
    }
    // The system's values: 20 nodes do not all draw the same wait.
    let drawn: std::collections::BTreeSet<Duration> = (0..20)
        .map(|_| first_wait(crate::backoff::spread_seed()))
        .collect();
    assert!(drawn.len() > 1, "{drawn:?}");
    assert!(
        drawn.iter().all(|w| *w >= s(250) && *w < s(500)),
        "{drawn:?}"
    );
}

/// A round after a candidate gave no session ([`Round::after_session`], the agent's and the load
/// tool's): a refusal's hint is followed and dialed next; a hinted leader not ready yet is dialed
/// again after a wait; a refusal without an address, another answer, or none at all (a connection
/// that failed) moves on to the next candidate.
#[test]
fn after_a_session_the_round_follows_retries_or_moves_on() {
    let list = [a("192.0.2.1:7443"), a("192.0.2.2:7443")];
    let mut round = Round::new("n1", None, None, &list, None);
    let first = round.next().unwrap();
    let now = Instant::now();
    let hint = a("198.51.100.9:7443");
    let after = round.after_session(
        &first,
        Some(&refused(Some("ctl-9"), Some(&hint.to_string()))),
        false,
        now,
        u64::MAX,
    );
    let AfterSession::Refused { refusal, followed } = after else {
        panic!("{after:?}")
    };
    assert!(followed);
    assert_eq!(refusal.address, Some(hint));
    assert_eq!(round.next(), Some(hint.to_string()), "the hint next");
    assert_eq!(
        round.after_session(
            &hint.to_string(),
            Some(&not_ready(10_000)),
            false,
            now,
            u64::MAX
        ),
        AfterSession::Again(Duration::from_millis(500) - Duration::from_nanos(1))
    );
    assert_eq!(round.next(), Some(hint.to_string()), "the hint again");
    // No answer: the next candidate.
    assert_eq!(
        round.after_session(&hint.to_string(), None, false, now, 0),
        AfterSession::Next
    );
    let second = round.next().unwrap();
    assert_ne!(second, first);
    // A refusal that names no address: nothing followed.
    assert_eq!(
        round.after_session(&second, Some(&refused(None, None)), false, now, 0),
        AfterSession::Refused {
            refusal: Refusal {
                leader: None,
                address: None
            },
            followed: false
        }
    );
    assert_eq!(
        round.after_session(&second, Some(&tonic::Status::internal("x")), false, now, 0),
        AfterSession::Next
    );
    assert_eq!(round.next(), None);
}
