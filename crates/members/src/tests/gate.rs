//! Role removal, RR-3: the member gate (`admit::gate`, `create`), the removal pass's rule
//! (`removal::clears`), what the API shows of a removal (`removal::shown`), pins, and the marks a
//! restore writes.

use torngat_api::node::{
    ClearedMembership, ClearingMembership, HeldMembership, MembershipReport, RemovalState, Role,
};

use super::*;
use crate::admit::{self, Grant, Refusal};
use crate::cleared::{self, How, Mark};
use crate::removal;

const UID: &str = "00112233445566778899aabbccddeeff";
const OTHER_UID: &str = "ffeeddccbbaa99887766554433221100";

fn row(k: Key, value: Vec<u8>) -> (Key, Versioned) {
    (k, Versioned { revision: 4, value })
}

fn record(node: &str, kind: MemberKind, state: MemberState) -> Record {
    Record {
        node: name(node),
        kind,
        state,
        address: Some("10.0.0.2:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
        since: at(100),
        keys_sent: None,
    }
}

/// Members with a controller (1) and node n2's records: 2 removed, 3 removed, and the marks
/// given (`Some(None)`: a mark that cannot be read).
fn members_of(marks: &[(NodeId, Option<How>)]) -> Members {
    let mut rows = vec![
        row(next_id_key().unwrap(), encode_next_id(4).unwrap()),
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
            encode(&record("n2", MemberKind::Controller, MemberState::Removed)).unwrap(),
        ),
    ];
    for (id, how) in marks {
        let value = match how {
            Some(h) => cleared::encode_mark(&Mark::new(*h, at(200))).unwrap(),
            None => b"not a mark".to_vec(),
        };
        rows.push(row(cleared::mark_key(*id).unwrap(), value));
    }
    Members::from_rows(rows)
}

/// Node `n` (active, the role `standby-controller`, a peer address) reporting `membership`.
fn node(n: &str, membership: Option<MembershipReport>) -> torngat_api::node::Node {
    let mut node: torngat_api::node::Node = serde_json::from_value(serde_json::json!({
        "metadata": {"name": n, "scope": {"kind": "platform"}},
        "spec": {"roles": ["standby-controller"], "peer_address": "10.0.0.2:7445"},
        "status": {"phase": "active"}
    }))
    .unwrap();
    node.status.membership = membership;
    node
}

fn held(id: NodeId) -> MembershipReport {
    MembershipReport {
        held: Some(HeldMembership {
            cluster_uid: UID.into(),
            id,
            kind: "non_voting".into(),
        }),
        ..Default::default()
    }
}

fn cleared_at(uid: &str, id: NodeId) -> MembershipReport {
    MembershipReport {
        cleared: Some(ClearedMembership {
            cluster_uid: uid.into(),
            id,
        }),
        ..Default::default()
    }
}

fn clearing(id: NodeId) -> MembershipReport {
    MembershipReport {
        clearing: Some(ClearingMembership {
            cluster_uid: UID.into(),
            id,
            reason: "no_evidence".into(),
        }),
        ..Default::default()
    }
}

/// A report of a later release: a part this release does not know, beside `known`'s parts, read
/// back from its stored form (owner's decision Q66 a).
fn flagged(known: MembershipReport) -> MembershipReport {
    let mut v = serde_json::to_value(&known).unwrap();
    v["retired"] = serde_json::json!({"id": 9});
    let r: MembershipReport = serde_json::from_value(v).unwrap();
    assert!(r.has_unknown_parts());
    r
}

fn refusal(r: Result<(), Refusal>) -> String {
    match r {
        Err(Refusal::Precondition(m)) => m,
        other => panic!("not refused as a precondition: {other:?}"),
    }
}

/// The member gate (role removal, spec section 4.6): a node becomes a new member only once every
/// removed record of it has its cleared mark, and it reports holding nothing and clearing nothing,
/// with no part this release does not know. A report alone never stands for a mark: a node that
/// reports a removed record cleared, or holding nothing, is still refused while the mark is not
/// written (owner's decision Q66 a). A mark or a record that cannot be read refuses.
#[test]
fn the_member_gate_needs_every_removal_cleared_and_a_node_that_holds_nothing() {
    let nothing = Some(MembershipReport::default());
    let both = [(2, Some(How::Reported)), (3, Some(How::NeverJoined))];
    // Passes: both marked, the node holds nothing, or reports an earlier membership cleared.
    for report in [nothing.clone(), Some(cleared_at(UID, 3))] {
        assert!(admit::gate(&node("n2", report), &members_of(&both)).is_ok());
    }
    // Another node's removals are not this node's.
    assert!(admit::gate(&node("n7", nothing.clone()), &members_of(&[])).is_ok());

    // Half (a): a removed record without its mark, whatever the node reports, a report of it
    // cleared included (only the leader's mark ends the wait).
    for report in [
        nothing.clone(),
        Some(cleared_at(UID, 3)),
        Some(cleared_at(UID, 9)),
    ] {
        let m = refusal(admit::gate(
            &node("n2", report),
            &members_of(&[(2, Some(How::Reported))]),
        ));
        assert!(m.contains("was member 3 of the store"), "{m}");
        assert!(m.contains("`torngatd member reset`"), "{m}");
    }
    let m = refusal(admit::gate(
        &node("n2", nothing.clone()),
        &members_of(&[(2, Some(How::Reported))]),
    ));
    assert!(m.contains("(what it reports of it: nothing)"), "{m}");
    // A mark that cannot be read decides nothing.
    let m = refusal(admit::gate(
        &node("n2", nothing.clone()),
        &members_of(&[(2, Some(How::Reported)), (3, None)]),
    ));
    assert!(
        m.contains("platform/raft/cleared/3") && m.contains("nothing is decided"),
        "{m}"
    );
    // A record that cannot be read could be this node's.
    let mut rows = vec![row(record_key(5).unwrap(), b"{}".to_vec())];
    rows.extend([row(next_id_key().unwrap(), encode_next_id(6).unwrap())]);
    let m = refusal(admit::gate(
        &node("n2", nothing.clone()),
        &Members::from_rows(rows),
    ));
    assert!(m.contains("member record 5 cannot be read"), "{m}");

    // Half (b): no report, holding, clearing, or a part this release does not know (whatever its
    // known parts say).
    for (report, said) in [
        (None, "does not report its membership"),
        (Some(held(7)), "reports that it holds member 7"),
        (Some(clearing(3)), "is still clearing member 3"),
        (
            Some(flagged(MembershipReport::default())),
            "a part this release does not know",
        ),
        (
            Some(flagged(cleared_at(UID, 3))),
            "a part this release does not know",
        ),
    ] {
        let m = refusal(admit::gate(&node("n2", report), &members_of(&both)));
        assert!(m.contains(said), "{m}");
    }
}

/// Members with node n2's records 2 and 3 removed, each with the mark given (how, at what time).
fn members_marked(marks: &[(NodeId, How, i64)]) -> Members {
    let mut rows = vec![
        row(next_id_key().unwrap(), encode_next_id(4).unwrap()),
        row(
            record_key(2).unwrap(),
            encode(&record("n2", MemberKind::NonVoting, MemberState::Removed)).unwrap(),
        ),
        row(
            record_key(3).unwrap(),
            encode(&record("n2", MemberKind::Controller, MemberState::Removed)).unwrap(),
        ),
    ];
    for (id, how, t) in marks {
        let value = cleared::encode_mark(&Mark::new(*how, at(*t))).unwrap();
        rows.push(row(cleared::mark_key(*id).unwrap(), value));
    }
    Members::from_rows(rows)
}

/// The gate's half (b) after an administrator ended a wait (#240, owner's decisions Q116 b,
/// Q118 b): once a removed record of the node was `forced` or `forgotten`, a report that holds
/// nothing is believed only if the controller stored it after that mark (`membership_time`); one
/// stored at the mark's time, before it, or without a time is refused, naming the latest such
/// mark. `reported`, `never_joined` and `restore` marks ask for no later report (a restore drops
/// the backup's reports instead).
#[test]
fn after_a_force_or_a_forget_only_a_later_report_is_believed() {
    let stamped = |t: Option<i64>| {
        let mut n = node("n2", Some(MembershipReport::default()));
        n.status.membership_time = t.map(at);
        n
    };
    for how in [How::Forced, How::Forgotten] {
        let members = members_marked(&[(2, how, 200), (3, How::Reported, 300)]);
        for t in [None, Some(100), Some(200)] {
            let m = refusal(admit::gate(&stamped(t), &members));
            assert!(
                m.contains("not after the wait for member 2 was ended")
                    && m.contains(how.token())
                    && m.contains("systemctl restart torngatd"),
                "{m}"
            );
            if t.is_none() {
                assert!(m.contains("without a time"), "{m}");
            }
        }
        assert!(admit::gate(&stamped(Some(201)), &members).is_ok());
    }
    // The latest administrator's mark of the node is the one a report must follow.
    let members = members_marked(&[(2, How::Forced, 200), (3, How::Forgotten, 300)]);
    let m = refusal(admit::gate(&stamped(Some(250)), &members));
    assert!(m.contains("member 3"), "{m}");
    assert!(admit::gate(&stamped(Some(301)), &members).is_ok());
    // Marks no administrator wrote ask for no later report.
    for how in [How::Reported, How::NeverJoined, How::Restore] {
        let members = members_marked(&[(2, how, 200), (3, How::Reported, 200)]);
        assert!(admit::gate(&stamped(None), &members).is_ok(), "{how:?}");
        assert!(
            admit::gate(&stamped(Some(100)), &members).is_ok(),
            "{how:?}"
        );
    }
    // Another node's forced record asks nothing of n2.
    let rows = vec![
        row(next_id_key().unwrap(), encode_next_id(6).unwrap()),
        row(
            record_key(5).unwrap(),
            encode(&record("n5", MemberKind::NonVoting, MemberState::Removed)).unwrap(),
        ),
        row(
            cleared::mark_key(5).unwrap(),
            cleared::encode_mark(&Mark::new(How::Forced, at(200))).unwrap(),
        ),
    ];
    assert!(admit::gate(&stamped(None), &Members::from_rows(rows)).is_ok());
    // The refusal of a node without a report names a restore too (Q120 b).
    let m = refusal(admit::gate(&node("n7", None), &members_of(&[])));
    assert!(
        m.contains("no report since a restore")
            && m.contains("update it, repair its node.json, or, after a restore, let it connect"),
        "{m}"
    );
}

/// A `never_joined` mark asks for no later report (owner's decision Q118 b): the removal pass
/// writes it from the node's stored report that holds nothing, so that report is always older
/// than the mark, and the same report lets the node be a member again.
#[test]
fn a_never_joined_mark_asks_for_no_later_report() {
    let members = members_marked(&[(2, How::NeverJoined, 200), (3, How::NeverJoined, 300)]);
    let mut n = node("n2", Some(MembershipReport::default()));
    n.status.membership_time = Some(at(150));
    assert!(admit::gate(&n, &members).is_ok());
}

/// The gate is part of the grant's checks for a new member only (`Grant::NewMember`): a standby
/// made a controller under its id and a renewal's pre-check (`Grant::SameMember`) are not gated.
/// It comes after every other check, so a node that fails one is told that one first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gate_is_applied_to_a_new_member_only() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let gone = create(&s, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&s, gone, &[from], to, at(2)).await.unwrap();
    }
    let ident = serde_json::json!({
        "spki_sha256": "cd".repeat(32),
        "key_storage": "file",
        "issue_time": "2027-01-01T00:00:00Z",
        "not_after": "2028-01-01T00:00:00Z",
    });
    s.put(
        Key::new("platform", ["nodeidentities", "n2"]).unwrap(),
        serde_json::to_vec(&ident).unwrap(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    // File keys accepted, as for a standby enrolled with one.
    let (space, path) = torngat_pki::TPM_POLICY_KEY;
    s.put(
        Key::new(space, path).unwrap(),
        br#"{"required":false}"#.to_vec(),
        Precondition::None,
    )
    .await
    .unwrap();
    let n = node("n2", Some(MembershipReport::default()));
    let m = read(&s).await.unwrap();
    let same = admit::admissible(&s, &n, &m, Grant::SameMember).await;
    assert!(same.is_ok(), "{same:?}");
    match admit::admissible(&s, &n, &m, Grant::NewMember).await {
        Err(Refusal::Precondition(why)) => {
            assert!(why.contains(&format!("was member {gone}")), "{why}")
        }
        other => panic!("{other:?}"),
    }
    // Another check fails first: that one is said.
    let mut inactive = n.clone();
    inactive.status.phase = torngat_api::node::NodePhase::Joining;
    match admit::admissible(&s, &inactive, &m, Grant::NewMember).await {
        Err(Refusal::Precondition(why)) => assert!(why.contains("is not active"), "{why}"),
        other => panic!("{other:?}"),
    }
    cleared::mark(&s, gone, &Mark::new(How::Reported, at(3)))
        .await
        .unwrap();
    let m = read(&s).await.unwrap();
    assert!(
        admit::admissible(&s, &n, &m, Grant::NewMember)
            .await
            .is_ok()
    );
    s.shutdown().await.unwrap();
}

/// #144 S2-3c: a renewal that the grant's checks refuse with a member error (here a store without
/// the id counter) says "cannot be renewed" before it, as the API's renewal said before
/// `admit::renewable` took its checks: one message for every refusal of the grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_refused_by_a_member_error_says_it_cannot_be_renewed() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let n = node("n2", Some(MembershipReport::default()));
    match admit::renewable(&s, &n, &Members::default()).await {
        Err(Refusal::Precondition(why)) => assert_eq!(
            why,
            format!(
                "node n2 cannot be renewed: it could not be made a member again: {}",
                MemberError::NoCounter
            )
        ),
        other => panic!("{other:?}"),
    }
    s.shutdown().await.unwrap();
}

/// `create` checks the gate's first half again in the one view it creates from: a node with a
/// removed record that has no mark is refused (`NotCleared`), one whose mark cannot be read too
/// (`BadForm`), and nothing is written; once the mark is there, the record is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_refuses_a_node_whose_removal_is_not_cleared() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let gone = create(&s, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&s, gone, &[from], to, at(2)).await.unwrap();
    }
    let before = read(&s).await.unwrap().counter().unwrap();
    assert!(matches!(
        create(&s, &new("n2"), at(3)).await,
        Err(MemberError::NotCleared { node, id }) if node == name("n2") && id == gone
    ));
    s.put(
        cleared::mark_key(gone).unwrap(),
        b"not a mark".to_vec(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    assert!(matches!(
        create(&s, &new("n2"), at(3)).await,
        Err(MemberError::BadForm { .. })
    ));
    assert_eq!(read(&s).await.unwrap().counter().unwrap(), before);
    // Another node is not held back by n2's removal.
    assert!(create(&s, &new("n3"), at(3)).await.is_ok());
    s.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let gone = create(&s, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&s, gone, &[from], to, at(2)).await.unwrap();
    }
    cleared::mark(&s, gone, &Mark::new(How::Reported, at(3)))
        .await
        .unwrap();
    assert!(create(&s, &new("n2"), at(4)).await.unwrap() > gone);
    s.shutdown().await.unwrap();
}

/// The removal pass's rule (spec rows 2 and 3, owner's decisions Q23 a and Q66 a): `reported` only
/// for a report of this cluster at the record's id or above, holding nothing and clearing nothing;
/// `never_joined` only for a record never pinned and a report there that holds and clears nothing;
/// nothing otherwise: another cluster, a lower id, held, clearing, no report, a report of a later
/// release whatever its known parts, a record not removed, an unknown cluster uid for `reported`.
#[test]
fn only_a_matching_report_clears_a_record() {
    use How::{NeverJoined, Reported};
    let removed = record("n2", MemberKind::NonVoting, MemberState::Removed);
    let removing = record("n2", MemberKind::NonVoting, MemberState::Removing);
    let nothing = MembershipReport::default();
    for (pinned, report, uid, r, want) in [
        (
            true,
            Some(cleared_at(UID, 4)),
            Some(UID),
            &removed,
            Some(Reported),
        ),
        (
            true,
            Some(cleared_at(UID, 9)),
            Some(UID),
            &removed,
            Some(Reported),
        ),
        (
            false,
            Some(cleared_at(UID, 4)),
            Some(UID),
            &removed,
            Some(Reported),
        ),
        (true, Some(cleared_at(UID, 3)), Some(UID), &removed, None),
        (
            true,
            Some(cleared_at(OTHER_UID, 4)),
            Some(UID),
            &removed,
            None,
        ),
        (true, Some(cleared_at(UID, 4)), None, &removed, None),
        (true, Some(held(5)), Some(UID), &removed, None),
        (true, Some(clearing(4)), Some(UID), &removed, None),
        (true, None, Some(UID), &removed, None),
        (true, Some(nothing.clone()), Some(UID), &removed, None),
        (
            true,
            Some(flagged(cleared_at(UID, 4))),
            Some(UID),
            &removed,
            None,
        ),
        (true, Some(cleared_at(UID, 4)), Some(UID), &removing, None),
        (
            false,
            Some(nothing.clone()),
            Some(UID),
            &removed,
            Some(NeverJoined),
        ),
        (
            false,
            Some(nothing.clone()),
            None,
            &removed,
            Some(NeverJoined),
        ),
        (
            false,
            Some(cleared_at(UID, 3)),
            Some(UID),
            &removed,
            Some(NeverJoined),
        ),
        (false, Some(held(5)), Some(UID), &removed, None),
        (false, Some(clearing(4)), Some(UID), &removed, None),
        (false, None, Some(UID), &removed, None),
        (
            false,
            Some(flagged(nothing.clone())),
            Some(UID),
            &removed,
            None,
        ),
        (false, Some(nothing.clone()), Some(UID), &removing, None),
    ] {
        assert_eq!(
            removal::clears(4, r, pinned, report.as_ref(), uid),
            want,
            "{pinned} {report:?} {uid:?} {:?}",
            r.state
        );
    }
}

/// Whether a peer key was ever pinned: a pin that cannot be read is an error, never "none" (so the
/// `never_joined` rule decides nothing on it).
#[test]
fn a_pin_that_cannot_be_read_decides_nothing() {
    let m = Members::from_rows([
        row(
            pin_key(1).unwrap(),
            peerkeys::encode_pin(&"cd".repeat(32)).unwrap(),
        ),
        row(pin_key(2).unwrap(), b"not a pin".to_vec()),
    ]);
    assert!(m.pinned(1).unwrap());
    assert!(m.pinned(2).is_err());
    assert!(!m.pinned(3).unwrap());
}

/// What the API shows of a member's removal: requested while its record is `removing` (no time
/// limit), in progress then failed once removed and past the limit, with what its machine may
/// still hold (more for a controller) and what its node reports; nothing once a mark ends it, nor
/// for a current record. A mark that cannot be read is shown as an error on the entry, the state
/// computed without it (owner's decision Q54 a).
#[test]
fn a_removal_is_shown_until_it_is_over() {
    let removing = record("n2", MemberKind::NonVoting, MemberState::Removing);
    let removed = record("n2", MemberKind::NonVoting, MemberState::Removed);
    let controller = record("n2", MemberKind::Controller, MemberState::Removed);
    let m = members_of(&[]);
    let early = at(100) + removal::MEMBER_LIMIT;
    let late = early + time::Duration::seconds(1);
    let report = held(9);
    let shown =
        |r: &Record, members: &Members, now| removal::shown(members, 2, r, Some(&report), now);
    let s = shown(&removing, &m, late).unwrap();
    assert_eq!(
        (s.role, s.state, s.since, s.limit, s.member),
        (
            Role::StandbyController,
            RemovalState::Requested,
            at(100),
            None,
            Some(2)
        )
    );
    assert_eq!((s.node_reports.as_deref(), s.error), (Some("held"), None));
    assert_eq!(s.may_hold, ["store", "member_keys"]);
    let s = shown(&removed, &m, early).unwrap();
    assert_eq!((s.state, s.limit), (RemovalState::InProgress, Some(early)));
    assert_eq!(
        shown(&removed, &m, late).unwrap().state,
        RemovalState::Failed
    );
    let s = shown(&controller, &m, early).unwrap();
    assert_eq!(s.role, Role::Controller);
    assert_eq!(
        s.may_hold,
        ["store", "member_keys", "ca_key", "platform_key"]
    );
    // Over: not shown.
    for how in [How::Reported, How::NeverJoined, How::Restore, How::Forced] {
        assert_eq!(shown(&removed, &members_of(&[(2, Some(how))]), late), None);
    }
    // A current record: no removal.
    let voter = record("n2", MemberKind::NonVoting, MemberState::Ready);
    assert_eq!(shown(&voter, &m, late), None);
    // A mark that cannot be read: the state as computed, and why it cannot be told for sure.
    let s = shown(&removed, &members_of(&[(2, None)]), late).unwrap();
    assert_eq!(s.state, RemovalState::Failed);
    let e = s.error.unwrap();
    assert!(
        e.contains("platform/raft/cleared/2") && e.contains("nothing is decided"),
        "{e}"
    );
}

/// A restore writes the cleared mark `restore` for every record of the backup that has none,
/// whatever its state once the ends are written (removed, or a controller's still `removing`); a
/// mark already there is kept byte for byte; the restored controller's new record gets none. A
/// backup holding a mark that cannot be read is refused before anything is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_marks_every_record_of_the_backup() {
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    let marked = create(&old, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&old, marked, &[from], to, at(2)).await.unwrap();
    }
    cleared::mark(&old, marked, &Mark::new(How::Reported, at(3)))
        .await
        .unwrap();
    let removed = create(&old, &new("n3"), at(3)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&old, removed, &[from], to, at(4)).await.unwrap();
    }
    let leaving = create(
        &old,
        &NewMember {
            kind: MemberKind::Controller,
            ..new("n4")
        },
        at(4),
    )
    .await
    .unwrap();
    set_state(
        &old,
        leaving,
        &[MemberState::Adding],
        MemberState::Removing,
        at(5),
    )
    .await
    .unwrap();
    let standby = create(&old, &new("n5"), at(5)).await.unwrap();
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    let restored = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        None,
        &BTreeSet::new(),
        at(10),
    )
    .await
    .unwrap();
    let m = read(&s).await.unwrap();
    for id in [FIRST_ID, removed, leaving, standby] {
        let mark = m.cleared(id).unwrap().unwrap();
        assert_eq!(
            (mark.how, mark.time, mark.by.clone()),
            (How::Restore, at(10), None),
            "{id}"
        );
    }
    let key = cleared::mark_key(marked).unwrap();
    assert_eq!(
        raft_values(&s).await[key.as_str()],
        backup[key.as_str()],
        "kept byte for byte"
    );
    assert_eq!(m.cleared(restored.id).unwrap(), None);
    // The controller being removed is left `removing` (the reconciler ends it), marked all the
    // same.
    let r = m.records().find(|(id, _)| *id == leaving).unwrap().1;
    assert_eq!(r.state, MemberState::Removing);
    s.shutdown().await.unwrap();

    // A backup with a mark that cannot be read: refused, nothing written.
    let mut bad = backup.clone();
    bad.insert(
        cleared::mark_key(removed).unwrap().as_str().to_owned(),
        b"not a mark".to_vec(),
    );
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &bad).await;
    let refused = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        None,
        &BTreeSet::new(),
        at(10),
    )
    .await;
    assert!(
        matches!(refused, Err(MemberError::BadForm { .. })),
        "{refused:?}"
    );
    assert_eq!(raft_values(&s).await, bad);
    s.shutdown().await.unwrap();
}

/// A recovery writes no cleared mark (owner's decision Q22 a): its ended records clear by their
/// node's report, as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_writes_no_cleared_mark() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let standby = create(&s, &new("n2"), at(1)).await.unwrap();
    let gone = create(&s, &new("n3"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&s, gone, &[from], to, at(2)).await.unwrap();
    }
    recovery::recover(&s, FIRST_ID, &BTreeSet::new(), at(5))
        .await
        .unwrap();
    let m = read(&s).await.unwrap();
    assert!(m.current(&name("n2")).unwrap().is_none(), "ended");
    for id in [standby, gone] {
        assert_eq!(m.cleared(id).unwrap(), None, "{id}");
    }
    let marks = raft_values(&s)
        .await
        .into_keys()
        .filter(|k| k.starts_with("platform/raft/cleared/"))
        .count();
    assert_eq!(marks, 0);
    s.shutdown().await.unwrap();
}
