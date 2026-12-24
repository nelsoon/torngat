//! Role removal, RR-4: an administrator's force and forget of a member role's removal
//! (`cleared::end_wait`), and what the API shows of a removal that ended (`removal::ended`).

use torngat_api::node::{ClearedMembership, HeldMembership, MembershipReport, RemovalState, Role};

use super::*;
use crate::cleared::{self, How, Mark};
use crate::removal;

const UID: &str = "00112233445566778899aabbccddeeff";

/// The fingerprint of an administrator's key, as the API writes it (#141).
fn admin(byte: &str) -> crate::Author {
    torngat_pki::admin::AdminFingerprint::parse(&format!("torngatk1-sha256:{}", byte.repeat(32)))
        .unwrap()
        .into()
}

/// A new member record of `node` of `kind`, moved on to `to` (`removing`, or `removed`).
async fn ended_as(s: &Store, node: &str, kind: MemberKind, to: MemberState) -> NodeId {
    let id = create(s, &NewMember { kind, ..new(node) }, at(1))
        .await
        .unwrap();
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

/// The stored value of member `id`'s mark, if any.
async fn mark_value(s: &Store, id: NodeId) -> Option<Vec<u8>> {
    s.get(&cleared::mark_key(id).unwrap())
        .await
        .unwrap()
        .map(|v| v.value)
}

/// Force and forget write the member's cleared mark, `forced` or `forgotten`, with the
/// administrator's key and the time given, and answer with the record and that mark; the mark is
/// read back as written. The gate's first half then holds for that node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_and_forget_write_their_mark_with_the_administrator() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let standby = ended_as(&s, "n2", MemberKind::NonVoting, MemberState::Removed).await;
    let controller = ended_as(&s, "n3", MemberKind::Controller, MemberState::Removed).await;
    let (record, m) = cleared::end_wait(
        &s,
        &name("n2"),
        standby,
        How::Forced,
        Some(MemberKind::NonVoting),
        Some(admin("ab")),
        at(50),
    )
    .await
    .unwrap();
    assert_eq!(
        m,
        Mark {
            how: How::Forced,
            time: at(50),
            by: Some(admin("ab")),
        }
    );
    assert_eq!(
        (record.node.as_str(), record.state),
        ("n2", MemberState::Removed)
    );
    let (_, m3) = cleared::end_wait(
        &s,
        &name("n3"),
        controller,
        How::Forgotten,
        None,
        Some(admin("cd")),
        at(51),
    )
    .await
    .unwrap();
    assert_eq!((m3.how, m3.by.clone()), (How::Forgotten, Some(admin("cd"))));
    let members = read(&s).await.unwrap();
    assert_eq!(members.cleared(standby).unwrap(), Some(&m));
    assert_eq!(members.cleared(controller).unwrap(), Some(&m3));
    assert!(members.uncleared(&name("n2")).unwrap().is_empty());
    assert!(members.uncleared(&name("n3")).unwrap().is_empty());
    // A controller's removal is forced as a controller's.
    let other = ended_as(&s, "n4", MemberKind::Controller, MemberState::Removed).await;
    let (_, m4) = cleared::end_wait(
        &s,
        &name("n4"),
        other,
        How::Forced,
        Some(MemberKind::Controller),
        None,
        at(52),
    )
    .await
    .unwrap();
    assert_eq!((m4.how, m4.by), (How::Forced, None));
    s.shutdown().await.unwrap();
}

/// A node record (only what `cleared::report_time` reads) whose report holding nothing was stored
/// at `t`.
fn reported_at(t: OffsetDateTime) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "status": {"membership": {}, "membership_time": cleared::rfc3339(t)}
    }))
    .unwrap()
}

/// An administrator's mark is never before the node's stored report (owner's decision Q119 c, a
/// guard behind #380): a leader whose clock is behind the time the node's report was stored dates
/// the mark just after that report, so that report is never believed as later than the mark by
/// the gate; otherwise the mark keeps the time given, also without a node record (a forget of a
/// deleted node) and for a record whose time cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_s_mark_is_never_before_the_node_s_report() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let node_key = |n: &str| Key::new("platform", ["nodes", n]).unwrap();
    let mut ended = Vec::new();
    for (n, value) in [
        ("n2", Some(reported_at(at(100)))),
        ("n3", Some(reported_at(at(40)))),
        ("n4", None),
        (
            "n5",
            Some(br#"{"status":{"membership_time":"yesterday"}}"#.to_vec()),
        ),
    ] {
        let id = ended_as(&s, n, MemberKind::NonVoting, MemberState::Removed).await;
        if let Some(v) = value {
            s.put(node_key(n), v, Precondition::Absent).await.unwrap();
        }
        let how = if n == "n4" {
            How::Forgotten
        } else {
            How::Forced
        };
        let kind = (how == How::Forced).then_some(MemberKind::NonVoting);
        let (_, m) = cleared::end_wait(&s, &name(n), id, how, kind, None, at(50))
            .await
            .unwrap();
        ended.push((n, m.time));
    }
    let just_after = at(100) + time::Duration::MICROSECOND;
    assert_eq!(
        ended,
        [
            ("n2", just_after),
            ("n3", at(50)),
            ("n4", at(50)),
            ("n5", at(50))
        ]
    );
    // n2's report, stored before the mark, is not believed; one stored after it is.
    let members = read(&s).await.unwrap();
    let mut n2: torngat_api::node::Node = serde_json::from_value(serde_json::json!({
        "metadata": {"name": "n2", "scope": {"kind": "platform"}},
        "spec": {"roles": ["standby-controller"]},
        "status": {"phase": "active", "membership": {}}
    }))
    .unwrap();
    n2.status.membership_time = Some(at(100));
    assert!(crate::admit::gate(&n2, &members).is_err());
    n2.status.membership_time = Some(just_after + time::Duration::MICROSECOND);
    assert!(crate::admit::gate(&n2, &members).is_ok());
    // The rule alone.
    assert_eq!(cleared::after_report(at(50), None), at(50));
    assert_eq!(cleared::after_report(at(50), Some(at(49))), at(50));
    assert_eq!(
        cleared::after_report(at(50), Some(at(50))),
        at(50) + time::Duration::MICROSECOND
    );
    s.shutdown().await.unwrap();
}

/// Force and forget are refused, writing nothing, while the node's last report is stamped more
/// than 5 minutes ahead of the controller's clock (owner's decision Q127 b): a mark dated after it
/// would be in the future. The error names both times and the fix. At the limit, the wait ends
/// with the mark just after the report.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_and_forget_refuse_a_report_stamped_far_ahead() {
    assert_eq!(cleared::REPORT_AHEAD_LIMIT, time::Duration::minutes(5));
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let now = at(1000);
    let far = now + cleared::REPORT_AHEAD_LIMIT + time::Duration::SECOND;
    let id = ended_as(&s, "n2", MemberKind::NonVoting, MemberState::Removed).await;
    let key = Key::new("platform", ["nodes", "n2"]).unwrap();
    s.put(key.clone(), reported_at(far), Precondition::Absent)
        .await
        .unwrap();
    for (how, kind) in [
        (How::Forced, Some(MemberKind::NonVoting)),
        (How::Forgotten, None),
    ] {
        match cleared::end_wait(&s, &name("n2"), id, how, kind, None, now).await {
            Err(e @ MemberError::ReportAhead { .. }) => {
                let m = e.to_string();
                assert!(
                    m.contains("more than 5 minutes ahead of this controller's clock")
                        && m.contains(&cleared::rfc3339(far))
                        && m.contains("Correct the clock"),
                    "{m}"
                );
            }
            other => panic!("not refused as ahead: {other:?}"),
        }
        assert_eq!(mark_value(&s, id).await, None, "nothing written");
    }
    // At the limit: ended, the mark just after the report.
    let limit = now + cleared::REPORT_AHEAD_LIMIT;
    let cur = s.get(&key).await.unwrap().unwrap();
    s.put(
        key,
        reported_at(limit),
        Precondition::Revision(cur.revision),
    )
    .await
    .unwrap();
    let (_, m) = cleared::end_wait(&s, &name("n2"), id, How::Forgotten, None, None, now)
        .await
        .unwrap();
    assert_eq!(m.time, limit + time::Duration::MICROSECOND);
    s.shutdown().await.unwrap();
}

/// `drop_report_time` (owner's decision Q140 c): a node whose report a leader with a clock far
/// ahead stamped, and that cannot report again (it is off), is let go by an administrator who
/// asks for its report time to be cleared, by force or by forget. Without it the refusal stays;
/// with it the time is cleared, the mark written at `now`, and the member gate refuses the node
/// until a report is stored after the mark, then admits it. The rest of the node record is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_report_time_ends_the_wait_and_the_gate_waits_for_a_report() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let now = at(1000);
    let far = now + time::Duration::days(365);
    for (n, how, kind) in [
        ("n3", How::Forgotten, None),
        ("n4", How::Forced, Some(MemberKind::NonVoting)),
    ] {
        let id = ended_as(&s, n, MemberKind::NonVoting, MemberState::Removed).await;
        let key = Key::new("platform", ["nodes", n]).unwrap();
        let record = serde_json::json!({
            "metadata": {"name": n, "scope": {"kind": "platform"}},
            "spec": {"roles": ["standby-controller"], "peer_address": "10.0.0.2:7445"},
            "status": {"phase": "active", "membership": {}, "membership_time": cleared::rfc3339(far)}
        });
        s.put(
            key.clone(),
            serde_json::to_vec(&record).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
        let ending = |drop_report_time| cleared::Ending {
            how,
            kind,
            by: Some(admin("ab")),
            now,
            drop_report_time,
        };
        let r = cleared::end_wait_as(&s, &name(n), id, ending(false), &[]).await;
        assert!(
            matches!(r, Err(MemberError::ReportAhead { .. })),
            "{n}: {r:?}"
        );
        assert_eq!(mark_value(&s, id).await, None, "{n}: nothing written");
        assert_eq!(cleared::report_time(&s, &name(n)).await.unwrap(), Some(far));
        // With the flag: the time cleared, the mark at `now`.
        let (_, m) = cleared::end_wait_as(&s, &name(n), id, ending(true), &[])
            .await
            .unwrap();
        assert_eq!((m.how, m.time, m.by), (how, now, Some(admin("ab"))));
        assert_eq!(cleared::report_time(&s, &name(n)).await.unwrap(), None);
        let stored = s.get(&key).await.unwrap().unwrap();
        let mut node: torngat_api::node::Node = serde_json::from_slice(&stored.value).unwrap();
        assert_eq!(node.status.membership, Some(MembershipReport::default()));
        assert_eq!(node.metadata.update_time, Some(now));
        // The gate refuses it until a report is stored after the mark, then admits it.
        let members = read(&s).await.unwrap();
        let refused = crate::admit::gate(&node, &members).unwrap_err().to_string();
        assert!(refused.contains("without a time"), "{n}: {refused}");
        node.status.membership_time = Some(now + time::Duration::SECOND);
        assert!(crate::admit::gate(&node, &members).is_ok(), "{n}");
    }
    s.shutdown().await.unwrap();
}

/// `drop_report_time` clears only a report time stamped more than 5 minutes ahead (Q140 c): with a
/// time behind `now`, or ahead but within the limit, the flag changes nothing. The node record is
/// kept byte for byte, and the mark is dated as without the flag ([`cleared::after_report`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_the_report_time_keeps_a_time_not_far_ahead() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let now = at(1000);
    let limit = now + cleared::REPORT_AHEAD_LIMIT;
    for (n, reported, time) in [
        ("n5", at(990), now),
        ("n6", limit, limit + time::Duration::MICROSECOND),
    ] {
        let id = ended_as(&s, n, MemberKind::NonVoting, MemberState::Removed).await;
        let key = Key::new("platform", ["nodes", n]).unwrap();
        s.put(key.clone(), reported_at(reported), Precondition::Absent)
            .await
            .unwrap();
        let before = s.get(&key).await.unwrap().unwrap();
        let ending = cleared::Ending {
            how: How::Forgotten,
            kind: None,
            by: None,
            now,
            drop_report_time: true,
        };
        let (_, m) = cleared::end_wait_as(&s, &name(n), id, ending, &[])
            .await
            .unwrap();
        assert_eq!(m.time, time, "{n}");
        let after = s.get(&key).await.unwrap().unwrap();
        assert_eq!(
            (after.revision, after.value),
            (before.revision, before.value),
            "{n}: the node record is kept"
        );
        assert_eq!(
            cleared::report_time(&s, &name(n)).await.unwrap(),
            Some(reported)
        );
    }
    s.shutdown().await.unwrap();
}

/// Force and forget are refused, writing nothing, for what does not wait for that node: an id
/// without a record, another node's record, a force of another role, a node that holds a current
/// record (owner's decision Q82 a), a record still `removing`, a wait already ended (whoever ended
/// it: the stored mark is named and kept byte for byte), a mark that cannot be read, a record of
/// the store that cannot be read (it could be the node's), and a mark no administrator writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_and_forget_refuse_what_does_not_wait() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let removed = ended_as(&s, "n2", MemberKind::NonVoting, MemberState::Removed).await;
    let removing = ended_as(&s, "n3", MemberKind::NonVoting, MemberState::Removing).await;
    // A removed record beside a current one of the same node (a renewal before RR-3: written
    // past the gate, as such a renewal left them).
    let old = ended_as(&s, "n5", MemberKind::NonVoting, MemberState::Removed).await;
    let (next, _) = read(&s).await.unwrap().counter().unwrap();
    let live = Record {
        node: name("n5"),
        kind: MemberKind::NonVoting,
        state: MemberState::Ready,
        address: Some("10.0.0.5:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
        since: at(4),
        keys_sent: None,
    };
    s.put(
        record_key(next).unwrap(),
        encode(&live).unwrap(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    let unused = next + 10;
    let force = |node: &'static str, id, kind| {
        let s = s.clone();
        async move {
            cleared::end_wait(
                &s,
                &name(node),
                id,
                How::Forced,
                kind,
                Some(admin("ab")),
                at(9),
            )
            .await
        }
    };
    let forget = |node: &'static str, id| {
        let s = s.clone();
        async move { cleared::end_wait(&s, &name(node), id, How::Forgotten, None, None, at(9)).await }
    };
    let standby = Some(MemberKind::NonVoting);
    let r = force("n2", unused, standby).await;
    assert!(
        matches!(r, Err(MemberError::NoRecord(i)) if i == unused),
        "{r:?}"
    );
    let r = forget("n2", unused).await;
    assert!(matches!(r, Err(MemberError::NoRecord(_))), "{r:?}");
    let r = forget("n4", removed).await;
    assert!(
        matches!(&r, Err(MemberError::OtherNode { node, id }) if node.as_str() == "n4" && *id == removed),
        "{r:?}"
    );
    let r = force("n2", removed, Some(MemberKind::Controller)).await;
    assert!(
        matches!(
            r,
            Err(MemberError::OtherRole {
                kind: MemberKind::NonVoting,
                role: Role::Controller,
                ..
            })
        ),
        "{r:?}"
    );
    for r in [force("n5", old, standby).await, forget("n5", old).await] {
        assert!(
            matches!(r, Err(MemberError::StillMember { id, .. }) if id == next),
            "{r:?}"
        );
    }
    for r in [
        force("n3", removing, standby).await,
        forget("n3", removing).await,
    ] {
        assert!(
            matches!(
                r,
                Err(MemberError::NotEnded {
                    state: MemberState::Removing,
                    ..
                })
            ),
            "{r:?}"
        );
    }
    for id in [unused, removed, removing, old] {
        assert_eq!(
            mark_value(&s, id).await,
            None,
            "member {id}: nothing written"
        );
    }
    // Not an administrator's act: refused before anything is read or written.
    for how in [How::Reported, How::NeverJoined, How::Restore] {
        let r = cleared::end_wait(&s, &name("n2"), removed, how, None, None, at(9)).await;
        assert!(
            matches!(r, Err(MemberError::BadForm { .. })),
            "{how:?} {r:?}"
        );
    }
    assert_eq!(mark_value(&s, removed).await, None);
    // Already ended, by the leader's pass: refused, the pass's mark named and kept.
    let pass = Mark::new(How::Reported, at(7));
    cleared::mark(&s, removed, &pass).await.unwrap();
    let kept = mark_value(&s, removed).await;
    for r in [
        force("n2", removed, standby).await,
        forget("n2", removed).await,
    ] {
        assert!(
            matches!(r, Err(MemberError::AlreadyEnded { how: How::Reported, time, .. }) if time == at(7)),
            "{r:?}"
        );
    }
    assert_eq!(mark_value(&s, removed).await, kept);
    // A restore's mark on a record it left `removing`: ended, not still being removed.
    cleared::mark(&s, removing, &Mark::new(How::Restore, at(8)))
        .await
        .unwrap();
    for r in [
        force("n3", removing, standby).await,
        forget("n3", removing).await,
    ] {
        assert!(
            matches!(r, Err(MemberError::AlreadyEnded { how: How::Restore, time, .. }) if time == at(8)),
            "{r:?}"
        );
    }
    // A mark that cannot be read: an error, and nothing written over it.
    let other = ended_as(&s, "n6", MemberKind::NonVoting, MemberState::Removed).await;
    s.put(
        cleared::mark_key(other).unwrap(),
        b"{}".to_vec(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    let r = forget("n6", other).await;
    assert!(matches!(r, Err(MemberError::BadForm { .. })), "{r:?}");
    assert_eq!(mark_value(&s, other).await, Some(b"{}".to_vec()));
    // A record of the store that cannot be read: nothing is decided for any node.
    let waits = ended_as(&s, "n7", MemberKind::NonVoting, MemberState::Removed).await;
    s.put(
        record_key(waits + 20).unwrap(),
        b"{}".to_vec(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    let r = forget("n7", waits).await;
    assert!(matches!(r, Err(MemberError::Format { .. })), "{r:?}");
    assert_eq!(mark_value(&s, waits).await, None);
    s.shutdown().await.unwrap();
}

/// A force and the leader's pass at once leave one mark: the force is answered with its own mark
/// only when it wrote it, and otherwise with the pass's, named as such (never a force that
/// another writer's mark stands for).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_force_and_the_pass_at_once_leave_one_mark() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    for round in 0..6 {
        let node = format!("n{round}");
        let id = ended_as(&s, &node, MemberKind::NonVoting, MemberState::Removed).await;
        let forcing = {
            let (s, node) = (s.clone(), name(&node));
            tokio::spawn(async move {
                cleared::end_wait(
                    &s,
                    &node,
                    id,
                    How::Forced,
                    Some(MemberKind::NonVoting),
                    Some(admin("ab")),
                    at(9),
                )
                .await
            })
        };
        let passing = {
            let s = s.clone();
            tokio::spawn(
                async move { cleared::mark(&s, id, &Mark::new(How::Reported, at(8))).await },
            )
        };
        let forced = forcing.await.unwrap();
        let (_, pass_wrote) = passing.await.unwrap().unwrap();
        let stored = read(&s)
            .await
            .unwrap()
            .cleared(id)
            .unwrap()
            .cloned()
            .unwrap();
        match forced {
            Ok((_, m)) => {
                assert_eq!(m, stored);
                assert_eq!(stored.how, How::Forced);
                assert!(!pass_wrote, "round {round}: two writers");
            }
            Err(MemberError::AlreadyEnded { how, .. }) => {
                assert_eq!((how, stored.how), (How::Reported, How::Reported));
                assert!(pass_wrote, "round {round}");
            }
            Err(e) => panic!("round {round}: {e}"),
        }
    }
    s.shutdown().await.unwrap();
}

/// What the API shows of a removal that ended (owner's decisions Q53 b, Q80 a): its node, how, by
/// whom, when; `forced` for an administrator's act, `done` for any other; what the machine may
/// still hold only for an administrator's act, until the node reports that membership cleared at
/// its id or above; the node's report absent where it is not read. Nothing for a current record.
#[test]
fn an_ended_removal_is_shown_with_how_by_whom_and_what_may_remain() {
    let record = |kind, state| Record {
        node: name("n2"),
        kind,
        state,
        address: None,
        spki_sha256: "ab".repeat(32),
        since: at(100),
        keys_sent: None,
    };
    let removed = record(MemberKind::Controller, MemberState::Removed);
    let forced = Mark {
        how: How::Forced,
        time: at(200),
        by: Some(admin("ab")),
    };
    let held = MembershipReport {
        held: Some(HeldMembership {
            cluster_uid: UID.into(),
            id: 9,
            kind: "non_voting".into(),
        }),
        ..Default::default()
    };
    let cleared_at = |id| MembershipReport {
        cleared: Some(ClearedMembership {
            cluster_uid: UID.into(),
            id,
        }),
        ..Default::default()
    };
    let e = removal::ended(4, &removed, &forced, Some(Some(&held))).unwrap();
    assert_eq!(
        (
            e.node.as_ref().map(Name::as_str),
            e.role,
            e.state,
            e.since,
            e.limit,
            e.member
        ),
        (
            Some("n2"),
            Role::Controller,
            RemovalState::Forced,
            at(100),
            None,
            Some(4)
        )
    );
    assert_eq!(
        (
            e.how.as_deref(),
            e.by,
            e.ended,
            e.node_reports.as_deref(),
            e.error
        ),
        (
            Some("forced"),
            Some(admin("ab").to_string()),
            Some(at(200)),
            Some("held"),
            None
        )
    );
    assert_eq!(
        e.may_hold,
        ["store", "member_keys", "ca_key", "platform_key"]
    );
    // Not read, no report, cleared below its id: it may still hold them.
    for report in [None, Some(None), Some(Some(&cleared_at(3)))] {
        let e = removal::ended(4, &removed, &forced, report).unwrap();
        assert_eq!(e.may_hold.len(), 4, "{report:?}");
    }
    assert_eq!(
        removal::ended(4, &removed, &forced, None)
            .unwrap()
            .node_reports,
        None
    );
    // Since reported cleared, at its id or above: nothing more is said to remain.
    for id in [4, 5] {
        let e = removal::ended(4, &removed, &forced, Some(Some(&cleared_at(id)))).unwrap();
        assert_eq!(
            (e.state, e.may_hold.len(), e.node_reports.as_deref()),
            (RemovalState::Forced, 0, Some("cleared"))
        );
    }
    // Forgotten: forced too, its own `how`; a standby may hold less.
    let standby = record(MemberKind::NonVoting, MemberState::Removed);
    let forgotten = Mark {
        how: How::Forgotten,
        ..forced.clone()
    };
    let e = removal::ended(4, &standby, &forgotten, Some(None)).unwrap();
    assert_eq!(
        (e.state, e.how.as_deref(), e.role, e.may_hold.clone()),
        (
            RemovalState::Forced,
            Some("forgotten"),
            Role::StandbyController,
            vec!["store".to_owned(), "member_keys".to_owned()]
        )
    );
    // The node's own word, a record that never joined, a restore (of a record still `removing`
    // too): done, nothing said to remain, no administrator.
    for (how, state, token) in [
        (How::Reported, MemberState::Removed, "reported"),
        (How::NeverJoined, MemberState::Removed, "never_joined"),
        (How::Restore, MemberState::Removing, "restore"),
    ] {
        let e = removal::ended(
            4,
            &record(MemberKind::Controller, state),
            &Mark::new(how, at(200)),
            Some(Some(&held)),
        )
        .unwrap();
        assert_eq!(
            (e.state, e.how.as_deref(), e.by, e.may_hold.len()),
            (RemovalState::Done, Some(token), None, 0),
            "{how:?}"
        );
    }
    // A current record was never being removed.
    let current = record(MemberKind::Controller, MemberState::Voter);
    assert_eq!(removal::ended(4, &current, &forced, None), None);
}

/// What the API shows of how a wait ended (`How::token`) is the mark's stored form, for every
/// way: the two are written in two places (the serde names, `torngat_api::node::HOW_*`).
#[test]
fn how_is_shown_as_it_is_stored() {
    // A way added stops this from compiling until it is named here (then add it to the list).
    let all = |h: How| match h {
        How::Reported | How::NeverJoined | How::Forgotten | How::Forced | How::Restore => h,
    };
    for h in [
        How::Reported,
        How::NeverJoined,
        How::Forgotten,
        How::Forced,
        How::Restore,
    ]
    .map(all)
    {
        assert_eq!(
            serde_json::to_value(h).unwrap(),
            serde_json::json!(h.token()),
            "{h:?}"
        );
    }
}
