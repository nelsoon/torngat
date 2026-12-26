#![allow(clippy::unwrap_used)]
use serde_json::{Value, json};

use super::*;
use crate::node::{ComputeRemoval, MemberKind, MemberStatus, RemovalHolder, RemovalState};

fn at(s: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(s).unwrap()
}

/// Node `n1` with `roles` and the compute report `compute` (`null`: none), its report stamped at
/// 100.
fn node(roles: &[&str], compute: Value) -> Node {
    serde_json::from_value(json!({
        "metadata": {"name": "n1", "scope": {"kind": "platform"}},
        "spec": {"roles": roles},
        "status": {"phase": "active", "compute": compute,
                   "compute_since": "1970-01-01T00:01:40Z"},
    }))
    .unwrap()
}

/// The removal of `compute` of `n1` as the API shows it: number 2, its force `(asked, started)`,
/// one holder.
fn removal(force: Option<(i64, Option<i64>)>) -> RoleRemoval {
    RoleRemoval {
        node: None,
        role: Role::Compute,
        state: RemovalState::Requested,
        since: at(50),
        limit: None,
        member: None,
        node_reports: None,
        may_hold: Vec::new(),
        error: None,
        how: None,
        by: None,
        ended: None,
        compute: Some(ComputeRemoval {
            number: 2,
            force_asked: force.map(|(a, _)| at(a)),
            force_at: force.map(|(a, _)| at(a + 60)),
            force_started: force.and_then(|(_, s)| s.map(at)),
            holders: vec![RemovalHolder {
                instance: "acme/web/vm".into(),
                disks: false,
            }],
        }),
    }
}

fn member(state: MemberState) -> MemberStatus {
    MemberStatus {
        id: 1,
        kind: MemberKind::Controller,
        state,
        address: None,
        since: at(7),
    }
}

/// (state, reason) of `compute`'s health, `None` for no entry.
fn health(n: &Node) -> Option<(HealthState, Option<String>)> {
    n.health_of(Role::Compute).map(|h| (h.state, h.reason))
}

fn some(state: HealthState, reason: &str) -> Option<(HealthState, Option<String>)> {
    Some((state, Some(reason.to_owned())))
}

/// The table of spec 5.3 for `compute`, row by row (row 2, the node offline, is the view's alone:
/// `an_offline_nodes_roles_show_unknown_with_the_last_report`).
#[test]
fn the_roles_view_maps_every_compute_report() {
    use HealthState::*;
    let active = json!({"state": "active", "instances": 12});
    // 1. A removal that is not over, also while the node holds the role (case 62): `removing`, the
    // reason from its force.
    for (force, reason) in [
        (None, HEALTH_WAITING),
        (Some((10, None)), HEALTH_FORCE_WAITS),
        (Some((10, Some(80))), HEALTH_FORCED),
    ] {
        for roles in [&[][..], &["compute"][..]] {
            let mut n = node(roles, active.clone());
            n.status.role_removals = vec![removal(force)];
            assert_eq!(health(&n), some(Removing, reason), "{force:?} {roles:?}");
            let h = n.health_of(Role::Compute).unwrap();
            assert_eq!((h.since, h.holders), (Some(at(50)), Some(1)));
            let r = h.removal.unwrap();
            assert_eq!(r.number, 2);
            assert_eq!(r.forced, force.map(|(a, _)| at(a)));
            assert_eq!(r.force_at, force.map(|(a, _)| at(a + 60)));
            assert_eq!(r.started, force.and_then(|(_, s)| s.map(at)));
        }
    }
    // 3. Held, `active` with an error: the token, a later release's too (case 36).
    let n = node(
        &["compute"],
        json!({"state": "active", "error": "no_acceleration"}),
    );
    assert_eq!(health(&n), some(Error, HEALTH_NO_ACCELERATION));
    let h = n.health_of(Role::Compute).unwrap();
    assert_eq!(h.message, "error: hardware acceleration not found");
    assert_eq!(h.since, Some(at(100)));
    let n = node(
        &["compute"],
        json!({"state": "active", "error": "no_iommu2"}),
    );
    assert_eq!(health(&n), some(Error, "no_iommu2"));
    // 4. Held, `active`: `ready`, with its instances.
    let n = node(&["compute"], active.clone());
    assert_eq!(health(&n), Some((Ready, None)));
    let h = n.health_of(Role::Compute).unwrap();
    assert_eq!((h.instances, h.since), (Some(12), Some(at(100))));
    // 5. Held, and nothing reported, or the role not taken yet.
    let n = node(&["compute"], Value::Null);
    assert_eq!(health(&n), some(Starting, HEALTH_NOT_REPORTED));
    for state in ["off", "held"] {
        let n = node(&["compute"], json!({"state": state, "instances": 0}));
        assert_eq!(health(&n), some(Starting, HEALTH_NOT_STARTED), "{state}");
    }
    // 6. Not held, and the node still keeps its compute side (`active` too: it has not taken the
    // roles without it yet).
    for report in [json!({"state": "held"}), active.clone()] {
        let n = node(&[], report.clone());
        assert_eq!(
            health(&n),
            some(Removing, HEALTH_NODE_STILL_HOLDS),
            "{report}"
        );
    }
    // 7. A state of a later release, held or not.
    for roles in [&[][..], &["compute"][..]] {
        let n = node(roles, json!({"state": "draining"}));
        assert_eq!(health(&n), some(Unknown, HEALTH_LATER_STATE), "{roles:?}");
    }
    // 8. Neither held nor kept: no entry.
    for report in [Value::Null, json!({"state": "off", "instances": 0})] {
        let n = node(&[], report);
        assert_eq!(health(&n), None);
        assert!(roles_view(&n).is_empty());
    }
}

/// Case 63 (spec 12.4): a removal of `compute` whose record cannot be read shows `unknown`,
/// `removal_unreadable`, with no removal object; the role is closed.
#[test]
fn a_removal_that_cannot_be_read_shows_unknown() {
    for roles in [&[][..], &["compute"][..]] {
        let mut n = node(roles, json!({"state": "active"}));
        n.status.role_removals = vec![RoleRemoval {
            compute: None,
            error: Some("cannot be read".into()),
            ..removal(None)
        }];
        let h = n.health_of(Role::Compute).unwrap();
        assert_eq!(h.state, HealthState::Unknown);
        assert_eq!(h.reason.as_deref(), Some(HEALTH_REMOVAL_UNREADABLE));
        assert_eq!((h.removal, h.holders), (None, None));
        let p = roles_view(&n)[0].placement.clone().unwrap();
        assert_eq!(p.effective, Placement::Ineligible);
        assert_eq!(p.reason.as_deref(), Some("unknown"));
    }
}

/// Spec 5.3, the member roles (display only), `storage` and `gateway` by their name alone, the
/// view's order, and a placement for `compute` only (Q265 c).
#[test]
fn the_roles_view_lists_each_role_held_or_being_removed() {
    use HealthState::*;
    let mut n = node(
        &["controller", "compute", "storage", "gateway"],
        json!({"state": "active"}),
    );
    n.status.member = Some(member(MemberState::Voter));
    n.status.role_removals = vec![RoleRemoval {
        role: Role::StandbyController,
        compute: None,
        member: Some(2),
        ..removal(None)
    }];
    let view = roles_view(&n);
    let roles: Vec<Role> = view.iter().map(|r| r.role).collect();
    assert_eq!(roles, Role::ALL);
    let state = |i: usize| view[i].health.as_ref().map(|h| h.state);
    assert_eq!(
        [state(0), state(1), state(2), state(3), state(4)],
        [Some(Ready), Some(Ready), None, None, Some(Removing)]
    );
    assert_eq!(view[0].health.as_ref().unwrap().since, Some(at(7)));
    for (i, r) in view.iter().enumerate() {
        assert_eq!(r.placement.is_some(), i == 1, "{r:?}");
    }
    // A member being added, none yet, and a membership that cannot be told.
    for (m, want) in [
        (Some(MemberState::Adding), (Starting, None)),
        (Some(MemberState::Learner), (Starting, None)),
        (Some(MemberState::Ready), (Ready, None)),
        (None, (Starting, Some(HEALTH_NOT_STARTED))),
    ] {
        n.status.member = m.map(member);
        let h = n.health_of(Role::Controller).unwrap();
        assert_eq!((h.state, h.reason.as_deref()), want, "{m:?}");
    }
    n.status.member_error = Some("a member record cannot be read".into());
    let h = n.health_of(Role::Controller).unwrap();
    assert_eq!(
        (h.state, h.reason.as_deref()),
        (Error, Some(HEALTH_MEMBER_ERROR))
    );
}

/// The derived placement (owner, 2026-12-13): a role takes new work only when `ready`; any other
/// health makes it `ineligible` from `health`, the health's state its reason. A setting of an
/// administrator is named first (spec 12.2, reading 4): the node's, then the role's.
#[test]
fn a_role_takes_work_only_when_ready() {
    use HealthState::*;
    let cases = [
        (json!({"state": "active"}), Ready),
        (Value::Null, Starting),
        (json!({"state": "off"}), Starting),
        (json!({"state": "held"}), Starting),
        (
            json!({"state": "active", "error": "no_acceleration"}),
            Error,
        ),
        (json!({"state": "draining"}), Unknown),
    ];
    for (report, state) in cases {
        let n = node(&["compute"], report.clone());
        let view = roles_view(&n);
        assert_eq!(view[0].health.as_ref().unwrap().state, state, "{report}");
        let p = view[0].placement.clone().unwrap();
        if state == Ready {
            assert_eq!(n.placement_of(Role::Compute), EffectivePlacement::default());
            assert_eq!(
                (p.effective, p.from, p.reason),
                (Placement::Eligible, None, None)
            );
        } else {
            let closed = EffectivePlacement {
                state: Placement::Ineligible,
                from: Some(PlacementFrom::Health),
            };
            assert_eq!(n.placement_of(Role::Compute), closed, "{report}");
            assert_eq!(p.reason.as_deref(), Some(state.name()), "{report}");
            assert!(PLACEMENT_REASONS.contains(&state.name()));
        }
        assert_eq!(n.takes_instances(), state == Ready, "{report}");
        let mut set = n.clone();
        set.spec.role_placement = [(Role::Compute, Placement::Ineligible)].into();
        assert_eq!(
            set.placement_of(Role::Compute).from,
            Some(PlacementFrom::Role)
        );
        set.spec.placement = Placement::Ineligible;
        assert_eq!(
            set.placement_of(Role::Compute).from,
            Some(PlacementFrom::Node)
        );
        assert!(!set.takes_instances());
        let p = roles_view(&set)[0].placement.clone().unwrap();
        assert_eq!((p.set, p.reason), (Placement::Ineligible, None));
        // Another role takes no work by its health: its placement is what was set.
        for role in [Role::Storage, Role::Gateway, Role::Controller] {
            assert_eq!(n.placement_of(role), n.spec.configured_placement(role));
            assert_eq!(set.placement_of(role), set.spec.configured_placement(role));
        }
    }
    // A role being removed is not held, and `removing` closes it in the view.
    let mut n = node(&[], json!({"state": "held"}));
    n.status.role_removals = vec![removal(None)];
    let p = roles_view(&n)[0].placement.clone().unwrap();
    assert_eq!(
        (p.effective, p.reason.as_deref()),
        (Placement::Ineligible, Some("removing"))
    );
    assert!(!n.takes_instances());
}

/// The scheduler reads the stored node record (no `role_removals`: never stored); the view, the
/// record with the removals filled. They agree for every row of an online node: each role set,
/// compute report, placement set on the node or on the role, and removal (open, or whose record
/// cannot be read). Case 62 (a held role with an open removal) is outside: no path of this
/// release writes it, so a removal is listed only while the role is not held (RR-6's writes).
#[test]
fn the_view_and_the_scheduler_agree() {
    let reports = [
        Value::Null,
        json!({"state": "active", "instances": 2}),
        json!({"state": "active", "error": "no_acceleration"}),
        json!({"state": "active", "error": "a_later_one"}),
        json!({"state": "off", "instances": 0}),
        json!({"state": "held", "instances": 1}),
        json!({"state": "draining"}),
    ];
    let placements = [
        (None, None),
        (Some(Placement::Ineligible), None),
        (None, Some(Placement::Ineligible)),
    ];
    let unreadable = RoleRemoval {
        compute: None,
        ..removal(None)
    };
    let mut rows = 0;
    for roles in [&[][..], &["compute"][..]] {
        let removals = if roles.is_empty() {
            vec![None, Some(removal(None)), Some(unreadable.clone())]
        } else {
            vec![None]
        };
        for report in &reports {
            for (on_node, on_role) in placements {
                for removing in &removals {
                    let mut stored = node(roles, report.clone());
                    if let Some(p) = on_node {
                        stored.spec.placement = p;
                    }
                    if let Some(p) = on_role {
                        stored.spec.role_placement.insert(Role::Compute, p);
                    }
                    let mut shown = stored.clone();
                    shown.status.role_removals = removing.iter().cloned().collect();
                    let effective = roles_view(&shown)
                        .into_iter()
                        .find(|r| r.role == Role::Compute)
                        .and_then(|r| r.placement)
                        .map(|p| p.effective);
                    assert_eq!(
                        stored.takes_instances(),
                        effective == Some(Placement::Eligible),
                        "{roles:?} {report} {on_node:?} {on_role:?} {removing:?}"
                    );
                    rows += 1;
                }
            }
        }
    }
    // Held: 7 reports x 3 placements; not held: the same x 3 (no removal, open, unreadable).
    assert_eq!(rows, 7 * 3 + 7 * 3 * 3);
}

/// Spec 5.2: the codes scripts read are pinned, and only ever added to; the message may change in
/// any release.
#[test]
fn the_reason_codes_are_these() {
    assert_eq!(
        HEALTH_REASONS,
        [
            "waiting",
            "force_waits",
            "forced",
            "node_still_holds",
            "node_offline",
            "no_acceleration",
            "not_reported",
            "not_started",
            "later_state",
            "member_error",
            "removal_unreadable",
            "cannot_catch_up",
            "store_unanswered",
            "scheduler_not_running",
            "customers_api_not_running",
        ]
    );
    assert_eq!(
        PLACEMENT_REASONS,
        [
            "starting",
            "removing",
            "error",
            "unknown",
            "needs_configuration"
        ]
    );
    for (from, word) in [
        (PlacementFrom::Node, "node"),
        (PlacementFrom::Role, "role"),
        (PlacementFrom::Health, "health"),
    ] {
        assert_eq!(serde_json::to_value(from).unwrap(), json!(word));
    }
    // A word a later release adds reads as `unknown`.
    let later: PlacementFrom = serde_json::from_value(json!("schedule")).unwrap();
    assert_eq!(later, PlacementFrom::Unknown);
    use HealthState::*;
    for (state, word) in [
        (Starting, "starting"),
        (Ready, "ready"),
        (Error, "error"),
        (Removing, "removing"),
        (Off, "off"),
        (Unknown, "unknown"),
    ] {
        assert_eq!(serde_json::to_value(state).unwrap(), json!(word));
        assert_eq!(state.name(), word);
    }
    // A state a later release adds reads as `unknown`.
    let later: HealthState = serde_json::from_value(json!("sleeping")).unwrap();
    assert_eq!(later, Unknown);
}

/// The view on the wire: a known answer, only ever added to.
#[test]
fn the_roles_view_known_answer() {
    let n = node(
        &["compute"],
        json!({"state": "active", "error": "no_acceleration"}),
    );
    let text = r#"[{"role":"compute","placement":{"set":"eligible","effective":"ineligible","from":"health","reason":"error"},"health":{"state":"error","reason":"no_acceleration","since":"1970-01-01T00:01:40Z","message":"error: hardware acceleration not found"}}]"#;
    assert_eq!(serde_json::to_string(&roles_view(&n)).unwrap(), text);
    let back: Vec<RoleStatus> = serde_json::from_str(text).unwrap();
    assert_eq!(back, roles_view(&n));
}

/// `n` recorded `offline` since 200, last heard at `last_seen`.
fn offline(mut n: Node, last_seen: Option<i64>) -> Node {
    n.status.reachability = Some(crate::node::Reachability {
        state: crate::node::ReachabilityState::Offline,
        since: at(200),
        last_seen: last_seen.map(at),
    });
    n
}

/// `role`'s entry in the view of `n`.
fn shown(n: &Node, role: Role) -> Option<RoleStatus> {
    roles_view(n).into_iter().find(|r| r.role == role)
}

/// Spec 5.3 row 2, 5.5 (case 42): while the node is recorded `offline`, each role with a health
/// shows `unknown` / `node_offline` since it went offline, its health as the record gives it under
/// `last`, and `last_time` the leader's last heartbeat of the node; `compute` is then `ineligible
/// (unknown)` in the view. Display only: the scheduler's function reads none of it (it decides
/// from its own liveness table), so it answers as for the same node online.
#[test]
fn an_offline_nodes_roles_show_unknown_with_the_last_report() {
    use HealthState::*;
    let cases = [
        (json!({"state": "active", "instances": 3}), Ready, None),
        (
            json!({"state": "active", "error": "no_acceleration"}),
            Error,
            Some(HEALTH_NO_ACCELERATION),
        ),
        (Value::Null, Starting, Some(HEALTH_NOT_REPORTED)),
        (
            json!({"state": "draining"}),
            Unknown,
            Some(HEALTH_LATER_STATE),
        ),
    ];
    for (report, state, reason) in cases {
        let online = node(&["compute"], report.clone());
        let n = offline(online.clone(), Some(150));
        let c = shown(&n, Role::Compute).unwrap();
        let h = c.health.unwrap();
        assert_eq!(
            (h.state, h.reason.as_deref()),
            (Unknown, Some(HEALTH_NODE_OFFLINE)),
            "{report}"
        );
        assert_eq!(h.since, Some(at(200)), "{report}");
        let last = h.last.unwrap();
        assert_eq!((last.state, last.reason.as_deref()), (state, reason));
        assert_eq!(h.last_time, Some(at(150)), "{report}");
        let p = c.placement.unwrap();
        assert_eq!(
            (p.effective, p.from, p.reason.as_deref()),
            (
                Placement::Ineligible,
                Some(PlacementFrom::Health),
                Some("unknown")
            ),
            "{report}"
        );
        // The scheduler's answer and the health it reads do not change.
        assert_eq!(n.takes_instances(), online.takes_instances(), "{report}");
        assert_eq!(n.health_of(Role::Compute), online.health_of(Role::Compute));
        assert_eq!(
            n.placement_of(Role::Compute),
            online.placement_of(Role::Compute)
        );
    }
    // A node that the leader never heard: no `last_time`. A member role too; `storage` stays a
    // name; a role neither held nor kept has no entry.
    let mut n = offline(
        node(
            &["controller", "storage"],
            json!({"state": "off", "instances": 0}),
        ),
        None,
    );
    n.status.member = Some(member(MemberState::Voter));
    let h = shown(&n, Role::Controller).unwrap().health.unwrap();
    assert_eq!((h.state, h.last_time), (Unknown, None));
    assert_eq!(h.last.map(|l| l.state), Some(Ready));
    assert_eq!(shown(&n, Role::Storage).unwrap().health, None);
    assert_eq!(shown(&n, Role::Compute), None);
    // Online, or a state of a later release: the view is as before.
    for state in [
        crate::node::ReachabilityState::Online,
        crate::node::ReachabilityState::Unknown,
    ] {
        let mut n = offline(node(&["compute"], json!({"state": "active"})), Some(150));
        if let Some(r) = n.status.reachability.as_mut() {
            r.state = state;
        }
        let h = shown(&n, Role::Compute).unwrap().health.unwrap();
        assert_eq!((h.state, h.last), (Ready, None), "{state:?}");
    }
    // On the wire: a known answer, only ever added to.
    let n = offline(node(&["compute"], json!({"state": "active"})), Some(150));
    let text = r#"[{"role":"compute","placement":{"set":"eligible","effective":"ineligible","from":"health","reason":"unknown"},"health":{"state":"unknown","reason":"node_offline","since":"1970-01-01T00:03:20Z","last":{"state":"ready"},"last_time":"1970-01-01T00:02:30Z","message":"unknown: the node is offline; it was ready"}}]"#;
    assert_eq!(serde_json::to_string(&roles_view(&n)).unwrap(), text);
    let back: Vec<RoleStatus> = serde_json::from_str(text).unwrap();
    assert_eq!(back, roles_view(&n));
}

/// Spec 5.3, row 1 before row 2 (case 40): a role being removed stays `removing` with its removal
/// while the node is offline, the node's last report under `last` (`off`: it keeps nothing of the
/// role), never `unknown`.
#[test]
fn a_role_being_removed_stays_removing_while_the_node_is_offline() {
    use HealthState::*;
    for (report, last, reason) in [
        (
            json!({"state": "held", "instances": 1}),
            Removing,
            Some(HEALTH_NODE_STILL_HOLDS),
        ),
        (json!({"state": "off", "instances": 0}), Off, None),
    ] {
        let mut n = offline(node(&[], report.clone()), Some(150));
        n.status.role_removals = vec![removal(None)];
        let h = shown(&n, Role::Compute).unwrap().health.unwrap();
        assert_eq!(
            (h.state, h.reason.as_deref()),
            (Removing, Some(HEALTH_WAITING)),
            "{report}"
        );
        assert_eq!((h.since, h.holders), (Some(at(50)), Some(1)), "{report}");
        let l = h.last.unwrap();
        assert_eq!((l.state, l.reason.as_deref()), (last, reason), "{report}");
        assert_eq!(h.last_time, Some(at(150)));
    }
}

/// Q264: `needs_configuration` is reserved and set by nothing. No source of the workspace names it
/// but its definition and the list in `api/src/node/health.rs`, and this test (a source check,
/// so a signal, not a proof: a word built from parts would pass it).
#[test]
fn needs_configuration_is_reserved_and_never_set() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut todo = vec![root.join("api/src"), root.join("crates")];
    let mut seen = 0;
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
                continue;
            }
            if p.extension().is_none_or(|x| x != "rs") || p.ends_with("node/health/tests.rs") {
                continue;
            }
            seen += 1;
            let text = std::fs::read_to_string(&p).unwrap();
            let (name, word) = (
                text.matches("NEEDS_CONFIGURATION").count(),
                text.matches("needs_configuration").count(),
            );
            if p.ends_with("api/src/node/health.rs") {
                assert_eq!((name, word), (2, 1), "its definition and the list");
            } else {
                assert_eq!((name, word), (0, 0), "{} names it", p.display());
            }
        }
    }
    assert!(seen > 100, "{seen}");
}

/// #141 PR 2 (Q261): a member role whose node reports that its copy of the store cannot catch up
/// by itself shows `error`, reason `cannot_catch_up`, since the controller stamped the report,
/// with a message that points to the admin guide; for `controller` and for `standby-controller`.
/// A removal comes first (the controller's own record), and so does a membership that cannot be
/// told (the controller's own reading); otherwise the fault comes before the member record's
/// state. A token a later release adds is shown as it comes. Display only: no placement.
#[test]
fn a_member_that_cannot_catch_up_shows_error_on_its_role() {
    use HealthState::*;
    for (role, kind) in [
        (Role::Controller, MemberKind::Controller),
        (Role::StandbyController, MemberKind::NonVoting),
    ] {
        let mut n = node(&[role.name()], Value::Null);
        for state in [MemberState::Voter, MemberState::Learner, MemberState::Ready] {
            n.status.member = Some(MemberStatus {
                kind,
                ..member(state)
            });
            n.status.member_fault = Some(crate::node::MEMBER_FAULT_CANNOT_CATCH_UP.into());
            n.status.member_fault_since = Some(at(300));
            let h = n.health_of(role).unwrap();
            assert_eq!(
                (h.state, h.reason.as_deref(), h.since),
                (Error, Some(HEALTH_CANNOT_CATCH_UP), Some(at(300))),
                "{role:?} {state:?}"
            );
            assert!(
                h.message.contains(
                    "cannot catch up by itself; see the admin guide, 'A controller that was away \
                     too long'"
                ),
                "{}",
                h.message
            );
            let view = roles_view(&n);
            assert_eq!(view.len(), 1);
            assert_eq!(view[0].placement, None);
            assert_eq!(view[0].health.as_ref(), Some(&h));
            // None: the member record's state again.
            n.status.member_fault = None;
            assert_ne!(
                n.health_of(role).unwrap().state,
                Error,
                "{role:?} {state:?}"
            );
        }
        // A token of a later release: shown as it comes.
        n.status.member_fault = Some("a_later_fault".into());
        let h = n.health_of(role).unwrap();
        assert_eq!(
            (h.state, h.reason.as_deref()),
            (Error, Some("a_later_fault"))
        );
        assert_eq!(h.message, "error: the node reports a_later_fault");
        // A membership that cannot be told comes first.
        n.status.member_fault = Some(HEALTH_CANNOT_CATCH_UP.into());
        n.status.member_error = Some("a member record cannot be read".into());
        let h = n.health_of(role).unwrap();
        assert_eq!(h.reason.as_deref(), Some(HEALTH_MEMBER_ERROR));
        n.status.member_error = None;
        // A removal comes first.
        n.status.role_removals = vec![RoleRemoval {
            role,
            compute: None,
            member: Some(1),
            ..removal(None)
        }];
        let h = n.health_of(role).unwrap();
        assert_eq!(
            (h.state, h.reason.as_deref(), h.since),
            (Removing, None, Some(at(50)))
        );
        // A role the node does not hold, with no removal: no entry, whatever the node says.
        n.status.role_removals.clear();
        n.spec.roles.clear();
        assert_eq!(n.health_of(role), None);
        assert!(roles_view(&n).is_empty());
    }
}

/// #141 PR 2 with #167 PR 7 (spec 4.7): the node offline (row 2) comes before its fault. An
/// offline node's member role shows `unknown` / `node_offline` even with `cannot_catch_up` stored,
/// and the fault under `last`; `health_of`, which no decision reads offline, still gives the fault.
#[test]
fn an_offline_node_s_controller_role_shows_unknown_with_its_fault_last() {
    use HealthState::*;
    for (role, kind) in [
        (Role::Controller, MemberKind::Controller),
        (Role::StandbyController, MemberKind::NonVoting),
    ] {
        let mut n = node(&[role.name()], Value::Null);
        n.status.member = Some(MemberStatus {
            kind,
            ..member(MemberState::Voter)
        });
        n.status.member_fault = Some(crate::node::MEMBER_FAULT_CANNOT_CATCH_UP.into());
        n.status.member_fault_since = Some(at(100));
        let n = offline(n, Some(150));
        let h = shown(&n, role).unwrap().health.unwrap();
        assert_eq!(
            (h.state, h.reason.as_deref(), h.since),
            (Unknown, Some(HEALTH_NODE_OFFLINE), Some(at(200))),
            "{role:?}"
        );
        let last = h.last.unwrap();
        assert_eq!(
            (last.state, last.reason.as_deref()),
            (Error, Some(HEALTH_CANNOT_CATCH_UP)),
            "{role:?}"
        );
        assert_eq!(h.last_time, Some(at(150)), "{role:?}");
        let own = n.health_of(role).unwrap();
        assert_eq!(
            (own.state, own.reason.as_deref()),
            (Error, Some(HEALTH_CANNOT_CATCH_UP))
        );
    }
}

/// `status.scheduler` paused for `reason`, since 400.
fn paused(reason: &str) -> Option<crate::node::SchedulerStatus> {
    Some(crate::node::SchedulerStatus {
        state: crate::node::SchedulerRunState::Paused,
        reason: Some(reason.into()),
        since: Some(at(400)),
    })
}

/// #157 PR B2 (owner's decisions Q343 b, Q358 b): the leader's scheduler paused because the
/// store answers nothing in time shows the `controller` role `error`, reason `store_unanswered`,
/// since the pause began, with a message for people; `standby-controller` never. A removal, a
/// membership that cannot be told and the node's own fault come first; the scheduler's pause
/// comes before the member record's state. A reason of a later release is shown as it comes.
/// Display only: no placement.
#[test]
fn a_paused_scheduler_shows_error_on_the_controller_role() {
    use HealthState::*;
    let mut n = node(&["controller"], Value::Null);
    for state in [MemberState::Voter, MemberState::Learner, MemberState::Ready] {
        n.status.member = Some(member(state));
        n.status.scheduler = paused(crate::node::SCHEDULER_STORE_UNANSWERED);
        let h = n.health_of(Role::Controller).unwrap();
        assert_eq!(
            (h.state, h.reason.as_deref(), h.since),
            (Error, Some(HEALTH_STORE_UNANSWERED), Some(at(400))),
            "{state:?}"
        );
        assert!(
            h.message
                .contains("the scheduler places nothing: the store answers it nothing in time"),
            "{}",
            h.message
        );
        let view = roles_view(&n);
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].placement, None);
        assert_eq!(view[0].health.as_ref(), Some(&h));
        // Placing: the member record's state again.
        n.status.scheduler = Some(crate::node::SchedulerStatus {
            state: crate::node::SchedulerRunState::Placing,
            reason: None,
            since: None,
        });
        assert_ne!(n.health_of(Role::Controller).unwrap().state, Error);
    }
    // A reason of a later release: shown as it comes.
    n.status.scheduler = paused("a_later_reason");
    let h = n.health_of(Role::Controller).unwrap();
    assert_eq!(
        (h.state, h.reason.as_deref()),
        (Error, Some("a_later_reason"))
    );
    assert_eq!(h.message, "error: the scheduler is paused: a_later_reason");
    n.status.scheduler = paused(crate::node::SCHEDULER_STORE_UNANSWERED);
    // The node's fault comes first.
    n.status.member_fault = Some(HEALTH_CANNOT_CATCH_UP.into());
    let h = n.health_of(Role::Controller).unwrap();
    assert_eq!(h.reason.as_deref(), Some(HEALTH_CANNOT_CATCH_UP));
    n.status.member_fault = None;
    // A membership that cannot be told comes first.
    n.status.member_error = Some("a member record cannot be read".into());
    let h = n.health_of(Role::Controller).unwrap();
    assert_eq!(h.reason.as_deref(), Some(HEALTH_MEMBER_ERROR));
    n.status.member_error = None;
    // A removal comes first.
    n.status.role_removals = vec![RoleRemoval {
        role: Role::Controller,
        compute: None,
        member: Some(1),
        ..removal(None)
    }];
    let h = n.health_of(Role::Controller).unwrap();
    assert_eq!((h.state, h.reason.as_deref()), (Removing, None));
    n.status.role_removals.clear();
    // The node recorded offline: `node_offline` first, the pause under `last`.
    let off = offline(n.clone(), Some(150));
    let h = shown(&off, Role::Controller).unwrap().health.unwrap();
    assert_eq!(
        (h.state, h.reason.as_deref()),
        (Unknown, Some(HEALTH_NODE_OFFLINE))
    );
    assert_eq!(
        h.last.map(|l| (l.state, l.reason)),
        Some((Error, Some(HEALTH_STORE_UNANSWERED.into())))
    );
    // `standby-controller` holds no scheduler: its health is its member record's.
    let mut s = node(&["standby-controller"], Value::Null);
    s.status.member = Some(MemberStatus {
        kind: MemberKind::NonVoting,
        ..member(MemberState::Ready)
    });
    s.status.scheduler = paused(crate::node::SCHEDULER_STORE_UNANSWERED);
    assert_eq!(s.health_of(Role::StandbyController).unwrap().state, Ready);
    // A role the node does not hold: no entry, whatever the field says.
    n.spec.roles.clear();
    assert_eq!(n.health_of(Role::Controller), None);
    assert!(roles_view(&n).is_empty());
}

/// #157 PR B2 (owner's decision Q358 b): the hold after a new lead (`waiting_for_nodes`, at most
/// 20 s at each change of leader) leaves the `controller` role's health as it is; so does a state
/// of a later release, and `placing`.
#[test]
fn waiting_for_nodes_leaves_the_role_s_health() {
    let mut n = node(&["controller"], Value::Null);
    n.status.member = Some(member(MemberState::Voter));
    let ready = n.health_of(Role::Controller);
    assert_eq!(ready.as_ref().map(|h| h.state), Some(HealthState::Ready));
    n.status.scheduler = paused(crate::node::SCHEDULER_WAITING_FOR_NODES);
    assert_eq!(n.health_of(Role::Controller), ready);
    n.status.scheduler = Some(crate::node::SchedulerStatus {
        state: crate::node::SchedulerRunState::Unknown,
        reason: Some(crate::node::SCHEDULER_STORE_UNANSWERED.into()),
        since: Some(at(400)),
    });
    assert_eq!(n.health_of(Role::Controller), ready);
}

/// #157 PR B2: the `controller` role's health with the scheduler paused for the store: a known
/// answer, only ever added to.
#[test]
fn the_store_unanswered_known_answer() {
    let mut n = node(&["controller"], Value::Null);
    n.status.member = Some(member(MemberState::Voter));
    n.status.scheduler = paused("store_unanswered");
    let text = r#"[{"role":"controller","health":{"state":"error","reason":"store_unanswered","since":"1970-01-01T00:06:40Z","message":"error: the scheduler places nothing: the store answers it nothing in time; see the admin guide, 'A paused scheduler'"}}]"#;
    assert_eq!(serde_json::to_string(&roles_view(&n)).unwrap(), text);
    let back: Vec<RoleStatus> = serde_json::from_str(text).unwrap();
    assert_eq!(back, roles_view(&n));
}

/// #144 S2-8c (owner's decision Q525 a): the `controller` role's health on a leader without its
/// scheduling program: a known answer, only ever added to.
#[test]
fn the_scheduler_not_running_known_answer() {
    let mut n = node(&["controller"], Value::Null);
    n.status.member = Some(member(MemberState::Voter));
    n.status.scheduler = paused("scheduler_not_running");
    let text = r#"[{"role":"controller","health":{"state":"error","reason":"scheduler_not_running","since":"1970-01-01T00:06:40Z","message":"error: nothing is placed: the controller's scheduling program is not running; see the admin guide, 'A paused scheduler'"}}]"#;
    assert_eq!(serde_json::to_string(&roles_view(&n)).unwrap(), text);
    let back: Vec<RoleStatus> = serde_json::from_str(text).unwrap();
    assert_eq!(back, roles_view(&n));
}

/// #571: the `controller` role's health on a node whose customers' API does not run: a known answer,
/// only ever added to. Every other error of the role is shown before it, and a member that is no
/// controller shows nothing of it.
#[test]
fn the_customers_api_not_running_known_answer() {
    let mut n = node(&["controller"], Value::Null);
    n.status.member = Some(member(MemberState::Voter));
    n.status.member_fault = Some("customers_api_not_running".into());
    n.status.member_fault_since = Some(at(300));
    let text = r#"[{"role":"controller","health":{"state":"error","reason":"customers_api_not_running","since":"1970-01-01T00:05:00Z","message":"error: the customers' API does not run on this controller; if it leads, there is none in the cluster: `journalctl -u torngat-controller-tenant` on the node says why; if the user torngat-tenant is missing, update the node's host image; see the admin guide, 'A controller without the customers' API'"}}]"#;
    assert_eq!(serde_json::to_string(&roles_view(&n)).unwrap(), text);
    let back: Vec<RoleStatus> = serde_json::from_str(text).unwrap();
    assert_eq!(back, roles_view(&n));

    let reason = |n: &Node| n.health_of(Role::Controller).unwrap().reason.unwrap();
    for paused_by in ["scheduler_not_running", "store_unanswered"] {
        n.status.scheduler = paused(paused_by);
        assert_eq!(reason(&n), paused_by);
    }
    n.status.scheduler = paused("waiting_for_nodes");
    assert_eq!(reason(&n), "customers_api_not_running");
    n.status.member_error = Some("a member record cannot be read".into());
    assert_eq!(reason(&n), HEALTH_MEMBER_ERROR);

    let mut standby = node(&["standby-controller"], Value::Null);
    standby.status.member = Some(MemberStatus {
        kind: MemberKind::NonVoting,
        ..member(MemberState::Ready)
    });
    standby.status.member_fault = n.status.member_fault;
    let h = standby.health_of(Role::StandbyController).unwrap();
    assert_eq!((h.state, h.reason), (HealthState::Ready, None));
}

/// #141 PR 2: the member role's health with the fault on the wire: a known answer, only ever
/// added to.
#[test]
fn the_cannot_catch_up_known_answer() {
    let mut n = node(&["controller"], Value::Null);
    n.status.member = Some(member(MemberState::Voter));
    n.status.member_fault = Some("cannot_catch_up".into());
    n.status.member_fault_since = Some(at(300));
    let text = r#"[{"role":"controller","health":{"state":"error","reason":"cannot_catch_up","since":"1970-01-01T00:05:00Z","message":"error: this controller's copy of the store cannot catch up by itself; see the admin guide, 'A controller that was away too long'"}}]"#;
    assert_eq!(serde_json::to_string(&roles_view(&n)).unwrap(), text);
    let back: Vec<RoleStatus> = serde_json::from_str(text).unwrap();
    assert_eq!(back, roles_view(&n));
}
