//! The health of a node's roles and the placement derived from it (`status.roles`, #167 PR 6;
//! owner's decisions Q255 b, Q264, Q265 c and the derived placement of 2026-12-13).
//!
//! A view, never stored: the API builds it at each read ([`roles_view`]) from the node record and
//! the removals it already shows (`status.role_removals`), and the scheduler asks the same
//! function whether `compute` takes work ([`Node::takes_instances`]) from the node record alone.
//! A role takes new work only when its health is `ready`. While the node is recorded `offline`
//! (#167 PR 7), the view alone shows its roles `unknown` with their last health; the scheduler's
//! function does not read the node's reachability.

use serde::{Deserialize, Serialize};

use super::{
    ComputeState, EffectivePlacement, MemberState, Node, Placement, PlacementFrom,
    ReachabilityState, RoleRemoval,
};
use crate::node::Role;

/// The health of one of a node's roles.
///
/// It is `status.roles[].health.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
pub enum HealthState {
    /// Given, not working yet: nothing new is placed.
    Starting,
    /// Working: the only state in which the role takes new work.
    Ready,
    /// Held, and the node says it cannot do the role's work.
    Error,
    /// Being taken away, until its removal is over.
    Removing,
    /// Neither held nor kept by the node. Shown only as the last health of a role of an offline
    /// node ([`RoleHealth::last`]); a role that is neither held nor being removed has no entry.
    Off,
    /// Cannot be told: a state of a later release, a removal record that cannot be read. A state
    /// a later release adds reads as this one.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Unknown,
}

impl HealthState {
    /// Its name, as it is sent and shown.
    pub fn name(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Error => "error",
            Self::Removing => "removing",
            Self::Off => "off",
            Self::Unknown => "unknown",
        }
    }
}

/// `health.reason`: a removal of `compute` waits for its node.
pub const HEALTH_WAITING: &str = "waiting";
/// `health.reason`: a force of the removal of `compute` was asked and is not due or started yet.
pub const HEALTH_FORCE_WAITS: &str = "force_waits";
/// `health.reason`: the force of the removal of `compute` started.
pub const HEALTH_FORCED: &str = "forced";
/// `health.reason`: `compute` is not held and the node still keeps its compute side.
pub const HEALTH_NODE_STILL_HOLDS: &str = "node_still_holds";
/// `health.reason`: the node is recorded `offline` (`status.reachability`, #167 PR 7); its last
/// health is under [`RoleHealth::last`]. Set by the view only ([`roles_view`]).
pub const HEALTH_NODE_OFFLINE: &str = "node_offline";
/// `health.reason`: the node reports no hardware acceleration
/// ([`super::COMPUTE_ERROR_NO_ACCELERATION`]).
pub const HEALTH_NO_ACCELERATION: &str = super::COMPUTE_ERROR_NO_ACCELERATION;
/// `health.reason`: `compute` is held and the node has reported nothing of it (never sent,
/// dropped as invalid, dropped by a restore).
pub const HEALTH_NOT_REPORTED: &str = "not_reported";
/// `health.reason`: the role is held and the node has not taken it yet.
pub const HEALTH_NOT_STARTED: &str = "not_started";
/// `health.reason`: the node reports a compute state of a later release.
pub const HEALTH_LATER_STATE: &str = "later_state";
/// `health.reason`: the node's membership of the store cannot be told
/// (`status.member_error`).
pub const HEALTH_MEMBER_ERROR: &str = "member_error";
/// `health.reason`: the removal record of `compute` cannot be read.
pub const HEALTH_REMOVAL_UNREADABLE: &str = "removal_unreadable";
/// `health.reason`: the node's copy of the store cannot catch up by itself
/// (`status.member_fault`, [`super::MEMBER_FAULT_CANNOT_CATCH_UP`]; #141).
pub const HEALTH_CANNOT_CATCH_UP: &str = super::MEMBER_FAULT_CANNOT_CATCH_UP;
/// `health.reason`: the customers' API does not run on this controller (`status.member_fault`,
/// [`super::MEMBER_FAULT_CUSTOMERS_API_NOT_RUNNING`]; #571). The `controller` role only, and after
/// every other error of it: a node with two shows the other one.
pub const HEALTH_CUSTOMERS_API_NOT_RUNNING: &str = super::MEMBER_FAULT_CUSTOMERS_API_NOT_RUNNING;
/// `health.reason`: the scheduler of the controller that leads places nothing, since the store
/// answers it no barrier, read or confirmation in time (`status.scheduler`,
/// [`super::SCHEDULER_STORE_UNANSWERED`]; #157 PR B2). On that controller's own node only.
pub const HEALTH_STORE_UNANSWERED: &str = super::SCHEDULER_STORE_UNANSWERED;
/// `health.reason`: the controller that leads has no scheduling program: nothing is placed
/// (`status.scheduler`, [`super::SCHEDULER_NOT_RUNNING`]; #144 S2-8c). On its own node only.
pub const HEALTH_SCHEDULER_NOT_RUNNING: &str = super::SCHEDULER_NOT_RUNNING;

/// Every health reason this release sets, the node's tokens apart (one a later release adds to
/// its compute `error` or its `member_fault` is shown as it comes). Only ever added to.
pub const HEALTH_REASONS: [&str; 15] = [
    HEALTH_WAITING,
    HEALTH_FORCE_WAITS,
    HEALTH_FORCED,
    HEALTH_NODE_STILL_HOLDS,
    HEALTH_NODE_OFFLINE,
    HEALTH_NO_ACCELERATION,
    HEALTH_NOT_REPORTED,
    HEALTH_NOT_STARTED,
    HEALTH_LATER_STATE,
    HEALTH_MEMBER_ERROR,
    HEALTH_REMOVAL_UNREADABLE,
    HEALTH_CANNOT_CATCH_UP,
    HEALTH_STORE_UNANSWERED,
    HEALTH_SCHEDULER_NOT_RUNNING,
    HEALTH_CUSTOMERS_API_NOT_RUNNING,
];

/// `placement.reason`, reserved (owner's decision Q264): a role that needs configuration before it
/// takes work. No role of this release needs one, and nothing sets it.
pub const PLACEMENT_NEEDS_CONFIGURATION: &str = "needs_configuration";

/// Every `placement.reason`: the health states that close a role (`from: health`), and the
/// reserved one. Only ever added to.
pub const PLACEMENT_REASONS: [&str; 5] = [
    "starting",
    "removing",
    "error",
    "unknown",
    PLACEMENT_NEEDS_CONFIGURATION,
];

/// One role of a node in `status.roles`: a role it holds, or one being removed from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleStatus {
    pub role: Role,
    /// For `compute` only (owner's decision Q265 c).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<RolePlacement>,
    /// Absent for `storage` and `gateway`, which do nothing yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<RoleHealth>,
}

/// A role's placement: as an administrator set it, and as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RolePlacement {
    /// The role's own entry (`eligible` without one).
    pub set: Placement,
    /// What decides: the stricter of the node's and the role's, then `ineligible` unless the
    /// role is `ready`.
    pub effective: Placement,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<PlacementFrom>,
    /// With `from: health`: the health's state.
    ///
    /// With `from: health`: the health's state ([`PLACEMENT_REASONS`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A role's health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleHealth {
    pub state: HealthState,
    /// Why, as a lowercase token; a later release may add others. Absent when the state says it
    /// all.
    ///
    /// A lowercase token ([`HEALTH_REASONS`], or the node's own `error` or `member_fault` token);
    /// absent when the state says it all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When it became so. Absent: not known.
    ///
    /// For `removing`, when the removal entered its state; otherwise when the node's report last
    /// changed (`status.compute_since`, `status.member_fault_since`) or the member record entered
    /// its state. Absent: not known.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub since: Option<time::OffsetDateTime>,
    /// `ready` `compute`: how many instances the node keeps, as it reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<u64>,
    /// `removing` `compute`: its removal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<HealthRemoval>,
    /// `removing` `compute`: how many instances still hold the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders: Option<u64>,
    /// The node is offline: the role's health as it was when it was last heard.
    ///
    /// The node is offline (#167 PR 7): the role's health as its record last gave it (`off`: the
    /// node keeps nothing of a role being removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<LastHealth>,
    /// With `last`: when the node was last heard; absent when it never was.
    ///
    /// With [`RoleHealth::last`]: when the leader last heard the node (`last_seen` of
    /// `status.reachability`); absent when it never did.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub last_time: Option<time::OffsetDateTime>,
    /// One sentence for a person; it may change in any release (scripts read the fields).
    pub message: String,
}

/// A role's last health while its node is offline: its state and reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LastHealth {
    pub state: HealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The removal of `compute` that a `removing` health is about.
///
/// The removal of `compute` a `removing` health stands for (`ComputeRemoval`, shown shorter).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HealthRemoval {
    pub number: u64,
    /// When an administrator asked to force it.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub forced: Option<time::OffsetDateTime>,
    /// When that force is due.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub force_at: Option<time::OffsetDateTime>,
    /// When the force started.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub started: Option<time::OffsetDateTime>,
}

impl RoleHealth {
    fn new(state: HealthState, reason: Option<&str>, message: String) -> Self {
        Self {
            state,
            reason: reason.map(str::to_owned),
            since: None,
            instances: None,
            removal: None,
            holders: None,
            last: None,
            last_time: None,
            message,
        }
    }

    fn since(self, since: Option<time::OffsetDateTime>) -> Self {
        Self { since, ..self }
    }
}

impl Node {
    /// The health of `role` on this node, from its record and the removals filled in
    /// `status.role_removals` (empty in a stored record, which the scheduler reads: there a role
    /// being removed is not held, see [`Node::takes_instances`]). `None`: the role has no entry
    /// (neither held nor being removed), or it is `storage` or `gateway`, which have no health in
    /// this release.
    /// It never reads `status.reachability`: the node offline (row 2) is the view's alone
    /// ([`roles_view`]), so no decision depends on it.
    pub fn health_of(&self, role: Role) -> Option<RoleHealth> {
        self.health_with(role, self.removal_of(role))
    }

    /// The removal of `role` in `status.role_removals`, if one is not over.
    fn removal_of(&self, role: Role) -> Option<&RoleRemoval> {
        self.status.role_removals.iter().find(|r| r.role == role)
    }

    /// [`Node::health_of`] with `removal` as the removal of `role` that is not over.
    fn health_with(&self, role: Role, removal: Option<&RoleRemoval>) -> Option<RoleHealth> {
        match role {
            Role::Compute => self.compute_health(removal),
            Role::Controller | Role::StandbyController => self.member_health(role, removal),
            Role::Storage | Role::Gateway => None,
        }
    }

    /// The table of `compute` (spec 5.3), but row 2, the node offline, which only the view applies
    /// ([`shown_health`]). The first row that matches.
    fn compute_health(&self, removal: Option<&RoleRemoval>) -> Option<RoleHealth> {
        use HealthState as H;
        // 1. A removal that is not over: the controller's own record.
        if let Some(r) = removal {
            let Some(c) = &r.compute else {
                return Some(RoleHealth::new(
                    H::Unknown,
                    Some(HEALTH_REMOVAL_UNREADABLE),
                    "unknown: the record of its removal cannot be read".into(),
                ));
            };
            let (reason, how) = match (c.force_started, c.force_asked) {
                (Some(_), _) => (HEALTH_FORCED, "its force started"),
                (None, Some(_)) => (HEALTH_FORCE_WAITS, "a force of it waits"),
                (None, None) => (HEALTH_WAITING, "it waits for the node"),
            };
            let holders = u64::try_from(c.holders.len()).unwrap_or(u64::MAX);
            return Some(RoleHealth {
                removal: Some(HealthRemoval {
                    number: c.number,
                    forced: c.force_asked,
                    force_at: c.force_at,
                    started: c.force_started,
                }),
                holders: Some(holders),
                since: Some(r.since),
                ..RoleHealth::new(
                    H::Removing,
                    Some(reason),
                    format!(
                        "removing: removal {}, {how}; {holders} instance(s) hold the node",
                        c.number
                    ),
                )
            });
        }
        let held = self.spec.roles.contains(&Role::Compute);
        let report = self.status.compute.as_ref();
        let since = self.status.compute_since;
        let health = match (held, report.map(|c| c.state)) {
            // 3, 4: held, and the node runs it.
            (true, Some(ComputeState::Active)) => match report.and_then(|c| c.error.as_deref()) {
                Some(e) if e == super::COMPUTE_ERROR_NO_ACCELERATION => RoleHealth::new(
                    H::Error,
                    Some(e),
                    "error: hardware acceleration not found".into(),
                ),
                Some(e) => {
                    RoleHealth::new(H::Error, Some(e), format!("error: the node reports {e}"))
                }
                None => {
                    let instances = report.and_then(|c| c.instances);
                    let message = match instances {
                        Some(n) => format!("ready, {n} instance(s)"),
                        None => "ready".into(),
                    };
                    RoleHealth {
                        instances,
                        ..RoleHealth::new(H::Ready, None, message)
                    }
                }
            },
            // 5: held, and the node has said nothing of it yet, or has not taken it yet.
            (true, None) => RoleHealth::new(
                H::Starting,
                Some(HEALTH_NOT_REPORTED),
                "starting: the node has not reported its compute side yet".into(),
            ),
            (true, Some(ComputeState::Off | ComputeState::Held)) => RoleHealth::new(
                H::Starting,
                Some(HEALTH_NOT_STARTED),
                "starting: the node has not taken the role yet".into(),
            ),
            // 6: not held, and the node still keeps its compute side (a report `active` too:
            // the node has not taken the roles without it yet).
            (false, Some(ComputeState::Held | ComputeState::Active)) => RoleHealth::new(
                H::Removing,
                Some(HEALTH_NODE_STILL_HOLDS),
                "removing: the role is taken away and the node still keeps its compute side".into(),
            ),
            // 7: a state of a later release.
            (_, Some(ComputeState::Unknown)) => RoleHealth::new(
                H::Unknown,
                Some(HEALTH_LATER_STATE),
                "unknown: the node reports a state of a later release".into(),
            ),
            // 8: neither held nor kept.
            (false, None | Some(ComputeState::Off)) => return None,
        };
        Some(health.since(since))
    }

    /// A member role (`controller`, `standby-controller`), from fields the API already shows, the
    /// node's `member_fault` and, for `controller`, the leader's `status.scheduler` among them:
    /// display only, no decision reads it.
    fn member_health(&self, role: Role, removal: Option<&RoleRemoval>) -> Option<RoleHealth> {
        use HealthState as H;
        if let Some(r) = removal {
            return Some(
                RoleHealth::new(
                    H::Removing,
                    None,
                    "removing: its removal is not over".into(),
                )
                .since(Some(r.since)),
            );
        }
        if !self.spec.roles.contains(&role) {
            return None;
        }
        if self.status.member_error.is_some() {
            return Some(RoleHealth::new(
                H::Error,
                Some(HEALTH_MEMBER_ERROR),
                "error: its membership of the store cannot be told".into(),
            ));
        }
        // The node's word (#141): shown, nothing decides from it. That it has no customers' API
        // comes last (below).
        let fault = self.status.member_fault.as_deref();
        if let Some(f) = fault.filter(|f| *f != HEALTH_CUSTOMERS_API_NOT_RUNNING) {
            let message = if f == HEALTH_CANNOT_CATCH_UP {
                "error: this controller's copy of the store cannot catch up by itself; see the \
                 admin guide, 'A controller that was away too long'"
                    .into()
            } else {
                format!("error: the node reports {f}")
            };
            return Some(
                RoleHealth::new(H::Error, Some(f), message).since(self.status.member_fault_since),
            );
        }
        // The leader's word about its own scheduler (#157 PR B2): shown, nothing decides from it.
        // The hold after a new lead is normal and short: it leaves the role as it is (Q358 b).
        if let Some(s) = self.status.scheduler.as_ref().filter(|s| {
            role == Role::Controller
                && s.state == super::SchedulerRunState::Paused
                && s.reason.as_deref() != Some(super::SCHEDULER_WAITING_FOR_NODES)
        }) {
            let reason = s.reason.as_deref().unwrap_or(HEALTH_STORE_UNANSWERED);
            let message = match reason {
                HEALTH_STORE_UNANSWERED => {
                    "error: the scheduler places nothing: the store answers it nothing in time; \
                     see the admin guide, 'A paused scheduler'"
                        .into()
                }
                HEALTH_SCHEDULER_NOT_RUNNING => {
                    "error: nothing is placed: the controller's scheduling program is not running; \
                     see the admin guide, 'A paused scheduler'"
                        .into()
                }
                _ => format!("error: the scheduler is paused: {reason}"),
            };
            return Some(RoleHealth::new(H::Error, Some(reason), message).since(s.since));
        }
        // The node's word again (#571): on a controller only.
        if let Some(f) = fault.filter(|_| role == Role::Controller) {
            let message = "error: the customers' API does not run on this controller; if it leads, \
                           there is none in the cluster: `journalctl -u torngat-controller-tenant` \
                           on the node says why; if the user torngat-tenant is missing, update \
                           the node's host image; see the admin guide, 'A controller without the \
                           customers' API'";
            return Some(
                RoleHealth::new(H::Error, Some(f), message.into())
                    .since(self.status.member_fault_since),
            );
        }
        let member = self
            .status
            .member
            .as_ref()
            .filter(|m| Some(m.kind) == role.member_kind());
        let Some(m) = member else {
            return Some(RoleHealth::new(
                H::Starting,
                Some(HEALTH_NOT_STARTED),
                "starting: it is not a member of the store yet".into(),
            ));
        };
        let health = match m.state {
            MemberState::Adding | MemberState::Learner => RoleHealth::new(
                H::Starting,
                None,
                format!("starting: its member of the store is {}", m.state.name()),
            ),
            MemberState::Ready | MemberState::Voter => RoleHealth::new(
                H::Ready,
                None,
                format!("ready: its member of the store is {}", m.state.name()),
            ),
            MemberState::Removing | MemberState::Removed => RoleHealth::new(
                H::Removing,
                None,
                format!("removing: its member of the store is {}", m.state.name()),
            ),
        };
        Some(health.since(Some(m.since)))
    }

    /// The effective placement of `role` (spec 5.1), computed at each placement and at each read,
    /// never written: what an administrator set ([`super::NodeSpec::configured_placement`], rows
    /// 1 and 2), then `ineligible` from the role's health unless it is `ready` (row 3, the
    /// derived placement). Only `compute` takes a placement in this release.
    /// A decision must call [`Self::takes_instances`]: a role but `compute` is not closed here.
    pub fn placement_of(&self, role: Role) -> EffectivePlacement {
        let set = self.spec.configured_placement(role);
        // Only `compute` takes work by its health: another role's is what was set.
        if role != Role::Compute || !set.state.is_eligible() {
            return set;
        }
        derived(set, self.health_of(role).as_ref())
    }

    /// Whether the scheduler may place a new instance on this node, from its record alone: it
    /// holds `compute`, the node's and the role's placement are `eligible`, and the node reports
    /// `compute` `active` with no `error` (the role is `ready`). It can only close a node.
    pub fn takes_instances(&self) -> bool {
        self.spec.roles.contains(&Role::Compute)
            && self.placement_of(Role::Compute).state.is_eligible()
    }
}

/// Row 3 of the effective placement: what an administrator set (`set`), closed from the role's
/// `health` unless it is `ready`.
fn derived(set: EffectivePlacement, health: Option<&RoleHealth>) -> EffectivePlacement {
    if !set.state.is_eligible() || health.is_some_and(|h| h.state == HealthState::Ready) {
        return set;
    }
    EffectivePlacement {
        state: Placement::Ineligible,
        from: Some(PlacementFrom::Health),
    }
}

/// The health the view shows of `role`: [`Node::health_of`], and while the node is recorded
/// `offline` (spec 5.3 row 2, 5.5; #167 PR 7) `unknown` / `node_offline`, with that health under
/// `last` and the leader's last heartbeat of the node as `last_time`. Row 1 comes before row 2: a
/// role being removed (the controller's own record) stays `removing`, with the node's last report
/// under `last` (`off` when it keeps nothing of the role). Display only: the one reader of
/// `status.reachability` outside the leader's pass, never asked by a decision.
fn shown_health(node: &Node, role: Role) -> Option<RoleHealth> {
    let health = node.health_of(role)?;
    let Some(offline) = node
        .status
        .reachability
        .as_ref()
        .filter(|r| r.state == ReachabilityState::Offline)
    else {
        return Some(health);
    };
    let removing = node.removal_of(role).is_some();
    let last = if removing {
        node.health_with(role, None)
    } else {
        Some(health.clone())
    };
    let last = last.map_or(
        LastHealth {
            state: HealthState::Off,
            reason: None,
        },
        |h| LastHealth {
            state: h.state,
            reason: h.reason,
        },
    );
    let shown = if removing {
        health
    } else {
        RoleHealth::new(
            HealthState::Unknown,
            Some(HEALTH_NODE_OFFLINE),
            format!("unknown: the node is offline; it was {}", last.state.name()),
        )
        .since(Some(offline.since))
    };
    Some(RoleHealth {
        last: Some(last),
        last_time: offline.last_seen,
        ..shown
    })
}

/// `status.roles` of `node`: each role it holds, and each one being removed (from
/// `status.role_removals`, filled first) or that the node still keeps, in [`Role::ALL`]'s order.
/// `compute` with its placement and its health, a member role with its health, `storage` and
/// `gateway` by their name alone.
pub fn roles_view(node: &Node) -> Vec<RoleStatus> {
    Role::ALL
        .into_iter()
        .filter_map(|role| {
            let health = shown_health(node, role);
            let listed = node.spec.roles.contains(&role) || health.is_some();
            listed.then(|| RoleStatus {
                role,
                placement: (role == Role::Compute).then(|| {
                    // The health above, not computed a second time.
                    let effective = derived(node.spec.configured_placement(role), health.as_ref());
                    let reason = match effective.from {
                        Some(PlacementFrom::Health) => Some(
                            health
                                .as_ref()
                                .map_or(HealthState::Unknown, |h| h.state)
                                .name()
                                .to_owned(),
                        ),
                        _ => None,
                    };
                    RolePlacement {
                        set: node.spec.own_placement(role),
                        effective: effective.state,
                        from: effective.from,
                        reason,
                    }
                }),
                health,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
