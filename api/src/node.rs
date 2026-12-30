//! Nodes and their hardware inventory.
//!
//! The inventory is typed and nested (node → NUMA node → devices, devices → child devices such as
//! SR-IOV VFs or GPU partitions) so the scheduler can express topology constraints like "a GPU
//! slice and a NIC VF on the same NUMA node".

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::meta::Object;

mod health;
pub use health::*;

pub type Node = Object<NodeSpec, NodeStatus>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "NodeRole"))]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Controller,
    Compute,
    Storage,
    Gateway,
    /// A copy of the store that never votes nor leads.
    ///
    /// A copy of the store that never votes nor leads: the node becomes a non-voting member of the
    /// store's Raft group ([`MemberKind::NonVoting`]). Its name is this one string, here only.
    #[serde(rename = "standby-controller")]
    StandbyController,
}

impl Role {
    /// Every role, in order.
    pub const ALL: [Role; 5] = [
        Role::Controller,
        Role::Compute,
        Role::Storage,
        Role::Gateway,
        Role::StandbyController,
    ];

    /// The kind of store member this role makes of a node through the API: `standby-controller`
    /// a non-voting member, `controller` a controller member (the first controller is made by
    /// `torngatd init`; one given the role later learns, gets the keys a leader needs, runs the
    /// controller's services and is then made a voter; taking the role away removes it from the
    /// voters, never the first controller's).
    pub fn member_kind(self) -> Option<MemberKind> {
        match self {
            Role::StandbyController => Some(MemberKind::NonVoting),
            Role::Controller => Some(MemberKind::Controller),
            Role::Compute | Role::Storage | Role::Gateway => None,
        }
    }

    /// Its name, as it is sent and shown (`controller`, `standby-controller`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Role::Controller => "controller",
            Role::Compute => "compute",
            Role::Storage => "storage",
            Role::Gateway => "gateway",
            Role::StandbyController => "standby-controller",
        }
    }
}

/// The port of a member's peer listener when the address given for it has none.
pub const PEER_PORT: u16 = 7445;

/// What a member of the group that keeps the store's copies may do.
///
/// Recorded in its member record, never in a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    /// May vote and lead.
    Controller,
    /// A copy of the store: never votes nor leads.
    NonVoting,
}

impl MemberKind {
    /// Its name, as it is stored and shown (`controller`, `non_voting`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::NonVoting => "non_voting",
        }
    }
}

/// Where a member of the store's Raft group is in its life. `removed` is for good: the record is
/// kept (its Raft id is never used again) and never changes again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MemberState {
    /// Recorded, not yet in the Raft group.
    Adding,
    /// In the Raft group without a vote.
    Learner,
    /// A learner ready to vote.
    Ready,
    /// In the Raft group with a vote.
    Voter,
    /// Being taken out of the Raft group.
    Removing,
    /// Out of the Raft group for good.
    Removed,
}

impl MemberState {
    /// Its name, as it is stored and shown (`learner`, `ready`, ...).
    pub fn name(self) -> &'static str {
        match self {
            Self::Adding => "adding",
            Self::Learner => "learner",
            Self::Ready => "ready",
            Self::Voter => "voter",
            Self::Removing => "removing",
            Self::Removed => "removed",
        }
    }
}

/// A node's membership of the group that keeps the store's copies.
///
/// Server-set (read from the record): never taken from the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MemberStatus {
    /// Its Raft id, never used for another member.
    pub id: u64,
    pub kind: MemberKind,
    pub state: MemberState,
    /// Its peer listener (`ip:port`), when one is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::schema::SocketAddress>")
    )]
    pub address: Option<std::net::SocketAddr>,
    /// When it entered its state.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub since: time::OffsetDateTime,
}

/// The members of the store's Raft group with their health (`GET /v1/platform/members`, operator
/// API): each record that is not removed, with what the answering controller's Raft says of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MemberList {
    pub members: Vec<MemberHealth>,
    /// The leader the answering controller knows of (its Raft id), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader: Option<u64>,
    /// Why the Raft fields are absent, when they are (the answering controller is not the leader:
    /// only the leader knows how far each member is).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raft_note: Option<String>,
    /// Ids of member records that cannot be read (left out of `members`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<u64>,
}

/// One member of [`MemberList`]: its record, and what the leader's Raft says of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MemberHealth {
    /// Its Raft id.
    pub id: u64,
    pub node: crate::Name,
    pub kind: MemberKind,
    pub state: MemberState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::schema::SocketAddress>")
    )]
    pub address: Option<std::net::SocketAddr>,
    /// When its record entered its state.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub since: time::OffsetDateTime,
    /// Its place in Raft's membership, as the leader sees it (absent when not answered by the
    /// leader).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raft_role: Option<RaftRole>,
    /// How many log entries it is behind the leader: the leader's last log index minus the last
    /// index the leader knows it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind: Option<u64>,
    /// Milliseconds since it last acknowledged the leader (absent: never, or not answered by the
    /// leader).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_contact_ms: Option<u64>,
    /// When the keys a leader needs were given to it (a controller member that does not vote;
    /// absent: never).
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub keys_sent: Option<time::OffsetDateTime>,
    /// The state of its removal: `requested`, `in_progress` or `failed`. Absent when none is on its
    /// way.
    ///
    /// For a record being removed, or removed while its removal is not over
    /// ([`RoleRemoval::state`]). A removed record is listed only while its removal is not over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<RemovalState>,
    /// While its removal is not over: what its machine may still hold.
    ///
    /// As [`RoleRemoval::may_hold`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub may_hold: Vec<String>,
    /// Why its removal's state cannot be told for sure.
    ///
    /// As [`RoleRemoval::error`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal_error: Option<String>,
    /// What its node reports of this membership; absent when the node's record is gone or cannot be
    /// read.
    ///
    /// As [`RoleRemoval::node_reports`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_reports: Option<String>,
}

/// Where the removal of a role from a node is (`status.role_removals`, the member list). Computed
/// from stored facts at each read: `failed` is not an end (still waiting, past the role's time
/// limit), and only `done` and `forced` end a removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RemovalState {
    /// The role was taken away; the controller's own part is not over (a member record still
    /// `removing`).
    Requested,
    /// The controller's part is over; the removal waits for the node to report the role's objects
    /// gone (a member record `removed` without its cleared mark).
    InProgress,
    /// In progress for longer than the role's time limit: still waiting, and still ends by itself
    /// once the node reports.
    Failed,
    /// The role's objects are gone.
    Done,
    /// An administrator ended the wait.
    Forced,
}

/// A removal of a role from a node: one that is not over, or one that ended.
///
/// A removal of a role from a node: one that is not over (`status.role_removals`, `GET
/// /v1/platform/roleRemovals`), or one that ended (`GET /v1/platform/roleRemovals?state=ended`, the
/// answer of an administrator's force or forget). Server-set: computed at each read from the member
/// records, their cleared marks and the node's own report, never taken from the agent nor stored
/// with the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleRemoval {
    /// The node, where the entry is listed apart from it (`GET /v1/platform/roleRemovals`, the
    /// answer of force and forget); absent in the node's own `status.role_removals`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<crate::Name>,
    /// The role being removed (`controller` or `standby-controller`: its member record's kind).
    pub role: Role,
    pub state: RemovalState,
    /// When it entered its state. For a removal of `compute` whose record cannot be read (`error`
    /// set) it says nothing: 1970-01-01T00:00:00Z.
    ///
    /// When it entered its state: for a member role, when its record entered its state (for one
    /// that ended, when its record became `removed`; for one a restore ended while its record was
    /// still `removing`, when it became `removing`: `ended` says when the restore marked it). For a
    /// removal of `compute` whose record cannot be read (`error` set), the epoch
    /// (1970-01-01T00:00:00Z): no time is known, and the field means nothing.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub since: time::OffsetDateTime,
    /// When it is shown failed if it still waits then; absent while it has no time limit (a
    /// member record still `removing`).
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub limit: Option<time::OffsetDateTime>,
    /// For a member role: its member record's Raft id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<u64>,
    /// What the node reports of that membership: `held`, `clearing:<reason>`, `cleared`, `nothing`,
    /// `unknown_parts` or `not_reported`. It is shown only: the node's word does not end a removal.
    /// Absent where the report is not read.
    ///
    /// What the node reports of that membership, as a token: [`NODE_REPORTS_HELD`],
    /// `clearing:<reason>` ([`NODE_REPORTS_CLEARING`]), [`NODE_REPORTS_CLEARED`],
    /// [`NODE_REPORTS_NOTHING`], [`NODE_REPORTS_UNKNOWN_PARTS`] or [`NODE_REPORTS_NONE`]. The
    /// node's word, shown: what ends a removal is the leader's cleared mark. Absent where the
    /// node's report is not read (the answer of force and forget), and where its node record is
    /// gone or cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_reports: Option<String>,
    /// What the node's machine may still hold of the role: `store`, `member_keys`, `ca_key` or
    /// `platform_key`; a later release may add others. For a removal that ended: only one that an
    /// administrator forced or forgot, until its node reports that it holds nothing.
    ///
    /// What the node's machine may still hold of the role: [`MAY_HOLD_STORE`],
    /// [`MAY_HOLD_MEMBER_KEYS`], and for a controller [`MAY_HOLD_CA_KEY`] and
    /// [`MAY_HOLD_PLATFORM_KEY`]. A lowercase token each, so that one added later reads here too.
    /// For a removal that ended: only one an administrator forced or forgot, until its node reports
    /// that membership cleared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub may_hold: Vec<String>,
    /// Why its state cannot be told for sure: something that is recorded of it cannot be read.
    ///
    /// Why its state cannot be told for sure: a cleared mark that cannot be read, which decides
    /// nothing (the state shown is computed without it); for `compute`, a removal record that
    /// cannot be read (its other fields then tell nothing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// For a removal that ended: how (`reported`, `never_joined`, `restore`, `forced`, `forgotten`
    /// or, for `compute`, `done`); a later release may add others.
    ///
    /// For a removal that ended: how, as a token ([`HOW_REPORTED`], [`HOW_NEVER_JOINED`],
    /// [`HOW_RESTORE`], [`HOW_FORCED`], [`HOW_FORGOTTEN`]), so that one added later reads here too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    /// For a removal an administrator forced or forgot: who did it, when it is known. The
    /// fingerprint of an administrator key (`torngatk1-sha256:<64 lowercase hex>`), or what a
    /// person is called and, in brackets, the uid of their identity provider:
    /// `user:platform/corp/"ann" (<uuid>)`. To be read, not compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// For a removal that ended: when (on the clock of the controller that ended it).
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub ended: Option<time::OffsetDateTime>,
    /// For a removal of `compute` (#240 RR-6): its number, its force, and what still holds the
    /// node. Absent for a member role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute: Option<ComputeRemoval>,
}

/// What there is to know of a removal of `compute`.
///
/// What [`RoleRemoval::compute`] shows of a removal of `compute`, from its removal record and the
/// instances assigned to the node. Server-set, display only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ComputeRemoval {
    /// Its number, from 1: what `forceRemoveRole` and `cancelForceRemoveRole` name.
    pub number: u64,
    /// When an administrator last asked to force it (`by` names whose key); absent: no force
    /// asked, or withdrawn.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub force_asked: Option<time::OffsetDateTime>,
    /// When that force is due: its request's time plus its wait. The leader starts it at its
    /// first round from then on.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub force_at: Option<time::OffsetDateTime>,
    /// When the leader started the force: the node stops every guest on it; nothing changes the
    /// force from then on.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub force_started: Option<time::OffsetDateTime>,
    /// The instances still assigned to the node, which hold it (for a removal that is not over).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holders: Vec<RemovalHolder>,
}

/// An instance that holds a node whose `compute` is being removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemovalHolder {
    /// `<org>/<project>/<instance>`.
    pub instance: String,
    /// It has disks, on that node: after a force it waits for the node, its disks kept.
    pub disks: bool,
}

/// The longest wait of a force of `compute`, in seconds (`ForceRemoveRole::wait_seconds`, owner's
/// decision Q238 (2) a): 24 hours.
pub const FORCE_WAIT_MAX_SECONDS: u64 = 86_400;

/// The wait of a force of `compute` asked without one, in seconds (Q238 (1) b): 60 minutes, set
/// by the server.
pub const FORCE_WAIT_DEFAULT_SECONDS: u64 = 3_600;

/// `how`: the node reported that membership cleared.
pub const HOW_REPORTED: &str = "reported";
/// `how`: no peer key was ever pinned for the member (it never joined) and its node reports
/// holding nothing.
pub const HOW_NEVER_JOINED: &str = "never_joined";
/// `how`: a restore made a new cluster, which waits for no node of the old one.
pub const HOW_RESTORE: &str = "restore";
/// `how`: an administrator forced the removal (`torngat node force-remove`).
pub const HOW_FORCED: &str = "forced";
/// `how`: an administrator forgot the membership (`torngat member remove`).
pub const HOW_FORGOTTEN: &str = "forgotten";
/// `how`, of a removal of `compute`: nothing was left on the node, by the controller's own facts
/// and the node's report (#240 RR-6). Its forced end is [`HOW_FORCED`].
pub const HOW_DONE: &str = "done";

/// The removals of roles from nodes (`GET /v1/platform/roleRemovals`, operator API): those that are
/// not over, or with `?state=ended` those that ended, of every node, records whose node record is
/// gone included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleRemovalList {
    pub removals: Vec<RoleRemoval>,
}

/// Body of `POST /v1/platform/nodes/{node}:forceRemoveRole` (operator API): ends the wait for the
/// removal the caller saw. For a member role (`controller`, `standby-controller`), `member` names
/// its member record (one id per call); for `compute`, `number` names its removal. A stale view
/// never forces another removal: an id or a number that is not one that waits is refused. A service
/// account is refused, whatever its roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ForceRemoveRole {
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    /// Forget when the node last reported its membership before the wait is ended: for a node whose
    /// report has a time far ahead, as its removal is otherwise refused until it reports again. The
    /// node is then made a member only once it has reported again. Absent: false.
    ///
    /// Clear the node's stored report time (`status.membership_time`) before the wait is ended
    /// (`--drop-report-time`; #240, owner's decision Q140 c): for a node whose report was stamped
    /// by a leader with a clock far ahead, which the controller otherwise refuses to end until it
    /// reports again. The node is then made a member only once it has reported again. Absent:
    /// false, and not written, so the body is the same as before for an earlier server (which
    /// refuses the field, as any unknown one).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop_report_time: bool,
    /// For `compute` only: how long the removal goes on waiting for its instances before the force
    /// starts, in seconds, from this request: 0 to 86400, 3600 if absent. A request while the force
    /// waits replaces it, counted from the new request.
    ///
    /// For `compute` only (#240 RR-6, owner's decisions Q235, Q238): how long the removal goes on
    /// waiting for its instances before the force starts, in seconds, from this request: 0 to
    /// [`FORCE_WAIT_MAX_SECONDS`]. Absent: [`FORCE_WAIT_DEFAULT_SECONDS`], set by the server. A
    /// request while the force waits replaces it, counted from the new request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_seconds: Option<u64>,
}

impl ForceRemoveRole {
    /// `member` (above 0) for a member role, and only for one; `number` (above 0) for `compute`,
    /// and only for it; no other role has a removal to force. `drop_report_time` only for a member
    /// role: a compute removal does not wait for a membership report.
    pub fn validate(&self) -> Result<(), String> {
        let role = self.role.name();
        match self.wait_seconds {
            Some(_) if self.role != Role::Compute => {
                return Err(format!(
                    "`wait_seconds` is for compute: the removal of {role} is forced at once"
                ));
            }
            Some(w) if w > FORCE_WAIT_MAX_SECONDS => {
                return Err(format!(
                    "`wait_seconds` is 0 to {FORCE_WAIT_MAX_SECONDS} (24 hours)"
                ));
            }
            _ => {}
        }
        if self.drop_report_time && self.role.member_kind().is_none() {
            return Err(format!(
                "`drop_report_time` is for a member role (controller, standby-controller): the \
                 removal of {role} does not wait for a membership report"
            ));
        }
        match (self.role.member_kind(), self.member, self.number) {
            (Some(_), Some(m), None) if m > 0 => Ok(()),
            (Some(_), _, _) => Err(format!(
                "the removal of {role} is forced by its member id: give `member` (above 0) and no \
                 `number`"
            )),
            (None, None, Some(n)) if n > 0 && self.role == Role::Compute => Ok(()),
            (None, _, _) if self.role == Role::Compute => Err(
                "the removal of compute is forced by its number: give `number` (above 0) and no \
                 `member`"
                    .into(),
            ),
            (None, _, _) => Err(format!("the role {role} has no removal to force")),
        }
    }
}

/// Body of `POST /v1/platform/nodes/{node}:cancelForceRemoveRole` (operator API, #240 RR-6, owner's
/// decision Q239 c): withdraws the force of `compute`'s removal `number` while it waits; the
/// removal is a normal one again. Refused once the force has started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CancelForceRemoveRole {
    pub role: Role,
    pub number: u64,
}

impl CancelForceRemoveRole {
    /// `compute`, whose removal has a force with a wait, and a number above 0.
    pub fn validate(&self) -> Result<(), String> {
        if self.role != Role::Compute {
            return Err(format!(
                "the role {} has no force that waits: only that of compute can be withdrawn",
                self.role.name()
            ));
        }
        if self.number == 0 {
            return Err("`number` is a removal's number, above 0".into());
        }
        Ok(())
    }
}

/// Body of `POST /v1/platform/members/{node}:remove` (operator API): ends the wait for member
/// `member` of that node (one id per call) without its node's word.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RemoveMember {
    pub member: u64,
    /// Forget when the node last reported its membership before the wait is ended: for a node whose
    /// report has a time far ahead, as its removal is otherwise refused until it reports again. The
    /// node is then made a member only once it has reported again. Absent: false.
    ///
    /// Clear the node's stored report time (`status.membership_time`) before the wait is ended
    /// (`--drop-report-time`; #240, owner's decision Q140 c): for a node whose report was stamped
    /// by a leader with a clock far ahead, which the controller otherwise refuses to end until it
    /// reports again. The node is then made a member only once it has reported again. Absent:
    /// false, and not written, so the body is the same as before for an earlier server (which
    /// refuses the field, as any unknown one).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop_report_time: bool,
}

impl RemoveMember {
    /// A member id above 0.
    pub fn validate(&self) -> Result<(), String> {
        if self.member == 0 {
            return Err("`member` is a member id, above 0".into());
        }
        Ok(())
    }
}

/// `node_reports`: the node reports that it holds a membership (this one or another).
pub const NODE_REPORTS_HELD: &str = "held";
/// `node_reports`, the prefix of `clearing:<reason>`: the node ended a membership and has not
/// cleared it yet ([`ClearingMembership::reason`]).
pub const NODE_REPORTS_CLEARING: &str = "clearing";
/// `node_reports`: the node reports that it cleared a membership at this member's id or above,
/// of some cluster: the API does not compare the cluster; the leader's removal pass does, before
/// it writes a mark.
pub const NODE_REPORTS_CLEARED: &str = "cleared";
/// `node_reports`: the node reports that it holds nothing, and has not reported this membership
/// cleared (for example one that ended under an earlier release, which wrote no mark on the node).
pub const NODE_REPORTS_NOTHING: &str = "nothing";
/// `node_reports`: the node's report has a part this release does not know: it is read neither as
/// cleared nor as holding nothing.
pub const NODE_REPORTS_UNKNOWN_PARTS: &str = "unknown_parts";
/// `node_reports`: no report (a node of an earlier release, or a `node.json` the node could not
/// read: see the node's log).
pub const NODE_REPORTS_NONE: &str = "not_reported";

/// `may_hold`: a copy of the store.
pub const MAY_HOLD_STORE: &str = "store";
/// `may_hold`: every key of its member directory (its member key, and the API key of a controller
/// member).
pub const MAY_HOLD_MEMBER_KEYS: &str = "member_keys";
/// `may_hold`: the cluster CA's key (`pki/ca.key`).
pub const MAY_HOLD_CA_KEY: &str = "ca_key";
/// `may_hold`: the platform key (`keys/platform.key`).
pub const MAY_HOLD_PLATFORM_KEY: &str = "platform_key";

impl MemberKind {
    /// The role that makes a node a member of this kind.
    pub fn role(self) -> Role {
        match self {
            Self::Controller => Role::Controller,
            Self::NonVoting => Role::StandbyController,
        }
    }

    /// What a node may still hold of a membership of this kind until it cleared it
    /// ([`RoleRemoval::may_hold`]): a copy of the store and its member keys, and for a controller
    /// the cluster CA's key and the platform key.
    pub fn may_hold(self) -> Vec<String> {
        let mut held = vec![MAY_HOLD_STORE, MAY_HOLD_MEMBER_KEYS];
        if self == Self::Controller {
            held.extend([MAY_HOLD_CA_KEY, MAY_HOLD_PLATFORM_KEY]);
        }
        held.into_iter().map(str::to_owned).collect()
    }
}

/// A member's place in Raft's membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RaftRole {
    Leader,
    Voter,
    Learner,
    /// Recorded, not in Raft's membership (being added, or taken out).
    NotInRaft,
}

/// What the controller tells a node of its membership of the store's Raft group, in the node's
/// `Sync` stream (kind `MEMBER`, one object per node). Control protocol only: never on an API
/// route. Read from the member records, never from what a node reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MemberInstruction {
    /// The node's Raft id (its member record's).
    pub id: u64,
    /// The cluster uid of the store (32 lowercase hex digits).
    pub cluster_uid: String,
    pub kind: MemberKind,
    pub action: MemberAction,
    /// Its own peer listener, as its member record holds it (`join` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::schema::SocketAddress>")
    )]
    pub address: Option<std::net::SocketAddr>,
    /// The leader it takes its first data from, once (`join` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader: Option<MemberLeader>,
    /// A controller member that holds the keys (its record `ready`): it is to run the controller's
    /// services (`node.json`'s role becomes the controller's), before the leader makes it a voter.
    /// Absent: false. A node of an earlier release refuses an instruction that holds it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub run_controller: bool,
}

/// What a node does with its membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MemberAction {
    /// Become the member `id` (a non-voting one, or a controller that does not vote yet): an empty
    /// store, the peer listener, and its first data from the leader named.
    Join,
    /// The member `id` is removed for good: stop its store and wipe it and its member keys.
    Leave,
}

/// A member as another member first knows it: its Raft id, its node, its peer listener and the
/// SHA-256 of the peer key pinned for it (the key its peer certificate is for).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MemberLeader {
    pub id: u64,
    pub node: crate::Name,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::SocketAddress"))]
    pub address: std::net::SocketAddr,
    pub spki_sha256: String,
}

/// `s` is `n` lowercase hex digits.
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl MemberInstruction {
    /// Checks what a node acts on: ids not 0, a join never of the first member's id (1, made by
    /// `init` as a voter: a leave may name it, once a restore ended that record), a uid and a key
    /// hash of their form, a join (of a non-voting member, or of a controller that does not vote
    /// yet) with its own address and a leader other than itself, both addresses ones other members
    /// can reach ([`peer_address`]), a leave without either; `run_controller` only on a join of a
    /// controller.
    pub fn validate(&self) -> Result<(), InventoryError> {
        let ok = self.id > 0
            && (self.id > 1 || self.action == MemberAction::Leave)
            && lower_hex(&self.cluster_uid, 32)
            && (!self.run_controller
                || (self.kind == MemberKind::Controller && self.action == MemberAction::Join))
            && match (self.action, &self.leader, self.address) {
                (MemberAction::Join, Some(l), Some(a)) => {
                    peer_address(a)
                        && peer_address(l.address)
                        && l.id > 0
                        && l.id != self.id
                        && lower_hex(&l.spki_sha256, 64)
                }
                (MemberAction::Leave, None, None) => true,
                _ => false,
            };
        if ok {
            Ok(())
        } else {
            Err(InventoryError::BadMemberInstruction)
        }
    }
}

/// The controllers a node may dial, which the controller that leads sends every node in its
/// `Sync` stream (kind `CONTROLLERS`, one object per node, the same for all). Control protocol
/// only: operator information, never on an API route. Read from the member records, never from
/// what a node reports.
///
/// A small JSON value with a format version. Unlike [`MemberInstruction`], fields this release
/// does not know are ignored (a later release may add some), and an entry of a kind it does not
/// know is skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControllerList {
    /// [`ControllerList::VERSION`].
    pub version: u32,
    pub controllers: Vec<ListedController>,
}

/// One controller of a [`ControllerList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ListedController {
    pub node: crate::Name,
    /// Its Raft id (its member record's).
    pub id: u64,
    pub kind: ListedKind,
    /// Its control endpoint: the IP address of its member record's peer address, at the control
    /// port.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::SocketAddress"))]
    pub address: std::net::SocketAddr,
    /// It serves nodes their `Sync` stream though it may not lead (#144 7d): set only for a
    /// voting controller while the cluster's setting `platform/settings/nodestreams` says
    /// `voters`. Absent means `false`, and `false` is not written, so a list with no such entry
    /// is the bytes of the release before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub streams: bool,
}

/// What a listed member is. A kind added later reads as [`ListedKind::Unknown`] on this release,
/// which skips the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
pub enum ListedKind {
    /// A voting controller, or one being removed.
    Controller,
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Unknown,
}

impl ControllerList {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// Most controllers listed.
    pub const MAX: usize = 16;

    /// The port of every controller's control endpoint.
    pub const CONTROL_PORT: u16 = 7443;

    /// Whether `a` is an address a node may dial as a controller's control endpoint: one other
    /// machines reach ([`peer_address`]) at [`ControllerList::CONTROL_PORT`]; with `loopback`
    /// (tests that run every controller on one machine), also a loopback address at any port
    /// but 0. For a list's entries and a refusal's hint alike.
    pub fn endpoint(a: std::net::SocketAddr, loopback: bool) -> bool {
        (peer_address(a) && a.port() == Self::CONTROL_PORT)
            || (loopback && a.ip().is_loopback() && a.port() != 0)
    }

    /// The control endpoints a node may dial, in the list's order: only from a list of this
    /// version, of 1 to [`ControllerList::MAX`] entries, ids not 0, nodes, ids and addresses each
    /// listed once, every address a control endpoint ([`ControllerList::endpoint`]), and at least
    /// one entry of a kind this release knows. Any fault refuses the whole list.
    pub fn addresses(&self, loopback: bool) -> Result<Vec<std::net::SocketAddr>, InventoryError> {
        let n = self.controllers.len();
        let distinct = |set: BTreeSet<String>| set.len() == n;
        let reachable = |a| Self::endpoint(a, loopback);
        let ok = self.version == Self::VERSION
            && (1..=Self::MAX).contains(&n)
            && self
                .controllers
                .iter()
                .all(|c| c.id > 0 && reachable(c.address))
            && distinct(
                self.controllers
                    .iter()
                    .map(|c| c.node.to_string())
                    .collect(),
            )
            && distinct(self.controllers.iter().map(|c| c.id.to_string()).collect())
            && distinct(
                self.controllers
                    .iter()
                    .map(|c| c.address.to_string())
                    .collect(),
            );
        let known: Vec<std::net::SocketAddr> = self
            .controllers
            .iter()
            .filter(|c| c.kind == ListedKind::Controller)
            .map(|c| c.address)
            .collect();
        if ok && !known.is_empty() {
            Ok(known)
        } else {
            Err(InventoryError::BadControllerList)
        }
    }
}

/// What a node is told of its own roles, which the controller that leads sends it in its `Sync`
/// stream (kind `ROLES`, one object per node): the roles of its node record, which an
/// administrator alone sets, never from what a node reports. Control protocol only. The node
/// keeps it on disk (`roles.json`) and runs its guest paths (the QEMU runtime, the instance
/// network, the console) only with [`Role::Compute`].
///
/// A small JSON value with a format version. As in [`ControllerList`], fields this release does
/// not know are ignored, and so is a role name it does not know (a later release may add some):
/// a node does not run what it does not know.
///
/// It also carries the removals of the node's roles ([`NodeRoles::removals`], #240 RR-5), from
/// the node's record and its removal record alone, never from what a node reports. Absent, and
/// then not written, when there is none: roles without a removal are written as before, and a
/// node of the previous release ignores the field. The version stays 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRoles {
    /// [`NodeRoles::VERSION`].
    pub version: u32,
    #[serde(deserialize_with = "known_roles")]
    pub roles: BTreeSet<Role>,
    /// The removals of its roles the node is told of. An entry for a role name this release does
    /// not know is left out.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "known_removals"
    )]
    pub removals: Vec<RemovalTold>,
}

/// A removal of one of a node's roles, as the node is told it ([`NodeRoles::removals`]): the
/// role, the removal's number, and whether its force has started. A node is told nothing of a
/// force that waits, nor of its time. Written as it is; read only through `known_removals`
/// (which skips a role this release does not know), so it has no `Deserialize` of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RemovalTold {
    pub role: Role,
    /// The removal's number (from 1), as its record has it.
    pub number: u64,
    /// The force of this removal has started. For `compute` the node then stops every guest on
    /// it, through systemd. Read as `false` when absent (`known_removals`).
    pub forced: bool,
}

impl NodeRoles {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// Most role names read, and most removals; more refuse the value.
    pub const MAX: usize = 64;

    /// `roles`, in this format, with no removal.
    pub fn new(roles: BTreeSet<Role>) -> Self {
        Self {
            version: Self::VERSION,
            roles,
            removals: Vec::new(),
        }
    }

    /// Checks what a node acts on: this version only; at most one removal per role, each with a
    /// number above 0 and of a role the node is not told it holds.
    pub fn validate(&self) -> Result<(), InventoryError> {
        let mut seen = BTreeSet::new();
        let removals = self
            .removals
            .iter()
            .all(|r| r.number > 0 && !self.roles.contains(&r.role) && seen.insert(r.role));
        if self.version == Self::VERSION && removals {
            Ok(())
        } else {
            Err(InventoryError::BadNodeRoles)
        }
    }

    /// The node runs its guest paths.
    pub fn compute(&self) -> bool {
        self.roles.contains(&Role::Compute)
    }

    /// The removal of `compute` the node is told of, if any.
    pub fn compute_removal(&self) -> Option<&RemovalTold> {
        self.removals.iter().find(|r| r.role == Role::Compute)
    }

    /// The number of the removal of `compute` whose force has started, if any: the node sweeps
    /// its guests for it.
    pub fn compute_forced(&self) -> Option<u64> {
        self.compute_removal()
            .filter(|r| r.forced)
            .map(|r| r.number)
    }
}

/// The removals of a list, those of a role name this release does not know left out; at most
/// [`NodeRoles::MAX`] entries.
fn known_removals<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<RemovalTold>, D::Error> {
    /// An entry as sent, its role as text.
    #[derive(Deserialize)]
    struct Sent {
        role: String,
        number: u64,
        #[serde(default)]
        forced: bool,
    }
    let sent: Vec<Sent> = Vec::deserialize(d)?;
    if sent.len() > NodeRoles::MAX {
        return Err(serde::de::Error::custom("too many removals"));
    }
    Ok(sent
        .into_iter()
        .filter_map(|s| {
            Some(RemovalTold {
                role: role_named(&s.role)?,
                number: s.number,
                forced: s.forced,
            })
        })
        .collect())
}

/// The role of `name`, if this release knows it.
fn role_named(name: &str) -> Option<Role> {
    use serde::de::IntoDeserializer;
    let name: serde::de::value::StrDeserializer<'_, serde::de::value::Error> =
        name.into_deserializer();
    Role::deserialize(name).ok()
}

/// The roles of a list of names, those this release does not know left out; at most
/// [`NodeRoles::MAX`] names.
fn known_roles<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeSet<Role>, D::Error> {
    let names: Vec<String> = Vec::deserialize(d)?;
    if names.len() > NodeRoles::MAX {
        return Err(serde::de::Error::custom("too many roles"));
    }
    Ok(names.iter().filter_map(|n| role_named(n)).collect())
}

/// What a node is told of the operator's suspensions, which the controller sends it in its `Sync`
/// stream (kind `HOLDS`, one object per node, also when it names nothing): the suspended
/// organizations and projects that have an instance on the node, in name order. The node runs no
/// instance under one of them, whatever its instance object says. Control protocol only; never a
/// suspension's reason, nor who made it.
///
/// A small JSON value with a format version. Fields this release does not know are ignored, and
/// a level it does not know is `stopped`, the strictest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHolds {
    /// [`NodeHolds::VERSION`].
    pub v: u32,
    pub orgs: Vec<HeldOrg>,
    pub projects: Vec<HeldProject>,
}

/// A suspended organization, as a node is told it ([`NodeHolds::orgs`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOrg {
    pub org: crate::Name,
    pub level: HoldLevel,
}

/// A suspended project, as a node is told it ([`NodeHolds::projects`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldProject {
    pub org: crate::Name,
    pub project: crate::Name,
    pub level: HoldLevel,
}

/// How far a suspension goes, as a node is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum HoldLevel {
    /// The instances are stopped, and none starts. Any level this release does not know is read
    /// as this one.
    #[serde(other)]
    Stopped,
}

impl Default for NodeHolds {
    /// Nothing suspended.
    fn default() -> Self {
        Self {
            v: Self::VERSION,
            orgs: Vec::new(),
            projects: Vec::new(),
        }
    }
}

impl NodeHolds {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// Checks what a node acts on: this version only.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.v == Self::VERSION {
            Ok(())
        } else {
            Err(InventoryError::BadNodeHolds)
        }
    }

    /// Whether what is in `scope` is suspended: by its project's suspension or its organization's.
    pub fn covers(&self, scope: &crate::Scope) -> bool {
        use crate::Scope;
        let org_held = |org: &crate::Name| self.orgs.iter().any(|h| h.org == *org);
        match scope {
            Scope::Platform => false,
            Scope::Organization { org } => org_held(org),
            Scope::Project { org, project } => {
                org_held(org)
                    || self
                        .projects
                        .iter()
                        .any(|h| h.org == *org && h.project == *project)
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodeSpec {
    /// The roles that the node is meant to have. Only an administrator's key can give it `controller`
    /// or `standby-controller`.
    ///
    /// The permission of that is `platform.nodes.makeController`, which no role holds.
    pub roles: BTreeSet<Role>,
    /// The address (`ip:port`) at which the other members of the store's group reach the node once
    /// it is one of them (a role such as `standby-controller`), set by an administrator. Absent:
    /// the address that the node connects from, at port 7445.
    ///
    /// The address (`ip:port`) of the node's peer listener when it becomes a member of the store's
    /// Raft group (a role such as `standby-controller`), set by an administrator. `None`: the
    /// address the node's control connection comes from ([`NodeStatus::control_address`]), at port
    /// [`PEER_PORT`]. Read when the member record is made; never from what a node reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<crate::schema::SocketAddress>")
    )]
    pub peer_address: Option<std::net::SocketAddr>,
    /// Name of the node's profile (image flavour, kernel command line, reserved CPUs). Absent: the
    /// default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<crate::Name>,
    /// Whether new work is placed on the node, set by an administrator. Not in an answer when
    /// `eligible`. `maintenance` is refused for now.
    ///
    /// Whether new work is placed on the node, set by an administrator (#167, owner's decisions
    /// Q256, Q257 a): the parent of every role's ([`NodeSpec::configured_placement`]). Not written
    /// when `eligible`. `maintenance` is refused by this release's update (Q258 a).
    #[serde(default, skip_serializing_if = "Placement::is_eligible")]
    pub placement: Placement,
    /// The placement of a role that the node holds, set by an administrator: only `compute` takes
    /// one for now. A role with no entry is `eligible`.
    ///
    /// The placement of a role the node holds, set by an administrator: only `compute` takes one in
    /// this release (Q265 c). A role with no entry is `eligible`; an entry `eligible` is not
    /// stored. An entry goes in the write that takes its role away (Q264), so a stored entry names
    /// a role the node holds; a reader ignores one that does not.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "crate::schema::ByRole<Placement>")
    )]
    pub role_placement: BTreeMap<Role, Placement>,
    /// The version of the host OS image that this node is meant to run (`year.release.revision`),
    /// set by an administrator. Absent: none. Nothing acts on it yet.
    ///
    /// The host OS image version this node is meant to run (`year.release.revision`), set by an
    /// administrator only: a node reads its own through the control call `GetHostTarget` and
    /// nothing a node sends changes it. `None` = no target. Nothing acts on it yet (issue 87).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_version: Option<String>,
}

impl NodeSpec {
    /// Validates what an administrator sets: the target host version is version text, bounded.
    /// The release grammar itself is the version type's, outside this crate.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if let Some(v) = &self.host_version
            && !version_text(v)
        {
            return Err(InventoryError::BadHostVersion);
        }
        if let Some(a) = self.peer_address
            && !peer_address(a)
        {
            return Err(InventoryError::BadPeerAddress);
        }
        // What this release takes of a placement (Q258 a, Q265 c); the update checks the roles
        // held against the stored record.
        let mut set = std::iter::once(&self.placement).chain(self.role_placement.values());
        if set.any(|p| *p == Placement::Maintenance) {
            return Err(InventoryError::MaintenanceNotInRelease);
        }
        if self.role_placement.keys().any(|r| *r != Role::Compute) {
            return Err(InventoryError::RolePlacementNotCompute);
        }
        Ok(())
    }

    /// The effective placement of `role` on this node, from what an administrator set: the
    /// stricter of the node's and the role's, in the order `eligible` < `ineligible` <
    /// `maintenance` (owner's decision Q256), the node's named on a tie. An entry for a role the
    /// node does not hold is ignored. Computed at each read, never written. Rows 1 and 2 of a
    /// role's effective placement: [`Node::placement_of`] adds its health (#167 PR 6).
    pub fn configured_placement(&self, role: Role) -> EffectivePlacement {
        match (self.placement, self.own_placement(role)) {
            (node, own) if !node.is_eligible() && node >= own => EffectivePlacement {
                state: node,
                from: Some(PlacementFrom::Node),
            },
            (_, own) if !own.is_eligible() => EffectivePlacement {
                state: own,
                from: Some(PlacementFrom::Role),
            },
            _ => EffectivePlacement::default(),
        }
    }

    /// The entry of `role` as an administrator set it: `eligible` without one, and for a role the
    /// node does not hold (a reader ignores such an entry).
    pub fn own_placement(&self, role: Role) -> Placement {
        self.role_placement
            .get(&role)
            .filter(|_| self.roles.contains(&role))
            .copied()
            .unwrap_or_default()
    }

    /// Whether what an administrator set lets the scheduler place a new instance here: the node
    /// holds `compute` and its placement and that of `compute` are `eligible`. The scheduler also
    /// wants the role `ready` ([`Node::takes_instances`]). It can only close a node.
    pub fn configured_to_take_instances(&self) -> bool {
        self.roles.contains(&Role::Compute)
            && self.configured_placement(Role::Compute).state.is_eligible()
    }

    /// Takes out each placement entry of a role the node does not hold: the server's own drop, in
    /// the write that takes the role away (Q264). Whether one was taken out.
    pub fn drop_unheld_placements(&mut self) -> bool {
        let before = self.role_placement.len();
        let roles = &self.roles;
        self.role_placement.retain(|r, _| roles.contains(r));
        self.role_placement.len() != before
    }

    /// The placement entries of the roles in `roles` (to compare two specs on the roles of one).
    pub fn placements_within(&self, roles: &BTreeSet<Role>) -> BTreeMap<Role, Placement> {
        self.role_placement
            .iter()
            .filter(|(r, _)| roles.contains(r))
            .map(|(r, p)| (*r, *p))
            .collect()
    }
}

/// Whether new work may be placed on a node or on one of its roles.
///
/// Whether new work may be placed on a node or on one of its roles (#167, owner's decisions Q256,
/// Q258 a). Ordered from the most open to the most closed.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    #[default]
    Eligible,
    Ineligible,
    /// Refused for now.
    ///
    /// In the format for R4; a reader treats it as not eligible.
    Maintenance,
}

impl Placement {
    pub fn is_eligible(&self) -> bool {
        *self == Placement::Eligible
    }

    /// Its name, as it is sent and shown.
    pub fn name(self) -> &'static str {
        match self {
            Placement::Eligible => "eligible",
            Placement::Ineligible => "ineligible",
            Placement::Maintenance => "maintenance",
        }
    }
}

/// What made a role's effective placement what it is: a setting, or the role's health.
///
/// Which setting, or the role's health, made a role's effective placement what it is
/// (`status.roles[].placement.from`). The words are pinned (`the_reason_codes_are_these`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
pub enum PlacementFrom {
    /// The node's own placement.
    Node,
    /// The role's entry.
    Role,
    /// The role's health is not `ready` (#167 PR 6, the derived placement): `ineligible`, the
    /// health's state its reason. Never written.
    Health,
    /// A word of a later release, read by a client of this one (as [`HealthState::Unknown`]).
    /// Never made by this release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Unknown,
}

/// A role's effective placement ([`NodeSpec::configured_placement`], [`Node::placement_of`]);
/// `from` is absent when `eligible`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EffectivePlacement {
    pub state: Placement,
    pub from: Option<PlacementFrom>,
}

/// Whether `a` can be a member's peer listener as other members reach it: a unicast address that
/// is not loopback, unspecified, the IPv4 broadcast address nor link-local (169.254.0.0/16,
/// fe80::/10: valid on one link only, and without its zone), and a port.
pub fn peer_address(a: std::net::SocketAddr) -> bool {
    use std::net::IpAddr;
    let ip = a.ip().to_canonical();
    let special = match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    a.port() != 0 && !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !special
}

/// A member's peer address as an operator writes it: `ip:port`, or `ip` at [`PEER_PORT`]; one
/// that passes [`peer_address`], or why not. The reason does not repeat `s`: a command line shows
/// it, and what was given there could be key text pasted by mistake.
pub fn parse_peer_address(s: &str) -> Result<std::net::SocketAddr, &'static str> {
    let a = s
        .parse()
        .or_else(|_| {
            s.parse::<std::net::IpAddr>()
                .map(|ip| std::net::SocketAddr::new(ip, PEER_PORT))
        })
        .map_err(|_| "not an address (ip or ip:port)")?;
    if peer_address(a) {
        Ok(a)
    } else {
        Err(
            "not an address other members can reach (not loopback, unspecified or multicast, \
             port not 0)",
        )
    }
}

/// Lifecycle states of a node. Only `active` is in service.
///
/// Lifecycle states of a node. Server-set. Only `active` is in service (#167, owner's decision Q266
/// a): what a node may still do or take is said by its placement and its roles' health
/// (`status.roles`), not by a phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NodePhase {
    /// The first node, between `torngatd init` and its first `Register`.
    #[default]
    Provisioning,
    /// A joined node, before its first `Register` (its join made the record).
    Joining,
    /// Registered: the only phase in service.
    Active,
    /// Being deleted.
    Decommissioned,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodeStatus {
    #[serde(default)]
    pub phase: NodePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    /// The version of the protocol that the members of the store's group speak between themselves,
    /// as the node reports it.
    ///
    /// The peer protocol number of the node's daemon (the one the members of the store's Raft group
    /// speak between themselves), as the node reports it (untrusted, like the version). Absent when
    /// not reported (a node of an earlier release), and then taken as 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_protocol: Option<u32>,
    /// The version of the protocol that the node and the controllers speak, as the node last
    /// announced it.
    ///
    /// The control protocol number the node's agent announced at its last registration accepted by
    /// a controller (the protocol between a node's agent and the controllers). Server-set: taken
    /// from the registration's own field, never from the reported status. Absent for a node that
    /// announced none (a release before control protocol numbers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_protocol: Option<u32>,
    #[serde(default)]
    pub inventory: Inventory,
    /// The node's certificate.
    ///
    /// Server-set (from the newest certificate issued to the node): never taken from the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<NodeCertificate>,
    /// When the certificate that the node holds expires, as the node reports it.
    ///
    /// When the certificate the node holds expires, as the node reports it (untrusted: kept only if
    /// it is not later than the newest certificate issued to the node).
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub held_certificate_expire_time: Option<time::OffsetDateTime>,
    /// The host image and platform the node runs, and its last host update, as the node reports
    /// them. Absent on a machine that is not the host image.
    ///
    /// The host image and platform the node runs, and its last host update, as the node reports
    /// them (untrusted: shown; only the leader's cluster level pass reads the last update, to hold
    /// the level, never to act on a node). Absent on a machine that is not the host image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<HostStatus>,
    /// The address that the node last connected from, as the controller saw it.
    ///
    /// The address the node's last registration from an address other than loopback came from, as
    /// the controller saw its control connection (a registration from loopback, the agent of the
    /// controller's own node, or from a source the controller cannot see, leaves it as it was, or
    /// absent). Server-set: never taken from the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_address: Option<std::net::IpAddr>,
    /// The node's membership of the group that keeps the store's copies, if it has one that is not
    /// removed.
    ///
    /// Server-set: shown from the record, never taken from the agent nor stored with the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<MemberStatus>,
    /// Why it cannot be told whether the node is a member: `member` is then absent.
    ///
    /// Why the node's membership cannot be told (a member record that cannot be read, which could
    /// be this node's): [`NodeStatus::member`] is then absent whether or not the node is a member.
    /// Server-set: never taken from the agent nor stored with the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_error: Option<String>,
    /// The last check of what the node booted, with its TPM as witness: when, its result, why it
    /// did not pass, and the PCR values the TPM quoted.
    ///
    /// Server-set: shown from the controller's record of the check, never taken from the agent nor
    /// stored with the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<BootCheck>,
    /// What a controller that does not vote yet holds of the keys that a leader needs, as the node
    /// reports it. Absent: none.
    ///
    /// What a controller member that does not vote yet holds of the keys a leader needs, as the
    /// node reports it (untrusted: the leader compares it with its own keys' ids, so it can only
    /// keep the node's own record from being `ready`). Absent when it holds none, or on a node of
    /// an earlier release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_keys: Option<ControllerKeys>,
    /// The node runs a controller, as it reports. Absent: no.
    ///
    /// The node runs the controller's services (its `node.json` role is the controller's), as the
    /// node reports it from that process (untrusted: it only lets the leader try to make its member
    /// a voter, which the leader's own Raft view gates). Absent: no.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runs_controller: Option<bool>,
    /// Why the node's controller refuses to start, as the node reports it (`recovery_cut_short`); a
    /// later release may add other reasons. Absent: none known.
    ///
    /// Why the node's controller program refuses to start, as the node reports it from the
    /// program's exit status (untrusted: the program's word, relayed by the agent, shown and acted
    /// on by nothing): [`CONTROLLER_REFUSAL_RECOVERY_CUT_SHORT`] now. A lowercase token, so that a
    /// reason added later reads here too. Absent: none known, or a node of an earlier release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_refusal: Option<String>,
    /// What is wrong with the node as a controller, as the node reports it: its copy of the store
    /// (`cannot_catch_up`), or the customers' API does not run on it (`customers_api_not_running`);
    /// a later release may add others. One at a time: a node with both shows `cannot_catch_up`.
    /// Absent: nothing.
    ///
    /// What is wrong with the node's copy of the store, as its member's replica reports it (#141),
    /// or with its customers' program (#571). Untrusted: the controller program's word, relayed by
    /// the agent, shown in the member role's health and acted on by nothing:
    /// [`MEMBER_FAULT_CANNOT_CATCH_UP`], else [`MEMBER_FAULT_CUSTOMERS_API_NOT_RUNNING`]. A
    /// lowercase token, so that one added later reads here too. Absent: none, or a node of an earlier
    /// release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_fault: Option<String>,
    /// When `member_fault` last changed. Absent: not known.
    ///
    /// When [`NodeStatus::member_fault`] last changed (its absence included), on the clock of the
    /// controller that stored it: the `since` of the member role's health while it is set.
    /// Server-set: stamped by `Register`, never taken from the agent. Absent: never stamped.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub member_fault_since: Option<time::OffsetDateTime>,
    /// What the node holds of a membership of the store's group, or cleared of one, as the node
    /// reports it. With none of its parts: it holds nothing and never did. Absent: it has not said.
    ///
    /// What the node holds of a membership of the store, or cleared of one, as the node reports it
    /// from its `node.json` and its last wipe of the controller's directory (untrusted: the node's
    /// word, never a proof that its keys are gone). Present with none of its parts: the node holds
    /// nothing and never cleared anything. Absent: a node of an earlier release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<MembershipReport>,
    /// When `membership` was last reported. Absent when it was not, and after a restore.
    ///
    /// When the controller received [`NodeStatus::membership`]: the leader's clock when the
    /// registration that carried it arrived (the same report again keeps the time, unless an
    /// administrator ended a removal's wait for the node since, or the time is ahead of the
    /// leader's clock). Server-set: never taken from the agent. Absent when there is no report,
    /// when it was stored by an earlier release, and after a restore (which drops the backup's
    /// reports). The member gate believes a report that holds nothing only if it was stored after
    /// an administrator ended a removal's wait (`forced`, `forgotten`): an earlier one may come
    /// from before the node joined.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub membership_time: Option<time::OffsetDateTime>,
    /// What the node runs and keeps of its compute side, and its part in a removal of `compute`, as
    /// the node reports it. Absent: it has not said.
    ///
    /// What the node runs and keeps of its compute side, and its part in a removal of `compute`, as
    /// the node reports it (untrusted, validated: #240 RR-5). Absent: a node of an earlier release,
    /// or one that has not decided yet whether it runs its guest paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute: Option<ComputeReport>,
    /// When the state or the error of `compute` last changed. Absent: not known.
    ///
    /// When [`NodeStatus::compute`]'s state or error last changed (its absence included), on the
    /// clock of the controller that stored it (#167 PR 6): the `since` of the role's health.
    /// Server-set: stamped by `Register`, never taken from the agent. Absent: never stamped (a
    /// record of an earlier release, or after a restore, which drops the report).
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub compute_since: Option<time::OffsetDateTime>,
    /// The removals of the node's roles that are not over.
    ///
    /// Server-set: computed at each read from the member records, their cleared marks and
    /// [`NodeStatus::membership`], never taken from the agent nor stored with the node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_removals: Vec<RoleRemoval>,
    /// Each role that the node holds or that is being removed from it, with its placement and its
    /// health.
    ///
    /// Each role the node holds or that is being removed from it, with its placement and its health
    /// (#167 PR 6, [`roles_view`]). Server-set: computed at each read by the API from the rest of
    /// the record and [`NodeStatus::role_removals`], never taken from the agent nor stored with the
    /// node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleStatus>,
    /// Whether the controllers hear the node. Absent: the node has not registered yet.
    ///
    /// Whether the leader hears the node (#167 PR 7, owner's decision Q267 a). Server-set: written
    /// by the leader's pass when it changes and `online` by `Register`, carried over otherwise,
    /// never taken from the agent. Display only: no decision reads it. Absent: the node has not
    /// registered since this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Reachability>,
    /// What the scheduler does: only on the node of the controller that leads, and only in that
    /// controller's answer.
    ///
    /// The scheduler of the controller that leads, as it says of itself (#157 PR B2): only on that
    /// controller's own node, and only in that controller's answer. Server-set: filled by the API
    /// at each read from the leader's memory, never stored, never taken from the agent nor from a
    /// client. Display only: no decision reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler: Option<SchedulerStatus>,
}

/// The scheduler of the controller that leads: placing, or paused with a reason.
///
/// `status.scheduler` (#157 PR B2): the leader's scheduler, placing or paused with a reason. Fields
/// this release does not know are skipped (a later release's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchedulerStatus {
    pub state: SchedulerRunState,
    /// With `paused`: why (`store_unanswered`, `waiting_for_nodes`, `scheduler_not_running`); a
    /// later release may add others.
    ///
    /// With `paused`: why ([`SCHEDULER_STORE_UNANSWERED`], [`SCHEDULER_WAITING_FOR_NODES`],
    /// [`SCHEDULER_NOT_RUNNING`]). A lowercase token, so that one a later release adds reads here
    /// too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// With `paused`: since when, on the clock of the controller that leads.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub since: Option<time::OffsetDateTime>,
}

/// What the scheduler does.
///
/// `status.scheduler.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
pub enum SchedulerRunState {
    /// It places instances.
    Placing,
    /// It places nothing, for its `reason`.
    Paused,
    /// A state of a later release: a node that carries one still reads.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Unknown,
}

impl SchedulerRunState {
    /// Its name, as it is sent and shown.
    pub fn name(self) -> &'static str {
        match self {
            Self::Placing => "placing",
            Self::Paused => "paused",
            Self::Unknown => "unknown",
        }
    }
}

/// `status.scheduler.reason`: the store answers the leader's scheduler no barrier, read or
/// confirmation in time, so it cannot know what is placed, and places nothing.
pub const SCHEDULER_STORE_UNANSWERED: &str = "store_unanswered";

/// `status.scheduler.reason`: a new lead waits, at most 20 s, for the nodes that take instances
/// to be heard before it places, so that it does not place everything on the first nodes back. Also
/// for as long as the controller cannot tell which nodes it hears.
pub const SCHEDULER_WAITING_FOR_NODES: &str = "waiting_for_nodes";

/// `status.scheduler.reason` (#144 S2-8c): the controller that leads has had no scheduling program
/// for 5 s or more: nothing is placed, and no delete finishes, until it is back.
pub const SCHEDULER_NOT_RUNNING: &str = "scheduler_not_running";

/// Whether the controllers hear the node, as it last changed.
///
/// `status.reachability` (#167 PR 7): whether the leader hears the node, as it last changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Reachability {
    pub state: ReachabilityState,
    /// When the state last changed.
    ///
    /// When the state was written, on the clock of the controller that wrote it.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub since: time::OffsetDateTime,
    /// With `offline`: when the leader that wrote it last heard the node. Absent while `online`,
    /// and when that leader never heard it.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub last_seen: Option<time::OffsetDateTime>,
}

/// Whether the controllers hear a node.
///
/// `status.reachability.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
pub enum ReachabilityState {
    /// The leader hears the node's heartbeats.
    Online,
    /// The leader has heard no heartbeat of the node for 60 s, and has led for at least as long.
    Offline,
    /// A state of a later release: a node record that carries one still reads.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Unknown,
}

impl ReachabilityState {
    /// Its name, as it is sent and shown.
    pub fn name(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Unknown => "unknown",
        }
    }
}

/// What a node reports of its compute side (`status.compute`, #240 RR-5).
///
/// Fields this release does not know are skipped (a later release's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ComputeReport {
    /// Whether it runs its guest paths, and why.
    pub state: ComputeState,
    /// How many instances it keeps state of on the node; absent when it cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<u64>,
    /// The number of the removal of `compute` in the roles it keeps, forced or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<u64>,
    /// The number of the forced removal for which the node found nothing of an instance left on it.
    ///
    /// The number of a forced removal whose sweep, begun since the node was last told that removal
    /// forced, found the VM slice empty, in this run of its agent; reported only while the roles it
    /// keeps carry that removal forced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swept: Option<u64>,
    /// What it could not finish: `units`, `state` or `tables`; a later release may add others.
    ///
    /// One of the `COMPUTE_UNFINISHED_*` tokens (the first that holds, in that order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unfinished: Option<String>,
    /// Why the node cannot run instances though it should (`no_acceleration`); a later release may
    /// add other reasons. Nothing new is placed on the node meanwhile. Absent: it can.
    ///
    /// (#167 PR 6, owner's decision Q255 b): [`COMPUTE_ERROR_NO_ACCELERATION`] now. A lowercase
    /// token, so that one added later reads here too. Any token keeps the role from `ready`, so
    /// nothing new is placed on the node. Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `status.compute.error`: the node has no hardware acceleration for its guests (`/dev/kvm`, the
/// test that also gives the inventory trait `kvm`).
pub const COMPUTE_ERROR_NO_ACCELERATION: &str = "no_acceleration";

/// Whether a node runs its compute side.
///
/// `status.compute.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
pub enum ComputeState {
    /// Its kept roles hold `compute`.
    Active,
    /// They do not, and it keeps its guest paths: instances of its own remain, it cannot tell
    /// whether any does, or a cleanup is not finished.
    Held,
    /// No guest path, and no instance kept.
    Off,
    /// A state a later release reports: read, and checked as `held` is. The state itself decides
    /// nothing: it is not `off`, so it ends no removal `done`, while the report's `removal` and
    /// `swept` are read as from any state (a `swept` of a removal whose force started releases
    /// its instances). Never sent by this release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Unknown,
}

/// `status.compute.unfinished`: a forced removal's sweep found a process left in the VM slice,
/// or could not tell (the node tries again).
pub const COMPUTE_UNFINISHED_UNITS: &str = "units";
/// `status.compute.unfinished`: the node cannot tell how many instances it keeps state of.
pub const COMPUTE_UNFINISHED_STATE: &str = "state";
/// `status.compute.unfinished`: the instance network's tables cannot be emptied before the node
/// drops its guest paths (it tries again).
pub const COMPUTE_UNFINISHED_TABLES: &str = "tables";

/// Most instances a node may report it keeps: as many as one kind of the sync holds
/// (`MAX_OBJECTS_PER_KIND` of the control protocol, pinned equal there).
pub const MAX_KEPT_INSTANCES: u64 = 20_000;

impl ComputeReport {
    /// `instances` at most [`MAX_KEPT_INSTANCES`]; numbers above 0; `swept` only with `removal`
    /// and equal to it; `active` without `removal`; `off` with no instance, and neither of the
    /// two unfinished tokens that contradict it (`state`, `tables`: a node without guest paths
    /// still sweeps, and a token a later release adds passes); `unfinished` and `error` lowercase
    /// tokens; a state a later release adds ([`ComputeState::Unknown`]) as `held`.
    pub fn validate(&self) -> Result<(), InventoryError> {
        let unfinished = self.unfinished.as_deref();
        let good = self.instances.is_none_or(|n| n <= MAX_KEPT_INSTANCES)
            && self.removal.is_none_or(|n| n > 0)
            && self.swept.is_none_or(|n| self.removal == Some(n))
            && unfinished.is_none_or(reason_text)
            && self.error.as_deref().is_none_or(reason_text)
            && match self.state {
                ComputeState::Active => self.removal.is_none(),
                ComputeState::Held | ComputeState::Unknown => true,
                // Only what contradicts `off` is refused: a token a later release adds passes.
                ComputeState::Off => {
                    self.instances.is_none_or(|n| n == 0)
                        && unfinished.is_none_or(|u| {
                            ![COMPUTE_UNFINISHED_STATE, COMPUTE_UNFINISHED_TABLES].contains(&u)
                        })
                }
            };
        if good {
            Ok(())
        } else {
            Err(InventoryError::BadCompute)
        }
    }
}

/// `status.controller_refusal`: a recovery of the store (`torngatd recover-store`) was cut short
/// on the node, and its controller program refuses to start until it is run again.
pub const CONTROLLER_REFUSAL_RECOVERY_CUT_SHORT: &str = "recovery_cut_short";

/// `status.member_fault`: the node's copy of the store has had no working leader for a minute and
/// cannot catch up by itself: too few of the controllers it knows name a leader it can take, none
/// it knows answers, or it knows none it can ask (#141). Not set while the controllers it reaches
/// have no leader themselves.
pub const MEMBER_FAULT_CANNOT_CATCH_UP: &str = "cannot_catch_up";

/// `status.member_fault` (#571): the node runs a controller, and its customers' program has not said
/// for 30 s that it serves: there is no customers' API on it, and none in the cluster while it
/// leads. A listener that is open and does not answer is not seen.
pub const MEMBER_FAULT_CUSTOMERS_API_NOT_RUNNING: &str = "customers_api_not_running";

/// What a node reports of its membership of the group that keeps the store's copies: at most one of
/// the three parts.
///
/// Unknown fields are skipped in the parts, so that what a later release adds reads here too. An
/// unknown part of the report itself is read too, but not dropped unseen: the report records that
/// one was there ([`MembershipReport::has_unknown_parts`], owner's decision Q63 a), so that a
/// reader never takes a report of a later release for one that holds nothing. The record is kept
/// where the report is stored (owner's decision Q66 a): it is written as the reserved part
/// [`UNKNOWN_PARTS`], which reads back as an unknown part.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct MembershipReport {
    /// The membership that the node holds.
    ///
    /// `node.json` has a member section: this membership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<HeldMembership>,
    /// The node holds nothing of a membership that ended.
    ///
    /// `node.json` has the mark of an ended membership, and a wipe of the controller's directory
    /// exited 0 in the agent's run (or the node has no controller's directory): the node holds
    /// nothing of any membership of that cluster at that id or below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<ClearedMembership>,
    /// A membership ended, and the node has not yet removed what it held of it.
    ///
    /// `node.json` has the mark, and no wipe exited 0 in the agent's run: why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearing: Option<ClearingMembership>,
    /// Whether the report as read had a part this release does not know. Written as
    /// `"unknown_parts": true` ([`UNKNOWN_PARTS`]) when it had one, else as nothing: a report a
    /// node of this release makes has none.
    #[serde(flatten)]
    pub unknown: UnknownParts,
}

/// The part a stored [`MembershipReport`] carries when the report as read had a part this release
/// does not know (`"unknown_parts": true`). Reserved: no release names a part of the report so.
/// Like any part this release does not know, it reads as one (whatever its value), so that the
/// record is kept through a store and a read back, by this release and by the next.
pub const UNKNOWN_PARTS: &str = "unknown_parts";

/// Whether a [`MembershipReport`] as read had parts this release does not know (their content is
/// not kept). Written as [`UNKNOWN_PARTS`] when it had, else as nothing. Only the entries the
/// report's own fields did not take reach it (`#[serde(flatten)]`): `held`, `cleared` and
/// `clearing` are never counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnknownParts(bool);

impl UnknownParts {
    /// Whether there was one.
    pub fn present(self) -> bool {
        self.0
    }
}

impl Serialize for UnknownParts {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = s.serialize_map(Some(usize::from(self.0)))?;
        if self.0 {
            map.serialize_entry(UNKNOWN_PARTS, &true)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for UnknownParts {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        /// Whether any entry is left over, keeping none of them.
        struct Left;
        impl<'de> serde::de::Visitor<'de> for Left {
            type Value = UnknownParts;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the report's other parts")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<UnknownParts, A::Error> {
                let mut any = false;
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {
                    any = true;
                }
                Ok(UnknownParts(any))
            }
        }
        d.deserialize_map(Left)
    }
}

/// A membership that the node holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HeldMembership {
    /// The cluster uid (32 lowercase hex digits).
    pub cluster_uid: String,
    /// The member's Raft id.
    pub id: u64,
    /// The kind of member; a later release may add others.
    ///
    /// The member's kind, as [`MemberKind::name`] writes it; a lowercase token, so that a kind
    /// added later reads here too.
    pub kind: String,
}

/// A membership of which the node holds nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClearedMembership {
    /// The cluster uid (32 lowercase hex digits).
    pub cluster_uid: String,
    /// The node holds nothing of a membership of that cluster at this id or below.
    pub id: u64,
}

/// A membership that ended, and of which the node still holds something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ClearingMembership {
    /// The cluster uid (32 lowercase hex digits).
    pub cluster_uid: String,
    /// The id of the mark: the membership ended at this id or below.
    pub id: u64,
    /// Why it is not cleared yet: a lowercase token; a later release may add others.
    ///
    /// One of the `CLEARING_*` tokens.
    pub reason: String,
}

/// `status.membership.clearing.reason`: the wipe refused, the controller program having no
/// evidence of its own that the membership ended (`torngatd member reset` clears it).
pub const CLEARING_NO_EVIDENCE: &str = "no_evidence";
/// The wipe refused: the controller's directory is held by another process.
pub const CLEARING_BUSY: &str = "busy";
/// The wipe refused: a recovery of the store (`torngatd recover-store`) was cut short.
pub const CLEARING_RECOVERY_CUT_SHORT: &str = "recovery_cut_short";
/// The wipe failed for another reason (the node's log says which).
pub const CLEARING_UNKNOWN: &str = "unknown";
/// The wipe has not ended yet in the agent's run.
pub const CLEARING_PENDING: &str = "pending";
/// The node runs no wipe: its base image has no controller user (an older image).
pub const CLEARING_NO_WIPE: &str = "no_wipe";

impl MembershipReport {
    /// Whether the report as read had a part this release does not know (a later release's): such
    /// a report is not one that holds nothing, whatever its known parts say.
    pub fn has_unknown_parts(&self) -> bool {
        self.unknown.present()
    }

    /// What `report` (`None`: none) says of member `id`, as a `node_reports` token
    /// ([`RoleRemoval::node_reports`]), for display. A report with a part this release does not
    /// know is that, whatever its known parts say; `cleared` only at `id` or above. The API does
    /// not compare the cluster here; the leader's removal pass does, before it writes a cleared
    /// mark.
    pub fn of_member(report: Option<&Self>, id: u64) -> String {
        let Some(r) = report else {
            return NODE_REPORTS_NONE.into();
        };
        if r.has_unknown_parts() {
            return NODE_REPORTS_UNKNOWN_PARTS.into();
        }
        match (&r.held, &r.clearing, &r.cleared) {
            (Some(_), _, _) => NODE_REPORTS_HELD.into(),
            (None, Some(c), _) => format!("{NODE_REPORTS_CLEARING}:{}", c.reason),
            (None, None, Some(c)) if c.id >= id => NODE_REPORTS_CLEARED.into(),
            _ => NODE_REPORTS_NOTHING.into(),
        }
    }

    /// At most one part; each with a cluster uid of its form, an id above 0, and a kind or reason
    /// that is a lowercase token. A part this release does not know is accepted on purpose (a
    /// later release's report is stored, Q63 a): it is recorded, not checked
    /// ([`Self::has_unknown_parts`]).
    pub fn validate(&self) -> Result<(), InventoryError> {
        let parts = [
            self.held
                .as_ref()
                .map(|h| (h.cluster_uid.as_str(), h.id, Some(h.kind.as_str()))),
            self.cleared
                .as_ref()
                .map(|c| (c.cluster_uid.as_str(), c.id, None)),
            self.clearing
                .as_ref()
                .map(|c| (c.cluster_uid.as_str(), c.id, Some(c.reason.as_str()))),
        ];
        let mut set = parts.iter().flatten();
        let good = match (set.next(), set.next()) {
            (None, _) => true,
            (Some(&(uid, id, token)), None) => {
                lower_hex(uid, 32) && id > 0 && token.is_none_or(reason_text)
            }
            (Some(_), Some(_)) => false,
        };
        if good {
            Ok(())
        } else {
            Err(InventoryError::BadMembership)
        }
    }
}

/// The ids of the keys that a controller holds: never the keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ControllerKeys {
    /// SHA-256 (64 lowercase hex digits) of the DER of the cluster CA certificate whose key the
    /// node holds (its key checked against that certificate on the node).
    pub ca_sha256: String,
    /// The id of the platform key it holds (32 lowercase hex digits), as the store records the
    /// platform key's.
    pub platform_key_id: String,
}

impl ControllerKeys {
    /// Both ids of their form.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if lower_hex(&self.ca_sha256, 64) && lower_hex(&self.platform_key_id, 32) {
            Ok(())
        } else {
            Err(InventoryError::BadControllerKeys)
        }
    }
}

/// The last check of a node's boot (`status.boot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BootCheck {
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: time::OffsetDateTime,
    pub result: BootResult,
    /// Why it did not pass: absent when it passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<BootReason>,
    /// PCR 7 and PCR 11 (SHA-256 bank, lowercase hex) as the TPM quoted them: present only when
    /// the quote's signature and digest vouch for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr7: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr11: Option<String>,
    /// The TPM's reset and restart counts and its clock's `safe` flag, as the quote gave them
    /// (present with the PCR values). Shown, not judged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_safe: Option<bool>,
}

/// The result of a check of a node's boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BootResult {
    /// The TPM vouched for a boot with Secure Boot on, through components accepted by this
    /// platform's signers only.
    Passed,
    /// The node answered, and its answer does not prove such a boot.
    Failed,
    /// The node cannot answer: it holds its key in a file, it has no attestation key on record
    /// (joined before boot attestation), or it does not know the request (an older release).
    CannotProve,
    /// The node did not answer in time, or is not connected.
    NoAnswer,
}

/// Why a check of a node's boot did not pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BootReason {
    /// The quote is not a TPM quote that parses.
    MalformedQuote,
    /// The quote is not over exactly PCR 7 and PCR 11 of the SHA-256 bank.
    PcrSelection,
    /// The quote comes with another attestation key than the one recorded for the node.
    AttestationKey,
    /// The quote's signature does not verify under the node's attestation key.
    Signature,
    /// The quote is not over the nonce the controller sent (stale, replayed or another's).
    Nonce,
    /// The node sent no boot event log.
    NoLog,
    /// The boot event log is larger than accepted.
    LogTooLarge,
    /// The boot event log does not parse.
    MalformedLog,
    /// The boot event log does not replay to the PCR 7 value the TPM quoted.
    LogMismatch,
    /// The PCR values the node stated are not those the TPM quoted.
    DigestMismatch,
    /// The log's PCR 7 events are not ones the check knows, or not each logged once.
    UnsupportedLog,
    /// Secure Boot was off.
    SecureBootOff,
    /// PK holds a certificate this platform does not accept, or an entry that is not one.
    ForeignPk,
    /// KEK holds a certificate this platform does not accept, or an entry that is not one.
    ForeignKek,
    /// db holds a certificate this platform does not accept, or an entry that is not one.
    ForeignDb,
    /// A boot component was accepted by a signer this platform does not accept for boot.
    ForeignSigner,
    /// The node holds its key in a file: it has no TPM to vouch for its boot.
    FileKey,
    /// No attestation key is recorded for the node (it joined before boot attestation).
    NoAttestationKey,
    /// The node could not answer, or does not know the request (an older release).
    NotAnswered,
    /// The node is not connected to this controller.
    NotConnected,
    /// The node did not answer within 10 seconds.
    TimedOut,
    /// Too many checks are waiting for an answer: try again.
    Busy,
}

impl BootReason {
    /// The reason in words, for people.
    pub fn describe(self) -> &'static str {
        match self {
            Self::MalformedQuote => "the TPM quote does not parse",
            Self::PcrSelection => "the TPM quote is not over PCR 7 and PCR 11 (SHA-256)",
            Self::AttestationKey => {
                "the quote comes with another attestation key than the node's recorded one"
            }
            Self::Signature => "the quote's signature does not verify",
            Self::Nonce => "the quote is not over the nonce the controller sent",
            Self::NoLog => "the node sent no boot event log",
            Self::LogTooLarge => "the boot event log is larger than 1 MiB",
            Self::MalformedLog => "the boot event log does not parse",
            Self::LogMismatch => "the boot event log does not replay to the quoted PCR 7",
            Self::DigestMismatch => "the PCR values stated are not those the TPM quoted",
            Self::UnsupportedLog => {
                "the boot event log's PCR 7 events are not ones the check knows"
            }
            Self::SecureBootOff => "Secure Boot was off",
            Self::ForeignPk => "PK holds a certificate this platform does not accept",
            Self::ForeignKek => "KEK holds a certificate this platform does not accept",
            Self::ForeignDb => "db holds a certificate this platform does not accept",
            Self::ForeignSigner => {
                "a boot component was accepted by a signer this platform does not accept"
            }
            Self::FileKey => "the node holds its key in a file",
            Self::NoAttestationKey => {
                "no attestation key is recorded for the node: join it again with this release"
            }
            Self::NotAnswered => "the node could not answer, or runs an older release",
            Self::NotConnected => "the node is not connected to this controller",
            Self::TimedOut => "the node did not answer within 10 seconds",
            Self::Busy => "too many checks are waiting: try again",
        }
    }
}

/// What a node runs, as it reports it. Each part is absent when the node could not read it.
///
/// Every version is `year.release.revision` text: [`HostStatus::validate`] bounds its length and
/// characters, and the controller parses it as a version before it stores it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HostStatus {
    /// The version of the host OS image that runs.
    ///
    /// `IMAGE_VERSION` of the running `/usr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    /// The platform extension's version (`torngat-platform`, merged over `/usr`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_version: Option<String>,
    /// The two `/usr` slots of the system disk, and which one the node booted from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<HostSlots>,
    /// The last update of the host OS image.
    #[serde(default)]
    pub last_update: HostUpdate,
}

/// A `/usr` slot of the system disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SlotName {
    A,
    B,
}

/// The two `/usr` slots: one holds the running version, the other is empty or holds another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HostSlots {
    /// The slot the running `/usr` is from.
    pub booted: SlotName,
    pub a: SlotContents,
    pub b: SlotContents,
}

/// What a slot holds, as its partition labels say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "contents", rename_all = "snake_case")]
pub enum SlotContents {
    /// Nothing (labelled `_empty`).
    Empty,
    /// One complete image of this version.
    Image { version: String },
    /// Labels that are not one image's: being written, or not written by the host's tools.
    Unknown,
}

/// The state of the last update of the host OS image.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HostUpdate {
    /// No update is known: no other version on the disk, or nothing that says how the last one went.
    #[default]
    None,
    /// The node runs `version` on trial (its first boot): it is kept only if it comes up
    /// healthy, otherwise the node boots the previous version by itself.
    Trial { version: String },
    /// `version` is written to the other slot and will be tried at the next boot: nothing has
    /// booted it yet.
    Staged { version: String },
    /// The node runs `version`, which came up healthy and was kept.
    Confirmed { version: String },
    /// `version` was tried and not kept: the node runs the previous one. `reason` is a short
    /// lowercase token (`not_marked_good`: the trial boot did not mark the new version good,
    /// whatever the cause; `write_interrupted`: writing it to the slot did not finish, so it
    /// has no boot entry and was never tried).
    Failed { version: String, reason: String },
    /// The node could not tell: what it read contradicted itself, or it could not read how this
    /// boot went. `reason` is a short lowercase token (`boot_unreadable`, `update_inconsistent`,
    /// `slots_inconsistent`); what it could read is still reported.
    Unknown { reason: String },
}

/// A node's certificate, as node status shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodeCertificate {
    /// When the newest certificate issued to the node expires.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: time::OffsetDateTime,
    /// From when the node renews it: two thirds of its lifetime, as the node computes it (exact for
    /// the certificates the cluster issues, which all have the same lifetime).
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub renew_time: time::OffsetDateTime,
    /// Renewal has not succeeded: less than a sixth of the lifetime is left of the newest
    /// certificate issued or of the one the node holds, or the node has kept an older one than the
    /// newest issued for more than a day past its renewal time.
    pub warning: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    #[default]
    X86_64,
    Aarch64,
    Riscv64,
}

/// What a node has.
///
/// Reported by the agent; durable (changes rarely), so it lives in the store. Liveness and
/// utilisation are *not* here: they are soft state held in controller memory.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Inventory {
    pub arch: Arch,
    /// CPU model / feature baseline, e.g. "x86-64-v3", used for live-migration compatibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_model: Option<String>,
    #[serde(default)]
    pub numa_nodes: Vec<NumaNode>,
    #[serde(default)]
    pub devices: Vec<Device>,
    /// Free-form capability tags, e.g. "kvm", "tpm2", "sev-snp", "avx512".
    #[serde(default)]
    pub traits: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NumaNode {
    pub id: u32,
    /// Logical CPU ids.
    pub cpus: Vec<u32>,
    pub memory_bytes: u64,
    /// Hugepage counts keyed by page size in KiB (e.g. 2048, 1048576).
    #[serde(default)]
    pub hugepages: BTreeMap<u64, u64>,
    /// CPUs reserved for the host.
    ///
    /// CPUs reserved for the host (agent, OVS PMD, Ceph) per the node profile.
    #[serde(default)]
    pub reserved_cpus: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Gpu,
    /// A partition of a GPU (MIG instance, vGPU profile slot).
    GpuPartition,
    /// A physical network function.
    NicPf,
    /// An SR-IOV virtual function of a NIC.
    NicVf,
    /// Other accelerators (FPGA, DPU, crypto, AI ASIC).
    Accelerator,
    Disk,
    Tpm,
    Other,
}

/// A device. `id` is unique within the node; `parent` is the device that it is a part of.
///
/// `parent` links VFs to PFs and partitions to GPUs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Device {
    pub id: String,
    pub kind: DeviceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Typed attributes usable in claim selectors (e.g. memory_bytes, link_speed_mbps, profile).
    #[serde(default)]
    pub attributes: BTreeMap<String, AttrValue>,
}

/// An attribute of a device: `true` or `false`, a number, or a text.
///
/// A device attribute. Untagged: JSON `true`, `42`, `18446744073709551615`, `2.4` and `"x"` all
/// deserialize. Nulls, arrays and objects are rejected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum AttrValue {
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    String(String),
}

/// Bounds on agent-reported inventory, which is untrusted input to the controller.
pub const MAX_DEVICES: usize = 4096;
pub const MAX_NUMA_NODES: usize = 64;
pub const MAX_CPUS_PER_NUMA: usize = 4096;
pub const MAX_HUGEPAGE_SIZES: usize = 8;
pub const MAX_ATTRS_PER_DEVICE: usize = 64;
pub const MAX_TRAITS: usize = 1024;
pub const MAX_STR_LEN: usize = 256;
/// Longest version text in host status (`9999.999.9999` is 13).
pub const MAX_VERSION_LEN: usize = 16;
/// Largest peer protocol number a node may report.
pub const MAX_PEER_PROTOCOL: u32 = 1024;
/// Longest reason of a failed host update.
pub const MAX_REASON_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InventoryError {
    #[error("inventory exceeds limits")]
    TooLarge,
    #[error("device id {0:?} is duplicated")]
    DuplicateDevice(String),
    #[error("NUMA node {0} is duplicated")]
    DuplicateNuma(u32),
    #[error("NUMA node {0} reserves CPUs it does not have")]
    BadReservedCpus(u32),
    #[error("device {0:?} has unknown parent")]
    UnknownParent(String),
    #[error("device {0:?} refers to unknown NUMA node")]
    UnknownNuma(String),
    #[error("string field too long or contains control characters")]
    BadString,
    #[error("device parent chain of {0:?} contains a cycle")]
    ParentCycle(String),
    #[error("peer protocol number is not between 1 and {MAX_PEER_PROTOCOL}")]
    BadPeerProtocol,
    #[error("host version is not year.release.revision text of at most {MAX_VERSION_LEN} bytes")]
    BadHostVersion,
    #[error(
        "host update reason is not a lowercase token of at most {MAX_REASON_LEN} letters, digits or '_'"
    )]
    BadHostReason,
    #[error("host status contradicts itself: {0}")]
    HostInconsistent(&'static str),
    #[error(
        "peer address must be an ip:port that other members can reach (not loopback, unspecified or multicast, port not 0)"
    )]
    BadPeerAddress,
    #[error("a member instruction that is not of its form")]
    BadMemberInstruction,
    #[error("a controller list that is not of its form")]
    BadControllerList,
    #[error("a node's roles not of their form")]
    BadNodeRoles,
    #[error("a node's suspensions not of their form")]
    BadNodeHolds,
    #[error("maintenance is not in this release: a placement is eligible or ineligible")]
    MaintenanceNotInRelease,
    #[error("only compute takes a placement in this release")]
    RolePlacementNotCompute,
    #[error("controller key ids are not a SHA-256 and a platform key id in lowercase hex")]
    BadControllerKeys,
    #[error(
        "the controller program's refusal is not a lowercase token of at most {MAX_REASON_LEN} letters, digits or '_'"
    )]
    BadControllerRefusal,
    #[error(
        "the member's fault is not a lowercase token of at most {MAX_REASON_LEN} letters, digits or '_'"
    )]
    BadMemberFault,
    #[error(
        "the membership report is not at most one of held, cleared and clearing, with a cluster \
         uid, an id above 0 and a lowercase token"
    )]
    BadMembership,
    #[error(
        "the compute report is not a known state with bounded numbers above 0, a swept removal \
         that is its removal, and lowercase tokens for what is unfinished and for an error"
    )]
    BadCompute,
}

/// True if `s` is short and free of control characters (safe to store, index and log).
fn good_str(s: &str) -> bool {
    s.len() <= MAX_STR_LEN && !s.chars().any(crate::is_hidden)
}

impl NodeStatus {
    /// Validates the agent-reported part of a node's status.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if let Some(v) = &self.agent_version
            && !good_str(v)
        {
            return Err(InventoryError::BadString);
        }
        if self
            .peer_protocol
            .is_some_and(|n| !(1..=MAX_PEER_PROTOCOL).contains(&n))
        {
            return Err(InventoryError::BadPeerProtocol);
        }
        if let Some(h) = &self.host {
            h.validate()?;
        }
        if let Some(k) = &self.controller_keys {
            k.validate()?;
        }
        if self
            .controller_refusal
            .as_deref()
            .is_some_and(|r| !reason_text(r))
        {
            return Err(InventoryError::BadControllerRefusal);
        }
        if self
            .member_fault
            .as_deref()
            .is_some_and(|f| !reason_text(f))
        {
            return Err(InventoryError::BadMemberFault);
        }
        if let Some(m) = &self.membership {
            m.validate()?;
        }
        if let Some(c) = &self.compute {
            c.validate()?;
        }
        self.inventory.validate()
    }
}

/// Text that can only be a version: at most [`MAX_VERSION_LEN`] ASCII digits and dots, three
/// non-empty parts. The grammar itself (`year.release.revision`, no leading zeros) is the
/// version type's, outside this crate: the controller parses every version with it.
fn version_text(s: &str) -> bool {
    s.len() <= MAX_VERSION_LEN
        && s.split('.').count() == 3
        && s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A lowercase token: a letter, then letters, digits or `_`, at most [`MAX_REASON_LEN`] bytes.
/// The check of every reason token a node reports (`controller_refusal`, `member_fault`, the
/// compute report's tokens, a host update's reason).
pub fn reason_text(s: &str) -> bool {
    s.len() <= MAX_REASON_LEN
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl HostStatus {
    /// Nothing but an `unknown` last update, for `reason`.
    pub fn unknown(reason: &str) -> Self {
        Self {
            last_update: HostUpdate::Unknown {
                reason: reason.into(),
            },
            ..Default::default()
        }
    }

    /// Every version this status names, for a caller that parses them.
    pub fn versions(&self) -> impl Iterator<Item = &str> {
        let slots = self.slots.as_ref();
        [
            self.os_version.as_deref(),
            self.platform_version.as_deref(),
            slots.and_then(|s| s.a.version()),
            slots.and_then(|s| s.b.version()),
            self.last_update.version(),
        ]
        .into_iter()
        .flatten()
    }

    /// Validates what the node reports: every version is version text, the reason a short
    /// token, and the parts agree with each other (the booted slot is not empty and holds the
    /// running version, a trial or a kept update is of the running version, a failed one is
    /// not). An agent cannot pass more than a few bytes, a control character, or a version that
    /// contradicts another one it reports.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if !self.versions().all(version_text) {
            return Err(InventoryError::BadHostVersion);
        }
        if let HostUpdate::Failed { reason, .. } | HostUpdate::Unknown { reason } =
            &self.last_update
            && !reason_text(reason)
        {
            return Err(InventoryError::BadHostReason);
        }
        let running = self.os_version.as_deref();
        if let Some(s) = &self.slots {
            let booted = match s.booted {
                SlotName::A => &s.a,
                SlotName::B => &s.b,
            };
            match booted {
                SlotContents::Empty => {
                    return Err(InventoryError::HostInconsistent("the booted slot is empty"));
                }
                SlotContents::Image { version } if running.is_some_and(|r| r != version) => {
                    return Err(InventoryError::HostInconsistent(
                        "the booted slot holds another version than the one that runs",
                    ));
                }
                _ => {}
            }
        }
        match (&self.last_update, running) {
            (HostUpdate::Trial { version } | HostUpdate::Confirmed { version }, r)
                if r != Some(version.as_str()) =>
            {
                Err(InventoryError::HostInconsistent(
                    "a trial or a kept update is not of the version that runs",
                ))
            }
            (HostUpdate::Failed { version, .. }, Some(r)) if r == version => Err(
                InventoryError::HostInconsistent("a failed update is of the version that runs"),
            ),
            (HostUpdate::Staged { version }, Some(r)) if r == version => Err(
                InventoryError::HostInconsistent("a staged update is of the version that runs"),
            ),
            _ => Ok(()),
        }
    }
}

impl SlotContents {
    /// The version of the image the slot holds, if any.
    pub fn version(&self) -> Option<&str> {
        match self {
            Self::Image { version } => Some(version),
            Self::Empty | Self::Unknown => None,
        }
    }
}

impl HostUpdate {
    /// The version this update is of, if any.
    pub fn version(&self) -> Option<&str> {
        match self {
            Self::None | Self::Unknown { .. } => None,
            Self::Trial { version }
            | Self::Staged { version }
            | Self::Confirmed { version }
            | Self::Failed { version, .. } => Some(version),
        }
    }
}

impl Inventory {
    /// Validates structure and bounds. The agent is a less-trusted component: a compromised node
    /// must not be able to exhaust controller memory, inject control characters into logs, or
    /// corrupt the topology graph the scheduler relies on.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.devices.len() > MAX_DEVICES
            || self.numa_nodes.len() > MAX_NUMA_NODES
            || self.traits.len() > MAX_TRAITS
        {
            return Err(InventoryError::TooLarge);
        }
        if let Some(m) = &self.cpu_model
            && !good_str(m)
        {
            return Err(InventoryError::BadString);
        }
        if !self.traits.iter().all(|t| good_str(t)) {
            return Err(InventoryError::BadString);
        }

        let mut numa = BTreeSet::new();
        for n in &self.numa_nodes {
            if n.cpus.len() > MAX_CPUS_PER_NUMA
                || n.reserved_cpus.len() > MAX_CPUS_PER_NUMA
                || n.hugepages.len() > MAX_HUGEPAGE_SIZES
            {
                return Err(InventoryError::TooLarge);
            }
            if !numa.insert(n.id) {
                return Err(InventoryError::DuplicateNuma(n.id));
            }
            let cpus: BTreeSet<u32> = n.cpus.iter().copied().collect();
            if !n.reserved_cpus.iter().all(|c| cpus.contains(c)) {
                return Err(InventoryError::BadReservedCpus(n.id));
            }
        }

        let mut parents: BTreeMap<&str, Option<&str>> = BTreeMap::new();
        for d in &self.devices {
            let strs = [
                Some(&d.id),
                d.pci_address.as_ref(),
                d.vendor.as_ref(),
                d.model.as_ref(),
            ];
            if d.id.is_empty() || !strs.into_iter().flatten().all(|s| good_str(s)) {
                return Err(InventoryError::BadString);
            }
            if d.attributes.len() > MAX_ATTRS_PER_DEVICE
                || !d
                    .attributes
                    .iter()
                    .all(|(k, v)| good_str(k) && !matches!(v, AttrValue::String(s) if !good_str(s)))
            {
                return Err(InventoryError::BadString);
            }
            if parents.insert(d.id.as_str(), d.parent.as_deref()).is_some() {
                return Err(InventoryError::DuplicateDevice(d.id.clone()));
            }
            if let Some(n) = d.numa_node
                && !numa.contains(&n)
            {
                return Err(InventoryError::UnknownNuma(d.id.clone()));
            }
        }

        // Every parent must exist (reported against the device that names it).
        for (&id, &parent) in &parents {
            if let Some(p) = parent
                && !parents.contains_key(p)
            {
                return Err(InventoryError::UnknownParent(id.to_owned()));
            }
        }
        // The parent graph must be acyclic. Each device has at most one parent, so walking from
        // every unvisited device and memoising finished chains is O(devices) overall.
        let mut done: BTreeSet<&str> = BTreeSet::new();
        for &start in parents.keys() {
            let mut path: Vec<&str> = Vec::new();
            let mut on_path: BTreeSet<&str> = BTreeSet::new();
            let mut cur = Some(start);
            while let Some(id) = cur {
                if done.contains(id) {
                    break;
                }
                if !on_path.insert(id) {
                    return Err(InventoryError::ParentCycle(id.to_owned()));
                }
                path.push(id);
                cur = parents.get(id).copied().flatten();
            }
            done.extend(path);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, kind: DeviceKind, parent: Option<&str>, numa: Option<u32>) -> Device {
        Device {
            id: id.into(),
            kind,
            parent: parent.map(Into::into),
            numa_node: numa,
            pci_address: None,
            vendor: None,
            model: None,
            attributes: BTreeMap::new(),
        }
    }

    fn inv(devices: Vec<Device>) -> Inventory {
        Inventory {
            numa_nodes: vec![NumaNode {
                id: 0,
                ..Default::default()
            }],
            devices,
            ..Default::default()
        }
    }

    #[test]
    fn valid_nested_inventory() {
        let i = inv(vec![
            dev("gpu0", DeviceKind::Gpu, None, Some(0)),
            dev("gpu0-mig1", DeviceKind::GpuPartition, Some("gpu0"), Some(0)),
            dev("nic0", DeviceKind::NicPf, None, Some(0)),
            dev("nic0-vf0", DeviceKind::NicVf, Some("nic0"), Some(0)),
        ]);
        assert_eq!(i.validate(), Ok(()));
    }

    #[test]
    fn rejects_bad_graphs() {
        let dup = inv(vec![
            dev("a", DeviceKind::Gpu, None, None),
            dev("a", DeviceKind::Gpu, None, None),
        ]);
        assert!(matches!(
            dup.validate(),
            Err(InventoryError::DuplicateDevice(_))
        ));
        let orphan = inv(vec![dev("vf", DeviceKind::NicVf, Some("nope"), None)]);
        assert!(matches!(
            orphan.validate(),
            Err(InventoryError::UnknownParent(_))
        ));
        let cycle = inv(vec![
            dev("a", DeviceKind::Other, Some("b"), None),
            dev("b", DeviceKind::Other, Some("a"), None),
        ]);
        assert!(matches!(
            cycle.validate(),
            Err(InventoryError::ParentCycle(_))
        ));
        let selfp = inv(vec![dev("a", DeviceKind::Other, Some("a"), None)]);
        assert!(matches!(
            selfp.validate(),
            Err(InventoryError::ParentCycle(_))
        ));
        let numa = inv(vec![dev("a", DeviceKind::Gpu, None, Some(9))]);
        assert!(matches!(
            numa.validate(),
            Err(InventoryError::UnknownNuma(_))
        ));
        let ctrl = inv(vec![dev("a\n", DeviceKind::Gpu, None, None)]);
        assert_eq!(ctrl.validate(), Err(InventoryError::BadString));
    }

    #[test]
    fn rejects_bad_numa_and_strings() {
        let mut i = inv(vec![]);
        i.numa_nodes.push(NumaNode {
            id: 0,
            ..Default::default()
        });
        assert_eq!(i.validate(), Err(InventoryError::DuplicateNuma(0)));
        let mut i = inv(vec![]);
        i.numa_nodes[0].cpus = vec![0, 1];
        i.numa_nodes[0].reserved_cpus = vec![5];
        assert_eq!(i.validate(), Err(InventoryError::BadReservedCpus(0)));
        let mut i = inv(vec![]);
        i.cpu_model = Some("x\u{1b}[31m".into());
        assert_eq!(i.validate(), Err(InventoryError::BadString));
        let st = NodeStatus {
            agent_version: Some("v\n".into()),
            ..Default::default()
        };
        assert_eq!(st.validate(), Err(InventoryError::BadString));
    }

    #[test]
    fn unknown_parent_names_the_offender() {
        let i = inv(vec![
            dev("a", DeviceKind::Other, Some("b"), None),
            dev("b", DeviceKind::Other, Some("missing"), None),
        ]);
        assert_eq!(i.validate(), Err(InventoryError::UnknownParent("b".into())));
    }

    #[test]
    fn long_chain_is_accepted_and_tail_cycle_rejected() {
        let n = MAX_DEVICES;
        let chain: Vec<Device> = (0..n)
            .map(|k| {
                let parent = (k + 1 < n).then(|| format!("d{}", k + 1));
                dev(&format!("d{k}"), DeviceKind::Other, parent.as_deref(), None)
            })
            .collect();
        assert_eq!(inv(chain.clone()).validate(), Ok(()));
        let mut cyc = chain;
        if let Some(last) = cyc.last_mut() {
            last.parent = Some(format!("d{}", n / 2));
        }
        assert!(matches!(
            inv(cyc).validate(),
            Err(InventoryError::ParentCycle(_))
        ));
    }

    #[test]
    fn attr_values_deserialize() {
        let v: BTreeMap<String, AttrValue> =
            serde_json::from_str(r#"{"a":true,"b":-1,"c":18446744073709551615,"d":2.4,"e":"x"}"#)
                .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(v.get("c"), Some(&AttrValue::UInt(u64::MAX)));
        assert_eq!(v.get("d"), Some(&AttrValue::Float(2.4)));
        assert!(serde_json::from_str::<AttrValue>("null").is_err());
    }

    fn host() -> HostStatus {
        HostStatus {
            os_version: Some("2026.1.0".into()),
            platform_version: Some("2026.1.1".into()),
            slots: Some(HostSlots {
                booted: SlotName::A,
                a: SlotContents::Image {
                    version: "2026.1.0".into(),
                },
                b: SlotContents::Image {
                    version: "2026.2.0".into(),
                },
            }),
            last_update: HostUpdate::Failed {
                version: "2026.2.0".into(),
                reason: "not_marked_good".into(),
            },
        }
    }

    fn with_host(h: HostStatus) -> Result<(), InventoryError> {
        NodeStatus {
            host: Some(h),
            ..Default::default()
        }
        .validate()
    }

    #[test]
    fn host_status_shape() {
        let v = serde_json::to_value(host()).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            v,
            serde_json::json!({
                "os_version": "2026.1.0",
                "platform_version": "2026.1.1",
                "slots": {
                    "booted": "a",
                    "a": {"contents": "image", "version": "2026.1.0"},
                    "b": {"contents": "image", "version": "2026.2.0"}
                },
                "last_update": {"state": "failed", "version": "2026.2.0",
                                "reason": "not_marked_good"}
            })
        );
        assert_eq!(
            serde_json::from_value::<HostStatus>(v).ok(),
            Some(host()),
            "round trip"
        );
        // Everything may be missing (a node that could read nothing of it): no update known.
        let empty: HostStatus = serde_json::from_str("{}").unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(empty, HostStatus::default());
        assert_eq!(
            serde_json::to_value(&empty).ok(),
            Some(serde_json::json!({"last_update": {"state": "none"}}))
        );
        let empty_slot: SlotContents = serde_json::from_str(r#"{"contents": "empty"}"#)
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(empty_slot, SlotContents::Empty);
        // A status without it (a machine that is not the host image) has no `host` at all.
        let st =
            serde_json::to_value(NodeStatus::default()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(st.get("host").is_none());
        assert_eq!(with_host(host()), Ok(()));
        assert_eq!(with_host(HostStatus::default()), Ok(()));
    }

    #[test]
    fn host_status_refuses_bad_versions() {
        for bad in [
            "",
            "2026",
            "2026.1",
            "2026..0",
            "2026.1.0.0",
            "2026.1.0\n",
            "2026.1.0 ",
            "v2026.1.0",
            "2026.1.0-rc1",
            "\u{1b}[2J2026.1.0",
            "2026.1.\u{202e}0",
            "2026.1.\u{0663}",
            "1111111111111.1.1",
            &"9".repeat(4096),
        ] {
            let set: [fn(&mut HostStatus, String); 5] = [
                |h, v| h.os_version = Some(v),
                |h, v| h.platform_version = Some(v),
                |h, v| {
                    if let Some(s) = &mut h.slots {
                        s.b = SlotContents::Image { version: v };
                    }
                },
                |h, v| {
                    h.last_update = HostUpdate::Failed {
                        version: v,
                        reason: "not_marked_good".into(),
                    }
                },
                |h, v| {
                    h.os_version = None;
                    if let Some(s) = &mut h.slots {
                        s.a = SlotContents::Image { version: v };
                    }
                },
            ];
            for (i, f) in set.iter().enumerate() {
                let mut h = host();
                f(&mut h, bad.into());
                assert_eq!(
                    with_host(h),
                    Err(InventoryError::BadHostVersion),
                    "{i} {bad:?}"
                );
            }
        }
        // The longest version text there is, and one past the bound.
        let mut h = host();
        h.platform_version = Some("9999.999.9999".into());
        assert_eq!(with_host(h), Ok(()));
        let mut h = host();
        h.platform_version = Some("999999.9999.9999".into());
        assert_eq!(
            h.platform_version.as_ref().map(String::len),
            Some(MAX_VERSION_LEN)
        );
        assert_eq!(with_host(h), Ok(()), "text only: the controller parses it");
        let mut h = host();
        h.platform_version = Some("9999999.9999.9999".into());
        assert_eq!(with_host(h), Err(InventoryError::BadHostVersion));
    }

    /// #167 PR 5: the stored form of a node's placement. `eligible` is not written, neither for
    /// the node nor as a role's entry; the words are pinned. Only added to.
    #[test]
    fn the_node_spec_with_placement_known_answer() -> Result<(), serde_json::Error> {
        let open = NodeSpec {
            roles: [Role::Compute].into(),
            ..Default::default()
        };
        assert_eq!(serde_json::to_string(&open)?, r#"{"roles":["compute"]}"#);
        let closed = NodeSpec {
            placement: Placement::Ineligible,
            role_placement: [(Role::Compute, Placement::Ineligible)].into(),
            ..open.clone()
        };
        let text = r#"{"roles":["compute"],"placement":"ineligible","role_placement":{"compute":"ineligible"}}"#;
        assert_eq!(serde_json::to_string(&closed)?, text);
        assert_eq!(serde_json::from_str::<NodeSpec>(text)?, closed);
        let words = [
            (Placement::Eligible, "eligible"),
            (Placement::Ineligible, "ineligible"),
            (Placement::Maintenance, "maintenance"),
        ];
        for (p, word) in words {
            assert_eq!(serde_json::to_value(p)?, serde_json::json!(word));
            assert_eq!(p.name(), word);
            assert_eq!(
                serde_json::from_str::<Placement>(&format!("\"{word}\""))?,
                p
            );
        }
        // A spec of the release before, with its `unschedulable`, is read; the flag is not kept.
        let old: NodeSpec = serde_json::from_str(r#"{"roles":[],"unschedulable":true}"#)?;
        assert_eq!(old.placement, Placement::Eligible);
        assert!(serde_json::from_str::<Placement>(r#""draining""#).is_err());
        Ok(())
    }

    /// The effective placement of a role is the stricter of the node's and the role's (owner's
    /// decision Q256), the node's named on a tie: the nine pairs. An entry for a role the node
    /// does not hold is ignored.
    #[test]
    fn the_effective_state_is_the_stricter_of_node_and_role() {
        use Placement::{Eligible as E, Ineligible as I, Maintenance as M};
        use PlacementFrom::{Node as N, Role as R};
        let pairs = [
            (E, E, E, None),
            (E, I, I, Some(R)),
            (E, M, M, Some(R)),
            (I, E, I, Some(N)),
            (I, I, I, Some(N)),
            (I, M, M, Some(R)),
            (M, E, M, Some(N)),
            (M, I, M, Some(N)),
            (M, M, M, Some(N)),
        ];
        for (node, role, state, from) in pairs {
            let spec = NodeSpec {
                roles: [Role::Compute].into(),
                placement: node,
                role_placement: [(Role::Compute, role)].into(),
                ..Default::default()
            };
            let got = spec.configured_placement(Role::Compute);
            assert_eq!(got, EffectivePlacement { state, from }, "{node:?} {role:?}");
            assert_eq!(
                spec.configured_to_take_instances(),
                state == E,
                "{node:?} {role:?}"
            );
        }
        // The same entries on a node without `compute`: ignored, and nothing taken.
        let unheld = NodeSpec {
            role_placement: [(Role::Compute, I)].into(),
            ..Default::default()
        };
        assert_eq!(
            unheld.configured_placement(Role::Compute),
            EffectivePlacement::default()
        );
        assert!(!unheld.configured_to_take_instances());
    }

    /// What this release takes of a placement (Q258 a, Q265 c): `maintenance` refused for the
    /// node and for the role; an entry for any role but `compute` refused.
    #[test]
    fn this_release_takes_eligible_and_ineligible_for_the_node_and_compute() {
        let spec = |node: Placement, entries: &[(Role, Placement)]| NodeSpec {
            roles: Role::ALL.into(),
            placement: node,
            role_placement: entries.iter().copied().collect(),
            ..Default::default()
        };
        for node in [Placement::Eligible, Placement::Ineligible] {
            assert_eq!(spec(node, &[]).validate(), Ok(()));
            let entry = [(Role::Compute, Placement::Ineligible)];
            assert_eq!(spec(node, &entry).validate(), Ok(()));
        }
        let maintenance = Err(InventoryError::MaintenanceNotInRelease);
        assert_eq!(spec(Placement::Maintenance, &[]).validate(), maintenance);
        let entry = [(Role::Compute, Placement::Maintenance)];
        assert_eq!(spec(Placement::Eligible, &entry).validate(), maintenance);
        for role in [
            Role::Controller,
            Role::Storage,
            Role::Gateway,
            Role::StandbyController,
        ] {
            assert_eq!(
                spec(Placement::Eligible, &[(role, Placement::Ineligible)]).validate(),
                Err(InventoryError::RolePlacementNotCompute),
                "{role:?}"
            );
        }
    }

    #[test]
    fn a_target_host_version_is_bounded_version_text() {
        let spec = |v: Option<&str>| NodeSpec {
            host_version: v.map(Into::into),
            ..Default::default()
        };
        assert_eq!(spec(None).validate(), Ok(()));
        assert_eq!(spec(Some("2026.1.0")).validate(), Ok(()));
        assert_eq!(spec(Some("9999.999.9999")).validate(), Ok(()));
        for bad in [
            "",
            "2026.1",
            "2026.1.0.0",
            "2026.1.0\n",
            "v2026.1.0",
            "2026.1.0-rc1",
            "2026.1.\u{202e}0",
            "9999999.9999.9999",
            &"9".repeat(4096),
        ] {
            assert_eq!(
                spec(Some(bad)).validate(),
                Err(InventoryError::BadHostVersion),
                "{bad:?}"
            );
        }
        // Absent is not serialized: a spec without a target reads as before.
        let v = serde_json::to_value(spec(None)).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(v.get("host_version").is_none());
        let back: NodeSpec = serde_json::from_value(serde_json::json!({"roles": []}))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back.host_version, None);
    }

    /// The non-voting controller role's name is one string, and the member kinds and states are
    /// the names stored in member records and shown in node status (an at-rest and API form:
    /// only ever added to).
    #[test]
    fn roles_and_member_names_on_the_wire() {
        let text = |v: serde_json::Value| v.as_str().map(str::to_owned).unwrap_or_default();
        let names: Vec<String> = Role::ALL
            .iter()
            .map(|r| text(serde_json::to_value(r).unwrap_or_else(|e| unreachable!("{e}"))))
            .collect();
        assert_eq!(
            names,
            [
                "controller",
                "compute",
                "storage",
                "gateway",
                "standby-controller"
            ]
        );
        for r in Role::ALL {
            let back: Role = serde_json::from_value(serde_json::to_value(r).unwrap_or_default())
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(back, r);
        }
        assert_eq!(
            Role::StandbyController.member_kind(),
            Some(MemberKind::NonVoting)
        );
        assert_eq!(Role::Controller.member_kind(), Some(MemberKind::Controller));
        assert!(
            Role::ALL
                .iter()
                .filter(|r| !matches!(r, Role::StandbyController | Role::Controller))
                .all(|r| r.member_kind().is_none())
        );
        let kinds = [MemberKind::Controller, MemberKind::NonVoting]
            .map(|k| text(serde_json::to_value(k).unwrap_or_default()));
        assert_eq!(kinds, ["controller", "non_voting"]);
        use MemberState::*;
        let states = [Adding, Learner, Ready, Voter, Removing, Removed]
            .map(|s| text(serde_json::to_value(s).unwrap_or_default()));
        let names = [Adding, Learner, Ready, Voter, Removing, Removed].map(|s| s.name().to_owned());
        assert_eq!(names, states);
        assert_eq!(
            states,
            ["adding", "learner", "ready", "voter", "removing", "removed"]
        );
    }

    /// The member list's wire form: Raft roles by name, and every field that may be unknown left
    /// out when it is (not answered by the leader, nothing unreadable).
    #[test]
    fn the_member_list_on_the_wire() {
        use RaftRole::*;
        let roles = [Leader, Voter, Learner, NotInRaft]
            .map(|r| serde_json::to_value(r).unwrap_or_default());
        assert_eq!(
            roles,
            ["leader", "voter", "learner", "not_in_raft"].map(serde_json::Value::from)
        );
        let bare = MemberList {
            members: vec![MemberHealth {
                id: 2,
                node: crate::Name::new("n2").unwrap_or_else(|e| unreachable!("{e}")),
                kind: MemberKind::NonVoting,
                state: MemberState::Adding,
                address: None,
                since: time::OffsetDateTime::UNIX_EPOCH,
                raft_role: None,
                behind: None,
                last_contact_ms: None,
                keys_sent: None,
                removal: None,
                may_hold: Vec::new(),
                removal_error: None,
                node_reports: None,
            }],
            ..Default::default()
        };
        let text = serde_json::to_string(&bare).unwrap_or_default();
        assert_eq!(
            text,
            r#"{"members":[{"id":2,"node":"n2","kind":"non_voting","state":"adding","since":"1970-01-01T00:00:00Z"}]}"#
        );
        let back: MemberList = serde_json::from_str(&text).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, bare);
        // A controller member given the keys: when, shown.
        let mut given = bare.clone();
        given.members[0].keys_sent = Some(time::OffsetDateTime::UNIX_EPOCH);
        let text = serde_json::to_string(&given).unwrap_or_default();
        assert!(
            text.contains(r#""keys_sent":"1970-01-01T00:00:00Z""#),
            "{text}"
        );
        let back: MemberList = serde_json::from_str(&text).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, given);
        // A removed record whose removal is not over (role removal): its removal, what its machine
        // may still hold, why its state cannot be told, what its node reports.
        let mut removing = bare.clone();
        let m = &mut removing.members[0];
        m.state = MemberState::Removed;
        m.removal = Some(RemovalState::InProgress);
        m.may_hold = MemberKind::NonVoting.may_hold();
        m.removal_error = Some("cannot be read".into());
        m.node_reports = Some(NODE_REPORTS_NONE.into());
        let text = serde_json::to_string(&removing).unwrap_or_default();
        assert_eq!(
            text,
            r#"{"members":[{"id":2,"node":"n2","kind":"non_voting","state":"removed","since":"1970-01-01T00:00:00Z","removal":"in_progress","may_hold":["store","member_keys"],"removal_error":"cannot be read","node_reports":"not_reported"}]}"#
        );
        let back: MemberList = serde_json::from_str(&text).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, removing);
    }

    /// `status.role_removals` (role removal) on the wire: its states' tokens, an entry's known
    /// form, what a controller's machine may still hold; absent when there is none, so a status
    /// without it reads and writes as before; a reader of the previous release (which knows no such
    /// field) reads a status that has one.
    #[test]
    fn role_removals_on_the_wire() {
        use RemovalState::*;
        let states = [Requested, InProgress, Failed, Done, Forced]
            .map(|s| serde_json::to_value(s).unwrap_or_default());
        assert_eq!(
            states,
            ["requested", "in_progress", "failed", "done", "forced"].map(serde_json::Value::from)
        );
        assert_eq!(
            MemberKind::Controller.may_hold(),
            ["store", "member_keys", "ca_key", "platform_key"]
        );
        assert_eq!(MemberKind::Controller.role(), Role::Controller);
        assert_eq!(MemberKind::NonVoting.role(), Role::StandbyController);
        let r = RoleRemoval {
            node: None,
            role: Role::Controller,
            state: Failed,
            since: time::OffsetDateTime::UNIX_EPOCH,
            limit: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1)),
            member: Some(3),
            node_reports: Some("clearing:busy".into()),
            may_hold: MemberKind::Controller.may_hold(),
            error: None,
            how: None,
            by: None,
            ended: None,
            compute: None,
        };
        let status = NodeStatus {
            role_removals: vec![r],
            ..Default::default()
        };
        let text = serde_json::to_string(&status).unwrap_or_default();
        assert!(
            text.contains(
                r#""role_removals":[{"role":"controller","state":"failed","since":"1970-01-01T00:00:00Z","limit":"1970-01-01T01:00:00Z","member":3,"node_reports":"clearing:busy","may_hold":["store","member_keys","ca_key","platform_key"]}]"#
            ),
            "{text}"
        );
        let back: NodeStatus = serde_json::from_str(&text).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, status);
        let none = serde_json::to_string(&NodeStatus::default()).unwrap_or_default();
        assert!(!none.contains("role_removals"), "{none}");
        // The previous release's status (no such field) reads it.
        #[derive(Deserialize)]
        struct Previous {
            #[allow(dead_code)]
            phase: NodePhase,
        }
        let read: Result<Previous, _> = serde_json::from_str(&text);
        assert!(read.is_ok(), "{read:?}", read = read.err());
    }

    /// Role removal, RR-4: an ended removal on the wire (known answers, only ever added to), the
    /// list of removals, the `how` tokens, and the bodies of force and forget. An entry with the new
    /// fields reads in the form of the previous release (RR-3's, `node_reports` required), so a
    /// node's `status.role_removals` reads as before; the answer of force and forget has no
    /// `node_reports` and is read only by this release's clients.
    #[test]
    fn ended_removals_and_their_requests_on_the_wire() {
        assert_eq!(
            [
                HOW_REPORTED,
                HOW_NEVER_JOINED,
                HOW_RESTORE,
                HOW_FORCED,
                HOW_FORGOTTEN
            ],
            ["reported", "never_joined", "restore", "forced", "forgotten"]
        );
        // A role's name in a refusal is its name on the wire.
        for r in Role::ALL {
            assert_eq!(
                serde_json::to_value(r).unwrap_or_default(),
                serde_json::Value::from(r.name())
            );
        }
        let t = time::OffsetDateTime::UNIX_EPOCH;
        let by = format!("torngatk1-sha256:{}", "ab".repeat(32));
        let forced = RoleRemoval {
            node: Some(crate::Name::new("n2").unwrap_or_else(|e| unreachable!("{e}"))),
            role: Role::Controller,
            state: RemovalState::Forced,
            since: t,
            limit: None,
            member: Some(4),
            node_reports: Some(NODE_REPORTS_HELD.into()),
            may_hold: MemberKind::Controller.may_hold(),
            error: None,
            how: Some(HOW_FORCED.into()),
            by: Some(by.clone()),
            ended: Some(t + time::Duration::minutes(20)),
            compute: None,
        };
        let forgotten = RoleRemoval {
            role: Role::StandbyController,
            member: Some(5),
            node_reports: None,
            may_hold: MemberKind::NonVoting.may_hold(),
            how: Some(HOW_FORGOTTEN.into()),
            ..forced.clone()
        };
        let reported = RoleRemoval {
            state: RemovalState::Done,
            member: Some(6),
            node_reports: Some(NODE_REPORTS_CLEARED.into()),
            may_hold: Vec::new(),
            how: Some(HOW_REPORTED.into()),
            by: None,
            ..forced.clone()
        };
        let list = RoleRemovalList {
            removals: vec![forced.clone(), forgotten.clone(), reported.clone()],
        };
        let text = serde_json::to_string(&list).unwrap_or_default();
        assert_eq!(
            text,
            format!(
                r#"{{"removals":[{{"node":"n2","role":"controller","state":"forced","since":"1970-01-01T00:00:00Z","member":4,"node_reports":"held","may_hold":["store","member_keys","ca_key","platform_key"],"how":"forced","by":"{by}","ended":"1970-01-01T00:20:00Z"}},{{"node":"n2","role":"standby-controller","state":"forced","since":"1970-01-01T00:00:00Z","member":5,"may_hold":["store","member_keys"],"how":"forgotten","by":"{by}","ended":"1970-01-01T00:20:00Z"}},{{"node":"n2","role":"controller","state":"done","since":"1970-01-01T00:00:00Z","member":6,"node_reports":"cleared","how":"reported","ended":"1970-01-01T00:20:00Z"}}]}}"#
            )
        );
        let back: RoleRemovalList =
            serde_json::from_str(&text).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(back, list);
        // The previous release's form of an entry reads one that has the new fields.
        #[derive(Deserialize)]
        struct Previous {
            #[allow(dead_code)]
            role: Role,
            #[allow(dead_code)]
            state: RemovalState,
            #[allow(dead_code)]
            node_reports: String,
        }
        for r in [&forced, &reported] {
            let one = serde_json::to_string(r).unwrap_or_default();
            let read: Result<Previous, _> = serde_json::from_str(&one);
            assert!(read.is_ok(), "{one}: {:?}", read.err());
        }

        // Force: a member id for a member role, a number for compute, nothing else.
        let force = |v: serde_json::Value| serde_json::from_value::<ForceRemoveRole>(v);
        let ok = force(serde_json::json!({"role": "standby-controller", "member": 5}))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            serde_json::to_string(&ok).unwrap_or_default(),
            r#"{"role":"standby-controller","member":5}"#
        );
        for (body, valid) in [
            (serde_json::json!({"role": "controller", "member": 4}), true),
            (
                serde_json::json!({"role": "standby-controller", "member": 5}),
                true,
            ),
            (serde_json::json!({"role": "compute", "number": 3}), true),
            (serde_json::json!({"role": "controller"}), false),
            (
                serde_json::json!({"role": "controller", "member": 0}),
                false,
            ),
            (
                serde_json::json!({"role": "controller", "member": 4, "number": 1}),
                false,
            ),
            (serde_json::json!({"role": "compute"}), false),
            (serde_json::json!({"role": "compute", "number": 0}), false),
            (serde_json::json!({"role": "compute", "member": 4}), false),
            (serde_json::json!({"role": "storage", "number": 1}), false),
            (serde_json::json!({"role": "gateway", "member": 1}), false),
            // A compute removal waits for no membership report: the flag has nothing to drop.
            (
                serde_json::json!({"role": "compute", "number": 3, "drop_report_time": true}),
                false,
            ),
            (
                serde_json::json!({"role": "standby-controller", "member": 5, "drop_report_time": true}),
                true,
            ),
        ] {
            let r = force(body.clone()).unwrap_or_else(|e| unreachable!("{body}: {e}"));
            assert_eq!(r.validate().is_ok(), valid, "{body}: {:?}", r.validate());
        }
        assert!(
            force(serde_json::json!({"role": "controller", "member": 4, "all": true})).is_err()
        );
        // Forget: one member id, above 0.
        let forget = |v: serde_json::Value| serde_json::from_value::<RemoveMember>(v);
        let f = forget(serde_json::json!({"member": 5})).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            f,
            RemoveMember {
                member: 5,
                drop_report_time: false
            }
        );
        assert!(f.validate().is_ok());
        let zero = forget(serde_json::json!({"member": 0})).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(zero.validate().is_err());
        assert!(forget(serde_json::json!({})).is_err());
        assert!(forget(serde_json::json!({"member": 5, "members": [5]})).is_err());
        // Q140 c: `drop_report_time`, false when absent and then not written (the body an earlier
        // server reads), true when given.
        assert_eq!(
            serde_json::to_string(&f).unwrap_or_default(),
            r#"{"member":5}"#
        );
        let drop = forget(serde_json::json!({"member": 5, "drop_report_time": true}))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(drop.drop_report_time);
        assert_eq!(
            serde_json::to_string(&drop).unwrap_or_default(),
            r#"{"member":5,"drop_report_time":true}"#
        );
        let force_drop = force(serde_json::json!({
            "role": "controller", "member": 4, "drop_report_time": true
        }))
        .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(force_drop.drop_report_time && force_drop.validate().is_ok());
        assert!(!ok.drop_report_time);
    }

    /// What a node reports of a member, as a `node_reports` token: none, a later release's part,
    /// held, clearing (with why), cleared at the id or above, else nothing.
    #[test]
    fn what_a_node_reports_of_a_member_as_a_token() {
        let uid = "00112233445566778899aabbccddeeff";
        let held = MembershipReport {
            held: Some(HeldMembership {
                cluster_uid: uid.into(),
                id: 9,
                kind: "non_voting".into(),
            }),
            ..Default::default()
        };
        let clearing = MembershipReport {
            clearing: Some(ClearingMembership {
                cluster_uid: uid.into(),
                id: 4,
                reason: "busy".into(),
            }),
            ..Default::default()
        };
        let cleared = MembershipReport {
            cleared: Some(ClearedMembership {
                cluster_uid: uid.into(),
                id: 4,
            }),
            ..Default::default()
        };
        let later: MembershipReport = serde_json::from_str(&format!(
            r#"{{"cleared":{{"cluster_uid":"{uid}","id":4}},"retired":{{}}}}"#
        ))
        .unwrap_or_else(|e| unreachable!("{e}"));
        for (report, id, want) in [
            (None, 4, NODE_REPORTS_NONE),
            (Some(&later), 4, NODE_REPORTS_UNKNOWN_PARTS),
            (Some(&held), 4, NODE_REPORTS_HELD),
            (Some(&clearing), 4, "clearing:busy"),
            (Some(&cleared), 4, NODE_REPORTS_CLEARED),
            (Some(&cleared), 3, NODE_REPORTS_CLEARED),
            (Some(&cleared), 5, NODE_REPORTS_NOTHING),
            (Some(&MembershipReport::default()), 4, NODE_REPORTS_NOTHING),
        ] {
            assert_eq!(
                MembershipReport::of_member(report, id),
                want,
                "{report:?} {id}"
            );
        }
    }

    /// A peer address is one other members can reach: unicast, not loopback nor unspecified, a
    /// port. Absent, it is not serialized: a spec without one reads and writes as before.
    #[test]
    fn a_peer_address_is_reachable_unicast_with_a_port() {
        let spec = |a: &str| NodeSpec {
            peer_address: Some(a.parse().unwrap_or_else(|e| unreachable!("{a}: {e}"))),
            ..Default::default()
        };
        for good in [
            "10.0.0.2:7445",
            "[2001:db8::2]:7445",
            "192.0.2.1:1",
            // Just outside the link-local ranges and the broadcast address.
            "169.253.255.255:7445",
            "169.255.0.0:7445",
            "255.255.255.254:7445",
            "[fe7f:ffff::1]:7445",
            "[fec0::1]:7445",
        ] {
            assert_eq!(spec(good).validate(), Ok(()), "{good}");
        }
        for bad in [
            "127.0.0.1:7445",
            "[::1]:7445",
            "[::ffff:127.0.0.1]:7445",
            "0.0.0.0:7445",
            "[::]:7445",
            "224.0.0.1:7445",
            "10.0.0.2:0",
            "255.255.255.255:7445",
            "[::ffff:255.255.255.255]:7445",
            "169.254.0.0:7445",
            "169.254.255.255:7445",
            "[::ffff:169.254.1.1]:7445",
            "[fe80::1]:7445",
            "[febf:ffff::1]:7445",
        ] {
            assert_eq!(
                spec(bad).validate(),
                Err(InventoryError::BadPeerAddress),
                "{bad}"
            );
        }
        let v = serde_json::to_value(NodeSpec::default()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(v.get("peer_address").is_none());
        let v = serde_json::to_value(NodeStatus::default()).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(v.get("control_address").is_none() && v.get("member").is_none());
        assert!(v.get("member_error").is_none());
    }

    #[test]
    fn host_status_refuses_bad_reasons() {
        for bad in [
            "",
            "Not_marked_good",
            "_x",
            "1x",
            "not marked good",
            "not-marked-good",
            "x\n",
            "x\u{1b}[31m",
            "x\u{200b}",
            "\u{e9}",
            &"x".repeat(MAX_REASON_LEN + 1),
        ] {
            let mut h = host();
            h.last_update = HostUpdate::Failed {
                version: "2026.2.0".into(),
                reason: bad.into(),
            };
            assert_eq!(with_host(h), Err(InventoryError::BadHostReason), "{bad:?}");
        }
        let mut h = host();
        h.last_update = HostUpdate::Failed {
            version: "2026.2.0".into(),
            reason: "x".repeat(MAX_REASON_LEN),
        };
        assert_eq!(with_host(h), Ok(()));
    }

    #[test]
    fn host_status_refuses_contradictions() {
        let bad = |f: fn(&mut HostStatus)| {
            let mut h = host();
            f(&mut h);
            with_host(h)
        };
        let inconsistent =
            |r: Result<(), InventoryError>| matches!(r, Err(InventoryError::HostInconsistent(_)));
        // The booted slot is empty, or holds another version than the running one.
        assert!(inconsistent(bad(|h| {
            if let Some(s) = &mut h.slots {
                s.a = SlotContents::Empty;
            }
        })));
        assert!(inconsistent(bad(|h| {
            if let Some(s) = &mut h.slots {
                s.booted = SlotName::B;
            }
        })));
        // Hiding a failure: a failed update of the running version, a trial or a kept update of
        // another version than the running one, or with no running version.
        assert!(inconsistent(bad(|h| {
            h.last_update = HostUpdate::Failed {
                version: "2026.1.0".into(),
                reason: "not_marked_good".into(),
            }
        })));
        for (version, running) in [("2026.2.0", Some("2026.1.0")), ("2026.1.0", None)] {
            for update in [
                HostUpdate::Trial {
                    version: version.into(),
                },
                HostUpdate::Confirmed {
                    version: version.into(),
                },
            ] {
                let mut h = host();
                h.slots = None;
                h.os_version = running.map(Into::into);
                h.last_update = update.clone();
                assert!(inconsistent(with_host(h)), "{update:?} {running:?}");
            }
        }
        // What agrees is accepted: a slot whose labels are not an image's, an unknown running
        // version, a trial of the running version.
        assert_eq!(
            bad(|h| {
                if let Some(s) = &mut h.slots {
                    s.a = SlotContents::Unknown;
                }
            }),
            Ok(())
        );
        assert_eq!(bad(|h| h.os_version = None), Ok(()));
        assert_eq!(
            bad(|h| {
                h.last_update = HostUpdate::Trial {
                    version: "2026.1.0".into(),
                }
            }),
            Ok(())
        );
    }

    #[test]
    fn host_status_staged_and_write_interrupted() {
        let with = |u: HostUpdate| {
            let mut h = host();
            h.last_update = u;
            with_host(h)
        };
        let staged = |v: &str| HostUpdate::Staged { version: v.into() };
        assert_eq!(with(staged("2026.2.0")), Ok(()));
        assert_eq!(
            serde_json::to_value(staged("2026.2.0")).ok(),
            Some(serde_json::json!({"state": "staged", "version": "2026.2.0"}))
        );
        // Not a version, and the version that runs.
        assert_eq!(
            with(staged("2026.2.0\u{1b}")),
            Err(InventoryError::BadHostVersion)
        );
        assert!(matches!(
            with(staged("2026.1.0")),
            Err(InventoryError::HostInconsistent(_))
        ));
        assert_eq!(
            with(HostUpdate::Failed {
                version: "2026.2.0".into(),
                reason: "write_interrupted".into()
            }),
            Ok(())
        );
    }

    #[test]
    fn host_status_unknown_carries_a_reason_token() {
        let unknown = |reason: &str| {
            let mut h = host();
            h.last_update = HostUpdate::Unknown {
                reason: reason.into(),
            };
            h
        };
        assert_eq!(with_host(unknown("boot_unreadable")), Ok(()));
        assert_eq!(
            serde_json::to_value(unknown("boot_unreadable").last_update).ok(),
            Some(serde_json::json!({"state": "unknown", "reason": "boot_unreadable"}))
        );
        for bad in [
            "",
            "Boot",
            "x\n",
            "x\u{1b}[2J",
            &"x".repeat(MAX_REASON_LEN + 1),
        ] {
            assert_eq!(
                with_host(unknown(bad)),
                Err(InventoryError::BadHostReason),
                "{bad:?}"
            );
        }
        // With no versions and no slots at all (a node that could read nothing but this).
        let h = HostStatus {
            last_update: HostUpdate::Unknown {
                reason: "boot_unreadable".into(),
            },
            ..Default::default()
        };
        assert_eq!(with_host(h), Ok(()));
        assert!(
            serde_json::from_str::<HostUpdate>(r#"{"state": "unknown"}"#).is_err(),
            "a reason is required"
        );
    }

    #[test]
    fn host_status_refuses_unknown_states() {
        for bad in [
            r#"{"last_update": {"state": "succeeded", "version": "2026.1.0"}}"#,
            r#"{"last_update": {"state": "failed", "version": "2026.2.0"}}"#,
            r#"{"slots": {"booted": "c", "a": {"contents": "empty"}, "b": {"contents": "empty"}}}"#,
            r#"{"slots": {"booted": "a", "a": {"contents": "image"}, "b": {"contents": "empty"}}}"#,
            r#"{"os_version": 2026}"#,
        ] {
            assert!(serde_json::from_str::<HostStatus>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_oversized() {
        let big = inv((0..=MAX_DEVICES)
            .map(|i| dev(&format!("d{i}"), DeviceKind::Disk, None, None))
            .collect());
        assert_eq!(big.validate(), Err(InventoryError::TooLarge));
    }

    /// The peer protocol number a node reports: absent when not reported (and then not written),
    /// read from a report of the previous version (without it) and by it (which ignores it),
    /// and bounded when validated.
    #[test]
    fn the_reported_peer_protocol_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.peer_protocol, None);
        assert!(!serde_json::to_string(&without)?.contains("peer_protocol"));
        let with: NodeStatus =
            serde_json::from_str(r#"{"agent_version":"2026.1.0","peer_protocol":2}"#)?;
        assert_eq!(with.peer_protocol, Some(2));
        assert!(serde_json::to_string(&with)?.contains(r#""peer_protocol":2"#));
        assert_eq!(with.validate(), Ok(()));
        for n in [0, MAX_PEER_PROTOCOL + 1, u32::MAX] {
            let bad = NodeStatus {
                peer_protocol: Some(n),
                ..Default::default()
            };
            assert_eq!(bad.validate(), Err(InventoryError::BadPeerProtocol), "{n}");
        }
        for n in [1, MAX_PEER_PROTOCOL] {
            let ok = NodeStatus {
                peer_protocol: Some(n),
                ..Default::default()
            };
            assert_eq!(ok.validate(), Ok(()));
        }
        // Not a number: refused when read.
        assert!(serde_json::from_str::<NodeStatus>(r#"{"peer_protocol":"2"}"#).is_err());
        Ok(())
    }

    /// The version of the protocol that the node and the controllers speak, as the node last
    /// announced it.
    ///
    /// The control protocol number of a node's record: absent when none (and then not written),
    /// read from a record of the previous version (without it), and a record with it read by a
    /// reader that does not know it (the field is skipped).
    #[test]
    fn the_control_protocol_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.control_protocol, None);
        assert!(!serde_json::to_string(&without)?.contains("control_protocol"));
        let with: NodeStatus = serde_json::from_str(r#"{"control_protocol":1}"#)?;
        assert_eq!(with.control_protocol, Some(1));
        assert!(serde_json::to_string(&with)?.contains(r#""control_protocol":1"#));
        /// The status as a release before control protocol numbers reads it (unknown fields
        /// skipped, as `NodeStatus` does).
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            agent_version: Option<String>,
        }
        let old: Previous =
            serde_json::from_str(r#"{"agent_version":"2026.1.0","control_protocol":1}"#)?;
        assert_eq!(old.agent_version.as_deref(), Some("2026.1.0"));
        Ok(())
    }

    /// V2 (#144 step 1, S1-7b): why a node's controller program refuses to start, as the node
    /// reports it: absent by default and then not written; the known answer read and written as
    /// it is; a lowercase token when validated (a reason added later passes, text that is not a
    /// token does not); and a status with it read by a controller of the previous release, which
    /// skips the field (`NodeStatus` does not deny unknown fields).
    #[test]
    fn the_controller_refusal_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.controller_refusal, None);
        assert!(!serde_json::to_string(&without)?.contains("controller_refusal"));
        let text = r#"{"agent_version":"2026.1.0","controller_refusal":"recovery_cut_short"}"#;
        let with: NodeStatus = serde_json::from_str(text)?;
        assert_eq!(
            with.controller_refusal.as_deref(),
            Some(CONTROLLER_REFUSAL_RECOVERY_CUT_SHORT)
        );
        assert!(
            serde_json::to_string(&with)?.contains(r#""controller_refusal":"recovery_cut_short""#)
        );
        assert_eq!(with.validate(), Ok(()));
        let reason = |r: &str| NodeStatus {
            controller_refusal: Some(r.to_owned()),
            ..Default::default()
        };
        assert_eq!(reason("a_later_reason2").validate(), Ok(()));
        for bad in [
            "",
            "Recovery_cut_short",
            "2recovery",
            "recovery cut short",
            "recovery\u{1b}[2J",
            &"r".repeat(MAX_REASON_LEN + 1),
        ] {
            assert_eq!(
                reason(bad).validate(),
                Err(InventoryError::BadControllerRefusal),
                "{bad:?}"
            );
        }
        assert!(serde_json::from_str::<NodeStatus>(r#"{"controller_refusal":1}"#).is_err());
        /// The status as the previous release reads it (unknown fields skipped).
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            agent_version: Option<String>,
        }
        let old: Previous = serde_json::from_str(text)?;
        assert_eq!(old.agent_version.as_deref(), Some("2026.1.0"));
        Ok(())
    }

    /// #141 PR 2: what is wrong with the node's copy of the store, as its member's replica reports
    /// it: absent by default and then not written; the known answer read and written as it is; a
    /// lowercase token when validated (a token a later release adds passes, text that is not a
    /// token does not); its server-set time on the wire; and a status with it read by a controller
    /// of the previous release, which skips the field (`NodeStatus` does not deny unknown fields).
    #[test]
    fn the_member_fault_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(
            (without.member_fault.as_deref(), without.member_fault_since),
            (None, None)
        );
        assert!(!serde_json::to_string(&without)?.contains("member_fault"));
        let text = r#"{"agent_version":"2026.1.0","member_fault":"cannot_catch_up"}"#;
        let with: NodeStatus = serde_json::from_str(text)?;
        assert_eq!(
            with.member_fault.as_deref(),
            Some(MEMBER_FAULT_CANNOT_CATCH_UP)
        );
        assert!(serde_json::to_string(&with)?.contains(r#""member_fault":"cannot_catch_up""#));
        assert_eq!(with.validate(), Ok(()));
        let fault = |f: &str| NodeStatus {
            member_fault: Some(f.to_owned()),
            ..Default::default()
        };
        assert_eq!(fault("a_later_fault2").validate(), Ok(()));
        assert_eq!(fault(&"f".repeat(MAX_REASON_LEN)).validate(), Ok(()));
        for bad in [
            "",
            "Cannot_catch_up",
            "2cannot",
            "cannot catch up",
            "cannot-catch-up",
            "cannot\u{1b}[2J",
            &"f".repeat(MAX_REASON_LEN + 1),
        ] {
            assert_eq!(
                fault(bad).validate(),
                Err(InventoryError::BadMemberFault),
                "{bad:?}"
            );
        }
        assert!(serde_json::from_str::<NodeStatus>(r#"{"member_fault":1}"#).is_err());
        let stamped: NodeStatus = serde_json::from_str(
            r#"{"member_fault":"cannot_catch_up","member_fault_since":"2026-12-14T10:00:00Z"}"#,
        )?;
        let since = time::OffsetDateTime::from_unix_timestamp(1_797_242_400)?;
        assert_eq!(stamped.member_fault_since, Some(since));
        /// The status as the previous release reads it (unknown fields skipped).
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            agent_version: Option<String>,
        }
        let old: Previous = serde_json::from_str(text)?;
        assert_eq!(old.agent_version.as_deref(), Some("2026.1.0"));
        Ok(())
    }

    /// #157 PR B2: the leader's scheduler as it says of itself: absent by default and then not
    /// written; `placing` alone, `paused` with its reason and time; known answers, only ever added
    /// to; a later state reads as `unknown`, a later reason as it comes, a later field inside is
    /// skipped; and a status with it read by a controller or a CLI of the previous release, which
    /// skips the field (`NodeStatus` does not deny unknown fields).
    #[test]
    fn the_scheduler_status_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.scheduler, None);
        assert!(!serde_json::to_string(&without)?.contains("scheduler"));
        let placing = r#"{"state":"placing"}"#;
        let p: SchedulerStatus = serde_json::from_str(placing)?;
        assert_eq!(
            p,
            SchedulerStatus {
                state: SchedulerRunState::Placing,
                reason: None,
                since: None
            }
        );
        assert_eq!(serde_json::to_string(&p)?, placing);
        let since = time::OffsetDateTime::from_unix_timestamp(1_797_242_400)?;
        for reason in [SCHEDULER_STORE_UNANSWERED, SCHEDULER_WAITING_FOR_NODES] {
            let text = format!(
                r#"{{"state":"paused","reason":"{reason}","since":"2026-12-14T10:00:00Z"}}"#
            );
            let paused: SchedulerStatus = serde_json::from_str(&text)?;
            assert_eq!(
                paused,
                SchedulerStatus {
                    state: SchedulerRunState::Paused,
                    reason: Some(reason.into()),
                    since: Some(since)
                }
            );
            assert_eq!(serde_json::to_string(&paused)?, text);
        }
        assert_eq!(
            (SCHEDULER_STORE_UNANSWERED, SCHEDULER_WAITING_FOR_NODES),
            ("store_unanswered", "waiting_for_nodes")
        );
        // #144 S2-8c: a reason added; the previous release reads it as it comes (`reason` is a
        // string there too).
        let text =
            r#"{"state":"paused","reason":"scheduler_not_running","since":"2026-12-14T10:00:00Z"}"#;
        let away: SchedulerStatus = serde_json::from_str(text)?;
        assert_eq!(away.reason.as_deref(), Some(SCHEDULER_NOT_RUNNING));
        assert_eq!(away.since, Some(since));
        assert_eq!(serde_json::to_string(&away)?, text);
        let later: SchedulerStatus = serde_json::from_str(
            r#"{"state":"resting","reason":"a_later_reason","more":{"x":1}}"#,
        )?;
        assert_eq!(later.state, SchedulerRunState::Unknown);
        assert_eq!(later.reason.as_deref(), Some("a_later_reason"));
        assert_eq!(
            [
                SchedulerRunState::Placing,
                SchedulerRunState::Paused,
                SchedulerRunState::Unknown
            ]
            .map(SchedulerRunState::name),
            ["placing", "paused", "unknown"]
        );
        let text = r#"{"agent_version":"2026.1.0","scheduler":{"state":"placing"}}"#;
        let with: NodeStatus = serde_json::from_str(text)?;
        assert_eq!(with.scheduler, Some(p));
        assert!(serde_json::to_string(&with)?.contains(r#""scheduler":{"state":"placing"}"#));
        /// The status as the previous release reads it (unknown fields skipped).
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            agent_version: Option<String>,
        }
        let old: Previous = serde_json::from_str(text)?;
        assert_eq!(old.agent_version.as_deref(), Some("2026.1.0"));
        Ok(())
    }

    /// #157 PR B2: nothing decides from `status.scheduler`. Outside tests, only the code that
    /// defines it (`api/`), shows it in the `controller` role's health, carries it from the
    /// scheduler to the API (the handle in `crates/seam`, the scheduler's view, the controller
    /// and its scheduling side, `sched.rs`, `torngatd`'s wiring in the serving program,
    /// `serve.rs`; since #144 S2-8a the liveness stream that carries it from the
    /// scheduling program to the serving program, `crates/seam/src/heard/`, and its test server
    /// in `crates/seam/src/testing.rs`; since #571 AS-3 the calls that take it from there to the
    /// operators' API through the controller program: `scheduler_state.rs`, the client's
    /// `operations.rs` and `relay.rs`, and `wire/operations.rs`, in `crates/seam/src`), fills it in the API's answer and leaves it out of a node's report
    /// (the agent's, and the controller's reading of one) names it. A source check over `api/src` and `crates/` (a signal, not a proof: a name built
    /// from parts would pass it); a new use fails here and needs a change to the
    /// **`status.scheduler`** entry of `docs/SECURITY-NOTES.md`.
    #[test]
    fn nothing_decides_from_the_scheduler_status() -> Result<(), Box<dyn std::error::Error>> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut todo = vec![root.join("api/src"), root.join("crates")];
        let mut seen = 0;
        let mut naming = std::collections::BTreeSet::new();
        // The type, the handle's type, and the field read or set (`.scheduler` as a whole word,
        // or as a field of a struct literal).
        let names = |code: &str| {
            code.contains("SchedulerStatus")
                || code.contains("scheduler: None")
                || code.match_indices(".scheduler").any(|(i, m)| {
                    !code[i + m.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_')
                })
        };
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d)? {
                let p = e?.path();
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                if p.is_dir() {
                    if !["tests", "target"].contains(&name) {
                        todo.push(p);
                    }
                    continue;
                }
                if p.extension().is_none_or(|x| x != "rs") || name == "tests.rs" {
                    continue;
                }
                seen += 1;
                let text = std::fs::read_to_string(&p)?;
                // The code, not its test module.
                let code = text
                    .split("#[cfg(test)]\nmod tests")
                    .next()
                    .unwrap_or_default();
                if names(code) {
                    let rel = p.strip_prefix(&root)?;
                    naming.insert(rel.to_string_lossy().into_owned());
                }
            }
        }
        assert!(seen > 100, "{seen}");
        let allowed = [
            "api/src/node.rs",
            "api/src/node/health.rs",
            "crates/agent/src/inventory.rs",
            "crates/apiserver/src/lib.rs",
            "crates/apiserver/src/platform/nodes.rs",
            "crates/apiserver/src/testing.rs",
            "crates/controller/src/lib.rs",
            "crates/controller/src/sched.rs",
            "crates/controller/src/scheduler/view.rs",
            "crates/controller/src/service.rs",
            "crates/seam/src/client/operations.rs",
            "crates/seam/src/client/relay.rs",
            "crates/seam/src/heard/client.rs",
            "crates/seam/src/heard/mod.rs",
            "crates/seam/src/heard/server.rs",
            "crates/seam/src/lib.rs",
            "crates/seam/src/scheduler_state.rs",
            "crates/seam/src/testing.rs",
            "crates/seam/src/wire/operations.rs",
            "crates/torngatd/src/serve.rs",
        ];
        assert_eq!(
            naming.iter().map(String::as_str).collect::<Vec<_>>(),
            allowed
        );
        Ok(())
    }

    /// #141 PR 2: nothing decides from `status.member_fault`. Outside tests, only the code that
    /// makes it (the replica's condition, the program's report), relays it (the local protocol,
    /// the agent), checks and stores it (`api/`, `Register`) and shows it (the role's health)
    /// names it. A source check over `api/src` and `crates/` (a signal, not a proof: a name built
    /// from parts would pass it); a new use fails here and needs a change to the
    /// **`status.member_fault`** entry of `docs/SECURITY-NOTES.md`.
    #[test]
    fn nothing_decides_from_the_member_fault() -> Result<(), Box<dyn std::error::Error>> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut todo = vec![root.join("api/src"), root.join("crates")];
        let mut seen = 0;
        let mut naming = std::collections::BTreeSet::new();
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d)? {
                let p = e?.path();
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                if p.is_dir() {
                    if !["tests", "target"].contains(&name) {
                        todo.push(p);
                    }
                    continue;
                }
                if p.extension().is_none_or(|x| x != "rs") || name == "tests.rs" {
                    continue;
                }
                seen += 1;
                let text = std::fs::read_to_string(&p)?;
                // The code, not its test module.
                let code = text
                    .split("#[cfg(test)]\nmod tests")
                    .next()
                    .unwrap_or_default();
                if code.to_lowercase().contains("member_fault") {
                    let rel = p.strip_prefix(&root)?;
                    naming.insert(rel.to_string_lossy().into_owned());
                }
            }
        }
        assert!(seen > 100, "{seen}");
        let allowed = [
            "api/src/node.rs",
            "api/src/node/health.rs",
            "crates/agent/src/inventory.rs",
            "crates/agent/src/lib.rs",
            "crates/controller/src/service.rs",
            "crates/local/src/message.rs",
            "crates/torngatd/src/agent_side.rs",
            "crates/torngatd/src/meeting.rs",
            "crates/torngatd/src/program.rs",
        ];
        assert_eq!(
            naming.iter().map(String::as_str).collect::<Vec<_>>(),
            allowed
        );
        Ok(())
    }

    /// RR-2 (#240, owner's decisions Q50 a, Q51 a, Q52 a): what a node reports of its
    /// membership. Absent by default and then not written; present and empty is written `{}`; a
    /// known answer for each part, read and written as it is; unknown fields skipped in the report
    /// and in its parts (a later release's); and a status with it read by a controller of the
    /// previous release, which skips the field. The kind names are those of [`MemberKind`], and
    /// the reasons' tokens are pinned.
    #[test]
    fn the_membership_report_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.membership, None);
        assert!(!serde_json::to_string(&without)?.contains("membership"));
        let empty = NodeStatus {
            membership: Some(MembershipReport::default()),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&empty)?["membership"],
            serde_json::json!({})
        );
        let uid = "00112233445566778899aabbccddeeff";
        let known = [
            (
                r#"{"held":{"cluster_uid":"00112233445566778899aabbccddeeff","id":7,"kind":"controller"}}"#,
                MembershipReport {
                    held: Some(HeldMembership {
                        cluster_uid: uid.into(),
                        id: 7,
                        kind: "controller".into(),
                    }),
                    ..Default::default()
                },
            ),
            (
                r#"{"held":{"cluster_uid":"00112233445566778899aabbccddeeff","id":7,"kind":"non_voting"}}"#,
                MembershipReport {
                    held: Some(HeldMembership {
                        cluster_uid: uid.into(),
                        id: 7,
                        kind: "non_voting".into(),
                    }),
                    ..Default::default()
                },
            ),
            (
                r#"{"cleared":{"cluster_uid":"00112233445566778899aabbccddeeff","id":6}}"#,
                MembershipReport {
                    cleared: Some(ClearedMembership {
                        cluster_uid: uid.into(),
                        id: 6,
                    }),
                    ..Default::default()
                },
            ),
            (
                r#"{"clearing":{"cluster_uid":"00112233445566778899aabbccddeeff","id":6,"reason":"no_evidence"}}"#,
                MembershipReport {
                    clearing: Some(ClearingMembership {
                        cluster_uid: uid.into(),
                        id: 6,
                        reason: "no_evidence".into(),
                    }),
                    ..Default::default()
                },
            ),
        ];
        for (text, report) in known.clone() {
            assert_eq!(serde_json::from_str::<MembershipReport>(text)?, report);
            assert_eq!(serde_json::to_string(&report)?, text);
            assert_eq!(report.validate(), Ok(()), "{text}");
        }
        for kind in [MemberKind::Controller, MemberKind::NonVoting] {
            assert_eq!(serde_json::to_value(kind)?, kind.name());
        }
        assert_eq!(
            [
                CLEARING_NO_EVIDENCE,
                CLEARING_BUSY,
                CLEARING_RECOVERY_CUT_SHORT,
                CLEARING_UNKNOWN,
                CLEARING_PENDING,
                CLEARING_NO_WIPE,
            ],
            [
                "no_evidence",
                "busy",
                "recovery_cut_short",
                "unknown",
                "pending",
                "no_wipe"
            ]
        );
        // A later release's field in a part: skipped. A part of the report this release does not
        // know (Q63 a): read, and recorded as there (never written back), so that the report is
        // not taken for one that holds nothing; none in a report of known parts only.
        let later = r#"{"held":{"cluster_uid":"00112233445566778899aabbccddeeff","id":7,"kind":"witness","since":3},"retired":{"id":2}}"#;
        let read: MembershipReport = serde_json::from_str(later)?;
        assert_eq!(read.held.as_ref().map(|h| h.kind.as_str()), Some("witness"));
        assert_eq!(read.validate(), Ok(()));
        assert!(read.has_unknown_parts());
        assert!(!serde_json::to_string(&read)?.contains("retired"));
        // Q66 a: the record is kept where the report is stored, as the reserved part, and reads
        // back as itself (known answer of the stored form; only added to).
        let stored = r#"{"held":{"cluster_uid":"00112233445566778899aabbccddeeff","id":7,"kind":"witness"},"unknown_parts":true}"#;
        assert_eq!(serde_json::to_string(&read)?, stored);
        let back: MembershipReport = serde_json::from_str(stored)?;
        assert_eq!(back, read);
        assert!(back.has_unknown_parts());
        assert_eq!(
            serde_json::to_string(&serde_json::from_str::<MembershipReport>(
                r#"{"retired":{"id":2}}"#
            )?)?,
            r#"{"unknown_parts":true}"#
        );
        // In the node's status as a whole: the same.
        let status: NodeStatus = serde_json::from_str(r#"{"membership":{"retired":{"id":2}}}"#)?;
        assert_eq!(status.validate(), Ok(()));
        let membership = status.membership.clone().ok_or("no membership")?;
        assert!(membership.has_unknown_parts());
        let again: NodeStatus = serde_json::from_str(&serde_json::to_string(&status)?)?;
        assert!(again.membership.ok_or("no membership")?.has_unknown_parts());
        let only_later: MembershipReport = serde_json::from_str(r#"{"retired":{"id":2}}"#)?;
        assert!(only_later.has_unknown_parts());
        assert_eq!(only_later.held, None);
        let in_part: MembershipReport = serde_json::from_str(
            r#"{"cleared":{"cluster_uid":"00112233445566778899aabbccddeeff","id":6,"since":3}}"#,
        )?;
        assert!(!in_part.has_unknown_parts());
        for (text, _) in &known {
            let r: MembershipReport = serde_json::from_str(text)?;
            assert!(!r.has_unknown_parts(), "{text}");
        }
        assert!(!MembershipReport::default().has_unknown_parts());
        // A status with the field, as the previous release reads it (unknown fields skipped).
        let text = r#"{"agent_version":"2026.1.0","membership":{"cleared":{"cluster_uid":"00112233445566778899aabbccddeeff","id":6}}}"#;
        let with: NodeStatus = serde_json::from_str(text)?;
        assert_eq!(with.validate(), Ok(()));
        /// The status as the previous release reads it (unknown fields skipped).
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            agent_version: Option<String>,
        }
        let old: Previous = serde_json::from_str(text)?;
        assert_eq!(old.agent_version.as_deref(), Some("2026.1.0"));
        Ok(())
    }

    /// `status.membership_time` (#240, Q116 b) on the wire: RFC 3339, absent when not set, and
    /// skipped by the previous release (it reads the rest of the status as before). Known answer
    /// of the stored form; only added to.
    #[test]
    fn the_membership_time_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let none = NodeStatus {
            membership: Some(MembershipReport::default()),
            ..Default::default()
        };
        assert!(!serde_json::to_string(&none)?.contains("membership_time"));
        let at = time::OffsetDateTime::from_unix_timestamp_nanos(1_796_983_200_000_001_000)?;
        let with = NodeStatus {
            membership: Some(MembershipReport::default()),
            membership_time: Some(at),
            ..Default::default()
        };
        let text = serde_json::to_string(&with)?;
        assert!(
            text.contains(r#""membership":{},"membership_time":"2026-12-11T10:00:00.000001Z""#),
            "{text}"
        );
        let read: NodeStatus = serde_json::from_str(&text)?;
        assert_eq!(read, with);
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            membership: Option<MembershipReport>,
        }
        let old: Previous = serde_json::from_str(&text)?;
        assert_eq!(old.membership, Some(MembershipReport::default()));
        assert!(serde_json::from_str::<NodeStatus>(r#"{"membership_time":"yesterday"}"#).is_err());
        Ok(())
    }

    /// RR-2 (#240, Q52 a): the membership report is validated with the rest of the status: at
    /// most one of its three parts, a cluster uid of 32 lowercase hex digits, an id above 0, and
    /// a kind or reason that is a lowercase token (one added later passes). Each refusal is
    /// `BadMembership`, and refuses the whole status.
    #[test]
    fn the_membership_report_is_validated() {
        let uid = "00112233445566778899aabbccddeeff";
        let held = |cluster_uid: &str, id: u64, kind: &str| HeldMembership {
            cluster_uid: cluster_uid.into(),
            id,
            kind: kind.into(),
        };
        let cleared = |cluster_uid: &str, id: u64| ClearedMembership {
            cluster_uid: cluster_uid.into(),
            id,
        };
        let clearing = |cluster_uid: &str, id: u64, reason: &str| ClearingMembership {
            cluster_uid: cluster_uid.into(),
            id,
            reason: reason.into(),
        };
        let status = |m: MembershipReport| NodeStatus {
            membership: Some(m),
            ..Default::default()
        };
        let good = [
            MembershipReport::default(),
            MembershipReport {
                held: Some(held(uid, 1, "a_later_kind2")),
                ..Default::default()
            },
            MembershipReport {
                cleared: Some(cleared(uid, 1)),
                ..Default::default()
            },
            MembershipReport {
                clearing: Some(clearing(uid, 1, "a_later_reason")),
                ..Default::default()
            },
        ];
        for m in good {
            assert_eq!(status(m.clone()).validate(), Ok(()), "{m:?}");
        }
        let mut bad = vec![
            MembershipReport {
                held: Some(held(uid, 7, "controller")),
                cleared: Some(cleared(uid, 6)),
                clearing: None,
                unknown: UnknownParts::default(),
            },
            MembershipReport {
                held: Some(held(uid, 7, "controller")),
                cleared: None,
                clearing: Some(clearing(uid, 6, "busy")),
                unknown: UnknownParts::default(),
            },
            MembershipReport {
                held: None,
                cleared: Some(cleared(uid, 6)),
                clearing: Some(clearing(uid, 6, "busy")),
                unknown: UnknownParts::default(),
            },
        ];
        for (uid, id) in [
            ("", 6),
            ("00112233445566778899AABBCCDDEEFF", 6),
            ("00112233445566778899aabbccddeef", 6),
            ("00112233445566778899aabbccddeeff0", 6),
            ("g0112233445566778899aabbccddeeff", 6),
            (uid, 0),
        ] {
            bad.extend([
                MembershipReport {
                    held: Some(held(uid, id, "controller")),
                    ..Default::default()
                },
                MembershipReport {
                    cleared: Some(cleared(uid, id)),
                    ..Default::default()
                },
                MembershipReport {
                    clearing: Some(clearing(uid, id, "busy")),
                    ..Default::default()
                },
            ]);
        }
        let long = "k".repeat(MAX_REASON_LEN + 1);
        for token in [
            "",
            "Controller",
            "2kind",
            "non voting",
            "kind\u{1b}[2J",
            &long,
        ] {
            bad.extend([
                MembershipReport {
                    held: Some(held(uid, 7, token)),
                    ..Default::default()
                },
                MembershipReport {
                    clearing: Some(clearing(uid, 6, token)),
                    ..Default::default()
                },
            ]);
        }
        for m in bad {
            assert_eq!(
                status(m.clone()).validate(),
                Err(InventoryError::BadMembership),
                "{m:?}"
            );
        }
        // Of another type: refused when read.
        for text in [
            r#"{"held":{"cluster_uid":"00112233445566778899aabbccddeeff","id":7,"kind":1}}"#,
            r#"{"cleared":{"cluster_uid":"00112233445566778899aabbccddeeff","id":-1}}"#,
            r#"{"cleared":{"cluster_uid":"00112233445566778899aabbccddeeff"}}"#,
        ] {
            assert!(
                serde_json::from_str::<MembershipReport>(text).is_err(),
                "{text}"
            );
        }
    }

    /// What a controller member reports it holds: two ids of their form, never anything else;
    /// absent by default and left out of the wire form then.
    #[test]
    fn controller_key_ids_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.controller_keys, None);
        assert!(!serde_json::to_string(&without)?.contains("controller_keys"));
        let text = format!(
            r#"{{"controller_keys":{{"ca_sha256":"{}","platform_key_id":"{}"}}}}"#,
            "ab".repeat(32),
            "cd".repeat(16)
        );
        let with: NodeStatus = serde_json::from_str(&text)?;
        assert_eq!(with.validate(), Ok(()));
        assert!(serde_json::to_string(&with)?.ends_with(&text[1..]));
        for (ca, id) in [
            ("AB".repeat(32), "cd".repeat(16)),
            ("ab".repeat(31), "cd".repeat(16)),
            ("ab".repeat(32), "cd".repeat(17)),
            ("ab".repeat(32), "xy".repeat(16)),
        ] {
            let bad = NodeStatus {
                controller_keys: Some(ControllerKeys {
                    ca_sha256: ca,
                    platform_key_id: id,
                }),
                ..Default::default()
            };
            assert_eq!(bad.validate(), Err(InventoryError::BadControllerKeys));
        }
        assert!(
            serde_json::from_str::<NodeStatus>(&text.replace("}}", r#","key":"x"}}"#)).is_err()
        );
        Ok(())
    }

    /// A member instruction's wire form (the control protocol's `MEMBER` object): its names are
    /// pinned, unknown fields refused, and a node acts only on one of its form.
    #[test]
    fn member_instructions_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let join = r#"{"id":2,"cluster_uid":"00112233445566778899aabbccddeeff","kind":"non_voting","action":"join","address":"192.0.2.2:7445","leader":{"id":1,"node":"ctl-1","address":"192.0.2.1:7445","spki_sha256":"ab"}}"#;
        let mut i: MemberInstruction = serde_json::from_str(join)?;
        assert_eq!(i.action, MemberAction::Join);
        assert_eq!(serde_json::to_string(&i)?, join);
        assert_eq!(i.validate(), Err(InventoryError::BadMemberInstruction));
        i.leader.as_mut().ok_or("a leader")?.spki_sha256 = "ab".repeat(32);
        assert_eq!(i.validate(), Ok(()));
        // A controller that does not vote yet joins as a non-voting member does.
        let controller = MemberInstruction {
            kind: MemberKind::Controller,
            ..i.clone()
        };
        assert_eq!(controller.validate(), Ok(()));
        assert!(serde_json::to_string(&controller)?.contains(r#""kind":"controller""#));
        let leave = r#"{"id":2,"cluster_uid":"00112233445566778899aabbccddeeff","kind":"non_voting","action":"leave"}"#;
        let l: MemberInstruction = serde_json::from_str(leave)?;
        assert_eq!(l.validate(), Ok(()));
        assert_eq!(serde_json::to_string(&l)?, leave);
        assert!(
            serde_json::from_str::<MemberInstruction>(&leave.replace("}", ",\"x\":1}")).is_err()
        );
        let bad = [
            // The first member's id, an id 0, a uid of another form.
            MemberInstruction { id: 1, ..i.clone() },
            MemberInstruction { id: 0, ..i.clone() },
            MemberInstruction {
                cluster_uid: "00112233445566778899AABBCCDDEEFF".into(),
                ..i.clone()
            },
            // A join without a leader or an address, a leader that is itself.
            MemberInstruction {
                leader: None,
                ..i.clone()
            },
            MemberInstruction {
                address: None,
                ..i.clone()
            },
            MemberInstruction {
                leader: i.leader.clone().map(|l| MemberLeader { id: 2, ..l }),
                ..i.clone()
            },
            // Addresses other members cannot reach: its own, its leader's.
            MemberInstruction {
                address: Some(std::net::SocketAddr::from(([127, 0, 0, 2], 7445))),
                ..i.clone()
            },
            MemberInstruction {
                leader: i.leader.clone().map(|l| MemberLeader {
                    address: std::net::SocketAddr::from(([0, 0, 0, 0], 7445)),
                    ..l
                }),
                ..i.clone()
            },
            // A leave with a leader.
            MemberInstruction {
                action: MemberAction::Leave,
                address: None,
                ..i.clone()
            },
        ];
        for b in bad {
            assert_eq!(
                b.validate(),
                Err(InventoryError::BadMemberInstruction),
                "{b:?}"
            );
        }
        Ok(())
    }

    /// After a restore, the old first controller's record (id 1) is `removed`, and the node, reset
    /// and back as a plain node of the restored cluster, is told to leave it: a leave of id 1 is
    /// one a node acts on (it holds no such membership: nothing to do). A join never names id 1
    /// (only `init`, or the restore of a backup without members, makes it, as a voter), nor id 0.
    #[test]
    fn a_leave_may_name_the_first_member() {
        let leave = |id| MemberInstruction {
            id,
            cluster_uid: "00112233445566778899aabbccddeeff".into(),
            kind: MemberKind::Controller,
            action: MemberAction::Leave,
            address: None,
            leader: None,
            run_controller: false,
        };
        assert_eq!(leave(1).validate(), Ok(()));
        assert_eq!(
            leave(0).validate(),
            Err(InventoryError::BadMemberInstruction)
        );
    }
    /// A controller member told to run the controller's services (`run_controller`): pinned on
    /// the wire, left out when false (an instruction without it reads as before), and only on a
    /// join of a controller. What a node reports of it (`runs_controller`): absent by default.
    #[test]
    fn run_controller_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let join = r#"{"id":2,"cluster_uid":"00112233445566778899aabbccddeeff","kind":"controller","action":"join","address":"192.0.2.2:7445","leader":{"id":1,"node":"ctl-1","address":"192.0.2.1:7445","spki_sha256":"abababababababababababababababababababababababababababababababab"}}"#;
        let i: MemberInstruction = serde_json::from_str(join)?;
        assert!(!i.run_controller);
        assert_eq!(serde_json::to_string(&i)?, join);
        let run = MemberInstruction {
            run_controller: true,
            ..i.clone()
        };
        assert_eq!(run.validate(), Ok(()));
        assert_eq!(
            serde_json::to_string(&run)?,
            join.replace("}}", r#"},"run_controller":true}"#)
        );
        let standby = MemberInstruction {
            kind: MemberKind::NonVoting,
            ..run.clone()
        };
        let leave = MemberInstruction {
            action: MemberAction::Leave,
            address: None,
            leader: None,
            ..run
        };
        for bad in [standby, leave] {
            assert_eq!(
                bad.validate(),
                Err(InventoryError::BadMemberInstruction),
                "{bad:?}"
            );
        }
        let status: NodeStatus = serde_json::from_str(r#"{"runs_controller":true}"#)?;
        assert_eq!(status.runs_controller, Some(true));
        assert!(!serde_json::to_string(&NodeStatus::default())?.contains("runs_controller"));
        Ok(())
    }

    /// #144 7d: an entry's `streams` (a controller that serves `Sync` streams though it may not
    /// lead) is written only when true, read as false when absent (a list of the release before),
    /// and changes nothing of what a node may dial.
    #[test]
    fn a_listed_controller_that_serves_streams_on_the_wire()
    -> Result<(), Box<dyn std::error::Error>> {
        let wire = r#"{"version":1,"controllers":[{"node":"ctl-1","id":1,"kind":"controller","address":"192.0.2.1:7443","streams":true},{"node":"ctl-2","id":4,"kind":"controller","address":"192.0.2.2:7443"}]}"#;
        let list: ControllerList = serde_json::from_str(wire)?;
        assert!(list.controllers[0].streams);
        assert!(!list.controllers[1].streams, "absent: false");
        assert_eq!(serde_json::to_string(&list)?, wire, "false is not written");
        assert_eq!(
            list.addresses(false),
            Ok(vec!["192.0.2.1:7443".parse()?, "192.0.2.2:7443".parse()?])
        );
        Ok(())
    }

    /// The controller list's wire form (the control protocol's `CONTROLLERS` object): its names
    /// are pinned (known answer, only ever added to); fields this release does not know are
    /// ignored and entries of a kind it does not know are skipped; a list that fails any check is
    /// refused whole.
    #[test]
    fn controller_lists_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let wire = r#"{"version":1,"controllers":[{"node":"ctl-1","id":1,"kind":"controller","address":"192.0.2.1:7443"},{"node":"ctl-2","id":4,"kind":"controller","address":"[2001:db8::2]:7443"}]}"#;
        let list: ControllerList = serde_json::from_str(wire)?;
        assert_eq!(serde_json::to_string(&list)?, wire);
        let both: Vec<std::net::SocketAddr> =
            vec!["192.0.2.1:7443".parse()?, "[2001:db8::2]:7443".parse()?];
        assert_eq!(list.addresses(false), Ok(both.clone()));
        // A later release's fields, and an entry of a kind this one does not know.
        let later = r#"{"version":1,"streams":"voters","controllers":[{"node":"ctl-1","id":1,"kind":"controller","address":"192.0.2.1:7443","zone":"a"},{"node":"ctl-3","id":5,"kind":"observer","address":"192.0.2.3:7443"}]}"#;
        let later: ControllerList = serde_json::from_str(later)?;
        assert_eq!(later.controllers[1].kind, ListedKind::Unknown);
        assert_eq!(later.addresses(false), Ok(vec![both[0]]));

        let refused =
            |l: &ControllerList| l.addresses(false) == Err(InventoryError::BadControllerList);
        let one = |f: &dyn Fn(&mut ListedController)| {
            let mut l = list.clone();
            f(&mut l.controllers[0]);
            l
        };
        let addr = |s: &str| s.parse::<std::net::SocketAddr>().ok();
        let loopback = one(&|c| c.address = addr("127.0.0.1:7443").unwrap_or(c.address));
        assert!(refused(&loopback));
        assert_eq!(
            loopback.addresses(true).map(|a| a.len()),
            Ok(2),
            "tests only"
        );
        let other_node = crate::Name::new("ctl-2")?;
        for bad in [
            ControllerList {
                version: 2,
                ..list.clone()
            },
            ControllerList {
                controllers: Vec::new(),
                ..list.clone()
            },
            ControllerList {
                controllers: vec![list.controllers[0].clone(); ControllerList::MAX + 1],
                ..list.clone()
            },
            one(&|c| c.id = 0),
            one(&|c| c.id = 4),
            one(&|c| c.node = other_node.clone()),
            one(&|c| c.address = addr("[2001:db8::2]:7443").unwrap_or(c.address)),
            one(&|c| c.address = addr("0.0.0.0:7443").unwrap_or(c.address)),
            one(&|c| c.address = addr("224.0.0.1:7443").unwrap_or(c.address)),
            one(&|c| c.address = addr("192.0.2.1:0").unwrap_or(c.address)),
            one(&|c| c.address = addr("169.254.1.1:7443").unwrap_or(c.address)),
            // Not the control port.
            one(&|c| c.address = addr("192.0.2.1:7444").unwrap_or(c.address)),
            one(&|c| c.address = addr("192.0.2.1:443").unwrap_or(c.address)),
            ControllerList {
                controllers: vec![ListedController {
                    kind: ListedKind::Unknown,
                    ..list.controllers[0].clone()
                }],
                ..list.clone()
            },
        ] {
            assert!(refused(&bad), "{bad:?}");
        }
        // A name that is not a name refuses the value.
        assert!(serde_json::from_str::<ControllerList>(&wire.replace("ctl-1", "Ctl 1")).is_err());
        Ok(())
    }

    /// A node's roles on the wire (the control protocol's `ROLES` object, and the node's
    /// `roles.json`): pinned (known answer, only ever added to); fields and role names this
    /// release does not know are ignored; another version is refused; too many names, or no list,
    /// refuse the value.
    #[test]
    fn node_roles_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let wire = r#"{"version":1,"roles":["controller","compute","standby-controller"]}"#;
        let roles: NodeRoles = serde_json::from_str(wire)?;
        assert_eq!(
            roles,
            NodeRoles::new([Role::Controller, Role::Compute, Role::StandbyController].into())
        );
        assert_eq!(roles.validate(), Ok(()));
        assert!(roles.compute());
        assert_eq!(serde_json::to_string(&roles)?, wire);
        let none = NodeRoles::new(BTreeSet::new());
        assert_eq!(serde_json::to_string(&none)?, r#"{"version":1,"roles":[]}"#);
        assert!(!none.compute());
        // A later release's field and role: left out.
        let later: NodeRoles =
            serde_json::from_str(r#"{"version":1,"roles":["storage","dpu"],"zone":"a"}"#)?;
        assert_eq!(later, NodeRoles::new([Role::Storage].into()));
        let v2: NodeRoles = serde_json::from_str(r#"{"version":2,"roles":["compute"]}"#)?;
        assert_eq!(v2.validate(), Err(InventoryError::BadNodeRoles));
        let many = serde_json::json!({
            "version": 1,
            "roles": vec!["compute"; NodeRoles::MAX + 1],
        })
        .to_string();
        assert!(serde_json::from_str::<NodeRoles>(&many).is_err());
        assert!(serde_json::from_str::<NodeRoles>(r#"{"version":1}"#).is_err());
        assert!(serde_json::from_str::<NodeRoles>(r#"{"version":1,"roles":"compute"}"#).is_err());
        Ok(())
    }

    /// What a node is told of the suspensions, on the wire (the control protocol's `HOLDS` object):
    /// pinned (known answer, only ever added to); fields this release does not know are ignored,
    /// another version is refused.
    #[test]
    fn the_node_holds_known_answer() -> Result<(), Box<dyn std::error::Error>> {
        let wire = r#"{"v":1,"orgs":[{"org":"acme","level":"stopped"}],"projects":[{"org":"globex","project":"web","level":"stopped"}]}"#;
        let holds: NodeHolds = serde_json::from_str(wire)?;
        assert_eq!(serde_json::to_string(&holds)?, wire);
        assert_eq!(holds.validate(), Ok(()));
        assert_eq!(
            serde_json::to_string(&NodeHolds::default())?,
            r#"{"v":1,"orgs":[],"projects":[]}"#
        );
        let project = |org: &str, project: &str| -> Result<crate::Scope, crate::NameError> {
            Ok(crate::Scope::Project {
                org: crate::Name::new(org)?,
                project: crate::Name::new(project)?,
            })
        };
        assert!(holds.covers(&project("acme", "any")?));
        assert!(holds.covers(&project("globex", "web")?));
        assert!(!holds.covers(&project("globex", "db")?));
        assert!(!holds.covers(&project("initech", "web")?));
        assert!(!holds.covers(&crate::Scope::Platform));
        assert!(!NodeHolds::default().covers(&project("acme", "any")?));
        let later: NodeHolds = serde_json::from_str(
            r#"{"v":1,"orgs":[{"org":"acme","level":"stopped","until":"x"}],"projects":[],"instances":[]}"#,
        )?;
        assert!(later.covers(&project("acme", "any")?));
        let v2: NodeHolds = serde_json::from_str(r#"{"v":2,"orgs":[],"projects":[]}"#)?;
        assert_eq!(v2.validate(), Err(InventoryError::BadNodeHolds));
        // Never "nothing is suspended" from a value that lacks a list.
        assert!(serde_json::from_str::<NodeHolds>(r#"{"v":1,"orgs":[]}"#).is_err());
        assert!(serde_json::from_str::<NodeHolds>("{}").is_err());
        Ok(())
    }

    /// A level of a later release is the strictest one, never ignored nor refused.
    #[test]
    fn an_unknown_level_is_stopped() -> Result<(), Box<dyn std::error::Error>> {
        let holds: NodeHolds = serde_json::from_str(
            r#"{"v":1,"orgs":[{"org":"acme","level":"paused"}],"projects":[{"org":"globex","project":"web","level":"dimmed"}]}"#,
        )?;
        assert_eq!(holds.orgs[0].level, HoldLevel::Stopped);
        assert_eq!(holds.projects[0].level, HoldLevel::Stopped);
        Ok(())
    }

    /// RR-5 (#240): a node's roles with the removals it is told of, on the wire (the `ROLES`
    /// object; the node's `roles.json` is pinned in the agent): known answers, only ever added to.
    /// Version 1 still; `forced` written always and read as `false` when absent; an entry of a
    /// role this release does not know left out, a later release's field skipped; validated: at
    /// most one removal per role, a number above 0, not of a role the node holds; too many
    /// entries refuse the value.
    #[test]
    fn the_roles_with_removals_known_answers() -> Result<(), Box<dyn std::error::Error>> {
        let removal = |number, forced| RemovalTold {
            role: Role::Compute,
            number,
            forced,
        };
        let with = |roles: &[Role], removals: Vec<RemovalTold>| NodeRoles {
            removals,
            ..NodeRoles::new(roles.iter().copied().collect())
        };
        let known = [
            (
                r#"{"version":1,"roles":["storage"],"removals":[{"role":"compute","number":3,"forced":true}]}"#,
                with(&[Role::Storage], vec![removal(3, true)]),
            ),
            (
                r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#,
                with(&[], vec![removal(1, false)]),
            ),
        ];
        for (text, roles) in &known {
            assert_eq!(serde_json::from_str::<NodeRoles>(text)?, *roles, "{text}");
            assert_eq!(serde_json::to_string(roles)?, *text);
            assert_eq!(roles.validate(), Ok(()), "{text}");
        }
        assert_eq!(known[0].1.compute_forced(), Some(3));
        assert_eq!(known[1].1.compute_forced(), None);
        assert_eq!(known[1].1.compute_removal(), Some(&removal(1, false)));
        assert_eq!(NodeRoles::new(BTreeSet::new()).compute_removal(), None);
        // No removal: written as before, without the field.
        assert_eq!(
            serde_json::to_string(&with(&[Role::Storage], vec![]))?,
            r#"{"version":1,"roles":["storage"]}"#
        );
        // `forced` absent: not forced.
        let plain: NodeRoles = serde_json::from_str(
            r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":2}]}"#,
        )?;
        assert_eq!(plain, with(&[], vec![removal(2, false)]));
        // A role this release does not know, and a later field: left out.
        let later: NodeRoles = serde_json::from_str(
            r#"{"version":1,"roles":[],"removals":[{"role":"dpu","number":4,"forced":true},{"role":"compute","number":2,"forced":true,"since":"x"}]}"#,
        )?;
        assert_eq!(later, with(&[], vec![removal(2, true)]));
        // Refused by `validate`: the node keeps what it has.
        let bad = [
            with(&[], vec![removal(0, true)]),
            with(&[Role::Compute], vec![removal(2, true)]),
            with(&[], vec![removal(2, true), removal(3, false)]),
        ];
        for b in bad {
            assert_eq!(b.validate(), Err(InventoryError::BadNodeRoles), "{b:?}");
        }
        // Not of their form: refused when read.
        for text in [
            r#"{"version":1,"roles":[],"removals":[{"role":"compute"}]}"#,
            r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":-1}]}"#,
            r#"{"version":1,"roles":[],"removals":{"role":"compute","number":1}}"#,
        ] {
            assert!(serde_json::from_str::<NodeRoles>(text).is_err(), "{text}");
        }
        let many = serde_json::json!({
            "version": 1,
            "roles": [],
            "removals": vec![serde_json::json!({"role": "dpu", "number": 1}); NodeRoles::MAX + 1],
        })
        .to_string();
        assert!(serde_json::from_str::<NodeRoles>(&many).is_err());
        Ok(())
    }

    /// RR-5 (#240): roles with removals, as a node of the previous release reads them: its
    /// `NodeRoles` (version and roles; unknown fields ignored) takes the roles and skips the
    /// removals.
    #[test]
    fn roles_with_removals_are_read_by_the_previous_release()
    -> Result<(), Box<dyn std::error::Error>> {
        /// `NodeRoles` as the previous release has it.
        #[derive(Deserialize)]
        struct Previous {
            version: u32,
            roles: Vec<String>,
        }
        let text = r#"{"version":1,"roles":["storage"],"removals":[{"role":"compute","number":3,"forced":true}]}"#;
        let old: Previous = serde_json::from_str(text)?;
        assert_eq!((old.version, old.roles), (1, vec!["storage".to_owned()]));
        Ok(())
    }

    /// RR-5 (#240): roles written by the previous release (no removals, the same version) are
    /// read by this one as roles with no removal, and written back the same.
    #[test]
    fn roles_of_the_previous_release_are_read_with_no_removal()
    -> Result<(), Box<dyn std::error::Error>> {
        let text = r#"{"version":1,"roles":["compute","storage"]}"#;
        let roles: NodeRoles = serde_json::from_str(text)?;
        assert!(roles.removals.is_empty());
        assert_eq!(roles.compute_removal(), None);
        assert_eq!(roles.validate(), Ok(()));
        assert_eq!(serde_json::to_string(&roles)?, text);
        Ok(())
    }

    /// RR-5 (#240): what a node reports of its compute side, on the wire: absent by default and
    /// then not written; known answers, read and written as they are (only ever added to); the
    /// state and unfinished tokens pinned; a later release's field skipped; and a status with it
    /// read by a controller of the previous release, which skips the field.
    #[test]
    fn the_compute_report_on_the_wire() -> Result<(), Box<dyn std::error::Error>> {
        let without: NodeStatus = serde_json::from_str(r#"{"agent_version":"2026.1.0"}"#)?;
        assert_eq!(without.compute, None);
        assert!(!serde_json::to_string(&without)?.contains("compute"));
        let report = |state, instances, removal, swept, unfinished: Option<&str>| ComputeReport {
            state,
            instances,
            removal,
            swept,
            unfinished: unfinished.map(str::to_owned),
            error: None,
        };
        let known = [
            (
                r#"{"state":"active","instances":2}"#,
                report(ComputeState::Active, Some(2), None, None, None),
            ),
            (
                r#"{"state":"held","instances":2,"removal":3,"swept":3,"unfinished":"tables"}"#,
                report(
                    ComputeState::Held,
                    Some(2),
                    Some(3),
                    Some(3),
                    Some("tables"),
                ),
            ),
            (
                r#"{"state":"held","removal":3,"unfinished":"state"}"#,
                report(ComputeState::Held, None, Some(3), None, Some("state")),
            ),
            (
                r#"{"state":"off","instances":0,"removal":3,"unfinished":"units"}"#,
                report(ComputeState::Off, Some(0), Some(3), None, Some("units")),
            ),
            (
                r#"{"state":"off","instances":0,"removal":3,"swept":3}"#,
                report(ComputeState::Off, Some(0), Some(3), Some(3), None),
            ),
        ];
        for (text, r) in &known {
            assert_eq!(serde_json::from_str::<ComputeReport>(text)?, *r, "{text}");
            assert_eq!(serde_json::to_string(r)?, *text);
            assert_eq!(r.validate(), Ok(()), "{text}");
        }
        assert_eq!(
            [
                COMPUTE_UNFINISHED_UNITS,
                COMPUTE_UNFINISHED_STATE,
                COMPUTE_UNFINISHED_TABLES
            ],
            ["units", "state", "tables"]
        );
        let later: ComputeReport =
            serde_json::from_str(r#"{"state":"held","instances":1,"cleaning":true}"#)?;
        assert_eq!(later, report(ComputeState::Held, Some(1), None, None, None));
        // A state a later release adds is read (round 1, forward compatibility), and passes.
        let draining: ComputeReport = serde_json::from_str(r#"{"state":"draining","removal":2}"#)?;
        assert_eq!(
            draining,
            report(ComputeState::Unknown, None, Some(2), None, None)
        );
        assert_eq!(draining.validate(), Ok(()));
        assert!(serde_json::from_str::<ComputeReport>(r#"{"instances":1}"#).is_err());
        let text =
            r#"{"agent_version":"2026.1.0","compute":{"state":"held","instances":1,"removal":2}}"#;
        let with: NodeStatus = serde_json::from_str(text)?;
        assert_eq!(
            with.compute,
            Some(report(ComputeState::Held, Some(1), Some(2), None, None))
        );
        assert_eq!(with.validate(), Ok(()));
        /// The status as the previous release reads it (unknown fields skipped).
        #[derive(Deserialize)]
        struct Previous {
            #[serde(default)]
            agent_version: Option<String>,
        }
        let old: Previous = serde_json::from_str(text)?;
        assert_eq!(old.agent_version.as_deref(), Some("2026.1.0"));
        Ok(())
    }

    /// #167 PR 7: `status.reachability` as the leader writes it, `last_seen` only with `offline`;
    /// a state of a later release reads as `unknown` and the record still decodes. Only ever
    /// added to.
    #[test]
    fn the_reachability_known_answer() -> Result<(), Box<dyn std::error::Error>> {
        let at = time::OffsetDateTime::from_unix_timestamp;
        let offline = r#"{"state":"offline","since":"2026-12-14T10:01:00Z","last_seen":"2026-12-14T10:00:00Z"}"#;
        let r: Reachability = serde_json::from_str(offline)?;
        assert_eq!(
            r,
            Reachability {
                state: ReachabilityState::Offline,
                since: at(1_797_242_460)?,
                last_seen: Some(at(1_797_242_400)?),
            }
        );
        assert_eq!(serde_json::to_string(&r)?, offline);
        let online = r#"{"state":"online","since":"2026-12-14T10:01:00Z"}"#;
        let r: Reachability = serde_json::from_str(online)?;
        assert_eq!((r.state, r.last_seen), (ReachabilityState::Online, None));
        assert_eq!(serde_json::to_string(&r)?, online);
        let later: NodeStatus = serde_json::from_str(
            r#"{"reachability":{"state":"flapping","since":"2026-12-14T10:01:00Z"}}"#,
        )?;
        let state = later.reachability.map(|r| r.state);
        assert_eq!(state, Some(ReachabilityState::Unknown));
        let names = [
            ReachabilityState::Online,
            ReachabilityState::Offline,
            ReachabilityState::Unknown,
        ]
        .map(ReachabilityState::name);
        assert_eq!(names, ["online", "offline", "unknown"]);
        assert!(!serde_json::to_string(&NodeStatus::default())?.contains("reachability"));
        Ok(())
    }

    /// #167 PR 6 (owner's decision Q255 b): the compute report's `error`, beside RR-5's known
    /// answers (which stay as they are): absent, not written; a lowercase token, the token pinned;
    /// one a later release adds passes; read by a controller of the previous release, which skips
    /// it. Only ever added to.
    #[test]
    fn the_compute_report_with_an_error_known_answer() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(COMPUTE_ERROR_NO_ACCELERATION, "no_acceleration");
        let text = r#"{"state":"active","instances":0,"error":"no_acceleration"}"#;
        let r: ComputeReport = serde_json::from_str(text)?;
        assert_eq!(r.state, ComputeState::Active);
        assert_eq!(r.error.as_deref(), Some("no_acceleration"));
        assert_eq!(serde_json::to_string(&r)?, text);
        assert_eq!(r.validate(), Ok(()));
        let later = ComputeReport {
            error: Some("no_iommu2".into()),
            ..r.clone()
        };
        assert_eq!(later.validate(), Ok(()));
        for bad in [
            "",
            "No_acceleration",
            "no acceleration",
            &"e".repeat(MAX_REASON_LEN + 1),
        ] {
            let r = ComputeReport {
                error: Some(bad.into()),
                ..r.clone()
            };
            assert_eq!(r.validate(), Err(InventoryError::BadCompute), "{bad}");
        }
        /// The report as the previous release reads it (unknown fields skipped).
        #[derive(Deserialize)]
        struct Previous {
            state: String,
        }
        assert_eq!(serde_json::from_str::<Previous>(text)?.state, "active");
        // The server-set fields of #167 PR 6 on the wire.
        let status: NodeStatus = serde_json::from_str(
            r#"{"compute":{"state":"active"},"compute_since":"2026-12-14T10:00:00Z"}"#,
        )?;
        let since = time::OffsetDateTime::from_unix_timestamp(1_797_242_400)?;
        assert_eq!(status.compute_since, Some(since));
        assert!(!serde_json::to_string(&NodeStatus::default())?.contains("roles"));
        Ok(())
    }

    /// RR-5 (#240): the compute report is validated with the rest of the status, and
    /// `NodeStatus::validate` refuses a status whose report fails (`BadCompute`). `Register`
    /// checks the report first and drops it alone when it fails (owner's decision Q262 a), so a
    /// node's other status is still stored. The checks: numbers above 0 and `instances` bounded;
    /// `swept` only with `removal` and equal to it; `active` without a removal; `off` with no
    /// instance and neither `state` nor `tables` unfinished; `unfinished` a lowercase token (one
    /// added later passes); a later state checked as `held` is.
    #[test]
    fn a_compute_report_passes_validate_or_is_refused() {
        use ComputeState::{Active, Held, Off, Unknown};
        let report = |state, instances, removal, swept, unfinished: Option<&str>| ComputeReport {
            state,
            instances,
            removal,
            swept,
            unfinished: unfinished.map(str::to_owned),
            error: None,
        };
        let status = |c: ComputeReport| NodeStatus {
            compute: Some(c),
            ..Default::default()
        };
        let good = [
            report(Active, Some(0), None, None, None),
            report(Active, None, None, None, Some("state")),
            report(Active, Some(MAX_KEPT_INSTANCES), None, None, None),
            report(Held, Some(3), Some(1), Some(1), Some("tables")),
            report(Held, None, Some(7), None, Some("units")),
            report(Held, Some(0), None, None, Some("a_later_one2")),
            report(Off, Some(0), Some(4), Some(4), None),
            report(Off, None, Some(4), None, Some("units")),
            report(Off, Some(0), None, None, None),
            // Round 1: a token a later release adds passes with `off`, and so does a later state.
            report(Off, Some(0), Some(4), None, Some("a_later_one2")),
            report(Unknown, Some(2), Some(4), Some(4), Some("a_later_one2")),
            report(Unknown, None, None, None, None),
        ];
        for r in good {
            assert_eq!(status(r.clone()).validate(), Ok(()), "{r:?}");
        }
        let bad = [
            report(Active, Some(MAX_KEPT_INSTANCES + 1), None, None, None),
            report(Active, Some(1), Some(2), None, None),
            report(Held, Some(1), Some(0), None, None),
            report(Held, Some(1), None, Some(2), None),
            report(Held, Some(1), Some(3), Some(2), None),
            report(Held, Some(1), None, None, Some("")),
            report(Held, Some(1), None, None, Some("Units")),
            report(Held, Some(1), None, None, Some("units\u{1b}[2J")),
            report(
                Held,
                Some(1),
                None,
                None,
                Some(&"u".repeat(MAX_REASON_LEN + 1)),
            ),
            report(Off, Some(1), None, None, None),
            report(Off, Some(0), None, None, Some("tables")),
            report(Off, Some(0), Some(2), None, Some("state")),
            // A later state is checked as `held` is.
            report(Unknown, Some(1), Some(3), Some(2), None),
            report(Unknown, Some(MAX_KEPT_INSTANCES + 1), None, None, None),
        ];
        for r in bad {
            assert_eq!(
                status(r.clone()).validate(),
                Err(InventoryError::BadCompute),
                "{r:?}"
            );
        }
    }
}
