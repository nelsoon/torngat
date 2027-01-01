//! A node's roles and its member record of the store's Raft group (`torngat_members`).
//!
//! The role `standby-controller` ([`Role::StandbyController`]) makes the node a non-voting
//! member: given, it makes a record (state `adding`, a new Raft id); taken away, it marks the
//! record `removing`. The role `controller` ([`Role::Controller`]) makes a controller member the
//! same way, or, given to a standby that is a `learner` or `ready` in place of its role, turns its
//! record into a controller's (same Raft id, state `learner`: a controller is `ready` only once it
//! holds the keys); taken away, its record is marked `removing`, from a voter too (the cluster's
//! first controller included), unless it is the last voter, or the voters that would remain could
//! not form their majority with those in reach
//! ([`torngat_members::voter_removal`], which the reconciler checks again before it changes the
//! voters). Nothing here changes Raft's own membership: the reconciler does, later, and only it
//! moves a record on from there.
//!
//! Before the node's record is written (in the update's check), a role that would make a record
//! is refused for a node that is not active, not enrolled, enrolled with a key in a file while
//! the cluster requires TPMs, or without a peer address (given, or the address its control
//! connection comes from). After the write, the records follow the node's roles as they are then
//! read ([`follow_roles`]), again until they agree: a role taken away by another update in
//! between is seen there, and the record it made is marked `removing`. An update that writes the
//! roles but fails before its record is made is repaired by the next update of the node (the
//! same roles sent again), a controller's record only by one of an administrator's key.

use std::collections::BTreeMap;

use time::OffsetDateTime;
use torngat_api::node::{
    MemberHealth, MemberKind, MemberList, MemberState, MemberStatus, MembershipReport, Node,
    NodePhase, NodeSpec, RaftRole, Role, RoleRemoval,
};
use torngat_api::{Name, Scope};
use torngat_iam::Permission;
use torngat_members::admit::Grant;
use torngat_members::{MemberError, Members, NewMember};
use torngat_seam::OpError;

use crate::auth::Authorized;
use crate::handlers::{decode, name, node_key};
use crate::routes::Target;
use crate::{ApiError, AppState};

/// Rounds of [`follow_roles`] at most: each round makes or marks one record, then reads again.
const ROUNDS: usize = 4;

pub(crate) fn member_err(e: MemberError) -> ApiError {
    match e {
        MemberError::Store(e) => e.into(),
        e @ (MemberError::NoCounter
        | MemberError::Contended
        | MemberError::AddressFixed { .. }
        | MemberError::NotMember(_)
        | MemberError::Controller(_)
        | MemberError::State { .. }
        | MemberError::NotCleared { .. }
        | MemberError::BadForm { .. }
        | MemberError::NotEnded { .. }
        | MemberError::OtherNode { .. }
        | MemberError::OtherRole { .. }
        | MemberError::StillMember { .. }
        | MemberError::ReportAhead { .. }
        | MemberError::AlreadyEnded { .. }) => ApiError::FailedPrecondition(e.to_string()),
        e @ MemberError::BadAddress => ApiError::InvalidArgument(e.to_string()),
        e => ApiError::Internal(e.to_string()),
    }
}

/// The member records, by a linearizable read. Records that cannot be read are logged.
pub(crate) async fn read(st: &AppState) -> Result<Members, ApiError> {
    Ok(logged(
        torngat_members::read_view(&st.seam)
            .await
            .map_err(member_err)?,
    ))
}

/// `members`, its records that cannot be read logged.
pub(crate) fn logged(members: Members) -> Members {
    let unreadable: Vec<_> = members.unreadable().collect();
    if !unreadable.is_empty() {
        tracing::error!(ids = ?unreadable,
            "member records cannot be read: no node's membership can be told");
    }
    members
}

/// What node status shows of `node`'s membership: its record that is not removed, or why that
/// cannot be told (`status.member_error`: a record that cannot be read could be this node's).
pub(crate) fn status(members: &Members, node: &Name) -> (Option<MemberStatus>, Option<String>) {
    match members.current(node) {
        Ok(found) => (found.map(|(id, _, r)| r.status(id)), None),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// `GET /v1/platform/members` (operator API, behind the administrator's token like every route):
/// each member record that is not removed, with its place in Raft's membership, how far it is
/// behind the leader and when it last answered, from this controller's Raft metrics when it is
/// the leader. Elsewhere the Raft fields are left out, and `raft_note` says why. Member
/// certificates' expiry is not recorded by the controller, so it is not shown. After them, each
/// removed record whose removal is not over (owner's decision Q53 b); every row has its removal's
/// state and what its machine may still hold while it has one, and what its node reports of it
/// ([`decorate`]). The records and the nodes are read in one view.
pub(crate) async fn list(
    axum::extract::State(st): axum::extract::State<AppState>,
) -> Result<axum::Json<MemberList>, ApiError> {
    let rows = with_nodes(&st).await?;
    // Each node's report, by name.
    let reports: BTreeMap<Name, Option<MembershipReport>> = nodes(&rows)
        .map(|n| (n.metadata.name, n.status.membership))
        .collect();
    let members = logged(Members::from_rows(rows));
    let mut list = health(&members, &st.seam.view().group(), st.seam.view().id());
    decorate(&mut list, &members, &reports, OffsetDateTime::now_utc());
    Ok(axum::Json(list))
}

/// The member records with their marks, without pins (owner's decision Q324 a:
/// [`torngat_members::view_prefixes`]), and the node records, in one linearizable view.
pub(crate) async fn with_nodes(st: &AppState) -> Result<torngat_store::Rows, ApiError> {
    let nodes = torngat_store::Prefix::new("platform", ["nodes"])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(st.seam.read_prefixes(&view_and([nodes])?).await?.0)
}

/// The prefixes of the members' view ([`torngat_members::view_prefixes`]) and `more`.
pub(crate) fn view_and(
    more: impl IntoIterator<Item = torngat_store::Prefix>,
) -> Result<Vec<torngat_store::Prefix>, ApiError> {
    let view = torngat_members::view_prefixes().map_err(|e| member_err(e.into()))?;
    Ok(view.into_iter().chain(more).collect())
}

/// The node records among `rows` (a read of `platform/nodes` with other prefixes); one that does
/// not decode is left out, so its report is not shown (logged).
pub(crate) fn nodes(rows: &torngat_store::Rows) -> impl Iterator<Item = Node> + '_ {
    rows.iter()
        .filter(|(k, _)| k.as_str().starts_with("platform/nodes/"))
        .filter_map(|(k, v)| match serde_json::from_slice::<Node>(&v.value) {
            Ok(n) => Some(n),
            Err(e) => {
                tracing::warn!(key = %k.as_str(), error = %e,
                    "a node record cannot be read: its report is not shown");
                None
            }
        })
}

/// Adds to `list` (from [`health`]) the removals of the member roles (owner's decision Q53 b):
/// after the current records, each removed record whose removal is not over; on every row whose
/// record is being removed, or removed, its removal's state, what its machine may still hold and
/// why its state cannot be told for sure (a cleared mark that cannot be read); on every row, what
/// its node reports of that membership (`reports`: each node's `status.membership` by name; a row
/// whose node record is not there has none). A removal that is over is not listed.
fn decorate(
    list: &mut MemberList,
    members: &Members,
    reports: &BTreeMap<Name, Option<MembershipReport>>,
    now: OffsetDateTime,
) {
    // Removed records are never in Raft's membership: as the leader sees them, not in it.
    let not_in_raft = list.raft_note.is_none().then_some(RaftRole::NotInRaft);
    let records: BTreeMap<_, _> = members.records().collect();
    let removed = records.iter().filter(|(_, r)| !r.is_current());
    let rows: Vec<MemberHealth> = std::mem::take(&mut list.members)
        .into_iter()
        .chain(removed.map(|(id, r)| MemberHealth {
            raft_role: not_in_raft,
            ..row(*id, r)
        }))
        .collect();
    for mut m in rows {
        let Some(r) = records.get(&m.id) else {
            continue;
        };
        let report = reports.get(&r.node);
        m.node_reports = report.map(|rep| MembershipReport::of_member(rep.as_ref(), m.id));
        let report = report.and_then(Option::as_ref);
        match torngat_members::removal::shown(members, m.id, r, report, now) {
            Some(removal) => {
                m.removal = Some(removal.state);
                m.may_hold = removal.may_hold;
                m.removal_error = removal.error;
            }
            // A removed record whose removal is over.
            None if !r.is_current() => continue,
            None => {}
        }
        list.members.extend([m]);
    }
}

/// A member's row of the list, without what Raft says of it.
fn row(id: torngat_store::NodeId, r: &torngat_members::Record) -> MemberHealth {
    MemberHealth {
        id,
        node: r.node.clone(),
        kind: r.kind,
        state: r.state,
        address: r.address,
        since: r.since,
        raft_role: None,
        behind: None,
        last_contact_ms: None,
        keys_sent: r.keys_sent,
        removal: None,
        may_hold: Vec::new(),
        removal_error: None,
        node_reports: None,
    }
}

/// The member list of [`list`], from `members` and what replica `me`'s Raft says (`group`): the
/// records that are not removed.
fn health(
    members: &Members,
    group: &torngat_store::GroupView,
    me: torngat_store::NodeId,
) -> MemberList {
    let leads = group.leader == Some(me);
    let raft_note = (!leads).then(|| {
        let leader = group
            .leader
            .map_or_else(|| "none known".to_owned(), |l| format!("member {l}"));
        format!(
            "this controller is not the leader ({leader}): only the leader knows each member's \
             place in Raft and how far behind it is"
        )
    });
    let list = members
        .records()
        .filter(|(_, r)| r.is_current())
        .map(|(id, r)| {
            let mut m = row(id, r);
            if leads {
                m.raft_role = Some(if id == me {
                    RaftRole::Leader
                } else if group.voters.contains(&id) {
                    RaftRole::Voter
                } else if group.learners.contains(&id) {
                    RaftRole::Learner
                } else {
                    RaftRole::NotInRaft
                });
                if id == me {
                    m.behind = Some(0);
                } else if let Some((matched, contact)) = group.followers.get(&id) {
                    m.behind = Some(group.last_log.saturating_sub(matched.unwrap_or(0)));
                    m.last_contact_ms =
                        contact.map(|c| u64::try_from(c.as_millis()).unwrap_or(u64::MAX));
                }
            }
            m
        })
        .collect();
    MemberList {
        members: list,
        leader: group.leader,
        raft_note,
        unreadable: members.unreadable().collect(),
    }
}

/// The removals of `node`'s member roles that are not over (`status.role_removals`), from
/// `members` and the node's own report (`report`), at `now`.
pub(crate) fn removals(
    members: &Members,
    node: &Name,
    report: Option<&MembershipReport>,
    now: OffsetDateTime,
) -> Vec<RoleRemoval> {
    members
        .records()
        .filter(|(_, r)| &r.node == node)
        .filter_map(|(id, r)| torngat_members::removal::shown(members, id, r, report, now))
        .collect()
}

/// The custom method on a member: `{node}:renew`.
pub(crate) const RENEW: &str = ":renew";

/// `POST /v1/platform/members/{node}:renew` (operator API, behind the administrator's token like
/// every route): gives a standby controller a fresh copy of the store under a new member id. Its
/// record is marked `removing` ([`torngat_members::renew`]); the reconciler takes it out of Raft,
/// marks it `removed`; the node, told to leave, wipes its copy and reports it cleared, and, as it
/// still holds the role, the reconciler then makes it a new member (role removal's gate), which it
/// joins under the new id. Refused for a node that does not exist, is being removed, does not hold
/// the role `standby-controller`, does not report its membership (a release that does not, or a
/// report with a part this release does not know: it could never be made a member again), would
/// not pass the checks of the role's grant now (so that the reconciler can make the new member:
/// `torngat_members::admit::admissible`, with the reason; nothing written), has no current record,
/// is a controller, or whose record is already being removed. The record as now written
/// (`removing`).
pub(crate) async fn renew(
    axum::extract::State(st): axum::extract::State<AppState>,
    axum::Extension(Target(node)): axum::Extension<Target>,
    axum::Extension(by): axum::Extension<Authorized>,
) -> Result<axum::Json<MemberStatus>, ApiError> {
    let n = name("node", &node)?;
    let v = st
        .seam
        .get(&node_key(&n)?)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("platform/nodes/{n}")))?;
    let found: Node = decode(&st, v)?;
    // The new member is made under the checks of the role's grant: refused now, with the reason,
    // rather than left with the role and no membership. The same rules as the operation's, which
    // runs them again on its own reads (`torngat_members::admit::renewable`).
    let members = read(&st).await?;
    torngat_members::admit::renewable(&st.seam, &found, &members)
        .await
        .map_err(refusal)?;
    let ask = |proof| st.seam.member_renew(&n, proof);
    let (id, r) = by.operate(ask).await?.map_err(|e| match e {
        OpError::Member(MemberError::State { id, .. }) => ApiError::FailedPrecondition(format!(
            "member {id} of node {n} is already being removed (a renewal, or its role taken \
                 away, under way): try again once it has ended"
        )),
        e => e.into(),
    })?;
    tracing::info!(node = %n, member = id, "member renewed: marked removing, a new member follows");
    Ok(axum::Json(r.status(id)))
}

/// A refusal of [`joins`] once the node's roles are written: the role stays, and no member was
/// made. The operator takes the role away, or sets it again once the cause is gone.
fn stored_without_member(node: &Name, e: ApiError) -> ApiError {
    match e {
        ApiError::InvalidArgument(m) | ApiError::FailedPrecondition(m) => {
            ApiError::FailedPrecondition(format!(
                "the roles of node {node} were stored, but no member of the store was made: {m}; \
                 once that is fixed, set the roles again (a node that was a member before is made \
                 one again by the controller by itself), or take the role away"
            ))
        }
        e => e,
    }
}

/// The answer when node `n` holds the role `controller` as stored and its standby record `id` was
/// not made a controller's (`why`). Sending any update of the node again, one that changes nothing
/// included, makes the record follow the roles again (`follow_roles` runs after every update of a
/// node). While the stored roles keep `standby-controller`, the record stays as it is until then;
/// once they do not, the reconciler may mark it `removing` first (#144 S2-3c), and the update sent
/// again then makes a new controller member only once that record is removed.
fn not_made_controller(n: &Node, id: torngat_store::NodeId, why: &str) -> ApiError {
    let node = &n.metadata.name;
    let then = if n.spec.roles.contains(&Role::StandbyController) {
        "once that is fixed, send the same update again (the record is made a controller's \
         then), or take the role controller away"
            .to_owned()
    } else {
        format!(
            "the node no longer holds standby-controller, so the controller may mark that record \
             removing at any time. Give the node standby-controller back in place of controller to \
             keep it; or, once that is fixed, send the same update again: a record that is still \
             learner or ready is made a controller's then, and one being removed is not (send it \
             again once `torngat member list` no longer lists member {id}: a new controller member \
             is made then)"
        )
    };
    ApiError::FailedPrecondition(format!(
        "{why}; the roles of node {node} were stored, and its member record {id} is still a \
         standby controller's: {then}"
    ))
}

/// The checks of an update of `old`'s spec to `new` that concern its member record, made before
/// the node's record is written.
pub(crate) async fn check_roles(st: &AppState, old: &Node, new: &NodeSpec) -> Result<(), ApiError> {
    let node = &old.metadata.name;
    let wants = torngat_members::admit::wanted(&new.roles);
    if new.roles.contains(&Role::Controller) && new.roles.contains(&Role::StandbyController) {
        return Err(ApiError::InvalidArgument(
            "a node is either a controller or a standby controller, not both".into(),
        ));
    }
    let drops_controller =
        old.spec.roles.contains(&Role::Controller) && !new.roles.contains(&Role::Controller);
    // Nothing here concerns a member: no record read.
    if wants.is_none() && new.peer_address.is_none() && !drops_controller {
        return Ok(());
    }
    let members = read(st).await?;
    let current = members.current(node).map_err(member_err)?;
    // A voter is taken out of the store's Raft group only under `voter_removal`'s rules.
    if let Some((id, _, r)) = current
        && drops_controller
        && r.kind == MemberKind::Controller
        && r.state == MemberState::Voter
    {
        removable_voter(st, node, id)?;
    }
    // A peer address given for a member is a correction of its record: only while it is
    // `adding`, and not in the update that takes a member's role away (its record is marked
    // removing by it).
    if let (Some((id, _, r)), Some(a)) = (current, new.peer_address)
        && Some(a) != r.address
    {
        if !r.address_may_change() {
            return Err(member_err(MemberError::AddressFixed { id, state: r.state }));
        }
        if wants != Some(r.kind) {
            return Err(ApiError::FailedPrecondition(format!(
                "the peer address of member {id} cannot change in the update that takes its \
                 role away"
            )));
        }
    }
    let Some(kind) = wants else {
        return Ok(());
    };
    if let Some((id, _, r)) = current {
        // A standby given the role controller in place of its own: its record becomes a
        // controller's, once it holds a copy (`learner` or `ready`), under a controller's checks.
        if r.kind == MemberKind::NonVoting && kind == MemberKind::Controller {
            if !matches!(r.state, MemberState::Learner | MemberState::Ready) {
                return Err(ApiError::FailedPrecondition(format!(
                    "node {node} is member {id} of the store, a standby controller that is {}: it \
                     becomes a controller only once it is a learner or ready",
                    r.state.name()
                )));
            }
            let candidate = Node {
                spec: new.clone(),
                ..old.clone()
            };
            // The same record and id: not a new member, not gated.
            return joins(st, &candidate, &members, Grant::SameMember)
                .await
                .map(|_| ());
        }
        if r.kind != kind {
            return Err(ApiError::FailedPrecondition(format!(
                "node {node} is already member {id} of the store as a controller: take the role \
                 controller away first (a controller becomes a standby again only under a new \
                 number)"
            )));
        }
        let adds = torngat_members::admit::wanted(&old.spec.roles).is_none();
        if adds && r.state == MemberState::Removing {
            return Err(ApiError::FailedPrecondition(format!(
                "node {node} is still being removed from the store (member {id}): give the role \
                 again once it is removed"
            )));
        }
        return Ok(());
    }
    let candidate = Node {
        spec: new.clone(),
        ..old.clone()
    };
    joins(st, &candidate, &members, Grant::NewMember)
        .await
        .map(|_| ())
}

/// Whether voter `id` of `node` may be taken out of the voters now
/// ([`torngat_members::voter_removal`]), as this controller sees Raft (it must lead: only the
/// leader knows who is in reach, and only it can write the record). The first controller is
/// judged as any voter.
fn removable_voter(st: &AppState, node: &Name, id: torngat_store::NodeId) -> Result<(), ApiError> {
    let me = st.seam.view().id();
    let group = st.seam.view().group();
    if group.leader != Some(me) {
        return Err(torngat_store::StoreError::NotLeader {
            leader: group.leader,
        }
        .into());
    }
    let in_reach = |v| {
        v == me
            || group
                .followers
                .get(&v)
                .is_some_and(|(_, c)| c.is_some_and(|c| c <= torngat_members::CONTACT))
    };
    torngat_members::voter_removal(&group.voters, in_reach, id).map_err(|e| {
        ApiError::FailedPrecondition(format!(
            "node {node} is member {id} of the store, a voter: the role controller is not taken \
             away now: {e}"
        ))
    })
}

/// What `node` (with the spec it would have) becomes a new member with: the checks of
/// `torngat_members::admit::admissible`, which the reconciler applies too when it makes a member
/// for a node that holds the role. Checked before the node's record is written and again where its
/// member record is made: an update that leaves the spec as it is writes nothing and checks nothing
/// before.
async fn joins(
    st: &AppState,
    node: &Node,
    members: &Members,
    grant: Grant,
) -> Result<NewMember, ApiError> {
    torngat_members::admit::admissible(&st.seam, node, members, grant)
        .await
        .map_err(refusal)
}

/// A refusal of the grant's checks: what the node or the request lacks is `INVALID_ARGUMENT`, what
/// the cluster or the node is not ready for `FAILED_PRECONDITION`.
fn refusal(e: torngat_members::admit::Refusal) -> ApiError {
    use torngat_members::admit::Refusal;
    match e {
        Refusal::Invalid(m) => ApiError::InvalidArgument(m),
        Refusal::Precondition(m) => ApiError::FailedPrecondition(m),
        Refusal::Member(e) => member_err(e),
    }
}

/// What an update of a node wrote, so that it can be undone ([`follow_roles`]): the spec it
/// replaced, and the generation it wrote; and who made it ([`torngat_iam::Principal::author`]),
/// for the log.
#[derive(Debug, Clone)]
pub(crate) struct Undo {
    pub before: NodeSpec,
    pub generation: u64,
    pub by: String,
}

/// Writes `node` (read at `rev`) with `spec`, by compare-and-swap: `false` if it changed since it
/// was read. A spec that gives `compute` back or takes it away (an update undone) changes the
/// removal record of `compute` in the same write, as the update does (#240 RR-6: the role and its
/// record never change apart); a give-back that its record refuses (a force waits or started)
/// is that refusal.
async fn write_spec(
    st: &AppState,
    by: &Authorized,
    mut node: Node,
    rev: u64,
    spec: NodeSpec,
) -> Result<bool, ApiError> {
    let had = node.spec.roles.contains(&Role::Compute);
    let has = spec.roles.contains(&Role::Compute);
    node.spec = spec;
    node.metadata.generation += 1;
    node.metadata.update_time = Some(OffsetDateTime::now_utc());
    node.metadata.etag = None;
    let name = node.metadata.name.clone();
    let key = node_key(&name)?;
    let value = serde_json::to_vec(&node)?;
    let written = if had == has {
        by.put(key, value, torngat_store::Precondition::Revision(rev))
            .await
    } else {
        let change = super::nodes::compute_change(st, &name, had).await?;
        super::nodes::role_write(st, by, key, value, rev, change).await?
    };
    match written {
        Ok(_) => Ok(true),
        Err(torngat_store::StoreError::PreconditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Marks member `id`, of `kind`, `removing` through the controller program's operation
/// `Members.MarkRemoving`: a record or a node that moved on meanwhile is read again by the caller.
async fn mark_removing(
    st: &AppState,
    by: &mut Authorized,
    id: torngat_store::NodeId,
    kind: MemberKind,
) -> Result<(), ApiError> {
    let ask = |proof| st.seam.member_mark_removing(id, kind, proof);
    match by.operate_in_turn(ask).await? {
        Ok(_)
        | Err(
            OpError::Member(MemberError::State { .. } | MemberError::Removed(_))
            | OpError::Conflict(_),
        ) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Asks an operation that makes a member record, as [`Authorized::operate_in_turn`] does. Where this
/// is to be asked first (`asks`), that the caller may make a controller is part of its proof, also
/// when `by` goes on without one.
async fn make<T, F>(
    by: &mut Authorized,
    asks: bool,
    ask: impl Fn(torngat_seam::Proof) -> F,
) -> Result<Result<T, OpError>, ApiError>
where
    F: Future<Output = Result<T, OpError>>,
{
    if !asks {
        return by.operate_in_turn(ask).await;
    }
    let may = Permission::PlatformNodesMakeController;
    let mut asking = by.asking(may, &Scope::Platform).await?;
    let done = asking.operate_in_turn(ask).await?;
    if done.is_ok() {
        *by = asking;
    }
    Ok(done)
}

/// Makes `node`'s member record follow its roles as they are now: a record made for a role that
/// makes one, its peer address set to the one asked for while the record may take it, a
/// non-voting record marked `removing` once no role wants it, or once the node is gone or being
/// removed (a record made while a removal of the node ran its checks). Reads again after each
/// change, so that an update that changed the roles in between is followed too. The records as
/// last read, once they agree with the roles.
///
/// A peer address that the record no longer takes (it left `adding` after the update's check)
/// refuses the update that wrote it: `undo` (that update's write) is undone, the node's spec put
/// back as it was before it, if nothing changed the spec since (its generation is the one written);
/// otherwise only its address is set back to the record's.
///
/// A `Members.MakeController` whose answer is lost (an unknown outcome: a store that does not
/// answer in time, or across the seam's socket a connection or an answer lost) is read again and
/// asked once more in this request (owner's decision Q450 b on #144). A refusal then does not
/// undo the update (Q456 a: the first ask's write may still land): the roles stay as stored and
/// the answer says the node was not made a controller. A second unknown outcome is answered `503`,
/// roles stored, never undone.
///
/// `by` is the request's: finishing once its update was committed. After an update that changed
/// nothing, the first write made here takes the proof, and the ones after it, which end what that
/// one began, do not.
///
/// A controller's record gives the node the cluster's keys. When the request's own update gave the
/// role `controller` (`gave_controller`), who may make one was asked with that commit; else the
/// node has held the role without such a record, and it is asked now, with the write.
pub(crate) async fn follow_roles(
    st: &AppState,
    mut by: Authorized,
    node: &Name,
    undo: Option<&Undo>,
    gave_controller: bool,
) -> Result<Members, ApiError> {
    let mut asked_again = false;
    for _ in 0..ROUNDS {
        let (n, rev): (Option<Node>, u64) = match st.seam.get(&node_key(node)?).await? {
            Some(v) => (Some(serde_json::from_slice(&v.value)?), v.revision),
            None => (None, 0),
        };
        // A node that is gone or being removed wants no membership.
        let live = n
            .as_ref()
            .filter(|n| n.status.phase != NodePhase::Decommissioned);
        let wants = live.and_then(|n| torngat_members::admit::wanted(&n.spec.roles));
        let members = read(st).await?;
        let current = members.current(node).map_err(member_err)?;
        if let (Some(n), Some((id, _, r))) = (live, current)
            && let Some(a) = n.spec.peer_address
            && r.address != Some(a)
            && r.address_may_change()
            && wants == Some(r.kind)
        {
            let ask = |proof| st.seam.member_set_address(id, a, proof);
            match by.operate_in_turn(ask).await? {
                // Moved on meanwhile: read again (the step below answers it).
                Ok(_)
                | Err(
                    OpError::Member(MemberError::AddressFixed { .. } | MemberError::Removed(_))
                    | OpError::Conflict(_),
                ) => {}
                Err(e) => return Err(e.into()),
            }
            continue;
        }
        // An address asked for that the record did not take (it left `adding` between the
        // update's check and here): the node's spec is set back to the record's address, so that
        // the two never differ, and the update is told it was not applied.
        if let (Some(n), Some((id, _, r))) = (live, current)
            && let Some(a) = n.spec.peer_address
            && r.address != Some(a)
        {
            // This update's own write, still as it wrote it: undone whole.
            let whole = undo.filter(|u| u.generation == n.metadata.generation);
            let address_only = NodeSpec {
                peer_address: r.address,
                ..n.spec.clone()
            };
            let spec = whole.map_or_else(|| address_only.clone(), |u| u.before.clone());
            let kept = r
                .address
                .map_or_else(|| "none".to_owned(), |k| k.to_string());
            let why = format!(
                "the peer address {a} was not applied: member {id} is {:?} and keeps {kept}",
                r.state
            );
            match write_spec(st, &by, n.clone(), rev, spec).await {
                Ok(true) => {}
                Ok(false) => continue,
                // The undo would give `compute` back, and its removal refuses that now (a force
                // landed since this update took the role away): only the address is set back,
                // the rest of this update stays, and both are said. (The refusals of a change of
                // `compute` are the only `FailedPrecondition` of a write of the spec: a force
                // waiting or started, a removal record that cannot be read.)
                Err(ApiError::FailedPrecondition(refused)) if let Some(u) = whole => {
                    if !write_spec(st, &by, n.clone(), rev, address_only).await? {
                        continue;
                    }
                    tracing::info!(%node, member = id, by_name = %u.by,
                        "node update partly undone: its peer address was not applied, and compute cannot be given back");
                    return Err(ApiError::FailedPrecondition(format!(
                        "{why}; spec.peer_address of node {node} was set back to it, and the rest \
                         of this update was kept: compute cannot be given back ({refused})"
                    )));
                }
                Err(e) => return Err(e),
            }
            if let Some(u) = whole {
                tracing::info!(%node, member = id, by_name = %u.by,
                    "node update undone: its peer address was not applied");
                return Err(ApiError::FailedPrecondition(format!(
                    "{why}; nothing of this update of node {node} was saved (its spec is as it \
                     was before): send it again without the address, or with {kept}"
                )));
            }
            return Err(ApiError::FailedPrecondition(format!(
                "{why}; spec.peer_address of node {node} was set back to it"
            )));
        }
        match (wants, current) {
            // A standby given the role controller: its record becomes a controller's.
            (Some(MemberKind::Controller), Some((id, _, r)))
                if r.kind == MemberKind::NonVoting
                    && matches!(r.state, MemberState::Learner | MemberState::Ready) =>
            {
                let ask = |proof| st.seam.member_make_controller(id, proof);
                let done = make(&mut by, !gave_controller, ask).await.inspect_err(|_| {
                    // Where what the first ask rested on has changed, it landed before or never will.
                    if asked_again {
                        tracing::warn!(%node, member = id,
                            "an update was not let go on after an ask to make the node a controller lost its answer: that ask may have been done");
                    }
                });
                match done? {
                    // Moved on meanwhile: read again.
                    Ok(_)
                    | Err(
                        OpError::Member(MemberError::State { .. } | MemberError::Removed(_))
                        | OpError::Conflict(_),
                    ) => {}
                    // A controller's checks, run again by the operation on its reads (#144
                    // S2-3c), refused: what this check let through changed since (the node's key
                    // storage, the boot setting). This update is undone as one whose peer address
                    // was not applied is, if nothing changed the spec since: the node keeps
                    // `standby-controller` and its record. Otherwise the roles stay as stored and
                    // the record a standby's, and the update says so.
                    Err(e @ (OpError::Refused(_) | OpError::Invalid(_))) => {
                        let why = format!("node {node} cannot be made a controller now: {e}");
                        // `live` is the node read this round (its roles want a controller).
                        let Some(n) = live else { continue };
                        // Asked again after a lost answer (owner's decision Q456 a): the first
                        // ask's write may still land, so the roles stay as stored (`controller`)
                        // and nothing is undone: whichever write lands, record and roles agree.
                        if asked_again {
                            return Err(ApiError::FailedPrecondition(format!(
                                "{why}; this request did not make node {node} a controller, and \
                                 the roles of node {node} were stored. An earlier ask of this \
                                 request lost its answer, so member record {id} may still become \
                                 a controller's (the first write may still land): `torngat \
                                 member list` shows which"
                            )));
                        }
                        let Some(u) = undo.filter(|u| u.generation == n.metadata.generation) else {
                            return Err(not_made_controller(n, id, &why));
                        };
                        match write_spec(st, &by, n.clone(), rev, u.before.clone()).await {
                            Ok(true) => {
                                tracing::info!(%node, member = id, by_name = %u.by,
                                    "node update undone: the node cannot be made a controller now");
                                return Err(ApiError::FailedPrecondition(format!(
                                    "{why}; nothing of this update of node {node} was saved (its \
                                     spec is as it was before, and member record {id} is still a \
                                     standby controller's): send it again once that is fixed"
                                )));
                            }
                            Ok(false) => {}
                            // The undo would give `compute` back, which its removal refuses now.
                            Err(ApiError::FailedPrecondition(refused)) => {
                                return Err(not_made_controller(
                                    n,
                                    id,
                                    &format!(
                                        "{why}; this update was not undone: compute cannot be \
                                         given back ({refused})"
                                    ),
                                ));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    // An unknown outcome (Q450 b): read again, and ask once more if the record is
                    // still a standby's. Made already, the next round finds a controller's; not
                    // made, the operation answers for good (a refusal then undoes nothing, Q456
                    // a). Never undone on it.
                    Err(e) if e.is_lost_answer() && !asked_again => {
                        asked_again = true;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            // The role `controller` held while the node's record is still a standby's that is not
            // a learner or ready: `adding`, or being removed (the reconciler marked it `removing`
            // just before this update could make it a controller's). It is not made a controller's,
            // and no other record can be made while it is current: the update says so, and the
            // same update sent again once the standby record is removed makes the controller's
            // (the arm for a node without a record, below).
            (Some(MemberKind::Controller), Some((id, _, r))) if r.kind == MemberKind::NonVoting => {
                return Err(ApiError::FailedPrecondition(format!(
                    "node {node} holds the role controller, but its member record {id} is a \
                     standby controller's that is {}: it becomes a controller's only from learner \
                     or ready; send the same update again once it is, or, if it is being removed, \
                     once `torngat member list` no longer lists it (a new controller member is \
                     made then)",
                    r.state.name()
                )));
            }
            // A controller whose node no longer holds the role `controller` (taken away, or
            // `standby-controller` given in its place by updates that crossed): ended as a standby
            // is; a voter too (the update's check allowed it; the reconciler checks the removal of
            // a voter again before it changes the voters).
            (w, Some((id, _, r)))
                if w != Some(MemberKind::Controller)
                    && r.kind == MemberKind::Controller
                    && matches!(
                        r.state,
                        MemberState::Adding
                            | MemberState::Learner
                            | MemberState::Ready
                            | MemberState::Voter
                    ) =>
            {
                mark_removing(st, &mut by, id, MemberKind::Controller).await?;
            }
            (Some(_), None) => {
                let Some(n) = live else {
                    return Ok(members);
                };
                let new = joins(st, n, &members, Grant::NewMember)
                    .await
                    .map_err(|e| stored_without_member(node, e))?;
                let ask = |proof| st.seam.member_create(node, new.kind, proof);
                let asks = new.kind == MemberKind::Controller && !gave_controller;
                match make(&mut by, asks, ask).await? {
                    // Made, or moved on meanwhile (another update made it, or took the role
                    // away): read again.
                    Ok(_)
                    | Err(
                        OpError::Member(MemberError::AlreadyMember { .. }) | OpError::Conflict(_),
                    ) => {}
                    // The grant's checks or the member gate, run again in the operation's own view:
                    // a removed record of the node not cleared (`NotCleared`), one of its cleared
                    // marks that cannot be read (`BadForm`), or a refusal of the grant.
                    Err(
                        e @ (OpError::Member(
                            MemberError::NotCleared { .. } | MemberError::BadForm { .. },
                        )
                        | OpError::Refused(_)
                        | OpError::Invalid(_)),
                    ) => {
                        return Err(stored_without_member(node, e.into()));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            (None, Some((id, _, r)))
                if r.kind == MemberKind::NonVoting && r.state != MemberState::Removing =>
            {
                mark_removing(st, &mut by, id, MemberKind::NonVoting).await?;
            }
            // The role is held while its record is on its way out (a renewal, or the role taken
            // away and given back by updates that crossed): once it is removed, the reconciler
            // makes the new member. Refused only to an update that gave the role now, which would
            // otherwise be answered as done with no member under way.
            (Some(kind), Some((id, _, r)))
                if r.kind == kind
                    && r.state == MemberState::Removing
                    && undo.is_some_and(|u| {
                        torngat_members::admit::wanted(&u.before.roles).is_none()
                    }) =>
            {
                return Err(ApiError::FailedPrecondition(format!(
                    "node {node} holds the role, but its member record {id} is still being \
                     removed (renewed, or its role taken away): try again once it has ended"
                )));
            }
            _ => return Ok(members),
        }
    }
    Err(ApiError::Aborted(format!(
        "the member record of node {node} kept changing: send the update again"
    )))
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    /// What follows an update that was committed, and gave the role that the node has.
    fn committed(st: &AppState) -> Authorized {
        Authorized::of(st, crate::testing::principal()).finishing()
    }

    async fn follow_roles(
        st: &AppState,
        node: &Name,
        undo: Option<&Undo>,
    ) -> Result<Members, ApiError> {
        super::follow_roles(st, committed(st), node, undo, true).await
    }

    async fn write_spec(
        st: &AppState,
        node: Node,
        rev: u64,
        spec: NodeSpec,
    ) -> Result<bool, ApiError> {
        super::write_spec(st, &committed(st), node, rev, spec).await
    }

    /// A role update racing with the node's removal: the removal ran its checks while there was
    /// no record, then the update made one. The record is ended (`removing`) by the next round,
    /// for a node that is gone and for one being removed (decommissioned): never left current for
    /// a node and an identity that no longer exist.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_record_made_while_its_node_was_removed_is_ended() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let now = OffsetDateTime::now_utc();
        torngat_members::init_first(
            &store,
            NewMember {
                node: Name::new("c0").unwrap(),
                kind: MemberKind::Controller,
                address: Some("10.0.0.1:7445".parse().unwrap()),
                spki_sha256: "00".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        let made = |node: &str| NewMember {
            node: Name::new(node).unwrap(),
            kind: MemberKind::NonVoting,
            address: Some("10.0.0.5:7445".parse().unwrap()),
            spki_sha256: "cd".repeat(32),
        };
        // Gone: no node record (and no identity) left, the record made afterwards.
        let gone = Name::new("n1").unwrap();
        torngat_members::create(&store, &made("n1"), now)
            .await
            .unwrap();
        // Being removed: decommissioned, still holding the role.
        let leaving = Name::new("n2").unwrap();
        let node = serde_json::json!({
            "metadata": {"name": "n2", "scope": {"kind": "platform"}},
            "spec": {"roles": ["standby-controller"]},
            "status": {"phase": "decommissioned"},
        });
        store
            .put(
                node_key(&leaving).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        torngat_members::create(&store, &made("n2"), now)
            .await
            .unwrap();
        for n in [&gone, &leaving] {
            let members = follow_roles(&st, n, None).await.unwrap();
            let (_, _, r) = members.current(n).unwrap().unwrap();
            assert_eq!(r.state, MemberState::Removing, "{n}");
        }
        store.shutdown().await.unwrap();
    }

    /// Updates that crossed (one made a standby a controller, the other gave `standby-controller`
    /// back) leave a controller record whose node holds `standby-controller`: the next update's
    /// rule marks it `removing`, never a standby's record made of it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_controller_record_whose_node_holds_the_standby_role_is_ended() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let now = OffsetDateTime::now_utc();
        let member = |node: &str, kind| NewMember {
            node: Name::new(node).unwrap(),
            kind,
            address: Some("10.0.0.5:7445".parse().unwrap()),
            spki_sha256: "cd".repeat(32),
        };
        torngat_members::init_first(&store, member("c0", MemberKind::Controller), now)
            .await
            .unwrap();
        let n2 = Name::new("n2").unwrap();
        let node = serde_json::json!({
            "metadata": {"name": "n2", "scope": {"kind": "platform"}},
            "spec": {"roles": ["standby-controller"]},
            "status": {"phase": "active"},
        });
        store
            .put(
                node_key(&n2).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        let id = torngat_members::create(&store, &member("n2", MemberKind::Controller), now)
            .await
            .unwrap();
        torngat_members::set_state(
            &store,
            id,
            &[MemberState::Adding],
            MemberState::Learner,
            now,
        )
        .await
        .unwrap();
        let members = follow_roles(&st, &n2, None).await.unwrap();
        let (same, _, r) = members.current(&n2).unwrap().unwrap();
        assert_eq!(
            (same, r.kind, r.state),
            (id, MemberKind::Controller, MemberState::Removing)
        );
        store.shutdown().await.unwrap();
    }

    /// The role `controller` given while the node's standby record was being removed (the
    /// reconciler marked it `removing` just before the update could make it a controller's): the
    /// update says to send it again, and the same update once that record is removed makes the
    /// controller record, so the administrator's call never ends with the role and no member.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_role_controller_held_over_a_standby_being_removed_is_made_by_the_same_update() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let now = OffsetDateTime::now_utc();
        let member = |node: &str, kind| NewMember {
            node: Name::new(node).unwrap(),
            kind,
            address: Some("10.0.0.5:7445".parse().unwrap()),
            spki_sha256: "cd".repeat(32),
        };
        torngat_members::init_first(&store, member("c0", MemberKind::Controller), now)
            .await
            .unwrap();
        let n2 = Name::new("n2").unwrap();
        let put = |key: torngat_store::Key, v: serde_json::Value| {
            let store = store.clone();
            async move {
                store
                    .put(
                        key,
                        serde_json::to_vec(&v).unwrap(),
                        torngat_store::Precondition::None,
                    )
                    .await
                    .unwrap();
            }
        };
        put(
            node_key(&n2).unwrap(),
            serde_json::json!({
                "metadata": {"name": "n2", "scope": {"kind": "platform"}},
                "spec": {"roles": ["controller"], "peer_address": "10.0.0.5:7445"},
                "status": {"phase": "active", "membership": {}},
            }),
        )
        .await;
        put(
            torngat_store::Key::new("platform", ["nodeidentities", "n2"]).unwrap(),
            serde_json::json!({"spki_sha256": "cd".repeat(32), "key_storage": "tpm",
                "issue_time": "2027-01-01T00:00:00Z", "not_after": "2028-01-01T00:00:00Z"}),
        )
        .await;
        let list = vec!["ab".repeat(32)];
        put(
            torngat_store::Key::new("platform", ["settings", "boot"]).unwrap(),
            serde_json::json!({"version": 1, "required": false, "pk": list, "kek": list,
                "db": list, "boot": list}),
        )
        .await;
        let old = torngat_members::create(&store, &member("n2", MemberKind::NonVoting), now)
            .await
            .unwrap();
        torngat_members::set_state(
            &store,
            old,
            &[MemberState::Adding],
            MemberState::Removing,
            now,
        )
        .await
        .unwrap();
        let e = follow_roles(&st, &n2, None).await.unwrap_err();
        assert!(
            matches!(&e, ApiError::FailedPrecondition(m) if m.contains("send the same update again")),
            "{e:?}"
        );
        // The reconciler ends it, its node clears it and holds nothing (role removal's gate: the
        // leader's mark, the node's report); the same update again makes the controller's record.
        torngat_members::set_state(
            &store,
            old,
            &[MemberState::Removing],
            MemberState::Removed,
            now,
        )
        .await
        .unwrap();
        torngat_members::cleared::mark(
            &store,
            old,
            &torngat_members::cleared::Mark::new(torngat_members::cleared::How::Reported, now),
        )
        .await
        .unwrap();
        let members = follow_roles(&st, &n2, None).await.unwrap();
        let (id, _, r) = members.current(&n2).unwrap().unwrap();
        assert!(id > old);
        assert_eq!(
            (r.kind, r.state),
            (MemberKind::Controller, MemberState::Adding)
        );
        store.shutdown().await.unwrap();
    }

    /// The list on the leader: each member's role in Raft, its lag behind the leader's last log
    /// and the time since it last answered. On another controller: no Raft field, and a note
    /// naming the leader.
    #[test]
    fn the_member_list_shows_raft_only_as_the_leader_sees_it() {
        use std::collections::{BTreeMap, BTreeSet};
        use std::time::Duration;
        let at = |id: u64, node: &str, kind, state| {
            let r = torngat_members::Record {
                node: Name::new(node).unwrap(),
                kind,
                state,
                address: Some("192.0.2.9:7445".parse().unwrap()),
                spki_sha256: "ab".repeat(32),
                since: OffsetDateTime::UNIX_EPOCH,
                keys_sent: None,
            };
            (
                torngat_members::record_key(id).unwrap(),
                torngat_store::Versioned {
                    revision: id,
                    value: torngat_members::encode(&r).unwrap(),
                },
            )
        };
        let members = Members::from_rows([
            at(1, "c1", MemberKind::Controller, MemberState::Voter),
            at(2, "s2", MemberKind::NonVoting, MemberState::Ready),
            at(3, "s3", MemberKind::NonVoting, MemberState::Learner),
            at(4, "s4", MemberKind::NonVoting, MemberState::Removing),
        ]);
        let group = torngat_store::GroupView {
            leader: Some(1),
            voters: BTreeSet::from([1]),
            learners: BTreeSet::from([2, 3]),
            last_log: 100,
            followers: BTreeMap::from([
                (2, (Some(98), Some(Duration::from_millis(40)))),
                (3, (None, None)),
            ]),
        };
        let l = health(&members, &group, 1);
        let row = |m: &MemberHealth| (m.id, m.raft_role, m.behind, m.last_contact_ms);
        assert_eq!(
            l.members.iter().map(row).collect::<Vec<_>>(),
            vec![
                (1, Some(RaftRole::Leader), Some(0), None),
                (2, Some(RaftRole::Learner), Some(2), Some(40)),
                (3, Some(RaftRole::Learner), Some(100), None),
                (4, Some(RaftRole::NotInRaft), None, None),
            ]
        );
        assert_eq!((l.leader, l.raft_note), (Some(1), None));
        // Answered by member 2: no Raft field, and why.
        let l = health(&members, &group, 2);
        assert!(
            l.members.iter().all(|m| m.raft_role.is_none()
                && m.behind.is_none()
                && m.last_contact_ms.is_none())
        );
        assert!(l.raft_note.unwrap().contains("not the leader (member 1)"));
    }

    /// An update that wrote new roles and a peer address, whose record left `adding` between the
    /// update's check and its write reaching the record: the whole update is refused and undone
    /// (the node's spec is as it was before, roles included), and the message says so. When the
    /// node's spec was written again since (another update), only its address is set back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_refused_address_undoes_the_whole_update() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let now = OffsetDateTime::now_utc();
        let a: SocketAddr = "192.0.2.5:7445".parse().unwrap();
        let b: SocketAddr = "192.0.2.6:7445".parse().unwrap();
        torngat_members::init_first(
            &store,
            NewMember {
                node: Name::new("c0").unwrap(),
                kind: MemberKind::Controller,
                address: Some("10.0.0.1:7445".parse().unwrap()),
                spki_sha256: "00".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        let n1 = Name::new("n1").unwrap();
        let key = node_key(&n1).unwrap();
        let node = serde_json::json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "generation": 3},
            "spec": {"roles": ["standby-controller"], "peer_address": a},
            "status": {"phase": "active"},
        });
        store
            .put(
                key.clone(),
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        let read = async || -> (Node, u64) {
            let v = store.get(&key).await.unwrap().unwrap();
            (serde_json::from_slice(&v.value).unwrap(), v.revision)
        };
        let (old, _) = read().await;
        let id = torngat_members::create(
            &store,
            &NewMember {
                node: n1.clone(),
                kind: MemberKind::NonVoting,
                address: Some(a),
                spki_sha256: "cd".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        // The update's write: `compute` added and address `b` (its check passed while `adding`).
        let write = async |generation: u64| {
            let (mut n, rev) = read().await;
            n.spec.roles.insert(Role::Compute);
            n.spec.peer_address = Some(b);
            n.metadata.generation = generation;
            store
                .put(
                    key.clone(),
                    serde_json::to_vec(&n).unwrap(),
                    torngat_store::Precondition::Revision(rev),
                )
                .await
                .unwrap();
        };
        write(4).await;
        // The reconciler moves the record on before the update's record step.
        torngat_members::set_state(
            &store,
            id,
            &[MemberState::Adding],
            MemberState::Learner,
            now,
        )
        .await
        .unwrap();
        let record = store
            .get(&torngat_members::record_key(id).unwrap())
            .await
            .unwrap();
        let undo = Undo {
            before: old.spec.clone(),
            generation: 4,
            by: "test".into(),
        };
        let e = follow_roles(&st, &n1, Some(&undo)).await.unwrap_err();
        assert!(
            matches!(&e, ApiError::FailedPrecondition(m)
                if m.contains("192.0.2.6:7445 was not applied")
                    && m.contains("nothing of this update")),
            "{e:?}"
        );
        let (after, _) = read().await;
        assert_eq!(after.spec, old.spec, "roles and address as before");
        assert_eq!(
            store
                .get(&torngat_members::record_key(id).unwrap())
                .await
                .unwrap(),
            record
        );

        // Another update wrote the spec since (generation 6, not the one this update wrote): only
        // the address is set back, the other update's roles kept.
        write(6).await;
        let e = follow_roles(&st, &n1, Some(&undo)).await.unwrap_err();
        assert!(
            matches!(&e, ApiError::FailedPrecondition(m) if m.contains("set back")),
            "{e:?}"
        );
        let (after, _) = read().await;
        assert!(after.spec.roles.contains(&Role::Compute));
        assert_eq!(after.spec.peer_address, Some(a));
        store.shutdown().await.unwrap();
    }

    /// The race arm of `follow_roles`: the node holds the role while its record is `removing`.
    /// Refused when the update gave the role now (its spec before had none: it would be answered
    /// as done with no member under way); done when the update kept the role (the reconciler
    /// makes the new member once the record is removed). Nothing is written either way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_role_held_while_its_record_is_removing_is_refused_only_to_an_update_giving_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let now = OffsetDateTime::now_utc();
        torngat_members::init_first(
            &store,
            NewMember {
                node: Name::new("c0").unwrap(),
                kind: MemberKind::Controller,
                address: Some("10.0.0.1:7445".parse().unwrap()),
                spki_sha256: "00".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        let n1 = Name::new("n1").unwrap();
        let node = serde_json::json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "generation": 4},
            "spec": {"roles": ["compute", "standby-controller"]},
            "status": {"phase": "active"},
        });
        store
            .put(
                node_key(&n1).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        let id = torngat_members::create(
            &store,
            &NewMember {
                node: n1.clone(),
                kind: MemberKind::NonVoting,
                address: Some("192.0.2.5:7445".parse().unwrap()),
                spki_sha256: "cd".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        torngat_members::set_state(
            &store,
            id,
            &[MemberState::Adding],
            MemberState::Removing,
            now,
        )
        .await
        .unwrap();
        let written = || async {
            (
                store.get(&node_key(&n1).unwrap()).await.unwrap(),
                store
                    .get(&torngat_members::record_key(id).unwrap())
                    .await
                    .unwrap(),
            )
        };
        let before = written().await;
        let undo = |roles: &[Role]| Undo {
            before: NodeSpec {
                roles: roles.iter().copied().collect(),
                ..Default::default()
            },
            generation: 4,
            by: "test".into(),
        };
        let gave = undo(&[Role::Compute]);
        let e = follow_roles(&st, &n1, Some(&gave)).await.unwrap_err();
        assert!(
            matches!(&e, ApiError::FailedPrecondition(m) if m.contains("is still being removed")),
            "{e:?}"
        );
        assert_eq!(written().await, before);
        let kept = undo(&[Role::Compute, Role::StandbyController]);
        follow_roles(&st, &n1, Some(&kept)).await.unwrap();
        follow_roles(&st, &n1, None).await.unwrap();
        assert_eq!(written().await, before);
        store.shutdown().await.unwrap();
    }

    /// An update undone ([`write_spec`], from `follow_roles`) that gives `compute` back cancels
    /// the removal it opened in the same write (one revision for both); one that takes it away
    /// again opens the next. While a force waits, the give-back is refused and nothing is
    /// written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_undone_update_changes_compute_with_its_removal_in_one_write() {
        use torngat_members::removal::{self, End, Removal};
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let n1 = Name::new("n1").unwrap();
        let key = node_key(&n1).unwrap();
        let v = serde_json::json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
            "spec": {"roles": []}, "status": {}});
        store
            .put(
                key.clone(),
                serde_json::to_vec(&v).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        removal::change(&store, &n1, Role::Compute, |_| Some(Removal::open(1, now)))
            .await
            .unwrap();
        let rkey = removal::removal_key(&n1, Role::Compute).unwrap();
        let read = |k: torngat_store::Key| {
            let store = store.clone();
            async move { store.get(&k).await.unwrap().unwrap() }
        };
        let with = |roles: std::collections::BTreeSet<Role>| NodeSpec {
            roles,
            ..NodeSpec::default()
        };
        // A force waits: the give-back is refused, nothing written.
        removal::change(&store, &n1, Role::Compute, |l| {
            l?.with_force(now, None, time::Duration::hours(1))
        })
        .await
        .unwrap();
        let cur = read(key.clone()).await;
        let node: Node = serde_json::from_slice(&cur.value).unwrap();
        let r = write_spec(
            &st,
            node.clone(),
            cur.revision,
            with([Role::Compute].into()),
        )
        .await;
        assert!(
            matches!(&r, Err(ApiError::FailedPrecondition(m)) if m.contains("cancel the force first")),
            "{r:?}"
        );
        assert_eq!(read(key.clone()).await.revision, cur.revision);
        removal::change(&store, &n1, Role::Compute, |l| Some(l?.without_force()))
            .await
            .unwrap();
        // Given back: cancelled in the same write.
        assert!(
            write_spec(&st, node, cur.revision, with([Role::Compute].into()))
                .await
                .unwrap()
        );
        let (node_v, rec_v) = (read(key.clone()).await, read(rkey.clone()).await);
        assert_eq!(node_v.revision, rec_v.revision, "one write");
        let r = removal::decode_removal(&rec_v.value).unwrap();
        assert!(matches!(r.ended, Some((_, End::Cancelled))), "{r:?}");
        // Taken away again: the next removal opens in the same write.
        let node: Node = serde_json::from_slice(&node_v.value).unwrap();
        assert!(
            write_spec(&st, node, node_v.revision, with(Default::default()))
                .await
                .unwrap()
        );
        let (node_v, rec_v) = (read(key).await, read(rkey).await);
        assert_eq!(node_v.revision, rec_v.revision, "one write");
        let r = removal::decode_removal(&rec_v.value).unwrap();
        assert_eq!((r.number, r.is_over()), (2, false));
        store.shutdown().await.unwrap();
    }

    /// An update that took `compute` away and set a peer address the record did not take, undone
    /// whole after a force of its removal landed: `compute` cannot be given back, so only the
    /// address is set back; the message says both, and the removal keeps its force.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_refused_address_after_a_force_sets_back_only_the_address() {
        use torngat_members::removal::{self, Removal};
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let now = OffsetDateTime::now_utc();
        let a: SocketAddr = "192.0.2.5:7445".parse().unwrap();
        let b: SocketAddr = "192.0.2.6:7445".parse().unwrap();
        torngat_members::init_first(
            &store,
            NewMember {
                node: Name::new("c0").unwrap(),
                kind: MemberKind::Controller,
                address: Some("10.0.0.1:7445".parse().unwrap()),
                spki_sha256: "00".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        let n1 = Name::new("n1").unwrap();
        let key = node_key(&n1).unwrap();
        let node = serde_json::json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "generation": 3},
            "spec": {"roles": ["standby-controller", "compute"], "peer_address": a},
            "status": {"phase": "active"},
        });
        store
            .put(
                key.clone(),
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::Absent,
            )
            .await
            .unwrap();
        let read = async || -> Node {
            serde_json::from_slice(&store.get(&key).await.unwrap().unwrap().value).unwrap()
        };
        let old = read().await;
        let id = torngat_members::create(
            &store,
            &NewMember {
                node: n1.clone(),
                kind: MemberKind::NonVoting,
                address: Some(a),
                spki_sha256: "cd".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        // The update's write: `compute` taken away (its removal 1 opened) and address `b`.
        let mut n = read().await;
        n.spec.roles.remove(&Role::Compute);
        n.spec.peer_address = Some(b);
        n.metadata.generation = 4;
        let rev = store.get(&key).await.unwrap().unwrap().revision;
        store
            .put(
                key.clone(),
                serde_json::to_vec(&n).unwrap(),
                torngat_store::Precondition::Revision(rev),
            )
            .await
            .unwrap();
        removal::change(&store, &n1, Role::Compute, |_| Some(Removal::open(1, now)))
            .await
            .unwrap();
        // A force lands, and the record leaves `adding` before the update's record step.
        removal::change(&store, &n1, Role::Compute, |l| {
            l?.with_force(now, None, time::Duration::hours(1))
        })
        .await
        .unwrap();
        torngat_members::set_state(
            &store,
            id,
            &[MemberState::Adding],
            MemberState::Learner,
            now,
        )
        .await
        .unwrap();
        let undo = Undo {
            before: old.spec.clone(),
            generation: 4,
            by: "test".into(),
        };
        let e = follow_roles(&st, &n1, Some(&undo)).await.unwrap_err();
        assert!(
            matches!(&e, ApiError::FailedPrecondition(m)
                if m.contains("192.0.2.6:7445 was not applied")
                    && m.contains("was set back")
                    && m.contains("cancel the force first")),
            "{e:?}"
        );
        let after = read().await;
        assert_eq!(after.spec.peer_address, Some(a), "the address set back");
        assert!(
            !after.spec.roles.contains(&Role::Compute),
            "compute not given back"
        );
        let r = removal::decode_removal(
            &store
                .get(&removal::removal_key(&n1, Role::Compute).unwrap())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert!(r.force_waits(), "{r:?}");
        store.shutdown().await.unwrap();
    }

    /// A store with the first member, and node `n1` holding `roles`, active, enrolled with a key
    /// in its TPM, asking for a peer address and reporting no membership held.
    async fn race_env(dir: &std::path::Path, roles: serde_json::Value) -> torngat_store::Store {
        let store = crate::testing::open_store(dir).await;
        let now = OffsetDateTime::now_utc();
        torngat_members::init_first(
            &store,
            NewMember {
                node: Name::new("c0").unwrap(),
                kind: MemberKind::Controller,
                address: Some("10.0.0.1:7445".parse().unwrap()),
                spki_sha256: "00".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        set_roles(&store, roles).await;
        store
            .put(
                torngat_store::Key::new("platform", ["nodeidentities", "n1"]).unwrap(),
                serde_json::to_vec(&serde_json::json!({"spki_sha256": "cd".repeat(32),
                    "key_storage": "tpm", "issue_time": "2027-01-01T00:00:00Z",
                    "not_after": "2028-01-01T00:00:00Z"}))
                .unwrap(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        store
    }

    /// Writes node `n1` with `roles`, as an update of another administrator does.
    async fn set_roles(store: &torngat_store::Store, roles: serde_json::Value) {
        let node = serde_json::json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}},
            "spec": {"roles": roles, "peer_address": "10.0.0.5:7445"},
            "status": {"phase": "active", "membership": {}},
        });
        store
            .put(
                node_key(&Name::new("n1").unwrap()).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
    }

    /// #144 S2-3c: the role taken away by another update after this one read the node (while its
    /// grant's checks read the identity), before `Members.Create` reads it: the operation refuses
    /// (`Conflict`), the loop reads again and ends without a record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_role_taken_away_between_the_api_s_read_and_the_operation_s_makes_no_member() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["standby-controller"])).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let n1 = Name::new("n1").unwrap();
        let (reached, release) = store
            .pause_next_get(torngat_store::Key::new("platform", ["nodeidentities", "n1"]).unwrap());
        let follow = tokio::spawn({
            let (st, n1) = (st.clone(), n1.clone());
            async move { follow_roles(&st, &n1, None).await }
        });
        reached.await.unwrap();
        set_roles(&store, serde_json::json!(["compute"])).await;
        drop(release);
        let members = follow.await.unwrap().unwrap();
        assert!(members.current(&n1).unwrap().is_none());
        let stored = torngat_members::read(&store).await.unwrap();
        assert!(stored.current(&n1).unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// An update that says nothing of the roles follows those that the node's record holds, and they
    /// are an administrator's: the serving program writes none (#571, S2-N7), so a taken-over one has no
    /// member made by the next update of an administrator.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_update_of_a_node_follows_no_role_of_the_serving_program_s() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["compute"])).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let n1 = Name::new("n1").unwrap();
        let serving = torngat_seam::Seam::serving(store.clone(), None);
        let k = node_key(&n1).unwrap();
        let v = serving.get(&k).await.unwrap().unwrap();
        let mut node: Node = serde_json::from_slice(&v.value).unwrap();
        node.spec.roles = [torngat_api::node::Role::StandbyController].into();
        let put = serving.put(
            k,
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::Revision(v.revision),
        );
        let wrote = put.await;
        let follows = || super::follow_roles(&st, committed(&st), &n1, None, false);
        let members = follows().await.unwrap();
        assert!(members.current(&n1).unwrap().is_none());
        assert!(matches!(wrote, Err(torngat_store::StoreError::Refused(_))));
        // An administrator's are followed.
        set_roles(&store, serde_json::json!(["standby-controller"])).await;
        let members = follows().await.unwrap();
        assert!(members.current(&n1).unwrap().is_some());
        store.shutdown().await.unwrap();
    }

    /// #144 S2-3c: the role given back by another update after this one read the node without it,
    /// before `Members.MarkRemoving` reads the node: the operation refuses (`Conflict`), the loop
    /// reads again, and the record is as it was, byte for byte.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_role_given_back_before_the_mark_leaves_the_record_as_it_was() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["compute"])).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let n1 = Name::new("n1").unwrap();
        let now = OffsetDateTime::now_utc();
        let id = torngat_members::create(
            &store,
            &NewMember {
                node: n1.clone(),
                kind: MemberKind::NonVoting,
                address: Some("10.0.0.5:7445".parse().unwrap()),
                spki_sha256: "cd".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        torngat_members::set_state(&store, id, &[MemberState::Adding], MemberState::Ready, now)
            .await
            .unwrap();
        let key = torngat_members::record_key(id).unwrap();
        let before = store.get(&key).await.unwrap().unwrap().value;
        let (reached, release) = store.pause_next_get(key.clone());
        let follow = tokio::spawn({
            let (st, n1) = (st.clone(), n1.clone());
            async move { follow_roles(&st, &n1, None).await }
        });
        reached.await.unwrap();
        set_roles(&store, serde_json::json!(["standby-controller"])).await;
        drop(release);
        follow.await.unwrap().unwrap();
        assert_eq!(store.get(&key).await.unwrap().unwrap().value, before);
        store.shutdown().await.unwrap();
    }

    /// What [`refused_make_controller`] leaves: the store, the node before the update, its
    /// standby record as it was, and the update's answer.
    struct NotMade {
        _dir: tempfile::TempDir,
        store: torngat_store::Store,
        st: AppState,
        old: Node,
        record_key: torngat_store::Key,
        record: Vec<u8>,
        err: ApiError,
    }

    impl NotMade {
        async fn node(&self) -> Node {
            let v = self
                .store
                .get(&node_key(&Name::new("n1").unwrap()).unwrap())
                .await
                .unwrap()
                .unwrap();
            serde_json::from_slice(&v.value).unwrap()
        }

        async fn record_kept(&self) {
            assert_eq!(
                self.store
                    .get(&self.record_key)
                    .await
                    .unwrap()
                    .unwrap()
                    .value,
                self.record
            );
        }
    }

    /// Node `n1` with `before` roles and a `ready` standby record; an update whose check passes
    /// (`check_roles`) gives it `controller` in place of `standby-controller` (the other roles
    /// taken away too) and writes it. Then the boot setting loses its signers while
    /// `Members.MakeController` reads it, so a controller's checks, run again there, refuse;
    /// `meanwhile` runs at that point too. The update's answer is the error of `follow_roles`.
    async fn refused_make_controller(
        before: serde_json::Value,
        meanwhile: impl AsyncFnOnce(&torngat_store::Store),
    ) -> NotMade {
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), before).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let n1 = Name::new("n1").unwrap();
        let now = OffsetDateTime::now_utc();
        let boot_key = torngat_store::Key::new(
            torngat_pki::BOOT_POLICY_KEY.0,
            torngat_pki::BOOT_POLICY_KEY.1,
        )
        .unwrap();
        let boot = |list: Vec<String>| {
            serde_json::to_vec(&serde_json::json!({"version": 1, "required": false,
                "pk": list, "kek": list, "db": list, "boot": list}))
            .unwrap()
        };
        store
            .put(
                boot_key.clone(),
                boot(vec!["ab".repeat(32)]),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        let id = torngat_members::create(
            &store,
            &NewMember {
                node: n1.clone(),
                kind: MemberKind::NonVoting,
                address: Some("10.0.0.5:7445".parse().unwrap()),
                spki_sha256: "cd".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        torngat_members::set_state(&store, id, &[MemberState::Adding], MemberState::Ready, now)
            .await
            .unwrap();
        let record_key = torngat_members::record_key(id).unwrap();
        let record = store.get(&record_key).await.unwrap().unwrap().value;
        let key = node_key(&n1).unwrap();
        // The update: its check passes, then it writes the role `controller`.
        let v = store.get(&key).await.unwrap().unwrap();
        let old: Node = serde_json::from_slice(&v.value).unwrap();
        let mut new = old.clone();
        new.spec.roles = [Role::Controller].into();
        check_roles(&st, &old, &new.spec).await.unwrap();
        new.metadata.generation += 1;
        store
            .put(
                key,
                serde_json::to_vec(&new).unwrap(),
                torngat_store::Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        let undo = Undo {
            before: old.spec.clone(),
            generation: new.metadata.generation,
            by: "test".into(),
        };
        // The boot setting loses its signers while the operation reads it.
        let (reached, release) = store.pause_next_get(boot_key.clone());
        let follow = tokio::spawn({
            let (st, n1, undo) = (st.clone(), n1.clone(), undo.clone());
            async move { follow_roles(&st, &n1, Some(&undo)).await }
        });
        reached.await.unwrap();
        meanwhile(&store).await;
        store
            .put(boot_key, boot(vec![]), torngat_store::Precondition::None)
            .await
            .unwrap();
        drop(release);
        let err = follow.await.unwrap().unwrap_err();
        NotMade {
            _dir: dir,
            store,
            st,
            old,
            record_key,
            record,
            err,
        }
    }

    /// #144 S2-3c, owner's decision on review round 1: a standby given `controller` passes the
    /// update's check (`check_roles`), then the boot setting changes before `Members.MakeController`
    /// runs a controller's checks again, which refuse. The update is undone as one whose address
    /// was not applied: `FailedPrecondition`, the node's roles back to `standby-controller`, its
    /// record as it was, byte for byte. Here the roles before were `standby-controller` alone, so
    /// once undone they want the record's kind again, and neither the reconciler nor another round
    /// marks it (a round with no update leaves it as it is).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_controller_s_checks_refused_after_the_roles_are_stored_undo_the_update() {
        let r =
            refused_make_controller(serde_json::json!(["standby-controller"]), async |_| {}).await;
        let e = &r.err;
        assert!(
            matches!(e, ApiError::FailedPrecondition(m)
                if m.contains("cannot be made a controller now")
                    && m.contains("accepts no certificate")
                    && m.contains("nothing of this update")),
            "{e:?}"
        );
        let after = r.node().await;
        assert_eq!(after.spec, r.old.spec, "the roles as before the update");
        assert_eq!(
            torngat_members::admit::wanted(&after.spec.roles),
            Some(MemberKind::NonVoting)
        );
        r.record_kept().await;
        // A later round (an update that changes nothing) leaves the record as it is.
        follow_roles(&r.st, &Name::new("n1").unwrap(), None)
            .await
            .unwrap();
        r.record_kept().await;
        r.store.shutdown().await.unwrap();
    }

    /// #144 S2-3c: a controller's checks refused after the roles are stored, and another update
    /// wrote the node's spec in between (its generation is not the one this update wrote): the
    /// update is not undone, the roles stay as that other update stored them and the record a
    /// standby's. The answer says what sending the update again does, by whether the stored roles
    /// still hold `standby-controller` (the reconciler leaves the record alone) or not (it may mark
    /// it `removing` first).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_controller_s_checks_refused_after_another_update_keep_the_roles_as_stored() {
        for (roles, kept) in [
            (BTreeSet::from([Role::Controller]), false),
            (
                BTreeSet::from([Role::Controller, Role::StandbyController]),
                true,
            ),
        ] {
            let stored = roles.clone();
            let r = refused_make_controller(
                serde_json::json!(["standby-controller"]),
                async move |store| {
                    let key = node_key(&Name::new("n1").unwrap()).unwrap();
                    let v = store.get(&key).await.unwrap().unwrap();
                    let mut n: Node = serde_json::from_slice(&v.value).unwrap();
                    n.spec.roles = roles;
                    n.metadata.generation += 1;
                    store
                        .put(
                            key,
                            serde_json::to_vec(&n).unwrap(),
                            torngat_store::Precondition::Revision(v.revision),
                        )
                        .await
                        .unwrap();
                },
            )
            .await;
            let e = &r.err;
            assert!(
                matches!(e, ApiError::FailedPrecondition(m)
                    if m.contains("cannot be made a controller now")
                        && m.contains("accepts no certificate")
                        && m.contains("were stored")
                        && m.contains("is still a standby controller's")
                        && !m.contains("nothing of this update")
                        && m.contains("send the same update again")
                        && m.contains("may mark that record removing") != kept
                        && m.contains("take the role controller away") == kept),
                "{kept}: {e:?}"
            );
            assert_eq!(r.node().await.spec.roles, stored, "the roles as stored");
            r.record_kept().await;
            r.store.shutdown().await.unwrap();
        }
    }

    /// #144 S2-3c: a controller's checks refused after the roles are stored, and the undo would
    /// give back `compute`, which its removal refuses now (a force landed since this update took it
    /// away): the update is not undone, the roles stay as it stored them (`controller` only), the
    /// record a standby's, and the answer says both, and that the reconciler may mark the record
    /// `removing` (the node no longer holds `standby-controller`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_controller_s_checks_refused_when_compute_cannot_be_given_back_keep_the_roles() {
        use torngat_members::removal::{self, Removal};
        let r = refused_make_controller(
            serde_json::json!(["standby-controller", "compute"]),
            async |store| {
                let (n1, now) = (Name::new("n1").unwrap(), OffsetDateTime::now_utc());
                removal::change(store, &n1, Role::Compute, |_| Some(Removal::open(1, now)))
                    .await
                    .unwrap();
                removal::change(store, &n1, Role::Compute, |l| {
                    l?.with_force(now, None, time::Duration::hours(1))
                })
                .await
                .unwrap();
            },
        )
        .await;
        let e = &r.err;
        assert!(
            matches!(e, ApiError::FailedPrecondition(m)
                if m.contains("cannot be made a controller now")
                    && m.contains("this update was not undone")
                    && m.contains("cancel the force first")
                    && m.contains("is still a standby controller's")
                    && m.contains("may mark that record removing")),
            "{e:?}"
        );
        assert_eq!(
            r.node().await.spec.roles,
            BTreeSet::from([Role::Controller]),
            "the roles as this update stored them"
        );
        r.record_kept().await;
        r.store.shutdown().await.unwrap();
    }
    // ---------- Over the handle's second form (#144 S2-5d) ----------

    /// The boot setting, with `signers` (none: a controller's checks refuse).
    async fn boot_setting(store: &torngat_store::Store, signers: bool) {
        let list: Vec<String> = if signers {
            vec!["ab".repeat(32)]
        } else {
            vec![]
        };
        let key = torngat_store::Key::new(
            torngat_pki::BOOT_POLICY_KEY.0,
            torngat_pki::BOOT_POLICY_KEY.1,
        )
        .unwrap();
        let value = serde_json::to_vec(&serde_json::json!({"version": 1, "required": false,
            "pk": list, "kek": list, "db": list, "boot": list}))
        .unwrap();
        store
            .put(key, value, torngat_store::Precondition::None)
            .await
            .unwrap();
    }

    /// Writes node `n1`'s spec: `roles`, its peer address `address`.
    async fn set_spec(store: &torngat_store::Store, roles: serde_json::Value, address: &str) {
        let key = node_key(&Name::new("n1").unwrap()).unwrap();
        let v = store.get(&key).await.unwrap().unwrap();
        let mut n: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
        n["spec"] = serde_json::json!({"roles": roles, "peer_address": address});
        store
            .put(
                key,
                serde_json::to_vec(&n).unwrap(),
                torngat_store::Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
    }

    /// Node `n1`'s current member record as the store holds it: its id, kind, state and address
    /// (`none` without one).
    async fn record_of(store: &torngat_store::Store) -> String {
        let members = torngat_members::read(store).await.unwrap();
        match members.current(&Name::new("n1").unwrap()).unwrap() {
            Some((id, _, r)) => format!("{id} {:?} {:?} {:?}", r.kind, r.state, r.address),
            None => "none".into(),
        }
    }

    /// A state on `store`: its handle the second form when `over` (with the server's socket),
    /// else the first.
    async fn state_of(
        store: &torngat_store::Store,
        dir: &std::path::Path,
        over: bool,
    ) -> (AppState, Option<torngat_seam::testing::OverSocket>) {
        if over {
            let (st, s) =
                crate::testing::state_over_socket(crate::routes::Side::Platform, store, dir).await;
            (st, Some(s))
        } else {
            (
                crate::testing::state_of(crate::routes::Side::Platform, store, dir),
                None,
            )
        }
    }

    /// The member updates of the API on a fresh store, through the first form of the handle or,
    /// `over`, the second: what each step answers and what the store holds after it.
    async fn member_updates(over: bool) -> Vec<String> {
        let mut trace = vec![];
        // A role given (a record made), its peer address set, a renewal.
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["standby-controller"])).await;
        let (st, socket) = state_of(&store, dir.path(), over).await;
        let n1 = Name::new("n1").unwrap();
        trace.push(format!(
            "{:?}",
            follow_roles(&st, &n1, None).await.map(drop)
        ));
        trace.push(record_of(&store).await);
        set_spec(
            &store,
            serde_json::json!(["standby-controller"]),
            "10.0.0.6:7445",
        )
        .await;
        trace.push(format!(
            "{:?}",
            follow_roles(&st, &n1, None).await.map(drop)
        ));
        trace.push(record_of(&store).await);
        let renewed = st
            .seam
            .member_renew(&n1, torngat_seam::Proof::default())
            .await;
        trace.push(format!(
            "{:?}",
            renewed.map(|(id, r)| (id, r.kind, r.state, r.address))
        ));
        drop((st, socket));
        store.shutdown().await.unwrap();
        // A standby made a controller, then the role taken away (the record marked).
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["standby-controller"])).await;
        boot_setting(&store, true).await;
        let (st, socket) = state_of(&store, dir.path(), over).await;
        follow_roles(&st, &n1, None).await.unwrap();
        let (id, _, _) = torngat_members::read(&store)
            .await
            .unwrap()
            .current(&n1)
            .unwrap()
            .unwrap();
        let now = OffsetDateTime::now_utc();
        torngat_members::set_state(&store, id, &[MemberState::Adding], MemberState::Ready, now)
            .await
            .unwrap();
        set_spec(&store, serde_json::json!(["controller"]), "10.0.0.5:7445").await;
        trace.push(format!(
            "{:?}",
            follow_roles(&st, &n1, None).await.map(drop)
        ));
        trace.push(record_of(&store).await);
        set_spec(&store, serde_json::json!([]), "10.0.0.5:7445").await;
        trace.push(format!(
            "{:?}",
            follow_roles(&st, &n1, None).await.map(drop)
        ));
        let members = torngat_members::read(&store).await.unwrap();
        let (_, r) = members.records().find(|(i, _)| *i == id).unwrap();
        trace.push(format!("{id} {:?} {:?}", r.kind, r.state));
        drop((st, socket));
        store.shutdown().await.unwrap();
        trace
    }

    /// S2-5d A1: the API's member updates run over the seam's socket: a role given (a record
    /// made), a peer address set, a renewal, a standby made a controller, a role taken away (the
    /// record marked); each answers, and leaves the store, as the same updates do through the
    /// first form.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_api_s_member_updates_run_over_the_socket() {
        let here = member_updates(false).await;
        let there = member_updates(true).await;
        assert_eq!(here, there);
        // What the steps are, so that the comparison is not of failures.
        assert!(
            here[1].contains("NonVoting Adding Some(10.0.0.5:7445)"),
            "{here:?}"
        );
        assert!(
            here[3].contains("NonVoting Adding Some(10.0.0.6:7445)"),
            "{here:?}"
        );
        assert!(
            here[4].contains("Ok(") && here[4].contains("Removing"),
            "{here:?}"
        );
        assert!(here[6].contains("Controller Learner"), "{here:?}");
        assert!(here[8].contains("Controller Removing"), "{here:?}");
        for step in [0, 2, 5, 7] {
            assert_eq!(here[step], "Ok(())", "{here:?}");
        }
    }

    /// What [`make_controller_over_socket`] leaves.
    struct LostAnswers {
        _dir: tempfile::TempDir,
        _over: torngat_seam::testing::OverSocket,
        store: torngat_store::Store,
        record_key: torngat_store::Key,
        record: Vec<u8>,
        answer: Result<Members, ApiError>,
    }

    impl LostAnswers {
        async fn node(&self) -> Node {
            let key = node_key(&Name::new("n1").unwrap()).unwrap();
            serde_json::from_slice(&self.store.get(&key).await.unwrap().unwrap().value).unwrap()
        }

        async fn record(&self) -> Vec<u8> {
            self.store
                .get(&self.record_key)
                .await
                .unwrap()
                .unwrap()
                .value
        }
    }

    /// Node `n1`, a standby with a `ready` record; an update whose check passes gives it
    /// `controller` and writes it; then, over the seam's socket, `follow_roles` with the update's
    /// undo, the boot setting with `signers` when `Members.MakeController` runs (none: it
    /// refuses), and the answers of the first `lost` operations dropped after they arrived. With
    /// `held`, the server's first `Members.MakeController` is held until `held` has a permit, and
    /// answers at once that no answer came.
    async fn make_controller_over_socket(
        signers: bool,
        lost: usize,
        held: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    ) -> LostAnswers {
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["standby-controller"])).await;
        boot_setting(&store, true).await;
        let mut here = torngat_seam::Seam::serving(store.clone(), None);
        if let Some(go) = held {
            here = here.with_held_make_controller(go);
        }
        let (st, over) = crate::testing::state_over_socket_of(
            crate::routes::Side::Platform,
            &store,
            dir.path(),
            here,
        )
        .await;
        let n1 = Name::new("n1").unwrap();
        let now = OffsetDateTime::now_utc();
        let id = torngat_members::create(
            &store,
            &NewMember {
                node: n1.clone(),
                kind: MemberKind::NonVoting,
                address: Some("10.0.0.5:7445".parse().unwrap()),
                spki_sha256: "cd".repeat(32),
            },
            now,
        )
        .await
        .unwrap();
        torngat_members::set_state(&store, id, &[MemberState::Adding], MemberState::Ready, now)
            .await
            .unwrap();
        let record_key = torngat_members::record_key(id).unwrap();
        let record = store.get(&record_key).await.unwrap().unwrap().value;
        let key = node_key(&n1).unwrap();
        let v = store.get(&key).await.unwrap().unwrap();
        let old: Node = serde_json::from_slice(&v.value).unwrap();
        let mut new = old.clone();
        new.spec.roles = [Role::Controller].into();
        check_roles(&st, &old, &new.spec).await.unwrap();
        new.metadata.generation += 1;
        store
            .put(
                key,
                serde_json::to_vec(&new).unwrap(),
                torngat_store::Precondition::Revision(v.revision),
            )
            .await
            .unwrap();
        let undo = Undo {
            before: old.spec.clone(),
            generation: new.metadata.generation,
            by: "test".into(),
        };
        boot_setting(&store, signers).await;
        over.seam.client().unwrap().lose_answers(lost);
        let answer = follow_roles(&st, &n1, Some(&undo)).await;
        LostAnswers {
            _dir: dir,
            _over: over,
            store,
            record_key,
            record,
            answer,
        }
    }

    /// S2-5d A2 (i), owner's decision Q450 b: `Members.MakeController` made the record and its
    /// answer is lost: the update reads again, finds a controller's record, and answers as done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_make_controller_whose_answer_is_lost_is_asked_again() {
        let r = make_controller_over_socket(true, 1, None).await;
        let members = r.answer.as_ref().unwrap();
        let (_, _, record) = members.current(&Name::new("n1").unwrap()).unwrap().unwrap();
        assert_eq!(record.kind, MemberKind::Controller);
        assert_eq!(r.node().await.spec.roles, [Role::Controller].into());
        r.store.shutdown().await.unwrap();
    }

    /// S2-5d A2 (ii), Q450 b with Q456 a: the operation refused and its answer was lost: asked
    /// again, it refuses; the update is not undone (the first ask's write may still land): the
    /// roles stay as stored, nothing else is written, and the answer says the node was not made a
    /// controller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_after_a_lost_answer_keeps_the_roles() {
        let r = make_controller_over_socket(false, 1, None).await;
        assert!(
            matches!(&r.answer, Err(ApiError::FailedPrecondition(m))
                if m.contains("cannot be made a controller now")
                    && m.contains("the roles of node n1 were stored")
                    && m.contains("this request did not make node n1 a controller")
                    && m.contains("may still become a controller's")
                    && m.contains("the first write may still land")
                    && m.contains("`torngat member list` shows which")
                    && !m.contains("still a standby controller's")),
            "{:?}",
            r.answer.as_ref().err()
        );
        assert_eq!(r.node().await.spec.roles, [Role::Controller].into());
        assert_eq!(r.record().await, r.record, "the record as it was");
        r.store.shutdown().await.unwrap();
    }

    /// S2-5d, owner's decision Q456 a (the race of round 1's review): the first ask's write lands
    /// after the second ask was refused. The server holds the first `Members.MakeController` and
    /// answers that no answer came; the second ask is refused (no signer); the held one is then
    /// let go, with the boot setting it passed when it was asked, and makes the record a
    /// controller's. The node's roles and its record agree then: the role `controller`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_ask_that_lands_after_a_refusal_agrees_with_the_roles() {
        let go = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let r = make_controller_over_socket(false, 0, Some(go.clone())).await;
        assert!(
            matches!(&r.answer, Err(ApiError::FailedPrecondition(m))
                if m.contains("may still become a controller's")),
            "{:?}",
            r.answer.as_ref().err()
        );
        assert_eq!(r.record().await, r.record, "nothing landed yet");
        // The first ask's write, landing late.
        boot_setting(&r.store, true).await;
        go.add_permits(1);
        for _ in 0..500 {
            if record_of(&r.store).await.contains("Controller") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(record_of(&r.store).await.contains("Controller"));
        assert_eq!(
            r.node().await.spec.roles,
            [Role::Controller].into(),
            "the roles agree with a controller's record"
        );
        r.store.shutdown().await.unwrap();
    }

    /// S2-5d A2 (iii), Q450 b: asked once more at most: a second answer lost is `503`, the roles
    /// as stored and the record as it was: nothing is undone on an unknown outcome.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_lost_answer_is_unavailable_and_undoes_nothing() {
        let r = make_controller_over_socket(false, 2, None).await;
        assert!(
            matches!(&r.answer, Err(ApiError::Unavailable)),
            "{:?}",
            r.answer.as_ref().err()
        );
        assert_eq!(r.node().await.spec.roles, [Role::Controller].into());
        assert_eq!(r.record().await, r.record, "the record as it was");
        r.store.shutdown().await.unwrap();
    }

    /// S2-5d, Q450 b: only `Members.MakeController` is asked again; a lost answer of another of
    /// the eight (here `Members.Create`, for a role given) is `503` at once, as before. The
    /// operation itself ran (its record is there).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_answer_of_another_member_operation_is_unavailable_at_once() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = race_env(dir.path(), serde_json::json!(["standby-controller"])).await;
        let (st, over) =
            crate::testing::state_over_socket(crate::routes::Side::Platform, &store, dir.path())
                .await;
        over.seam.client().unwrap().lose_answers(1);
        let answer = follow_roles(&st, &Name::new("n1").unwrap(), None).await;
        assert!(
            matches!(&answer, Err(ApiError::Unavailable)),
            "{:?}",
            answer.as_ref().err()
        );
        assert!(record_of(&store).await.contains("NonVoting Adding"));
        drop((st, over));
        store.shutdown().await.unwrap();
    }
}
