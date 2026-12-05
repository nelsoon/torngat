//! A node's roles and its member record of the store's Raft group (`torngat_members`).
//!
//! The role `standby-controller` ([`Role::StandbyController`]) makes the node a non-voting
//! member: given, it makes a record (state `adding`, a new Raft id); taken away, it marks the
//! record `removing`. Nothing here changes Raft's own membership: the reconciler does, later, and
//! only it moves a record on from there.
//!
//! Before the node's record is written (in the update's check), a role that would make a record
//! is refused for a node that is not active, not enrolled, enrolled with a key in a file while
//! the cluster requires TPMs, or without a peer address (given, or the address its control
//! connection comes from). After the write, the records follow the node's roles as they are then
//! read ([`follow_roles`]), again until they agree: a role taken away by another update in
//! between is seen there, and the record it made is marked `removing`. An update that writes the
//! roles but fails before its record is made is repaired by the next update of the node (the
//! same roles sent again).

use std::net::SocketAddr;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{
    MemberKind, MemberState, MemberStatus, Node, NodePhase, NodeSpec, PEER_PORT, Role,
};
use torngat_members::{MemberError, Members, NewMember};
use torngat_pki::{KeyStorage, NodeIdentity};

use crate::handlers::{identity_key, node_key};
use crate::{ApiError, AppState};

/// Rounds of [`follow_roles`] at most: each round makes or marks one record, then reads again.
const ROUNDS: usize = 4;

fn member_err(e: MemberError) -> ApiError {
    match e {
        MemberError::Store(e) => e.into(),
        e @ (MemberError::NoCounter | MemberError::Contended) => {
            ApiError::FailedPrecondition(e.to_string())
        }
        e => ApiError::Internal(e.to_string()),
    }
}

/// The member records, by a linearizable read. Records that cannot be read are logged.
pub(crate) async fn read(st: &AppState) -> Result<Members, ApiError> {
    let members = torngat_members::read(&st.store).await.map_err(member_err)?;
    let unreadable: Vec<_> = members.unreadable().collect();
    if !unreadable.is_empty() {
        tracing::error!(ids = ?unreadable,
            "member records cannot be read: no node's membership can be told");
    }
    Ok(members)
}

/// Whether `node` has a member record that is not removed (an error when that cannot be told).
pub(crate) async fn is_member(st: &AppState, node: &Name) -> Result<bool, ApiError> {
    Ok(read(st).await?.current(node).map_err(member_err)?.is_some())
}

/// What node status shows of `node`'s membership: its record that is not removed, or why that
/// cannot be told (`status.member_error`: a record that cannot be read could be this node's).
pub(crate) fn status(members: &Members, node: &Name) -> (Option<MemberStatus>, Option<String>) {
    match members.current(node) {
        Ok(found) => (found.map(|(id, _, r)| r.status(id)), None),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// A refusal of [`joins`] once the node's roles are written: the role stays, and no member was
/// made. The operator takes the role away, or sets it again once the cause is gone.
fn stored_without_member(node: &Name, e: ApiError) -> ApiError {
    match e {
        ApiError::InvalidArgument(m) | ApiError::FailedPrecondition(m) => {
            ApiError::FailedPrecondition(format!(
                "the roles of node {node} were stored, but no member of the store was made: {m}; \
                 take the role away, or set the roles again once that is fixed"
            ))
        }
        e => e,
    }
}

/// The kind of member `roles` make of a node through the API, if any.
fn wanted(roles: &std::collections::BTreeSet<Role>) -> Option<MemberKind> {
    roles.iter().find_map(|r| r.member_kind())
}

/// Where a new member's peer listener is: the address an administrator gave, else the address
/// the node's control connection came from (as the controller saw it, never as the node reports
/// it) at [`PEER_PORT`], if other members can reach it there.
fn peer_address(node: &Node) -> Option<SocketAddr> {
    node.spec.peer_address.or_else(|| {
        node.status
            .control_address
            .map(|ip| SocketAddr::new(ip, PEER_PORT))
            .filter(|a| torngat_api::node::peer_address(*a))
    })
}

/// The node's identity, if it is enrolled.
async fn identity(st: &AppState, node: &Name) -> Result<Option<NodeIdentity>, ApiError> {
    match st.store.get(&identity_key(node)?).await? {
        Some(v) => Ok(Some(serde_json::from_slice(&v.value)?)),
        None => Ok(None),
    }
}

/// The checks of an update of `old`'s spec to `new` that concern its member record, made before
/// the node's record is written.
pub(crate) async fn check_roles(st: &AppState, old: &Node, new: &NodeSpec) -> Result<(), ApiError> {
    let Some(kind) = wanted(&new.roles) else {
        return Ok(());
    };
    let node = &old.metadata.name;
    if new.roles.contains(&Role::Controller) {
        return Err(ApiError::InvalidArgument(
            "a node is either a controller or a standby controller, not both".into(),
        ));
    }
    let members = read(st).await?;
    if let Some((id, _, r)) = members.current(node).map_err(member_err)? {
        if r.kind != kind {
            return Err(ApiError::FailedPrecondition(format!(
                "node {node} is already member {id} of the store as a controller"
            )));
        }
        let adds = wanted(&old.spec.roles).is_none();
        if adds && r.state == MemberState::Removing {
            return Err(ApiError::FailedPrecondition(format!(
                "node {node} is still being removed from the store (member {id}): give the role \
                 again once it is removed"
            )));
        }
        if new.peer_address.is_some_and(|a| Some(a) != r.address) {
            return Err(ApiError::FailedPrecondition(format!(
                "the peer address of member {id} cannot change"
            )));
        }
        return Ok(());
    }
    let candidate = Node {
        spec: new.clone(),
        ..old.clone()
    };
    joins(st, &candidate, &members).await.map(|_| ())
}

/// What `node` (with the spec it would have) becomes a new member with: its peer address and its
/// recorded key. Refused for a store without the id counter, and for a node not active, not
/// enrolled, enrolled with a file key while TPMs are required, or without a peer address. Checked
/// before the node's record is written and again where its member record is made: an update that
/// leaves the spec as it is writes nothing and checks nothing before.
async fn joins(st: &AppState, node: &Node, members: &Members) -> Result<NewMember, ApiError> {
    let name = &node.metadata.name;
    members.counter().map_err(member_err)?;
    // A member that the others cannot reach: nothing could join it.
    if let Some((id, _)) = members
        .records()
        .find(|(_, r)| r.is_current() && r.kind == MemberKind::Controller && r.address.is_none())
    {
        return Err(ApiError::FailedPrecondition(format!(
            "member {id} of the store, a controller, has no peer address (given with `torngatd \
             init --peer-address`): no other member can be added"
        )));
    }
    if node.status.phase != NodePhase::Active {
        return Err(ApiError::FailedPrecondition(format!(
            "node {name} is not active: only an active node can become a member of the store"
        )));
    }
    let Some(ident) = identity(st, name).await? else {
        return Err(ApiError::FailedPrecondition(format!(
            "node {name} is not enrolled"
        )));
    };
    if ident.key_storage == KeyStorage::File && crate::settings::tpm_policy(st).await?.required {
        return Err(ApiError::FailedPrecondition(format!(
            "node {name} holds its key in a file while the cluster requires TPMs: it cannot \
             become a member of the store"
        )));
    }
    let Some(address) = peer_address(node) else {
        return Err(ApiError::InvalidArgument(format!(
            "node {name} needs a peer address (spec.peer_address): the address its control \
             connection comes from is unknown or not one other members can reach"
        )));
    };
    let kind = wanted(&node.spec.roles).ok_or_else(|| {
        ApiError::Internal("a member is made only for a role that makes one".into())
    })?;
    Ok(NewMember {
        node: name.clone(),
        kind,
        address: Some(address),
        spki_sha256: ident.spki_sha256,
    })
}

/// Makes `node`'s member record follow its roles as they are now: a record made for a role that
/// makes one, a non-voting record marked `removing` once no role wants it. Reads again after each
/// change, so that an update that changed the roles in between is followed too. The records as
/// last read, once they agree with the roles.
pub(crate) async fn follow_roles(st: &AppState, node: &Name) -> Result<Members, ApiError> {
    for _ in 0..ROUNDS {
        let Some(v) = st.store.get(&node_key(node)?).await? else {
            return Ok(Members::default());
        };
        let n: Node = serde_json::from_slice(&v.value)?;
        let members = read(st).await?;
        let now = OffsetDateTime::now_utc();
        match (
            wanted(&n.spec.roles),
            members.current(node).map_err(member_err)?,
        ) {
            (Some(_), None) => {
                let new = joins(st, &n, &members)
                    .await
                    .map_err(|e| stored_without_member(node, e))?;
                match torngat_members::create(&st.store, &new, now).await {
                    Ok(id) => {
                        tracing::info!(%node, member = id, kind = ?new.kind,
                            "member record made (adding)");
                    }
                    Err(MemberError::AlreadyMember { .. }) => {}
                    Err(e) => return Err(member_err(e)),
                }
            }
            (None, Some((id, _, r)))
                if r.kind == MemberKind::NonVoting && r.state != MemberState::Removing =>
            {
                use MemberState::*;
                match torngat_members::set_state(
                    &st.store,
                    id,
                    &[Adding, Learner, Ready, Voter],
                    Removing,
                    now,
                )
                .await
                {
                    Ok(_) => tracing::info!(%node, member = id, "member record marked removing"),
                    // Moved on meanwhile: read again.
                    Err(MemberError::State { .. } | MemberError::Removed(_)) => {}
                    Err(e) => return Err(member_err(e)),
                }
            }
            // The role is held while its record is on its way out: an update that took the role
            // away marked it after this one, which gave the role back, passed its check.
            (Some(kind), Some((id, _, r)))
                if r.kind == kind && r.state == MemberState::Removing =>
            {
                return Err(ApiError::FailedPrecondition(format!(
                    "node {node} holds the role, but its member record {id} is being removed (the \
                     role was taken away meanwhile): wait until the record is removed, then set \
                     the roles again"
                )));
            }
            _ => return Ok(members),
        }
    }
    Err(ApiError::Aborted(format!(
        "the member record of node {node} kept changing: send the update again"
    )))
}
