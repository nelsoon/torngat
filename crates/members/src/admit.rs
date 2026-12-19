//! Whether a node may become a member now: the checks made when an administrator gives it the role
//! `standby-controller` or `controller` (the API's node update, which also turns a standby's record
//! into a controller's), and again when the leader's reconciler makes a new non-voting member for a
//! node that holds the role and has no record that is not removed (after `torngat member renew`).
//! One function for both, so that they cannot drift apart.
//!
//! A controller member will hold the cluster CA's key and the platform key, so it is held to more:
//! its node key is held in its TPM whatever the cluster's TPM setting, and the cluster's boot
//! setting names certificates in its `boot` and `db` lists (without them no boot proof can pass, and
//! the keys are only given after one). The cluster level is checked where every member is added to
//! Raft (the reconciler's add step), for a controller as for a standby.

use std::net::SocketAddr;

use torngat_api::node::{MemberKind, Node, NodePhase, PEER_PORT, Role};
use torngat_pki::{BootPolicy, KeyStorage, NodeIdentity, TpmPolicy};
use torngat_store::{Key, Kv};

use crate::{MemberError, Members, NewMember};

/// Why a node may not become a member now.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// What the node or the request lacks (the API answers `INVALID_ARGUMENT`).
    #[error("{0}")]
    Invalid(String),
    /// What the cluster or the node is not ready for (`FAILED_PRECONDITION`).
    #[error("{0}")]
    Precondition(String),
    #[error(transparent)]
    Member(#[from] MemberError),
}

impl From<torngat_store::StoreError> for Refusal {
    fn from(e: torngat_store::StoreError) -> Self {
        Refusal::Member(e.into())
    }
}

impl From<torngat_store::KeyError> for Refusal {
    fn from(e: torngat_store::KeyError) -> Self {
        Refusal::Member(e.into())
    }
}

/// The kind of member `roles` make of a node, if any.
pub fn wanted(roles: &std::collections::BTreeSet<Role>) -> Option<MemberKind> {
    roles.iter().find_map(|r| r.member_kind())
}

/// Where a new member's peer listener is: the address an administrator gave, else the address
/// the node's control connection came from (as the controller saw it, never as the node reports
/// it) at [`PEER_PORT`], if other members can reach it there.
pub fn peer_address(node: &Node) -> Option<SocketAddr> {
    node.spec.peer_address.or_else(|| {
        node.status
            .control_address
            .map(|ip| SocketAddr::new(ip, PEER_PORT))
            .filter(|a| torngat_api::node::peer_address(*a))
    })
}

/// A JSON value at `key`, if it is there (an error if it does not decode).
async fn get<T: serde::de::DeserializeOwned>(
    kv: &impl Kv,
    key: &Key,
) -> Result<Option<T>, Refusal> {
    match kv.get(key).await? {
        Some(v) => serde_json::from_slice(&v.value)
            .map(Some)
            .map_err(|e| Refusal::Precondition(format!("{} cannot be read: {e}", key.as_str()))),
        None => Ok(None),
    }
}

/// What a grant makes ([`admissible`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    /// A new member record (a new Raft id): the node is held to the member gate too ([`gate`]).
    NewMember,
    /// No new record: a standby's record made a controller's under its id, or the pre-check of a
    /// renewal (the node necessarily holds the membership it renews). Not gated.
    SameMember,
}

/// The member gate (role removal): whether a node may be made a new member, beyond the checks of
/// the role's grant. Two halves:
///
/// - **(a)** every removed record of the node has its cleared mark ([`crate::cleared`]): a mark
///   that cannot be read, or a record that cannot be read (it could be that node's), decides
///   nothing and refuses;
/// - **(b)** the node reports its membership (`status.membership`), holding nothing and clearing
///   nothing, with no part this release does not know. A report that holds nothing is never read
///   as clearing a record: only a mark does that (half a). Once an administrator ended the wait
///   for a removed record of the node (a mark `forced` or `forgotten`), only a report the
///   controller stored after the latest such mark (`status.membership_time`) is believed: an
///   earlier one may come from before the node joined (owner's decisions Q116 b, Q118 b; a mark
///   `never_joined` asks for none, as its record never had a peer key, and a restore drops the
///   backup's reports instead, Q120 b).
///
/// Half (a) is checked again by [`crate::create`] in the view it creates from. Half (b) is not (the
/// node's report is not in that view): a report goes from holding nothing to `held` only by a join,
/// and a join needs a current record, which only `create` makes.
pub fn gate(node: &Node, members: &Members) -> Result<(), Refusal> {
    let name = &node.metadata.name;
    if let Some(id) = members.unreadable().next() {
        return Err(Refusal::Precondition(format!(
            "member record {id} cannot be read: it could be node {name}'s, so no new member is \
             made for it until it can"
        )));
    }
    let report = node.status.membership.as_ref();
    // A mark that cannot be read.
    let undecided = |e: crate::MemberError| {
        Refusal::Precondition(format!(
            "{e}: nothing is decided from it, so node {name} is not made a member"
        ))
    };
    let waiting = members.uncleared(name).map_err(undecided)?;
    if let Some((id, r)) = waiting.first() {
        return Err(Refusal::Precondition(format!(
            "node {name} was member {id} of the store, removed since {since}, and has not \
             reported that membership cleared (what it reports of it: {said}): it becomes a member \
             again only once it has; wait for it, or run `torngatd member reset` on the node, or \
             end the wait from here (`torngat member forget {name}`: nothing is erased on the \
             node)",
            since = crate::cleared::rfc3339(r.since),
            said = torngat_api::node::MembershipReport::of_member(report, *id),
        )));
    }
    let Some(report) = report else {
        return Err(Refusal::Precondition(format!(
            "node {name} does not report its membership of the store (a release that does not, \
             a node.json it cannot read: see its log, or no report since a restore): update it, \
             repair its node.json, or, after a restore, let it connect to the controller"
        )));
    };
    if report.has_unknown_parts() {
        return Err(Refusal::Precondition(format!(
            "node {name} reports its membership with a part this release does not know: it is \
             not read as holding nothing (update the controllers first)"
        )));
    }
    if let Some(h) = &report.held {
        return Err(Refusal::Precondition(format!(
            "node {name} reports that it holds member {} of cluster {} ({}): it is made a member \
             only once it holds none (`torngatd member reset` on the node clears a copy of \
             another cluster or of an ended membership)",
            h.id, h.cluster_uid, h.kind
        )));
    }
    if let Some(c) = &report.clearing {
        return Err(Refusal::Precondition(format!(
            "node {name} is still clearing member {} of cluster {} ({}): it is made a member only \
             once it has cleared it (wait, or run `torngatd member reset` on the node)",
            c.id, c.cluster_uid, c.reason
        )));
    }
    if let Some((id, mark)) = members.ended_by_administrator(name).map_err(undecided)?
        && node.status.membership_time.is_none_or(|t| t <= mark.time)
    {
        let stored = node.status.membership_time.map_or_else(
            || "without a time (by an earlier release)".to_owned(),
            |t| format!("at {}", crate::cleared::rfc3339(t)),
        );
        return Err(Refusal::Precondition(format!(
            "node {name}'s report that it holds nothing was stored {stored}, not after the wait \
             for member {id} was ended ({how} at {at}): a report from before then may come from \
             before the node joined, so it is not believed; the node reports again when it next \
             registers with the controller (`systemctl restart torngatd` on the node)",
            how = mark.how.token(),
            at = crate::cleared::rfc3339(mark.time),
        )));
    }
    Ok(())
}

/// What `node` (with the spec it has, or would have) becomes a new member with: its peer address
/// and its recorded key (its identity's). Refused for a store without the id counter, and for a
/// node not active, not enrolled, enrolled with a file key while TPMs are required, without a
/// peer address, or whose roles make no member. For a controller, also when its key is not held
/// in a TPM (whatever the cluster's TPM setting), and while the cluster's boot setting accepts
/// nothing in its `boot` or `db` list. For a new member
/// record ([`Grant::NewMember`]), also by the member gate ([`gate`]), after every other check.
pub async fn admissible(
    kv: &impl Kv,
    node: &Node,
    members: &Members,
    grant: Grant,
) -> Result<NewMember, Refusal> {
    let name = &node.metadata.name;
    members.counter()?;
    if node.status.phase != NodePhase::Active {
        return Err(Refusal::Precondition(format!(
            "node {name} is not active: only an active node can become a member of the store"
        )));
    }
    let identity_key = Key::new("platform", ["nodeidentities", name.as_str()])?;
    let Some(ident) = get::<NodeIdentity>(kv, &identity_key).await? else {
        return Err(Refusal::Precondition(format!(
            "node {name} is not enrolled"
        )));
    };
    let Some(kind) = wanted(&node.spec.roles) else {
        return Err(Refusal::Precondition(format!(
            "node {name} has no role that makes it a member of the store"
        )));
    };
    let (space, path) = torngat_pki::TPM_POLICY_KEY;
    let policy = get::<TpmPolicy>(kv, &Key::new(space, path)?)
        .await?
        .unwrap_or_default();
    if kind == MemberKind::Controller {
        controller_checks(kv, name, &ident, &policy).await?;
    }
    if ident.key_storage == KeyStorage::File && policy.required {
        return Err(Refusal::Precondition(format!(
            "node {name} holds its key in a file while the cluster requires TPMs: it cannot \
             become a member of the store"
        )));
    }
    let Some(address) = peer_address(node) else {
        return Err(Refusal::Invalid(format!(
            "node {name} needs a peer address (spec.peer_address): the address its control \
             connection comes from is unknown or not one other members can reach"
        )));
    };
    if grant == Grant::NewMember {
        gate(node, members)?;
    }
    Ok(NewMember {
        node: name.clone(),
        kind,
        address: Some(address),
        spki_sha256: ident.spki_sha256,
    })
}

/// The checks of a controller member beyond a standby's: its node key held in its TPM, whatever
/// the cluster's TPM setting (`tpm`), and a boot setting whose `boot` and `db` lists name
/// certificates (a missing setting accepts nothing, as the boot proof reads it).
async fn controller_checks(
    kv: &impl Kv,
    name: &torngat_api::Name,
    ident: &NodeIdentity,
    tpm: &TpmPolicy,
) -> Result<(), Refusal> {
    if ident.key_storage != KeyStorage::Tpm {
        return Err(Refusal::Precondition(format!(
            "node {name} holds its key in a file: a controller must hold its node key in its TPM \
             (join it again with a TPM), whatever the cluster's TPM setting"
        )));
    }
    let (space, path) = torngat_pki::BOOT_POLICY_KEY;
    let boot = match kv.get(&Key::new(space, path)?).await? {
        Some(v) => BootPolicy::decode(&v.value).map_err(|e| {
            Refusal::Precondition(format!("the cluster's boot setting cannot be read: {e}"))
        })?,
        None => BootPolicy::missing(tpm),
    };
    if boot.boot.is_empty() || boot.db.is_empty() {
        return Err(Refusal::Precondition(format!(
            "node {name} cannot become a controller: the cluster's boot setting accepts no \
             certificate in its boot or db list, so no boot proof can pass, and a controller gets \
             its keys only after one (add the signers: `torngat boot add-signer`)"
        )));
    }
    Ok(())
}

/// Whether `node` (its record as read) may have its standby membership renewed now
/// (`torngat member renew`), on `members`: one function for the API's check and the controller
/// program's operation `Members.Renew` (#144 S2-3c), so that their refusals cannot drift apart.
/// Refused, in this order, for a node being removed, one without the role `standby-controller`,
/// one whose current record is a controller's ([`MemberError::Controller`]), one that does not
/// report its membership or reports a part this release does not know (it could never pass the
/// gate of the new member), and one that would not pass the checks of the
/// role's grant now ([`admissible`], not gated: the node necessarily holds the membership it
/// renews), so that a renewal never leaves a node with the role and no member it could have.
pub async fn renewable(kv: &impl Kv, node: &Node, members: &Members) -> Result<(), Refusal> {
    let n = &node.metadata.name;
    if node.status.phase == NodePhase::Decommissioned {
        return Err(Refusal::Precondition(format!("node {n} is being removed")));
    }
    if !node.spec.roles.contains(&Role::StandbyController) {
        return Err(Refusal::Precondition(format!(
            "node {n} does not hold the role standby-controller: only a standby controller's \
             membership is renewed"
        )));
    }
    if let Some((id, _, r)) = members.current(n)?
        && r.kind == MemberKind::Controller
    {
        return Err(MemberError::Controller(id).into());
    }
    let refused = match &node.status.membership {
        None => Some("runs a release that does not report its membership: update it first"),
        Some(m) if m.has_unknown_parts() => {
            Some("runs a newer release than the controllers: update the controllers first")
        }
        Some(_) => None,
    };
    if let Some(why) = refused {
        return Err(Refusal::Precondition(format!("node {n} {why}")));
    }
    // Every refusal of the grant says so, a member error's too (the API's renewal said it before
    // this function took its checks); the store's errors and what cannot be read are passed on.
    let refused = |m: &dyn std::fmt::Display| {
        Refusal::Precondition(format!(
            "node {n} cannot be renewed: it could not be made a member again: {m}"
        ))
    };
    admissible(kv, node, members, Grant::SameMember)
        .await
        .map(drop)
        .map_err(|e| match e {
            Refusal::Invalid(m) | Refusal::Precondition(m) => refused(&m),
            Refusal::Member(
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
                | MemberError::AlreadyEnded { .. }
                | MemberError::BadAddress),
            ) => refused(&e),
            e => e,
        })
}
