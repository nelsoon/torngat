//! The six operations on member records (#144 S2-3c: one per record write): `Members.Create`,
//! `Members.MarkRemoving`, `Members.Renew`, `Members.SetAddress`, `Members.MakeController` and
//! `Members.EndWait`. The API keeps its loop over a node's roles, its
//! undo and its own checks (they answer first, with their texts); each operation checks again on
//! the controller program's own reads, so that a refusal here is seen only when something changed
//! between the API's reads and the operation's.
//!
//! "The node" is the record `platform/nodes/<node>`, read linearizably; it is live when present and
//! not decommissioned. What changed since the API read it is [`OpError::Conflict`]: the API reads
//! again. The re-check narrows the window between the API's checks and the write; it does not
//! close it: the node is read again, but the record's write carries no condition on the node
//! record's revision, so a node written between the operation's read and its write is not seen
//! (the API's loop reads again after each write and follows what it finds). No operation confirms
//! leadership: each write is a compare-and-swap through Raft and fails off the leader. No
//! operation takes a clock: the methods of [`crate::Seam`] stamp the time.
//!
//! The rule that a voter is taken out only with a majority of the others in reach
//! (`torngat_members::voter_removal`) is not checked by `Members.MarkRemoving` (owner's decision
//! on #144): the mark changes nothing in Raft, and the reconciler checks the rule, on its own Raft
//! view, before it changes the voters.
//!
//! Not covered (S2-N7): the controller program takes the operators' program's word for who asked
//! (#571), and reads node records that it writes, as the serving program does. Taken over, if it
//! writes a node's roles first it has a member made for it (its record's key is the identity's, never the
//! caller's), or marked `removing` (a standby's by `Members.Renew` too); if it writes a node's
//! `spec.peer_address` first it has any address other members can reach set on its member while it is
//! `adding` (`Members.SetAddress`; the pinned peer key still decides who may answer there); and it
//! names the administrator of a forced end.

use std::net::SocketAddr;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState, Node, NodePhase};
use torngat_members::admit::{self, Grant, Refusal};
use torngat_members::cleared::{Ending, How, Mark};
use torngat_members::{Author, MemberError, Record};
use torngat_store::{Key, NodeId, Store};

use super::{OpError, Proof};

/// An administrator's end of the wait for a removed member record, as `Members.EndWait` takes it:
/// `torngat_members::cleared::Ending` without its time, which the controller program stamps.
/// `by` is the operators' program's word (who its client proved to be).
#[derive(Debug, Clone)]
pub struct EndWait {
    pub how: How,
    pub kind: Option<MemberKind>,
    pub by: Option<Author>,
    pub drop_report_time: bool,
}

impl From<Refusal> for OpError {
    /// A refusal of the grant's checks, by its kind: what the node lacks is the caller's to fix
    /// (`Invalid`), what the cluster or the node is not ready for is refused, a member error by
    /// its own kind (`From<MemberError>`).
    fn from(e: Refusal) -> Self {
        match e {
            Refusal::Invalid(m) => OpError::Invalid(m),
            Refusal::Precondition(m) => OpError::Refused(m),
            Refusal::Member(e) => e.into(),
        }
    }
}

/// The answer when the node changed since the caller read it.
fn changed(node: &Name) -> OpError {
    OpError::Conflict(format!("node {node} changed: read it again"))
}

/// Node `node`'s record, if it is there.
async fn read_node(store: &Store, node: &Name) -> Result<Option<Node>, OpError> {
    let key = Key::new("platform", ["nodes", node.as_str()])?;
    match store.get(&key).await? {
        Some(v) => Ok(Some(serde_json::from_slice(&v.value)?)),
        None => Ok(None),
    }
}

/// Node `node`'s record if it is live (present and not being removed).
async fn live_node(store: &Store, node: &Name) -> Result<Option<Node>, OpError> {
    Ok(read_node(store, node)
        .await?
        .filter(|n| n.status.phase != NodePhase::Decommissioned))
}

/// The kind of member `node`'s roles make, if any.
fn wanted(node: &Node) -> Option<MemberKind> {
    admit::wanted(&node.spec.roles)
}

/// Member record `id`, as stored.
async fn read_record(store: &Store, id: NodeId) -> Result<Record, OpError> {
    let key = torngat_members::record_key(id)?;
    let v = store.get(&key).await?.ok_or(MemberError::NoRecord(id))?;
    torngat_members::decode(&v.value).map_err(|error| {
        MemberError::Format {
            key: key.as_str().to_owned(),
            error,
        }
        .into()
    })
}

/// `Members.Create`: a new member record of `kind` (state `adding`, a new Raft id) for `node`.
/// Checked on its own reads: the node is live and its roles make a member of `kind` (else
/// [`OpError::Conflict`]), and it passes the grant's checks and the member gate
/// (`torngat_members::admit::admissible`, run here); the record's peer address and key are the
/// ones those checks give (the node's address, its identity's key), never an argument. Written while
/// `proof` holds ([`OpError::ProofMoved`]), as are the records of the three below. The id.
pub async fn create_member(
    store: &Store,
    node: &Name,
    kind: MemberKind,
    now: OffsetDateTime,
    proof: &Proof,
) -> Result<NodeId, OpError> {
    let Some(n) = live_node(store, node)
        .await?
        .filter(|n| wanted(n) == Some(kind))
    else {
        return Err(changed(node));
    };
    let members = torngat_members::read(store).await?;
    let new = admit::admissible(store, &n, &members, Grant::NewMember).await?;
    let id = torngat_members::create_while(store, &new, now, proof.conditions()).await?;
    tracing::info!(%node, member = id, kind = ?new.kind, "member record made (adding)");
    Ok(id)
}

/// `Members.MarkRemoving`: member record `id`, of `kind`, marked `removing`. Checked on its own
/// reads: its node is gone or being removed, or no longer holds the record's role (for a
/// controller's record, the role `controller`; for a standby's, any role that makes a member: the
/// record's kind decides, not `kind`); else [`OpError::Conflict`]. A record removed, or in another
/// state or of another kind than `kind`, is refused by its compare-and-swap
/// ([`MemberError::Removed`], [`MemberError::State`]). The record as written.
pub async fn mark_member_removing(
    store: &Store,
    id: NodeId,
    kind: MemberKind,
    now: OffsetDateTime,
    proof: &Proof,
) -> Result<Record, OpError> {
    use MemberState::*;
    let record = read_record(store, id).await?;
    let wants = live_node(store, &record.node).await?.map(|n| wanted(&n));
    let released = match (wants, record.kind) {
        (None, _) => true,
        (Some(w), MemberKind::Controller) => w != Some(MemberKind::Controller),
        (Some(w), MemberKind::NonVoting) => w.is_none(),
    };
    if !released {
        return Err(changed(&record.node));
    }
    let (from, proof) = ([Adding, Learner, Ready, Voter], proof.conditions());
    let r = torngat_members::change_state(store, id, Some(kind), &from, Removing, now, proof);
    let r = r.await?;
    tracing::info!(node = %r.node, member = id, "member record marked removing");
    Ok(r)
}

/// `Members.Renew`: `node`'s standby record marked `removing`, so that a new member follows
/// (`torngat_members::renew`). Checked on its own reads, by the API's rules
/// (`torngat_members::admit::renewable`): a node that is there, not being removed, holds the role
/// `standby-controller`, has no controller's record, reports its membership, and would pass the
/// grant's checks now. Written while `proof` holds ([`OpError::ProofMoved`]). The record's id and
/// the record as written.
pub async fn renew_member(
    store: &Store,
    node: &Name,
    now: OffsetDateTime,
    proof: &Proof,
) -> Result<(NodeId, Record), OpError> {
    let Some(n) = read_node(store, node).await? else {
        return Err(OpError::Refused(format!("there is no node {node}")));
    };
    let members = torngat_members::read(store).await?;
    admit::renewable(store, &n, &members).await?;
    Ok(torngat_members::renew(store, node, now, proof.conditions()).await?)
}

/// `Members.SetAddress`: member record `id`'s peer address set to `address` (only while it is
/// `adding`, an address other members can reach: `torngat_members::set_address`). Checked on its
/// own reads: the record's node is live, asks for that address (`spec.peer_address`) and still
/// holds the record's role; else [`OpError::Conflict`]. The record as written.
pub async fn set_member_address(
    store: &Store,
    id: NodeId,
    address: SocketAddr,
    proof: &Proof,
) -> Result<Record, OpError> {
    let record = read_record(store, id).await?;
    let asks = live_node(store, &record.node)
        .await?
        .is_some_and(|n| n.spec.peer_address == Some(address) && wanted(&n) == Some(record.kind));
    if !asks {
        return Err(changed(&record.node));
    }
    let r = torngat_members::set_address(store, id, address, proof.conditions()).await?;
    tracing::info!(node = %r.node, member = id, %address, "member address set");
    Ok(r)
}

/// `Members.MakeController`: standby record `id` made a controller's (same id, state `learner`:
/// `torngat_members::make_controller`). Checked on its own reads: the record's node is live and
/// holds the role `controller` (else [`OpError::Conflict`]), and passes a controller's checks of
/// the grant now (`torngat_members::admit::admissible`: its key in its TPM, a boot setting that
/// accepts a signer), which the API's update made before it wrote the roles. The record as
/// written.
pub async fn make_member_controller(
    store: &Store,
    id: NodeId,
    now: OffsetDateTime,
    proof: &Proof,
) -> Result<Record, OpError> {
    let record = read_record(store, id).await?;
    let Some(n) = live_node(store, &record.node)
        .await?
        .filter(|n| wanted(n) == Some(MemberKind::Controller))
    else {
        return Err(changed(&record.node));
    };
    let members = torngat_members::read(store).await?;
    admit::admissible(store, &n, &members, Grant::SameMember).await?;
    let r = torngat_members::make_controller(store, id, now, proof.conditions()).await?;
    tracing::info!(node = %r.node, member = id, "member record made a controller's (learner)");
    Ok(r)
}

/// `Members.EndWait`: an administrator's end of the wait for removed member `id` of `node`
/// (`torngat_members::cleared::end_wait_as`, which reads the members and the node's report time
/// itself and refuses from that one view). A member record of the node that cannot be read, or two
/// current ones, decide nothing: refused ([`OpError::Refused`], with the error's text), not an
/// internal error. Each of its writes, the report time cleared (when asked) and the mark, is made
/// while `proof` holds: [`OpError::ProofMoved`] after the first leaves the time cleared and no mark,
/// which is safe, and the same end asked again finishes it. The record and the mark as stored.
pub async fn end_member_wait(
    store: &Store,
    node: &Name,
    id: NodeId,
    ending: EndWait,
    now: OffsetDateTime,
    proof: &Proof,
) -> Result<(Record, Mark), OpError> {
    let EndWait {
        how,
        kind,
        by,
        drop_report_time,
    } = ending;
    let ending = Ending {
        how,
        kind,
        by,
        now,
        drop_report_time,
    };
    torngat_members::cleared::end_wait_as(store, node, id, ending, proof.conditions())
        .await
        .map_err(|e| match e {
            e @ (MemberError::Format { .. } | MemberError::Duplicate(_)) => {
                OpError::Refused(e.to_string())
            }
            e => e.into(),
        })
}
