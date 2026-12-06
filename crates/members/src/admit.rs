//! Whether a node may become a non-voting member now: the checks made when an administrator gives
//! it the role `standby-controller` (the API's node update), and again when the leader's reconciler
//! makes a new member for a node that holds the role and has no record that is not removed (after
//! `torngat member renew`). One function for both, so that they cannot drift apart.

use std::net::SocketAddr;

use torngat_api::node::{MemberKind, Node, NodePhase, PEER_PORT, Role};
use torngat_pki::{KeyStorage, NodeIdentity, TpmPolicy};
use torngat_store::{Key, Store};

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
    store: &Store,
    key: &Key,
) -> Result<Option<T>, Refusal> {
    match store.get(key).await? {
        Some(v) => serde_json::from_slice(&v.value)
            .map(Some)
            .map_err(|e| Refusal::Precondition(format!("{} cannot be read: {e}", key.as_str()))),
        None => Ok(None),
    }
}

/// What `node` (with the spec it has, or would have) becomes a new member with: its peer address
/// and its recorded key (its identity's). Refused for a store without the id counter, while a
/// controller member has no peer address, and for a node not active, not enrolled, enrolled with
/// a file key while TPMs are required, without a peer address, or whose roles make no member.
pub async fn admissible(
    store: &Store,
    node: &Node,
    members: &Members,
) -> Result<NewMember, Refusal> {
    let name = &node.metadata.name;
    members.counter()?;
    // A member that the others cannot reach: nothing could join it.
    if let Some((id, _)) = members
        .records()
        .find(|(_, r)| r.is_current() && r.kind == MemberKind::Controller && r.address.is_none())
    {
        return Err(Refusal::Precondition(format!(
            "member {id} of the store, a controller, has no peer address: no other member can be \
             added until it has one (set it once on its node: `torngat node set-roles <node> \
             <its roles> --peer-address <ip>`)"
        )));
    }
    if node.status.phase != NodePhase::Active {
        return Err(Refusal::Precondition(format!(
            "node {name} is not active: only an active node can become a member of the store"
        )));
    }
    let identity_key = Key::new("platform", ["nodeidentities", name.as_str()])?;
    let Some(ident) = get::<NodeIdentity>(store, &identity_key).await? else {
        return Err(Refusal::Precondition(format!(
            "node {name} is not enrolled"
        )));
    };
    let (space, path) = torngat_pki::TPM_POLICY_KEY;
    let policy = get::<TpmPolicy>(store, &Key::new(space, path)?)
        .await?
        .unwrap_or_default();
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
    let Some(kind) = wanted(&node.spec.roles) else {
        return Err(Refusal::Precondition(format!(
            "node {name} has no role that makes it a member of the store"
        )));
    };
    Ok(NewMember {
        node: name.clone(),
        kind,
        address: Some(address),
        spki_sha256: ident.spki_sha256,
    })
}
