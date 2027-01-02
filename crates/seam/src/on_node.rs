//! What is still on a node: the check the API makes before it removes a node, and that `Node.Remove`
//! makes again on the controller program's side (owner's decision Q323 a). One function for both,
//! over the store (the operation) or the serving program's handle (the API).

use torngat_api::Name;
use torngat_api::compute::Instance;
use torngat_api::image::{Image, ImagePhase};
use torngat_api::network::HostNetwork;
use torngat_api::node::{MemberKind, Node, Role};
use torngat_api::storage::StoragePool;
use torngat_store::{Key, Kv, Prefix};
use uuid::Uuid;

use crate::OpError;
use crate::record::Record;

/// Every name [`on_node`] and [`compute_removal`] give of what keeps a node: an
/// `OpError::Holds` that crosses the seam's socket is taken back for these names only
/// (`crate::wire`).
pub(crate) const HOLDS: [&str; 10] = [
    COMPUTE_REMOVAL,
    COMPUTE_REMOVAL_UNREAD,
    STORAGE_POOLS,
    INSTANCES,
    HOST_NETWORKS,
    IMAGES,
    STANDBY_MEMBER,
    CONTROLLER_MEMBER,
    MEMBER_REMOVAL,
    MEMBER_REMOVAL_UNREAD,
];

const COMPUTE_REMOVAL: &str = "a removal of compute that is not over (see `torngat node removals`: it ends once no \
    instance is on the node and the node reports it, or by its force)";
const COMPUTE_REMOVAL_UNREAD: &str =
    "a removal of compute that cannot be told (its record cannot be read)";
const STORAGE_POOLS: &str = "storage pools";
const INSTANCES: &str = "instances";
const HOST_NETWORKS: &str = "host networks";
const IMAGES: &str = "images being imported";
const STANDBY_MEMBER: &str = "a member record of the store (take its standby-controller role away)";
const CONTROLLER_MEMBER: &str = "a member record of the store (take its controller role away; the store's last voter is \
    not removed)";
const MEMBER_REMOVAL: &str = "a removal of a member role that is not over (its node has not reported the membership \
    cleared, see `torngat node removals`: wait for it, run `torngatd member reset` on the \
    node, or end the wait from here with `torngat member remove`, which erases nothing on \
    the node)";
const MEMBER_REMOVAL_UNREAD: &str =
    "a removal of a member role that cannot be told (a cleared mark that cannot be read)";

/// From where a pool's volumes can be opened: every reader of a pool's node asks [`reach`], and
/// matches on what it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach<'a> {
    /// From one node, by its name and id (#181). Without the id, the pool is on no node.
    One { node: &'a Name, uid: Option<Uuid> },
}

impl Reach<'_> {
    /// Whether the node of this name and id reaches it: both, the id deciding.
    pub fn is_on(&self, name: &Name, id: Uuid) -> bool {
        let Reach::One { node, uid } = self;
        *uid == Some(id) && *node == name
    }
}

/// From where the volumes of `pool` can be opened.
pub fn reach(pool: &StoragePool) -> Reach<'_> {
    Reach::One {
        node: &pool.spec.node,
        uid: pool.status.node_uid,
    }
}

/// Rows read per page of a listing.
const PAGE: usize = 100;

/// Whether any object under `prefix` (each decoded as `T`; one that does not decode is an error)
/// passes `f`, by pages.
async fn any<T: Record>(
    kv: &impl Kv,
    prefix: &Prefix,
    f: impl Fn(&T) -> bool,
) -> Result<bool, OpError> {
    let mut after: Option<Key> = None;
    loop {
        let rows = kv.list(prefix, after.as_ref(), PAGE).await?;
        let full = rows.len() == PAGE;
        after = rows.last().map(|(k, _)| k.clone());
        for (k, v) in rows {
            if f(&T::decode(&k, &v.value)?) {
                return Ok(true);
            }
        }
        if !full {
            return Ok(false);
        }
    }
}

/// Node `n`'s removal record of `compute`: its revision if it ended (`None`: there is none), or
/// what keeps the node (one not over, or one that cannot be read: not decided from).
pub async fn compute_removal(
    kv: &impl Kv,
    n: &Name,
) -> Result<Result<Option<u64>, &'static str>, OpError> {
    let key = torngat_members::removal::removal_key(n, Role::Compute)?;
    let Some(v) = kv.get(&key).await? else {
        return Ok(Ok(None));
    };
    Ok(match torngat_members::removal::decode_removal(&v.value) {
        Ok(r) if r.is_over() => Ok(Some(v.revision)),
        Ok(_) => Err(COMPUTE_REMOVAL),
        Err(_) => Err(COMPUTE_REMOVAL_UNREAD),
    })
}

/// What is still on node `n`, by kind: a node is removed only once it has nothing. On it by its id
/// (#181): an object that only shares the name (on no node) does not keep the node, and its own
/// status tells the operator to delete it. Without a record (its id unknown), no object is on it;
/// its membership and its removal of `compute` still count.
pub async fn on_node(kv: &impl Kv, n: &Name) -> Result<Vec<&'static str>, OpError> {
    let mut found = Vec::new();
    let uid: Option<Uuid> = kv
        .get(&Key::new("platform", ["nodes", n.as_str()])?)
        .await?
        .and_then(|v| serde_json::from_slice::<Node>(&v.value).ok())
        .map(|node| node.metadata.uid);
    let on = |node: Option<&Name>, node_uid: Option<Uuid>| {
        uid.is_some() && node_uid == uid && node == Some(n)
    };
    let pools = Prefix::new("platform", ["storagepools"])?;
    if any(kv, &pools, |p: &StoragePool| {
        uid.is_some_and(|u| reach(p).is_on(n, u))
    })
    .await?
    {
        found.push(STORAGE_POOLS);
    }
    let instances = Prefix::new("compute", ["orgs"])?;
    if any(kv, &instances, |i: &Instance| {
        on(i.status.node.as_ref(), i.status.node_uid)
    })
    .await?
    {
        found.push(INSTANCES);
    }
    let networks = Prefix::new("platform", ["hostnetworks"])?;
    if any(kv, &networks, |h: &HostNetwork| {
        on(Some(&h.spec.node), h.status.node_uid)
    })
    .await?
    {
        found.push(HOST_NETWORKS);
    }
    // Ready ones are in its pools; failed ones hold nothing.
    let images = Prefix::new("images", [])?;
    if any(kv, &images, |i: &Image| {
        on(i.status.node.as_ref(), i.status.node_uid)
            && matches!(i.status.phase, ImagePhase::Pending | ImagePhase::Importing)
    })
    .await?
    {
        found.push(IMAGES);
    }
    // A member of the store's Raft group leaves it first (its record removed, kept for good), and
    // the removal of its role is over (its records cleared: the node reported it, role removal).
    let members = torngat_members::read_view(kv).await?;
    let unreadable: Vec<_> = members.unreadable().collect();
    if !unreadable.is_empty() {
        tracing::error!(ids = ?unreadable,
            "member records cannot be read: no node's membership can be told");
    }
    match members.current(n)?.map(|(_, _, r)| r.kind) {
        Some(MemberKind::NonVoting) => found.push(STANDBY_MEMBER),
        Some(MemberKind::Controller) => found.push(CONTROLLER_MEMBER),
        None => {}
    }
    match members.uncleared(n) {
        Ok(waiting) if waiting.is_empty() => {}
        Ok(_) => found.push(MEMBER_REMOVAL),
        Err(_) => found.push(MEMBER_REMOVAL_UNREAD),
    }
    // A removal of `compute` that is not over (D5): its instances and its node's report are
    // waited for, or its force; a record that cannot be read is not decided from.
    found.extend(compute_removal(kv, n).await?.err());
    Ok(found)
}
