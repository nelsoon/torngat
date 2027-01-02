//! Interfaces of instances: a MAC and an address each.
//!
//! The address comes from the network: a private network's own range (its first address is its
//! router's), recorded in that network's status with compare-and-swap; or a provider network's
//! pool, recorded in that network's allocation record ([`torngat_seam::allocations`], #144 S2-4n),
//! never in the provider network's object. An address on a provider network is given by one
//! transaction conditioned on the record as read and on the provider network as this pass read it:
//! no address is given twice, no owner gets two on one network, and none is given on a provider
//! network that changed or is being deleted since. A record that cannot be read gives and frees
//! nothing. An address is kept as long as its instance lists the network. What holds addresses
//! (networks, provider networks, their records) is read before what owns them: an address is
//! released only if its owner is not in a list read after it. An instance being deleted is in
//! that list until its node reported it stopped (`crate::deletes`): its address is not given to
//! another before.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use torngat_api::compute::Instance;
use torngat_api::network::{
    HostNetwork, InterfaceStatus, Network, NetworkSpec, NetworkStatus, NodeEgress, NodeNetworks,
    ProviderNetwork, egress_network, mac_of,
};
use torngat_api::node::Node;
use torngat_api::{Name, Object, Scope};
use torngat_seam::allocations::{Allocations, Unreadable, as_read};
use torngat_seam::record::Record;
use torngat_store::{
    Condition, Key, KeyError, Kv, MAX_CONDITIONS, Operation, Precondition, StoreError, Transaction,
    Versioned,
};
use uuid::Uuid;

use crate::disks::{changed, tell};
use crate::one_uid::Unused;
use crate::scheduler::{ScheduleError, list_all};
use crate::storage::{CAS_RETRIES, PlaceError, all, modify, unreadable};
use crate::{Sched, keys};

/// A private network's range: its addresses are kept in its status.
struct Range {
    key: Key,
    uid: Uuid,
    first: Ipv4Addr,
    last: Ipv4Addr,
}

/// A provider network's pool, as the pass read the network: its addresses are kept in its record.
struct Pool {
    name: Name,
    /// The provider network's key and the revision the pass read it at: an address is given only
    /// while it is still there.
    network: (Key, u64),
    uid: Uuid,
    first: Ipv4Addr,
    last: Ipv4Addr,
}

/// Where an interface gets its address.
enum Source {
    Private(Range),
    Provider(Pool),
}

impl Source {
    /// Where its addresses are kept.
    fn key(&self) -> Result<Key, KeyError> {
        match self {
            Source::Private(r) => Ok(r.key.clone()),
            Source::Provider(p) => keys::provider_allocations(&p.name),
        }
    }
}

/// The pool of the provider network `p`, read at `revision`. Writes nothing: the scheduling code
/// reads provider networks and writes none (#144 S2-4n).
fn pool_of(p: &ProviderNetwork, revision: u64) -> Result<Pool, KeyError> {
    Ok(Pool {
        name: p.metadata.name.clone(),
        network: (keys::provider_network(&p.metadata.name)?, revision),
        uid: p.metadata.uid,
        first: p.spec.pool.first,
        last: p.spec.pool.last,
    })
}

/// The lowest address of `first..=last` that `taken` does not hold.
fn lowest_free(
    first: Ipv4Addr,
    last: Ipv4Addr,
    taken: &BTreeMap<Ipv4Addr, Uuid>,
) -> Option<Ipv4Addr> {
    (u32::from(first)..=u32::from(last))
        .map(Ipv4Addr::from)
        .find(|ip| !taken.contains_key(ip))
}

/// The lowest free address of `range` for `owner` (its own if it has one), recorded in the
/// network's status if it is still the network `range.uid`.
async fn allocate_private(
    kv: &impl Kv,
    range: &Range,
    owner: Uuid,
) -> Result<Option<Ipv4Addr>, PlaceError> {
    let mut got = None;
    modify(
        kv,
        &range.key,
        |o: &mut Object<serde_json::Value, NetworkStatus>| {
            // Again on every try: a try that lost its write recorded nothing.
            got = None;
            if o.metadata.uid != range.uid || o.metadata.delete_time.is_some() {
                return false;
            }
            let a = &mut o.status.allocations;
            if let Some((ip, _)) = a.iter().find(|(_, u)| **u == owner) {
                got = Some(*ip);
                return false;
            }
            let Some(ip) = lowest_free(range.first, range.last, a) else {
                return false;
            };
            a.insert(ip, owner);
            got = Some(ip);
            o.metadata.etag = None;
            true
        },
    )
    .await?;
    Ok(got)
}

/// What a provider network gave an owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Given {
    Address(Ipv4Addr),
    /// Every address of its pool is taken.
    Full,
    /// The provider network changed since the pass read it (or was deleted): nothing in this
    /// pass; the next one reads it again.
    Changed,
    /// Its record is of another version or does not decode: nothing is given.
    Unreadable,
}

/// Gives `owner` the lowest free address of `pool` (its own if it has one) in the provider
/// network's record, read again here (an address read earlier may have been freed since): one
/// transaction, on the conditions that the provider network is still at the revision the pass
/// read and that the record is as read here (or still absent). A record of another network's uid
/// is of a network deleted since: it is replaced by an empty one in that same transaction. When
/// only the record changed meanwhile, it is read again, at most [`CAS_RETRIES`] times.
async fn allocate_provider(kv: &impl Kv, pool: &Pool, owner: Uuid) -> Result<Given, PlaceError> {
    let key = keys::provider_allocations(&pool.name)?;
    for _ in 0..CAS_RETRIES {
        let read = kv.get(&key).await?;
        let mut record = match read.as_ref().map(|v| Allocations::decode(&v.value)) {
            None => Allocations::empty(pool.uid),
            Some(Ok(r)) if r.of_network(pool.uid).is_some() => r,
            Some(Ok(_)) => {
                tracing::warn!(network = %pool.name,
                    "the address record of a provider network deleted since is replaced by an empty one");
                Allocations::empty(pool.uid)
            }
            // Logged when the pass read it.
            Some(Err(Unreadable)) => return Ok(Given::Unreadable),
        };
        if let Some(ip) = record.of(owner) {
            return Ok(Given::Address(ip));
        }
        let Some(ip) = lowest_free(pool.first, pool.last, &record.allocations) else {
            return Ok(Given::Full);
        };
        record.allocations.insert(ip, owner);
        let (network, revision) = &pool.network;
        let txn = Transaction::new(
            vec![
                Condition::Revision {
                    key: network.clone(),
                    revision: *revision,
                },
                as_read(&key, read.as_ref()),
            ],
            vec![Operation::Put {
                key: key.clone(),
                value: record.encode()?,
            }],
        );
        match kv.transact(txn).await {
            Ok(_) => return Ok(Given::Address(ip)),
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().any(|f| f.position == 0) =>
            {
                return Ok(Given::Changed);
            }
            // Only the record changed: read again.
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(PlaceError::Conflict)
}

/// Removes `ip` from the network at `key` if it is still `owner`'s.
async fn release_private(
    kv: &impl Kv,
    key: &Key,
    ip: Ipv4Addr,
    owner: Uuid,
) -> Result<usize, ScheduleError> {
    changed(
        modify(
            kv,
            key,
            |o: &mut Object<serde_json::Value, NetworkStatus>| {
                if o.status.allocations.get(&ip) != Some(&owner) {
                    return false;
                }
                o.status.allocations.remove(&ip);
                o.metadata.etag = None;
                true
            },
        )
        .await,
    )
}

/// An address to free: the address, its owner, and the owner's key and the revision the pass
/// read it at (or wrote it at) when the pass listed it, `None` when the owner is in no list.
type Gone = (Ipv4Addr, Uuid, Option<(Key, u64)>);

/// Removes from the record of the provider network `network` (of the uid `uid`, as the pass read
/// it: a record of another uid is of a network made since, and nothing is freed from it) each
/// address of `gone` that its owner there still holds, in one transaction conditioned on the
/// record as read and on each owner as the pass had it (not on the provider network: one being
/// deleted must still be emptied). An owner whose condition failed changed since (it may list the network again): it
/// keeps its address, and the others are tried again. At most [`MAX_CONDITIONS`] - 1 owners with
/// a condition are freed in one transaction; the rest at the next pass. The last address freed
/// leaves an empty record, not a deleted key. A record gone or that cannot be read frees nothing.
/// Returns how many objects it changed (0 or 1).
async fn release_provider(
    kv: &impl Kv,
    network: &Name,
    uid: Uuid,
    mut gone: Vec<Gone>,
) -> Result<usize, PlaceError> {
    let key = keys::provider_allocations(network)?;
    for _ in 0..CAS_RETRIES {
        let Some(v) = kv.get(&key).await? else {
            return Ok(0);
        };
        let Ok(mut record) = Allocations::decode(&v.value) else {
            return Ok(0);
        };
        if record.of_network(uid).is_none() {
            return Ok(0);
        }
        let mut conditions = vec![as_read(&key, Some(&v))];
        // The owner of each condition after the record's.
        let mut owners: Vec<Uuid> = Vec::new();
        let before = record.allocations.len();
        for (ip, owner, listed) in &gone {
            if record.allocations.get(ip) != Some(owner) {
                continue;
            }
            if let Some((k, revision)) = listed
                && !owners.contains(owner)
            {
                if conditions.len() == MAX_CONDITIONS {
                    continue;
                }
                conditions.push(Condition::Revision {
                    key: k.clone(),
                    revision: *revision,
                });
                owners.push(*owner);
            }
            record.allocations.remove(ip);
        }
        if record.allocations.len() == before {
            return Ok(0);
        }
        let txn = Transaction::new(
            conditions,
            vec![Operation::Put {
                key: key.clone(),
                value: record.encode()?,
            }],
        );
        match kv.transact(txn).await {
            Ok(_) => return Ok(1),
            Err(StoreError::ConditionFailed { failed }) => {
                let changed: Vec<Uuid> = failed
                    .iter()
                    .filter_map(|f| owners.get(f.position.checked_sub(1)?))
                    .copied()
                    .collect();
                gone.retain(|(_, u, _)| !changed.contains(u));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(PlaceError::Conflict)
}

/// Writes `out` as the interfaces of `inst` if its uid and the interfaces it lists are still as
/// the pass read them. Returns the revision it wrote at, `None` if it wrote nothing.
async fn write_interfaces(
    kv: &impl Kv,
    inst: &Instance,
    out: &[InterfaceStatus],
) -> Result<Option<u64>, PlaceError> {
    let key = keys::instance(&inst.metadata.scope, &inst.metadata.name)?;
    for _ in 0..CAS_RETRIES {
        let Some(v) = kv.get(&key).await? else {
            return Ok(None);
        };
        let mut i = Instance::decode(&key, &v.value)?;
        if i.metadata.uid != inst.metadata.uid || i.spec.interfaces != inst.spec.interfaces {
            return Ok(None);
        }
        i.status.interfaces = out.to_vec();
        i.metadata.etag = None;
        match kv
            .put(
                key.clone(),
                serde_json::to_vec(&i)?,
                Precondition::Revision(v.revision),
            )
            .await
        {
            Ok(revision) => return Ok(Some(revision)),
            Err(StoreError::PreconditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(PlaceError::Conflict)
}

/// What one pass reads, in this order: what holds addresses before what owns them.
struct Read {
    networks: Vec<(Network, Versioned)>,
    providers: Vec<(ProviderNetwork, Versioned)>,
    /// The provider networks' allocation records, by key.
    records: BTreeMap<Key, Result<Allocations, Unreadable>>,
    instances: Vec<(Instance, Versioned)>,
    nodes: Vec<(Node, Versioned)>,
}

/// Reads what a pass needs. Writes nothing: of provider networks it only reads.
async fn read(kv: &impl Kv) -> Result<Read, ScheduleError> {
    let networks = all::<Network>(kv, &keys::all_networks()?)
        .await?
        .ok_or_else(unreadable)?;
    let providers = all::<ProviderNetwork>(kv, &keys::provider_networks()?)
        .await?
        .ok_or_else(unreadable)?;
    let mut records = BTreeMap::new();
    for (k, v) in list_all(kv, &keys::all_provider_allocations()?).await? {
        let r = Allocations::decode(&v.value);
        if r.is_err() {
            tracing::error!(
                key = k.as_str(),
                "an address record of another version or that does not decode: no address is given or freed on its network"
            );
        }
        records.insert(k, r);
    }
    let instances = all::<Instance>(kv, &keys::all_instances()?)
        .await?
        .ok_or_else(unreadable)?;
    // After the networks too: a node made since has no address in them.
    let nodes = all::<Node>(kv, &keys::nodes()?)
        .await?
        .ok_or_else(unreadable)?;
    Ok(Read {
        networks,
        providers,
        records,
        instances,
        nodes,
    })
}

/// One pass. Returns how many objects it changed.
pub async fn interfaces_once(s: &Sched) -> Result<usize, ScheduleError> {
    let kv = &s.seam;
    let Read {
        networks,
        providers,
        records,
        instances,
        nodes,
    } = read(kv).await?;
    let nets: BTreeMap<(&Scope, &Name), &Network> = networks
        .iter()
        .map(|(n, _)| ((&n.metadata.scope, &n.metadata.name), n))
        .collect();
    let pnets: BTreeMap<&Name, (&ProviderNetwork, u64)> = providers
        .iter()
        .map(|(p, v)| (&p.metadata.name, (p, v.revision)))
        .collect();

    // Where each instance's interfaces have their addresses (by the key they are kept under), to
    // keep them: all of them, even if one of its interfaces cannot have one now.
    let mut wanted: BTreeSet<(Key, Uuid)> = BTreeSet::new();
    // Instances that name a network this pass did not read (made after it): which provider
    // network it is on is not known, so none of their provider addresses is freed in this pass.
    // Nor of a uid that two instances say (#571): it is not known which one has them.
    let unused = Unused::of::<Instance>(instances.iter().map(|(i, _)| &i.metadata));
    let mut unknown: BTreeSet<Uuid> = unused.uids().clone();
    for (inst, _) in &instances {
        for iref in &inst.spec.interfaces {
            let key = match nets
                .get(&(&inst.metadata.scope, &iref.network))
                .map(|n| &n.spec)
            {
                Some(NetworkSpec::Private { .. }) => {
                    keys::network(&inst.metadata.scope, &iref.network)
                }
                Some(NetworkSpec::Provider { network }) => keys::provider_allocations(network),
                None => {
                    unknown.insert(inst.metadata.uid);
                    continue;
                }
            };
            wanted.insert((key?, inst.metadata.uid));
        }
    }
    let mut count = 0;
    // The provider networks that changed since this pass read them: nothing more is given on them
    // in this pass (the next one reads them again).
    let mut stale: BTreeSet<Name> = BTreeSet::new();
    // The revisions at which this pass wrote instances.
    let mut written: BTreeMap<Uuid, u64> = BTreeMap::new();
    // One being deleted keeps the addresses it has (in `wanted`, above) and gets no more.
    for (inst, _) in instances
        .iter()
        .filter(|(i, _)| i.metadata.delete_time.is_none() && !unused.has(&i.metadata))
    {
        // `Err(None)`: nothing for it in this pass; `Err(Some(problem))`: it is told.
        let r: Result<Vec<InterfaceStatus>, Option<String>> = async {
            let scope = &inst.metadata.scope;
            let uid = inst.metadata.uid;
            let mut out = Vec::new();
            // Two networks of the project on one provider network would be one address for two
            // interfaces.
            let mut sources = BTreeSet::new();
            for (i, iref) in inst.spec.interfaces.iter().enumerate() {
                let n = &iref.network;
                let Some(net) = nets
                    .get(&(scope, n))
                    .filter(|x| x.metadata.delete_time.is_none())
                else {
                    return Err(Some(format!("there is no network {n}")));
                };
                let src = match &net.spec {
                    NetworkSpec::Private { cidr } => {
                        let (lo, hi) = cidr.hosts();
                        // The first address is the network's router.
                        Source::Private(Range {
                            key: keys::network(scope, n).map_err(|e| Some(e.to_string()))?,
                            uid: net.metadata.uid,
                            first: Ipv4Addr::from(u32::from(lo) + 1),
                            last: hi,
                        })
                    }
                    NetworkSpec::Provider { network } => {
                        let Some((p, revision)) = pnets
                            .get(network)
                            .filter(|(p, _)| p.spec.tenants && p.metadata.delete_time.is_none())
                        else {
                            return Err(Some(format!("network {n} cannot be used now")));
                        };
                        Source::Provider(pool_of(p, *revision).map_err(|e| Some(e.to_string()))?)
                    }
                };
                if !sources.insert(src.key().map_err(|e| Some(e.to_string()))?) {
                    return Err(Some(format!(
                        "network {n} is on the same provider network as another interface's"
                    )));
                }
                // Always through the store: an address read earlier may have been released
                // since by another controller's pass.
                let ip = match &src {
                    Source::Private(range) => allocate_private(kv, range, uid).await,
                    Source::Provider(pool) if stale.contains(&pool.name) => return Err(None),
                    Source::Provider(pool) => match allocate_provider(kv, pool, uid).await {
                        Ok(Given::Address(ip)) => Ok(Some(ip)),
                        Ok(Given::Full) => Ok(None),
                        Ok(Given::Changed) => {
                            stale.insert(pool.name.clone());
                            return Err(None);
                        }
                        Ok(Given::Unreadable) => {
                            return Err(Some(format!(
                                "the addresses of network {n} cannot be read"
                            )));
                        }
                        Err(e) => Err(e),
                    },
                }
                .map_err(|e| Some(e.to_string()))?;
                if ip.is_none() {
                    return Err(Some(format!("network {n} has no free address")));
                }
                out.push(InterfaceStatus {
                    network: n.clone(),
                    network_uid: net.metadata.uid,
                    mac: mac_of(uid, i),
                    ip,
                });
            }
            Ok(out)
        }
        .await;
        match r {
            Ok(out) if out != inst.status.interfaces => {
                count += match write_interfaces(kv, inst, &out).await {
                    Ok(Some(revision)) => {
                        written.insert(inst.metadata.uid, revision);
                        1
                    }
                    Ok(None) => 0,
                    e => changed(e)?,
                };
            }
            Ok(_) | Err(None) => {}
            Err(Some(problem)) => count += tell(s, inst, &problem).await?,
        }
    }

    // Each node with an instance on a private network gets an address on the egress provider
    // network, for its NAT.
    let egress =
        egress_network(providers.iter().map(|(p, _)| p)).and_then(|e| pnets.get(&e.metadata.name));
    let mut node_wanted: BTreeSet<(Key, Uuid)> = BTreeSet::new();
    if let Some((e, revision)) = egress {
        let key = keys::provider_allocations(&e.metadata.name)?;
        let pool = pool_of(e, *revision)?;
        for (node, _) in &nodes {
            // On the node by its id (#181).
            let on = (&node.metadata.name, node.metadata.uid);
            let private = instances.iter().any(|(i, _)| {
                crate::node_refs::is_on(i.status.node.as_ref(), i.status.node_uid, on)
                    && i.spec.interfaces.iter().any(|f| {
                        matches!(
                            nets.get(&(&i.metadata.scope, &f.network)).map(|n| &n.spec),
                            Some(NetworkSpec::Private { .. })
                        )
                    })
            });
            if !private {
                continue;
            }
            node_wanted.insert((key.clone(), node.metadata.uid));
            if stale.contains(&e.metadata.name) {
                continue;
            }
            match allocate_provider(kv, &pool, node.metadata.uid).await {
                // Unreadable: logged when read.
                Ok(Given::Address(_) | Given::Unreadable) => {}
                Ok(Given::Changed) => {
                    stale.insert(e.metadata.name.clone());
                }
                Ok(Given::Full) => {
                    tracing::warn!(node = %node.metadata.name, network = %e.metadata.name,
                    "no free address for the node's NAT")
                }
                Err(e) => tracing::warn!(node = %node.metadata.name, error = %e,
                    "cannot give the node its NAT address"),
            }
        }
    }

    // Addresses no instance or node wants any more. Kept: a listed instance's address on a
    // network it lists, a listed node's NAT address while it needs one. An owner in neither list
    // is gone: the lists were read after the networks and the records, so one made since has no
    // address in them.
    let lists: BTreeSet<Uuid> = instances.iter().map(|(i, _)| i.metadata.uid).collect();
    let node_uids: BTreeSet<Uuid> = nodes.iter().map(|(n, _)| n.metadata.uid).collect();
    let unwanted = |key: &Key, u: &Uuid| {
        if lists.contains(u) {
            !wanted.contains(&(key.clone(), *u))
        } else if node_uids.contains(u) {
            !node_wanted.contains(&(key.clone(), *u))
        } else {
            true
        }
    };
    for (n, _) in &networks {
        let key = keys::network(&n.metadata.scope, &n.metadata.name)?;
        for (ip, u) in &n.status.allocations {
            if unwanted(&key, u) {
                count += release_private(kv, &key, *ip, *u).await?;
            }
        }
    }
    // A provider network's address is freed on the condition that its owner, when listed, is
    // still as this pass had it (read, or written by this pass).
    let mut listed: BTreeMap<Uuid, (Key, u64)> = BTreeMap::new();
    for (i, v) in &instances {
        let revision = written.get(&i.metadata.uid).copied().unwrap_or(v.revision);
        let key = keys::instance(&i.metadata.scope, &i.metadata.name)?;
        listed.insert(i.metadata.uid, (key, revision));
    }
    // Of a record of another uid (a network deleted since) nothing is freed: nothing reads it,
    // and the next address given on the network replaces it.
    for (p, _) in &providers {
        let key = keys::provider_allocations(&p.metadata.name)?;
        let Some(record) = records
            .get(&key)
            .and_then(|r| r.as_ref().ok())
            .and_then(|r| r.of_network(p.metadata.uid))
        else {
            continue;
        };
        let gone: Vec<Gone> = record
            .allocations
            .iter()
            .filter(|(_, u)| !unknown.contains(*u) && unwanted(&key, u))
            .map(|(ip, u)| (*ip, *u, listed.get(u).cloned()))
            .collect();
        if !gone.is_empty() {
            count += match release_provider(kv, &p.metadata.name, p.metadata.uid, gone).await {
                Ok(n) => n,
                e => changed(e)?,
            };
        }
    }
    Ok(count)
}

/// What `node` is told of networks (JSON of [`NodeNetworks`]): deleted ones too, so it can take
/// them apart. By a full read: what the node index ([`crate::node_index`]) must always equal (its
/// tests' oracle).
#[cfg(test)]
pub(crate) async fn assigned_networks(kv: &impl Kv, node: &Name) -> Result<Vec<u8>, ScheduleError> {
    let instances = all::<Instance>(kv, &keys::all_instances()?)
        .await?
        .ok_or_else(unreadable)?;
    // As the index: a node record that does not decode could be any node's, and holds every
    // node's networks back.
    all::<Node>(kv, &keys::nodes()?)
        .await?
        .ok_or_else(unreadable)?;
    // On the node by its id (#181).
    let me = crate::node_refs::node_uid(kv, node).await?;
    let on = |n: Option<&Name>, u: Option<Uuid>| {
        me.is_some_and(|me| crate::node_refs::is_on(n, u, (node, me)))
    };
    let named: BTreeSet<(&Scope, &Name)> = instances
        .iter()
        .filter(|(i, _)| on(i.status.node.as_ref(), i.status.node_uid))
        .flat_map(|(i, _)| {
            i.spec
                .interfaces
                .iter()
                .map(|f| (&i.metadata.scope, &f.network))
        })
        .collect();
    let networks: Vec<Network> = all::<Network>(kv, &keys::all_networks()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| named.contains(&(&n.metadata.scope, &n.metadata.name)))
        .collect();
    let providers_named: BTreeSet<&Name> = networks
        .iter()
        .filter_map(|n| match &n.spec {
            NetworkSpec::Provider { network } => Some(network),
            NetworkSpec::Private { .. } => None,
        })
        .collect();
    let provider_networks: Vec<ProviderNetwork> =
        all::<ProviderNetwork>(kv, &keys::provider_networks()?)
            .await?
            .ok_or_else(unreadable)?
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| p.spec.egress || providers_named.contains(&p.metadata.name))
            .collect();
    // As the index: a record that does not decode holds every node's networks back.
    let mut records = BTreeMap::new();
    for (k, v) in list_all(kv, &keys::all_provider_allocations()?).await? {
        records.insert(k, Allocations::decode(&v.value).map_err(|_| unreadable())?);
    }
    let host_networks = all::<HostNetwork>(kv, &keys::host_networks()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .map(|(h, _)| h)
        .filter(|h| on(Some(&h.spec.node), h.status.node_uid))
        .collect();
    let record = |n: &Name| {
        keys::provider_allocations(n)
            .ok()
            .and_then(|k| records.get(&k))
    };
    Ok(node_networks(
        networks,
        provider_networks,
        host_networks,
        me,
        record,
    )?)
}

/// What a node is told of networks (JSON of [`NodeNetworks`]): its host networks, the networks
/// its instances are on, the provider networks they name and the egress ones, without their
/// statuses, and its own NAT address (`me` is its uid): its entry in the egress network's
/// allocation record (`record` gives a provider network's by its name) if that record is of that
/// network, and nothing else of a record. None with its labels: all of it is one object, of at
/// most [`torngat_proto::sync::MAX_OBJECT_BYTES`].
pub(crate) fn node_networks<'a>(
    networks: Vec<Network>,
    provider_networks: Vec<ProviderNetwork>,
    host_networks: Vec<HostNetwork>,
    me: Option<Uuid>,
    record: impl FnOnce(&Name) -> Option<&'a Allocations>,
) -> Result<Vec<u8>, serde_json::Error> {
    let egress = egress_network(&provider_networks).and_then(|e| {
        let r = record(&e.metadata.name)?.of_network(e.metadata.uid)?;
        Some(NodeEgress {
            network: e.metadata.name.clone(),
            ip: r.of(me?)?,
        })
    });
    // Specs only: allocations name other instances (and other tenants' on provider networks).
    let mut out = NodeNetworks {
        host_networks,
        egress,
        provider_networks,
        networks,
    };
    out.networks.iter_mut().for_each(strip);
    out.provider_networks.iter_mut().for_each(strip);
    (out.host_networks.iter_mut()).for_each(|h| h.metadata.labels.clear());
    serde_json::to_vec(&out)
}

/// What nodes do not get of a network or provider network: its status (a private network's
/// allocations name other instances; a provider network's object holds none since #144 S2-4n, but
/// one stored before may), labels, etag and update time.
pub(crate) fn strip<S>(o: &mut Object<S, NetworkStatus>) {
    o.status = NetworkStatus::default();
    o.metadata.labels.clear();
    o.metadata.etag = None;
    o.metadata.update_time = None;
}

/// The provider networks' allocation records (#144 S2-4n). The tests before
/// `no_address_is_given_twice_by_two_passes_at_once` name only what the code had before the
/// records, so that they ran (and failed) on it.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use serde_json::{Value, json};
    use torngat_api::meta::{MAX_LABEL_VALUE_LEN, MAX_LABELS};

    use super::*;
    use crate::Controller;
    use crate::lose_answer::LoseAnswer;
    use crate::node_index::tests::{instance, instance_uid, n, node_record, node_uid, store};
    use torngat_store::Store;

    fn project() -> Scope {
        Scope::Project {
            org: n("acme"),
            project: n("web"),
        }
    }

    fn controller(store: &Store) -> Controller {
        Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        )
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn uid_of(instance: &str) -> Uuid {
        instance_uid(instance).parse().unwrap()
    }

    /// The record of the provider network `public`, by its literal key.
    fn record_key() -> Key {
        Key::new("network", ["allocations", "provider", "public"]).unwrap()
    }

    fn public_key() -> Key {
        keys::provider_network(&n("public")).unwrap()
    }

    async fn put(store: &Store, key: Key, v: &Value) -> u64 {
        store
            .put(key, serde_json::to_vec(v).unwrap(), Precondition::None)
            .await
            .unwrap()
    }

    /// The provider network `public` of `uid`, open to projects, with the pool `.10..=last`, and
    /// the project's network `wan` on it. Returns the provider network's revision.
    async fn public(store: &Store, uid: Uuid, last: u8) -> u64 {
        put(
            store,
            keys::network(&project(), &n("wan")).unwrap(),
            &json!({"metadata": {"name": "wan", "scope": project(), "uid": Uuid::now_v7(), "generation": 1},
                    "spec": {"provider": {"network": "public"}}, "status": {}}),
        )
        .await;
        put(
            store,
            public_key(),
            &json!({"metadata": {"name": "public", "scope": Scope::Platform, "uid": uid, "generation": 1},
                    "spec": {"physnet": "physnet1", "tenants": true,
                             "pool": {"scope": "external", "cidr": "203.0.113.0/24",
                                      "gateway": "203.0.113.1", "first": "203.0.113.10",
                                      "last": format!("203.0.113.{last}")}},
                    "status": {}}),
        )
        .await
    }

    /// An instance `name` on `wan`, on no node.
    async fn on_wan(store: &Store, name: &str) {
        store
            .put(
                keys::instance(&project(), &n(name)).unwrap(),
                instance(name, None, &["wan"]),
                Precondition::None,
            )
            .await
            .unwrap();
    }

    async fn instance_of(store: &Store, name: &str) -> Instance {
        let v = store
            .get(&keys::instance(&project(), &n(name)).unwrap())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_slice(&v.value).unwrap()
    }

    fn address(i: &Instance) -> Option<Ipv4Addr> {
        i.status.interfaces.first().and_then(|f| f.ip)
    }

    /// The record of `public` as JSON, and its revision.
    async fn record(store: &Store) -> Option<(Value, u64)> {
        let v = store.get(&record_key()).await.unwrap()?;
        Some((serde_json::from_slice(&v.value).unwrap(), v.revision))
    }

    /// #571: an instance with the uid of another (here a customer's of the platform's own organization)
    /// is given no address, takes none of the other's and has none of its taken back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_with_another_s_uid_gets_no_address_and_frees_none() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        public(&store, Uuid::now_v7(), 20).await;
        on_wan(&store, "vm").await;
        let system = Scope::Project {
            org: n("system"),
            project: n("tools"),
        };
        // The other: the same uid, on no network of its project that there is.
        let mut real = json!(instance_of(&store, "vm").await);
        real["metadata"]["scope"] = json!(system);
        real["spec"]["interfaces"] = json!([]);
        let at = keys::instance(&system, &n("vm")).unwrap();
        put(&store, at.clone(), &real).await;
        interfaces_once(ctl.sched()).await.unwrap();
        assert_eq!(address(&instance_of(&store, "vm").await), None);
        assert!(
            record(&store)
                .await
                .is_none_or(|(r, _)| r["allocations"] == json!({}))
        );
        // The control: alone, it gets one; and keeps it once the other is there again.
        store.delete(at.clone(), Precondition::None).await.unwrap();
        interfaces_once(ctl.sched()).await.unwrap();
        let given = record(&store).await.unwrap();
        assert_eq!(
            given.0["allocations"],
            json!({"203.0.113.10": uid_of("vm")})
        );
        put(&store, at, &real).await;
        let vm = keys::instance(&project(), &n("vm")).unwrap();
        put(&store, vm, &{
            let mut v = json!(instance_of(&store, "vm").await);
            v["spec"]["interfaces"] = json!([]);
            v
        })
        .await;
        interfaces_once(ctl.sched()).await.unwrap();
        assert_eq!(record(&store).await.unwrap(), given);
        store.shutdown().await.unwrap();
    }

    /// What a node is sent of networks is one object for all of them, so its size is what all their
    /// projects put in it: no label is in it, and with the longest names and the most labels on
    /// each, 1500 networks fit the bound of one object.
    #[test]
    fn a_node_is_sent_no_labels_and_many_networks_fit() {
        const NETWORKS: usize = 1500;
        let long = |i: usize| n(&format!("n{i:04}{}", "x".repeat(58)));
        let scope = Scope::Project {
            org: long(0),
            project: long(1),
        };
        // A quote takes two bytes in JSON.
        let value = "\"".repeat(MAX_LABEL_VALUE_LEN);
        let labels: BTreeMap<String, String> = (0..MAX_LABELS)
            .map(|i| (format!("{i:02}{}", "k".repeat(61)), value.clone()))
            .collect();
        torngat_api::meta::validate_labels(&labels).unwrap();
        let time = "2027-01-01T00:00:00.123456789Z";
        let meta = |name: &Name, scope: &Scope| {
            json!({"name": name, "scope": scope, "uid": Uuid::now_v7(), "cell": "c0",
                   "labels": labels, "generation": u32::MAX, "create_time": time,
                   "update_time": time, "etag": "e"})
        };
        let platform = Scope::Platform;
        let networks: Vec<Network> = (0..NETWORKS)
            .map(|i| {
                let spec = json!({"provider": {"network": long(2)}});
                let o = json!({"metadata": meta(&long(i), &scope), "spec": spec});
                serde_json::from_value(o).unwrap()
            })
            .collect();
        let provider: ProviderNetwork = serde_json::from_value(json!({
            "metadata": meta(&long(2), &platform),
            "spec": {"physnet": "p", "pool": {"scope": "external", "cidr": "203.0.113.0/24",
                "gateway": "203.0.113.1", "first": "203.0.113.10", "last": "203.0.113.20"}},
        }))
        .unwrap();
        let host: HostNetwork = serde_json::from_value(json!({
            "metadata": meta(&long(3), &platform),
            "spec": {"node": "n1", "uplink": "eno2", "roles": ["provider"], "physnet": "p"},
        }))
        .unwrap();
        let sent = node_networks(networks, vec![provider], vec![host], None, |_| None).unwrap();
        let most = torngat_proto::sync::MAX_OBJECT_BYTES;
        assert!(sent.len() <= most, "{} bytes, at most {most}", sent.len());
        let got: NodeNetworks = serde_json::from_slice(&sent).unwrap();
        assert_eq!(got.networks.len(), NETWORKS);
        let metas = (got.networks.iter().map(|o| &o.metadata))
            .chain(got.provider_networks.iter().map(|o| &o.metadata))
            .chain(got.host_networks.iter().map(|o| &o.metadata));
        for m in metas {
            assert!(m.labels.is_empty(), "{} has labels", m.name);
        }
    }

    /// F: an address on a provider network is given in its record; the provider network's object
    /// is not written (its revision is the same before and after).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_provider_network_s_object_is_not_written_by_an_allocation() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        let before = public(&store, net, 11).await;
        on_wan(&store, "a").await;
        interfaces_once(ctl.sched()).await.unwrap();
        let a = instance_of(&store, "a").await;
        assert_eq!(address(&a), Some(ip("203.0.113.10")));
        let after = store.get(&public_key()).await.unwrap().unwrap().revision;
        assert_eq!(after, before, "the provider network's object was written");
        let (r, _) = record(&store).await.expect("the record holds it");
        assert_eq!(
            r,
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": uid_of("a")}})
        );
    }

    /// F: a record of another version is unreadable, not empty: nothing is given on its network
    /// (the instance is told) and nothing is freed from it (an owner long gone keeps its entry).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_allocation_record_of_another_version_gives_and_frees_nothing() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        let later =
            json!({"v": 2, "network_uid": net, "allocations": {"203.0.113.11": Uuid::now_v7()}});
        let rev = put(&store, record_key(), &later).await;
        on_wan(&store, "a").await;
        interfaces_once(ctl.sched()).await.unwrap();
        let a = instance_of(&store, "a").await;
        assert_eq!(address(&a), None);
        assert_eq!(
            a.status.message.as_deref(),
            Some("the addresses of network wan cannot be read")
        );
        assert_eq!(record(&store).await, Some((later, rev)));
    }

    /// F: the provider network written between the pass's read of it and its transaction: nothing
    /// is given in that pass (and the instance is told nothing); the next pass gives it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_allocation_is_refused_once_the_provider_network_changed() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        on_wan(&store, "a").await;
        // The pass reads the record just before its transaction: the administrator writes the
        // provider network there.
        let (reached, go) = store.pause_next_get(record_key());
        let admin = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .expect("the pass reads the record")
                .unwrap();
            public(&store, net, 11).await;
            go.send(()).unwrap();
        };
        let (pass, ()) = tokio::join!(interfaces_once(ctl.sched()), admin);
        pass.unwrap();
        let a = instance_of(&store, "a").await;
        assert_eq!(address(&a), None);
        assert_eq!(a.status.message, None);
        assert_eq!(record(&store).await, None);
        interfaces_once(ctl.sched()).await.unwrap();
        assert_eq!(
            address(&instance_of(&store, "a").await),
            Some(ip("203.0.113.10"))
        );
    }

    /// F: a provider network deleted and made again under the same name inherits nothing of the
    /// record of the one before (another uid): it is replaced, and no entry of it survives.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_provider_network_made_again_inherits_no_address() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let (old, net) = (Uuid::now_v7(), Uuid::now_v7());
        public(&store, net, 12).await;
        // The old network had given .10 to someone and .11 to `a` itself.
        put(
            &store,
            record_key(),
            &json!({"v": 1, "network_uid": old,
                    "allocations": {"203.0.113.10": Uuid::now_v7(), "203.0.113.11": uid_of("a")}}),
        )
        .await;
        on_wan(&store, "a").await;
        interfaces_once(ctl.sched()).await.unwrap();
        assert_eq!(
            address(&instance_of(&store, "a").await),
            Some(ip("203.0.113.10"))
        );
        let (r, _) = record(&store).await.unwrap();
        assert_eq!(
            r,
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": uid_of("a")}})
        );
    }

    /// F: a record is under `network/`, beside the projects' networks: the pass, the node index
    /// and the full read do not read it as a network (one that does not decode would stop the
    /// pass and hold every node's networks back).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_record_under_network_is_not_read_as_a_network() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        put(
            &store,
            record_key(),
            &json!({"v": 1, "network_uid": net, "allocations": {}}),
        )
        .await;
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                node_record("n1", node_uid("n1")),
                Precondition::None,
            )
            .await
            .unwrap();
        store
            .put(
                keys::instance(&project(), &n("a")).unwrap(),
                instance("a", Some("n1"), &["wan"]),
                Precondition::None,
            )
            .await
            .unwrap();
        interfaces_once(ctl.sched()).await.expect("the pass runs");
        let index = crate::node_index::NodeIndex::start(store.clone());
        assert!(index.sync().await);
        let set = index.set_for(&n("n1")).unwrap();
        let networks: NodeNetworks =
            serde_json::from_slice(set.networks.as_ref().expect("n1's networks")).unwrap();
        assert_eq!(networks.networks.len(), 1);
        assert_eq!(
            Some(set),
            crate::node_index::oracle::set_for(&store, &n("n1"))
                .await
                .ok()
        );
    }

    /// F (round 1): a pass frees an address its owner no longer wants on the condition that the
    /// owner is still as the pass read it. Here the pass read `x` without the network, and `x`
    /// lists it again before the pass frees (another pass gave `x` its address back in its status
    /// meanwhile): `x` keeps the address, and the pass counts no change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_address_is_not_freed_from_an_owner_that_lists_the_network_again() {
        let (_dir, store) = store().await;
        let (ctl, other) = (controller(&store), controller(&store));
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        on_wan(&store, "x").await;
        interfaces_once(ctl.sched()).await.unwrap();
        assert_eq!(
            address(&instance_of(&store, "x").await),
            Some(ip("203.0.113.10"))
        );
        // `x` leaves the network; the next pass reads it so, and stops where it reads the record
        // to free its address.
        store
            .put(
                keys::instance(&project(), &n("x")).unwrap(),
                instance("x", None, &[]),
                Precondition::None,
            )
            .await
            .unwrap();
        let (reached, go) = store.pause_next_get(record_key());
        let meanwhile = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .expect("the pass reads the record to free the address")
                .unwrap();
            // `x` lists the network again, and another pass gives it its address back.
            on_wan(&store, "x").await;
            interfaces_once(other.sched()).await.unwrap();
            assert_eq!(
                address(&instance_of(&store, "x").await),
                Some(ip("203.0.113.10"))
            );
            go.send(()).unwrap();
        };
        let (pass, ()) = tokio::join!(interfaces_once(ctl.sched()), meanwhile);
        let (r, _) = record(&store).await.unwrap();
        assert_eq!(
            r,
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": uid_of("x")}}),
            "the address was freed from an owner that holds it"
        );
        assert_eq!(
            pass.unwrap(),
            0,
            "a release that freed nothing is no change"
        );
    }

    /// F (round 2): an instance whose interfaces change between the pass's read and its write of
    /// the instance's status is not written, and the pass counts no change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_changed_under_the_pass_counts_no_change() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        public(&store, Uuid::now_v7(), 11).await;
        on_wan(&store, "x").await;
        let key = keys::instance(&project(), &n("x")).unwrap();
        let (reached, go) = store.pause_next_get(key.clone());
        let meanwhile = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .expect("the pass reads the instance to write its status")
                .unwrap();
            store
                .put(key.clone(), instance("x", None, &[]), Precondition::None)
                .await
                .unwrap();
            go.send(()).unwrap();
        };
        let (pass, ()) = tokio::join!(interfaces_once(ctl.sched()), meanwhile);
        assert_eq!(pass.unwrap(), 0, "a write not made is no change");
        assert!(instance_of(&store, "x").await.status.interfaces.is_empty());
    }

    /// Round 1: a provider network that changed since the pass read it is left for the rest of
    /// the pass: the instance after the one that found it changed does not read its record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_changed_provider_network_is_skipped_by_the_rest_of_the_pass() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        on_wan(&store, "a").await;
        on_wan(&store, "b").await;
        let (reached, go) = store.pause_next_get(record_key());
        let mut again = None;
        let meanwhile = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .expect("the pass reads the record for a")
                .unwrap();
            public(&store, net, 11).await;
            // A read of the record for b would wait here until the end of the test.
            again = Some(store.pause_next_get(record_key()));
            go.send(()).unwrap();
        };
        let (pass, ()) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(10), interfaces_once(ctl.sched())),
            meanwhile
        );
        pass.expect("b does not read the record").unwrap();
        let (mut reached, go) = again.unwrap();
        assert!(reached.try_recv().is_err(), "b read the record");
        // The next read of the record (the test's own) does not wait.
        drop(go);
        for name in ["a", "b"] {
            assert_eq!(address(&instance_of(&store, name).await), None);
        }
        assert_eq!(record(&store).await, None);
    }

    /// Round 1: the same in the nodes' NAT loop: the node after the one that found the egress
    /// network changed does not read its record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_changed_egress_network_is_skipped_by_the_rest_of_the_nat_loop() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        let egress = json!({"metadata": {"name": "public", "scope": Scope::Platform, "uid": net, "generation": 1},
            "spec": {"physnet": "physnet1", "egress": true,
                     "pool": {"scope": "external", "cidr": "203.0.113.0/24",
                              "gateway": "203.0.113.1", "first": "203.0.113.10",
                              "last": "203.0.113.11"}},
            "status": {}});
        put(&store, public_key(), &egress).await;
        put(
            &store,
            keys::network(&project(), &n("lan")).unwrap(),
            &json!({"metadata": {"name": "lan", "scope": project(), "uid": Uuid::now_v7(), "generation": 1},
                    "spec": {"private": {"cidr": "10.9.0.0/29"}}, "status": {}}),
        )
        .await;
        for (node, inst) in [("n1", "a"), ("n2", "b")] {
            store
                .put(
                    keys::node(&n(node)).unwrap(),
                    node_record(node, node_uid(node)),
                    Precondition::None,
                )
                .await
                .unwrap();
            store
                .put(
                    keys::instance(&project(), &n(inst)).unwrap(),
                    instance(inst, Some(node), &["lan"]),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        let (reached, go) = store.pause_next_get(record_key());
        let mut again = None;
        let meanwhile = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .expect("the pass reads the record for n1")
                .unwrap();
            put(&store, public_key(), &egress).await;
            again = Some(store.pause_next_get(record_key()));
            go.send(()).unwrap();
        };
        let (pass, ()) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(10), interfaces_once(ctl.sched())),
            meanwhile
        );
        pass.expect("n2 does not read the record").unwrap();
        let (mut reached, go) = again.unwrap();
        assert!(
            reached.try_recv().is_err(),
            "n2's NAT address read the record"
        );
        drop(go);
        assert_eq!(record(&store).await, None);
    }

    /// Round 1: an address is freed on the condition that its owner is as read; with more owners
    /// to free than one transaction has conditions for, the rest are freed at the next pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn more_owners_than_conditions_are_freed_over_two_passes() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 40).await;
        let names: Vec<String> = (0..MAX_CONDITIONS + 1).map(|i| format!("i{i}")).collect();
        let mut entries = serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            // Listed, on no network: each address is unwanted, and freed on a condition.
            store
                .put(
                    keys::instance(&project(), &n(name)).unwrap(),
                    instance(name, None, &[]),
                    Precondition::None,
                )
                .await
                .unwrap();
            entries.insert(format!("203.0.113.{}", 10 + i), json!(uid_of(name)));
        }
        put(
            &store,
            record_key(),
            &json!({"v": 1, "network_uid": net, "allocations": entries}),
        )
        .await;
        assert_eq!(interfaces_once(ctl.sched()).await.unwrap(), 1);
        let (r, _) = record(&store).await.unwrap();
        assert_eq!(r["allocations"].as_object().unwrap().len(), 2);
        assert_eq!(interfaces_once(ctl.sched()).await.unwrap(), 1);
        let (r, _) = record(&store).await.unwrap();
        assert_eq!(r, json!({"v": 1, "network_uid": net, "allocations": {}}));
    }

    /// Round 1: an owner whose condition fails (it changed since the pass read it) keeps its
    /// address, and the others are freed in the same pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_owner_changed_meanwhile_does_not_hold_back_the_others() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        for name in ["a", "b"] {
            store
                .put(
                    keys::instance(&project(), &n(name)).unwrap(),
                    instance(name, None, &[]),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        put(
            &store,
            record_key(),
            &json!({"v": 1, "network_uid": net,
                    "allocations": {"203.0.113.10": uid_of("a"), "203.0.113.11": uid_of("b")}}),
        )
        .await;
        let (reached, go) = store.pause_next_get(record_key());
        let meanwhile = async {
            tokio::time::timeout(Duration::from_secs(10), reached)
                .await
                .expect("the pass reads the record to free the addresses")
                .unwrap();
            store
                .put(
                    keys::instance(&project(), &n("a")).unwrap(),
                    instance("a", None, &[]),
                    Precondition::None,
                )
                .await
                .unwrap();
            go.send(()).unwrap();
        };
        let (pass, ()) = tokio::join!(interfaces_once(ctl.sched()), meanwhile);
        assert_eq!(pass.unwrap(), 1);
        let (r, _) = record(&store).await.unwrap();
        assert_eq!(
            r,
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": uid_of("a")}})
        );
    }

    /// F (pre-PR): a release frees nothing from a record of another uid than the network the
    /// pass read (one deleted and made again since, whose record a node's or instance's entry
    /// may name again).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_frees_nothing_from_a_record_of_another_uid() {
        let (_dir, store) = store().await;
        let (old, net) = (Uuid::now_v7(), Uuid::now_v7());
        let owner = node_uid("n1");
        let made_again =
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": owner}});
        let rev = put(&store, record_key(), &made_again).await;
        // The pass read the network of the uid `old`.
        let freed = release_provider(
            &store,
            &n("public"),
            old,
            vec![(ip("203.0.113.10"), owner, None)],
        )
        .await
        .unwrap();
        assert_eq!(freed, 0);
        assert_eq!(record(&store).await, Some((made_again, rev)));
    }

    /// F (pre-PR): an instance that names a network the pass did not read (made after it) keeps
    /// its provider addresses in that pass: they are not judged unwanted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_naming_a_network_not_read_keeps_its_addresses() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        store
            .put(
                keys::instance(&project(), &n("x")).unwrap(),
                instance("x", None, &["later"]),
                Precondition::None,
            )
            .await
            .unwrap();
        let held =
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": uid_of("x")}});
        let rev = put(&store, record_key(), &held).await;
        // Twice: the first pass also writes the instance's message ("there is no network later"),
        // which alone would make its release's condition fail; the second writes nothing.
        for _ in 0..2 {
            interfaces_once(ctl.sched()).await.unwrap();
        }
        assert_eq!(
            instance_of(&store, "x").await.status.message.as_deref(),
            Some("there is no network later")
        );
        assert_eq!(record(&store).await, Some((held, rev)));
    }

    /// Two passes at once (two controllers that each think they lead), over many instances and
    /// a pool with room for all: each address has one owner and each owner one address, in the
    /// record and in the instances' statuses, after every round.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_address_is_given_twice_by_two_passes_at_once() {
        let (_dir, store) = store().await;
        let (one, two) = (controller(&store), controller(&store));
        let net = Uuid::now_v7();
        public(&store, net, 40).await;
        let names: Vec<String> = (0..24).map(|i| format!("i{i}")).collect();
        for name in &names {
            on_wan(&store, name).await;
        }
        for round in 0..10 {
            let (a, b) = tokio::join!(interfaces_once(one.sched()), interfaces_once(two.sched()));
            a.unwrap();
            b.unwrap();
            let (r, _) = record(&store).await.unwrap();
            let r = Allocations::decode(&serde_json::to_vec(&r).unwrap()).unwrap();
            let owners: BTreeSet<Uuid> = r.allocations.values().copied().collect();
            assert_eq!(
                owners.len(),
                r.allocations.len(),
                "round {round}: an owner with two addresses: {r:?}"
            );
            let mut given = BTreeSet::new();
            for name in &names {
                if let Some(got) = address(&instance_of(&store, name).await) {
                    assert!(given.insert(got), "round {round}: {got} given twice");
                    assert_eq!(r.of(uid_of(name)), Some(got), "round {round}: {name}");
                }
            }
            if given.len() == names.len() {
                return;
            }
        }
        panic!("not every instance got an address in 10 rounds");
    }

    /// The private network `lan` (10.9.0.0/26) of the project. Returns its uid.
    async fn lan(store: &Store) -> Uuid {
        let uid = Uuid::now_v7();
        let lan = json!({"metadata": {"name": "lan", "scope": project(), "uid": uid, "generation": 1},
                         "spec": {"private": {"cidr": "10.9.0.0/26"}}, "status": {}});
        put(store, keys::network(&project(), &n("lan")).unwrap(), &lan).await;
        uid
    }

    /// As `no_address_is_given_twice_by_two_passes_at_once`, on a private network, whose addresses
    /// are in its status: twenty owners, each asking twice at once, get one address of their own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_private_address_is_given_twice() {
        let (_dir, store) = store().await;
        let range = Arc::new(Range {
            key: keys::network(&project(), &n("lan")).unwrap(),
            uid: lan(&store).await,
            first: ip("10.9.0.2"),
            last: ip("10.9.0.62"),
        });
        let mut asks = tokio::task::JoinSet::new();
        for i in 0..40u128 {
            let owner = Uuid::from_u128(1 + i / 2);
            let (store, range) = (store.clone(), range.clone());
            asks.spawn(async move {
                loop {
                    match allocate_private(&store, &range, owner).await {
                        Err(PlaceError::Conflict) => {}
                        r => return (owner, r.unwrap().unwrap()),
                    }
                }
            });
        }
        let mut given: BTreeMap<Uuid, Ipv4Addr> = BTreeMap::new();
        for (owner, ip) in asks.join_all().await {
            assert_eq!(*given.entry(owner).or_insert(ip), ip, "two for one owner");
        }
        let addresses: BTreeSet<_> = given.values().collect();
        assert_eq!((given.len(), addresses.len()), (20, 20), "{given:?}");
        store.shutdown().await.unwrap();
    }

    /// An instance gets addresses on its own project's networks only (another project's network of
    /// that name is one it does not have), and on a provider network only while the operator has it
    /// open to projects (`tenants`), whatever the API let through before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_gets_addresses_only_on_networks_its_project_may_use() {
        let (_dir, store) = store().await;
        let other = Scope::Project {
            org: n("acme"),
            project: n("other"),
        };
        let lan = json!({"metadata": {"name": "lan", "scope": other, "uid": Uuid::now_v7(), "generation": 1},
                         "spec": {"private": {"cidr": "10.9.0.0/26"}}, "status": {}});
        put(&store, keys::network(&other, &n("lan")).unwrap(), &lan).await;
        public(&store, Uuid::now_v7(), 11).await;
        let open = async |tenants: bool| {
            let v = store.get(&public_key()).await.unwrap().unwrap();
            let mut p: Value = serde_json::from_slice(&v.value).unwrap();
            p["spec"]["tenants"] = json!(tenants);
            put(&store, public_key(), &p).await;
        };
        open(false).await;
        for (name, network) in [("a", "lan"), ("b", "wan")] {
            let key = keys::instance(&project(), &n(name)).unwrap();
            let i = instance(name, None, &[network]);
            store.put(key, i, Precondition::None).await.unwrap();
        }
        let ctl = controller(&store);
        interfaces_once(ctl.sched()).await.unwrap();
        for (name, told) in [
            ("a", "there is no network lan"),
            ("b", "network wan cannot be used now"),
        ] {
            let i = instance_of(&store, name).await;
            assert_eq!(i.status.message.as_deref(), Some(told));
            assert_eq!(address(&i), None);
        }
        assert_eq!(record(&store).await, None, "no address given on public");
        // The control: opened to projects.
        open(true).await;
        interfaces_once(ctl.sched()).await.unwrap();
        let b = instance_of(&store, "b").await;
        assert_eq!(address(&b), Some(ip("203.0.113.10")));
        // A change is held to it as a create is.
        let key = keys::instance(&project(), &n("b")).unwrap();
        let mut changed = serde_json::to_value(&b).unwrap();
        changed["spec"]["interfaces"][0]["network"] = json!("lan");
        put(&store, key, &changed).await;
        interfaces_once(ctl.sched()).await.unwrap();
        let b = instance_of(&store, "b").await;
        assert_eq!(b.status.message.as_deref(), Some("there is no network lan"));
        let key = keys::network(&other, &n("lan")).unwrap();
        let theirs = store.get(&key).await.unwrap().unwrap();
        let theirs: Value = serde_json::from_slice(&theirs.value).unwrap();
        assert_eq!(theirs, lan, "no address given on the other project's");
        store.shutdown().await.unwrap();
    }

    /// What holds addresses is read before what owns them, each once: an instance made, and given
    /// its address, after the networks were read is in the list of instances or its address in
    /// none of the networks read, so its address is not taken for that of an instance gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn networks_are_read_before_instances() {
        let (_dir, store) = store().await;
        let kv = LoseAnswer {
            store: store.clone(),
            lose: Arc::default(),
            listed: Arc::default(),
        };
        read(&kv).await.unwrap();
        let listed = kv.listed.lock().unwrap().clone();
        assert_eq!(
            listed,
            [
                keys::all_networks().unwrap(),
                keys::provider_networks().unwrap(),
                keys::all_provider_allocations().unwrap(),
                keys::all_instances().unwrap(),
                keys::nodes().unwrap(),
            ]
        );
        store.shutdown().await.unwrap();
    }

    /// The transaction that gives an address lands and its answer is lost: the next try finds
    /// the owner's address and writes nothing; no second address is given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_answer_gives_no_second_address() {
        let (_dir, store) = store().await;
        let net = Uuid::now_v7();
        let rev = public(&store, net, 11).await;
        let pnet: ProviderNetwork =
            serde_json::from_slice(&store.get(&public_key()).await.unwrap().unwrap().value)
                .unwrap();
        let pool = pool_of(&pnet, rev).unwrap();
        let kv = LoseAnswer {
            store: store.clone(),
            lose: Arc::new(AtomicBool::new(true)),
            listed: Arc::default(),
        };
        let owner = Uuid::now_v7();
        let lost = allocate_provider(&kv, &pool, owner).await.unwrap_err();
        assert!(
            matches!(
                lost,
                PlaceError::Controller(ScheduleError::Store(StoreError::Unavailable))
            ),
            "{lost:?}"
        );
        let (_, landed) = record(&store).await.expect("the transaction landed");
        assert_eq!(
            allocate_provider(&kv, &pool, owner).await.unwrap(),
            Given::Address(ip("203.0.113.10"))
        );
        let (r, again) = record(&store).await.unwrap();
        assert_eq!(again, landed, "the record was written again");
        assert_eq!(
            r,
            json!({"v": 1, "network_uid": net, "allocations": {"203.0.113.10": owner}})
        );
    }

    /// An address is freed from the record in one write when its owner is gone; the last one
    /// freed leaves an empty record, not a deleted key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_last_address_freed_leaves_an_empty_record() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let net = Uuid::now_v7();
        public(&store, net, 11).await;
        on_wan(&store, "a").await;
        on_wan(&store, "b").await;
        interfaces_once(ctl.sched()).await.unwrap();
        for name in ["a", "b"] {
            store
                .delete(
                    keys::instance(&project(), &n(name)).unwrap(),
                    Precondition::None,
                )
                .await
                .unwrap();
        }
        // One object changed: both addresses freed in one write.
        assert_eq!(interfaces_once(ctl.sched()).await.unwrap(), 1);
        let (r, _) = record(&store).await.unwrap();
        assert_eq!(r, json!({"v": 1, "network_uid": net, "allocations": {}}));
    }
}
