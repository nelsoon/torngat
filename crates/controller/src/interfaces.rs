//! Interfaces of instances: a MAC and an address each.
//!
//! The address comes from the network: a private network's own range (its first address is its
//! router's), or a provider network's pool. It is recorded in that network's status with
//! compare-and-swap, so that no address is given twice, and kept as long as the instance lists the
//! network. Networks are read before instances: an address is released only if its instance is
//! not in a list read after it. An instance being deleted is in that list until its node reported
//! it stopped (`crate::deletes`): its address is not given to another before.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use torngat_api::compute::Instance;
use torngat_api::network::{
    HostNetwork, InterfaceStatus, Network, NetworkSpec, NetworkStatus, NodeEgress, NodeNetworks,
    ProviderNetwork, egress_network, mac_of,
};
use torngat_api::node::Node;
use torngat_api::{Name, Object, Scope};
use torngat_store::{Key, Store};
use uuid::Uuid;

use crate::disks::{changed, tell};
use crate::scheduler::ScheduleError;
use crate::storage::{PlaceError, all, modify, unreadable};
use crate::{Controller, keys};

/// Where an interface gets its address.
struct Source {
    key: Key,
    uid: Uuid,
    first: Ipv4Addr,
    last: Ipv4Addr,
}

/// The lowest free address of `first..=last` for `inst` (its own if it has one), recorded in the
/// network at `key` if it is still the network `uid`.
async fn allocate(store: &Store, src: &Source, inst: Uuid) -> Result<Option<Ipv4Addr>, PlaceError> {
    let mut got = None;
    modify(
        store,
        &src.key,
        |o: &mut Object<serde_json::Value, NetworkStatus>| {
            // Again on every try: a try that lost its write recorded nothing.
            got = None;
            if o.metadata.uid != src.uid || o.metadata.delete_time.is_some() {
                return false;
            }
            let a = &mut o.status.allocations;
            if let Some((ip, _)) = a.iter().find(|(_, u)| **u == inst) {
                got = Some(*ip);
                return false;
            }
            let free = (u32::from(src.first)..=u32::from(src.last))
                .map(Ipv4Addr::from)
                .find(|ip| !a.contains_key(ip));
            let Some(ip) = free else {
                return false;
            };
            a.insert(ip, inst);
            got = Some(ip);
            o.metadata.etag = None;
            true
        },
    )
    .await?;
    Ok(got)
}

/// Removes `ip` from the network at `key` if it is still `inst`'s.
async fn release(
    store: &Store,
    key: &Key,
    ip: Ipv4Addr,
    inst: Uuid,
) -> Result<usize, ScheduleError> {
    changed(
        modify(
            store,
            key,
            |o: &mut Object<serde_json::Value, NetworkStatus>| {
                if o.status.allocations.get(&ip) != Some(&inst) {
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

/// One pass. Returns how many objects it changed.
pub async fn interfaces_once(ctl: &Controller) -> Result<usize, ScheduleError> {
    let store = &ctl.store;
    let networks = all::<Network>(store, &keys::all_networks()?)
        .await?
        .ok_or_else(unreadable)?;
    let providers = all::<ProviderNetwork>(store, &keys::provider_networks()?)
        .await?
        .ok_or_else(unreadable)?;
    let instances = all::<Instance>(store, &keys::all_instances()?)
        .await?
        .ok_or_else(unreadable)?;
    // After the networks too: a node made since has no address in them.
    let nodes = all::<Node>(store, &keys::nodes()?)
        .await?
        .ok_or_else(unreadable)?;
    let nets: BTreeMap<(&Scope, &Name), &Network> = networks
        .iter()
        .map(|(n, _)| ((&n.metadata.scope, &n.metadata.name), n))
        .collect();
    let pnets: BTreeMap<&Name, &ProviderNetwork> = providers
        .iter()
        .map(|(p, _)| (&p.metadata.name, p))
        .collect();

    // Where each instance's interfaces have their addresses (by key), to keep them: all of them,
    // even if one of its interfaces cannot have one now.
    let mut wanted: BTreeSet<(Key, Uuid)> = BTreeSet::new();
    for (inst, _) in &instances {
        for iref in &inst.spec.interfaces {
            let key = match nets
                .get(&(&inst.metadata.scope, &iref.network))
                .map(|n| &n.spec)
            {
                Some(NetworkSpec::Private { .. }) => {
                    keys::network(&inst.metadata.scope, &iref.network)
                }
                Some(NetworkSpec::Provider { network }) => keys::provider_network(network),
                None => continue,
            };
            wanted.insert((key?, inst.metadata.uid));
        }
    }
    let mut count = 0;
    // One being deleted keeps the addresses it has (in `wanted`, above) and gets no more.
    for (inst, _) in instances
        .iter()
        .filter(|(i, _)| i.metadata.delete_time.is_none())
    {
        let r = async {
            let scope = &inst.metadata.scope;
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
                    return Err(format!("there is no network {n}"));
                };
                let src = match &net.spec {
                    NetworkSpec::Private { cidr } => {
                        let (lo, hi) = cidr.hosts();
                        // The first address is the network's router.
                        Source {
                            key: keys::network(scope, n).map_err(|e| e.to_string())?,
                            uid: net.metadata.uid,
                            first: Ipv4Addr::from(u32::from(lo) + 1),
                            last: hi,
                        }
                    }
                    NetworkSpec::Provider { network } => {
                        let Some(p) = pnets
                            .get(network)
                            .filter(|p| p.spec.tenants && p.metadata.delete_time.is_none())
                        else {
                            return Err(format!("network {n} cannot be used now"));
                        };
                        Source {
                            key: keys::provider_network(network).map_err(|e| e.to_string())?,
                            uid: p.metadata.uid,
                            first: p.spec.pool.first,
                            last: p.spec.pool.last,
                        }
                    }
                };
                if !sources.insert(src.key.clone()) {
                    return Err(format!(
                        "network {n} is on the same provider network as another interface's"
                    ));
                }
                // Always through the store: an address read earlier may have been released
                // since by another controller's pass.
                let ip = allocate(store, &src, inst.metadata.uid)
                    .await
                    .map_err(|e| e.to_string())?;
                if ip.is_none() {
                    return Err(format!("network {n} has no free address"));
                }
                out.push(InterfaceStatus {
                    network: n.clone(),
                    network_uid: net.metadata.uid,
                    mac: mac_of(inst.metadata.uid, i),
                    ip,
                });
            }
            Ok(out)
        }
        .await;
        match r {
            Ok(out) if out != inst.status.interfaces => {
                let key = keys::instance(&inst.metadata.scope, &inst.metadata.name)?;
                let uid = inst.metadata.uid;
                count += changed(
                    modify(store, &key, |i: &mut Instance| {
                        if i.metadata.uid != uid || i.spec.interfaces != inst.spec.interfaces {
                            return false;
                        }
                        i.status.interfaces.clone_from(&out);
                        i.metadata.etag = None;
                        true
                    })
                    .await,
                )?;
            }
            Ok(_) => {}
            Err(problem) => count += tell(ctl, inst, &problem).await?,
        }
    }

    // Each node with an instance on a private network gets an address on the egress provider
    // network, for its NAT.
    let egress = egress_network(providers.iter().map(|(p, _)| p));
    let mut node_wanted: BTreeSet<(Key, Uuid)> = BTreeSet::new();
    if let Some(e) = egress {
        let key = keys::provider_network(&e.metadata.name)?;
        let src = Source {
            key: key.clone(),
            uid: e.metadata.uid,
            first: e.spec.pool.first,
            last: e.spec.pool.last,
        };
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
            match allocate(store, &src, node.metadata.uid).await {
                Ok(Some(_)) => {}
                Ok(None) => tracing::warn!(node = %node.metadata.name, network = %e.metadata.name,
                    "no free address for the node's NAT"),
                Err(e) => tracing::warn!(node = %node.metadata.name, error = %e,
                    "cannot give the node its NAT address"),
            }
        }
    }

    // Addresses no instance or node wants any more.
    let lists: BTreeSet<Uuid> = instances.iter().map(|(i, _)| i.metadata.uid).collect();
    let node_uids: BTreeSet<Uuid> = nodes.iter().map(|(n, _)| n.metadata.uid).collect();
    let held = networks
        .iter()
        .map(|(n, _)| {
            (
                keys::network(&n.metadata.scope, &n.metadata.name),
                &n.status,
            )
        })
        .chain(
            providers
                .iter()
                .map(|(p, _)| (keys::provider_network(&p.metadata.name), &p.status)),
        );
    for (key, status) in held {
        let key = key?;
        for (ip, u) in &status.allocations {
            // Kept: a listed instance's address on a network it lists, a listed node's NAT address
            // while it needs one. An owner in neither list is gone: the lists were read after the
            // network, so one made since has no address in it.
            let unwanted = if lists.contains(u) {
                !wanted.contains(&(key.clone(), *u))
            } else if node_uids.contains(u) {
                !node_wanted.contains(&(key.clone(), *u))
            } else {
                true
            };
            if unwanted {
                count += release(store, &key, *ip, *u).await?;
            }
        }
    }
    Ok(count)
}

/// What `node` is told of networks (JSON of [`NodeNetworks`]): deleted ones too, so it can take
/// them apart. By a full read: what the node index ([`crate::node_index`]) must always equal (its
/// tests' oracle).
#[cfg(test)]
pub(crate) async fn assigned_networks(
    store: &Store,
    node: &Name,
) -> Result<Vec<u8>, ScheduleError> {
    let instances = all::<Instance>(store, &keys::all_instances()?)
        .await?
        .ok_or_else(unreadable)?;
    // As the index: a node record that does not decode could be any node's, and holds every
    // node's networks back.
    all::<Node>(store, &keys::nodes()?)
        .await?
        .ok_or_else(unreadable)?;
    // On the node by its id (#181).
    let me = crate::node_refs::node_uid(store, node).await?;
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
    let networks: Vec<Network> = all::<Network>(store, &keys::all_networks()?)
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
        all::<ProviderNetwork>(store, &keys::provider_networks()?)
            .await?
            .ok_or_else(unreadable)?
            .into_iter()
            .map(|(p, _)| p)
            .filter(|p| p.spec.egress || providers_named.contains(&p.metadata.name))
            .collect();
    let host_networks = all::<HostNetwork>(store, &keys::host_networks()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .map(|(h, _)| h)
        .filter(|h| on(Some(&h.spec.node), h.status.node_uid))
        .collect();
    Ok(node_networks(
        networks,
        provider_networks,
        host_networks,
        me,
    )?)
}

/// What a node is told of networks (JSON of [`NodeNetworks`]): its host networks, the networks
/// its instances are on, the provider networks they name and the egress ones, and its own NAT
/// address (`me` is its uid), without their statuses.
pub(crate) fn node_networks(
    networks: Vec<Network>,
    provider_networks: Vec<ProviderNetwork>,
    host_networks: Vec<HostNetwork>,
    me: Option<Uuid>,
) -> Result<Vec<u8>, serde_json::Error> {
    // Its own NAT address, before the allocations go.
    let egress = egress_network(&provider_networks).and_then(|e| {
        let ip = e
            .status
            .allocations
            .iter()
            .find(|(_, u)| Some(**u) == me)?
            .0;
        Some(NodeEgress {
            network: e.metadata.name.clone(),
            ip: *ip,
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
    serde_json::to_vec(&out)
}

/// What nodes do not get of a network or provider network: its status (allocations name other
/// instances, and other tenants' on provider networks), etag and update time.
pub(crate) fn strip<S>(o: &mut Object<S, NetworkStatus>) {
    o.status = NetworkStatus::default();
    o.metadata.etag = None;
    o.metadata.update_time = None;
}
