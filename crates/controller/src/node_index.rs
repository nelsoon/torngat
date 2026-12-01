//! The per-node assignment index: for each node, what reaches it (its instances, its pools and
//! the volumes on them with their types, the images it imports and the image settings, the
//! networks of its instances, the provider and host networks), kept in memory from one watch on
//! the store, so that an agent's assignment set is built without reading the store.
//!
//! - It is built by one linearizable read of everything that reaches nodes
//!   ([`torngat_store::Store::read_prefixes`]), taken after the watch was opened; the events at
//!   or below that read's applied index are already in it and are skipped, the others applied.
//! - Each applied change updates the rows it changes and wakes the streams of the nodes it can
//!   change: an instance's node (before and after), a pool's node, the node of a volume's pool,
//!   an image's node, a host network's node, every node with an instance on a network. A change
//!   whose reach is not known that cheaply (a volume type, the image settings, a provider
//!   network, an object that does not decode) wakes every stream, which builds its set again.
//! - A watch that lagged, or a snapshot installed under it (both [`StoreError::WatchLagged`]),
//!   rebuilds it all with a new read: while it is rebuilt nothing is served, and no set is ever
//!   built from what was there before. A store that closes, a read that fails and a task that
//!   ends or panics make it unavailable: streams end (`UNAVAILABLE`), never keep a frozen set.
//! - [`NodeIndex::sync`] waits until every change written before it was called is in the index
//!   (the store queues a change for its watchers before it answers its writer), so a stream's
//!   first set and a heartbeat see every write made before them, as a linearizable read would.
//!
//! The sets it builds equal those of the full read kept as its tests' oracle
//! (`node_index::oracle`, today's code), which its property test checks over generated store
//! histories.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};
use torngat_api::compute::Instance;
use torngat_api::image::{Image, ImagePhase};
use torngat_api::network::{HostNetwork, Network, NetworkSpec, ProviderNetwork};
use torngat_api::node::Node;
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{StoragePool, Volume, VolumePhase, VolumeType};
use torngat_api::{Name, Scope};
use torngat_store::{Event, Key, KeyError, Prefix, Store, StoreError, Versioned};
use uuid::Uuid;

use crate::storage::AssignedStorage;
use crate::{identity, interfaces, keys, storage};

/// How long the index waits before it reads again after a read that failed.
const RETRY: Duration = Duration::from_secs(1);

/// Storage a node gets: its pools, volumes and volume types; the images it imports; the image
/// settings.
pub(crate) type NodeStorage = (AssignedStorage, Vec<Vec<u8>>, Vec<u8>);

/// What a node is sent, encoded as it gets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeSet {
    /// Its instances in key order, or [`Held`] while an instance that may be its own does not
    /// decode: a node is never sent a set without one of its instances (it would stop it).
    pub instances: Result<Vec<Vec<u8>>, Held>,
    /// `None` while an object it depends on does not decode: the node is told to ignore the
    /// storage lists, never given a partial one.
    pub storage: Option<NodeStorage>,
    /// `None` likewise, for the networks.
    pub networks: Option<Vec<u8>>,
}

/// An instance that does not decode holds back the sets of the node it may be on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held;

/// What the index has for a node's stream now.
#[derive(Debug)]
pub(crate) enum View {
    /// Being built or rebuilt: wait to be woken.
    Wait,
    /// The index cannot be used: end the stream.
    Unavailable,
    /// The node's identity no longer admits its certificate: end the stream with this.
    Refused(tonic::Status),
    Ready(NodeSet),
}

// ---------- what is kept ----------

/// The kinds of objects that reach nodes, and the node identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Instance,
    Pool,
    Volume,
    VolumeType,
    Settings,
    Image,
    Network,
    Provider,
    Host,
    Node,
    Identity,
}

/// Where each kind is stored.
#[derive(Debug, Clone)]
struct Layout {
    prefixes: Vec<(Kind, Prefix)>,
    settings: Key,
}

impl Layout {
    fn new() -> Result<Self, KeyError> {
        let settings = keys::image_settings()?;
        Ok(Self {
            prefixes: vec![
                (Kind::Instance, keys::all_instances()?),
                (Kind::Pool, keys::storage_pools()?),
                (Kind::Volume, keys::all_volumes()?),
                (Kind::VolumeType, keys::volume_types()?),
                (
                    Kind::Settings,
                    Prefix::new("platform", ["settings", "images"])?,
                ),
                (Kind::Image, keys::all_images()?),
                (Kind::Network, keys::all_networks()?),
                (Kind::Provider, keys::provider_networks()?),
                (Kind::Host, keys::host_networks()?),
                (Kind::Node, keys::nodes()?),
                (Kind::Identity, keys::node_identities()?),
            ],
            settings,
        })
    }

    fn all(&self) -> Vec<Prefix> {
        self.prefixes.iter().map(|(_, p)| p.clone()).collect()
    }

    fn kind(&self, key: &Key) -> Option<Kind> {
        let (kind, _) = self.prefixes.iter().find(|(_, p)| key.has_prefix(p))?;
        // The settings are one key; nothing else under it is read.
        (*kind != Kind::Settings || *key == self.settings).then_some(*kind)
    }
}

/// Keys grouped by a value of their rows.
#[derive(Debug)]
struct Groups<G>(HashMap<G, BTreeSet<Key>>);

impl<G> Default for Groups<G> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<G: Hash + Eq> Groups<G> {
    fn set(&mut self, g: G, key: &Key, add: bool) {
        if add {
            self.0.entry(g).or_default().insert(key.clone());
        } else if let Some(s) = self.0.get_mut(&g) {
            s.remove(key);
            if s.is_empty() {
                self.0.remove(&g);
            }
        }
    }

    fn get(&self, g: &G) -> impl Iterator<Item = &Key> {
        self.0.get(g).into_iter().flatten()
    }

    fn any(&self, g: &G) -> bool {
        self.0.contains_key(g)
    }
}

/// Rows of one kind, by key: `Err` for a value that does not decode.
#[derive(Debug)]
struct Table<T, B = ()> {
    rows: BTreeMap<Key, Result<T, B>>,
    /// How many do not decode.
    bad: usize,
}

impl<T, B> Default for Table<T, B> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            bad: 0,
        }
    }
}

impl<T, B> Table<T, B> {
    /// Replaces the row of `key` (removes it for `None`), returning the old one.
    fn replace(&mut self, key: &Key, row: Option<Result<T, B>>) -> Option<Result<T, B>> {
        if row.as_ref().is_some_and(Result::is_err) {
            self.bad += 1;
        }
        let old = match row {
            Some(r) => self.rows.insert(key.clone(), r),
            None => self.rows.remove(key),
        };
        if old.as_ref().is_some_and(Result::is_err) {
            self.bad -= 1;
        }
        old
    }

    fn ok(&self, key: &Key) -> Option<&T> {
        self.rows.get(key).and_then(|r| r.as_ref().ok())
    }
}

/// An instance, as far as its node's set needs it.
#[derive(Debug)]
struct Inst {
    node: Option<Name>,
    /// The networks of its interfaces, in its project.
    networks: Vec<(Scope, Name)>,
    /// As its node gets it.
    bytes: Vec<u8>,
}

/// Whom an instance that does not decode holds back, as for the full read.
#[derive(Debug, Clone)]
enum Hold {
    /// It plainly names no node, or another one.
    NoOne,
    /// The node it names.
    Node(Name),
    /// Its node cannot be told.
    Everyone,
}

#[derive(Debug)]
struct Pool {
    node: Name,
    claimed: bool,
    uid: Uuid,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct Vol {
    pool: Option<Uuid>,
    /// In a phase in which its node looks after it.
    sent: bool,
    volume_type: Name,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct VType {
    name: Name,
    bytes: Option<Vec<u8>>,
}

#[derive(Debug)]
struct Img {
    node: Option<Name>,
    importing: bool,
    bytes: Vec<u8>,
}

/// Every object that reaches nodes, decoded once, and the node identities' key hashes.
#[derive(Debug, Default)]
pub(crate) struct World {
    instances: Table<Inst, Hold>,
    instances_on: Groups<Name>,
    instances_with: Groups<(Scope, Name)>,
    instances_held: Groups<Option<Name>>,
    pools: Table<Pool>,
    pools_on: Groups<Name>,
    pools_by_uid: Groups<Uuid>,
    volumes: Table<Vol>,
    volumes_on: Groups<Uuid>,
    volume_types: Table<VType>,
    /// `None`: not stored (the defaults).
    settings: Option<Result<Vec<u8>, ()>>,
    images: Table<Img>,
    images_on: Groups<Name>,
    networks: Table<Network>,
    networks_named: Groups<(Scope, Name)>,
    providers: Table<ProviderNetwork>,
    hosts: Table<HostNetwork>,
    hosts_on: Groups<Name>,
    /// A node record's name and uid.
    nodes: Table<(Name, Uuid)>,
    nodes_named: Groups<Name>,
    /// An identity's recorded key hash.
    identities: Table<String>,
}

/// Which nodes' sets a change can change.
#[derive(Debug, Default)]
pub(crate) struct Touched {
    all: bool,
    nodes: BTreeSet<Name>,
}

impl Touched {
    fn node(&mut self, n: Option<&Name>) {
        if let Some(n) = n {
            self.nodes.insert(n.clone());
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(key: &Key, value: &[u8]) -> Result<T, ()> {
    serde_json::from_slice(value).map_err(|e| {
        tracing::error!(key = key.as_str(), error = %e, "an object does not decode: what depends on it is held or marked unavailable");
    })
}

impl World {
    fn build(layout: &Layout, rows: Vec<(Key, Versioned)>) -> Self {
        let mut w = Self::default();
        for (k, v) in rows {
            w.apply(layout, &k, Some(&v.value));
        }
        w
    }

    /// Applies the change of `key` to `value` (`None`: deleted).
    fn apply(&mut self, layout: &Layout, key: &Key, value: Option<&[u8]>) -> Touched {
        let mut t = Touched::default();
        let Some(kind) = layout.kind(key) else {
            return t;
        };
        match kind {
            Kind::Instance => {
                let row = value.map(|v| instance_row(key, v));
                self.swap(key, row, &mut t, |w| &mut w.instances, Self::link_instance);
            }
            Kind::Pool => {
                let row = value.map(|v| {
                    decode::<StoragePool>(key, v).map(|p| Pool {
                        node: p.spec.node,
                        claimed: p.status.claimed,
                        uid: p.metadata.uid,
                        bytes: v.to_vec(),
                    })
                });
                self.swap(key, row, &mut t, |w| &mut w.pools, Self::link_pool);
            }
            Kind::Volume => {
                let row = value.map(|v| {
                    decode::<Volume>(key, v).map(|vol| Vol {
                        pool: vol.status.pool.map(|p| p.uid),
                        sent: matches!(
                            vol.status.phase,
                            VolumePhase::Placed | VolumePhase::Ready | VolumePhase::Deleting
                        ),
                        volume_type: vol.spec.volume_type,
                        bytes: v.to_vec(),
                    })
                });
                self.swap(key, row, &mut t, |w| &mut w.volumes, Self::link_volume);
            }
            Kind::VolumeType => {
                let row = value.map(|v| {
                    decode::<VolumeType>(key, v).map(|ty| VType {
                        name: ty.metadata.name.clone(),
                        bytes: storage::type_for_node(ty),
                    })
                });
                self.volume_types.replace(key, row);
                t.all = true;
            }
            Kind::Settings => {
                self.settings = value.map(|v| {
                    decode::<ImageSettings>(key, v)
                        .and_then(|s| serde_json::to_vec(&s).map_err(|_| ()))
                });
                t.all = true;
            }
            Kind::Image => {
                let row = value.map(|v| {
                    decode::<Image>(key, v).map(|i| Img {
                        importing: i.status.phase == ImagePhase::Importing
                            && i.metadata.delete_time.is_none(),
                        node: i.status.node,
                        bytes: v.to_vec(),
                    })
                });
                self.swap(key, row, &mut t, |w| &mut w.images, Self::link_image);
            }
            Kind::Network => {
                let row = value.map(|v| decode::<Network>(key, v));
                self.swap(key, row, &mut t, |w| &mut w.networks, Self::link_network);
            }
            Kind::Provider => {
                let row = value.map(|v| decode::<ProviderNetwork>(key, v));
                self.providers.replace(key, row);
                t.all = true;
            }
            Kind::Host => {
                let row = value.map(|v| decode::<HostNetwork>(key, v));
                self.swap(key, row, &mut t, |w| &mut w.hosts, Self::link_host);
            }
            Kind::Node => {
                let row = value
                    .map(|v| decode::<Node>(key, v).map(|n| (n.metadata.name, n.metadata.uid)));
                self.swap(key, row, &mut t, |w| &mut w.nodes, Self::link_node);
            }
            Kind::Identity => {
                let row = value
                    .map(|v| decode::<torngat_pki::NodeIdentity>(key, v).map(|i| i.spki_sha256));
                self.identities.replace(key, row);
                // Its node's streams check it again.
                let name = key.as_str().rsplit('/').next().unwrap_or_default();
                t.node(Name::new(name).ok().as_ref());
            }
        }
        t
    }

    /// Replaces `key`'s row in the table `table` picks: the old row is unlinked from its groups
    /// and the new one linked, each noting the nodes it touches.
    fn swap<T, B>(
        &mut self,
        key: &Key,
        row: Option<Result<T, B>>,
        t: &mut Touched,
        table: fn(&mut Self) -> &mut Table<T, B>,
        link: fn(&mut Self, &Key, &Result<T, B>, bool, &mut Touched),
    ) {
        if let Some(old) = table(self).replace(key, None) {
            link(self, key, &old, false, t);
        }
        if let Some(r) = row {
            link(self, key, &r, true, t);
            table(self).replace(key, Some(r));
        }
    }

    fn link_instance(&mut self, key: &Key, row: &Result<Inst, Hold>, add: bool, t: &mut Touched) {
        match row {
            Ok(i) => {
                if let Some(n) = &i.node {
                    self.instances_on.set(n.clone(), key, add);
                }
                for r in &i.networks {
                    self.instances_with.set(r.clone(), key, add);
                }
                t.node(i.node.as_ref());
            }
            Err(hold) => {
                match hold {
                    Hold::NoOne => {}
                    Hold::Node(n) => self.instances_held.set(Some(n.clone()), key, add),
                    Hold::Everyone => self.instances_held.set(None, key, add),
                }
                // Every node's networks wait for it.
                t.all = true;
            }
        }
    }

    fn link_pool(&mut self, key: &Key, row: &Result<Pool, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(p) => {
                self.pools_on.set(p.node.clone(), key, add);
                self.pools_by_uid.set(p.uid, key, add);
                t.node(Some(&p.node));
            }
            Err(()) => t.all = true,
        }
    }

    fn link_volume(&mut self, key: &Key, row: &Result<Vol, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(v) => {
                if let Some(u) = v.pool {
                    self.volumes_on.set(u, key, add);
                    for p in self.pools_by_uid.get(&u) {
                        t.node(self.pools.ok(p).map(|p| &p.node));
                    }
                }
            }
            Err(()) => t.all = true,
        }
    }

    fn link_image(&mut self, key: &Key, row: &Result<Img, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(i) => {
                if let Some(n) = &i.node {
                    self.images_on.set(n.clone(), key, add);
                }
                t.node(i.node.as_ref());
            }
            Err(()) => t.all = true,
        }
    }

    fn link_network(&mut self, key: &Key, row: &Result<Network, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(n) => {
                let named = (n.metadata.scope.clone(), n.metadata.name.clone());
                for i in self.instances_with.get(&named) {
                    t.node(self.instances.ok(i).and_then(|i| i.node.as_ref()));
                }
                self.networks_named.set(named, key, add);
            }
            Err(()) => t.all = true,
        }
    }

    fn link_host(&mut self, key: &Key, row: &Result<HostNetwork, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(h) => {
                self.hosts_on.set(h.spec.node.clone(), key, add);
                t.node(Some(&h.spec.node));
            }
            Err(()) => t.all = true,
        }
    }

    fn link_node(&mut self, key: &Key, row: &Result<(Name, Uuid), ()>, add: bool, t: &mut Touched) {
        match row {
            Ok((name, _)) => {
                self.nodes_named.set(name.clone(), key, add);
                t.node(Some(name));
            }
            Err(()) => t.all = true,
        }
    }

    /// What `node` is sent now.
    pub(crate) fn set_for(&self, node: &Name) -> NodeSet {
        NodeSet {
            instances: self.instances_of(node),
            storage: self.storage_of(node),
            networks: self.networks_of(node),
        }
    }

    fn instances_of(&self, node: &Name) -> Result<Vec<Vec<u8>>, Held> {
        if self.instances_held.any(&None) || self.instances_held.any(&Some(node.clone())) {
            return Err(Held);
        }
        Ok(self
            .instances_on
            .get(node)
            .filter_map(|k| self.instances.ok(k))
            .map(|i| i.bytes.clone())
            .collect())
    }

    fn storage_of(&self, node: &Name) -> Option<NodeStorage> {
        if self.pools.bad + self.volumes.bad + self.volume_types.bad + self.images.bad > 0 {
            return None;
        }
        let settings = match &self.settings {
            None => serde_json::to_vec(&ImageSettings::default()).ok()?,
            Some(Ok(b)) => b.clone(),
            Some(Err(())) => return None,
        };
        // Deleted ones too, until the node released them.
        let (pools, mine): (Vec<_>, BTreeSet<_>) = self
            .pools_on
            .get(node)
            .filter_map(|k| self.pools.ok(k))
            .filter(|p| p.claimed)
            .map(|p| (p.bytes.clone(), p.uid))
            .unzip();
        let on: BTreeSet<&Key> = mine.iter().flat_map(|u| self.volumes_on.get(u)).collect();
        let volumes: Vec<&Vol> = on
            .into_iter()
            .filter_map(|k| self.volumes.ok(k))
            .filter(|v| v.sent)
            .collect();
        let used: BTreeSet<&Name> = volumes.iter().map(|v| &v.volume_type).collect();
        let volume_types = self
            .volume_types
            .rows
            .values()
            .filter_map(|r| r.as_ref().ok())
            .filter(|t| used.contains(&t.name))
            .filter_map(|t| t.bytes.clone())
            .collect();
        let images = self
            .images_on
            .get(node)
            .filter_map(|k| self.images.ok(k))
            .filter(|i| i.importing)
            .map(|i| i.bytes.clone())
            .collect();
        let storage = AssignedStorage {
            pools,
            volumes: volumes.iter().map(|v| v.bytes.clone()).collect(),
            volume_types,
        };
        Some((storage, images, settings))
    }

    fn networks_of(&self, node: &Name) -> Option<Vec<u8>> {
        let bad = self.instances.bad
            + self.networks.bad
            + self.providers.bad
            + self.hosts.bad
            + self.nodes.bad;
        if bad > 0 {
            return None;
        }
        let named: BTreeSet<&(Scope, Name)> = self
            .instances_on
            .get(node)
            .filter_map(|k| self.instances.ok(k))
            .flat_map(|i| &i.networks)
            .collect();
        let keys: BTreeSet<&Key> = named
            .into_iter()
            .flat_map(|r| self.networks_named.get(r))
            .collect();
        let networks: Vec<Network> = keys
            .into_iter()
            .filter_map(|k| self.networks.ok(k))
            .cloned()
            .collect();
        let providers_named: BTreeSet<&Name> = networks
            .iter()
            .filter_map(|n| match &n.spec {
                NetworkSpec::Provider { network } => Some(network),
                NetworkSpec::Private { .. } => None,
            })
            .collect();
        let provider_networks = self
            .providers
            .rows
            .values()
            .filter_map(|r| r.as_ref().ok())
            .filter(|p| p.spec.egress || providers_named.contains(&p.metadata.name))
            .cloned()
            .collect();
        let host_networks = self
            .hosts_on
            .get(node)
            .filter_map(|k| self.hosts.ok(k))
            .cloned()
            .collect();
        let me = self
            .nodes_named
            .get(node)
            .find_map(|k| self.nodes.ok(k))
            .map(|(_, uid)| *uid);
        interfaces::node_networks(networks, provider_networks, host_networks, me).ok()
    }

    /// Whether `cert` is valid now and for the key `node` is enrolled with, by its identity here.
    fn admits(&self, node: &Name, cert: &[u8]) -> Result<(), tonic::Status> {
        identity::check_valid(cert, OffsetDateTime::now_utc())?;
        let recorded = keys::node_identity(node)
            .ok()
            .and_then(|k| self.identities.rows.get(&k))
            .map(|r| r.as_ref().map(String::as_str).map_err(|_| ()));
        identity::admits(cert, recorded)
    }

    /// Whether `node` has a record (whether or not it decodes).
    fn registered(&self, node: &Name) -> bool {
        keys::node(node).is_ok_and(|k| self.nodes.rows.contains_key(&k))
    }
}

/// An instance's row; one that does not decode holds back the node it may be on.
fn instance_row(key: &Key, v: &[u8]) -> Result<Inst, Hold> {
    match serde_json::from_slice::<Instance>(v) {
        Ok(i) => Ok(Inst {
            networks: i
                .spec
                .interfaces
                .iter()
                .map(|f| (i.metadata.scope.clone(), f.network.clone()))
                .collect(),
            node: i.status.node,
            bytes: crate::service::for_node(v),
        }),
        Err(e) => {
            let named = serde_json::from_slice::<serde_json::Value>(v)
                .ok()
                .and_then(|j| {
                    j.pointer("/status/node")
                        .map(|n| n.as_str().map(str::to_owned))
                });
            let hold = match named {
                None => Hold::Everyone,
                Some(None) => Hold::NoOne,
                // A name that is not valid is no node's.
                Some(Some(n)) => Name::new(n).map_or(Hold::NoOne, Hold::Node),
            };
            tracing::error!(key = key.as_str(), error = %e, "an instance does not decode: the assignments of the node it may be on are held");
            Err(hold)
        }
    }
}

// ---------- the task and its handle ----------

/// How many syncs may wait for the index.
const SYNC_QUEUE: usize = 4096;

/// How long a heartbeat waits for the index before it reads the store instead.
const HEARTBEAT_SYNC: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Building,
    Ready,
    /// Not read, or gone: streams end.
    Unavailable,
}

#[derive(Debug)]
struct State {
    status: Status,
    world: World,
}

#[derive(Debug)]
struct Shared {
    state: RwLock<State>,
    /// Changed on every change of status and for changes that may touch every node.
    all: watch::Sender<u64>,
    /// Changed for changes that touch one node, for the nodes that have a stream.
    nodes: Mutex<HashMap<Name, watch::Sender<u64>>>,
    sync: mpsc::Sender<oneshot::Sender<()>>,
}

impl Shared {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_status(&self, status: Status) {
        self.write().status = status;
        self.all.send_modify(|g| *g = g.wrapping_add(1));
    }

    fn wake(&self, t: Touched) {
        if t.all {
            self.all.send_modify(|g| *g = g.wrapping_add(1));
            return;
        }
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        for n in t.nodes {
            if let Some(tx) = nodes.get(&n) {
                if tx.receiver_count() == 0 {
                    nodes.remove(&n);
                } else {
                    tx.send_modify(|g| *g = g.wrapping_add(1));
                }
            }
        }
    }
}

/// Ends the index's task when the last handle goes.
#[derive(Debug)]
struct Task(tokio::task::AbortHandle);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Marks the index unavailable when its task ends, however it ends (a panic included).
struct Gone(Arc<Shared>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.set_status(Status::Unavailable);
    }
}

/// The per-node assignment index of one controller (see the module's documentation).
#[derive(Debug, Clone)]
pub(crate) struct NodeIndex {
    shared: Arc<Shared>,
    _task: Arc<Task>,
}

/// Wakes a node's stream when what it is sent may have changed.
#[derive(Debug)]
pub(crate) struct NodeWatch {
    node: watch::Receiver<u64>,
    all: watch::Receiver<u64>,
}

impl NodeWatch {
    /// What came so far is seen: [`NodeWatch::changed`] waits for what comes next.
    pub(crate) fn seen(&mut self) {
        self.node.borrow_and_update();
        self.all.borrow_and_update();
    }

    /// Waits for a change; `false` once the index is gone.
    pub(crate) async fn changed(&mut self) -> bool {
        tokio::select! {
            r = self.node.changed() => r.is_ok(),
            r = self.all.changed() => r.is_ok(),
        }
    }
}

impl NodeIndex {
    /// Starts the index of `store`'s state on the current runtime.
    pub(crate) fn start(store: Store) -> Self {
        Self::start_with(store, Hooks::default())
    }

    fn start_with(store: Store, hooks: Hooks) -> Self {
        let (sync, sync_rx) = mpsc::channel(SYNC_QUEUE);
        let shared = Arc::new(Shared {
            state: RwLock::new(State {
                status: Status::Building,
                world: World::default(),
            }),
            all: watch::Sender::new(0),
            nodes: Mutex::default(),
            sync,
        });
        let task = tokio::spawn(run(store, shared.clone(), sync_rx, hooks));
        Self {
            shared,
            _task: Arc::new(Task(task.abort_handle())),
        }
    }

    /// Wakes on what may change `node`'s set (and its identity), from now on.
    pub(crate) fn watch(&self, node: &Name) -> NodeWatch {
        let node = self
            .shared
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(node.clone())
            .or_insert_with(|| watch::Sender::new(0))
            .subscribe();
        NodeWatch {
            node,
            all: self.shared.all.subscribe(),
        }
    }

    /// Wakes `node`'s streams.
    pub(crate) fn wake(&self, node: &Name) {
        self.shared.wake(Touched {
            all: false,
            nodes: BTreeSet::from([node.clone()]),
        });
    }

    /// Waits until the index is ready and holds every change written before this call; `false`
    /// if it is unavailable.
    pub(crate) async fn sync(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.shared.sync.send(tx).await.is_err() {
            return false;
        }
        rx.await.is_ok()
    }

    /// What a stream of `node`, whose certificate is `cert`, has now.
    pub(crate) fn view(&self, node: &Name, cert: &[u8]) -> View {
        let st = self.shared.read();
        match st.status {
            Status::Building => View::Wait,
            Status::Unavailable => View::Unavailable,
            Status::Ready => match st.world.admits(node, cert) {
                Err(s) => View::Refused(s),
                Ok(()) => View::Ready(st.world.set_for(node)),
            },
        }
    }

    /// A heartbeat of `node` with `cert`, from the index: the node's identity must admit the
    /// certificate and the node be registered, as of every change written before it. `None` if
    /// the index cannot tell now (being built, unavailable): ask the store.
    pub(crate) async fn heartbeat(
        &self,
        node: &Name,
        cert: &[u8],
    ) -> Option<Result<(), tonic::Status>> {
        if !tokio::time::timeout(HEARTBEAT_SYNC, self.sync())
            .await
            .unwrap_or(false)
        {
            return None;
        }
        let st = self.shared.read();
        if st.status != Status::Ready {
            return None;
        }
        Some(st.world.admits(node, cert).and_then(|()| {
            if st.world.registered(node) {
                Ok(())
            } else {
                Err(tonic::Status::failed_precondition("register first"))
            }
        }))
    }

    /// `node`'s set now, if the index is ready.
    #[cfg(test)]
    pub(crate) fn set_for(&self, node: &Name) -> Option<NodeSet> {
        let st = self.shared.read();
        (st.status == Status::Ready).then(|| st.world.set_for(node))
    }
}

/// What the task does next.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Go,
    Rebuild,
    Stop,
}

/// Applies a change that the read at `applied` does not hold.
fn apply_event(e: Event, layout: &Layout, applied: u64, shared: &Shared, hooks: &Hooks) {
    if e.revision <= applied || hooks.deaf() {
        return;
    }
    let touched = shared
        .write()
        .world
        .apply(layout, &e.key, e.value.as_deref().map(Vec::as_slice));
    shared.wake(touched);
}

/// Applies the changes already queued.
fn drain(
    watch: &mut torngat_store::Watch,
    layout: &Layout,
    applied: u64,
    shared: &Shared,
    hooks: &Hooks,
) -> Next {
    if hooks.lagged() {
        return Next::Rebuild;
    }
    loop {
        match watch.try_next() {
            None => return Next::Go,
            Some(Ok(e)) => apply_event(e, layout, applied, shared, hooks),
            Some(Err(StoreError::Closed)) => return Next::Stop,
            Some(Err(e)) => {
                tracing::info!(error = %e, "the node index is rebuilt");
                return Next::Rebuild;
            }
        }
    }
}

async fn run(
    store: Store,
    shared: Arc<Shared>,
    mut sync_rx: mpsc::Receiver<oneshot::Sender<()>>,
    hooks: Hooks,
) {
    let _gone = Gone(shared.clone());
    let layout = match Layout::new() {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "the node index has no key layout");
            return;
        }
    };
    let prefixes = layout.all();
    // Syncs that came while it was being built: answered once it is ready.
    let mut waiting: Vec<oneshot::Sender<()>> = Vec::new();
    loop {
        shared.set_status(Status::Building);
        // Opened before the read: nothing written after the read is missed.
        let mut watch = store.watch_any(prefixes.clone());
        hooks.at(Point::Subscribed).await;
        let (rows, applied) = match store.read_prefixes(&prefixes).await {
            Ok(r) => r,
            Err(StoreError::Closed) => return,
            Err(e) => {
                tracing::warn!(error = %e, "the node index cannot be read: assignment streams end until it is");
                shared.set_status(Status::Unavailable);
                waiting.clear();
                // Syncs meanwhile are refused.
                let refuse = async { while sync_rx.recv().await.is_some() {} };
                let _ = tokio::time::timeout(RETRY, refuse).await;
                continue;
            }
        };
        let applied = applied.unwrap_or(0);
        shared.write().world = World::build(&layout, rows);
        hooks.at(Point::Read).await;
        match drain(&mut watch, &layout, applied, &shared, &hooks) {
            Next::Go => {}
            Next::Rebuild => continue,
            Next::Stop => return,
        }
        shared.set_status(Status::Ready);
        for w in waiting.drain(..) {
            let _ = w.send(());
        }
        let next = loop {
            tokio::select! {
                biased;
                w = sync_rx.recv() => {
                    let Some(w) = w else { break Next::Stop };
                    match drain(&mut watch, &layout, applied, &shared, &hooks) {
                        Next::Go => { let _ = w.send(()); }
                        next => { waiting.push(w); break next; }
                    }
                }
                e = watch.next() => match e {
                    Ok(e) => apply_event(e, &layout, applied, &shared, &hooks),
                    Err(StoreError::Closed) => break Next::Stop,
                    Err(e) => {
                        tracing::info!(error = %e, "the node index is rebuilt");
                        break Next::Rebuild;
                    }
                },
                () = hooks.woken() => if hooks.lagged() {
                    break Next::Rebuild;
                },
            }
        };
        if next == Next::Stop {
            return;
        }
    }
}

// ---------- test hooks ----------

/// Where the task waits for a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// The watch is open, the read not made.
    Subscribed,
    /// The read is made, the changes since not applied, nothing served.
    Read,
}

/// Where a test hears that the task waits at a [`Point`], and lets it go on.
#[cfg(test)]
pub(crate) type Pause = mpsc::UnboundedSender<(Point, oneshot::Sender<()>)>;

/// Faults a test makes in the index's task.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Faults {
    /// Changes are taken from the watch and dropped, as if lost.
    pub deaf: std::sync::atomic::AtomicBool,
    /// Makes the task behave as if its watch lagged, at the next change it takes (or sync).
    pub lagged: std::sync::atomic::AtomicBool,
    /// Wakes the task to see `lagged`.
    pub wake: tokio::sync::Notify,
    /// Told at each [`Point`]; the task goes on once answered.
    pub pause: Mutex<Option<Pause>>,
}

#[derive(Debug, Clone, Default)]
struct Hooks(#[cfg(test)] Option<Arc<Faults>>);

impl Hooks {
    async fn at(&self, _point: Point) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            let tx = f
                .pause
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(tx) = tx {
                let (done, wait) = oneshot::channel();
                if tx.send((_point, done)).is_ok() {
                    let _ = wait.await;
                }
            }
        }
    }

    fn deaf(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.deaf.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    /// Whether the watch is to be taken as lagged (once).
    fn lagged(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.lagged.swap(false, std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    async fn woken(&self) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.wake.notified().await;
        }
        std::future::pending().await
    }
}

#[cfg(test)]
impl NodeIndex {
    pub(crate) fn start_faulty(store: Store, faults: Arc<Faults>) -> Self {
        Self::start_with(store, Hooks(Some(faults)))
    }
}

/// The full read the index replaces (the code that served every stream before it), kept as its
/// tests' oracle.
#[cfg(test)]
pub(crate) mod oracle {
    use super::*;

    /// What `node` would be sent by reading everything from the store.
    pub(crate) async fn set_for(store: &Store, node: &Name) -> Result<NodeSet, StoreError> {
        let instances = crate::service::assigned_to(store, node).await?;
        let storage = match storage::assigned_storage(store, node).await {
            Ok(st) => match crate::images::assigned_images(store, node).await {
                Ok((images, settings)) => Some((st, images, settings)),
                Err(_) => None,
            },
            Err(_) => None,
        };
        let networks = interfaces::assigned_networks(store, node).await.ok();
        Ok(NodeSet {
            instances,
            storage,
            networks,
        })
    }
}

#[cfg(test)]
mod tests;
