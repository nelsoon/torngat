//! The per-node assignment index: for each node, what reaches it (its instances, its pools and
//! the volumes on them with their types, the images it imports and the image settings, the
//! networks of its instances, the provider and host networks), kept in memory from one watch on
//! the store, so that an agent's assignment set is built without reading the store.
//!
//! - It is built by one linearizable read of everything that reaches nodes
//!   ([`torngat_store::Store::read_prefixes`]), taken after the watch was opened; the events at
//!   or below that read's applied index are already in it and are skipped, the others applied.
//! - Each applied change updates the rows it changes and wakes the streams of the nodes whose
//!   set it can change: an instance's node (before and after), a pool's node, the node of a
//!   volume's pool, an image's node, a host network's node, every node with an instance on a
//!   network, the nodes whose own egress address a provider network's allocations change. A
//!   change to what every node may get (a volume type, the image settings, a provider network
//!   other than its allocations) or to an object that does not decode wakes every stream. A
//!   change that leaves what nodes get of a network, provider network, volume type or the
//!   settings as it was (their status, etag, update time) wakes none.
//! - A watch that lagged, or a snapshot installed under it (both [`StoreError::WatchLagged`]),
//!   rebuilds it all with a new read: while it is rebuilt nothing is served, and no set is ever
//!   built from what was there before. A store that closes, a read that fails and a task that
//!   ends or panics make it unavailable: streams that look at it then end (`UNAVAILABLE`).
//! - It answers for this controller only while this replica is confirmed as the leader: the
//!   task confirms it (ReadIndex: a quorum acknowledges it, and the replica has applied what was
//!   committed before) for every batch of syncs and every [`CONFIRM_EVERY`]. A confirmation older
//!   than [`CONFIRMED_FOR`], a failed one, or a replica that knows of another leader makes
//!   [`NodeIndex::view`] unavailable and heartbeats read the store: a stream ends the next time
//!   it looks, and a failed confirmation wakes every stream to look.
//! - [`NodeIndex::sync`] answers after a confirmation started after it was called and once the
//!   index holds what the watch had queued by then: every write this replica answered before
//!   the call is in it (the store queues a change for its watchers before it answers its writer,
//!   and the confirmation waits until what was committed is applied). A stream's first set and
//!   a heartbeat answered from the index see those writes.
//!
//! The sets it builds equal those of the full read kept as its tests' oracle
//! (`node_index::oracle`, today's code), which its property test checks over generated store
//! histories.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use serde_json::error::Category;

use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};
use torngat_api::compute::Instance;
use torngat_api::image::{Image, ImagePhase};
use torngat_api::network::{HostNetwork, Network, NetworkSpec, NetworkStatus, ProviderNetwork};
use torngat_api::node::Node;
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{StoragePool, Volume, VolumePhase, VolumeType};
use torngat_api::{Name, Object, Scope};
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
#[derive(Clone, PartialEq, Eq)]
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

/// How many of each it holds, never what.
impl std::fmt::Debug for NodeSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let storage = self.storage.as_ref();
        f.debug_struct("NodeSet")
            .field("instances", &self.instances.as_ref().map(Vec::len))
            .field("pools", &storage.map(|s| s.0.pools.len()))
            .field("volumes", &storage.map(|s| s.0.volumes.len()))
            .field("volume_types", &storage.map(|s| s.0.volume_types.len()))
            .field("images", &storage.map(|s| s.1.len()))
            .field("networks", &self.networks.as_ref().map(Vec::len))
            .finish()
    }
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

struct Pool {
    node: Name,
    claimed: bool,
    uid: Uuid,
    bytes: Vec<u8>,
}

struct Vol {
    pool: Option<Uuid>,
    /// In a phase in which its node looks after it.
    sent: bool,
    volume_type: Name,
    bytes: Vec<u8>,
}

struct VType {
    name: Name,
    bytes: Option<Vec<u8>>,
}

struct Img {
    node: Option<Name>,
    importing: bool,
    bytes: Vec<u8>,
}

/// Every object that reaches nodes, decoded once, and the node identities' key hashes.
#[derive(Default)]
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
    nodes_by_uid: Groups<Uuid>,
    /// An identity's recorded key hash.
    identities: Table<String>,
    /// The keys whose value does not decode, logged at that revision (see [`World::noted`]).
    logged: HashMap<Key, u64>,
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

/// Decodes a stored value; on failure, only serde's class of error (its message can quote a
/// fragment of the value).
fn decode<T: serde::de::DeserializeOwned>(value: &[u8]) -> Result<T, Category> {
    serde_json::from_slice(value).map_err(|e| e.classify())
}

/// A row of a value that does not decode carries `()` (an instance's, whom it holds back).
fn unit<T>(r: Result<T, Category>) -> Result<T, ((), Category)> {
    r.map_err(|c| ((), c))
}

/// A network or provider network as a node gets it, without what [`interfaces::node_networks`]
/// strips: two that compare equal send the same thing.
fn visible<S: Clone>(o: &Object<S, NetworkStatus>) -> Object<S, NetworkStatus> {
    let mut o = o.clone();
    interfaces::strip(&mut o);
    o
}

impl World {
    /// The index of `rows`, read at one moment. `logged` is what an earlier index had logged
    /// (see [`World::noted`]), so that a rebuild logs nothing new.
    fn build(layout: &Layout, rows: Vec<(Key, Versioned)>, logged: HashMap<Key, u64>) -> Self {
        let mut w = Self::default();
        // Each raw value is dropped once its row is made (instances keep only what their node
        // gets, without SSH keys and user data).
        for (k, v) in rows {
            // Logged before at this revision: not again. Keys gone since are forgotten.
            if let Some(r) = logged.get(&k) {
                w.logged.insert(k.clone(), *r);
            }
            w.apply(layout, &k, Some(&v.value), v.revision);
        }
        w
    }

    /// `row`, with a value that does not decode logged once (its key and class of error, never
    /// the value), and not again until the key has another value.
    fn noted<T, B>(
        &mut self,
        key: &Key,
        revision: u64,
        row: Option<Result<T, (B, Category)>>,
    ) -> Option<Result<T, B>> {
        match row {
            Some(Err((b, class))) => {
                if self.logged.insert(key.clone(), revision) != Some(revision) {
                    tracing::error!(key = key.as_str(), revision, class = ?class,
                        "an object does not decode: what depends on it is held or marked unavailable");
                }
                Some(Err(b))
            }
            row => {
                self.logged.remove(key);
                row.map(|r| r.map_err(|(b, _)| b))
            }
        }
    }

    /// Applies the change of `key` to `value` (`None`: deleted) at `revision`.
    fn apply(
        &mut self,
        layout: &Layout,
        key: &Key,
        value: Option<&[u8]>,
        revision: u64,
    ) -> Touched {
        let mut t = Touched::default();
        let Some(kind) = layout.kind(key) else {
            return t;
        };
        match kind {
            Kind::Instance => {
                let row = value.map(instance_row);
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.instances,
                    Self::link_instance,
                    |_, _| false,
                );
            }
            Kind::Pool => {
                let row = value.map(|v| {
                    unit(decode::<StoragePool>(v).map(|p| Pool {
                        node: p.spec.node,
                        claimed: p.status.claimed,
                        uid: p.metadata.uid,
                        bytes: v.to_vec(),
                    }))
                });
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.pools,
                    Self::link_pool,
                    |_, _| false,
                );
            }
            Kind::Volume => {
                let row = value.map(|v| {
                    unit(decode::<Volume>(v).map(|vol| Vol {
                        pool: vol.status.pool.map(|p| p.uid),
                        sent: matches!(
                            vol.status.phase,
                            VolumePhase::Placed | VolumePhase::Ready | VolumePhase::Deleting
                        ),
                        volume_type: vol.spec.volume_type,
                        bytes: v.to_vec(),
                    }))
                });
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.volumes,
                    Self::link_volume,
                    |_, _| false,
                );
            }
            Kind::VolumeType => {
                let row = value.map(|v| {
                    unit(decode::<VolumeType>(v).map(|ty| VType {
                        name: ty.metadata.name.clone(),
                        bytes: storage::type_for_node(ty),
                    }))
                });
                let row = self.noted(key, revision, row);
                let same = matches!((&row, self.volume_types.rows.get(key)),
                    (Some(Ok(a)), Some(Ok(b))) if a.name == b.name && a.bytes == b.bytes);
                self.volume_types.replace(key, row);
                // What reaches nodes of it changed: every node that may use it builds its set again.
                t.all = !same;
            }
            Kind::Settings => {
                let row = value.map(|v| {
                    unit(
                        decode::<ImageSettings>(v)
                            .and_then(|s| serde_json::to_vec(&s).map_err(|e| e.classify())),
                    )
                });
                let row = self.noted(key, revision, row);
                t.all = row != self.settings;
                self.settings = row;
            }
            Kind::Image => {
                let row = value.map(|v| {
                    unit(decode::<Image>(v).map(|i| Img {
                        importing: i.status.phase == ImagePhase::Importing
                            && i.metadata.delete_time.is_none(),
                        node: i.status.node,
                        bytes: v.to_vec(),
                    }))
                });
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.images,
                    Self::link_image,
                    |_, _| false,
                );
            }
            Kind::Network => {
                let row = value.map(|v| unit(decode::<Network>(v)));
                let row = self.noted(key, revision, row);
                // Its status (addresses given to instances) does not reach nodes.
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.networks,
                    Self::link_network,
                    |a, b| visible(a) == visible(b),
                );
            }
            Kind::Provider => {
                let row = value.map(|v| unit(decode::<ProviderNetwork>(v)));
                let row = self.noted(key, revision, row);
                let old = self.providers.replace(key, row);
                match (old, self.providers.rows.get(key)) {
                    (Some(Ok(a)), Some(Ok(b))) if visible(&a) == visible(b) => {
                        // Only its addresses changed: of those, nodes get their own egress
                        // address only. The nodes whose entry changed are woken.
                        let (a, b) = (&a.status.allocations, &b.status.allocations);
                        let changed: BTreeSet<Uuid> = a
                            .iter()
                            .chain(b)
                            .filter(|(ip, u)| a.get(ip) != Some(u) || b.get(ip) != Some(u))
                            .map(|(_, u)| *u)
                            .collect();
                        for u in changed {
                            for k in self.nodes_by_uid.get(&u) {
                                t.node(self.nodes.ok(k).map(|(name, _)| name));
                            }
                        }
                    }
                    (None, None) => {}
                    // Made, removed, changed in what nodes get, or not decoding: it can be any
                    // node's egress network or named by any node's networks.
                    _ => t.all = true,
                }
            }
            Kind::Host => {
                let row = value.map(|v| unit(decode::<HostNetwork>(v)));
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.hosts,
                    Self::link_host,
                    |_, _| false,
                );
            }
            Kind::Node => {
                let row = value
                    .map(|v| unit(decode::<Node>(v).map(|n| (n.metadata.name, n.metadata.uid))));
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.nodes,
                    Self::link_node,
                    |_, _| false,
                );
            }
            Kind::Identity => {
                let row = value
                    .map(|v| unit(decode::<torngat_pki::NodeIdentity>(v).map(|i| i.spki_sha256)));
                let row = self.noted(key, revision, row);
                self.identities.replace(key, row);
                // Its node's streams check it again.
                let name = key.as_str().rsplit('/').next().unwrap_or_default();
                t.node(Name::new(name).ok().as_ref());
            }
        }
        t
    }

    /// Replaces `key`'s row in the table `table` picks: the old row is unlinked from its groups
    /// and the new one linked, each noting the nodes it touches, unless both decode and `same`
    /// says that nothing of it reaches nodes differently (then they are linked again quietly).
    fn swap<T, B>(
        &mut self,
        key: &Key,
        row: Option<Result<T, B>>,
        t: &mut Touched,
        table: fn(&mut Self) -> &mut Table<T, B>,
        link: fn(&mut Self, &Key, &Result<T, B>, bool, &mut Touched),
        same: fn(&T, &T) -> bool,
    ) {
        let old = table(self).replace(key, None);
        let mut quiet = Touched::default();
        let t = match (&old, &row) {
            (Some(Ok(a)), Some(Ok(b))) if same(a, b) => &mut quiet,
            _ => t,
        };
        if let Some(old) = old {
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
            Ok((name, uid)) => {
                self.nodes_named.set(name.clone(), key, add);
                self.nodes_by_uid.set(*uid, key, add);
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

/// An instance's row. It is decoded as the full read decodes it (from the stored bytes, so that
/// exactly the same values fail), and its node's form is made from those bytes: a second parse,
/// as a JSON value, because the node gets the stored fields as they are, in their order, less
/// what only its guest needs.
fn instance_row(v: &[u8]) -> Result<Inst, (Hold, Category)> {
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
            Err((hold, e.classify()))
        }
    }
}

// ---------- the task and its handle ----------

/// How many syncs may wait for the index.
const SYNC_QUEUE: usize = 4096;

/// How long a heartbeat waits for the index before it reads the store instead.
const HEARTBEAT_SYNC: Duration = Duration::from_secs(2);

/// How often the task confirms, while it serves, that this replica is the leader.
const CONFIRM_EVERY: Duration = Duration::from_secs(1);

/// How long one confirmation may take: a leader cut off from its quorum may wait for it forever.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(1);

/// A confirmation older than this is not taken: streams end, heartbeats ask the store.
const CONFIRMED_FOR: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Building,
    Ready,
    /// Not read, or gone: streams end.
    Unavailable,
}

struct State {
    status: Status,
    world: World,
    /// When this replica was last confirmed as the leader (a quorum acknowledged it), if the
    /// last try did; taken before the try started.
    confirmed: Option<Instant>,
}

struct Shared {
    state: RwLock<State>,
    /// Changed on every change of status or leadership and for changes that may touch every
    /// node.
    all: watch::Sender<u64>,
    /// Changed for changes that touch one node, for the nodes that have a stream.
    nodes: Mutex<HashMap<Name, watch::Sender<u64>>>,
    sync: mpsc::Sender<oneshot::Sender<()>>,
    store: Store,
    hooks: Hooks,
}

impl Shared {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn wake_all(&self) {
        self.all.send_modify(|g| *g = g.wrapping_add(1));
    }

    fn set_status(&self, status: Status) {
        self.write().status = status;
        self.wake_all();
    }

    /// Records a confirmation started at `at`, or (`None`) one that failed; streams are woken
    /// when it goes from one to the other.
    fn set_confirmed(&self, at: Option<Instant>) {
        let was = std::mem::replace(&mut self.write().confirmed, at);
        if was.is_some() != at.is_some() {
            if at.is_none() {
                tracing::warn!(
                    "this controller is not confirmed as the leader: assignment streams end, heartbeats read the store"
                );
            }
            self.wake_all();
        }
    }

    /// Whether the index may answer for this replica now: ready, confirmed as the leader less
    /// than [`CONFIRMED_FOR`] ago, and not knowing of another leader since.
    fn serving(&self, st: &State) -> bool {
        st.status == Status::Ready
            && st.confirmed.is_some_and(|t| t.elapsed() < CONFIRMED_FOR)
            && self.store.believes_leader()
            && !self.hooks.not_leader()
    }

    fn wake(&self, t: Touched) {
        if t.all {
            self.wake_all();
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
#[derive(Clone)]
pub(crate) struct NodeIndex {
    shared: Arc<Shared>,
    _task: Arc<Task>,
}

/// Its state only: never an object, a key hash or a node's set.
impl std::fmt::Debug for NodeIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.shared.read();
        f.debug_struct("NodeIndex")
            .field("status", &st.status)
            .field("confirmed", &st.confirmed)
            .finish_non_exhaustive()
    }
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
                confirmed: None,
            }),
            all: watch::Sender::new(0),
            nodes: Mutex::default(),
            sync,
            store,
            hooks,
        });
        let task = tokio::spawn(run(shared.clone(), sync_rx));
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

    /// Waits until the index is ready, this replica is confirmed as the leader by a quorum after
    /// the call, and the index holds every change this replica had committed before that
    /// confirmation (so every write it answered before the call); `false` if it is unavailable
    /// or not the leader.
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
            Status::Ready if !self.shared.serving(&st) => View::Unavailable,
            Status::Ready => match st.world.admits(node, cert) {
                Err(s) => View::Refused(s),
                Ok(()) => View::Ready(st.world.set_for(node)),
            },
        }
    }

    /// A heartbeat of `node` with `cert`, from the index: the certificate must be valid, the
    /// node's identity admit it and the node be registered, as of a [`NodeIndex::sync`] made for
    /// it. `None` if the index cannot tell now (being built, unavailable, not confirmed as the
    /// leader, or slower than [`HEARTBEAT_SYNC`]): ask the store.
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
        if !self.shared.serving(&st) {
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
fn apply_event(e: Event, layout: &Layout, applied: u64, shared: &Shared) {
    if e.revision <= applied || shared.hooks.deaf() {
        return;
    }
    let touched = shared.write().world.apply(
        layout,
        &e.key,
        e.value.as_deref().map(Vec::as_slice),
        e.revision,
    );
    shared.wake(touched);
}

/// Applies the changes already queued.
fn drain(watch: &mut torngat_store::Watch, layout: &Layout, applied: u64, shared: &Shared) -> Next {
    if shared.hooks.lagged() {
        return Next::Rebuild;
    }
    loop {
        match watch.try_next() {
            None => return Next::Go,
            Some(Ok(e)) => apply_event(e, layout, applied, shared),
            Some(Err(StoreError::Closed)) => return Next::Stop,
            Some(Err(e)) => {
                tracing::info!(error = %e, "the node index is rebuilt");
                return Next::Rebuild;
            }
        }
    }
}

/// Confirms that this replica is the leader (a quorum acknowledges it) and that it has applied
/// everything committed before: then what its watch has queued is all there is.
async fn confirm(shared: &Shared) -> bool {
    !shared.hooks.not_leader()
        && matches!(
            tokio::time::timeout(CONFIRM_TIMEOUT, shared.store.confirm_leader()).await,
            Ok(Ok(()))
        )
}

async fn run(shared: Arc<Shared>, mut sync_rx: mpsc::Receiver<oneshot::Sender<()>>) {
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
        let mut watch = shared.store.watch_any(prefixes.clone());
        shared.hooks.at(Point::Subscribed).await;
        let read_at = Instant::now();
        let (rows, applied) = match shared.store.read_prefixes(&prefixes).await {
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
        // Built away from the runtime's workers: it decodes every object.
        let logged = std::mem::take(&mut shared.write().world.logged);
        let l = layout.clone();
        match tokio::task::spawn_blocking(move || World::build(&l, rows, logged)).await {
            Ok(world) => shared.write().world = world,
            Err(e) => {
                tracing::error!(error = %e, "the node index could not be built");
                return;
            }
        }
        shared.hooks.at(Point::Read).await;
        match drain(&mut watch, &layout, applied, &shared) {
            Next::Go => {}
            Next::Rebuild => continue,
            Next::Stop => return,
        }
        // The read was linearizable: a confirmation as of its start.
        shared.set_confirmed(Some(read_at));
        shared.set_status(Status::Ready);
        for w in waiting.drain(..) {
            let _ = w.send(());
        }
        let mut tick = tokio::time::interval(CONFIRM_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.reset();
        let next = loop {
            tokio::select! {
                biased;
                w = sync_rx.recv() => {
                    let Some(w) = w else { break Next::Stop };
                    // One confirmation answers every sync queued by now.
                    let mut batch = vec![w];
                    while let Ok(w) = sync_rx.try_recv() {
                        batch.push(w);
                    }
                    let at = Instant::now();
                    if !confirm(&shared).await {
                        // Refused: their callers ask the store, or end.
                        shared.set_confirmed(None);
                        continue;
                    }
                    shared.set_confirmed(Some(at));
                    match drain(&mut watch, &layout, applied, &shared) {
                        Next::Go => batch.into_iter().for_each(|w| { let _ = w.send(()); }),
                        next => { waiting.extend(batch); break next; }
                    }
                }
                _ = tick.tick() => {
                    let at = Instant::now();
                    let ok = confirm(&shared).await;
                    shared.set_confirmed(ok.then_some(at));
                }
                e = watch.next() => match e {
                    Ok(e) => apply_event(e, &layout, applied, &shared),
                    Err(StoreError::Closed) => break Next::Stop,
                    Err(e) => {
                        tracing::info!(error = %e, "the node index is rebuilt");
                        break Next::Rebuild;
                    }
                },
                () = shared.hooks.woken() => if shared.hooks.lagged() {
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
    /// Makes the index take this replica for one that is not the leader: its confirmations fail.
    pub not_leader: std::sync::atomic::AtomicBool,
}

#[derive(Clone, Default)]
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

    fn not_leader(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.not_leader.load(std::sync::atomic::Ordering::SeqCst);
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
