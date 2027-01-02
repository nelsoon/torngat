//! The per-node index: for each node, what reaches it (its instances, its pools and
//! the volumes on them with their types, the images it imports and the image settings, the
//! networks of its instances, the provider and host networks), kept in memory from one watch on
//! the store, so that a node's `Sync` stream is served without reading the store.
//!
//! - It is built by one linearizable read of everything that reaches nodes
//!   ([`torngat_store::Store::read_prefixes`]), taken after the watch was opened; the events at
//!   or below that read's applied index are already in it and are skipped, the others applied.
//! - Each applied change updates the rows it changes and wakes the streams of the nodes whose
//!   set it can change: an instance's node (before and after), a pool's node, the node of a
//!   volume's pool, an image's node, a host network's node, every node with an instance on a
//!   network, the nodes whose own egress address a provider network's allocation record changes
//!   (`torngat_seam::allocations`, #144 S2-4n). A change to what every node may get (a volume
//!   type, the image settings, a provider network) or to an object or record that does not
//!   decode wakes every stream. A change that leaves what nodes get of a network, provider
//!   network, volume type or the settings as it was (their status, etag, update time) wakes none.
//! - [`NodeIndex::sync`] answers after a confirmation started after it was called, once the
//!   index's watch holds every change up to the confirmation's read index ([`Feed::reached`]) and
//!   the index applied them: every write answered before the call, by whichever program, is in it.
//!   In the store's own process the watch holds them at once; over the seam's socket it is another
//!   stream than the confirmation, and says so with a mark. A watch that is not there within the
//!   confirmation's own bounds ([`WATCH_LEAST`] after its answer at least) makes it a late one. What
//!   the watch brought is applied all the same. A stream's first set and a heartbeat answered
//!   from the index see those writes.
//! - Its task takes the watch's changes into a queue of its own while it reads, builds or waits
//!   for a confirmation, so that the store's buffer (4,096 changes per watcher) does not run over
//!   meanwhile; that queue is bounded ([`FEED_CHANGES`], [`FEED_BYTES`]), and read before the
//!   watch, by the same task, so changes keep their order. A
//!   watch that lagged, a queue that ran over, or a snapshot installed under the watch (all
//!   [`StoreError::WatchLagged`]) rebuilds it all with a new read: while it is rebuilt nothing is
//!   served, and no set is ever built from what was there before. Rebuilds that keep failing are
//!   logged (at the third, then at 8, 16, 32...). A store that closes, a read that fails and a
//!   task that ends or panics make it unavailable: streams that look at it then end
//!   (`UNAVAILABLE`). A task that panicked is started again, after 1 s, doubling up to 60 s.
//! - It answers for this controller only while this replica is confirmed as the leader: the
//!   task confirms it ([`Store::confirm_leader_within`]: ReadIndex, a quorum acknowledges it within
//!   [`CONFIRM_QUORUM`], and the replica applies what was committed before within
//!   [`CONFIRM_APPLY`]) for every batch of syncs and every [`CONFIRM_EVERY`]. It serves while the
//!   last confirmation is younger than [`CONFIRMED_FOR`]. A confirmation that is only late (no
//!   quorum answer, a slow apply, a watch that is behind) changes nothing at once: once the last
//!   success is older than [`CONFIRMED_FOR`], streams are sent nothing and heartbeats read the
//!   store, and once it is older than [`CONFIRM_GRACE`] streams end. A definite answer (another leader, or the replica
//!   knows of one; Raft stopped) ends them at once. Every change of what it may do wakes every
//!   stream.
//! - A stream that ends because this replica no longer serves ends with the refusal of a
//!   controller that does not lead, which names the leader when known ([`NodeIndex::lost`]).
//!   While no leader can be named (an election; a leader whose record is not applied yet; this
//!   replica told it does not lead while its Raft state still says it does, as during a
//!   hand-over) it first waits, at most the bound its caller gives (the store's longest election
//!   timeout), so the node is told where to go. That wait is one per loss, shared by every
//!   stream, and ends once a leader is named, this replica is confirmed as the leader again, the
//!   bound passes or the store closes.
//!
//! The sets it builds equal those of the full read kept as its tests' oracle
//! (`node_index::oracle`, today's code), which its property test checks over generated store
//! histories.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::net::Ipv4Addr;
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
// What the index may do for this replica, as leader: it serves while `Lead::Serving`; while
// `Lead::Waiting` it sends nothing, and heartbeats read the store; once `Lead::Lost` streams end.
// As a voting member that does not lead (7d): while its copy follows the leader (`Follow`).
use torngat_api::settings::{NodeStreams, NodeWrites, StreamsFrom};
use torngat_members::leader::{Current, Follow, Lead, Wants};
use torngat_seam::allocations::Allocations;
use torngat_seam::holds::{self, Suspended};
use torngat_seam::record::{self, Scoped};
use torngat_seam::{Reach, Seam, Toward, reach};
#[cfg(test)]
use torngat_store::Store;
use torngat_store::{
    Event, Key, KeyError, Leadership as _, Prefix, StoreError, Unconfirmed, Versioned,
};
use uuid::Uuid;

use crate::sync_plan::ObjectKey;

#[cfg(test)]
use crate::storage::AssignedStorage;
use crate::{identity, interfaces, keys, storage};

/// How long the index waits before it reads again after a read that failed.
const RETRY: Duration = Duration::from_secs(1);

/// Storage a node gets: its pools, volumes and volume types; the images it imports; the image
/// settings.
#[cfg(test)]
pub(crate) type NodeStorage = (AssignedStorage, Vec<Vec<u8>>, Vec<u8>);

/// What a node is wanted to hold, as whole lists, encoded as it gets it: the form of the full read
/// kept as the tests' oracle, which the index's objects ([`World::set_for`], and per object
/// `sync`) must equal.
#[cfg(test)]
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
    /// What it is told of the suspensions; `None` while its own record does not decode.
    pub holds: Option<Vec<u8>>,
}

/// How many of each it holds, never what.
#[cfg(test)]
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
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Held;

/// What the index has for a node's stream now.
#[derive(Debug)]
pub(crate) enum View {
    /// Being built or rebuilt: wait to be woken.
    Wait,
    /// The index cannot be used, or this replica, as a member that does not lead, serves this node
    /// no stream (a member of the store, #144 7d-2): end the stream.
    Unavailable,
    /// The node's identity no longer admits its certificate: end the stream with this.
    Refused(tonic::Status),
    /// Serve, under the rule of the leader or of a member that does not lead.
    Ready(As),
}

/// Under whose rule this replica serves nodes' streams now ([`Serves`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum As {
    /// Confirmed as the leader lately ([`Lead::Serving`]).
    Leader,
    /// A voting member that does not lead, its copy current with the leader (7d).
    Follower,
}

/// What this replica may do with nodes' streams now (7d, spec 4.3), from its index, its two
/// halves of [`Current`] and the cluster's setting: [`decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Serves {
    /// Open streams, send answers and changes, answer heartbeats from the index.
    Serve(As),
    /// Open nothing and send nothing; streams wait to be woken.
    Wait,
    /// Streams end; none is opened.
    End,
}

/// What the follower's half of [`decide`] needs: the cluster's setting, whether this replica is a
/// voter of the store's effective membership, its copy's state as a caller that wants the
/// current state sees it (`Follow::under(.., Wants::Current)`: not fresh while no leader is
/// known), and whether its last complete read of the node identities (or its build) is recent
/// (Q158 b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Following {
    pub voters: bool,
    pub votes: bool,
    pub follow: Follow,
    pub identities_read: bool,
}

/// The rule of 7d (spec 4.3), pure: **serve** while the index is ready and either this replica
/// is confirmed as the leader lately, or the setting is `voters`, it votes, its identities were
/// read lately and its copy is fresh; **wait** otherwise while the index is being built, the
/// leader's confirmation is only late, or the follower's condition holds but for a copy behind;
/// **end** otherwise.
pub(crate) fn decide(status: Status, lead: Lead, f: Following) -> Serves {
    let follower = f.voters && f.votes && f.identities_read;
    match (status, lead) {
        (Status::Unavailable, _) => Serves::End,
        (Status::Ready, Lead::Serving) => Serves::Serve(As::Leader),
        (Status::Ready, _) if follower && f.follow == Follow::Fresh => Serves::Serve(As::Follower),
        (Status::Building, _) | (Status::Ready, Lead::Waiting) => Serves::Wait,
        (Status::Ready, _) if follower && f.follow == Follow::Behind => Serves::Wait,
        (Status::Ready, _) => Serves::End,
    }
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
    /// A provider network's address allocations (`torngat_seam::allocations`, #144 S2-4n): of
    /// them a node gets only its own NAT address on the egress network.
    Allocations,
    Host,
    Node,
    Identity,
    History,
    Member,
    /// A member's pinned peer key (`torngat_members::peerkeys`).
    PeerKey,
    /// Where nodes take their `Sync` stream ([`NodeStreams`], 7d).
    Streams,
    /// The node write budget's setting ([`NodeWrites`], #158): what the control service's budget
    /// runs on ([`NodeIndex::node_writes`]); it reaches no node.
    Writes,
    /// A removal record of `compute` (`torngat_members::removal`, #240 RR-6): what a node is
    /// told of the removal of its role.
    Removal,
    /// The operator's suspension of an organization or a project (`torngat_seam::holds`, #552).
    Suspension,
}

/// Where each kind is stored.
#[derive(Debug, Clone)]
struct Layout {
    prefixes: Vec<(Kind, Prefix)>,
    settings: Key,
    history: Key,
    streams: Key,
    writes: Key,
}

impl Layout {
    fn new() -> Result<Self, KeyError> {
        let settings = keys::image_settings()?;
        let streams = keys::node_streams()?;
        let writes = keys::node_writes()?;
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
                (Kind::Allocations, keys::all_provider_allocations()?),
                (Kind::Host, keys::host_networks()?),
                (Kind::Node, keys::nodes()?),
                (Kind::Identity, keys::node_identities()?),
                (Kind::History, keys::sync_history_prefix()?),
                (Kind::Member, torngat_members::records_prefix()?),
                (Kind::PeerKey, torngat_members::pins_prefix()?),
                (Kind::Streams, Prefix::from(&streams)),
                (Kind::Writes, Prefix::from(&writes)),
                (Kind::Removal, torngat_members::removal::removals_prefix()?),
                (Kind::Suspension, holds::prefix()?),
            ],
            settings,
            history: keys::sync_history()?,
            streams,
            writes,
        })
    }

    /// The prefix of `kind` (one of [`Layout::new`]'s).
    fn prefix(&self, kind: Kind) -> Option<&Prefix> {
        self.prefixes
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, p)| p)
    }

    fn all(&self) -> Vec<Prefix> {
        self.prefixes.iter().map(|(_, p)| p.clone()).collect()
    }

    fn kind(&self, key: &Key) -> Option<Kind> {
        let (kind, _) = self.prefixes.iter().find(|(_, p)| key.has_prefix(p))?;
        // The settings and the history are one key each; nothing else under them is read.
        match kind {
            Kind::Settings => (*key == self.settings).then_some(*kind),
            Kind::History => (*key == self.history).then_some(*kind),
            Kind::Streams => (*key == self.streams).then_some(*kind),
            Kind::Writes => (*key == self.writes).then_some(*kind),
            _ => Some(*kind),
        }
    }
}

/// Keys grouped by a value of their rows.
struct Groups<G>(HashMap<G, BTreeSet<Key>>);

impl<G> Default for Groups<G> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

/// A reference to a node by its name and its unique id (#181): what an object's `node` and
/// `node_uid` say. An object is on a node only while the node's record under that name holds that
/// id; one without an id is in no group.
type NodeRef = (Name, Uuid);

impl Groups<NodeRef> {
    /// The keys of the objects on the node `name` whose record holds `uid` (`None`: no record that
    /// decodes, so nothing is on it).
    fn on(&self, name: &Name, uid: Option<Uuid>) -> impl Iterator<Item = &Key> {
        uid.and_then(|u| self.0.get(&(name.clone(), u)))
            .into_iter()
            .flatten()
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

    fn get<'a>(&'a self, g: &G) -> impl Iterator<Item = &'a Key> + use<'a, G> {
        self.0.get(g).into_iter().flatten()
    }

    fn any(&self, g: &G) -> bool {
        self.0.contains_key(g)
    }
}

/// Whether the object at `key` is the one used of those that say `uid` (#571): no other reaches a node.
fn is_used(by_uid: &Groups<Uuid>, uid: Uuid, key: &Key) -> bool {
    record::used(by_uid.get(&uid)) == Some(key)
}

/// The other objects that say the `uid` of the one at `key`: which one is used changes with it.
fn others<'a>(by_uid: &'a Groups<Uuid>, uid: Uuid, key: &'a Key) -> impl Iterator<Item = &'a Key> {
    by_uid.get(&uid).filter(move |k| *k != key)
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
    node_uid: Option<Uuid>,
    /// The networks of its interfaces, in its project.
    networks: Vec<(Scope, Name)>,
    has_disks: bool,
    /// As its node gets it.
    bytes: Arc<[u8]>,
    uid: Uuid,
    /// The store revision of its key.
    rev: u64,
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
    node_uid: Option<Uuid>,
    claimed: bool,
    uid: Uuid,
    bytes: Arc<[u8]>,
    rev: u64,
}

struct Vol {
    pool: Option<Uuid>,
    /// In a phase in which its node looks after it.
    sent: bool,
    volume_type: Name,
    bytes: Arc<[u8]>,
    uid: Uuid,
    rev: u64,
}

struct VType {
    name: Name,
    bytes: Option<Arc<[u8]>>,
    uid: Uuid,
    rev: u64,
}

struct Img {
    node: Option<Name>,
    node_uid: Option<Uuid>,
    importing: bool,
    bytes: Arc<[u8]>,
    uid: Uuid,
    rev: u64,
}

/// A member record of the store's Raft group, as the index keeps it: what a node is told of its
/// membership comes from it.
pub(crate) struct MemberRow {
    id: torngat_store::NodeId,
    record: torngat_members::Record,
    /// The store revision of its key.
    rev: u64,
}

/// A node record, as far as nodes need it.
struct NodeRow {
    /// The name its key holds (#181: the record under a node's key is that node's, as the
    /// guarded writes and the full reads take it; what its metadata says is not looked at).
    name: Name,
    uid: Uuid,
    /// What its node is told of its roles ([`World::roles_of`]).
    roles: BTreeSet<torngat_api::node::Role>,
    /// Whether its node registered ([`World::registered`]).
    phase: torngat_api::node::NodePhase,
}

/// A removal record of `compute`, as far as its node is told of it ([`World::roles_of`]).
struct RemovalRow {
    number: u64,
    /// Its force has started (`force_started` stored): only then is the node told `forced`.
    started: bool,
    over: bool,
}

/// A node identity, as far as the index checks callers with it: its recorded key hash and the
/// node's unique id (`None`: an identity of an earlier release, which admits no one, #181).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentityRow {
    spki: String,
    uid: Option<Uuid>,
}

impl IdentityRow {
    fn of(i: torngat_pki::NodeIdentity) -> Self {
        Self {
            spki: i.spki_sha256,
            uid: i.node_uid,
        }
    }
}

/// Every object that reaches nodes, decoded once, and the node identities' key hashes and ids.
#[derive(Default)]
pub(crate) struct World {
    instances: Table<Inst, Hold>,
    instances_on: Groups<NodeRef>,
    instances_with: Groups<(Scope, Name)>,
    instances_held: Groups<Option<Name>>,
    instances_by_uid: Groups<Uuid>,
    pools: Table<Pool>,
    pools_on: Groups<NodeRef>,
    pools_by_uid: Groups<Uuid>,
    volumes: Table<Vol>,
    volumes_on: Groups<Uuid>,
    volumes_by_uid: Groups<Uuid>,
    volume_types: Table<VType>,
    /// `None`: not stored (the defaults).
    settings: Option<Result<Arc<[u8]>, ()>>,
    /// The revision nodes get the settings at: their key's, or, while they are not stored, the
    /// revision at which that was seen (their delete, or the read the index was built from), so
    /// that it never goes back.
    settings_rev: u64,
    images: Table<Img>,
    images_on: Groups<NodeRef>,
    images_by_uid: Groups<Uuid>,
    networks: Table<Network>,
    networks_named: Groups<(Scope, Name)>,
    providers: Table<ProviderNetwork>,
    /// The provider networks' allocation records, by key.
    allocations: Table<Allocations>,
    hosts: Table<HostNetwork>,
    hosts_on: Groups<NodeRef>,
    /// The node records.
    nodes: Table<NodeRow>,
    nodes_by_uid: Groups<Uuid>,
    /// An identity's recorded key hash and node id.
    identities: Table<IdentityRow>,
    /// The member records (`torngat_members`), by key, and by their node.
    members: Table<MemberRow>,
    members_of: Groups<Name>,
    /// The peer keys pinned for the members (`torngat_members::peerkeys`), by key: the SHA-256
    /// and the revision of its key (written once).
    peer_keys: Table<(String, u64)>,
    /// The removal records of `compute`, by key (`Err`: one that cannot be read, which tells its
    /// node nothing).
    removals: Table<RemovalRow>,
    /// The organizations and projects stopped by the operator, by their records' keys: also by a
    /// record that does not decode.
    suspended: Suspended,
    /// The keys whose value does not decode, or says another scope or name than its key, logged at
    /// that revision (see [`World::noted`] and [`World::told`]).
    logged: HashMap<Key, u64>,
    /// The highest store revision applied: the read's, then each change's.
    top: u64,
    /// The store's history (`crate::sync_history`); `Err` if its value is not one.
    history: Option<Result<Vec<u8>, ()>>,
    /// Where nodes take their `Sync` stream (7d); `None`: not stored; `Err`: a value of another
    /// version or shape. Only `Some(Ok(Voters))` turns it on.
    streams: Option<Result<StreamsFrom, ()>>,
    /// The node write budget's setting (#158); `None`: not stored; `Err`: a value of another
    /// version or shape, or out of bounds. Both read as the defaults ([`World::node_writes`]).
    writes: Option<Result<NodeWrites, ()>>,
}

/// Which nodes' sets a change can change.
#[derive(Debug, Default)]
pub(crate) struct Touched {
    all: bool,
    nodes: BTreeSet<Name>,
    /// The history was replaced (not set by its first appearance).
    history: bool,
    /// A node record removed by this change, or replaced by one of another uid: what is kept
    /// for that name goes.
    node_gone: Option<Name>,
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

/// The record of `value` under `key` and its bytes as its node gets them: as they are stored, unless
/// the record is not what its key says (`corrected` is set).
fn placed<T: Scoped>(
    key: &Key,
    value: &[u8],
    corrected: &mut bool,
) -> Result<(T, Arc<[u8]>), Category> {
    let read = record::read::<T>(key, value).map_err(|e| e.classify())?;
    let bytes = read.bytes(value).map_err(|e| e.classify())?;
    *corrected = read.corrected;
    Ok((read.record, bytes.into()))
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
    fn build(
        layout: &Layout,
        rows: Vec<(Key, Versioned)>,
        logged: HashMap<Key, u64>,
        applied: u64,
    ) -> Self {
        let mut w = Self::default();
        // Each raw value is dropped once its row is made. Pool, volume and image rows keep a copy
        // of their stored value (it is what their node gets); instance rows keep only what their
        // node gets, without SSH keys and user data.
        for (k, v) in rows {
            // Logged before at this revision: not again. Keys gone since are forgotten.
            if let Some(r) = logged.get(&k) {
                w.logged.insert(k.clone(), *r);
            }
            w.apply(layout, &k, Some(&v.value), v.revision);
        }
        w.top = w.top.max(applied);
        if w.settings.is_none() {
            w.settings_rev = w.top;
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
                if self.first_noted(key, revision) {
                    tracing::error!(key = key.as_str(), revision, class = ?class,
                        "an object does not decode: what depends on it is held or marked unavailable");
                }
                Some(Err(b))
            }
            row => {
                // Noted at this revision: a record that is not what its key says ([`World::told`]).
                if self.logged.get(key) != Some(&revision) {
                    self.logged.remove(key);
                }
                row.map(|r| r.map_err(|(b, _)| b))
            }
        }
    }

    /// [`World::noted`] for a kind whose record is what its key says: one that says another scope or
    /// name of itself (`corrected`) is taken as its key says, and logged once per revision, never
    /// what it says.
    fn told<T, B>(
        &mut self,
        key: &Key,
        revision: u64,
        corrected: bool,
        row: Option<Result<T, (B, Category)>>,
    ) -> Option<Result<T, B>> {
        let row = self.noted(key, revision, row);
        if corrected && self.first_noted(key, revision) {
            tracing::warn!(
                key = key.as_str(),
                revision,
                "an object says another scope or name than its key: it is taken as its key says"
            );
        }
        row
    }

    /// Whether `key` at `revision` that does not decode, or is not what its key says, is noted for
    /// the first time (and is from now on): logged once per revision.
    fn first_noted(&mut self, key: &Key, revision: u64) -> bool {
        self.logged.insert(key.clone(), revision) != Some(revision)
    }

    /// Everything up to `index` (a confirmation's read index) is in the index: what was written
    /// up to there under a prefix it does not watch changes nothing it holds, so its comparisons
    /// are as of `index` at least. Without it, a replica whose index was built earlier, with no
    /// watched write since, compares below a revision another replica sent, and a node's fence
    /// refuses it.
    fn reached(&mut self, index: u64) {
        self.top = self.top.max(index);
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
        self.top = self.top.max(revision);
        let Some(kind) = layout.kind(key) else {
            return t;
        };
        let mut corrected = false;
        match kind {
            Kind::Instance => {
                let row = value.map(|v| instance_row(key, v, revision, &mut corrected));
                let row = self.told(key, revision, corrected, row);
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
                    unit(decode::<StoragePool>(v).map(|p| {
                        let Reach::One { node, uid } = reach(&p);
                        Pool {
                            node: node.clone(),
                            node_uid: uid,
                            claimed: p.status.claimed,
                            uid: p.metadata.uid,
                            bytes: v.into(),
                            rev: revision,
                        }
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
                    unit(
                        placed::<Volume>(key, v, &mut corrected).map(|(vol, bytes)| Vol {
                            pool: vol.status.pool.map(|p| p.uid),
                            sent: matches!(
                                vol.status.phase,
                                VolumePhase::Placed | VolumePhase::Ready | VolumePhase::Deleting
                            ),
                            volume_type: vol.spec.volume_type,
                            bytes,
                            uid: vol.metadata.uid,
                            rev: revision,
                        }),
                    )
                });
                let row = self.told(key, revision, corrected, row);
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
                        uid: ty.metadata.uid,
                        bytes: storage::type_for_node(ty).map(Into::into),
                        rev: revision,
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
                            .and_then(|s| serde_json::to_vec(&s).map_err(|e| e.classify()))
                            .map(Arc::from),
                    )
                });
                let row = self.noted(key, revision, row);
                t.all = row != self.settings;
                if t.all {
                    self.settings_rev = revision;
                }
                self.settings = row;
            }
            Kind::Image => {
                let row = value.map(|v| {
                    unit(
                        placed::<Image>(key, v, &mut corrected).map(|(i, bytes)| Img {
                            importing: i.status.phase == ImagePhase::Importing
                                && i.metadata.delete_time.is_none(),
                            node: i.status.node,
                            node_uid: i.status.node_uid,
                            bytes,
                            uid: i.metadata.uid,
                            rev: revision,
                        }),
                    )
                });
                let row = self.told(key, revision, corrected, row);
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
                let row =
                    value.map(|v| unit(placed::<Network>(key, v, &mut corrected).map(|(n, _)| n)));
                let row = self.told(key, revision, corrected, row);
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
                    // Its status: nothing nodes get (its addresses are in its record).
                    (Some(Ok(a)), Some(Ok(b))) if visible(&a) == visible(b) => {}
                    (None, None) => {}
                    // Made, removed, changed in what nodes get, or not decoding: it can be any
                    // node's egress network or named by any node's networks.
                    _ => t.all = true,
                }
            }
            Kind::Allocations => {
                let row = value.map(|v| Allocations::decode(v).map_err(|_| ((), Category::Data)));
                let row = self.noted(key, revision, row);
                let old = self.allocations.replace(key, row);
                let new = self.allocations.rows.get(key);
                if matches!(old, Some(Err(()))) || matches!(new, Some(Err(()))) {
                    // As an object that does not decode: it holds every node's networks back.
                    t.all = true;
                } else {
                    // Of a record, nodes get their own egress address only: the owners of the
                    // entries given, moved or taken are woken (every entry is taken when the
                    // record changes network).
                    let entries = |r: Option<&Allocations>| -> BTreeSet<(Uuid, Ipv4Addr, Uuid)> {
                        r.into_iter()
                            .flat_map(|r| {
                                r.allocations.iter().map(|(ip, u)| (r.network_uid, *ip, *u))
                            })
                            .collect()
                    };
                    let a = entries(old.as_ref().and_then(|r| r.as_ref().ok()));
                    let b = entries(new.and_then(|r| r.as_ref().ok()));
                    let changed: BTreeSet<Uuid> =
                        a.symmetric_difference(&b).map(|(_, _, u)| *u).collect();
                    for u in changed {
                        for k in self.nodes_by_uid.get(&u) {
                            t.node(self.nodes.ok(k).map(|r| &r.name));
                        }
                    }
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
                let named = crate::node_refs::node_name(key);
                let row = value.map(|v| {
                    unit(decode::<Node>(v).map(|n| NodeRow {
                        name: named.clone().unwrap_or(n.metadata.name),
                        uid: n.metadata.uid,
                        roles: n.spec.roles,
                        phase: n.status.phase,
                    }))
                });
                let row = self.noted(key, revision, row);
                let old = self.nodes.ok(key).map(|r| r.uid);
                // Removed, or another node under that name (every node has a uid of its own).
                let gone = match (&row, old) {
                    (None, _) => true,
                    (Some(Ok(new)), Some(old)) => new.uid != old,
                    _ => false,
                };
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.nodes,
                    Self::link_node,
                    |_, _| false,
                );
                if gone {
                    t.node_gone = named;
                }
            }
            Kind::Identity => {
                let row = value
                    .map(|v| unit(decode::<torngat_pki::NodeIdentity>(v).map(IdentityRow::of)));
                let row = self.noted(key, revision, row);
                self.identities.replace(key, row);
                // Its node's streams check it again.
                let name = key.as_str().rsplit('/').next().unwrap_or_default();
                t.node(Name::new(name).ok().as_ref());
            }
            Kind::Member => {
                let row = value.map(|v| {
                    torngat_members::id_of(key)
                        .and_then(|id| {
                            let record = torngat_members::decode(v).ok()?;
                            Some(MemberRow {
                                id,
                                record,
                                rev: revision,
                            })
                        })
                        .ok_or(((), Category::Data))
                });
                let row = self.noted(key, revision, row);
                self.swap(
                    key,
                    row,
                    &mut t,
                    |w| &mut w.members,
                    Self::link_member,
                    |_, _| false,
                );
            }
            Kind::PeerKey => {
                let row = value.map(|v| {
                    torngat_members::peerkeys::decode_pin(v)
                        .map(|spki| (spki, revision))
                        .map_err(|_| ((), Category::Data))
                });
                let row = self.noted(key, revision, row);
                self.peer_keys.replace(key, row);
                // The leader's pin is in every joining member's instruction; pins are written once
                // per member, so this is rare.
                t.all = true;
            }
            Kind::History => {
                let row = value.map(|v| crate::sync_history::decode_history(v).ok_or(()));
                if row != self.history {
                    // Only a restore replaces it, and a restore starts a new process: a change
                    // while running ends every stream (each compares again).
                    t.all = true;
                    t.history = self.history.is_some();
                    if matches!(row, Some(Err(()))) {
                        tracing::error!(
                            "the store's history identifier is not one: sync streams wait"
                        );
                    }
                }
                self.history = row;
            }
            Kind::Removal => {
                // Only a record of `compute` is one; its node is in its key.
                let Some(node) = torngat_members::removal::compute_node_of(key) else {
                    return t;
                };
                let row = value.map(|v| {
                    torngat_members::removal::decode_removal(v)
                        .map(|r| RemovalRow {
                            number: r.number,
                            started: r.force_started.is_some(),
                            over: r.is_over(),
                        })
                        .map_err(|_| ((), Category::Data))
                });
                let row = self.noted(key, revision, row);
                self.removals.replace(key, row);
                t.node(Some(&node));
            }
            Kind::Suspension => {
                if let Some(scope) = self.suspended.apply(key, value) {
                    self.touch_placed_under(&scope, &mut t);
                }
            }
            Kind::Streams => {
                let row = value.map(|v| {
                    NodeStreams::decode(v)
                        .map(|s| s.streams)
                        .map_err(|_| ((), Category::Data))
                });
                let row = self.noted(key, revision, row);
                // Every node's list of controllers, and what every controller that does not lead
                // may serve, change with it.
                t.all = row != self.streams;
                self.streams = row;
            }
            Kind::Writes => {
                // No stream is woken: it reaches no node.
                self.writes = match value.map(NodeWrites::decode) {
                    Some(Err(_)) => {
                        // Once per revision that does not decode: its key, never the value.
                        if self.first_noted(key, revision) {
                            tracing::error!(key = key.as_str(), revision, class = ?Category::Data,
                                "the node write budget's setting does not decode: \
                                 the defaults are enforced");
                        }
                        Some(Err(()))
                    }
                    row => {
                        self.logged.remove(key);
                        row.map(|r| r.map_err(|_| ()))
                    }
                };
            }
        }
        t
    }

    /// The nodes an instance under `scope` is placed on: what they are told of its suspension changed.
    /// One pass over the instances: a suspension is rare.
    fn touch_placed_under(&self, scope: &Scope, t: &mut Touched) {
        let Ok(under) = Prefix::new("compute", scope.segments()) else {
            t.all = true;
            return;
        };
        for (_, row) in self
            .instances
            .rows
            .iter()
            .filter(|(k, _)| k.has_prefix(&under))
        {
            match row {
                Ok(i) => t.node(i.node.as_ref()),
                Err(Hold::Node(n)) => t.node(Some(n)),
                Err(Hold::Everyone) => t.all = true,
                Err(Hold::NoOne) => {}
            }
        }
    }

    /// The node write budget's setting in effect (#158): the stored one, or the defaults when
    /// there is none or it does not decode (owner's decision of 2026-12-19: `enforce`, never "no
    /// limit").
    fn node_writes(&self) -> NodeWrites {
        self.writes.and_then(Result::ok).unwrap_or_default()
    }

    /// Whether the cluster's setting turns 7d on: `voters`, of a version and shape this release
    /// reads. Absent, or anything else: off.
    fn streams_from_voters(&self) -> bool {
        self.streams == Some(Ok(StreamsFrom::Voters))
    }

    /// How many node identities differ between this index and `rows`, a read of every identity
    /// as of the index's own revision (7d, Q147 b): a key on one side only, or a recorded key
    /// hash or node id that differs, decoded as [`World::apply`] decodes it (a value that does not
    /// decode equals only another that does not). Both sides come from the store: plain equality.
    fn identities_differ(&self, rows: &[(Key, Versioned)]) -> usize {
        let read: BTreeMap<&Key, Result<IdentityRow, ()>> = rows
            .iter()
            .map(|(k, v)| {
                let hash = decode::<torngat_pki::NodeIdentity>(&v.value)
                    .map(IdentityRow::of)
                    .map_err(drop);
                (k, hash)
            })
            .collect();
        let missing = self
            .identities
            .rows
            .keys()
            .filter(|k| !read.contains_key(k))
            .count();
        let differ = read
            .iter()
            .filter(|(k, hash)| self.identities.rows.get(**k) != Some(*hash))
            .count();
        missing + differ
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
                if let (Some(n), Some(u)) = (&i.node, i.node_uid) {
                    self.instances_on.set((n.clone(), u), key, add);
                }
                self.instances_by_uid.set(i.uid, key, add);
                for k in others(&self.instances_by_uid, i.uid, key) {
                    t.node(self.instances.ok(k).and_then(|i| i.node.as_ref()));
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
                if let Some(u) = p.node_uid {
                    self.pools_on.set((p.node.clone(), u), key, add);
                }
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
                }
                self.volumes_by_uid.set(v.uid, key, add);
                let others = others(&self.volumes_by_uid, v.uid, key);
                let pools = others.filter_map(|k| self.volumes.ok(k)?.pool);
                for u in v.pool.into_iter().chain(pools) {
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
                if let (Some(n), Some(u)) = (&i.node, i.node_uid) {
                    self.images_on.set((n.clone(), u), key, add);
                }
                self.images_by_uid.set(i.uid, key, add);
                for k in others(&self.images_by_uid, i.uid, key) {
                    t.node(self.images.ok(k).and_then(|i| i.node.as_ref()));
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
                if let Some(u) = h.status.node_uid {
                    self.hosts_on.set((h.spec.node.clone(), u), key, add);
                }
                t.node(Some(&h.spec.node));
            }
            Err(()) => t.all = true,
        }
    }

    fn link_node(&mut self, key: &Key, row: &Result<NodeRow, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(r) => {
                self.nodes_by_uid.set(r.uid, key, add);
                t.node(Some(&r.name));
            }
            Err(()) => t.all = true,
        }
    }

    fn link_member(&mut self, key: &Key, row: &Result<MemberRow, ()>, add: bool, t: &mut Touched) {
        match row {
            Ok(m) => {
                self.members_of.set(m.record.node.clone(), key, add);
                // A controller's record can be the leader every member is told of.
                if m.record.kind == torngat_api::node::MemberKind::Controller {
                    t.all = true;
                } else {
                    t.node(Some(&m.record.node));
                }
            }
            // It could be anyone's.
            Err(()) => t.all = true,
        }
    }

    /// What `node` is told of its membership of the store's Raft group (JSON of
    /// [`torngat_api::node::MemberInstruction`]) and at which revision, by the controller whose
    /// Raft id is `own` (the leader: it serves streams only then) in the cluster `uid`:
    /// - a member `adding`, `learner` or `ready` (a non-voting member, or a controller that does
    ///   not vote yet): join, of its record's kind, with its own address and this controller as
    ///   its leader, named by the peer key pinned for it (at the largest of the two records' and
    ///   the pin's revisions, which only rise); a controller `ready` (it holds the keys) is told to
    ///   run the controller's services (`run_controller`), which the leader waits for before it
    ///   makes it a voter;
    /// - a node whose records are all removed: leave, for its latest one (a removed record never
    ///   changes again);
    /// - anything else (no record, a voter, a member being removed, a leader without a peer
    ///   address or without a pin that can be read): nothing.
    ///
    /// `Err` while some record does not decode or a node has two current ones: what the node is
    /// to do cannot be told, and it keeps what it has.
    pub(crate) fn member_of(
        &self,
        node: &Name,
        own: torngat_store::NodeId,
        uid: torngat_store::ClusterUid,
    ) -> Result<Option<(u64, Vec<u8>)>, ()> {
        use torngat_api::node::MemberState as S;
        use torngat_api::node::{MemberAction, MemberInstruction, MemberKind, MemberLeader};
        if self.members.bad > 0 {
            return Err(());
        }
        let rows: Vec<&MemberRow> = self
            .members_of
            .get(node)
            .filter_map(|k| self.members.ok(k))
            .collect();
        let mut current = rows.iter().filter(|m| m.record.is_current());
        let instruction = match (current.next(), current.next()) {
            (Some(_), Some(_)) => return Err(()),
            (Some(m), None) => {
                let r = &m.record;
                let joining = matches!(r.state, S::Adding | S::Learner | S::Ready);
                let leader = self
                    .members
                    .rows
                    .values()
                    .filter_map(|r| r.as_ref().ok())
                    .find(|l| l.id == own && l.record.is_current());
                match (joining, leader, r.address) {
                    (true, Some(l), Some(address)) if l.record.kind == MemberKind::Controller => {
                        let Some(leader_address) = l.record.address else {
                            return Ok(None);
                        };
                        let pin = torngat_members::pin_key(l.id)
                            .ok()
                            .and_then(|k| self.peer_keys.ok(&k));
                        let Some((leader_key, pin_rev)) = pin else {
                            return Ok(None);
                        };
                        let i = MemberInstruction {
                            id: m.id,
                            cluster_uid: uid.to_string(),
                            kind: r.kind,
                            action: MemberAction::Join,
                            address: Some(address),
                            leader: Some(MemberLeader {
                                id: l.id,
                                node: l.record.node.clone(),
                                address: leader_address,
                                spki_sha256: leader_key.clone(),
                            }),
                            // A controller that holds the keys runs the controller's services
                            // before it votes.
                            run_controller: r.kind == MemberKind::Controller && r.state == S::Ready,
                        };
                        (m.rev.max(l.rev).max(*pin_rev), i)
                    }
                    _ => return Ok(None),
                }
            }
            (None, _) => {
                let Some(m) = rows.iter().max_by_key(|m| m.id) else {
                    return Ok(None);
                };
                let i = MemberInstruction {
                    id: m.id,
                    cluster_uid: uid.to_string(),
                    kind: m.record.kind,
                    action: MemberAction::Leave,
                    address: None,
                    leader: None,
                    run_controller: false,
                };
                (m.rev, i)
            }
        };
        Ok(serde_json::to_vec(&instruction.1)
            .ok()
            .map(|json| (instruction.0, json)))
    }

    /// The controllers every node may dial (JSON of [`torngat_api::node::ControllerList`]): the
    /// records of kind controller in state `voter` or `removing` that have a peer address, each at
    /// its control endpoint (the address's IP at `port`), in Raft id order, each in state `voter`
    /// marked `streams` while the setting is `voters` (7d; with it off the list's bytes are those
    /// of the release before). Its revision is its own, kept by the sync side (moved when its
    /// content changes). `Ok(None)` when none can be listed; `Err` while some record does not
    /// decode (nodes keep their list).
    pub(crate) fn controller_list(&self, port: u16) -> Result<Option<Vec<u8>>, ()> {
        use torngat_api::node::{
            ControllerList, ListedController, ListedKind, MemberKind, MemberState as S,
        };
        if self.members.bad > 0 {
            return Err(());
        }
        let mut rows: Vec<&MemberRow> = self
            .members
            .rows
            .values()
            .filter_map(|r| r.as_ref().ok())
            .filter(|m| m.record.kind == MemberKind::Controller)
            .collect();
        rows.sort_by_key(|m| m.id);
        // 7d: a voter serves streams while the setting says so; one being removed never does.
        let voters = self.streams_from_voters();
        let controllers: Vec<ListedController> = rows
            .iter()
            .filter(|m| matches!(m.record.state, S::Voter | S::Removing))
            .filter_map(|m| {
                Some(ListedController {
                    node: m.record.node.clone(),
                    id: m.id,
                    kind: ListedKind::Controller,
                    address: torngat_members::control_address(m.record.address?, port),
                    streams: voters && m.record.state == S::Voter,
                })
            })
            .collect();
        if controllers.is_empty() {
            return Ok(None);
        }
        let list = ControllerList {
            version: ControllerList::VERSION,
            controllers,
        };
        Ok(serde_json::to_vec(&list).ok())
    }

    /// What `node` is told of its roles (JSON of [`torngat_api::node::NodeRoles`]): those of its
    /// record, and the removal of `compute` that is not over while its record lacks the role,
    /// with `forced` only once its force has started (its stored `force_started`, never a clock:
    /// #240 RR-6), read from the store alone. Its revision is its own, kept by the sync side
    /// (moved when its content changes). `Ok(None)` without a record (nothing is sent: the node
    /// keeps the roles it has); `Err` while its record, or its removal record, does not decode
    /// (likewise: a removal record that cannot be read tells nothing).
    pub(crate) fn roles_of(&self, node: &Name) -> Result<Option<Vec<u8>>, ()> {
        use torngat_api::node::{NodeRoles, RemovalTold, Role};
        let Ok(key) = keys::node(node) else {
            return Ok(None);
        };
        let r = match self.nodes.rows.get(&key) {
            None => return Ok(None),
            Some(Err(())) => return Err(()),
            Some(Ok(r)) => r,
        };
        let mut roles = NodeRoles::new(r.roles.clone());
        let removal = torngat_members::removal::removal_key(node, Role::Compute)
            .ok()
            .and_then(|k| self.removals.rows.get(&k));
        match removal {
            Some(Err(())) => return Err(()),
            Some(Ok(rm)) if !rm.over && !roles.compute() => roles.removals.push(RemovalTold {
                role: Role::Compute,
                number: rm.number,
                forced: rm.started,
            }),
            _ => {}
        }
        Ok(serde_json::to_vec(&roles).ok())
    }

    /// What `node` is told of the operator's suspensions (JSON of
    /// [`torngat_api::node::NodeHolds`]): those of the organizations and projects that have an
    /// instance on it, or one that does not decode and may be on it. An object always, also when
    /// it names nothing: that is how a resume arrives, and a node without one starts nothing. Its
    /// revision is its own, kept by the sync side. `Err` while the node's record does not decode:
    /// what is on it is unknown then, and naming nothing would resume every suspension there.
    pub(crate) fn holds_of(&self, node: &Name) -> Result<Vec<u8>, ()> {
        use torngat_api::node::{HeldOrg, HeldProject, HoldLevel, NodeHolds};
        if self.own_record_unreadable(node) {
            return Err(());
        }
        let level = HoldLevel::Stopped;
        let mut told = NodeHolds::default();
        if !self.suspended.is_empty() {
            let scopes: BTreeSet<Scope> = self
                .instances_on
                .on(node, self.node_uid(node))
                .chain(self.instances_held.get(&Some(node.clone())))
                .chain(self.instances_held.get(&None))
                .filter_map(holds::scope_of)
                .collect();
            for scope in scopes {
                let Scope::Project { org, project } = &scope else {
                    continue;
                };
                // In name order: each organization once, before its next.
                if told.orgs.last().is_none_or(|h| h.org != *org)
                    && self
                        .suspended
                        .holds(&Scope::Organization { org: org.clone() })
                {
                    let org = org.clone();
                    told.orgs.push(HeldOrg { org, level });
                }
                if self.suspended.holds(&scope) {
                    let (org, project) = (org.clone(), project.clone());
                    told.projects.push(HeldProject {
                        org,
                        project,
                        level,
                    });
                }
            }
        }
        serde_json::to_vec(&told).map_err(drop)
    }

    /// What `node` is wanted to hold now, as whole lists (the oracle's form).
    #[cfg(test)]
    pub(crate) fn set_for(&self, node: &Name) -> NodeSet {
        NodeSet {
            instances: self.instances_of(node),
            storage: self.storage_of(node),
            networks: self.networks_of(node),
            holds: self.holds_of(node).ok(),
        }
    }

    #[cfg(test)]
    fn instances_of(&self, node: &Name) -> Result<Vec<Vec<u8>>, Held> {
        if self.instances_unreadable(node) {
            return Err(Held);
        }
        Ok(self
            .instances_on
            .on(node, self.node_uid(node))
            .filter_map(|k| Some((k, self.instances.ok(k)?)))
            .filter(|(k, i)| is_used(&self.instances_by_uid, i.uid, k))
            .map(|(_, i)| i)
            .map(|i| i.bytes.to_vec())
            .collect())
    }

    #[cfg(test)]
    fn storage_of(&self, node: &Name) -> Option<NodeStorage> {
        if self.pools.bad + self.volumes.bad + self.volume_types.bad + self.images.bad > 0
            || self.own_record_unreadable(node)
        {
            return None;
        }
        let settings = match &self.settings {
            None => serde_json::to_vec(&ImageSettings::default()).ok()?,
            Some(Ok(b)) => b.to_vec(),
            Some(Err(())) => return None,
        };
        // Deleted ones too, until the node released them.
        let (pools, mine): (Vec<_>, BTreeSet<_>) = self
            .pools_on
            .on(node, self.node_uid(node))
            .filter_map(|k| self.pools.ok(k))
            .filter(|p| p.claimed)
            .map(|p| (p.bytes.to_vec(), p.uid))
            .unzip();
        let on: BTreeSet<&Key> = mine.iter().flat_map(|u| self.volumes_on.get(u)).collect();
        let volumes: Vec<&Vol> = on.into_iter().filter_map(|k| self.volume_sent(k)).collect();
        let used: BTreeSet<&Name> = volumes.iter().map(|v| &v.volume_type).collect();
        let volume_types = self
            .volume_types
            .rows
            .values()
            .filter_map(|r| r.as_ref().ok())
            .filter(|t| used.contains(&t.name))
            .filter_map(|t| t.bytes.as_deref().map(<[u8]>::to_vec))
            .collect();
        let images = self
            .images_on
            .on(node, self.node_uid(node))
            .filter_map(|k| Some((k, self.images.ok(k)?)))
            .filter(|(k, i)| is_used(&self.images_by_uid, i.uid, k))
            .map(|(_, i)| i)
            .filter(|i| i.importing)
            .map(|i| i.bytes.to_vec())
            .collect();
        let storage = AssignedStorage {
            pools,
            volumes: volumes.iter().map(|v| v.bytes.to_vec()).collect(),
            volume_types,
        };
        Some((storage, images, settings))
    }

    fn networks_of(&self, node: &Name) -> Option<Vec<u8>> {
        let bad = self.instances.bad
            + self.networks.bad
            + self.providers.bad
            + self.allocations.bad
            + self.hosts.bad
            + self.nodes.bad;
        if bad > 0 {
            return None;
        }
        let me = self.node_uid(node);
        let named: BTreeSet<&(Scope, Name)> = self
            .instances_on
            .on(node, me)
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
            .on(node, me)
            .filter_map(|k| self.hosts.ok(k))
            .cloned()
            .collect();
        let record = |n: &Name| {
            keys::provider_allocations(n)
                .ok()
                .and_then(|k| self.allocations.ok(&k))
        };
        interfaces::node_networks(networks, provider_networks, host_networks, me, record).ok()
    }

    /// The unique id of the node record of `node` (the one under its key, as the guarded writes
    /// and the full reads take it), if it decodes (#181): objects are on that node only by this
    /// id.
    fn node_uid(&self, node: &Name) -> Option<Uuid> {
        keys::node(node)
            .ok()
            .and_then(|k| self.nodes.ok(&k))
            .map(|r| r.uid)
    }

    /// Whether the record under `node`'s key is there and does not decode: the node may still be
    /// served (by its identity), but what it is wanted to hold is unknown, not empty (#181), so its
    /// instances and storage are unavailable (its networks are held back by any such record).
    fn own_record_unreadable(&self, node: &Name) -> bool {
        keys::node(node)
            .ok()
            .and_then(|k| self.nodes.rows.get(&k))
            .is_some_and(Result::is_err)
    }

    /// Whether `cert` is valid now and for the key `node` is enrolled with, by its identity here;
    /// the node's id, from that identity. One node, one uid (#181): a node record of the name
    /// that holds another id serves no one.
    fn admits(&self, node: &Name, cert: &[u8]) -> Result<Uuid, tonic::Status> {
        identity::check_valid(cert, OffsetDateTime::now_utc())?;
        let recorded = keys::node_identity(node)
            .ok()
            .and_then(|k| self.identities.rows.get(&k))
            .map(|r| r.as_ref().map(|r| (r.spki.as_str(), r.uid)).map_err(|_| ()));
        let uid = identity::admits(cert, recorded)?;
        match self.node_uid(node) {
            Some(record) if record != uid => Err(crate::service::another_enrollment()),
            _ => Ok(uid),
        }
    }

    /// Whether `node` registered: it has a record past `joining` and `provisioning`
    /// ([`identity::registered`], owner's decision Q272 b), or one that does not decode (as before
    /// Q272: no phase can be read from it; the store's path answers it the same).
    fn registered(&self, node: &Name) -> bool {
        keys::node(node)
            .ok()
            .and_then(|k| self.nodes.rows.get(&k))
            .is_some_and(|r| r.as_ref().map_or(true, |r| identity::registered(r.phase)))
    }

    /// Whether `node` is a member of the store's Raft group: it has a current member record, of
    /// either kind, or some member record does not decode (it could be its: in doubt, a member).
    /// A member that does not lead serves such a node no stream (#144 7d-2, Q175 a): what a node
    /// is told of its membership names the controller that serves its stream as its leader
    /// ([`World::member_of`]).
    fn is_member(&self, node: &Name) -> bool {
        self.members.bad > 0
            || self
                .members_of
                .get(node)
                .filter_map(|k| self.members.ok(k))
                .any(|m| m.record.is_current())
    }
}

/// An instance's row. It is decoded as the full read decodes it (from the stored bytes, so that
/// exactly the same values fail), and its node's form is made from those bytes: a second parse,
/// as a JSON value, because the node gets the stored fields as they are, in their order, less
/// what only its guest needs.
fn instance_row(
    key: &Key,
    v: &[u8],
    rev: u64,
    corrected: &mut bool,
) -> Result<Inst, (Hold, Category)> {
    match placed::<Instance>(key, v, corrected) {
        Ok((i, bytes)) => Ok(Inst {
            networks: i
                .spec
                .interfaces
                .iter()
                .map(|f| (i.metadata.scope.clone(), f.network.clone()))
                .collect(),
            has_disks: i.spec.boot_disk.is_some() || !i.spec.disks.is_empty(),
            node: i.status.node,
            node_uid: i.status.node_uid,
            bytes: crate::service::for_node(&bytes).into(),
            uid: i.metadata.uid,
            rev,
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
            Err((hold, e))
        }
    }
}

// ---------- the task and its handle ----------

/// How many syncs may wait for the index.
const SYNC_QUEUE: usize = 4096;

/// How long a heartbeat waits for the index before it reads the store instead.
const HEARTBEAT_SYNC: Duration = Duration::from_secs(2);

/// How often the task confirms, while it serves, that this replica is the leader.
const CONFIRM_EVERY: Duration = torngat_members::leader::CONFIRM_EVERY;

/// How long a quorum may take to acknowledge this replica as the leader.
const CONFIRM_QUORUM: Duration = torngat_members::leader::CONFIRM_QUORUM;

/// How long this replica may take to apply what was committed before a confirmation.
const CONFIRM_APPLY: Duration = torngat_members::leader::CONFIRM_APPLY;

/// The least time the index's watch has, after a confirmation (or a read index of the leader) was
/// answered, to bring what is committed up to it. An answer can come later than its own bounds (its
/// call first waits for a place, without one), and then nothing would be left for a watch that is a
/// millisecond away: every confirmation would count as late, and all streams would end, just when the
/// store is busiest. The watch is about 1 ms behind, 10 ms on a busy machine; this is far above that,
/// and short beside the 3 s and 10 s a confirmation counts, which run from its start all the same.
const WATCH_LEAST: Duration = Duration::from_millis(500);

/// A confirmation younger than this lets the index serve ([`Current`]).
const CONFIRMED_FOR: Duration = torngat_members::leader::CONFIRMED_FOR;

/// Without a confirmation for this long, but no definite answer either, streams end. Until then
/// they are sent nothing: a store stall of a few seconds does not make every agent reconnect at
/// once, and a controller that will never be confirmed again (cut off from its quorum, which
/// elects another leader within about a second) loses its streams after this ([`Current`]).
const CONFIRM_GRACE: Duration = torngat_members::leader::CONFIRM_GRACE;

/// How often a wait for a leader to name looks again, besides the Raft metrics that wake it: the
/// leader's record comes from a copy of the member records, kept apart from the metrics.
const NAMING_POLL: Duration = Duration::from_millis(25);

/// Most changes the index holds between its watch and itself (its own queue, filled while it
/// reads, builds or confirms; the store's own buffer is 4,096 per watcher). Past it, or past
/// [`FEED_BYTES`], it is rebuilt. Sixteen times the store's buffer: a minute of a thousand
/// writes a second.
const FEED_CHANGES: usize = 65_536;

/// Most bytes of values (and keys) that queue may hold.
const FEED_BYTES: usize = 256 << 20;

/// The least time between two read indexes of the leader the index's task asks on a member that
/// does not lead (7d, Q148 b): its batches and its reads of the identities. A sync that comes
/// sooner waits for it and joins the batch asked at its end. About ten a second at most.
const READ_INDEX_FLOOR: Duration = Duration::from_millis(100);

/// How often a member that does not lead and may serve reads every node identity behind a read
/// index of its own and compares them with its index (7d, Q147 b): the period of a leader's
/// stream's own store check ([`crate::sync_service::ENROLLMENT_CHECK`]).
const IDENTITIES_EVERY: Duration = crate::sync_service::ENROLLMENT_CHECK;

/// A member that does not lead serves no stream once its last complete read of the identities
/// (or its build) is this old (7d, Q158 b): two periods, the bound of `Follow::Lost`.
const IDENTITIES_FOR: Duration = CONFIRM_GRACE;

/// How long a member that does not lead gives its read of the identities, its read index
/// included (7d, review round 1): the index's task waits for it, and the batches queued meanwhile
/// with it, so it is kept well under the 3 s a copy stays fresh. A read that does not complete is
/// tried again a second later ([`RETRY`]); a link on which none completes ends the member's
/// streams after [`IDENTITIES_FOR`] (a lab limit, `docs/SECURITY-NOTES.md`).
const IDENTITIES_READ: Duration = Duration::from_secs(1);

/// How long the build's read on a member that does not lead may take, its read index included.
const BUILD_READ: Duration = Duration::from_secs(5);

/// The timing of leadership confirmations, of a member that does not lead, and how long a
/// heartbeat waits for the index: the constants above, or a test's.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    pub every: Duration,
    pub quorum: Duration,
    pub apply: Duration,
    pub confirmed_for: Duration,
    pub grace: Duration,
    /// [`HEARTBEAT_SYNC`].
    pub heartbeat: Duration,
    /// [`READ_INDEX_FLOOR`].
    pub floor: Duration,
    /// [`IDENTITIES_EVERY`].
    pub identities_every: Duration,
    /// [`IDENTITIES_FOR`].
    pub identities_for: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            every: CONFIRM_EVERY,
            quorum: CONFIRM_QUORUM,
            apply: CONFIRM_APPLY,
            confirmed_for: CONFIRMED_FOR,
            grace: CONFIRM_GRACE,
            heartbeat: HEARTBEAT_SYNC,
            floor: READ_INDEX_FLOOR,
            identities_every: IDENTITIES_EVERY,
            identities_for: IDENTITIES_FOR,
        }
    }
}

/// Shortest and longest wait before the task is started again after it panicked.
const RESTART_MIN: Duration = Duration::from_secs(1);
const RESTART_MAX: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Building,
    Ready,
    /// Not read, or gone: streams end.
    Unavailable,
}

struct State {
    status: Status,
    world: World,
    /// The `Sync` streams and what is placed on each node (`sync`).
    sync: sync::SyncSide,
    /// What the index may do, as streams were last woken to see.
    announced: Lead,
    /// What this replica may do with streams, as they were last woken to see ([`Shared::announce`]).
    decided: Serves,
    /// When the last complete read of the node identities (or of everything, a build) was asked
    /// (7d, Q158 b).
    identities_read: Option<Instant>,
}

struct Shared {
    state: RwLock<State>,
    /// Changed on every change of status or of [`Lead`] and for changes that may touch every
    /// node.
    all: watch::Sender<u64>,
    /// Changed for changes that touch one node, for the nodes that have a stream.
    nodes: Mutex<HashMap<Name, watch::Sender<u64>>>,
    sync: mpsc::Sender<oneshot::Sender<()>>,
    seam: Seam,
    /// When this replica was last confirmed as the leader, shared with the controller.
    current: Current,
    hooks: Hooks,
    timing: Timing,
    /// Wakes the task that makes the store's history when it has none.
    make_history: tokio::sync::Notify,
    counters: sync::Counters,
    /// When the index started: the clock of comparison spacing.
    started: Instant,
    /// How many times it was built.
    builds: std::sync::atomic::AtomicU64,
    /// How many reads of the node identities differed from the index (7d), each of which rebuilt
    /// it.
    identity_differences: std::sync::atomic::AtomicU64,
    /// Who leads, as the control service refuses with it ([`NodeIndex::follow_leader`]): a
    /// stream that ends because this replica no longer leads names the leader.
    leader: std::sync::OnceLock<crate::leader::Leader>,
    /// The wait for a leader to name since this replica last served ([`NodeIndex::lost`]): `true`
    /// once it is over. One per loss, shared by every stream; dropped when the index serves again
    /// ([`Lead::Serving`]), and only then. A replica elected again and deposed again before its
    /// first confirmation so finds the last wait over, and its streams end at once with whom it
    /// knows then: as before this wait existed, and no stream of that term was ever served (a
    /// stream opens only while the index serves).
    naming: Mutex<Option<watch::Receiver<bool>>>,
    /// The node write budget's setting in effect, as the index last applied it (#158): `None`
    /// until it is first built.
    writes: watch::Sender<Option<NodeWrites>>,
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

    /// Tells the followers of the node write budget's setting what `world` holds, if it changed.
    fn publish_writes(&self, world: &World) {
        let now = Some(world.node_writes());
        self.writes.send_if_modified(|w| {
            let changed = *w != now;
            *w = now;
            changed
        });
    }

    fn set_status(&self, status: Status) {
        self.write().status = status;
        self.wake_all();
    }

    /// What the index may do now. Read with the state's lock held, as the confirmations are
    /// recorded under it.
    fn lead(&self, _st: &State) -> Lead {
        self.current.lead()
    }

    /// Whether this replica takes itself for the leader now (`Store::believes_leader`; a test may
    /// make it a member that does not lead). Decides which path checks a caller and answers a
    /// batch: the leader's (the store, a confirmation) or a member's that does not lead (the
    /// index, a read index of the leader).
    fn believes_leader(&self) -> bool {
        !self.hooks.follower() && self.seam.believes_leader()
    }

    /// What this replica may do with nodes' streams now ([`decide`]), with the state's lock held.
    fn serves(&self, st: &State) -> Serves {
        let leading = self.leading().unwrap_or_else(|| {
            use crate::leader::{Known, Leading};
            match self.seam.known_leader() {
                None => Leading::Nobody,
                Some(id) if id == self.seam.id() => Leading::Me,
                Some(id) => Leading::Other(Known {
                    id,
                    node: None,
                    control: None,
                    api: None,
                    join: None,
                }),
            }
        });
        let following = Following {
            voters: st.world.streams_from_voters(),
            votes: self.votes(),
            follow: self.current.follow().under(&leading, Wants::Current),
            identities_read: st
                .identities_read
                .is_some_and(|t| t.elapsed() < self.timing.identities_for),
        };
        decide(st.status, self.lead(st), following)
    }

    /// Whether this replica reads the node identities again every few seconds (7d, Q147 b): the
    /// index is ready, the setting is `voters`, it votes and does not take itself for the leader
    /// (the leader's streams read the store themselves).
    fn reads_identities(&self) -> bool {
        let st = self.read();
        st.status == Status::Ready
            && st.world.streams_from_voters()
            && !self.believes_leader()
            && self.votes()
    }

    /// Whether this replica is a voter of the store's effective membership (during a joint
    /// change, a voter being taken out still is one).
    fn votes(&self) -> bool {
        !self.hooks.not_voter() && self.seam.view().votes()
    }

    /// Wakes every stream when what this replica may do with them ([`Shared::serves`]) has
    /// changed since they were last woken for it: by time alone (a copy grown old, 3 s and 10 s),
    /// by a read index, a confirmation or the setting.
    fn announce(&self) {
        let mut st = self.write();
        let now = self.serves(&st);
        let before = std::mem::replace(&mut st.decided, now);
        drop(st);
        if before != now {
            tracing::debug!(
                ?before,
                ?now,
                "what this controller may do with sync streams"
            );
            self.wake_all();
        }
    }

    /// Records the outcome of a confirmation started at `at`, and wakes every stream when what
    /// the index may do has changed since they were last woken for it (by this outcome, or by
    /// the last confirmation growing old).
    fn confirmed(&self, at: Instant, outcome: Result<(), Unconfirmed>) {
        let mut st = self.write();
        // What it was a moment ago, grown old since the last announcement included (a slow
        // confirmation can span the end of [`CONFIRMED_FOR`] without any announcement).
        let (live, after) = self.current.record(at, &outcome);
        let announced = std::mem::replace(&mut st.announced, after);
        // Serving again with no history (its making was lost, or a store made before histories):
        // made now, or no node could ever be compared.
        let no_history = after == Lead::Serving
            && announced != Lead::Serving
            && st.status == Status::Ready
            && st.world.history.is_none();
        drop(st);
        if after == Lead::Serving {
            // The next loss waits for a leader to name again.
            *self.naming.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
        if no_history {
            self.make_history.notify_one();
        }
        let before = if announced != after { announced } else { live };
        if before != after {
            match (after, outcome) {
                (Lead::Serving, _) => {
                    tracing::info!("this controller is confirmed as the leader again")
                }
                // Our own stop: no warning for it.
                (_, Err(Unconfirmed::Closed)) => {
                    tracing::debug!("the store is closed: the controller is stopping")
                }
                (_, Err(e)) => {
                    tracing::warn!(error = %e, lead = ?after, "this controller is not confirmed as the leader: sync streams wait, then end; heartbeats read the store")
                }
                (_, Ok(())) => {}
            }
            self.wake_all();
        }
    }

    /// Who leads, as this replica sees it now; `None` without a [`crate::leader::Leader`].
    fn leading(&self) -> Option<crate::leader::Leading> {
        #[cfg(test)]
        if let Some(l) = self.hooks.leading() {
            return Some(l);
        }
        self.leader.get().map(crate::leader::Leader::leading)
    }

    /// Whether a stream that ends now would be refused without the leader's address, though another
    /// member leads or will: no leader known, one whose record this replica has not applied, or
    /// this replica while it still takes itself for the leader after a confirmation said
    /// definitely that it does not lead (as while it hands the lead over).
    fn unnamed(&self, leading: Option<&crate::leader::Leading>) -> bool {
        use crate::leader::{Known, Leading};
        match leading {
            Some(Leading::Nobody | Leading::Other(Known { control: None, .. })) => true,
            Some(Leading::Me) => self.current.told_not_leader(),
            _ => false,
        }
    }

    /// The wait for a leader to name of this loss: the one running or over, or one started now,
    /// which ends at most `bound` from now.
    fn naming(self: &Arc<Self>, bound: Duration) -> watch::Receiver<bool> {
        let mut naming = self.naming.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(done) = &*naming {
            return done.clone();
        }
        let (tx, done) = watch::channel(false);
        *naming = Some(done.clone());
        drop(naming);
        self.hooks.naming_started();
        tokio::spawn(name_leader(self.clone(), bound, tx));
        done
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

/// Aborts a task when dropped.
struct Task(tokio::task::JoinHandle<()>);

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

/// Waits until a leader can be named ([`Shared::unnamed`] no longer holds: one is named, or this
/// replica is confirmed as the leader again), at most `bound`, or until the store closes; then
/// tells every stream that waits. Woken by the Raft metrics (a leader learnt, an entry applied)
/// and every [`NAMING_POLL`] (also for the confirmations, every [`CONFIRM_EVERY`]).
async fn name_leader(shared: Arc<Shared>, bound: Duration, over: watch::Sender<bool>) {
    let until = tokio::time::Instant::now() + bound;
    let mut metrics = shared.seam.view().changes();
    loop {
        // Raft stopped (the store closes): no leader will be learnt here.
        if metrics.stopped() || !shared.unnamed(shared.leading().as_ref()) {
            break;
        }
        tokio::select! {
            changed = metrics.changed() => if !changed {
                break;
            },
            () = tokio::time::sleep(NAMING_POLL) => {}
            () = tokio::time::sleep_until(until) => break,
        }
    }
    let _ = over.send(true);
}

/// The per-node index of one controller (see the module's documentation).
#[derive(Clone)]
pub(crate) struct NodeIndex {
    shared: Arc<Shared>,
    _task: Arc<Task>,
    _history: Arc<Task>,
}

/// Its state only: never an object, a key hash or a node's set.
impl std::fmt::Debug for NodeIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.shared.read();
        f.debug_struct("NodeIndex")
            .field("status", &st.status)
            .field("lead", &self.shared.lead(&st))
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
    /// Starts the index of `store`'s state on the current runtime, with a confirmation of its
    /// own.
    #[cfg(test)]
    pub(crate) fn start(store: Store) -> Self {
        let seam = Seam::serving(store, None);
        let current = Current::new(seam.clone());
        Self::start_with(seam, current, Hooks::default(), None)
    }

    /// Starts the index of `store`'s state on the current runtime; its confirmations are recorded
    /// in `current`, which others read.
    pub(crate) fn start_for(seam: Seam, current: Current) -> Self {
        Self::start_with(seam, current, Hooks::default(), None)
    }

    /// Tells nodes of their membership of the store's Raft group, in the cluster `uid` (the
    /// store's own: this controller's Raft id is the store's).
    pub(crate) fn tell_members(&self, uid: torngat_store::ClusterUid) {
        let id = self.shared.seam.id();
        self.shared.write().sync.member = Some((uid, id));
        self.shared.wake_all();
    }

    /// Nodes follow the leader: every node is sent the list of controllers
    /// ([`World::controller_list`], their control endpoints at the port of `leader`), and a stream
    /// that ends because this replica no longer leads ends as a call is refused then
    /// ([`NodeIndex::lost`]).
    pub(crate) fn follow_leader(&self, leader: crate::leader::Leader) {
        let port = leader.control_port();
        let _ = self.shared.leader.set(leader);
        self.shared.write().sync.controllers = Some(port);
        self.shared.wake_all();
    }

    /// How a stream ends when this controller no longer serves: `UNAVAILABLE`, "retry"; once
    /// this replica does not take itself for the leader, the refusal of a controller that does
    /// not lead ([`crate::leader::not_leader`]), which names the leader when known. While no
    /// leader can be named ([`Shared::unnamed`]: none known, its record has no address yet, or
    /// this replica still takes itself for the leader though told it does not lead) it first
    /// waits for one, or for this replica to be confirmed again, at most `bound` (one wait per
    /// loss, shared by every stream: [`name_leader`]); past it, the refusal names whom it knows
    /// then.
    pub(crate) async fn lost(&self, bound: Duration) -> tonic::Status {
        let mut leading = self.shared.leading();
        if self.shared.unnamed(leading.as_ref()) {
            // A wait whose task is gone (the runtime stops) is over too.
            let _ = self.shared.naming(bound).wait_for(|over| *over).await;
            leading = self.shared.leading();
        }
        match leading {
            Some(l) if l != crate::leader::Leading::Me => crate::leader::not_leader(&l),
            _ => tonic::Status::unavailable("sync is unavailable, retry"),
        }
    }

    /// `source`: where a test's `Current` takes read indexes of the leader (`None` in a release
    /// build: the controller's `Current` has its own, `torngatd`'s `follow_leader`).
    fn start_with(
        seam: Seam,
        current: Current,
        hooks: Hooks,
        source: Option<Arc<dyn torngat_members::leader::ReadIndexed>>,
    ) -> Self {
        let (sync, sync_rx) = mpsc::channel(SYNC_QUEUE);
        let timing = hooks.timing().unwrap_or_default();
        // A test's timing, also for how long a confirmation holds.
        let current = match hooks.timing() {
            Some(t) => Current::with_bounds(seam.clone(), t.confirmed_for, t.grace),
            None => current,
        };
        if let Some(source) = source {
            current.read_from(source);
        }
        let shared = Arc::new(Shared {
            state: RwLock::new(State {
                status: Status::Building,
                world: World::default(),
                sync: sync::SyncSide::default(),
                announced: Lead::Lost,
                decided: Serves::Wait,
                identities_read: None,
            }),
            all: watch::Sender::new(0),
            nodes: Mutex::default(),
            sync,
            seam,
            current,
            timing,
            hooks,
            builds: Default::default(),
            identity_differences: Default::default(),
            make_history: tokio::sync::Notify::new(),
            counters: sync::Counters::default(),
            started: Instant::now(),
            leader: std::sync::OnceLock::new(),
            naming: Mutex::default(),
            writes: watch::Sender::new(None),
        });
        let task = tokio::spawn(supervise(shared.clone(), sync_rx));
        let history = tokio::spawn(sync::make_history(shared.clone()));
        Self {
            shared,
            _task: Arc::new(Task(task)),
            _history: Arc::new(Task(history)),
        }
    }

    /// The node write budget's setting in effect (#158), changed as the index applies the
    /// setting's changes: `None` until the index is first built; then the stored setting, or the
    /// defaults when it is absent or does not decode. While the index is rebuilt or unavailable it
    /// keeps the last value.
    pub(crate) fn node_writes(&self) -> watch::Receiver<Option<NodeWrites>> {
        self.shared.writes.subscribe()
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

    /// Waits until the index is ready, this replica is confirmed as the leader by a quorum after
    /// the call, and the index holds every change this replica had committed before that
    /// confirmation (so every write answered before the call, whichever program made it); `false` if it
    /// is unavailable, the confirmation did not succeed (late or negative), or the index's watch did
    /// not bring those changes in time.
    pub(crate) async fn sync(&self) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.shared.sync.send(tx).await.is_err() {
            return false;
        }
        rx.await.is_ok()
    }

    /// What this controller may do now, whoever asks: serve (`Ready`), wait (being built, or not
    /// confirmed lately) or nothing (unavailable, or no longer the leader).
    #[cfg(test)]
    pub(crate) fn serving(&self) -> View {
        self.may(&self.shared.read())
    }

    fn may(&self, st: &State) -> View {
        match self.shared.serves(st) {
            Serves::Wait => View::Wait,
            Serves::End => View::Unavailable,
            Serves::Serve(served) => View::Ready(served),
        }
    }

    /// What a stream of `node`, whose certificate is `cert`, has now: as [`NodeIndex::serving`],
    /// and refused once the node's identity no longer admits the certificate, or is of another
    /// enrollment than the stream's (#181).
    pub(crate) fn view(&self, node: &identity::Caller, cert: &[u8]) -> View {
        let st = self.shared.read();
        match self.may(&st) {
            View::Ready(served) => {
                match st.world.admits(node, cert).and_then(|uid| node.still(uid)) {
                    Err(s) => View::Refused(s),
                    // A member that does not lead serves a member of the store no stream (Q175 a):
                    // it ends as when this replica no longer serves (as not current, for a stream it
                    // served as a member that does not lead).
                    Ok(()) if served == As::Follower && st.world.is_member(node) => {
                        View::Unavailable
                    }
                    Ok(()) => View::Ready(served),
                }
            }
            other => other,
        }
    }

    /// Whether this replica takes itself for the leader now: which path checks a node's call
    /// (the store's, or this index's behind a read index of the leader, 7d).
    pub(crate) fn believes_leader(&self) -> bool {
        self.shared.believes_leader()
    }

    /// What this replica, when it does not take itself for the leader, may serve a node off the
    /// leader now (the control endpoint's gate, `leader::admit`): nothing new while the cluster's
    /// setting is not `voters` (or not read yet: in doubt, as before 7d); with it, `Sync` and its
    /// `Heartbeat` while it serves under the follower's rule or the leader's ([`decide`]), and a
    /// refusal as not current otherwise.
    pub(crate) fn off_leader(&self) -> crate::leader::OffLeader {
        use crate::leader::OffLeader;
        let st = self.shared.read();
        if !st.world.streams_from_voters() {
            return OffLeader::Off;
        }
        match self.shared.serves(&st) {
            Serves::Serve(_) => OffLeader::Serves,
            Serves::Wait | Serves::End => OffLeader::NotCurrent,
        }
    }

    /// A heartbeat of `node` with `cert`, from the index: the certificate must be valid, the
    /// node's identity admit it and the node be registered, as of a [`NodeIndex::sync`] made for
    /// it. `None` if the index cannot tell now (being built, unavailable, serving no stream under
    /// either rule of [`decide`], or slower than [`HEARTBEAT_SYNC`]): the leader asks the store;
    /// a member that does not lead refuses (7d), and never reads the store.
    /// Its answer is the node's id, from its identity (#181).
    pub(crate) async fn heartbeat(
        &self,
        node: &Name,
        cert: &[u8],
    ) -> Option<Result<Uuid, tonic::Status>> {
        self.checked(node, cert, true)
            .await
            .map(|r| r.map(|(_, uid)| uid))
    }

    /// [`NodeIndex::heartbeat`], and under whose rule the index answered it ([`As`]): only the
    /// leader's counts for liveness (7d), decided once, by this check; and the node's id.
    pub(crate) async fn heartbeat_served(
        &self,
        node: &Name,
        cert: &[u8],
    ) -> Option<Result<(As, Uuid), tonic::Status>> {
        self.checked(node, cert, true).await
    }

    /// The 5 s check of an open stream on a member that does not lead (7d, Q147 b): the
    /// certificate valid and the node's identity admitting it, as of a [`NodeIndex::sync`] made
    /// for it (a read index of the leader asked after the call). A check that cannot be made
    /// (the batch failed, or this replica serves no stream now) is no refusal: `Ok`, and the rule
    /// of [`decide`] stops and ends the stream if this replica stays unable to serve.
    pub(crate) async fn recheck(
        &self,
        node: &identity::Caller,
        cert: &[u8],
    ) -> Result<(), tonic::Status> {
        self.checked(node, cert, false)
            .await
            .map_or(Ok(()), |r| r.and_then(|(_, uid)| node.still(uid)))
    }

    /// `node`'s certificate `cert` checked against the index after a sync made for it (and its
    /// node record when `registered`), under whose rule it was served and the node's id; `None`
    /// if it cannot tell.
    async fn checked(
        &self,
        node: &Name,
        cert: &[u8],
        registered: bool,
    ) -> Option<Result<(As, Uuid), tonic::Status>> {
        let (st, served) = self.fresh().await?;
        Some(st.world.admits(node, cert).and_then(|uid| {
            if served == As::Follower && st.world.is_member(node) {
                // A member of the store takes its stream from the leader (Q175 a).
                Err(crate::leader::not_current())
            } else if !registered || st.world.registered(node) {
                Ok((served, uid))
            } else {
                Err(tonic::Status::failed_precondition("register first"))
            }
        }))
    }

    /// The index with every write in it that this controller answered before the call
    /// ([`NodeIndex::sync`]), and under whose rule it serves; `None` if it cannot tell now.
    async fn fresh(&self) -> Option<(std::sync::RwLockReadGuard<'_, State>, As)> {
        let synced = tokio::time::timeout(self.shared.timing.heartbeat, self.sync()).await;
        if !synced.unwrap_or(false) {
            return None;
        }
        let st = self.shared.read();
        match self.shared.serves(&st) {
            Serves::Serve(served) => Some((st, served)),
            Serves::Wait | Serves::End => None,
        }
    }

    /// The instances on each of `nodes`, as [`torngat_seam::InstancesByNode`] tells them: those that a
    /// read of every instance and every node finds. `None` too while one of either does not decode, as
    /// that read then fails.
    pub(crate) async fn instances_on(
        &self,
        nodes: &[Name],
    ) -> Option<BTreeMap<Name, Vec<torngat_seam::Placed>>> {
        let (st, _) = self.fresh().await?;
        let world = &st.world;
        if world.instances.bad + world.nodes.bad > 0 {
            return None;
        }
        let on = |node: &Name| {
            let keys = world.instances_on.on(node, world.node_uid(node));
            let placed = keys.filter_map(|key| {
                let has_disks = world.instances.ok(key)?.has_disks;
                let key = key.clone();
                Some(torngat_seam::Placed { key, has_disks })
            });
            (node.clone(), placed.collect::<Vec<_>>())
        };
        Some(
            nodes
                .iter()
                .map(on)
                .filter(|(_, p)| !p.is_empty())
                .collect(),
        )
    }

    /// How many reads of the identities differed from the index (7d).
    #[cfg(test)]
    pub(crate) fn identity_differences(&self) -> u64 {
        self.shared
            .identity_differences
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `node`'s set now, if the index is ready.
    #[cfg(test)]
    pub(crate) fn set_for(&self, node: &Name) -> Option<NodeSet> {
        let st = self.shared.read();
        (st.status == Status::Ready).then(|| st.world.set_for(node))
    }

    /// How many times it was built.
    #[cfg(test)]
    pub(crate) fn builds(&self) -> u64 {
        self.shared.builds.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// What the task does next.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Go,
    Rebuild,
    Stop,
}

/// What a change holds in the index's queue: its key and value.
fn held_bytes(e: &Event) -> usize {
    e.key.as_str().len() + e.value.as_ref().map_or(0, |v| v.len())
}

/// A revision's group of changes that may have been cut ([`Feed::same_revision`]).
#[derive(Debug, PartialEq, Eq)]
struct Cut;

/// The index's watch, and its own queue of the changes taken from the watch while the index was
/// busy (reading, building, waiting at a test's pause, confirming), so that the store's buffer
/// (4,096 changes per watcher) does not run over meanwhile. Both belong to the index's task
/// alone, and are read queue first: the changes keep their order, and a drain once the watch
/// reached an index ([`Feed::reached`]) takes every change up to it. The queue is bounded by
/// [`FEED_CHANGES`] and [`FEED_BYTES`]: past them it reports a lag, as the watch would.
struct Feed {
    watch: torngat_seam::Watch,
    hooks: Hooks,
    queue: std::collections::VecDeque<Result<Event, StoreError>>,
    bytes: usize,
    /// The queue ran over: what it holds is taken, then a lag.
    over: bool,
}

impl Feed {
    fn new(watch: impl Into<torngat_seam::Watch>, hooks: Hooks) -> Self {
        Self {
            watch: watch.into(),
            hooks,
            queue: Default::default(),
            bytes: 0,
            over: false,
        }
    }

    /// Runs `op`, taking the watch's changes into the queue meanwhile.
    async fn during<F: std::future::Future>(&mut self, op: F) -> F::Output {
        tokio::pin!(op);
        loop {
            let held = self.ended() || self.hooks.hold_pump();
            tokio::select! {
                biased;
                out = &mut op => return out,
                r = self.watch.next(), if !held => self.hold(r),
            }
        }
    }

    /// Whether nothing more is taken from the watch: the queue ran over, or its last is the watch's
    /// end.
    fn ended(&self) -> bool {
        self.over || matches!(self.queue.back(), Some(Err(_)))
    }

    /// Waits until every change up to `index` (a read index this replica applied) is queued, here or in
    /// the watch, taking those that come meanwhile: the watch is not the call that gave the index, and
    /// over the seam's socket it can be behind it. `false` if they are not there by `by`: the index is
    /// then not current at `index`, though what is queued is applied. `true` too for a
    /// watch that ended (a lag): the drain that follows meets its end, and the index is rebuilt.
    async fn reached(&mut self, index: u64, by: tokio::time::Instant) -> bool {
        if self.hooks.watch_late() {
            self.during(tokio::time::sleep_until(by)).await;
            return false;
        }
        while !self.ended() {
            match self.watch.toward(index, by).await {
                Toward::Change(r) => self.hold(r),
                Toward::Reached => break,
                Toward::Late => return false,
            }
        }
        true
    }

    /// [`Feed::reached`] for an `index` answered just now, by `by` or within [`WATCH_LEAST`], the later.
    async fn reached_after(&mut self, index: u64, by: tokio::time::Instant) -> bool {
        let least = tokio::time::Instant::now() + WATCH_LEAST;
        self.reached(index, by.max(least)).await
    }

    fn hold(&mut self, r: Result<Event, StoreError>) {
        if let Ok(e) = &r {
            let size = held_bytes(e);
            if self.queue.len() >= FEED_CHANGES || self.bytes + size > FEED_BYTES {
                self.over = true;
                return;
            }
            self.bytes += size;
        }
        self.queue.push_back(r);
    }

    /// The next change already there: in the queue, then in the watch; a lag once the queue has
    /// run over and is empty.
    fn try_next(&mut self) -> Option<Result<Event, StoreError>> {
        if let Some(r) = self.queue.pop_front() {
            if let Ok(e) = &r {
                self.bytes -= held_bytes(e);
            }
            return Some(r);
        }
        if self.over {
            return Some(Err(StoreError::WatchLagged));
        }
        self.watch.try_next()
    }

    /// The next change already there if it is of `revision` (the rest of a transaction's group:
    /// the watch gives a group whole); `Ok(None)` once the group is whole (anything else stays
    /// first in the queue). `Err(Cut)` when the rest may be lost: the queue ran over, or an error
    /// (a lag) comes first; the index is then rebuilt.
    fn same_revision(&mut self, revision: u64) -> Result<Option<Event>, Cut> {
        if self.queue.is_empty() {
            if self.over {
                return Err(Cut);
            }
            let Some(r) = self.watch.try_next() else {
                return Ok(None);
            };
            self.hold(r);
        }
        match self.queue.front() {
            Some(Ok(e)) if e.revision == revision => match self.try_next() {
                Some(Ok(e)) => Ok(Some(e)),
                _ => Err(Cut),
            },
            Some(Ok(_)) => Ok(None),
            // Ran over while it held it, or a lag.
            None | Some(Err(_)) => Err(Cut),
        }
    }

    /// [`Feed::try_next`], but only a change at or below the revision `upto`: one above it is
    /// left first in the queue, in its order (a read's comparison at its own index, 7d).
    fn try_next_upto(&mut self, upto: u64) -> Option<Result<Event, StoreError>> {
        if self.queue.is_empty() && !self.over {
            let r = self.watch.try_next()?;
            self.hold(r);
        }
        match self.queue.front() {
            Some(Ok(e)) if e.revision > upto => None,
            _ => self.try_next(),
        }
    }

    /// The next change, waiting for one.
    async fn next(&mut self) -> Result<Event, StoreError> {
        match self.try_next() {
            Some(r) => r,
            None => self.watch.next().await,
        }
    }
}

/// Applies a change that the read at `applied` does not hold, with the other changes of its
/// revision already in `feed` (a transaction's, #258: one revision, given as a group): to the
/// index, then, once the whole revision is in, to what is placed on the nodes they touch
/// (`sync`), under one lock. Tracking a node between two changes of one revision would give it two
/// contents under that one revision (its roles, told before their removal record of `compute` was
/// in), and a node that has the revision would never take the second.
fn apply_event(e: Event, feed: &mut Feed, layout: &Layout, applied: u64, shared: &Shared) {
    let revision = e.revision;
    let mut st = shared.write();
    let mut touched = Touched::default();
    let mut next = Some(e);
    while let Some(e) = next.take() {
        if e.revision > applied && !shared.hooks.deaf() && !shared.hooks.dropped(&e.key) {
            let mut t = st.world.apply(
                layout,
                &e.key,
                e.value.as_deref().map(Vec::as_slice),
                e.revision,
            );
            if let Some(n) = t.node_gone.take() {
                st.node_removed(&n);
            }
            if t.history {
                st.end_all();
            }
            touched.all |= t.all;
            touched.nodes.append(&mut t.nodes);
        }
        next = match feed.same_revision(revision) {
            Ok(e) => e,
            // Part of the group may be lost: nothing is told from a part; the rebuild that
            // follows tells every node again.
            Err(Cut) => return,
        };
    }
    shared.publish_writes(&st.world);
    let no_history = if touched.all {
        st.track_all(&shared.counters)
    } else {
        for n in &touched.nodes {
            st.track(n, &shared.counters);
        }
        false
    };
    drop(st);
    if no_history {
        shared.make_history.notify_one();
    }
    shared.wake(touched);
}

/// Applies the changes already queued.
fn drain(feed: &mut Feed, layout: &Layout, applied: u64, shared: &Shared) -> Next {
    drain_upto(feed, layout, applied, shared, u64::MAX)
}

/// Applies the changes already queued at or below the revision `upto`; those above it stay
/// queued, in order.
fn drain_upto(feed: &mut Feed, layout: &Layout, applied: u64, shared: &Shared, upto: u64) -> Next {
    if shared.hooks.lagged() {
        return Next::Rebuild;
    }
    loop {
        match feed.try_next_upto(upto) {
            None => return Next::Go,
            Some(Ok(e)) => apply_event(e, feed, layout, applied, shared),
            Some(Err(StoreError::Closed)) => return Next::Stop,
            Some(Err(e)) => {
                tracing::info!(error = %e, "the node index is rebuilt");
                return Next::Rebuild;
            }
        }
    }
}

/// Confirms that this replica is the leader ([`confirm`]), taking the watch's changes meanwhile, and
/// waits until the watch holds every change up to the confirmation's read index, its answer: a drain
/// then makes the index current at it ([`World::reached`]). A watch that is not there within the bounds
/// of the confirmation itself, or [`WATCH_LEAST`] after its answer, makes it [`Unconfirmed::ApplyLate`], as a store that is behind: no sync is
/// answered, and the confirmation is not recorded as made.
async fn confirm_here(shared: &Shared, feed: &mut Feed) -> Result<u64, Unconfirmed> {
    let by = tokio::time::Instant::now() + shared.timing.quorum + shared.timing.apply;
    let index = feed.during(confirm(shared)).await?;
    match feed.reached_after(index, by).await {
        true => Ok(index),
        false => Err(Unconfirmed::ApplyLate),
    }
}

/// Confirms that this replica is the leader (a quorum acknowledges it) and that it has applied
/// everything committed before. Its answer: the read index of the confirmation. It says nothing of
/// what the index's watch holds ([`Feed::reached`]).
async fn confirm(shared: &Shared) -> Result<u64, Unconfirmed> {
    if shared.hooks.not_leader() {
        return Err(Unconfirmed::NotLeader { leader: None });
    }
    if shared.hooks.late() {
        return Err(Unconfirmed::QuorumLate);
    }
    shared.hooks.slow().await;
    let t = &shared.timing;
    shared
        .seam
        .confirm_leader_index_within(t.quorum, t.apply)
        .await
}

/// 7d, Q147 b: one read of every node identity behind a read index of the leader asked for it
/// alone, compared with the index as of that read's own index `A`: the changes the watch queued
/// at or below `A` are applied first (once this replica's metrics show `A` applied and the watch
/// reached it, every one of them is queued: [`Feed::reached`]), those above `A` stay queued, in
/// order. Equal: the read is recorded (`identities_read`). A difference (counted,
/// logged with the number of keys only) rebuilds the index: `Err(Some(Rebuild))`. A read that
/// cannot be made is no difference: `Err(None)`, tried again later. `applied` is the build's.
async fn read_identities(
    shared: &Shared,
    feed: &mut Feed,
    layout: &Layout,
    applied: u64,
) -> Result<(), Option<Next>> {
    let Some(prefix) = layout.prefix(Kind::Identity) else {
        return Err(None);
    };
    let at = Instant::now();
    let deadline = tokio::time::Instant::now() + IDENTITIES_READ;
    shared.hooks.counted_identity_read();
    let read = feed
        .during(shared.current.read_prefixes(vec![prefix.clone()], deadline))
        .await;
    let (rows, upto) = match read {
        Ok((rows, upto)) => (rows, upto.unwrap_or(0)),
        Err(e) => {
            tracing::debug!(error = %e, "the node identities could not be read behind a read index: tried again");
            return Err(None);
        }
    };
    // A watch that is behind the read is no difference.
    let view = shared.seam.view();
    let applied_here = feed.during(view.applied_up_to(upto, deadline)).await;
    if !applied_here || !feed.reached(upto, deadline).await {
        return Err(None);
    }
    match drain_upto(feed, layout, applied, shared, upto) {
        Next::Go => {}
        next => return Err(Some(next)),
    }
    let differ = shared.read().world.identities_differ(&rows);
    drop(rows);
    if differ > 0 {
        shared
            .identity_differences
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tracing::error!(
            keys = differ,
            "the node index's identities differ from a read of the store: it is rebuilt"
        );
        return Err(Some(Next::Rebuild));
    }
    shared.write().identities_read = Some(at);
    Ok(())
}

/// Now, as the time the index's task asks the leader for a read index (7d: the floor between two
/// is kept from it).
fn asking(shared: &Shared) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    shared.hooks.asked(now);
    now
}

/// Waits, taking the watch's changes meanwhile, until the floor between two read indexes of the
/// leader has passed since the task last asked one (`last`; 7d, Q148 b).
async fn floor(shared: &Shared, feed: &mut Feed, last: Option<tokio::time::Instant>) {
    if let Some(last) = last {
        feed.during(tokio::time::sleep_until(last + shared.timing.floor))
            .await;
    }
}

/// Runs the task, and starts it again after it panicked (waiting [`RESTART_MIN`], doubling up to
/// [`RESTART_MAX`] while it keeps failing within a minute). Meanwhile the index is unavailable:
/// streams end, heartbeats read the store. A task that ends without a panic (its store closed)
/// is not started again.
async fn supervise(shared: Arc<Shared>, sync_rx: mpsc::Receiver<oneshot::Sender<()>>) {
    let sync_rx = Arc::new(tokio::sync::Mutex::new(sync_rx));
    let mut wait = RESTART_MIN;
    loop {
        let started = Instant::now();
        let mut task = Task(tokio::spawn(run(shared.clone(), sync_rx.clone())));
        match (&mut task.0).await {
            Ok(()) => return,
            Err(e) if e.is_cancelled() => return,
            Err(e) => {
                if started.elapsed() > Duration::from_secs(60) {
                    wait = RESTART_MIN;
                }
                tracing::error!(error = %e, restart_in = ?wait, "the node index task panicked: sync streams end, heartbeats read the store until it is started again");
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RESTART_MAX);
    }
}

/// A read of the index's keys that failed (its watch not opened, or its read): counted and logged
/// at the first, then at 2, 4, 8...; the index unavailable and the syncs refused for [`RETRY`],
/// after which the task tries again.
async fn failed(
    shared: &Shared,
    failed_reads: &mut u32,
    waiting: &mut Vec<oneshot::Sender<()>>,
    sync_rx: &mut mpsc::Receiver<oneshot::Sender<()>>,
    as_leader: bool,
    e: &str,
) {
    *failed_reads += 1;
    if failed_reads.is_power_of_two() {
        tracing::warn!(error = %e, failed_reads = *failed_reads, as_leader,
            "the node index cannot be read: sync streams end until it is");
    }
    shared.set_status(Status::Unavailable);
    waiting.clear();
    // Syncs meanwhile are refused.
    let refuse = async { while sync_rx.recv().await.is_some() {} };
    let _ = tokio::time::timeout(RETRY, refuse).await;
}

async fn run(
    shared: Arc<Shared>,
    sync_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<oneshot::Sender<()>>>>,
) {
    let _gone = Gone(shared.clone());
    let mut sync_rx = sync_rx.lock_owned().await;
    let layout = match Layout::new() {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "the node index has no key layout");
            return;
        }
    };
    let prefixes = shared.hooks.watched(layout.all());
    // Syncs that came while it was being built: answered once it is ready.
    let mut waiting: Vec<oneshot::Sender<()>> = Vec::new();
    // Rebuilds in a row that never reached ready: logged when they repeat.
    let mut failed_builds = 0u32;
    // Reads in a row that failed: logged at the first, then at 2, 4, 8...
    let mut failed_reads = 0u32;
    // When this task last asked the leader for a read index (7d, the floor between two).
    let mut asked: Option<tokio::time::Instant> = None;
    loop {
        // While reads keep failing it stays unavailable (streams end) between its attempts,
        // never "being built" (streams would wait).
        if failed_reads == 0 {
            shared.set_status(Status::Building);
        }
        shared
            .builds
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Opened before the read, and drained from then on: nothing written after the read is
        // missed, and the store's buffer does not run over while the index reads and builds.
        let opened = shared.seam.watch_any(prefixes.clone()).await;
        let watch = match shared.hooks.opened(opened) {
            Ok(w) => w,
            // A prefix off the serving program's read list: a fault of this build, not of the
            // store; nothing the index could serve. The task ends here without a panic, so
            // `supervise` does not start it again and the index stays unavailable: `Sync` streams
            // are refused `UNAVAILABLE` and heartbeats read the store, until the process restarts.
            Err(e @ StoreError::Refused(_)) => {
                tracing::error!(error = %e, "the node index cannot watch its keys");
                return;
            }
            // A store that closed ends it, as a read does below: nothing will be read again.
            Err(StoreError::Closed) => return,
            Err(_) if shared.seam.view().changes().stopped() => return,
            // Any other error is a read that failed (over the seam's socket, a lost connection:
            // the handle's second form, #144 S2-5d): tried again after `RETRY`, as below. In the
            // first form only a refusal comes.
            Err(e) => {
                let as_leader = shared.believes_leader();
                failed(
                    &shared,
                    &mut failed_reads,
                    &mut waiting,
                    &mut sync_rx,
                    as_leader,
                    &e.to_string(),
                )
                .await;
                continue;
            }
        };
        let mut feed = Feed::new(watch, shared.hooks.clone());
        feed.during(shared.hooks.at(Point::Subscribed)).await;
        // The leader reads linearizably; a member that does not lead reads behind a read index
        // of the leader asked now (7d, Q123 a), never from its copy as it is, and at least the
        // floor after the last one its task asked (a rebuild that follows an identity read).
        let as_leader = shared.believes_leader();
        if !as_leader {
            floor(&shared, &mut feed, asked).await;
        }
        let read_at = Instant::now();
        let read = if as_leader {
            feed.during(shared.seam.read_prefixes(&prefixes))
                .await
                .map_err(|e| match e {
                    StoreError::Closed => None,
                    e => Some(e.to_string()),
                })
        } else {
            asked = Some(asking(&shared));
            let deadline = tokio::time::Instant::now() + BUILD_READ;
            feed.during(shared.current.read_prefixes(prefixes.clone(), deadline))
                .await
                .map_err(|e| Some(e.to_string()))
        };
        let (rows, applied) = match read {
            Ok(r) => {
                failed_reads = 0;
                r
            }
            Err(None) => return,
            // Raft stopped: the store closes, nothing will be read again.
            Err(_) if shared.seam.view().changes().stopped() => {
                return;
            }
            Err(Some(e)) => {
                failed(
                    &shared,
                    &mut failed_reads,
                    &mut waiting,
                    &mut sync_rx,
                    as_leader,
                    &e,
                )
                .await;
                continue;
            }
        };
        let applied = applied.unwrap_or(0);
        let (read_time, read_rows) = (read_at.elapsed(), rows.len());
        // Built away from the runtime's workers: it decodes every object.
        let logged = std::mem::take(&mut shared.write().world.logged);
        let l = layout.clone();
        let built = tokio::task::spawn_blocking(move || World::build(&l, rows, logged, applied));
        match feed.during(built).await {
            Ok(world) => {
                // What is placed on each node is compared with the new index: what changed
                // while it was rebuilt is sent (a `Put`, or a `Remove` for what left).
                let mut st = shared.write();
                let history_replaced =
                    st.world.history.is_some() && st.world.history != world.history;
                st.rebuilt(world);
                shared.publish_writes(&st.world);
                if history_replaced {
                    st.end_all();
                }
                let no_history = st.track_all(&shared.counters);
                drop(st);
                if no_history {
                    shared.make_history.notify_one();
                }
                tracing::debug!(rows = read_rows, ?read_time, total = ?read_at.elapsed(),
                    queued = feed.queue.len(), "node index built");
            }
            Err(e) => {
                tracing::error!(error = %e, "the node index could not be built");
                return;
            }
        }
        feed.during(shared.hooks.at(Point::Read)).await;
        match drain(&mut feed, &layout, applied, &shared) {
            Next::Go => failed_builds = 0,
            Next::Rebuild => {
                failed_builds += 1;
                if failed_builds == 3 {
                    tracing::warn!(
                        failed_builds,
                        "the node index keeps lagging behind the store while it is built"
                    );
                } else if failed_builds >= 8 && failed_builds.is_power_of_two() {
                    tracing::error!(
                        failed_builds,
                        "the node index cannot catch up with the store: sync streams wait"
                    );
                }
                continue;
            }
            Next::Stop => return,
        }
        if as_leader {
            // The read was linearizable: a confirmation as of its start.
            shared.confirmed(read_at, Ok(()));
        }
        // Every identity was read with the rest: as recent as an identity read (7d).
        shared.write().identities_read = Some(read_at);
        shared.set_status(Status::Ready);
        shared.announce();
        for w in waiting.drain(..) {
            let _ = w.send(());
        }
        let mut tick = tokio::time::interval(shared.timing.every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.reset();
        // The first identity read of a member that does not lead is due a period after the build.
        let mut identities_due = tokio::time::Instant::now() + shared.timing.identities_every;
        let next = loop {
            tokio::select! {
                biased;
                // First when it is due: syncs that keep coming never hold it back (it would end
                // every stream of a member that does not lead once 10 s old, Q158 b).
                () = tokio::time::sleep_until(identities_due), if shared.reads_identities() => {
                    // 7d, Q147 b: every identity, behind a read index of its own, compared
                    // with the index at that read's index.
                    floor(&shared, &mut feed, asked).await;
                    asked = Some(asking(&shared));
                    match read_identities(&shared, &mut feed, &layout, applied).await {
                        Ok(()) => identities_due = tokio::time::Instant::now() + shared.timing.identities_every,
                        Err(None) => identities_due = tokio::time::Instant::now() + RETRY,
                        Err(Some(next)) => break next,
                    }
                    shared.announce();
                }
                w = sync_rx.recv() => {
                    let Some(w) = w else { break Next::Stop };
                    let as_leader = shared.believes_leader();
                    if !as_leader {
                        // 7d, Q148 b: at least the floor after the last read index asked; the
                        // syncs that come meanwhile join this batch.
                        floor(&shared, &mut feed, asked).await;
                    }
                    // One confirmation, or one read index of the leader, asked after every sync
                    // queued by now, answers them all.
                    let mut batch = vec![w];
                    while let Ok(w) = sync_rx.try_recv() {
                        batch.push(w);
                    }
                    let at = Instant::now();
                    let outcome = if as_leader {
                        let outcome = confirm_here(&shared, &mut feed).await;
                        tracing::debug!(took = ?at.elapsed(), ok = outcome.is_ok(), syncs = batch.len(), "leadership confirmed for syncs");
                        shared.confirmed(at, outcome.clone().map(drop));
                        outcome.ok()
                    } else {
                        let now = asking(&shared);
                        asked = Some(now);
                        let outcome = feed.during(shared.current.read_index()).await;
                        // Told before the wait below: at its end the copy can be old again, and
                        // streams that wait would never hear that it was fresh.
                        shared.announce();
                        // The watch has what is left of the time the read index counts, or a little
                        // more: what a sync says is as of a read index asked after it, however long
                        // the watch takes, and how long this copy is fresh counts from the ask.
                        let by = now + shared.timing.confirmed_for;
                        let reached = match &outcome {
                            Ok(index) => feed.reached_after(*index, by).await,
                            Err(_) => false,
                        };
                        tracing::debug!(took = ?at.elapsed(), error = ?outcome.as_ref().err(), reached, syncs = batch.len(), "read index of the leader for syncs");
                        shared.announce();
                        outcome.ok().filter(|_| reached)
                    };
                    // What came is applied whatever the outcome: a removed identity ends its
                    // stream also while no confirmation succeeds, and syncs that keep coming would
                    // otherwise hold it back.
                    let next = drain(&mut feed, &layout, applied, &shared);
                    // Refused without an outcome: the leader's callers ask the store, or end; a
                    // member that does not lead refuses them as not current.
                    if let Some(index) = outcome {
                        if next == Next::Go {
                            shared.write().world.reached(index);
                            batch.into_iter().for_each(|w| { let _ = w.send(()); });
                        } else {
                            waiting.extend(batch);
                        }
                    }
                    if next != Next::Go {
                        break next;
                    }
                }
                _ = tick.tick() => {
                    let at = Instant::now();
                    let outcome = confirm_here(&shared, &mut feed).await;
                    // Measurements (`docs/TESTING.md`, load tool): the store's progress once a second.
                    tracing::debug!(took = ?at.elapsed(), ok = outcome.is_ok(), queued = feed.queue.len(),
                        progress = ?shared.seam.view().progress(), "leadership confirmed on tick");
                    shared.confirmed(at, outcome.clone().map(drop));
                    // Applied whatever the outcome, as for the syncs.
                    match drain(&mut feed, &layout, applied, &shared) {
                        Next::Go => {}
                        next => break next,
                    }
                    if let Ok(index) = outcome {
                        shared.write().world.reached(index);
                    }
                    // What a member that does not lead may do changes with time alone (7d).
                    shared.announce();
                }
                e = feed.next(), if !shared.hooks.hold_pump() => match e {
                    Ok(e) => apply_event(e, &mut feed, &layout, applied, &shared),
                    Err(StoreError::Closed) => break Next::Stop,
                    Err(e) => {
                        tracing::info!(error = %e, "the node index is rebuilt");
                        break Next::Rebuild;
                    }
                },
                () = shared.hooks.woken() => {
                    shared.hooks.crash();
                    if shared.hooks.lagged() {
                        break Next::Rebuild;
                    }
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
    /// Wakes the task to see `lagged` or `crash`.
    pub wake: tokio::sync::Notify,
    /// Told at each [`Point`]; the task goes on once answered.
    pub pause: Mutex<Option<Pause>>,
    /// Its confirmations say definitely that this replica is not the leader.
    pub not_leader: std::sync::atomic::AtomicBool,
    /// Its confirmations come too late (no answer, as from a quorum that is cut off).
    pub late: std::sync::atomic::AtomicBool,
    /// Makes the task panic once, when woken.
    pub crash: std::sync::atomic::AtomicBool,
    /// The changes are taken from the watch only by a drain (a sync's, a build's): not while the
    /// index is busy, nor as they come (as by an index that fell behind). They wait in the
    /// store's buffer.
    pub hold_pump: std::sync::atomic::AtomicBool,
    /// The task watches a prefix off the serving program's read list besides its own (as a build
    /// whose layout went past the list would).
    pub off_list: std::sync::atomic::AtomicBool,
    /// The task's watches fail to open with this error, as over the seam's socket they can.
    pub watch_fails: Mutex<Option<fn() -> StoreError>>,
    /// Makes the next confirmation wait this long before it asks the store.
    pub slow_once: Mutex<Option<Duration>>,
    /// The timing of confirmations, instead of the constants.
    pub timing: Option<Timing>,
    /// The bound of each `Sync` stream's queue of changes, instead of `sync::MAX_PENDING`.
    pub max_pending: Option<usize>,
    /// How long the history is tried to be made while `history_fails`, instead of
    /// `sync::HISTORY_WAIT`: only a making that is meant to fail is given up early.
    pub history_wait: Option<Duration>,
    /// Every store call that makes the history fails.
    pub history_fails: std::sync::atomic::AtomicBool,
    /// Who leads, instead of the `Leader` (or its absence), when set.
    pub leading: Mutex<Option<crate::leader::Leading>>,
    /// How many waits for a leader to name were started.
    pub namings: std::sync::atomic::AtomicUsize,
    /// This replica does not take itself for the leader (7d): it answers batches with read indexes
    /// of its `Current`'s source, builds behind one, and reads the identities again.
    pub follower: std::sync::atomic::AtomicBool,
    /// This replica is not a voter of the store's membership.
    pub not_voter: std::sync::atomic::AtomicBool,
    /// The watch does not reach the index asked in time, whatever it holds.
    pub watch_late: std::sync::atomic::AtomicBool,
    /// The next change of this key is taken from the watch and dropped, as if lost.
    pub drop_once: Mutex<Option<Key>>,
    /// How many reads of the identities were asked.
    pub identity_reads: std::sync::atomic::AtomicUsize,
    /// When the task asked the leader for each read index (its build's, its batches', its
    /// identity reads'), by its own clock.
    pub asked: Mutex<Vec<tokio::time::Instant>>,
}

#[cfg(test)]
impl Faults {
    /// The panic of [`Faults::crash`].
    #[allow(clippy::panic)]
    fn crash_now(&self) {
        if self.crash.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("the node index task panics, as a test asked");
        }
    }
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

    fn late(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.late.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    fn watch_late(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.watch_late.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    async fn slow(&self) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            let wait = f
                .slow_once
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(wait) = wait {
                tokio::time::sleep(wait).await;
            }
        }
    }

    /// The index's task asks the leader for a read index at `_at` (a test records the times).
    fn asked(&self, _at: tokio::time::Instant) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            f.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(_at);
        }
    }

    /// The prefixes the task watches and reads: `prefixes`, and one off the read list when a test
    /// asks ([`Faults::off_list`]).
    fn watched(&self, prefixes: Vec<Prefix>) -> Vec<Prefix> {
        #[cfg(test)]
        if let Some(f) = &self.0
            && f.off_list.load(std::sync::atomic::Ordering::SeqCst)
            && let Ok(k) = torngat_store::Key::new("keys", ["volumes"])
        {
            return prefixes.into_iter().chain([Prefix::from(&k)]).collect();
        }
        prefixes
    }

    /// The opening of the task's watch, or the error a test makes it fail with
    /// ([`Faults::watch_fails`]).
    fn opened(
        &self,
        opened: Result<torngat_seam::Watch, StoreError>,
    ) -> Result<torngat_seam::Watch, StoreError> {
        #[cfg(test)]
        if let Some(f) = &self.0
            && let Some(e) = *f.watch_fails.lock().unwrap_or_else(PoisonError::into_inner)
        {
            return Err(e());
        }
        opened
    }

    fn hold_pump(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.hold_pump.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    fn history_wait(&self) -> Option<Duration> {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.history_wait.filter(|_| self.history_fails());
        }
        None
    }

    fn history_fails(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.history_fails.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    fn max_pending(&self) -> Option<usize> {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.max_pending;
        }
        None
    }

    fn timing(&self) -> Option<Timing> {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.timing;
        }
        None
    }

    fn crash(&self) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            f.crash_now();
        }
    }

    #[cfg(test)]
    fn leading(&self) -> Option<crate::leader::Leading> {
        self.0.as_ref().and_then(|f| {
            f.leading
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    fn naming_started(&self) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            f.namings.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn follower(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.follower.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    fn not_voter(&self) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            return f.not_voter.load(std::sync::atomic::Ordering::SeqCst);
        }
        false
    }

    /// Whether the change of `_key` is to be dropped (once).
    fn dropped(&self, _key: &Key) -> bool {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            let mut d = f.drop_once.lock().unwrap_or_else(PoisonError::into_inner);
            if d.as_ref() == Some(_key) {
                *d = None;
                return true;
            }
        }
        false
    }

    fn counted_identity_read(&self) {
        #[cfg(test)]
        if let Some(f) = &self.0 {
            f.identity_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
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
        let seam = Seam::serving(store, None);
        let current = Current::new(seam.clone());
        Self::start_with(seam, current, Hooks(Some(faults)), None)
    }

    /// The index through `seam` (either form of the handle), with `faults`.
    pub(crate) fn start_on(seam: Seam, faults: Arc<Faults>) -> Self {
        let current = Current::new(seam.clone());
        Self::start_with(seam, current, Hooks(Some(faults)), None)
    }

    /// [`NodeIndex::start_faulty`], its `Current` taking read indexes of the leader from `source`.
    pub(crate) fn start_reading(
        store: Store,
        faults: Arc<Faults>,
        source: Arc<dyn torngat_members::leader::ReadIndexed>,
    ) -> Self {
        Self::start_reading_on(Seam::serving(store, None), faults, source)
    }

    /// The same, through `seam` (either form of the handle).
    pub(crate) fn start_reading_on(
        seam: Seam,
        faults: Arc<Faults>,
        source: Arc<dyn torngat_members::leader::ReadIndexed>,
    ) -> Self {
        let current = Current::new(seam.clone());
        Self::start_with(seam, current, Hooks(Some(faults)), Some(source))
    }
}

/// The full read the index replaces (the code that served every stream before it), kept as its
/// tests' oracle. It gives stored bytes: for records that are what their keys say.
#[cfg(test)]
pub(crate) mod oracle {
    use super::*;

    /// What `node` would be sent by reading everything from the store.
    pub(crate) async fn set_for(store: &Store, node: &Name) -> Result<NodeSet, StoreError> {
        // The node's own record does not decode: nothing of it is known (#181).
        let key = keys::node(node).map_err(|e| StoreError::Raft(e.to_string()))?;
        if store
            .get(&key)
            .await?
            .is_some_and(|v| serde_json::from_slice::<torngat_api::node::Node>(&v.value).is_err())
        {
            return Ok(NodeSet {
                instances: Err(Held),
                storage: None,
                networks: None,
                holds: None,
            });
        }
        let instances = crate::service::assigned_to(store, node).await?;
        let storage = match storage::assigned_storage(store, node).await {
            Ok(st) => match crate::images::assigned_images(store, node).await {
                Ok((images, settings)) => Some((st, images, settings)),
                Err(_) => None,
            },
            Err(_) => None,
        };
        let networks = interfaces::assigned_networks(store, node).await.ok();
        let holds = Some(holds_of(store, node).await?);
        Ok(NodeSet {
            instances,
            storage,
            networks,
            holds,
        })
    }

    /// What `node` is told of the suspensions, from every instance record and every suspension.
    async fn holds_of(store: &Store, node: &Name) -> Result<Vec<u8>, StoreError> {
        let bad = |e: &dyn std::fmt::Display| StoreError::Raft(e.to_string());
        let uid = crate::node_refs::node_uid(store, node).await;
        let uid = uid.map_err(|e| bad(&e))?;
        let every = keys::all_instances().map_err(|e| bad(&e))?;
        let suspensions = Prefix::new("holds", ["orgs"]).map_err(|e| bad(&e))?;
        let (rows, _) = store.read_prefixes(&[every, suspensions]).await?;
        // Read here on its own, not by what the index reads it with.
        let suspended = |under: &str| {
            let of = rows.iter().find(|(k, _)| k.as_str() == under);
            of.is_some_and(|(_, v)| match torngat_seam::holds::Hold::decode(&v.value) {
                Ok(h) => h.level != torngat_seam::holds::Level::Changes,
                Err(_) => true,
            })
        };
        let (mut orgs, mut projects) = (BTreeMap::new(), BTreeMap::new());
        for (key, v) in &rows {
            let segs: Vec<&str> = key.as_str().split('/').collect();
            let ["compute", "orgs", org, "projects", project, ..] = segs[..] else {
                continue;
            };
            let here = match serde_json::from_slice::<torngat_api::compute::Instance>(&v.value) {
                Ok(i) => uid.is_some_and(|u| {
                    let s = &i.status;
                    crate::node_refs::is_on(s.node.as_ref(), s.node_uid, (node, u))
                }),
                Err(_) => match super::instance_row(key, &v.value, v.revision, &mut false) {
                    Err((Hold::Node(n), _)) => n == *node,
                    Err((Hold::Everyone, _)) => true,
                    _ => false,
                },
            };
            if here && suspended(&format!("holds/orgs/{org}")) {
                let told = serde_json::json!({"org": org, "level": "stopped"});
                orgs.insert(org, told);
            }
            if here && suspended(&format!("holds/orgs/{org}/projects/{project}")) {
                let told = serde_json::json!({"org": org, "project": project, "level": "stopped"});
                projects.insert((org, project), told);
            }
        }
        let orgs: Vec<_> = orgs.into_values().collect();
        let projects: Vec<_> = projects.into_values().collect();
        let told = serde_json::json!({"v": 1, "orgs": orgs, "projects": projects});
        let told: torngat_api::node::NodeHolds =
            serde_json::from_value(told).map_err(|e| bad(&e))?;
        serde_json::to_vec(&told).map_err(|e| bad(&e))
    }
}

mod sync;
#[cfg(test)]
pub(crate) use sync::shown;
pub(crate) use sync::{Counters, NotOpened, Take, compare_again, log_faults};

#[cfg(test)]
pub(crate) mod tests;
