//! The `Sync` side of the node index: what each node is wanted to hold, object by object, with
//! the store revision it is sent at; the removal records; and the controller's side of each open
//! stream ([`crate::sync_plan::Outgoing`]), fed under the same lock as the index itself.
//!
//! - **One view.** A stream's snapshot (the wanted objects, the node's removal records and the
//!   `Compared` revision, which is the index's highest applied revision) is taken under the
//!   index's lock, and the stream is registered under it too: every change applied after that is
//!   queued on the stream, every change before it is in the snapshot.
//! - **Per node, what is placed.** For every node the index keeps the objects last known to be
//!   wanted there, with the revision each was sent at ([`Placed`]). Each applied change recomputes
//!   the nodes it touches and compares: an object new or changed is a `Put` on the node's stream
//!   (if one is open); an object that left is a removal record to write. The `Remove` itself is
//!   queued only when the record's own write comes back from the store, at the record's
//!   revision: a node is never told to remove something without a stored record. A kind the
//!   index cannot read for a node (an object that does not decode) keeps what was placed: nothing
//!   of it is sent, and nothing of it is taken as gone.
//! - **Revisions that never go back.** An object is sent at its key's revision, except: one that
//!   comes back to a node while a removal record of it exists is sent at the revision of that
//!   change (the record's is lower, and the node refuses a `Put` that is not newer than the
//!   removal it holds); the two single objects (the networks, the image settings while not
//!   stored) at the revision at which their content was last seen to change. When a node lists
//!   an object at a revision above the one it would be sent at, but not above the index's
//!   revision and not below the object's own (an earlier process sent it so), that revision is
//!   kept for it: the object has not changed since (any change since would have a higher
//!   revision), so nothing is sent and the digests agree.
//! - **Records** are written by the index's writer task while this controller serves (confirmed
//!   leader), and deleted when: the node no longer holds the object (`sync_plan::may_prune`,
//!   from a trusted cursor and evidence of this stream or the node's own report), the object is
//!   wanted on that node again, the node's record is removed, or they belong to another history.
//! - **A departure without a record** leaves the object on the node: it shows as unclaimed at the
//!   node's next comparison, and is not removed. It happens, each logged at error with the node,
//!   the kind and a count, and counted ([`Counters::departures_unrecorded`]): at
//!   [`MAX_RECORDS_PER_NODE`] records of the node (stored, queued and being written); with no
//!   history in the store; for an id that is not a key segment; when the writer's queue
//!   ([`OPS_QUEUE`]) is full; and when the write cannot be made within [`OP_WAIT`] (not serving,
//!   or the store failing).

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::Notify;
use torngat_proto::v1::{HeartbeatRequest, Held, Kind as PKind, SyncDown};

use super::*;
use crate::sync_plan::{
    Change, CompareSpacing, Declared, Enqueued, Fault, Outgoing, Plan, RemovalRecord, Settled,
    Verdict, Wanted, may_prune,
};
use crate::sync_records::Origin;

/// The JSON of an object, shared between the index and the snapshots of its streams.
pub(crate) type Bytes = Arc<[u8]>;

/// Most changes queued for one stream.
pub(crate) const MAX_PENDING: usize = 20_000;

/// Most bytes of changes queued for one stream (raised by `Outgoing` to one largest change).
pub(crate) const MAX_PENDING_BYTES: usize = 64 << 20;

/// Heartbeats a node may stay behind, unmoving, with nothing queued, before it is taken as
/// stalled.
pub(crate) const STALL_LIMIT: u32 = 3;

/// Most removal records per node, stored, queued and being written.
pub(crate) const MAX_RECORDS_PER_NODE: usize = torngat_proto::sync::MAX_OBJECTS_PER_KIND;

/// Most writes and deletes waiting for the writer.
pub(crate) const OPS_QUEUE: usize = 65_536;

/// How long an operation is tried (waiting for this controller to serve, and again after a
/// store call that failed or did not answer) before it is dropped.
const OP_WAIT: Duration = Duration::from_secs(30);

/// How long one store call of the writer may take before it is taken as failed.
const STORE_CALL: Duration = Duration::from_secs(10);

/// Unclaimed objects a stream keeps by id (the rest are only counted).
pub(crate) const MAX_UNCLAIMED_KEPT: usize = 1_000;

/// What the writer task does.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Op {
    /// A removal record of `node`'s object of kind `kind`, written whatever is there.
    Write {
        node: Name,
        /// The uid of the node's record when it was queued (the record names it). The write is
        /// dropped if the node's record is another by then.
        node_uid: Uuid,
        kind: PKind,
        origin: Origin,
        key: Key,
        value: Vec<u8>,
    },
    /// A record, if it is still at this revision.
    Delete { key: Key, rev: u64 },
    /// The store has no history: make one.
    EnsureHistory,
}

/// The key only: what the record says (its reason, its history) is not needed in a log.
impl std::fmt::Debug for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Op::Write { key, .. } => write!(f, "write {:?}", shown(key.as_str())),
            Op::Delete { key, rev } => write!(f, "delete {:?} at {rev}", shown(key.as_str())),
            Op::EnsureHistory => f.write_str("make the history"),
        }
    }
}

/// Why an object got no removal record (a departure, or an instance a comparison found unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NoRecord {
    /// The node has [`MAX_RECORDS_PER_NODE`] records already.
    AtBound,
    /// The store has no history yet.
    NoHistory,
    /// The object's id is not a key segment.
    NotAKey,
    /// The writer's queue was full.
    QueueFull,
    /// The write could not be made within [`OP_WAIT`].
    NotWritten,
    /// The node's record was removed or made again while the write waited: the record would
    /// not be the new node's.
    NodeChanged,
    /// The node has no record that decodes, so no uid to name: a record would not be this node's.
    NoNode,
}

/// Counters of what the sync side did; read by tests and logged.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// Streams ended with "compare again" by the controller.
    pub compare_again: AtomicU64,
    /// Faults found by comparisons and changes (each also logged at error).
    pub faults: AtomicU64,
    /// Inventory entries of kinds this controller does not know or the node did not declare.
    pub unknown_kinds: AtomicU64,
    /// Objects and records of kinds a node did not declare.
    pub undeclared: AtomicU64,
    /// Objects a node holds that the controller has no record of.
    pub unclaimed: AtomicU64,
    /// Inventories refused.
    pub refused: AtomicU64,
    /// Removal records queued for writing.
    pub records_written: AtomicU64,
    /// Removal records queued for deletion because the node no longer holds the object.
    pub records_pruned: AtomicU64,
    /// Departures that got no record ([`NoRecord`]): the object stays on its node, unclaimed.
    pub departures_unrecorded: AtomicU64,
    /// Instances a comparison of the same history found unknown on their node (not wanted there,
    /// no record): a record is queued for each, so that the node removes it.
    pub unknown_recorded: AtomicU64,
    /// Such instances that got no record ([`NoRecord`]): they stay on their node, unclaimed,
    /// until a later comparison records them.
    pub unknown_unrecorded: AtomicU64,
    /// Writes and deletes lost: the writer's queue was full, or they could not be made in time.
    pub ops_lost: AtomicU64,
    /// Objects kept at a revision a node listed ([`NodeIndex::open_stream`]).
    pub adopted: AtomicU64,
}

impl Counters {
    pub(crate) fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
}

/// An id from a node (or any id) as a log shows it: at most 64 characters, and not at all if it
/// holds control, invisible or direction characters (`torngat_api::is_hidden`).
pub(crate) fn shown(id: &str) -> String {
    const MAX: usize = 64;
    if id.chars().any(torngat_api::is_hidden) {
        return "<not shown: hidden characters>".into();
    }
    let mut s: String = id.chars().take(MAX).collect();
    if id.chars().nth(MAX).is_some() {
        s.push_str("...");
    }
    s
}

/// The 16 bytes a stream keeps for an object it only needs to recognise (its inventory, the
/// `Put`s sent since): the digest leaf of `(kind, id, 0)`. A collision can only keep a record
/// longer (an object taken as listed).
fn mark(key: &ObjectKey) -> [u8; 16] {
    torngat_proto::sync::leaf(key.0, &key.1, 0)
}

/// An object placed on a node: the revision of its row when it was last compared, and the
/// revision it was sent at (never lower than the row's, and never going back).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Placed {
    row: u64,
    sent: u64,
}

/// One open stream of a node.
pub(crate) struct Slot {
    stream: u64,
    out: Outgoing,
    notify: Arc<Notify>,
    /// Set with `end`: the stream's task stops sending its answer.
    cancelled: Arc<AtomicBool>,
    /// Why the stream is to end, once its task takes it.
    end: Option<tonic::Status>,
    /// Kinds the node declared that this controller could not read when the stream opened: the
    /// stream ends (compare again) once they can be read.
    excluded: BTreeSet<PKind>,
    /// Kinds this stream sends (declared and readable).
    kinds: BTreeSet<PKind>,
    /// The inventory's entries of those kinds ([`mark`]).
    listed: HashSet<[u8; 16]>,
    /// Objects a `Put` was queued for since the inventory ([`mark`]).
    put_since: HashSet<[u8; 16]>,
    /// Records whose object the inventory did not list, with the record's revision.
    absent: HashMap<ObjectKey, u64>,
    /// What the node holds that the controller has no record of, until the next stream: at most
    /// [`MAX_UNCLAIMED_KEPT`].
    unclaimed: Vec<ObjectKey>,
    /// The uid of the node's record when the stream opened (none: it did not decode). Only the
    /// records of that uid reach the stream: a node enrolled again under the same name is
    /// another node.
    node_uid: Option<Uuid>,
    /// The highest trusted cursor the node reported.
    cursor: u64,
    /// Something changed that may let a record go (a higher cursor, a report, a record, the
    /// answer): the next heartbeat looks at the node's records.
    prune_due: bool,
    /// The stream's sender, to tell whether the transport still holds messages for the node.
    tx: mpsc::WeakSender<Result<SyncDown, tonic::Status>>,
}

impl Slot {
    fn ended(&mut self, status: tonic::Status) {
        if self.end.is_none() {
            self.end = Some(status);
        }
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// Messages handed to the transport and not taken by it yet.
    fn transport_busy(&self) -> bool {
        self.tx
            .upgrade()
            .is_some_and(|tx| tx.capacity() < tx.max_capacity())
    }
}

/// The status that ends a stream so that the node compares again at once.
pub(crate) fn compare_again() -> tonic::Status {
    tonic::Status::aborted("compare again")
}

/// The sync side of the index's state.
pub(crate) struct SyncSide {
    placed: HashMap<Name, BTreeMap<ObjectKey, Placed>>,
    /// Each node's networks object as last computed, with its revision.
    networks: HashMap<Name, (Bytes, u64)>,
    pub(crate) slots: HashMap<Name, Slot>,
    spacing: HashMap<Name, CompareSpacing>,
    /// A node's report that a removal is done, by node uid and object: the index's revision when
    /// it was accepted.
    gone: HashMap<(Uuid, ObjectKey), u64>,
    /// Record writes queued or being written, by node uid, not yet seen stored.
    writing: HashMap<Uuid, HashSet<Key>>,
    /// Objects without a record in the change being applied, to log once each.
    unrecorded: BTreeMap<Unrecorded, u64>,
    pub(crate) ops: Vec<Op>,
    next_stream: u64,
    /// [`MAX_RECORDS_PER_NODE`], or a test's.
    max_records: usize,
}

impl SyncSide {
    /// A sync side that keeps at most `max_records` records per node.
    pub(super) fn new(max_records: usize) -> Self {
        Self {
            max_records,
            ..Self::default()
        }
    }
}

impl Default for SyncSide {
    fn default() -> Self {
        // Unique per node and process: a random start, so that a heartbeat of a stream of an
        // earlier process is never taken for one of this process.
        let start = uuid::Uuid::new_v4().as_u64_pair().0 >> 2;
        Self {
            placed: HashMap::new(),
            networks: HashMap::new(),
            slots: HashMap::new(),
            spacing: HashMap::new(),
            gone: HashMap::new(),
            writing: HashMap::new(),
            unrecorded: BTreeMap::new(),
            ops: Vec::new(),
            next_stream: start.max(1),
            max_records: MAX_RECORDS_PER_NODE,
        }
    }
}

/// Objects of one node and kind that got no record for one reason, by origin.
pub(super) type Unrecorded = (Name, PKind, NoRecord, Origin);

/// Logs the objects that got no record, one line per node, kind, reason and origin, and counts
/// them.
pub(super) fn log_unrecorded(counters: &Counters, unrecorded: BTreeMap<Unrecorded, u64>) {
    for ((node, kind, why, origin), count) in unrecorded {
        match origin {
            Origin::Departure => {
                Counters::add(&counters.departures_unrecorded, count);
                tracing::error!(node = %node, kind = ?kind, count, why = ?why, origin = "departure",
                    "objects left a node without a removal record: they stay there, and show as unclaimed at its next comparison");
            }
            Origin::Comparison => {
                Counters::add(&counters.unknown_unrecorded, count);
                tracing::error!(node = %node, kind = ?kind, count, why = ?why, origin = "comparison",
                    "instances a comparison found unknown on a node got no removal record: they stay there, unclaimed, until a later comparison records them");
            }
        }
    }
}

/// What a node is wanted to hold now, by kind, and the kinds that cannot be read for it.
pub(crate) struct NodeWanted {
    /// The object's row revision and JSON.
    objects: BTreeMap<ObjectKey, (u64, Bytes)>,
    unavailable: BTreeSet<PKind>,
}

const STORAGE_KINDS: [PKind; 5] = [
    PKind::Pool,
    PKind::Volume,
    PKind::VolumeType,
    PKind::Image,
    PKind::ImageSettings,
];

fn id(uid: Uuid) -> String {
    uid.hyphenated().to_string()
}

impl World {
    /// What `node` is wanted to hold, as [`World::set_for`] gives it, object by object: the
    /// same filters, so the two cannot disagree (the property test checks it). The networks are
    /// left to the caller (their revision is the sync side's).
    /// Some instance that may be on `node` does not decode: what is wanted there is not known.
    fn instances_unreadable(&self, node: &Name) -> bool {
        self.instances_held.any(&None) || self.instances_held.any(&Some(node.clone()))
    }

    fn wanted_rows(&self, node: &Name) -> NodeWanted {
        let mut objects = BTreeMap::new();
        let mut unavailable = BTreeSet::new();
        if self.instances_unreadable(node) {
            unavailable.insert(PKind::Instance);
        } else {
            for i in self
                .instances_on
                .get(node)
                .filter_map(|k| self.instances.ok(k))
            {
                objects.insert((PKind::Instance, id(i.uid)), (i.rev, i.bytes.clone()));
            }
        }
        let storage_bad =
            self.pools.bad + self.volumes.bad + self.volume_types.bad + self.images.bad > 0
                || matches!(self.settings, Some(Err(())));
        if storage_bad {
            unavailable.extend(STORAGE_KINDS);
        } else {
            let pools: Vec<&Pool> = self
                .pools_on
                .get(node)
                .filter_map(|k| self.pools.ok(k))
                .filter(|p| p.claimed)
                .collect();
            let on: BTreeSet<&Key> = pools
                .iter()
                .flat_map(|p| self.volumes_on.get(&p.uid))
                .collect();
            let mut used = BTreeSet::new();
            for p in pools {
                objects.insert((PKind::Pool, id(p.uid)), (p.rev, p.bytes.clone()));
            }
            for v in on
                .into_iter()
                .filter_map(|k| self.volumes.ok(k))
                .filter(|v| v.sent)
            {
                used.insert(&v.volume_type);
                objects.insert((PKind::Volume, id(v.uid)), (v.rev, v.bytes.clone()));
            }
            for t in self
                .volume_types
                .rows
                .values()
                .filter_map(|r| r.as_ref().ok())
            {
                if let (true, Some(b)) = (used.contains(&t.name), &t.bytes) {
                    objects.insert((PKind::VolumeType, id(t.uid)), (t.rev, b.clone()));
                }
            }
            for i in self
                .images_on
                .get(node)
                .filter_map(|k| self.images.ok(k))
                .filter(|i| i.importing)
            {
                objects.insert((PKind::Image, id(i.uid)), (i.rev, i.bytes.clone()));
            }
            let settings = match &self.settings {
                Some(Ok(b)) => Some(b.clone()),
                _ => serde_json::to_vec(&ImageSettings::default())
                    .ok()
                    .map(Bytes::from),
            };
            if let Some(b) = settings {
                objects.insert(
                    (PKind::ImageSettings, String::new()),
                    (self.settings_rev, b),
                );
            }
        }
        NodeWanted {
            objects,
            unavailable,
        }
    }

    /// Every node name the index knows of: those with a record, and those objects name.
    fn node_names(&self) -> BTreeSet<Name> {
        let mut names: BTreeSet<Name> = self
            .nodes
            .rows
            .values()
            .filter_map(|r| r.as_ref().ok())
            .map(|(n, _)| n.clone())
            .collect();
        names.extend(self.instances_on.0.keys().cloned());
        names.extend(self.pools_on.0.keys().cloned());
        names.extend(self.images_on.0.keys().cloned());
        names.extend(self.hosts_on.0.keys().cloned());
        names
    }

    /// The uid of `node`'s record, if it has one that decodes.
    pub(super) fn node_uid(&self, node: &Name) -> Option<Uuid> {
        self.nodes_named
            .get(node)
            .find_map(|k| self.nodes.ok(k))
            .map(|(_, uid)| *uid)
    }

    /// The name of the node whose record has uid `uid`, if one does and decodes.
    pub(super) fn node_named(&self, uid: Uuid) -> Option<Name> {
        self.nodes_by_uid
            .get(&uid)
            .find_map(|k| self.nodes.ok(k))
            .map(|(name, _)| name.clone())
    }

    /// The removal records of the node of uid `node`, as the comparison takes them.
    fn records_of(&self, node: Option<Uuid>) -> BTreeMap<ObjectKey, RemovalRecord> {
        let Some(node) = node else {
            return BTreeMap::new();
        };
        self.records_range(node)
            .map(|((_, k), r)| {
                (
                    k.clone(),
                    RemovalRecord {
                        revision: r.rev,
                        reason: r.reason,
                    },
                )
            })
            .collect()
    }

    fn records_range(&self, node: Uuid) -> impl Iterator<Item = (&(Uuid, ObjectKey), &Rec)> {
        self.records
            .range((node, (PKind::Unspecified, String::new()))..)
            .take_while(move |((n, _), _)| *n == node)
    }

    /// Why an object left `node`: moved if it is an instance or image now on another node.
    fn leave_reason(&self, node: &Name, key: &ObjectKey) -> Reason {
        let elsewhere = |n: Option<&Name>| n.is_some_and(|n| n != node);
        let elsewhere = match (key.0, key.1.parse::<Uuid>()) {
            (PKind::Instance, Ok(u)) => self
                .instances_by_uid
                .get(&u)
                .filter_map(|k| self.instances.ok(k))
                .any(|i| elsewhere(i.node.as_ref())),
            (PKind::Image, Ok(u)) => self
                .images_by_uid
                .get(&u)
                .filter_map(|k| self.images.ok(k))
                .any(|i| elsewhere(i.node.as_ref())),
            _ => false,
        };
        if elsewhere {
            Reason::Moved
        } else {
            Reason::Deleted
        }
    }
}

/// What a stream needs to compare, taken under the index's lock with its registration.
pub(crate) struct Opened {
    pub start: SyncDown,
    pub stream: u64,
    pub wanted: BTreeMap<ObjectKey, Wanted<Bytes>>,
    pub records: BTreeMap<ObjectKey, RemovalRecord>,
    pub declared: Declared,
    /// The index's revision at the snapshot: the `Compared` revision.
    pub compared: u64,
    pub notify: Arc<Notify>,
    /// Set once the stream is to end (replaced by a newer one, or compare again): its task stops
    /// sending its answer.
    pub cancelled: Arc<AtomicBool>,
}

/// Why a stream cannot open now.
#[derive(Debug)]
pub(crate) enum NotOpened {
    /// The index is being built, or not confirmed lately, or the store has no history yet.
    Wait,
    Unavailable,
    Refused(tonic::Status),
}

/// What a stream's task takes next.
#[derive(Debug)]
pub(crate) enum Take {
    Msg(SyncDown),
    Nothing,
    End(tonic::Status),
}

impl State {
    /// Brings what is placed on `node` up to date with the index: a `Put` on its stream for each
    /// object new or changed, a removal record to write for each object that left (and a record
    /// to delete for each object that came back). Returns what is wanted there now (the networks
    /// included), for a stream's snapshot.
    pub(super) fn track(&mut self, node: &Name, counters: &Counters) -> NodeWanted {
        let top = self.world.top;
        let mut wanted = self.world.wanted_rows(node);
        // The networks: their own revision, moved when their content changes.
        match self.world.networks_of(node) {
            Some(b) => {
                let (bytes, rev) = self
                    .sync
                    .networks
                    .entry(node.clone())
                    .and_modify(|(old, rev)| {
                        if **old != *b {
                            *old = b.clone().into();
                            *rev = top;
                        }
                    })
                    .or_insert_with(|| (b.into(), top));
                wanted
                    .objects
                    .insert((PKind::Networks, String::new()), (*rev, bytes.clone()));
            }
            None => {
                wanted.unavailable.insert(PKind::Networks);
            }
        }
        let old = self.sync.placed.remove(node).unwrap_or_default();
        // A kind that cannot be read keeps what was placed.
        let mut placed: BTreeMap<ObjectKey, Placed> = old
            .iter()
            .filter(|(k, _)| wanted.unavailable.contains(&k.0))
            .map(|(k, p)| (k.clone(), *p))
            .collect();
        let mut puts = Vec::new();
        let uid = self.world.node_uid(node);
        for (key, (row, json)) in &wanted.objects {
            let record = uid.and_then(|u| self.world.records.get(&(u, key.clone())));
            let p = match old.get(key) {
                Some(p) if p.row == *row => *p,
                // Changed: every change is above any revision it was sent at before.
                Some(p) => Placed {
                    row: *row,
                    sent: (*row).max(p.sent),
                },
                // Back while a record of its removal exists: newer than that removal.
                None if record.is_some() => Placed {
                    row: *row,
                    sent: top,
                },
                None => Placed {
                    row: *row,
                    sent: *row,
                },
            };
            if let (None, Some(r)) = (old.get(key), record) {
                // Wanted on this node again: its record goes, and no `Remove` is sent for it.
                self.sync.ops.push(Op::Delete {
                    key: r.key.clone(),
                    rev: r.rev,
                });
            }
            if old.get(key) != Some(&p) {
                puts.push((key.clone(), p.sent, json.clone()));
            }
            placed.insert(key.clone(), p);
        }
        // What left: a record each (the `Remove` follows when it is stored).
        for key in old.keys().filter(|k| !placed.contains_key(*k)) {
            self.leave(node, key);
        }
        for (key, revision, json) in puts {
            self.queue_put(node, key, revision, json.to_vec(), counters);
        }
        if !placed.is_empty() {
            self.sync.placed.insert(node.clone(), placed);
        }
        if let Some(slot) = self.sync.slots.get_mut(node)
            && slot
                .excluded
                .iter()
                .any(|k| !wanted.unavailable.contains(k))
        {
            // A kind it left out can be read again: it must be compared.
            slot.ended(compare_again());
        }
        wanted
    }

    /// Records of the node of uid `node`: stored, and queued or being written.
    fn records_held(&self, node: Uuid) -> usize {
        self.world.record_counts.get(&node).copied().unwrap_or(0)
            + self.sync.writing.get(&node).map_or(0, HashSet::len)
    }

    /// `key` left `node`: its record is queued, or the departure is noted as unrecorded.
    fn leave(&mut self, node: &Name, key: &ObjectKey) {
        let reason = self.world.leave_reason(node, key);
        let uid = self.world.node_uid(node);
        self.record(node, uid, key, reason, Origin::Departure);
    }

    /// Queues a removal record of `key` on `node`, the node whose record has uid `uid` now, or
    /// notes why it gets none. Records are keyed by the node's uid: none is written for a node
    /// without a record that decodes.
    fn record(
        &mut self,
        node: &Name,
        uid: Option<Uuid>,
        key: &ObjectKey,
        reason: Reason,
        origin: Origin,
    ) -> bool {
        let Some(segment) = crate::sync_records::kind_segment(key.0) else {
            // One object per node: never removed.
            return false;
        };
        let written = match (&self.world.history, uid) {
            (Some(Ok(_)), None) => Err(NoRecord::NoNode),
            (Some(Ok(_)), Some(uid)) if self.records_held(uid) >= self.sync.max_records => {
                Err(NoRecord::AtBound)
            }
            (Some(Ok(history)), Some(uid)) => keys::removal(uid, segment, &key.1)
                .ok()
                .zip(crate::sync_records::encode_record(reason, history, origin))
                .map(|kv| (kv, uid))
                .ok_or(NoRecord::NotAKey),
            _ => Err(NoRecord::NoHistory),
        };
        match written {
            Ok(((k, value), node_uid)) => {
                self.sync
                    .writing
                    .entry(node_uid)
                    .or_default()
                    .insert(k.clone());
                self.sync.ops.push(Op::Write {
                    node: node.clone(),
                    node_uid,
                    kind: key.0,
                    origin,
                    key: k,
                    value,
                });
                true
            }
            Err(why) => {
                *self
                    .sync
                    .unrecorded
                    .entry((node.clone(), key.0, why, origin))
                    .or_default() += 1;
                false
            }
        }
    }

    /// The instances a comparison of the same history found on `node` that are neither wanted
    /// there nor recorded ([`Plan::unclaimed`]: listed, not being removed): lost, since nothing
    /// will ever claim them, so each gets a removal record (its `Remove` follows once it is
    /// stored). Checked again against the index as it is now, not the comparison's snapshot: one
    /// placed there since, or with a record stored or being written since, gets none. Nothing
    /// is recorded while some instance that may be on the node does not decode. Other kinds
    /// stay unclaimed. Returns how many were queued.
    fn record_unknown(&mut self, node: &Name, uid: Uuid, unclaimed: &[ObjectKey]) -> u64 {
        // The stream's node is no longer the one of that name (enrolled again): nothing.
        if self.world.instances_unreadable(node) || self.world.node_uid(node) != Some(uid) {
            return 0;
        }
        let mut queued = 0;
        for key in unclaimed.iter().filter(|k| k.0 == PKind::Instance) {
            let placed = self
                .sync
                .placed
                .get(node)
                .is_some_and(|p| p.contains_key(key));
            let recorded = self.world.records.contains_key(&(uid, key.clone()));
            let writing = crate::sync_records::kind_segment(key.0)
                .and_then(|seg| keys::removal(uid, seg, &key.1).ok())
                .is_some_and(|k| self.sync.writing.get(&uid).is_some_and(|w| w.contains(&k)));
            if placed || recorded || writing {
                continue;
            }
            let reason = self.world.leave_reason(node, key);
            if self.record(node, Some(uid), key, reason, Origin::Comparison) {
                queued += 1;
            }
        }
        queued
    }

    /// Queues a `Put` on the node's open stream, if any.
    fn queue_put(
        &mut self,
        node: &Name,
        key: ObjectKey,
        revision: u64,
        json: Vec<u8>,
        counters: &Counters,
    ) {
        // A report of "gone" is forgotten when the object is sent again.
        if let Some(uid) = self.world.node_uid(node) {
            self.sync.gone.remove(&(uid, key.clone()));
        }
        let Some(slot) = self.sync.slots.get_mut(node) else {
            return;
        };
        slot.put_since.insert(mark(&key));
        let change = Change::Put {
            kind: key.0,
            id: key.1,
            revision,
            json,
        };
        enqueue(node, slot, change, counters);
    }

    /// A removal record of the node of uid `uid` was stored: its `Remove` goes to that node's
    /// stream (only a stream opened for that uid), unless the object is wanted there again (then
    /// the record goes).
    pub(super) fn record_stored(&mut self, uid: Uuid, key: &ObjectKey, counters: &Counters) {
        let Some(rec) = self.world.records.get(&(uid, key.clone())).cloned() else {
            return;
        };
        let Some(node) = self.world.node_named(uid) else {
            return;
        };
        if self
            .sync
            .placed
            .get(&node)
            .is_some_and(|p| p.contains_key(key))
        {
            self.sync.ops.push(Op::Delete {
                key: rec.key,
                rev: rec.rev,
            });
            return;
        }
        if let Some(slot) = self
            .sync
            .slots
            .get_mut(&node)
            .filter(|s| s.node_uid == Some(uid))
        {
            slot.prune_due = true;
            let change = Change::Remove {
                kind: key.0,
                id: key.1.clone(),
                revision: rec.rev,
                reason: rec.reason,
            };
            enqueue(&node, slot, change, counters);
        }
    }

    /// A node's record was removed, or replaced by another node's (another uid) under the same
    /// name: the removal records of the old uid go, what is kept for the name is forgotten, and
    /// the name's open stream ends (a new one is the new node's).
    pub(super) fn node_removed(&mut self, node: &Name, old: Option<Uuid>) {
        if let Some(old) = old {
            let doomed: Vec<Op> = self
                .world
                .records_range(old)
                .map(|(_, r)| Op::Delete {
                    key: r.key.clone(),
                    rev: r.rev,
                })
                .collect();
            self.sync.ops.extend(doomed);
            self.sync.gone.retain(|(n, _), _| *n != old);
        }
        self.sync.placed.remove(node);
        self.sync.networks.remove(node);
        self.sync.spacing.remove(node);
        if let Some(slot) = self.sync.slots.get_mut(node) {
            slot.ended(compare_again());
        }
    }

    /// After a build: writes the build's read already holds are no longer being written, every
    /// node is brought up to date ([`State::track`]), and the records of another history are
    /// deleted.
    pub(super) fn track_all(&mut self, counters: &Counters) {
        let world = &self.world;
        self.sync.writing.retain(|node, keys| {
            let stored: HashSet<&Key> = world.records_range(*node).map(|(_, r)| &r.key).collect();
            keys.retain(|k| !stored.contains(k));
            !keys.is_empty()
        });
        let mut names = self.world.node_names();
        names.extend(self.sync.placed.keys().cloned());
        for n in names {
            self.track(&n, counters);
        }
        self.collect_stale();
        if self.world.history.is_none() {
            self.sync.ops.push(Op::EnsureHistory);
        }
    }

    pub(super) fn collect_stale(&mut self) {
        let stale = std::mem::take(&mut self.world.stale_records);
        self.sync
            .ops
            .extend(stale.into_iter().map(|(key, rev)| Op::Delete { key, rev }));
    }

    /// After a rebuild, the records whose changes the lag lost, against the records before it:
    /// one new, or written again (another revision), is handled as stored (its `Remove` goes to
    /// the node's open stream, unless the object is placed there again); one gone is handled as
    /// deleted.
    pub(super) fn records_rebuilt(
        &mut self,
        before: BTreeMap<(Uuid, ObjectKey), Rec>,
        counters: &Counters,
    ) {
        let stored: Vec<(Uuid, ObjectKey)> = self
            .world
            .records
            .iter()
            .filter(|(at, r)| before.get(*at).is_none_or(|b| b.rev != r.rev))
            .map(|(at, _)| at.clone())
            .collect();
        for (uid, key) in stored {
            self.record_stored(uid, &key, counters);
        }
        for (at, r) in before {
            if !self.world.records.contains_key(&at) {
                self.record_deleted(&r.key);
            }
        }
    }

    /// Ends every open stream with "compare again" (the history was replaced).
    pub(super) fn end_all(&mut self) {
        for slot in self.sync.slots.values_mut() {
            slot.ended(compare_again());
        }
    }

    /// A record write is no longer on its way (it came back, whatever it holds, or it was
    /// dropped): it no longer counts towards its node's bound.
    pub(super) fn not_writing(&mut self, key: &Key) {
        let Some((node, _)) = removal_parts(key) else {
            return;
        };
        if let Some(w) = self.sync.writing.get_mut(&node) {
            w.remove(key);
            if w.is_empty() {
                self.sync.writing.remove(&node);
            }
        }
    }

    /// A record was deleted: the node's report of that removal has served.
    pub(super) fn record_deleted(&mut self, key: &Key) {
        if let Some(at) = removal_parts(key) {
            self.sync.gone.remove(&at);
        }
    }

    /// A record's deletion was dropped: the node's records are looked at again at its next
    /// heartbeat, which queues it again if it may still go.
    fn delete_dropped(&mut self, key: &Key) {
        if let Some((uid, _)) = removal_parts(key)
            && let Some(slot) = self
                .sync
                .slots
                .values_mut()
                .find(|s| s.node_uid == Some(uid))
        {
            slot.prune_due = true;
        }
    }

    /// The departures without a record noted since the last call, to log.
    pub(super) fn take_unrecorded(&mut self) -> BTreeMap<Unrecorded, u64> {
        std::mem::take(&mut self.sync.unrecorded)
    }
}

fn enqueue(node: &Name, slot: &mut Slot, change: Change, counters: &Counters) {
    let (kind, id) = match &change {
        Change::Put { kind, id, .. } | Change::Remove { kind, id, .. } => (*kind, id.clone()),
    };
    match slot.out.enqueue(change) {
        Enqueued::Queued => slot.notify.notify_one(),
        Enqueued::CompareAgain => {
            Counters::add(&counters.compare_again, 1);
            tracing::warn!(node = %node, stream = slot.stream,
                "a node's stream fell behind its changes: it compares again");
            slot.ended(compare_again());
        }
        Enqueued::Undeliverable(why) => {
            Counters::add(&counters.faults, 1);
            tracing::error!(node = %node, kind = ?kind, id = ?shown(&id), why = ?why,
                "a change the node would refuse is not sent");
        }
        Enqueued::Ignored | Enqueued::Broken => {}
    }
}

/// Lines logged per comparison for each kind of finding about single objects; the rest are
/// counted in one more line.
pub(crate) const LOGGED_PER_COMPARISON: u64 = 8;

/// Logs the faults of a comparison (ids only, never an object; at most
/// [`LOGGED_PER_COMPARISON`] of each fault, then a count) and counts them.
pub(crate) fn log_faults(node: &Name, faults: &[Fault], counters: &Counters) {
    Counters::add(&counters.faults, faults.len() as u64);
    let (mut higher, mut below, mut refused) = (0u64, 0u64, 0u64);
    for f in faults {
        match f {
            Fault::HigherOnNode {
                kind,
                id,
                held,
                wanted,
            } => {
                higher += 1;
                if higher <= LOGGED_PER_COMPARISON {
                    tracing::error!(node = %node, kind = ?kind, id = ?shown(id), held, wanted,
                        "the node holds a newer revision than the controller wants: left alone");
                }
            }
            Fault::RecordBelowHeld {
                kind,
                id,
                held,
                record,
            } => {
                below += 1;
                if below <= LOGGED_PER_COMPARISON {
                    tracing::error!(node = %node, kind = ?kind, id = ?shown(id), held, record,
                        "the node holds a newer revision than the record of its removal: left alone");
                }
            }
            Fault::Undeliverable { kind, id, why } => {
                refused += 1;
                if refused <= LOGGED_PER_COMPARISON {
                    tracing::error!(node = %node, kind = ?kind, id = ?shown(id), why = ?why,
                        "an object the node would refuse is not sent");
                }
            }
        }
    }
    for (count, what) in [
        (higher, "newer revisions on the node"),
        (below, "newer revisions than their removal records"),
        (refused, "objects the node would refuse"),
    ] {
        if count > LOGGED_PER_COMPARISON {
            tracing::error!(node = %node, count, what, "faults of one comparison (the first are logged above)");
        }
    }
}

impl NodeIndex {
    /// Opens a stream of `node` (whose certificate is `cert`) that declared `kinds` and the
    /// history `node_history`, and listed `inventory`: its snapshot and its `Start`, registered so
    /// that every later change is queued on it. A newer stream of the node replaces (ends) the
    /// older one.
    ///
    /// In the same history, an object the node lists above the revision it would be sent at, but
    /// not above the index's revision nor below the object's own (as an earlier process sent it,
    /// see the module docs), is kept at the node's revision.
    pub(crate) fn open_stream(
        &self,
        node: &Name,
        cert: &[u8],
        first: (&[u8], &[i32]),
        inventory: &[Held],
        tx: mpsc::WeakSender<Result<SyncDown, tonic::Status>>,
    ) -> Result<Opened, NotOpened> {
        let (node_history, kinds) = first;
        let counters = &self.shared.counters;
        let mut st = self.shared.write();
        match (st.status, self.shared.lead(&st)) {
            (Status::Building, _) | (Status::Ready, Lead::Waiting) => return Err(NotOpened::Wait),
            (Status::Unavailable, _) | (Status::Ready, Lead::Lost) => {
                return Err(NotOpened::Unavailable);
            }
            (Status::Ready, Lead::Serving) => {}
        }
        st.world.admits(node, cert).map_err(NotOpened::Refused)?;
        let Some(Ok(history)) = st.world.history.clone() else {
            // A store made before histories existed, or one whose making was lost: made now.
            drop(st);
            self.send_ops(vec![Op::EnsureHistory]);
            return Err(NotOpened::Wait);
        };
        let rebase = !node_history.is_empty() && node_history != history.as_slice();
        let NodeWanted {
            objects,
            unavailable,
        } = st.track(node, counters);
        let top = st.world.top;
        let mut adopted = 0u64;
        if !rebase && let Some(placed) = st.sync.placed.get_mut(node) {
            for h in inventory.iter().filter(|h| !h.removing) {
                let Some(kind) = torngat_proto::sync::known_kind(h.kind) else {
                    continue;
                };
                if let Some(p) = placed.get_mut(&(kind, h.id.clone()))
                    && h.revision > p.sent
                    && h.revision <= top
                    && p.row <= h.revision
                {
                    if adopted < LOGGED_PER_COMPARISON {
                        tracing::warn!(node = %node, kind = ?kind, id = ?shown(&h.id),
                            listed = h.revision, would_send = p.sent,
                            "the node lists a newer revision than the controller would send: kept (sent so by an earlier controller process?)");
                    }
                    p.sent = h.revision;
                    adopted += 1;
                }
            }
        }
        if adopted > LOGGED_PER_COMPARISON {
            tracing::warn!(node = %node, count = adopted,
                "objects kept at newer revisions the node lists (the first are logged above)");
        }
        Counters::add(&counters.adopted, adopted);
        let ops = std::mem::take(&mut st.sync.ops);
        let unrecorded = st.take_unrecorded();
        // At the revisions they are sent at: exactly what is placed for the readable kinds.
        let placed = st.sync.placed.get(node);
        let wanted: BTreeMap<ObjectKey, Wanted<Bytes>> = objects
            .into_iter()
            .filter_map(|(key, (_, json))| {
                let p = placed?.get(&key)?;
                Some((
                    key,
                    Wanted {
                        revision: p.sent,
                        json,
                    },
                ))
            })
            .collect();
        let declared_kinds: BTreeSet<PKind> = kinds
            .iter()
            .filter_map(|k| torngat_proto::sync::known_kind(*k))
            .collect();
        let refused =
            declared_kinds.contains(&PKind::Instance) && unavailable.contains(&PKind::Instance);
        let declared = Declared {
            rebase,
            kinds: declared_kinds.difference(&unavailable).copied().collect(),
        };
        let stream = st.sync.next_stream;
        // Read with the node's wanted set, under the same lock: the stream is this node's.
        let node_uid = st.world.node_uid(node);
        let max_pending = self.shared.hooks.max_pending().unwrap_or(MAX_PENDING);
        let mut out = Outgoing::new(max_pending, MAX_PENDING_BYTES, STALL_LIMIT);
        // The history is one the index read (16 bytes) and the number is not 0: it starts.
        let started = (!refused)
            .then(|| out.begin(&history, stream, &wanted, &declared).ok())
            .flatten();
        let opened = started.map(|start| {
            st.sync.next_stream = stream.wrapping_add(1).max(1);
            let notify = Arc::new(Notify::new());
            let cancelled = Arc::new(AtomicBool::new(false));
            let slot = Slot {
                stream,
                out,
                notify: notify.clone(),
                cancelled: cancelled.clone(),
                end: None,
                excluded: declared_kinds.intersection(&unavailable).copied().collect(),
                kinds: declared.kinds.clone(),
                listed: HashSet::new(),
                put_since: HashSet::new(),
                absent: HashMap::new(),
                unclaimed: Vec::new(),
                node_uid,
                cursor: 0,
                prune_due: false,
                tx,
            };
            if let Some(mut older) = st.sync.slots.insert(node.clone(), slot) {
                older.ended(tonic::Status::aborted("replaced by a newer stream"));
            }
            Opened {
                start,
                stream,
                records: st.world.records_of(node_uid),
                wanted,
                declared,
                compared: top,
                notify,
                cancelled,
            }
        });
        drop(st);
        self.send_ops(ops);
        log_unrecorded(counters, unrecorded);
        match opened {
            Some(o) => Ok(o),
            // An instance that may be this node's does not decode. The node's handlers stop
            // what their list leaves out, so it is not compared without its instances (as its
            // set was held before); its open stream, if any, keeps what it has.
            None if refused => Err(NotOpened::Refused(tonic::Status::internal(
                "an instance of this node does not decode: compare later",
            ))),
            None => Err(NotOpened::Unavailable),
        }
    }

    /// Numbers a stream's comparison and keeps what it found: what the node listed, the records
    /// its inventory confirms, the unclaimed objects (at most [`MAX_UNCLAIMED_KEPT`]). `None` if
    /// the stream was replaced or ended.
    pub(crate) fn answer(
        &self,
        node: &Name,
        stream: u64,
        inventory: &[Held],
        plan: Plan,
        rebase: bool,
        compared: u64,
    ) -> Option<Vec<SyncDown>> {
        let mut guard = self.shared.write();
        let st = &mut *guard;
        let slot = st.sync.slots.get_mut(node).filter(|s| s.stream == stream)?;
        if slot.end.is_some() {
            return None;
        }
        slot.listed = inventory
            .iter()
            .filter_map(|h| {
                let k = torngat_proto::sync::known_kind(h.kind)?;
                slot.kinds.contains(&k).then(|| mark(&(k, h.id.clone())))
            })
            .collect();
        // What the node holds of the kinds left out (unreadable here): it keeps them, and they
        // stay in its digest, so in this stream's too.
        for h in inventory.iter().filter(|h| !h.removing) {
            if let Some(k) = torngat_proto::sync::known_kind(h.kind)
                && slot.excluded.contains(&k)
            {
                slot.out.hold(k, &h.id, h.revision);
            }
        }
        // What it holds that is not sent (refused): it keeps them too.
        for ((k, id), revision) in &plan.refused_held {
            slot.out.hold(*k, id, *revision);
        }
        slot.absent = plan.gone.iter().cloned().collect();
        slot.unclaimed = plan
            .unclaimed
            .iter()
            .take(MAX_UNCLAIMED_KEPT)
            .cloned()
            .collect();
        slot.prune_due = true;
        for m in &plan.messages {
            if let torngat_proto::v1::sync_down::Msg::Put(p) = m
                && let Some(k) = torngat_proto::sync::known_kind(p.kind)
            {
                let key = (k, p.id.clone());
                slot.put_since.insert(mark(&key));
                if let Some(uid) = slot.node_uid {
                    st.sync.gone.remove(&(uid, key));
                }
            }
        }
        let answer = slot.out.answer(plan.messages, compared);
        let node_uid = slot.node_uid;
        // Only in a comparison of the same history (after a restore the node stops what it holds
        // unclaimed, and keeps it), and only while this index is built and serving.
        let serving = matches!(self.may(st), View::Ready(()));
        if let (false, true, Some(uid)) = (rebase, serving, node_uid) {
            let queued = st.record_unknown(node, uid, &plan.unclaimed);
            let ops = std::mem::take(&mut st.sync.ops);
            let unrecorded = st.take_unrecorded();
            drop(guard);
            if queued > 0 {
                Counters::add(&self.shared.counters.unknown_recorded, queued);
                tracing::warn!(node = %node, kind = ?PKind::Instance, count = queued,
                    origin = "comparison",
                    "instances unknown to the controller on a node: removal records queued, the node will stop and remove them (their volumes stay)");
            }
            send_ops(&self.shared, ops);
            log_unrecorded(&self.shared.counters, unrecorded);
        }
        Some(answer)
    }

    /// The next message of a stream, or why it ends.
    pub(crate) fn take(&self, node: &Name, stream: u64) -> Take {
        let mut st = self.shared.write();
        let Some(slot) = st.sync.slots.get_mut(node).filter(|s| s.stream == stream) else {
            return Take::End(tonic::Status::aborted("replaced by a newer stream"));
        };
        if let Some(e) = slot.end.take() {
            st.sync.slots.remove(node);
            return Take::End(e);
        }
        match slot.out.take_next() {
            Ok(Some(m)) => Take::Msg(m),
            Ok(None) => Take::Nothing,
            Err(_) => {
                st.sync.slots.remove(node);
                Take::End(compare_again())
            }
        }
    }

    /// The stream ended: its slot goes, unless a newer one replaced it.
    pub(crate) fn close(&self, node: &Name, stream: u64) {
        let mut st = self.shared.write();
        if st.sync.slots.get(node).is_some_and(|s| s.stream == stream) {
            st.sync.slots.remove(node);
        }
    }

    /// A heartbeat's `stream`, `seq`, `cursor` and `digest`, read together from one request and
    /// checked under one lock: a digest that differs or a node that stalled ends the stream
    /// ("compare again", spaced per node by [`CompareSpacing`]); a trusted cursor that moved
    /// prunes the records the node no longer needs. A heartbeat of another stream counts for
    /// nothing.
    pub(crate) fn heartbeat_sync(&self, node: &Name, hb: &HeartbeatRequest) {
        let mut guard = self.shared.write();
        self.heartbeat_locked(&mut guard, node, hb);
        let ops = std::mem::take(&mut guard.sync.ops);
        drop(guard);
        send_ops(&self.shared, ops);
    }

    fn heartbeat_locked(&self, st: &mut State, node: &Name, hb: &HeartbeatRequest) {
        let counters = &self.shared.counters;
        let now = self.shared.started.elapsed();
        if st.status != Status::Ready || self.shared.lead(st) != Lead::Serving {
            return;
        }
        let Some(slot) = st
            .sync
            .slots
            .get_mut(node)
            .filter(|s| s.stream == hb.stream)
        else {
            return;
        };
        // Messages still in the transport: the node is behind, not stalled.
        let verdict = if slot.transport_busy() {
            Verdict::NotYet
        } else {
            slot.out.check(hb.stream, hb.seq, &hb.digest)
        };
        match verdict {
            Verdict::Differ | Verdict::Stalled => {
                if st.sync.spacing.entry(node.clone()).or_default().allow(now) {
                    Counters::add(&counters.compare_again, 1);
                    tracing::warn!(node = %node, stream = hb.stream, verdict = ?verdict,
                        "a node and the controller disagree: it compares again");
                    slot.ended(compare_again());
                }
            }
            Verdict::Agree => st.sync.spacing.entry(node.clone()).or_default().agreed(),
            Verdict::NotYet => {}
        }
        if slot.out.cursor_trusted(hb.stream, hb.seq) {
            // Untrusted, but about this node alone: at most what was sent.
            let cursor = slot.cursor.max(hb.cursor.min(st.world.top));
            slot.prune_due |= cursor > slot.cursor;
            slot.cursor = cursor;
            prune(node, st, counters);
        }
    }

    /// The node reports the work of a `Remove` done: it counts for the node's own record of the
    /// object at exactly that revision, as of the index's revision now (one the store gave). Any
    /// other report changes nothing.
    pub(crate) fn report_removed(&self, node: &Name, key: ObjectKey, revision: u64) -> bool {
        let counters = &self.shared.counters;
        let mut guard = self.shared.write();
        if guard.status != Status::Ready || self.shared.lead(&guard) != Lead::Serving {
            return false;
        }
        let st = &mut *guard;
        // The record of the node now under that name, by its uid.
        let at = st.world.node_uid(node).map(|uid| (uid, key));
        if let Some(at) = at
            && st.world.records.get(&at).is_some_and(|r| r.rev == revision)
        {
            st.sync.gone.insert(at, st.world.top);
            if let Some(slot) = st.sync.slots.get_mut(node) {
                slot.prune_due = true;
            }
            prune(node, st, counters);
        }
        let ops = std::mem::take(&mut st.sync.ops);
        drop(guard);
        send_ops(&self.shared, ops);
        true
    }

    /// Hands the queued writes and deletes to the writer.
    pub(super) fn send_ops(&self, ops: Vec<Op>) {
        send_ops(&self.shared, ops);
    }

    /// The counters of the sync side.
    pub(crate) fn counters(&self) -> &Counters {
        &self.shared.counters
    }

    /// The objects a node's open stream found unclaimed (none without a stream). What the API
    /// will show per (node, id); for now the tests and the log.
    #[cfg(test)]
    pub(crate) fn unclaimed(&self, node: &Name) -> Vec<ObjectKey> {
        self.shared
            .read()
            .sync
            .slots
            .get(node)
            .map(|s| s.unclaimed.clone())
            .unwrap_or_default()
    }

    /// The node's report that the removal of `key` is done, as kept (tests).
    #[cfg(test)]
    pub(crate) fn gone_evidence(&self, node: &Name, key: &ObjectKey) -> Option<u64> {
        let st = self.shared.read();
        let uid = st.world.node_uid(node)?;
        st.sync.gone.get(&(uid, key.clone())).copied()
    }

    /// The `seq` of the last message of `node`'s open stream, if nothing is left to send on it
    /// from what the index holds: no change queued, no record of the node still being written
    /// (its `Remove` comes when the index sees it stored). `None` while something is, or without
    /// a stream (tests: when to stop waiting for messages).
    #[cfg(test)]
    pub(crate) fn quiet_seq(&self, node: &Name) -> Option<u64> {
        let st = self.shared.read();
        let slot = st.sync.slots.get(node)?;
        let writing = slot
            .node_uid
            .is_some_and(|u| st.sync.writing.contains_key(&u));
        (slot.out.pending() == 0 && !writing).then(|| slot.out.seq())
    }

    /// Whether the writer has nothing to do: its queue is empty and no record write is on its
    /// way or not yet seen stored (tests: when to stop waiting for the writer).
    #[cfg(test)]
    pub(crate) fn writer_idle(&self) -> bool {
        self.shared.ops.capacity() == self.shared.ops.max_capacity()
            && self.shared.read().sync.writing.is_empty()
    }

    /// The records of `node`, stored and being written (tests).
    #[cfg(test)]
    pub(crate) fn records_held(&self, node: &Name) -> usize {
        let st = self.shared.read();
        st.world.node_uid(node).map_or(0, |u| st.records_held(u))
    }

    /// What `node` is wanted to hold, object by object, as production selects it (JSON by kind
    /// and id, the networks included), and the kinds that cannot be read for it; `None` while the
    /// index is not ready (tests: the oracle).
    #[cfg(test)]
    pub(crate) fn wanted_objects(&self, node: &Name) -> Option<WantedObjects> {
        let st = self.shared.read();
        if st.status != Status::Ready {
            return None;
        }
        let mut w = st.world.wanted_rows(node);
        match st.world.networks_of(node) {
            Some(b) => {
                w.objects
                    .insert((PKind::Networks, String::new()), (0, b.into()));
            }
            None => {
                w.unavailable.insert(PKind::Networks);
            }
        }
        let objects = w
            .objects
            .into_iter()
            .map(|(k, (_, b))| (k, b.to_vec()))
            .collect();
        Some((objects, w.unavailable))
    }
}

/// What a node is wanted to hold by kind and id (JSON), and the kinds that cannot be read for it.
#[cfg(test)]
pub(crate) type WantedObjects = (BTreeMap<ObjectKey, Vec<u8>>, BTreeSet<PKind>);

/// Queues the deletion of the records of `node` that may be pruned now. Only when something
/// changed since the last look ([`Slot::prune_due`]): a heartbeat that brings nothing new costs
/// nothing; one that does costs one pass over the node's records.
fn prune(node: &Name, st: &mut State, counters: &Counters) {
    let Some(slot) = st.sync.slots.get_mut(node) else {
        return;
    };
    if !std::mem::take(&mut slot.prune_due) {
        return;
    }
    let slot = &*slot;
    let Some(uid) = slot.node_uid else {
        return;
    };
    let mut doomed = Vec::new();
    // A record whose deletion is on its way may be queued again by a later look: the deletion
    // is a compare-and-swap on its revision, so the second does nothing.
    for ((_, key), r) in st.world.records_range(uid) {
        // A kind this stream does not send (undeclared, or unreadable here): no evidence about
        // it counts.
        if !slot.kinds.contains(&key.0)
            || key.1.is_empty()
            || key.1.len() > torngat_proto::sync::MAX_ID_BYTES
        {
            continue;
        }
        let m = mark(key);
        let settled = Settled {
            never_held: !slot.listed.contains(&m) && !slot.put_since.contains(&m),
            reported_gone: st.sync.gone.get(&(uid, key.clone())).copied(),
            absent_from_inventory: slot.absent.get(key).copied(),
        };
        if may_prune(r.rev, slot.cursor, true, settled) {
            doomed.push((r.key.clone(), r.rev));
        }
    }
    // A report stays until the record's deletion lands (`State::record_deleted`): a deletion the
    // writer drops is queued again, from the same evidence, at the next look.
    for (key, rev) in doomed {
        Counters::add(&counters.records_pruned, 1);
        st.sync.ops.push(Op::Delete { key, rev });
    }
}

/// Hands `ops` to the writer; what its full queue refuses is counted and, for a record's write,
/// noted as a departure without a record, for a record's deletion, looked at again at the node's
/// next heartbeat.
pub(super) fn send_ops(shared: &Shared, ops: Vec<Op>) {
    let mut lost = BTreeMap::new();
    for op in ops {
        let write = matches!(op, Op::Write { .. });
        match shared.ops.try_send(op) {
            Ok(()) if write => Counters::add(&shared.counters.records_written, 1),
            Ok(()) => {}
            Err(e) => {
                Counters::add(&shared.counters.ops_lost, 1);
                let op = e.into_inner();
                tracing::error!(op = ?op, "the removal record writer is behind: an operation is dropped");
                match op {
                    Op::Write {
                        node,
                        kind,
                        key,
                        origin,
                        ..
                    } => {
                        *lost
                            .entry((node, kind, NoRecord::QueueFull, origin))
                            .or_default() += 1;
                        shared.write().not_writing(&key);
                    }
                    Op::Delete { key, .. } => shared.write().delete_dropped(&key),
                    Op::EnsureHistory => {}
                }
            }
        }
    }
    log_unrecorded(&shared.counters, lost);
}

/// Carries out the index's writes and deletes, in order, only while this controller serves as
/// the confirmed leader. Each operation is tried for at most [`OP_WAIT`]: waiting for this
/// controller to serve, and again after a store call that failed or did not answer within
/// [`STORE_CALL`] (a call that did not answer may still be applied: writes and deletes are both
/// safe to repeat). Past that it is dropped, logged and counted: a lost record write leaves the
/// object on its node (unclaimed at its next comparison, never removed); a lost delete leaves the
/// record for the next look at the node's records; a lost history is made again when a replica
/// starts serving or a stream finds none.
pub(super) async fn writer(shared: Arc<Shared>, mut rx: mpsc::Receiver<Op>) {
    let wait = shared.hooks.op_wait().unwrap_or(OP_WAIT);
    while let Some(op) = rx.recv().await {
        let deadline = Instant::now() + wait;
        let done = loop {
            let serving = {
                let st = shared.read();
                st.status == Status::Ready && shared.lead(&st) == Lead::Serving
            };
            if serving {
                match tokio::time::timeout(STORE_CALL, attempt(&shared, &op)).await {
                    Ok(Ok(())) => break Ok(()),
                    Ok(Err(e)) if Instant::now() >= deadline => break Err(e.to_string()),
                    Err(_) if Instant::now() >= deadline => {
                        break Err("the store did not answer in time".into());
                    }
                    _ => {}
                }
            } else if Instant::now() >= deadline {
                break Err("this controller does not serve".into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        if let Err(e) = done {
            Counters::add(&shared.counters.ops_lost, 1);
            tracing::error!(op = ?op, error = %e, "a removal record operation is dropped");
            match &op {
                Op::Write {
                    node,
                    kind,
                    key,
                    origin,
                    ..
                } => {
                    shared.write().not_writing(key);
                    log_unrecorded(
                        &shared.counters,
                        BTreeMap::from([((node.clone(), *kind, NoRecord::NotWritten, *origin), 1)]),
                    );
                }
                Op::Delete { key, .. } => shared.write().delete_dropped(key),
                Op::EnsureHistory => {}
            }
        }
    }
}

/// One try of `op`.
async fn attempt(shared: &Shared, op: &Op) -> Result<(), StoreError> {
    if shared.hooks.writer_fails() {
        return Err(StoreError::Raft("the writer fails, as a test asked".into()));
    }
    match op {
        Op::Write {
            node,
            node_uid,
            kind,
            origin,
            key,
            value,
        } => {
            // Its node removed (or made again) since it was queued: not that node's any more.
            let current = shared.read().world.node_uid(node);
            if current != Some(*node_uid) {
                shared.write().not_writing(key);
                log_unrecorded(
                    &shared.counters,
                    BTreeMap::from([((node.clone(), *kind, NoRecord::NodeChanged, *origin), 1)]),
                );
                return Ok(());
            }
            shared
                .store
                .put(
                    key.clone(),
                    value.clone(),
                    torngat_store::Precondition::None,
                )
                .await
                .map(|_| ())
        }
        Op::Delete { key, rev } => match shared
            .store
            .delete(key.clone(), torngat_store::Precondition::Revision(*rev))
            .await
        {
            // Replaced or gone since: nothing to do.
            Err(StoreError::PreconditionFailed { .. }) => Ok(()),
            r => r.map(|_| ()),
        },
        Op::EnsureHistory => crate::sync_records::ensure_history(&shared.store)
            .await
            .map(|made| {
                if made {
                    tracing::info!("the store had no history identifier: one was made");
                }
            }),
    }
}
