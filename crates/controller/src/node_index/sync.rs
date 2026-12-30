//! The `Sync` side of the node index: what each node is wanted to hold, object by object, with
//! the store revision it is sent at, and the controller's side of each open stream
//! ([`crate::sync_plan::Outgoing`]), fed under the same lock as the index itself.
//!
//! - **One view.** A stream's snapshot (the wanted objects and the `Compared` revision, which is
//!   the index's highest applied revision) is taken under the index's lock, and the stream is
//!   registered under it too: every change applied after that is queued on the stream, every
//!   change before it is in the snapshot.
//! - **Per node, what is placed.** For every node the index keeps the objects last known to be
//!   wanted there, with the revision each was sent at ([`Placed`]). Each applied change
//!   recomputes the nodes it touches and compares, under the lock that applies it: an object new
//!   or changed is a `Put` on the node's stream (if one is open); an object that left (deleted,
//!   moved to another node, no longer in a phase the node looks after) is a `Remove` at the
//!   change's revision. Nothing is stored for it: a node without an open stream is compared when
//!   it opens one, and the comparison removes what is not wanted there. A kind the index cannot
//!   read for a node (an object that does not decode) keeps what was placed: nothing of it is
//!   sent, and nothing of it is taken as gone.
//! - **Revisions that never go back.** An object is sent at its key's revision, except the
//!   single objects made of several records (the networks, the roles, the suspensions, the list of
//!   controllers, the image settings while not stored), sent at the revision at which their
//!   content was last seen to change, or at the build's once the index was built again
//!   ([`State::rebuilt`]). When a node lists an object at a revision above
//!   the one it would be sent at, but not above the index's revision and not below the object's
//!   own (an earlier process sent it so), that revision is kept for it: the object has not changed
//!   since (any change since would have a higher revision), so nothing is sent and the digests
//!   agree.
//! - **A change not delivered is repaired by a comparison.** Every change is queued on the
//!   node's open stream in the same step that updates what is placed, so the stream's digest
//!   (what was sent) follows what is placed. A change that does not reach the node ends the
//!   stream or shows in its heartbeats, and the node then compares again: a message the
//!   transport did not take within the send wait, or a queue that ran over, ends the stream
//!   ("compare again"); a message lost on its way leaves the node behind, which after
//!   [`STALL_LIMIT`] heartbeats with nothing queued nor in the transport is a stall; a message
//!   the node applied otherwise, or an object it holds that it should not, makes the digests
//!   differ at the next heartbeat at which it has caught up. A stall and a difference end the
//!   stream with "compare again", spaced per node ([`CompareSpacing`]: at once, then after 5 s
//!   doubling to 10 minutes while they keep coming, reset at the next agreement). The node then
//!   opens a new stream at once (or after its reconnect wait, at most 20 s, if it did so less
//!   than 15 s before), and that comparison sends what is missing and removes what is not
//!   wanted. So a change that did not reach a node whose stream stays up is repaired within
//!   [`STALL_LIMIT`] heartbeats (2 s each) of the node's last message, plus the spacing then in
//!   force (none for the first difference after an agreement, at most 10 minutes), plus the
//!   node's reconnect, however long the stream has been up. A stream that ends is followed by a
//!   comparison at the node's next connection.
//! - **A deposed leader, within its grace.** A controller serves while its last confirmation as
//!   the leader is younger than 3 s; one deposed without knowing it yet can still answer a
//!   comparison and send changes then. It cannot remove what a newer leader sent at a newer
//!   revision (a comparison sends no `Remove` for an object held above its revision; the node
//!   refuses a live `Remove` below what it holds). It can remove an instance moved away from a node
//!   and back within the replication lag that the node still holds at its revision from before
//!   the move, if it saw the move away but not the move back: the next comparison with the real
//!   leader puts it back, so that instance is stopped, then started again. A restarted agent lists
//!   nothing, so this does not protect it: a deposed controller within its grace sends it its view.
//! - **Stopped, then started again.** Accepted in three cases: the deposed leader above; an
//!   object placed on the node during a rebase (`NodeIndex::answer`); an instance placed on the
//!   node after its answer was made and before that answer's `Remove` of it is sent (within the
//!   answer's 300 s). Each stop removes what the runtime keeps of the instance (console log, UEFI
//!   variables): it starts again with a new console log and fresh UEFI variables.
//! - **Kinds that cannot be read.** Outside a rebase, a kind the index cannot read for a node is
//!   left out of its stream: the node goes on with the last objects of it it received (its
//!   storage pass with its last storage objects, a volume it was told to delete included; its
//!   networks as last sent, also after a reconnect). In a rebase (after a restore, or the node holds
//!   objects and has no history), the node is not compared at all while a kind it declared
//!   cannot be read (`INTERNAL`, compare later): it would otherwise keep objects of the replaced history of that kind under the new one.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::sync::Notify;
use torngat_proto::v1::{HeartbeatRequest, Held, Kind as PKind, SyncDown};

use super::*;
use crate::sync_plan::{
    Answer, Change, CompareSpacing, Declared, Enqueued, Fault, Outgoing, Plan, Verdict, Wanted,
};

/// The JSON of an object, shared between the index, the snapshots of its streams, their answers
/// and their queues.
pub(crate) type Bytes = crate::sync_plan::Json;

/// Most changes queued for one stream.
pub(crate) const MAX_PENDING: usize = 20_000;

/// Most bytes of changes queued for one stream (raised by `Outgoing` to one largest change).
pub(crate) const MAX_PENDING_BYTES: usize = 64 << 20;

/// Heartbeats a node may stay behind, unmoving, with nothing queued, before it is taken as
/// stalled.
pub(crate) const STALL_LIMIT: u32 = 3;

/// How long the store's history is tried to be made (waiting for this controller to serve, and
/// again after a store call that failed or did not answer) before it waits for the next reason.
const HISTORY_WAIT: Duration = Duration::from_secs(30);

/// How long one store call that makes the history may take before it is taken as failed.
const STORE_CALL: Duration = Duration::from_secs(10);

/// Counters of what the sync side did; read by tests and logged.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// Streams ended with "compare again" by the controller.
    pub compare_again: AtomicU64,
    /// Faults found by comparisons and changes (each also logged at error).
    pub faults: AtomicU64,
    /// Inventory entries of kinds this controller does not know or the node did not declare.
    pub unknown_kinds: AtomicU64,
    /// Objects of kinds a node did not declare.
    pub undeclared: AtomicU64,
    /// Inventories refused.
    pub refused: AtomicU64,
    /// Objects kept at a revision a node listed ([`NodeIndex::open_stream`]).
    pub adopted: AtomicU64,
}

impl Counters {
    pub(crate) fn add(c: &AtomicU64, n: u64) {
        c.fetch_add(n, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-util"))]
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
    /// Each node's roles object as last computed, with its revision (as the networks').
    roles: HashMap<Name, (Bytes, u64)>,
    /// What each node is told of the suspensions as last computed, with its revision (as the
    /// networks').
    holds: HashMap<Name, (Bytes, u64)>,
    /// The cluster uid and this controller's Raft id, for what nodes are told of their membership
    /// of the store ([`World::member_of`]); `None`: nothing is (a controller started without them).
    pub(crate) member: Option<(torngat_store::ClusterUid, torngat_store::NodeId)>,
    /// The port of every controller's control endpoint, for the list of controllers every node
    /// is sent ([`World::controller_list`]); `None`: no list is sent.
    pub(crate) controllers: Option<u16>,
    /// The list as last computed, with its revision: its own, moved to the index's when its
    /// content changes (as the networks').
    controller_list: Option<(Bytes, u64)>,
    pub(crate) slots: HashMap<Name, Slot>,
    spacing: HashMap<Name, CompareSpacing>,
    next_stream: u64,
}

impl Default for SyncSide {
    fn default() -> Self {
        // Unique per node and process: a random start, so that a heartbeat of a stream of an
        // earlier process is never taken for one of this process.
        let start = uuid::Uuid::new_v4().as_u64_pair().0 >> 2;
        Self {
            placed: HashMap::new(),
            networks: HashMap::new(),
            roles: HashMap::new(),
            holds: HashMap::new(),
            member: None,
            controllers: None,
            controller_list: None,
            slots: HashMap::new(),
            spacing: HashMap::new(),
            next_stream: start.max(1),
        }
    }
}

/// What a node is wanted to hold now, by kind, and the kinds that cannot be read for it.
pub(crate) struct NodeWanted {
    /// The object's row revision and JSON.
    objects: BTreeMap<ObjectKey, (u64, Bytes)>,
    unavailable: BTreeSet<PKind>,
}

/// The key of a node's suspensions among its objects.
const HOLDS: ObjectKey = (PKind::Holds, String::new());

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
    /// The volume at `key`, if it is one that its node is sent.
    pub(super) fn volume_sent(&self, key: &Key) -> Option<&Vol> {
        let v = self.volumes.ok(key)?;
        (v.sent && is_used(&self.volumes_by_uid, v.uid, key)).then_some(v)
    }

    /// Some instance that may be on `node` does not decode, or says a uid that others say too and none
    /// of them is the one used (#571): what is wanted there is not known. Without either of these, the
    /// node would stop the machine and forget it.
    pub(super) fn instances_unreadable(&self, node: &Name) -> bool {
        self.instances_held.any(&None)
            || self.instances_held.any(&Some(node.clone()))
            || self.own_record_unreadable(node)
            || self
                .instances_on
                .on(node, self.node_uid(node))
                .filter_map(|k| self.instances.ok(k))
                .any(|i| record::used(self.instances_by_uid.get(&i.uid)).is_none())
    }

    /// What `node` is wanted to hold, as [`World::set_for`] gives it, object by object: the
    /// same filters, so the two cannot disagree (the property test checks it). The networks are
    /// left to the caller (their revision is the sync side's).
    fn wanted_rows(&self, node: &Name) -> NodeWanted {
        let mut objects = BTreeMap::new();
        let mut unavailable = BTreeSet::new();
        if self.instances_unreadable(node) {
            unavailable.insert(PKind::Instance);
        } else {
            for i in self
                .instances_on
                .on(node, self.node_uid(node))
                .filter_map(|k| Some((k, self.instances.ok(k)?)))
                .filter(|(k, i)| is_used(&self.instances_by_uid, i.uid, k))
                .map(|(_, i)| i)
            {
                objects.insert((PKind::Instance, id(i.uid)), (i.rev, i.bytes.clone()));
            }
        }
        let storage_bad =
            self.pools.bad + self.volumes.bad + self.volume_types.bad + self.images.bad > 0
                || matches!(self.settings, Some(Err(())))
                || self.own_record_unreadable(node);
        if storage_bad {
            unavailable.extend(STORAGE_KINDS);
        } else {
            let pools: Vec<&Pool> = self
                .pools_on
                .on(node, self.node_uid(node))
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
            for v in on.into_iter().filter_map(|k| self.volume_sent(k)) {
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
                .on(node, self.node_uid(node))
                .filter_map(|k| Some((k, self.images.ok(k)?)))
                .filter(|(k, i)| is_used(&self.images_by_uid, i.uid, k))
                .map(|(_, i)| i)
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
            .map(|r| r.name.clone())
            .collect();
        for on in [
            &self.instances_on,
            &self.pools_on,
            &self.images_on,
            &self.hosts_on,
        ] {
            names.extend(on.0.keys().map(|(n, _)| n.clone()));
        }
        names
    }
}

/// What a stream needs to compare, taken under the index's lock with its registration.
pub(crate) struct Opened {
    pub start: SyncDown,
    pub stream: u64,
    pub wanted: BTreeMap<ObjectKey, Wanted<Bytes>>,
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
    /// Brings what is placed on `node` up to date with the index: on its open stream, a `Remove`
    /// for each object that left (at the index's revision, that of the change) and a `Put` for
    /// each object new or changed. Returns what is wanted there now (the networks included), for
    /// a stream's snapshot.
    pub(super) fn track(&mut self, node: &Name, counters: &Counters) -> NodeWanted {
        let top = self.world.top;
        let mut wanted = self.world.wanted_rows(node);
        // The networks: their own revision, moved when their content changes.
        match self.world.networks_of(node) {
            Some(b) => {
                let object = own_revision(&mut self.sync.networks, node, b, top);
                wanted
                    .objects
                    .insert((PKind::Networks, String::new()), object);
            }
            None => {
                wanted.unavailable.insert(PKind::Networks);
            }
        }
        // Its roles: likewise. Without a record, none (the node keeps what it has).
        match self.world.roles_of(node) {
            Ok(Some(b)) => {
                let object = own_revision(&mut self.sync.roles, node, b, top);
                wanted.objects.insert((PKind::Roles, String::new()), object);
            }
            Ok(None) => {
                self.sync.roles.remove(node);
            }
            Err(()) => {
                wanted.unavailable.insert(PKind::Roles);
            }
        }
        // The suspensions of what is on it: likewise, always.
        match self.world.holds_of(node) {
            Ok(b) => {
                let object = own_revision(&mut self.sync.holds, node, b, top);
                wanted.objects.insert(HOLDS, object);
            }
            Err(()) => {
                wanted.unavailable.insert(PKind::Holds);
            }
        }
        // What it is told of its membership of the store: at its records' revisions.
        if let Some((uid, own)) = self.sync.member {
            match self.world.member_of(node, own, uid) {
                Ok(Some((rev, json))) => {
                    wanted
                        .objects
                        .insert((PKind::Member, String::new()), (rev, json.into()));
                }
                Ok(None) => {}
                Err(()) => {
                    wanted.unavailable.insert(PKind::Member);
                }
            }
        }
        // The controllers it may dial: the same for every node.
        if let Some(port) = self.sync.controllers {
            match self.world.controller_list(port) {
                Ok(Some(json)) => {
                    let (bytes, rev) = match self.sync.controller_list.take() {
                        Some((old, rev)) if old[..] == json[..] => (old, rev),
                        _ => (json.into(), top),
                    };
                    self.sync.controller_list = Some((bytes.clone(), rev));
                    wanted
                        .objects
                        .insert((PKind::Controllers, String::new()), (rev, bytes));
                }
                Ok(None) => {}
                Err(()) => {
                    wanted.unavailable.insert(PKind::Controllers);
                }
            }
        }
        let old = self.sync.placed.remove(node).unwrap_or_default();
        // A kind that cannot be read keeps what was placed.
        let mut placed: BTreeMap<ObjectKey, Placed> = old
            .iter()
            .filter(|(k, _)| wanted.unavailable.contains(&k.0))
            .map(|(k, p)| (k.clone(), *p))
            .collect();
        // What changed, with the revision it is sent at (the bytes are shared, also in the queue:
        // copied only into the message, when it is sent).
        let mut changed: Vec<(&ObjectKey, u64, &Bytes)> = Vec::new();
        for (key, (row, json)) in &wanted.objects {
            let p = match old.get(key) {
                Some(p) if p.row == *row => *p,
                // Changed: every change is above any revision it was sent at before.
                Some(p) => Placed {
                    row: *row,
                    sent: (*row).max(p.sent),
                },
                None => Placed {
                    row: *row,
                    sent: *row,
                },
            };
            if old.get(key) != Some(&p) {
                changed.push((key, p.sent, json));
            }
            placed.insert(key.clone(), p);
        }
        // The suspensions go before every other object, so that a node is told an instance is suspended
        // before it is told of the instance; and after what leaves it, so that it is not told that
        // nothing of a suspended project is there while it still holds the instance that left.
        changed.sort_by_key(|(key, ..)| key.0 != PKind::Holds);
        if let Some(slot) = self.sync.slots.get_mut(node) {
            // What left: removed from the node, at the revision of the change that took it away.
            for (kind, id) in old.keys().filter(|k| !placed.contains_key(*k)) {
                let change = Change::Remove {
                    kind: *kind,
                    id: id.clone(),
                    revision: top,
                };
                enqueue(node, slot, change, counters);
            }
            for (key, revision, json) in changed {
                let change = Change::Put {
                    kind: key.0,
                    id: key.1.clone(),
                    revision,
                    json: json.clone(),
                };
                enqueue(node, slot, change, counters);
            }
            if slot
                .excluded
                .iter()
                .any(|k| !wanted.unavailable.contains(k))
            {
                // A kind it left out can be read again: it must be compared.
                slot.ended(compare_again());
            }
        }
        if !placed.is_empty() {
            self.sync.placed.insert(node.clone(), placed);
        }
        wanted
    }

    /// A node's record was removed, or replaced by another node's (another uid) under the same
    /// name: what is kept for that name is forgotten, and the name's open stream ends (a new
    /// one is the new node's, compared from what it lists).
    pub(super) fn node_removed(&mut self, node: &Name) {
        self.sync.placed.remove(node);
        self.sync.networks.remove(node);
        self.sync.roles.remove(node);
        self.sync.holds.remove(node);
        self.sync.spacing.remove(node);
        if let Some(slot) = self.sync.slots.get_mut(node) {
            slot.ended(compare_again());
        }
    }

    /// The index was built again, as `world`. What each node is told at a revision of the index's
    /// own (its networks, its roles, its suspensions, the list of controllers) is forgotten as last
    /// computed, so that it is sent again at the build's revision. The index did not see what
    /// happened since it lost its watch: content that changed and changed back looks unchanged,
    /// and would keep a revision below that of the change between, which a node may have taken
    /// from another controller and would then keep for good (#663).
    pub(super) fn rebuilt(&mut self, world: World) {
        self.world = world;
        self.sync.networks.clear();
        self.sync.roles.clear();
        self.sync.holds.clear();
        self.sync.controller_list = None;
    }

    /// After a build, or a change that may touch every node: every node the index follows (with
    /// a record, objects, or something placed) is brought up to date ([`State::track`]). Returns
    /// whether the store has no history yet (one is to be made).
    pub(super) fn track_all(&mut self, counters: &Counters) -> bool {
        let mut names = self.world.node_names();
        names.extend(self.sync.placed.keys().cloned());
        for n in names {
            self.track(&n, counters);
        }
        self.world.history.is_none()
    }

    /// Ends every open stream with "compare again" (the history was replaced).
    pub(super) fn end_all(&mut self) {
        for slot in self.sync.slots.values_mut() {
            slot.ended(compare_again());
        }
    }
}

/// A single object of `node` whose revision is its own (`kept`, by node): kept while its content
/// is `json`, moved to `top` when it changes.
fn own_revision(
    kept: &mut HashMap<Name, (Bytes, u64)>,
    node: &Name,
    json: Vec<u8>,
    top: u64,
) -> (u64, Bytes) {
    let (bytes, rev) = kept
        .entry(node.clone())
        .and_modify(|(old, rev)| {
            if **old != *json {
                *old = json.clone().into();
                *rev = top;
            }
        })
        .or_insert_with(|| (json.into(), top));
    (*rev, bytes.clone())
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
    let (mut higher, mut above, mut refused) = (0u64, 0u64, 0u64);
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
            Fault::AboveComparison {
                kind,
                id,
                held,
                compared,
            } => {
                above += 1;
                if above <= LOGGED_PER_COMPARISON {
                    tracing::error!(node = %node, kind = ?kind, id = ?shown(id), held, compared,
                        "the node holds an object the controller does not want there, at a newer revision than the controller's: left alone");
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
        (
            above,
            "objects not wanted, newer on the node than the comparison",
        ),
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
        node: &crate::identity::Caller,
        cert: &[u8],
        first: (&[u8], &[i32]),
        inventory: &[Held],
        tx: mpsc::WeakSender<Result<SyncDown, tonic::Status>>,
    ) -> Result<Opened, NotOpened> {
        let (node_history, kinds) = first;
        let counters = &self.shared.counters;
        let mut st = self.shared.write();
        match self.shared.serves(&st) {
            Serves::Wait => return Err(NotOpened::Wait),
            Serves::End => return Err(NotOpened::Unavailable),
            Serves::Serve(_) => {}
        }
        st.world
            .admits(node, cert)
            .and_then(|uid| node.still(uid))
            .map_err(NotOpened::Refused)?;
        let Some(Ok(history)) = st.world.history.clone() else {
            // A store made before histories existed, or one whose making was lost: made now.
            drop(st);
            self.shared.make_history.notify_one();
            return Err(NotOpened::Wait);
        };
        let rebase =
            crate::sync_plan::is_rebase(node_history, !inventory.is_empty(), history.as_slice());
        let NodeWanted {
            objects,
            unavailable,
        } = st.track(node, counters);
        let top = st.world.top;
        let mut adopted = 0u64;
        if !rebase && let Some(placed) = st.sync.placed.get_mut(node) {
            for h in inventory {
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
        // Not compared at all: a node whose instances cannot all be read (its handlers would stop
        // what is left out), and a rebase while any kind it declared cannot be read (what it holds
        // of that kind belongs to the replaced history, and would stay once the node took the
        // new one: an old order, such as a volume's deletion, carried out).
        let unreadable_instances =
            declared_kinds.contains(&PKind::Instance) && unavailable.contains(&PKind::Instance);
        let unreadable_rebase = rebase && declared_kinds.iter().any(|k| unavailable.contains(k));
        let refused = unreadable_instances || unreadable_rebase;
        let declared = Declared {
            rebase,
            kinds: declared_kinds.difference(&unavailable).copied().collect(),
            unreadable: declared_kinds.intersection(&unavailable).copied().collect(),
        };
        let stream = st.sync.next_stream;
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
                excluded: declared.unreadable.clone(),
                tx,
            };
            if let Some(mut older) = st.sync.slots.insert(node.name.clone(), slot) {
                older.ended(tonic::Status::aborted("replaced by a newer stream"));
            }
            Opened {
                start,
                stream,
                wanted,
                declared,
                compared: top,
                notify,
                cancelled,
            }
        });
        drop(st);
        match opened {
            Some(o) => Ok(o),
            // An instance that may be this node's does not decode. The comparison removes what
            // is not wanted, so it is not compared without its instances (as its set was held
            // before); its open stream, if any, keeps what it has.
            None if unreadable_instances => Err(NotOpened::Refused(tonic::Status::internal(
                "an instance of this node does not decode: compare later",
            ))),
            None if unreadable_rebase => Err(NotOpened::Refused(tonic::Status::internal(
                "this node must be compared whole and a kind of it cannot be read: compare later",
            ))),
            None => Err(NotOpened::Unavailable),
        }
    }

    /// Numbers a stream's comparison, after counting in its digest what the node holds and is
    /// not sent (of the kinds left out, and refused). `None` if the stream was replaced or ended.
    ///
    /// The plan was made from the stream's snapshot; an object it removes that has been placed on
    /// the node since (its `Put` is queued, to follow the answer) is not removed: the node keeps
    /// it, counted in the digest at the revision it listed, until that `Put`. So an instance is
    /// not stopped at the answer's end to be started again by the next message. Not in a rebase
    /// (`rebase`): there the node may hold it at a revision of the old history above the one of
    /// that `Put`, which it would refuse once the rebase is over; the `Remove` is kept, and the
    /// object is stopped and started again.
    ///
    /// The answer is built as it is sent ([`Answer`]): it holds the plan's changes, whose JSON is
    /// the snapshot's (shared with the index, or kept alive if the index replaced it since), so
    /// the node gets every object as of the snapshot, then the changes queued since.
    pub(crate) fn answer(
        &self,
        node: &Name,
        stream: u64,
        inventory: &[Held],
        plan: Plan,
        rebase: bool,
        compared: u64,
    ) -> Option<Answer> {
        let mut guard = self.shared.write();
        let st = &mut *guard;
        let placed = st.sync.placed.get(node);
        let slot = st.sync.slots.get_mut(node).filter(|s| s.stream == stream)?;
        if slot.end.is_some() {
            return None;
        }
        let mut messages = plan.messages;
        messages.retain(|m| {
            let Change::Remove { kind, id, .. } = m else {
                return true;
            };
            if rebase || !placed.is_some_and(|p| p.contains_key(&(*kind, id.clone()))) {
                return true;
            }
            if let Some(h) = inventory
                .iter()
                .find(|h| h.kind == *kind as i32 && h.id == *id)
            {
                slot.out.hold(*kind, &h.id, h.revision);
            }
            false
        });
        // What the node holds of the kinds left out (unreadable here): it keeps them, and they
        // stay in its digest, so in this stream's too.
        for h in inventory {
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
        Some(slot.out.answer(messages, compared))
    }

    /// The next message of a stream, or why it ends.
    pub(crate) fn take(&self, node: &Name, stream: u64) -> Take {
        self.take_served(node, stream, super::As::Leader)
    }

    /// [`NodeIndex::take`], for a stream this replica serves as `served`. One it serves as a
    /// member that does not lead ends, as not current, once `node` is a member of the store
    /// (#144 7d-2, Q175 a): checked under the lock the message is taken under, so that no message
    /// queued once the member record is in the index (the instruction that would name this
    /// replica as that member's leader) is sent.
    pub(crate) fn take_served(&self, node: &Name, stream: u64, served: super::As) -> Take {
        let mut guard = self.shared.write();
        let st = &mut *guard;
        let Some(slot) = st.sync.slots.get_mut(node).filter(|s| s.stream == stream) else {
            return Take::End(tonic::Status::aborted("replaced by a newer stream"));
        };
        if served == super::As::Follower && st.world.is_member(node) {
            st.sync.slots.remove(node);
            return Take::End(crate::leader::not_current());
        }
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

    /// A heartbeat's `stream`, `seq` and `digest`, read together from one request and checked
    /// under one lock: a digest that differs or a node that stalled ends the stream ("compare
    /// again", spaced per node by [`CompareSpacing`]). A heartbeat of another stream counts for
    /// nothing.
    pub(crate) fn heartbeat_sync(&self, node: &Name, hb: &HeartbeatRequest) {
        let counters = &self.shared.counters;
        let now = self.shared.started.elapsed();
        let mut guard = self.shared.write();
        let st = &mut *guard;
        if !matches!(self.shared.serves(st), Serves::Serve(_)) {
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
    }

    /// The counters of the sync side.
    pub(crate) fn counters(&self) -> &Counters {
        &self.shared.counters
    }

    /// The number of `node`'s open stream on this controller, if it has one (tests, here and in
    /// the crate's integration tests: which controller serves a node's stream).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn stream_of(&self, node: &Name) -> Option<u64> {
        self.shared.read().sync.slots.get(node).map(|s| s.stream)
    }

    /// When this replica's last complete read of the node identities (or its build) began: a
    /// member that does not lead serves no stream once it is [`Timing::identities_for`] old
    /// (tests in the crate's integration tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn identities_read(&self) -> Option<Instant> {
        self.shared.read().identities_read
    }

    /// Ends `node`'s open stream on this controller with `status`, as its task would end it
    /// (tests in the crate's integration tests: a stream that ends with a given answer). Whether
    /// it had one.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn end_stream_of(&self, node: &Name, status: tonic::Status) -> bool {
        let mut st = self.shared.write();
        st.sync
            .slots
            .get_mut(node)
            .map(|slot| slot.ended(status))
            .is_some()
    }

    /// How many streams were ended with "compare again" (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn compares_ordered(&self) -> u64 {
        Counters::get(&self.shared.counters.compare_again)
    }

    /// The `seq` of the last message of `node`'s open stream, if no change is queued on it (none
    /// without a stream). Tests: when to stop waiting for messages.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn quiet_seq(&self, node: &Name) -> Option<u64> {
        let st = self.shared.read();
        let slot = st.sync.slots.get(node)?;
        (slot.out.pending() == 0).then(|| slot.out.seq())
    }

    /// How many of the objects wanted on `node` have their bytes also held outside the index (by
    /// an answer or a queued change: shared, not copied). Tests: an answer is not built whole.
    #[cfg(test)]
    pub(crate) fn shared_outside(&self, node: &Name) -> usize {
        let st = self.shared.read();
        // The index's row and the clone `wanted_rows` makes: two.
        st.world
            .wanted_rows(node)
            .objects
            .values()
            .filter(|(_, b)| Arc::strong_count(b) > 2)
            .count()
    }

    /// How what is placed on `node` differs from what the index wants there now (its rows, of the
    /// kinds it can read, and its networks while they can be read), if it does (tests: every change is
    /// derived for the nodes it touches). Only for a node the index follows (with a record,
    /// objects, or something placed); another one is placed from nothing when its stream opens.
    #[cfg(test)]
    pub(crate) fn placed_differs(&self, node: &Name) -> Option<String> {
        let st = self.shared.read();
        let followed = st.world.node_names().contains(node) || st.sync.placed.contains_key(node);
        if !followed {
            return None;
        }
        let w = st.world.wanted_rows(node);
        let placed = st.sync.placed.get(node);
        let got: BTreeMap<ObjectKey, u64> = placed
            .into_iter()
            .flatten()
            .filter(|(k, _)| {
                ![
                    PKind::Networks,
                    PKind::Member,
                    PKind::Controllers,
                    PKind::Roles,
                    PKind::Holds,
                ]
                .contains(&k.0)
                    && !w.unavailable.contains(&k.0)
            })
            .map(|(k, p)| (k.clone(), p.row))
            .collect();
        let want: BTreeMap<ObjectKey, u64> = w
            .objects
            .iter()
            .map(|(k, (row, _))| (k.clone(), *row))
            .collect();
        let networks = st.world.networks_of(node).is_some();
        let placed_networks =
            placed.is_some_and(|p| p.contains_key(&(PKind::Networks, String::new())));
        // Networks that cannot be read keep what was placed, as every kind that cannot be read.
        (got != want || (networks && !placed_networks)).then(|| {
            format!(
                "placed {got:?} (networks {placed_networks}), wanted {want:?} (networks {networks})"
            )
        })
    }

    /// What `node` is wanted to hold, object by object, as production selects it (JSON by kind
    /// and id, the networks and the suspensions included), and the kinds that cannot be read for it;
    /// `None` while the index is not ready (tests: the oracle).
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
        match st.world.holds_of(node) {
            Ok(b) => {
                w.objects.insert(HOLDS, (0, b.into()));
            }
            Err(()) => {
                w.unavailable.insert(PKind::Holds);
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

/// Makes the store's history when it has none, each time it is asked to
/// ([`Shared::make_history`]: a replica that starts serving, a build, a stream that finds none),
/// only while this controller serves as the confirmed leader. Each time is tried for at most
/// [`HISTORY_WAIT`]: waiting for this controller to serve, and again after a store call that
/// failed or did not answer within [`STORE_CALL`] (making it is safe to repeat: it writes only
/// where there is none). Past that it is logged, and made at the next reason.
pub(super) async fn make_history(shared: Arc<Shared>) {
    loop {
        shared.make_history.notified().await;
        let deadline = Instant::now() + shared.hooks.history_wait().unwrap_or(HISTORY_WAIT);
        let failed = loop {
            let serving = {
                let st = shared.read();
                st.status == Status::Ready && shared.lead(&st) == Lead::Serving
            };
            if serving {
                let made = async {
                    if shared.hooks.history_fails() {
                        return Err(StoreError::Raft(
                            "making the history fails, as a test asked".into(),
                        ));
                    }
                    crate::sync_history::ensure_history(&shared.seam).await
                };
                match tokio::time::timeout(STORE_CALL, made).await {
                    Ok(Ok(made)) => {
                        if made {
                            tracing::info!("the store had no history identifier: one was made");
                        }
                        break None;
                    }
                    Ok(Err(e)) if Instant::now() >= deadline => break Some(e.to_string()),
                    Err(_) if Instant::now() >= deadline => {
                        break Some("the store did not answer in time".into());
                    }
                    _ => {}
                }
            } else if Instant::now() >= deadline {
                break Some("this controller does not serve".into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        if let Some(e) = failed {
            tracing::error!(error = %e, "the store's history identifier could not be made: sync streams wait");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Stream numbers start at a random value in each controller process (each sync side), never
    /// 0: a heartbeat of an earlier process's stream is not taken for one of this process.
    #[test]
    fn stream_numbers_start_at_a_random_value_in_each_process() {
        let starts: BTreeSet<u64> = (0..8).map(|_| SyncSide::default().next_stream).collect();
        assert_eq!(starts.len(), 8, "{starts:?}");
        assert!(!starts.contains(&0));
    }

    /// 7d (spec 4.1, case 8's list half): the list marks `streams` on the voters, never on a
    /// controller being removed, only while the setting is `voters`; with the setting absent, set
    /// to `leader` or of a form this release does not read, its bytes and revision are those of
    /// the release before. A change of the setting touches every node.
    #[test]
    fn the_list_marks_the_voters_that_serve_streams_only_while_the_setting_is_on() {
        use torngat_api::node::{MemberKind, MemberState};
        let layout = super::super::Layout::new().unwrap();
        let record = |id: u8, state| torngat_members::Record {
            node: Name::new(format!("ctl-{id}")).unwrap(),
            kind: MemberKind::Controller,
            state,
            address: Some(std::net::SocketAddr::from(([192, 0, 2, id], 7445))),
            spki_sha256: "ab".repeat(32),
            since: time::OffsetDateTime::UNIX_EPOCH,
            keys_sent: None,
        };
        let rows = [
            (1, MemberState::Voter),
            (2, MemberState::Voter),
            (3, MemberState::Removing),
        ]
        .into_iter()
        .map(|(id, state)| {
            (
                torngat_members::record_key(u64::from(id)).unwrap(),
                torngat_store::Versioned {
                    revision: 10,
                    value: torngat_members::encode(&record(id, state)).unwrap(),
                },
            )
        })
        .collect();
        let mut st = State {
            status: Status::Ready,
            world: World::build(&layout, rows, HashMap::new(), 100),
            sync: SyncSide::default(),
            announced: Lead::Serving,
            decided: Serves::Serve(As::Leader),
            identities_read: None,
        };
        st.sync.controllers = Some(7443);
        let counters = Counters::default();
        let node = Name::new("n1").unwrap();
        let listed = |st: &mut State| {
            let w = st.track(&node, &counters);
            let (rev, json) = w.objects[&(PKind::Controllers, String::new())].clone();
            (rev, String::from_utf8(json.to_vec()).unwrap())
        };
        let (rev, before) = listed(&mut st);
        assert!(!before.contains("streams"), "{before}");
        let key = crate::keys::node_streams().unwrap();
        let set = |st: &mut State, value: Option<&[u8]>, revision: u64| {
            st.world.apply(&layout, &key, value, revision).all
        };
        for (i, off) in [
            br#"{"version":1,"streams":"leader"}"#.as_slice(),
            br#"{"version":2,"streams":"voters"}"#.as_slice(),
            b"voters".as_slice(),
        ]
        .into_iter()
        .enumerate()
        {
            set(&mut st, Some(off), 110 + i as u64);
            assert_eq!(listed(&mut st), (rev, before.clone()), "off: the same list");
        }
        assert!(set(
            &mut st,
            Some(br#"{"version":1,"streams":"voters"}"#),
            120
        ));
        let (on_rev, on) = listed(&mut st);
        assert_eq!(on_rev, 120, "its content changed");
        let list: torngat_api::node::ControllerList = serde_json::from_str(&on).unwrap();
        assert_eq!(
            list.controllers
                .iter()
                .map(|c| (c.id, c.streams))
                .collect::<Vec<_>>(),
            vec![(1, true), (2, true), (3, false)]
        );
        assert!(set(&mut st, None, 130), "deleted: off again");
        let (_, after) = listed(&mut st);
        assert_eq!(after, before);
        assert!(!set(&mut st, None, 131), "no change touches no one");
    }

    /// The list of controllers carries its own revision (D2): the index's when its content
    /// changes, whatever the records' revisions; kept while its content is the same.
    #[test]
    fn the_list_of_controllers_moves_its_revision_when_its_content_changes() {
        use torngat_api::node::{MemberKind, MemberState};
        let layout = super::super::Layout::new().unwrap();
        let record = torngat_members::Record {
            node: Name::new("ctl").unwrap(),
            kind: MemberKind::Controller,
            state: MemberState::Voter,
            address: Some(std::net::SocketAddr::from(([192, 0, 2, 1], 7445))),
            spki_sha256: "ab".repeat(32),
            since: time::OffsetDateTime::UNIX_EPOCH,
            keys_sent: None,
        };
        let rows = vec![(
            torngat_members::record_key(1).unwrap(),
            torngat_store::Versioned {
                revision: 10,
                value: torngat_members::encode(&record).unwrap(),
            },
        )];
        let mut st = State {
            status: Status::Ready,
            world: World::build(&layout, rows, HashMap::new(), 100),
            sync: SyncSide::default(),
            announced: Lead::Serving,
            decided: Serves::Serve(As::Leader),
            identities_read: None,
        };
        let counters = Counters::default();
        let node = Name::new("n1").unwrap();
        let listed = |st: &mut State, port: u16, top: u64| {
            st.sync.controllers = Some(port);
            st.world.top = top;
            let w = st.track(&node, &counters);
            let (rev, json) = w.objects[&(PKind::Controllers, String::new())].clone();
            (rev, String::from_utf8(json.to_vec()).unwrap())
        };
        let (rev, json) = listed(&mut st, 7443, 100);
        assert_eq!(rev, 100, "the index's, not the record's (10)");
        assert!(json.contains("192.0.2.1:7443"), "{json}");
        // The same content later: the same revision.
        assert_eq!(listed(&mut st, 7443, 150), (100, json.clone()));
        // Other content at the same records: the index's revision then.
        let (rev, other) = listed(&mut st, 7444, 200);
        assert_eq!(rev, 200);
        assert!(other.contains("192.0.2.1:7444"), "{other}");
    }

    /// A node is told the roles of its record, read from the store alone, at a revision of their
    /// own: the index's when they change, kept while a write of the record (its status) leaves
    /// them as they are. Without a record nothing is sent; while the record does not decode the
    /// kind cannot be read for that node (it keeps the roles it has).
    #[test]
    fn a_node_is_told_the_roles_of_its_record_at_a_revision_of_their_own() {
        let layout = super::super::Layout::new().unwrap();
        let node = Name::new("n1").unwrap();
        let key = keys::node(&node).unwrap();
        let record = |roles: &[&str], phase: &str| {
            serde_json::to_vec(&serde_json::json!({
                "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform,
                             "uid": Uuid::from_u128(1), "generation": 1},
                "spec": {"roles": roles}, "status": {"phase": phase}}))
            .unwrap()
        };
        let mut st = State {
            status: Status::Ready,
            world: World::build(&layout, Vec::new(), HashMap::new(), 5),
            sync: SyncSide::default(),
            announced: Lead::Serving,
            decided: Serves::Serve(As::Leader),
            identities_read: None,
        };
        let counters = Counters::default();
        let told = |st: &mut State| {
            let w = st.track(&node, &counters);
            let roles = w
                .objects
                .get(&(PKind::Roles, String::new()))
                .map(|(rev, json)| (*rev, String::from_utf8(json.to_vec()).unwrap()));
            (roles, w.unavailable.contains(&PKind::Roles))
        };
        assert_eq!(told(&mut st), (None, false), "no record: nothing");
        st.world
            .apply(&layout, &key, Some(&record(&[], "provisioning")), 10);
        assert_eq!(
            told(&mut st),
            (Some((10, r#"{"version":1,"roles":[]}"#.into())), false)
        );
        // Its status written again: the same roles, the same revision.
        st.world
            .apply(&layout, &key, Some(&record(&[], "active")), 20);
        assert_eq!(told(&mut st).0.map(|r| r.0), Some(10));
        st.world
            .apply(&layout, &key, Some(&record(&["compute"], "active")), 30);
        assert_eq!(
            told(&mut st),
            (
                Some((30, r#"{"version":1,"roles":["compute"]}"#.into())),
                false
            )
        );
        // A record that does not decode: the kind cannot be read for it.
        st.world.apply(&layout, &key, Some(b"not json"), 40);
        assert_eq!(told(&mut st), (None, true));
    }

    /// A node is always told of the suspensions of what is on it, also when there is none, at a
    /// revision of their own: the index's when they change, kept while they are the same, however
    /// often what is on the node changes. While its record does not decode, what is on it is not
    /// known: the kind cannot be read for it, never "nothing is suspended".
    #[test]
    fn holds_always_go_also_empty_and_keep_their_revision_while_unchanged() {
        use crate::node_index::tests::{suspension_key, ikey, instance, node_record, node_uid};
        let layout = super::super::Layout::new().unwrap();
        let node = Name::new("n1").unwrap();
        let key = keys::node(&node).unwrap();
        let project = crate::node_index::tests::projects()[0].clone();
        let mut st = State {
            status: Status::Ready,
            world: World::build(&layout, Vec::new(), HashMap::new(), 5),
            sync: SyncSide::default(),
            announced: Lead::Serving,
            decided: Serves::Serve(As::Leader),
            identities_read: None,
        };
        let mut told = |k: &Key, v: Option<&[u8]>, revision: u64| {
            st.world.apply(&layout, k, v, revision);
            let w = st.track(&node, &Counters::default());
            assert_eq!(
                w.objects.contains_key(&HOLDS),
                !w.unavailable.contains(&PKind::Holds)
            );
            w.objects
                .get(&HOLDS)
                .map(|(rev, json)| (*rev, String::from_utf8(json.to_vec()).unwrap()))
        };
        let none = r#"{"v":1,"orgs":[],"projects":[]}"#.to_owned();
        let web =
            r#"{"v":1,"orgs":[],"projects":[{"org":"acme","project":"web","level":"stopped"}]}"#
                .to_owned();
        let record = node_record("n1", node_uid("n1"));
        assert_eq!(told(&key, Some(&record), 10), Some((10, none.clone())));
        let on = instance("a", Some("n1"), &[]);
        assert_eq!(told(&ikey("a"), Some(&on), 20), Some((10, none.clone())));
        let suspension = suspension_key(&project);
        assert_eq!(told(&suspension, Some(b"any"), 30), Some((30, web.clone())));
        let on = instance("b", Some("n1"), &[]);
        assert_eq!(told(&ikey("b"), Some(&on), 40), Some((30, web.clone())));
        assert_eq!(told(&key, Some(b"not json"), 50), None);
        assert_eq!(told(&key, Some(&record), 60), Some((30, web)));
        assert_eq!(told(&suspension, None, 70), Some((70, none)));
    }
}
