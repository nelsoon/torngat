//! The controller's side of the `Sync` protocol as pure decisions: no I/O, no async, no store, no
//! clock. The caller (the node index, later) gathers the inputs and acts on the outputs. It is
//! the counterpart of the node's state machine, `torngat_agent::sync::SyncState`, and agrees
//! with it message for message.
//!
//! Three parts:
//!
//! - [`plan`]: the comparison. From what the controller wants on a node, the removal records for
//!   it, the node's inventory and what the node declared in its `SyncUp` ([`Declared`]), it
//!   returns the messages that go between `Start` and `Compared`, and what the caller must act
//!   on (see [`Plan`]). A bad inventory is refused whole ([`InventoryError`]); nothing is planned
//!   from it.
//! - [`Outgoing`]: one connected node's numbering of messages, its incremental digest of what the
//!   controller wants on it, the bounded queue of changes still to send, and the heartbeat
//!   check ([`Outgoing::check`]).
//! - [`may_prune`]: whether a removal record may be deleted.
//!
//! # What is sent at all
//!
//! Before anything is compared, the wanted set and the records are cut down to what the node can
//! take ([`Declared`], [`Fault::Undeliverable`]):
//!
//! - Objects of a kind the node did not declare are left out and counted ([`Plan::undeclared`]);
//!   they are not in the digest either.
//! - Anything the node would refuse is not sent, is not in the digest, and comes back as a
//!   [`Fault::Undeliverable`] naming the reason: an id over the bound, an empty id for a normal
//!   kind or an id for a single-object kind, revision `u64::MAX`, an object over
//!   [`MAX_OBJECT_BYTES`], a removal record with no reason. Over the per-kind count
//!   ([`MAX_OBJECTS_PER_KIND`]) or the total size ([`MAX_TOTAL_BYTES`]) the objects are taken in
//!   key order (kind, then id) and the ones that no longer fit are refused: **the highest keys
//!   go**. Only wanted objects are counted; what the node holds that is not wanted is not known
//!   here. An object the node holds that is refused this way is left alone: nothing is sent for
//!   it, not even `Unknown`.
//!
//! # The comparison, rule by rule
//!
//! For an object in the inventory of a kind this controller knows and the node declared:
//!
//! | wanted | held by the node | result |
//! |---|---|---|
//! | yes | missing, or an older revision, or listed as removing (and not above the wanted one) | `Put` |
//! | yes | same revision, not removing | nothing |
//! | yes | any revision, in a rebase | `Put` (revisions of two histories prove nothing, not even when equal) |
//! | yes | a higher revision, same history, removing or not | nothing; [`Fault::HigherOnNode`], the object is left alone |
//! | no, with a record | not above the record, or removing | `Remove` with the record's revision and reason, also if already removing |
//! | no, with a record | above the record, same history, not removing | nothing; [`Fault::RecordBelowHeld`], the object is left alone (in a rebase: `Remove`) |
//! | no, no record | removing | `Unknown`; not in [`Plan::unclaimed`] (a real `Remove` started it) |
//! | no, no record | not removing | `Unknown`, and in [`Plan::unclaimed`] |
//!
//! A record for an object the node does not list sends nothing and is in [`Plan::gone`], with the
//! record's revision: the inventory itself confirms the removal. An entry of a kind this
//! controller does not know, or the node did not declare, sends nothing and is counted in
//! [`Plan::unknown_kinds`].
//!
//! A wanted object the node does not list is a `Put`, whether or not a record exists for it.
//!
//! # Digest
//!
//! The node's digest covers the objects it holds as wanted, which after a comparison are exactly
//! the deliverable objects the controller wants on it. [`Outgoing`] starts from the same wanted
//! map the plan was made from and then follows its own messages: a `Put` puts the new revision in
//! (and the old one out), a `Remove` takes the object out. It sees no `Unknown`s because an
//! unclaimed object is never one the controller wants.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use torngat_proto::sync::{
    KNOWN_KINDS, MAX_HISTORY_BYTES, MAX_ID_BYTES, MAX_OBJECT_BYTES, MAX_OBJECTS_PER_KIND,
    MAX_TOTAL_BYTES, is_single_object, known_kind, leaf, xor,
};
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{
    Compared, Held, Kind, Put, Remove, Start, SyncDown, SyncUp, Unknown, remove::Reason,
};

/// Most inventory entries of kinds this controller does not know (or the node did not declare), in
/// all. An honest node lists none.
pub const MAX_UNKNOWN_ENTRIES: usize = 1_000;

/// An object of a node: its kind and id (the id is empty for the two single-object kinds).
pub type ObjectKey = (Kind, String);

/// An object the controller wants on a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted<J> {
    /// The store revision at which it last changed.
    pub revision: u64,
    /// Its JSON (the `torngat_api` type of its kind), as the `Put` carries it.
    pub json: J,
}

/// A removal record for a node: the object left it (deleted, moved) and the node may still hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovalRecord {
    /// The store revision of the removal.
    pub revision: u64,
    pub reason: Reason,
}

/// What the node said about itself in the first page of its `SyncUp`, as far as the comparison
/// needs it. Only this, never the node's internals, decides what is planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// The node's history is not empty and differs from the controller's: the comparison is a
    /// rebase.
    pub rebase: bool,
    /// The kinds the node handles (kinds this controller does not know are dropped).
    pub kinds: BTreeSet<Kind>,
}

impl Declared {
    /// From the first page of a node's `SyncUp` and the controller's current history.
    pub fn from_first_page(first: &SyncUp, current_history: &[u8]) -> Self {
        Self {
            rebase: !first.history.is_empty() && first.history != current_history,
            kinds: first.kinds.iter().filter_map(|k| known_kind(*k)).collect(),
        }
    }

    /// A node of the current history that declares every kind this controller knows.
    pub fn all_kinds(rebase: bool) -> Self {
        Self {
            rebase,
            kinds: KNOWN_KINDS.into_iter().collect(),
        }
    }
}

/// Why an inventory was refused. The input came from a node, so it is untrusted; the caller
/// refuses the stream.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InventoryError {
    #[error("the same object listed twice")]
    Duplicate,
    #[error("an id of more than {MAX_ID_BYTES} bytes")]
    IdTooLong,
    #[error("an empty id for a kind that needs one")]
    EmptyId,
    #[error("an id for a kind of one object")]
    IdForSingleObject,
    #[error("more than {MAX_OBJECTS_PER_KIND} objects of one kind, or too many entries in all")]
    TooMany,
}

/// Why the node would refuse an object or a record, so it is not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undeliverable {
    IdTooLong,
    EmptyId,
    IdForSingleObject,
    /// The revision is `u64::MAX`.
    RevisionOutOfRange,
    /// More than [`MAX_OBJECT_BYTES`] of JSON.
    TooLarge,
    /// Beyond [`MAX_OBJECTS_PER_KIND`] of its kind (the highest keys go).
    TooManyOfKind,
    /// Beyond [`MAX_TOTAL_BYTES`] in all (the highest keys go).
    TooMuchData,
    /// A removal record with no reason.
    UnspecifiedReason,
}

/// Something the controller found that should not happen and must be logged; the object is left
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// In the same history the node holds a higher revision than the controller wants.
    HigherOnNode {
        kind: Kind,
        id: String,
        held: u64,
        wanted: u64,
    },
    /// In the same history the node holds a higher revision than the record of its removal, so the
    /// node would refuse the `Remove` (stale). Nothing is sent; the object is left alone.
    RecordBelowHeld {
        kind: Kind,
        id: String,
        held: u64,
        record: u64,
    },
    /// The node would refuse this object (or record); it is not sent and not in the digest.
    Undeliverable {
        kind: Kind,
        id: String,
        why: Undeliverable,
    },
}

/// The outcome of a comparison.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Plan {
    /// The message bodies to send, in order, after `Start` and before `Compared`: `Put`,
    /// `Remove` and `Unknown`. Inventory entries first (by kind, then id), then what the node
    /// lacks.
    pub messages: Vec<Msg>,
    /// To log; nothing was sent for these.
    pub faults: Vec<Fault>,
    /// Objects the node holds that the controller has no record of and the node does not know to
    /// be removing: the caller records them as unclaimed.
    pub unclaimed: Vec<ObjectKey>,
    /// Records whose object the node does not list, with the record's revision: the inventory
    /// itself confirms the removal ([`Settled::absent_from_inventory`]).
    pub gone: Vec<(ObjectKey, u64)>,
    /// Objects the node holds (not removing) that the controller wants there but will not send
    /// ([`Fault::Undeliverable`]: too many of the kind, too large, too much in all), with the
    /// revision the node holds: nothing is sent for them, so the node keeps them, and keeps them
    /// in its digest. The caller counts them in the stream's ([`Outgoing::hold`]).
    pub refused_held: Vec<(ObjectKey, u64)>,
    /// Inventory entries of a kind this controller does not know or the node did not declare;
    /// nothing was sent for them.
    pub unknown_kinds: u64,
    /// Wanted objects and records of kinds the node did not declare; left out.
    pub undeclared: u64,
}

/// Checks an inventory from a node and indexes its entries of declared kinds by `(kind, id)`.
/// Also counts the other entries (unknown or undeclared kinds).
fn index_inventory<'a>(
    inventory: &'a [Held],
    declared: &Declared,
) -> Result<(BTreeMap<ObjectKey, &'a Held>, u64), InventoryError> {
    let mut by_key = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut per_kind: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut others = 0usize;
    if inventory.len() > KNOWN_KINDS.len() * MAX_OBJECTS_PER_KIND + MAX_UNKNOWN_ENTRIES {
        return Err(InventoryError::TooMany);
    }
    for h in inventory {
        if h.id.len() > MAX_ID_BYTES {
            return Err(InventoryError::IdTooLong);
        }
        if !seen.insert((h.kind, h.id.as_str())) {
            return Err(InventoryError::Duplicate);
        }
        let Some(kind) = known_kind(h.kind).filter(|k| declared.kinds.contains(k)) else {
            others += 1;
            if others > MAX_UNKNOWN_ENTRIES {
                return Err(InventoryError::TooMany);
            }
            continue;
        };
        match (is_single_object(kind), h.id.is_empty()) {
            (true, false) => return Err(InventoryError::IdForSingleObject),
            (false, true) => return Err(InventoryError::EmptyId),
            _ => {}
        }
        let n = per_kind.entry(kind).or_default();
        *n += 1;
        if *n > MAX_OBJECTS_PER_KIND {
            return Err(InventoryError::TooMany);
        }
        by_key.insert((kind, h.id.clone()), h);
    }
    Ok((by_key, others as u64))
}

fn shape_error(kind: Kind, id: &str, revision: u64) -> Option<Undeliverable> {
    if id.len() > MAX_ID_BYTES {
        Some(Undeliverable::IdTooLong)
    } else if is_single_object(kind) != id.is_empty() {
        Some(if id.is_empty() {
            Undeliverable::EmptyId
        } else {
            Undeliverable::IdForSingleObject
        })
    } else if revision == u64::MAX {
        Some(Undeliverable::RevisionOutOfRange)
    } else {
        None
    }
}

fn undeliverable(key: &ObjectKey, why: Undeliverable) -> Fault {
    Fault::Undeliverable {
        kind: key.0,
        id: key.1.clone(),
        why,
    }
}

/// The wanted objects the node can take, with the faults for the ones it cannot, and how many
/// were left out for a kind the node did not declare. Both [`plan`] and [`Outgoing::begin`] go
/// through it, so the plan and the digest agree.
struct Deliverable<'a, J> {
    wanted: BTreeMap<&'a ObjectKey, &'a Wanted<J>>,
    refused: BTreeSet<&'a ObjectKey>,
    faults: Vec<Fault>,
    undeclared: u64,
}

fn deliverable<'a, J: AsRef<[u8]>>(
    wanted: &'a BTreeMap<ObjectKey, Wanted<J>>,
    declared: &Declared,
) -> Deliverable<'a, J> {
    let mut d = Deliverable {
        wanted: BTreeMap::new(),
        refused: BTreeSet::new(),
        faults: Vec::new(),
        undeclared: 0,
    };
    let mut per_kind: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut total = 0usize;
    // Key order: when a limit is reached the highest keys are the ones refused.
    for (key, w) in wanted {
        if !declared.kinds.contains(&key.0) {
            d.undeclared += 1;
            continue;
        }
        let len = w.json.as_ref().len();
        let count = per_kind.entry(key.0).or_default();
        let why = if let Some(why) = shape_error(key.0, &key.1, w.revision) {
            Some(why)
        } else if len > MAX_OBJECT_BYTES {
            Some(Undeliverable::TooLarge)
        } else if *count >= MAX_OBJECTS_PER_KIND {
            Some(Undeliverable::TooManyOfKind)
        } else if total + len > MAX_TOTAL_BYTES {
            Some(Undeliverable::TooMuchData)
        } else {
            None
        };
        match why {
            Some(why) => {
                d.faults.push(undeliverable(key, why));
                d.refused.insert(key);
            }
            None => {
                *count += 1;
                total += len;
                d.wanted.insert(key, w);
            }
        }
    }
    d
}

fn put_msg<J: AsRef<[u8]>>(key: &ObjectKey, w: &Wanted<J>) -> Msg {
    Msg::Put(Put {
        kind: key.0 as i32,
        id: key.1.clone(),
        revision: w.revision,
        json: w.json.as_ref().to_vec(),
    })
}

/// The comparison of a node's inventory with what the controller wants. See the module docs for
/// the rules. `declared` comes from the node's first `SyncUp` page ([`Declared::from_first_page`]);
/// its `rebase` is true when the node's history differs from the controller's. The `Compared`
/// revision is the caller's.
///
/// What the caller must do with the result:
/// - [`Plan::faults`]: log each at error level and count it; never retry the comparison faster
///   than [`CompareSpacing`] allows (a fault leaves the digests different for good, so every
///   heartbeat would say [`Verdict::Differ`]).
/// - [`Plan::unclaimed`]: record each object as unclaimed on that node (until the next stream).
/// - [`Plan::gone`]: the inventory confirms those removals; pass the revision as
///   [`Settled::absent_from_inventory`] to [`may_prune`].
/// - [`Plan::unknown_kinds`], [`Plan::undeclared`]: count them.
/// - An `Err` is a refusal of the stream; nothing was planned.
///
/// The plan and the wanted map given to [`Outgoing::begin`] must come from the same snapshot of
/// the store.
pub fn plan<J: AsRef<[u8]>>(
    wanted: &BTreeMap<ObjectKey, Wanted<J>>,
    records: &BTreeMap<ObjectKey, RemovalRecord>,
    inventory: &[Held],
    declared: &Declared,
) -> Result<Plan, InventoryError> {
    let rebase = declared.rebase;
    let (held, unknown_kinds) = index_inventory(inventory, declared)?;
    let d = deliverable(wanted, declared);
    let mut plan = Plan {
        unknown_kinds,
        undeclared: d.undeclared,
        faults: d.faults.clone(),
        ..Plan::default()
    };
    // Records the node would refuse are faults and are left alone.
    let mut records_ok = BTreeMap::new();
    for (key, r) in records {
        if !declared.kinds.contains(&key.0) {
            plan.undeclared += 1;
        } else if let Some(why) = shape_error(key.0, &key.1, r.revision)
            .or((r.reason == Reason::Unspecified).then_some(Undeliverable::UnspecifiedReason))
        {
            plan.faults.push(undeliverable(key, why));
        } else {
            records_ok.insert(key, r);
        }
    }
    let refused_record = |key: &ObjectKey| {
        declared.kinds.contains(&key.0)
            && records.contains_key(key)
            && !records_ok.contains_key(key)
    };
    for (key, h) in &held {
        // Refused objects are left alone: the node keeps what it holds.
        if d.refused.contains(key) {
            if !h.removing {
                plan.refused_held.push((key.clone(), h.revision));
            }
            continue;
        }
        if let Some(w) = d.wanted.get(key) {
            if !rebase && h.revision > w.revision {
                plan.faults.push(Fault::HigherOnNode {
                    kind: key.0,
                    id: key.1.clone(),
                    held: h.revision,
                    wanted: w.revision,
                });
            } else if h.removing || h.revision < w.revision || rebase {
                // In a rebase equal revisions of two histories can hold different objects, so
                // every object the node lists is sent again.
                plan.messages.push(put_msg(key, w));
            }
        } else if refused_record(key) {
            // A record the node would refuse is left alone (its fault is already reported).
        } else if let Some(r) = records_ok.get(key) {
            // The node refuses a stale `Remove` unless it is already removing the object.
            if !rebase && !h.removing && r.revision < h.revision {
                plan.faults.push(Fault::RecordBelowHeld {
                    kind: key.0,
                    id: key.1.clone(),
                    held: h.revision,
                    record: r.revision,
                });
                continue;
            }
            plan.messages.push(Msg::Remove(Remove {
                kind: key.0 as i32,
                id: key.1.clone(),
                revision: r.revision,
                reason: r.reason as i32,
            }));
        } else {
            plan.messages.push(Msg::Unknown(Unknown {
                kind: key.0 as i32,
                id: key.1.clone(),
            }));
            if !h.removing {
                plan.unclaimed.push(key.clone());
            }
        }
    }
    for (key, w) in &d.wanted {
        if !held.contains_key(*key) {
            plan.messages.push(put_msg(key, w));
        }
    }
    plan.gone = records_ok
        .iter()
        .filter(|(k, _)| !wanted.contains_key(**k) && !held.contains_key(**k))
        .map(|(k, r)| ((*k).clone(), r.revision))
        .collect();
    Ok(plan)
}

/// A change to send after the comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Put {
        kind: Kind,
        id: String,
        revision: u64,
        json: Vec<u8>,
    },
    Remove {
        kind: Kind,
        id: String,
        revision: u64,
        reason: Reason,
    },
}

impl Change {
    fn key(&self) -> ObjectKey {
        match self {
            Change::Put { kind, id, .. } | Change::Remove { kind, id, .. } => (*kind, id.clone()),
        }
    }

    /// What it costs in the queue, in bytes.
    fn size(&self) -> usize {
        match self {
            Change::Put { id, json, .. } => 64 + id.len() + json.len(),
            Change::Remove { id, .. } => 64 + id.len(),
        }
    }

    /// Why the node would refuse it, if it would, from what is known without state.
    fn undeliverable(&self) -> Option<Undeliverable> {
        match self {
            Change::Put {
                kind,
                id,
                revision,
                json,
            } => shape_error(*kind, id, *revision)
                .or((json.len() > MAX_OBJECT_BYTES).then_some(Undeliverable::TooLarge)),
            Change::Remove {
                kind,
                id,
                revision,
                reason,
            } => shape_error(*kind, id, *revision)
                .or((*reason == Reason::Unspecified).then_some(Undeliverable::UnspecifiedReason)),
        }
    }
}

/// What [`Outgoing::enqueue`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    Queued,
    /// The queue was full (by count or by bytes): it was cleared and the stream is **broken**
    /// until the next [`Outgoing::begin`]. End it with "compare again". The changes lost are
    /// recovered by that comparison.
    CompareAgain,
    /// The stream is broken (an earlier overflow): nothing was queued.
    Broken,
    /// The node did not declare this kind: nothing was queued, and it is not in the digest.
    Ignored,
    /// The node would refuse it: nothing was queued. The caller logs it like a
    /// [`Fault::Undeliverable`]. (The per-kind count and the total size are only enforced by the
    /// comparison.)
    Undeliverable(Undeliverable),
}

/// The stream is broken by an overflow: nothing more is sent on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stream is broken by a queue overflow")]
pub struct Broken;

/// What a heartbeat's `(stream, seq, digest)` says about the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Same message number, same digest.
    Agree,
    /// Same message number, other digest: order a new comparison.
    Differ,
    /// No verdict: the heartbeat is of another stream, the node is behind (or ahead), the
    /// comparison is not finished, no digest was sent, or the stream is broken.
    NotYet,
    /// The node is behind, has not advanced over the last `stall_limit` heartbeats, and nothing is
    /// queued for it: a message was lost. Order a comparison (subject to [`CompareSpacing`]).
    Stalled,
}

/// A stream cannot start: its history is not 1 to 32 bytes, or its number is 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadStart {
    #[error("a history of 1 to {MAX_HISTORY_BYTES} bytes")]
    History,
    #[error("a stream number of 0")]
    Stream,
}

/// The controller's side of one stream to one node. A new stream is a new [`Outgoing::begin`].
///
/// The order of use: `begin` (the `Start`), `answer` (the comparison and `Compared`), then
/// `enqueue` as the store changes and `take_next` to take the messages out for sending.
///
/// What the caller must do:
/// - [`Enqueued::CompareAgain`]: end the stream with `ABORTED` and "compare again"; log and count.
///   The stream is then broken: `enqueue` gives [`Enqueued::Broken`], `take_next` gives
///   [`Broken`] and [`Outgoing::check`] gives [`Verdict::NotYet`] until the next `begin`.
/// - [`Enqueued::Undeliverable`]: log it like a fault. [`Enqueued::Ignored`]: nothing.
/// - Heartbeats: pass the heartbeat's `stream` to [`Outgoing::check`]; a heartbeat of another
///   stream gives [`Verdict::NotYet`] and counts for nothing. Use the heartbeat's cursor for
///   [`may_prune`] only if [`Outgoing::cursor_trusted`] says so.
/// - [`Verdict::Differ`] and [`Verdict::Stalled`]: order a comparison (end the stream as above),
///   but only if [`CompareSpacing::allow`] says so; on [`Verdict::Agree`] call
///   [`CompareSpacing::agreed`]. Comparisons the node asks for itself (it opens a stream) are
///   never limited.
/// - On [`Verdict::NotYet`] do nothing.
#[derive(Debug, Clone)]
pub struct Outgoing {
    stream: u64,
    seq: u64,
    /// The `seq` of this stream's `Compared`, once answered.
    compared_seq: Option<u64>,
    digest: [u8; 16],
    /// What the digest covers: the revision wanted on the node, per object, as of `seq`.
    wanted: BTreeMap<ObjectKey, u64>,
    kinds: BTreeSet<Kind>,
    pending: VecDeque<Change>,
    pending_bytes: usize,
    max_pending: usize,
    max_pending_bytes: usize,
    broken: bool,
    stall_limit: u32,
    /// The last `node_seq` seen behind with nothing pending, and how many heartbeats in a row
    /// reported it.
    stalled_at: Option<(u64, u32)>,
}

/// What the largest legitimate change costs in the queue (see `Change::size`): the fixed cost,
/// the longest id and the largest object.
pub const MIN_PENDING_BYTES: usize = 64 + MAX_ID_BYTES + MAX_OBJECT_BYTES;

impl Outgoing {
    /// A node with no stream yet. The queue holds at most `max_pending` changes and
    /// `max_pending_bytes` bytes; `stall_limit` is how many consecutive heartbeats may report the
    /// same `seq` of a node that is behind, with nothing queued, before [`Outgoing::check`] says
    /// [`Verdict::Stalled`] (the caller uses 3). `max_pending_bytes` is raised to
    /// [`MIN_PENDING_BYTES`], the cost of one largest legitimate change, so that a single change
    /// never breaks the stream by itself.
    pub fn new(max_pending: usize, max_pending_bytes: usize, stall_limit: u32) -> Self {
        Self {
            stream: 0,
            seq: 0,
            compared_seq: None,
            digest: [0; 16],
            wanted: BTreeMap::new(),
            kinds: BTreeSet::new(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            max_pending,
            max_pending_bytes: max_pending_bytes.max(MIN_PENDING_BYTES),
            broken: false,
            stall_limit,
            stalled_at: None,
        }
    }

    /// Opens a stream numbered `stream` (never 0): numbering restarts, the queue is emptied and
    /// the stream is not broken. `wanted` is the same map [`plan`] is made from, with the same
    /// `declared`: the digest starts from the deliverable objects of declared kinds in it.
    /// Returns the `Start` (`seq` 1).
    pub fn begin<J: AsRef<[u8]>>(
        &mut self,
        history: &[u8],
        stream: u64,
        wanted: &BTreeMap<ObjectKey, Wanted<J>>,
        declared: &Declared,
    ) -> Result<SyncDown, BadStart> {
        if history.is_empty() || history.len() > MAX_HISTORY_BYTES {
            return Err(BadStart::History);
        }
        if stream == 0 {
            return Err(BadStart::Stream);
        }
        self.stream = stream;
        self.seq = 0;
        self.compared_seq = None;
        self.broken = false;
        self.stalled_at = None;
        self.pending.clear();
        self.pending_bytes = 0;
        self.kinds = declared.kinds.clone();
        self.wanted = deliverable(wanted, declared)
            .wanted
            .into_iter()
            .map(|(k, w)| (k.clone(), w.revision))
            .collect();
        self.digest = [0; 16];
        for ((kind, id), rev) in &self.wanted {
            xor(&mut self.digest, &leaf(*kind, id, *rev));
        }
        Ok(self.number(Msg::Start(Start {
            history: history.to_vec(),
            stream,
        })))
    }

    /// Numbers the messages of a [`Plan`] and the closing `Compared` at `revision`. The digest
    /// does not move: it is already that of the wanted set the plan brings the node to.
    pub fn answer(&mut self, bodies: Vec<Msg>, revision: u64) -> Vec<SyncDown> {
        let out: Vec<SyncDown> = bodies
            .into_iter()
            .chain([Msg::Compared(Compared { revision })])
            .map(|m| self.number(m))
            .collect();
        self.compared_seq = Some(self.seq);
        out
    }

    /// Queues a change for sending. On overflow (count or bytes) the queue is cleared and the
    /// stream is broken until the next [`Outgoing::begin`].
    pub fn enqueue(&mut self, change: Change) -> Enqueued {
        if self.broken {
            return Enqueued::Broken;
        }
        if !self.kinds.contains(&change.key().0) {
            return Enqueued::Ignored;
        }
        if let Some(why) = change.undeliverable() {
            return Enqueued::Undeliverable(why);
        }
        let size = change.size();
        if self.pending.len() >= self.max_pending
            || self.pending_bytes.saturating_add(size) > self.max_pending_bytes
        {
            self.pending.clear();
            self.pending_bytes = 0;
            self.broken = true;
            return Enqueued::CompareAgain;
        }
        self.pending_bytes += size;
        self.pending.push_back(change);
        Enqueued::Queued
    }

    /// The next queued change as a numbered message, with the digest updated by it. `Ok(None)`
    /// when the queue is empty or the comparison has not been answered yet; `Err` when the stream
    /// is broken.
    pub fn take_next(&mut self) -> Result<Option<SyncDown>, Broken> {
        if self.broken {
            return Err(Broken);
        }
        if self.compared_seq.is_none() {
            return Ok(None);
        }
        let Some(change) = self.pending.pop_front() else {
            return Ok(None);
        };
        self.pending_bytes = self.pending_bytes.saturating_sub(change.size());
        let msg = match change {
            Change::Put {
                kind,
                id,
                revision,
                json,
            } => {
                if let Some(old) = self.wanted.insert((kind, id.clone()), revision) {
                    xor(&mut self.digest, &leaf(kind, &id, old));
                }
                xor(&mut self.digest, &leaf(kind, &id, revision));
                Msg::Put(Put {
                    kind: kind as i32,
                    id,
                    revision,
                    json,
                })
            }
            Change::Remove {
                kind,
                id,
                revision,
                reason,
            } => {
                if let Some(old) = self.wanted.remove(&(kind, id.clone())) {
                    xor(&mut self.digest, &leaf(kind, &id, old));
                }
                Msg::Remove(Remove {
                    kind: kind as i32,
                    id,
                    revision,
                    reason: reason as i32,
                })
            }
        };
        Ok(Some(self.number(msg)))
    }

    /// Checks a heartbeat's `stream`, `seq` and `digest` (as the node sent them) against this
    /// stream.
    ///
    /// A heartbeat of another stream (a late one) or of a broken stream is
    /// [`Verdict::NotYet`] and counts for nothing. A node that is behind gives no digest verdict
    /// (`NotYet`), but one that stays at the same `seq` for `stall_limit` heartbeats while
    /// nothing is queued is [`Verdict::Stalled`]. A node that is behind but advancing, or has
    /// work queued, never is; one that is "ahead" is `NotYet` and does not count.
    pub fn check(&mut self, stream: u64, node_seq: u64, node_digest: &[u8]) -> Verdict {
        if stream != self.stream || self.compared_seq.is_none() || self.broken {
            return Verdict::NotYet;
        }
        if node_seq > self.seq {
            return Verdict::NotYet;
        }
        if node_seq < self.seq && self.pending.is_empty() {
            let n = match self.stalled_at {
                Some((s, n)) if s == node_seq => n + 1,
                _ => 1,
            };
            self.stalled_at = Some((node_seq, n));
            if n >= self.stall_limit {
                self.stalled_at = None;
                return Verdict::Stalled;
            }
            return Verdict::NotYet;
        }
        self.stalled_at = None;
        if node_digest.is_empty() || node_seq != self.seq {
            return Verdict::NotYet;
        }
        if node_digest == self.digest {
            Verdict::Agree
        } else {
            Verdict::Differ
        }
    }

    /// Whether a heartbeat's cursor belongs to this stream's history and may be used for
    /// [`may_prune`]: the heartbeat is of this stream and the node's `seq` is at or past the
    /// `seq` of this stream's `Compared` (so the node's current stream reached `Compared` in the
    /// current history).
    pub fn cursor_trusted(&self, stream: u64, node_seq: u64) -> bool {
        stream == self.stream && self.compared_seq.is_some_and(|c| node_seq >= c)
    }

    /// Counts in the digest an object the node holds, at the revision it holds, that the stream
    /// does not send: of a kind left out (the controller could not read it), or refused
    /// ([`Plan::refused_held`]). The node keeps it, and keeps it in its own digest; a later `Put`
    /// or `Remove` of it changes both digests alike.
    pub fn hold(&mut self, kind: Kind, id: &str, revision: u64) {
        if let Some(old) = self.wanted.insert((kind, id.to_owned()), revision) {
            xor(&mut self.digest, &leaf(kind, id, old));
        }
        xor(&mut self.digest, &leaf(kind, id, revision));
    }

    /// The last `seq` numbered on this stream.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The number of this stream (0 before the first [`Outgoing::begin`]).
    pub fn stream(&self) -> u64 {
        self.stream
    }

    /// The digest of what the controller wants on the node, as of [`Outgoing::seq`].
    pub fn digest(&self) -> [u8; 16] {
        self.digest
    }

    /// Changes queued and not yet taken out.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// An overflow broke the stream.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    fn number(&mut self, msg: Msg) -> SyncDown {
        self.seq += 1;
        SyncDown {
            seq: self.seq,
            msg: Some(msg),
        }
    }
}

/// The first wait between two comparisons the controller orders for one node.
pub const SPACING_START: Duration = Duration::from_secs(5);

/// The longest wait between two comparisons the controller orders for one node.
pub const SPACING_MAX: Duration = Duration::from_secs(600);

/// Spaces the comparisons the controller orders for one node (after [`Verdict::Differ`] or
/// [`Verdict::Stalled`]), so a fault that keeps the digests different does not repeat one on
/// every heartbeat. The first is allowed at once, then the wait doubles from [`SPACING_START`]
/// to [`SPACING_MAX`]; [`CompareSpacing::agreed`] resets it. No clock inside: the caller passes
/// the time as a duration since any fixed start. Comparisons the node opens itself are not
/// limited by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompareSpacing {
    not_before: Option<Duration>,
    wait: Duration,
}

impl Default for CompareSpacing {
    fn default() -> Self {
        Self::new()
    }
}

impl CompareSpacing {
    pub fn new() -> Self {
        Self {
            not_before: None,
            wait: SPACING_START,
        }
    }

    /// Whether a comparison may be ordered at `now`. If so, it counts as ordered: the next one
    /// is allowed after the current wait, and the wait doubles.
    pub fn allow(&mut self, now: Duration) -> bool {
        if self.not_before.is_some_and(|t| now < t) {
            return false;
        }
        self.not_before = Some(now.saturating_add(self.wait));
        self.wait = self.wait.saturating_mul(2).min(SPACING_MAX);
        true
    }

    /// The node and the controller agree ([`Verdict::Agree`]): start again from the first wait.
    pub fn agreed(&mut self) {
        *self = Self::new();
    }
}

/// What the controller knows about whether a node still holds an object it has a removal record
/// for. Any one of these confirms the node holds nothing to remove. The evidence carries the
/// revisions it is valid for, so evidence about an earlier life of the same object (moved away,
/// moved back, deleted again) never prunes the record of a later removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    /// The node never held the object (known from this stream: not listed, and no `Put` sent
    /// since).
    pub never_held: bool,
    /// The store revision at which the object's own "gone" report was accepted, if one was. It
    /// counts only if it is not below the record's revision, and it must be a report received in
    /// the current history (drop reports on a restore).
    pub reported_gone: Option<u64>,
    /// The revision of the record a comparison's inventory did not list the object for (the
    /// revision in [`Plan::gone`]). It counts only if it equals the record's revision.
    pub absent_from_inventory: Option<u64>,
}

/// Whether a removal record may be deleted: the node's `cursor` has passed the record's revision
/// and the cursor is trusted (`cursor_trusted`: [`Outgoing::cursor_trusted`], so the cursor
/// belongs to the current history), and the node holds nothing to remove ([`Settled`], valid for
/// this record's revision). Never from an untrusted cursor.
pub fn may_prune(
    record_revision: u64,
    cursor: u64,
    cursor_trusted: bool,
    settled: Settled,
) -> bool {
    cursor_trusted
        && cursor >= record_revision
        && (settled.never_held
            || settled.reported_gone.is_some_and(|r| r >= record_revision)
            || settled.absent_from_inventory == Some(record_revision))
}

#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;
