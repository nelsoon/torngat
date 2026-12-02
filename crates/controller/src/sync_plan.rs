//! The controller's side of the `Sync` protocol as pure decisions: no I/O, no async, no store, no
//! clock. The caller (the node index, later) gathers the inputs and acts on the outputs. It is
//! the counterpart of the node's state machine, `torngat_agent::sync::SyncState`, and agrees
//! with it message for message.
//!
//! Three parts:
//!
//! - [`plan`]: the comparison. From what the controller wants on a node, the removal records for
//!   it and the node's inventory, it returns the messages that go between `Start` and `Compared`,
//!   and what the caller must act on (see [`Plan`]). A bad inventory is refused whole
//!   ([`InventoryError`]); nothing is planned from it.
//! - [`Outgoing`]: one connected node's numbering of messages, its incremental digest of what the
//!   controller wants on it, the bounded queue of changes still to send, and the heartbeat
//!   check ([`Outgoing::check`]).
//! - [`may_prune`]: whether a removal record may be deleted.
//!
//! # The comparison, rule by rule
//!
//! For an object in the inventory of a kind this controller knows:
//!
//! | wanted | held by the node | result |
//! |---|---|---|
//! | yes | missing, or an older revision, or listed as removing | `Put` |
//! | yes | same revision, not removing | nothing |
//! | yes | a higher revision, in a rebase | `Put` (a rebase sends a `Put` wherever revisions differ) |
//! | yes | a higher revision, same epoch | nothing; [`Fault::HigherOnNode`], the object is left alone |
//! | no, with a record | not above the record, or removing | `Remove` with the record's revision and reason, also if already removing |
//! | no, with a record | above the record, same epoch, not removing | nothing; [`Fault::RecordBelowHeld`], the object is left alone (in a rebase: `Remove`) |
//! | no, no record | removing | `Unknown`; not in [`Plan::unclaimed`] (a real `Remove` started it) |
//! | no, no record | not removing | `Unknown`, and in [`Plan::unclaimed`] |
//!
//! A record for an object the node does not list sends nothing and is in [`Plan::gone`]: the
//! inventory itself confirms the removal. An entry of a kind this controller does not know sends
//! nothing and is counted in [`Plan::unknown_kinds`].
//!
//! A wanted object the node does not list is a `Put`, whether or not a record exists for it.
//!
//! # Digest
//!
//! The node's digest covers the objects it holds as wanted, which after a comparison are exactly
//! the objects the controller wants on it. [`Outgoing`] starts from the revisions the caller
//! gives at the start of the stream and then follows its own messages: a `Put` puts the new
//! revision in (and the old one out), a `Remove` takes the object out. It sees no `Unknown`s
//! because an unclaimed object is never one the controller wants.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use torngat_proto::sync::{
    MAX_EPOCH_BYTES, MAX_ID_BYTES, MAX_OBJECTS_PER_KIND, is_single_object, known_kind, leaf, xor,
};
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{
    Compared, Held, Kind, Put, Remove, Start, SyncDown, Unknown, remove::Reason,
};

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
    #[error("more than {MAX_OBJECTS_PER_KIND} objects of one kind")]
    TooMany,
}

/// Something the controller found that should not happen and must be logged; the object is left
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// In the same epoch the node holds a higher revision than the controller wants.
    HigherOnNode {
        kind: Kind,
        id: String,
        held: u64,
        wanted: u64,
    },
    /// In the same epoch the node holds a higher revision than the record of its removal, so the
    /// node would refuse the `Remove` (stale). Nothing is sent; the object is left alone.
    RecordBelowHeld {
        kind: Kind,
        id: String,
        held: u64,
        record: u64,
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
    /// Records whose object the node does not list: the removal is confirmed by the inventory.
    pub gone: Vec<ObjectKey>,
    /// Inventory entries of a kind this controller does not know; nothing was sent for them.
    pub unknown_kinds: u64,
}

/// Checks an inventory from a node and indexes its entries of known kinds by `(kind, id)`.
/// Also counts the entries of unknown kinds.
fn index_inventory(
    inventory: &[Held],
) -> Result<(BTreeMap<ObjectKey, &Held>, u64), InventoryError> {
    let mut by_key = BTreeMap::new();
    let mut unknown_seen = BTreeSet::new();
    let mut per_kind: BTreeMap<i32, usize> = BTreeMap::new();
    for h in inventory {
        if h.id.len() > MAX_ID_BYTES {
            return Err(InventoryError::IdTooLong);
        }
        let n = per_kind.entry(h.kind).or_default();
        *n += 1;
        if *n > MAX_OBJECTS_PER_KIND {
            return Err(InventoryError::TooMany);
        }
        let Some(kind) = known_kind(h.kind) else {
            if !unknown_seen.insert((h.kind, h.id.as_str())) {
                return Err(InventoryError::Duplicate);
            }
            continue;
        };
        match (is_single_object(kind), h.id.is_empty()) {
            (true, false) => return Err(InventoryError::IdForSingleObject),
            (false, true) => return Err(InventoryError::EmptyId),
            _ => {}
        }
        if by_key.insert((kind, h.id.clone()), h).is_some() {
            return Err(InventoryError::Duplicate);
        }
    }
    Ok((by_key, unknown_seen.len() as u64))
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
/// the rules.
///
/// What the caller must do with the result:
/// - [`Plan::faults`]: log each at error level and count it; never retry the comparison faster
///   than [`CompareSpacing`] allows (a fault leaves the digests different for good, so every
///   heartbeat would say [`Verdict::Differ`]).
/// - [`Plan::unclaimed`]: record each object as unclaimed on that node (until the next stream).
/// - [`Plan::gone`]: the inventory confirms those removals; pass `absent_from_inventory` to
///   [`may_prune`] for them.
/// - [`Plan::unknown_kinds`]: count it.
/// - An `Err` is a refusal of the stream; nothing was planned.
///
/// The plan and the wanted revisions given to [`Outgoing::begin`] must come from the same
/// snapshot of the store. `rebase` is true when the node's epoch differs from the controller's (the caller
/// knows from the node's last compared epoch). The `Compared` revision is the caller's.
pub fn plan<J: AsRef<[u8]>>(
    wanted: &BTreeMap<ObjectKey, Wanted<J>>,
    records: &BTreeMap<ObjectKey, RemovalRecord>,
    inventory: &[Held],
    rebase: bool,
) -> Result<Plan, InventoryError> {
    let (held, unknown_kinds) = index_inventory(inventory)?;
    let mut plan = Plan {
        unknown_kinds,
        ..Plan::default()
    };
    for (key, h) in &held {
        if let Some(w) = wanted.get(key) {
            if h.removing || h.revision < w.revision || (rebase && h.revision != w.revision) {
                plan.messages.push(put_msg(key, w));
            } else if h.revision > w.revision {
                plan.faults.push(Fault::HigherOnNode {
                    kind: key.0,
                    id: key.1.clone(),
                    held: h.revision,
                    wanted: w.revision,
                });
            }
        } else if let Some(r) = records.get(key) {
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
    for (key, w) in wanted {
        if !held.contains_key(key) {
            plan.messages.push(put_msg(key, w));
        }
    }
    plan.gone = records
        .keys()
        .filter(|k| !wanted.contains_key(*k) && !held.contains_key(*k))
        .cloned()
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

/// What [`Outgoing::enqueue`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    Queued,
    /// The queue was full: it was cleared, and the stream must end with "compare again". The
    /// changes lost are recovered by that comparison.
    CompareAgain,
}

/// What a heartbeat's `(seq, digest)` says about the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Same message number, same digest.
    Agree,
    /// Same message number, other digest: order a new comparison.
    Differ,
    /// No verdict: the node is behind (or this is a heartbeat of another stream), the comparison
    /// is not finished, or no digest was sent.
    NotYet,
    /// The node is behind, has not advanced over the last `stall_limit` heartbeats, and nothing is
    /// queued for it: a message was lost. Order a comparison (subject to [`CompareSpacing`]).
    Stalled,
}

/// The epoch of a stream is not 1 to 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an epoch of 1 to {MAX_EPOCH_BYTES} bytes")]
pub struct BadEpoch;

/// The controller's side of one stream to one node. A new stream is a new [`Outgoing::begin`].
///
/// The order of use: `begin` (the `Start`), `answer` (the comparison and `Compared`), then
/// `enqueue` as the store changes and `take_next` to take the messages out for sending.
///
/// What the caller must do:
/// - [`Enqueued::CompareAgain`]: end the stream with `ABORTED` and "compare again"; log and count.
/// - [`Verdict::Differ`] and [`Verdict::Stalled`]: order a comparison (end the stream as above),
///   but only if [`CompareSpacing::allow`] says so; on [`Verdict::Agree`] call
///   [`CompareSpacing::agreed`]. Comparisons the node asks for itself (it opens a stream) are
///   never limited.
/// - On [`Verdict::NotYet`] do nothing.
#[derive(Debug, Clone)]
pub struct Outgoing {
    seq: u64,
    digest: [u8; 16],
    /// What the digest covers: the revision wanted on the node, per object, as of `seq`.
    wanted: BTreeMap<ObjectKey, u64>,
    pending: VecDeque<Change>,
    max_pending: usize,
    compared: bool,
    stall_limit: u32,
    /// The last `node_seq` seen behind with nothing pending, and how many heartbeats in a row
    /// reported it.
    stalled_at: Option<(u64, u32)>,
}

impl Outgoing {
    /// A node with no stream yet. `max_pending` bounds the queue of changes; `stall_limit` is how
    /// many consecutive heartbeats may report the same `seq` of a node that is behind, with
    /// nothing queued, before [`Outgoing::check`] says [`Verdict::Stalled`] (the caller uses 3).
    pub fn new(max_pending: usize, stall_limit: u32) -> Self {
        Self {
            seq: 0,
            digest: [0; 16],
            wanted: BTreeMap::new(),
            pending: VecDeque::new(),
            max_pending,
            compared: false,
            stall_limit,
            stalled_at: None,
        }
    }

    /// Opens a stream: numbering restarts and the queue is emptied. `wanted` is the revision of
    /// each object the controller wants on the node as of the plan the caller makes next; the
    /// digest starts from it. Returns the `Start` (`seq` 1).
    pub fn begin(
        &mut self,
        epoch: &[u8],
        wanted: impl IntoIterator<Item = (ObjectKey, u64)>,
    ) -> Result<SyncDown, BadEpoch> {
        if epoch.is_empty() || epoch.len() > MAX_EPOCH_BYTES {
            return Err(BadEpoch);
        }
        self.seq = 0;
        self.compared = false;
        self.stalled_at = None;
        self.pending.clear();
        self.wanted = wanted.into_iter().collect();
        self.digest = [0; 16];
        for ((kind, id), rev) in &self.wanted {
            xor(&mut self.digest, &leaf(*kind, id, *rev));
        }
        Ok(self.number(Msg::Start(Start {
            epoch: epoch.to_vec(),
        })))
    }

    /// Numbers the messages of a [`Plan`] and the closing `Compared` at `revision`. The digest
    /// does not move: it is already that of the wanted set the plan brings the node to.
    pub fn answer(&mut self, bodies: Vec<Msg>, revision: u64) -> Vec<SyncDown> {
        self.compared = true;
        bodies
            .into_iter()
            .chain([Msg::Compared(Compared { revision })])
            .map(|m| self.number(m))
            .collect()
    }

    /// Queues a change for sending. On overflow the queue is cleared instead.
    pub fn enqueue(&mut self, change: Change) -> Enqueued {
        if self.pending.len() >= self.max_pending {
            self.pending.clear();
            return Enqueued::CompareAgain;
        }
        self.pending.push_back(change);
        Enqueued::Queued
    }

    /// The next queued change as a numbered message, with the digest updated by it. `None` when
    /// the queue is empty or the comparison has not been answered yet.
    pub fn take_next(&mut self) -> Option<SyncDown> {
        if !self.compared {
            return None;
        }
        let msg = match self.pending.pop_front()? {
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
        Some(self.number(msg))
    }

    /// Checks a heartbeat's `seq` and `digest` (as the node sent them) against this stream.
    ///
    /// A node that is behind gives no digest verdict ([`Verdict::NotYet`]), but one that stays at
    /// the same `seq` for `stall_limit` heartbeats while nothing is queued is
    /// [`Verdict::Stalled`]. A node that is behind but advancing, or has work queued, never is;
    /// one that is "ahead" (a heartbeat of another stream) is `NotYet` and does not count.
    pub fn check(&mut self, node_seq: u64, node_digest: &[u8]) -> Verdict {
        if !self.compared {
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

    /// The last `seq` numbered on this stream.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The digest of what the controller wants on the node, as of [`Outgoing::seq`].
    pub fn digest(&self) -> [u8; 16] {
        self.digest
    }

    /// Changes queued and not yet taken out.
    pub fn pending(&self) -> usize {
        self.pending.len()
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
/// for. Any one of these confirms the node holds nothing to remove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    /// The node never held the object.
    pub never_held: bool,
    /// The object's own report says it is gone. It must be a report received in the current
    /// epoch (drop reports on a restore).
    pub reported_gone: bool,
    /// A comparison's inventory did not list it.
    pub absent_from_inventory: bool,
}

/// Whether a removal record may be deleted: the node's `cursor` has passed the record's revision
/// and the cursor is trusted (`cursor_trusted`: the node's current stream reached `Compared` in
/// the current epoch, so the cursor belongs to the current history), and the node holds nothing
/// to remove. Never from an untrusted cursor.
pub fn may_prune(
    record_revision: u64,
    cursor: u64,
    cursor_trusted: bool,
    settled: Settled,
) -> bool {
    cursor_trusted
        && cursor >= record_revision
        && (settled.never_held || settled.reported_gone || settled.absent_from_inventory)
}

#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;
