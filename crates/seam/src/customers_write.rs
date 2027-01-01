//! The rule on what the customers' API ([`Caller::Tenant`], #571) writes of an instance, a volume, an
//! image or a network, checked by the controller program beside the caller's lists.
//!
//! - The write says the exact state of the key it changes: its revision, or that nothing is there. A
//!   write is compared with what is stored at that revision. When the key is at another one, the
//!   answer is that the condition failed and nothing is sent: a revision is the number of a log
//!   entry and can be guessed, and what someone else then writes there was not compared.
//! - What it puts decodes as its key's kind and says its key's scope and name.
//! - A record written again keeps its uid, its cell and the time it was made; its generation is one
//!   more with a change of the spec and with an instance's mark as being deleted, else the same; a
//!   mark stays.
//! - Its status is the one stored, or its kind's default in a new record, but for what [`Status::take`]
//!   lets through.
//! - An instance that is there is never wanted running by this caller ([`Status::may_want`]): it asks a
//!   start, and the scheduling program grants it. Its size changes only while it is at rest.
//! - A record goes only while nothing of it can be on a node ([`Status::stays`]): the others are the
//!   controller's to remove, once their node let go of them.
//! - A new record says a uid that this program gave ([`crate::issued`]), once. That is checked whatever
//!   is stored, which may go before the write arrives.

use torngat_api::compute::{Instance, InstanceSpec, InstanceStatus, PowerState};
use torngat_api::image::{ImagePhase, ImageSpec, ImageStatus};
use torngat_api::meta::Cell;
use torngat_api::network::{NetworkSpec, NetworkStatus};
use torngat_api::operation::{Operation as OperationRecord, OperationVerb};
use torngat_api::storage::{VolumeOwner, VolumePhase, VolumeSpec, VolumeStatus};
use torngat_api::{Object, ObjectMeta, Scope};
use torngat_store::{
    Condition, FailedCondition, Key, Operation, Precondition, Store, StoreError, Transaction,
    Versioned,
};
use uuid::Uuid;

use crate::issued::Spent;
use crate::ledger::Adds;
use crate::record::{self, Scoped};
use crate::{Caller, Here, List, Seam, node_record};

/// The keyspaces of the four kinds.
const RECORDS: List = List {
    allowed: &["compute", "images", "network", "storage"],
    but: &[],
};

/// A put (or a delete, without a value) of a key.
pub(crate) struct Written<'a> {
    pub(crate) key: &'a Key,
    pub(crate) value: Option<&'a [u8]>,
    pub(crate) on: Option<On>,
}

/// The state of its key that a write is on.
pub(crate) enum On {
    Absent,
    /// This revision, by the transaction's condition of this position, or by the precondition of a
    /// write by itself.
    Revision(u64, Option<usize>),
}

impl<'a> Written<'a> {
    pub(crate) fn alone(key: &'a Key, value: Option<&'a [u8]>, on: &Precondition) -> Vec<Self> {
        let on = match on {
            Precondition::None => None,
            Precondition::Absent => Some(On::Absent),
            Precondition::Revision(r) => Some(On::Revision(*r, None)),
        };
        vec![Self { key, value, on }]
    }

    pub(crate) fn all_of(txn: &'a Transaction) -> Vec<Self> {
        let on = |key: &Key| {
            let mut conditions = txn.conditions.iter().enumerate();
            conditions.find_map(|(position, c)| match c {
                Condition::Absent { key: of } if of == key => Some(On::Absent),
                Condition::Revision { key: of, revision } if of == key => {
                    Some(On::Revision(*revision, Some(position)))
                }
                _ => None,
            })
        };
        let written = |o: &'a Operation| {
            let (key, value) = match o {
                Operation::Put { key, value } => (key, Some(value.as_slice())),
                Operation::Delete { key } => (key, None),
            };
            let on = on(key);
            Self { key, value, on }
        };
        txn.operations.iter().map(written).collect()
    }
}

/// The other writes of a transaction that decide what a status may become.
#[derive(Default)]
struct Beside<'a> {
    /// The instances whose records it removes.
    removed: Vec<ObjectMeta>,
    /// The operations it records, each at the key it is put at.
    operations: Vec<(&'a Key, OperationRecord)>,
}

/// What else a write does.
struct With<'a> {
    /// It makes the record.
    makes: bool,
    /// It sets the record's `delete_time`.
    marks: bool,
    /// The record is marked already.
    marked: bool,
    beside: &'a Beside<'a>,
    /// Of the record.
    scope: &'a Scope,
    key: &'a Key,
}

impl With<'_> {
    /// Whether the operation `id`, on this very object, is recorded in the same transaction.
    fn records(&self, id: Uuid) -> bool {
        self.recorded(id).is_some()
    }

    /// The operation `id`, on this very object, that the same transaction records.
    fn recorded(&self, id: Uuid) -> Option<&OperationRecord> {
        let at = crate::operation_key(self.scope, id).ok();
        // The path of an instance, a volume or an image is its key without the keyspace.
        let path = self.key.as_str().split_once('/').map(|(_, path)| path);
        let mut operations = self.beside.operations.iter();
        let found = operations
            .find(|(key, o)| Some(*key) == at.as_ref() && Some(o.target.as_str()) == path);
        found.map(|(_, o)| o)
    }
}

/// The status of one of the four kinds: the platform's to write, but for what [`Status::take`] lets
/// through.
trait Status: Clone + Default + PartialEq {
    type Spec: PartialEq;

    /// What the write that marks a record as being deleted adds to its generation. `None`: the
    /// customers' API never marks one of this kind.
    const MARK: Option<u64>;

    /// Whether the record is the controller's to remove: something of it is, or may be, on a node.
    fn stays(&self) -> bool;

    /// Whether the customers' API may change the spec of the stored `was` to `now`.
    fn may_want(_was: &Object<Self::Spec, Self>, _now: &Self::Spec) -> bool {
        true
    }

    /// Takes over from `new` what the customers' API may write; the specs are the record's as stored
    /// and as written, the same of one that is made.
    fn take(&mut self, new: &Self, specs: (&Self::Spec, &Self::Spec), with: &With<'_>);
}

impl Status for InstanceStatus {
    type Spec = InstanceSpec;
    // Its node reports it stopped at that generation.
    const MARK: Option<u64> = Some(1);

    fn stays(&self) -> bool {
        self.node.is_some()
    }

    fn may_want(was: &Instance, now: &InstanceSpec) -> bool {
        let wish =
            was.spec.power_state == now.power_state || now.power_state == PowerState::Stopped;
        wish && was.may_resize(now).is_ok()
    }

    /// The operation of its create, then that of its delete. Between them, where none is open: that of a
    /// start, which is asked of an instance that is wanted stopped, and of one that is wanted running
    /// already only waits for that; and that of a stop. A stop that changes the wish, or takes back a
    /// start that was asked, also takes the place of any that is open. That the same write ends that one
    /// is not checked.
    fn take(&mut self, new: &Self, specs: (&InstanceSpec, &InstanceSpec), with: &With<'_>) {
        let Some(op) = new.pending_operation.and_then(|id| with.recorded(id)) else {
            return;
        };
        let stopped = |spec: &InstanceSpec| spec.power_state == PowerState::Stopped;
        let (was, now) = (stopped(specs.0), stopped(specs.1));
        let free = self.pending_operation.is_none();
        if with.makes || with.marks {
            self.pending_operation = new.pending_operation;
            return;
        }
        let asks = match op.verb {
            _ if with.marked => return,
            Some(OperationVerb::Start) if free && was == now => was,
            Some(OperationVerb::Stop) if now && (!was || self.start_asked || free) => false,
            _ => return,
        };
        self.start_asked = asks;
        self.pending_operation = new.pending_operation;
    }
}

impl Status for VolumeStatus {
    type Spec = VolumeSpec;
    const MARK: Option<u64> = Some(0);

    fn stays(&self) -> bool {
        self.pool.is_some()
    }

    /// The phase of a mark; the operation of its delete, with the mark or later where a marked one has
    /// none; and whose a boot volume is, beside the removal of its instance
    /// ([`crate::remove_instance`]).
    fn take(&mut self, new: &Self, _: (&VolumeSpec, &VolumeSpec), with: &With<'_>) {
        if with.marks && new.phase == VolumePhase::Deleting {
            self.phase = new.phase;
        }
        let its_own = new.pending_operation.is_some_and(|id| with.records(id));
        if (with.marks || with.marked) && self.pending_operation.is_none() && its_own {
            self.pending_operation = new.pending_operation;
        }
        let owner = self.owner.and_then(|o| o.instance());
        let mut removed = with.beside.removed.iter();
        let goes = removed.any(|i| owner == Some(i.uid) && i.scope == *with.scope);
        let with_it = owner.map(|instance| VolumeOwner::Instance {
            instance,
            delete_with_it: true,
        });
        if goes && (new.owner.is_none() || new.owner == with_it) {
            self.owner = new.owner;
        }
    }
}

impl Status for ImageStatus {
    type Spec = ImageSpec;
    const MARK: Option<u64> = Some(0);

    fn stays(&self) -> bool {
        self.node.is_some()
    }

    /// The phase of a mark; the operation of its create, then that of its delete, also later where a marked
    /// one has none; and the end of an upload, of an image that waits for one: a downloaded one
    /// was checked against its checksum at the size its node read. Another request may have written the
    /// end meanwhile: its size is then what is stored.
    fn take(&mut self, new: &Self, (spec, _): (&ImageSpec, &ImageSpec), with: &With<'_>) {
        let its_own = new.pending_operation.is_some_and(|id| with.records(id));
        let lacks = with.marked && self.pending_operation.is_none();
        if (with.makes || with.marks || lacks) && its_own {
            self.pending_operation = new.pending_operation;
        }
        if with.marks {
            if new.phase == ImagePhase::Deleting {
                self.phase = new.phase;
            }
            return;
        }
        if with.makes || !new.uploaded || new.message.is_some() {
            return;
        }
        let waits =
            self.phase == ImagePhase::Pending && self.node.is_none() && spec.source.url.is_none();
        if self.uploaded {
            self.message = None;
        } else if waits && new.download_bytes.is_some() {
            self.download_bytes = new.download_bytes;
            (self.uploaded, self.message) = (true, None);
        }
    }
}

impl Status for NetworkStatus {
    type Spec = NetworkSpec;
    const MARK: Option<u64> = None;

    fn stays(&self) -> bool {
        !self.allocations.is_empty()
    }

    fn take(&mut self, _: &Self, _: (&NetworkSpec, &NetworkSpec), _: &With<'_>) {}
}

/// What `writes` add to what their organization holds, for its quota. Each names the exact state of its
/// key, or is taken to add all that it puts.
pub(crate) async fn adds(
    store: &Store,
    writes: &[Written<'_>],
) -> Result<Option<Adds>, StoreError> {
    let mut puts = Vec::new();
    for w in writes {
        let Some(value) = w.value.filter(|_| Adds::may_come_of(w.key)) else {
            continue;
        };
        let stored = match w.on {
            Some(On::Revision(revision, position)) => {
                Some(held(store, w.key, revision, position).await?.value)
            }
            Some(On::Absent) | None => None,
        };
        puts.push((w.key, value, stored));
    }
    Adds::of(puts)
}

/// Whether `new` keeps what the customers' API may not change of the metadata of `old`, its uid and the
/// time it was made aside.
fn keeps_metadata<So: Status>(old: &Object<So::Spec, So>, new: &Object<So::Spec, So>) -> bool {
    let (was, now) = (&old.metadata, &new.metadata);
    let mark = match was.delete_time {
        None if now.delete_time.is_some() => So::MARK,
        _ => (was.delete_time == now.delete_time).then_some(0),
    };
    let raise = mark.map(|by| by.max(u64::from(old.spec != new.spec)));
    let generation = raise.and_then(|by| was.generation.checked_add(by));
    was.cell == now.cell && generation == Some(now.generation)
}

/// What `key` holds at `revision`. At another one, the store's answer to a write on the condition at
/// `position` (`None`: to one with a precondition). This replica's copy says it without the leader, as
/// one revision has one value.
pub(crate) async fn held(
    store: &Store,
    key: &Key,
    revision: u64,
    position: Option<usize>,
) -> Result<Versioned, StoreError> {
    let at = |v: &Versioned| v.revision == revision;
    let ours = crate::from_its_copy(store, key).await?.into_stale_value();
    if let Some(v) = ours.filter(at) {
        return Ok(v);
    }
    let now = store.get(key).await?;
    let current = now.as_ref().map(|v| v.revision);
    now.filter(at).ok_or_else(|| match position {
        None => StoreError::PreconditionFailed { current },
        Some(position) => StoreError::ConditionFailed {
            failed: vec![FailedCondition { position, current }],
        },
    })
}

impl Seam {
    /// Checks `writes`, whose keys are on the caller's lists, against the caller's rule: this one for the
    /// customers' API, [`node_record`]'s for the serving program. The uids of the records they make are
    /// spent from here on: the write's answer goes to [`crate::issued::Issued::settle`].
    pub(crate) async fn may_write_records(
        &self,
        h: &Here,
        writes: Vec<Written<'_>>,
    ) -> Result<Spent, StoreError> {
        if self.caller == Caller::Serving {
            node_record::check(&h.store, &writes).await?;
        }
        let is_record = |w: &Written<'_>| RECORDS.holds_key(w.key.as_str());
        if self.caller != Caller::Tenant || !writes.iter().any(is_record) {
            return Ok(Spent::default());
        }
        let (mut records, others): (Vec<_>, Vec<_>) = writes.into_iter().partition(is_record);
        // The removals first: what else may be written depends on them.
        records.sort_by_key(|w| w.value.is_some());
        let operation = |w: &Written<'_>| serde_json::from_slice(w.value?).ok();
        let operations = others.iter().filter_map(|w| Some((w.key, operation(w)?)));
        let mut beside = Beside {
            removed: Vec::new(),
            operations: operations.collect(),
        };
        let (mut uids, mut first) = (Vec::new(), None);
        for w in &records {
            let Some(of) = w.checked(&h.store, &beside).await? else {
                continue;
            };
            if w.value.is_some() {
                uids.push(of.uid);
                first.get_or_insert(w);
            } else if w.keyspace() == "compute" {
                beside.removed.push(of);
            }
        }
        let spent = h.issued.spend(&h.store, &uids);
        if let (Err(StoreError::UidNotIssued), Some(w)) = (&spent, first) {
            w.log_refusal("uid");
        }
        spent
    }
}

impl Written<'_> {
    fn keyspace(&self) -> &str {
        self.key.as_str().split('/').next().unwrap_or_default()
    }

    /// One line for a write that is refused: its key (the first it makes, of several) and the part of
    /// the rule it broke, never what it puts.
    fn log_refusal(&self, why: &str) {
        let key = self.key.as_str();
        tracing::warn!(key, why, "a write of the customers' API was refused");
    }

    fn refused(&self, why: &str) -> StoreError {
        self.log_refusal(why);
        let key = self.key.as_str();
        StoreError::Refused(format!("the customers' API may not write {key} so: {why}"))
    }

    /// Checks this write. The metadata of the record it makes or removes, if it does.
    async fn checked(
        &self,
        store: &Store,
        beside: &Beside<'_>,
    ) -> Result<Option<ObjectMeta>, StoreError> {
        match self.keyspace() {
            "compute" => self.checked_as::<InstanceStatus>(store, beside).await,
            "storage" => self.checked_as::<VolumeStatus>(store, beside).await,
            "images" => self.checked_as::<ImageStatus>(store, beside).await,
            "network" => self.checked_as::<NetworkStatus>(store, beside).await,
            _ => Err(self.refused("record")),
        }
    }

    /// [`Written::checked`] of one kind.
    async fn checked_as<So: Status>(
        &self,
        store: &Store,
        beside: &Beside<'_>,
    ) -> Result<Option<ObjectMeta>, StoreError>
    where
        Object<So::Spec, So>: Scoped,
    {
        let Some(on) = &self.on else {
            return Err(self.refused("condition"));
        };
        let read = |value| record::read::<Object<So::Spec, So>>(self.key, value);
        let new = match self.value.map(read) {
            None => None,
            Some(Ok(new)) if !new.corrected => Some(new.record),
            Some(_) => return Err(self.refused("record")),
        };
        let old = match on {
            On::Absent => None,
            On::Revision(revision, position) => {
                let held = held(store, self.key, *revision, *position).await?;
                let old = read(&held.value).map_err(|_| self.refused("stored"))?;
                Some(old.record)
            }
        };
        let Some(new) = new else {
            return match old {
                Some(old) if old.status.stays() => Err(self.refused("removal")),
                old => Ok(old.map(|o| o.metadata)),
            };
        };
        let now = &new.metadata;
        let mut with = With {
            makes: old.is_none(),
            marks: false,
            marked: false,
            beside,
            scope: &now.scope,
            key: self.key,
        };
        let (mut status, mut spec) = (So::default(), &new.spec);
        if let Some(old) = &old {
            let was = &old.metadata;
            if (was.uid, was.create_time) != (now.uid, now.create_time) {
                return Err(self.refused("uid"));
            }
            if !keeps_metadata(old, &new) {
                return Err(self.refused("metadata"));
            }
            if !So::may_want(old, &new.spec) {
                return Err(self.refused("spec"));
            }
            with.marks = was.delete_time != now.delete_time;
            with.marked = was.delete_time.is_some();
            (status, spec) = (old.status.clone(), &old.spec);
        } else {
            let other = |cell: &Cell| *cell != Cell::default_cell();
            // Any other generation could be one that no mark can raise.
            if now.delete_time.is_some()
                || now.generation != 1
                || now.cell.as_ref().is_some_and(other)
            {
                return Err(self.refused("metadata"));
            }
        }
        status.take(&new.status, (spec, &new.spec), &with);
        if status != new.status {
            return Err(self.refused("status"));
        }
        Ok(with.makes.then_some(new.metadata))
    }
}
