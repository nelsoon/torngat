//! Completes long-running operations from observed state.
//!
//! An instance carries `status.pending_operation`, of its create, a start or a stop, until it reaches
//! its desired power state (or fails). Its completion writes the operation record (creating it if it
//! is missing) and clears the link in one write (#157, owner's decision Q297 a+), so a crash or store
//! error at any point leaves both or neither, and the next pass does what is left. An instance being
//! deleted carries its delete's operation there instead, which [`crate::deletes`] finishes.
//!
//! The same write parks the instance if it is stopped ([`to_park`], #145): it stays on its node and
//! gives its memory back. One that stopped with no operation to complete is parked by a write of its
//! own, in the same window.
//!
//! The scheduler's pass completes the operations its view holds as due, several in flight through
//! a window of their own beside its placements (#157 PR B2, owner's decision Q357 b): they place
//! nothing, so the hold after a new lead does not hold them, and an unknown answer leaves the view
//! settled (each is conditioned on its instance as read, and done again at most once more).
//!
//! The scheduling round removes an operation [`KEPT`] after it ended, with the record of the request
//! id that made it ([`Removal`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use torngat_api::ObjectMeta;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::image::Image;
use torngat_api::operation::{Operation, OperationError, OperationVerb};
use torngat_api::storage::Volume;
use torngat_seam::allocations::as_read;
use torngat_store::{
    Condition, Key, Kv, LeadToken, MAX_LIST, MAX_OPERATIONS, Operation as Write, Precondition,
    StoreError, Transaction, Versioned,
};
use uuid::Uuid;

use crate::scheduler::ScheduleError;
use crate::{Sched, keys, led_since};

/// Most completions in flight on a pass (#157 PR B2): a window of their own, never the
/// placements' (whose gate means "every placement call ended"). The lab run of #157 picks it.
pub(crate) const COMPLETE_WINDOW: usize = torngat_seam::bounds::COMPLETE_WINDOW;

/// Most completions a pass starts, so that a backlog never holds its placements: the next pass,
/// at once, takes the rest.
pub(crate) const COMPLETE_CAP: usize = 4 * COMPLETE_WINDOW;

/// What a start ends with that a suspension keeps from running.
pub(crate) fn suspended() -> OperationError {
    OperationError {
        code: "FAILED_PRECONDITION".into(),
        reason: Some("SUSPENDED".into()),
        message: "the project or its organization is suspended".into(),
    }
}

/// The error the pending operation `op` of `i` ends with, once it is finished ([`is_due`]).
fn failure(i: &Instance, op: Option<&Operation>) -> Option<OperationError> {
    torngat_seam::failure(i).or_else(|| {
        // Finished without running: only a suspension does that to one that is wanted running.
        let kept = i.spec.power_state == PowerState::Running
            && i.status.phase != InstancePhase::Running
            && op.is_some_and(|op| op.verb == Some(OperationVerb::Start));
        kept.then(suspended)
    })
}

/// Whether `i`'s pending operation is due: it has one, it is not being deleted (its operation is
/// the delete's, finished by [`crate::deletes`]), and it is finished: the instance failed or is as
/// wanted. One that is `suspended` (#552) is as wanted once stopped, whatever its customer asked for:
/// a create under a suspension would otherwise wait without end for an instance nothing starts. A start says
/// then that it was suspended ([`failure`]).
///
/// Not while a start is asked: the scheduler answers it first. And what a node said of an earlier
/// generation says nothing of the stop or the start that came since: it may have been "failed" before,
/// or "stopped" of a stop before this one.
pub(crate) fn is_due(i: &Instance, suspended: bool) -> bool {
    let s = &i.status;
    let running = i.spec.power_state == PowerState::Running && !suspended;
    let seen = torngat_seam::is_said_of_now(i);
    let as_wanted = if running {
        s.phase == InstancePhase::Running && s.node.is_some()
    } else {
        let wanted = i.spec.power_state == PowerState::Stopped;
        s.node.is_none() || (s.phase == InstancePhase::Stopped && (seen || !wanted))
    };
    let failed = s.phase == InstancePhase::Failed && seen;
    is_pending(i) && !s.start_asked && (as_wanted || failed)
}

/// Whether `i` is to be parked: on a node that holds nothing of it in memory, which a start gets back
/// only if there is room. That its node said so of its present generation is the proof
/// ([`crate::removals::stopped`]), never the wish. Not while an operation is open: a start that was asked
/// keeps its place, and a completion parks it itself.
pub(crate) fn to_park(i: &Instance) -> bool {
    let s = &i.status;
    s.node.is_some() && !s.parked && s.pending_operation.is_none() && crate::removals::stopped(i)
}

/// Whether a pass has something to write of `i`: its operation is due, or it is to be parked.
pub(crate) fn is_to_write(i: &Instance, suspended: bool) -> bool {
    is_due(i, suspended) || to_park(i)
}

/// Whether `i` has a pending operation that is not its delete's.
pub(crate) fn is_pending(i: &Instance) -> bool {
    i.metadata.delete_time.is_none() && i.status.pending_operation.is_some()
}

/// An instance, a volume or an image, as its operations name it: its metadata, and its kind in its path.
#[derive(Clone, Copy)]
pub(crate) struct Of<'a>(&'a ObjectMeta, &'static str);

impl<'a> Of<'a> {
    pub(crate) fn instance(i: &'a Instance) -> Self {
        Self(&i.metadata, "instances")
    }

    pub(crate) fn image(i: &'a Image) -> Self {
        Self(&i.metadata, "images")
    }

    pub(crate) fn volume(v: &'a Volume) -> Self {
        Self(&v.metadata, "volumes")
    }

    fn target(self) -> String {
        let Self(of, kind) = self;
        format!("{}/{kind}/{}", of.scope.segments().join("/"), of.name)
    }
}

/// Tries of [`complete`] while other writers keep changing the operation; the next pass tries
/// again.
const TRIES: usize = 8;

/// The operation `id` of `of`, ended now with `error`: the `stored` one, its other fields kept.
/// One that is lost (not stored, or not to be read) is made again, of what `of` waits for now; its
/// project's uid is not known here, so its owner does not find it.
fn ended(
    stored: Option<Operation>,
    of: Of<'_>,
    id: Uuid,
    error: Option<OperationError>,
) -> Operation {
    let now = OffsetDateTime::now_utc();
    let lost = || {
        tracing::warn!(operation = %id, "an operation's record is lost: made again, without its project");
        let verb = match of.0.delete_time {
            Some(_) => OperationVerb::Delete,
            None => OperationVerb::Create,
        };
        Operation::of_unknown_project(&of.0.scope, id, verb, of.target(), now)
    };
    stored.unwrap_or_else(lost).ended(error, now)
}

/// What ends the operation `id` of `of`'s delete: its record done, on the condition that it is as
/// read; nothing if it is done already. One that does not decode is made again, as one that is
/// missing: it must not keep what is deleted from being removed.
pub(crate) async fn finish(
    kv: &impl Kv,
    of: Of<'_>,
    id: Uuid,
) -> Result<Option<(Condition, Write)>, ScheduleError> {
    let key = keys::operation(&of.0.scope, id)?;
    let read = kv.get(&key).await?;
    let stored = read.as_ref().and_then(decoded);
    if stored.as_ref().is_some_and(|op| op.done) {
        return Ok(None);
    }
    let value = serde_json::to_vec(&ended(stored, of, id, None))?;
    let as_read = as_read(&key, read.as_ref());
    Ok(Some((as_read, Write::Put { key, value })))
}

fn decoded(v: &Versioned) -> Option<Operation> {
    serde_json::from_slice(&v.value).ok()
}

/// The instances among `rows` (as read) whose operation is due under the suspensions `suspended`, at
/// their revision. Tests only: what the scheduler's view must hold as due.
#[cfg(test)]
pub(crate) fn scan_due(
    rows: Vec<(Key, torngat_store::Versioned)>,
    suspended: &torngat_seam::holds::Suspended,
) -> Vec<(Key, u64, Arc<Instance>)> {
    rows.into_iter()
        .filter_map(|(key, v)| {
            let inst = <Instance as torngat_seam::record::Record>::decode(&key, &v.value).ok()?;
            is_to_write(&inst, suspended.covers(&key)).then(|| (key, v.revision, Arc::new(inst)))
        })
        .collect()
}

/// One pass from a full read of the instances, outside the scheduler's loop: every due
/// operation, through the same window. Returns the number completed, or the first error once
/// every completion ended. Tests only: since #157 PR B2 the scheduler's loop completes them from
/// its view, and nothing else does.
#[cfg(test)]
pub(crate) async fn complete_operations_once(s: &Sched) -> Result<usize, ScheduleError> {
    let rows = crate::scheduler::list_all(&s.seam, &keys::all_instances()?).await?;
    match Completions::start(s, scan_due(rows, &Default::default()))
        .end()
        .await
    {
        (_, Some(e)) => Err(e),
        (n, None) => Ok(n),
    }
}

/// Completions in flight, at most [`COMPLETE_WINDOW`] at once; aborted if dropped (each is one
/// conditioned transaction: whole or none).
pub(crate) struct Completions(JoinSet<Result<bool, ScheduleError>>);

impl Completions {
    /// Starts the completion of each of `due` (instances as read, at their revision). Only a
    /// store error (an unknown answer comes as one too) closes the window: those not started yet
    /// are not (#157 PR B2, round 1), so a store that answers nothing ends the pass within about
    /// one wave, one timeout, and not one per wave; they are due again at the next pass. An error
    /// of one completion's own (a record that does not parse, a bad key) fails only that one and
    /// closes nothing (round 2), as it would fail the same way at every pass.
    pub(crate) fn start(s: &Sched, due: Vec<(Key, u64, Arc<Instance>)>) -> Self {
        let window = Arc::new(Semaphore::new(COMPLETE_WINDOW));
        let mut set = JoinSet::new();
        for (key, rev, inst) in due {
            let (seam, window) = (s.seam.clone(), window.clone());
            set.spawn(async move {
                // Closed: an earlier one failed.
                let Ok(_permit) = window.clone().acquire_owned().await else {
                    return Ok(false);
                };
                let done = complete(&seam, (key, rev), &inst).await;
                // A store error: an unknown answer arrives as one too (`store_outcome`).
                if let Err(ScheduleError::Store(_)) = done {
                    window.close();
                }
                done
            });
        }
        Self(set)
    }

    /// Once every completion ended: how many were written, and the first error.
    pub(crate) async fn end(mut self) -> (usize, Option<ScheduleError>) {
        let (mut done, mut failed) = (0, None);
        while let Some(joined) = self.0.join_next().await {
            match joined {
                Ok(Ok(written)) => done += usize::from(written),
                Ok(Err(e)) => {
                    failed.get_or_insert(e);
                }
                Err(e) => {
                    failed.get_or_insert(e.into());
                }
            }
        }
        (done, failed)
    }
}

/// Completes the due operation of `inst`, read at `rev` under `key`: writes it done (creating it
/// if it is missing) and `inst`, its link cleared, in one transaction (#157, owner's decision
/// Q297 a+), on the condition that the instance is still at `rev` and the operation as read: the
/// operation is never left done with the link kept, nor the link cleared with the operation not
/// done. An operation already done is not written again. The same write parks it, or all there is to
/// write is that ([`to_park`]). Whether it was written: `false` if the
/// instance changed (the next pass sees it again) or other writers kept changing the operation.
async fn complete(
    kv: &impl Kv,
    (key, rev): (Key, u64),
    inst: &Instance,
) -> Result<bool, ScheduleError> {
    let mut cleared = inst.clone();
    cleared.metadata.etag = None;
    let op = cleared.status.pending_operation.take();
    cleared.status.parked |= to_park(&cleared);
    let value = serde_json::to_vec(&cleared)?;
    if let Some(id) = op {
        let done = (key, rev, value);
        return complete_of(kv, done, Of::instance(inst), id, |op| failure(inst, op)).await;
    }
    match kv.put(key, value, Precondition::Revision(rev)).await {
        Ok(_) => Ok(true),
        Err(StoreError::PreconditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Ends the operation `id` of the instance or image `of`, with the `error` of it as it is stored, and
/// writes in its place at `key`, where it was read at `rev`, what clears its link: one write. Whether it
/// did.
pub(crate) async fn complete_of(
    kv: &impl Kv,
    (key, rev, cleared): (Key, u64, Vec<u8>),
    of: Of<'_>,
    id: Uuid,
    error: impl Fn(Option<&Operation>) -> Option<OperationError>,
) -> Result<bool, ScheduleError> {
    let op_key = keys::operation(&of.0.scope, id)?;
    for _ in 0..TRIES {
        let read = kv.get(&op_key).await?;
        // One that does not decode fails this completion alone and is left as it is; its instance
        // or image can still be deleted ([`finish`]).
        let stored: Option<Operation> = match &read {
            Some(v) => Some(serde_json::from_slice(&v.value)?),
            None => None,
        };
        let mut writes = vec![Write::Put {
            key: key.clone(),
            value: cleared.clone(),
        }];
        if !stored.as_ref().is_some_and(|op| op.done) {
            writes.push(Write::Put {
                key: op_key.clone(),
                value: {
                    let error = error(stored.as_ref());
                    serde_json::to_vec(&ended(stored, of, id, error))?
                },
            });
        }
        let at = Condition::Revision {
            key: key.clone(),
            revision: rev,
        };
        match kv
            .transact(Transaction::new(
                vec![at, as_read(&op_key, read.as_ref())],
                writes,
            ))
            .await
        {
            Ok(_) => return Ok(true),
            // The instance changed: the next pass.
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().any(|f| f.position == 0) =>
            {
                return Ok(false);
            }
            // Only the operation changed: read it again.
            Err(StoreError::ConditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

/// How long an operation is kept after it ended, at the least (owner's decision Q591 b).
const KEPT: time::Duration = time::Duration::days(30);

/// How long after a lead began the first operations are removed: a clock that is wrong when a machine
/// starts has been set by then.
const FIRST_AFTER: Duration = Duration::from_secs(3600);

/// How often one page of them is looked at ([`remove_old_once`]).
const REMOVE_EVERY: Duration = Duration::from_secs(60);

/// How many old ones end a page: a read each, and two writes in all. So a scheduling round is not held
/// up, and a clock that is wrongly ahead removes at most 960 in an hour.
const OLD_AT_ONCE: usize = 16;

/// How often the log names operations that cannot be read.
const WARN_EVERY: Duration = Duration::from_secs(3600);

/// The removal of old operations, from one scheduling round to the next.
#[derive(Debug, Default)]
pub(crate) struct Removal {
    /// The lead, and when its first round came here. A confirmation that failed in between changes
    /// nothing: it is the same lead after it, and that says nothing of this machine's clock.
    led: Option<(LeadToken, Instant)>,
    /// When a page was last looked at.
    last: Option<Instant>,
    /// Where the next page begins: after this key, or with the first one.
    after: Option<Key>,
    /// When the log last named operations that cannot be read.
    warned: Option<Instant>,
}

impl Removal {
    /// Looks at one page, if it is time, in a round of `lead` at `at`.
    pub(crate) async fn tick(&mut self, kv: &impl Kv, lead: LeadToken, at: Instant) {
        self.led = led_since(self.led, Ok(lead), at);
        let is_past = |since: Option<Instant>, time| {
            since.is_none_or(|t| at.saturating_duration_since(t) >= time)
        };
        if !is_past(self.led.map(|(_, t)| t), FIRST_AFTER) || !is_past(self.last, REMOVE_EVERY) {
            return;
        }
        self.last = Some(at);
        match remove_old_once(kv, &mut self.after, OffsetDateTime::now_utc()).await {
            Ok((removed, unknown)) => {
                if removed > 0 {
                    tracing::info!(removed, "operations removed, 30 days after they ended");
                }
                if let Some(first) = unknown.first()
                    && is_past(self.warned, WARN_EVERY)
                {
                    self.warned = Some(at);
                    tracing::warn!(
                        kept = unknown.len(),
                        first = last_segment(first),
                        "operations kept: when they ended, or the record of their request, cannot be read"
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "removal of old operations failed"),
        }
    }
}

/// One page of the operations of every project and of the platform, from `after`, which then says where
/// the next one goes on (none: at the beginning; after an error it is as it was): those that ended
/// [`KEPT`] before `now` are removed, each with the record of its request id, on the condition that both
/// are as read. A page ends after [`OLD_AT_ONCE`] of them. Returns how many were removed, and the keys
/// of those that cannot be read.
///
/// One that is not done stays, however old it is. So does one whose end cannot be told, or whose
/// request record cannot be read. The two go together, as the record alone would answer a create sent
/// again with an operation that is not there.
async fn remove_old_once(
    kv: &impl Kv,
    after: &mut Option<Key>,
    now: OffsetDateTime,
) -> Result<(usize, Vec<Key>), ScheduleError> {
    let rows = kv
        .list(&keys::all_operations()?, after.as_ref(), MAX_LIST)
        .await?;
    let mut next = match rows.last().filter(|_| rows.len() == MAX_LIST) {
        Some((last, _)) if is_recent(last, now) => Some(keys::after_operations_beside(last)?),
        last => last.map(|(key, _)| key.clone()),
    };
    let (mut old, mut unknown, mut over) = (Vec::new(), Vec::new(), 0);
    for (key, v) in &rows {
        let request = match age(v, now) {
            Age::Kept => continue,
            Age::Unknown => {
                unknown.push(key.clone());
                continue;
            }
            Age::Over(request) => request,
        };
        match records(kv, key, v.revision, request).await? {
            Some(records) => old.push(records),
            None => unknown.push(key.clone()),
        }
        over += 1;
        if over == OLD_AT_ONCE {
            next = Some(key.clone());
            break;
        }
    }
    let removed = remove(kv, &old).await?;
    *after = next;
    Ok((removed, unknown))
}

/// Whether the id in `key` was made less than [`KEPT`] ago, by the time in it. The ids of a project are
/// in their order, so what comes after it there was made later still, and a project that makes operations
/// all the time does not keep the others from their turn. Only the id is asked, as the order is its own:
/// where a record says another time than its id, or an id has none and comes later, that operation can
/// wait longer for its turn, and none is removed for it.
fn is_recent(key: &Key, now: OffsetDateTime) -> bool {
    let id = Uuid::parse_str(last_segment(key)).ok();
    let id = id.filter(|id| id.get_version_num() == 7);
    let made = id.and_then(|id| id.get_timestamp()).map(|t| t.to_unix().0);
    let oldest = u64::try_from((now - KEPT).unix_timestamp()).unwrap_or(0);
    made.is_some_and(|made| made > oldest)
}

/// What becomes of an operation, by its own record.
enum Age {
    Kept,
    /// Kept, as it cannot be told.
    Unknown,
    /// It ended [`KEPT`] ago or earlier: with its target and the id of the request that made it, if it
    /// says one.
    Over(Option<(String, Uuid)>),
}

fn age(v: &Versioned, now: OffsetDateTime) -> Age {
    let Some(op) = decoded(v) else {
        return Age::Unknown;
    };
    if !op.done {
        return Age::Kept;
    }
    let Some(ended) = op.end_time else {
        return Age::Unknown;
    };
    // The clock that it ended by may have been behind the one that it began by.
    if now - op.create_time.map_or(ended, |t| t.max(ended)) < KEPT {
        return Age::Kept;
    }
    Age::Over(op.request_id.map(|id| (op.target, id)))
}

/// The keys and revisions of what is removed with the operation read at `key` and `revision`: its record
/// and that of its `request`, if there is one. `None` if that one cannot be read.
async fn records(
    kv: &impl Kv,
    key: &Key,
    revision: u64,
    request: Option<(String, Uuid)>,
) -> Result<Option<Vec<(Key, u64)>>, ScheduleError> {
    let mut records = vec![(key.clone(), revision)];
    if let Some((target, request)) = request {
        let at = keys::request_of(key, &target, request)?;
        if let Some(record) = kv.get(&at).await? {
            match serde_json::from_slice(&record.value) {
                // The id may have been used again, in a later project of the name.
                Ok(Asked { v: 1, operation }) => {
                    if operation.to_string() == last_segment(key) {
                        records.push((at, record.revision));
                    }
                }
                _ => return Ok(None),
            }
        }
    }
    Ok(Some(records))
}

/// What the record of a create's request id says of its operation (`Record` in
/// `crates/apiserver/src/creates.rs`, of a `RequestRecord` or an `ImageRequest`).
#[derive(Deserialize)]
struct Asked {
    v: u32,
    operation: Uuid,
}

/// Removes the operations `old`, a page of them in one write, on the condition that their records are
/// as read: how many. A page with one that changed since stays, for its next turn.
async fn remove(kv: &impl Kv, old: &[Vec<(Key, u64)>]) -> Result<usize, StoreError> {
    let mut removed = 0;
    // An operation has two records at most.
    for page in old.chunks(MAX_OPERATIONS / 2) {
        let (conditions, writes) = page.iter().flatten().cloned().map(removal).unzip();
        match kv.transact(Transaction::new(conditions, writes)).await {
            Ok(_) => removed += page.len(),
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(removed)
}

/// The removal of the record at `key`, as read at `revision`.
fn removal((key, revision): (Key, u64)) -> (Condition, Write) {
    let as_read = Condition::Revision {
        key: key.clone(),
        revision,
    };
    (as_read, Write::Delete { key })
}

fn last_segment(key: &Key) -> &str {
    key.as_str().rsplit('/').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::sync::Arc;

    use serde_json::{Value, json};
    use torngat_store::Precondition;

    use super::*;
    use crate::Controller;
    use crate::node_index::tests::{ikey, instance, okey, projects, store};

    /// Instance `vm`, running on `n1` as its node reported, its create's operation `op` pending.
    fn running(op: uuid::Uuid) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(&instance("vm", Some("n1"), &[])).unwrap();
        v["status"]["pending_operation"] = json!(op);
        serde_json::to_vec(&v).unwrap()
    }

    /// The operation `id` as the API server records it, every field of a create's set.
    fn pending(id: Uuid) -> Operation {
        let target = "orgs/o/projects/p/instances/vm".into();
        let began = OffsetDateTime::UNIX_EPOCH;
        let (uid, verb) = (Uuid::now_v7(), OperationVerb::Create);
        let mut op = Operation::in_project(&projects()[0], uid, id, verb, target, began);
        op.request_id = Some(Uuid::now_v7());
        op
    }

    /// Stores `op` and the instance `vm`.
    async fn stored(store: &torngat_store::Store, op: &Operation, inst: &Value) {
        for (key, value) in [
            (okey(op.id), serde_json::to_vec(op).unwrap()),
            (ikey("vm"), serde_json::to_vec(inst).unwrap()),
        ] {
            store.put(key, value, Precondition::None).await.unwrap();
        }
    }

    /// Checks that `before` is stored ended since, with `error`, and that nothing else changed.
    async fn only_ended(store: &torngat_store::Store, before: Operation, error: Option<&str>) {
        let v = store.get(&okey(before.id)).await.unwrap().unwrap();
        let now: Operation = serde_json::from_slice(&v.value).unwrap();
        assert!(now.end_time > before.create_time, "{now:?}");
        assert_eq!(now.error.as_ref().map(|e| e.code.as_str()), error);
        let want = before.ended(now.error.clone(), now.end_time.unwrap());
        assert_eq!(now, want);
    }

    /// The completion of a create keeps what its record said (its name, project uid, request id
    /// and the time it began), whether the instance runs or failed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_keeps_its_fields_through_completion() {
        for (phase, error) in [("running", None), ("failed", Some("INTERNAL"))] {
            let (_dir, store) = store().await;
            let ctl = controller(&store);
            let op = pending(Uuid::now_v7());
            let mut inst: Value = serde_json::from_slice(&running(op.id)).unwrap();
            inst["status"]["phase"] = json!(phase);
            stored(&store, &op, &inst).await;
            assert_eq!(complete_operations_once(ctl.sched()).await.unwrap(), 1);
            only_ended(&store, op, error).await;
            store.shutdown().await.unwrap();
        }
    }

    /// A stop is done once the node says so of the generation that asked it, and what failed before says
    /// nothing of a start or a stop; nor is a start that is only asked ever done (#145).
    #[test]
    fn a_stop_and_a_start_are_done_by_what_is_said_of_them() {
        let due = |power: &str, phase: &str, said: u64, asked: bool, node: Option<&str>| {
            let mut v: Value = serde_json::from_slice(&instance("vm", node, &[])).unwrap();
            v["metadata"]["generation"] = json!(3);
            v["spec"]["power_state"] = json!(power);
            v["status"]["phase"] = json!(phase);
            v["status"]["observed_generation"] = json!(said);
            v["status"]["pending_operation"] = json!(Uuid::now_v7());
            v["status"]["start_asked"] = json!(asked);
            is_due(&serde_json::from_value(v).unwrap(), false)
        };
        let on = Some("n1");
        for (power, phase, said, want) in [
            ("stopped", "stopped", 3, true),
            ("stopped", "stopped", 2, false),
            ("stopped", "running", 3, false),
            ("stopped", "failed", 3, true),
            ("stopped", "failed", 2, false),
            ("running", "failed", 3, true),
            ("running", "failed", 2, false),
            ("running", "running", 3, true),
            ("running", "stopped", 3, false),
        ] {
            let what = format!("{power} {phase} {said}");
            assert_eq!(due(power, phase, said, false, on), want, "{what}");
            assert!(!due(power, phase, said, true, on), "{what}, asked");
        }
        // On no node there is nothing to wait for, but the answer to a start.
        assert!(due("stopped", "running", 2, false, None));
        assert!(!due("stopped", "pending", 3, true, None));
    }

    /// The end of a delete keeps what its record said, as a create's completion does; only what it
    /// waited for goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_keeps_its_fields_through_delete() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let mut op = pending(Uuid::now_v7());
        op.message = Some("waiting".into());
        let mut inst: Value = serde_json::from_slice(&running(op.id)).unwrap();
        inst["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
        stored(&store, &op, &inst).await;
        // Its node has no record: it is on no node, so its delete is confirmed.
        let removed = crate::deletes::finish_deletes_once(ctl.sched()).await;
        assert_eq!(removed.unwrap(), 1);
        only_ended(&store, op, None).await;
        store.shutdown().await.unwrap();
    }

    /// An instance that says another project than its key's: its operation ends in its key's project,
    /// and the other's of the same id is not written (#571).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_is_written_in_its_instance_s_key_s_project() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let op = pending(Uuid::now_v7());
        let said = serde_json::to_vec(&op).unwrap();
        // The instance says `projects()[0]`, as the operation there.
        let of = &projects()[1];
        let name = torngat_api::Name::new("vm").unwrap();
        for (key, value) in [
            (okey(op.id), said.clone()),
            (keys::instance(of, &name).unwrap(), running(op.id)),
        ] {
            store.put(key, value, Precondition::None).await.unwrap();
        }
        assert_eq!(complete_operations_once(ctl.sched()).await.unwrap(), 1);
        assert_eq!(store.get(&okey(op.id)).await.unwrap().unwrap().value, said);
        let key = keys::operation(of, op.id).unwrap();
        let there = store.get(&key).await.unwrap().unwrap();
        assert!(decoded(&there).unwrap().done);
        store.shutdown().await.unwrap();
    }

    fn controller(store: &torngat_store::Store) -> Controller {
        Controller::new(
            store.clone(),
            Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        )
    }

    /// #157 (owner's decision Q297 a+): the operation done and the instance's link cleared are one
    /// write, whether the API server's operation record is there, not there yet, or already done;
    /// a pass after it writes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_is_completed_in_one_write() {
        for stored in ["pending", "absent", "done"] {
            let (_dir, store) = store().await;
            let ctl = controller(&store);
            let id = uuid::Uuid::now_v7();
            let okey = okey(id);
            if stored != "absent" {
                let mut op = pending(id);
                if stored == "done" {
                    op = op.ended(None, OffsetDateTime::now_utc());
                }
                let value = serde_json::to_vec(&op).unwrap();
                store
                    .put(okey.clone(), value, Precondition::None)
                    .await
                    .unwrap();
            }
            store
                .put(ikey("vm"), running(id), Precondition::None)
                .await
                .unwrap();
            let writes = store.op_counts().1;
            assert_eq!(
                complete_operations_once(ctl.sched()).await.unwrap(),
                1,
                "{stored}"
            );
            assert_eq!(store.op_counts().1 - writes, 1, "{stored}");
            let op = store.get(&okey).await.unwrap().unwrap();
            assert!(serde_json::from_slice::<Operation>(&op.value).unwrap().done);
            let inst = store.get(&ikey("vm")).await.unwrap().unwrap();
            let inst: Instance = serde_json::from_slice(&inst.value).unwrap();
            assert_eq!(inst.status.pending_operation, None, "{stored}");
            let writes = store.op_counts().1;
            assert_eq!(complete_operations_once(ctl.sched()).await.unwrap(), 0);
            assert_eq!(store.op_counts().1, writes, "{stored}: nothing more");
            store.shutdown().await.unwrap();
        }
    }

    /// #157: the instance changed between the pass's reading and its write: neither the operation
    /// nor the link is written, and the next pass sees the instance as it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_changed_since_read_completes_nothing() {
        let (_dir, store) = store().await;
        let ctl = controller(&store);
        let id = uuid::Uuid::now_v7();
        let rev = store
            .put(ikey("vm"), running(id), Precondition::None)
            .await
            .unwrap();
        let inst: Instance = serde_json::from_slice(&running(id)).unwrap();
        // Written since the reading at `rev`.
        store
            .put(ikey("vm"), running(id), Precondition::None)
            .await
            .unwrap();
        assert!(
            !complete(&ctl.sched().seam, (ikey("vm"), rev), &inst)
                .await
                .unwrap()
        );
        assert!(store.get(&okey(id)).await.unwrap().is_none());
        let now = store.get(&ikey("vm")).await.unwrap().unwrap();
        let now: Instance = serde_json::from_slice(&now.value).unwrap();
        assert_eq!(now.status.pending_operation, Some(id));
        store.shutdown().await.unwrap();
    }

    /// The time of the passes below.
    const NOW: OffsetDateTime =
        OffsetDateTime::UNIX_EPOCH.saturating_add(time::Duration::days(20_000));

    fn days_ago(days: i64) -> OffsetDateTime {
        NOW - time::Duration::days(days)
    }

    async fn put(store: &torngat_store::Store, key: &Key, value: &Value) -> u64 {
        let value = value.to_string().into_bytes();
        let put = store.put(key.clone(), value, Precondition::None);
        put.await.unwrap()
    }

    /// The key and the record of the request id of `op`, a create of `projects()[0]`, that says the
    /// operation `made`.
    fn request(op: &Operation, made: Uuid) -> (Key, Value) {
        let id = op.request_id.unwrap().to_string();
        let segs = ["requests", "orgs", "acme", "projects", "web", &id];
        let record = json!({"v": 1, "target": op.target, "operation": made, "spec": {},
            "labels": {}, "project_uid": op.project_uid});
        (Key::new("ops", segs).unwrap(), record)
    }

    /// How many operations the page after `after` removes.
    async fn page(kv: &impl Kv, after: &mut Option<Key>, now: OffsetDateTime) -> usize {
        remove_old_once(kv, after, now).await.unwrap().0
    }

    /// An id made at `at`, the `n`th of its millisecond.
    fn id_of(at: OffsetDateTime, n: u16) -> Uuid {
        let ms = u64::try_from(at.unix_timestamp()).unwrap() * 1000;
        let mut random = [0; 10];
        random[..2].copy_from_slice(&n.to_be_bytes());
        uuid::Builder::from_unix_timestamp_millis(ms, &random).into_uuid()
    }

    /// Stores operations without a request id, each at its key.
    async fn put_all(store: &torngat_store::Store, ops: &[(Key, Operation)]) {
        for page in ops.chunks(MAX_OPERATIONS) {
            let write = |(key, op): &(Key, Operation)| {
                let mut op = op.clone();
                op.request_id = None;
                let value = serde_json::to_vec(&op).unwrap();
                Write::Put {
                    key: key.clone(),
                    value,
                }
            };
            let page = Transaction::new(vec![], page.iter().map(write).collect());
            store.transact(page).await.unwrap();
        }
    }

    /// The keys under `ops/`.
    async fn left(store: &torngat_store::Store) -> Vec<Key> {
        let all = torngat_store::Prefix::new("ops", []).unwrap();
        let rows = store.list(&all, None, MAX_LIST).await.unwrap();
        rows.into_iter().map(|(key, _)| key).collect()
    }

    /// An operation goes 30 days after it ended, not a second before, with the record of its request:
    /// one of a project that is there or gone and one of the platform. A record that says another
    /// operation, of a later project of the name, stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_and_its_request_record_go_together() {
        let (_dir, store) = store().await;
        let second = time::Duration::seconds(1);
        let mut kept = Vec::new();
        for (ended, says_it, goes) in [
            (days_ago(30), true, true),
            (days_ago(30) + second, true, false),
            (days_ago(400), false, true),
        ] {
            let op = pending(Uuid::now_v7()).ended(None, ended);
            let made = if says_it { op.id } else { Uuid::now_v7() };
            let (at, record) = request(&op, made);
            put(&store, &okey(op.id), &json!(op)).await;
            put(&store, &at, &record).await;
            if !goes {
                kept.push(okey(op.id));
            }
            if !goes || !says_it {
                kept.push(at);
            }
        }
        // An image's record is in a family of its own.
        let mut of_image = pending(Uuid::now_v7()).ended(None, days_ago(31));
        of_image.target = "orgs/acme/projects/web/images/a".into();
        put(&store, &okey(of_image.id), &json!(of_image)).await;
        let id = of_image.request_id.unwrap().to_string();
        let segs = ["imagerequests", "orgs", "acme", "projects", "web", &id];
        let record = json!({"v": 1, "target": of_image.target, "operation": of_image.id,
            "url_sha256": "00", "project_uid": of_image.project_uid});
        put(&store, &Key::new("ops", segs).unwrap(), &record).await;
        // Without a request id, or without its record.
        let id = Uuid::now_v7();
        let of_platform =
            Operation::of_platform(id, OperationVerb::Delete, "platform/images/a".into(), NOW);
        let mut of_platform = of_platform.ended(None, days_ago(31));
        of_platform.create_time = Some(days_ago(31));
        let at = keys::operation(&torngat_api::Scope::Platform, id).unwrap();
        put(&store, &at, &json!(of_platform)).await;
        let id = Uuid::now_v7();
        let unknown = Operation::of_unknown_project(
            &projects()[1],
            id,
            OperationVerb::Create,
            "t".into(),
            days_ago(31),
        );
        let at = keys::operation(&projects()[1], id).unwrap();
        put(&store, &at, &json!(unknown.ended(None, days_ago(31)))).await;
        let alone = pending(Uuid::now_v7()).ended(None, days_ago(31));
        put(&store, &okey(alone.id), &json!(alone)).await;

        let mut after = None;
        let seam = &controller(&store).sched().seam.clone();
        assert_eq!(page(seam, &mut after, NOW).await, 6);
        kept.sort();
        assert_eq!(left(&store).await, kept);
        assert_eq!((after, kept.len()), (None, 3));
        store.shutdown().await.unwrap();
    }

    /// However old it is, an operation stays that is not done, that does not say when it ended or that
    /// does not decode; and one whose request record is of another version or does not decode, with
    /// that record. One that a clock far behind ended counts from when it was made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_not_done_is_never_removed_by_age() {
        let (_dir, store) = store().await;
        let old = || pending(Uuid::now_v7()).ended(None, days_ago(400));
        put(&store, &okey(Uuid::now_v7()), &json!("nothing")).await;
        put(
            &store,
            &okey(Uuid::now_v7()),
            &json!(pending(Uuid::now_v7())),
        )
        .await;
        let mut op = old();
        op.end_time = None;
        put(&store, &okey(op.id), &json!(op)).await;
        let mut op = old();
        op.create_time = Some(days_ago(29));
        put(&store, &okey(op.id), &json!(op)).await;
        for change in ["v", "operation"] {
            let op = old();
            let (at, mut record) = request(&op, op.id);
            record[change] = json!(2);
            put(&store, &okey(op.id), &json!(op)).await;
            put(&store, &at, &record).await;
        }
        let all = left(&store).await;
        assert_eq!(all.len(), 8);
        let seam = &controller(&store).sched().seam.clone();
        let (removed, unknown) = remove_old_once(seam, &mut None, NOW).await.unwrap();
        // The one that is not done and the one made 29 days ago are as they should be.
        assert_eq!((removed, unknown.len()), (0, 4));
        assert_eq!(left(&store).await, all);
        store.shutdown().await.unwrap();
    }

    /// An operation or a record written since it was read is not removed, nor what goes with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_operation_is_removed_only_as_it_was_read() {
        let (_dir, store) = store().await;
        let seam = &controller(&store).sched().seam.clone();
        for written in ["the operation", "the record", "nothing"] {
            let op = pending(Uuid::now_v7()).ended(None, days_ago(31));
            let (key, value) = (okey(op.id), json!(op));
            let (at, record) = request(&op, op.id);
            put(&store, &key, &value).await;
            put(&store, &at, &record).await;
            let read = store.get(&key).await.unwrap().unwrap();
            let Age::Over(by) = age(&read, NOW) else {
                panic!("{written}: kept");
            };
            let records = records(seam, &key, read.revision, by).await;
            let records = records.unwrap().unwrap();
            match written {
                "the operation" => _ = put(&store, &key, &value).await,
                "the record" => _ = put(&store, &at, &record).await,
                _ => {}
            }
            let goes = written == "nothing";
            let removed = remove(seam, &[records]).await.unwrap();
            assert_eq!(removed, usize::from(goes), "{written}");
            for key in [&key, &at] {
                let there = store.get(key).await.unwrap().is_some();
                assert_eq!(there, !goes, "{written}: {key:?}");
            }
        }
        store.shutdown().await.unwrap();
    }

    /// A page ends after 16 old operations, one whose request record cannot be read among them, and the
    /// next one goes on after it, then from the beginning: so a clock that is wrongly a year ahead removes
    /// 16 at a time, with 17 reads and two writes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_age_pass_takes_at_most_its_round() {
        let (_dir, store) = store().await;
        let seam = &controller(&store).sched().seam.clone();
        let mut at = Vec::new();
        for n in 1..=OLD_AT_ONCE as u16 + 2 {
            let op = pending(id_of(NOW, n)).ended(None, NOW);
            let (key, mut record) = request(&op, op.id);
            record["v"] = json!(if n == 3 { 2 } else { 1 });
            put(&store, &okey(op.id), &json!(op)).await;
            put(&store, &key, &record).await;
            at.push(okey(op.id));
        }
        let ahead = NOW + time::Duration::days(365);
        let mut after = None;
        let before = store.op_counts();
        assert_eq!(page(seam, &mut after, ahead).await, OLD_AT_ONCE - 1);
        let now = store.op_counts();
        assert_eq!((now.0 - before.0, now.1 - before.1), (17, 2));
        assert_eq!(after.as_ref(), Some(&at[OLD_AT_ONCE - 1]));
        // One made meanwhile before the page is for the next turn.
        let op = pending(id_of(NOW, 0)).ended(None, NOW);
        put(&store, &okey(op.id), &json!(op)).await;
        for removed in [2, 1, 0] {
            assert_eq!(page(seam, &mut after, ahead).await, removed);
            assert_eq!(after, None);
        }
        assert_eq!(left(&store).await.len(), 2, "the one that cannot be read");
        store.shutdown().await.unwrap();
    }

    /// Of two writes, one whose operations changed since leaves them, and the other goes on. The page is
    /// done with then; after an error of the store it is looked at again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_page_is_done_with_unless_the_store_failed() {
        let (_dir, store) = store().await;
        let old = async |n| {
            let op = pending(id_of(days_ago(31), n)).ended(None, days_ago(31));
            let revision = put(&store, &okey(op.id), &json!(op)).await;
            vec![(okey(op.id), revision)]
        };
        let mut read = Vec::new();
        for n in 0..9 {
            read.push(old(n).await);
        }
        old(0).await;
        let seam = &controller(&store).sched().seam.clone();
        assert_eq!(remove(seam, &read).await.unwrap(), 1);
        assert_eq!(left(&store).await.len(), 8);

        for n in 0..=OLD_AT_ONCE as u16 {
            old(n).await;
        }
        let kv = crate::lose_answer::LoseAnswer {
            store: store.clone(),
            lose: Arc::new(true.into()),
            listed: Arc::default(),
        };
        let first = okey(id_of(days_ago(31), 0));
        let mut after = Some(first.clone());
        assert!(remove_old_once(&kv, &mut after, NOW).await.is_err());
        assert_eq!(after.as_ref(), Some(&first));
        // The first write landed.
        assert_eq!(page(&kv, &mut after, NOW).await, 8);
        assert_eq!(left(&store).await, [first]);
        store.shutdown().await.unwrap();
    }

    /// Where the last operation of a whole page was made less than 30 days ago, all after it in its project
    /// was too: the next page is of the next project. An id that says no time does not end a turn so,
    /// nor does an earlier one, whatever its record says; one behind the recent ones waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_project_keeps_no_other_from_its_turn() {
        let last = Uuid::from_u128(u128::MAX - 1);
        for (made, skips) in [
            (id_of(days_ago(29), 0), true),
            (id_of(NOW + time::Duration::days(1), 0), true),
            (id_of(days_ago(30), 0), false),
            (last, false),
        ] {
            let (_dir, store) = store().await;
            let seam = &controller(&store).sched().seam.clone();
            // `acme/db`, before `acme/web`.
            let busy = |id| keys::operation(&projects()[1], id).unwrap();
            let young = |n: u16| (busy(id_of(days_ago(40), n)), pending(Uuid::nil()));
            let mut ops: Vec<_> = (1..MAX_LIST as u16).map(young).collect();
            ops.push((busy(made), pending(made)));
            let old = pending(Uuid::max()).ended(None, days_ago(31));
            ops.extend([(busy(Uuid::max()), old.clone()), (okey(old.id), old)]);
            put_all(&store, &ops).await;
            let mut after = None;
            assert_eq!(page(seam, &mut after, NOW).await, 0);
            let next = if skips { Uuid::max() } else { made };
            assert_eq!(after, Some(busy(next)), "{made}");
            assert_eq!(page(seam, &mut after, NOW).await, 2 - usize::from(skips));
            assert_eq!(after, None);
            let there = store.get(&busy(Uuid::max())).await.unwrap().is_some();
            assert_eq!(there, skips, "{made}");
            store.shutdown().await.unwrap();
        }
    }

    /// A page that 16 old operations ended goes on after the last of them, though the last row that it read is
    /// a recent one. From the last project the operations of the platform have their turn.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_page_that_old_ones_ended_stays_in_its_project() {
        let (_dir, store) = store().await;
        let seam = &controller(&store).sched().seam.clone();
        let (all, begun) = ((OLD_AT_ONCE + MAX_LIST) as u16, days_ago(40));
        let row = |n: u16| {
            let id = id_of(if n < all - 20 { begun } else { days_ago(1) }, n);
            let op = pending(id);
            let is_old = usize::from(n) < OLD_AT_ONCE;
            (okey(id), if is_old { op.ended(None, begun) } else { op })
        };
        let mut ops: Vec<_> = (0..all).map(row).collect();
        let (last_old, last) = (ops[OLD_AT_ONCE - 1].0.clone(), ops[MAX_LIST - 1].0.clone());
        assert!(is_recent(&last, NOW));
        let id = id_of(begun, 0);
        let of_platform = keys::operation(&torngat_api::Scope::Platform, id).unwrap();
        ops.push((of_platform.clone(), pending(id).ended(None, begun)));
        put_all(&store, &ops).await;
        let mut after = None;
        for (removed, next) in [
            (OLD_AT_ONCE, Some(last_old)),
            (0, Some(okey(Uuid::max()))),
            (1, None),
        ] {
            assert_eq!(page(seam, &mut after, NOW).await, removed);
            assert_eq!(after, next);
        }
        assert!(store.get(&of_platform).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }

    /// The scheduling round looks at a page each minute, the first an hour after its lead began, so that
    /// a clock set wrong at the start is not gone by. A page goes on where the one before ended, here after
    /// 1,000 that stay. A confirmation that failed in between does not begin the hour again. A suspension of the
    /// project keeps none: it is about what the project has, not what was once done.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn old_operations_are_removed_each_minute_of_a_lead() {
        let (_dir, store) = store().await;
        crate::node_index::tests::suspension(&store, &projects()[0]).await;
        let ctl = controller(&store);
        let stays = |n| (okey(Uuid::from_u128(n)), pending(Uuid::from_u128(n)));
        let stay: Vec<_> = (1..=MAX_LIST as u128).map(stays).collect();
        put_all(&store, &stay).await;
        let old = pending(Uuid::now_v7()).ended(None, OffsetDateTime::UNIX_EPOCH);
        let start = Instant::now();
        let mut rounds = crate::sched::Rounds::default();
        for (seconds, there) in [
            (0, true),
            (3599, true),
            (3600, true),
            (3659, true),
            (3660, false),
            (3719, true),
            (3720, true),
            (3780, false),
        ] {
            if there {
                put(&store, &okey(old.id), &json!(old)).await;
            }
            rounds.led = None;
            let clock = move || start + Duration::from_secs(seconds);
            crate::sched::tick(ctl.sched(), &mut rounds, &clock).await;
            let is_there = store.get(&okey(old.id)).await.unwrap().is_some();
            assert_eq!(is_there, there, "{seconds} s");
        }
        store.shutdown().await.unwrap();
    }

    /// Another lead waits an hour again, also one of this controller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_lead_waits_before_it_removes() {
        let (_dir, store) = store().await;
        let start = Instant::now();
        let mut removal = Removal::default();
        for (term, seconds, goes) in [
            (1, 0, false),
            (1, 3600, true),
            (2, 3700, false),
            (2, 7299, false),
            (2, 7300, true),
        ] {
            let op = pending(Uuid::now_v7()).ended(None, OffsetDateTime::UNIX_EPOCH);
            put(&store, &okey(op.id), &json!(op)).await;
            let at = start + Duration::from_secs(seconds);
            let lead = LeadToken::from_parts(term, 1);
            removal.tick(&store, lead, at).await;
            assert_eq!(left(&store).await.is_empty(), goes, "{term}: {seconds} s");
        }
        store.shutdown().await.unwrap();
    }

    /// With the API server's own records: a create sent again is answered with its operation for 30
    /// days after its end. Later its request id is as new, so it makes the instance again, or finds the
    /// name taken. The operation of an instance that still waits, and its record, stay.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_create_sent_again_finds_its_operation_or_its_id_unused() {
        use torngat_apiserver::testing;
        let (dir, store) = store().await;
        testing::write_admin_key(&store).await;
        testing::write_project(&store, "acme", "web").await;
        let api = testing::both_sides(testing::state(&store, dir.path()));
        let call = async |method: &str, query: &str| {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(format!("/v1/orgs/acme/projects/web/instances{query}"))
                .extension(testing::admin())
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    r#"{"spec": {"vcpus": 1, "memory_mib": 64}}"#,
                ))
                .unwrap();
            let resp = tower::ServiceExt::oneshot(api.clone(), req).await.unwrap();
            let status = resp.status().as_u16();
            let body = http_body_util::BodyExt::collect(resp.into_body()).await;
            let v: Value = serde_json::from_slice(&body.unwrap().to_bytes()).unwrap();
            (status, v)
        };
        let seam = &controller(&store).sched().seam.clone();
        let in_days = |days| OffsetDateTime::now_utc() + time::Duration::days(days);
        let create = |name| format!("?instance_id={name}&request_id={}", Uuid::now_v7());
        let (vm, waits) = (create("vm"), create("waits"));
        let (status, made) = call("POST", &vm).await;
        assert_eq!(status, 200, "{made}");
        let (_, waiting) = call("POST", &waits).await;
        // On no node: it is gone at once, and both its operations are done.
        assert_eq!(call("DELETE", "/vm").await.0, 200);

        assert_eq!(page(seam, &mut None, in_days(29)).await, 0);
        assert_eq!(call("POST", &vm).await.1["id"], made["id"]);
        assert_eq!(page(seam, &mut None, in_days(31)).await, 2);
        assert_eq!(left(&store).await.len(), 2);
        assert_eq!(call("POST", &waits).await.1["id"], waiting["id"]);
        let (status, again) = call("POST", &vm).await;
        assert_eq!(status, 200, "{again}");
        assert_ne!(again["id"], made["id"]);
        let (status, v) = call("POST", &create("vm")).await;
        assert_eq!(status, 409, "{v}");
        store.shutdown().await.unwrap();
    }
}
