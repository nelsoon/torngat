//! Completes long-running operations from observed state.
//!
//! An instance carries `status.pending_operation` until it first reaches its desired power state
//! (or fails). Its completion writes the operation record (creating it if the API server has not
//! written it yet) and clears the link in one write (#157, owner's decision Q297 a+), so a crash
//! or store error at any point leaves both or neither, and the next pass does what is left. An
//! instance being deleted carries its delete's operation there instead, which [`crate::deletes`]
//! finishes.
//!
//! The scheduler's pass completes the operations its view holds as due, several in flight through
//! a window of their own beside its placements (#157 PR B2, owner's decision Q357 b): they place
//! nothing, so the hold after a new lead does not hold them, and an unknown answer leaves the view
//! settled (each is conditioned on its instance as read, and done again at most once more).

use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::operation::{Operation, OperationError};
use torngat_store::{
    Condition, Key, Kv, Operation as Write, Precondition, StoreError, Transaction,
};

use crate::scheduler::ScheduleError;
use crate::{Sched, keys};

/// Most completions in flight on a pass (#157 PR B2): a window of their own, never the
/// placements' (whose gate means "every placement call ended"). The lab run of #157 picks it.
pub(crate) const COMPLETE_WINDOW: usize = torngat_seam::bounds::COMPLETE_WINDOW;

/// Most completions a pass starts, so that a backlog never holds its placements: the next pass,
/// at once, takes the rest.
pub(crate) const COMPLETE_CAP: usize = 4 * COMPLETE_WINDOW;

/// What the pending operation's outcome is, if it is finished.
fn outcome(i: &Instance) -> Option<Option<OperationError>> {
    let s = &i.status;
    match (i.spec.power_state, s.phase, &s.node) {
        (_, InstancePhase::Failed, _) => Some(Some(OperationError {
            code: "INTERNAL".into(),
            message: s
                .message
                .clone()
                .unwrap_or_else(|| "instance failed".into()),
        })),
        (PowerState::Running, InstancePhase::Running, Some(_))
        | (PowerState::Stopped, InstancePhase::Stopped, _)
        | (PowerState::Stopped, _, None) => Some(None),
        _ => None,
    }
}

/// Whether `i`'s pending operation is due: it has one, it is not being deleted (its operation is
/// the delete's, finished by [`crate::deletes`]), and it is finished.
pub(crate) fn is_due(i: &Instance) -> bool {
    i.metadata.delete_time.is_none() && i.status.pending_operation.is_some() && outcome(i).is_some()
}

/// The resource path that an instance's operations name.
pub(crate) fn target(inst: &Instance) -> String {
    format!(
        "{}/instances/{}",
        inst.metadata.scope.segments().join("/"),
        inst.metadata.name
    )
}

/// Tries of [`finish`] and [`complete`] while other writers keep changing the operation; the next
/// pass tries again.
const TRIES: usize = 8;

/// Writes the operation as done (creating it if missing). Idempotent. Whether it is done now:
/// `false` if other writers kept it from being written (the next pass tries again).
pub(crate) async fn finish(kv: &impl Kv, op: Operation) -> Result<bool, ScheduleError> {
    let key = keys::operation(op.id)?;
    for _ in 0..TRIES {
        let cur = kv.get(&key).await?;
        let pre = match &cur {
            Some(v) => {
                let existing: Operation = serde_json::from_slice(&v.value)?;
                if existing.done {
                    return Ok(true);
                }
                Precondition::Revision(v.revision)
            }
            None => Precondition::Absent,
        };
        match kv.put(key.clone(), serde_json::to_vec(&op)?, pre).await {
            Ok(_) => return Ok(true),
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

/// Whether the operation `id` is recorded as done.
pub(crate) async fn is_done(kv: &impl Kv, id: uuid::Uuid) -> Result<bool, ScheduleError> {
    Ok(match kv.get(&keys::operation(id)?).await? {
        Some(v) => serde_json::from_slice::<Operation>(&v.value)?.done,
        None => false,
    })
}

/// The instances among `rows` (as read) whose operation is due, at their revision. Tests only:
/// what the scheduler's view must hold as due.
#[cfg(test)]
pub(crate) fn scan_due(
    rows: Vec<(Key, torngat_store::Versioned)>,
) -> Vec<(Key, u64, Arc<Instance>)> {
    rows.into_iter()
        .filter_map(|(key, v)| {
            let inst = serde_json::from_slice::<Instance>(&v.value).ok()?;
            is_due(&inst).then(|| (key, v.revision, Arc::new(inst)))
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
    match Completions::start(s, scan_due(rows)).end().await {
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
                let done = complete_due(&seam, (key, rev), &inst).await;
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

/// Completes the due operation of `inst`, read at `rev` under `key` ([`complete`]). Whether it
/// was written.
async fn complete_due(
    kv: &impl Kv,
    at: (Key, u64),
    inst: &Instance,
) -> Result<bool, ScheduleError> {
    let (Some(id), Some(error)) = (inst.status.pending_operation, outcome(inst)) else {
        return Ok(false);
    };
    let op = Operation {
        id,
        target: target(inst),
        done: true,
        error,
        message: None,
        project_uid: None,
    };
    let mut inst = inst.clone();
    inst.status.pending_operation = None;
    inst.metadata.etag = None;
    complete(kv, at, &inst, &op).await
}

/// Writes `op` done (creating it if the API server has not written it yet) and `inst`, its link
/// cleared, at `key`, in one transaction (#157, owner's decision Q297 a+): on the condition that
/// the instance is still at `rev` and the operation as read, so the operation is never left done
/// with the link kept, nor the link cleared with the operation not done. An operation already done
/// is not written again. Whether it was written: `false` if the instance changed (the next pass
/// sees it again) or other writers kept changing the operation.
async fn complete(
    kv: &impl Kv,
    (key, rev): (Key, u64),
    inst: &Instance,
    op: &Operation,
) -> Result<bool, ScheduleError> {
    let op_key = keys::operation(op.id)?;
    let (inst, op) = (serde_json::to_vec(inst)?, serde_json::to_vec(op)?);
    for _ in 0..TRIES {
        let (read, done) = match kv.get(&op_key).await? {
            Some(v) => (
                Condition::Revision {
                    key: op_key.clone(),
                    revision: v.revision,
                },
                serde_json::from_slice::<Operation>(&v.value)?.done,
            ),
            None => (
                Condition::Absent {
                    key: op_key.clone(),
                },
                false,
            ),
        };
        let mut writes = vec![Write::Put {
            key: key.clone(),
            value: inst.clone(),
        }];
        if !done {
            writes.push(Write::Put {
                key: op_key.clone(),
                value: op.clone(),
            });
        }
        let at = Condition::Revision {
            key: key.clone(),
            revision: rev,
        };
        match kv.transact(Transaction::new(vec![at, read], writes)).await {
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::Controller;
    use crate::node_index::tests::{ikey, instance, store};

    /// Instance `vm`, running on `n1` as its node reported, its create's operation `op` pending.
    fn running(op: uuid::Uuid) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(&instance("vm", Some("n1"), &[])).unwrap();
        v["status"]["pending_operation"] = json!(op);
        serde_json::to_vec(&v).unwrap()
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
            let okey = keys::operation(id).unwrap();
            if stored != "absent" {
                let op = Operation {
                    id,
                    target: "orgs/o/projects/p/instances/vm".into(),
                    done: stored == "done",
                    error: None,
                    message: None,
                    project_uid: None,
                };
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
        let mut inst: Instance = serde_json::from_slice(&running(id)).unwrap();
        let op = Operation {
            id,
            target: target(&inst),
            done: true,
            error: None,
            message: None,
            project_uid: None,
        };
        inst.status.pending_operation = None;
        // Written since the reading at `rev`.
        store
            .put(ikey("vm"), running(id), Precondition::None)
            .await
            .unwrap();
        assert!(
            !complete(&ctl.sched().seam, (ikey("vm"), rev), &inst, &op)
                .await
                .unwrap()
        );
        let okey = keys::operation(id).unwrap();
        assert!(store.get(&okey).await.unwrap().is_none());
        let now = store.get(&ikey("vm")).await.unwrap().unwrap();
        let now: Instance = serde_json::from_slice(&now.value).unwrap();
        assert_eq!(now.status.pending_operation, Some(id));
        store.shutdown().await.unwrap();
    }
}
