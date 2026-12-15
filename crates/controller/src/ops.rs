//! Completes long-running operations from observed state.
//!
//! An instance carries `status.pending_operation` until it first reaches its desired power state
//! (or fails). Each pass completes the operation record (creating it if the API server has not
//! written it yet) and clears the link in one write (#157, owner's decision Q297 a+), so a crash
//! or store error at any point leaves both or neither, and the next pass does what is left. An
//! instance being deleted carries its delete's operation there instead, which [`crate::deletes`]
//! finishes.

use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::operation::{Operation, OperationError};
use torngat_store::{Condition, Key, Operation as Write, Precondition, StoreError, Transaction};

use crate::scheduler::{ScheduleError, list_all};
use crate::{Controller, keys};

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
pub(crate) async fn finish(ctl: &Controller, op: Operation) -> Result<bool, ScheduleError> {
    let key = keys::operation(op.id)?;
    for _ in 0..TRIES {
        let cur = ctl.store.get(&key).await?;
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
        match ctl
            .store
            .put(key.clone(), serde_json::to_vec(&op)?, pre)
            .await
        {
            Ok(_) => return Ok(true),
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

/// Whether the operation `id` is recorded as done.
pub(crate) async fn is_done(ctl: &Controller, id: uuid::Uuid) -> Result<bool, ScheduleError> {
    Ok(match ctl.store.get(&keys::operation(id)?).await? {
        Some(v) => serde_json::from_slice::<Operation>(&v.value)?.done,
        None => false,
    })
}

/// One pass. Returns the number of operations completed.
pub async fn complete_operations_once(ctl: &Controller) -> Result<usize, ScheduleError> {
    let mut n = 0;
    for (key, v) in list_all(&ctl.store, &keys::all_instances()?).await? {
        let Ok(mut inst) = serde_json::from_slice::<Instance>(&v.value) else {
            continue;
        };
        // Its operation is the delete's, finished by `crate::deletes`.
        if inst.metadata.delete_time.is_some() {
            continue;
        }
        let Some(op_id) = inst.status.pending_operation else {
            continue;
        };
        let Some(error) = outcome(&inst) else {
            continue;
        };
        let op = Operation {
            id: op_id,
            target: target(&inst),
            done: true,
            error,
            message: None,
        };
        inst.status.pending_operation = None;
        inst.metadata.etag = None;
        if complete(ctl, (key, v.revision), &inst, &op).await? {
            n += 1;
        }
    }
    Ok(n)
}

/// Writes `op` done (creating it if the API server has not written it yet) and `inst`, its link
/// cleared, at `key`, in one transaction (#157, owner's decision Q297 a+): on the condition that
/// the instance is still at `rev` and the operation as read, so the operation is never left done
/// with the link kept, nor the link cleared with the operation not done. An operation already done
/// is not written again. Whether it was written: `false` if the instance changed (the next pass
/// sees it again) or other writers kept changing the operation.
async fn complete(
    ctl: &Controller,
    (key, rev): (Key, u64),
    inst: &Instance,
    op: &Operation,
) -> Result<bool, ScheduleError> {
    let op_key = keys::operation(op.id)?;
    let (inst, op) = (serde_json::to_vec(inst)?, serde_json::to_vec(op)?);
    for _ in 0..TRIES {
        let (read, done) = match ctl.store.get(&op_key).await? {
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
        match ctl
            .store
            .transact(Transaction::new(vec![at, read], writes))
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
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
            assert_eq!(complete_operations_once(&ctl).await.unwrap(), 1, "{stored}");
            assert_eq!(store.op_counts().1 - writes, 1, "{stored}");
            let op = store.get(&okey).await.unwrap().unwrap();
            assert!(serde_json::from_slice::<Operation>(&op.value).unwrap().done);
            let inst = store.get(&ikey("vm")).await.unwrap().unwrap();
            let inst: Instance = serde_json::from_slice(&inst.value).unwrap();
            assert_eq!(inst.status.pending_operation, None, "{stored}");
            let writes = store.op_counts().1;
            assert_eq!(complete_operations_once(&ctl).await.unwrap(), 0);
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
        };
        inst.status.pending_operation = None;
        // Written since the reading at `rev`.
        store
            .put(ikey("vm"), running(id), Precondition::None)
            .await
            .unwrap();
        assert!(!complete(&ctl, (ikey("vm"), rev), &inst, &op).await.unwrap());
        let okey = keys::operation(id).unwrap();
        assert!(store.get(&okey).await.unwrap().is_none());
        let now = store.get(&ikey("vm")).await.unwrap().unwrap();
        let now: Instance = serde_json::from_slice(&now.value).unwrap();
        assert_eq!(now.status.pending_operation, Some(id));
        store.shutdown().await.unwrap();
    }
}
