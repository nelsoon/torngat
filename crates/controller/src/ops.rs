//! Completes long-running operations from observed state.
//!
//! An instance carries `status.pending_operation` until it first reaches its desired power state
//! (or fails). Each pass completes the operation record (creating it if the API server has not
//! written it yet), then clears the link. Both steps are idempotent, so a crash or store error at
//! any point is repaired by the next pass. An instance being deleted carries its delete's operation
//! there instead, which [`crate::deletes`] finishes.

use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::operation::{Operation, OperationError};
use torngat_store::{Precondition, StoreError};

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

/// Writes the operation as done (creating it if missing). Idempotent. Whether it is done now:
/// `false` if other writers kept it from being written (the next pass tries again).
pub(crate) async fn finish(ctl: &Controller, op: Operation) -> Result<bool, ScheduleError> {
    let key = keys::operation(op.id)?;
    for _ in 0..8 {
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
        // Clear the link only after the operation is durably done.
        if !finish(ctl, op).await? {
            continue;
        }
        inst.status.pending_operation = None;
        inst.metadata.etag = None;
        match ctl
            .store
            .put(
                key,
                serde_json::to_vec(&inst)?,
                Precondition::Revision(v.revision),
            )
            .await
        {
            Ok(_) => n += 1,
            Err(StoreError::PreconditionFailed { .. }) => {} // next pass
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}
