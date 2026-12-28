//! `:start` and `:stop` of an instance (#145). Both answer an operation.
//!
//! A stop writes the wish. A start does not: it is recorded as asked (`status.start_asked`), and the
//! scheduling program writes the wish as it grants it, or ends the operation with why not. So a start
//! that is refused changes nothing of the instance.
//!
//! One operation is open on an instance at a time. The same method again answers the open one; another
//! is refused, naming it. But a stop takes the place of a start, asked or granted, which it ends
//! cancelled in the same write: nobody is held by a start that does not come to an end.
//!
//! What an instance is wanted for already is done only once it is so. Until then the operation waits
//! for it, and where its node says that it failed, the operation says that.

use axum::extract::{Extension, Path, State};
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::operation::{Operation, OperationError, OperationVerb};
use torngat_store::{Condition, Operation as Write, StoreError, Transaction};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::constraints::held;
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::handlers::{
    WAITING, decode, end_open, instance_key, name, new_operation, now, op_key, project_scope,
    resource_path,
};
use crate::routes::Target;
use crate::tenancy::uid_now;
use crate::{ApiError, AppState};

pub(crate) const START: &str = ":start";
pub(crate) const STOP: &str = ":stop";

/// What a start's operation says until the platform answered it.
const ASKED: &str = "waiting for the platform to start it";

type Named = Path<(String, String, String)>;

pub(crate) async fn start_instance(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, _)): Named,
    Extension(Target(instance)): Extension<Target>,
) -> Result<Show<Operation>, ApiError> {
    let of = [&*org, &*project, &*instance];
    Ok(Show(change(&st, &by, of, PowerState::Running).await?))
}

pub(crate) async fn stop_instance(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, _)): Named,
    Extension(Target(instance)): Extension<Target>,
) -> Result<Show<Operation>, ApiError> {
    let of = [&*org, &*project, &*instance];
    Ok(Show(change(&st, &by, of, PowerState::Stopped).await?))
}

/// What a request finds open on an instance.
enum Open {
    Nothing,
    /// What the request asks for: its operation is the answer.
    Same(Box<Operation>),
    /// A start: a stop takes its place. So does one that has something to stop take that of an operation
    /// whose record is lost.
    Replaced(Uuid),
}

async fn open(st: &AppState, inst: &Instance, to: PowerState) -> Result<Open, ApiError> {
    let scope = &inst.metadata.scope;
    let Some(id) = inst.status.pending_operation else {
        return Ok(Open::Nothing);
    };
    // One that does not decode is as good as lost.
    let read = st.seam.get(&op_key(scope, id)?).await?;
    let op = read.and_then(|v| serde_json::from_slice::<Operation>(&v.value).ok());
    let verb = op.as_ref().and_then(|op| op.verb);
    match (to, verb, op) {
        (PowerState::Running, Some(OperationVerb::Start), Some(op))
        | (PowerState::Stopped, Some(OperationVerb::Stop), Some(op)) => Ok(Open::Same(op.into())),
        (PowerState::Stopped, Some(OperationVerb::Start), _) => Ok(Open::Replaced(id)),
        (PowerState::Stopped, _, None)
            if inst.status.start_asked || inst.spec.power_state != to =>
        {
            Ok(Open::Replaced(id))
        }
        _ => Err(ApiError::Aborted(format!(
            "{}/operations/{id} is not done: wait for it, then send this again",
            scope.segments().join("/")
        ))),
    }
}

/// Whether `inst` is `to` already, by what its node says of it, as a completion judges it (`is_due` of
/// `crates/controller/src/ops.rs`).
fn is(inst: &Instance, to: PowerState) -> bool {
    let (on_a_node, phase) = (inst.status.node.is_some(), inst.status.phase);
    match to {
        PowerState::Running => on_a_node && phase == InstancePhase::Running,
        PowerState::Stopped => {
            !on_a_node || (phase == InstancePhase::Stopped && torngat_seam::is_said_of_now(inst))
        }
    }
}

/// Asks that the instance `of` (its organization, its project, its name) is `to`: the operation.
async fn change(
    st: &AppState,
    by: &Authorized,
    of: [&str; 3],
    to: PowerState,
) -> Result<Operation, ApiError> {
    let (scope, n) = (project_scope(of[0], of[1])?, name("instance", of[2])?);
    let by = by.changing()?;
    let key = instance_key(&scope, &n)?;
    let target = resource_path(&scope, "instances", &n);
    let verb = match to {
        PowerState::Running => OperationVerb::Start,
        PowerState::Stopped => OperationVerb::Stop,
    };
    let mut asked = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let read = st.seam.get(&key).await?;
        let read = read.ok_or_else(|| ApiError::NotFound(target.clone()))?;
        let as_read = Condition::Revision {
            key: key.clone(),
            revision: read.revision,
        };
        let old: Instance = decode(st, read)?;
        // Made again under its name since the first read: not the one asked for.
        if *asked.get_or_insert(old.metadata.uid) != old.metadata.uid {
            return Err(ApiError::NotFound(target));
        }
        if old.metadata.delete_time.is_some() {
            return Err(ApiError::FailedPrecondition("being deleted".into()));
        }
        let replaced = match open(st, &old, to).await? {
            Open::Same(op) => return Ok(*op),
            Open::Replaced(id) => Some(id),
            Open::Nothing => None,
        };
        let (now, id) = (now(), Uuid::now_v7());
        let uid = uid_now(st, &scope).await?;
        let mut op = new_operation(&scope, uid, id, verb, &target, now);
        let (mut conditions, mut writes) = (vec![as_read], Vec::new());
        let error = torngat_seam::failure(&old)
            .filter(|_| !is(&old, to) && torngat_seam::is_said_of_now(&old));
        let wanted = replaced.is_none() && old.spec.power_state == to;
        if wanted && (error.is_some() || is(&old, to)) {
            // Nothing is written of the instance. One that failed is tried again by its node all the same.
            op = op.ended(error, now);
        } else {
            let mut new = old.clone();
            new.metadata.etag = None;
            new.metadata.update_time = Some(now);
            new.status.pending_operation = Some(id);
            new.status.start_asked = to == PowerState::Running && !wanted;
            if to == PowerState::Running {
                op.message = Some(ASKED.to_owned());
            }
            if new.status.start_asked {
                // Held to the limits as the instance that it is once it is granted.
                let mut started = old.clone();
                started.spec.power_state = to;
                conditions.extend(held(st, &scope, Some(&old), &started).await?);
            } else if to == PowerState::Stopped {
                op.message = old.status.node.is_some().then(|| WAITING.to_owned());
                if old.spec.power_state != to {
                    new.spec.power_state = to;
                    new.metadata.generation += 1;
                }
            }
            if let Some(replaced) = replaced {
                let error = OperationError {
                    code: "CANCELLED".into(),
                    reason: None,
                    message: "the instance was stopped".into(),
                };
                let of = (replaced, OperationVerb::Start);
                let ended = end_open(st, &scope, uid, of, (Some(error), &target), now).await?;
                if let Some((condition, write)) = ended {
                    conditions.push(condition);
                    writes.push(write);
                }
            }
            writes.push(Write::Put {
                key: key.clone(),
                value: serde_json::to_vec(&new)?,
            });
        }
        writes.push(Write::Put {
            key: op_key(&scope, id)?,
            value: serde_json::to_vec(&op)?,
        });
        match by.transact(Transaction::new(conditions, writes)).await {
            Ok(_) => return Ok(op),
            // The instance, its operation or the limits changed meanwhile: read again.
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::Aborted(
        "the instance kept changing: send it again".into(),
    ))
}
