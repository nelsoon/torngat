//! The starts that customers ask (#145): `:start` writes `status.start_asked` and an operation, and a
//! pass of the scheduler answers it, before its placements and only when no hold holds them. A start
//! is granted, which writes the wish (`spec.power_state`), or refused, which ends its operation with
//! why and changes nothing else of the instance.
//!
//! An instance on a node is started there or not at all: its node is asked now, and the grant is
//! conditioned on the node's record as read, as a placement is. A parked one ([`crate::ops::to_park`])
//! has given its memory back: it is granted only if its node has that free now, and is counted there
//! again from then on, before the agent may start it. One that is not parked yet is counted already, at the
//! size that it has now, which must fit too. One on no node is wanted running from then on, and is placed
//! as any other that waits.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use tokio::task::JoinSet;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::node::{HealthState, Node, NodePhase, Role};
use torngat_api::operation::OperationError;
use torngat_seam::Fence;
use torngat_store::{Condition, Key, LeadToken, Operation, StoreError, Transaction};
use uuid::Uuid;

use super::view::Why;
use super::{Outcome, ScheduleError, node_memory_mib, outcome};
use crate::Sched;
use crate::node_refs::{self, Placed};
use crate::ops::{self, Of, complete_of};

/// A start that is asked, as the view holds it.
pub(super) struct Start {
    pub(super) key: Key,
    pub(super) revision: u64,
    pub(super) inst: Arc<Instance>,
    /// Whether its project or organization is frozen (#552).
    pub(super) frozen: bool,
    /// Its node's record and revision; none where it is on no node, or on one that is gone or was
    /// joined again since.
    pub(super) node: Option<(Node, u64)>,
}

/// The starts that a view holds, and the memory in use on each node, MiB, by its id.
#[derive(Default)]
pub(super) struct Starts {
    pub(super) asked: Vec<Start>,
    pub(super) used: HashMap<Uuid, u64>,
}

/// Why a start is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum No {
    Frozen,
    NodeUnavailable,
    Full,
}

impl No {
    /// Its tenant is told nothing of the node, nor how much it asked too much.
    fn error(self) -> OperationError {
        let (reason, message) = match self {
            No::Frozen => return ops::frozen(),
            No::NodeUnavailable => (
                "NODE_UNAVAILABLE",
                "the machine that holds this instance cannot start it now: start it again later",
            ),
            No::Full => (
                "UNAVAILABLE",
                "NO_CAPACITY",
                "there is no capacity now for this instance on the machine that holds it: \
                 start it again later",
            ),
        };
        OperationError {
            code: "UNAVAILABLE".into(),
            reason: Some(reason.into()),
            message: message.into(),
        }
    }
}

/// Whether the record of `node` says that it can run what is on it. One made ineligible can: that closes
/// it to new instances, not to its own.
fn runs(node: &Node) -> bool {
    let compute = node.health_of(Role::Compute);
    node.status.phase == NodePhase::Active
        && node.spec.roles.contains(&Role::Compute)
        && compute.is_some_and(|h| h.state == HealthState::Ready)
}

impl Start {
    /// Whether it is granted; `live` asks whether its node is heard now, and `used` is the memory in use
    /// on each.
    fn decide(
        &self,
        live: impl FnOnce(&Node) -> bool,
        used: &HashMap<Uuid, u64>,
    ) -> Result<(), No> {
        if self.frozen {
            return Err(No::Frozen);
        }
        match &self.node {
            Some((node, _)) if takes(node) && live(node) => {
                let used = used.get(&node.metadata.uid).copied().unwrap_or(0);
                let fits = used + self.gets_back() <= node_memory_mib(node);
                fits.then_some(()).ok_or(No::Full)
            }
            None if self.inst.status.node.is_none() => Ok(()),
            _ => Err(No::NodeUnavailable),
        }
    }

    /// The memory that it takes on its node once granted, beyond what is counted there, MiB: none where
    /// the start was asked before the instance was parked.
    fn gets_back(&self) -> u64 {
        if self.inst.status.parked {
            self.inst.spec.memory_mib
        } else {
            0
        }
    }

    /// Writes the answer, in the lead `lead` and behind `fence`. Whether it was written: not where the
    /// instance or its node changed, which the next pass sees.
    async fn answer(
        self,
        s: Sched,
        (lead, fence): (LeadToken, Fence),
        decided: Result<(), No>,
    ) -> Result<bool, ScheduleError> {
        let mut inst = Instance::clone(&self.inst);
        inst.metadata.etag = None;
        inst.status.start_asked = false;
        let at = (self.key, self.revision);
        if let Err(no) = decided {
            let Some(id) = inst.status.pending_operation.take() else {
                return Ok(false);
            };
            let error = no.error();
            inst.status.message = Some(error.message.clone());
            let refused = (at.0, at.1, serde_json::to_vec(&inst)?);
            let of = Of::instance(&self.inst);
            return complete_of(&s.seam, refused, of, id, |_| Some(error.clone())).await;
        }
        inst.status.parked = false;
        inst.spec.power_state = PowerState::Running;
        inst.metadata.generation += 1;
        inst.status.message = None;
        if let Some((node, revision)) = &self.node {
            // What its node said before is of the stop: not "stopped" while it starts.
            inst.status.phase = InstancePhase::Scheduled;
            let (name, value) = (&node.metadata.name, serde_json::to_vec(&inst)?);
            let placed =
                node_refs::place_in(&s.seam, &lead, fence, name, *revision, at, value).await?;
            return Ok(placed == Placed::Done);
        }
        inst.status.phase = InstancePhase::Pending;
        let (key, revision) = at;
        let as_read = Condition::Revision {
            key: key.clone(),
            revision,
        };
        let value = serde_json::to_vec(&inst)?;
        let write = Transaction::new(vec![as_read], vec![Operation::Put { key, value }]);
        match s.seam.transact_in(&lead, fence, write).await {
            Ok(_) => Ok(true),
            Err(StoreError::ConditionFailed { .. }) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// The answers of a pass in flight. Those of a pass dropped are left to end, as placements are
/// ([`super::Burst`]): a grant takes room that the view does not know of yet.
struct Answers<'a> {
    s: &'a Sched,
    number: u64,
    writes: JoinSet<Result<bool, ScheduleError>>,
}

impl Drop for Answers<'_> {
    fn drop(&mut self) {
        if !self.writes.is_empty() {
            self.s.views.unsettle(self.number, Why::Dropped);
        }
        self.writes.detach_all();
    }
}

/// Answers the starts that the view `number` of `lead` holds, at most `cap`. `from` is the start of the
/// hold, as in [`super::place`]: once the liveness source opened later, or cannot tell, nothing more is
/// decided. How many were answered. The memory that the grants take on each node is put in `granted`,
/// whatever became of them: the pass's placements leave it alone.
pub(super) async fn answer(
    s: &Sched,
    lead: Lead,
    number: u64,
    cap: usize,
    granted: &mut HashMap<Uuid, u64>,
) -> Result<usize, ScheduleError> {
    let fence = Fence {
        run: s.run,
        view: number,
    };
    let mut answers = Answers {
        s,
        number,
        writes: JoinSet::new(),
    };
    let Starts { asked, mut used } = s.views.starts(number, &lead, cap).unwrap_or_default();
    for start in asked {
        let decided = start.decide(|n| s.live.is_live(n.metadata.uid), &used);
        // After liveness was asked, so that no answer of a table opened since is used.
        if (lead.from).is_some_and(|f| s.live.since().is_none_or(|opened| opened > f)) {
            break;
        }
        if let Some((node, _)) = &start.node {
            let (uid, mem) = (node.metadata.uid, start.gets_back());
            match decided {
                // The room went to a start of this pass, which may not land: the next pass decides.
                Err(No::Full) if granted.contains_key(&uid) => continue,
                Ok(()) if mem > 0 => {
                    *used.entry(uid).or_default() += mem;
                    *granted.entry(uid).or_default() += mem;
                }
                _ => {}
            }
        }
        let permit = s.placing.permit().await;
        let s = s.clone();
        answers.writes.spawn(async move {
            let _permit = permit;
            start.answer(s, (lead.token, fence), decided).await
        });
    }
    let (mut answered, mut failed) = (0, None);
    while let Some(joined) = answers.writes.join_next().await {
        match joined.unwrap_or_else(|e| Err(e.into())) {
            Ok(written) => answered += usize::from(written),
            Err(e) => {
                if outcome(&e) == Outcome::Unknown {
                    s.views.unsettle(number, Why::Unknown);
                } else if matches!(e, ScheduleError::Store(StoreError::Refused(_))) {
                    s.views.unsettle(number, Why::Refused);
                }
                failed.get_or_insert(e);
            }
        }
    }
}
