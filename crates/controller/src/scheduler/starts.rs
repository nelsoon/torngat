//! The starts that customers ask (#145): `:start` writes `status.start_asked` and an operation, and a
//! pass of the scheduler answers it, before its placements and only when no hold holds them. A start
//! is granted, which writes the wish (`spec.power_state`), or refused, which ends its operation with
//! why and changes nothing else of the instance.
//!
//! An instance on a node is started there or not at all: its node is asked now, and the grant is
//! conditioned on the node's record as read, as a placement is. One on no node is wanted running from
//! then on, and is placed as any other that waits.

use std::sync::Arc;
use std::time::Instant;

use tokio::task::JoinSet;
use torngat_api::compute::{Instance, InstancePhase, PowerState};
use torngat_api::node::{HealthState, Node, NodePhase, Role};
use torngat_api::operation::OperationError;
use torngat_seam::Fence;
use torngat_store::{Condition, Key, LeadToken, Operation, StoreError, Transaction};

use super::view::Why;
use super::{Outcome, ScheduleError, WINDOW, outcome};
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

/// Why a start is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum No {
    Frozen,
    NodeUnavailable,
}

impl No {
    /// Its tenant is told nothing of the node.
    fn error(self) -> OperationError {
        let (reason, message) = match self {
            No::Frozen => return ops::frozen(),
            No::NodeUnavailable => (
                "NODE_UNAVAILABLE",
                "the machine that holds this instance cannot start it now: start it again later",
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
    /// Whether it is granted; `live` asks whether its node is heard now.
    fn decide(&self, live: impl FnOnce(&Node) -> bool) -> Result<(), No> {
        if self.frozen {
            return Err(No::Frozen);
        }
        match &self.node {
            Some((node, _)) if runs(node) && live(node) => Ok(()),
            None if self.inst.status.node.is_none() => Ok(()),
            _ => Err(No::NodeUnavailable),
        }
    }

    /// Writes the answer. Whether it was written: not where the instance or its node changed, which the
    /// next pass sees. A grant lands in the lead `lead` and behind `fence`, or never. A refusal is only
    /// on the condition that the instance and the operation are as read, as a completion is: it starts
    /// nothing, and the start can be asked again.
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

/// The lead of a pass.
#[derive(Clone, Copy)]
pub(super) struct Lead {
    pub(super) token: LeadToken,
    /// The start of its hold, if there is one: as in [`super::place`], once the liveness source opened
    /// later, or cannot tell, nothing more is decided.
    pub(super) from: Option<Instant>,
    /// Whether it is younger than the hold's limit: a node not heard in it yet may only be late.
    pub(super) young: bool,
}

/// The answers of a pass in flight. Those of a pass dropped are left to end, as placements are
/// ([`super::Burst`]).
struct Answers<'a> {
    s: &'a Sched,
    number: u64,
    writes: JoinSet<Result<bool, ScheduleError>>,
    answered: usize,
    /// The first error: nothing more is decided.
    failed: Option<ScheduleError>,
}

impl Drop for Answers<'_> {
    fn drop(&mut self) {
        if !self.writes.is_empty() {
            self.s.views.unsettle(self.number, Why::Dropped);
        }
        self.writes.detach_all();
    }
}

impl Answers<'_> {
    /// Takes the next one.
    async fn settle(&mut self) {
        let Some(joined) = self.writes.join_next().await else {
            return;
        };
        match joined.unwrap_or_else(|e| Err(e.into())) {
            Ok(written) => self.answered += usize::from(written),
            // Of its operation's record: it fails this one alone, at every pass.
            Err(ScheduleError::Json(e)) => {
                tracing::warn!(error = %e, "a start is not answered: its operation cannot be read");
            }
            Err(e) => {
                if outcome(&e) == Outcome::Unknown {
                    self.s.views.unsettle(self.number, Why::Unknown);
                } else if matches!(e, ScheduleError::Store(StoreError::Refused(_))) {
                    self.s.views.unsettle(self.number, Why::Refused);
                }
                self.failed.get_or_insert(e);
            }
        }
    }
}

/// Answers the starts that the view `number` of `lead` holds, at most `cap`: how many. After an error
/// nothing more is sent, so a store that answers nothing takes one timeout and not one per wave.
pub(super) async fn answer(
    s: &Sched,
    lead: Lead,
    number: u64,
    cap: usize,
) -> Result<usize, ScheduleError> {
    let fence = Fence {
        run: s.run,
        view: number,
    };
    let mut answers = Answers {
        s,
        number,
        writes: JoinSet::new(),
        answered: 0,
        failed: None,
    };
    for start in s.views.starts(number, &lead.token, cap).unwrap_or_default() {
        while answers.writes.len() >= WINDOW {
            answers.settle().await;
        }
        if answers.failed.is_some() {
            break;
        }
        let decided = start.decide(|n| s.live.is_live(n.metadata.uid));
        // After liveness was asked, so that no answer of a table opened since is used.
        if (lead.from).is_some_and(|f| s.live.since().is_none_or(|opened| opened > f)) {
            break;
        }
        // The hold waits only for the nodes that take new instances.
        let late = |(node, _): &(Node, u64)| {
            lead.young && s.live.last_heard(node.metadata.uid) < lead.from
        };
        if decided == Err(No::NodeUnavailable) && start.node.as_ref().is_some_and(late) {
            continue;
        }
        let permit = s.placing.permit().await;
        let s = s.clone();
        answers.writes.spawn(async move {
            let _permit = permit;
            start.answer(s, (lead.token, fence), decided).await
        });
    }
    while !answers.writes.is_empty() {
        answers.settle().await;
    }
    match answers.failed.take() {
        Some(e) => Err(e),
        None => Ok(answers.answered),
    }
}
