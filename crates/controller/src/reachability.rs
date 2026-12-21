//! A node's reachability (`status.reachability`, #167 PR 7, owner's decision Q267 a): whether the
//! leader hears it, written only when it changes.
//!
//! Only a heartbeat heard in this lead counts: one this controller heard in an earlier lead may be
//! hours old.
//!
//! - `offline` once the leader has heard no heartbeat of the node for
//!   [`REACHABILITY_OFFLINE_AFTER`], and has itself led, its liveness source listening without a
//!   break, for at least as long (`listening_since`, #144 S2-4c, owner's decision Q311 a): a new
//!   leader starts with an empty liveness table and must not call the whole fleet offline, nor
//!   may a source that just opened. Written with
//!   `last_seen`, the last heartbeat heard in this lead (absent when it heard none).
//! - `online` at the node's next `Register`, in that same write ([`online`]), or at the pass after
//!   its next heartbeat heard in this lead.
//!
//! So two writes per outage per node, and none while nothing changes. Only an `active` node is
//! looked at: one that has not registered yet (`joining`, `provisioning`: its heartbeats are
//! refused) or that is being deleted (`decommissioned`) is left alone.
//!
//! **No decision reads it.** The scheduler and image imports keep the liveness table
//! ([`crate::LIVENESS_TIMEOUT`]); the API shows it, and the roles view turns an offline node's
//! roles `unknown` for display (`torngat_api::node::roles_view`). A source check pins its readers
//! (`reachability_decides_nothing`).

use std::time::{Duration, Instant};

use time::OffsetDateTime;
use torngat_api::node::{Node, NodePhase, Reachability, ReachabilityState};
use torngat_store::{Precondition, StoreError};

use crate::scheduler::{ScheduleError, list_all};
use crate::{REACHABILITY_OFFLINE_AFTER, Sched, keys, listening_since};

/// How often the leader's pass runs: a node heard again is `online` within this, a silent one
/// `offline` within this after [`REACHABILITY_OFFLINE_AFTER`].
pub const EVERY: Duration = Duration::from_secs(5);

/// The reachability `Register` writes: the stored one while it is `online`, else `online` from
/// `now` (the node is heard: it registers).
pub(crate) fn online(stored: Option<&Reachability>, now: OffsetDateTime) -> Reachability {
    match stored {
        Some(r) if r.state == ReachabilityState::Online => r.clone(),
        _ => Reachability {
            state: ReachabilityState::Online,
            since: now,
            last_seen: None,
        },
    }
}

/// What the pass writes for a node whose stored reachability is `stored` and that this controller
/// last heard at `heard`, at `now` (this process's clock and the wall clock), this controller
/// leading and listening since `since`; `None`: nothing changes. Only a heartbeat heard since
/// then counts, for either state: one of an earlier lead may be hours old.
fn change(
    stored: Option<&Reachability>,
    heard: Option<Instant>,
    since: Instant,
    now: (Instant, OffsetDateTime),
) -> Option<Reachability> {
    let heard = heard.filter(|t| *t >= since);
    let state = stored.map(|r| r.state);
    let ago = heard.map(|t| now.0.saturating_duration_since(t));
    if ago.is_some_and(|a| a < REACHABILITY_OFFLINE_AFTER) {
        // Heard: `online` again, once it was recorded otherwise. A node that has none yet gets
        // it from its `Register`.
        return (state.is_some() && state != Some(ReachabilityState::Online))
            .then(|| online(None, now.1));
    }
    let led = now.0.saturating_duration_since(since);
    (led >= REACHABILITY_OFFLINE_AFTER && state != Some(ReachabilityState::Offline)).then(|| {
        Reachability {
            state: ReachabilityState::Offline,
            since: now.1,
            last_seen: heard
                .and_then(|t| time::Duration::try_from(now.0.saturating_duration_since(t)).ok())
                .and_then(|a| now.1.checked_sub(a)),
        }
    })
}

/// One pass on the leader: writes the reachability of each `active` node whose state changed
/// (see the module), this controller leading and its liveness source listening since `since`
/// (`listening_since`, the later of the two). Returns how many it wrote. A record changed
/// meanwhile (its write's condition fails) is left to the next pass.
///
/// The source may break or open again while the pass awaits the store (#144 S2-8a round 1): the
/// pass counts from the later of `since` and the source's opening when it starts (none: it does
/// not run), then reads each node's time first and the source's opening after it, and ends unless
/// that opening is still at or before what it counts from. Openings only grow, so the time was
/// read from the table the pass counts from, not from an empty one after a break.
pub async fn reachability_once(
    s: &Sched,
    since: Instant,
    now: (Instant, OffsetDateTime),
) -> Result<usize, ScheduleError> {
    let Some(since) = listening_since(Some(since), s.live.since()) else {
        return Ok(0);
    };
    let mut written = 0;
    for (key, v) in list_all(&s.seam, &keys::nodes()?).await? {
        let Ok(mut node) = serde_json::from_slice::<Node>(&v.value) else {
            tracing::debug!(key = key.as_str(), "node record does not decode");
            continue;
        };
        if node.status.phase != NodePhase::Active {
            continue;
        }
        let heard = s.live.last_heard(node.metadata.uid);
        if !s.live.since().is_some_and(|opened| opened <= since) {
            tracing::debug!("the liveness source broke or opened again: the pass ends");
            return Ok(written);
        }
        let stored = node.status.reachability.as_ref();
        let Some(to) = change(stored, heard, since, now) else {
            continue;
        };
        let state = to.state.name();
        node.status.reachability = Some(to);
        node.metadata.update_time = Some(now.1);
        let value = serde_json::to_vec(&node)?;
        match s
            .seam
            .put(key, value, Precondition::Revision(v.revision))
            .await
        {
            Ok(_) => {
                tracing::info!(node = %node.metadata.name, state, "node reachability changed");
                written += 1;
            }
            Err(StoreError::PreconditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
