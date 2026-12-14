//! A node's reachability (`status.reachability`, #167 PR 7, owner's decision Q267 a): whether the
//! leader hears it, written only when it changes.
//!
//! - `offline` once the leader has heard no heartbeat of the node for
//!   [`REACHABILITY_OFFLINE_AFTER`], and has itself led for at least as long: a new leader starts
//!   with an empty liveness table and must not call the whole fleet offline. Written with
//!   `last_seen`, the leader's last heartbeat of the node (absent when it never heard it).
//! - `online` at the node's next `Register`, in that same write ([`online`]), or at the pass after
//!   its next heartbeat.
//!
//! So two writes per outage per node, and none while nothing changes. A node that has not
//! registered yet (`joining`, `provisioning`: its heartbeats are refused) is left alone.
//!
//! **No decision reads it.** The scheduler and image imports keep the liveness table
//! ([`crate::LIVENESS_TIMEOUT`]); the API shows it, and the roles view turns an offline node's
//! roles `unknown` for display (`torngat_api::node::roles_view`). A source check pins its readers
//! (`reachability_decides_nothing`).

use std::time::{Duration, Instant};

use time::OffsetDateTime;
use torngat_api::node::{Node, Reachability, ReachabilityState};
use torngat_store::{Precondition, StoreError};

use crate::scheduler::{ScheduleError, list_all};
use crate::{Controller, REACHABILITY_OFFLINE_AFTER, identity, keys};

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

/// What the pass writes for a node whose stored reachability is `stored` and that this leader
/// last heard at `heard`, at `now` (this process's clock and the wall clock), this controller
/// leading since `led_since`; `None`: nothing changes.
fn change(
    stored: Option<&Reachability>,
    heard: Option<Instant>,
    led_since: Instant,
    now: (Instant, OffsetDateTime),
) -> Option<Reachability> {
    let state = stored.map(|r| r.state);
    let ago = heard.map(|t| now.0.saturating_duration_since(t));
    if ago.is_some_and(|a| a < REACHABILITY_OFFLINE_AFTER) {
        // Heard: `online` again, once it was recorded otherwise. A node that has none yet gets
        // it from its `Register`.
        return (state.is_some() && state != Some(ReachabilityState::Online))
            .then(|| online(None, now.1));
    }
    let led = now.0.saturating_duration_since(led_since);
    (led >= REACHABILITY_OFFLINE_AFTER && state != Some(ReachabilityState::Offline)).then(|| {
        Reachability {
            state: ReachabilityState::Offline,
            since: now.1,
            last_seen: ago
                .and_then(|a| time::Duration::try_from(a).ok())
                .and_then(|a| now.1.checked_sub(a)),
        }
    })
}

/// One pass on the leader: writes the reachability of each registered node whose state changed
/// (see the module). Returns how many it wrote. A record changed meanwhile (its write's condition
/// fails) is left to the next pass.
pub async fn reachability_once(
    ctl: &Controller,
    led_since: Instant,
    now: (Instant, OffsetDateTime),
) -> Result<usize, ScheduleError> {
    let mut written = 0;
    for (key, v) in list_all(&ctl.store, &keys::nodes()?).await? {
        let Ok(mut node) = serde_json::from_slice::<Node>(&v.value) else {
            continue;
        };
        if !identity::registered(node.status.phase) {
            continue;
        }
        let heard = ctl.live.last_heard(&node.metadata.name);
        let stored = node.status.reachability.as_ref();
        let Some(to) = change(stored, heard, led_since, now) else {
            continue;
        };
        tracing::info!(node = %node.metadata.name, state = to.state.name(),
            "node reachability changed");
        node.status.reachability = Some(to);
        node.metadata.update_time = Some(now.1);
        let value = serde_json::to_vec(&node)?;
        match ctl
            .store
            .put(key, value, Precondition::Revision(v.revision))
            .await
        {
            Ok(_) => written += 1,
            Err(StoreError::PreconditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
