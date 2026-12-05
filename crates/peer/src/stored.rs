//! The [`Roster`] of a running member: the member records (`torngat_members`) as this replica
//! has applied them.
//!
//! It reads this replica's own state ([`Store::local_view`]), never the leader's: a call between
//! members cannot wait for Raft, and runs on followers. So what it shows is what Raft committed
//! and this replica applied, never ahead of that: a change of kind, a removal or a new member is
//! seen by the gate only once this replica has applied it, and a member removed since still looks
//! like one until then (see [`crate::members`]).
//!
//! A task keeps a copy: it watches the records' prefix, and reads them all again at its start, at
//! each change and whenever the watch lagged (a snapshot installed included). A read follows the
//! change it is woken by, so the copy is never older than the last change it was woken for once
//! that read is done; between a change's apply and that read, the copy is the one before it.
//! Until the first read, once the store has closed, once the task has ended in any way (a panic
//! included), and from a failed read until a read succeeds (tried again after 100 ms, doubling up
//! to 5 s, without waiting for a change), it answers `None`, which refuses every call and every
//! connection.
//!
//! What a record becomes: its id, node, key and kind (`controller`, or `non_voting` as a
//! [`Kind::Standby`]); `removed` for a [`MemberState::Removed`] record. A record without an
//! address (the first member made without one) and a record this version cannot read are left
//! out: their member is refused everything, as one that has no record, until it has one that can
//! be used. Left out, an unreadable record cannot make a removed member pass for a current one: the
//! gate takes a member by its node's record that is not removed, and the record left out is either
//! that one (the node is then refused) or a removed one (which refused nothing more).

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use torngat_api::node::{MemberKind, MemberState};
use torngat_store::{Store, StoreError};

use crate::members::{Kind, Member, Roster};

/// The member records as this replica applied them, kept up to date by a task.
#[derive(Debug, Default)]
pub struct StoredRoster {
    members: RwLock<Option<Arc<Vec<Member>>>>,
}

impl Roster for StoredRoster {
    fn members(&self) -> Option<Arc<Vec<Member>>> {
        self.members
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// How this replica's records are read: the rows under the records' prefix, or why not.
pub(crate) type Read = Arc<dyn Fn() -> Result<torngat_store::Rows, String> + Send + Sync>;

/// The wait before a failed read is tried again with no change to wake it, doubling up to
/// [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_millis(100);
const RETRY_MAX: Duration = Duration::from_secs(5);

/// Makes the roster refuse everything when the task that keeps it ends, however it ends (a panic
/// included): a copy nobody keeps up to date is never used.
pub(crate) struct RefuseOnEnd(pub(crate) Arc<StoredRoster>);

impl Drop for RefuseOnEnd {
    fn drop(&mut self) {
        self.0.set(None);
    }
}

impl StoredRoster {
    /// A roster of `store`'s records, kept by a task on the current runtime, which ends when the
    /// store closes (the roster then answers `None`).
    pub fn start(store: Store) -> Arc<Self> {
        let roster = Arc::new(Self::default());
        roster.follow(store);
        roster
    }

    /// Keeps this roster (made before its store: the store's Raft network needs it) by a task on
    /// the current runtime from `store`'s records. Until then it answers `None`.
    pub fn follow(self: &Arc<Self>, store: Store) {
        let watch = torngat_members::records_prefix().map(|p| store.watch(p));
        if let Ok(watch) = watch {
            tokio::spawn(self.clone().keep(watch, Self::local_read(store)));
        }
    }

    /// The read of `store`'s records as this replica applied them.
    pub(crate) fn local_read(store: Store) -> Read {
        Arc::new(move || {
            let prefix = torngat_members::records_prefix().map_err(|e| e.to_string())?;
            store
                .local_view(&[prefix])
                .map(torngat_store::LocalView::into_stale_rows)
                .map_err(|e| e.to_string())
        })
    }

    /// A roster kept by a task that reads with `read` at its start, whenever `watch` shows a
    /// change, and again after a failed read; without a watch it refuses everything for good.
    #[cfg(test)]
    pub(crate) fn start_reading(watch: Option<torngat_store::Watch>, read: Read) -> Arc<Self> {
        let roster = Arc::new(Self::default());
        if let Some(watch) = watch {
            tokio::spawn(roster.clone().keep(watch, read));
        }
        roster
    }

    pub(crate) fn set(&self, members: Option<Vec<Member>>) {
        *self.members.write().unwrap_or_else(PoisonError::into_inner) = members.map(Arc::new);
    }

    /// Reads the records whenever they may have changed, until the store closes. The watch was
    /// subscribed before the first read: a change applied after it wakes the next one.
    async fn keep(self: Arc<Self>, mut watch: torngat_store::Watch, read: Read) {
        let _refuse = RefuseOnEnd(self.clone());
        let mut retry = RETRY_FIRST;
        loop {
            let r = read.clone();
            // `local_view` reads the local database: off the runtime's threads.
            let rows = tokio::task::spawn_blocking(move || r())
                .await
                .map_err(|e| e.to_string())
                .and_then(|rows| rows);
            let failed = match rows {
                Ok(rows) => {
                    self.set(Some(members(rows)));
                    retry = RETRY_FIRST;
                    false
                }
                Err(e) => {
                    tracing::warn!(error = %e,
                        "member records cannot be read: every peer call is refused");
                    self.set(None);
                    true
                }
            };
            // Wait for a change (or a lag, which needs the same read), then take what else is
            // queued: one read covers them all. After a failed read, read again after a while
            // even if nothing changes.
            let next = if failed {
                match tokio::time::timeout(retry, watch.next()).await {
                    Ok(r) => r,
                    Err(_) => {
                        retry = (retry * 2).min(RETRY_MAX);
                        continue;
                    }
                }
            } else {
                watch.next().await
            };
            let closed = |r: &Result<_, StoreError>| matches!(r, Err(e) if !matches!(e, StoreError::WatchLagged));
            let mut stop = closed(&next);
            while !stop && let Some(r) = watch.try_next() {
                stop = closed(&r);
            }
            if stop {
                break;
            }
        }
    }
}

/// What the transport knows of the records in `rows`.
fn members(rows: torngat_store::Rows) -> Vec<Member> {
    let found = torngat_members::Members::from_rows(rows);
    for id in found.unreadable() {
        tracing::warn!(
            id,
            "a member record cannot be read: its member is refused every peer call"
        );
    }
    found
        .records()
        .filter_map(|(id, r)| {
            Some(Member {
                id,
                node: r.node.clone(),
                address: r.address?,
                spki_sha256: r.spki_sha256.clone(),
                kind: match r.kind {
                    MemberKind::Controller => Kind::Controller,
                    MemberKind::NonVoting => Kind::Standby,
                },
                removed: r.state == MemberState::Removed,
            })
        })
        .collect()
}
