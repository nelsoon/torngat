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
//! Until the first read, and once the store has closed or a read fails, it answers `None`, which
//! refuses every call and every connection.
//!
//! What a record becomes: its id, node, key and kind (`controller`, or `non_voting` as a
//! [`Kind::Standby`]); `removed` for a [`MemberState::Removed`] record. A record without an
//! address (the first member made without one) and a record this version cannot read are left
//! out: their member is refused everything, as one that has no record, until it has one that can
//! be used. Left out, an unreadable record cannot make a removed member pass for a current one: the
//! gate takes a member by its node's record that is not removed, and the record left out is either
//! that one (the node is then refused) or a removed one (which refused nothing more).

use std::sync::{Arc, PoisonError, RwLock};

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

impl StoredRoster {
    /// A roster of `store`'s records, kept by a task on the current runtime, which ends when the
    /// store closes (the roster then answers `None`).
    pub fn start(store: Store) -> Arc<Self> {
        let roster = Arc::new(Self::default());
        tokio::spawn(roster.clone().keep(store));
        roster
    }

    fn set(&self, members: Option<Vec<Member>>) {
        *self.members.write().unwrap_or_else(PoisonError::into_inner) = members.map(Arc::new);
    }

    /// Reads the records whenever they may have changed, until the store closes.
    async fn keep(self: Arc<Self>, store: Store) {
        let Ok(prefix) = torngat_members::records_prefix() else {
            return;
        };
        // Subscribed before the first read: a change applied after it wakes the next one.
        let mut watch = store.watch(prefix.clone());
        loop {
            let (s, p) = (store.clone(), prefix.clone());
            // `local_view` reads the local database: off the runtime's threads.
            match tokio::task::spawn_blocking(move || s.local_view(&[p])).await {
                Ok(Ok(view)) => self.set(Some(members(view.into_stale_rows()))),
                Ok(Err(e)) => self.unreadable(&e),
                Err(e) => self.unreadable(&e),
            }
            // Wait for a change (or a lag, which needs the same read), then take what else is
            // queued: one read covers them all.
            let closed = |r: &Result<_, StoreError>| matches!(r, Err(e) if !matches!(e, StoreError::WatchLagged));
            let mut stop = closed(&watch.next().await);
            while !stop && let Some(r) = watch.try_next() {
                stop = closed(&r);
            }
            if stop {
                break;
            }
        }
        self.set(None);
    }

    fn unreadable(&self, e: &dyn std::fmt::Display) {
        tracing::warn!(error = %e, "member records cannot be read: every peer call is refused");
        self.set(None);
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
