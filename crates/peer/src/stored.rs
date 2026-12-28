//! The [`Roster`] of a running member: the member records (`torngat_members`) as this replica
//! has applied them.
//!
//! It reads this replica's own state ([`Store::local_view`]), never the leader's: a call between
//! members cannot wait for Raft, and runs on followers. So what it shows is what Raft committed
//! and this replica applied, never ahead of that: a change of kind, a removal or a new member is
//! seen by the gate only once this replica has applied it, and a member removed since still looks
//! like one until then (see [`crate::members`]).
//!
//! A task keeps a copy: it watches `platform/raft` (the records, the pins and the recovery record),
//! and reads them all again at its start, at
//! each change and whenever the watch lagged (a snapshot installed included). A read follows the
//! change it is woken by, so the copy is never older than the last change it was woken for once
//! that read is done; between a change's apply and that read, the copy is the one before it.
//! Until the first read, once the store has closed, once the task has ended in any way (a panic
//! included), and from a failed read until a read succeeds (tried again after 100 ms, doubling up
//! to 5 s, without waiting for a change), it answers `None`, which refuses every call and every
//! connection. Once the task has ended this is for good: nothing stores a copy again, a refresh
//! included.
//!
//! On a miss, the gate asks for the records to be read again at once ([`Roster::refresh`]): at
//! most one refresh (a bounded wait for the store to apply its membership, then one read) starts
//! per [`MIN_REFRESH`], whoever asks and whether or not the one who asked waits for it; misses at
//! once wait for the one in progress, and no read starts while another runs. The source filter
//! before TLS never waits: it starts a refresh in the background ([`Roster::refresh_soon`]).
//!
//! Former addresses (Q10-2 a′, [`Roster::with_formers`]): the records read with the recovery record
//! (`platform/raft/recovery`), from the same view. The address of a removed record may reach a
//! voter's handshake only when that view holds no recovery record, or one that is `active` with
//! every old voter `left` (Q10-2-a4: while an old voter waits, the side the recovery replaced may
//! still win, and its removals are not facts yet). Not while it cannot tell: before the first
//! read, after a failed read of the keeping task (a failed refresh keeps the last good view
//! and its permission), a copy not read from a view, a recovery record that does not decode,
//! or one that is `void`. The recovery writes its record before it ends any member, so a view
//! that holds those removals holds the record.
//!
//! What a record becomes: its id, node, the key pinned for it (`platform/raft/peerkeys/<id>`,
//! [`torngat_members::peerkeys`]: the member's own peer key, never the node key its record names)
//! and kind (`controller`, or `non_voting` as a [`Kind::Standby`]); `removed` for a
//! [`MemberState::Removed`] record. A record without a pin, or whose pin cannot be read, is kept
//! with no key ([`Member::spki_sha256`] empty), which no certificate's key matches: its member is
//! refused every call as one that presents another key, never as a removed one. A record without an
//! address (only an earlier release made one, Q159) and a record this version cannot read are left
//! out: their member is refused everything, as one that has no record, until it has one that can
//! be used. Left out, an unreadable record cannot make a removed member pass for a current one: the
//! gate takes a member by its node's record that is not removed, and the record left out is either
//! that one (the node is then refused) or a removed one (which refused nothing more).

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use torngat_api::node::{MemberKind, MemberState};
use torngat_members::recovery::{OldVoterState, RecoveryState};
use torngat_store::{Store, StoreError};

use crate::members::{Kind, LeftOut, Member, Roster};

/// The member records as this replica applied them, kept up to date by a task, and read again on
/// a miss ([`Roster::refresh`]).
pub struct StoredRoster {
    held: RwLock<Held>,
    /// How the records are read, once the roster follows a store.
    read: std::sync::OnceLock<Read>,
    /// Waits until the store has applied its effective membership, once the roster follows one.
    caught_up: std::sync::OnceLock<CaughtUp>,
    /// When a refresh last started (its wait, then its read) and when its read last started;
    /// held while it waits and reads (at most [`CATCH_UP`] and [`REFRESH_READ_WAIT`]), so that
    /// misses at once wait for that one.
    refreshed: tokio::sync::Mutex<Refreshed>,
    /// The least time between two refreshes that start ([`MIN_REFRESH`]; tests set another).
    every: Duration,
    /// The longest a refresh waits for the store to apply its membership ([`CATCH_UP`]).
    catch_up: Duration,
    /// A read is running (its caller may have given up): no other starts meanwhile.
    reading: Arc<std::sync::atomic::AtomicBool>,
    /// A refresh started for the source filter has not ended: no other is started.
    soon: Arc<std::sync::atomic::AtomicBool>,
    log: crate::LogLimit,
}

/// Holds a flag for the life of one task, released when it ends however it ends (its caller
/// gone, a panic): [`StoredRoster::reading`] for one read, [`StoredRoster::soon`] for one
/// refresh of the source filter.
struct Busy(Arc<std::sync::atomic::AtomicBool>);

impl Busy {
    /// The flag's place, if nothing holds it.
    fn start(flag: &Arc<std::sync::atomic::AtomicBool>) -> Option<Self> {
        let busy = flag.swap(true, std::sync::atomic::Ordering::SeqCst);
        (!busy).then(|| Self(flag.clone()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Default for StoredRoster {
    fn default() -> Self {
        Self::refreshing_every(MIN_REFRESH)
    }
}

/// A roster's copy of the records, under one lock.
#[derive(Debug, Default)]
struct Held {
    /// `None`: refuse everything.
    members: Option<Arc<Vec<Member>>>,
    /// The records of the view `members` was read from that it leaves out.
    left_out: Arc<LeftOut>,
    /// Whether the view `members` was read from lets former addresses be taken ([`formers`]).
    formers: bool,
    /// The applied index of the view the copy was read from: a read never replaces a copy read
    /// from a later view (the task's read and a refresh can finish in either order).
    index: Option<u64>,
    /// The task that keeps the copy has ended: `members` stays `None` for good.
    ended: bool,
}

impl std::fmt::Debug for StoredRoster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredRoster").finish_non_exhaustive()
    }
}

impl Roster for StoredRoster {
    fn members(&self) -> Option<Arc<Vec<Member>>> {
        self.held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .members
            .clone()
    }

    fn with_formers(&self) -> Option<Arc<Vec<Member>>> {
        let g = self.held.read().unwrap_or_else(PoisonError::into_inner);
        g.members.clone().filter(|_| g.formers)
    }

    fn members_with_left_out(&self) -> Option<(Arc<Vec<Member>>, Arc<LeftOut>)> {
        let g = self.held.read().unwrap_or_else(PoisonError::into_inner);
        Some((g.members.clone()?, g.left_out.clone()))
    }

    /// Reads the records again now, unless a refresh started less than `every` ago (by a
    /// concurrent miss too): at most one refresh, so one wait and one read, starts per `every`,
    /// whoever asks. Its time is taken before it waits, so a caller that gives up during the wait
    /// or the read (its call reset) does not let the next miss start another one early; and a read
    /// still running, its caller gone, keeps any other from starting. It first waits, at most
    /// `catch_up`, for the store to apply its membership (starting no read). Nothing once the
    /// keeping task has ended, also when it ends during the wait. A failed read leaves the copy as
    /// it is, and is logged.
    fn refresh_soon(self: Arc<Self>) {
        self.start_refresh();
    }

    /// The read is waited for at most [`REFRESH_READ_WAIT`]: past it the copy stays, the refresh
    /// ends and the read, which cannot be stopped, keeps any other from starting until it returns.
    /// A later miss waits for the refresh in progress (its wait, and its read's bound). Once it
    /// holds the lock it returns at once, deciding from the copy, while that read runs, or when a
    /// read began after it asked (that read saw every record applied before it asked). Otherwise
    /// (the read began before it asked) it starts a refresh of its own, unless one started less
    /// than `every` ago: so it waits at most for the refresh in progress and one more, its own.
    /// A refresh whose caller gave up before its read began counts by its start alone, so a
    /// miss's wait is bounded per refresh ahead of it in the queue.
    fn refresh(&self) -> futures::future::BoxFuture<'_, ()> {
        Box::pin(async move {
            let Some(read) = self.read.get().cloned() else {
                return;
            };
            if self.ended() {
                return;
            }
            let asked = std::time::Instant::now();
            let mut last = self.refreshed.lock().await;
            if self.reading.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            // A read begun since this miss asked saw every record applied before it: its copy
            // answers the miss, which starts no wait or read of its own.
            if last.read.is_some_and(|r| r >= asked) {
                return;
            }
            if last.started.is_some_and(|t| t.elapsed() < self.every) {
                return;
            }
            last.started = Some(std::time::Instant::now());
            self.wait_and_read(read, &mut last.read).await;
        })
    }
}

impl StoredRoster {
    /// A refresh's wait for the membership (starting no read), then its read, bounded.
    async fn wait_and_read(&self, read: Read, read_started: &mut Option<std::time::Instant>) {
        // Starts no read: the records the membership names are there to read once applied.
        if let Some(caught_up) = self.caught_up.get() {
            let _ = tokio::time::timeout(self.catch_up, caught_up()).await;
        }
        if self.ended() {
            return;
        }
        let Some(reading) = Busy::start(&self.reading) else {
            return;
        };
        let read = move || {
            let _reading = reading;
            read()
        };
        *read_started = Some(std::time::Instant::now());
        let failed = match tokio::time::timeout(
            REFRESH_READ_WAIT,
            tokio::task::spawn_blocking(read),
        )
        .await
        {
            Ok(Ok(Ok((rows, index)))) => {
                self.set_view(rows, index);
                return;
            }
            Ok(Ok(Err(e))) => e,
            Ok(Err(e)) => e.to_string(),
            Err(_) => {
                if let Some(held) = self.log.due("refresh timed out", crate::Who::Unknown) {
                    tracing::warn!(
                        held,
                        "member records could not be read again in time: the copy is kept"
                    );
                }
                return;
            }
        };
        if let Some(held) = self.log.due("refresh failed", crate::Who::Unknown) {
            tracing::warn!(error = %failed, held,
                "member records cannot be read again on a miss: the copy is kept");
        }
    }

    /// The source filter's miss: a refresh started on a task of its own, never waited for (the
    /// accept loop must not wait), at most one at a time; the connection is decided from the copy
    /// as it is, and a dialer that is refused tries again.
    fn start_refresh(self: &Arc<Self>) {
        let Some(soon) = Busy::start(&self.soon) else {
            return;
        };
        if self.ended() {
            return;
        }
        let roster = self.clone();
        tokio::spawn(async move {
            let _soon = soon;
            roster.refresh().await;
        });
    }

    /// Whether a refresh started for the source filter has not ended.
    #[cfg(test)]
    pub(crate) fn soon_running(&self) -> bool {
        self.soon.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Waits, at most [`CATCH_UP`], until the store's state machine has applied the entry of its
/// effective membership: a replica that installs a snapshot knows the snapshot's membership (its
/// voters) before its state machine holds the snapshot's records, and a read then would find none.
pub(crate) type CaughtUp = Arc<dyn Fn() -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// The longest a refresh waits for the store to apply its membership before it reads anyway.
pub const CATCH_UP: Duration = Duration::from_secs(2);

/// The longest a refresh waits for its read of the records ([`CATCH_UP`]): past it the copy is
/// kept and the refresh ends; the read goes on, and no other starts until it returns.
pub const REFRESH_READ_WAIT: Duration = CATCH_UP;

/// A refresh's times ([`StoredRoster::refresh`]).
#[derive(Default)]
struct Refreshed {
    /// When a refresh last started (its wait, then its read).
    started: Option<std::time::Instant>,
    /// When a refresh's read last started.
    read: Option<std::time::Instant>,
}

/// Least time between two reads a refresh starts: what a caller with no record calling in a loop
/// can make this replica read (ten views a second at most, whether or not it waits for them).
pub const MIN_REFRESH: Duration = Duration::from_millis(100);

/// How this replica's records are read: the rows under `platform/raft` and the applied index
/// of their view, or why not.
pub(crate) type Read =
    Arc<dyn Fn() -> Result<(torngat_store::Rows, Option<u64>), String> + Send + Sync>;

/// The wait before a failed read is tried again with no change to wake it, doubling up to
/// [`RETRY_MAX`].
const RETRY_FIRST: Duration = Duration::from_millis(100);
const RETRY_MAX: Duration = Duration::from_secs(5);

/// Makes the roster refuse everything when the task that keeps it ends, however it ends (a panic
/// included): a copy nobody keeps up to date is never used.
pub(crate) struct RefuseOnEnd(pub(crate) Arc<StoredRoster>);

impl Drop for RefuseOnEnd {
    fn drop(&mut self) {
        self.0.end();
    }
}

impl StoredRoster {
    /// An empty roster whose refreshes start a read at most once per `every`.
    pub(crate) fn refreshing_every(every: Duration) -> Self {
        Self {
            held: RwLock::default(),
            read: std::sync::OnceLock::new(),
            caught_up: std::sync::OnceLock::new(),
            refreshed: tokio::sync::Mutex::new(Refreshed::default()),
            every,
            catch_up: CATCH_UP,
            reading: Arc::default(),
            soon: Arc::default(),
            log: crate::LogLimit::default(),
        }
    }

    /// Whether the task that keeps the copy has ended.
    fn ended(&self) -> bool {
        self.held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ended
    }

    /// The keeping task has ended: the copy goes, and nothing stores one again (under the lock
    /// every store takes, so a read in progress cannot store after this).
    pub(crate) fn end(&self) {
        let mut g = self.held.write().unwrap_or_else(PoisonError::into_inner);
        g.ended = true;
        g.members = None;
        g.formers = false;
    }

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
        // The records, the pins and the recovery record: all under `platform/raft`.
        let watch = torngat_members::raft_prefix().map(|p| store.watch(p));
        if let Ok(watch) = watch {
            let read = Self::local_read(store.clone());
            let _ = self.read.set(read.clone());
            let _ = self.caught_up.set(Self::applied_membership(store));
            tokio::spawn(self.clone().keep(watch, read));
        }
    }

    /// The wait until `store` has applied its effective membership's entry ([`CaughtUp`]).
    fn applied_membership(store: Store) -> CaughtUp {
        Arc::new(move || {
            let store = store.clone();
            Box::pin(async move {
                // Past the bound (or once Raft stopped), the read is made as it is.
                let _ = store
                    .raft()
                    .wait(Some(CATCH_UP))
                    .metrics(crate::wired::membership_applied, "the membership applied")
                    .await;
            })
        })
    }

    /// The read of `store`'s records, pins and recovery record (all under `platform/raft`) as
    /// this replica applied them, in one view.
    pub(crate) fn local_read(store: Store) -> Read {
        Arc::new(move || {
            let raft = torngat_members::raft_prefix().map_err(|e| e.to_string())?;
            store
                .local_view(&[raft])
                .map(|v| {
                    let index = v.applied_index();
                    (v.into_stale_rows(), index)
                })
                .map_err(|e| e.to_string())
        })
    }

    /// A roster kept by a task that reads with `read` at its start, whenever `watch` shows a
    /// change, and again after a failed read; without a watch it refuses everything for good.
    #[cfg(test)]
    pub(crate) fn start_reading(watch: Option<torngat_store::Watch>, read: Read) -> Arc<Self> {
        Self::start_reading_every(watch, read, MIN_REFRESH)
    }

    /// [`StoredRoster::start_reading`], its refreshes starting a read at most once per `every`.
    #[cfg(test)]
    pub(crate) fn start_reading_every(
        watch: Option<torngat_store::Watch>,
        read: Read,
        every: Duration,
    ) -> Arc<Self> {
        Self::start_reading_with(watch, read, every, None)
    }

    /// [`StoredRoster::start_reading_every`], its refreshes first waiting for `caught_up` (at
    /// most its bound).
    #[cfg(test)]
    pub(crate) fn start_reading_with(
        watch: Option<torngat_store::Watch>,
        read: Read,
        every: Duration,
        caught_up: Option<(CaughtUp, Duration)>,
    ) -> Arc<Self> {
        let mut roster = Self::refreshing_every(every);
        if let Some((wait, bound)) = caught_up {
            let _ = roster.caught_up.set(wait);
            roster.catch_up = bound;
        }
        let roster = Arc::new(roster);
        if let Some(watch) = watch {
            let _ = roster.read.set(read.clone());
            tokio::spawn(roster.clone().keep(watch, read));
        }
        roster
    }

    /// Takes the records in `rows`, read from a view at `index`, and whether that view lets
    /// former addresses be taken, unless the copy is from a later view or the keeping task has
    /// ended.
    fn set_view(&self, rows: torngat_store::Rows, index: Option<u64>) {
        let formers = formers(&rows);
        let (members, left_out) = members(rows);
        let mut g = self.held.write().unwrap_or_else(PoisonError::into_inner);
        if !g.ended && index >= g.index {
            g.members = Some(Arc::new(members));
            g.left_out = Arc::new(left_out);
            g.formers = formers;
            g.index = index;
        }
    }

    /// Replaces the copy (`None`: refuse everything), keeping the index of the last view read;
    /// nothing once the keeping task has ended. A copy not read from a view takes no former
    /// address.
    pub(crate) fn set(&self, members: Option<Vec<Member>>) {
        let mut g = self.held.write().unwrap_or_else(PoisonError::into_inner);
        if !g.ended {
            g.members = members.map(Arc::new);
            g.left_out = Arc::default();
            g.formers = false;
        }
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
                Ok((rows, index)) => {
                    self.set_view(rows, index);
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

/// The cluster level stored in this replica's applied state (`None`: it has none yet), read
/// without asking the leader, so a follower can read it. The read runs off the runtime's threads.
///
/// Two callers use it: the peer protocol number a member sends in (`apply_level`), and a
/// standby's check at start of its own peer numbers against the stored level (`check_peer_number`).
/// A stale read is safe for both: inside one cluster the level is never lowered, so a stale value
/// is the same as the current one or lower, and a lower level maps to the same peer protocol
/// number or a lower one, never a higher one. For the number a member sends, that is a number
/// every member accepts. At start, a stale level can only miss the refusal of a level the member's
/// numbers do not match (or, if the stored numbers were more than one apart, refuse where the
/// current level would not); it never gives a higher number.
///
/// "Never lowered" holds inside one cluster: a restore makes a new cluster, whose level is the
/// backup's.
///
/// It must decide nothing else: it returns the whole stored value, the hold included, and any
/// other use needs a linearizable read.
pub async fn stored_level(
    store: &Store,
) -> Result<Option<torngat_members::level::Stored>, Box<dyn std::error::Error + Send + Sync>> {
    let s = store.clone();
    let read = tokio::task::spawn_blocking(move || {
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
            s.local_get(&torngat_members::level::key()?)?
                .into_stale_value(),
        )
    })
    .await??;
    Ok(read
        .map(|v| torngat_members::level::decode(&v.value))
        .transpose()?)
}

/// Whether the view of `rows` lets former addresses be taken (the module's documentation): no
/// recovery record, or one `active` with every old voter `left`.
fn formers(rows: &torngat_store::Rows) -> bool {
    let Ok(key) = torngat_members::recovery::recovery_key() else {
        return false;
    };
    let Some((_, v)) = rows.iter().find(|(k, _)| *k == key) else {
        return true;
    };
    torngat_members::recovery::decode_recovery(&v.value).is_ok_and(|r| {
        r.state == RecoveryState::Active
            && r.old_voters.iter().all(|o| o.state == OldVoterState::Left)
    })
}

/// What the transport knows of the records in `rows`, and the records it leaves out.
pub(crate) fn members(rows: torngat_store::Rows) -> (Vec<Member>, LeftOut) {
    let found = torngat_members::Members::from_rows(rows);
    let mut left_out = LeftOut::default();
    for id in found.unreadable() {
        left_out.unreadable = true;
        tracing::warn!(
            id,
            "a member record cannot be read: its member is refused every peer call"
        );
    }
    let members = found
        .records()
        .filter_map(|(id, r)| {
            let spki_sha256 = found.pin(id).unwrap_or_default().to_owned();
            // A pin that does not decode reads as none for the records (no key matches it); the
            // bootstrap rule takes it as a record it cannot read.
            if found.pinned(id).is_err() {
                left_out.unreadable = true;
            }
            // No record of this release lacks an address (`init` and `restore` require one,
            // Q159): one that does is of an earlier release, and the bootstrap rule does not
            // judge by it.
            let Some(address) = r.address else {
                left_out.unreadable = true;
                tracing::warn!(
                    id,
                    "a member record has no peer address (an earlier release made it): its \
                     member is refused every peer call, and a new member takes no named leader"
                );
                return None;
            };
            Some(Member {
                id,
                node: r.node.clone(),
                address,
                spki_sha256,
                kind: match r.kind {
                    MemberKind::Controller => Kind::Controller,
                    MemberKind::NonVoting => Kind::Standby,
                },
                removed: r.state == MemberState::Removed,
                learns: matches!(r.state, MemberState::Learner | MemberState::Ready),
                removing: r.state == MemberState::Removing,
            })
        })
        .collect();
    (members, left_out)
}
