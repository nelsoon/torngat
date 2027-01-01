//! Provide a write-ahead-log backed log storage implementation for examples.
//!
//! [`WalLogStore`] stores Raft log entries in [`raft_log`], a write-ahead log
//! written for the access pattern a Raft log has: append at the tail, truncate
//! a suffix, purge a prefix. Records go into chunk files in write order, and
//! the store keeps the log id, vote, committed id and purged id that openraft
//! asks for in the same stream.

#![deny(unused_crate_dependencies)]
#![deny(unused_qualifications)]

use std::fmt::Debug;
use std::fs;
use std::io;
use std::ops::Bound;
use std::ops::RangeBounds;
use std::sync::Arc;

use openraft::LogIdOptionExt;
use openraft::LogState;
use openraft::OptionalSend;
use openraft::RaftLogReader;
use openraft::RaftTypeConfig;
use openraft::alias::EntryOf;
use openraft::alias::LogIdOf;
use openraft::alias::VoteOf;
use openraft::entry::RaftEntry;
use openraft::storage::IOFlushed;
use openraft::storage::RaftLogStorage;
use raft_log::RaftLog;
use raft_log::api::raft_log_writer::RaftLogWriter;
use tokio::sync::RwLock;
use tokio::sync::oneshot;

#[cfg(test)]
mod test;

mod callback;
mod codec;
mod types;

pub use callback::Callback;
pub use codec::MsgPack;
pub use codec::MsgPackVote;
pub use codec::Payload;
pub use raft_log::Config;
pub use types::WalTypes;

/// A read for replication stops at the entry that brings it to this many bytes, as encoded: it
/// holds the log for as long as it reads, and a follower that lags asks again for what follows.
const REPLICATION_READ_BYTES: u64 = 4 << 20;

/// A [`raft_log`]-backed implementation of [`RaftLogStorage`].
///
/// Every clone shares one [`RaftLog`] behind an async `RwLock`. openraft reads
/// entries through the clone that [`RaftLogStorage::get_log_reader`] returns,
/// so a read for replication takes the shared lock and runs while other reads
/// run. Only the writing methods take the lock exclusively.
#[derive(Debug, Clone)]
pub struct WalLogStore<C>
where
    C: RaftTypeConfig,
    EntryOf<C>: Clone,
{
    inner: Arc<Shared<C>>,
}

/// State shared by every clone of a [`WalLogStore`].
///
/// Fields drop in declaration order: `closing` first, so its signals fire once
/// no clone is left and only the log's close remains; then `log` (whose drop
/// writes what is pending, syncs it, joins the flush worker and releases the
/// directory lock); then `released`, whose signals fire once that is done.
struct Shared<C>
where
    C: RaftTypeConfig,
    EntryOf<C>: Clone,
{
    closing: std::sync::Mutex<Vec<oneshot::Sender<()>>>,
    /// Holds the drop between `closing` and the log's close, for tests.
    #[cfg(test)]
    gate: Gate,
    log: RwLock<RaftLog<WalTypes<C>>>,
    released: std::sync::Mutex<Vec<oneshot::Sender<()>>>,
}

/// Waits, when dropped, until the sender [`WalLogStore::hold_close`] returned is dropped.
#[cfg(test)]
#[derive(Default)]
struct Gate(std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>);

#[cfg(test)]
impl Drop for Gate {
    fn drop(&mut self) {
        if let Some(rx) = self
            .0
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = rx.recv();
        }
    }
}

/// A receiver that completes (with an error) once `senders` is dropped.
fn signal(senders: &std::sync::Mutex<Vec<oneshot::Sender<()>>>) -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    senders
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(tx);
    rx
}

impl<C> Debug for Shared<C>
where
    C: RaftTypeConfig,
    EntryOf<C>: Clone,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl<C> WalLogStore<C>
where
    C: RaftTypeConfig,
    EntryOf<C>: Clone,
{
    /// Open the log in `dir`, creating `dir` and the log in it when they do
    /// not exist yet.
    pub fn open(dir: impl ToString) -> Result<Self, io::Error> {
        let config = Config::new(dir);
        Self::open_with_config(config)
    }

    /// Open the log with a caller-built [`Config`], which sets the directory,
    /// the chunk size limits and the payload cache size.
    pub fn open_with_config(config: Config) -> Result<Self, io::Error> {
        // `raft_log` creates the lock file in this directory but not the
        // directory itself, so a first start on a fresh path fails without
        // this.
        fs::create_dir_all(&config.wal.dir)?;

        let raft_log = RaftLog::open(Arc::new(config))?;

        Ok(Self {
            inner: Arc::new(Shared {
                closing: std::sync::Mutex::default(),
                #[cfg(test)]
                gate: Gate::default(),
                log: RwLock::new(raft_log),
                released: std::sync::Mutex::default(),
            }),
        })
    }

    /// How many entries the payload cache holds.
    pub async fn cached_entries(&self) -> u64 {
        let log = self.inner.log.read().await;
        log.stat().payload_cache_item_count
    }

    /// A receiver that completes (with an error, as its sender is dropped) once the last clone
    /// of this store is being dropped: nothing holds the log any more, and its close (pending
    /// records written and synced, the flush worker joined) is about to run. [`Self::released`]
    /// says when the close has ended.
    pub fn closing(&self) -> oneshot::Receiver<()> {
        signal(&self.inner.closing)
    }

    /// A receiver that completes (with an error, as its sender is dropped) once the last clone
    /// of this store is gone and the log has released its directory lock. Dropping a store
    /// does not wait for this, so a caller that wants to reopen the directory at once waits on
    /// the receiver after dropping every clone it controls.
    pub fn released(&self) -> oneshot::Receiver<()> {
        signal(&self.inner.released)
    }

    /// Makes the drop of the last clone wait, after its `closing` signals and before the log's
    /// close, until the returned sender is dropped. For tests.
    #[cfg(test)]
    fn hold_close(&self) -> std::sync::mpsc::Sender<()> {
        let (tx, rx) = std::sync::mpsc::channel();
        *self
            .inner
            .gate
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(rx);
        tx
    }
}

impl<C> RaftLogReader<C> for WalLogStore<C>
where
    C: RaftTypeConfig,
    EntryOf<C>: Clone,
{
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<C>>, io::Error> {
        let (start, end) = range_boundary(range);

        let log = self.inner.log.read().await;

        let entries = log
            .read(start, end)
            .map(|res| res.map(|(_log_id, payload)| payload.entry))
            .collect::<Result<Vec<_>, io::Error>>()?;

        Ok(entries)
    }

    async fn limited_get_log_entries(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<Vec<EntryOf<C>>, io::Error> {
        let log = self.inner.log.read().await;
        let (mut entries, mut bytes) = (Vec::new(), 0);
        for res in log.read(start, end) {
            let (_log_id, payload) = res?;
            bytes += payload.encoded_len();
            entries.push(payload.entry);
            if bytes >= REPLICATION_READ_BYTES {
                break;
            }
        }
        Ok(entries)
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<C>>, io::Error> {
        let log = self.inner.log.read().await;
        let vote = log.log_state().vote().map(|vote| vote.0.clone());

        Ok(vote)
    }
}

impl<C> RaftLogStorage<C> for WalLogStore<C>
where
    C: RaftTypeConfig,
    EntryOf<C>: Clone,
{
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<C>, io::Error> {
        let log = self.inner.log.read().await;
        let state = log.log_state();

        // `raft_log` advances `last` to the purged log id when a purge removes
        // every entry, so `last` never falls behind `purged` and needs no
        // fallback here.
        Ok(LogState {
            last_purged_log_id: state.purged().map(|log_id| log_id.0.clone()),
            last_log_id: state.last().map(|log_id| log_id.0.clone()),
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<C>) -> Result<(), io::Error> {
        let (tx, rx) = oneshot::channel();

        {
            let mut log = self.inner.log.write().await;

            log.save_vote(MsgPackVote(vote.clone()))?;
            log.flush(true, Some(Callback::Oneshot(tx)))?;
        }

        // A vote decides an election, so it must reach disk before this method
        // returns. The lock is released above so the fsync does not block other
        // access to the log.
        let flush_res = rx.await.map_err(io::Error::other)?;
        flush_res?;

        Ok(())
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let Some(committed) = committed else {
            return Ok(());
        };

        let mut log = self.inner.log.write().await;
        log.commit(MsgPack(committed))?;

        // No flush is requested here. openraft treats the committed log id as
        // an optimization, not as required durable state: losing it in a crash
        // only makes the state machine re-apply a few entries at startup. The
        // record waits in the write buffer and reaches disk with the next
        // `append`.
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<C>>, io::Error> {
        let log = self.inner.log.read().await;
        let committed = log.log_state().committed().map(|log_id| log_id.0.clone());

        Ok(committed)
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<C>) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = EntryOf<C>> + OptionalSend,
    {
        let entries = entries.into_iter().map(|entry| {
            let log_id = entry.log_id();
            (MsgPack(log_id), Payload::new(entry))
        });

        let mut log = self.inner.log.write().await;

        log.append(entries)?;
        log.flush(true, Some(Callback::IOFlushed(callback)))?;

        // The flush runs on the `raft_log` worker thread, which calls the
        // callback when the entries are on disk.
        Ok(())
    }

    async fn truncate_after(&mut self, last_log_id: Option<LogIdOf<C>>) -> Result<(), io::Error> {
        let truncate_at = last_log_id.next_index();

        let mut log = self.inner.log.write().await;

        let curr_last = log.log_state().last().map(|log_id| log_id.0.clone());
        if truncate_at >= curr_last.next_index() {
            tracing::debug!("log-wal: nothing to truncate at index {}", truncate_at);
            return Ok(());
        }

        log.truncate(truncate_at)?;

        // Truncation needs no flush. A crash before the record reaches disk
        // leaves the conflicting entries in place, and openraft truncates them
        // again after the restart.
        Ok(())
    }

    async fn purge(&mut self, log_id: LogIdOf<C>) -> Result<(), io::Error> {
        let mut log = self.inner.log.write().await;

        let curr_purged = log.log_state().purged().map(|log_id| log_id.0.clone());
        if log_id.index < curr_purged.next_index() {
            tracing::debug!("log-wal: already purged up to {:?}", curr_purged);
            return Ok(());
        }

        log.purge(MsgPack(log_id))?;

        // Losing the purge record itself costs nothing: openraft purges again
        // after the restart. The fsync is asked for on behalf of the chunk
        // files. `raft_log` unlinks a purged chunk only after a `flush(true, _)`
        // has put the covering purge record on disk, so without this call the
        // freed space waits for the next `append`. The flush is queued, not
        // awaited, so this method does not block on the fsync.
        log.flush(true, None)?;

        Ok(())
    }
}

/// Convert a range of log indexes into the `[start, end)` pair `raft_log` reads.
fn range_boundary<RB: RangeBounds<u64>>(range: RB) -> (u64, u64) {
    let start = match range.start_bound() {
        Bound::Included(&n) => n,
        Bound::Excluded(&n) => n.saturating_add(1),
        Bound::Unbounded => 0,
    };

    let end = match range.end_bound() {
        Bound::Included(&n) => n.saturating_add(1),
        Bound::Excluded(&n) => n,
        Bound::Unbounded => u64::MAX,
    };

    (start, end)
}
