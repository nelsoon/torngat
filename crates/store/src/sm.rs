//! Durable state machine on fjall.
//!
//! Adapted from openraft's `examples/sm-fjall` (v0.10.1, MIT OR Apache-2.0). Changes: commands
//! are Torngat's [`Command`]s with preconditions, values are binary, encoding is MessagePack, and
//! applied changes are published on a broadcast channel for watchers.
//!
//! Every `apply()` writes its entries and the applied log id in one atomic batch and syncs it
//! before responding, so an acknowledged write survives a crash.

use std::collections::BTreeMap;
use std::io::{self, Cursor};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode, Readable};
use futures::{Stream, TryStreamExt};
use openraft::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf};
use openraft::entry::RaftEntry;
use openraft::storage::{EntryResponder, RaftStateMachine};
use openraft::type_config::TypeConfigExt;
use openraft::{EntryPayload, RaftSnapshotBuilder};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{broadcast, oneshot};

use crate::StoreError;
use crate::key::{Key, KeyError, Prefix};
use crate::read_set::{MAX_SET_BYTES, MAX_SET_ROWS, ReadSet, SetBound, SetRead};
use crate::snapshot;
use crate::types::{
    Command, FailedCondition, MAX_VALUE_LEN, Operation, Precondition, Response, Transaction,
    TransactionError, TypeConfig, Versioned,
};

const LAST_APPLIED_LOG: &str = "last_applied_log";
const LAST_MEMBERSHIP: &str = "last_membership";
const SNAPSHOT_META: &str = "meta";
const SNAPSHOT_DATA: &str = "data";

/// Capacity of the change channel, in log entries (one group of changes each, whatever the number
/// of keys it changed). A watcher that falls further behind is told it lagged and must re-list.
pub const WATCH_BUFFER: usize = 4096;

/// A change applied to the store, published after it is durable.
#[derive(Clone, PartialEq, Eq)]
pub struct Event {
    pub key: Key,
    pub revision: u64,
    /// `None` for a delete.
    pub value: Option<Arc<Vec<u8>>>,
}

/// Shows the key, the revision and the size of a value, never the value: it may be secret.
impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Event")
            .field("key", &self.key)
            .field("revision", &self.revision)
            .field("value_len", &self.value.as_ref().map(|v| v.len()))
            .finish()
    }
}

/// What travels on the change channel.
#[derive(Debug, Clone)]
pub(crate) enum Signal {
    /// Every change of one log entry, at its revision, in key order; never empty. It holds values
    /// only, never a database handle or a view, so a watch that holds one delays no shutdown.
    Changes(Arc<[Event]>),
    /// State was replaced wholesale (snapshot install): watchers must re-list.
    Reset,
    /// The store is shutting down.
    Closed,
}

/// Senders dropped together with the last clone of a [`StateMachine`], to tell waiters that it
/// is gone: a waiter's receiver then completes (with an error).
#[derive(Default)]
struct OnDrop(Mutex<Vec<oneshot::Sender<()>>>);

impl OnDrop {
    fn receiver(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tx);
        rx
    }
}

/// The database and its signals, shared by every clone of a [`StateMachine`].
///
/// Fields drop in declaration order, all in the one drop of the last clone: `closing` first, so
/// its signals fire once nothing holds the database any more and only its close remains (a sync
/// of its journal, which a slow disk makes long); then the database handles (the close); then
/// `released`, whose signals fire once the database is closed and its lock free.
struct Files {
    closing: OnDrop,
    db: Database,
    data: Keyspace,
    meta: Keyspace,
    snapshot: Keyspace,
    /// How long the drop takes once the database handles are gone (a slow close), for tests.
    #[cfg(feature = "test-util")]
    close_stall: CloseStall,
    released: OnDrop,
}

/// The state machine. Cloning shares the database.
#[derive(Clone)]
pub struct StateMachine {
    files: Arc<Files>,
    snapshot_lock: Arc<Mutex<()>>,
    events: broadcast::Sender<Signal>,
    /// Until when `apply` waits before it writes (a stalled disk), for tests.
    #[cfg(feature = "test-util")]
    stall: Arc<Mutex<Option<tokio::time::Instant>>>,
}

/// Sleeps for its duration when dropped: a close that takes that long. For tests.
#[cfg(feature = "test-util")]
#[derive(Default)]
struct CloseStall(Mutex<Option<std::time::Duration>>);

#[cfg(feature = "test-util")]
impl Drop for CloseStall {
    fn drop(&mut self) {
        if let Some(d) = *self.0.get_mut().unwrap_or_else(PoisonError::into_inner) {
            std::thread::sleep(d);
        }
    }
}

impl std::fmt::Debug for StateMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateMachine").finish_non_exhaustive()
    }
}

impl StateMachine {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let db = Database::builder(path).open().map_err(io::Error::other)?;
        let ks = |name| {
            db.keyspace(name, KeyspaceCreateOptions::default)
                .map_err(io::Error::other)
        };
        let (data, meta, snapshot) = (ks("sm_data")?, ks("sm_meta")?, ks("sm_snapshot")?);
        let (events, _) = broadcast::channel(WATCH_BUFFER);
        Ok(Self {
            files: Arc::new(Files {
                closing: OnDrop::default(),
                db,
                data,
                meta,
                snapshot,
                #[cfg(feature = "test-util")]
                close_stall: CloseStall::default(),
                released: OnDrop::default(),
            }),
            snapshot_lock: Arc::default(),
            events,
            #[cfg(feature = "test-util")]
            stall: Arc::default(),
        })
    }

    /// Makes `apply` wait until `until` before it writes what it applies next. For tests.
    #[cfg(feature = "test-util")]
    pub(crate) fn stall_until(&self, until: tokio::time::Instant) {
        *self.stall.lock().unwrap_or_else(PoisonError::into_inner) = Some(until);
    }

    /// Makes the drop of the last clone take `by` longer once its database handles are gone, as
    /// a slow close would. For tests.
    #[cfg(feature = "test-util")]
    pub(crate) fn stall_close(&self, by: std::time::Duration) {
        *self
            .files
            .close_stall
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(by);
    }

    /// A receiver that completes once the last clone of this state machine is being dropped:
    /// nothing holds the database any more, and its close is about to run
    /// ([`StateMachine::released`] says when it has ended).
    pub fn closing(&self) -> oneshot::Receiver<()> {
        self.files.closing.receiver()
    }

    /// A receiver that completes once every clone of this state machine, and every snapshot
    /// view taken from it, is dropped and the database lock is free again.
    pub fn released(&self) -> oneshot::Receiver<()> {
        self.files.released.receiver()
    }

    /// How many clones of this state machine there are, this one included. For tests.
    #[cfg(feature = "test-util")]
    pub(crate) fn clones(&self) -> usize {
        Arc::strong_count(&self.files)
    }

    /// Reads a key from local state. Callers needing linearizability must first confirm
    /// leadership through Raft (see [`crate::Store::get`]).
    pub fn get(&self, key: &Key) -> io::Result<Option<Versioned>> {
        read(&self.files.db.snapshot(), &self.files.data, key.as_str())
    }

    /// Lists keys under `prefix` in key order, starting after `start_after`, at most `limit`.
    pub fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> io::Result<Vec<(Key, Versioned)>> {
        self.list_in(&self.files.db.snapshot(), prefix, start_after, limit)
    }

    /// [`Self::list`] within `limit` rows and `max_bytes` of keys and values
    /// ([`crate::Store::list_within`]).
    pub(crate) fn list_within(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        (limit, max_bytes): (usize, usize),
    ) -> io::Result<crate::Listed> {
        let view = self.files.db.snapshot();
        let mut rows = crate::Rows::new();
        let mut bytes = 0;
        for item in self.under(&view, prefix, start_after) {
            let (key, v) = item.and_then(|(k, v)| decode_entry(&k, &v))?;
            bytes += key.as_str().len() + v.value.len();
            if rows.len() == limit || (bytes > max_bytes && !rows.is_empty()) {
                return Ok(crate::Listed { rows, more: true });
            }
            rows.push((key, v));
        }
        Ok(crate::Listed { rows, more: false })
    }

    /// Every key under each of `prefixes` (in the order given, each in key order) and the index
    /// of the last entry applied, all from one view of the local state: the view reflects every
    /// entry up to that index and none after it.
    pub(crate) fn list_applied(
        &self,
        prefixes: &[Prefix],
    ) -> io::Result<(crate::Rows, Option<u64>)> {
        let view = self.files.db.snapshot();
        let applied = self.applied_in(&view)?;
        let mut out = Vec::new();
        for p in prefixes {
            out.extend(self.list_in(&view, p, None, usize::MAX)?);
        }
        Ok((out, applied))
    }

    /// Up to `limit` keys under `prefix` after `start_after`, and the index of the last entry
    /// applied, from one view of the local state ([`StateMachine::list_applied`], one page).
    pub(crate) fn list_applied_page(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> io::Result<(crate::Rows, Option<u64>)> {
        let view = self.files.db.snapshot();
        let applied = self.applied_in(&view)?;
        let rows = self.list_in(&view, prefix, start_after, limit)?;
        Ok((rows, applied))
    }

    /// `set` from one view of the local state, stopping at the first row over a bound
    /// ([`crate::Store::read_set`]): it holds at most [`MAX_SET_BYTES`] of keys and values and the
    /// one row it looks at. `step` runs after each key found and each row it loads (tests).
    pub(crate) fn read_set(
        &self,
        set: &ReadSet,
        mut step: impl FnMut(),
    ) -> Result<SetRead, StoreError> {
        let view = self.files.db.snapshot();
        // A replica that may answer a read has applied an entry.
        let index = self.applied_in(&view)?.ok_or(StoreError::Unavailable)?;
        let mut left = MAX_SET_BYTES;
        let mut take = |key: &Key, v: &Versioned| {
            step();
            left = left
                .checked_sub(key.as_str().len() + v.value.len())
                .ok_or(StoreError::SetTooLarge(SetBound::Bytes))?;
            Ok::<_, StoreError>(())
        };
        let mut keys = Vec::with_capacity(set.keys().len());
        for key in set.keys() {
            let found = read(&view, &self.files.data, key.as_str())?;
            if let Some(v) = &found {
                take(key, v)?;
            }
            keys.push(found);
        }
        let mut prefixes = Vec::with_capacity(set.prefixes().len());
        for prefix in set.prefixes() {
            let mut rows = crate::Rows::new();
            for item in self.under(&view, prefix, None) {
                if rows.len() == MAX_SET_ROWS {
                    return Err(StoreError::SetTooLarge(SetBound::Rows));
                }
                let (k, v) = item?;
                let (key, v) = decode_entry(&k, &v)?;
                take(&key, &v)?;
                rows.push((key, v));
            }
            prefixes.push(rows);
        }
        Ok(SetRead {
            keys,
            prefixes,
            index,
        })
    }

    fn list_in<R: Readable>(
        &self,
        view: &R,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> io::Result<Vec<(Key, Versioned)>> {
        self.under(view, prefix, start_after)
            .take(limit)
            .map(|item| item.and_then(|(k, v)| decode_entry(&k, &v)))
            .collect()
    }

    /// The stored rows under `prefix` in key order, after `start_after`, each loaded as it is
    /// taken: the key `p` itself, then the range of `p/...`. A range from `p` on would load every
    /// row of a sibling `p-x` too, which sorts between the two.
    fn under<R: Readable>(
        &self,
        view: &R,
        prefix: &Prefix,
        start_after: Option<&Key>,
    ) -> impl Iterator<Item = io::Result<(fjall::UserKey, fjall::UserValue)>> {
        let p = prefix.as_str();
        let own = if start_after.is_none_or(|a| a.as_str() < p) {
            view.get(&self.files.data, p).transpose()
        } else {
            None
        };
        // Every `p/...` sorts below `p0` ('0' follows '/'), so the scan is bounded; seek past
        // `start_after` instead of skipping one by one.
        let (mut start, end) = (format!("{p}/"), format!("{p}0"));
        if let Some(a) = start_after.filter(|a| a.as_str() > start.as_str()) {
            start = format!("{a}\0"); // smallest key strictly greater than `start_after`
        }
        let below = (start < end).then(|| view.range(&self.files.data, start..end));
        own.map(|v| v.map(|v| (p.into(), v)))
            .into_iter()
            .chain(below.into_iter().flatten().map(|item| item.into_inner()))
            .map(|row| row.map_err(io::Error::other))
            .inspect(|_| loaded_a_row())
    }

    /// Every key with its value, in key order, from one view of the local state.
    pub fn dump(&self) -> io::Result<Vec<(Key, Versioned)>> {
        let view = self.files.db.snapshot();
        let mut out = Vec::new();
        for item in view.iter(&self.files.data) {
            let (k, v) = item.into_inner().map_err(io::Error::other)?;
            out.push(decode_entry(&k, &v)?);
        }
        Ok(out)
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Signal> {
        self.events.subscribe()
    }

    /// Tells every watcher the store is closing.
    pub(crate) fn close(&self) {
        let _ = self.events.send(Signal::Closed);
    }

    /// `key` and the index of the last entry applied, from one view of the local state.
    pub(crate) fn get_applied(&self, key: &Key) -> io::Result<(Option<Versioned>, Option<u64>)> {
        let view = self.files.db.snapshot();
        let applied = self.applied_in(&view)?;
        Ok((read(&view, &self.files.data, key.as_str())?, applied))
    }

    /// The index of the last entry applied in `view` (`None` before the first).
    fn applied_in<R: Readable>(&self, view: &R) -> io::Result<Option<u64>> {
        let applied: Option<LogIdOf<TypeConfig>> = read(view, &self.files.meta, LAST_APPLIED_LOG)?;
        Ok(applied.map(|l| l.index()))
    }

    fn read_applied<R: Readable>(&self, view: &R) -> io::Result<SnapshotMetaOf<TypeConfig>> {
        Ok(SnapshotMetaOf::<TypeConfig> {
            last_log_id: read(view, &self.files.meta, LAST_APPLIED_LOG)?,
            last_membership: read(view, &self.files.meta, LAST_MEMBERSHIP)?.unwrap_or_default(),
        })
    }

    fn encode_data<R: Readable>(&self, view: &R) -> io::Result<Vec<u8>> {
        let mut kvs = BTreeMap::<String, Versioned>::new();
        for item in view.iter(&self.files.data) {
            let (k, v) = item.into_inner().map_err(io::Error::other)?;
            let k = String::from_utf8(k.to_vec())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            kvs.insert(k, deserialize(&v)?);
        }
        snapshot::encode(&kvs)
    }

    fn save_built_snapshot(
        &self,
        meta: &SnapshotMetaOf<TypeConfig>,
        data: &[u8],
    ) -> io::Result<()> {
        let _g = self
            .snapshot_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current: Option<SnapshotMetaOf<TypeConfig>> = read(
            &self.files.db.snapshot(),
            &self.files.snapshot,
            SNAPSHOT_META,
        )?;
        if current.is_some_and(|c| c.last_log_id > meta.last_log_id) {
            return Ok(());
        }
        let mut batch = self.files.db.batch().durability(Some(PersistMode::SyncAll));
        batch.insert(&self.files.snapshot, SNAPSHOT_META, serialize(meta)?);
        batch.insert(&self.files.snapshot, SNAPSHOT_DATA, data);
        batch.commit().map_err(io::Error::other)
    }

    fn install(&self, meta: &SnapshotMetaOf<TypeConfig>, data: Vec<u8>) -> io::Result<()> {
        let kvs = snapshot::decode(&data)?;
        // Snapshot data comes from another voter, which is trusted to be a voter and not to be
        // correct: refuse what the state machine would never hold, before anything is written.
        // (openraft ignores a snapshot at or below its committed log, and asserts, so its core
        // stops, on one whose log id contradicts its vote or its committed log. A snapshot
        // refused here stops this replica's core too: it is not just skipped.)
        let invalid = |e: String| io::Error::new(io::ErrorKind::InvalidData, e);
        let last_index = meta.last_log_id.as_ref().map(|l| l.index());
        for (position, (k, v)) in kvs.iter().enumerate() {
            if let Err(e) = Key::try_from(k.clone()) {
                // The key is another voter's data: its bytes are not quoted.
                let rule = match e {
                    KeyError::Empty => "a segment is empty",
                    KeyError::BadChar(_) => "a segment has a forbidden character",
                    KeyError::SegmentTooLong => "a segment is too long",
                    KeyError::TooLong => "the key is too long",
                };
                return Err(invalid(format!(
                    "snapshot refused: the key of entry {} is not valid: {rule}",
                    position + 1
                )));
            }
            if v.value.len() > MAX_VALUE_LEN {
                return Err(invalid(format!(
                    "snapshot refused: an entry's value is {} bytes, over the limit of {MAX_VALUE_LEN}",
                    v.value.len()
                )));
            }
            // A revision is the index of the entry that wrote it; none is past the snapshot.
            if Some(v.revision) > last_index {
                return Err(invalid(format!(
                    "snapshot refused: an entry's revision {} is past the snapshot's last log index {}",
                    v.revision,
                    last_index.map_or_else(|| "(none)".to_owned(), |i| i.to_string()),
                )));
            }
        }
        let _g = self
            .snapshot_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut batch = self.files.db.batch().durability(Some(PersistMode::SyncAll));
        for item in self.files.data.iter() {
            let key = item.key().map_err(io::Error::other)?;
            if !std::str::from_utf8(&key).is_ok_and(|k| kvs.contains_key(k)) {
                batch.remove(&self.files.data, key);
            }
        }
        for (k, v) in &kvs {
            batch.insert(&self.files.data, k.as_str(), serialize(v)?);
        }
        match &meta.last_log_id {
            Some(id) => batch.insert(&self.files.meta, LAST_APPLIED_LOG, serialize(id)?),
            None => batch.remove(&self.files.meta, LAST_APPLIED_LOG),
        }
        batch.insert(
            &self.files.meta,
            LAST_MEMBERSHIP,
            serialize(&meta.last_membership)?,
        );
        batch.insert(&self.files.snapshot, SNAPSHOT_META, serialize(meta)?);
        batch.insert(&self.files.snapshot, SNAPSHOT_DATA, data);
        batch.commit().map_err(io::Error::other)?;
        // Watchers cannot be told what changed key by key; make them re-list.
        let _ = self.events.send(Signal::Reset);
        Ok(())
    }
}

/// Counts the rows [`StateMachine::under`] loads, for the tests (`tests::ROWS_LOADED`).
fn loaded_a_row() {
    #[cfg(test)]
    tests::ROWS_LOADED.with(|n| n.set(n.get() + 1));
}

/// Decides a command against the current revision of its key.
fn decide(precondition: Precondition, current: Option<u64>) -> bool {
    match precondition {
        Precondition::None => true,
        Precondition::Absent => current.is_none(),
        Precondition::Revision(r) => current == Some(r),
    }
}

/// Writes made earlier in one apply call: `None` = deleted. Conditions must see them.
type Updates = BTreeMap<Key, Option<Versioned>>;

/// Stages a put (`Some`) or a delete (`None`) of `key` at `revision` into `updates`, and its
/// change into `group`; a delete of a key that is absent (`current`) changes nothing seen.
fn stage(
    updates: &mut Updates,
    group: &mut Vec<Event>,
    key: Key,
    value: Option<Vec<u8>>,
    current: Option<u64>,
    revision: u64,
) {
    match value {
        Some(value) => {
            let value = Arc::new(value);
            group.push(Event {
                key: key.clone(),
                revision,
                value: Some(value.clone()),
            });
            updates.insert(
                key,
                Some(Versioned {
                    revision,
                    value: value.as_ref().clone(),
                }),
            );
        }
        None => {
            if current.is_some() {
                group.push(Event {
                    key: key.clone(),
                    revision,
                    value: None,
                });
            }
            updates.insert(key, None);
        }
    }
}

impl StateMachine {
    /// The revision of `key` as of the entries staged in `updates` (`None`: absent).
    fn current(&self, updates: &Updates, key: &Key) -> io::Result<Option<u64>> {
        Ok(match updates.get(key) {
            Some(v) => v.as_ref().map(|v| v.revision),
            None => self.get(key)?.map(|v| v.revision),
        })
    }

    /// Decides the command of the entry at `revision` against the state before it (the database,
    /// then `updates`), and stages what it writes into `updates` and its changes into `group`.
    /// An error stops the apply, and with it this replica: a transaction of a version this
    /// release does not know, which it must never skip (its state would differ from the
    /// replicas that apply it).
    fn decide_command(
        &self,
        cmd: Command,
        revision: u64,
        updates: &mut Updates,
        group: &mut Vec<Event>,
    ) -> io::Result<Response> {
        let (key, value, precondition) = match cmd {
            Command::Put {
                key,
                value,
                precondition,
            } => (key, Some(value), precondition),
            Command::Delete { key, precondition } => (key, None, precondition),
            Command::Transaction(t) => return self.decide_transaction(t, revision, updates, group),
        };
        let current = self.current(updates, &key)?;
        // A delete of a missing key with no precondition succeeds as a no-op.
        if !decide(precondition, current) {
            return Ok(Response::PreconditionFailed { current });
        }
        stage(updates, group, key, value, current, revision);
        Ok(Response::Applied { revision })
    }

    /// A transaction, in two passes: every condition against the state before the entry, then,
    /// only if all hold, every operation. Nothing of a transaction that fails enters `updates`.
    fn decide_transaction(
        &self,
        t: Transaction,
        revision: u64,
        updates: &mut Updates,
        group: &mut Vec<Event>,
    ) -> io::Result<Response> {
        match t.check() {
            Ok(()) => {}
            Err(TransactionError::UnknownVersion(v)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "log entry {revision}: transaction version {v} is unknown to this \
                         release; this replica stops rather than skip it"
                    ),
                ));
            }
            Err(e) => {
                // Every replica decides the same: applied as nothing, the cluster stays up. A
                // correct leader never proposes one, and the peer transport refuses it.
                tracing::error!(index = revision, error = %e,
                    "a committed transaction breaks the rules of its version: applied as nothing");
                return Ok(Response::Invalid {
                    reason: e.to_string(),
                });
            }
        }
        let mut failed = Vec::new();
        for (position, c) in t.conditions.iter().enumerate() {
            let current = self.current(updates, c.key())?;
            if !c.holds(current) {
                failed.push(FailedCondition { position, current });
            }
        }
        if !failed.is_empty() {
            return Ok(Response::ConditionFailed { failed });
        }
        for op in t.operations {
            let (key, value) = match op {
                Operation::Put { key, value } => (key, Some(value)),
                Operation::Delete { key } => (key, None),
            };
            let current = self.current(updates, &key)?;
            stage(updates, group, key, value, current, revision);
        }
        group.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(Response::Applied { revision })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotData = Cursor<Vec<u8>>;
    type SnapshotBuilder = SnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> io::Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>)> {
        let a = self.read_applied(&self.files.db.snapshot())?;
        Ok((a.last_log_id, a.last_membership))
    }

    async fn apply<S>(&mut self, mut entries: S) -> io::Result<()>
    where
        S: Stream<Item = io::Result<EntryResponder<TypeConfig>>> + Unpin + openraft::OptionalSend,
    {
        let mut last_applied = None;
        let mut last_membership = None;
        // Writes made earlier in this batch: conditions and preconditions must see them.
        let mut updates = Updates::new();
        // The changes of each entry, one group per entry that changed something.
        let mut groups = Vec::new();
        let mut responses = Vec::new();

        while let Some((entry, responder)) = entries.try_next().await? {
            let log_id = entry.log_id();
            let revision = log_id.index();
            let response = match entry.payload {
                EntryPayload::Blank => Response::None,
                EntryPayload::Membership(m) => {
                    last_membership = Some(StoredMembershipOf::<TypeConfig>::new(Some(log_id), m));
                    Response::None
                }
                EntryPayload::Normal(cmd) => {
                    let mut group = Vec::new();
                    let response = self.decide_command(cmd, revision, &mut updates, &mut group)?;
                    if !group.is_empty() {
                        groups.push(group);
                    }
                    response
                }
            };
            last_applied = Some(log_id);
            if let Some(r) = responder {
                responses.push((r, response));
            }
        }

        let Some(last_applied) = last_applied else {
            return Ok(());
        };
        #[cfg(feature = "test-util")]
        {
            let until = self
                .stall
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(until) = until {
                tokio::time::sleep_until(until).await;
            }
        }
        let mut batch = self.files.db.batch().durability(Some(PersistMode::SyncAll));
        for (k, v) in &updates {
            match v {
                Some(v) => batch.insert(&self.files.data, k.as_str(), serialize(v)?),
                None => batch.remove(&self.files.data, k.as_str()),
            }
        }
        batch.insert(
            &self.files.meta,
            LAST_APPLIED_LOG,
            serialize(&last_applied)?,
        );
        if let Some(m) = &last_membership {
            batch.insert(&self.files.meta, LAST_MEMBERSHIP, serialize(m)?);
        }
        TypeConfig::spawn_blocking(move || batch.commit())
            .await?
            .map_err(io::Error::other)?;

        // Only after the batch is durable: notify watchers, then answer clients. Watchers first,
        // so that a write is in every watcher's queue before its writer learns it is done: a
        // watcher that takes what is queued after that write was answered has it (the
        // controller's node index relies on it to see writes made before a request). One signal
        // per entry: a watcher that lags does so between entries, never inside one.
        for g in groups {
            // No receivers is fine.
            let _ = self.events.send(Signal::Changes(g.into()));
        }
        for (r, resp) in responses {
            r.send(resp);
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> SnapshotBuilder {
        SnapshotBuilder {
            view: self.files.db.snapshot(),
            sm: self.clone(),
        }
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> io::Result<()> {
        let sm = self.clone();
        let meta = meta.clone();
        TypeConfig::spawn_blocking(move || sm.install(&meta, snapshot.into_inner())).await?
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> io::Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>> {
        let view = self.files.db.snapshot();
        let Some(meta) =
            read::<SnapshotMetaOf<TypeConfig>, _>(&view, &self.files.snapshot, SNAPSHOT_META)?
        else {
            return Ok(None);
        };
        let data = view
            .get(&self.files.snapshot, SNAPSHOT_DATA)
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "snapshot data missing"))?;
        // A stored snapshot this release cannot send (made before snapshot format versions, or by
        // a later release) is an error, not something to rebuild around: openraft reads it when
        // the replica starts, so the replica does not start.
        snapshot::body(&data).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the replica's stored snapshot: {e}"),
            )
        })?;
        Ok(Some(SnapshotOf::<TypeConfig, Self::SnapshotData> {
            meta,
            snapshot: Cursor::new(data.to_vec()),
        }))
    }
}

pub struct SnapshotBuilder {
    // The view comes first so it is dropped before `sm` can signal that the database is free.
    view: fjall::Snapshot,
    sm: StateMachine,
}

impl std::fmt::Debug for SnapshotBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotBuilder").finish_non_exhaustive()
    }
}

impl RaftSnapshotBuilder<TypeConfig> for SnapshotBuilder {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(&mut self) -> io::Result<SnapshotOf<TypeConfig, Self::SnapshotData>> {
        let sm = self.sm.clone();
        let view = self.view.clone();
        TypeConfig::spawn_blocking(move || {
            let started = std::time::Instant::now();
            let built = (|| {
                let meta = sm.read_applied(&view)?;
                let data = sm.encode_data(&view)?;
                sm.save_built_snapshot(&meta, &data)?;
                io::Result::Ok((meta, data))
            })();
            if let Ok((meta, data)) = &built {
                tracing::debug!(index = ?meta.last_log_id.as_ref().map(|l| l.index),
                    bytes = data.len(), took = ?started.elapsed(), "snapshot built");
            }
            // Release the view before the state machine handle (see `StateMachine`).
            drop(view);
            let (meta, data) = built?;
            Ok(SnapshotOf::<TypeConfig, Self::SnapshotData> {
                meta,
                snapshot: Cursor::new(data),
            })
        })
        .await?
    }
}

/// Decodes one stored key and value, revalidating the key.
fn decode_entry(k: &[u8], v: &[u8]) -> io::Result<(Key, Versioned)> {
    let key = std::str::from_utf8(k)
        .ok()
        .and_then(|s| Key::try_from(s.to_owned()).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid stored key"))?;
    Ok((key, deserialize(v)?))
}

fn read<T: DeserializeOwned, R: Readable>(
    view: &R,
    ks: &Keyspace,
    key: &str,
) -> io::Result<Option<T>> {
    view.get(ks, key)
        .map_err(io::Error::other)?
        .map(|b| deserialize(&b))
        .transpose()
}

fn serialize<T: Serialize>(v: &T) -> io::Result<Vec<u8>> {
    rmp_serde::to_vec_named(v).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn deserialize<T: DeserializeOwned>(b: &[u8]) -> io::Result<T> {
    rmp_serde::from_slice(b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::read_set::{MAX_SET_KEYS, MAX_SET_PREFIXES};
    use crate::types::{Condition, MAX_OPERATIONS};

    thread_local! {
        /// The rows loaded by scans on this thread, whether a caller sees them or not.
        pub(super) static ROWS_LOADED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// What `f` gives, and the rows it loaded.
    fn loading<T>(f: impl FnOnce() -> T) -> (T, usize) {
        ROWS_LOADED.set(0);
        let t = f();
        (t, ROWS_LOADED.get())
    }

    fn put_stored_snapshot(sm: &StateMachine, data: &[u8]) {
        let mut batch = sm.files.db.batch().durability(Some(PersistMode::SyncAll));
        batch.insert(
            &sm.files.snapshot,
            SNAPSHOT_META,
            serialize(&SnapshotMetaOf::<TypeConfig>::default()).unwrap(),
        );
        batch.insert(&sm.files.snapshot, SNAPSHOT_DATA, data);
        batch.commit().unwrap();
    }

    fn meta_at(index: Option<u64>) -> SnapshotMetaOf<TypeConfig> {
        SnapshotMetaOf::<TypeConfig> {
            last_log_id: index.map(|i| {
                LogIdOf::<TypeConfig>::new(
                    openraft::impls::leader_id_adv::LeaderId {
                        term: 1,
                        node_id: 1,
                    },
                    i,
                )
            }),
            ..Default::default()
        }
    }

    fn entry(revision: u64, len: usize) -> BTreeMap<String, Versioned> {
        BTreeMap::from([(
            "compute/orgs/acme".to_owned(),
            Versioned {
                revision,
                value: vec![7; len],
            },
        )])
    }

    /// Installs `kvs` at `index` into a fresh replica; returns the result and whether the replica
    /// is still empty (nothing stored, nothing applied).
    async fn install_into_fresh(
        kvs: &BTreeMap<String, Versioned>,
        index: Option<u64>,
    ) -> (io::Result<()>, bool) {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let r = sm
            .install_snapshot(&meta_at(index), Cursor::new(snapshot::encode(kvs).unwrap()))
            .await;
        let applied = sm
            .read_applied(&sm.files.db.snapshot())
            .unwrap()
            .last_log_id;
        (r, sm.dump().unwrap().is_empty() && applied.is_none())
    }

    /// A snapshot is refused, with nothing written, if a value is over the size limit; one at
    /// the limit is installed.
    #[tokio::test]
    async fn snapshot_with_an_oversized_value_is_refused() {
        let (r, untouched) = install_into_fresh(&entry(5, MAX_VALUE_LEN + 1), Some(10)).await;
        let e = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("over the limit"), "{e}");
        assert!(untouched);
        let (r, _) = install_into_fresh(&entry(5, MAX_VALUE_LEN), Some(10)).await;
        r.unwrap();
    }

    /// A revision is the index of the entry that wrote it, so none can be past the snapshot's
    /// last log index; one at it is fine.
    #[tokio::test]
    async fn snapshot_with_a_revision_past_its_last_log_index_is_refused() {
        let (r, untouched) = install_into_fresh(&entry(11, 1), Some(10)).await;
        let e = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("past the snapshot"), "{e}");
        assert!(untouched);
        let (r, _) = install_into_fresh(&entry(10, 1), Some(10)).await;
        r.unwrap();
    }

    /// Without a last log id nothing has been applied, so a snapshot may hold no entry; an empty
    /// one is fine.
    #[tokio::test]
    async fn snapshot_with_entries_but_no_last_log_id_is_refused() {
        let (r, untouched) = install_into_fresh(&entry(0, 1), None).await;
        let e = r.unwrap_err();
        assert!(e.to_string().contains("(none)"), "{e}");
        assert!(untouched);
        let (r, _) = install_into_fresh(&BTreeMap::new(), None).await;
        r.unwrap();
    }

    /// A key that does not validate is refused, with the rule and the entry's position, and
    /// without the key's own text.
    #[tokio::test]
    async fn snapshot_with_an_invalid_key_is_refused_without_quoting_it() {
        let v = Versioned {
            revision: 1,
            value: b"v".to_vec(),
        };
        let kvs = BTreeMap::from([
            ("compute/orgs/acme".to_owned(), v.clone()),
            ("compute/orgs/acme-SECRET".to_owned(), v),
        ]);
        let (r, untouched) = install_into_fresh(&kvs, Some(10)).await;
        let e = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let text = e.to_string();
        assert!(!text.contains("SECRET"), "{text}");
        assert!(
            text.contains("entry 2") && text.contains("forbidden character"),
            "{text}"
        );
        assert!(untouched);
    }

    fn one_key() -> BTreeMap<String, Versioned> {
        BTreeMap::from([(
            "compute/orgs/acme".to_owned(),
            Versioned {
                revision: 3,
                value: b"v".to_vec(),
            },
        )])
    }

    fn k(name: &str) -> Key {
        Key::new("compute", ["orgs", name]).unwrap()
    }

    fn put(name: &str, value: &str, precondition: Precondition) -> Command {
        Command::Put {
            key: k(name),
            value: value.as_bytes().to_vec(),
            precondition,
        }
    }

    fn txn(conditions: Vec<Condition>, operations: Vec<Operation>) -> Command {
        Command::Transaction(Transaction::new(conditions, operations))
    }

    fn op_put(name: &str, value: &str) -> Operation {
        Operation::Put {
            key: k(name),
            value: value.as_bytes().to_vec(),
        }
    }

    fn op_del(name: &str) -> Operation {
        Operation::Delete { key: k(name) }
    }

    fn at(name: &str, revision: u64) -> Condition {
        Condition::Revision {
            key: k(name),
            revision,
        }
    }

    /// Applies `cmds` in one apply call, at the log indexes from `first` on.
    async fn apply_at(sm: &mut StateMachine, first: u64, cmds: Vec<Command>) -> io::Result<()> {
        let entries: Vec<io::Result<EntryResponder<TypeConfig>>> = cmds
            .into_iter()
            .zip(first..)
            .map(|(cmd, i)| {
                let log_id = meta_at(Some(i)).last_log_id.unwrap();
                Ok((
                    openraft::alias::EntryOf::<TypeConfig> {
                        log_id,
                        payload: EntryPayload::Normal(cmd),
                    },
                    None,
                ))
            })
            .collect();
        sm.apply(futures::stream::iter(entries)).await
    }

    /// What the state machine answers to `cmd` at `revision` against its stored state, and the
    /// changes it would publish (nothing is written).
    fn decide_alone(sm: &StateMachine, cmd: Command, revision: u64) -> (Response, Vec<Event>) {
        let mut group = Vec::new();
        let r = sm
            .decide_command(cmd, revision, &mut Updates::new(), &mut group)
            .unwrap();
        (r, group)
    }

    /// Keys with their revisions and values.
    fn rows(sm: &StateMachine) -> Vec<(String, u64, String)> {
        sm.dump()
            .unwrap()
            .into_iter()
            .map(|(key, v)| {
                let name = key.as_str().rsplit('/').next().unwrap().to_owned();
                (name, v.revision, String::from_utf8(v.value).unwrap())
            })
            .collect()
    }

    /// Every group of changes published so far: (key, revision, value) each.
    fn published(rx: &mut broadcast::Receiver<Signal>) -> Vec<Vec<(String, u64, Option<String>)>> {
        let mut out = Vec::new();
        while let Ok(s) = rx.try_recv() {
            let Signal::Changes(g) = s else { continue };
            out.push(
                g.iter()
                    .map(|e| {
                        let name = e.key.as_str().rsplit('/').next().unwrap().to_owned();
                        let v = e
                            .value
                            .as_ref()
                            .map(|v| String::from_utf8(v.to_vec()).unwrap());
                        (name, e.revision, v)
                    })
                    .collect(),
            );
        }
        out
    }

    fn row(name: &str, revision: u64, value: &str) -> (String, u64, String) {
        (name.to_owned(), revision, value.to_owned())
    }

    fn change(name: &str, revision: u64, value: Option<&str>) -> (String, u64, Option<String>) {
        (name.to_owned(), revision, value.map(str::to_owned))
    }

    fn at_path(path: &str) -> Key {
        Key::try_from(path.to_owned()).unwrap()
    }

    fn put_at(path: &str, value: Vec<u8>) -> Command {
        Command::Put {
            key: at_path(path),
            value,
            precondition: Precondition::None,
        }
    }

    fn set(keys: &[&str], prefixes: &[&str]) -> ReadSet {
        ReadSet::new(
            keys.iter().map(|k| at_path(k)).collect(),
            prefixes.iter().map(|p| Prefix::from(&at_path(p))).collect(),
        )
        .unwrap()
    }

    /// One entry that changes every part of a set, applied once the set's first key was read:
    /// the answer is whole as of before it, its index too; the next read is whole as of after it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_write_between_two_parts_of_a_set_is_not_seen_by_either() {
        a_set_is_of_one_view_while(|sm, new| {
            let put = |path: &str| Operation::Put {
                key: at_path(path),
                value: b"new".to_vec(),
            };
            let all = Transaction::new(vec![], new.iter().map(|p| put(p)).collect());
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(apply_at(sm, 5, vec![Command::Transaction(all)]))
                    .unwrap();
            });
        })
        .await;
    }

    /// The same of a snapshot installed then, which replaces every row.
    #[tokio::test]
    async fn a_snapshot_installed_between_two_parts_of_a_set_is_not_seen_by_either() {
        a_set_is_of_one_view_while(|sm, new| {
            let at_5 = |p: &&str| {
                let v = Versioned {
                    value: b"new".to_vec(),
                    revision: 5,
                };
                ((*p).to_owned(), v)
            };
            let kvs = new.iter().map(at_5).collect();
            sm.install(&meta_at(Some(5)), snapshot::encode(&kvs).unwrap())
                .unwrap();
        })
        .await;
    }

    /// `change` writes "new" at the paths it is given, as of index 5, in the middle of a read.
    async fn a_set_is_of_one_view_while(change: impl FnOnce(&mut StateMachine, &[&str])) {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let old = ["s/a", "s/b", "s/p/1", "s/q/1"].map(|k| put_at(k, b"old".to_vec()));
        apply_at(&mut sm, 1, old.into()).await.unwrap();
        let asked = set(&["s/a", "s/b", "s/c"], &["s/p", "s/q"]);
        let new = ["s/a", "s/b", "s/c", "s/p/1", "s/p/2", "s/q/1"];
        let mut change = Some(change);
        let mut writer = sm.clone();
        let read = sm
            .read_set(&asked, || {
                if let Some(change) = change.take() {
                    change(&mut writer, &new);
                }
            })
            .unwrap();
        assert!(change.is_none(), "nothing was written during the read");
        let values = |read: &SetRead| {
            let text = |v: &Versioned| String::from_utf8(v.value.clone()).unwrap();
            let keys: Vec<_> = read.keys.iter().map(|v| v.as_ref().map(text)).collect();
            let rows = |p: &crate::Rows| p.iter().map(|(_, v)| text(v)).collect::<Vec<_>>();
            (keys, read.prefixes.iter().map(rows).collect::<Vec<_>>())
        };
        let (o, n) = (|| "old".to_owned(), || "new".to_owned());
        assert_eq!(read.index, 4);
        assert_eq!(
            values(&read),
            (vec![Some(o()), Some(o()), None], vec![vec![o()], vec![o()]])
        );
        let after = sm.read_set(&asked, || {}).unwrap();
        assert_eq!(after.index, 5);
        assert_eq!(
            values(&after),
            (
                vec![Some(n()), Some(n()), Some(n())],
                vec![vec![n(), n()], vec![n()]]
            )
        );
    }

    /// The bounds of a set's read, each at its value and one past it, and the reading stopped
    /// there: of many rows over a bound, no more are taken than the bound's, and no more loaded
    /// than those and the one past it.
    #[tokio::test]
    async fn a_set_over_a_bound_is_refused_whole_and_read_no_further() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let read = |sm: &StateMachine, asked: &ReadSet| {
            let mut loaded = 0;
            (sm.read_set(asked, || loaded += 1), loaded)
        };
        let lens = |r: Result<SetRead, StoreError>| -> Vec<usize> {
            r.unwrap().prefixes.iter().map(Vec::len).collect()
        };
        let over = |r: Result<SetRead, StoreError>, bound: SetBound| {
            assert!(
                matches!(r, Err(StoreError::SetTooLarge(b)) if b == bound),
                "{r:?}"
            );
        };

        let small = |i: usize| put_at(&format!("s/rows/{i:04}"), b"v".to_vec());
        let full = (0..MAX_SET_ROWS).map(small).collect();
        apply_at(&mut sm, 1, full).await.unwrap();
        // The bound is each prefix's: the same one twice is two full ones.
        let (r, loaded) = read(&sm, &set(&[], &["s/rows", "s/rows"]));
        assert_eq!(lens(r), [MAX_SET_ROWS, MAX_SET_ROWS]);
        assert_eq!(loaded, 2 * MAX_SET_ROWS);
        let more = (MAX_SET_ROWS..2 * MAX_SET_ROWS).map(small).collect();
        apply_at(&mut sm, 1000, more).await.unwrap();
        let ((r, loaded), scanned) = loading(|| read(&sm, &set(&[], &["s/rows"])));
        over(r, SetBound::Rows);
        assert_eq!(loaded, MAX_SET_ROWS);
        assert_eq!(scanned, MAX_SET_ROWS + 1);

        // Two rows and a key of exactly the bound together, keys counted.
        let half = MAX_SET_BYTES / 2;
        let key = put_at("s/key", vec![7; 10]);
        let first = put_at("s/big/1", vec![1; half - "s/big/1".len()]);
        let second = |more: usize| {
            let rest = half - "s/big/2".len() - "s/key".len() - 10;
            put_at("s/big/2", vec![2; rest + more])
        };
        apply_at(&mut sm, 2000, vec![key, first, second(0)])
            .await
            .unwrap();
        let asked = set(&["s/key"], &["s/big"]);
        let (r, _) = read(&sm, &asked);
        assert_eq!(lens(r), [2]);
        apply_at(&mut sm, 2010, vec![second(1)]).await.unwrap();
        over(read(&sm, &asked).0, SetBound::Bytes);
        let many = (3..9).map(|i| put_at(&format!("s/big/{i}"), vec![3; half / 2]));
        apply_at(&mut sm, 2020, many.collect()).await.unwrap();
        let ((r, loaded), scanned) = loading(|| read(&sm, &asked));
        over(r, SetBound::Bytes);
        assert_eq!(loaded, 3);
        assert_eq!(scanned, 2, "the key is not scanned");
        // Of keys alone too.
        let (r, loaded) = read(&sm, &set(&["s/big/1"; MAX_SET_KEYS], &[]));
        over(r, SetBound::Bytes);
        assert_eq!(loaded, 3);
    }

    /// The rows of siblings that sort between `p` and `p/` (`p-x`) are not loaded by a
    /// scan of `p`, whatever their number: a listing, a page of one, and a set's read.
    #[tokio::test]
    async fn a_scan_loads_no_row_of_a_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let siblings = (0..200).flat_map(|i| [format!("s/p-{i}"), format!("s/p-{i}/r")]);
        let own = ["s/p", "s/p/1", "s/p/2", "s/p0", "s/o"].map(String::from);
        let all = siblings.chain(own);
        let all = all.map(|p| put_at(&p, b"v".to_vec())).collect();
        apply_at(&mut sm, 1, all).await.unwrap();
        let p = Prefix::from(&at_path("s/p"));
        let paths = |rows: &crate::Rows| -> Vec<String> {
            rows.iter().map(|(k, _)| k.as_str().to_owned()).collect()
        };

        let (rows, loaded) = loading(|| sm.list(&p, None, usize::MAX).unwrap());
        assert_eq!(paths(&rows), ["s/p", "s/p/1", "s/p/2"]);
        assert_eq!(loaded, 3);
        for after in ["s/p", "s/p-5", "s/p-7/r"] {
            let (rows, loaded) = loading(|| sm.list(&p, Some(&at_path(after)), 1).unwrap());
            assert_eq!(paths(&rows), ["s/p/1"], "after {after}");
            assert_eq!(loaded, 1, "after {after}");
        }
        let (read, loaded) = loading(|| sm.read_set(&set(&[], &["s/p"]), || {}).unwrap());
        assert_eq!(paths(&read.prefixes[0]), ["s/p", "s/p/1", "s/p/2"]);
        assert_eq!(loaded, 3);
    }

    /// A listing after each key there is, under each prefix, is what a filter of every row gives,
    /// in the same order.
    #[tokio::test]
    async fn a_listing_after_any_key_is_the_rest_of_the_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let paths = [
            "s", "s-a", "s/o", "s/p", "s/p-x", "s/p-x/1", "s/p-y", "s/p/1", "s/p/1-a", "s/p/1/2",
            "s/p/2", "s/p0", "s/p0/1", "s/q/1", "t",
        ];
        let all = paths.map(|p| put_at(p, b"v".to_vec()));
        apply_at(&mut sm, 1, all.into()).await.unwrap();
        let dump = sm.dump().unwrap();
        for p in ["s", "s/p", "s/p/1", "s/q", "s/none"] {
            let under = |k: &Key| k.as_str() == p || k.as_str().starts_with(&format!("{p}/"));
            let afters = paths.map(|a| Some(at_path(a)));
            for after in afters.iter().chain([&None]) {
                let rest: Vec<_> = dump
                    .iter()
                    .filter(|(k, _)| under(k) && after.as_ref().is_none_or(|a| k > a))
                    .cloned()
                    .collect();
                let prefix = Prefix::from(&at_path(p));
                let listed = sm.list(&prefix, after.as_ref(), usize::MAX).unwrap();
                assert!(listed == rest, "{p} after {after:?}: {listed:?}");
            }
        }
    }

    /// Within every bound of rows and of bytes there is: the rows that are within both, the first
    /// whatever its bytes, and whether one follows. It loads one row more than it gives at most.
    #[tokio::test]
    async fn a_listing_within_bounds_ends_at_the_first_and_says_what_follows() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        // With their keys of five bytes: 9, 6, 13, 5 and 7.
        let lens = [
            ("s/p/1", 4),
            ("s/p/2", 1),
            ("s/p/3", 8),
            ("s/p/4", 0),
            ("s/p/5", 2),
        ];
        let mut all: Vec<_> = lens.map(|(p, len)| put_at(p, vec![7; len])).into();
        all.push(put_at("s/q", b"no".to_vec()));
        apply_at(&mut sm, 1, all).await.unwrap();
        let prefix = Prefix::from(&at_path("s/p"));
        let whole = sm.list(&prefix, None, 100).unwrap();
        for from in 0..=whole.len() {
            let after = from.checked_sub(1).map(|i| &whole[i].0);
            let rest = &whole[from..];
            for limit in 0..=6 {
                for bytes in 0..=42 {
                    let fit = |n: &usize| {
                        let sizes = rest[..*n].iter().map(|(_, v)| 5 + v.value.len());
                        *n <= limit && (*n <= 1 || sizes.sum::<usize>() <= bytes)
                    };
                    let given = (0..=rest.len()).rev().find(fit).unwrap();
                    let list = || sm.list_within(&prefix, after, (limit, bytes)).unwrap();
                    let (listed, loaded) = loading(list);
                    let want = crate::Listed {
                        rows: rest[..given].to_vec(),
                        more: given < rest.len(),
                    };
                    assert_eq!(listed, want, "from {from}: {limit} rows, {bytes} bytes");
                    assert!(loaded <= given + 1, "{loaded} loaded for {given}");
                }
            }
        }
    }

    /// A set names at most its bounds' keys and prefixes.
    #[test]
    fn a_set_of_too_many_keys_or_prefixes_is_not_made() {
        let of = |keys: usize, prefixes: usize| {
            ReadSet::new(
                vec![at_path("s/a"); keys],
                vec![Prefix::from(&at_path("s/p")); prefixes],
            )
        };
        assert!(of(MAX_SET_KEYS, MAX_SET_PREFIXES).is_ok());
        assert!(matches!(
            of(MAX_SET_KEYS + 1, 0),
            Err(StoreError::SetTooLarge(SetBound::Keys))
        ));
        assert!(matches!(
            of(0, MAX_SET_PREFIXES + 1),
            Err(StoreError::SetTooLarge(SetBound::Prefixes))
        ));
    }

    /// Each kind of condition, true and false, against the state before the entry; every failed
    /// condition is reported with its position and the key's revision then.
    #[tokio::test]
    async fn conditions_of_each_kind_hold_or_fail_with_their_positions() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        apply_at(
            &mut sm,
            1,
            vec![
                put("a", "1", Precondition::None),
                put("e", "2", Precondition::None),
                put("h", "3", Precondition::None),
            ],
        )
        .await
        .unwrap();
        let ok = txn(
            vec![
                Condition::Exists { key: k("a") },
                Condition::Absent { key: k("b") },
                at("e", 2),
            ],
            vec![op_put("c", "x")],
        );
        assert_eq!(
            decide_alone(&sm, ok, 4).0,
            Response::Applied { revision: 4 }
        );
        let failing = txn(
            vec![
                Condition::Exists { key: k("b") },
                at("e", 2),
                Condition::Absent { key: k("a") },
                at("h", 2),
                at("f", 1),
            ],
            vec![op_put("c", "x")],
        );
        let (r, group) = decide_alone(&sm, failing, 4);
        let failed = |position, current| FailedCondition { position, current };
        assert_eq!(
            r,
            Response::ConditionFailed {
                failed: vec![
                    failed(0, None),
                    failed(2, Some(1)),
                    failed(3, Some(3)),
                    failed(4, None)
                ]
            }
        );
        assert!(group.is_empty());
    }

    /// A transaction whose condition fails writes nothing and publishes nothing; the entry is
    /// still applied (its index).
    #[tokio::test]
    async fn nothing_is_written_and_nothing_published_when_a_condition_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        apply_at(&mut sm, 1, vec![put("a", "1", Precondition::None)])
            .await
            .unwrap();
        let mut rx = sm.subscribe();
        let failing = txn(
            vec![Condition::Absent { key: k("a") }],
            vec![op_put("b", "2"), op_del("a"), op_put("c", "3")],
        );
        apply_at(&mut sm, 2, vec![failing]).await.unwrap();
        assert_eq!(rows(&sm), vec![row("a", 1, "1")]);
        assert!(published(&mut rx).is_empty());
        assert_eq!(sm.applied_in(&sm.files.db.snapshot()).unwrap(), Some(2));
    }

    /// Every put of a transaction gets the entry's revision; a delete of an absent key changes
    /// nothing and publishes nothing; the changes are one group, in key order.
    #[tokio::test]
    async fn a_transactions_puts_share_its_revision_and_come_as_one_group() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        apply_at(&mut sm, 1, vec![put("d", "0", Precondition::None)])
            .await
            .unwrap();
        let mut rx = sm.subscribe();
        let t = txn(
            vec![],
            vec![
                op_put("c", "3"),
                op_del("absent"),
                op_put("a", "1"),
                op_del("d"),
            ],
        );
        apply_at(&mut sm, 2, vec![t]).await.unwrap();
        assert_eq!(rows(&sm), vec![row("a", 2, "1"), row("c", 2, "3")]);
        assert_eq!(
            published(&mut rx),
            vec![vec![
                change("a", 2, Some("1")),
                change("c", 2, Some("3")),
                change("d", 2, None)
            ]]
        );
        // Only deletes of absent keys: applied, no row, no group.
        let (r, group) = decide_alone(&sm, txn(vec![], vec![op_del("x"), op_del("y")]), 3);
        assert_eq!(r, Response::Applied { revision: 3 });
        assert!(group.is_empty());
    }

    /// In one apply call, entries are decided in log order: a transaction's conditions see the
    /// single writes before it, and the writes after it see the transaction's.
    #[tokio::test]
    async fn transactions_and_single_writes_in_one_apply_see_each_other_in_log_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let mut rx = sm.subscribe();
        apply_at(
            &mut sm,
            1,
            vec![
                put("x", "1", Precondition::Absent),
                txn(vec![at("x", 1)], vec![op_put("y", "2"), op_del("x")]),
                put("x", "3", Precondition::Absent),
                txn(
                    vec![Condition::Absent { key: k("y") }],
                    vec![op_put("z", "4")],
                ),
                txn(vec![at("y", 2), at("x", 3)], vec![op_put("w", "5")]),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            rows(&sm),
            vec![row("w", 5, "5"), row("x", 3, "3"), row("y", 2, "2")]
        );
        assert_eq!(
            published(&mut rx),
            vec![
                vec![change("x", 1, Some("1"))],
                vec![change("x", 2, None), change("y", 2, Some("2"))],
                vec![change("x", 3, Some("3"))],
                vec![change("w", 5, Some("5"))],
            ]
        );
    }

    /// A condition on a key the transaction does not write (#181's placement, Q182 a): it holds
    /// while that key is untouched, and two writes guarded by it both succeed; it fails after a
    /// put of the same value (a new revision), after a delete, and after a delete and a
    /// re-creation. The guarding key itself is never written by it and gets no event.
    #[tokio::test]
    async fn a_condition_on_a_key_the_transaction_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        apply_at(&mut sm, 1, vec![put("node", "uid-1", Precondition::Absent)])
            .await
            .unwrap();
        let mut rx = sm.subscribe();
        let guarded = |obj: &str, r| txn(vec![at("node", r)], vec![op_put(obj, "placed")]);
        apply_at(&mut sm, 2, vec![guarded("p1", 1), guarded("p2", 1)])
            .await
            .unwrap();
        assert_eq!(
            rows(&sm),
            vec![
                row("node", 1, "uid-1"),
                row("p1", 2, "placed"),
                row("p2", 3, "placed")
            ]
        );
        assert_eq!(
            published(&mut rx),
            vec![
                vec![change("p1", 2, Some("placed"))],
                vec![change("p2", 3, Some("placed"))]
            ]
        );
        let refused = |sm: &StateMachine, current| {
            let (r, group) = decide_alone(sm, guarded("p3", 1), 99);
            assert_eq!(
                r,
                Response::ConditionFailed {
                    failed: vec![FailedCondition {
                        position: 0,
                        current
                    }]
                }
            );
            assert!(group.is_empty());
        };
        // The same value again: a new revision.
        apply_at(&mut sm, 4, vec![put("node", "uid-1", Precondition::None)])
            .await
            .unwrap();
        refused(&sm, Some(4));
        apply_at(
            &mut sm,
            5,
            vec![Command::Delete {
                key: k("node"),
                precondition: Precondition::None,
            }],
        )
        .await
        .unwrap();
        refused(&sm, None);
        apply_at(&mut sm, 6, vec![put("node", "uid-1", Precondition::Absent)])
            .await
            .unwrap();
        refused(&sm, Some(6));
        assert_eq!(
            decide_alone(&sm, guarded("p3", 6), 7).0,
            Response::Applied { revision: 7 }
        );
    }

    /// An entry of a transaction version this release does not know stops the apply (and with it
    /// the replica): nothing of the call is written, the entries before it in the same call
    /// included, and the applied index does not move. It is never skipped.
    #[tokio::test]
    async fn a_transaction_of_an_unknown_version_stops_the_apply() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        apply_at(&mut sm, 1, vec![put("a", "1", Precondition::None)])
            .await
            .unwrap();
        let mut rx = sm.subscribe();
        let mut later = Transaction::new(vec![], vec![op_put("b", "2")]);
        later.version = 2;
        let e = apply_at(
            &mut sm,
            2,
            vec![
                put("c", "3", Precondition::None),
                Command::Transaction(later),
            ],
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(
            e.to_string().contains("transaction version 2 is unknown"),
            "{e}"
        );
        assert_eq!(rows(&sm), vec![row("a", 1, "1")]);
        assert_eq!(sm.applied_in(&sm.files.db.snapshot()).unwrap(), Some(1));
        assert!(published(&mut rx).is_empty());
    }

    /// A committed version 1 transaction that breaks a rule is applied as nothing and answered
    /// invalid (no key, no value in the answer); the replica goes on, and applies what follows.
    #[tokio::test]
    async fn a_version_1_transaction_that_breaks_a_rule_is_applied_as_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let mut rx = sm.subscribe();
        let twice = txn(
            vec![],
            vec![op_put("a", "secret-1"), op_put("a", "secret-2")],
        );
        assert_eq!(
            decide_alone(&sm, twice.clone(), 1).0,
            Response::Invalid {
                reason: "a key twice among a transaction's operations".into()
            }
        );
        let empty = txn(vec![Condition::Absent { key: k("a") }], vec![]);
        let too_many = txn(
            vec![],
            (0..=MAX_OPERATIONS)
                .map(|i| op_del(&format!("d{i}")))
                .collect(),
        );
        // Over the byte limit with lists within theirs: such an entry decodes (only the lists are
        // bounded while decoding), so only the rule at apply keeps it out.
        let half = crate::types::MAX_TRANSACTION_BYTES / 2;
        let too_big = txn(
            vec![],
            ["e", "f"]
                .iter()
                .map(|n| Operation::Put {
                    key: k(n),
                    value: vec![7; half],
                })
                .collect(),
        );
        let entry = too_big.clone();
        let decoded: Command =
            rmp_serde::from_slice(&rmp_serde::to_vec_named(&entry).unwrap()).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(
            decide_alone(&sm, too_big.clone(), 1).0,
            Response::Invalid {
                reason: TransactionError::TooLarge.to_string()
            }
        );
        apply_at(
            &mut sm,
            1,
            vec![
                twice,
                empty,
                too_many,
                put("b", "1", Precondition::None),
                too_big,
            ],
        )
        .await
        .unwrap();
        assert_eq!(rows(&sm), vec![row("b", 4, "1")]);
        assert_eq!(published(&mut rx), vec![vec![change("b", 4, Some("1"))]]);
    }

    /// A snapshot stored by a release before format versions is an error when read (the replica
    /// does not start), and one received in that format is not installed.
    #[tokio::test]
    async fn unversioned_snapshots_are_neither_served_nor_installed() {
        let dir = tempfile::tempdir().unwrap();
        let mut sm = StateMachine::open(dir.path()).unwrap();
        let old = rmp_serde::to_vec_named(&one_key()).unwrap();

        put_stored_snapshot(&sm, &old);
        let e = sm.get_current_snapshot().await.unwrap_err();
        assert!(e.to_string().contains("no format version"), "{e}");
        let mut later = snapshot::encode(&one_key()).unwrap();
        later[snapshot::MAGIC.len()] = snapshot::VERSION + 1;
        put_stored_snapshot(&sm, &later);
        let e = sm.get_current_snapshot().await.unwrap_err();
        assert!(e.to_string().contains("format 2"), "{e}");
        let current = snapshot::encode(&one_key()).unwrap();
        put_stored_snapshot(&sm, &current);
        let got = sm.get_current_snapshot().await.unwrap().unwrap();
        assert_eq!(got.snapshot.into_inner(), current);

        let meta = meta_at(Some(3));
        let e = sm
            .install_snapshot(&meta, Cursor::new(old))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("no format version"), "{e}");
        assert!(sm.dump().unwrap().is_empty());
        sm.install_snapshot(&meta, Cursor::new(current))
            .await
            .unwrap();
        assert_eq!(sm.dump().unwrap().len(), 1);
    }
}
