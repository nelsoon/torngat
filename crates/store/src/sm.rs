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

use crate::key::{Key, KeyError, Prefix};
use crate::snapshot;
use crate::types::{Command, MAX_VALUE_LEN, Precondition, Response, TypeConfig, Versioned};

const LAST_APPLIED_LOG: &str = "last_applied_log";
const LAST_MEMBERSHIP: &str = "last_membership";
const SNAPSHOT_META: &str = "meta";
const SNAPSHOT_DATA: &str = "data";

/// Capacity of the change channel. A watcher that falls further behind is told it lagged and
/// must re-list.
pub const WATCH_BUFFER: usize = 4096;

/// A change applied to the store, published after it is durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub key: Key,
    pub revision: u64,
    /// `None` for a delete.
    pub value: Option<Arc<Vec<u8>>>,
}

/// What travels on the change channel.
#[derive(Debug, Clone)]
pub(crate) enum Signal {
    Change(Event),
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

    fn list_in<R: Readable>(
        &self,
        view: &R,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> io::Result<Vec<(Key, Versioned)>> {
        let mut out = Vec::new();
        if limit == 0 {
            return Ok(out);
        }
        let p = prefix.as_str().as_bytes();
        // Keys under `p` are `p` itself or `p/...`. They all sort below `p0` ('0' follows '/'),
        // so the scan is bounded; seek past `start_after` instead of skipping one by one.
        let mut end = p.to_vec();
        end.push(b'0');
        let start: Vec<u8> = match start_after {
            Some(s) if s.as_str().as_bytes() >= p => {
                let mut v = s.as_str().as_bytes().to_vec();
                v.push(0); // smallest key strictly greater than `start_after`
                v
            }
            _ => p.to_vec(),
        };
        if start >= end {
            return Ok(out);
        }
        for item in view.range(&self.files.data, start..end) {
            let (k, v) = item.into_inner().map_err(io::Error::other)?;
            // Cheap byte check first: `p-x` sorts inside the range but is a different segment.
            let under = k.len() == p.len() || k.get(p.len()) == Some(&b'/');
            if !under {
                continue;
            }
            out.push(decode_entry(&k, &v)?);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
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

/// Decides a command against the current revision of its key.
fn decide(precondition: Precondition, current: Option<u64>) -> bool {
    match precondition {
        Precondition::None => true,
        Precondition::Absent => current.is_none(),
        Precondition::Revision(r) => current == Some(r),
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
        // Writes made earlier in this batch: `None` = deleted. Preconditions must see them.
        let mut updates = BTreeMap::<Key, Option<Versioned>>::new();
        let mut events = Vec::new();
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
                    let key = cmd.key().clone();
                    let current = match updates.get(&key) {
                        Some(v) => v.as_ref().map(|v| v.revision),
                        None => self.get(&key)?.map(|v| v.revision),
                    };
                    let precondition = match &cmd {
                        Command::Put { precondition, .. }
                        | Command::Delete { precondition, .. } => *precondition,
                    };
                    // A delete of a missing key with no precondition succeeds as a no-op.
                    if !decide(precondition, current) {
                        Response::PreconditionFailed { current }
                    } else {
                        match cmd {
                            Command::Put { value, .. } => {
                                let value = Arc::new(value);
                                events.push(Event {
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
                            Command::Delete { .. } => {
                                if current.is_some() {
                                    events.push(Event {
                                        key: key.clone(),
                                        revision,
                                        value: None,
                                    });
                                }
                                updates.insert(key, None);
                            }
                        }
                        Response::Applied { revision }
                    }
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
        // controller's node index relies on it to see writes made before a request).
        for e in events {
            // No receivers is fine.
            let _ = self.events.send(Signal::Change(e));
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
