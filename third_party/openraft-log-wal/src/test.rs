use std::cell::Cell;
use std::sync::Arc;

use openraft::EntryPayload;
use openraft::RaftLogReader;
use openraft::StorageError;
use openraft::alias::EntryOf;
use openraft::storage::IOFlushed;
use openraft::storage::RaftLogStorage;
use openraft::testing::log::StoreBuilder;
use openraft::testing::log::Suite;
use openraft::type_config::TypeConfigExt;
use openraft_memstore::BlockConfig;
use openraft_memstore::MemStateMachine;
use openraft_memstore::TypeConfig;
use raft_log::Config;
use serde::Deserialize;
use serde::Serialize;
use serde::Serializer;
use tempfile::TempDir;

use crate::WalLogStore;

/// Builds a `WalLogStore` in a fresh temporary directory.
///
/// The directory is returned as the guard `G`, so it lives as long as the test
/// and is removed after it.
struct WalStoreBuilder {}

impl StoreBuilder<TypeConfig, WalLogStore<TypeConfig>, Arc<MemStateMachine>, TempDir>
    for WalStoreBuilder
{
    async fn build(
        &self,
    ) -> Result<(TempDir, WalLogStore<TypeConfig>, Arc<MemStateMachine>), StorageError<TypeConfig>>
    {
        let temp_dir =
            TempDir::new().map_err(|e| StorageError::write(TypeConfig::err_from_error(&e)))?;

        let dir = temp_dir.path().display().to_string();
        let log_store = WalLogStore::open(dir)
            .map_err(|e| StorageError::write(TypeConfig::err_from_error(&e)))?;

        let sm = Arc::new(MemStateMachine::new(BlockConfig::default()));

        Ok((temp_dir, log_store, sm))
    }
}

#[test]
fn test_wal_log_store() {
    TypeConfig::run(async {
        Suite::test_all(WalStoreBuilder {}).await.unwrap();
    });
}

/// Polls `rx` until it completes (its sender dropped), for at most 10 s; whether it did.
fn completes(rx: &mut tokio::sync::oneshot::Receiver<()>) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if !matches!(
            rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    false
}

/// When the last clone is dropped (here on a thread of its own), `closing` fires before the log
/// is closed (its directory lock still held), and `released` once it is.
#[test]
fn closing_fires_before_the_close_and_released_after() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().display().to_string();
    let store = WalLogStore::<TypeConfig>::open(path.clone()).unwrap();
    let (mut closing, mut released) = (store.closing(), store.released());
    let gate = store.hold_close();
    let last = store.clone();
    drop(store);
    let dropper = std::thread::spawn(move || drop(last));
    assert!(
        completes(&mut closing),
        "closing did not fire before the close"
    );
    assert!(
        matches!(
            released.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ),
        "released fired before the close"
    );
    assert!(
        WalLogStore::<TypeConfig>::open(path.clone()).is_err(),
        "the log is still open"
    );
    drop(gate);
    dropper.join().unwrap();
    assert!(
        completes(&mut released),
        "released did not fire after the close"
    );
    drop(WalLogStore::<TypeConfig>::open(path).unwrap());
}

thread_local! {
    /// How often this thread encoded a [`Counted`].
    static ENCODED: Cell<u64> = const { Cell::new(0) };
}

/// An application's data that counts how often it is encoded.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
struct Counted(String);

impl Serialize for Counted {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        ENCODED.set(ENCODED.get() + 1);
        s.serialize_str(&self.0)
    }
}

impl std::fmt::Display for Counted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

openraft::declare_raft_types!(
    CountedConfig:
        D = Counted,
        R = (),
        NodeId = u64,
        Node = openraft::BasicNode,
);

const SMALL: u64 = 2_000;
const LARGE: u64 = 100;

/// Entry `index`: a small one, or from [`SMALL`] on a large one.
fn entry(index: u64) -> EntryOf<CountedConfig> {
    entry_of(index, if index < SMALL { 20 } else { 10_000 })
}

fn entry_of(index: u64, len: usize) -> EntryOf<CountedConfig> {
    EntryOf::<CountedConfig> {
        log_id: openraft::testing::log_id::<CountedConfig>(1, 1, index),
        payload: EntryPayload::Normal(Counted("x".repeat(len))),
    }
}

/// A cache that holds every small entry and few large ones, over files that close soon.
fn small_cache(dir: &TempDir) -> Config {
    let mut config = Config::new(dir.path().display());
    config.wal.chunk_max_records = Some(200);
    config.log_cache_capacity = Some(500_000);
    config
}

/// Appends `entries` and waits until they are on disk.
async fn append(log: &mut WalLogStore<CountedConfig>, entries: std::ops::Range<u64>) {
    append_all(log, entries.map(entry).collect()).await;
}

async fn append_all(log: &mut WalLogStore<CountedConfig>, entries: Vec<EntryOf<CountedConfig>>) {
    let (tx, rx) = CountedConfig::oneshot();
    log.append(entries, IOFlushed::signal(tx)).await.unwrap();
    rx.await.unwrap().unwrap();
}

/// A log in `dir` of many small entries and then large ones: each large one pushes many small ones
/// out of the cache at once, and `raft_log` then asks the size of every entry that stays.
async fn small_then_large(dir: &TempDir) -> WalLogStore<CountedConfig> {
    let mut log = WalLogStore::open_with_config(small_cache(dir)).unwrap();
    for start in (0..SMALL).step_by(100) {
        append(&mut log, start..start + 100).await;
    }
    for index in SMALL..SMALL + LARGE {
        append(&mut log, index..index + 1).await;
    }
    log
}

/// The cache let most entries go: it counts what they take, without encoding them.
async fn assert_cache_is_bounded(log: &WalLogStore<CountedConfig>) {
    let kept = log.cached_entries().await;
    assert!(kept < SMALL / 2, "{kept} entries kept");
}

/// An entry is encoded once, when it is written: never again for the cache, whatever it keeps.
#[test]
fn a_write_encodes_no_entry_that_the_cache_keeps() {
    CountedConfig::run(async {
        let dir = TempDir::new().unwrap();
        ENCODED.set(0);
        let log = small_then_large(&dir).await;
        assert_eq!(ENCODED.get(), SMALL + LARGE);
        assert_cache_is_bounded(&log).await;
    });
}

/// Opening a log encodes no entry, and every entry reads back, from the cache or from a closed
/// file.
#[test]
fn opening_a_log_encodes_no_entry() {
    CountedConfig::run(async {
        let dir = TempDir::new().unwrap();
        let log = small_then_large(&dir).await;
        let released = log.released();
        drop(log);
        let _ = released.await;

        ENCODED.set(0);
        let mut log = WalLogStore::<CountedConfig>::open_with_config(small_cache(&dir)).unwrap();
        assert_eq!(ENCODED.get(), 0);
        assert_cache_is_bounded(&log).await;
        let read = log.try_get_log_entries(..).await.unwrap();
        assert!(read.into_iter().eq((0..SMALL + LARGE).map(entry)));
    });
}

/// A read for replication ends at the entry that reaches its bound in bytes, never before the
/// first, from the cache and from a closed file.
#[test]
fn a_read_for_replication_is_bounded_in_bytes() {
    CountedConfig::run(async {
        const MIB: usize = 1 << 20;
        let dir = TempDir::new().unwrap();
        let mut log = WalLogStore::open_with_config(small_cache(&dir)).unwrap();
        let mut entries: Vec<_> = (0..6).map(|i| entry_of(i, MIB)).collect();
        entries.push(entry_of(6, 5 * MIB));
        entries.extend((7..300).map(|i| entry_of(i, 20)));
        append_all(&mut log, entries.clone()).await;
        for from_file in [false, true] {
            assert_eq!(log.cached_entries().await < 300, from_file);
            for (start, end, read) in [
                (0, 6, 4),
                (0, 2, 2),
                (4, 300, 3),
                (6, 300, 1),
                (7, 300, 293),
            ] {
                let got = log.limited_get_log_entries(start, end).await.unwrap();
                let start = start as usize;
                assert_eq!(got.len(), read, "{start}..{end}");
                assert!(got == entries[start..start + read]);
            }
            // The first file is closed by now: with one more entry, those in it leave the cache.
            if !from_file {
                append_all(&mut log, vec![entry_of(300, 20)]).await;
            }
        }
    });
}
