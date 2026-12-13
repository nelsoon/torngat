use std::sync::Arc;

use openraft::StorageError;
use openraft::testing::log::StoreBuilder;
use openraft::testing::log::Suite;
use openraft::type_config::TypeConfigExt;
use openraft_memstore::BlockConfig;
use openraft_memstore::MemStateMachine;
use openraft_memstore::TypeConfig;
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
