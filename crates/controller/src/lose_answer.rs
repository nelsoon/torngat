//! A store for the tests that loses an answer.
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use torngat_store::{
    Key, Kv, Leadership, NodeId, Precondition, Prefix, Rows, Store, StoreError, Transaction,
    Versioned,
};

/// The store, with the answer of its next transaction lost: the transaction lands, its
/// caller is told `Unavailable`.
#[derive(Clone)]
pub(crate) struct LoseAnswer {
    pub(crate) store: Store,
    pub(crate) lose: Arc<AtomicBool>,
    /// The prefixes listed, in order.
    pub(crate) listed: Arc<Mutex<Vec<Prefix>>>,
}

impl Leadership for LoseAnswer {
    fn id(&self) -> NodeId {
        self.store.id()
    }
    fn known_leader(&self) -> Option<NodeId> {
        self.store.known_leader()
    }
}

impl Kv for LoseAnswer {
    async fn get(&self, key: &Key) -> Result<Option<Versioned>, StoreError> {
        self.store.get(key).await
    }
    async fn list(
        &self,
        prefix: &Prefix,
        start_after: Option<&Key>,
        limit: usize,
    ) -> Result<Rows, StoreError> {
        self.listed.lock().unwrap().push(prefix.clone());
        self.store.list(prefix, start_after, limit).await
    }
    async fn read_prefixes(&self, prefixes: &[Prefix]) -> Result<(Rows, Option<u64>), StoreError> {
        self.store.read_prefixes(prefixes).await
    }
    async fn put(
        &self,
        key: Key,
        value: Vec<u8>,
        precondition: Precondition,
    ) -> Result<u64, StoreError> {
        self.store.put(key, value, precondition).await
    }
    async fn delete(&self, key: Key, precondition: Precondition) -> Result<u64, StoreError> {
        self.store.delete(key, precondition).await
    }
    async fn transact(&self, txn: Transaction) -> Result<u64, StoreError> {
        let r = self.store.transact(txn).await;
        if self.lose.swap(false, Ordering::SeqCst) {
            r?;
            return Err(StoreError::Unavailable);
        }
        r
    }
    async fn confirm_leader(&self) -> Result<(), StoreError> {
        self.store.confirm_leader().await
    }
}
