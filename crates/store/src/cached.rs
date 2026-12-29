//! A value of the store kept for a bounded time: a setting that every request looks at (the TPM
//! vendor roots) is read linearizably once and then served from
//! memory for at most [`MAX_AGE`], instead of asking the leader at each request.
//!
//! What a reader gets is the value as of a linearizable read that began at most [`MAX_AGE`]
//! before (so a change is seen everywhere within that bound), or an error, never an older value.
//! Past the bound the value is read again, one read at a time whoever asks:
//! - while reads succeed, a [`Cached`] asks the leader at most once per [`MAX_AGE`], whatever the
//!   request rate;
//! - a read that fails keeps nothing, and its error is the answer of every caller that was
//!   already waiting when it ended; only a caller that comes after it starts another read. So
//!   while the store does not answer, a caller waits for at most the read in progress when it
//!   came and one of its own (each bounded by the store's `READ_TIMEOUT`), never for a queue of
//!   failing reads, and the store is asked about once per read's duration.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use crate::{Key, Kv, StoreError};

/// How long a value read is served. Proposed starting value (design, not an owner decision): a
/// change of a cached setting reaches every request within 5 s, and while reads succeed a stream
/// of requests, an unauthenticated flood included, makes at most one linearizable read of it per
/// 5 s.
pub const MAX_AGE: Duration = Duration::from_secs(5);

/// One key's value, decoded, kept for at most [`MAX_AGE`] (or the age given).
pub struct Cached<T> {
    key: Key,
    max_age: Duration,
    /// Reads ended so far, counted when they end.
    reads: AtomicU64,
    /// Held while a read is made, so that one read serves every caller waiting meanwhile.
    slot: tokio::sync::Mutex<Slot<T>>,
}

struct Slot<T> {
    /// The value, and when the read that gave it began.
    value: Option<(Instant, Arc<T>)>,
    /// The last read, if it failed: its number (of `reads`) and its error.
    failed: Option<(u64, StoreError)>,
}

/// The key only: never the value (a cached setting can be a secret's digest).
impl<T> std::fmt::Debug for Cached<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cached")
            .field("key", &self.key.as_str())
            .finish_non_exhaustive()
    }
}

/// `e` again, for each caller that shares one failed read.
fn again(e: &StoreError) -> StoreError {
    match e {
        StoreError::ValueTooLarge => StoreError::ValueTooLarge,
        StoreError::PreconditionFailed { current } => {
            StoreError::PreconditionFailed { current: *current }
        }
        StoreError::ConditionFailed { failed } => StoreError::ConditionFailed {
            failed: failed.clone(),
        },
        StoreError::InvalidTransaction(m) => StoreError::InvalidTransaction(m.clone()),
        StoreError::TransactionTooLarge => StoreError::TransactionTooLarge,
        StoreError::NotLeader { leader } => StoreError::NotLeader { leader: *leader },
        StoreError::WatchLagged => StoreError::WatchLagged,
        StoreError::Closed => StoreError::Closed,
        StoreError::Unavailable => StoreError::Unavailable,
        StoreError::Raft(m) => StoreError::Raft(m.clone()),
        StoreError::Io(e) => StoreError::Io(std::io::Error::new(e.kind(), e.to_string())),
        StoreError::Refused(m) => StoreError::Refused(m.clone()),
        StoreError::SetTooLarge(b) => StoreError::SetTooLarge(*b),
        StoreError::UidNotIssued => StoreError::UidNotIssued,
        StoreError::QuotaExceeded(over) => StoreError::QuotaExceeded(over.clone()),
        StoreError::QuotaUnreadable { layer, of } => StoreError::QuotaUnreadable {
            layer: layer.clone(),
            of: of.clone(),
        },
        StoreError::QuotaBusy => StoreError::QuotaBusy,
    }
}

impl<T> Cached<T> {
    /// `key`'s value, kept for at most [`MAX_AGE`].
    pub fn new(key: Key) -> Self {
        Self::with_max_age(key, MAX_AGE)
    }

    /// `key`'s value, kept for at most `max_age` (tests).
    pub fn with_max_age(key: Key, max_age: Duration) -> Self {
        Self {
            key,
            max_age,
            reads: AtomicU64::new(0),
            slot: tokio::sync::Mutex::new(Slot {
                value: None,
                failed: None,
            }),
        }
    }

    /// Drops the value kept: the next call reads again. For a writer of the key, after its write
    /// committed: a read in progress ends first (its value, which may be older than the write, is
    /// dropped too).
    pub async fn forget(&self) {
        self.slot.lock().await.value = None;
    }

    /// The value as of a linearizable read begun less than the maximum age ago, decoded by
    /// `decode` (`None`: no value under the key). An error when that read fails, or when the read
    /// that ended while this call waited failed (see the module's documentation).
    pub async fn get(
        &self,
        store: &impl Kv,
        decode: impl FnOnce(Option<&[u8]>) -> T,
    ) -> Result<Arc<T>, StoreError> {
        // Taken before the wait: a read that ends after it ended while this call waited.
        let seen = self.reads.load(Ordering::SeqCst);
        let mut slot = self.slot.lock().await;
        if let Some((at, v)) = slot.value.as_ref()
            && at.elapsed() < self.max_age
        {
            return Ok(v.clone());
        }
        if let Some((n, e)) = slot.failed.as_ref()
            && *n > seen
        {
            return Err(again(e));
        }
        // Taken before the read: the value is no older than this.
        let at = Instant::now();
        slot.value = None;
        let read = store.get(&self.key).await;
        let n = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        match read {
            Ok(read) => {
                let v = Arc::new(decode(read.as_ref().map(|v| v.value.as_slice())));
                slot.value = Some((at, v.clone()));
                slot.failed = None;
                Ok(v)
            }
            Err(e) => {
                slot.failed = Some((n, again(&e)));
                Err(e)
            }
        }
    }
}
