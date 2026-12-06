//! A value of the store kept for a bounded time: a setting that every request looks at (the
//! admin token's digest, the TPM vendor roots) is read linearizably once and then served from
//! memory for at most [`MAX_AGE`], instead of asking the leader at each request.
//!
//! What a reader gets is the value as of a linearizable read that began at most [`MAX_AGE`]
//! before (so a change is seen everywhere within that bound), or an error: past the bound the
//! value is read again, one read at a time whoever asks, and a read that fails is answered as an
//! error and keeps nothing (fail closed, never an older value). So whatever the request rate, a
//! [`Cached`] asks the leader at most once per [`MAX_AGE`] while its reads succeed.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::{Key, Store, StoreError};

/// How long a value read is served. Proposed starting value (design, not an owner decision): a
/// change of a cached setting reaches every request within 5 s, and a stream of requests, an
/// unauthenticated flood included, makes at most one linearizable read of it per 5 s.
pub const MAX_AGE: Duration = Duration::from_secs(5);

/// One key's value, decoded, kept for at most [`MAX_AGE`] (or the age given).
pub struct Cached<T> {
    key: Key,
    max_age: Duration,
    /// The value and when the read that gave it began. Held while a read is made, so that one
    /// read serves every caller waiting meanwhile.
    slot: tokio::sync::Mutex<Option<(Instant, Arc<T>)>>,
}

/// The key only: never the value (a cached setting can be a secret's digest).
impl<T> std::fmt::Debug for Cached<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cached")
            .field("key", &self.key.as_str())
            .finish_non_exhaustive()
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
            slot: tokio::sync::Mutex::new(None),
        }
    }

    /// The value as of a linearizable read begun less than the maximum age ago, decoded by
    /// `decode` (`None`: no value under the key). An error when that read fails.
    pub async fn get(
        &self,
        store: &Store,
        decode: impl FnOnce(Option<&[u8]>) -> T,
    ) -> Result<Arc<T>, StoreError> {
        let mut slot = self.slot.lock().await;
        if let Some((at, v)) = slot.as_ref()
            && at.elapsed() < self.max_age
        {
            return Ok(v.clone());
        }
        // Taken before the read: the value is no older than this.
        let at = Instant::now();
        *slot = None;
        let read = store.get(&self.key).await?;
        let v = Arc::new(decode(read.as_ref().map(|v| v.value.as_slice())));
        *slot = Some((at, v.clone()));
        Ok(v)
    }
}
