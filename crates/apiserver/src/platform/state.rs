//! The platform's state key, `iam/platform/state` (#557, R3-8g2): its revision says that who may do
//! what on the platform changed. Every write of what decides that (the platform's identity
//! providers, its role bindings and custom roles later) goes through [`write`], which puts the key again, but for a
//! stop while the state cannot be read; nothing else writes it. It is made by the first such write:
//! until then there is none, which the gate ([`crate::load`]) takes as it is, so a cluster made
//! before this has nothing to do.

use serde::{Deserialize, Serialize};
use torngat_store::{Condition, Key, Kv, Operation, StoreError, Transaction};

use crate::ApiError;
use crate::auth::Authorized;
use crate::auth::proof::answered;
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::handlers::store_key;
use crate::tenancy::unreadable;

/// At-rest format, version 1, JSON with no other field: `{"v":1}`. A value of another version or
/// shape is refused, by whoever reads it, and never written over.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformState {
    v: u32,
}

const VERSION: u32 = 1;

pub(crate) fn key() -> Result<Key, ApiError> {
    store_key("iam", &["platform", "state"])
}

/// Whether `value` is a state that this version reads.
pub(crate) fn is_whole(value: &[u8]) -> bool {
    // serde would read an array too, as the fields in their order.
    let read = value
        .starts_with(b"{")
        .then(|| serde_json::from_slice::<PlatformState>(value).ok());
    read.flatten().is_some_and(|s| s.v == VERSION)
}

/// Writes `operations` on `conditions` and puts the state key again, on the condition that it is as
/// this read it, and on what let the request write (`by`, [`crate::auth::proof`]): a role or a key
/// taken away meanwhile refuses it. When the state moved, another such write came between: tried
/// again, at most [`CAS_RETRIES`] times. Otherwise the store's own answer: a failed condition has its
/// position in `conditions`.
///
/// A state that cannot be read refuses the write, but one that only `stops` a provider, the
/// emergency stop: that is written on the condition that the state is still as it was read, and
/// leaves it so. The gate refuses every person on the platform until it is repaired
/// ([`crate::load`]).
pub(crate) async fn write(
    by: &Authorized,
    stops: bool,
    conditions: Vec<Condition>,
    operations: Vec<Operation>,
) -> Result<Result<u64, StoreError>, ApiError> {
    let guard = conditions.len();
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let key = key()?;
        let read = by.get(&key).await?;
        let whole = read.as_ref().is_none_or(|v| is_whole(&v.value));
        if !whole {
            // It logs it.
            let refused = unreadable(key.as_str(), "another version, or it does not decode");
            if !stops {
                return Err(refused);
            }
        }
        let as_read = match read {
            None => Condition::Absent { key: key.clone() },
            Some(v) => Condition::Revision {
                key: key.clone(),
                revision: v.revision,
            },
        };
        let (mut all, mut writes) = (conditions.clone(), operations.clone());
        all.push(as_read);
        if whole {
            let value = serde_json::to_vec(&PlatformState { v: VERSION })?;
            writes.push(Operation::Put { key, value });
        }
        match answered(by.transact(Transaction::new(all, writes)).await)? {
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().any(|f| f.position == guard) => {}
            done => return Ok(done),
        }
    }
    Err(ApiError::Aborted(
        "who may do what on the platform changed: try again".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Version 1, byte for byte. Added, never edited.
    #[test]
    fn the_platform_state_known_answer() {
        let state = serde_json::to_string(&PlatformState { v: VERSION });
        assert_eq!(state.ok().as_deref(), Some(r#"{"v":1}"#));
        assert!(is_whole(br#"{"v":1}"#));
        for bad in [r#"{"v":2}"#, r#"{"v":1,"x":1}"#, "{}", "[1]", "1", ""] {
            assert!(!is_whole(bad.as_bytes()), "{bad}");
        }
    }
}
