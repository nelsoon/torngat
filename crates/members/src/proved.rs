//! A write that rests on the decision of a request of the API: made only while what that decision
//! was made from is as it was read.

use torngat_store::{Condition, Key, Operation, Store, StoreError, Transaction};

/// Why [`put`] wrote nothing, but for the last, whose outcome can be unknown.
#[derive(Debug, thiserror::Error)]
pub enum PutError {
    /// The key is no longer at the revision read.
    #[error("the key changed")]
    Changed,
    /// The proof does not hold, whether the key changed or not: the request is to be decided again.
    #[error("what the request was decided from changed")]
    ProofMoved,
    #[error(transparent)]
    Store(StoreError),
}

/// Puts `value` over what `key` held at the revision `read` (`None`: where there was nothing), while
/// each condition of `proof` holds, in one write.
pub async fn put(
    store: &Store,
    key: Key,
    value: Vec<u8>,
    read: Option<u64>,
    proof: &[Condition],
) -> Result<(), PutError> {
    let at = key.clone();
    let as_read = match read {
        Some(revision) => Condition::Revision { key: at, revision },
        None => Condition::Absent { key: at },
    };
    let conditions = [as_read].into_iter().chain(proof.iter().cloned()).collect();
    let txn = Transaction::new(conditions, vec![Operation::Put { key, value }]);
    match store.transact(txn).await {
        Ok(_) => Ok(()),
        Err(StoreError::ConditionFailed { failed }) => {
            let moved = failed.iter().any(|f| f.position > 0);
            Err(if moved {
                PutError::ProofMoved
            } else {
                PutError::Changed
            })
        }
        Err(e) => Err(PutError::Store(e)),
    }
}
