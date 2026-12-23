//! What is stored as JSON and read whole or not at all.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Why a record is not read. It repeats nothing of what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Misread {
    #[error("it is longer than its bound")]
    TooLong,
    #[error("it is of another version, or not the JSON value that is written")]
    Unreadable,
}

/// The record in `value`, of at most `max` bytes, if it is the JSON value that is written for it:
/// serde alone takes other forms too, such as an array of the fields in their order.
pub(crate) fn exactly<T: Serialize + DeserializeOwned>(
    value: &[u8],
    max: usize,
) -> Result<T, Misread> {
    if value.len() > max {
        return Err(Misread::TooLong);
    }
    let read = || {
        let record: T = serde_json::from_slice(value).ok()?;
        let stored: Value = serde_json::from_slice(value).ok()?;
        (serde_json::to_value(&record).ok()? == stored).then_some(record)
    };
    read().ok_or(Misread::Unreadable)
}

/// The value to store for `record`; an error when it is over `max` bytes, and so not read again.
pub(crate) fn written(record: &impl Serialize, max: usize) -> Result<Vec<u8>, Misread> {
    let value = serde_json::to_vec(record).map_err(|_| Misread::Unreadable)?;
    if value.len() > max {
        return Err(Misread::TooLong);
    }
    Ok(value)
}
