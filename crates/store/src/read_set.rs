//! One bounded read of several keys and prefixes from one view of the state (#556 R3-5b):
//! [`crate::Store::read_set`]. For a decision that rests on several records at once: the keys and
//! the rows are as of one log index, and a set over a bound is refused whole, never cut.

use crate::{Key, Prefix, Rows, StoreError, Versioned};

/// Most keys in one [`ReadSet`].
pub const MAX_SET_KEYS: usize = 16;

/// Most prefixes in one [`ReadSet`].
pub const MAX_SET_PREFIXES: usize = 8;

/// Most rows under each prefix of a [`ReadSet`].
pub const MAX_SET_ROWS: usize = 256;

/// Most bytes a [`ReadSet`] reads in all: the keys and the values of what it finds.
pub const MAX_SET_BYTES: usize = (2 << 20) + (256 << 10);

/// The bound of a [`ReadSet`] that was passed ([`StoreError::SetTooLarge`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetBound {
    #[error("more than {MAX_SET_KEYS} keys")]
    Keys,
    #[error("more than {MAX_SET_PREFIXES} prefixes")]
    Prefixes,
    #[error("more than {MAX_SET_ROWS} rows under a prefix")]
    Rows,
    #[error("more than {MAX_SET_BYTES} bytes of keys and values")]
    Bytes,
}

/// What one read asks: at most [`MAX_SET_KEYS`] keys and [`MAX_SET_PREFIXES`] prefixes, held to
/// by its one constructor. One named twice is read, answered and counted twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadSet {
    keys: Vec<Key>,
    prefixes: Vec<Prefix>,
}

impl ReadSet {
    /// The set, or [`StoreError::SetTooLarge`] when it names too many.
    pub fn new(keys: Vec<Key>, prefixes: Vec<Prefix>) -> Result<Self, StoreError> {
        if keys.len() > MAX_SET_KEYS {
            return Err(StoreError::SetTooLarge(SetBound::Keys));
        }
        if prefixes.len() > MAX_SET_PREFIXES {
            return Err(StoreError::SetTooLarge(SetBound::Prefixes));
        }
        Ok(Self { keys, prefixes })
    }

    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    pub fn prefixes(&self) -> &[Prefix] {
        &self.prefixes
    }
}

/// What a [`ReadSet`] found, whole, all of it as of `index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRead {
    /// Each key's value, in the order asked (`None`: no such key).
    pub keys: Vec<Option<Versioned>>,
    /// The rows under each prefix, in the order asked, each in key order.
    pub prefixes: Vec<Rows>,
    /// The last log entry applied in the view: what was read reflects every entry up to it and
    /// none after it.
    pub index: u64,
}
