//! Another organization that a service account may act in, as its own organization stores it (#559).
//! A decision about the account there reads it, with what that organization says.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::external::AccountReference;
use uuid::Uuid;

use crate::Format;
use crate::record::{Misread, exactly, written};

/// Longest record as stored, in bytes: each fits, by whoever has the longest name.
pub const MAX_ALLOWED_RECORD_LEN: usize = 2 * 1024;

/// That `account` may act in `organization`, at-rest format version 1: JSON with these fields and no
/// other.
///
/// The other organization has no uid in it, as in [`crate::StoredAgreement`]. The account has: one made
/// again under its name is another one, and what the other organization was told of the first is not its.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredAllowed {
    pub v: Format,
    /// The names in its key too.
    pub account: Name,
    pub organization: Name,
    pub account_uid: Uuid,
    pub reference: AccountReference,
    /// Who had the reference made, and when.
    #[serde(with = "time::serde::rfc3339")]
    pub reference_time: OffsetDateTime,
    pub reference_by: String,
}

impl StoredAllowed {
    /// The record stored for `account` and `organization`; `None` when it is not one that this version
    /// writes, or is another one's.
    pub fn decode(account: &str, organization: &str, value: &[u8]) -> Option<Self> {
        let read: Self = exactly(value, MAX_ALLOWED_RECORD_LEN).ok()?;
        let its_own = read.account.as_str() == account
            && read.organization.as_str() == organization
            && !read.account_uid.is_nil();
        its_own.then_some(read)
    }

    /// As stored; an error when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, Misread> {
        written(self, MAX_ALLOWED_RECORD_LEN)
    }
}
