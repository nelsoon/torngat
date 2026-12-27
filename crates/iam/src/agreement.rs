//! What an organization says of another, as it is stored: whether it lets its people in, and its own
//! out to it (#559). The two agree when one lets in and the other lets out.
//! No decision reads it yet.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;

use crate::Format;
use crate::record::{Misread, exactly, written};

/// Longest record as stored, in bytes: each fits, by whoever has the longest name.
pub const MAX_AGREEMENT_RECORD_LEN: usize = 2 * 1024;

/// Why what is stored is not read. For the log: it repeats nothing of what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AgreementDamage {
    #[error(transparent)]
    Misread(#[from] Misread),
    #[error("it states another organization than its key's")]
    AnotherName,
}

/// What one organization says of `organization`, at-rest format version 1: JSON with these fields
/// and no other. There is no uid in it: an organization's name is never given to another one, and to
/// look for the uid of one that is not there would tell that it is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredAgreement {
    pub v: Format,
    /// The name in its key too.
    pub organization: Name,
    /// That one's people may come in here.
    pub lets_in: bool,
    /// This one's people may go there.
    pub lets_out: bool,
    /// Who said it last, and when.
    #[serde(with = "time::serde::rfc3339")]
    pub update_time: OffsetDateTime,
    pub updated_by: String,
}

impl StoredAgreement {
    /// The record stored under the name `other`.
    pub fn decode(other: &str, value: &[u8]) -> Result<Self, AgreementDamage> {
        let read: Self = exactly(value, MAX_AGREEMENT_RECORD_LEN)?;
        if read.organization.as_str() != other {
            return Err(AgreementDamage::AnotherName);
        }
        Ok(read)
    }

    /// As stored; an error when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, AgreementDamage> {
        Ok(written(self, MAX_AGREEMENT_RECORD_LEN)?)
    }
}
