//! The rule on what the customers' API ([`Caller::Tenant`], #571) writes of an instance, a volume, an
//! image or a network, checked by the controller program beside the caller's lists.
//!
//! - The write says the exact state of the key it changes: its revision, or that nothing is there. A
//!   put is compared with what is stored at that revision. When the key is at another one, the
//!   answer is that the condition failed and nothing is sent: a revision is the number of a log
//!   entry and can be guessed, and what someone else then writes there was not compared.
//! - What it puts decodes as its key's kind and says its key's scope and name.
//! - A record written again keeps its uid and the time it was made.
//! - A new record says a uid that this program gave ([`crate::issued`]), once. That is checked whatever
//!   is stored, which may go before the write arrives.

use torngat_api::ObjectMeta;
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::network::Network;
use torngat_api::storage::Volume;
use torngat_store::{
    Condition, FailedCondition, Key, Operation, Precondition, Store, StoreError, Transaction,
    Versioned,
};
use uuid::Uuid;

use crate::issued::Spent;
use crate::record::{self, Scoped};
use crate::{Caller, Here, List, Seam};

/// The keyspaces of the four kinds.
const RECORDS: List = List {
    allowed: &["compute", "images", "network", "storage"],
    but: &[],
};

/// A put (or a delete, without a value) of a key.
pub(crate) struct Written<'a> {
    key: &'a Key,
    value: Option<&'a [u8]>,
    on: Option<On>,
}

/// The state of its key that a write is on.
enum On {
    Absent,
    /// This revision, by the transaction's condition of this position, or by the precondition of a
    /// write by itself.
    Revision(u64, Option<usize>),
}

impl<'a> Written<'a> {
    pub(crate) fn alone(key: &'a Key, value: Option<&'a [u8]>, on: &Precondition) -> Vec<Self> {
        let on = match on {
            Precondition::None => None,
            Precondition::Absent => Some(On::Absent),
            Precondition::Revision(r) => Some(On::Revision(*r, None)),
        };
        vec![Self { key, value, on }]
    }

    pub(crate) fn all_of(txn: &'a Transaction) -> Vec<Self> {
        let on = |key: &Key| {
            let mut conditions = txn.conditions.iter().enumerate();
            conditions.find_map(|(position, c)| match c {
                Condition::Absent { key: of } if of == key => Some(On::Absent),
                Condition::Revision { key: of, revision } if of == key => {
                    Some(On::Revision(*revision, Some(position)))
                }
                _ => None,
            })
        };
        let written = |o: &'a Operation| {
            let (key, value) = match o {
                Operation::Put { key, value } => (key, Some(value.as_slice())),
                Operation::Delete { key } => (key, None),
            };
            let on = on(key);
            Self { key, value, on }
        };
        txn.operations.iter().map(written).collect()
    }
}

/// The metadata of the record `bytes` at `key`, and whether it says another scope or name than the
/// key. `None`: it does not decode, or the key is of none of the four kinds.
fn metadata(key: &Key, bytes: &[u8]) -> Option<(ObjectMeta, bool)> {
    fn of<T: Scoped>(key: &Key, bytes: &[u8]) -> Option<(ObjectMeta, bool)> {
        let mut read = record::read::<T>(key, bytes).ok()?;
        Some((read.record.metadata().clone(), read.corrected))
    }
    match key.as_str().split('/').next()? {
        "compute" => of::<Instance>(key, bytes),
        "storage" => of::<Volume>(key, bytes),
        "images" => of::<Image>(key, bytes),
        "network" => of::<Network>(key, bytes),
        _ => None,
    }
}

/// What `key` holds, when that is at `revision`: this replica's copy says it without the leader, as
/// one revision has one value.
async fn held(store: &Store, key: &Key, revision: u64) -> Result<Option<Versioned>, StoreError> {
    let ours = crate::from_its_copy(store, key).await?.into_stale_value();
    match ours.filter(|v| v.revision == revision) {
        Some(v) => Ok(Some(v)),
        None => store.get(key).await,
    }
}

impl Seam {
    /// Checks `writes`, whose keys are on the caller's lists, against the rule. The uids of the records
    /// they make are spent from here on: the write's answer goes to [`crate::issued::Issued::settle`].
    pub(crate) async fn may_write_records(
        &self,
        h: &Here,
        writes: Vec<Written<'_>>,
    ) -> Result<Spent, StoreError> {
        let (mut uids, mut first) = (Vec::new(), None);
        if self.caller == Caller::Tenant {
            for w in writes {
                if RECORDS.holds_key(w.key.as_str()) {
                    let key = w.key;
                    if let Some(uid) = new_uid_of(&h.store, w).await? {
                        uids.push(uid);
                        first.get_or_insert(key);
                    }
                }
            }
        }
        let spent = h.issued.spend(&h.store, &uids);
        if let (Err(StoreError::UidNotIssued), Some(key)) = (&spent, first) {
            log_refusal(key, "uid");
        }
        spent
    }
}

/// One line for a write that is refused: its key (the first it makes, of several) and the part of the
/// rule it broke, never what it puts.
fn log_refusal(key: &Key, why: &str) {
    let key = key.as_str();
    tracing::warn!(key, why, "a write of the customers' API was refused");
}

/// The uid that `w` makes a record with; `None` for a write that makes none and passes the rule.
async fn new_uid_of(store: &Store, w: Written<'_>) -> Result<Option<Uuid>, StoreError> {
    let refused = |why: &str| {
        let key = w.key.as_str();
        log_refusal(w.key, why);
        Err(StoreError::Refused(format!(
            "the customers' API may not write {key} so: {why}"
        )))
    };
    let Some(on) = &w.on else {
        return refused("condition");
    };
    let Some(value) = w.value else {
        return Ok(None);
    };
    let Some((new, false)) = metadata(w.key, value) else {
        return refused("record");
    };
    let (revision, position) = match on {
        On::Absent => return Ok(Some(new.uid)),
        On::Revision(revision, position) => (*revision, *position),
    };
    let held = match held(store, w.key, revision).await? {
        Some(v) if v.revision == revision => v,
        other => {
            let current = other.map(|v| v.revision);
            return Err(match position {
                None => StoreError::PreconditionFailed { current },
                Some(position) => StoreError::ConditionFailed {
                    failed: vec![FailedCondition { position, current }],
                },
            });
        }
    };
    match metadata(w.key, &held.value) {
        Some((old, _)) if (old.uid, old.create_time) == (new.uid, new.create_time) => Ok(None),
        _ => refused("uid"),
    }
}
