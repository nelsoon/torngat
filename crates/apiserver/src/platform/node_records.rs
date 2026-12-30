//! What the server keeps of nodes apart from their records, read for one node or for a page of
//! them (#160).

use std::collections::{BTreeMap, BTreeSet};

use torngat_api::Name;
use torngat_api::node::Role;
use torngat_members::removal::{removal_key, removals_prefix};
use torngat_store::{Key, KeyError, Prefix, Versioned};

use super::members::member_err;
use super::nodes::{boot_record_key, identity_key};
use crate::{ApiError, AppState};

/// The records of some nodes, by key: a node without one of a kind has no entry. It can hold a few
/// of other nodes, which nothing asks for ([`read_together`]).
pub(crate) struct NodeRecords(BTreeMap<Key, Versioned>);

impl NodeRecords {
    /// The removal records of `compute` of the nodes `names`, then the last checks of their boots,
    /// then their identities, each kind by [`read_together`].
    pub(crate) async fn read(st: &AppState, names: &[&Name]) -> Result<Self, ApiError> {
        let internal = |e: KeyError| ApiError::Internal(e.to_string());
        let keys = |key: fn(&Name) -> Result<Key, ApiError>| {
            names
                .iter()
                .map(|n| key(n))
                .collect::<Result<BTreeSet<_>, _>>()
        };
        let removals = keys(|n| removal_key(n, Role::Compute).map_err(member_err))?;
        let mut found = BTreeMap::new();
        for (prefix, keys) in [
            (removals_prefix(), removals),
            (
                Prefix::new("platform", ["bootchecks"]),
                keys(boot_record_key)?,
            ),
            (
                Prefix::new("platform", ["nodeidentities"]),
                keys(identity_key)?,
            ),
        ] {
            read_together(st, &prefix.map_err(internal)?, keys, &mut found).await?;
        }
        Ok(Self(found))
    }

    /// The value of the record at `key`, one of a node this was read for.
    pub(crate) fn get(&self, key: &Key) -> Option<&[u8]> {
        self.0.get(key).map(|v| v.value.as_slice())
    }
}

/// Puts into `found` what is stored at each of `keys`, all under `prefix`: the first by a read of
/// its own (a range starts after a key, never at it), the others by one range read after it, of
/// at most as many rows as they are. Two reads, then, unless the range holds rows of other nodes
/// (nodes that are gone, or of another page: a removal's key sorts after that of `<node>-x`) and
/// is full before the last key: each key past its end is read alone. So at most one read for each
/// key and one more, and no more rows held than keys, whatever is stored. The notes of a page of
/// suspensions are read by it too.
pub(crate) async fn read_together(
    st: &AppState,
    prefix: &Prefix,
    mut keys: BTreeSet<Key>,
    found: &mut BTreeMap<Key, Versioned>,
) -> Result<(), ApiError> {
    let Some(first) = keys.pop_first() else {
        return Ok(());
    };
    if !keys.is_empty() {
        let limit = keys.len();
        let rows = st.seam.list(prefix, Some(&first), limit).await?;
        // A full answer says nothing of the keys after its last row; a shorter one is the end.
        let past = match rows.last() {
            Some((end, _)) if rows.len() == limit => keys.split_off(end),
            _ => BTreeSet::new(),
        };
        found.extend(rows);
        keys = past;
    }
    keys.insert(first);
    for k in keys {
        if !found.contains_key(&k)
            && let Some(v) = st.seam.get(&k).await?
        {
            found.insert(k, v);
        }
    }
    Ok(())
}
