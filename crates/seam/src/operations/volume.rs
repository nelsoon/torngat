//! `Volume.DestroyKey` (owner's decision Q320 a).

use serde::{Deserialize, Deserializer, Serialize};
use torngat_api::storage::{Volume, VolumePhase};
use torngat_api::tenancy::SYSTEM_ORGANIZATION;
use torngat_api::{Name, Scope};
use torngat_keys::Wrapped;
use torngat_store::{Key, KeyError, Precondition, Prefix, Store, StoreError};
use uuid::Uuid;

use super::OpError;
use crate::project_key;
use crate::record::{self, Record};

/// The record of a volume's key, by the volume's uid (`keys/volumes/<uid>`): the key wrapped by
/// its project's key, until the volume is gone. At-rest format, unchanged.
///
/// It has no version. A version that changes what a record needs to be opened (another key than
/// `project_key`, or one more) must add a field for that: the end of a project of an older
/// controller does not decode such a record, so it stops and destroys nothing.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeKeyRecord {
    pub scope: Scope,
    pub name: Name,
    /// Project key that wraps it.
    pub project_key: Uuid,
    /// `None` once the volume is gone: no key is made for its uid again. Stored as `null`: a record
    /// without the field does not decode, as it would read as a key destroyed.
    #[serde(deserialize_with = "stated")]
    pub wrapped: Option<Wrapped>,
}

impl Record for VolumeKeyRecord {}

/// A field that must be there, `null` or not.
fn stated<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Wrapped>, D::Error> {
    Option::deserialize(d)
}

/// The key of a volume's key record (the controller's `keys::volume_key`).
fn volume_key(uid: Uuid) -> Result<Key, KeyError> {
    Key::new("keys", ["volumes", &uid.hyphenated().to_string()])
}

/// Where the key records of all volumes are (the controller's `keys::volume_keys`).
pub(super) fn volume_keys() -> Result<Prefix, KeyError> {
    Prefix::new("keys", ["volumes"])
}

/// How many times the records are read and the key record written again when the key record
/// changed between the two.
pub(super) const TRIES: usize = 8;

/// Whether `uid` is that of a volume of the platform or of its own organization, and `name` of `scope`
/// is a record that the customers' caller can write (#571), and so can give a uid that is not its own.
/// Asked before a first key record is made under `uid`, live or a tombstone: either would keep that
/// volume from a key of its own. It refuses no uid that only customers' records say.
///
/// Read after the record of `name`, so that no race is left: a volume's uid is random and made with
/// its record, so that one can only say the uid of a volume whose record was there to be read, and
/// this read, linearizable and later, shows it, unless it went meanwhile. One that had a pool leaves
/// a tombstone: the caller's write, on the condition that there is no key record, then fails. One
/// without a pool leaves none: it held no data and is gone, so nothing needs a key under its uid.
///
/// One read for each 1,000 of those volumes, at each ask without a key record: a node that is refused
/// asks again.
///
/// Of each record only its uid is read, so one that does not decode as a volume counts too. One whose
/// uid cannot be read is passed over with a warning: every customer's first key would wait for it.
pub async fn is_a_platform_volume_s(
    store: &Store,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
) -> Result<bool, OpError> {
    if !crate::TENANT_WRITES.holds_key(record::volume_key(scope, name)?.as_str()) {
        return Ok(false);
    }
    let is = |at: &Key, value: &[u8]| {
        let found = record::uid(value);
        if found.is_none() {
            tracing::warn!(
                key = at.as_str(),
                "the uid of a volume of the platform cannot be read: a first key is made without \
                 knowing whether it is this volume's"
            );
        }
        found == Some(uid)
    };
    for under in [vec!["orgs", SYSTEM_ORGANIZATION], vec!["volumes"]] {
        if project_key::any(store, &Prefix::new("storage", under)?, is).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `Volume.DestroyKey`: destroys the key of the volume `name` of `scope` whose uid is `uid`, or
/// makes sure none is ever made for that uid, before its object is removed (the key first, then
/// the object: `remove_volume` in the controller's `storage.rs`). Checked on its own reads:
///
/// - a key record of `uid` names its own volume: one that names another (a scope or a name not
///   those asked) is refused, so a live volume's key is never destroyed under another name;
/// - that volume must be being deleted under `uid`, or, when a key record names it, gone (the
///   leader's pass destroys such keys too);
/// - with no key record, the volume must be present, under `uid`, being deleted: a deletion writes
///   the tombstone before it deletes the record, so none is needed for a volume that is gone;
/// - with no key record, no volume of the platform has `uid` ([`is_a_platform_volume_s`]): the
///   tombstone would keep that one from its first key.
///
/// Otherwise refused, nothing written. It clears the wrapped key or writes the record without one
/// (a tombstone) and never deletes the record.
///
/// Not covered (S2-N7, Q330 a): the serving program writes the volume's record itself, so it can
/// mark a volume as being deleted and then ask.
pub async fn destroy_volume_key(
    store: &Store,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
) -> Result<(), OpError> {
    destroy_between(store, scope, name, uid, async || {}).await
}

/// [`destroy_volume_key`], with `between` awaited after its reads and before its write (where a
/// test changes the key record).
pub(crate) async fn destroy_between(
    store: &Store,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
    mut between: impl AsyncFnMut(),
) -> Result<(), OpError> {
    let at = volume_key(uid)?;
    let of = record::volume_key(scope, name)?;
    let refused = |why: &str| {
        tracing::warn!(volume = %uid, why, "Volume.DestroyKey refused");
        OpError::Refused(format!("the key of {name} under that uid: {why}"))
    };
    for _ in 0..TRIES {
        let found = store.get(&at).await?;
        let rec: Option<VolumeKeyRecord> = match &found {
            Some(v) => Some(serde_json::from_slice(&v.value)?),
            None => None,
        };
        if rec
            .as_ref()
            .is_some_and(|r| (&r.scope, &r.name) != (scope, name))
        {
            return Err(refused("the key record is another volume's"));
        }
        match store.get(&of).await? {
            Some(v) => {
                let v = Volume::decode(&of, &v.value)?;
                if v.metadata.uid != uid || v.status.phase != VolumePhase::Deleting {
                    return Err(refused("the volume is not being deleted under that uid"));
                }
            }
            None if rec.is_none() => return Err(refused("no such volume is being deleted")),
            None => {}
        }
        if rec.is_none() && is_a_platform_volume_s(store, scope, name, uid).await? {
            return Err(refused("the uid is that of a volume of the platform"));
        }
        let (rec, pre) = match (found, rec) {
            (Some(v), Some(mut rec)) => {
                if rec.wrapped.is_none() {
                    return Ok(());
                }
                rec.wrapped = None;
                (rec, Precondition::Revision(v.revision))
            }
            _ => (
                VolumeKeyRecord {
                    scope: scope.clone(),
                    name: name.clone(),
                    // There never was one.
                    project_key: Uuid::nil(),
                    wrapped: None,
                },
                Precondition::Absent,
            ),
        };
        between().await;
        match store.put(at.clone(), serde_json::to_vec(&rec)?, pre).await {
            Ok(_) => {
                tracing::info!(volume = %uid, "volume key destroyed");
                return Ok(());
            }
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(OpError::Conflict(
        "the volume's key record kept changing; retry".into(),
    ))
}
