//! `Volume.DestroyKey` (owner's decision Q320 a).

use serde::{Deserialize, Serialize};
use torngat_api::storage::{Volume, VolumePhase};
use torngat_api::{Name, Scope};
use torngat_keys::Wrapped;
use torngat_store::{Key, KeyError, Precondition, Store, StoreError};
use uuid::Uuid;

use super::OpError;

/// The record of a volume's key, by the volume's uid (`keys/volumes/<uid>`): the key wrapped by
/// its project's key, until the volume is gone. At-rest format, unchanged.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeKeyRecord {
    pub scope: Scope,
    pub name: Name,
    /// Project key that wraps it.
    pub project_key: Uuid,
    /// `None` once the volume is gone: no key is made for its uid again.
    pub wrapped: Option<Wrapped>,
}

/// The key of a volume's record: `storage/[<scope>/]volumes/<name>` (the controller's
/// `keys::volume`; a platform object has no scope segment).
fn volume(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    let mut s = match scope {
        Scope::Platform => vec![],
        s => s.segments(),
    };
    s.extend(["volumes", name.as_str()]);
    Key::new("storage", s)
}

/// The key of a volume's key record (the controller's `keys::volume_key`).
fn volume_key(uid: Uuid) -> Result<Key, KeyError> {
    Key::new("keys", ["volumes", &uid.hyphenated().to_string()])
}

/// How many times the record is read and written again when it changed between the two.
const TRIES: usize = 8;

/// `Volume.DestroyKey`: destroys the key of the volume `name` of `scope` whose uid is `uid`, or
/// makes sure none is ever made for that uid, before its object is removed (the key first, then
/// the object). Checked on its own read: the volume must be being deleted under that uid, or be
/// gone already; otherwise refused, nothing written. It clears the wrapped key or writes the
/// record without one (a tombstone) and never deletes the record.
///
/// Not covered (S2-N7, Q330 a): the serving program writes the volume's record itself, so it can
/// mark a volume as being deleted and then ask.
pub async fn destroy_volume_key(
    store: &Store,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
) -> Result<(), OpError> {
    if let Some(v) = store.get(&volume(scope, name)?).await? {
        let v: Volume = serde_json::from_slice(&v.value)?;
        if v.metadata.uid != uid || v.status.phase != VolumePhase::Deleting {
            tracing::warn!(volume = %uid, "Volume.DestroyKey refused: the volume is not being deleted");
            return Err(OpError::Refused(format!(
                "the volume {name} is not being deleted under that uid"
            )));
        }
    }
    let at = volume_key(uid)?;
    for _ in 0..TRIES {
        let (rec, pre) = match store.get(&at).await? {
            Some(v) => {
                let mut rec: VolumeKeyRecord = serde_json::from_slice(&v.value)?;
                if rec.wrapped.is_none() {
                    return Ok(());
                }
                rec.wrapped = None;
                (rec, Precondition::Revision(v.revision))
            }
            None => (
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
        match store.put(at.clone(), serde_json::to_vec(&rec)?, pre).await {
            Ok(_) => {
                tracing::info!(volume = %uid, "volume key destroyed");
                return Ok(());
            }
            Err(StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(StoreError::PreconditionFailed { current: None }.into())
}
