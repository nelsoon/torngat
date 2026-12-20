//! Volume keys: made at first use, given to the node that has the volume (`Volume.Key`,
//! [`VolumeKeys`]), destroyed with it.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use torngat_api::node::Node;
use torngat_api::storage::{StoragePool, Volume, VolumePhase};
use torngat_api::{Name, Scope};
use torngat_keys::{PlatformKey, Purpose, Secret, Wrapped};
use torngat_seam::{
    KeyFuture, OpError, PlatformKeyOperations, QuestionFuture, SchedulingQuestions, VolumeKeyAnswer,
};
use torngat_store::{Key, Precondition, Store, StoreError, Versioned};
use uuid::Uuid;

use crate::identity::Caller;
use crate::keys;
use crate::scheduler::{ScheduleError, list_all};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformKeyRecord {
    pub id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectKeyRecord {
    pub id: Uuid,
    /// Platform key that wraps it.
    pub platform_key: String,
    pub wrapped: Wrapped,
}

/// Defined with `Volume.DestroyKey`, the operation that destroys it (#144 S2-2).
pub use torngat_seam::VolumeKeyRecord;

#[derive(Debug, thiserror::Error)]
pub enum PlatformKeyError {
    #[error("{0}: {1}")]
    File(String, torngat_keys::KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    StoreKey(#[from] torngat_store::KeyError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("{0} is missing: without it no volume can be opened. Restore it from a backup")]
    Missing(String),
    #[error("the store has keys, but no record of their platform key")]
    NoRecord,
    #[error("{0} is not this cluster's platform key")]
    Wrong(String),
}

/// The cluster's platform key. Made only if the cluster never had one: a lost key is an error, not
/// replaced by another.
pub async fn load_platform_key(
    store: &Store,
    path: &Path,
) -> Result<PlatformKey, PlatformKeyError> {
    let at = keys::platform_key()?;
    let shown = || path.display().to_string();
    let failed = |e| PlatformKeyError::File(shown(), e);
    let file = PlatformKey::load(path).map_err(failed)?;
    if let Some(v) = store.get(&at).await? {
        let rec: PlatformKeyRecord = serde_json::from_slice(&v.value)?;
        let key = file.ok_or_else(|| PlatformKeyError::Missing(shown()))?;
        if key.id() != rec.id {
            return Err(PlatformKeyError::Wrong(shown()));
        }
        return Ok(key);
    }
    // Without its record there is no telling which key the others need.
    if !store.list(&keys::all_keys()?, None, 1).await?.is_empty() {
        return Err(PlatformKeyError::NoRecord);
    }
    let key = match file {
        // A crash between the file and the record.
        Some(k) => k,
        None => {
            let k = PlatformKey::generate().map_err(failed)?;
            k.save(path).map_err(failed)?;
            k
        }
    };
    // Before anything depends on it.
    PlatformKey::sync(path).map_err(failed)?;
    let rec = PlatformKeyRecord {
        id: key.id().to_owned(),
    };
    store
        .put(at, serde_json::to_vec(&rec)?, Precondition::Absent)
        .await?;
    Ok(key)
}

fn decode<T: serde::de::DeserializeOwned>(v: &Versioned) -> Result<T, OpError> {
    Ok(serde_json::from_slice(&v.value)?)
}

async fn get<T: serde::de::DeserializeOwned>(
    store: &Store,
    key: &Key,
) -> Result<Option<T>, OpError> {
    let v = store.get(key).await?;
    v.as_ref().map(decode).transpose()
}

/// Creates a record, or reads the one that is there.
async fn create_or_get<T: Serialize + serde::de::DeserializeOwned>(
    store: &Store,
    key: Key,
    rec: T,
) -> Result<T, OpError> {
    let value = serde_json::to_vec(&rec)?;
    match store.put(key.clone(), value, Precondition::Absent).await {
        Ok(_) => Ok(rec),
        Err(StoreError::PreconditionFailed { .. }) => get(store, &key)
            .await?
            .ok_or_else(|| OpError::Conflict("concurrent change, retry".into())),
        Err(e) => Err(e.into()),
    }
}

fn internal(e: impl std::fmt::Display) -> OpError {
    OpError::Internal(e.to_string())
}

/// `Volume.Key` (#144 S2-3b, owner's decisions Q363 a, Q365 c, Q367 a): the implementation of
/// `torngat_seam::PlatformKeyOperations` that [`crate::Controller::new`] gives its handle, with
/// the store and the platform key. The control service asks it on that handle and never names
/// the platform key or this module.
///
/// What the serving program gives and the controller program cannot check (it does not see the
/// TLS session): the caller's name and the id of the enrollment that authenticated it. Every fact
/// checked here is in a record the serving program writes (the volume's whole record, its pool,
/// the node record), so a taken-over serving program can obtain the key of any volume whose key
/// record is not a tombstone, one call at a time, each logged here: it names a node and first
/// rewrites the volume's record (its phase, deletion, attachment and pool) and its pool's `node`
/// and `node_uid`. It can have a key made for a volume whose key record is missing by clearing
/// `formatted` and `format_started` in the volume's record. It cannot write, change or remove a
/// key record or a tombstone (S2-N7).
pub struct VolumeKeys {
    store: Store,
    platform_key: Arc<PlatformKey>,
}

impl std::fmt::Debug for VolumeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeKeys").finish_non_exhaustive()
    }
}

impl VolumeKeys {
    pub fn new(store: Store, platform_key: Arc<PlatformKey>) -> Self {
        Self {
            store,
            platform_key,
        }
    }
}

impl PlatformKeyOperations for VolumeKeys {
    fn volume_key(
        &self,
        node: Name,
        caller: Uuid,
        scope: Scope,
        name: Name,
        uid: Uuid,
    ) -> KeyFuture<'_> {
        Box::pin(async move {
            let node = Caller {
                name: node,
                uid: caller,
            };
            volume_key(&self.store, &self.platform_key, &node, &scope, &name, uid).await
        })
    }
}

/// The volume's key, if `node` may have it now, and the store writes proposed for it.
async fn volume_key(
    store: &Store,
    platform: &PlatformKey,
    node: &Caller,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
) -> VolumeKeyAnswer {
    let mut writes = 0;
    let key = check_and_get(store, platform, node, scope, name, uid, &mut writes).await;
    match &key {
        Ok(_) => tracing::info!(node = %node, volume = %uid, "volume key given"),
        Err(e) => {
            // The detail of an internal error is logged where the node's answer is made.
            let reason = match e {
                OpError::Internal(_) => "internal error".to_owned(),
                e => e.to_string(),
            };
            tracing::warn!(node = %node, volume = %uid, reason, "volume key refused");
        }
    }
    VolumeKeyAnswer { writes, key }
}

/// The same refusal whether the volume is missing or another node's. Another node is decided by
/// the node's id (#181): the volume's pool must hold the caller's in `status.node_uid`, and the
/// node record of its name be of the caller's enrollment. Each write proposed is counted in
/// `writes` before it is proposed, so that one that fails or loses its race is counted.
async fn check_and_get(
    store: &Store,
    platform: &PlatformKey,
    node: &Caller,
    scope: &Scope,
    name: &Name,
    uid: Uuid,
    writes: &mut u8,
) -> Result<Secret, OpError> {
    let denied = || OpError::Denied("volume is not on this node".into());
    let Some(volume) = get::<Volume>(store, &keys::volume(scope, name)?).await? else {
        return Err(denied());
    };
    let Some(pool_ref) = &volume.status.pool else {
        return Err(denied());
    };
    let pool_key = keys::storage_pool(&pool_ref.name)?;
    let pool: Option<StoragePool> = get(store, &pool_key).await?;
    let on_node = pool.is_some_and(|p| {
        p.metadata.uid == pool_ref.uid && node.holds(Some(&p.spec.node), p.status.node_uid)
    });
    if volume.metadata.uid != uid || !on_node {
        return Err(denied());
    }
    let usable = get::<Node>(store, &keys::node(node)?)
        .await?
        .is_some_and(|n| n.metadata.uid == node.uid && crate::identity::in_service(n.status.phase));
    if !usable {
        return Err(OpError::Refused("node is not active".into()));
    }
    if volume.metadata.delete_time.is_some()
        || !matches!(
            volume.status.phase,
            VolumePhase::Placed | VolumePhase::Ready
        )
    {
        return Err(OpError::Refused("volume is not in use".into()));
    }
    // Only while an instance uses it (also to format it), or while the node imports its image.
    if volume.status.attached_to.is_none()
        && !crate::images::importing_on(store, node, &volume)
            .await
            .map_err(internal)?
        && !crate::images::filling_on(store, node, &volume)
            .await
            .map_err(internal)?
    {
        return Err(OpError::Refused("no instance uses the volume".into()));
    }

    let at = keys::volume_key(uid)?;
    let old: Option<VolumeKeyRecord> = get(store, &at).await?;
    // Formatted, or its first format began (the node gets the key before it records that): a key
    // was made, and is gone. Never made again: a new key could not open what the old one made, and
    // would lead the node to format the volume again.
    if old.is_none() && (volume.status.formatted || volume.status.format_started) {
        tracing::error!(volume = %uid, "the volume's key is gone: it is not made again");
        return Err(OpError::Lost(
            "the volume's key is gone: it is not made again".into(),
        ));
    }
    let destroyed = || OpError::Refused("the volume's key is destroyed".into());
    if old.as_ref().is_some_and(|r| r.wrapped.is_none()) {
        return Err(destroyed());
    }
    let purpose = Purpose::Volume { volume: uid };
    let (id, project_key) = project_key(store, platform, scope, old.is_none(), writes).await?;
    let rec = match old {
        Some(r) => r,
        None => {
            let key = Secret::generate().map_err(internal)?;
            let rec = VolumeKeyRecord {
                scope: scope.clone(),
                name: name.clone(),
                project_key: id,
                wrapped: Some(project_key.wrap(&key, purpose).map_err(internal)?),
            };
            *writes += 1;
            create_or_get(store, at, rec).await?
        }
    };
    let Some(wrapped) = &rec.wrapped else {
        // Meanwhile.
        return Err(destroyed());
    };
    if id != rec.project_key {
        return Err(internal(format!(
            "volume {uid} needs project key {}, not {id}",
            rec.project_key
        )));
    }
    // Given only by the confirmed leader (leader-only work), whatever the reads above saw.
    store.confirm_leader().await?;
    // The record stays: from then on a missing key is never made again.
    let key = project_key.unwrap(wrapped, purpose).map_err(internal)?;
    Ok(key)
}

/// The project's key and its id. A write proposed is counted in `writes`, as in
/// [`check_and_get`].
async fn project_key(
    store: &Store,
    platform_key: &PlatformKey,
    scope: &Scope,
    create: bool,
    writes: &mut u8,
) -> Result<(Uuid, Secret), OpError> {
    let at = keys::project_key(scope)?;
    let project = scope.segments().join("/");
    let purpose = |id| Purpose::Project {
        id,
        project: &project,
    };
    let platform = platform_key.key();
    let rec = match get::<ProjectKeyRecord>(store, &at).await? {
        Some(r) => r,
        None if !create => return Err(internal(format!("the key of {project} is gone"))),
        None => {
            let id = Uuid::now_v7();
            let key = Secret::generate().map_err(internal)?;
            let rec = ProjectKeyRecord {
                id,
                platform_key: platform_key.id().to_owned(),
                wrapped: platform.wrap(&key, purpose(id)).map_err(internal)?,
            };
            *writes += 1;
            create_or_get(store, at, rec).await?
        }
    };
    if rec.platform_key != platform_key.id() {
        return Err(internal(format!("{project} needs another platform key")));
    }
    let key = platform
        .unwrap(&rec.wrapped, purpose(rec.id))
        .map_err(internal)?;
    Ok((rec.id, key))
}

/// Destroys the keys of volumes that are gone. Returns how many.
pub async fn destroy_volume_keys_once(store: &Store) -> Result<usize, ScheduleError> {
    let mut destroyed = 0;
    for (at, v) in list_all(store, &keys::volume_keys()?).await? {
        // One bad record must not keep all the others.
        match destroy_if_gone(store, &at, v).await {
            Ok(true) => {
                tracing::info!(key = at.as_str(), "volume key destroyed");
                destroyed += 1;
            }
            Ok(false) | Err(ScheduleError::Store(StoreError::PreconditionFailed { .. })) => {}
            Err(ScheduleError::Store(e)) => return Err(e.into()),
            Err(e) => tracing::error!(key = at.as_str(), error = %e, "cannot check a volume key"),
        }
    }
    Ok(destroyed)
}

async fn destroy_if_gone(store: &Store, at: &Key, v: Versioned) -> Result<bool, ScheduleError> {
    let mut rec: VolumeKeyRecord = serde_json::from_slice(&v.value)?;
    if rec.wrapped.is_none() {
        return Ok(false);
    }
    if let Some(cur) = store.get(&keys::volume(&rec.scope, &rec.name)?).await? {
        let volume: Volume = serde_json::from_slice(&cur.value)?;
        if keys::volume_key(volume.metadata.uid)? == *at {
            return Ok(false);
        }
    }
    rec.wrapped = None;
    store
        .put(
            at.clone(),
            serde_json::to_vec(&rec)?,
            Precondition::Revision(v.revision),
        )
        .await?;
    Ok(true)
}

/// Whether the key of `uid` was destroyed.
pub(crate) async fn is_destroyed(store: &Store, uid: Uuid) -> Result<bool, ScheduleError> {
    let at = keys::volume_key(uid)?;
    Ok(match store.get(&at).await? {
        Some(v) => serde_json::from_slice::<VolumeKeyRecord>(&v.value)
            .map(|r| r.wrapped.is_none())
            .unwrap_or(true),
        None => false,
    })
}

/// The controller program's answers to the scheduling code (#144 S2-4a, owner's decision Q459 a),
/// given to the scheduling caller's handle (`Seam::with_scheduling_questions`): whether a volume's
/// key was destroyed, by [`is_destroyed`] (a linearizable read of its key record, true when the
/// record holds no wrapped key or does not decode). One bit goes back; no key, no record.
pub struct VolumeKeyQuestions {
    store: Store,
}

impl std::fmt::Debug for VolumeKeyQuestions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeKeyQuestions").finish_non_exhaustive()
    }
}

impl VolumeKeyQuestions {
    pub fn new(store: Store) -> Self {
        Self { store }
    }
}

impl SchedulingQuestions for VolumeKeyQuestions {
    fn volume_key_destroyed(&self, volume: Uuid) -> QuestionFuture<'_> {
        Box::pin(async move {
            is_destroyed(&self.store, volume)
                .await
                .map_err(|e| match e {
                    ScheduleError::Store(e) => e,
                    // A uuid always makes a key, and a record that does not decode is an answer:
                    // nothing else can come; kept as an error, never as an answer.
                    e => StoreError::Io(std::io::Error::other(e.to_string())),
                })
        })
    }
}
