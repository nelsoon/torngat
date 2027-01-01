//! Volume keys: made at first use, given to the node that has the volume (`Volume.Key`,
//! [`VolumeKeys`]), destroyed with it.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use torngat_api::node::Node;
use torngat_api::storage::{StoragePool, Volume, VolumePhase};
use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_api::{Name, Scope};
use torngat_keys::{PlatformKey, Purpose, Secret, Wrapped};
use torngat_seam::operations::is_a_platform_volume_s;
use torngat_seam::project_key::{LiveProjectKey, ProjectKeyRecord, is_a_system_project_s};
use torngat_seam::record::Record;
use torngat_seam::{
    KeyFuture, OpError, PlatformKeyOperations, QuestionFuture, SchedulingQuestions,
    VolumeKeyAnswer, reach,
};
use torngat_store::{
    Condition, Key, Operation, Precondition, Store, StoreError, Transaction, Versioned,
};
use uuid::Uuid;

use crate::identity::Caller;
use crate::keys;
use crate::scheduler::{ScheduleError, list_all};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformKeyRecord {
    pub id: String,
}

/// The key of the platform's own volumes (`keys/projects/platform`), which has no project uid to go
/// by. A project's is a [`ProjectKeyRecord`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformScopeKeyRecord {
    pub id: Uuid,
    /// Platform key that wraps it.
    pub platform_key: String,
    pub wrapped: Wrapped,
}

impl Record for PlatformScopeKeyRecord {}

/// What a volume is refused with whose project key cannot be found: every disk of a project made
/// before the keys went by uid, whose key record is under the project's name, which nothing reads.
const NO_PROJECT_KEY: &str = "the key that wraps this disk's key is not there: the disk was made \
                              before project keys went by uid, or its project's key record is \
                              gone. This version cannot open it.";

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

async fn get<T: Record>(store: &Store, key: &Key) -> Result<Option<T>, OpError> {
    let v = store.get(key).await?;
    Ok(v.map(|v| T::decode(key, &v.value)).transpose()?)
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
/// checked here is in a record the serving program writes (the volume's whole record, its pool),
/// or is true of any active node that it names, so a taken-over serving program can obtain the key
/// of any volume whose key record is not a tombstone, one call at a time, each logged here: it
/// names a node and first rewrites the volume's record (its phase, deletion, grants and pool)
/// and its pool's `node` and `node_uid`. It can have a key made for a volume whose key record is missing by clearing
/// `formatted` and `format_started` in the volume's record. It cannot write, change or remove a
/// key record or a tombstone (S2-N7), nor the state key that says which project has a name: that is
/// the customers' program's (#571), and what it gives that one is at [`project_key`].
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
        epoch: u64,
    ) -> KeyFuture<'_> {
        Box::pin(async move {
            let node = Caller {
                name: node,
                uid: caller,
            };
            let asked = Asked {
                scope,
                name,
                uid,
                epoch,
            };
            volume_key(&self.store, &self.platform_key, &node, &asked).await
        })
    }
}

/// The volume whose key is asked for, and the epoch of the grant that its node read.
struct Asked {
    scope: Scope,
    name: Name,
    uid: Uuid,
    epoch: u64,
}

/// The volume's key, if `node` may have it now, and the store writes proposed for it.
async fn volume_key(
    store: &Store,
    platform: &PlatformKey,
    node: &Caller,
    asked: &Asked,
) -> VolumeKeyAnswer {
    let mut writes = 0;
    let key = check_and_get(store, platform, node, asked, &mut writes).await;
    let uid = asked.uid;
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
    asked: &Asked,
    writes: &mut u8,
) -> Result<Secret, OpError> {
    let Asked {
        scope,
        name,
        uid,
        epoch,
    } = asked;
    let (uid, epoch) = (*uid, *epoch);
    if let Scope::Organization { .. } = scope {
        return Err(OpError::Invalid(
            "a volume is a project's or the platform's".into(),
        ));
    }
    let denied = || OpError::Denied("volume is not on this node".into());
    let Some(volume) = get::<Volume>(store, &keys::volume(scope, name)?).await? else {
        return Err(denied());
    };
    let Some(pool_ref) = &volume.status.pool else {
        return Err(denied());
    };
    let pool_key = keys::storage_pool(&pool_ref.name)?;
    let pool: Option<StoragePool> = get(store, &pool_key).await?;
    let on_node = pool
        .is_some_and(|p| p.metadata.uid == pool_ref.uid && reach(&p).is_on(&node.name, node.uid));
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
    // Only under the grant that the node read, and only while it stands (also to format the volume).
    match volume.status.grant_of(node.uid) {
        None => return Err(OpError::Refused("no instance uses the volume".into())),
        Some(g) if g.ending || g.epoch != epoch => {
            return Err(OpError::Refused("the volume's grant has changed".into()));
        }
        Some(_) => {}
    }

    // Read again after a write that lost its race, until the count of writes is spent.
    loop {
        let at = keys::volume_key(uid)?;
        let old: Option<VolumeKeyRecord> = get(store, &at).await?;
        // Formatted, or its first format began (the node gets the key before it records that): a
        // key was made, and is gone. Never made again: a new key could not open what the old one
        // made, and would lead the node to format the volume again.
        if old.is_none() && (volume.status.formatted || volume.status.format_started) {
            tracing::error!(volume = %uid, "the volume's key is gone: it is not made again");
            return Err(OpError::Lost(
                "the volume's key is gone: it is not made again".into(),
            ));
        }
        // Made for the volume at another place, which has the uid too: as one that is not here.
        if (old.as_ref()).is_some_and(|r| (&r.scope, &r.name) != (scope, name)) {
            tracing::error!(volume = %uid, "the volume's key is of a volume at another place");
            return Err(denied());
        }
        if old.as_ref().is_some_and(|r| r.wrapped.is_none()) {
            return Err(OpError::Refused("the volume's key is destroyed".into()));
        }
        if old.is_none() && is_a_platform_volume_s(store, scope, name, uid).await? {
            tracing::error!(volume = %uid, "the volume's uid is that of a volume of the platform");
            return Err(denied());
        }
        let needs = old.as_ref().map(|r| r.project_key);
        let parent = match scope {
            Scope::Platform => platform_scope_key(store, platform, needs, writes).await?,
            scope => project_key(store, platform, scope, uid, needs, writes).await?,
        };
        let Some(parent) = parent else { continue };
        let purpose = Purpose::Volume { volume: uid };
        let wrapped = match old.and_then(|r| r.wrapped) {
            Some(w) => w,
            None => {
                let key = Secret::generate().map_err(internal)?;
                let wrapped = parent.key.wrap(&key, purpose).map_err(internal)?;
                let rec = VolumeKeyRecord {
                    scope: scope.clone(),
                    name: name.clone(),
                    project_key: parent.id,
                    wrapped: Some(wrapped.clone()),
                };
                let mut conditions = parent.as_read;
                conditions.push(Condition::Absent { key: at.clone() });
                let value = serde_json::to_vec(&rec)?;
                if write_if(store, conditions, at, value, writes)
                    .await?
                    .is_none()
                {
                    continue;
                }
                wrapped
            }
        };
        // Given only by the confirmed leader (leader-only work), whatever the reads above saw.
        store.confirm_leader().await?;
        // The record stays: from then on a missing key is never made again.
        return parent.key.unwrap(&wrapped, purpose).map_err(internal);
    }
}

/// The most writes one `Volume.Key` proposes: the project's key record and the volume's, or as
/// many that lost their race.
const MAX_WRITES: u8 = 2;

/// Writes `value` at `key` if `conditions` hold: its revision, or `None` if one no longer does.
/// The write is counted in `writes` before it is proposed; past [`MAX_WRITES`] none is.
async fn write_if(
    store: &Store,
    conditions: Vec<Condition>,
    key: Key,
    value: Vec<u8>,
    writes: &mut u8,
) -> Result<Option<u64>, OpError> {
    if *writes >= MAX_WRITES {
        return Err(OpError::Conflict("concurrent change, retry".into()));
    }
    *writes += 1;
    let txn = Transaction::new(conditions, vec![Operation::Put { key, value }]);
    match store.transact(txn).await {
        Ok(revision) => Ok(Some(revision)),
        Err(StoreError::ConditionFailed { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The key that wraps a volume's key: a project's, or the platform's for its own volumes.
struct Parent {
    /// The key's own id, which the volume's key record names.
    id: Uuid,
    key: Secret,
    /// What a new volume key is written on: what was read is as it was.
    as_read: Vec<Condition>,
}

/// The purpose of the key `id` of the project whose uid is `project`: the one place that makes a
/// project's, so that no name can take the uid's place in what the wrapped key is bound to.
/// `text` holds the uid's text.
fn project_purpose(
    id: Uuid,
    project: Uuid,
    text: &mut [u8; uuid::fmt::Hyphenated::LENGTH],
) -> Purpose<'_> {
    let project = project.hyphenated().encode_lower(text);
    Purpose::Project { id, project }
}

/// The key of the project that has the name `scope` now, found by its uid (#555), for the volume
/// `volume`, whose key record names the project key `needs` (`None`: it has no record yet). `None`:
/// a write lost its race, read again.
///
/// The uid is the state key's, which the customers' program writes (#571). So a key is used only for the
/// scope its record was made for and for a volume that names it, and a record, the project's or the
/// volume's, is made only while the project is active, on its state key as read; and no first key is
/// made under the uid of a project of the platform's own organization for another one (#553). A key that is
/// there is given in a project being deleted too: a delete cut short stops no running disk.
async fn project_key(
    store: &Store,
    platform_key: &PlatformKey,
    scope: &Scope,
    volume: Uuid,
    needs: Option<Uuid>,
    writes: &mut u8,
) -> Result<Option<Parent>, OpError> {
    let refused = |why: &str| Err(OpError::Refused(why.into()));
    let path = scope.segments().join("/");
    let state_at = torngat_seam::tenancy_state_key(scope)?;
    let not_found = || {
        // A volume that has a key had a project: its state key is gone or damaged.
        if let Some(id) = needs {
            tracing::error!(volume = %volume, project = path, needs = %id,
                "the project of a volume that has a key is not found");
        }
        refused("the volume's project is not found")
    };
    let Some(v) = store.get(&state_at).await? else {
        return not_found();
    };
    let Ok(state) = StateKey::decode(TenancyKind::Project, &v.value) else {
        tracing::error!(project = path, "the project's state key is unreadable");
        return not_found();
    };
    let uid = state.uid;
    let state_as_read = Condition::Revision {
        key: state_at,
        revision: v.revision,
    };

    let at = keys::project_key(uid)?;
    let found = match store.get(&at).await? {
        None => None,
        Some(v) => match ProjectKeyRecord::decode(uid, &v.value)? {
            ProjectKeyRecord::Destroyed { .. } => {
                tracing::error!(project_uid = %uid, "the project's key is destroyed");
                return refused("the project's key is destroyed");
            }
            ProjectKeyRecord::Live(rec) if rec.scope != *scope => {
                let of = rec.scope.segments().join("/");
                tracing::error!(project_uid = %uid, of, asked = path, "project key is another project's");
                return refused("the project's key is another project's");
            }
            ProjectKeyRecord::Live(rec) => Some((rec, v.revision)),
        },
    };
    match needs {
        Some(id) if found.as_ref().is_none_or(|(rec, _)| rec.id != id) => {
            tracing::error!(volume = %volume, project_uid = %uid, needs = %id,
                "the key that wraps a volume's key is not there");
            return refused(NO_PROJECT_KEY);
        }
        None if state.state != State::Active => {
            return refused("the volume's project is being deleted");
        }
        _ => {}
    }

    let mut text = [0; uuid::fmt::Hyphenated::LENGTH];
    let platform = platform_key.key();
    let (rec, revision) = match found {
        Some(found) => found,
        None => {
            if is_a_system_project_s(store, scope, uid).await? {
                tracing::error!(project_uid = %uid, asked = path,
                    "the project's uid is that of a project of the platform's own organization");
                return refused("the project's uid is another project's");
            }
            let id = Uuid::now_v7();
            let key = Secret::generate().map_err(internal)?;
            let wrapped = platform.wrap(&key, project_purpose(id, uid, &mut text));
            let rec = LiveProjectKey {
                scope: scope.clone(),
                id,
                platform_key: platform_key.id().to_owned(),
                wrapped: wrapped.map_err(internal)?,
            };
            let value = ProjectKeyRecord::Live(rec.clone()).encode(uid)?;
            let conditions = vec![Condition::Absent { key: at.clone() }, state_as_read.clone()];
            let made = write_if(store, conditions, at.clone(), value, writes).await?;
            let Some(revision) = made else {
                return Ok(None);
            };
            tracing::info!(project_uid = %uid, key_id = %id, "project key made");
            (rec, revision)
        }
    };
    if rec.platform_key != platform_key.id() {
        return Err(internal(format!("{path} needs another platform key")));
    }
    let key = platform
        .unwrap(&rec.wrapped, project_purpose(rec.id, uid, &mut text))
        .map_err(internal)?;
    let record_as_read = Condition::Revision { key: at, revision };
    Ok(Some(Parent {
        id: rec.id,
        key,
        as_read: vec![state_as_read, record_as_read],
    }))
}

/// The key of the platform's own volumes, by name: the platform has no uid and is never deleted.
/// `needs` and the answer as [`project_key`]'s.
async fn platform_scope_key(
    store: &Store,
    platform_key: &PlatformKey,
    needs: Option<Uuid>,
    writes: &mut u8,
) -> Result<Option<Parent>, OpError> {
    let at = keys::platform_scope_key()?;
    let purpose = |id| Purpose::Project {
        id,
        project: "platform",
    };
    let platform = platform_key.key();
    let rec = match get::<PlatformScopeKeyRecord>(store, &at).await? {
        Some(r) => r,
        None if needs.is_some() => return Err(internal("the key of platform is gone")),
        None => {
            let id = Uuid::now_v7();
            let key = Secret::generate().map_err(internal)?;
            let rec = PlatformScopeKeyRecord {
                id,
                platform_key: platform_key.id().to_owned(),
                wrapped: platform.wrap(&key, purpose(id)).map_err(internal)?,
            };
            let conditions = vec![Condition::Absent { key: at.clone() }];
            let value = serde_json::to_vec(&rec)?;
            if write_if(store, conditions, at, value, writes)
                .await?
                .is_none()
            {
                return Ok(None);
            }
            rec
        }
    };
    if rec.platform_key != platform_key.id() {
        return Err(internal("platform needs another platform key"));
    }
    if let Some(needs) = needs.filter(|needs| *needs != rec.id) {
        let id = rec.id;
        return Err(internal(format!(
            "a platform volume needs project key {needs}, not {id}"
        )));
    }
    let key = platform
        .unwrap(&rec.wrapped, purpose(rec.id))
        .map_err(internal)?;
    Ok(Some(Parent {
        id: rec.id,
        key,
        as_read: Vec::new(),
    }))
}

/// From how many volumes on whose records are gone a pass warns (#571, owner's decision Q661 a; a
/// starting judgement). A volume's own deletion destroys its key before it removes the record
/// (`Volume.DestroyKey`), so the pass should find none.
const MANY_VANISHED: usize = 10;

/// Destroys the keys of volumes that are gone. Returns how many. Many at once are also one warning
/// with their count, once: a destroyed key is not found again. The count is the least there were: a
/// write whose answer was lost, and what a controller stopped in its pass had destroyed, are not in it.
pub async fn destroy_volume_keys_once(store: &Store) -> Result<usize, ScheduleError> {
    let mut destroyed = 0;
    let mut end = Ok(());
    for (at, v) in list_all(store, &keys::volume_keys()?).await? {
        // One bad record must not keep all the others.
        match destroy_if_gone(store, &at, v).await {
            Ok(true) => {
                tracing::info!(key = at.as_str(), "volume key destroyed");
                destroyed += 1;
            }
            Ok(false) | Err(ScheduleError::Store(StoreError::PreconditionFailed { .. })) => {}
            // What was destroyed until here is still warned of: the next pass does not find it.
            Err(e @ ScheduleError::Store(_)) => {
                end = Err(e);
                break;
            }
            Err(e) => tracing::error!(key = at.as_str(), error = %e, "cannot check a volume key"),
        }
    }
    if destroyed >= MANY_VANISHED {
        tracing::warn!(
            volumes = destroyed,
            "the records of many volumes are gone: their keys were destroyed"
        );
    }
    end.map(|()| destroyed)
}

async fn destroy_if_gone(store: &Store, at: &Key, v: Versioned) -> Result<bool, ScheduleError> {
    let mut rec: VolumeKeyRecord = serde_json::from_slice(&v.value)?;
    if rec.wrapped.is_none() {
        return Ok(false);
    }
    let of = keys::volume(&rec.scope, &rec.name)?;
    if let Some(cur) = store.get(&of).await? {
        let volume = Volume::decode(&of, &cur.value)?;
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write;
    use std::sync::Mutex;

    use tempfile::TempDir;
    use torngat_store::testnet::TestNet;

    use super::*;

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl Write for Logs {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    async fn open(dir: &TempDir) -> Store {
        let net = TestNet::default();
        let config = torngat_store::default_config();
        let store = Store::open(dir.path(), 1, config, net.factory(1))
            .await
            .unwrap();
        net.register(1, store.raft().clone());
        let voters = [(1, torngat_store::Node::default())].into();
        store.initialize(voters).await.unwrap();
        let leads = async {
            while store.confirm_leader().await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        let within = std::time::Duration::from_secs(30);
        tokio::time::timeout(within, leads).await.unwrap();
        store
    }

    /// Makes the key records of `n` volumes that have no record of their own.
    async fn vanish(store: &Store, n: usize) {
        let (wrapping, key) = (Secret::generate().unwrap(), Secret::generate().unwrap());
        for i in 0..n {
            let volume = Uuid::now_v7();
            let rec = VolumeKeyRecord {
                scope: Scope::Project {
                    org: Name::new("acme").unwrap(),
                    project: Name::new("web").unwrap(),
                },
                name: Name::new(format!("orders-{i}")).unwrap(),
                project_key: Uuid::now_v7(),
                wrapped: Some(wrapping.wrap(&key, Purpose::Volume { volume }).unwrap()),
            };
            let (at, value) = (
                keys::volume_key(volume).unwrap(),
                serde_json::to_vec(&rec).unwrap(),
            );
            store.put(at, value, Precondition::Absent).await.unwrap();
        }
    }

    /// #571 (Q661 a): a pass that destroys the keys of 10 volumes or more whose records are gone says
    /// so once, with their count and nothing that a customer named, beside its line for each key. Fewer
    /// give no warning, and the next pass, which finds none of them again, does not repeat it.
    #[tokio::test]
    async fn many_vanished_volumes_are_one_warning_with_their_count() {
        let logs = Logs::default();
        let writer = logs.clone();
        let all = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone());
        // With one subscriber in the process, `tracing` asks only the thread that first reaches a log
        // line whether the line is wanted, and keeps the answer for all. With two it asks both (#139).
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _set = tracing::subscriber::set_default(all.finish());
        // Another test's pass, on a thread without a subscriber, reaches the lines first.
        let elsewhere = || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            runtime.unwrap().block_on(async {
                let dir = TempDir::new().unwrap();
                let store = open(&dir).await;
                vanish(&store, 10).await;
                assert_eq!(destroy_volume_keys_once(&store).await.unwrap(), 10);
                store.shutdown().await.unwrap();
            });
        };
        std::thread::spawn(elsewhere).join().unwrap();

        let dir = TempDir::new().unwrap();
        let store = open(&dir).await;
        for (gone, warned) in [(9, None), (12, Some("volumes=12")), (0, None), (1, None)] {
            vanish(&store, gone).await;
            logs.0.lock().unwrap().clear();
            assert_eq!(destroy_volume_keys_once(&store).await.unwrap(), gone);
            let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
            let of = |what: &str| text.lines().filter(|l| l.contains(what)).count();
            assert_eq!(of("volume key destroyed"), gone, "{text}");
            let warning = "the records of many volumes are gone";
            assert_eq!(of(warning), usize::from(warned.is_some()), "{text}");
            if let Some(count) = warned {
                let mut lines = text.lines().filter(|l| l.contains(warning));
                assert!(
                    lines.any(|l| l.contains(" WARN ") && l.contains(count)),
                    "{text}"
                );
                for named in ["acme", "web", "orders"] {
                    assert!(!text.contains(named), "{named}: {text}");
                }
            }
        }
        store.shutdown().await.unwrap();
    }
}
