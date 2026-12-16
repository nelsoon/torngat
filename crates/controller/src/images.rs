//! Images on the controller.
//!
//! The sizes are known only on the node, so the volumes come in steps (each one a compare-and-swap
//! that the next pass repeats if it was interrupted):
//! 1. a pending image gets a node: one with a usable pool of its volume type and the most room;
//! 2. the node reports the length of the download: the staging volume `<image>-staging` is made
//!    and placed there;
//! 3. the node reports the format and the size of the disk: the volume `<image>-image` is made and
//!    placed there;
//! 4. the node reports that it is done: the image is ready and the staging volume is deleted.
//!
//! Both volumes are owned by the image (`status.owner`), are never attached to an instance, and are
//! deleted with it. Values that the node reports are checked and written once.

use std::collections::{BTreeMap, BTreeSet};

use std::time::Duration;

use time::OffsetDateTime;
use tonic::Status;
use torngat_api::image::{Image, ImageFormat, ImagePhase, image_of, image_volume, staging_volume};
use torngat_api::node::Node;
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{
    GIB, MAX_VOLUME_GIB, StoragePool, Volume, VolumeOwner, VolumePhase, VolumeSpec, VolumeType,
};
use torngat_api::{Name, Scope};
use torngat_store::{Precondition, Store, StoreError};
use uuid::Uuid;

use crate::disks::{changed, delete_volume, new_volume};
use crate::scheduler::{ScheduleError, list_all};
use crate::storage::{PlaceError, all, get, modify, place_volume, rounded, unreadable, usable};
use crate::{Controller, keys};

/// An import that does not move on for this long fails: its node is gone, or it has no room.
pub const PROGRESS_DEADLINE: Duration = Duration::from_secs(15 * 60);

/// An upload that is not finished in this time is removed.
pub const UPLOAD_STALE: Duration = Duration::from_secs(24 * 3600);

/// Whether `node` may read `image`'s upload now: it imports it (by the node's id, #181).
pub(crate) fn may_read_upload(image: &Image, node: &crate::identity::Caller, uid: Uuid) -> bool {
    image.metadata.uid == uid
        && image.metadata.delete_time.is_none()
        && image.status.phase == ImagePhase::Importing
        && node.holds(image.status.node.as_ref(), image.status.node_uid)
        && image.status.uploaded
        && image.spec.source.url.is_none()
}

/// The operator's image settings.
pub(crate) async fn settings(kv: &impl torngat_store::Kv) -> Result<ImageSettings, PlaceError> {
    Ok(get::<ImageSettings>(kv, &keys::image_settings()?)
        .await?
        .map(|(s, _)| s)
        .unwrap_or_default())
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// The node with the most room in a usable pool of `volume_type` (`pools` holds only pools on an
/// open node, by its id).
fn choose_node(
    pools: &BTreeMap<Name, StoragePool>,
    types: &BTreeMap<Name, VolumeType>,
    volume_type: &Name,
    live: impl Fn(&Name) -> bool,
) -> Option<Name> {
    let t = types.get(volume_type)?;
    t.spec
        .pools
        .iter()
        .filter_map(|p| pools.get(p))
        .filter(|p| usable(p) && live(&p.spec.node))
        .map(|p| {
            let free = p
                .status
                .capacity_bytes
                .saturating_sub(p.status.reserved_bytes());
            (free, p)
        })
        // Room for at least the smallest volume.
        .filter(|(free, p)| *free >= rounded(p, GIB))
        .max_by_key(|(free, _)| *free)
        .map(|(_, p)| p.spec.node.clone())
}

/// One pass. Returns how many objects it changed.
pub async fn images_once(ctl: &Controller) -> Result<usize, ScheduleError> {
    let store = &ctl.store;
    // Volumes before images: a volume is made only for an image that exists, so the image of every
    // volume read is in the list below unless it is gone.
    let volumes = all::<Volume>(store, &keys::all_volumes()?)
        .await?
        .ok_or_else(unreadable)?;
    let images = all::<Image>(store, &keys::all_images()?)
        .await?
        .ok_or_else(unreadable)?;
    // Each node record's id, the revision it was read at and whether it is open to a new import:
    // its own placement `eligible` (#167; that of `compute` does not close imports) and not being
    // removed. A node record that cannot be read (`Err`) closes its node and decides nothing.
    let nodes: NodeReads = list_all(store, &keys::nodes()?)
        .await?
        .into_iter()
        .filter_map(|(k, v)| {
            let n = serde_json::from_slice::<Node>(&v.value);
            let read = n.map(|n| NodeRead::of(&n, v.revision)).map_err(drop);
            Some((crate::node_refs::node_name(&k)?, read))
        })
        .collect();
    // The pools a new import may go to (they are read for nothing else): on an open node, by its
    // id (#181).
    let pools: BTreeMap<Name, StoragePool> = all::<StoragePool>(store, &keys::storage_pools()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .filter(|(p, _)| {
            matches!(nodes.get(&p.spec.node), Some(Ok(n)) if n.open && p.status.node_uid == Some(n.uid))
        })
        .map(|(p, _)| (p.metadata.name.clone(), p))
        .collect();
    let types: BTreeMap<Name, VolumeType> = all::<VolumeType>(store, &keys::volume_types()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .map(|(t, _)| (t.metadata.name.clone(), t))
        .collect();
    let by_name: BTreeMap<(&Scope, &Name), &Volume> = volumes
        .iter()
        .map(|(v, _)| ((&v.metadata.scope, &v.metadata.name), v))
        .collect();

    let mut count = 0;
    for (image, stored) in &images {
        let copying = being_copied(&volumes, image.metadata.uid);
        let r = step(
            ctl,
            image,
            stored.revision,
            &by_name,
            (&nodes, &pools),
            &types,
            copying,
        )
        .await;
        match r {
            Ok(n) => count += n,
            Err(e) => {
                tracing::warn!(image = %image.metadata.name, error = %e, "image pass failed");
            }
        }
    }

    // Uploads that are no longer needed: the image is imported, failed or gone; or never finished.
    if let Some(u) = &ctl.uploads {
        let wanted: BTreeSet<Uuid> = images
            .iter()
            .filter(|(i, _)| {
                i.metadata.delete_time.is_none()
                    && matches!(i.status.phase, ImagePhase::Pending | ImagePhase::Importing)
            })
            .map(|(i, _)| i.metadata.uid)
            .collect();
        // Those whose image is done or being deleted at once; others (an image gone) after a while.
        for (i, _) in &images {
            if i.spec.source.url.is_none()
                && !wanted.contains(&i.metadata.uid)
                && let Err(e) = u.remove(i.metadata.uid).await
            {
                tracing::warn!(image = %i.metadata.uid, error = %e, "cannot remove an upload");
            }
        }
        match u.sweep(|uid| wanted.contains(&uid), UPLOAD_STALE).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(count = n, "uploads removed"),
            Err(e) => tracing::warn!(error = %e, "cannot sweep uploads"),
        }
    }

    // Volumes of images that are gone.
    let alive: BTreeSet<Uuid> = images.iter().map(|(i, _)| i.metadata.uid).collect();
    for (v, _) in &volumes {
        if let Some(VolumeOwner::Image { image }) = v.status.owner
            && !alive.contains(&image)
        {
            match delete_volume(store, v).await {
                Ok(n) => count += n,
                Err(e) => {
                    tracing::warn!(volume = %v.metadata.name, error = %e, "cannot delete a volume of a gone image");
                }
            }
        }
    }
    Ok(count)
}

/// Each node record as the image pass read it, by node name; `Err` for one that does not decode.
type NodeReads = BTreeMap<Name, Result<NodeRead, ()>>;

/// A node record as the image pass read it (#181).
#[derive(Debug, Clone, Copy)]
struct NodeRead {
    uid: Uuid,
    /// The revision it was read at: an import is placed on the condition that it is still there.
    revision: u64,
    /// Open to a new import ([`NodeRead::of`]).
    open: bool,
}

impl NodeRead {
    fn of(n: &Node, revision: u64) -> Self {
        Self {
            uid: n.metadata.uid,
            revision,
            open: n.spec.placement.is_eligible()
                && n.status.phase != torngat_api::node::NodePhase::Decommissioned,
        }
    }
}

async fn step(
    ctl: &Controller,
    image: &Image,
    revision: u64,
    volumes: &BTreeMap<(&Scope, &Name), &Volume>,
    (nodes, pools): (&NodeReads, &BTreeMap<Name, StoragePool>),
    types: &BTreeMap<Name, VolumeType>,
    copying: bool,
) -> Result<usize, ScheduleError> {
    let store = &ctl.store;
    let scope = &image.metadata.scope;
    let uid = image.metadata.uid;
    let (Ok(staging), Ok(target)) = (
        staging_volume(&image.metadata.name),
        image_volume(&image.metadata.name),
    ) else {
        return Ok(0);
    };
    let owner = VolumeOwner::Image { image: uid };
    let own = |n: &Name| {
        volumes
            .get(&(scope, n))
            .copied()
            .filter(|v| v.status.owner == Some(owner))
    };

    if image.metadata.delete_time.is_some() {
        let mut count = 0;
        let mut left = false;
        // Its volume stays while a boot disk is being filled from it.
        let target = if copying { None } else { own(&target) };
        left |= copying;
        for v in [own(&staging), target].into_iter().flatten() {
            left = true;
            count += delete_volume(store, v).await?;
        }
        if !left {
            let key = keys::image(scope, &image.metadata.name)?;
            match store.delete(key, Precondition::Revision(revision)).await {
                Ok(_) => count += 1,
                Err(StoreError::PreconditionFailed { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        return Ok(count);
    }

    match image.status.phase {
        ImagePhase::Pending if image.spec.source.url.is_none() && !image.status.uploaded => {
            tell(store, image, "waiting for its upload").await
        }
        ImagePhase::Pending => {
            // Live by the id of the node record of that name, as read (#181).
            let Some(node) = choose_node(
                pools,
                types,
                &image.spec.volume_type,
                |n| matches!(nodes.get(n), Some(Ok(read)) if ctl.live.is_live(read.uid)),
            ) else {
                return tell(
                    store,
                    image,
                    "waiting for a live node with room in its volume type",
                )
                .await;
            };
            let Some(Ok(read)) = nodes.get(&node).copied() else {
                return Ok(0);
            };
            place_import(store, image, revision, &node, read).await
        }
        ImagePhase::Importing => {
            let Some(node) = &image.status.node else {
                return Ok(0);
            };
            // Without a time (made by an older version): from now.
            let Some(since) = image.status.progress_time else {
                return changed(
                    modify_image(store, image, |i| {
                        let none = i.status.progress_time.is_none();
                        i.status.progress_time.get_or_insert_with(now);
                        none
                    })
                    .await,
                );
            };
            // Before the node's record is looked at, on purpose: an import stalled past its
            // deadline fails also while its node's record does not decode (that decides nothing
            // else), so it never waits on a record that stays unreadable.
            let stalled = now() - since > PROGRESS_DEADLINE;
            if stalled {
                return changed(
                    modify_image(store, image, |i| {
                        if i.status.phase != ImagePhase::Importing
                            || i.status.progress_time != image.status.progress_time
                        {
                            return false;
                        }
                        i.status.phase = ImagePhase::Failed;
                        i.status.message = Some(format!(
                            "the import stopped: no progress for {} minutes",
                            PROGRESS_DEADLINE.as_secs() / 60
                        ));
                        true
                    })
                    .await,
                );
            }
            // On no node (#181): nothing is placed for it, and its status says why; it fails at
            // its deadline. Its node's record unreadable: nothing is decided this pass.
            let uid = match nodes.get(node).copied() {
                Some(Err(())) => return Ok(0),
                Some(Ok(n)) => Some(n.uid),
                None => None,
            };
            if let Some(why) = crate::node_refs::why_on_no_node(image.status.node_uid, uid) {
                return tell(store, image, why).await;
            }
            let Some(uid) = uid else {
                return Ok(0);
            };
            let mut count = 0;
            let wanted = [
                (staging, image.status.download_bytes),
                (target, Some(image.status.size_bytes).filter(|b| *b > 0)),
            ];
            for (n, bytes) in wanted {
                let Some(bytes) = bytes else { continue };
                match volumes.get(&(scope, &n)) {
                    None => {
                        let spec = VolumeSpec {
                            volume_type: image.spec.volume_type.clone(),
                            size_gib: bytes.div_ceil(GIB).clamp(1, MAX_VOLUME_GIB),
                            delete_protection: false,
                        };
                        let v = new_volume(scope, &n, spec, owner);
                        let key = keys::volume(scope, &n)?;
                        match store
                            .put(key, serde_json::to_vec(&v)?, Precondition::Absent)
                            .await
                        {
                            Ok(_) => count += 1,
                            Err(StoreError::PreconditionFailed { .. }) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Some(v) if v.status.owner == Some(owner) => {
                        if v.status.phase != VolumePhase::Pending {
                            continue;
                        }
                        match place_volume(ctl, scope, &n, v.metadata.uid, Some((node, uid))).await
                        {
                            Ok(_) => {
                                count += 1 + untell(store, image, NO_ROOM_ON_NODE).await?;
                            }
                            Err(PlaceError::Conflict | PlaceError::NotPending) => count += 1,
                            Err(PlaceError::NoRoom(_)) => {
                                count += tell(store, image, NO_ROOM_ON_NODE).await?;
                            }
                            Err(PlaceError::Controller(e)) => return Err(e),
                            Err(e) => {
                                tracing::warn!(volume = %n, error = %e, "cannot place an image's volume");
                            }
                        }
                    }
                    Some(_) => {
                        let problem = format!("volume {n} already exists");
                        count += tell(store, image, &problem).await?;
                    }
                }
            }
            Ok(count)
        }
        // The staging volume is no longer needed; nor is anything of a failed image.
        ImagePhase::Ready | ImagePhase::Failed => {
            let mut done = vec![own(&staging)];
            if image.status.phase == ImagePhase::Failed {
                done.push(own(&target));
            }
            let mut count = 0;
            for v in done.into_iter().flatten() {
                count += delete_volume(store, v).await?;
            }
            Ok(count)
        }
        // Set with the delete time, handled above.
        ImagePhase::Deleting => Ok(0),
    }
}

/// Gives a pending image its node `node`, read as `read`, in one write on the condition that the
/// node's record and the image are still as read (#181, owner's decision Q182 a): an import never
/// lands on a node removed, closed or replaced since. When only the node's record changed (a
/// report, its reachability), it is read again and, still the same node and still open, tried once
/// more in this pass; otherwise the next pass chooses again.
async fn place_import(
    store: &Store,
    image: &Image,
    revision: u64,
    node: &Name,
    mut read: NodeRead,
) -> Result<usize, ScheduleError> {
    if image.status.phase != ImagePhase::Pending || image.status.node.is_some() {
        return Ok(0);
    }
    let key = keys::image(&image.metadata.scope, &image.metadata.name)?;
    let mut placed = image.clone();
    placed.status.node = Some(node.clone());
    placed.status.node_uid = Some(read.uid);
    placed.status.progress_time = Some(now());
    placed.status.phase = ImagePhase::Importing;
    placed.status.message = None;
    placed.metadata.etag = None;
    let value = serde_json::to_vec(&placed)?;
    for again in [true, false] {
        let at = (key.clone(), revision);
        match crate::node_refs::place(store, node, read.revision, at, value.clone()).await? {
            crate::node_refs::Placed::Done => return Ok(1),
            // Changed since this pass read it: the next pass looks again.
            crate::node_refs::Placed::ObjectChanged => return Ok(0),
            crate::node_refs::Placed::NodeChanged if again => {
                let fresh = crate::node_refs::read_node(store, node).await?;
                match fresh.map(|(n, rev)| NodeRead::of(&n, rev)) {
                    Some(f) if f.open && f.uid == read.uid => read = f,
                    _ => return Ok(0),
                }
            }
            crate::node_refs::Placed::NodeChanged => return Ok(0),
        }
    }
    Ok(0)
}

async fn modify_image(
    store: &Store,
    image: &Image,
    mut change: impl FnMut(&mut Image) -> bool,
) -> Result<Option<Image>, PlaceError> {
    let key = keys::image(&image.metadata.scope, &image.metadata.name)?;
    let uid = image.metadata.uid;
    modify(store, &key, |i: &mut Image| {
        if i.metadata.uid != uid || i.metadata.delete_time.is_some() || !change(i) {
            return false;
        }
        i.metadata.etag = None;
        true
    })
    .await
}

const NO_ROOM_ON_NODE: &str = "waiting for room on its node";

/// Clears the message `problem` once it no longer holds.
async fn untell(store: &Store, image: &Image, problem: &str) -> Result<usize, ScheduleError> {
    if image.status.message.as_deref() != Some(problem) {
        return Ok(0);
    }
    changed(
        modify_image(store, image, |i| {
            if i.status.message.as_deref() != Some(problem) {
                return false;
            }
            i.status.message = None;
            true
        })
        .await,
    )
}

/// Shows a problem in the image's status. Messages are for tenants: no node or pool names.
async fn tell(store: &Store, image: &Image, problem: &str) -> Result<usize, ScheduleError> {
    if image.status.message.as_deref() == Some(problem) {
        return Ok(0);
    }
    changed(
        modify_image(store, image, |i| {
            // Not on an image that is done meanwhile.
            let busy = matches!(i.status.phase, ImagePhase::Pending | ImagePhase::Importing);
            if !busy || i.status.message.as_deref() == Some(problem) {
                return false;
            }
            i.status.message = Some(problem.to_owned());
            true
        })
        .await,
    )
}

/// The images that `node` imports now, and the settings for them, by a full read: what the node
/// index ([`crate::node_index`]) must always equal (its tests' oracle).
#[cfg(test)]
pub(crate) async fn assigned_images(
    store: &Store,
    node: &Name,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), ScheduleError> {
    let on = crate::node_refs::node_uid(store, node).await?;
    let settings = match settings(store).await {
        Ok(s) => serde_json::to_vec(&s)?,
        Err(PlaceError::Controller(e)) => return Err(e),
        Err(e) => return Err(ScheduleError::Store(StoreError::Raft(e.to_string()))),
    };
    let images = all::<Image>(store, &keys::all_images()?)
        .await?
        .ok_or_else(unreadable)?;
    let images = images
        .into_iter()
        .filter(|(i, _)| {
            on.is_some_and(|u| {
                crate::node_refs::is_on(i.status.node.as_ref(), i.status.node_uid, (node, u))
            }) && i.status.phase == ImagePhase::Importing
                && i.metadata.delete_time.is_none()
        })
        .map(|(_, v)| v.value)
        .collect();
    Ok((images, settings))
}

/// Whether `v` holds or stages an image that `node` imports now (by the node's id, #181): then the
/// node may have its key.
pub(crate) async fn importing_on(
    store: &Store,
    node: &crate::identity::Caller,
    v: &Volume,
) -> Result<bool, PlaceError> {
    let (Some(VolumeOwner::Image { image }), Some(name)) =
        (v.status.owner, image_of(&v.metadata.name))
    else {
        return Ok(false);
    };
    let Some((i, _)) = get::<Image>(store, &keys::image(&v.metadata.scope, &name)?).await? else {
        return Ok(false);
    };
    Ok(i.metadata.uid == image
        && i.metadata.delete_time.is_none()
        && i.status.phase == ImagePhase::Importing
        && node.holds(i.status.node.as_ref(), i.status.node_uid))
}

/// Whether `v` holds a ready image that a volume on `node` (by the node's id, #181) is being filled
/// from: then the node may have its key, to copy it.
pub(crate) async fn filling_on(
    store: &Store,
    node: &crate::identity::Caller,
    v: &Volume,
) -> Result<bool, PlaceError> {
    let (Some(VolumeOwner::Image { image }), Some(name)) =
        (v.status.owner, image_of(&v.metadata.name))
    else {
        return Ok(false);
    };
    if image_volume(&name).as_ref() != Ok(&v.metadata.name) {
        return Ok(false);
    }
    let Some((i, _)) = get::<Image>(store, &keys::image(&v.metadata.scope, &name)?).await? else {
        return Ok(false);
    };
    if i.metadata.uid != image
        || i.metadata.delete_time.is_some()
        || i.status.phase != ImagePhase::Ready
    {
        return Ok(false);
    }
    let volumes = all::<Volume>(store, &keys::all_volumes()?)
        .await?
        .ok_or_else(unreadable)?;
    for (u, _) in volumes {
        let fills = u.status.fill.is_some_and(|f| f.volume == v.metadata.uid)
            && !u.status.filled
            && u.metadata.delete_time.is_none();
        let Some(pool) = u.status.pool.as_ref().filter(|_| fills) else {
            continue;
        };
        let on = get::<StoragePool>(store, &keys::storage_pool(&pool.name)?)
            .await?
            .is_some_and(|(p, _)| {
                p.metadata.uid == pool.uid && node.holds(Some(&p.spec.node), p.status.node_uid)
            });
        if on {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a volume is still being filled from the image `uid`.
fn being_copied(volumes: &[(Volume, torngat_store::Versioned)], uid: Uuid) -> bool {
    volumes.iter().any(|(v, _)| {
        v.status.fill.is_some_and(|f| f.image == uid)
            && !v.status.filled
            && v.status.owner.is_some()
            && v.metadata.delete_time.is_none()
    })
}

/// What a node reports about an image it imports.
#[derive(Debug, Default)]
pub(crate) struct ImageState {
    pub uid: Uuid,
    pub download_bytes: Option<u64>,
    pub format: Option<ImageFormat>,
    pub size_bytes: Option<u64>,
    pub done: bool,
    pub failed: bool,
    pub message: Option<String>,
}

pub(crate) async fn report_image(
    seam: &torngat_seam::Seam,
    node: &crate::identity::Caller,
    scope: &Scope,
    name: &Name,
    r: ImageState,
    spend: crate::write_budget::Spend<'_>,
) -> Result<(), Status> {
    use crate::service::internal;
    let denied = || Status::permission_denied("the image is not imported by this node");
    let bad = |m: &str| Status::invalid_argument(m.to_owned());
    let key = keys::image(scope, name).map_err(internal)?;
    let (image, _) = get::<Image>(seam, &key)
        .await
        .map_err(internal)?
        .ok_or_else(denied)?;
    if image.metadata.uid != r.uid || !node.holds(image.status.node.as_ref(), image.status.node_uid)
    {
        return Err(denied());
    }
    if image.metadata.delete_time.is_some() || image.status.phase != ImagePhase::Importing {
        return Err(Status::failed_precondition(
            "the image is not being imported",
        ));
    }
    let max = settings(seam).await.map_err(internal)?.max_image_bytes();
    let size_ok = |b: u64| (1..=max).contains(&b);
    if r.download_bytes.is_some_and(|b| !size_ok(b)) || r.size_bytes.is_some_and(|b| !size_ok(b)) {
        return Err(bad("size out of range"));
    }
    if r.format.is_some() != r.size_bytes.is_some() {
        return Err(bad("format and size come together"));
    }
    if r.done && r.failed {
        return Err(bad("done or failed, not both"));
    }
    if r.failed && r.message.is_none() {
        return Err(bad("a failure needs a message"));
    }
    let target = image_volume(name).map_err(internal)?;
    if r.done {
        let v = get::<Volume>(seam, &keys::volume(scope, &target).map_err(internal)?)
            .await
            .map_err(internal)?;
        let ready = v.is_some_and(|(v, _)| {
            v.status.owner == Some(VolumeOwner::Image { image: r.uid })
                && v.status.phase == VolumePhase::Ready
                && v.status.formatted
        });
        if !ready {
            return Err(Status::failed_precondition(
                "the image's volume is not ready",
            ));
        }
    }

    let mut refused: Option<Status> = None;
    let written = modify(seam, &key, |i: &mut Image| {
        if i.metadata.uid != r.uid
            || i.metadata.delete_time.is_some()
            || i.status.phase != ImagePhase::Importing
            || !node.holds(i.status.node.as_ref(), i.status.node_uid)
        {
            refused = Some(Status::failed_precondition(
                "the image is not being imported",
            ));
            return false;
        }
        let mut new = i.status.clone();
        // Written once: what a volume was made from never changes.
        if let Some(b) = r.download_bytes {
            if new.download_bytes.is_some_and(|old| old != b) {
                refused = Some(Status::failed_precondition(
                    "the download size was reported",
                ));
                return false;
            }
            new.download_bytes = Some(b);
        }
        if let (Some(f), Some(b)) = (r.format, r.size_bytes) {
            let known = new.format.is_some() || new.size_bytes != 0;
            if known && (new.format, new.size_bytes) != (Some(f), b) {
                refused = Some(Status::failed_precondition("the format was reported"));
                return false;
            }
            if new.download_bytes.is_none() {
                refused = Some(Status::failed_precondition(
                    "report the download size first",
                ));
                return false;
            }
            new.format = Some(f);
            new.size_bytes = b;
        }
        if r.done {
            if new.size_bytes == 0 {
                refused = Some(Status::failed_precondition("report the format first"));
                return false;
            }
            new.phase = ImagePhase::Ready;
        }
        if r.failed {
            new.phase = ImagePhase::Failed;
        }
        // A report without a message keeps the controller's.
        if r.done {
            new.message = None;
        } else if r.message.is_some() {
            new.message.clone_from(&r.message);
        }
        // Even a report with nothing new: the import goes on.
        if let Err(s) = spend.charged() {
            refused = Some(s);
            return false;
        }
        new.progress_time = Some(now());
        i.status = new;
        i.metadata.etag = None;
        true
    })
    .await;
    if let Some(s) = refused {
        return Err(s);
    }
    match written {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(denied()),
        Err(PlaceError::Conflict) => Err(Status::aborted("concurrent change, retry")),
        Err(e) => Err(internal(e)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    fn obj<T: serde::de::DeserializeOwned>(
        name: &str,
        spec: serde_json::Value,
        status: serde_json::Value,
    ) -> T {
        serde_json::from_value(json!({
            "metadata": {"name": name, "scope": {"kind": "platform"}, "uid": Uuid::now_v7()},
            "spec": spec, "status": status,
        }))
        .unwrap()
    }

    /// #181: a node record that does not decode is unreadable, not gone, and decides nothing: a
    /// pending image is not placed on its node (whose pool, live and with room, would take it
    /// once the record reads again).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_import_is_placed_on_a_node_whose_record_does_not_decode() {
        use crate::node_index::tests::{n, node_record, node_uid, store};
        let (_dir, store) = store().await;
        let put = async |k: torngat_store::Key, v: Vec<u8>| {
            store
                .put(k, v, torngat_store::Precondition::None)
                .await
                .unwrap();
        };
        let nkey = keys::node(&n("n1")).unwrap();
        put(
            keys::storage_pool(&n("p1")).unwrap(),
            serde_json::to_vec(&json!({
                "metadata": {"name": "p1", "scope": {"kind": "platform"}, "uid": Uuid::now_v7(), "generation": 1},
                "spec": {"node": "n1", "driver": "lvm", "source": "vg"},
                "status": {"node_uid": node_uid("n1"), "claimed": true, "ready": true,
                           "capacity_bytes": 100 * GIB},
            }))
            .unwrap(),
        )
        .await;
        put(
            keys::volume_type(&n("fast")).unwrap(),
            serde_json::to_vec(&json!({
                "metadata": {"name": "fast", "scope": {"kind": "platform"}, "uid": Uuid::now_v7(), "generation": 1},
                "spec": {"pools": ["p1"], "description": "d"},
            }))
            .unwrap(),
        )
        .await;
        let ikey = keys::image(&Scope::Platform, &n("m")).unwrap();
        put(
            ikey.clone(),
            serde_json::to_vec(&json!({
                "metadata": {"name": "m", "scope": {"kind": "platform"}, "uid": Uuid::now_v7(), "generation": 1},
                "spec": {"source": {"checksum": {"sha256": "ab".repeat(32)}}, "volume_type": "fast"},
                "status": {"phase": "pending", "uploaded": true},
            }))
            .unwrap(),
        )
        .await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        ctl.live.touch(&crate::node_index::tests::caller("n1"));
        let node_of = async || {
            let v = store.get(&ikey).await.unwrap().unwrap();
            serde_json::from_slice::<Image>(&v.value)
                .unwrap()
                .status
                .node
        };
        put(nkey.clone(), b"not a node".to_vec()).await;
        images_once(&ctl).await.unwrap();
        assert_eq!(node_of().await, None, "placed on an unreadable record");
        // The same, its record readable: placed (the setup is one that places).
        put(nkey, node_record("n1", node_uid("n1"))).await;
        images_once(&ctl).await.unwrap();
        assert_eq!(node_of().await, Some(n("n1")));
        store.shutdown().await.unwrap();
    }

    /// #181: an image import and a node's removal exclude each other. The removal marks the node
    /// first (decommissioned, ineligible); an image pass that read the node before the mark puts
    /// no import on it, nor on a node removed or replaced by another of the name since. A node
    /// rewritten only by its report gets the import, with its id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_import_racing_a_removal_is_refused() {
        use crate::node_index::tests::{n, node_uid, store};
        use torngat_api::node::{NodePhase, Placement};
        let (_dir, store) = store().await;
        let nkey = keys::node(&n("n1")).unwrap();
        let ikey = keys::image(&Scope::Platform, &n("m")).unwrap();
        let image = json!({
            "metadata": {"name": "m", "scope": {"kind": "platform"}, "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"source": {"checksum": {"sha256": "ab".repeat(32)}}, "volume_type": "fast"},
            "status": {"phase": "pending"},
        });
        let image_now = async || -> (Image, u64) {
            let v = store.get(&ikey).await.unwrap().unwrap();
            (serde_json::from_slice(&v.value).unwrap(), v.revision)
        };
        // Each case: what happens to the node's record after the pass read it.
        type Change = fn(&mut Option<Node>);
        let cases: [(&str, Change, bool); 4] = [
            (
                "marked for removal",
                |n| {
                    let n = n.as_mut().unwrap();
                    n.status.phase = NodePhase::Decommissioned;
                    n.spec.placement = Placement::Ineligible;
                },
                false,
            ),
            ("removed", |n| *n = None, false),
            (
                "another node of the name",
                |n| n.as_mut().unwrap().metadata.uid = Uuid::now_v7(),
                false,
            ),
            (
                "only its report",
                |n| n.as_mut().unwrap().status.agent_version = Some("9.9.9".into()),
                true,
            ),
        ];
        for (what, change, placed) in cases {
            let record = crate::node_index::tests::node_record("n1", node_uid("n1"));
            store
                .put(
                    nkey.clone(),
                    record.clone(),
                    torngat_store::Precondition::None,
                )
                .await
                .unwrap();
            store
                .put(
                    ikey.clone(),
                    serde_json::to_vec(&image).unwrap(),
                    torngat_store::Precondition::None,
                )
                .await
                .unwrap();
            let (node, rev) = crate::node_refs::read_node(&store, &n("n1"))
                .await
                .unwrap()
                .unwrap();
            let read = NodeRead::of(&node, rev);
            assert!(read.open, "{what}");
            let mut after = Some(node);
            change(&mut after);
            match after {
                Some(a) => store
                    .put(
                        nkey.clone(),
                        serde_json::to_vec(&a).unwrap(),
                        torngat_store::Precondition::None,
                    )
                    .await
                    .map(drop)
                    .unwrap(),
                None => store
                    .delete(nkey.clone(), torngat_store::Precondition::None)
                    .await
                    .map(drop)
                    .unwrap(),
            }
            let (i, irev) = image_now().await;
            let n_placed = place_import(&store, &i, irev, &n("n1"), read)
                .await
                .unwrap();
            let (i, _) = image_now().await;
            if placed {
                assert_eq!(n_placed, 1, "{what}");
                assert_eq!(
                    (i.status.phase, i.status.node, i.status.node_uid),
                    (ImagePhase::Importing, Some(n("n1")), Some(node_uid("n1"))),
                    "{what}"
                );
            } else {
                assert_eq!(n_placed, 0, "{what}");
                assert_eq!(
                    (i.status.phase, i.status.node, i.status.node_uid),
                    (ImagePhase::Pending, None, None),
                    "{what}: nothing written"
                );
            }
        }
        store.shutdown().await.unwrap();
    }

    #[test]
    fn node_with_most_room() {
        let pool = |name: &str, node: &str, cap: u64, ready: bool| -> StoragePool {
            obj(
                name,
                json!({"node": node, "driver": "lvm", "source": "data"}),
                json!({"claimed": true, "ready": ready, "capacity_bytes": cap,
                       "allocation_unit_bytes": 4 << 20}),
            )
        };
        let pools: BTreeMap<Name, StoragePool> = [
            pool("p1", "n1", 5 * GIB, true),
            pool("p2", "n2", 9 * GIB, true),
            pool("p3", "n3", 99 * GIB, false),
            pool("p4", "n4", GIB / 2, true),
        ]
        .into_iter()
        .map(|p| (p.metadata.name.clone(), p))
        .collect();
        let t = |name: &str, pools: serde_json::Value| -> (Name, VolumeType) {
            (
                Name::new(name).unwrap(),
                obj(name, json!({"pools": pools}), json!(null)),
            )
        };
        let types: BTreeMap<Name, VolumeType> = [
            t("all", json!(["p1", "p2", "p3", "p4"])),
            t("small", json!(["p4"])),
            t("missing", json!(["nope"])),
        ]
        .into_iter()
        .collect();
        let n = |s: &str| Name::new(s).unwrap();
        assert_eq!(
            choose_node(&pools, &types, &n("all"), |_| true),
            Some(n("n2"))
        );
        // Only live nodes.
        let not_n2 = |x: &Name| x.as_str() != "n2";
        assert_eq!(
            choose_node(&pools, &types, &n("all"), not_n2),
            Some(n("n1"))
        );
        assert_eq!(choose_node(&pools, &types, &n("small"), |_| true), None);
        assert_eq!(choose_node(&pools, &types, &n("missing"), |_| true), None);
        assert_eq!(choose_node(&pools, &types, &n("unknown"), |_| true), None);
    }
}
