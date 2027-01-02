//! Images on the controller.
//!
//! The sizes are known only on the node, so the volumes come in steps (each one a compare-and-swap
//! that the next pass repeats if it was interrupted; a volume is made only while the image is as
//! the pass read it):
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
use torngat_api::image::{Image, ImageFormat, ImagePhase, image_volume, staging_volume};
use torngat_api::node::Node;
use torngat_api::settings::ImageSettings;
use torngat_api::storage::{
    GIB, Grant, MAX_VOLUME_GIB, StoragePool, Volume, VolumeOwner, VolumePhase, VolumeSpec,
    VolumeType, VolumeUse,
};
use torngat_api::{Name, Scope};
use torngat_seam::{Reach, reach};
use torngat_store::{Condition, Kv, Operation, StoreError, Transaction};
use uuid::Uuid;

use crate::disks::{changed, create_volume, delete_volume, new_volume};
use crate::grants::{Settling, Wanted};
use crate::one_uid::Unused;
use crate::scheduler::{ScheduleError, list_all};
use crate::storage::{PlaceError, all, get, modify, place_volume, rounded, unreadable, usable};
use crate::{Sched, keys, ops};

/// An import that does not move on for this long fails: its node is gone, or it has no room.
pub const PROGRESS_DEADLINE: Duration = Duration::from_secs(15 * 60);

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
        .map(|p| (reach(p), p))
        .filter(|(Reach::One { node, .. }, p)| usable(p) && live(node))
        .map(|(Reach::One { node, .. }, p)| {
            let free = p
                .status
                .capacity_bytes
                .saturating_sub(p.status.reserved_bytes());
            (free, p, node)
        })
        // Room for at least the smallest volume.
        .filter(|(free, p, _)| *free >= rounded(p, GIB))
        .max_by_key(|(free, ..)| *free)
        .map(|(.., node)| node.clone())
}

/// One pass. Returns how many objects it changed.
pub async fn images_once(s: &Sched) -> Result<usize, ScheduleError> {
    let kv = &s.seam;
    // Volumes before images: a volume is made only for an image that exists, so the image of every
    // volume read is in the list below unless it is gone.
    let volumes = all::<Volume>(kv, &keys::all_volumes()?)
        .await?
        .ok_or_else(unreadable)?;
    let images = all::<Image>(kv, &keys::all_images()?)
        .await?
        .ok_or_else(unreadable)?;
    // Each node record's id, the revision it was read at and whether it is open to a new import:
    // its own placement `eligible` (#167; that of `compute` does not close imports) and not being
    // removed. A node record that cannot be read (`Err`) closes its node and decides nothing.
    let nodes: NodeReads = list_all(kv, &keys::nodes()?)
        .await?
        .into_iter()
        .filter_map(|(k, v)| {
            let n = serde_json::from_slice::<Node>(&v.value);
            let read = n.map(|n| NodeRead::of(&n, v.revision)).map_err(drop);
            Some((crate::node_refs::node_name(&k)?, read))
        })
        .collect();
    let mut pools: BTreeMap<Name, StoragePool> = all::<StoragePool>(kv, &keys::storage_pools()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .map(|(p, _)| (p.metadata.name.clone(), p))
        .collect();
    // Before the steps below: a record they make is for the next pass.
    let mut count = grants(Settling::new(kv), &volumes, &images, &pools).await?;
    // Those a new import may go to: on an open node, by its id (#181).
    pools.retain(|_, p| {
        let Reach::One { node, uid } = reach(p);
        matches!(nodes.get(node), Some(Ok(n)) if n.open && uid == Some(n.uid))
    });
    let types: BTreeMap<Name, VolumeType> = all::<VolumeType>(kv, &keys::volume_types()?)
        .await?
        .ok_or_else(unreadable)?
        .into_iter()
        .map(|(t, _)| (t.metadata.name.clone(), t))
        .collect();
    let by_name: BTreeMap<(&Scope, &Name), &Volume> = volumes
        .iter()
        .map(|(v, _)| ((&v.metadata.scope, &v.metadata.name), v))
        .collect();

    // One that says another's uid (#571) is left as it is, as an image is with such a volume.
    let unused = Unused::of::<Image>(images.iter().map(|(i, _)| &i.metadata));
    let unused_volumes = Unused::of::<Volume>(volumes.iter().map(|(v, _)| &v.metadata));
    let left = |i: &Image| {
        let names = [
            staging_volume(&i.metadata.name),
            image_volume(&i.metadata.name),
        ];
        let mut names = names.iter().flatten();
        unused.has(&i.metadata)
            || names.any(|n| {
                let v = by_name.get(&(&i.metadata.scope, n));
                v.is_some_and(|v| unused_volumes.has(&v.metadata))
            })
    };
    for (image, stored) in images.iter().filter(|(i, _)| !left(i)) {
        let copying = being_copied(&volumes, image);
        let r = step(
            s,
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

    // Volumes of images that are gone.
    let of = |i: &Image| (i.metadata.scope.clone(), i.metadata.uid);
    let alive: BTreeSet<(Scope, Uuid)> = images.iter().map(|(i, _)| of(i)).collect();
    for (v, _) in &volumes {
        if let Some(VolumeOwner::Image { image }) = v.status.owner
            && !alive.contains(&(v.metadata.scope.clone(), image))
            && !unused_volumes.has(&v.metadata)
        {
            match delete_volume(kv, v).await {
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
    s: &Sched,
    image: &Image,
    revision: u64,
    volumes: &BTreeMap<(&Scope, &Name), &Volume>,
    (nodes, pools): (&NodeReads, &BTreeMap<Name, StoragePool>),
    types: &BTreeMap<Name, VolumeType>,
    copying: bool,
) -> Result<usize, ScheduleError> {
    let kv = &s.seam;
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
            count += delete_volume(kv, v).await?;
        }
        if !left {
            // Its delete's operation is done in the same write: never while something of it is left.
            let done = match image.status.pending_operation {
                Some(id) => ops::finish(kv, ops::Of::image(image), id).await?,
                None => None,
            };
            let (mut conditions, mut writes): (Vec<_>, Vec<_>) = done.into_iter().unzip();
            let key = keys::image(scope, &image.metadata.name)?;
            conditions.push(Condition::Revision {
                key: key.clone(),
                revision,
            });
            writes.push(Operation::Delete { key });
            match kv.transact(Transaction::new(conditions, writes)).await {
                Ok(_) => count += 1,
                // It or its operation changed since: the next pass looks again.
                Err(StoreError::ConditionFailed { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        return Ok(count);
    }

    match image.status.phase {
        ImagePhase::Pending if image.spec.source.url.is_none() && !image.status.uploaded => {
            tell(kv, image, "waiting for its upload").await
        }
        ImagePhase::Pending => {
            // Live by the id of the node record of that name, as read (#181).
            let Some(node) = choose_node(
                pools,
                types,
                &image.spec.volume_type,
                |n| matches!(nodes.get(n), Some(Ok(read)) if s.live.is_live(read.uid)),
            ) else {
                return tell(
                    kv,
                    image,
                    "waiting for a live node with room in its volume type",
                )
                .await;
            };
            let Some(Ok(read)) = nodes.get(&node).copied() else {
                return Ok(0);
            };
            place_import(kv, image, revision, &node, read).await
        }
        ImagePhase::Importing => {
            let Some(node) = &image.status.node else {
                return Ok(0);
            };
            // Without a time (made by an older version): from now.
            let Some(since) = image.status.progress_time else {
                return changed(
                    modify_image(kv, image, |i| {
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
                    modify_image(kv, image, |i| {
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
                return tell(kv, image, why).await;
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
                        let ikey = keys::image(scope, &image.metadata.name)?;
                        // Not made: the image changed since this pass read it.
                        if create_volume(kv, &v, (ikey, revision)).await? {
                            count += 1;
                        }
                    }
                    Some(v) if v.status.owner == Some(owner) => {
                        if v.status.phase != VolumePhase::Pending {
                            continue;
                        }
                        match place_volume(s, scope, &n, v.metadata.uid, Some((node, uid))).await {
                            Ok(_) => {
                                count += 1 + untell(kv, image, NO_ROOM_ON_NODE).await?;
                            }
                            Err(PlaceError::Conflict | PlaceError::NotPending) => count += 1,
                            Err(PlaceError::NoRoom(_)) => {
                                count += tell(kv, image, NO_ROOM_ON_NODE).await?;
                            }
                            Err(PlaceError::Controller(e)) => return Err(e),
                            Err(e) => {
                                tracing::warn!(volume = %n, error = %e, "cannot place an image's volume");
                            }
                        }
                    }
                    Some(_) => {
                        let problem = format!("volume {n} already exists");
                        count += tell(kv, image, &problem).await?;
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
            // One failure holds the other back in no pass.
            let ended = end_create(kv, image, revision).await;
            for v in done.into_iter().flatten() {
                count += delete_volume(kv, v).await?;
            }
            Ok(count + usize::from(ended?))
        }
        // Set with the delete time, handled above.
        ImagePhase::Deleting => Ok(0),
    }
}

/// Ends the operation of the create of `image`, read at `revision`, which is ready or failed, and clears
/// its link, in one write ([`ops::complete_of`]). Whether it did: not when there is none any more.
async fn end_create(kv: &impl Kv, image: &Image, revision: u64) -> Result<bool, ScheduleError> {
    let Some(id) = image.status.pending_operation else {
        return Ok(false);
    };
    let Some(error) = torngat_seam::record::image_create_ended(&image.status) else {
        return Ok(false);
    };
    let mut cleared = image.clone();
    cleared.status.pending_operation = None;
    cleared.metadata.etag = None;
    let key = keys::image(&image.metadata.scope, &image.metadata.name)?;
    let cleared = (key, revision, serde_json::to_vec(&cleared)?);
    ops::complete_of(kv, cleared, ops::Of::image(image), id, |_| error.clone()).await
}

/// Gives a pending image its node `node`, read as `read`, in one write on the condition that the
/// node's record and the image are still as read (#181, owner's decision Q182 a): an import never
/// lands on a node removed, closed or replaced since. When only the node's record changed (a
/// report, its reachability), it is read again and, still the same node and still open, tried once
/// more in this pass; otherwise the next pass chooses again.
async fn place_import(
    kv: &impl Kv,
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
        match crate::node_refs::place(kv, node, read.revision, at, value.clone()).await? {
            crate::node_refs::Placed::Done => return Ok(1),
            // Changed since this pass read it: the next pass looks again.
            crate::node_refs::Placed::ObjectChanged => return Ok(0),
            crate::node_refs::Placed::NodeChanged if again => {
                let fresh = crate::node_refs::read_node(kv, node).await?;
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
    kv: &impl Kv,
    image: &Image,
    mut change: impl FnMut(&mut Image) -> bool,
) -> Result<Option<Image>, PlaceError> {
    let key = keys::image(&image.metadata.scope, &image.metadata.name)?;
    let uid = image.metadata.uid;
    modify(kv, &key, |i: &mut Image| {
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
async fn untell(kv: &impl Kv, image: &Image, problem: &str) -> Result<usize, ScheduleError> {
    if image.status.message.as_deref() != Some(problem) {
        return Ok(0);
    }
    changed(
        modify_image(kv, image, |i| {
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
async fn tell(kv: &impl Kv, image: &Image, problem: &str) -> Result<usize, ScheduleError> {
    if image.status.message.as_deref() == Some(problem) {
        return Ok(0);
    }
    changed(
        modify_image(kv, image, |i| {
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
    kv: &impl Kv,
    node: &Name,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), ScheduleError> {
    let on = crate::node_refs::node_uid(kv, node).await?;
    let settings = match settings(kv).await {
        Ok(s) => serde_json::to_vec(&s)?,
        Err(PlaceError::Controller(e)) => return Err(e),
        Err(e) => return Err(ScheduleError::Store(StoreError::Raft(e.to_string()))),
    };
    let images = all::<Image>(kv, &keys::all_images()?)
        .await?
        .ok_or_else(unreadable)?;
    let unused = Unused::of::<Image>(images.iter().map(|(i, _)| &i.metadata));
    let images = images
        .into_iter()
        .filter(|(i, _)| !unused.has(&i.metadata))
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

/// Brings the grants of the images' volumes in line with what the images want ([`crate::grants`]): an
/// image's two volumes are written while it is imported, on the node that imports it, and its volume
/// is read while a volume on that node is to be filled from it. Returns how many it changed.
async fn grants(
    mut settling: Settling<'_>,
    volumes: &[(Volume, torngat_store::Versioned)],
    images: &[(Image, torngat_store::Versioned)],
    pools: &BTreeMap<Name, StoragePool>,
) -> Result<usize, ScheduleError> {
    let unused = Unused::of::<Volume>(volumes.iter().map(|(v, _)| &v.metadata));
    let unused_images = Unused::of::<Image>(images.iter().map(|(i, _)| &i.metadata));
    let by_uid: BTreeMap<(&Scope, Uuid), &Image> = images
        .iter()
        .filter(|(i, _)| !unused_images.has(&i.metadata))
        .map(|(i, _)| ((&i.metadata.scope, i.metadata.uid), i))
        .collect();
    let on = |v: &Volume| {
        let r = v.status.pool.as_ref()?;
        let p = pools.get(&r.name).filter(|p| p.metadata.uid == r.uid)?;
        Some(reach(p))
    };
    // The volumes to be filled, by the one that they are filled from.
    let mut fills: BTreeMap<Uuid, Vec<&Volume>> = BTreeMap::new();
    for (u, _) in volumes {
        if let Some(f) = &u.status.fill
            && !u.status.filled
            && u.metadata.delete_time.is_none()
        {
            fills.entry(f.volume).or_default().push(u);
        }
    }
    let mut count = 0;
    for (v, _) in volumes.iter().filter(|(v, _)| !unused.has(&v.metadata)) {
        // Of a gone image: deleted, and its node closes it first.
        let image = (v.status.owner)
            .and_then(|o| o.image())
            .and_then(|i| by_uid.get(&(&v.metadata.scope, i)));
        let (Some(image), Some(place)) = (image, on(v)) else {
            continue;
        };
        let Reach::One {
            uid: Some(node), ..
        } = place
        else {
            continue;
        };
        let used_on = |used_for| Wanted::On {
            node_uid: node,
            used_for,
        };
        let uid = image.metadata.uid;
        let holds_it = image_volume(&image.metadata.name).as_ref() == Ok(&v.metadata.name);
        let to_fill = || {
            fills.get(&v.metadata.uid).is_some_and(|all| {
                all.iter()
                    .any(|u| may_fill(&v.metadata.scope, &u.metadata.scope) && on(u) == Some(place))
            })
        };
        let wanted = if image.metadata.delete_time.is_some() {
            // Granted no more. One that its node has open stays while a volume there is to be filled
            // from it, so that a copy that runs is not cut; another may still begin under it.
            let read = VolumeUse::Read(uid);
            let open = |g: &Grant| g.open && g.used_for == read;
            match v.status.grants.iter().any(open) && to_fill() {
                true => used_on(read),
                false => Wanted::Nothing,
            }
        } else {
            let imports = (image.status.node.as_ref())
                .zip(image.status.node_uid)
                .is_some_and(|(name, id)| place.is_on(name, id));
            match image.status.phase {
                ImagePhase::Importing if imports => used_on(VolumeUse::Import(uid)),
                ImagePhase::Ready if holds_it && to_fill() => used_on(VolumeUse::Read(uid)),
                _ => Wanted::Nothing,
            }
        };
        count += settling.settle(v, wanted).await?;
    }
    Ok(count)
}

/// Whether a volume of `volume` may be filled from an image of `image`: of its own project, or of the
/// platform (`ImageRef::scope`). A volume's record says the uids alone (#571).
pub(crate) fn may_fill(image: &Scope, volume: &Scope) -> bool {
    image == volume || *image == Scope::Platform
}

/// Whether a volume is still being filled from `image`.
fn being_copied(volumes: &[(Volume, torngat_store::Versioned)], image: &Image) -> bool {
    volumes.iter().any(|(v, _)| {
        (v.status.fill).is_some_and(|f| f.image == image.metadata.uid)
            && may_fill(&image.metadata.scope, &v.metadata.scope)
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
    use crate::Controller;
    use serde_json::json;
    use torngat_store::Precondition;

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
        images_once(ctl.sched()).await.unwrap();
        assert_eq!(node_of().await, None, "placed on an unreadable record");
        // The same, its record readable: placed (the setup is one that places).
        put(nkey, node_record("n1", node_uid("n1"))).await;
        images_once(ctl.sched()).await.unwrap();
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

    /// The image pass reads the volumes before the images: a volume it read whose image it did not
    /// read is one of an image that is gone, never of one made since. A source check: the pass has
    /// no moment between the two that a test can take.
    #[test]
    fn the_image_pass_reads_volumes_before_images() {
        let src = include_str!("images.rs");
        let (_, pass) = src.split_once("pub async fn images_once(").unwrap();
        let (pass, _) = pass.split_once("\n}\n").unwrap();
        let read = |what: &str| {
            let found: Vec<usize> = pass.match_indices(what).map(|(i, _)| i).collect();
            assert_eq!(found.len(), 1, "{what}");
            found[0]
        };
        assert!(read("all::<Volume>(") < read("all::<Image>("));
    }

    /// A volume says the uid of the image it is filled from, and nothing of its scope (#571): one of a
    /// customer holds back the deletion of a platform's image, which it may be filled from, and not of an
    /// image of another project.
    #[test]
    fn a_volume_holds_only_an_image_it_may_be_filled_from() {
        use crate::node_index::tests::projects;
        let [web, db] = &projects()[..] else {
            unreachable!()
        };
        let mut image: Image = obj(
            "m",
            json!({"source": {"checksum": {"sha256": "ab".repeat(32)}}, "volume_type": "fast"}),
            json!({"phase": "deleting"}),
        );
        let mut v: Volume = obj(
            "vm-boot",
            json!({"volume_type": "fast", "size_gib": 1}),
            json!({"phase": "ready", "owner": {"instance": Uuid::now_v7(), "delete_with_it": true},
                   "fill": {"image": image.metadata.uid, "volume": Uuid::now_v7(), "size_bytes": 1}}),
        );
        v.metadata.scope = web.clone();
        for (of, held) in [(&Scope::Platform, true), (web, true), (db, false)] {
            image.metadata.scope = of.clone();
            let value = serde_json::to_vec(&v).unwrap();
            let volumes = [(v.clone(), torngat_store::Versioned { revision: 1, value })];
            assert_eq!(being_copied(&volumes, &image), held, "{of:?}");
        }
    }

    /// An image record under a customer's key that says it is the platform's image `m`, being deleted,
    /// with that image's uid: the platform image and its volume stay (#571).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_that_says_platform_does_not_delete_the_platform_s_volume() {
        use crate::node_index::tests::{n, projects};
        let (_dir, store, ctl, mut image) = importing().await;
        image.status.phase = ImagePhase::Ready;
        put_image(&store, &image).await;
        let v: Volume = obj(
            image_volume(&n("m")).unwrap().as_str(),
            json!({"volume_type": "fast", "size_gib": 2}),
            json!({"phase": "ready", "owner": {"image": image.metadata.uid},
                   "pool": {"name": "p1", "uid": Uuid::now_v7()}}),
        );
        let vkey = keys::volume(&Scope::Platform, &v.metadata.name).unwrap();
        let bytes = serde_json::to_vec(&v).unwrap();
        store
            .put(vkey.clone(), bytes.clone(), Precondition::None)
            .await
            .unwrap();
        let mut lie = image.clone();
        lie.metadata.delete_time = Some(now());
        lie.status.phase = ImagePhase::Deleting;
        let at = keys::image(&projects()[0], &n("m")).unwrap();
        let lie = serde_json::to_vec(&lie).unwrap();
        store.put(at, lie, Precondition::None).await.unwrap();
        images_once(ctl.sched()).await.unwrap();
        assert_eq!(store.get(&vkey).await.unwrap().unwrap().value, bytes);
        assert!(store.get(&image_key(&image)).await.unwrap().is_some());
        store.shutdown().await.unwrap();
    }

    /// An image that node n1 imports, whose two sizes are reported and whose volumes are not made
    /// yet, on the store of a controller.
    async fn importing() -> (tempfile::TempDir, torngat_store::Store, Controller, Image) {
        use crate::node_index::tests::{n, node_record, node_uid, store};
        let (dir, store) = store().await;
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                node_record("n1", node_uid("n1")),
                Precondition::None,
            )
            .await
            .unwrap();
        let mut image: Image = obj(
            "m",
            json!({"source": {"checksum": {"sha256": "ab".repeat(32)}}, "volume_type": "fast"}),
            json!({"phase": "importing", "uploaded": true, "node": "n1",
                   "node_uid": node_uid("n1"), "download_bytes": GIB, "size_bytes": 2 * GIB}),
        );
        image.status.progress_time = Some(now());
        put_image(&store, &image).await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        (dir, store, ctl, image)
    }

    fn image_key(i: &Image) -> torngat_store::Key {
        keys::image(&i.metadata.scope, &i.metadata.name).unwrap()
    }

    /// Writes `i`; returns the revision.
    async fn put_image(store: &torngat_store::Store, i: &Image) -> u64 {
        let value = serde_json::to_vec(i).unwrap();
        store
            .put(image_key(i), value, Precondition::None)
            .await
            .unwrap()
    }

    /// The pass's step for `image` as read at `revision`, before any volume was made.
    async fn step_as_read(ctl: &Controller, image: &Image, revision: u64) -> usize {
        use crate::node_index::tests::{n, node_uid};
        let read = NodeRead {
            uid: node_uid("n1"),
            revision: 0,
            open: true,
        };
        let nodes: NodeReads = [(n("n1"), Ok(read))].into_iter().collect();
        step(
            ctl.sched(),
            image,
            revision,
            &BTreeMap::new(),
            (&nodes, &BTreeMap::new()),
            &BTreeMap::new(),
            false,
        )
        .await
        .unwrap()
    }

    /// The images that own the volumes stored, by the volumes' names.
    async fn owners(store: &torngat_store::Store) -> Vec<(String, Uuid)> {
        all::<Volume>(store, &keys::all_volumes().unwrap())
            .await
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|(v, _)| {
                let owner = v.status.owner.and_then(|o| o.image()).unwrap();
                (v.metadata.name.to_string(), owner)
            })
            .collect()
    }

    fn both(uid: Uuid) -> Vec<(String, Uuid)> {
        vec![("m-image".into(), uid), ("m-staging".into(), uid)]
    }

    /// A volume type marked for deletion does not stop the volumes of an image that exists: the
    /// delete that marked it finds the image, and is refused (#623).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_s_volumes_are_made_and_placed_while_its_type_is_being_deleted() {
        use crate::node_index::tests::{n, node_uid, put_marked_type};
        let (_dir, store, ctl, image) = importing().await;
        put_marked_type(&store, "fast", &["p1"]).await;
        let uid = Uuid::now_v7();
        let pool = json!({
            "metadata": {"name": "p1", "scope": {"kind": "platform"}, "uid": uid, "generation": 1},
            "spec": {"node": "n1", "driver": "lvm", "source": "vg"},
            "status": {"node_uid": node_uid("n1"), "claimed": true, "ready": true,
                       "capacity_bytes": 100 * GIB, "allocation_unit_bytes": 4 << 20},
        });
        let key = keys::storage_pool(&n("p1")).unwrap();
        let put = store.put(key, pool.to_string().into_bytes(), Precondition::None);
        put.await.unwrap();
        assert_eq!(images_once(ctl.sched()).await.unwrap(), 2);
        assert_eq!(owners(&store).await, both(image.metadata.uid));
        images_once(ctl.sched()).await.unwrap();
        let made = all::<Volume>(&store, &keys::all_volumes().unwrap()).await;
        for (v, _) in made.unwrap().unwrap() {
            assert_eq!(v.status.pool.unwrap().uid, uid, "{}", v.metadata.name);
        }
        store.shutdown().await.unwrap();
    }

    /// #145: the image is deleted between the pass's read and its writes: neither of its volumes
    /// is made. The control: still there, it gets both.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_s_volume_is_not_made_for_an_image_that_is_gone() {
        for gone in [true, false] {
            let (_dir, store, ctl, image) = importing().await;
            let read = store.get(&image_key(&image)).await.unwrap().unwrap();
            if gone {
                store
                    .delete(image_key(&image), Precondition::None)
                    .await
                    .unwrap();
            }
            let count = step_as_read(&ctl, &image, read.revision).await;
            let made = if gone {
                vec![]
            } else {
                both(image.metadata.uid)
            };
            assert_eq!(owners(&store).await, made, "gone: {gone}");
            assert_eq!(count, made.len(), "gone: {gone}");
            store.shutdown().await.unwrap();
        }
    }

    /// #145: the image is deleted and made again under its name between the pass's read and its
    /// writes: no volume is made for the old one, and the next pass makes the new one's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_s_volume_is_not_made_for_an_image_made_again_under_its_name() {
        let (_dir, store, ctl, old) = importing().await;
        let read = store.get(&image_key(&old)).await.unwrap().unwrap();
        store
            .delete(image_key(&old), Precondition::None)
            .await
            .unwrap();
        let mut new = old.clone();
        new.metadata.uid = Uuid::now_v7();
        put_image(&store, &new).await;

        assert_eq!(step_as_read(&ctl, &old, read.revision).await, 0);
        assert_eq!(owners(&store).await, [], "made for the old image");
        assert_eq!(images_once(ctl.sched()).await.unwrap(), 2);
        assert_eq!(owners(&store).await, both(new.metadata.uid));
        store.shutdown().await.unwrap();
    }

    /// #145: an ordinary write of the image (a report) between the pass's read and its writes
    /// costs one pass, no more: nothing is made and nothing is written about it, and the next
    /// pass makes both volumes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_written_since_the_read_gets_its_volumes_at_the_next_pass() {
        let (_dir, store, ctl, image) = importing().await;
        let read = store.get(&image_key(&image)).await.unwrap().unwrap();
        let mut reported = image.clone();
        reported.status.progress_time = Some(now());
        let written = put_image(&store, &reported).await;

        assert_eq!(step_as_read(&ctl, &image, read.revision).await, 0);
        assert_eq!(owners(&store).await, []);
        let stored = store.get(&image_key(&image)).await.unwrap().unwrap();
        assert_eq!(stored.revision, written, "written about");
        assert_eq!(images_once(ctl.sched()).await.unwrap(), 2);
        assert_eq!(owners(&store).await, both(image.metadata.uid));
        store.shutdown().await.unwrap();
    }

    /// A write between the pass's read of an image and its end costs one pass (#555). A first delete that
    /// gives a marked image its operation: the image is not removed with that left open. A delete of an
    /// image that just became ready: its create is not said to be done over it, nor its link taken away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_s_operation_is_ended_only_on_the_image_as_read() {
        use torngat_api::operation::{Operation, OperationVerb};
        for marked in [true, false] {
            let (_dir, store, ctl, mut image) = importing().await;
            let (created, id) = (Uuid::now_v7(), Uuid::now_v7());
            let put_open = async |id: Uuid, verb| {
                let target = "platform/images/m".to_owned();
                let op = Operation::of_platform(id, verb, target, now());
                let at = keys::operation(&Scope::Platform, id).unwrap();
                let value = serde_json::to_vec(&op).unwrap();
                store.put(at, value, Precondition::None).await.unwrap();
            };
            let done = async |id: Uuid| {
                let at = keys::operation(&Scope::Platform, id).unwrap();
                let read = store.get(&at).await.unwrap().unwrap();
                serde_json::from_slice::<Operation>(&read.value)
                    .unwrap()
                    .done
            };
            put_open(created, OperationVerb::Create).await;
            put_open(id, OperationVerb::Delete).await;
            if marked {
                image.status.phase = ImagePhase::Deleting;
                image.metadata.delete_time = Some(now());
            } else {
                image.status.phase = ImagePhase::Ready;
                image.status.pending_operation = Some(created);
            }
            let read = put_image(&store, &image).await;
            let mut linked = image.clone();
            linked.status.phase = ImagePhase::Deleting;
            linked.metadata.delete_time.get_or_insert(now());
            linked.status.pending_operation = Some(id);
            let written = put_image(&store, &linked).await;

            assert_eq!(step_as_read(&ctl, &image, read).await, 0, "{marked}");
            let stored = store.get(&image_key(&image)).await.unwrap().unwrap();
            assert_eq!(stored.revision, written, "{marked}");
            assert!(!done(id).await && !done(created).await, "{marked}");
            images_once(ctl.sched()).await.unwrap();
            assert!(store.get(&image_key(&image)).await.unwrap().is_none());
            assert!(done(id).await && !done(created).await, "{marked}");
            store.shutdown().await.unwrap();
        }
    }

    /// #145: volumes of the names of the image's two, made between the pass's read and its writes,
    /// the image as read, are never written over: they stay as they are, with no owner.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_image_s_volume_is_not_made_over_a_volume_of_its_name() {
        let (_dir, store, ctl, image) = importing().await;
        let read = store.get(&image_key(&image)).await.unwrap().unwrap();
        let mut others = Vec::new();
        for name in ["m-staging", "m-image"] {
            let other: Volume = obj(
                name,
                json!({"volume_type": "fast", "size_gib": 1}),
                json!({}),
            );
            let key = keys::volume(&image.metadata.scope, &other.metadata.name).unwrap();
            let value = serde_json::to_vec(&other).unwrap();
            let revision = store
                .put(key.clone(), value, Precondition::None)
                .await
                .unwrap();
            others.push((key, revision, other.metadata.uid));
        }

        let count = step_as_read(&ctl, &image, read.revision).await;
        for (key, revision, uid) in others {
            let stored = store.get(&key).await.unwrap().unwrap();
            let v: Volume = serde_json::from_slice(&stored.value).unwrap();
            assert_eq!(
                (stored.revision, v.metadata.uid),
                (revision, uid),
                "{key:?} written over"
            );
        }
        assert_eq!(count, 0);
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
