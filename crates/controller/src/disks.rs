//! Instance disks.
//!
//! - A boot disk is the volume `<instance>-boot`, made by the controller and owned by the instance
//!   (`status.owner`). Only its owner uses it. When the instance is gone it is deleted, or with
//!   `boot_disk.keep` it becomes a volume like any other. The write that removes the instance
//!   settles which, from its record (`torngat_seam::remove_instance`): until then
//!   `owner.delete_with_it` only shows what `keep` said at the last pass.
//! - A volume is attached (`status.attached_to`) to the one instance that lists it, once that
//!   instance has a node: placed on that node first if it was not placed yet. Local volumes bind
//!   instances to their node, so the scheduler takes them into account ([`Needs`]).
//! - Its node may open it only once it is granted to it (`crate::grants`), which is done once the
//!   instance is on that node.
//! - A volume is released when its instance is gone or no longer lists it, and only once its node
//!   closed it and gave its grant back: the instance's VM may still be stopping. An instance being
//!   deleted is not gone: it is removed only once its node reported it stopped (`crate::deletes`).
//! - If an instance or volume does not decode, nothing is released or deleted.

use std::collections::{BTreeMap, HashMap};

use time::OffsetDateTime;
use torngat_api::compute::{BootDisk, ImageRef, Instance};
use torngat_api::image::{Image, ImagePhase, image_volume};
use torngat_api::meta::Cell;
use torngat_api::storage::{
    Fill, GIB, StoragePool, Volume, VolumeOwner, VolumePhase, VolumeSpec, VolumeStatus, VolumeType,
    VolumeUse,
};
use torngat_api::{Name, Object, ObjectMeta, Scope};
use torngat_seam::record::Record;
use torngat_seam::{Reach, reach};
use torngat_store::{Condition, Key, Kv, Operation, Precondition, StoreError, Transaction};
use uuid::Uuid;

use crate::grants::{Settling, Wanted, settle};
use crate::one_uid::Unused;
use crate::scheduler::ScheduleError;
use crate::storage::{PlaceError, all, get, modify, place_volume, rounded, usable};
use crate::{Sched, keys};

/// Every instance, pool, type and volume, and the id of each node record, read once per pass.
#[derive(Debug)]
pub struct World {
    pub instances: Vec<Instance>,
    /// The revision each instance that is used was read at, by uid: its boot disk is made on the
    /// condition that it is still there ([`create_volume`]).
    revisions: BTreeMap<Uuid, u64>,
    /// The unique id of each node record, by name (#181): an object is on a node by this id.
    nodes: crate::node_refs::NodeUids,
    volumes: BTreeMap<Scope, BTreeMap<Name, Volume>>,
    /// Scope and name of each volume that is used, by uid.
    by_uid: BTreeMap<Uuid, (Scope, Name)>,
    images: BTreeMap<(Scope, Name), Image>,
    pools: BTreeMap<Name, StoragePool>,
    types: BTreeMap<Name, VolumeType>,
    /// The instances, volumes and images that are not used, as another says their uid (#571).
    unused: UnusedOf,
}

#[derive(Debug, Default)]
struct UnusedOf {
    instances: Unused,
    volumes: Unused,
    images: Unused,
}

impl World {
    /// `None` if an object does not decode.
    pub(crate) async fn read(kv: &impl Kv) -> Result<Option<Self>, ScheduleError> {
        // The instances before the volumes, on purpose: the write that removed an instance missing
        // here settled its boot volume, which is then read as settled (#602).
        let (Some(instances), Some(volumes), Some(pools), Some(types), Some(images)) = (
            all::<Instance>(kv, &keys::all_instances()?).await?,
            all::<Volume>(kv, &keys::all_volumes()?).await?,
            all::<StoragePool>(kv, &keys::storage_pools()?).await?,
            all::<VolumeType>(kv, &keys::volume_types()?).await?,
            all::<Image>(kv, &keys::all_images()?).await?,
        ) else {
            return Ok(None);
        };
        let nodes = crate::node_refs::node_uids(kv).await?;
        let unused = UnusedOf {
            instances: Unused::of::<Instance>(instances.iter().map(|(i, _)| &i.metadata)),
            volumes: Unused::of::<Volume>(volumes.iter().map(|(v, _)| &v.metadata)),
            images: Unused::of::<Image>(images.iter().map(|(i, _)| &i.metadata)),
        };
        // Of the instances the deletes pass tells.
        unused
            .volumes
            .warn("volume", "attached to nothing and sent to no node");
        unused.images.warn("image", "nothing is filled from them");
        let mut by_scope: BTreeMap<Scope, BTreeMap<Name, Volume>> = BTreeMap::new();
        let mut by_uid = BTreeMap::new();
        for (v, _) in volumes {
            if !unused.volumes.has(&v.metadata) {
                by_uid.insert(
                    v.metadata.uid,
                    (v.metadata.scope.clone(), v.metadata.name.clone()),
                );
            }
            by_scope
                .entry(v.metadata.scope.clone())
                .or_default()
                .insert(v.metadata.name.clone(), v);
        }
        Ok(Some(Self {
            revisions: instances
                .iter()
                .filter(|(i, _)| !unused.instances.has(&i.metadata))
                .map(|(i, v)| (i.metadata.uid, v.revision))
                .collect(),
            instances: instances.into_iter().map(|(i, _)| i).collect(),
            nodes,
            volumes: by_scope,
            by_uid,
            images: images
                .into_iter()
                .map(|(i, _)| ((i.metadata.scope.clone(), i.metadata.name.clone()), i))
                .collect(),
            pools: pools
                .into_iter()
                .map(|(p, _)| (p.metadata.name.clone(), p))
                .collect(),
            types: types
                .into_iter()
                .map(|(t, _)| (t.metadata.name.clone(), t))
                .collect(),
            unused,
        }))
    }

    fn volume(&self, scope: &Scope, name: &Name) -> Option<&Volume> {
        self.volumes.get(scope)?.get(name)
    }

    fn volume_by_uid(&self, uid: Uuid) -> Option<&Volume> {
        let (scope, name) = self.by_uid.get(&uid)?;
        self.volume(scope, name)
    }

    /// What a boot disk made from `r` is filled with, or why it cannot be made yet. Messages are
    /// for tenants.
    fn fill(&self, inst: &Instance, boot: &BootDisk, r: &ImageRef) -> Result<Fill, String> {
        let scope = r.scope(&inst.metadata.scope);
        let n = &r.name;
        let Some(img) = self.images.get(&(scope.clone(), n.clone())) else {
            return Err(format!("there is no image {n}"));
        };
        if self.unused.images.has(&img.metadata) {
            return Err(format!("image {n} cannot be used now"));
        }
        if img.metadata.delete_time.is_some() {
            return Err(format!("image {n} is being deleted"));
        }
        match img.status.phase {
            ImagePhase::Ready => {}
            ImagePhase::Failed => return Err(format!("image {n} failed")),
            _ => return Err(format!("waiting for image {n}")),
        }
        let need = img.status.size_bytes.div_ceil(GIB);
        if boot.size_gib < need {
            return Err(format!(
                "boot_disk.size_gib must be at least {need} for image {n}"
            ));
        }
        let owner = Some(VolumeOwner::Image {
            image: img.metadata.uid,
        });
        let v = image_volume(n)
            .ok()
            .and_then(|vn| self.volume(&scope, &vn))
            .filter(|v| v.status.owner == owner && v.status.phase == VolumePhase::Ready)
            .filter(|v| !self.unused.volumes.has(&v.metadata))
            .ok_or_else(|| format!("image {n} cannot be used now"))?;
        Ok(Fill {
            image: img.metadata.uid,
            volume: v.metadata.uid,
            size_bytes: img.status.size_bytes,
        })
    }

    /// Why the volume cannot be used, when another says its uid.
    fn unused(&self, v: &Volume) -> Option<String> {
        let unused = self.unused.volumes.has(&v.metadata);
        unused.then(|| format!("volume {} cannot be used now", v.metadata.name))
    }

    /// The node of a placed volume's pool, by name and id; `None` also for a pool on no node
    /// (#181: its node's record under that name holds another id, or none).
    fn node_of(&self, v: &Volume) -> Option<(&Name, Uuid)> {
        let r = v.status.pool.as_ref()?;
        self.pools
            .get(&r.name)
            .filter(|p| p.metadata.uid == r.uid)
            .and_then(|p| self.pool_node(p))
    }

    /// The node a pool is on, by name and id (#181), if its record under that name holds the
    /// pool's `node_uid`.
    fn pool_node<'a>(&self, p: &'a StoragePool) -> Option<(&'a Name, Uuid)> {
        let Reach::One { node, uid } = reach(p);
        let u = uid?;
        (self.nodes.get(node) == Some(&Ok(u))).then_some((node, u))
    }

    /// The node an instance is on, by name and id (#181), if its record under that name holds
    /// the instance's `node_uid`.
    pub(crate) fn instance_node<'a>(&self, inst: &'a Instance) -> Option<(&'a Name, Uuid)> {
        let n = inst.status.node.as_ref()?;
        let u = inst.status.node_uid?;
        (self.nodes.get(n) == Some(&Ok(u))).then_some((n, u))
    }

    /// Why an instance that names a node is on no node (#181); `None` while it is on it, or while
    /// its node's record does not decode (nothing is decided from it).
    pub(crate) fn instance_off(&self, inst: &Instance) -> Option<&'static str> {
        let n = inst.status.node.as_ref()?;
        crate::node_refs::off(&self.nodes, n, inst.status.node_uid)
            .ok()
            .flatten()
    }
}

/// Why `v` cannot be `inst`'s volume `name` now, if it cannot. Messages are for tenants: no node
/// or pool names.
fn refusal(v: &Volume, inst: &Instance, boot: Option<&Name>) -> Option<String> {
    let n = &v.metadata.name;
    let me = inst.metadata.uid;
    if v.status.owner.is_some_and(|o| o.image().is_some()) {
        return Some(format!("volume {n} belongs to an image"));
    }
    let owner = v.status.owner.and_then(|o| o.instance());
    if boot == Some(n) && owner != Some(me) {
        return Some(format!(
            "volume {n} already exists and is not this instance's boot disk"
        ));
    }
    if owner.is_some_and(|o| o != me) {
        return Some(format!("volume {n} is another instance's boot disk"));
    }
    if v.metadata.delete_time.is_some() || v.status.phase == VolumePhase::Deleting {
        return Some(format!("volume {n} is being deleted"));
    }
    if v.status.phase == VolumePhase::Failed {
        return Some(format!("volume {n} failed"));
    }
    if v.status.attached_to.is_some_and(|u| u != me) {
        return Some(format!("volume {n} is used by another instance"));
    }
    // Its instance is gone, but its node has not closed it yet.
    if !v.status.is_released() && v.status.attached_to.is_none() {
        return Some(format!("volume {n} is still open on its node"));
    }
    None
}

/// What an instance's volumes ask of its node.
#[derive(Debug, Default)]
pub(crate) struct Needs {
    /// The node that its placed volumes are on, by name and id (#181).
    pub node: Option<(Name, Uuid)>,
    /// Volumes still to be placed.
    pub pending: Vec<Volume>,
}

/// What `inst`'s volumes ask of its node, or why it cannot run yet.
pub(crate) fn needs(w: &World, inst: &Instance) -> Result<Needs, String> {
    let scope = &inst.metadata.scope;
    let name = &inst.metadata.name;
    let boot = inst.spec.boot_volume(name).map_err(|e| e.to_string())?;
    let mut out = Needs::default();
    for n in inst.spec.volumes(name).map_err(|e| e.to_string())? {
        let Some(v) = w.volume(scope, &n) else {
            return Err(format!("there is no volume {n}"));
        };
        if let Some(r) = w.unused(v).or_else(|| refusal(v, inst, boot.as_ref())) {
            return Err(r);
        }
        if v.status.pool.is_none() {
            // Filled on the node that has its image.
            if let Some(f) = v.status.fill {
                let (node, uid) = w
                    .volume_by_uid(f.volume)
                    .filter(|iv| crate::images::may_fill(&iv.metadata.scope, scope))
                    .and_then(|iv| w.node_of(iv))
                    .ok_or_else(|| format!("the image of volume {n} cannot be used now"))?;
                match &out.node {
                    Some(other) if (&other.0, other.1) != (node, uid) => {
                        return Err("its volumes are on different nodes".into());
                    }
                    _ => out.node = Some((node.clone(), uid)),
                }
            }
            out.pending.push(v.clone());
            continue;
        }
        let Some((node, uid)) = w.node_of(v) else {
            return Err(format!("volume {n} is being placed"));
        };
        match &out.node {
            Some(other) if (&other.0, other.1) != (node, uid) => {
                return Err("its volumes are on different nodes".into());
            }
            _ => out.node = Some((node.clone(), uid)),
        }
    }
    Ok(out)
}

/// Whether `pending` volumes can all be placed on `node`, by name and id (an estimate: placement
/// decides).
pub(crate) fn fits(w: &World, node: (&Name, Uuid), pending: &[Volume]) -> bool {
    let mut taken: HashMap<&Name, u64> = HashMap::new();
    pending.iter().all(|v| {
        let Some(t) = w.types.get(&v.spec.volume_type) else {
            return false;
        };
        let pool = t
            .spec
            .pools
            .iter()
            .filter_map(|p| w.pools.get(p))
            .find(|p| {
                let free = p
                    .status
                    .capacity_bytes
                    .saturating_sub(p.status.reserved_bytes())
                    .saturating_sub(taken.get(&p.metadata.name).copied().unwrap_or(0));
                usable(p)
                    && w.pool_node(p) == Some(node)
                    && free >= rounded(p, v.spec.device_bytes())
            });
        match pool {
            Some(p) => {
                *taken.entry(&p.metadata.name).or_default() += rounded(p, v.spec.device_bytes());
                true
            }
            None => false,
        }
    })
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn now() -> Option<OffsetDateTime> {
    Some(OffsetDateTime::now_utc())
}

/// A pass's count of changes, from a compare-and-swap that may have lost a race (retried next pass).
pub(crate) fn changed<T>(r: Result<T, PlaceError>) -> Result<usize, ScheduleError> {
    match r {
        Ok(_) | Err(PlaceError::Conflict) => Ok(1),
        Err(PlaceError::Controller(e)) => Err(e),
        Err(e) => Err(ScheduleError::Store(StoreError::Raft(e.to_string()))),
    }
}

/// Attaches `inst`'s volume `name` on `node` (by name and id, #181), placing it there first if
/// needed. Returns whether it changed anything; `w` saves the reads when it is already done.
pub(crate) async fn attach(
    s: &Sched,
    w: &World,
    inst: &Instance,
    name: &Name,
    node: (&Name, Uuid),
) -> Result<bool, String> {
    let scope = &inst.metadata.scope;
    let me = inst.metadata.uid;
    let boot = inst.spec.boot_volume(&inst.metadata.name).map_err(err)?;
    if let Some(v) = w.volume(scope, name) {
        if let Some(problem) = w.unused(v) {
            return Err(problem);
        }
        if v.status.attached_to == Some(me)
            && w.node_of(v) == Some(node)
            && refusal(v, inst, boot.as_ref()).is_none()
        {
            return Ok(false);
        }
    }
    let key = keys::volume(scope, name).map_err(err)?;
    for _ in 0..4 {
        let Some((v, _)) = get::<Volume>(&s.seam, &key).await.map_err(err)? else {
            return Err(format!("there is no volume {name}"));
        };
        if let Some(r) = refusal(&v, inst, boot.as_ref()) {
            return Err(r);
        }
        match v.status.phase {
            VolumePhase::Pending => {
                match place_volume(s, scope, name, v.metadata.uid, Some(node)).await {
                    Ok(_) | Err(PlaceError::Conflict | PlaceError::NotPending) => continue,
                    Err(PlaceError::NoRoom(_)) => {
                        return Err(format!("there is no room for volume {name} there"));
                    }
                    Err(e) => {
                        tracing::warn!(volume = %name, error = %e, "cannot place a volume");
                        return Err(format!("volume {name} cannot be placed yet"));
                    }
                }
            }
            VolumePhase::Placing => return Err(format!("volume {name} is being placed")),
            _ => {}
        }
        let pool = v.status.pool.as_ref().ok_or("no pool")?;
        let on = get::<StoragePool>(&s.seam, &keys::storage_pool(&pool.name).map_err(err)?)
            .await
            .map_err(err)?
            .filter(|(p, _)| p.metadata.uid == pool.uid)
            .is_some_and(|(p, _)| reach(&p).is_on(node.0, node.1));
        if !on {
            return Err(format!("volume {name} is on another node"));
        }
        if v.status.attached_to == Some(me) {
            return Ok(true);
        }
        let uid = v.metadata.uid;
        modify(&s.seam, &key, |v: &mut Volume| {
            // Checked again on what is written: it may have changed since.
            if v.metadata.uid != uid || refusal(v, inst, boot.as_ref()).is_some() {
                return false;
            }
            if v.status.attached_to.is_some() {
                return false;
            }
            v.status.attached_to = Some(me);
            // Already there: its node may open it at once.
            if w.instance_node(inst) == Some(node) {
                let (node_uid, used_for) = (node.1, VolumeUse::Instance(me));
                settle(&mut v.status, Wanted::On { node_uid, used_for });
            }
            v.metadata.etag = None;
            true
        })
        .await
        .map_err(err)?;
    }
    Err(format!("volume {name} changed meanwhile"))
}

/// Attaches all of `inst`'s volumes on `node` (by name and id). If one fails while the instance
/// has no node yet, those this call attached are released again, so that they do not stay bound
/// to it.
pub(crate) async fn attach_all(
    s: &Sched,
    w: &World,
    inst: &Instance,
    node: (&Name, Uuid),
) -> Result<usize, String> {
    let mut done = Vec::new();
    let mut changed = 0;
    for n in inst.spec.volumes(&inst.metadata.name).map_err(err)? {
        match attach(s, w, inst, &n, node).await {
            Ok(c) => {
                if c {
                    changed += 1;
                    done.push(n);
                }
            }
            Err(e) => {
                if inst.status.node.is_none() {
                    for n in done {
                        let _ = release(&s.seam, &inst.metadata.scope, &n, inst.metadata.uid).await;
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(changed)
}

/// One pass. Returns the world it read (for the scheduler) and how many objects it changed.
pub async fn disks_once(s: &Sched) -> Result<(Option<World>, usize), ScheduleError> {
    let Some(w) = World::read(&s.seam).await? else {
        tracing::warn!("an object does not decode: instance disks are left as they are");
        return Ok((None, 0));
    };
    let (w, count) = disks_pass(s, w).await?;
    Ok((Some(w), count))
}

/// The pass over `w`, as read. Returns `w` for the scheduler, without the instances whose boot
/// disk was not made because something changed since: an instance that is not listed waits for
/// the next `World`, untold, unless the pass changed something else, when the round reads a fresh
/// one.
async fn disks_pass(s: &Sched, mut w: World) -> Result<(World, usize), ScheduleError> {
    let mut count = 0;
    let mut waiting = Vec::new();
    // By scope too: a volume's `attached_to` and `owner` are instances of its own scope. More than one
    // when a record says another's uid (#571): each counts as present.
    let mut by_uid: BTreeMap<(&Scope, Uuid), Vec<&Instance>> = BTreeMap::new();
    for i in &w.instances {
        let of = (&i.metadata.scope, i.metadata.uid);
        by_uid.entry(of).or_default().push(i);
    }

    // One being deleted keeps what it has (its volumes stay attached to it until it is gone) and
    // gets nothing more.
    for inst in w
        .instances
        .iter()
        .filter(|i| i.metadata.delete_time.is_none() && !w.unused.instances.has(&i.metadata))
    {
        let r = async {
            let Some(mut n) = boot_disk(s, &w, inst).await? else {
                waiting.push(inst.metadata.uid);
                return Ok(0);
            };
            if let Some(node) = w.instance_node(inst) {
                n += attach_all(s, &w, inst, node).await?;
            } else if let Some(why) = w.instance_off(inst) {
                // On no node (#181): nothing is attached for it, and its status says why.
                return Err(why.to_owned());
            }
            Ok::<_, String>(n)
        }
        .await;
        match r {
            Ok(n) => count += n,
            Err(problem) => count += tell(s, inst, &problem).await?,
        }
    }

    let mut settling = Settling::new(&s.seam);
    let volumes = w.volumes.values().flat_map(BTreeMap::values);
    for v in volumes.filter(|v| !w.unused.volumes.has(&v.metadata)) {
        let of = |u: Uuid| by_uid.get(&(&v.metadata.scope, u));
        let lists = |i: &&Instance| {
            i.spec
                .volumes(&i.metadata.name)
                .is_ok_and(|names| names.contains(&v.metadata.name))
        };
        if let Some(u) = v.status.attached_to {
            let user = of(u).and_then(|all| all.iter().copied().find(|i| lists(i)));
            count += match user {
                // Released once its node closed it and gave its grant back.
                None if v.status.is_released() => {
                    changed(release(&s.seam, &v.metadata.scope, &v.metadata.name, u).await)?
                }
                user => match wanted(&w, v, user) {
                    Some(wanted) => settling.settle(v, wanted).await?,
                    None => 0,
                },
            };
        }
        if let Some(VolumeOwner::Instance {
            instance,
            delete_with_it,
        }) = v.status.owner
            && of(instance).is_none()
        {
            count += if delete_with_it && !v.spec.delete_protection {
                delete_volume(&s.seam, v).await?
            } else {
                // Kept: now a volume like any other.
                changed(disown(&s.seam, v).await)?
            };
        }
    }
    w.instances.retain(|i| !waiting.contains(&i.metadata.uid));
    Ok((w, count))
}

/// What is wanted of the grants of `v`, which is attached to an instance: `user`, if it is there and
/// lists it. `None`: they stay as they are. An instance being deleted gets none, and keeps what it has
/// until it is gone: its node stops it first. Nor does one whose node cannot be told now lose any.
fn wanted(w: &World, v: &Volume, user: Option<&Instance>) -> Option<Wanted> {
    let Some(inst) = user.filter(|i| i.status.node.is_some()) else {
        return Some(Wanted::Nothing);
    };
    let (node, place) = (w.instance_node(inst)?, w.node_of(v)?);
    (node == place && inst.metadata.delete_time.is_none()).then_some(Wanted::On {
        node_uid: node.1,
        used_for: VolumeUse::Instance(inst.metadata.uid),
    })
}

/// Makes the boot volume, or keeps it in line with the instance (size, `keep`). `None`: it is to
/// be made, and was not, as the instance or the volume's name changed since `w` was read; the
/// next pass looks again.
async fn boot_disk(s: &Sched, w: &World, inst: &Instance) -> Result<Option<usize>, String> {
    let (Some(boot), Some(name)) = (
        &inst.spec.boot_disk,
        inst.spec.boot_volume(&inst.metadata.name).map_err(err)?,
    ) else {
        return Ok(Some(0));
    };
    let scope = &inst.metadata.scope;
    let owner = VolumeOwner::Instance {
        instance: inst.metadata.uid,
        delete_with_it: !boot.keep,
    };
    match w.volume(scope, &name) {
        Some(v) if let Some(problem) = w.unused(v) => Err(problem),
        None => {
            let fill = match &boot.image {
                Some(r) => Some(w.fill(inst, boot, r)?),
                None => None,
            };
            let spec = VolumeSpec {
                volume_type: boot.volume_type.clone(),
                size_gib: boot.size_gib,
                delete_protection: false,
            };
            let mut v = new_volume(scope, &name, spec, owner);
            v.status.fill = fill;
            let Some(&revision) = w.revisions.get(&inst.metadata.uid) else {
                return Ok(None);
            };
            let ikey = keys::instance(scope, &inst.metadata.name).map_err(err)?;
            let made = create_volume(&s.seam, &v, (ikey, revision))
                .await
                .map_err(err)?;
            Ok(made.then_some(1))
        }
        Some(v) if v.status.owner.and_then(|o| o.instance()) == Some(inst.metadata.uid) => {
            if v.status.owner == Some(owner) && v.spec.size_gib >= boot.size_gib {
                return Ok(Some(0));
            }
            let uid = v.metadata.uid;
            let key = keys::volume(scope, &name).map_err(err)?;
            modify(&s.seam, &key, |v: &mut Volume| {
                // Without its owner since `w` was read: kept by the write that removed the
                // instance (#602), and not to be taken back.
                if v.metadata.uid != uid || v.status.owner.is_none() {
                    return false;
                }
                v.status.owner = Some(owner);
                if v.spec.size_gib < boot.size_gib {
                    v.spec.size_gib = boot.size_gib;
                    v.metadata.generation += 1;
                }
                v.metadata.etag = None;
                true
            })
            .await
            .map_err(err)?;
            Ok(Some(1))
        }
        Some(_) => Err(format!(
            "volume {name} already exists and is not this instance's boot disk"
        )),
    }
}

/// A volume that the platform makes for `owner`.
pub(crate) fn new_volume(
    scope: &Scope,
    name: &Name,
    spec: VolumeSpec,
    owner: VolumeOwner,
) -> Volume {
    Object {
        metadata: ObjectMeta {
            name: name.clone(),
            scope: scope.clone(),
            uid: Uuid::now_v7(),
            cell: Some(Cell::default_cell()),
            labels: Default::default(),
            generation: 1,
            etag: None,
            create_time: now(),
            update_time: now(),
            delete_time: None,
        },
        spec,
        status: VolumeStatus {
            owner: Some(owner),
            ..Default::default()
        },
    }
}

/// Makes the volume `v` of an instance or an image, in one store transaction: on the condition
/// that the owner's record (its key and the revision the pass read it at) is as read, and that no
/// volume has the name. So nothing is made for an owner that was deleted, or deleted and made
/// again under its name, since. Returns whether it was made; when not, nothing was written and
/// the next pass looks again.
pub(crate) async fn create_volume(
    kv: &impl Kv,
    v: &Volume,
    (owner, revision): (Key, u64),
) -> Result<bool, ScheduleError> {
    let key = keys::volume(&v.metadata.scope, &v.metadata.name)?;
    let txn = Transaction::new(
        vec![
            Condition::Revision {
                key: owner,
                revision,
            },
            Condition::Absent { key: key.clone() },
        ],
        vec![Operation::Put {
            key,
            value: serde_json::to_vec(v)?,
        }],
    );
    match kv.transact(txn).await {
        Ok(_) => Ok(true),
        Err(StoreError::ConditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Shows a problem in the instance's status.
pub(crate) async fn tell(
    s: &Sched,
    inst: &Instance,
    problem: &str,
) -> Result<usize, ScheduleError> {
    if inst.status.message.as_deref() == Some(problem) {
        return Ok(0);
    }
    let key = keys::instance(&inst.metadata.scope, &inst.metadata.name)?;
    let uid = inst.metadata.uid;
    changed(
        modify(&s.seam, &key, |i: &mut Instance| {
            if i.metadata.uid != uid || i.status.message.as_deref() == Some(problem) {
                return false;
            }
            i.status.message = Some(problem.to_owned());
            i.metadata.etag = None;
            true
        })
        .await,
    )
}

/// Clears `attached_to` if it is still `user`.
async fn release(
    kv: &impl Kv,
    scope: &Scope,
    name: &Name,
    user: Uuid,
) -> Result<Option<Volume>, PlaceError> {
    modify(kv, &keys::volume(scope, name)?, |v: &mut Volume| {
        // Granted meanwhile, to a node that the instance is on.
        if v.status.attached_to != Some(user) || !v.status.is_released() {
            return false;
        }
        v.status.attached_to = None;
        v.metadata.etag = None;
        true
    })
    .await
}

/// A kept boot disk whose instance is gone: no owner any more.
async fn disown(kv: &impl Kv, v: &Volume) -> Result<Option<Volume>, PlaceError> {
    let (uid, owner) = (v.metadata.uid, v.status.owner);
    modify(
        kv,
        &keys::volume(&v.metadata.scope, &v.metadata.name)?,
        |cur: &mut Volume| {
            if cur.metadata.uid != uid || cur.status.owner != owner {
                return false;
            }
            cur.status.owner = None;
            cur.metadata.etag = None;
            true
        },
    )
    .await
}

/// Deletes a volume that the platform made, read as `v`, whose owner is gone: like the API, its
/// blocks first once it has a pool. One protected since, or whose owner is no longer the one read,
/// stays (#602): the next pass decides from what it is then.
pub(crate) async fn delete_volume(kv: &impl Kv, v: &Volume) -> Result<usize, ScheduleError> {
    let key = keys::volume(&v.metadata.scope, &v.metadata.name)?;
    let Some(cur) = kv.get(&key).await? else {
        return Ok(0);
    };
    let mut vol = Volume::decode(&key, &cur.value)?;
    if vol.metadata.uid != v.metadata.uid
        || vol.status.owner != v.status.owner
        || vol.spec.delete_protection
        || vol.status.attached_to.is_some()
        || vol.metadata.delete_time.is_some()
    {
        return Ok(0);
    }
    let pre = Precondition::Revision(cur.revision);
    let r = if vol.status.pool.is_some() {
        vol.status.phase = VolumePhase::Deleting;
        vol.metadata.delete_time = now();
        vol.metadata.etag = None;
        kv.put(key, serde_json::to_vec(&vol)?, pre)
            .await
            .map(|_| ())
    } else {
        kv.delete(key, pre).await.map(|_| ())
    };
    match r {
        Ok(()) => Ok(1),
        Err(StoreError::PreconditionFailed { .. }) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::Controller;
    use serde_json::json;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    fn obj<T: serde::de::DeserializeOwned>(
        name: &str,
        scope: serde_json::Value,
        spec: serde_json::Value,
        status: serde_json::Value,
    ) -> T {
        serde_json::from_value(json!({
            "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
            "spec": spec, "status": status,
        }))
        .unwrap()
    }

    fn project() -> serde_json::Value {
        json!({"kind": "project", "org": "acme", "project": "web"})
    }

    /// An instance being deleted gets nothing more from the disks pass: no boot disk is made for
    /// it, no volume attached to it, no message. Each check has its control: the same instances,
    /// not being deleted, get their boot disk, their volume attached and their message.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deleting_instance_gets_no_boot_disk_and_no_volume() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let scope: Scope = serde_json::from_value(project()).unwrap();
        let put = |key: torngat_store::Key, v: serde_json::Value| {
            store.put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
        };
        // Node n1, and a volume ready on a pool of n1.
        let n1 = crate::node_index::tests::node_uid("n1");
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                crate::node_index::tests::node_record("n1", n1),
                Precondition::None,
            )
            .await
            .unwrap();
        let pool: StoragePool = obj(
            "p1",
            json!({"kind": "platform"}),
            json!({"node": "n1", "driver": "lvm", "source": "data"}),
            json!({"claimed": true, "ready": true, "node_uid": n1}),
        );
        put(
            keys::storage_pool(&n("p1")).unwrap(),
            serde_json::to_value(&pool).unwrap(),
        )
        .await
        .unwrap();
        let data: Volume = obj(
            "data",
            project(),
            json!({"volume_type": "fast", "size_gib": 1}),
            json!({"phase": "ready", "pool": {"name": "p1", "uid": pool.metadata.uid}}),
        );
        let vkey = keys::volume(&scope, &n("data")).unwrap();
        put(vkey.clone(), serde_json::to_value(&data).unwrap())
            .await
            .unwrap();
        // `web` would get a boot disk, `app` the volume, `bad` a message.
        let specs = [
            (
                "web",
                json!({"boot_disk": {"volume_type": "fast", "size_gib": 2}}),
            ),
            ("app", json!({"disks": [{"volume": "data"}]})),
            ("bad", json!({"disks": [{"volume": "missing"}]})),
        ];
        let mut insts = Vec::new();
        for (name, extra) in specs {
            let mut spec = json!({"vcpus": 1, "memory_mib": 64});
            spec.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let mut v = serde_json::to_value(obj::<Instance>(
                name,
                project(),
                spec,
                json!({"phase": "running", "node": "n1", "node_uid": n1}),
            ))
            .unwrap();
            v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
            insts.extend([(keys::instance(&scope, &n(name)).unwrap(), v)]);
        }
        let app_uid: Uuid = serde_json::from_value(insts[1].1["metadata"]["uid"].clone()).unwrap();
        for (k, v) in &insts {
            put(k.clone(), v.clone()).await.unwrap();
        }
        let boot = keys::volume(&scope, &n("web-boot")).unwrap();
        let read = |k: torngat_store::Key| {
            let store = store.clone();
            async move { store.get(&k).await.unwrap().map(|v| v.value) }
        };
        let attached = || async {
            let v: Volume = serde_json::from_slice(&read(vkey.clone()).await.unwrap()).unwrap();
            v.status.attached_to
        };
        let message = || async {
            let i: Instance =
                serde_json::from_slice(&read(insts[2].0.clone()).await.unwrap()).unwrap();
            i.status.message
        };

        disks_once(ctl.sched()).await.unwrap();
        assert!(read(boot.clone()).await.is_none(), "no boot disk");
        assert_eq!(attached().await, None, "no volume attached");
        assert_eq!(message().await, None, "no message");

        // The control: the same, not being deleted.
        for (k, v) in &insts {
            let mut v = v.clone();
            v["metadata"].as_object_mut().unwrap().remove("delete_time");
            put(k.clone(), v).await.unwrap();
        }
        disks_once(ctl.sched()).await.unwrap();
        assert!(read(boot).await.is_some(), "its boot disk");
        assert_eq!(attached().await, Some(app_uid), "its volume attached");
        assert_eq!(
            message().await.as_deref(),
            Some("there is no volume missing")
        );
        store.shutdown().await.unwrap();
    }

    /// #181: a node record that does not decode is unreadable, not gone: an instance on that node
    /// gets no volume attached and no message; the same, its record readable, gets its volume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_attached_on_a_node_whose_record_does_not_decode() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let scope: Scope = serde_json::from_value(project()).unwrap();
        let put = |key: torngat_store::Key, v: Vec<u8>| store.put(key, v, Precondition::None);
        let n1 = crate::node_index::tests::node_uid("n1");
        let nkey = keys::node(&n("n1")).unwrap();
        put(nkey.clone(), b"not a node".to_vec()).await.unwrap();
        let pool: StoragePool = obj(
            "p1",
            json!({"kind": "platform"}),
            json!({"node": "n1", "driver": "lvm", "source": "data"}),
            json!({"claimed": true, "ready": true, "node_uid": n1}),
        );
        put(
            keys::storage_pool(&n("p1")).unwrap(),
            serde_json::to_vec(&pool).unwrap(),
        )
        .await
        .unwrap();
        let data: Volume = obj(
            "data",
            project(),
            json!({"volume_type": "fast", "size_gib": 1}),
            json!({"phase": "ready", "pool": {"name": "p1", "uid": pool.metadata.uid}}),
        );
        let vkey = keys::volume(&scope, &n("data")).unwrap();
        put(vkey.clone(), serde_json::to_vec(&data).unwrap())
            .await
            .unwrap();
        let app: Instance = obj(
            "app",
            project(),
            json!({"vcpus": 1, "memory_mib": 64, "disks": [{"volume": "data"}]}),
            json!({"phase": "running", "node": "n1", "node_uid": n1}),
        );
        let ikey = keys::instance(&scope, &n("app")).unwrap();
        put(ikey.clone(), serde_json::to_vec(&app).unwrap())
            .await
            .unwrap();
        let state = async || {
            let v = store.get(&vkey).await.unwrap().unwrap();
            let i = store.get(&ikey).await.unwrap().unwrap();
            (
                serde_json::from_slice::<Volume>(&v.value)
                    .unwrap()
                    .status
                    .attached_to,
                serde_json::from_slice::<Instance>(&i.value)
                    .unwrap()
                    .status
                    .message,
            )
        };
        disks_once(ctl.sched()).await.unwrap();
        assert_eq!(state().await, (None, None));
        // The control: its record readable.
        put(nkey, crate::node_index::tests::node_record("n1", n1))
            .await
            .unwrap();
        disks_once(ctl.sched()).await.unwrap();
        assert_eq!(state().await.0, Some(app.metadata.uid));
        store.shutdown().await.unwrap();
    }

    /// A controller, and the instance `web` with a boot disk (`status` as given) on its store.
    async fn with_boot_disk(
        status: serde_json::Value,
    ) -> (
        tempfile::TempDir,
        torngat_store::Store,
        Controller,
        Instance,
    ) {
        let (dir, store) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let inst: Instance = obj(
            "web",
            project(),
            json!({"vcpus": 1, "memory_mib": 64,
                   "boot_disk": {"volume_type": "fast", "size_gib": 2}}),
            status,
        );
        put_instance(&store, &inst).await;
        (dir, store, ctl, inst)
    }

    fn instance_key(i: &Instance) -> Key {
        keys::instance(&i.metadata.scope, &i.metadata.name).unwrap()
    }

    /// Writes `i`; returns the revision.
    async fn put_instance(store: &torngat_store::Store, i: &Instance) -> u64 {
        let value = serde_json::to_vec(i).unwrap();
        store
            .put(instance_key(i), value, Precondition::None)
            .await
            .unwrap()
    }

    /// The owner of the volume `web-boot`, if there is one.
    async fn boot_owner(store: &torngat_store::Store) -> Option<Uuid> {
        let scope: Scope = serde_json::from_value(project()).unwrap();
        let key = keys::volume(&scope, &n("web-boot")).unwrap();
        let v: Volume = serde_json::from_slice(&store.get(&key).await.unwrap()?.value).unwrap();
        v.status.owner.and_then(|o| o.instance())
    }

    /// A volume type marked for deletion does not stop the volume of an owner that exists: the
    /// delete that marked it finds the owner, and is refused (#623).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_boot_volume_is_made_while_its_type_is_being_deleted() {
        let (_dir, store, ctl, inst) = with_boot_disk(json!({})).await;
        crate::node_index::tests::put_marked_type(&store, "fast", &[]).await;
        disks_once(ctl.sched()).await.unwrap();
        assert_eq!(boot_owner(&store).await, Some(inst.metadata.uid));
        store.shutdown().await.unwrap();
    }

    /// #145: the instance is deleted between the pass's read and its write: no boot volume is
    /// made for it. The control: still there, it gets one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_boot_volume_is_not_made_for_an_instance_that_is_gone() {
        for gone in [true, false] {
            let (_dir, store, ctl, inst) = with_boot_disk(json!({})).await;
            let w = World::read(&store).await.unwrap().unwrap();
            if gone {
                store
                    .delete(instance_key(&inst), Precondition::None)
                    .await
                    .unwrap();
            }
            let (_, count) = disks_pass(ctl.sched(), w).await.unwrap();
            let owner = (!gone).then_some(inst.metadata.uid);
            assert_eq!(boot_owner(&store).await, owner, "gone: {gone}");
            assert_eq!(count, usize::from(!gone), "gone: {gone}");
            store.shutdown().await.unwrap();
        }
    }

    /// #145: the instance is deleted and made again under its name between the pass's read and
    /// its write: no boot volume is made for the old one, and the next pass makes the new one's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_boot_volume_is_not_made_for_an_instance_made_again_under_its_name() {
        let (_dir, store, ctl, old) = with_boot_disk(json!({})).await;
        let w = World::read(&store).await.unwrap().unwrap();
        store
            .delete(instance_key(&old), Precondition::None)
            .await
            .unwrap();
        let mut new = old.clone();
        new.metadata.uid = Uuid::now_v7();
        put_instance(&store, &new).await;

        let (_, count) = disks_pass(ctl.sched(), w).await.unwrap();
        assert_eq!(boot_owner(&store).await, None, "made for the old instance");
        assert_eq!(count, 0);
        let (_, count) = disks_once(ctl.sched()).await.unwrap();
        assert_eq!(boot_owner(&store).await, Some(new.metadata.uid));
        assert_eq!(count, 1);
        store.shutdown().await.unwrap();
    }

    /// #145: an ordinary write of the instance between the pass's read and its write costs one
    /// pass, no more: nothing is made and nothing is written about it, neither by this pass (also
    /// when the instance is on a node, where its volumes would be attached next) nor by the
    /// scheduler from the `World` it is handed; the next pass makes the boot volume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_owner_condition_is_tried_again_next_pass() {
        let n1 = crate::node_index::tests::node_uid("n1");
        for status in [
            json!({}),
            json!({"phase": "running", "node": "n1", "node_uid": n1}),
        ] {
            let (_dir, store, ctl, mut inst) = with_boot_disk(status.clone()).await;
            store
                .put(
                    keys::node(&n("n1")).unwrap(),
                    crate::node_index::tests::node_record("n1", n1),
                    Precondition::None,
                )
                .await
                .unwrap();
            let w = World::read(&store).await.unwrap().unwrap();
            inst.status.observed_generation = 1;
            let written = put_instance(&store, &inst).await;

            let (w, count) = disks_pass(ctl.sched(), w).await.unwrap();
            assert_eq!(boot_owner(&store).await, None, "{status}");
            assert_eq!(count, 0, "{status}");
            crate::scheduler::schedule_once(ctl.sched(), Some(&w))
                .await
                .unwrap();
            let now = store.get(&instance_key(&inst)).await.unwrap().unwrap();
            assert_eq!(now.revision, written, "{status}: written about");

            disks_once(ctl.sched()).await.unwrap();
            assert_eq!(boot_owner(&store).await, Some(inst.metadata.uid));
            store.shutdown().await.unwrap();
        }
    }

    /// #145: a volume of the boot volume's name made between the pass's read and its write, the
    /// instance as read, is never written over: it stays as it is, with no owner.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_boot_volume_is_not_made_over_a_volume_of_its_name() {
        let (_dir, store, ctl, inst) = with_boot_disk(json!({})).await;
        let w = World::read(&store).await.unwrap().unwrap();
        let other: Volume = obj(
            "web-boot",
            project(),
            json!({"volume_type": "fast", "size_gib": 1}),
            json!({}),
        );
        let key = keys::volume(&inst.metadata.scope, &other.metadata.name).unwrap();
        let value = serde_json::to_vec(&other).unwrap();
        let revision = store
            .put(key.clone(), value, Precondition::None)
            .await
            .unwrap();

        let (_, count) = disks_pass(ctl.sched(), w).await.unwrap();
        let stored = store.get(&key).await.unwrap().unwrap();
        let v: Volume = serde_json::from_slice(&stored.value).unwrap();
        assert_eq!(
            (stored.revision, v.metadata.uid),
            (revision, other.metadata.uid),
            "written over"
        );
        assert_eq!(count, 0);
        store.shutdown().await.unwrap();
    }

    #[test]
    fn needs_and_fits() {
        const GIB: u64 = 1 << 30;
        // Each node's id (#181), which its pools copy.
        let u = |node: &str| Uuid::new_v5(&Uuid::NAMESPACE_OID, node.as_bytes());
        let pool = |name: &str, node: &str, cap: u64| -> StoragePool {
            obj(
                name,
                json!({"kind": "platform"}),
                json!({"node": node, "driver": "lvm", "source": "data"}),
                json!({"claimed": true, "ready": true, "capacity_bytes": cap,
                       "allocation_unit_bytes": 4 << 20, "node_uid": u(node)}),
            )
        };
        let (p1, p2) = (pool("p1", "n1", 3 * GIB), pool("p2", "n2", 10 * GIB));
        let fast: VolumeType = obj(
            "fast",
            json!({"kind": "platform"}),
            json!({"pools": ["p1", "p2"]}),
            json!(null),
        );
        let vol = |name: &str, gib: u64, status: serde_json::Value| -> Volume {
            obj(
                name,
                project(),
                json!({"volume_type": "fast", "size_gib": gib}),
                status,
            )
        };
        let on_p2 = vol(
            "placed",
            1,
            json!({"phase": "ready", "pool": {"name": "p2", "uid": p2.metadata.uid}}),
        );
        let small = vol("small", 1, json!({}));
        let big = vol("big", 2, json!({}));
        let scope: Scope = serde_json::from_value(project()).unwrap();
        let mut w = World {
            instances: vec![],
            revisions: BTreeMap::new(),
            by_uid: BTreeMap::new(),
            unused: UnusedOf::default(),
            images: BTreeMap::new(),
            volumes: [(
                scope.clone(),
                [&on_p2, &small, &big]
                    .into_iter()
                    .map(|v| (v.metadata.name.clone(), v.clone()))
                    .collect(),
            )]
            .into_iter()
            .collect(),
            pools: [&p1, &p2]
                .into_iter()
                .map(|p| (p.metadata.name.clone(), p.clone()))
                .collect(),
            types: [(n("fast"), fast)].into_iter().collect(),
            nodes: ["n1", "n2", "n3"]
                .into_iter()
                .map(|x| (n(x), Ok(u(x))))
                .collect(),
        };
        let inst = |disks: &[&str]| -> Instance {
            let disks: Vec<_> = disks.iter().map(|d| json!({"volume": d})).collect();
            obj(
                "web",
                project(),
                json!({"vcpus": 1, "memory_mib": 64, "disks": disks}),
                json!({}),
            )
        };

        // A placed volume binds the instance to its node.
        let need = needs(&w, &inst(&["placed", "small"])).unwrap();
        assert_eq!(need.node, Some((n("n2"), u("n2"))));
        assert_eq!(need.pending.len(), 1);
        // Pending volumes: only where they all fit (n1 holds 3 GiB, the two take 3 GiB + 32 MiB).
        let need = needs(&w, &inst(&["small", "big"])).unwrap();
        let (n1, n2, n3) = (n("n1"), n("n2"), n("n3"));
        assert!(!fits(&w, (&n1, u("n1")), &need.pending));
        assert!(fits(&w, (&n2, u("n2")), &need.pending));
        assert!(fits(&w, (&n1, u("n1")), &need.pending[..1]));
        assert!(!fits(&w, (&n3, u("n3")), &need.pending));

        assert!(
            needs(&w, &inst(&["missing"]))
                .unwrap_err()
                .contains("no volume")
        );
        let mut used = small.clone();
        used.status.attached_to = Some(Uuid::now_v7());
        w.volumes
            .get_mut(&scope)
            .unwrap()
            .insert(used.metadata.name.clone(), used);
        assert!(
            needs(&w, &inst(&["small"]))
                .unwrap_err()
                .contains("another instance")
        );
        let mut gone = big.clone();
        gone.status.phase = VolumePhase::Deleting;
        w.volumes
            .get_mut(&scope)
            .unwrap()
            .insert(gone.metadata.name.clone(), gone);
        assert!(needs(&w, &inst(&["big"])).unwrap_err().contains("deleted"));
        let mut elsewhere = vol(
            "elsewhere",
            1,
            json!({"phase": "ready", "pool": {"name": "p1", "uid": p1.metadata.uid}}),
        );
        elsewhere.metadata.uid = Uuid::now_v7();
        w.volumes
            .get_mut(&scope)
            .unwrap()
            .insert(elsewhere.metadata.name.clone(), elsewhere);
        assert!(
            needs(&w, &inst(&["placed", "elsewhere"]))
                .unwrap_err()
                .contains("different nodes")
        );
    }

    /// #602: a pass that read the instance before `keep` was set and the instance removed, and
    /// writes the boot volume only after, does not mark the kept volume to go with it again: no
    /// later pass deletes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_behind_the_removal_does_not_take_a_kept_boot_disk_back() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let scope: Scope = serde_json::from_value(project()).unwrap();
        let mut inst: Instance = obj(
            "app",
            project(),
            json!({"vcpus": 1, "memory_mib": 64,
                   "boot_disk": {"volume_type": "fast", "size_gib": 2}}),
            json!({}),
        );
        // Marked as `keep` said earlier: the pass is about to change it.
        let boot: Volume = obj(
            "app-boot",
            project(),
            json!({"volume_type": "fast", "size_gib": 1}),
            json!({"owner": {"instance": inst.metadata.uid, "delete_with_it": false}}),
        );
        let ikey = keys::instance(&scope, &n("app")).unwrap();
        let vkey = keys::volume(&scope, &n("app-boot")).unwrap();
        let put =
            |key: &torngat_store::Key, v: Vec<u8>| store.put(key.clone(), v, Precondition::None);
        put(&vkey, serde_json::to_vec(&boot).unwrap())
            .await
            .unwrap();
        put(&ikey, serde_json::to_vec(&inst).unwrap())
            .await
            .unwrap();
        let behind = World::read(&ctl.sched().seam).await.unwrap().unwrap();

        inst.spec.boot_disk.as_mut().unwrap().keep = true;
        let rev = put(&ikey, serde_json::to_vec(&inst).unwrap())
            .await
            .unwrap();
        let nothing = async { Ok::<_, StoreError>(Default::default()) };
        torngat_seam::remove_instance(&store, &inst, rev, nothing)
            .await
            .unwrap();

        boot_disk(ctl.sched(), &behind, &behind.instances[0])
            .await
            .unwrap();
        disks_once(ctl.sched()).await.unwrap();
        let left = store.get(&vkey).await.unwrap().unwrap();
        let left: Volume = serde_json::from_slice(&left.value).unwrap();
        assert_eq!(
            (left.metadata.uid, left.status.owner),
            (boot.metadata.uid, None)
        );
        store.shutdown().await.unwrap();
    }

    /// #602: a volume read to be deleted, and protected or without its owner by the time it is
    /// deleted (a `PATCH` the API answered since, the write that kept it), stays as it is, placed
    /// or not; a later pass, that sees it so, leaves it to the tenant. The control: unchanged, it
    /// goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_volume_protected_or_kept_since_it_was_read_is_not_deleted() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let ctl = Controller::new(
            store.clone(),
            std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
        );
        let scope: Scope = serde_json::from_value(project()).unwrap();
        let vkey = keys::volume(&scope, &n("gone-boot")).unwrap();
        let read = async || {
            let v = store.get(&vkey).await.unwrap()?;
            Some(serde_json::from_slice::<Volume>(&v.value).unwrap())
        };
        for placed in [false, true] {
            for change in ["protected", "kept", "none"] {
                let what = format!("placed: {placed}, since: {change}");
                let mut status =
                    json!({"owner": {"instance": Uuid::now_v7(), "delete_with_it": true}});
                if placed {
                    status["phase"] = json!("ready");
                    status["pool"] = json!({"name": "p1", "uid": Uuid::now_v7()});
                }
                let seen: Volume = obj(
                    "gone-boot",
                    project(),
                    json!({"volume_type": "fast", "size_gib": 1}),
                    status,
                );
                let mut now = seen.clone();
                match change {
                    "protected" => now.spec.delete_protection = true,
                    "kept" => now.status.owner = None,
                    _ => {}
                }
                let value = serde_json::to_vec(&now).unwrap();
                store
                    .put(vkey.clone(), value, Precondition::None)
                    .await
                    .unwrap();
                let count = delete_volume(&store, &seen).await.unwrap();
                let left = read().await;
                if change == "none" {
                    assert_eq!(count, 1, "{what}");
                    let deleting = left.map(|v| v.metadata.delete_time.is_some());
                    assert_eq!(deleting, placed.then_some(true), "{what}");
                    continue;
                }
                assert_eq!((count, left), (0, Some(now.clone())), "{what}");
                disks_once(ctl.sched()).await.unwrap();
                now.status.owner = None;
                assert_eq!(read().await, Some(now), "{what}");
            }
        }
        store.shutdown().await.unwrap();
    }

    /// A store with a controller, a node `node-1` and its pool `pool-1`, another node `node-2`
    /// and its `pool-2`: names no message to a tenant may hold.
    struct Fx {
        store: torngat_store::Store,
        ctl: Controller,
        pools: [StoragePool; 2],
        _dir: tempfile::TempDir,
    }

    impl Fx {
        async fn new() -> Self {
            let (_dir, store) = crate::node_index::tests::store().await;
            let ctl = Controller::new(
                store.clone(),
                std::sync::Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
            );
            let pools = [1, 2].map(|i| {
                let node = format!("node-{i}");
                obj::<StoragePool>(
                    &format!("pool-{i}"),
                    json!({"kind": "platform"}),
                    json!({"node": node, "driver": "lvm", "source": "data"}),
                    json!({"claimed": true, "ready": true,
                           "node_uid": crate::node_index::tests::node_uid(&node)}),
                )
            });
            let fx = Self {
                store,
                ctl,
                pools,
                _dir,
            };
            for p in &fx.pools {
                let node = &p.spec.node;
                let record = crate::node_index::tests::node_record(
                    node.as_str(),
                    p.status.node_uid.unwrap(),
                );
                fx.put(keys::node(node).unwrap(), record).await;
                let at = keys::storage_pool(&p.metadata.name).unwrap();
                fx.put(at, serde_json::to_vec(p).unwrap()).await;
            }
            fx
        }

        async fn put(&self, key: torngat_store::Key, value: Vec<u8>) {
            self.store
                .put(key, value, Precondition::None)
                .await
                .unwrap();
        }

        /// The volume `name`, ready on `pool`, with `status` besides.
        async fn volume(&self, name: &str, pool: &StoragePool, status: serde_json::Value) {
            let mut s = json!({"phase": "ready",
                "pool": {"name": pool.metadata.name, "uid": pool.metadata.uid}});
            s.as_object_mut()
                .unwrap()
                .extend(status.as_object().unwrap().clone());
            let spec = json!({"volume_type": "fast", "size_gib": 1});
            let v: Volume = obj(name, project(), spec, s);
            self.put(vkey(name), serde_json::to_vec(&v).unwrap()).await;
        }

        /// The instance `name` with these data disks, on `node` if any.
        async fn instance(&self, name: &str, disks: &[&str], node: Option<&str>) -> Instance {
            let disks: Vec<_> = disks.iter().map(|d| json!({"volume": d})).collect();
            let i: Instance = obj(
                name,
                project(),
                json!({"vcpus": 1, "memory_mib": 64, "disks": disks}),
                json!({"node": node, "node_uid": node.map(crate::node_index::tests::node_uid)}),
            );
            self.put(ikey(name), serde_json::to_vec(&i).unwrap()).await;
            i
        }

        async fn read<T: serde::de::DeserializeOwned>(&self, key: torngat_store::Key) -> Option<T> {
            let v = self.store.get(&key).await.unwrap()?;
            Some(serde_json::from_slice(&v.value).unwrap())
        }

        async fn user_of(&self, volume: &str) -> Option<Uuid> {
            let v: Volume = self.read(vkey(volume)).await.unwrap();
            v.status.attached_to
        }

        async fn pass(&self) {
            disks_once(self.ctl.sched()).await.unwrap();
        }
    }

    fn scope() -> Scope {
        serde_json::from_value(project()).unwrap()
    }

    /// The status of a volume that the node of `pool` has a grant of, for the instance `by`.
    fn granted(pool: &StoragePool, by: Uuid, open: bool) -> serde_json::Value {
        json!({"epoch": 1, "attached_to": by,
               "grants": [{"node_uid": pool.status.node_uid, "mode": "writer", "epoch": 1,
                           "for": {"instance": by}, "open": open}]})
    }

    fn vkey(name: &str) -> torngat_store::Key {
        keys::volume(&scope(), &n(name)).unwrap()
    }

    fn ikey(name: &str) -> torngat_store::Key {
        keys::instance(&scope(), &n(name)).unwrap()
    }

    /// An instance record that says it is of another project than its key gets no disk of that project
    /// (#571): who writes the customers' keys may write any record there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_that_says_another_scope_gets_no_disk_of_it() {
        let fx = Fx::new().await;
        fx.volume("data", &fx.pools[0], json!({})).await;
        // Of the project `scope()`, as it says; stored under the organization `other`.
        let i = fx.instance("a", &["data"], Some("node-1")).await;
        fx.store
            .delete(ikey("a"), Precondition::None)
            .await
            .unwrap();
        let other = Scope::Project {
            org: n("other"),
            project: n("web"),
        };
        assert_ne!(other, scope());
        let at = keys::instance(&other, &n("a")).unwrap();
        fx.put(at.clone(), serde_json::to_vec(&i).unwrap()).await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, None);
        // The control: the same record, moved to the key it says, gets it.
        fx.store.delete(at, Precondition::None).await.unwrap();
        fx.put(ikey("a"), serde_json::to_vec(&i).unwrap()).await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, Some(i.metadata.uid));
        fx.store.shutdown().await.unwrap();
    }

    /// A volume of the project with the uid of one of the platform's own organization (#571) is attached
    /// to nothing, and nothing is concluded from it. An instance's uid is looked up in the volume's own
    /// scope: a record elsewhere that says it neither keeps the volume attached nor owns it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_uid_is_looked_up_in_the_scope_of_who_names_it() {
        let fx = Fx::new().await;
        let system = Scope::Project {
            org: n("system"),
            project: n("tools"),
        };
        fx.volume("data", &fx.pools[0], json!({})).await;
        let i = fx.instance("a", &["data"], Some("node-1")).await;
        // The volume of system with that uid.
        let v: Volume = fx.read(vkey("data")).await.unwrap();
        let mut real = v.clone();
        real.metadata.scope = system.clone();
        real.metadata.name = n("real");
        let at = keys::volume(&system, &n("real")).unwrap();
        let bytes = serde_json::to_vec(&real).unwrap();
        fx.put(at.clone(), bytes.clone()).await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, None);
        let told: Instance = fx.read(ikey("a")).await.unwrap();
        let why = "volume data cannot be used now";
        assert_eq!(told.status.message.as_deref(), Some(why));
        assert_eq!(fx.store.get(&at).await.unwrap().unwrap().value, bytes);
        // Attached and its instance gone, it is as it was: it is not released.
        let mut attached = v.clone();
        attached.status.attached_to = Some(Uuid::now_v7());
        fx.put(vkey("data"), serde_json::to_vec(&attached).unwrap())
            .await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, attached.status.attached_to);
        // Alone, it is used at once.
        fx.store.delete(at, Precondition::None).await.unwrap();
        fx.pass().await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, Some(i.metadata.uid));
        // Its instance is gone; one of another project says that uid and lists such a name.
        fx.store
            .delete(ikey("a"), Precondition::None)
            .await
            .unwrap();
        let other = keys::instance(&system, &n("a")).unwrap();
        fx.put(other, serde_json::to_vec(&i).unwrap()).await;
        fx.pass().await;
        // Its grant ends, and its node gives it back.
        let mut v: Volume = fx.read(vkey("data")).await.unwrap();
        assert!(v.status.grants.iter().all(|g| g.ending));
        v.status.grants.clear();
        fx.put(vkey("data"), serde_json::to_vec(&v).unwrap()).await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, None);
        fx.store.shutdown().await.unwrap();
    }

    /// A customer's instance with the uid of one of the platform's own organization, read after it (#571):
    /// that one keeps its closed disk, and its boot disk is made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_platform_instance_keeps_its_disks_when_its_uid_is_said_elsewhere() {
        let fx = Fx::new().await;
        let of = |org: &str| Scope::Project {
            org: n(org),
            project: n("tools"),
        };
        let (system, customer) = (of("system"), of("zeta"));
        let boot = json!({"volume_type": "fast", "size_gib": 1});
        let mut real = fx.instance("db", &["data"], Some("node-1")).await;
        fx.volume(
            "data",
            &fx.pools[0],
            json!({"attached_to": real.metadata.uid}),
        )
        .await;
        let mut data: Volume = fx.read(vkey("data")).await.unwrap();
        for at in [ikey("db"), vkey("data")] {
            fx.store.delete(at, Precondition::None).await.unwrap();
        }
        real.metadata.scope = system.clone();
        real.spec.boot_disk = Some(serde_json::from_value(boot).unwrap());
        data.metadata.scope = system.clone();
        let mut forged = real.clone();
        forged.metadata.scope = customer.clone();
        forged.spec.disks.clear();
        forged.spec.boot_disk = None;
        let data_at = keys::volume(&system, &n("data")).unwrap();
        fx.put(data_at.clone(), serde_json::to_vec(&data).unwrap())
            .await;
        for i in [&real, &forged] {
            let at = keys::instance(&i.metadata.scope, &i.metadata.name).unwrap();
            fx.put(at, serde_json::to_vec(i).unwrap()).await;
        }
        fx.pass().await;
        let kept: Volume = fx.read(data_at).await.unwrap();
        assert_eq!(kept.status.attached_to, Some(real.metadata.uid));
        let boot_at = keys::volume(&system, &n("db-boot")).unwrap();
        assert!(fx.read::<Volume>(boot_at).await.is_some());
        fx.store.shutdown().await.unwrap();
    }

    /// Two instances of one project with one uid (#571): neither gets a disk, and what one of them has
    /// stays, while either of them is there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_with_another_s_uid_counts_as_present() {
        let fx = Fx::new().await;
        fx.volume("data", &fx.pools[0], json!({})).await;
        fx.volume("more", &fx.pools[0], json!({})).await;
        let a = fx.instance("a", &["data"], Some("node-1")).await;
        fx.pass().await;
        let uid = a.metadata.uid;
        assert_eq!(fx.user_of("data").await, Some(uid));
        let mut b = fx.instance("b", &["more"], Some("node-1")).await;
        b.metadata.uid = uid;
        fx.put(ikey("b"), serde_json::to_vec(&b).unwrap()).await;
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, Some(uid));
        assert_eq!(fx.user_of("more").await, None);
        fx.store
            .delete(ikey("b"), Precondition::None)
            .await
            .unwrap();
        fx.pass().await;
        assert_eq!(fx.user_of("data").await, Some(uid));
        fx.store.shutdown().await.unwrap();
    }

    /// Everything that makes an instance, a volume, an image or a network writes a record that is its
    /// key's (#571): the API's creates, a boot disk, and an image's two volumes, of a project and of the
    /// platform. One that did not would be taken as its key says, with a warning.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_create_path_writes_a_record_that_is_its_key() {
        use axum::body::Body;
        use torngat_api::image::{Image, ImagePhase};
        use torngat_api::network::Network;
        use torngat_apiserver::testing;
        use torngat_seam::record::{Scoped, read};
        use tower::ServiceExt;

        async fn keys_of<T: Scoped>(
            store: &torngat_store::Store,
            under: torngat_store::Prefix,
        ) -> Vec<String> {
            let mut out = Vec::new();
            for (k, v) in store.list(&under, None, 100).await.unwrap() {
                assert!(!read::<T>(&k, &v.value).unwrap().corrected, "{k:?}");
                out.push(k.as_str().to_owned());
            }
            out
        }

        let fx = Fx::new().await;
        testing::write_admin_key(&fx.store).await;
        testing::write_project(&fx.store, "acme", "web").await;
        let fast = json!({
            "metadata": {"name": "fast", "scope": {"kind": "platform"}, "uid": Uuid::now_v7(),
                         "generation": 1},
            "spec": {"pools": ["pool-1"], "description": "d"},
        });
        let at = keys::volume_type(&n("fast")).unwrap();
        fx.put(at, serde_json::to_vec(&fast).unwrap()).await;

        let uploads = tempfile::TempDir::new().unwrap();
        let api = testing::both_sides(testing::state(&fx.store, uploads.path()));
        let disk = json!({"volume_type": "fast", "size_gib": 1});
        let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
        let image = json!({"source": source, "volume_type": "fast"});
        let web = "/v1/orgs/acme/projects/web";
        for (uri, spec) in [
            (
                format!("{web}/instances?instance_id=vm"),
                json!({"vcpus": 1, "memory_mib": 512, "boot_disk": disk}),
            ),
            (format!("{web}/volumes?volume_id=data"), disk.clone()),
            (format!("{web}/images?image_id=m"), image.clone()),
            (
                format!("{web}/networks?network_id=net"),
                json!({"private": {"cidr": "10.0.0.0/24"}}),
            ),
            ("/v1/platform/images?image_id=m".to_owned(), image),
        ] {
            let req = axum::http::Request::post(&uri)
                .extension(testing::admin())
                .header("content-type", "application/json")
                .body(Body::from(json!({"spec": spec}).to_string()))
                .unwrap();
            let status = api.clone().oneshot(req).await.unwrap().status();
            assert!(status.is_success(), "{uri}: {status}");
        }
        // Both images being imported, their sizes reported: the images pass makes their volumes, the
        // disks pass the boot disk.
        let images = keys::all_images().unwrap();
        for (k, v) in fx.store.list(&images, None, 100).await.unwrap() {
            let mut i: Image = serde_json::from_slice(&v.value).unwrap();
            i.status.phase = ImagePhase::Importing;
            i.status.node = Some(n("node-1"));
            i.status.node_uid = fx.pools[0].status.node_uid;
            i.status.progress_time = now();
            i.status.download_bytes = Some(1);
            i.status.size_bytes = 1;
            fx.put(k, serde_json::to_vec(&i).unwrap()).await;
        }
        crate::images::images_once(fx.ctl.sched()).await.unwrap();
        fx.pass().await;

        let project = "orgs/acme/projects/web";
        let made = keys_of::<Instance>(&fx.store, keys::all_instances().unwrap()).await;
        assert_eq!(made, [format!("compute/{project}/instances/vm")]);
        let made = keys_of::<Image>(&fx.store, images).await;
        let project_s = format!("images/{project}/images/m");
        assert_eq!(made, ["images/images/m", &project_s]);
        let made = keys_of::<Network>(&fx.store, keys::all_networks().unwrap()).await;
        assert_eq!(made, [format!("network/{project}/networks/net")]);
        let made = keys_of::<Volume>(&fx.store, keys::all_volumes().unwrap()).await;
        let project_s = ["data", "m-image", "m-staging", "vm-boot"]
            .map(|v| format!("storage/{project}/volumes/{v}"));
        let platform_s = ["storage/volumes/m-image", "storage/volumes/m-staging"];
        assert_eq!(made[..4], project_s);
        assert_eq!(made[4..], platform_s);
        fx.store.shutdown().await.unwrap();
    }

    /// Two instances that list one volume, both decided from the same read of the store (two
    /// passes at once): one gets it, the other is told it is used.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_volume_is_attached_to_one_of_two_instances_at_once() {
        let fx = Fx::new().await;
        let node = (&n("node-1"), fx.pools[0].status.node_uid.unwrap());
        for round in 0..10 {
            fx.volume("data", &fx.pools[0], json!({})).await;
            let a = fx.instance("a", &["data"], Some("node-1")).await;
            let b = fx.instance("b", &["data"], Some("node-1")).await;
            let s = fx.ctl.sched();
            let w = World::read(&s.seam).await.unwrap().unwrap();
            let (ra, rb) = tokio::join!(attach_all(s, &w, &a, node), attach_all(s, &w, &b, node));
            let (winner, refused) = match (ra, rb) {
                (Ok(_), Err(e)) => (a, e),
                (Err(e), Ok(_)) => (b, e),
                r => unreachable!("round {round}: {r:?}"),
            };
            assert_eq!(refused, "volume data is used by another instance");
            assert_eq!(fx.user_of("data").await, Some(winner.metadata.uid));
        }
        fx.store.shutdown().await.unwrap();
    }

    /// A volume is attached only once its instance has a node and the volume is on that node, and a
    /// boot disk only to its owner. What an instance is told when it cannot have its volumes names no node and no pool.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_volume_is_attached_only_on_its_instance_s_node() {
        let fx = Fx::new().await;
        let mut closing = granted(&fx.pools[0], Uuid::now_v7(), true);
        closing["attached_to"] = json!(null);
        for (name, pool, status) in [
            ("here", 0, json!({})),
            ("there", 1, json!({})),
            ("waits", 0, json!({})),
            ("used", 0, granted(&fx.pools[0], Uuid::now_v7(), true)),
            ("closing", 0, closing),
            ("failed", 0, json!({"phase": "failed"})),
            ("placing", 0, json!({"phase": "placing"})),
            ("images", 0, json!({"owner": {"image": Uuid::now_v7()}})),
        ] {
            fx.volume(name, &fx.pools[pool], status).await;
        }
        // Another instance's boot disk; its owner exists, so that it stays.
        let owner = fx.instance("owner", &[], None).await;
        let boot = json!({"owner": {"instance": owner.metadata.uid, "delete_with_it": true}});
        fx.volume("boot", &fx.pools[0], boot).await;
        // Never placed: no pool of its type.
        let v: Volume = obj(
            "unplaced",
            project(),
            json!({"volume_type": "fast", "size_gib": 1}),
            json!({}),
        );
        fx.put(vkey("unplaced"), serde_json::to_vec(&v).unwrap())
            .await;
        let here = fx.instance("i-here", &["here"], Some("node-1")).await;
        fx.instance("i-waits", &["waits"], None).await;
        let refused = [
            "there", "used", "closing", "failed", "placing", "images", "boot", "unplaced",
            "missing",
        ];
        for name in refused {
            fx.instance(&format!("i-{name}"), &[name], Some("node-1"))
                .await;
        }
        fx.instance("i-gone", &["waits"], Some("node-3")).await;
        // An ordinary volume that has the name of an instance's boot disk.
        fx.volume("i-boots-boot", &fx.pools[0], json!({})).await;
        let mut boots = fx.instance("i-boots", &[], Some("node-1")).await;
        boots.spec.boot_disk =
            serde_json::from_value(json!({"volume_type": "fast", "size_gib": 1})).unwrap();
        fx.put(ikey("i-boots"), serde_json::to_vec(&boots).unwrap())
            .await;
        fx.pass().await;

        assert_eq!(fx.user_of("here").await, Some(here.metadata.uid));
        assert_eq!(fx.user_of("waits").await, None, "its instance has no node");
        assert_eq!(fx.user_of("there").await, None, "on another node");
        assert_eq!(fx.user_of("i-boots-boot").await, None, "not its own");
        for name in refused.into_iter().chain(["gone", "boots"]) {
            let i: Instance = fx.read(ikey(&format!("i-{name}"))).await.unwrap();
            let told = i.status.message.unwrap_or_default();
            assert!(!told.is_empty(), "{name}: not told");
            assert!(!told.contains("node-") && !told.contains("pool-"), "{told}");
        }
        fx.store.shutdown().await.unwrap();
    }

    /// An instance has volumes and images of its own project, by its create and by a change, and the
    /// platform's image only when it says so. What another project has under the name is told as
    /// what does not exist.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_instance_gets_no_volume_and_no_image_of_another_project() {
        let fx = Fx::new().await;
        let other = json!({"kind": "project", "org": "acme", "project": "other"});
        let placed = json!({"name": fx.pools[0].metadata.name, "uid": fx.pools[0].metadata.uid});
        // Ready in every way but the project.
        let volume = async |at: &serde_json::Value, name: &Name, owner: serde_json::Value| {
            let spec = json!({"volume_type": "fast", "size_gib": 1});
            let status = json!({"phase": "ready", "pool": placed, "owner": owner});
            let v: Volume = obj(name.as_str(), at.clone(), spec, status);
            let key = keys::volume(&v.metadata.scope, name).unwrap();
            fx.put(key, serde_json::to_vec(&v).unwrap()).await;
            v
        };
        let theirs = volume(&other, &n("theirs"), json!(null)).await;
        fx.volume("ours", &fx.pools[0], json!({})).await;
        let mut images = Vec::new();
        for at in [&other, &json!({"kind": "platform"})] {
            let source =
                json!({"url": "https://images.example/a", "checksum": {"sha256": "0".repeat(64)}});
            let i: Image = obj(
                "debian",
                at.clone(),
                json!({"source": source, "volume_type": "fast"}),
                json!({"phase": "ready", "size_bytes": GIB}),
            );
            let key = keys::image(&i.metadata.scope, &i.metadata.name).unwrap();
            fx.put(key, serde_json::to_vec(&i).unwrap()).await;
            let owner = json!({"image": i.metadata.uid});
            let holds = volume(at, &image_volume(&i.metadata.name).unwrap(), owner).await;
            images.push((i.metadata.uid, holds.metadata.uid));
        }
        let told = async |name: &str| {
            let i: Instance = fx.read(ikey(name)).await.unwrap();
            i.status.message.unwrap_or_default()
        };

        let made = fx.instance("made", &["theirs"], Some("node-1")).await;
        let changed = fx.instance("changed", &["ours"], Some("node-1")).await;
        fx.pass().await;
        assert_eq!(fx.user_of("ours").await, Some(changed.metadata.uid));
        assert_eq!(told("made").await, "there is no volume theirs");
        let mut changed: Instance = fx.read(ikey("changed")).await.unwrap();
        changed.spec.disks[0].volume = n("theirs");
        fx.put(ikey("changed"), serde_json::to_vec(&changed).unwrap())
            .await;
        fx.pass().await;
        assert_eq!(told("changed").await, "there is no volume theirs");
        let key = keys::volume(&theirs.metadata.scope, &n("theirs")).unwrap();
        assert_eq!(fx.read::<Volume>(key).await, Some(theirs));
        // What the scheduler asks of its node is refused the same.
        let w = World::read(&fx.ctl.sched().seam).await.unwrap().unwrap();
        assert_eq!(needs(&w, &made).unwrap_err(), "there is no volume theirs");

        for (name, platform) in [("own", false), ("offered", true)] {
            let mut i = fx.instance(name, &[], None).await;
            let image = json!({"name": "debian", "platform": platform});
            let boot = json!({"volume_type": "fast", "size_gib": 1, "image": image});
            i.spec.boot_disk = serde_json::from_value(boot).unwrap();
            fx.put(ikey(name), serde_json::to_vec(&i).unwrap()).await;
        }
        fx.pass().await;
        assert_eq!(told("own").await, "there is no image debian");
        assert_eq!(fx.read::<Volume>(vkey("own-boot")).await, None);
        let boot: Volume = fx.read(vkey("offered-boot")).await.unwrap();
        let fill = boot.status.fill.unwrap();
        assert_eq!((fill.image, fill.volume), images[1], "the platform's");
        fx.store.shutdown().await.unwrap();
    }

    /// A volume whose instance is gone, or no longer lists it, is released only once its node gave its
    /// grant back, which ends at once: also one that the node does not have open yet, as it may be
    /// opening it, and also by a pass that read it before it was granted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_volume_is_released_only_once_closed() {
        let fx = Fx::new().await;
        let user = fx.instance("app", &[], Some("node-1")).await.metadata.uid;
        for (gone, by) in [("gone", Uuid::now_v7()), ("not listing it", user)] {
            for open in [true, false] {
                let what = format!("{gone}, open: {open}");
                let status = granted(&fx.pools[0], by, open);
                fx.volume("data", &fx.pools[0], status).await;
                release(&fx.store, &scope(), &n("data"), by).await.unwrap();
                assert_eq!(fx.user_of("data").await, Some(by), "{what}: granted since");
                fx.pass().await;
                fx.pass().await;
                let v: Volume = fx.read(vkey("data")).await.unwrap();
                assert_eq!(v.status.attached_to, Some(by), "{what}");
                let grants = v.status.grants.iter().map(|g| (g.ending, g.open));
                assert_eq!(grants.collect::<Vec<_>>(), [(true, open)], "{what}");
                let given_back = json!({"epoch": 1, "attached_to": by});
                fx.volume("data", &fx.pools[0], given_back).await;
                fx.pass().await;
                assert_eq!(fx.user_of("data").await, None, "{what}: given back");
            }
        }
        fx.store.shutdown().await.unwrap();
    }

    /// An instance that is on its node already gets the grant of its volume in the write that
    /// attaches it; one that is still to be put there gets none yet.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_volume_attached_to_an_instance_on_its_node_is_granted_at_once() {
        let fx = Fx::new().await;
        let node_uid = fx.pools[0].status.node_uid.unwrap();
        for on in [Some("node-1"), None] {
            fx.volume("data", &fx.pools[0], json!({})).await;
            let i = fx.instance("app", &["data"], on).await;
            let s = fx.ctl.sched();
            let w = World::read(&s.seam).await.unwrap().unwrap();
            attach_all(s, &w, &i, (&n("node-1"), node_uid))
                .await
                .unwrap();
            let v: Volume = fx.read(vkey("data")).await.unwrap();
            assert_eq!(v.status.attached_to, Some(i.metadata.uid));
            let grants = v.status.grants.iter();
            let grants: Vec<_> = grants.map(|g| (g.node_uid, g.used_for, g.epoch)).collect();
            let want = on.map(|_| (node_uid, VolumeUse::Instance(i.metadata.uid), 1));
            assert_eq!(grants, Vec::from_iter(want));
        }
        fx.store.shutdown().await.unwrap();
    }

    /// A volume attached to an instance of another project, which can only be a fault, is released
    /// though that instance lists the name: the one it lists is its own project's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_volume_attached_across_projects_is_released() {
        let fx = Fx::new().await;
        let app = fx.instance("app", &["data"], Some("node-1")).await;
        let user = json!({"phase": "ready", "attached_to": app.metadata.uid});
        let other = json!({"kind": "project", "org": "acme", "project": "other"});
        let spec = json!({"volume_type": "fast", "size_gib": 1});
        let theirs: Volume = obj("data", other, spec, user);
        let key = keys::volume(&theirs.metadata.scope, &n("data")).unwrap();
        fx.put(key.clone(), serde_json::to_vec(&theirs).unwrap())
            .await;
        let own = json!({"attached_to": app.metadata.uid});
        fx.volume("data", &fx.pools[0], own).await;
        fx.pass().await;
        let theirs: Volume = fx.read(key).await.unwrap();
        assert_eq!(theirs.status.attached_to, None);
        assert_eq!(fx.user_of("data").await, Some(app.metadata.uid), "its own");
        fx.store.shutdown().await.unwrap();
    }

    /// While an instance or a volume does not decode, no volume is released and no boot disk
    /// deleted, though their instance is in no list. The control: once it decodes, they are.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_is_released_or_deleted_while_an_object_does_not_decode() {
        let fx = Fx::new().await;
        for broken in [ikey("broken"), vkey("broken")] {
            let by = Uuid::now_v7();
            fx.volume("data", &fx.pools[0], json!({"attached_to": by}))
                .await;
            let owner = json!({"owner": {"instance": by, "delete_with_it": true}});
            fx.volume("gone-boot", &fx.pools[0], owner).await;
            fx.put(broken.clone(), b"{}".to_vec()).await;
            let deleting = async || {
                let v: Volume = fx.read(vkey("gone-boot")).await.unwrap();
                v.metadata.delete_time.is_some()
            };
            fx.pass().await;
            let what = broken.as_str();
            assert_eq!(fx.user_of("data").await, Some(by), "{what}");
            assert!(!deleting().await, "{what}");
            fx.store
                .delete(broken.clone(), Precondition::None)
                .await
                .unwrap();
            fx.pass().await;
            assert_eq!(fx.user_of("data").await, None, "{what}");
            assert!(deleting().await, "{what}");
        }
        fx.store.shutdown().await.unwrap();
    }
}
