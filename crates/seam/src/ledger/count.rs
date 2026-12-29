//! What a stored record counts towards a quota (#145), and what a project's records sum to. The one
//! place that says so. No I/O.

use std::collections::BTreeMap;

use torngat_api::compute::{Instance, PowerState};
use torngat_api::image::Image;
use torngat_api::network::Network;
use torngat_api::storage::Volume;
use torngat_api::{Name, Scope};
use torngat_store::Key;
use uuid::Uuid;

use crate::record::{self, Scoped};

/// What an organization or a project holds, as a quota counts it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaUse {
    pub instances: u64,
    /// Of the instances that hold them or ask for them, as `memory_mib`: not of one that is parked or on
    /// no node, unless its start is asked.
    pub vcpus: u64,
    pub memory_mib: u64,
    /// Those that a customer made, and boot volumes kept after their instance: one that belongs to an
    /// instance or an image counts with it.
    pub volumes: u64,
    /// Of every volume, and of the boot disks whose volume is not made yet.
    pub storage_gib: u64,
    pub images: u64,
    pub networks: u64,
    /// Of an organization alone.
    pub projects: u64,
    /// The records among all these that cannot be read: each counts as one of its kind, and what it
    /// holds is not known, so it is in no sum of sizes.
    pub unreadable: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Instance,
    Volume,
    Image,
    Network,
    Project,
}

/// What one record counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Counts {
    Instance {
        uid: Uuid,
        vcpus: u64,
        memory_mib: u64,
        boot_gib: u64,
    },
    Volume {
        gib: u64,
        belongs: Belongs,
    },
    Image,
    Network,
    Project,
    Unreadable(Kind),
}

/// Whose a volume is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Belongs {
    Customer,
    /// The boot disk of the instance of this uid.
    Instance(Uuid),
    Image,
}

/// Whether the instance counts for vCPUs and memory: unless it is wanted stopped and holds none of a
/// node's memory. One whose start is asked counts from the asking, unless it is being deleted: a delete
/// leaves the mark, and that start is never granted.
fn holds_cpu_and_memory(i: &Instance) -> bool {
    let wanted = i.spec.power_state == PowerState::Running;
    let on_a_node = i.status.node.is_some() && !i.status.parked;
    let asked = i.status.start_asked && i.metadata.delete_time.is_none();
    wanted || on_a_node || asked
}

/// The kind, the organization and the project of the record at `key`; `None` for a key that no quota
/// counts, so for every other one under an organization: a folder is no project.
pub(super) fn place(key: &Key) -> Option<(Kind, Name, Option<Name>)> {
    fn of<T: Scoped>(key: &Key, kind: Kind) -> Option<(Kind, Scope)> {
        Some((kind, record::place::<T>(key)?.0))
    }
    let segs: Vec<&str> = key.as_str().split('/').collect();
    let (kind, scope) = match segs.as_slice() {
        ["compute", ..] => of::<Instance>(key, Kind::Instance),
        ["storage", ..] => of::<Volume>(key, Kind::Volume),
        ["images", ..] => of::<Image>(key, Kind::Image),
        ["network", ..] => of::<Network>(key, Kind::Network),
        ["tenancy", "orgs", org, "projects", _] => {
            let org = Name::new(*org).ok()?;
            Some((Kind::Project, Scope::Organization { org }))
        }
        _ => None,
    }?;
    match scope {
        Scope::Platform => None,
        Scope::Organization { org } => Some((kind, org, None)),
        Scope::Project { org, project } => Some((kind, org, Some(project))),
    }
}

/// The organization whose own record is at `key`.
pub(super) fn organization(key: &Key) -> Option<Name> {
    let name = key.as_str().strip_prefix("tenancy/organizations/")?;
    Name::new(name).ok()
}

/// What the record of `kind` at `key` counts.
pub(super) fn counts(kind: Kind, key: &Key, value: &[u8]) -> Counts {
    fn read<T: Scoped>(key: &Key, value: &[u8]) -> Option<T> {
        record::read::<T>(key, value).ok().map(|r| r.record)
    }
    let known = match kind {
        Kind::Instance => read::<Instance>(key, value).map(|i| {
            let holds = holds_cpu_and_memory(&i);
            Counts::Instance {
                uid: i.metadata.uid,
                vcpus: if holds { i.spec.vcpus.into() } else { 0 },
                memory_mib: if holds { i.spec.memory_mib } else { 0 },
                boot_gib: i.spec.boot_disk.map_or(0, |d| d.size_gib),
            }
        }),
        Kind::Volume => read::<Volume>(key, value).map(|v| Counts::Volume {
            gib: v.spec.size_gib,
            belongs: match v.status.owner {
                None => Belongs::Customer,
                Some(owner) => owner.instance().map_or(Belongs::Image, Belongs::Instance),
            },
        }),
        Kind::Image => read::<Image>(key, value).map(|_| Counts::Image),
        Kind::Network => read::<Network>(key, value).map(|_| Counts::Network),
        // That it is there is all that counts.
        Kind::Project => Some(Counts::Project),
    };
    known.unwrap_or(Counts::Unreadable(kind))
}

/// Sums wide enough that nothing stored overflows them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sums {
    instances: u128,
    vcpus: u128,
    memory_mib: u128,
    volumes: u128,
    storage_gib: u128,
    images: u128,
    networks: u128,
    projects: u128,
    unreadable: u128,
}

impl Sums {
    fn of(&mut self, kind: Kind) -> &mut u128 {
        match kind {
            Kind::Instance => &mut self.instances,
            Kind::Volume => &mut self.volumes,
            Kind::Image => &mut self.images,
            Kind::Network => &mut self.networks,
            Kind::Project => &mut self.projects,
        }
    }
}

/// The sizes of one instance's boot disk: what its instance asks and what its volume has. It counts once,
/// at the larger: a grow is asked of the instance and done to the volume later.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Boot {
    asked: u128,
    made: u128,
}

/// What a project holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Held {
    sums: Sums,
    /// By the instance's uid. What each counts is in `storage_gib`.
    boots: BTreeMap<Uuid, Boot>,
}

impl Held {
    pub(super) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// `None`, as from [`Held::take`]: it does not fit, and what is summed here is wrong.
    pub(super) fn add(&mut self, counts: &Counts) -> Option<()> {
        self.change(counts, u128::checked_add)
    }

    /// Takes away what [`Held::add`] added.
    pub(super) fn take(&mut self, counts: &Counts) -> Option<()> {
        self.change(counts, u128::checked_sub)
    }

    fn change(&mut self, counts: &Counts, by: fn(u128, u128) -> Option<u128>) -> Option<()> {
        let to = |sum: &mut u128, n: u64| {
            *sum = by(*sum, n.into())?;
            Some(())
        };
        let sums = &mut self.sums;
        match *counts {
            Counts::Instance {
                uid,
                vcpus,
                memory_mib,
                boot_gib,
            } => {
                to(&mut sums.instances, 1)?;
                to(&mut sums.vcpus, vcpus)?;
                to(&mut sums.memory_mib, memory_mib)?;
                self.boot(uid, |boot| to(&mut boot.asked, boot_gib))
            }
            Counts::Volume { gib, belongs } => match belongs {
                Belongs::Instance(uid) => self.boot(uid, |boot| to(&mut boot.made, gib)),
                Belongs::Image => to(&mut sums.storage_gib, gib),
                Belongs::Customer => {
                    to(&mut sums.volumes, 1)?;
                    to(&mut sums.storage_gib, gib)
                }
            },
            Counts::Image => to(&mut sums.images, 1),
            Counts::Network => to(&mut sums.networks, 1),
            Counts::Project => to(&mut sums.projects, 1),
            Counts::Unreadable(kind) => {
                to(sums.of(kind), 1)?;
                to(&mut sums.unreadable, 1)
            }
        }
    }

    fn boot(&mut self, uid: Uuid, change: impl Fn(&mut Boot) -> Option<()>) -> Option<()> {
        let boot = self.boots.entry(uid).or_default();
        let before = boot.asked.max(boot.made);
        change(boot)?;
        let rest = self.sums.storage_gib.checked_sub(before)?;
        self.sums.storage_gib = rest.checked_add(boot.asked.max(boot.made))?;
        if *boot == Boot::default() {
            self.boots.remove(&uid);
        }
        Some(())
    }
}

/// What all of `held` hold together.
pub(super) fn sum<'a>(held: impl IntoIterator<Item = &'a Held>) -> QuotaUse {
    let mut used = QuotaUse::default();
    for Held { sums, .. } in held {
        for (sum, n) in [
            (&mut used.instances, sums.instances),
            (&mut used.vcpus, sums.vcpus),
            (&mut used.memory_mib, sums.memory_mib),
            (&mut used.volumes, sums.volumes),
            (&mut used.storage_gib, sums.storage_gib),
            (&mut used.images, sums.images),
            (&mut used.networks, sums.networks),
            (&mut used.projects, sums.projects),
            (&mut used.unreadable, sums.unreadable),
        ] {
            *sum = sum.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        }
    }
    used
}
