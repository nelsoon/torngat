//! What a stored record counts towards a quota (#145), and what a project's records sum to. The one
//! place that says so. No I/O.

use std::collections::BTreeMap;

use torngat_api::compute::{Instance, PowerState};
use torngat_api::image::Image;
use torngat_api::network::Network;
use torngat_api::quota::{QuotaLimits, QuotaName};
use torngat_api::storage::Volume;
use torngat_api::{Name, Scope};
use torngat_store::Key;
use uuid::Uuid;

use crate::quotas::Limits;
use crate::record::{self, Scoped};

/// What an organization or a project holds, as a quota counts it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaUse {
    pub instances: u64,
    /// Of the instances that hold them or ask for them, as `memory_mib`: not of one that is parked or on
    /// no node, unless its start is asked.
    pub vcpus: u64,
    pub memory_mib: u64,
    /// Those that a customer made, and boot disks to be kept, from their instance's record on. Another
    /// that belongs to an instance or an image is in `storage_gib` alone.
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

impl QuotaUse {
    pub fn get(&self, name: QuotaName) -> u64 {
        match name {
            QuotaName::Instances => self.instances,
            QuotaName::Vcpus => self.vcpus,
            QuotaName::MemoryMib => self.memory_mib,
            QuotaName::Volumes => self.volumes,
            QuotaName::StorageGib => self.storage_gib,
            QuotaName::Images => self.images,
            QuotaName::Networks => self.networks,
            QuotaName::Projects => self.projects,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Instance,
    Volume,
    Image,
    Network,
    Project,
    /// Limits: they count nothing.
    Limits,
}

/// The limits that one record sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Set {
    /// Of which organization or project ([`Limits::of`]).
    pub(super) of: Option<Uuid>,
    pub(super) limits: QuotaLimits,
}

/// What one record counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Counts {
    Instance {
        uid: Uuid,
        vcpus: u64,
        memory_mib: u64,
        boot_gib: u64,
        /// 1 for one whose boot disk is to be kept: that is a volume of the customer's, counted here and
        /// not by its own record while it belongs to the instance.
        kept: u64,
    },
    Volume {
        gib: u64,
        belongs: Belongs,
    },
    Image,
    Network,
    /// Its uid; `None`: it cannot be read.
    Project(Option<Uuid>),
    /// `None`: they cannot be read. In a box: they are far larger than what the others count.
    Limits(Option<Box<Set>>),
    Unreadable(Kind),
}

impl Counts {
    /// What a record that counts `self` and one that counts `other` can come to, by name the larger, where
    /// both are states of one object; `None` for those of two.
    pub(super) fn larger(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (
                &Self::Instance {
                    uid,
                    vcpus,
                    memory_mib,
                    boot_gib,
                    kept,
                },
                &Self::Instance {
                    uid: of,
                    vcpus: v,
                    memory_mib: m,
                    boot_gib: b,
                    kept: k,
                },
            ) if uid == of => Some(Self::Instance {
                uid,
                vcpus: vcpus.max(v),
                memory_mib: memory_mib.max(m),
                boot_gib: boot_gib.max(b),
                kept: kept.max(k),
            }),
            (&Self::Volume { gib, belongs }, &Self::Volume { gib: g, belongs: b })
                if belongs == b =>
            {
                Some(Self::Volume {
                    gib: gib.max(g),
                    belongs,
                })
            }
            _ => (self == other).then(|| self.clone()),
        }
    }

    /// Of which instance it is the boot disk, or asks one.
    pub(super) fn boots(&self) -> Option<Uuid> {
        match *self {
            Self::Instance { uid, .. } => Some(uid),
            Self::Volume {
                belongs: Belongs::Instance(uid),
                ..
            } => Some(uid),
            _ => None,
        }
    }

    /// Whether a write that makes `self` of `was` adds something. A volume that passes to the customer
    /// with the delete of its instance adds none: it was counted with the instance.
    pub(super) fn adds_to(&self, was: Option<&Self>) -> bool {
        let size = |counts: &Self| match *counts {
            Self::Instance {
                vcpus,
                memory_mib,
                boot_gib,
                kept,
                ..
            } => [vcpus, memory_mib, boot_gib, kept],
            Self::Volume { gib, .. } => [gib, 0, 0, 0],
            _ => [0; 4],
        };
        was.is_none_or(|was| {
            size(self)
                .iter()
                .zip(size(was))
                .any(|(now, was)| *now > was)
        })
    }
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
        ["quotas", "orgs", org] => {
            let org = Name::new(*org).ok()?;
            Some((Kind::Limits, Scope::Organization { org }))
        }
        ["quotas", "projects", org, project] => {
            let (org, project) = (Name::new(*org).ok()?, Name::new(*project).ok()?);
            Some((Kind::Limits, Scope::Project { org, project }))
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
            let boot = i.spec.boot_disk.as_ref();
            Counts::Instance {
                uid: i.metadata.uid,
                vcpus: if holds { i.spec.vcpus.into() } else { 0 },
                memory_mib: if holds { i.spec.memory_mib } else { 0 },
                boot_gib: boot.map_or(0, |d| d.size_gib),
                kept: boot.is_some_and(|d| d.keep).into(),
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
        Kind::Project => Some(Counts::Project(record::uid(value))),
        Kind::Limits => {
            let read = Limits::decode(key, value).ok();
            let set = read.map(|Limits { of, limits, .. }| Box::new(Set { of, limits }));
            Some(Counts::Limits(set))
        }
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
            // Unread, they are no record that a customer holds: `Counts::Limits` says it.
            Kind::Limits => &mut self.unreadable,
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

    /// The sums, and of the boot disks those of `instances` alone: what a change of theirs needs.
    pub(super) fn with_boots_of(&self, instances: impl IntoIterator<Item = Uuid>) -> Self {
        let boot = |uid| Some((uid, *self.boots.get(&uid)?));
        Self {
            sums: self.sums.clone(),
            boots: instances.into_iter().filter_map(boot).collect(),
        }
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
                kept,
            } => {
                to(&mut sums.instances, 1)?;
                to(&mut sums.vcpus, vcpus)?;
                to(&mut sums.memory_mib, memory_mib)?;
                to(&mut sums.volumes, kept)?;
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
            Counts::Project(_) => to(&mut sums.projects, 1),
            Counts::Limits(_) => Some(()),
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
