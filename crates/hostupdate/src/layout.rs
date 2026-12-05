//! Disk layout 1 (`image/README.md`), checked on a description of the node's GPT that the caller
//! read: the ESP, slot A and slot B of `/usr` (data, verity hash tree, verity signature), then the
//! root. The same types, order and sizes `image/build.sh` checks on every image it builds.

use uuid::{Uuid, uuid};

use crate::{Refusal, RootHash, Version};

/// The only disk layout an update may need.
pub const LAYOUT: &str = "1";

const ESP: Uuid = uuid!("c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
const USR: Uuid = uuid!("8484680c-9521-48c6-9c11-b0720656f69e");
const USR_VERITY: Uuid = uuid!("77ff5f63-e7b6-4633-acf4-1565b864c0e6");
const USR_VERITY_SIG: Uuid = uuid!("e7bb33fb-06cf-4e81-8273-e543b413e2e2");
const ROOT: Uuid = uuid!("4f68bce3-e8cd-4db1-96e7-fbcaf984b709");
const MIB: u64 = 1 << 20;
/// Type and size in bytes of each partition of a slot, in order.
const SLOT: [(Uuid, u64); 3] = [
    (USR, 3 * 1024 * MIB),
    (USR_VERITY, 256 * MIB),
    (USR_VERITY_SIG, 16 * 1024),
];
/// The sizes in bytes of a slot's data, hash and signature partitions: what the files of an update
/// must have.
pub const SLOT_SIZES: [u64; 3] = [SLOT[0].1, SLOT[1].1, SLOT[2].1];
/// What `systemd-sysupdate` labels a partition it may write: the label of an empty slot.
pub const EMPTY: &str = "_empty";

/// The three labels of a slot that holds `version`, in the order of its partitions.
pub fn labels(version: Version) -> [String; 3] {
    let data = format!("torngat_{version}");
    [
        data.clone(),
        format!("{data}_verity"),
        format!("{data}_verity_sig"),
    ]
}

/// One GPT entry, as the caller read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition<'a> {
    pub type_uuid: Uuid,
    pub uuid: Uuid,
    pub label: &'a str,
    /// In bytes.
    pub size: u64,
}

/// A `/usr` slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

/// What a slot's labels say.
enum Labels<'a> {
    /// All three `_empty`.
    Empty,
    /// `torngat_V`, `torngat_V_verity`, `torngat_V_verity_sig` (V not yet checked as a version).
    Version(&'a str),
    /// Anything else: mixed, or not this layout's forms.
    Other,
}

fn slot_labels<'a>(slot: &[Partition<'a>]) -> Labels<'a> {
    let [usr, verity, sig] = slot else {
        return Labels::Other;
    };
    if [usr, verity, sig].iter().all(|p| p.label == EMPTY) {
        return Labels::Empty;
    }
    match usr.label.strip_prefix("torngat_").filter(|v| !v.is_empty()) {
        Some(v)
            if verity.label.strip_prefix(usr.label) == Some("_verity")
                && sig.label.strip_prefix(usr.label) == Some("_verity_sig") =>
        {
            Labels::Version(v)
        }
        _ => Labels::Other,
    }
}

/// The slot the node booted from and the other one, on a disk of layout 1 on an installed node
/// (eight partitions, the types and sizes of this layout, no UUID twice). The booted slot is the
/// one whose data and hash partitions have the UUIDs of `booted`'s halves. Returns the slot that
/// was not booted from (the one an update writes), its partitions, then the booted slot's.
fn split<'d, 'a>(
    disk: &'d [Partition<'a>],
    booted: &RootHash,
) -> Result<(Slot, &'d [Partition<'a>], &'d [Partition<'a>]), Refusal> {
    let [esp, a @ .., root] = disk else {
        return Err(Refusal::DiskNotLayout1);
    };
    let shape_ok = disk.len() == 8
        && (esp.type_uuid, esp.size) == (ESP, 512 * MIB)
        && root.type_uuid == ROOT
        && a.chunks(3).all(|slot| {
            slot.iter()
                .zip(SLOT)
                .all(|(p, (t, size))| (p.type_uuid, p.size) == (t, size))
        });
    if !shape_ok {
        return Err(Refusal::DiskNotLayout1);
    }
    for (i, p) in disk.iter().enumerate() {
        if disk[..i].iter().any(|q| q.uuid == p.uuid) {
            return Err(Refusal::DiskPartitionUuidTwice);
        }
    }
    let (slot_a, slot_b) = a.split_at(3);

    let is = |slot: &[Partition<'_>], hash: &RootHash| {
        let (usr, verity) = hash.uuids();
        slot[0].uuid == usr && slot[1].uuid == verity
    };
    if is(slot_a, booted) {
        Ok((Slot::B, slot_b, slot_a))
    } else if is(slot_b, booted) {
        Ok((Slot::A, slot_a, slot_b))
    } else {
        Err(Refusal::BootedSlotNotFound)
    }
}

/// What a slot holds, as its three labels say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotImage {
    /// All three labelled `_empty`.
    Empty,
    /// One complete image: the three labels of this version.
    Image(Version),
    /// Anything else: mixed labels, forms that are not this layout's, a label that is not a
    /// version (a slot being written, or not written by this layout's tools).
    Unknown,
}

/// The two `/usr` slots of a node, as [`slots`] reads them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slots {
    /// The slot the running `/usr` is from.
    pub booted: Slot,
    pub a: SlotImage,
    pub b: SlotImage,
}

/// What each slot of the node's disk holds and which one the node booted from, for showing (node
/// status): `None` when the disk is not layout 1, a partition UUID is there twice, or no slot has
/// the UUIDs of `booted`'s halves. The same rules as [`check`] for the shape and the booted slot;
/// nothing here is checked against a version, and nothing may be decided from it: it says what
/// the labels say.
pub fn slots(disk: &[Partition<'_>], booted: &RootHash) -> Option<Slots> {
    let (target, other, this) = split(disk, booted).ok()?;
    let image = |slot: &[Partition<'_>]| match slot_labels(slot) {
        Labels::Empty => SlotImage::Empty,
        Labels::Version(v) => Version::parse(v).map_or(SlotImage::Unknown, SlotImage::Image),
        Labels::Other => SlotImage::Unknown,
    };
    let (booted, a, b) = match target {
        Slot::B => (Slot::A, image(this), image(other)),
        Slot::A => (Slot::B, image(other), image(this)),
    };
    Some(Slots { booted, a, b })
}

/// Checks that `disk` is layout 1 on an installed node (eight partitions), and that the bundle
/// (which [`crate::check`] has found to state layout 1) can go into the slot the node did not boot
/// from. The booted slot is the one whose data and hash partitions have the UUIDs of `booted`'s
/// halves; it is the running image, so its three labels must be this layout's forms of the
/// `running` version: mixed or malformed labels are [`Refusal::DiskNotLayout1`], `_empty` labels
/// or another version's (the bundle's: [`Refusal::VersionInOtherSlot`]) are
/// [`Refusal::BootedSlotNotRunning`]. The target is the other one, accepted when it is empty (all
/// three labelled `_empty`) or holds one complete image of another version: its three labels are
/// those of one version that is neither `running` nor `new` (it may be newer than either, an
/// image that failed its trial boot). A target with any other labels is refused. No partition
/// anywhere may already have the UUID of a half of `new_hash`. Returns the slot to write and the
/// version it holds, if any (whose boot file the caller removes before writing).
pub(crate) fn check(
    disk: &[Partition<'_>],
    booted: &RootHash,
    new_hash: &RootHash,
    running: Version,
    new: Version,
) -> Result<(Slot, Option<Version>), Refusal> {
    let (target, target_slot, booted_slot) = split(disk, booted)?;
    let booted_version = match slot_labels(booted_slot) {
        Labels::Other => return Err(Refusal::DiskNotLayout1),
        Labels::Empty => None,
        Labels::Version(v) => Some(v),
    };
    let replaces = match slot_labels(target_slot) {
        Labels::Empty => None,
        Labels::Other => return Err(Refusal::TargetSlotLabels),
        Labels::Version(v) => match Version::parse(v) {
            None => return Err(Refusal::TargetSlotLabels),
            Some(v) if v == new => return Err(Refusal::TargetSlotHoldsNewVersion),
            Some(v) if v == running => return Err(Refusal::TargetSlotHoldsRunningVersion),
            Some(v) => Some(v),
        },
    };
    // The booted slot holds the running image: nothing else is a disk this node booted from.
    if booted_version == Some(new.to_string().as_str()) {
        return Err(Refusal::VersionInOtherSlot);
    }
    if booted_version != Some(running.to_string().as_str()) {
        return Err(Refusal::BootedSlotNotRunning);
    }
    let (usr, verity) = new_hash.uuids();
    if disk.iter().any(|p| p.uuid == usr || p.uuid == verity) {
        return Err(Refusal::RootHashOnDisk);
    }
    Ok((target, replaces))
}
