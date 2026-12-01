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
/// What `systemd-sysupdate` labels a partition it may write.
const EMPTY: &str = "_empty";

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
    let (target, target_slot, booted_slot) = if is(slot_a, booted) {
        (Slot::B, slot_b, slot_a)
    } else if is(slot_b, booted) {
        (Slot::A, slot_a, slot_b)
    } else {
        return Err(Refusal::BootedSlotNotFound);
    };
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
