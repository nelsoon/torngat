//! Disk layout 1 (`image/README.md`), checked on a description of the node's GPT that the caller
//! read: the ESP, slot A and slot B of `/usr` (data, verity hash tree, verity signature), then the
//! root. The same types, order and sizes `image/build.sh` checks on every image it builds.

use uuid::{Uuid, uuid};

use crate::{Refusal, RootHash};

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

/// A slot's labels: all `_empty`, or `torngat_V`, `torngat_V_verity`, `torngat_V_verity_sig`.
fn slot_version<'a>(slot: &[Partition<'a>]) -> Result<Option<&'a str>, Refusal> {
    match slot {
        [usr, verity, sig] if [usr, verity, sig].iter().all(|p| p.label == EMPTY) => Ok(None),
        [usr, verity, sig] => {
            let v = usr.label.strip_prefix("torngat_").filter(|v| !v.is_empty());
            match v {
                Some(v)
                    if verity.label.strip_prefix(usr.label) == Some("_verity")
                        && sig.label.strip_prefix(usr.label) == Some("_verity_sig") =>
                {
                    Ok(Some(v))
                }
                _ => Err(Refusal::DiskNotLayout1),
            }
        }
        _ => Err(Refusal::DiskNotLayout1),
    }
}

/// Checks that the bundle's stated layout is layout 1, that `disk` is layout 1 on an installed
/// node (eight partitions), and that the bundle can go into the slot the node did not boot from:
/// the booted slot is the one whose data and hash partitions have the UUIDs of `booted`'s halves;
/// the other one must be empty (all three labelled `_empty`); the booted one must not be labelled
/// with `version`; and no partition may already have the UUID of a half of `new`. Returns the
/// slot to write.
pub fn check(
    stated: &str,
    disk: &[Partition<'_>],
    booted: &RootHash,
    new: &RootHash,
    version: &str,
) -> Result<Slot, Refusal> {
    if stated != LAYOUT {
        return Err(Refusal::LayoutUnsupported);
    }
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
    let (a_version, b_version) = (slot_version(slot_a)?, slot_version(slot_b)?);

    let is = |slot: &[Partition<'_>], hash: &RootHash| {
        let (usr, verity) = hash.uuids();
        slot[0].uuid == usr && slot[1].uuid == verity
    };
    let (target, target_version, booted_version) = if is(slot_a, booted) {
        (Slot::B, b_version, a_version)
    } else if is(slot_b, booted) {
        (Slot::A, a_version, b_version)
    } else {
        return Err(Refusal::BootedSlotNotFound);
    };
    if target_version.is_some() {
        return Err(Refusal::TargetSlotNotEmpty);
    }
    if booted_version == Some(version) {
        return Err(Refusal::VersionInOtherSlot);
    }
    let (usr, verity) = new.uuids();
    if disk.iter().any(|p| p.uuid == usr || p.uuid == verity) {
        return Err(Refusal::RootHashOnDisk);
    }
    Ok(target)
}
