//! Storage on the node: claims the pools the controller assigns, creates, grows and deletes their
//! volumes through the pool's driver, and encrypts them (LUKS2) with keys from the controller.
//!
//! - A volume is formatted only if it was never opened (`formatted`, which the node reports once it
//!   opened it) and either its header area is blank or this node began formatting it
//!   (`format_started`, which the node reports for a blank one and reads back before it formats);
//!   never over anything else. A volume with the record is opened first: only one that does not
//!   open and whose header has no key slot ([`luks2`]: a format that was cut) is wiped and
//!   formatted again. A format runs to its end, also when its pass is dropped or the daemon stops
//!   ([`formats`]), and a deletion, a detach, a creation or a growth of that volume waits for it.
//! - Nothing writes to a volume (an instance's disk, a fill) before the controller has `formatted`:
//!   one that may hold data is never formatted again.
//! - Its decrypted mapping is open only under a grant that this node read from the controller
//!   (`torngat_api::storage::Grant`), for the use and in the mode that the grant says. One left open
//!   for another use is closed first, and never handed on. Keys are asked for when needed, with the
//!   grant's epoch, and dropped (zeroed) right after.
//! - Volumes that the controller does not list are never deleted: they are reported to the operator.
//! - When the controller cannot read storage objects, nothing is changed.

mod assigned;
pub mod crypt;
pub mod driver;
pub mod files;
pub mod formats;
pub mod luks2;
pub mod lvm;
mod md;
mod pass;
mod report;
mod volume;
pub mod zfs;

pub(crate) use assigned::org_project;
pub use assigned::{Assigned, Disks, Sent};
pub use crypt::{Crypt, Cryptsetup, FakeCrypt, device, mapping};
pub use driver::{AnyDriver, Attachment, Builtin, Driver, Drivers, NoDriver};
pub use files::FileDriver;
pub use formats::Formats;
pub use lvm::LvmDriver;
pub use pass::Storage;
pub use zfs::ZfsDriver;

/// What the tests of more than one of these files use.
#[cfg(test)]
mod testing {
    #![allow(clippy::unwrap_used)]
    use torngat_api::Scope;
    use torngat_api::storage::{Grant, PoolRef, StoragePool, Volume, VolumeUse};
    use uuid::Uuid;

    pub(super) fn object<T: serde::de::DeserializeOwned>(
        name: &str,
        spec: serde_json::Value,
        status: serde_json::Value,
    ) -> T {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": name, "scope": Scope::Platform, "uid": Uuid::now_v7(), "generation": 1},
            "spec": spec,
            "status": status,
        }))
        .unwrap()
    }

    /// The node of the tests' pools.
    pub(super) const NODE: Uuid = Uuid::from_u128(0x0de);

    /// The uid of the pool [`here`].
    pub(super) const POOL: Uuid = Uuid::from_u128(0xb0);

    /// A pool of [`NODE`], for the volumes that [`grant`] places.
    pub(super) fn here() -> StoragePool {
        let mut pool: StoragePool = object(
            "p1",
            serde_json::json!({"node": "n1", "driver": "lvm", "source": "vg"}),
            serde_json::json!({"node_uid": NODE}),
        );
        pool.metadata.uid = POOL;
        pool
    }

    /// Places `v` in [`here`] and grants it to [`NODE`] for `used_for`.
    pub(super) fn grant(v: &mut Volume, used_for: VolumeUse) {
        v.status.pool = Some(PoolRef {
            name: torngat_api::Name::new("p1").unwrap(),
            uid: POOL,
        });
        v.status.epoch = 1;
        v.status.grants = vec![granted(used_for)];
    }

    /// The grant that [`NODE`] has at epoch 1.
    pub(super) fn granted(used_for: VolumeUse) -> Grant {
        Grant {
            node_uid: NODE,
            mode: used_for.mode(),
            epoch: 1,
            used_for,
            open: false,
            ending: false,
        }
    }

    pub(super) const GIB: u64 = 1 << 30;

    pub(super) fn exhausted(ms: &str) -> tonic::Status {
        let mut s = tonic::Status::resource_exhausted("too many writes");
        let v = ms.parse().unwrap();
        s.metadata_mut()
            .insert(torngat_proto::leader::RETRY_AFTER, v);
        s
    }
}
