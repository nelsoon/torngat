//! The contract of an attach's mode on the driver that needs no devices. `lvm.rs`, `zfs.rs` and
//! `luks.rs` run the same on the others.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/modes.rs"]
mod modes;

use torngat_agent::storage::{Driver, FileDriver};
use torngat_proto::storage::v1::{ClaimPoolRequest, Pool};

#[tokio::test]
async fn a_reader_s_device_is_read_only() {
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let d = FileDriver::new(root.path(), 1 << 30, false);
    let pool = Some(Pool {
        uid: uuid::Uuid::now_v7().to_string(),
        cluster_uid: uuid::Uuid::now_v7().to_string(),
        source: "data".into(),
    });
    let claim = ClaimPoolRequest { pool: pool.clone() };
    d.claim_pool(claim).await.unwrap();
    modes::an_attach_keeps_to_its_mode(&d, &pool).await;
}
