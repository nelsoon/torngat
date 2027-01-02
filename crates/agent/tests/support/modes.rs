//! What the mode of an attach does, the same for every driver: run by the tests of each.

use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::{Path, PathBuf};

use torngat_agent::storage::Driver;
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

/// Where the test writes: past the header area.
const AT: u64 = 16 << 20;

/// Attaches the volume `uid` in `mode`: its device.
pub async fn attach(
    d: &impl Driver,
    pool: &Option<Pool>,
    uid: Uuid,
    mode: AttachMode,
) -> Result<PathBuf, tonic::Status> {
    let request = AttachVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
        mode: mode.into(),
        epoch: 1,
    };
    let Some(Device::Block(b)) = d.attach_volume(request).await?.device else {
        panic!("no block device")
    };
    Ok(b.path.into())
}

/// Whether `dev` takes a write of the 4 KiB of `byte`.
pub fn takes_write(dev: &Path, byte: u8) -> bool {
    // Without devices the file's own mode stands for the kernel's: root writes to it all the same.
    let meta = std::fs::metadata(dev).unwrap();
    if !meta.file_type().is_block_device() && meta.permissions().readonly() {
        return false;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .open(dev)
        .and_then(|f| {
            f.write_all_at(&[byte; 4096], AT)
                .and_then(|()| f.sync_all())
        })
        .is_ok()
}

fn holds(dev: &Path, byte: u8) -> bool {
    let mut at = [0; 4096];
    let f = std::fs::File::open(dev).unwrap();
    f.read_exact_at(&mut at, AT).unwrap();
    at == [byte; 4096]
}

/// Attached to read, a volume's device refuses writes and has what was written before; attached to
/// write again, it takes them: from one mode to the other at once, and from none. A request without
/// a mode attaches nothing. `pool` is claimed.
pub async fn an_attach_keeps_to_its_mode(d: &impl Driver, pool: &Option<Pool>) {
    let uid = Uuid::now_v7();
    let created = CreateVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
        size_bytes: 32 << 20,
    };
    d.create_volume(created).await.unwrap();
    let (writer, reader) = (AttachMode::Writer, AttachMode::Reader);
    let none = attach(d, pool, uid, AttachMode::Unspecified).await;
    assert_eq!(none.unwrap_err().code(), tonic::Code::InvalidArgument);
    let detach = async || {
        let request = DetachVolumeRequest {
            pool: pool.clone(),
            uid: uid.to_string(),
        };
        d.detach_volume(request).await.unwrap();
    };

    let mut last = 1;
    let steps = [
        (writer, false),
        (writer, false),
        (reader, false),
        (reader, false),
        (writer, false),
        (reader, true),
        (writer, true),
        (reader, false),
    ];
    for (i, (mode, detached)) in steps.into_iter().enumerate() {
        if detached {
            detach().await;
        }
        let dev = attach(d, pool, uid, mode).await.unwrap();
        assert!(i == 0 || holds(&dev, last), "step {i}: what was written");
        let next = last + 1;
        assert_eq!(takes_write(&dev, next), mode == writer, "step {i}");
        if mode == writer {
            last = next;
        }
        assert!(holds(&dev, last), "step {i}");
    }
    // Deleted after it was attached to read: its header is overwritten all the same.
    detach().await;
    let deleted = DeleteVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
    };
    d.delete_volume(deleted).await.unwrap();
}
