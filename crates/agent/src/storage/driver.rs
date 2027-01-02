//! The storage driver contract (`proto/storage.proto`) as an in-process trait.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tonic::Status;
use torngat_api::storage::{StorageDriver, VolumeMode};
use torngat_proto::storage::v1::*;

/// A storage driver. See `proto/storage.proto` for what each call must do; the requests and answers
/// are its messages, so that a driver behind a socket fits the same trait.
pub trait Driver: Send + Sync + 'static {
    fn claim_pool(
        &self,
        r: ClaimPoolRequest,
    ) -> impl Future<Output = Result<ClaimPoolResponse, Status>> + Send;
    fn release_pool(
        &self,
        r: ReleasePoolRequest,
    ) -> impl Future<Output = Result<ReleasePoolResponse, Status>> + Send;
    fn get_pool(
        &self,
        r: GetPoolRequest,
    ) -> impl Future<Output = Result<GetPoolResponse, Status>> + Send;
    fn list_volumes(
        &self,
        r: ListVolumesRequest,
    ) -> impl Future<Output = Result<ListVolumesResponse, Status>> + Send;
    fn create_volume(
        &self,
        r: CreateVolumeRequest,
    ) -> impl Future<Output = Result<CreateVolumeResponse, Status>> + Send;
    fn grow_volume(
        &self,
        r: GrowVolumeRequest,
    ) -> impl Future<Output = Result<GrowVolumeResponse, Status>> + Send;
    fn delete_volume(
        &self,
        r: DeleteVolumeRequest,
    ) -> impl Future<Output = Result<DeleteVolumeResponse, Status>> + Send;
    fn attach_volume(
        &self,
        r: AttachVolumeRequest,
    ) -> impl Future<Output = Result<AttachVolumeResponse, Status>> + Send;
    fn detach_volume(
        &self,
        r: DetachVolumeRequest,
    ) -> impl Future<Output = Result<DetachVolumeResponse, Status>> + Send;
    /// Only for a driver whose pools have `Capabilities.scrubs`.
    fn scrub_pool(
        &self,
        _: ScrubPoolRequest,
    ) -> impl Future<Output = Result<ScrubPoolResponse, Status>> + Send {
        async { Err(Status::unimplemented("this driver does not scrub")) }
    }
}

/// A volume attached to this node, as its driver gives it, the encryption opens it and QEMU has it.
/// Only block devices: what a node cannot encrypt under the guest is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attachment {
    Block {
        path: PathBuf,
        /// The kernel refuses writes to it.
        read_only: bool,
    },
}

impl Attachment {
    /// A block device to read and write.
    pub fn writable(path: impl Into<PathBuf>) -> Self {
        Self::Block {
            path: path.into(),
            read_only: false,
        }
    }

    /// What a driver answered to an attach in `mode`.
    pub fn answered(r: AttachVolumeResponse, mode: VolumeMode) -> Result<Self, String> {
        match r.device {
            Some(attach_volume_response::Device::Block(b)) if b.path.starts_with('/') => {
                Ok(Self::Block {
                    path: b.path.into(),
                    read_only: mode == VolumeMode::Reader,
                })
            }
            // Kinds that a newer driver may answer with.
            _ => Err("the driver answered with an unknown kind of device".into()),
        }
    }

    pub fn path(&self) -> &Path {
        let Self::Block { path, .. } = self;
        path
    }

    pub fn read_only(&self) -> bool {
        let Self::Block { read_only, .. } = self;
        *read_only
    }
}

pub(super) fn attach_mode(mode: VolumeMode) -> AttachMode {
    match mode {
        VolumeMode::Writer => AttachMode::Writer,
        VolumeMode::Reader => AttachMode::Reader,
    }
}

/// Whether an attach is for reading only.
pub(super) fn reads_only(r: &AttachVolumeRequest) -> Result<bool, Status> {
    match r.mode() {
        AttachMode::Writer => Ok(false),
        AttachMode::Reader => Ok(true),
        AttachMode::Unspecified => Err(Status::invalid_argument("no mode to attach in")),
    }
}

/// A pool without known problems.
pub(crate) fn healthy() -> PoolHealth {
    PoolHealth {
        state: pool_health::State::Healthy.into(),
        ..Default::default()
    }
}

/// A node without storage: every call fails, so its pools are shown as not ready.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDriver;

fn none() -> Status {
    Status::unavailable("no storage driver on this node")
}

impl Driver for NoDriver {
    async fn claim_pool(&self, _: ClaimPoolRequest) -> Result<ClaimPoolResponse, Status> {
        Err(none())
    }
    async fn release_pool(&self, _: ReleasePoolRequest) -> Result<ReleasePoolResponse, Status> {
        Err(none())
    }
    async fn get_pool(&self, _: GetPoolRequest) -> Result<GetPoolResponse, Status> {
        Err(none())
    }
    async fn list_volumes(&self, _: ListVolumesRequest) -> Result<ListVolumesResponse, Status> {
        Err(none())
    }
    async fn create_volume(&self, _: CreateVolumeRequest) -> Result<CreateVolumeResponse, Status> {
        Err(none())
    }
    async fn grow_volume(&self, _: GrowVolumeRequest) -> Result<GrowVolumeResponse, Status> {
        Err(none())
    }
    async fn delete_volume(&self, _: DeleteVolumeRequest) -> Result<DeleteVolumeResponse, Status> {
        Err(none())
    }
    async fn attach_volume(&self, _: AttachVolumeRequest) -> Result<AttachVolumeResponse, Status> {
        Err(none())
    }
    async fn detach_volume(&self, _: DetachVolumeRequest) -> Result<DetachVolumeResponse, Status> {
        Err(none())
    }
}

/// The drivers of a node, by the kind that pools name.
pub trait Drivers: Send + Sync + 'static {
    type Driver: Driver;
    fn get(&self, kind: StorageDriver) -> &Self::Driver;
}

impl Drivers for NoDriver {
    type Driver = Self;
    fn get(&self, _: StorageDriver) -> &Self {
        self
    }
}

/// Tests: one driver for every kind.
impl Drivers for super::files::FileDriver {
    type Driver = Self;
    fn get(&self, _: StorageDriver) -> &Self {
        self
    }
}

/// One of the drivers built in.
#[derive(Debug, Clone)]
pub enum AnyDriver {
    None(NoDriver),
    Files(Arc<super::files::FileDriver>),
    Lvm(super::lvm::LvmDriver),
    Zfs(super::zfs::ZfsDriver),
}

/// The drivers built in: LVM, and ZFS where its tools are (images are built with it by choice).
/// With `fake`, every pool uses it instead (tests only).
#[derive(Debug, Clone)]
pub struct Builtin {
    lvm: AnyDriver,
    zfs: AnyDriver,
}

impl Builtin {
    pub fn new(fake: Option<super::files::FileDriver>) -> Self {
        match fake {
            Some(f) => {
                let f = AnyDriver::Files(Arc::new(f));
                Self {
                    lvm: f.clone(),
                    zfs: f,
                }
            }
            None => Self {
                lvm: AnyDriver::Lvm(super::lvm::LvmDriver),
                zfs: if super::zfs::available() {
                    AnyDriver::Zfs(super::zfs::ZfsDriver::default())
                } else {
                    AnyDriver::None(NoDriver)
                },
            },
        }
    }
}

impl Drivers for Builtin {
    type Driver = AnyDriver;
    fn get(&self, kind: StorageDriver) -> &AnyDriver {
        match kind {
            StorageDriver::Lvm => &self.lvm,
            StorageDriver::Zfs => &self.zfs,
        }
    }
}

macro_rules! delegate {
    ($($f:ident($req:ty) -> $resp:ty;)*) => {
        impl Driver for AnyDriver {
            $(async fn $f(&self, r: $req) -> Result<$resp, Status> {
                match self {
                    AnyDriver::None(d) => d.$f(r).await,
                    AnyDriver::Files(d) => d.$f(r).await,
                    AnyDriver::Lvm(d) => d.$f(r).await,
                    AnyDriver::Zfs(d) => d.$f(r).await,
                }
            })*
        }
    };
}

delegate! {
    claim_pool(ClaimPoolRequest) -> ClaimPoolResponse;
    release_pool(ReleasePoolRequest) -> ReleasePoolResponse;
    get_pool(GetPoolRequest) -> GetPoolResponse;
    list_volumes(ListVolumesRequest) -> ListVolumesResponse;
    create_volume(CreateVolumeRequest) -> CreateVolumeResponse;
    grow_volume(GrowVolumeRequest) -> GrowVolumeResponse;
    delete_volume(DeleteVolumeRequest) -> DeleteVolumeResponse;
    attach_volume(AttachVolumeRequest) -> AttachVolumeResponse;
    detach_volume(DetachVolumeRequest) -> DetachVolumeResponse;
    scrub_pool(ScrubPoolRequest) -> ScrubPoolResponse;
}

/// The request's pool, if its source is a plain name: lowercase letters, digits, `-` and `_`, not
/// starting with `-` or `_` (never an option or a path).
pub(crate) fn pool_of(pool: &Option<Pool>) -> Result<&Pool, Status> {
    let p = pool
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("no pool"))?;
    let ok = !p.source.is_empty()
        && p.source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !p.source.starts_with(['-', '_']);
    if !ok {
        return Err(Status::invalid_argument("invalid pool source"));
    }
    Ok(p)
}

/// The request pool's source and ids: `(source, cluster uid, pool uid)`.
pub(crate) fn pool_ids(pool: &Option<Pool>) -> Result<(String, uuid::Uuid, uuid::Uuid), Status> {
    let p = pool_of(pool)?;
    let ids =
        uuid::Uuid::parse_str(&p.cluster_uid).and_then(|c| Ok((c, uuid::Uuid::parse_str(&p.uid)?)));
    let Ok((cluster, uid)) = ids else {
        return Err(Status::invalid_argument("invalid pool uid"));
    };
    Ok((p.source.clone(), cluster, uid))
}

/// How storage is marked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Marked {
    Ours,
    Not,
    Other,
}

/// A storage tool's call that takes longer is stuck (LVM waits for locks and udev).
const TOOL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Runs a storage tool, `tool ARGS`, in the C locale (its errors are told apart by their English
/// text), with no input and `envs`: what it printed, or why it could not run. The caller reads its
/// exit status.
pub(crate) async fn run_tool(
    tool: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<std::process::Output, Status> {
    let call = tokio::process::Command::new(tool)
        .args(args)
        .env("LC_ALL", "C")
        .envs(envs.iter().copied())
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    tokio::time::timeout(TOOL_TIMEOUT, call)
        .await
        .map_err(|_| Status::unavailable(format!("{}: timed out", what(tool, args))))?
        .map_err(|e| Status::internal(format!("{}: {e}", what(tool, args))))
}

/// `tool subcommand`, to name a call in errors.
pub(crate) fn what(tool: &str, args: &[&str]) -> String {
    let name = std::path::Path::new(tool)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(tool);
    format!("{name} {}", args.first().copied().unwrap_or_default())
}

/// A number that a storage tool printed.
pub(crate) fn number(s: &str) -> Result<u64, Status> {
    s.trim()
        .parse()
        .map_err(|_| Status::internal(format!("unexpected size {s:?}")))
}

pub(crate) fn volume_uid(uid: &str) -> Result<uuid::Uuid, Status> {
    uuid::Uuid::parse_str(uid).map_err(|_| Status::invalid_argument("invalid volume uid"))
}

/// Writes `len` zero bytes at `offset` of `f`, and flushes them to the device.
pub(crate) async fn write_zeros(
    f: &mut tokio::fs::File,
    offset: u64,
    len: u64,
) -> std::io::Result<()> {
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
    f.seek(std::io::SeekFrom::Start(offset)).await?;
    let zeros = vec![0u8; 1 << 20];
    let mut left = len;
    while left > 0 {
        let n = left.min(zeros.len() as u64);
        f.write_all(&zeros[..n as usize]).await?;
        left -= n;
    }
    f.sync_all().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pools that are directories are used only when asked for (`--fake-storage`): without it no
    /// kind of pool has that driver.
    #[test]
    fn pools_are_directories_only_when_asked_for() {
        let fake = super::super::files::FileDriver::new("/nonexistent", 1, false);
        for (asked, fake) in [(false, None), (true, Some(fake))] {
            let drivers = Builtin::new(fake);
            for kind in [StorageDriver::Lvm, StorageDriver::Zfs] {
                let files = matches!(drivers.get(kind), AnyDriver::Files(_));
                assert_eq!(files, asked, "{kind:?}");
            }
        }
    }
}
