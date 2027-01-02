//! A driver for tests and labs: a pool is a directory, a volume a sparse file in it, attached as a
//! loop device. Never for real use: nothing is reserved on the file system, so it can fill up under
//! the volumes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tonic::Status;
use torngat_api::storage::LUKS_HEADER_BYTES;
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

use super::driver::{Driver, reads_only};

const MARK: &str = ".torngat-pool";
const SUFFIX: &str = ".img";
/// Sizes are rounded up to this, like LVM extents.
pub const ALLOCATION_UNIT: u64 = 4 << 20;
/// How long a loop device told to go may stay: whoever has it open (udev looks at each new one)
/// keeps it until they close it.
const GONE_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct FileDriver {
    root: PathBuf,
    capacity: u64,
    /// Attach as loop devices (needs root); otherwise the file itself is the device.
    loop_devices: bool,
    /// Attached files, without loop devices.
    attached: Mutex<BTreeSet<PathBuf>>,
    /// Where `losetup` is looked for instead of `PATH`: a test's own.
    tools: Option<std::ffi::OsString>,
}

/// A loop device, as the kernel has it.
struct Loop {
    dev: String,
    read_only: bool,
    /// Detached already, and there only until its last user closes it.
    leaving: bool,
}

/// A line of `losetup --list --output NAME,RO,AUTOCLEAR`. One that is not whole is of a device that
/// went while it was read: taken as leaving.
fn loop_of(line: &str) -> Option<Loop> {
    let mut columns = line.split_whitespace();
    let dev = columns.next()?.to_owned();
    let (read_only, leaving) = (columns.next(), columns.next());
    Some(Loop {
        dev,
        read_only: read_only == Some("1"),
        leaving: leaving != Some("0"),
    })
}

impl FileDriver {
    /// Pools are the directories under `root`, each with room for `capacity` bytes of volumes.
    pub fn new(root: impl Into<PathBuf>, capacity: u64, loop_devices: bool) -> Self {
        Self {
            root: root.into(),
            capacity,
            loop_devices,
            attached: Mutex::default(),
            tools: None,
        }
    }

    /// The pool's directory. `NOT_FOUND` if it is missing: the operator makes it.
    async fn dir(&self, pool: &Option<Pool>) -> Result<(PathBuf, String), Status> {
        let pool = super::driver::pool_of(pool)?;
        let dir = self.root.join(&pool.source);
        if !tokio::fs::metadata(&dir).await.is_ok_and(|m| m.is_dir()) {
            return Err(Status::not_found("no such pool"));
        }
        Ok((dir, format!("{} {}\n", pool.cluster_uid, pool.uid)))
    }

    async fn mark(dir: &Path) -> Result<Option<String>, Status> {
        match tokio::fs::read_to_string(dir.join(MARK)).await {
            Ok(m) => Ok(Some(m)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }

    /// The pool's directory, if it carries this pool's mark.
    async fn marked(&self, pool: &Option<Pool>) -> Result<PathBuf, Status> {
        let (dir, mark) = self.dir(pool).await?;
        if Self::mark(&dir).await?.as_deref() != Some(mark.as_str()) {
            return Err(Status::failed_precondition(
                "the pool is not marked as this one",
            ));
        }
        Ok(dir)
    }

    async fn volumes(dir: &Path) -> Result<Vec<(Uuid, PathBuf, u64)>, Status> {
        let mut out = Vec::new();
        let mut entries = tokio::fs::read_dir(dir).await.map_err(io)?;
        while let Some(e) = entries.next_entry().await.map_err(io)? {
            let name = e.file_name();
            let Some(uid) = name
                .to_str()
                .and_then(|n| n.strip_suffix(SUFFIX))
                .and_then(|n| Uuid::parse_str(n).ok())
            else {
                continue;
            };
            let len = e.metadata().await.map_err(io)?.len();
            out.push((uid, e.path(), len));
        }
        Ok(out)
    }

    fn file(dir: &Path, uid: &str) -> Result<PathBuf, Status> {
        let uid = super::driver::volume_uid(uid)?;
        Ok(dir.join(format!("{uid}{SUFFIX}")))
    }

    /// Fails if `more` bytes do not fit.
    async fn room(&self, dir: &Path, more: u64) -> Result<(), Status> {
        let used: u64 = Self::volumes(dir).await?.iter().map(|v| v.2).sum();
        if used.saturating_add(more) > self.capacity {
            return Err(Status::resource_exhausted("no space in the pool"));
        }
        Ok(())
    }

    async fn losetup(&self, args: &[&str], file: &Path) -> Result<String, Status> {
        let out = tokio::process::Command::new("losetup")
            .args(args)
            .arg(file)
            .envs(self.tools.iter().map(|t| ("PATH", t)))
            .output()
            .await
            .map_err(io)?;
        if !out.status.success() {
            return Err(Status::internal(format!(
                "losetup: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Loop devices of `file`, also those that are leaving.
    async fn loops(&self, file: &Path) -> Result<Vec<Loop>, Status> {
        let columns = "NAME,RO,AUTOCLEAR";
        let args = [
            "--list",
            "--noheadings",
            "--output",
            columns,
            "--associated",
        ];
        let out = self.losetup(&args, file).await?;
        Ok(out.lines().filter_map(loop_of).collect())
    }

    /// Detaches the loop devices of `file`, but one that is attached in the mode `keep`, which is the
    /// answer. Returns once the others are gone: `losetup --detach` does not wait for a device that
    /// someone has open, and `losetup --find --nooverlap` gives such a one out again, in its old mode.
    async fn detach_loops(
        &self,
        file: &Path,
        keep: Option<bool>,
    ) -> Result<Option<String>, Status> {
        let deadline = tokio::time::Instant::now() + GONE_WAIT;
        let mut failed = None;
        let mut pause = Duration::from_millis(20);
        loop {
            let (kept, others): (Vec<_>, Vec<_>) = self
                .loops(file)
                .await?
                .into_iter()
                .partition(|l| !l.leaving && keep == Some(l.read_only));
            let Some(other) = others.first() else {
                return Ok(kept.into_iter().next().map(|l| l.dev));
            };
            if tokio::time::Instant::now() >= deadline {
                return Err(failed.unwrap_or_else(|| {
                    Status::unavailable(format!("{} is still in use", other.dev))
                }));
            }
            // Told once: its number may be another file's by the next time.
            for l in others.iter().filter(|l| !l.leaving) {
                // It may have gone since it was listed: the next list tells.
                failed = self.losetup(&["--detach"], Path::new(&l.dev)).await.err();
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(1));
        }
    }

    async fn is_attached(&self, file: &Path) -> Result<bool, Status> {
        if self.loop_devices {
            Ok(!self.loops(file).await?.is_empty())
        } else {
            Ok(self.attached().contains(file))
        }
    }

    fn attached(&self) -> std::sync::MutexGuard<'_, BTreeSet<PathBuf>> {
        self.attached.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn io(e: std::io::Error) -> Status {
    Status::internal(e.to_string())
}

/// Stands for what the kernel does with a device, where the volume is the file itself.
async fn set_writable(file: &Path, writable: bool) -> Result<(), Status> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if writable { 0o600 } else { 0o400 };
    let permissions = std::fs::Permissions::from_mode(mode);
    tokio::fs::set_permissions(file, permissions)
        .await
        .map_err(io)
}

fn rounded(bytes: u64) -> u64 {
    bytes
        .div_ceil(ALLOCATION_UNIT)
        .saturating_mul(ALLOCATION_UNIT)
}

impl Driver for FileDriver {
    async fn claim_pool(&self, r: ClaimPoolRequest) -> Result<ClaimPoolResponse, Status> {
        let (dir, mark) = self.dir(&r.pool).await?;
        match Self::mark(&dir).await? {
            Some(m) if m == mark => {}
            Some(_) => return Err(Status::failed_precondition("the pool carries another mark")),
            None => {
                // Written whole under another name, then moved, so that a crash leaves no half mark.
                let tmp = dir.join(format!("{MARK}.tmp"));
                let mut f = tokio::fs::File::create(&tmp).await.map_err(io)?;
                f.write_all(mark.as_bytes()).await.map_err(io)?;
                f.sync_all().await.map_err(io)?;
                tokio::fs::rename(&tmp, dir.join(MARK)).await.map_err(io)?;
            }
        }
        Ok(ClaimPoolResponse {})
    }

    async fn release_pool(&self, r: ReleasePoolRequest) -> Result<ReleasePoolResponse, Status> {
        let (dir, mark) = self.dir(&r.pool).await?;
        match Self::mark(&dir).await? {
            None => {}
            Some(m) if m != mark => {
                return Err(Status::failed_precondition("the pool carries another mark"));
            }
            Some(_) => {
                if !Self::volumes(&dir).await?.is_empty() {
                    return Err(Status::failed_precondition("the pool holds volumes"));
                }
                tokio::fs::remove_file(dir.join(MARK)).await.map_err(io)?;
            }
        }
        Ok(ReleasePoolResponse {})
    }

    async fn get_pool(&self, r: GetPoolRequest) -> Result<GetPoolResponse, Status> {
        self.marked(&r.pool).await?;
        Ok(GetPoolResponse {
            capacity_bytes: self.capacity,
            capabilities: Some(Capabilities::default()),
            allocation_unit_bytes: ALLOCATION_UNIT,
            health: Some(super::driver::healthy()),
        })
    }

    async fn list_volumes(&self, r: ListVolumesRequest) -> Result<ListVolumesResponse, Status> {
        let dir = self.marked(&r.pool).await?;
        let mut volumes = Vec::new();
        for (uid, file, size) in Self::volumes(&dir).await? {
            volumes.push(VolumeInfo {
                uid: uid.to_string(),
                size_bytes: size,
                attached: self.is_attached(&file).await?,
            });
        }
        Ok(ListVolumesResponse { volumes })
    }

    async fn create_volume(&self, r: CreateVolumeRequest) -> Result<CreateVolumeResponse, Status> {
        let dir = self.marked(&r.pool).await?;
        let file = Self::file(&dir, &r.uid)?;
        if let Ok(m) = tokio::fs::metadata(&file).await {
            return Ok(CreateVolumeResponse {
                size_bytes: m.len(),
            });
        }
        let size = rounded(r.size_bytes.max(2 * LUKS_HEADER_BYTES));
        self.room(&dir, size).await?;
        // A new sparse file reads as zeros: its first and last 16 MiB are blank.
        let tmp = file.with_extension("tmp");
        let f = tokio::fs::File::create(&tmp).await.map_err(io)?;
        f.set_len(size).await.map_err(io)?;
        f.sync_all().await.map_err(io)?;
        tokio::fs::rename(&tmp, &file).await.map_err(io)?;
        Ok(CreateVolumeResponse { size_bytes: size })
    }

    async fn grow_volume(&self, r: GrowVolumeRequest) -> Result<GrowVolumeResponse, Status> {
        let dir = self.marked(&r.pool).await?;
        let file = Self::file(&dir, &r.uid)?;
        let have = match tokio::fs::metadata(&file).await {
            Ok(m) => m.len(),
            Err(_) => return Err(Status::not_found("no such volume")),
        };
        let want = rounded(r.size_bytes);
        if want <= have {
            return Ok(GrowVolumeResponse { size_bytes: have });
        }
        self.room(&dir, want - have).await?;
        let f = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .await
            .map_err(io)?;
        f.set_len(want).await.map_err(io)?;
        f.sync_all().await.map_err(io)?;
        if self.loop_devices {
            for l in self.loops(&file).await? {
                self.losetup(&["--set-capacity"], Path::new(&l.dev)).await?;
            }
        }
        Ok(GrowVolumeResponse { size_bytes: want })
    }

    async fn delete_volume(&self, r: DeleteVolumeRequest) -> Result<DeleteVolumeResponse, Status> {
        let dir = self.marked(&r.pool).await?;
        let file = Self::file(&dir, &r.uid)?;
        if tokio::fs::metadata(&file).await.is_err() {
            return Ok(DeleteVolumeResponse {});
        }
        if self.is_attached(&file).await? {
            return Err(Status::failed_precondition("the volume is attached"));
        }
        // The header goes first: what is left of the file cannot be opened.
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .await
            .map_err(io)?;
        let len = f.metadata().await.map_err(io)?.len().min(LUKS_HEADER_BYTES);
        super::driver::write_zeros(&mut f, 0, len)
            .await
            .map_err(io)?;
        tokio::fs::remove_file(&file).await.map_err(io)?;
        Ok(DeleteVolumeResponse {})
    }

    async fn attach_volume(&self, r: AttachVolumeRequest) -> Result<AttachVolumeResponse, Status> {
        let dir = self.marked(&r.pool).await?;
        let file = Self::file(&dir, &r.uid)?;
        if tokio::fs::metadata(&file).await.is_err() {
            return Err(Status::not_found("no such volume"));
        }
        let read_only = reads_only(&r)?;
        let path = if self.loop_devices {
            match self.detach_loops(&file, Some(read_only)).await? {
                Some(dev) => dev,
                None => {
                    let mut args = vec!["--find", "--nooverlap"];
                    args.extend(read_only.then_some("--read-only"));
                    self.losetup(&args, &file).await?;
                    // Whatever it attached: only a device that the kernel has in this mode is given.
                    self.detach_loops(&file, Some(read_only))
                        .await?
                        .ok_or_else(|| Status::internal("no loop device in the mode asked for"))?
                }
            }
        } else {
            set_writable(&file, !read_only).await?;
            self.attached().insert(file.clone());
            file.to_string_lossy().into_owned()
        };
        Ok(AttachVolumeResponse {
            device: Some(Device::Block(BlockDevice { path })),
        })
    }

    async fn detach_volume(&self, r: DetachVolumeRequest) -> Result<DetachVolumeResponse, Status> {
        let dir = self.marked(&r.pool).await?;
        let file = Self::file(&dir, &r.uid)?;
        if tokio::fs::metadata(&file).await.is_err() {
            return Ok(DetachVolumeResponse {});
        }
        if self.loop_devices {
            self.detach_loops(&file, None).await?;
        } else {
            set_writable(&file, true).await?;
            self.attached().remove(&file);
        }
        Ok(DetachVolumeResponse {})
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use tonic::Code;

    const MIB: u64 = 1 << 20;

    fn pool(cluster: &str) -> Option<Pool> {
        Some(Pool {
            uid: "p1".into(),
            cluster_uid: cluster.into(),
            source: "data".into(),
        })
    }

    fn create(pool: &Option<Pool>, uid: Uuid, size: u64) -> CreateVolumeRequest {
        CreateVolumeRequest {
            pool: pool.clone(),
            uid: uid.to_string(),
            size_bytes: size,
        }
    }

    #[tokio::test]
    async fn the_contract() {
        let root = tempfile::TempDir::new().unwrap();
        let d = FileDriver::new(root.path(), 100 * MIB, false);
        let p = pool("c1");
        let code = |s: Status| s.code();

        // The operator makes the pool; it is never made here.
        let err = d.claim_pool(ClaimPoolRequest { pool: p.clone() }).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::NotFound);
        std::fs::create_dir(root.path().join("data")).unwrap();
        let bad = Some(Pool {
            source: "../data".into(),
            ..p.clone().unwrap()
        });
        let err = d.claim_pool(ClaimPoolRequest { pool: bad }).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::InvalidArgument);

        // Unmarked: only claiming works. Another cluster's mark is refused.
        let err = d.get_pool(GetPoolRequest { pool: p.clone() }).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
        d.claim_pool(ClaimPoolRequest { pool: p.clone() })
            .await
            .unwrap();
        d.claim_pool(ClaimPoolRequest { pool: p.clone() })
            .await
            .unwrap();
        let err = d.claim_pool(ClaimPoolRequest { pool: pool("c2") }).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
        let err = d
            .list_volumes(ListVolumesRequest { pool: pool("c2") })
            .await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);

        // Rounded up; whatever exists is left as it is; space is counted.
        let v = Uuid::now_v7();
        let r = d.create_volume(create(&p, v, 33 * MIB)).await.unwrap();
        assert_eq!(r.size_bytes, 36 * MIB);
        let r = d.create_volume(create(&p, v, 80 * MIB)).await.unwrap();
        assert_eq!(r.size_bytes, 36 * MIB);
        let err = d.create_volume(create(&p, Uuid::now_v7(), 80 * MIB)).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::ResourceExhausted);
        let err = d
            .create_volume(CreateVolumeRequest {
                uid: "../x".into(),
                ..create(&p, v, MIB)
            })
            .await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::InvalidArgument);

        // Grows, never shrinks.
        let grow = |size| GrowVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
            size_bytes: size,
        };
        assert_eq!(
            d.grow_volume(grow(40 * MIB)).await.unwrap().size_bytes,
            40 * MIB
        );
        assert_eq!(d.grow_volume(grow(MIB)).await.unwrap().size_bytes, 40 * MIB);
        let err = d.grow_volume(grow(200 * MIB)).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::ResourceExhausted);

        // Attached: not deleted, listed as attached. The pool keeps its mark while it holds one.
        let file = root.path().join("data").join(format!("{v}.img"));
        std::fs::write(&file, vec![1u8; 40 * MIB as usize]).unwrap();
        let at = AttachVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
            mode: AttachMode::Writer.into(),
            epoch: 1,
        };
        let Some(Device::Block(b)) = d.attach_volume(at).await.unwrap().device else {
            unreachable!()
        };
        assert_eq!(Path::new(&b.path), file);
        let list = d
            .list_volumes(ListVolumesRequest { pool: p.clone() })
            .await
            .unwrap();
        assert_eq!(list.volumes.len(), 1);
        assert!(list.volumes[0].attached);
        let del = DeleteVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
        };
        let err = d.delete_volume(del.clone()).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
        let err = d.release_pool(ReleasePoolRequest { pool: p.clone() }).await;
        assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
        let det = DetachVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
        };
        d.detach_volume(det.clone()).await.unwrap();
        // The header is overwritten before the file goes: seen through another link.
        let kept = root.path().join("kept");
        std::fs::hard_link(&file, &kept).unwrap();
        d.delete_volume(del.clone()).await.unwrap();
        assert!(!file.exists());
        let left = std::fs::read(&kept).unwrap();
        let header = LUKS_HEADER_BYTES as usize;
        assert!(left[..header].iter().all(|&b| b == 0));
        assert!(left[header..].iter().all(|&b| b == 1));
        std::fs::remove_file(&kept).unwrap();
        d.delete_volume(del).await.unwrap();
        d.detach_volume(det).await.unwrap();

        d.release_pool(ReleasePoolRequest { pool: p.clone() })
            .await
            .unwrap();
        d.release_pool(ReleasePoolRequest { pool: p })
            .await
            .unwrap();
        assert!(!root.path().join("data").join(MARK).exists());
    }

    /// A driver on a fake `losetup` (`tests/support/losetup`), whose devices stay `lists` more lists
    /// after they were detached, with a claimed pool and a volume in it.
    async fn on_fake_loops(root: &Path, lists: &str) -> (FileDriver, Option<Pool>, Uuid) {
        let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/losetup");
        std::os::unix::fs::symlink(fake, root.join("losetup")).unwrap();
        std::fs::write(root.join("stays"), lists).unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        let mut d = FileDriver::new(root, 100 * MIB, true);
        d.tools = Some(format!("{}:/usr/bin:/bin", root.display()).into());
        let (p, v) = (pool("c1"), Uuid::now_v7());
        let claim = ClaimPoolRequest { pool: p.clone() };
        d.claim_pool(claim).await.unwrap();
        d.create_volume(create(&p, v, 32 * MIB)).await.unwrap();
        (d, p, v)
    }

    /// Attaches the volume: whether the fake has the device given read-only.
    async fn attached(
        d: &FileDriver,
        p: &Option<Pool>,
        v: Uuid,
        mode: AttachMode,
    ) -> Result<bool, Status> {
        let request = AttachVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
            mode: mode.into(),
            epoch: 1,
        };
        let Some(Device::Block(b)) = d.attach_volume(request).await?.device else {
            unreachable!()
        };
        let state = std::fs::read_to_string(&b.path).unwrap();
        let mut words = state.split_whitespace();
        let (read_only, leaving) = (words.next().unwrap(), words.next().unwrap());
        assert_eq!(leaving, "0", "the device given goes away: {state}");
        Ok(read_only == "1")
    }

    /// `losetup --detach` returns while someone (udev) still has the device open, and a device that
    /// is leaving is given out again, as it was.
    #[tokio::test]
    async fn a_loop_device_that_is_slow_to_go_is_waited_for() {
        let root = tempfile::TempDir::new().unwrap();
        let (d, p, v) = on_fake_loops(root.path(), "3").await;
        let (writer, reader) = (AttachMode::Writer, AttachMode::Reader);
        let detach = DetachVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
        };
        for (mode, detached) in [
            (writer, false),
            (reader, false),
            (reader, false),
            (writer, false),
            (reader, true),
            (writer, true),
            (writer, true),
        ] {
            if detached {
                d.detach_volume(detach.clone()).await.unwrap();
            }
            let read_only = attached(&d, &p, v, mode).await.unwrap();
            assert_eq!(read_only, mode == reader, "{mode:?}");
        }
        // Detached means gone: it is deleted at once.
        d.detach_volume(detach).await.unwrap();
        let delete = DeleteVolumeRequest {
            pool: p,
            uid: v.to_string(),
        };
        d.delete_volume(delete).await.unwrap();
    }

    /// One that stays is an error, of the detach and of an attach in either mode.
    #[tokio::test(start_paused = true)]
    async fn a_loop_device_that_stays_is_neither_given_nor_called_detached() {
        let root = tempfile::TempDir::new().unwrap();
        let (d, p, v) = on_fake_loops(root.path(), "-1").await;
        assert!(!attached(&d, &p, v, AttachMode::Writer).await.unwrap());
        let detach = DetachVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
        };
        let stays = d.detach_volume(detach.clone()).await.unwrap_err();
        assert_eq!(stays.code(), Code::Unavailable);
        for mode in [AttachMode::Reader, AttachMode::Writer] {
            let stays = attached(&d, &p, v, mode).await.unwrap_err();
            assert_eq!(stays.code(), Code::Unavailable, "{mode:?}");
        }
        // Closed at last.
        std::fs::write(root.path().join("stays"), "0").unwrap();
        d.detach_volume(detach).await.unwrap();
        assert!(attached(&d, &p, v, AttachMode::Reader).await.unwrap());
    }
}
