//! LVM driver: a pool is a volume group that the operator made; a volume is a thick logical volume
//! in it, `torngat-<uid>`.
//!
//! - The group is marked with the tag `torngat:<cluster>:<pool>`; volumes carry the same tag. Only
//!   logical volumes with this name and tag are ever changed, and the group is never created,
//!   changed otherwise or removed.
//! - A new volume carries the tag `torngat-zeroing` until its first and last 16 MiB are zeros: a
//!   creation cut short is finished, never answered as done.
//! - Deleting deactivates the volume first (which fails while anything has it open), overwrites its
//!   first 16 MiB (the encryption header), discards its blocks where the disks can, then removes it.
//! - Attached = active. Volumes are activated one by one; nothing is activated at boot.
//! - A group on md arrays (its physical volumes) gets their health and checks (`md.rs`). One with an
//!   array on a decrypted volume of an instance or a zvol is refused, on every call.

use std::collections::BTreeMap;

use serde::Deserialize;
use tonic::Status;
use torngat_api::storage::LUKS_HEADER_BYTES;
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

use super::driver::{
    Driver, Marked, healthy, number, pool_ids, reads_only, run_tool, volume_uid, what, write_zeros,
};
use super::md::{self, Sysfs};
use crate::qemu::SYSTEMCTL;

const LVM: &str = "/usr/sbin/lvm";
const BLKDISCARD: &str = "/usr/sbin/blkdiscard";
const PREFIX: &str = "torngat-";
const ZEROING: &str = "torngat-zeroing";
const MARKS: &str = "torngat:";

#[derive(Debug, Clone, Default)]
pub struct LvmDriver;

#[derive(Debug, Deserialize)]
struct Report<T> {
    report: Vec<BTreeMap<String, Vec<T>>>,
}

#[derive(Debug, Deserialize)]
struct Log {
    #[serde(default)]
    log: Vec<LogEntry>,
}

#[derive(Debug, Deserialize)]
struct LogEntry {
    log_type: String,
    log_message: String,
}

#[derive(Debug, Deserialize)]
struct Vg {
    vg_free: String,
    vg_extent_size: String,
    vg_tags: String,
    vg_missing_pv_count: String,
}

#[derive(Debug, Deserialize)]
struct Lv {
    lv_name: String,
    lv_size: String,
    lv_tags: String,
    lv_active: String,
    lv_dm_path: String,
    /// `writeable`, or `read-only` with what made it so.
    #[serde(default)]
    lv_permissions: String,
}

impl Lv {
    fn has(&self, tag: &str) -> bool {
        self.lv_tags.split(',').any(|t| t == tag)
    }
    fn size(&self) -> Result<u64, Status> {
        number(&self.lv_size)
    }
    fn active(&self) -> bool {
        !self.lv_active.is_empty()
    }
    fn read_only(&self) -> bool {
        self.lv_permissions.starts_with("read-only")
    }
}

fn marked(v: &Vg, mark: &str) -> Marked {
    let mut marks = v.vg_tags.split(',').filter(|t| t.starts_with(MARKS));
    match marks.next() {
        None => Marked::Not,
        Some(t) if t == mark && marks.next().is_none() => Marked::Ours,
        Some(_) => Marked::Other,
    }
}

/// The group's name and this pool's mark.
fn target(pool: &Option<Pool>) -> Result<(String, String), Status> {
    let (source, cluster, uid) = pool_ids(pool)?;
    Ok((source, format!("{MARKS}{cluster}:{uid}")))
}

fn lv_name(uid: &str) -> Result<String, Status> {
    Ok(format!("{PREFIX}{}", volume_uid(uid)?))
}

/// Runs `lvm ARGS`: stdout, or the error from stderr or the report's log.
async fn lvm(args: &[&str]) -> Result<String, Status> {
    // The TPM's descriptor is inherited (docs/SECURITY-NOTES.md); LVM would warn about it.
    let out = run_tool(LVM, args, &[("LVM_SUPPRESS_FD_WARNINGS", "1")]).await?;
    let what = what(LVM, args);
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let mut err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if let Ok(r) = serde_json::from_slice::<Log>(&out.stdout) {
        let logged: Vec<_> = r
            .log
            .into_iter()
            .filter(|l| l.log_type == "error")
            .map(|l| l.log_message)
            .collect();
        if !logged.is_empty() {
            err = logged.join("; ");
        }
    }
    let lower = err.to_lowercase();
    let msg = format!("{what}: {err}");
    Err(
        if lower.contains("insufficient free space") || lower.contains("insufficient suitable") {
            Status::resource_exhausted(msg)
        } else if lower.contains("not found") {
            Status::not_found(msg)
        } else if lower.contains("in use") || lower.contains("is open") {
            Status::failed_precondition(msg)
        } else {
            Status::internal(msg)
        },
    )
}

async fn report<T: serde::de::DeserializeOwned>(
    args: &[&str],
    kind: &str,
) -> Result<Vec<T>, Status> {
    let out = lvm(args).await?;
    let r: Report<T> = serde_json::from_str(&out)
        .map_err(|e| Status::internal(format!("lvm: unexpected report: {e}")))?;
    Ok(r.report
        .into_iter()
        .flat_map(|mut m| m.remove(kind).unwrap_or_default())
        .collect())
}

const JSON: [&str; 3] = ["--reportformat=json", "--units=b", "--nosuffix"];

async fn vg(name: &str) -> Result<Vg, Status> {
    let mut a = vec!["vgs"];
    a.extend(JSON);
    a.extend([
        "-o",
        "vg_free,vg_extent_size,vg_tags,vg_missing_pv_count",
        name,
    ]);
    report::<Vg>(&a, "vg")
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Status::not_found("no such volume group"))
}

#[derive(Debug, Deserialize)]
struct Pv {
    pv_name: String,
    vg_name: String,
}

/// The md arrays that group `vg` is on (its physical volumes or their partitions). A tenant can
/// write an md superblock inside its volume: a group on an array on such a volume (or on a zvol)
/// is refused.
async fn own_arrays(vg: &str) -> Result<Vec<String>, Status> {
    let mut a = vec!["pvs"];
    a.extend(JSON);
    a.extend(["-o", "pv_name,vg_name"]);
    let mut arrays: Vec<String> = report::<Pv>(&a, "pv")
        .await?
        .into_iter()
        .filter(|p| p.vg_name == vg)
        .filter_map(|p| md::array_of(&p.pv_name))
        .collect();
    arrays.sort();
    arrays.dedup();
    let sys = Sysfs::default();
    let foreign: Vec<String> = arrays.iter().flat_map(|a| sys.foreign(a)).collect();
    if !foreign.is_empty() {
        tracing::warn!(vg, devices = ?foreign, "volume group on an md array on volumes of this platform refused");
        return Err(Status::failed_precondition(
            "the volume group is on an md array on volumes of this platform: refused",
        ));
    }
    Ok(arrays)
}

/// Every logical volume of the group.
async fn lvs(vg: &str) -> Result<Vec<Lv>, Status> {
    let mut a = vec!["lvs"];
    a.extend(JSON);
    a.extend([
        "-o",
        "lv_name,lv_size,lv_tags,lv_active,lv_dm_path,lv_permissions",
        vg,
    ]);
    report(&a, "lv").await
}

/// A volume group with a missing device has lost the volumes on it, and LVM changes no other.
fn health(vg: &Vg) -> Result<PoolHealth, Status> {
    let missing = number(&vg.vg_missing_pv_count)?;
    Ok(if missing == 0 {
        healthy()
    } else {
        PoolHealth {
            state: pool_health::State::Faulted.into(),
            message: format!("{missing} physical volume(s) missing"),
            ..Default::default()
        }
    })
}

/// A group marked as the request's pool.
struct Group {
    name: String,
    mark: String,
    vg: Vg,
    /// The md arrays it is on.
    arrays: Vec<String>,
}

impl Group {
    /// The group, if it carries this pool's mark.
    async fn of(pool: &Option<Pool>) -> Result<Self, Status> {
        let (name, mark) = target(pool)?;
        let vg = vg(&name).await?;
        if marked(&vg, &mark) != Marked::Ours {
            return Err(Status::failed_precondition(
                "the volume group is not marked as this pool",
            ));
        }
        let arrays = own_arrays(&name).await?;
        Ok(Self {
            name,
            mark,
            vg,
            arrays,
        })
    }

    /// This pool's volumes.
    async fn volumes(&self) -> Result<Vec<Lv>, Status> {
        Ok(lvs(&self.name)
            .await?
            .into_iter()
            .filter(|l| l.has(&self.mark))
            .collect())
    }

    /// This pool's volume `uid`, if there is one. One with that name but not this pool's mark is
    /// refused.
    async fn volume(&self, uid: &str) -> Result<Option<Lv>, Status> {
        let name = lv_name(uid)?;
        let Some(lv) = lvs(&self.name)
            .await?
            .into_iter()
            .find(|l| l.lv_name == name)
        else {
            return Ok(None);
        };
        if !lv.has(&self.mark) {
            return Err(Status::failed_precondition(
                "a logical volume with this name is not this pool's",
            ));
        }
        Ok(Some(lv))
    }

    fn at(&self, lv: &Lv) -> String {
        format!("{}/{}", self.name, lv.lv_name)
    }

    /// Activates it; its device.
    async fn activate(&self, lv: &Lv) -> Result<String, Status> {
        self.activated(lv, &[]).await
    }

    /// Activates it so that the kernel refuses writes to its device. Nothing of that is stored in the
    /// group: the next activation is as usual again.
    async fn activate_read_only(&self, lv: &Lv) -> Result<String, Status> {
        let list = format!("activation/read_only_volume_list=[\"{}\"]", self.at(lv));
        self.activated(lv, &["--config", &list]).await
    }

    async fn activated(&self, lv: &Lv, how: &[&str]) -> Result<String, Status> {
        if !lv.lv_dm_path.starts_with("/dev/") {
            return Err(Status::internal("lvm: no device path"));
        }
        let at = self.at(lv);
        let mut args = vec!["lvchange", "--activate=y"];
        args.extend(how);
        args.push(&at);
        lvm(&args).await?;
        Ok(lv.lv_dm_path.clone())
    }

    /// Fails with `FAILED_PRECONDITION` while the volume is open.
    async fn deactivate(&self, lv: &Lv) -> Result<(), Status> {
        lvm(&["lvchange", "--activate=n", &self.at(lv)])
            .await
            .map(|_| ())
    }
}

/// Writes zeros over `ranges` (offset, length) of the block device `dev`.
async fn zero(dev: &str, ranges: &[(u64, u64)]) -> Result<(), Status> {
    use std::os::unix::fs::FileTypeExt;
    let io = |e: std::io::Error| Status::internal(format!("{dev}: {e}"));
    if !tokio::fs::metadata(dev)
        .await
        .map_err(io)?
        .file_type()
        .is_block_device()
    {
        return Err(Status::internal(format!("{dev} is not a block device")));
    }
    let mut f = tokio::fs::OpenOptions::new()
        .write(true)
        .open(dev)
        .await
        .map_err(io)?;
    for &(offset, len) in ranges {
        write_zeros(&mut f, offset, len).await.map_err(io)?;
    }
    Ok(())
}

impl Driver for LvmDriver {
    async fn claim_pool(&self, r: ClaimPoolRequest) -> Result<ClaimPoolResponse, Status> {
        let (name, mark) = target(&r.pool)?;
        match marked(&vg(&name).await?, &mark) {
            Marked::Ours => {}
            Marked::Other => {
                return Err(Status::failed_precondition(
                    "the volume group carries another mark",
                ));
            }
            Marked::Not => {
                own_arrays(&name).await?;
                lvm(&["vgchange", "--addtag", &mark, &name]).await?;
            }
        }
        Ok(ClaimPoolResponse {})
    }

    async fn release_pool(&self, r: ReleasePoolRequest) -> Result<ReleasePoolResponse, Status> {
        let (name, mark) = target(&r.pool)?;
        // A group that is not found may only be out of sight (its disk missing for a while), with
        // its mark and volumes: never taken as released.
        match marked(&vg(&name).await?, &mark) {
            Marked::Not => {}
            Marked::Other => {
                return Err(Status::failed_precondition(
                    "the volume group carries another mark",
                ));
            }
            Marked::Ours => {
                if lvs(&name).await?.iter().any(|l| l.has(&mark)) {
                    return Err(Status::failed_precondition("the pool holds volumes"));
                }
                lvm(&["vgchange", "--deltag", &mark, &name]).await?;
            }
        }
        Ok(ReleasePoolResponse {})
    }

    async fn get_pool(&self, r: GetPoolRequest) -> Result<GetPoolResponse, Status> {
        let g = Group::of(&r.pool).await?;
        // Free space and this pool's volumes: what others use (also hidden volumes) is not counted.
        let mut ours = 0u64;
        for l in g.volumes().await? {
            ours = ours.saturating_add(l.size()?);
        }
        let sys = Sysfs::default();
        let arrays: Vec<_> = g.arrays.iter().map(|a| sys.array(a)).collect();
        Ok(GetPoolResponse {
            capacity_bytes: number(&g.vg.vg_free)?.saturating_add(ours),
            capabilities: Some(Capabilities {
                scrubs: arrays.iter().any(md::Array::redundant),
                ..Default::default()
            }),
            allocation_unit_bytes: number(&g.vg.vg_extent_size)?,
            health: Some(md::health(health(&g.vg)?, &arrays)),
        })
    }

    /// Checks its redundant md arrays that are complete and idle. Fails if none is checked or being
    /// checked (degraded, rebuilding): the agent asks again later.
    async fn scrub_pool(&self, r: ScrubPoolRequest) -> Result<ScrubPoolResponse, Status> {
        let g = Group::of(&r.pool).await?;
        let sys = Sysfs::default();
        let arrays: Vec<_> = g.arrays.iter().map(|a| sys.array(a)).collect();
        let mut checking = arrays.iter().any(md::Array::checking);
        let mut errors = Vec::new();
        for a in arrays.iter().filter(|a| a.checkable()) {
            // torngatd cannot write sysfs: a unit of its own does.
            let unit = format!("torngat-md-check@{}.service", a.name);
            let args = ["start", unit.as_str()];
            match run_tool(SYSTEMCTL, &args, &[]).await {
                Ok(out) if out.status.success() => checking = true,
                Ok(out) => errors.push(format!(
                    "{}: {}",
                    what(SYSTEMCTL, &args),
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => errors.push(e.message().to_owned()),
            }
        }
        if !errors.is_empty() {
            return Err(Status::internal(errors.join("; ")));
        }
        if !checking {
            return Err(Status::failed_precondition(
                "no md array of the volume group can be checked now (degraded, rebuilding or not redundant)",
            ));
        }
        Ok(ScrubPoolResponse {})
    }

    async fn list_volumes(&self, r: ListVolumesRequest) -> Result<ListVolumesResponse, Status> {
        let g = Group::of(&r.pool).await?;
        let mut volumes = Vec::new();
        for l in g.volumes().await? {
            let Some(uid) = l
                .lv_name
                .strip_prefix(PREFIX)
                .and_then(|u| Uuid::parse_str(u).ok())
            else {
                continue;
            };
            volumes.push(VolumeInfo {
                uid: uid.to_string(),
                size_bytes: l.size()?,
                attached: l.active(),
            });
        }
        Ok(ListVolumesResponse { volumes })
    }

    async fn create_volume(&self, r: CreateVolumeRequest) -> Result<CreateVolumeResponse, Status> {
        let g = Group::of(&r.pool).await?;
        let lv = match g.volume(&r.uid).await? {
            Some(lv) => lv,
            None => {
                let size = format!("{}b", r.size_bytes.max(2 * LUKS_HEADER_BYTES));
                lvm(&[
                    "lvcreate",
                    "--yes",
                    "--wipesignatures=n",
                    "--zero=n",
                    "--activate=n",
                    "--addtag",
                    &g.mark,
                    "--addtag",
                    ZEROING,
                    "--size",
                    &size,
                    "--name",
                    &lv_name(&r.uid)?,
                    &g.name,
                ])
                .await?;
                g.volume(&r.uid)
                    .await?
                    .ok_or_else(|| Status::internal("lvm: the new volume is not there"))?
            }
        };
        let size = lv.size()?;
        if lv.has(ZEROING) {
            let dev = g.activate(&lv).await?;
            let head = size.min(LUKS_HEADER_BYTES);
            let tail = size.saturating_sub(LUKS_HEADER_BYTES).max(head);
            zero(&dev, &[(0, head), (tail, size - tail)]).await?;
            lvm(&["lvchange", "--deltag", ZEROING, &g.at(&lv)]).await?;
            g.deactivate(&lv).await?;
        }
        Ok(CreateVolumeResponse { size_bytes: size })
    }

    async fn grow_volume(&self, r: GrowVolumeRequest) -> Result<GrowVolumeResponse, Status> {
        let g = Group::of(&r.pool).await?;
        let lv = g
            .volume(&r.uid)
            .await?
            .ok_or_else(|| Status::not_found("no such volume"))?;
        let have = lv.size()?;
        if r.size_bytes <= have {
            return Ok(GrowVolumeResponse { size_bytes: have });
        }
        let size = format!("{}b", r.size_bytes);
        lvm(&["lvextend", "--size", &size, &g.at(&lv)]).await?;
        let lv = g
            .volume(&r.uid)
            .await?
            .ok_or_else(|| Status::not_found("no such volume"))?;
        Ok(GrowVolumeResponse {
            size_bytes: lv.size()?,
        })
    }

    async fn delete_volume(&self, r: DeleteVolumeRequest) -> Result<DeleteVolumeResponse, Status> {
        let g = Group::of(&r.pool).await?;
        let Some(lv) = g.volume(&r.uid).await? else {
            return Ok(DeleteVolumeResponse {});
        };
        // Fails while anything has it open (LVM waits out udev's short looks), so that a volume in
        // use is never wiped.
        g.deactivate(&lv).await?;
        let dev = g.activate(&lv).await?;
        // The header first: what is left cannot be opened.
        zero(&dev, &[(0, lv.size()?.min(LUKS_HEADER_BYTES))]).await?;
        // Not every disk can discard.
        if !run_tool(BLKDISCARD, &[&dev], &[])
            .await
            .is_ok_and(|o| o.status.success())
        {
            tracing::info!(device = %dev, "blocks not discarded");
        }
        // lvremove deactivates it first, and fails if it was opened meanwhile.
        lvm(&["lvremove", "--yes", &g.at(&lv)]).await?;
        Ok(DeleteVolumeResponse {})
    }

    async fn attach_volume(&self, r: AttachVolumeRequest) -> Result<AttachVolumeResponse, Status> {
        let g = Group::of(&r.pool).await?;
        let lv = g
            .volume(&r.uid)
            .await?
            .ok_or_else(|| Status::not_found("no such volume"))?;
        if lv.has(ZEROING) {
            return Err(Status::failed_precondition("the volume is not made yet"));
        }
        let read_only = reads_only(&r)?;
        // An activation does not change the mode of an active one.
        if lv.active() && lv.read_only() != read_only {
            g.deactivate(&lv).await?;
        }
        let path = if read_only {
            g.activate_read_only(&lv).await?
        } else {
            g.activate(&lv).await?
        };
        Ok(AttachVolumeResponse {
            device: Some(Device::Block(BlockDevice { path })),
        })
    }

    async fn detach_volume(&self, r: DetachVolumeRequest) -> Result<DetachVolumeResponse, Status> {
        let g = Group::of(&r.pool).await?;
        if let Some(lv) = g.volume(&r.uid).await?
            && lv.active()
        {
            g.deactivate(&lv).await?;
        }
        Ok(DetachVolumeResponse {})
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn reports_marks_and_names() {
        let out = r#"{"report":[{"lv":[{"lv_name":"torngat-x","lv_size":"20971520","lv_tags":"torngat:a:b,torngat-zeroing","lv_active":"active","lv_dm_path":"/dev/mapper/vg-torngat--x"}]}],"log":[]}"#;
        let r: Report<Lv> = serde_json::from_str(out).unwrap();
        let lv = &r.report[0]["lv"][0];
        assert!(lv.has("torngat:a:b") && lv.has(ZEROING) && !lv.has("torngat"));
        assert_eq!(lv.size().unwrap(), 20 << 20);

        let vg = |tags: &str| Vg {
            vg_free: "0".into(),
            vg_extent_size: "4194304".into(),
            vg_tags: tags.into(),
            vg_missing_pv_count: "0".into(),
        };
        assert_eq!(marked(&vg(""), "torngat:a:b"), Marked::Not);
        assert_eq!(marked(&vg("os,torngat:a:b"), "torngat:a:b"), Marked::Ours);
        assert_eq!(marked(&vg("torngat:a:c"), "torngat:a:b"), Marked::Other);
        assert_eq!(
            marked(&vg("torngat:a:b,torngat:a:c"), "torngat:a:b"),
            Marked::Other
        );

        let c = Uuid::now_v7();
        let p = Uuid::now_v7();
        let pool = |source: &str| {
            Some(Pool {
                uid: p.to_string(),
                cluster_uid: c.to_string(),
                source: source.into(),
            })
        };
        assert_eq!(
            target(&pool("data")).unwrap(),
            ("data".into(), format!("torngat:{c}:{p}"))
        );
        for bad in ["", "-x", "a/b", "../x", "A", "@tag"] {
            assert!(target(&pool(bad)).is_err(), "{bad}");
        }
        assert!(lv_name("../x").is_err());
    }
}
