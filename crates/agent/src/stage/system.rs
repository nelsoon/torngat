//! The real [`Disk`] and [`TargetSource`]: the node's system disk, its boot partition mounted on
//! `/efi` (by `torngat-esp-generator`, on first use), the record in `/var/lib/torngat`, and the
//! controller over the node's own identity.
//!
//! Tools used, all in the host image: `sfdisk` (package `fdisk`) to read the GPT and to change a
//! partition's label or UUID (a change to that one entry, written to both copies of the table),
//! and `veritysetup` (`cryptsetup-bin`) to verify the written `/usr`. A partition is opened with
//! `O_EXCL`, so the kernel refuses one that is mounted or held by another device (the booted
//! `/usr`'s partitions are held by dm-verity), and a partition the running `/usr` is built on is
//! refused here too.
//!
//! None of it runs in the unit tests, which use files for a disk (`testdisk`): what only a real
//! machine shows is listed in the pull request.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{Advice, OFlags};
use serde::Deserialize;
use torngat_hostupdate::cert::MAX_CERTIFICATE_SIZE;
use torngat_hostupdate::uki::MAX_PCRPKEY_SIZE;
use torngat_hostupdate::{RootHash, osrel};
use uuid::Uuid;

use super::record::{BOOT_IMAGES, RECORD_PATH};
use super::{Booted, Disk, DiskError, PartInfo, Source, TEMP_PREFIX, TargetError, TargetSource};
use crate::AgentConfig;
use crate::host::Target;

const SFDISK: &str = "/usr/sbin/sfdisk";
const VERITYSETUP: &str = "/usr/sbin/veritysetup";
const OS_RELEASE: &str = "/usr/lib/os-release";
const CMDLINE: &str = "/proc/cmdline";
const PCR_KEY: &str = "/run/systemd/tpm2-pcr-public-key.pem";
const CERTIFICATE: &str = "/usr/lib/verity.d/torngat.crt";
/// Bytes copied at a time.
const CHUNK: usize = 1 << 20;

fn read_capped(path: &str, cap: usize) -> Result<Vec<u8>, DiskError> {
    let mut out = Vec::new();
    File::open(path)
        .and_then(|f| f.take(cap as u64 + 1).read_to_end(&mut out))
        .map_err(|e| DiskError::io(path, &e))?;
    if out.len() > cap {
        return Err(DiskError(format!("{path} is larger than {cap} bytes")));
    }
    Ok(out)
}

/// The output of `program`, which must exit 0. Nothing it prints is shown but its first line of
/// complaint: none of these tools handles anything secret.
fn run(program: &str, args: &[&str]) -> Result<Vec<u8>, DiskError> {
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| DiskError::io(program, &e))?;
    if out.status.success() {
        return Ok(out.stdout);
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let said = crate::sanitize_to(said.lines().next().unwrap_or_default(), 200);
    Err(DiskError(format!(
        "{program} failed ({}): {said}",
        out.status
    )))
}

/// Syncs the directory, so that a rename or removal in it is on disk.
fn sync_dir(dir: &Path) -> Result<(), DiskError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| DiskError::io(dir.display(), &e))
}

/// `dir/name` with `bytes`: written to `dir/tmp`, synced, renamed, the directory synced.
fn replace_file(dir: &Path, tmp: &str, name: &str, bytes: &[u8]) -> Result<(), DiskError> {
    let write = || -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(dir.join(tmp))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(dir.join(tmp), dir.join(name))
    };
    write().map_err(|e| DiskError::io(name, &e))?;
    sync_dir(dir)
}

fn remove(dir: &Path, name: &str) -> Result<(), DiskError> {
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DiskError::io(name, &e)),
    }
    sync_dir(dir)
}

/// A name that is one file of the directory.
fn plain_name(name: &str) -> Result<(), DiskError> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(DiskError("not a file name".into()));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Dump {
    partitiontable: Table,
}

#[derive(Deserialize)]
struct Table {
    label: String,
    #[serde(default)]
    sectorsize: Option<u64>,
    partitions: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    node: String,
    size: u64,
    #[serde(rename = "type")]
    kind: String,
    uuid: String,
    #[serde(default)]
    name: String,
}

/// The node's system disk and boot partition.
#[derive(Debug)]
pub struct SystemDisk {
    /// `/dev/sda`: the disk the running `/usr` is on.
    device: PathBuf,
    /// The device of each partition of the table, as of the last read.
    nodes: Vec<PathBuf>,
}

impl SystemDisk {
    /// The disk the running `/usr` is on (`/dev/mapper/usr`'s partitions' disk).
    pub fn open() -> Result<Self, DiskError> {
        let name = crate::host::boot_disk(Path::new("/"))
            .ok_or_else(|| DiskError("cannot find the disk the running /usr is on".into()))?;
        Ok(Self {
            device: Path::new("/dev").join(name),
            nodes: Vec::new(),
        })
    }

    fn dir() -> PathBuf {
        Path::new("/").join(BOOT_IMAGES)
    }

    fn record_path() -> PathBuf {
        Path::new("/").join(RECORD_PATH)
    }

    /// The device node of partition `part` of the table, as of the last [`Disk::partitions`]; never
    /// one the running `/usr` is built on.
    fn node(&self, part: usize) -> Result<&Path, DiskError> {
        let node = self
            .nodes
            .get(part)
            .filter(|_| (1..=6).contains(&part))
            .ok_or_else(|| DiskError(format!("no partition {part} in a slot")))?;
        let held = usr_partitions()?;
        let name = node.file_name().and_then(|n| n.to_str());
        if name.is_none_or(|n| held.iter().any(|h| h == n)) {
            return Err(DiskError(
                "refusing to write a partition the running /usr is built on".into(),
            ));
        }
        Ok(node)
    }

    /// Partition `part`'s number for `sfdisk`: its place in the table, from 1.
    fn number(part: usize) -> String {
        (part + 1).to_string()
    }

    fn sfdisk(&self, option: &str, part: usize, value: &str) -> Result<(), DiskError> {
        self.node(part)?;
        let device = self.device.to_string_lossy();
        run(SFDISK, &[option, &device, &Self::number(part), value]).map(drop)
    }
}

/// The names of the partitions (`sda2`) the dm-verity device `usr` is built on.
fn usr_partitions() -> Result<Vec<String>, DiskError> {
    let err = |e: std::io::Error| DiskError::io("/sys/block", &e);
    for entry in std::fs::read_dir("/sys/block").map_err(err)?.flatten() {
        let dir = entry.path();
        if std::fs::read_to_string(dir.join("dm/name")).is_ok_and(|n| n == "usr\n") {
            return std::fs::read_dir(dir.join("slaves"))
                .map_err(err)?
                .flatten()
                .map(|e| {
                    e.file_name()
                        .into_string()
                        .map_err(|_| DiskError("a partition with an odd name".into()))
                })
                .collect();
        }
    }
    Err(DiskError(
        "the running /usr is not on a dm-verity device".into(),
    ))
}

impl Disk for SystemDisk {
    fn booted(&mut self) -> Result<Booted, DiskError> {
        let os_release = read_capped(OS_RELEASE, 16 * 1024)?;
        let running_version = osrel::one_value(&os_release, "IMAGE_VERSION")
            .ok_or_else(|| DiskError(format!("{OS_RELEASE} has no IMAGE_VERSION")))?
            .to_owned();
        let cmdline = read_capped(CMDLINE, 16 * 1024)?;
        let usrhash = RootHash::from_cmdline(&cmdline)
            .map_err(|e| DiskError(format!("the kernel command line: {e}")))?;
        Ok(Booted {
            running_version,
            usrhash,
            pcr_public_key: read_capped(PCR_KEY, MAX_PCRPKEY_SIZE)?,
            certificate: read_capped(CERTIFICATE, MAX_CERTIFICATE_SIZE)?,
            boot_time: crate::host::boot_time(Path::new("/"))
                .ok_or_else(|| DiskError("cannot read when this boot started".into()))?,
        })
    }

    fn partitions(&mut self) -> Result<Vec<PartInfo>, DiskError> {
        let json = run(SFDISK, &["-J", &self.device.to_string_lossy()])?;
        let dump: Dump = serde_json::from_slice(&json)
            .map_err(|_| DiskError("cannot read the partition table".into()))?;
        let table = dump.partitiontable;
        if table.label != "gpt" {
            return Err(DiskError("the system disk has no GPT".into()));
        }
        let sector = table.sectorsize.unwrap_or(512);
        let mut parts = Vec::new();
        let mut nodes = Vec::new();
        for (i, e) in table.partitions.iter().enumerate() {
            // The table's order is the partitions' numbers (layout 1 has no gaps).
            let number = i + 1;
            let node = PathBuf::from(&e.node);
            if !node.starts_with("/dev") || !e.node.ends_with(&number.to_string()) {
                return Err(DiskError(format!(
                    "partition {number} is not where it is expected"
                )));
            }
            let bad = |_| DiskError(format!("partition {number} has a UUID that is not one"));
            parts.push(PartInfo {
                type_uuid: Uuid::try_parse(&e.kind).map_err(bad)?,
                uuid: Uuid::try_parse(&e.uuid).map_err(bad)?,
                label: e.name.clone(),
                size: e
                    .size
                    .checked_mul(sector)
                    .ok_or_else(|| DiskError("a size".into()))?,
            });
            nodes.push(node);
        }
        self.nodes = nodes;
        Ok(parts)
    }

    fn read_record(&mut self) -> Result<Option<Vec<u8>>, DiskError> {
        match std::fs::read(Self::record_path()) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DiskError::io("the record of the last host update", &e)),
        }
    }

    fn write_record(&mut self, bytes: &[u8]) -> Result<(), DiskError> {
        let path = Self::record_path();
        let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
        else {
            return Err(DiskError("the record's path".into()));
        };
        replace_file(dir, &format!("{TEMP_PREFIX}{name}"), name, bytes)
    }

    fn clear_record(&mut self) -> Result<(), DiskError> {
        let path = Self::record_path();
        match (path.parent(), path.file_name().and_then(|n| n.to_str())) {
            (Some(dir), Some(name)) => remove(dir, name),
            _ => Err(DiskError("the record's path".into())),
        }
    }

    fn boot_images(&mut self) -> Result<Vec<String>, DiskError> {
        let dir = Self::dir();
        std::fs::read_dir(&dir)
            .map_err(|e| DiskError::io(dir.display(), &e))?
            .map(|e| {
                e.map_err(|e| DiskError::io(dir.display(), &e))?
                    .file_name()
                    .into_string()
                    .map_err(|_| DiskError("a boot image with an odd name".into()))
            })
            .collect()
    }

    fn install_boot_image(&mut self, name: &str, bytes: &[u8]) -> Result<(), DiskError> {
        plain_name(name)?;
        replace_file(&Self::dir(), &format!("{TEMP_PREFIX}{name}"), name, bytes)
    }

    fn remove_boot_image(&mut self, name: &str) -> Result<(), DiskError> {
        plain_name(name)?;
        remove(&Self::dir(), name)
    }

    fn set_label(&mut self, part: usize, label: &str) -> Result<(), DiskError> {
        self.sfdisk("--part-label", part, label)
    }

    fn set_uuid(&mut self, part: usize, uuid: Uuid) -> Result<(), DiskError> {
        self.sfdisk("--part-uuid", part, &uuid.to_string())
    }

    fn write_partition(&mut self, part: usize, src: &mut dyn Source) -> Result<(), DiskError> {
        let node = self.node(part)?;
        let err = |e: std::io::Error| DiskError::io(node.display(), &e);
        // O_EXCL on a block device: refused when it is mounted or held by another device.
        let mut dev = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(i32::try_from(OFlags::EXCL.bits()).unwrap_or(0))
            .open(node)
            .map_err(err)?;
        let size = dev.seek(SeekFrom::End(0)).map_err(err)?;
        let want = src.seek(SeekFrom::End(0)).map_err(err)?;
        if size != want {
            return Err(DiskError(format!(
                "{} holds {size} bytes, the file {want}",
                node.display()
            )));
        }
        dev.rewind().map_err(err)?;
        src.rewind().map_err(err)?;
        let mut buf = vec![0; CHUNK];
        loop {
            let n = src.read(&mut buf).map_err(err)?;
            if n == 0 {
                break;
            }
            dev.write_all(&buf[..n]).map_err(err)?;
        }
        dev.sync_all().map_err(err)
    }

    fn partition_matches(&mut self, part: usize, src: &mut dyn Source) -> Result<bool, DiskError> {
        let node = self.node(part)?;
        let err = |e: std::io::Error| DiskError::io(node.display(), &e);
        let mut dev = fresh_read(node)?;
        src.rewind().map_err(err)?;
        let (mut a, mut b) = (vec![0; CHUNK], vec![0; CHUNK]);
        loop {
            let n = src.read(&mut a).map_err(err)?;
            if n == 0 {
                // The partition ends where the file does.
                return Ok(dev.read(&mut b[..1]).map_err(err)? == 0);
            }
            if dev.read_exact(&mut b[..n]).is_err() || a[..n] != b[..n] {
                return Ok(false);
            }
        }
    }

    fn verify_usr(&mut self, data: usize, hash: usize, root: &RootHash) -> Result<(), DiskError> {
        let (data, hash) = (self.node(data)?, self.node(hash)?);
        // Read from the disk, not from what was just written.
        fresh_read(data)?;
        fresh_read(hash)?;
        run(
            VERITYSETUP,
            &[
                "verify",
                &data.to_string_lossy(),
                &hash.to_string_lossy(),
                &root.to_string(),
            ],
        )
        .map(drop)
    }
}

/// `node` opened for reading with what the kernel cached of it dropped (it was written and synced
/// by this process, so nothing is lost).
fn fresh_read(node: &Path) -> Result<File, DiskError> {
    let err = |e: &dyn std::fmt::Display| DiskError(format!("{}: {e}", node.display()));
    let dev = File::open(node).map_err(|e| err(&e))?;
    rustix::fs::fadvise(&dev, 0, None, Advice::DontNeed).map_err(|e| err(&e))?;
    Ok(dev)
}

/// The controller as the node's own identity reaches it. Each answer is asked over a new
/// connection: the one at the end of a long write may be gone.
#[derive(Debug)]
pub struct ControllerTargets(pub AgentConfig);

impl TargetSource for ControllerTargets {
    async fn fetch(&mut self) -> Result<Target, TargetError> {
        let failed = |e: crate::AgentError| match e {
            crate::AgentError::Rpc(s) if s.code() == tonic::Code::Unimplemented => {
                TargetError::Unimplemented
            }
            e => TargetError::Failed(crate::sanitize_to(&e.to_string(), 300)),
        };
        let mut client = crate::connect(&self.0).await.map_err(failed)?;
        crate::host::target(&mut client).await.map_err(failed)
    }
}
