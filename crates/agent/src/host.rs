//! What host image and platform this node runs, and how its last host update went
//! (`NodeStatus::host`), read from where the host image records it. Read only: files any user can
//! read and three of the image's own programs that only read; [`read_status`] writes nothing. The
//! node daemon's [`collect`] deletes the stage record of a version once it is confirmed; no
//! command that only shows the status ([`describe`]) does.
//!
//! On a machine that is not the host image (its os-release has no `VARIANT_ID=torngat-host`)
//! nothing is reported. Each part that cannot be read is left out, never guessed.
//!
//! | What | Where |
//! |---|---|
//! | OS version | `IMAGE_VERSION` of `/usr/lib/os-release` |
//! | Platform version | `SYSEXT_VERSION_ID` of `/usr/lib/extension-release.d/extension-release.torngat-platform` (only while the extension is merged) |
//! | Slots | the partitions under the dm-verity device `usr` (`/sys/block/dm-*/dm/name`, `slaves/`), the other partitions of their disk (`/sys/block/<disk>/<part>/{partition,dev,size}`), each one's GPT type, UUID and label from udev (`/run/udev/data/b<major>:<minor>`), and `usrhash=` of `/proc/cmdline`; read with `torngat_hostupdate::layout::slots` |
//! | Trial boot | `/usr/lib/torngat/trial-boot` (the image's own rule, from the volatile EFI variable `LoaderBootCountPath`): exit 0 yes, 1 no |
//! | Booted entry counted | `/usr/lib/torngat/loader-var LoaderBootCountPath`: exit 0 yes, 1 no |
//! | Marked good | `systemctl is-active systemd-bless-boot.service`: exit 0 yes, 3 no |
//!
//! The two image programs run with `TORNGAT_EFI_STRICT=1`, which only this caller sets: they then
//! exit 2, not 1, when the EFI variables cannot be read (systemd-boot's `LoaderInfo` missing, or
//! the variable's file unreadable); for their other callers nothing changes. Any result but a
//! documented yes or no (2, another code, a timeout, a program that does not start) means this
//! boot's state is unknown: the last update stays what it was for [`UNREADABLE_LOOKS`] looks in a
//! row, then is `unknown` (`boot_unreadable`), as it is at once when nothing was read yet. It is
//! never taken as a "no", which could report `confirmed` too early.
//!
//! The disk is the one under `/dev/mapper/usr`, the device the running `/usr` is mounted from,
//! never one found by a partition UUID: a guest's disk can carry any UUIDs and labels.
//!
//! The status is checked with `torngat_hostupdate::status::check`, the controller's own check,
//! before it is sent. A part that contradicts the rest is left out and the last update says why
//! (`unknown`, [`UPDATE_INCONSISTENT`] or [`SLOTS_INCONSISTENT`]): the
//! controller refuses a `Register` whole, and what could be read is still worth showing.
//!
//! The record of the stage command (`/var/lib/torngat/host-update.json`, see [`crate::stage`]) is
//! read too, with the kernel's boot id (`/proc/sys/kernel/random/boot_id`; the boot partition is
//! not readable here): a record that says the boot image is installed, for a version that waits in
//! the other slot and that was written in this same boot (the record holds the boot id it was
//! written in; a different one means the machine has started since), is `staged`; one that does
//! not say so, or whose slot does not hold the version complete, is `failed` with
//! [`WRITE_INTERRUPTED`]; a version that a boot started since and that is not kept is `failed`
//! with [`NOT_MARKED_GOOD`], as without a record. The only write, by [`collect`] alone: once the
//! version of the record is confirmed, the record is deleted.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use torngat_api::node::{HostSlots, HostStatus, HostUpdate, SlotContents, SlotName};
use torngat_hostupdate::layout::{self, SlotImage, Slots};
use torngat_hostupdate::{Partition, RootHash, Slot, Version, osrel, status};
use uuid::Uuid;

use crate::stage::record::{RECORD_PATH, Record, valid_boot_id};
use crate::stage::state::{Pending, pending};

/// Largest file read here (os-release, a udev record, the command line are well under it).
const MAX_FILE: u64 = 16 * 1024;
/// How long one of the image's programs may take.
const PROGRAM_TIMEOUT: Duration = Duration::from_secs(10);
/// The reason of a failed update: the new version's trial boot did not mark it good (whatever
/// the cause: a failed boot check, a TPM refusal, a timeout, a power cut), so the node booted the
/// previous one.
pub const NOT_MARKED_GOOD: &str = "not_marked_good";
/// The reason of a failed update that was never tried: writing it to the slot did not finish (the
/// record of the stage command is there, and the slot does not hold the version with a boot entry).
pub const WRITE_INTERRUPTED: &str = "write_interrupted";
/// Unknown: the image's programs could not say what this boot is, and nothing was read before
/// (or not for [`UNREADABLE_LOOKS`] looks in a row).
pub const BOOT_UNREADABLE: &str = "boot_unreadable";
/// Looks in a row without a known boot state after which the last update read is no longer
/// shown: five minutes at one look a minute. A blip keeps it; a lasting failure does not leave a
/// stale `trial` on show.
pub const UNREADABLE_LOOKS: u32 = 5;
/// Unknown: the last update contradicted the versions; it is left out.
pub const UPDATE_INCONSISTENT: &str = "update_inconsistent";
/// Unknown: the slots contradicted the running version; they are left out.
pub const SLOTS_INCONSISTENT: &str = "slots_inconsistent";

/// What this boot is, as the image's programs say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boot {
    /// A trial boot: the first boot of a new version, not yet kept or abandoned.
    pub trial: bool,
    /// The booted entry has a boot counter: it was never marked good.
    pub counted: bool,
    /// `systemd-bless-boot` marked the booted entry good in this boot.
    pub blessed: bool,
}

/// What the host image's files say (the programs aside).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub running: Option<Version>,
    pub platform: Option<Version>,
    pub slots: Option<Slots>,
    /// What the stage record says, if there is one that applies.
    pub pending: Option<Pending>,
}

/// What the agent remembers between looks, across sessions: the last update read with a known
/// boot state, how many looks in a row had none, and the reason last warned about.
#[derive(Debug, Default)]
pub struct Memory {
    update: Option<HostUpdate>,
    unreadable: u32,
    warned: Option<String>,
}

/// The status of the host image under `root` (`/` but in tests), or `None` on a machine that is
/// not the host image. Writes nothing.
pub async fn read_status(root: &Path, memory: &Mutex<Memory>) -> Option<HostStatus> {
    // sysfs, udev and /proc reads block: off the async workers.
    let r = root.to_path_buf();
    let facts = tokio::task::spawn_blocking(move || facts(&r))
        .await
        .ok()??;
    let boot = boot(root).await;
    let status = memory
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .status(&facts, boot);
    Some(status)
}

/// [`read_status`], and, when the version of the stage record is confirmed, the record is deleted:
/// only the node daemon forgets it.
pub async fn collect(root: &Path, memory: &Mutex<Memory>) -> Option<HostStatus> {
    let status = read_status(root, memory).await?;
    if let HostUpdate::Confirmed { version } = &status.last_update {
        forget_record(root, version);
    }
    Some(status)
}

/// What `torngatd host-update status` prints: the versions this node runs and holds, and how the
/// last update went, as node status says it. Read only: it never deletes the record.
pub async fn describe(root: &Path) -> String {
    use std::fmt::Write as _;
    let Some(status) = read_status(root, &Mutex::new(Memory::default())).await else {
        return "This machine is not a Torngat host image.\n".into();
    };
    let or_unknown = |v: &Option<String>| v.clone().unwrap_or_else(|| "unknown".into());
    let mut out = String::new();
    let _ = writeln!(out, "Running:     {}", or_unknown(&status.os_version));
    let _ = writeln!(out, "Platform:    {}", or_unknown(&status.platform_version));
    if let Some(s) = &status.slots {
        for (name, which, contents) in [("A", SlotName::A, &s.a), ("B", SlotName::B, &s.b)] {
            let held = match contents {
                SlotContents::Empty => "empty".to_string(),
                SlotContents::Image { version } => version.clone(),
                SlotContents::Unknown => "not complete".to_string(),
            };
            let booted = if s.booted == which { " (booted)" } else { "" };
            let _ = writeln!(out, "Slot {name}:      {held}{booted}");
        }
    }
    let last = match &status.last_update {
        HostUpdate::None => "none".to_string(),
        HostUpdate::Trial { version } => format!("trial {version}"),
        HostUpdate::Staged { version } => format!("staged {version}: the next boot tries it"),
        HostUpdate::Confirmed { version } => format!("confirmed {version}"),
        HostUpdate::Failed { version, reason } => format!("FAILED {version} ({reason})"),
        HostUpdate::Unknown { reason } => format!("unknown ({reason})"),
    };
    let _ = writeln!(out, "Last update: {last}");
    out
}

fn file(root: &Path, path: impl AsRef<Path>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    std::fs::File::open(root.join(path))
        .ok()?
        .take(MAX_FILE + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() as u64 <= MAX_FILE).then_some(out)
}

fn text(root: &Path, path: impl AsRef<Path>) -> Option<String> {
    String::from_utf8(file(root, path)?).ok()
}

/// A version from the key `key` of the file at `path`.
fn version_in(root: &Path, path: &str, key: &str) -> Option<Version> {
    Version::parse(osrel::one_value(&file(root, path)?, key)?)
}

/// What the host image under `root` records in its files, or `None` when it is not the host
/// image (its os-release does not say `VARIANT_ID=torngat-host`, which its build writes).
pub fn facts(root: &Path) -> Option<Facts> {
    let os_release = file(root, "usr/lib/os-release")?;
    if osrel::one_value(&os_release, "VARIANT_ID") != Some("torngat-host") {
        return None;
    }
    let running = osrel::one_value(&os_release, "IMAGE_VERSION").and_then(Version::parse);
    let slots = slots(root);
    Some(Facts {
        running,
        platform: version_in(
            root,
            "usr/lib/extension-release.d/extension-release.torngat-platform",
            "SYSEXT_VERSION_ID",
        ),
        slots,
        pending: running
            .zip(slots)
            .and_then(|(r, s)| pending_update(root, r, s)),
    })
}

/// The record of the stage command (what it says is not trusted beyond showing: a record that
/// cannot be read, or of a format this version does not know, is no record).
fn record(root: &Path) -> Option<Record> {
    Record::parse(&file(root, RECORD_PATH)?).ok()
}

/// The kernel's id of the boot of `root` (`/proc/sys/kernel/random/boot_id`): new at every boot.
pub(crate) fn boot_id(root: &Path) -> Option<String> {
    let id = text(root, "proc/sys/kernel/random/boot_id")?;
    let id = id.trim_end();
    valid_boot_id(id).then(|| id.to_owned())
}

/// What the record says about the other slot, given what runs and what the slots hold.
fn pending_update(root: &Path, running: Version, slots: Slots) -> Option<Pending> {
    pending(&record(root)?, running, &slots, boot_id(root).as_deref())
}

/// Deletes the stage record when it is of `version`, which is confirmed: the update is done.
fn forget_record(root: &Path, version: &str) {
    if record(root).is_some_and(|r| r.version.to_string() == version)
        && let Err(e) = std::fs::remove_file(root.join(RECORD_PATH))
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "host status: cannot delete the record of a confirmed update");
    }
}

fn unknown(reason: &str) -> HostUpdate {
    HostUpdate::Unknown {
        reason: reason.into(),
    }
}

impl Memory {
    /// The status to report from `facts` and this boot's state (`None`: the programs could not
    /// tell). Only a known boot state changes the last update; without one it stays what it was
    /// for [`UNREADABLE_LOOKS`] looks in a row, then (or at once, when none was read yet) it is
    /// `unknown` ([`BOOT_UNREADABLE`]) until the state is read again. A reason is warned about
    /// once, when it appears.
    pub fn status(&mut self, facts: &Facts, boot: Option<Boot>) -> HostStatus {
        let update = match boot {
            Some(_) => {
                self.unreadable = 0;
                let u = last_update(facts.running, facts.slots, boot, facts.pending);
                self.update = Some(u.clone());
                u
            }
            None => {
                self.unreadable = self.unreadable.saturating_add(1);
                match &self.update {
                    Some(u) if self.unreadable < UNREADABLE_LOOKS => u.clone(),
                    _ => unknown(BOOT_UNREADABLE),
                }
            }
        };
        let status = checked(facts, update);
        let reason = match &status.last_update {
            HostUpdate::Unknown { reason } => Some(reason),
            _ => None,
        };
        if reason != self.warned.as_ref() {
            if let Some(r) = reason {
                tracing::warn!(reason = %r, "host status: the last host update is unknown");
            }
            self.warned = reason.cloned();
        }
        status
    }
}

/// The status of `facts` and `update`, as the controller accepts it: whole if it passes its
/// check, otherwise without the parts that contradict the rest, with an `unknown` last update
/// that says which were left out.
fn checked(facts: &Facts, update: HostUpdate) -> HostStatus {
    let mut s = HostStatus {
        os_version: facts.running.map(|v| v.to_string()),
        platform_version: facts.platform.map(|v| v.to_string()),
        slots: facts.slots.map(api_slots),
        last_update: update,
    };
    if status::check(&s).is_ok() {
        return s;
    }
    s.last_update = unknown(UPDATE_INCONSISTENT);
    if status::check(&s).is_ok() {
        return s;
    }
    // What is left, the versions, always passes: each is a release version read as one.
    s.slots = None;
    s.last_update = unknown(SLOTS_INCONSISTENT);
    s
}

fn api_slots(s: Slots) -> HostSlots {
    let contents = |i: SlotImage| match i {
        SlotImage::Empty => SlotContents::Empty,
        SlotImage::Image(v) => SlotContents::Image {
            version: v.to_string(),
        },
        SlotImage::Unknown => SlotContents::Unknown,
    };
    HostSlots {
        booted: match s.booted {
            Slot::A => SlotName::A,
            Slot::B => SlotName::B,
        },
        a: contents(s.a),
        b: contents(s.b),
    }
}

/// How the last update went, from what this boot is, what the slots hold and what the stage
/// record says (`pending`):
/// - a trial boot: `trial` of the running version, `confirmed` once it was marked good;
/// - the record names a version that waits in the other slot with its boot image never tried:
///   `staged`; one the write of which did not finish (the slot does not hold it complete, or has
///   no boot image for it): `failed`, [`WRITE_INTERRUPTED`];
/// - otherwise, the other slot holds a newer version than the running one: that version was
///   tried and not kept (`failed`, [`NOT_MARKED_GOOD`]). Not exact: an operator who starts the
///   older image by hand from the boot menu after a kept update gets `failed` too;
/// - otherwise, the other slot holds an older version and the booted entry has no boot counter
///   (it was marked good): `confirmed`;
/// - anything else (an empty or unknown other slot, a running version or slots that could not be
///   read, an entry booted again by hand after its try was used): `none`.
pub fn last_update(
    running: Option<Version>,
    slots: Option<Slots>,
    boot: Option<Boot>,
    pending: Option<Pending>,
) -> HostUpdate {
    let Some(running) = running else {
        return HostUpdate::None;
    };
    let version = running.to_string();
    if let Some(b) = boot
        && b.trial
    {
        return if b.blessed {
            HostUpdate::Confirmed { version }
        } else {
            HostUpdate::Trial { version }
        };
    }
    match pending {
        Some(Pending::Staged(v)) => {
            return HostUpdate::Staged {
                version: v.to_string(),
            };
        }
        Some(Pending::Interrupted(v)) => {
            return HostUpdate::Failed {
                version: v.to_string(),
                reason: WRITE_INTERRUPTED.into(),
            };
        }
        None => {}
    }
    let other = slots.map(|s| match s.booted {
        Slot::A => s.b,
        Slot::B => s.a,
    });
    match other {
        // Also shown, wrongly, when an operator starts the older image by hand from the boot
        // menu after a kept update (the older signed image stays on the boot partition). A
        // version waiting to be tried is `staged`, from the record, before it gets here.
        Some(SlotImage::Image(v)) if v > running => HostUpdate::Failed {
            version: v.to_string(),
            reason: NOT_MARKED_GOOD.into(),
        },
        Some(SlotImage::Image(v)) if v < running && boot.is_some_and(|b| !b.counted) => {
            HostUpdate::Confirmed { version }
        }
        _ => HostUpdate::None,
    }
}

/// The value of `key` in a udev database record (`E:KEY=VALUE` lines).
fn udev_value<'a>(record: &'a str, key: &str) -> Option<&'a str> {
    record
        .lines()
        .filter_map(|l| l.strip_prefix("E:"))
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

/// A partition of the boot disk, as sysfs and udev describe it.
struct Part {
    number: u32,
    type_uuid: Uuid,
    uuid: Uuid,
    label: String,
    size: u64,
}

/// The entries of the directory `dir` under `root`, sorted.
fn names(root: &Path, dir: &Path) -> Option<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(root.join(dir))
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort();
    Some(v)
}

/// The name of the disk (`sda`) the running `/usr` is on: the one that has, as partitions, what the
/// dm-verity device `usr` is built on.
pub(crate) fn boot_disk(root: &Path) -> Option<String> {
    let block = PathBuf::from("sys/block");
    let disks = names(root, &block)?;
    // The dm-verity device `/usr` is mounted from, and the partitions under it.
    let usr = disks.iter().find(|d| {
        d.starts_with("dm-")
            && text(root, block.join(d).join("dm/name")).as_deref() == Some("usr\n")
    })?;
    let under = names(root, &block.join(usr).join("slaves"))?;
    // Their disk: the one that has them all as partitions.
    disks.into_iter().find(|d| {
        !under.is_empty()
            && under.iter().all(|p| {
                root.join(&block)
                    .join(d)
                    .join(p)
                    .join("partition")
                    .is_file()
            })
    })
}

/// The two `/usr` slots of the disk the running `/usr` is on, if it is layout 1.
fn slots(root: &Path) -> Option<Slots> {
    let booted = RootHash::from_cmdline(&file(root, "proc/cmdline")?).ok()?;
    let block = PathBuf::from("sys/block");
    let disk = &boot_disk(root)?;
    let mut parts = Vec::new();
    for p in names(root, &block.join(disk))? {
        let dir = block.join(disk).join(&p);
        let Some(number) = text(root, dir.join("partition")) else {
            continue;
        };
        let dev = text(root, dir.join("dev"))?;
        let record = text(root, format!("run/udev/data/b{}", dev.trim()))?;
        let uuid = |key| Uuid::try_parse(udev_value(&record, key)?).ok();
        parts.push(Part {
            number: number.trim().parse().ok()?,
            type_uuid: uuid("ID_PART_ENTRY_TYPE")?,
            uuid: uuid("ID_PART_ENTRY_UUID")?,
            label: udev_value(&record, "ID_PART_ENTRY_NAME")
                .unwrap_or_default()
                .to_owned(),
            // In 512-byte sectors, whatever the disk's.
            size: text(root, dir.join("size"))?
                .trim()
                .parse::<u64>()
                .ok()?
                .checked_mul(512)?,
        });
    }
    parts.sort_by_key(|p| p.number);
    let disk: Vec<Partition<'_>> = parts
        .iter()
        .map(|p| Partition {
            type_uuid: p.type_uuid,
            uuid: p.uuid,
            label: &p.label,
            size: p.size,
        })
        .collect();
    layout::slots(&disk, &booted)
}

/// The answer of one of the image's programs: `Some(true)` when it exits 0, `Some(false)` when it
/// exits `no` (its documented "no"), `None` for anything else (another exit code, a signal, a
/// timeout, a program that does not start): it could not tell. `TORNGAT_EFI_STRICT=1` asks the
/// image's `loader-var` and `trial-boot` to exit 2 when they cannot read the EFI variables. The
/// program runs in a process group of its own, killed whole when it takes longer than `timeout`:
/// what it started (`loader-var`, `od`) does not outlive it.
async fn answer(program: &Path, args: &[&str], no: i32, timeout: Duration) -> Option<bool> {
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .env("TORNGAT_EFI_STRICT", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let Ok(status) = tokio::time::timeout(timeout, child.wait()).await else {
        // Its group's id is its own pid (`process_group(0)`); never 0 or 1 (every process).
        if let Some(group) = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&id| id > 1)
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        let _ = child.wait().await;
        return None;
    };
    exit_answer(status.ok()?.code(), no)
}

/// What an exit code says, for a program whose "no" is `no`.
fn exit_answer(code: Option<i32>, no: i32) -> Option<bool> {
    match code {
        Some(0) => Some(true),
        Some(c) if c == no => Some(false),
        _ => None,
    }
}

/// What this boot is, from the image's own programs; `None` when one of them could not tell.
pub(crate) async fn boot(root: &Path) -> Option<Boot> {
    let program = |name: &str| root.join("usr/lib/torngat").join(name);
    let trial = answer(&program("trial-boot"), &[], 1, PROGRAM_TIMEOUT).await?;
    let counted = answer(
        &program("loader-var"),
        &["LoaderBootCountPath"],
        1,
        PROGRAM_TIMEOUT,
    )
    .await?;
    // `is-active`: 3 is "not active" (LSB); 1 and others are failures to ask.
    let blessed = trial
        && answer(
            Path::new(crate::qemu::SYSTEMCTL),
            &["is-active", "--quiet", "systemd-bless-boot.service"],
            3,
            PROGRAM_TIMEOUT,
        )
        .await?;
    Some(Boot {
        trial,
        counted,
        blessed,
    })
}

/// What `GetHostTarget` answers: the version an administrator set for this node, and the
/// generation of the node record it was read at (a hint that something changed, which a change
/// of roles moves too: decide on the version, never on the generation alone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `None`: no target.
    pub version: Option<Version>,
    pub generation: u64,
}

/// The host image version an administrator set for this node (`GetHostTarget`), over a control
/// channel opened with the node's own identity. The controller answers only from the node's own
/// record; the text it sends must be a release version, or the answer is refused.
///
/// Called by the stage command (`torngatd host-update stage`), which installs only this exact
/// version, and asks again before it installs the boot image.
pub async fn target(
    client: &mut torngat_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
) -> Result<Target, crate::AgentError> {
    let t = client
        .get_host_target(torngat_proto::v1::HostTargetRequest {})
        .await?
        .into_inner();
    let version = if t.version.is_empty() {
        None
    } else {
        Some(Version::parse(&t.version).ok_or_else(|| {
            tonic::Status::invalid_argument("the host target is not a release version")
        })?)
    };
    Ok(Target {
        version,
        generation: t.generation,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// One look with a fresh memory.
    fn read(root: &Path, boot: Option<Boot>) -> Option<HostStatus> {
        Some(Memory::default().status(&facts(root)?, boot))
    }

    const ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    const USR: &str = "8484680c-9521-48c6-9c11-b0720656f69e";
    const USR_VERITY: &str = "77ff5f63-e7b6-4633-acf4-1565b864c0e6";
    const USR_VERITY_SIG: &str = "e7bb33fb-06cf-4e81-8273-e543b413e2e2";
    const ROOT: &str = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709";
    /// The running `/usr`'s root hash: its halves are slot A's data and hash partition UUIDs.
    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const A_USR: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const A_VERITY: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn put(root: &Path, path: &str, contents: &str) {
        let p = root.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, contents).unwrap();
    }

    fn labels(version: &str) -> [String; 3] {
        let l = format!("torngat_{version}");
        [l.clone(), format!("{l}_verity"), format!("{l}_verity_sig")]
    }

    /// Partitions of `disk` (major 8 + `minor0`), as sysfs and udev show them.
    fn disk(root: &Path, disk: &str, minor0: u32, parts: &[(&str, &str, &str, u64)]) {
        for (i, (ty, uuid, label, sectors)) in parts.iter().enumerate() {
            let n = i + 1;
            let dir = format!("sys/block/{disk}/{disk}{n}");
            let minor = minor0 + n as u32;
            put(root, &format!("{dir}/partition"), &format!("{n}\n"));
            put(root, &format!("{dir}/dev"), &format!("8:{minor}\n"));
            put(root, &format!("{dir}/size"), &format!("{sectors}\n"));
            let name = if label.is_empty() {
                String::new()
            } else {
                format!("E:ID_PART_ENTRY_NAME={label}\n")
            };
            put(
                root,
                &format!("run/udev/data/b8:{minor}"),
                &format!(
                    "S:disk/by-partuuid/{uuid}\nE:ID_PART_ENTRY_SCHEME=gpt\n{name}\
                     E:ID_PART_ENTRY_UUID={uuid}\nE:ID_PART_ENTRY_TYPE={ty}\n\
                     E:ID_PART_ENTRY_NUMBER={n}\n"
                ),
            );
        }
        put(
            root,
            &format!("sys/block/{disk}/dev"),
            &format!("8:{minor0}\n"),
        );
    }

    /// A node of the host image: slot A booted with `a`, slot B with labels `b`.
    fn node(a: &str, b: [String; 3]) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        put(
            root,
            "usr/lib/os-release",
            &format!(
                "NAME=\"Torngat\"\nPRETTY_NAME=\"Torngat {a} unnamed (Debian 13)\"\nID=debian\n\
                 VARIANT_ID=torngat-host\nIMAGE_ID=torngat\nIMAGE_VERSION={a}\n"
            ),
        );
        put(
            root,
            "usr/lib/extension-release.d/extension-release.torngat-platform",
            "ID=debian\nVERSION_ID=13\nSYSEXT_ID=torngat-platform\nSYSEXT_VERSION_ID=2026.1.1\n",
        );
        put(
            root,
            "proc/cmdline",
            &format!("root=/dev/mapper/root mount.usr=/dev/mapper/usr usrhash={HASH} panic=30\n"),
        );
        let mib = 2048u64;
        let [a0, a1, a2] = labels(a);
        let [b0, b1, b2] = b;
        let uuid = |i: u8| format!("{i:08x}-0000-4000-8000-000000000000");
        let (u1, u5, u6, u7, u8) = (uuid(1), uuid(5), uuid(6), uuid(7), uuid(8));
        disk(
            root,
            "sda",
            0,
            &[
                (ESP, &u1, "esp", 512 * mib),
                (USR, A_USR, &a0, 3 * 1024 * mib),
                (USR_VERITY, A_VERITY, &a1, 256 * mib),
                (USR_VERITY_SIG, &uuid(4), &a2, 32),
                (USR, &u5, &b0, 3 * 1024 * mib),
                (USR_VERITY, &u6, &b1, 256 * mib),
                (USR_VERITY_SIG, &u7, &b2, 32),
                (ROOT, &u8, "root", 100 * 1024 * mib),
            ],
        );
        // dm-0 is the root, dm-1 `/usr` (verity over slot A's data and hash partitions).
        put(root, "sys/block/dm-0/dm/name", "root\n");
        put(root, "sys/block/dm-0/slaves/sda8", "");
        put(root, "sys/block/dm-1/dm/name", "usr\n");
        put(root, "sys/block/dm-1/slaves/sda2", "");
        put(root, "sys/block/dm-1/slaves/sda3", "");
        t
    }

    fn empty() -> [String; 3] {
        ["_empty".into(), "_empty".into(), "_empty".into()]
    }

    const NORMAL: Boot = Boot {
        trial: false,
        counted: false,
        blessed: false,
    };

    /// The boot the stage command ran in, and a later one.
    const BOOT: &str = "3f1c9e0a-5b7d-4c2e-9a41-0d8e6f2b7a15";
    const LATER_BOOT: &str = "9b2d4c6e-1a3f-4e5d-8c7b-6a5f4e3d2c1b";

    /// The record of the stage command, as it writes it.
    fn put_record(root: &Path, version: &str, installed: bool) {
        let record = Record {
            version: v(version),
            generation: 1,
            time: time::OffsetDateTime::from_unix_timestamp(1_796_205_600).unwrap(),
            boot_id: BOOT.into(),
            installed,
        };
        put(
            root,
            RECORD_PATH,
            std::str::from_utf8(&record.to_bytes()).unwrap(),
        );
    }

    fn boot_id_is(root: &Path, id: &str) {
        put(root, "proc/sys/kernel/random/boot_id", &format!("{id}\n"));
    }

    #[test]
    fn the_stage_record_tells_staged_from_failed() {
        let state = |t: &tempfile::TempDir| {
            let h = read(t.path(), Some(NORMAL)).unwrap();
            assert_eq!(h.validate(), Ok(()));
            assert_eq!(status::check(&h), Ok(()));
            h.last_update
        };
        let failed = |reason: &str| HostUpdate::Failed {
            version: "2026.2.0".into(),
            reason: reason.into(),
        };
        // Written, its boot image installed, and no boot since: staged.
        let t = node("2026.1.0", labels("2026.2.0"));
        put_record(t.path(), "2026.2.0", true);
        boot_id_is(t.path(), BOOT);
        assert_eq!(
            state(&t),
            HostUpdate::Staged {
                version: "2026.2.0".into()
            }
        );
        // The node started since: the version was tried and not kept.
        boot_id_is(t.path(), LATER_BOOT);
        assert_eq!(state(&t), failed(NOT_MARKED_GOOD));
        // The boot id is not known, or not one: nothing is said of the record, as without one.
        std::fs::remove_file(t.path().join("proc/sys/kernel/random/boot_id")).unwrap();
        assert_eq!(state(&t), failed(NOT_MARKED_GOOD));
        boot_id_is(t.path(), "not a boot id");
        assert_eq!(state(&t), failed(NOT_MARKED_GOOD));
        // The boot image is not installed: the write did not finish.
        boot_id_is(t.path(), BOOT);
        put_record(t.path(), "2026.2.0", false);
        assert_eq!(state(&t), failed(WRITE_INTERRUPTED));
        // An empty slot with a record: the same.
        let t = node("2026.1.0", empty());
        put_record(t.path(), "2026.2.0", true);
        boot_id_is(t.path(), BOOT);
        assert_eq!(state(&t), failed(WRITE_INTERRUPTED));
        // Without the record, a newer version in the other slot is a failed trial, as it was.
        let t = node("2026.1.0", labels("2026.2.0"));
        boot_id_is(t.path(), BOOT);
        assert_eq!(state(&t), failed(NOT_MARKED_GOOD));
        // A record of a format this version does not know is no record.
        put(
            t.path(),
            RECORD_PATH,
            r#"{"format":2,"version":"2026.2.0","generation":1,"time":"2026-12-02T10:00:00Z"}"#,
        );
        assert_eq!(state(&t), failed(NOT_MARKED_GOOD));
    }

    /// `describe` and `read_status` leave the record of a confirmed version; `collect` (the
    /// daemon's) deletes it.
    #[tokio::test]
    async fn only_the_daemon_forgets_the_record_of_a_confirmed_version() {
        // Not a trial, the booted entry has no counter, the other slot holds an older version:
        // the running version is `confirmed`.
        let t = node("2026.1.0", labels("2025.12.3"));
        for name in ["trial-boot", "loader-var"] {
            put(
                t.path(),
                &format!("usr/lib/torngat/{name}"),
                "#!/bin/sh\nexit 1\n",
            );
            let p = t.path().join("usr/lib/torngat").join(name);
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        put_record(t.path(), "2026.1.0", true);
        let path = t.path().join(RECORD_PATH);
        let confirmed = HostUpdate::Confirmed {
            version: "2026.1.0".into(),
        };
        let memory = Mutex::new(Memory::default());
        let status = read_status(t.path(), &memory).await.unwrap();
        assert_eq!(status.last_update, confirmed);
        assert!(path.exists(), "read_status deleted the record");
        assert!(describe(t.path()).await.contains("confirmed 2026.1.0"));
        assert!(path.exists(), "describe deleted the record");
        let status = collect(t.path(), &memory).await.unwrap();
        assert_eq!(status.last_update, confirmed);
        assert!(
            !path.exists(),
            "collect keeps the record of a confirmed version"
        );
    }

    #[test]
    fn the_record_of_a_confirmed_version_is_deleted_and_no_other() {
        let t = node("2026.1.0", empty());
        put_record(t.path(), "2026.2.0", true);
        let path = t.path().join(RECORD_PATH);
        forget_record(t.path(), "2026.1.0");
        assert!(path.exists(), "another version is confirmed");
        forget_record(t.path(), "2026.2.0");
        assert!(!path.exists());
        // Nothing to delete is no error.
        forget_record(t.path(), "2026.2.0");
    }

    #[test]
    fn reads_what_the_host_image_records() {
        let t = node("2026.1.0", empty());
        let h = read(t.path(), Some(NORMAL)).unwrap();
        assert_eq!(
            h,
            HostStatus {
                os_version: Some("2026.1.0".into()),
                platform_version: Some("2026.1.1".into()),
                slots: Some(HostSlots {
                    booted: SlotName::A,
                    a: SlotContents::Image {
                        version: "2026.1.0".into()
                    },
                    b: SlotContents::Empty,
                }),
                last_update: HostUpdate::None,
            }
        );
        assert_eq!(h.validate(), Ok(()));

        // A newer version in the other slot, not booted: it failed its trial.
        let t = node("2026.1.0", labels("2026.2.0"));
        let h = read(t.path(), Some(NORMAL)).unwrap();
        assert_eq!(
            h.last_update,
            HostUpdate::Failed {
                version: "2026.2.0".into(),
                reason: NOT_MARKED_GOOD.into()
            }
        );
        assert_eq!(h.validate(), Ok(()));
    }

    #[test]
    fn nothing_on_a_machine_that_is_not_the_host_image() {
        let t = node("2026.1.0", labels("2026.2.0"));
        put(
            t.path(),
            "usr/lib/os-release",
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nIMAGE_VERSION=2026.1.0\n",
        );
        assert_eq!(read(t.path(), Some(NORMAL)), None);
        let t = tempfile::tempdir().unwrap();
        assert_eq!(read(t.path(), None), None);
    }

    #[test]
    fn what_cannot_be_read_is_left_out() {
        // No extension merged, no usrhash, os-release without a version that parses.
        let t = node("2026.1.0", empty());
        std::fs::remove_file(
            t.path()
                .join("usr/lib/extension-release.d/extension-release.torngat-platform"),
        )
        .unwrap();
        put(t.path(), "proc/cmdline", "root=/dev/mapper/root\n");
        put(
            t.path(),
            "usr/lib/os-release",
            "VARIANT_ID=torngat-host\nIMAGE_VERSION=2026.1.0-dev\n",
        );
        assert_eq!(
            read(t.path(), Some(NORMAL)),
            Some(HostStatus::default()),
            "the host image, nothing more"
        );
        // A udev record without the partition's type: no slots.
        let t = node("2026.1.0", empty());
        put(
            t.path(),
            "run/udev/data/b8:5",
            "E:ID_PART_ENTRY_UUID=00000005-0000-4000-8000-000000000000\n",
        );
        assert_eq!(read(t.path(), Some(NORMAL)).unwrap().slots, None);
        // A file far too long is not read.
        let t = node("2026.1.0", empty());
        put(
            t.path(),
            "usr/lib/extension-release.d/extension-release.torngat-platform",
            &format!(
                "SYSEXT_VERSION_ID=2026.1.1\n{}",
                "#".repeat(MAX_FILE as usize)
            ),
        );
        assert_eq!(read(t.path(), Some(NORMAL)).unwrap().platform_version, None);
    }

    #[test]
    fn a_contradiction_drops_only_the_inconsistent_part() {
        // os-release says another version than the booted slot's labels: the versions stay, the
        // slots go, and the last update says so.
        let t = node("2026.1.0", empty());
        put(
            t.path(),
            "usr/lib/os-release",
            "VARIANT_ID=torngat-host\nIMAGE_VERSION=2026.3.0\n",
        );
        let h = read(t.path(), Some(NORMAL)).unwrap();
        assert_eq!(
            h,
            HostStatus {
                os_version: Some("2026.3.0".into()),
                platform_version: Some("2026.1.1".into()),
                slots: None,
                last_update: unknown(SLOTS_INCONSISTENT),
            }
        );
        assert_eq!(status::check(&h), Ok(()));
        // A last update that contradicts the versions: it alone goes, the slots stay.
        let f = facts(node("2026.1.0", empty()).path()).unwrap();
        let h = checked(
            &f,
            HostUpdate::Trial {
                version: "2026.2.0".into(),
            },
        );
        assert_eq!(h.last_update, unknown(UPDATE_INCONSISTENT));
        assert!(h.slots.is_some() && h.os_version.is_some());
        assert_eq!(status::check(&h), Ok(()));
    }

    /// The agent checks with the controller's own function: what only the controller's rules
    /// refuse (not the API's structural ones) is never sent either.
    #[test]
    fn what_the_controller_refuses_the_agent_does_not_send() {
        use torngat_hostupdate::status::StatusFault;
        let f = facts(node("2026.1.0", empty()).path()).unwrap();
        for (update, fault) in [
            // A failed update older than the running version.
            (
                HostUpdate::Failed {
                    version: "2025.9.0".into(),
                    reason: NOT_MARKED_GOOD.into(),
                },
                StatusFault::FailedNotNewer,
            ),
            // Version text that is not a release version.
            (
                HostUpdate::Failed {
                    version: "2026.01.0".into(),
                    reason: NOT_MARKED_GOOD.into(),
                },
                StatusFault::NotARelease,
            ),
        ] {
            let whole = HostStatus {
                last_update: update.clone(),
                ..checked(&f, HostUpdate::None)
            };
            assert_eq!(
                whole.validate(),
                Ok(()),
                "{update:?}: the API alone accepts it"
            );
            assert_eq!(status::check(&whole), Err(fault), "{update:?}");
            let sent = checked(&f, update.clone());
            assert_eq!(sent.last_update, unknown(UPDATE_INCONSISTENT), "{update:?}");
            assert_eq!(status::check(&sent), Ok(()), "{update:?}");
        }
    }

    #[test]
    fn an_unknown_boot_keeps_the_last_update() {
        let t = node("2026.1.0", labels("2026.2.0"));
        let f = facts(t.path()).unwrap();
        let failed = HostUpdate::Failed {
            version: "2026.2.0".into(),
            reason: NOT_MARKED_GOOD.into(),
        };
        // A program timing out between two good looks: the same status each time, so nothing
        // is sent again (the refresh sends only a status that changed).
        let mut m = Memory::default();
        let first = m.status(&f, Some(NORMAL));
        assert_eq!(first.last_update, failed);
        assert_eq!(m.status(&f, None), first);
        assert_eq!(m.status(&f, Some(NORMAL)), first);
        assert_eq!(m.warned, None);
        // Never read yet: unknown, the rest still there; warned about once.
        let mut m = Memory::default();
        let h = m.status(&f, None);
        assert_eq!(h.last_update, unknown(BOOT_UNREADABLE));
        assert_eq!(h.os_version.as_deref(), Some("2026.1.0"));
        assert!(h.slots.is_some());
        assert_eq!(m.warned.as_deref(), Some(BOOT_UNREADABLE));
        assert_eq!(m.status(&f, None), h);
        // Read at last: the real state, and nothing left to warn about.
        assert_eq!(m.status(&f, Some(NORMAL)).last_update, failed);
        assert_eq!(m.warned, None);
    }

    #[test]
    fn a_lasting_unreadable_boot_state_becomes_unknown_once() {
        let t = node("2026.1.0", empty());
        let f = facts(t.path()).unwrap();
        let trial = Boot {
            trial: true,
            counted: true,
            blessed: false,
        };
        let mut m = Memory::default();
        let on_trial = m.status(&f, Some(trial));
        assert_eq!(
            on_trial.last_update,
            HostUpdate::Trial {
                version: "2026.1.0".into()
            }
        );
        // Fewer looks than the limit: still the trial, nothing to warn about.
        for _ in 1..UNREADABLE_LOOKS {
            assert_eq!(m.status(&f, None), on_trial);
            assert_eq!(m.warned, None);
        }
        // At the limit: unknown, warned once, and it stays so (no flapping).
        let gone = m.status(&f, None);
        assert_eq!(gone.last_update, unknown(BOOT_UNREADABLE));
        assert_eq!(m.warned.as_deref(), Some(BOOT_UNREADABLE));
        for _ in 0..3 * UNREADABLE_LOOKS {
            assert_eq!(m.status(&f, None), gone);
        }
        // Read again: the real state at once, one transition back.
        assert_eq!(m.status(&f, Some(trial)), on_trial);
        assert_eq!(m.warned, None);
        // And the count starts over.
        for _ in 1..UNREADABLE_LOOKS {
            assert_eq!(m.status(&f, None), on_trial);
        }
    }

    /// A program that hangs, with a child of its own that hangs too: both are gone after the
    /// timeout, not only the program.
    #[tokio::test]
    async fn a_hung_program_is_killed_with_what_it_started() {
        let t = tempfile::tempdir().unwrap();
        let pidfile = t.path().join("grandchild");
        let script = t.path().join("hangs");
        std::fs::write(
            &script,
            format!("sleep 300 &\necho $! >{}\nsleep 300\n", pidfile.display()),
        )
        .unwrap();
        // Run by `sh`, not executed itself: a script just written by a multi-threaded process
        // can fail to exec with "text file busy".
        let got = answer(
            Path::new("/bin/sh"),
            &[script.to_str().unwrap()],
            1,
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(got, None);
        // The grandchild's pid, once the script has written it (bounded wait: a loaded machine).
        let started = std::time::Instant::now();
        let pid = loop {
            match std::fs::read_to_string(&pidfile) {
                Ok(p) if p.ends_with('\n') => break p,
                _ => {
                    assert!(
                        started.elapsed() < Duration::from_secs(10),
                        "the script never wrote its pid file"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        let stat = std::path::PathBuf::from(format!("/proc/{}/stat", pid.trim()));
        // Gone, or a zombie waiting for its new parent to reap it.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let state = std::fs::read_to_string(&stat).ok();
            let alive = state.as_deref().is_some_and(|s| {
                s.rsplit_once(')')
                    .is_some_and(|(_, rest)| !rest.trim_start().starts_with('Z'))
            });
            if !alive {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the grandchild still runs"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // An answer in time is read as before.
        assert_eq!(
            answer(Path::new("/bin/true"), &[], 1, Duration::from_secs(5)).await,
            Some(true)
        );
    }

    #[test]
    fn only_a_documented_exit_code_is_an_answer() {
        assert_eq!(exit_answer(Some(0), 1), Some(true));
        assert_eq!(exit_answer(Some(1), 1), Some(false));
        assert_eq!(exit_answer(Some(3), 3), Some(false));
        // The image's "cannot read the EFI variables", systemctl's "cannot ask", a signal.
        assert_eq!(exit_answer(Some(2), 1), None);
        assert_eq!(exit_answer(Some(1), 3), None);
        assert_eq!(exit_answer(None, 1), None);
    }

    #[test]
    fn the_disk_is_the_one_usr_is_mounted_from() {
        // Another disk (a guest's volume, say) with the booted slot's UUIDs and a newer version
        // in "slot B": not read. The real disk shows nothing to report.
        let t = node("2026.1.0", empty());
        let mib = 2048u64;
        let [b0, b1, b2] = labels("2027.1.0");
        disk(
            t.path(),
            "zd0",
            100,
            &[
                (
                    ESP,
                    "00000011-0000-4000-8000-000000000000",
                    "esp",
                    512 * mib,
                ),
                (USR, A_USR, "torngat_2026.1.0", 3 * 1024 * mib),
                (USR_VERITY, A_VERITY, "torngat_2026.1.0_verity", 256 * mib),
                (
                    USR_VERITY_SIG,
                    "00000014-0000-4000-8000-000000000000",
                    "torngat_2026.1.0_verity_sig",
                    32,
                ),
                (
                    USR,
                    "00000015-0000-4000-8000-000000000000",
                    &b0,
                    3 * 1024 * mib,
                ),
                (
                    USR_VERITY,
                    "00000016-0000-4000-8000-000000000000",
                    &b1,
                    256 * mib,
                ),
                (
                    USR_VERITY_SIG,
                    "00000017-0000-4000-8000-000000000000",
                    &b2,
                    32,
                ),
                (
                    ROOT,
                    "00000018-0000-4000-8000-000000000000",
                    "root",
                    100 * 1024 * mib,
                ),
            ],
        );
        let h = read(t.path(), Some(NORMAL)).unwrap();
        assert_eq!(h.slots.as_ref().map(|s| &s.b), Some(&SlotContents::Empty));
        assert_eq!(h.last_update, HostUpdate::None);
        // Without the dm device `usr`, no slots at all, whatever the disks hold.
        put(t.path(), "sys/block/dm-1/dm/name", "tg-volume\n");
        assert_eq!(read(t.path(), Some(NORMAL)).unwrap().slots, None);
    }

    #[test]
    fn the_last_update_from_the_boot_and_the_slots() {
        let slots = |a: SlotImage, b: SlotImage| {
            Some(Slots {
                booted: Slot::A,
                a,
                b,
            })
        };
        let running = Some(v("2026.2.0"));
        let img = |s: &str| SlotImage::Image(v(s));
        let trial = Boot {
            trial: true,
            counted: true,
            blessed: false,
        };
        let kept = Boot {
            blessed: true,
            ..trial
        };
        let older = slots(img("2026.2.0"), img("2026.1.0"));
        let at = |version: &str| version.to_string();
        assert_eq!(
            last_update(running, older, Some(trial), None),
            HostUpdate::Trial {
                version: at("2026.2.0")
            }
        );
        assert_eq!(
            last_update(running, older, Some(kept), None),
            HostUpdate::Confirmed {
                version: at("2026.2.0")
            }
        );
        // A later boot of the kept version (no counter left).
        assert_eq!(
            last_update(running, older, Some(NORMAL), None),
            HostUpdate::Confirmed {
                version: at("2026.2.0")
            }
        );
        // Booted again by hand once its try was used: never marked good, not a trial.
        let by_hand = Boot {
            counted: true,
            ..NORMAL
        };
        assert_eq!(
            last_update(running, older, Some(by_hand), None),
            HostUpdate::None
        );
        assert_eq!(last_update(running, older, None, None), HostUpdate::None);
        // Fallback: the newer version is in the other slot (slot B, or slot A when B is booted).
        let failed = HostUpdate::Failed {
            version: at("2026.3.0"),
            reason: NOT_MARKED_GOOD.into(),
        };
        let newer = slots(img("2026.2.0"), img("2026.3.0"));
        assert_eq!(last_update(running, newer, Some(NORMAL), None), failed);
        assert_eq!(last_update(running, newer, None, None), failed);
        let on_b = Some(Slots {
            booted: Slot::B,
            a: img("2026.3.0"),
            b: img("2026.2.0"),
        });
        assert_eq!(last_update(running, on_b, Some(by_hand), None), failed);
        // Nothing to say.
        for other in [SlotImage::Empty, SlotImage::Unknown] {
            assert_eq!(
                last_update(running, slots(img("2026.2.0"), other), Some(NORMAL), None),
                HostUpdate::None
            );
        }
        assert_eq!(
            last_update(running, None, Some(NORMAL), None),
            HostUpdate::None
        );
        assert_eq!(
            last_update(None, newer, Some(trial), None),
            HostUpdate::None
        );
    }

    #[test]
    fn the_last_update_from_the_stage_record() {
        use crate::stage::state::Pending;
        let img = |s: &str| SlotImage::Image(v(s));
        let on_a = |b: SlotImage| {
            Some(Slots {
                booted: Slot::A,
                a: img("2026.1.0"),
                b,
            })
        };
        let running = Some(v("2026.1.0"));
        let staged = Some(Pending::Staged(v("2026.2.0")));
        let broken = Some(Pending::Interrupted(v("2026.2.0")));
        let slots = on_a(img("2026.2.0"));
        // Waiting in the other slot with its try: not a failure of a boot that never happened.
        assert_eq!(
            last_update(running, slots, Some(NORMAL), staged),
            HostUpdate::Staged {
                version: "2026.2.0".into()
            }
        );
        assert_eq!(
            last_update(running, on_a(SlotImage::Empty), Some(NORMAL), broken),
            HostUpdate::Failed {
                version: "2026.2.0".into(),
                reason: WRITE_INTERRUPTED.into()
            }
        );
        // The record does not hide a trial, and without it a newer version is a failed trial.
        let trial = Boot {
            trial: true,
            counted: true,
            blessed: false,
        };
        assert!(matches!(
            last_update(running, slots, Some(trial), staged),
            HostUpdate::Trial { .. }
        ));
        assert!(matches!(
            last_update(running, slots, Some(NORMAL), None),
            HostUpdate::Failed { reason, .. } if reason == NOT_MARKED_GOOD
        ));
    }

    #[test]
    fn udev_values() {
        let r = "S:disk/by-partuuid/x\nE:ID_PART_ENTRY_NAME=torngat_2026.1.0\nE:ID_PART_ENTRY_NAME_X=y\n";
        assert_eq!(
            udev_value(r, "ID_PART_ENTRY_NAME"),
            Some("torngat_2026.1.0")
        );
        assert_eq!(udev_value(r, "ID_PART_ENTRY"), None);
        assert_eq!(
            udev_value("S:ID_PART_ENTRY_NAME=x", "ID_PART_ENTRY_NAME"),
            None
        );
    }
}
