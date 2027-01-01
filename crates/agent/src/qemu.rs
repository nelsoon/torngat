//! QEMU/KVM runtime: one transient systemd unit per instance, `torngat-vm-<uid>.service`.
//!
//! - Each unit runs under a user of its own (`DynamicUser`), allocated by systemd when it starts:
//!   two instances never share a user, and none is root. Its only extra group is `kvm`.
//! - The unit is sandboxed (no capabilities, no network, `/dev/kvm` as its only device, a read-only
//!   system) and limited (memory, tasks, no core dumps: guest memory is the tenant's).
//! - Units outlive the agent: restarting or updating `torngatd` does not touch them. The agent finds
//!   its instances again by listing the units.
//! - State: `/var/lib/torngat-vm/<uid>/` (console log, trimmed to its end, see
//!   [`crate::console`]; UEFI variables), kept while the instance is assigned to the node, removed
//!   once it is not (deleted) and not running; and owned by the instance's user. The agent has no
//!   `CAP_DAC_OVERRIDE` (#144 step 1): the directory is 0711 and the console log 0606, so that it
//!   reaches both as "other" (the UEFI variables stay 0600). Only root can get that far: the real
//!   directory is under `/var/lib/private` (0700, root's), which systemd also hides from every
//!   other instance's unit. A deleted instance's state is emptied by a short unit as its own user
//!   ([`forget_properties`]), then the agent removes the empty directory. QEMU's own messages go
//!   to the journal.
//! - Control: QEMU's QMP and console sockets are made by systemd (root) in
//!   `/run/torngat-vm-control/<uid>/` (root's, 0700; hidden from QEMU), through a socket unit bound
//!   to the instance's (it stops with it), and handed to QEMU already listening. QEMU makes no
//!   socket and cannot put one in their place. Instances started by an older version have theirs
//!   in `/run/torngat-vm/<uid>/`, their own user's: connections there are still checked.
//! - QEMU arguments are built only from validated, bounded fields (uid, vcpus, memory), never from
//!   tenant strings; QEMU runs with its seccomp sandbox and without default devices or user
//!   config.
//! - Disks: QEMU cannot open any device but `/dev/kvm`. It starts paused; the agent opens the
//!   instance's decrypted volumes and hands QEMU the open files over QMP (`add-fd`), adds them as
//!   virtio disks (the boot disk first in the boot order), then lets the guest run. An instance
//!   whose start was interrupted (still paused, e.g. the agent restarted) is stopped and started
//!   again: the agent asks each instance it finds once whether its guest ran.
//! - Network: QEMU has no network of its own. Before it starts, the agent makes a tap for each of
//!   the instance's interfaces (named for the bridge, [`crate::net::port_name`]) and hands QEMU
//!   the open file over QMP (`getfd`), as a virtio card with the interface's MAC. A tap is not
//!   persistent: QEMU holds its only open file, and it goes when QEMU exits. A QEMU taken over by
//!   its guest can make it persistent (the kernel does not check that on an open tap), so the
//!   agent also removes an instance's taps once it stopped it, and before it starts it. A guest
//!   that stops by itself and is then deleted can still leave its taps. Interfaces change only
//!   while the instance is stopped, so they are given at start only. [`crate::net`] puts the taps
//!   on the bridge.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Seek, SeekFrom};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UnixStream;

use serde_json::json;
use torngat_api::compute::{Capability, Instance, MAX_DISKS, Runtime as RuntimeKind};
use torngat_api::network::{MAX_INTERFACES, mac_of};
use torngat_api::storage::Throttle;
use uuid::Uuid;

use crate::backoff;
use crate::controllers::{SAY_EVERY, spaced};
use crate::qmp::Qmp;
use crate::runtime::{Disk, Runtime};

pub const UNIT_PREFIX: &str = "torngat-vm-";
/// The node's unit that shuts the guests down when the node does (`torngatd stop-guests`): the
/// instances' units are ordered before it, so it stops first.
pub const GUESTS_UNIT: &str = "torngat-guests.service";
const STATE_ROOT: &str = "/var/lib/torngat-vm";
/// Where the state is (`DynamicUser`): `STATE_ROOT/<uid>` links there.
const PRIVATE_STATE_ROOT: &str = "/var/lib/private/torngat-vm";
/// Where older versions had QEMU make its sockets (the instance user's).
const RUNTIME_ROOT: &str = "/run/torngat-vm";
/// Where systemd makes them now (root's).
const CONTROL_ROOT: &str = "/run/torngat-vm-control";
pub(crate) const SLICE: &str = "torngat-vms.slice";

/// Most disk I/O worker threads in one QEMU.
const IO_WORKERS: u64 = 32;
/// Bound on every QMP exchange.
const QMP_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on a QMP session with a running QEMU (several commands).
const QMP_SESSION: Duration = Duration::from_secs(10);
/// Time allowed for QEMU to come up and answer on QMP.
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// Time systemd gives QEMU after SIGTERM before it kills it.
const KILL_AFTER: Duration = Duration::from_secs(10);

/// Capabilities this runtime can provide today.
const SUPPORTED: &[Capability] = &[Capability::LiveMigratable];

const MIB: u64 = 1 << 20;

pub(crate) const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
pub(crate) const SYSTEMCTL: &str = "/usr/bin/systemctl";
const JOURNALCTL: &str = "/usr/bin/journalctl";

#[derive(Debug, Clone)]
pub struct QemuConfig {
    pub qemu: String,
    /// UEFI firmware (OVMF), read-only, and the template of each instance's UEFI variables.
    pub firmware: String,
    pub firmware_vars: String,
    /// Time allowed for a guest to power off before it is stopped.
    pub stop_timeout: Duration,
}

impl Default for QemuConfig {
    fn default() -> Self {
        Self {
            qemu: "/usr/bin/qemu-system-x86_64".into(),
            firmware: "/usr/share/OVMF/OVMF_CODE_4M.fd".into(),
            firmware_vars: "/usr/share/OVMF/OVMF_VARS_4M.fd".into(),
            stop_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone)]
pub struct QemuRuntime {
    cfg: QemuConfig,
    /// Instances whose guest this agent saw running (not paused before it ran).
    started: Arc<Mutex<HashSet<Uuid>>>,
    /// The last [`Runtime::running`] could not tell about some instance.
    unsettled: Arc<AtomicBool>,
    /// Since when it could not list what runs at all, and when that was last logged.
    unlisted: Arc<Mutex<(Option<Instant>, Option<Instant>)>>,
    /// The disks each running instance has, with the size QEMU has for them.
    given: Arc<Mutex<HashMap<Uuid, BTreeMap<Uuid, u64>>>>,
    /// The limits QEMU applies to each running instance's disks, as this agent set them.
    limited: Arc<Mutex<HashMap<Uuid, Limited>>>,
    /// Instances whose QEMU failed to answer: when to ask again, the wait, the failure. A QEMU may
    /// be its guest's; one that fails or stalls must not hold back the other instances.
    failing: Arc<Mutex<HashMap<Uuid, Failing>>>,
}

/// When to ask a failing QEMU again, the wait, and its failure.
type Failing = (Instant, Duration, String);

/// The instance's unit.
pub fn unit(uid: Uuid) -> String {
    format!("{UNIT_PREFIX}{uid}.service")
}

/// The socket unit that holds the instance's control sockets.
fn socket_unit(uid: Uuid) -> String {
    format!("{UNIT_PREFIX}{uid}.socket")
}

/// The instance's state directory where it really is (`DynamicUser`), as the unit sees it too.
fn state_dir(uid: Uuid) -> String {
    format!("{PRIVATE_STATE_ROOT}/{uid}")
}

/// The instance's UEFI variables (boot entries), kept across its restarts.
fn uefi_vars(uid: Uuid) -> String {
    format!("{}/uefi-vars.fd", state_dir(uid))
}

/// The mode of an instance's state directory: its user's, and searchable by the agent.
const STATE_DIR_MODE: u32 = 0o711;
/// The mode of its console log: its user's, and the agent reads and trims it as "other".
const CONSOLE_LOG_MODE: u32 = 0o606;

/// The console log, as the unit sees it.
fn unit_console_log(uid: Uuid) -> String {
    format!("{}/{}", state_dir(uid), crate::console::LOG)
}

/// Largest file QEMU may write: its two files are small (the console log is kept to about
/// [`crate::console::KEEP`]). Not its guest's disks: the limit does not apply to block devices.
const MAX_FILE: u64 = 256 * MIB;

/// How many messages journald takes from one QEMU in each [`LOG_INTERVAL`] (seconds); it drops
/// the rest, and says how many once the unit writes again later. QEMU writes a few lines, at its
/// start and on errors: 100 leaves room for them, and is a hundredth of journald's default (10000
/// in 30 s). journald takes some times more where the disk has much free space
/// (journald.conf(5)): 375 were seen. It counts each group of priorities apart: with
/// `SyslogLevelPrefix=no` the program cannot choose them (1,875 were seen without).
const LOG_BURST: u32 = 100;
const LOG_INTERVAL: u32 = 30;

/// What the instance's units have of its state and of the host, and their common limits.
fn state_properties(uid: Uuid) -> Vec<String> {
    let mut p = vec![
        "DynamicUser=yes".into(),
        format!("StateDirectory=torngat-vm/{uid}"),
        // Searchable by the agent as "other" (it has no CAP_DAC_OVERRIDE); nothing in it is
        // listed or written by anyone but its user. See the module's text.
        format!("StateDirectoryMode={STATE_DIR_MODE:04o}"),
        "UMask=0077".into(),
        "LimitCORE=0".into(),
        format!("LimitFSIZE={MAX_FILE}"),
        // System calls: those of a service (an allowlist), none of the privileged ones.
        "SystemCallFilter=@system-service".into(),
        "SystemCallFilter=~@privileged @resources".into(),
        "PrivateDevices=yes".into(),
    ];
    p.extend(confined());
    p.extend([
        // Of the host's files, only /usr, its own state and the libraries' cache (and /dev/kvm,
        // for QEMU: see [`properties`]).
        "TemporaryFileSystem=/var:ro /etc:ro /run:ro".into(),
        "BindReadOnlyPaths=-/etc/ld.so.cache".into(),
        "InaccessiblePaths=-/boot -/efi -/srv -/opt -/mnt -/media".into(),
        // The names of the node's other units, which hold its other instances' uids. (systemd
        // then drops what it would open there for a unit with a memory limit, its
        // `memory.pressure`: nothing here uses it.)
        "InaccessiblePaths=-/sys/fs/cgroup".into(),
        // Other instances' sockets (QEMU's own are root's too, handed to it open).
        format!("InaccessiblePaths=-{CONTROL_ROOT}"),
    ]);
    // Its /tmp and /var/tmp in its memory, not on the node's disk (`PrivateTmp`'s /var/tmp is
    // there; systemd-run cannot set `PrivateTmp=disconnected` yet).
    p.extend([
        "PrivateTmp=no".into(),
        "TemporaryFileSystem=/tmp /var/tmp".into(),
    ]);
    p
}

/// The instance's console log, on the host.
pub fn console_log(uid: Uuid) -> String {
    format!("{STATE_ROOT}/{uid}/{}", crate::console::LOG)
}

/// Removes what is under `root` for instances not in `keep`, and returns their uids: their
/// directories (with what is in them) and links (not what they point at). Only entries named
/// after a uid are touched.
pub(crate) fn forget_state(root: &Path, keep: &BTreeSet<Uuid>) -> Vec<Uuid> {
    let mut gone = Vec::new();
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let Some(uid) = named_uid(&e.file_name()) else {
            continue;
        };
        if keep.contains(&uid) {
            continue;
        }
        let removed = match e.file_type() {
            // Emptied by the forget unit, it goes without being listed: the agent may only search
            // it (mode 0711). One not emptied is removed with what is in it, which needs read.
            // Does not follow links: what the instance's user left there is removed, not followed.
            Ok(t) if t.is_dir() => {
                std::fs::remove_dir(e.path()).or_else(|_| std::fs::remove_dir_all(e.path()))
            }
            Ok(t) if t.is_symlink() => std::fs::remove_file(e.path()),
            _ => continue,
        };
        match removed {
            Ok(()) => gone.push(uid),
            Err(err) => tracing::warn!(%uid, error = %err, "cannot remove an instance's state"),
        }
    }
    gone
}

/// The instances not in `keep` with a state directory under `root` (named after their uid), which
/// [`forget_unit`] empties before [`forget_state`] removes them.
fn stale_dirs(root: &Path, keep: &BTreeSet<Uuid>) -> Vec<Uuid> {
    std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| named_uid(&e.file_name()))
        .filter(|u| !keep.contains(u))
        .collect()
}

/// The instance an entry under a state root is named after: its uid, in its exact (lowercase) form.
fn named_uid(name: &std::ffi::OsStr) -> Option<Uuid> {
    name.to_str()
        .and_then(|n| Uuid::parse_str(n).ok().filter(|u| u.to_string() == n))
}

/// How many instances have state under `root`: directories (or links) named after a uid, as
/// [`forget_state`] removes them. No `root` is none.
pub(crate) fn count_state(root: &Path) -> std::io::Result<usize> {
    let entries = match std::fs::read_dir(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        r => r?,
    };
    let mut n = 0;
    for e in entries {
        let e = e?;
        let t = e.file_type()?;
        if named_uid(&e.file_name()).is_some() && (t.is_dir() || t.is_symlink()) {
            n += 1;
        }
    }
    Ok(n)
}

/// How many instances the node keeps state of (their UEFI variables and console log, made at
/// their first start and removed only once they are no longer here: [`Runtime::forget`]), running
/// or not: what is left of its instances after it restarts. Read without a runtime, to choose the
/// node's guest paths ([`crate::roles::guests`]).
pub fn instances_kept() -> std::io::Result<usize> {
    count_state(Path::new(PRIVATE_STATE_ROOT))
}

/// Keeps the instances' console logs small, forever.
pub async fn trim_console_logs() {
    loop {
        let r =
            tokio::task::spawn_blocking(|| crate::console::trim_all(Path::new(STATE_ROOT))).await;
        if let Err(e) = r {
            tracing::error!(error = %e, "console log trimming failed");
        }
        tokio::time::sleep(crate::console::TRIM_EVERY).await;
    }
}

/// The instance's control sockets, in the order systemd hands them to QEMU (from fd 3).
const QMP_SOCKET: &str = "qmp.sock";
const CONSOLE_SOCKET: &str = "console.sock";
const SOCKETS: [&str; 2] = [QMP_SOCKET, CONSOLE_SOCKET];

/// The descriptor QEMU gets socket `name` as (`SD_LISTEN_FDS_START` is 3).
fn socket_fd(name: &str) -> usize {
    3 + SOCKETS.iter().position(|s| *s == name).unwrap_or(0)
}

/// systemd-run's settings of the socket unit: root's sockets, in a directory of root's, gone with
/// the instance's unit.
pub fn socket_properties(uid: Uuid) -> Vec<String> {
    let mut p: Vec<String> = SOCKETS
        .iter()
        .map(|s| format!("ListenStream={CONTROL_ROOT}/{uid}/{s}"))
        .collect();
    p.extend([
        "SocketMode=0600".into(),
        "DirectoryMode=0700".into(),
        "RemoveOnStop=yes".into(),
        // Starts the instance's unit with it, and stops with it: a guest that quit is not started
        // again by the next connection.
        format!("BindsTo={}", unit(uid)),
    ]);
    p
}

/// QEMU's names for a volume's disk: block node (at most 31 characters), device, and the serial
/// number the guest sees (at most 20: `/dev/disk/by-id/virtio-<serial>`).
fn disk_names(volume: Uuid) -> (String, String, String) {
    let hex = volume.simple().to_string();
    // The end of a uid is its random part.
    (
        format!("v{}", &hex[2..]),
        format!("disk-{volume}"),
        hex[12..].to_owned(),
    )
}

fn other(m: &str) -> std::io::Error {
    std::io::Error::other(m.to_owned())
}

/// Opens `d` for QEMU: read-write, unless it is attached read-only, bypassing the host's page cache.
fn open_disk(d: &Disk) -> std::io::Result<std::fs::File> {
    // Checked before opening it too: O_DIRECT fails on some other kinds of files.
    let block = |m: std::fs::Metadata| m.file_type().is_block_device();
    if !block(std::fs::metadata(d.attachment.path())?) {
        return Err(other("a disk is not a block device"));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(!d.attachment.read_only())
        .custom_flags(rustix::fs::OFlags::DIRECT.bits() as i32)
        .open(d.attachment.path())?;
    if !block(file.metadata()?) {
        return Err(other("a disk is not a block device"));
    }
    Ok(file)
}

/// Adds `d` as a virtio disk on PCIe port `port`, its file passed in fd set `port`. Undone if it
/// fails, so that it can be tried again.
fn add_disk(q: &mut Qmp, port: usize, d: &Disk, file: &std::fs::File) -> std::io::Result<()> {
    let (node, id, serial) = disk_names(d.volume);
    // A set left by an earlier attempt could hold another volume's file.
    let _ = q.execute("remove-fd", Some(json!({ "fdset-id": port })));
    q.execute_with_fd("add-fd", Some(json!({ "fdset-id": port })), file.as_fd())?;
    let added = q.execute(
        "blockdev-add",
        Some(json!({
            "driver": "raw",
            "node-name": node,
            "read-only": d.attachment.read_only(),
            "file": {
                "driver": "host_device",
                "filename": format!("/dev/fdset/{port}"),
                "cache": { "direct": true },
            },
        })),
    );
    let mut dev = json!({
        "driver": "virtio-blk-pci",
        "bus": disk_port(port),
        "drive": node,
        "id": id,
        "serial": serial,
    });
    if d.boot {
        dev["bootindex"] = json!(0);
    }
    let r = added.and_then(|_| q.execute("device_add", Some(dev)));
    if r.is_err() {
        let _ = q.execute("blockdev-del", Some(json!({ "node-name": node })));
        let _ = q.execute("remove-fd", Some(json!({ "fdset-id": port })));
    }
    r.map(|_| ())
}

/// The limits QEMU applies to an instance's disks, by volume.
type Limited = BTreeMap<Uuid, Throttle>;

/// Sets `d`'s limits in QEMU (zeros lift them). With a burst, each limit set may be exceeded
/// `factor` times for `seconds`.
fn set_throttle(q: &mut Qmp, d: &Disk) -> std::io::Result<()> {
    let t = d.throttle;
    let (_, id, _) = disk_names(d.volume);
    // The PCI function has no block backend: its virtio device has.
    let mut args = json!({ "id": format!("/machine/peripheral/{id}/virtio-backend") });
    for (k, v) in t.fields() {
        args[k] = json!(v);
        if let Some(b) = t.burst.filter(|_| v > 0) {
            args[format!("{k}_max")] = json!(v.saturating_mul(u64::from(b.factor)));
            args[format!("{k}_max_length")] = json!(b.seconds);
        }
    }
    q.execute("block_set_io_throttle", Some(args)).map(|_| ())
}

/// Gives each of `disks` its limits where `applied` (what QEMU has: none for a disk just added)
/// differs. Returns what QEMU has now; failures go to `fail`.
fn throttle_disks(
    q: &mut Qmp,
    disks: &[&Disk],
    applied: &Limited,
    fail: &mut dyn FnMut(std::io::Error),
) -> Limited {
    let mut now = Limited::new();
    for d in disks {
        if applied.get(&d.volume) != Some(&d.throttle)
            && let Err(e) = set_throttle(q, d)
        {
            fail(e);
            continue;
        }
        now.insert(d.volume, d.throttle);
    }
    now
}

/// Makes a tap for each of the instance's interfaces, without IPv6, up, and returns their open
/// files. Each goes when its last open file is closed.
async fn open_taps(inst: &Instance) -> Result<Vec<OwnedFd>, String> {
    let uid = inst.metadata.uid;
    let mut taps = Vec::new();
    for i in 0..inst.spec.interfaces.len() {
        let name = crate::net::port_name(uid, i);
        let tun = tokio_tun::Tun::builder()
            .name(&name)
            .tap()
            .build_one()
            .map_err(|e| format!("tap {name}: {e}"))?;
        let tap = tun
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("tap {name}: {e}"))?;
        drop(tun);
        // The host has no business on it: no link-local address, no router solicitations. Best
        // effort: a host without IPv6 has no such setting.
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
        output(crate::net::IP, &["link", "set", "dev", &name, "up"])
            .await
            .map_err(|e| format!("tap {name}: {e}"))?;
        taps.push(tap);
    }
    Ok(taps)
}

/// The taps with the names of the instance's interfaces that are on the node.
fn taps_there(uid: Uuid) -> impl Iterator<Item = String> {
    (0..MAX_INTERFACES)
        .map(move |i| crate::net::port_name(uid, i))
        .filter(|name| Path::new("/sys/class/net").join(name).exists())
}

/// Adds the instance's `i`th interface, on `tap`, as a virtio card with its MAC on its PCIe port,
/// without a boot ROM.
fn add_nic(q: &mut Qmp, uid: Uuid, i: usize, tap: &OwnedFd) -> std::io::Result<()> {
    let (fd, netdev) = (format!("tap{i}"), format!("net{i}"));
    q.execute_with_fd("getfd", Some(json!({ "fdname": fd })), tap.as_fd())?;
    q.execute(
        "netdev_add",
        Some(json!({ "type": "tap", "id": netdev, "fd": fd })),
    )?;
    q.execute(
        "device_add",
        Some(json!({
            "driver": "virtio-net-pci",
            "bus": nic_port(i),
            "netdev": netdev,
            "id": format!("nic-{i}"),
            "mac": mac_of(uid, i),
            "romfile": "",
        })),
    )?;
    Ok(())
}

/// Hands `disks` and the taps of its interfaces to the paused QEMU of instance `uid` behind `q`,
/// then lets the guest run. Returns the size QEMU has for each disk, and their limits.
fn attach_and_run(
    q: &mut Qmp,
    uid: Uuid,
    disks: &[Disk],
    taps: &[OwnedFd],
) -> std::io::Result<(BTreeMap<Uuid, u64>, Limited)> {
    if disks.len() > DISK_PORTS {
        return Err(other("too many disks"));
    }
    if taps.len() > MAX_INTERFACES {
        return Err(other("too many interfaces"));
    }
    for (i, d) in disks.iter().enumerate() {
        add_disk(q, i, d, &open_disk(d)?)?;
    }
    // Before the guest runs: never without its limits.
    for d in disks.iter().filter(|d| d.throttle != Throttle::default()) {
        set_throttle(q, d)?;
    }
    let limited = disks.iter().map(|d| (d.volume, d.throttle)).collect();
    for (i, t) in taps.iter().enumerate() {
        add_nic(q, uid, i, t)?;
    }
    let sizes = disk_sizes(q, disks)?;
    q.execute("cont", None)?;
    Ok((sizes, limited))
}

/// The size QEMU has for each of `disks` it has.
fn disk_sizes(q: &mut Qmp, disks: &[Disk]) -> std::io::Result<BTreeMap<Uuid, u64>> {
    let sizes = sizes(q)?;
    Ok(disks
        .iter()
        .filter_map(|d| Some((d.volume, *sizes.get(&disk_names(d.volume).0)?)))
        .collect())
}

/// What QEMU says it has: the disk ports in use, and the volumes it has as disks. QEMU may be its
/// guest's: this only tells the agent where to try, every step is checked by QEMU itself.
fn plugged(q: &mut Qmp) -> std::io::Result<(BTreeSet<usize>, BTreeSet<Uuid>)> {
    let pci = q.execute("query-pci", None)?;
    let (mut ports, mut volumes) = (BTreeSet::new(), BTreeSet::new());
    let buses = list(Some(&pci));
    for dev in buses.iter().flat_map(devices) {
        let Some(port) = qdev_id(dev)
            .and_then(|i| i.strip_prefix("disk"))
            .and_then(|n| n.parse::<usize>().ok())
        else {
            continue;
        };
        for inner in dev.get("pci_bridge").map(devices).unwrap_or_default() {
            ports.insert(port);
            if let Some(v) = qdev_id(inner)
                .and_then(|i| i.strip_prefix("disk-"))
                .and_then(|u| Uuid::parse_str(u).ok())
            {
                volumes.insert(v);
            }
        }
    }
    Ok((ports, volumes))
}

fn list(v: Option<&serde_json::Value>) -> &[serde_json::Value] {
    v.and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn devices(bus: &serde_json::Value) -> &[serde_json::Value] {
    list(bus.get("devices"))
}

fn qdev_id(dev: &serde_json::Value) -> Option<&str> {
    dev.get("qdev_id").and_then(serde_json::Value::as_str)
}

/// The size QEMU gives each of our disks, by block node.
fn sizes(q: &mut Qmp) -> std::io::Result<HashMap<String, u64>> {
    let nodes = q.execute("query-named-block-nodes", Some(json!({ "flat": true })))?;
    Ok(list(Some(&nodes))
        .iter()
        .filter_map(|n| {
            let name = n.get("node-name")?.as_str()?;
            let size = n.pointer("/image/virtual-size")?.as_u64()?;
            Some((name.to_owned(), size))
        })
        .collect())
}

/// A failure to update a running instance's disks, and whether it was QEMU's (then QEMU is not
/// asked again for a while) or the node's.
struct Failure {
    error: std::io::Error,
    qemu: bool,
}

/// Gives the running guest behind `q` those of `disks` it does not have, on free ports, then
/// grows those whose device grew, and sets the limits of those whose limits are not `applied`. One
/// disk that fails does not hold back the others. Returns, for each disk, the size it is known to
/// have (QEMU's, or the node's when the device is no larger than what QEMU has), the limits QEMU
/// has, and the first failure.
fn update_disks(
    q: &mut Qmp,
    disks: &[Disk],
    mut applied: Limited,
) -> std::io::Result<(BTreeMap<Uuid, u64>, Limited, Option<Failure>)> {
    let (mut used, have) = plugged(q)?;
    let sizes = sizes(q)?;
    let mut known = BTreeMap::new();
    let mut failure: Option<Failure> = None;
    // The first failure is told; it is QEMU's if any was.
    let mut fail = |error, qemu: bool| match &mut failure {
        Some(f) => f.qemu |= qemu,
        None => failure = Some(Failure { error, qemu }),
    };
    let mut present: Vec<&Disk> = disks.iter().filter(|d| have.contains(&d.volume)).collect();
    for d in disks.iter().filter(|d| !have.contains(&d.volume)) {
        // The ports in use are what QEMU says.
        let Some(port) = (0..DISK_PORTS).find(|p| !used.contains(p)) else {
            fail(other("no free disk slot"), true);
            break;
        };
        let file = match open_disk(d) {
            Ok(f) => f,
            Err(e) => {
                fail(e, false);
                continue;
            }
        };
        match add_disk(q, port, d, &file) {
            Ok(()) => {
                used.insert(port);
                applied.insert(d.volume, Throttle::default());
                present.push(d);
            }
            Err(e) => fail(e, true),
        }
    }
    let limited = throttle_disks(q, &present, &applied, &mut |e| fail(e, true));
    for d in disks.iter().filter(|d| have.contains(&d.volume)) {
        let (node, _, _) = disk_names(d.volume);
        let Some(&had) = sizes.get(&node) else {
            fail(other("QEMU does not say how large a disk is"), true);
            continue;
        };
        if had >= d.size {
            continue;
        }
        let actual = match std::fs::File::open(d.attachment.path())
            .and_then(|mut f| f.seek(SeekFrom::End(0)))
        {
            Ok(a) => a,
            Err(e) => {
                fail(e, false);
                continue;
            }
        };
        if actual <= had {
            // The device is not larger yet: nothing to give until the node reports more.
            known.insert(d.volume, d.size);
            continue;
        }
        if let Err(e) = q.execute(
            "block_resize",
            Some(json!({ "node-name": node, "size": actual })),
        ) {
            fail(e, true);
        }
    }
    match disk_sizes(q, disks) {
        Ok(sizes) => {
            for (v, size) in sizes {
                let k = known.entry(v).or_default();
                *k = (*k).max(size);
            }
        }
        Err(e) => fail(e, true),
    }
    Ok((known, limited, failure))
}

/// The unit's settings. Pure function of validated fields and the configuration, for testing.
pub fn properties(inst: &Instance) -> Vec<String> {
    let uid = inst.metadata.uid;
    let guest = inst.spec.memory_mib.saturating_mul(MIB);
    // QEMU itself: page tables, device emulation, buffers.
    let memory = guest.saturating_add(256 * MIB).saturating_add(guest / 16);
    // QEMU's own threads, its disk I/O workers and each vCPU's.
    let tasks = 32 + IO_WORKERS + 4 * u64::from(inst.spec.vcpus);
    let mut p = vec![
        format!("Description=Torngat instance {uid}"),
        "SupplementaryGroups=kvm".into(),
        // Its state is read-only but for its two files (made by [`init_properties`]' unit): it
        // cannot make any file.
        format!("ReadOnlyPaths={}", state_dir(uid)),
        format!(
            "ReadWritePaths={} {}",
            uefi_vars(uid),
            unit_console_log(uid)
        ),
        // Resources.
        format!("MemoryMax={memory}"),
        "MemorySwapMax=0".into(),
        format!("TasksMax={tasks}"),
        // Its vCPUs and half a CPU for QEMU's own work.
        format!("CPUQuota={}%", 100 * u64::from(inst.spec.vcpus) + 50),
        // Its messages in the journal, all of one priority: the limit slows a flood by a QEMU
        // taken over by its guest, it does not prevent it (a line can be long).
        "SyslogLevelPrefix=no".into(),
        format!("LogRateLimitIntervalSec={LOG_INTERVAL}"),
        format!("LogRateLimitBurst={LOG_BURST}"),
        // Devices: a /dev of its own (null, zero, random, ..., no shared /dev/shm) and /dev/kvm.
        "BindPaths=/dev/kvm".into(),
        "DevicePolicy=closed".into(),
        "DeviceAllow=/dev/kvm rw".into(),
    ];
    p.extend(state_properties(uid));
    p.extend([
        // When the node shuts down, its guest is asked to shut down before QEMU is stopped.
        format!("Before={GUESTS_UNIT}"),
        // The agent decides about restarts.
        "Restart=no".into(),
        format!("TimeoutStopSec={}", KILL_AFTER.as_secs()),
    ]);
    p
}

/// `systemd-run`'s arguments for the instance's units (QEMU paused, see [`args`]).
pub fn unit_command(inst: &Instance, cfg: &QemuConfig) -> Vec<String> {
    let uid = inst.metadata.uid;
    let mut cmd = vec![cfg.qemu.clone()];
    cmd.extend(args(inst, cfg));
    run_args(
        &unit(uid),
        &[],
        &socket_properties(uid),
        &properties(inst),
        cmd,
    )
}

/// `systemd-run`'s arguments for unit `name` in the instances' slice.
fn run_args(
    name: &str,
    flags: &[&str],
    socket: &[String],
    props: &[String],
    cmd: Vec<String>,
) -> Vec<String> {
    let mut run: Vec<String> = vec![
        format!("--unit={name}"),
        format!("--slice={SLICE}"),
        "--collect".into(),
        "--quiet".into(),
        "--service-type=exec".into(),
    ];
    run.extend(flags.iter().map(|f| (*f).to_owned()));
    run.extend(socket.iter().map(|p| format!("--socket-property={p}")));
    run.extend(props.iter().map(|p| format!("--property={p}")));
    run.push("--".into());
    run.extend(cmd);
    run
}

/// The settings of the short unit that makes an instance's two files at its first start, as its own
/// user (the agent writes nothing in the instance's directories): its UEFI variables, copied from
/// the template then renamed (an interrupted copy is not taken for the file), and its console log.
pub fn init_properties(uid: Uuid) -> Vec<String> {
    short_properties(uid, "first start")
}

/// The settings of the short units that write in an instance's state directory, as its user.
fn short_properties(uid: Uuid, what: &str) -> Vec<String> {
    let mut p = vec![
        format!("Description=Torngat instance {uid}: {what}"),
        format!("RuntimeMaxSec={}", INIT_TIMEOUT.as_secs()),
        // Under the empty, read-only /var of `state_properties`.
        format!("ReadWritePaths={}", state_dir(uid)),
    ];
    p.extend(state_properties(uid));
    p
}

/// How long the first-start unit may take.
const INIT_TIMEOUT: Duration = Duration::from_secs(30);

/// The short unit that empties a deleted instance's state directory, as the instance's user: the
/// agent has no `CAP_DAC_OVERRIDE` to remove another user's files. Its directory is then empty,
/// and the agent removes it (its parent is root's).
fn forget_unit(uid: Uuid) -> String {
    format!("{UNIT_PREFIX}forget-{uid}.service")
}

/// The settings of [`forget_unit`]: the instance's state, as its other units have it.
pub fn forget_properties(uid: Uuid) -> Vec<String> {
    short_properties(uid, "its state removed")
}

/// The command of [`forget_unit`] (`dir`: [`state_dir`]): everything in the directory, not
/// following links (`find` never does, and its start is the real directory, not the link to it).
fn forget_command(dir: String) -> Vec<String> {
    vec![
        "/usr/bin/find".into(),
        dir,
        "-mindepth".into(),
        "1".into(),
        "-delete".into(),
    ]
}

/// The command of [`init_properties`]' unit. The console log's mode is set each time it runs, so
/// that a log of another mode is given [`CONSOLE_LOG_MODE`] again ([`state_made`]).
fn init_command(uid: Uuid, cfg: &QemuConfig) -> Vec<String> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        format!(
            r#"test -e "$1" || {{ cp --no-preserve=mode "$0" "$1.tmp" && mv "$1.tmp" "$1"; }}; test -e "$2" || : >"$2"; chmod {CONSOLE_LOG_MODE:04o} "$2""#
        ),
        cfg.firmware_vars.clone(),
        uefi_vars(uid),
        unit_console_log(uid),
    ]
}

/// Whether the instance's two files are there (regular files, the console log with
/// [`CONSOLE_LOG_MODE`]: one of another mode is made again), or `Err` if something else is in
/// their place.
fn state_made(uid: Uuid) -> Result<bool, String> {
    files_made(&uefi_vars(uid), &unit_console_log(uid))
}

/// [`state_made`] for the UEFI variables `vars` and the console log `log`.
fn files_made(vars: &str, log: &str) -> Result<bool, String> {
    use std::os::unix::fs::PermissionsExt;
    let mut made = true;
    for f in [vars, log] {
        match std::fs::symlink_metadata(f) {
            Ok(m) if m.file_type().is_file() => {
                if f == log && m.permissions().mode() & 0o7777 != CONSOLE_LOG_MODE {
                    made = false;
                }
            }
            Ok(_) => {
                return Err(format!(
                    "{f} is not a file: the instance's state was changed"
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => made = false,
            Err(e) => return Err(format!("{f}: {e}")),
        }
    }
    Ok(made)
}

/// What a unit that runs untrusted input is allowed, for QEMU and qemu-img: no network, no
/// privileges, and little of the host.
///
/// Its network part does not close a Unix socket at a path (the name resolver's, in /run): both
/// units also have an empty `/run` (`TemporaryFileSystem=/run:ro`). Hiding sockets one by one does
/// not hold for a unit's life: a path made after its start, or made again, is not hidden. No
/// `ReadOnlyPaths=/run` beside it: systemd then drops the empty one.
pub(crate) fn confined() -> Vec<String> {
    let mut p = sandbox();
    p.extend([
        // Network: none for the unit itself; the agent hands QEMU the taps of its interfaces
        // over QMP.
        "PrivateNetwork=yes".into(),
        "IPAddressDeny=any".into(),
        "RestrictAddressFamilies=AF_UNIX".into(),
    ]);
    p
}

/// [`confined`] without its network part, for units that need another.
pub(crate) fn sandbox() -> Vec<String> {
    vec![
        "PrivateIPC=yes".into(),
        // Privileges.
        "CapabilityBoundingSet=".into(),
        "AmbientCapabilities=".into(),
        "NoNewPrivileges=yes".into(),
        "RestrictNamespaces=yes".into(),
        "RestrictRealtime=yes".into(),
        "LockPersonality=yes".into(),
        // KVM only: QEMU never generates code.
        "MemoryDenyWriteExecute=yes".into(),
        "SystemCallArchitectures=native".into(),
        "KeyringMode=private".into(),
        // What it sees of the host.
        "ProtectSystem=strict".into(),
        "ProtectHome=yes".into(),
        "PrivateTmp=yes".into(),
        "ProtectProc=invisible".into(),
        "ProcSubset=pid".into(),
        "ProtectKernelTunables=yes".into(),
        "ProtectKernelModules=yes".into(),
        "ProtectKernelLogs=yes".into(),
        "ProtectControlGroups=yes".into(),
        "ProtectClock=yes".into(),
        "ProtectHostname=yes".into(),
        // The system's buses: nothing to ask systemd or others for.
        "InaccessiblePaths=-/run/dbus -/run/systemd/private -/run/systemd/io.systemd.ManagedOOM"
            .into(),
    ]
}

/// Disk slots: one per disk an instance can have (its data disks and boot disk), so that disks can
/// be added to a running guest.
const DISK_PORTS: usize = MAX_DISKS + 1;

/// The PCIe port of the `i`th disk slot.
fn disk_port(i: usize) -> String {
    format!("disk{i}")
}

/// The PCIe port of the `i`th interface.
fn nic_port(i: usize) -> String {
    format!("nic{i}")
}

/// QEMU command line for an instance. Pure function of validated fields and the configuration,
/// for testing.
pub fn args(inst: &Instance, cfg: &QemuConfig) -> Vec<String> {
    let uid = inst.metadata.uid;
    let mut args: Vec<String> = vec![
        "-name".into(),
        format!("guest={uid},debug-threads=on"),
        "-uuid".into(),
        uid.hyphenated().to_string(),
        "-machine".into(),
        "q35,accel=kvm".into(),
        "-cpu".into(),
        "host".into(),
        "-smp".into(),
        inst.spec.vcpus.to_string(),
        "-m".into(),
        format!("{}M", inst.spec.memory_mib),
        "-nodefaults".into(),
        "-no-user-config".into(),
        // Disk I/O workers: QEMU's default (64) and its other threads would pass the unit's
        // task limit under a burst of I/O, and QEMU aborts when it cannot make a thread.
        "-object".into(),
        format!("main-loop,id=main-loop,thread-pool-min=0,thread-pool-max={IO_WORKERS}"),
        // UEFI only.
        "-drive".into(),
        format!(
            "if=pflash,format=raw,unit=0,readonly=on,file={}",
            cfg.firmware
        ),
        "-drive".into(),
        format!("if=pflash,format=raw,unit=1,file={}", uefi_vars(uid)),
        "-display".into(),
        "none".into(),
        "-chardev".into(),
        // Kept in the log whether or not the agent is connected.
        format!(
            "socket,id=console,fd={},server=on,wait=off,logfile={},logappend=on",
            socket_fd(CONSOLE_SOCKET),
            unit_console_log(uid)
        ),
        "-serial".into(),
        "chardev:console".into(),
        "-chardev".into(),
        format!(
            "socket,id=qmp,fd={},server=on,wait=off",
            socket_fd(QMP_SOCKET)
        ),
        "-object".into(),
        "monitor-qmp,id=qmp-monitor,chardev=qmp".into(),
        // Paused until the agent has given it its disks.
        "-S".into(),
        "-boot".into(),
        "strict=on".into(),
        "-sandbox".into(),
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny".into(),
    ];
    for i in 0..DISK_PORTS {
        args.push("-device".into());
        args.push(format!(
            "pcie-root-port,id={},chassis={}",
            disk_port(i),
            i + 1
        ));
    }
    // SMBIOS: our names, and the tag that has cloud-init use the node's metadata service.
    if !inst.spec.interfaces.is_empty() {
        for s in crate::metadata::SMBIOS {
            args.push("-smbios".into());
            args.push((*s).into());
        }
    }
    for i in 0..inst.spec.interfaces.len() {
        args.push("-device".into());
        args.push(format!(
            "pcie-root-port,id={},chassis={}",
            nic_port(i),
            DISK_PORTS + i + 1
        ));
    }
    args
}

/// Runs `cmd`; its output, or why it failed.
async fn output(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = tokio::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| format!("{cmd}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{cmd} {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Effective uid of this process, from /proc (no unsafe code).
fn effective_uid() -> std::io::Result<u32> {
    let s = std::fs::read_to_string("/proc/self/status")?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| std::io::Error::other("cannot read effective uid"))
}

/// Unit states in which QEMU may still run.
fn running_state(s: &str) -> bool {
    matches!(s, "active" | "activating" | "reloading" | "deactivating")
}

impl QemuRuntime {
    pub fn new(cfg: QemuConfig) -> Self {
        Self {
            cfg,
            started: Arc::default(),
            unsettled: Arc::default(),
            unlisted: Arc::default(),
            given: Arc::default(),
            limited: Arc::default(),
            failing: Arc::default(),
        }
    }

    async fn show(&self, uid: Uuid, property: &str) -> Result<String, String> {
        let p = format!("--property={property}");
        let out = output(SYSTEMCTL, &["show", &p, "--value", &unit(uid)]).await?;
        Ok(out.trim().to_owned())
    }

    fn started_set(&self) -> std::sync::MutexGuard<'_, HashSet<Uuid>> {
        self.started.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn failing_map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Failing>> {
        self.failing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last failure, if QEMU is not to be asked again yet.
    fn held_off(&self, uid: Uuid) -> Result<(), String> {
        match self.failing_map().get(&uid) {
            Some((until, _, e)) if Instant::now() < *until => Err(e.clone()),
            _ => Ok(()),
        }
    }

    /// Records that QEMU failed: it is asked again after a wait that doubles each time.
    fn failed(&self, uid: Uuid, e: String) -> String {
        let mut m = self.failing_map();
        let now = Instant::now();
        // Doubled while it keeps failing; from the start again after a long quiet time.
        let last = m.get(&uid);
        let recent = last.filter(|(until, ..)| now < *until + backoff::FAILED_MAX);
        let wait = backoff::after_failure(recent.map(|(_, w, _)| *w));
        m.insert(uid, (now + wait, wait, e.clone()));
        e
    }

    fn given_map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, BTreeMap<Uuid, u64>>> {
        self.given.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn limited_map(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Limited>> {
        self.limited.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unlisted_at(&self) -> std::sync::MutexGuard<'_, (Option<Instant>, Option<Instant>)> {
        self.unlisted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that what runs could not be listed at `now`. Whether to log it: at most once per
    /// [`SAY_EVERY`], also when a list succeeded in between.
    fn not_listed(&self, now: Instant) -> bool {
        let mut at = self.unlisted_at();
        at.0.get_or_insert(now);
        spaced(&mut at.1, now, SAY_EVERY)
    }

    async fn is_running(&self, uid: Uuid) -> Result<bool, String> {
        Ok(running_state(&self.show(uid, "ActiveState").await?))
    }

    /// Runs `f` on a QMP session with the instance's QEMU, within `timeout`.
    ///
    /// Nothing is sent unless the other end is this unit's main process (see [`Self::connect_own`]).
    async fn qmp<T: Send + 'static>(
        &self,
        uid: Uuid,
        timeout: Duration,
        f: impl FnOnce(&mut Qmp) -> std::io::Result<T> + Send + 'static,
    ) -> std::io::Result<T> {
        let (stream, main) = self.connect_own(uid, QMP_SOCKET).await?;
        let stream = stream.into_std()?;
        let session = tokio::task::spawn_blocking(move || {
            let mut q = Qmp::new(stream, main, QMP_TIMEOUT, timeout)?;
            f(&mut q)
        });
        tokio::time::timeout(timeout, session)
            .await
            .map_err(|_| std::io::Error::other("qmp timed out"))?
            .map_err(std::io::Error::other)?
    }

    /// Connects to one of the instance's sockets. Refused unless the other end is this unit's main
    /// process (also returned) and not root: the sockets of instances started by an older version
    /// are in a directory of the instance's user, where a QEMU taken over by its guest could put
    /// another process's socket.
    async fn connect_own(&self, uid: Uuid, name: &str) -> std::io::Result<(UnixStream, i32)> {
        let main: i32 = self
            .show(uid, "MainPID")
            .await
            .map_err(std::io::Error::other)?
            .parse()
            .map_err(|_| std::io::Error::other("no main process"))?;
        // Not connected to at all while QEMU is not running: a connection to the socket of a
        // stopped unit could start it again.
        if main <= 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "not running",
            ));
        }
        let connect = async |path: String| {
            tokio::time::timeout(QMP_TIMEOUT, UnixStream::connect(path))
                .await
                .map_err(|_| std::io::Error::other("cannot connect"))?
        };
        let stream = match connect(format!("{CONTROL_ROOT}/{uid}/{name}")).await {
            // Started by an older version: its own socket. TODO: drop once no node runs those.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                connect(format!("{RUNTIME_ROOT}/{uid}/{name}")).await?
            }
            r => r?,
        };
        // The peer is whoever last listened on the socket: systemd made it, QEMU listens on it
        // again when it starts (seen on QEMU 11.1: its pid and user), so until then this refuses.
        let peer = rustix::net::sockopt::socket_peercred(&stream)?;
        if peer.pid.as_raw_nonzero().get() != main || peer.uid.is_root() {
            return Err(std::io::Error::other(
                "the socket is not the instance's own",
            ));
        }
        Ok((stream, main))
    }

    /// QEMU's run state (e.g. `prelaunch` before the guest was let run, `running`).
    async fn status(&self, uid: Uuid) -> std::io::Result<String> {
        self.qmp(uid, QMP_TIMEOUT, |q| {
            let r = q.execute("query-status", None)?;
            Ok(r.get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned())
        })
        .await
    }

    async fn wait_gone(&self, uid: Uuid, timeout: Duration) -> Result<bool, String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if !self.is_running(uid).await? {
                return Ok(true);
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// The last lines QEMU wrote, from the journal.
    async fn log_tail(&self, uid: Uuid) -> String {
        let out = output(
            JOURNALCTL,
            &[
                "--unit",
                &unit(uid),
                "--lines=5",
                "--output=cat",
                "--no-pager",
            ],
        )
        .await
        .unwrap_or_default();
        out.lines().collect::<Vec<_>>().join(" | ")
    }

    /// Stops the instance's guest: asked first, then QEMU stopped.
    async fn halt(&self, uid: Uuid) -> Result<(), String> {
        if !self.is_running(uid).await? {
            return Ok(());
        }
        // Ask the guest, then systemd (which waits until it is stopped).
        let _ = self
            .qmp(uid, QMP_TIMEOUT, |q| q.execute("system_powerdown", None))
            .await;
        if self.wait_gone(uid, self.cfg.stop_timeout).await? {
            return Ok(());
        }
        match self.stop_unit(uid).await {
            // It may have gone meanwhile.
            Err(e) if self.is_running(uid).await? => Err(e),
            _ => Ok(()),
        }
    }

    /// Asks every running instance's guest to shut down, all at once, and waits for them (at most
    /// [`QemuConfig::stop_timeout`]): what the node does when it shuts down. It stops no unit:
    /// systemd stops those left right after (their stop waits for this). Paused guests are not
    /// asked (they would not answer). Returns the instances still running, and why.
    pub async fn stop_all(&self) -> Vec<(Uuid, String)> {
        let units = match self.list_units().await {
            Ok(u) => u,
            Err(e) => return vec![(Uuid::nil(), e)],
        };
        let mut set = tokio::task::JoinSet::new();
        for instance in units {
            let rt = self.clone();
            set.spawn(async move {
                let asked = rt
                    .qmp(instance, QMP_TIMEOUT, |q| {
                        let r = q.execute("query-status", None)?;
                        if r.get("running").and_then(serde_json::Value::as_bool) != Some(true) {
                            return Ok(false);
                        }
                        q.execute("system_powerdown", None).map(|_| true)
                    })
                    .await;
                let r = match asked {
                    Ok(true) => match rt.wait_gone(instance, rt.cfg.stop_timeout).await {
                        Ok(true) => Ok(()),
                        Ok(false) => Err("its guest did not shut down in time".to_owned()),
                        Err(e) => Err(e),
                    },
                    Ok(false) => Err("its guest is paused".to_owned()),
                    Err(e) => Err(format!("cannot ask its guest: {e}")),
                };
                (instance, r)
            });
        }
        let mut left = Vec::new();
        while let Some(r) = set.join_next().await {
            match r {
                Ok((_, Ok(()))) => {}
                Ok((uid, Err(e))) => left.push((uid, e)),
                Err(e) => left.push((Uuid::nil(), e.to_string())),
            }
        }
        left
    }

    /// The instances whose units run.
    async fn list_units(&self) -> Result<Vec<Uuid>, String> {
        let pattern = format!("{UNIT_PREFIX}*.service");
        let out = output(
            SYSTEMCTL,
            &[
                "list-units",
                "--all",
                "--type=service",
                "--plain",
                "--no-legend",
                "--no-pager",
                &pattern,
            ],
        )
        .await?;
        Ok(parse_units(&out))
    }

    /// Removes whatever taps of the instance are there (QEMU, once taken over, can make them
    /// outlive it). Only while it does not run. Returns whether their names are its own to use:
    /// while an instance runs whose interfaces have the same names, they are that one's, and
    /// nothing is removed. The names of the units say what runs, also after the agent restarted.
    async fn remove_taps(&self, uid: Uuid) -> Result<bool, String> {
        if taps_there(uid).next().is_none() {
            return Ok(true);
        }
        let running = self.list_units().await?;
        if running.iter().any(|o| crate::net::same_ports(*o, uid)) {
            return Ok(false);
        }
        for name in taps_there(uid) {
            output(crate::net::IP, &["link", "del", "dev", &name])
                .await
                .map_err(|e| format!("tap {name}: {e}"))?;
        }
        Ok(true)
    }

    /// Stops the unit: systemd sends SIGTERM, then SIGKILL after [`KILL_AFTER`].
    async fn stop_unit(&self, uid: Uuid) -> Result<(), String> {
        // The socket first: it would start the instance again on a connection (none for those
        // started by an older version).
        let _ = output(SYSTEMCTL, &["stop", &socket_unit(uid)]).await;
        output(SYSTEMCTL, &["stop", &unit(uid)]).await.map(|_| ())
    }
}

/// Where the kernel's control groups are (cgroup v2).
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Where the agent reads its own control group: it must be one of the host's hierarchy.
const OWN_CGROUP: &str = "/proc/self/cgroup";

/// The most control groups read under the VM slice: more is an error (the slice is not read
/// whole, so it is not taken for empty).
const MAX_CGROUPS: usize = 100_000;

/// The longest the stop of the VM units, or of the slice, may take before the sweep reads the
/// slice anyway (systemd kills a unit [`KILL_AFTER`] after its stop began).
const UNITS_STOP_TIMEOUT: Duration = Duration::from_secs(120);

/// The forced sweep's steps on the node ([`crate::sweep`]), through systemd: the agent has no
/// `CAP_KILL` and does not see the guests' processes. Every running guest, as systemd lists the
/// units, is asked to shut down (as at the node's shutdown: [`QemuRuntime::stop_all`]); then every
/// `torngat-vm-*` unit is stopped (the instances' and their helpers'), then [`SLICE`]; then the
/// processes left in the slice are read from the kernel (`cgroup.procs` of the slice's control
/// group and every one below it). The slice's control group is the one systemd names before the
/// stop; derived from its name only when systemd answers that it has none.
#[derive(Debug, Clone)]
pub struct SystemdSweep {
    /// `systemctl`, and arguments before its own (tests).
    systemctl: Vec<String>,
    /// The root of the control groups: it must be cgroup v2 (`cgroup.controllers`).
    root: std::path::PathBuf,
    /// The agent's own control group ([`OWN_CGROUP`]).
    own: std::path::PathBuf,
    /// The slice's control group as found before the last stop, until the read after it.
    found: Arc<Mutex<Option<Result<std::path::PathBuf, String>>>>,
}

impl Default for SystemdSweep {
    fn default() -> Self {
        Self::at(&[SYSTEMCTL], Path::new(CGROUP_ROOT), Path::new(OWN_CGROUP))
    }
}

/// What systemd says of the VM slice.
#[derive(Debug, Default, PartialEq, Eq)]
struct SliceShown {
    /// `ControlGroup`: empty when the slice is not active.
    control_group: String,
    /// `ActiveState`.
    active: String,
    /// `LoadState`.
    load: String,
}

impl SliceShown {
    /// systemd has no such unit loaded.
    fn absent(&self) -> bool {
        self.load == "not-found"
    }

    /// The slice runs nothing: inactive, or not loaded.
    fn stopped(&self) -> bool {
        self.active == "inactive" || self.absent()
    }
}

impl SystemdSweep {
    /// With `systemctl` (a program and arguments before its own), the control groups under
    /// `root` and the agent's own read from `own` (tests).
    pub fn at(systemctl: &[&str], root: &Path, own: &Path) -> Self {
        Self {
            systemctl: systemctl.iter().map(|s| (*s).to_owned()).collect(),
            root: root.to_path_buf(),
            own: own.to_path_buf(),
            found: Arc::default(),
        }
    }

    /// `systemctl <args>`, bounded by [`UNITS_STOP_TIMEOUT`]: its output.
    async fn systemctl(&self, args: &[&str]) -> Result<String, String> {
        let (program, before) = self.systemctl.split_first().ok_or("no systemctl to run")?;
        let mut all: Vec<&str> = before.iter().map(String::as_str).collect();
        all.extend(args);
        tokio::time::timeout(UNITS_STOP_TIMEOUT, output(program, &all))
            .await
            .map_err(|_| format!("systemctl {} did not end in time", args.join(" ")))?
    }

    /// What systemd says of [`SLICE`]: an error unless it names its active and load states.
    async fn show_slice(&self) -> Result<SliceShown, String> {
        let text = self
            .systemctl(&[
                "show",
                "--property=ControlGroup,ActiveState,LoadState",
                SLICE,
            ])
            .await?;
        let mut shown = SliceShown::default();
        for line in text.lines() {
            match line.split_once('=') {
                Some(("ControlGroup", v)) => v.clone_into(&mut shown.control_group),
                Some(("ActiveState", v)) => v.clone_into(&mut shown.active),
                Some(("LoadState", v)) => v.clone_into(&mut shown.load),
                _ => {}
            }
        }
        if shown.active.is_empty() || shown.load.is_empty() {
            return Err(format!("systemd does not say whether {SLICE} runs"));
        }
        Ok(shown)
    }

    /// The slice's control group under [`Self::root`]: the one systemd names (`/…/SLICE`, every
    /// part a name), or, when it names none, the one its name gives ([`slice_cgroup`]).
    fn slice_group(&self, shown: &SliceShown) -> Result<std::path::PathBuf, String> {
        if shown.control_group.is_empty() {
            return Ok(self.root.join(slice_cgroup(SLICE)));
        }
        let rel = shown
            .control_group
            .strip_prefix('/')
            .filter(|rel| {
                let parts: Vec<&str> = rel.split('/').collect();
                parts.last() == Some(&SLICE)
                    && parts
                        .iter()
                        .all(|p| !p.is_empty() && *p != "." && *p != ".." && !p.contains('\0'))
            })
            .ok_or_else(|| format!("systemd names a control group for {SLICE} that is not one"))?;
        Ok(self.root.join(rel))
    }

    /// The slice's control group, from systemd, before the stop.
    async fn find_slice(&self) -> Result<(std::path::PathBuf, bool), String> {
        let shown = self.show_slice().await?;
        Ok((self.slice_group(&shown)?, shown.absent()))
    }
}

impl crate::sweep::Sweeper for SystemdSweep {
    fn ask_guests(&self, grace: Duration) -> crate::sweep::Step<'_, ()> {
        Box::pin(async move {
            let rt = QemuRuntime::new(QemuConfig {
                stop_timeout: grace,
                ..Default::default()
            });
            for (instance, e) in rt.stop_all().await {
                tracing::warn!(%instance, reason = %e, "a guest did not shut down: its unit is stopped");
            }
        })
    }

    fn stop_units(&self) -> crate::sweep::Step<'_, Result<(), String>> {
        Box::pin(async move {
            // Where the slice's processes are, while systemd still names it.
            let found = self.find_slice().await;
            let absent = matches!(found, Ok((_, true)));
            *self.found.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(found.map(|(group, _)| group));
            // Every unit of the pattern systemd has loaded, whatever the node's own state says:
            // the instances' units, their sockets, and their helper units.
            let units = self.systemctl(&["stop", &format!("{UNIT_PREFIX}*")]).await;
            // Then the slice, with whatever else runs in it; one systemd does not have is not
            // stopped (and not an error).
            let slice = if absent {
                Ok(String::new())
            } else {
                self.systemctl(&["stop", SLICE]).await
            };
            units.and(slice).map(|_| ())
        })
    }

    fn left(&self) -> crate::sweep::Step<'_, std::io::Result<usize>> {
        Box::pin(async move {
            let found = self
                .found
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let group = match found {
                Some(found) => found,
                None => self.find_slice().await.map(|(group, _)| group),
            }
            .map_err(std::io::Error::other)?;
            // A group that is not there is empty only when systemd says the slice runs nothing.
            let stopped = self
                .show_slice()
                .await
                .map_err(std::io::Error::other)?
                .stopped();
            let (root, own) = (self.root.clone(), self.own.clone());
            tokio::task::spawn_blocking(move || {
                host_hierarchy(&root, &own)?;
                processes_in(&root, &group, stopped)
            })
            .await
            .map_err(std::io::Error::other)?
        })
    }
}

/// Whether the agent sees the host's hierarchy at `root`: its own control group (`own`, as
/// `/proc/self/cgroup` gives it) is a cgroup v2 one (`0::/…`), not the root of a namespace (`/`)
/// nor outside it (`/..`), and is there under `root`. Otherwise the slice would be read in some
/// other tree, where it is not: never taken for empty.
fn host_hierarchy(root: &Path, own: &Path) -> std::io::Result<()> {
    let text = std::fs::read_to_string(own)?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| std::io::Error::other("not in a cgroup v2 hierarchy"))?;
    let rel = path
        .strip_prefix('/')
        .filter(|rel| !rel.is_empty() && !rel.split('/').any(|p| p == ".." || p.is_empty()))
        .ok_or_else(|| {
            std::io::Error::other("the agent's control group is a namespace's, not the host's")
        })?;
    if !root.join(rel).join("cgroup.procs").try_exists()? {
        return Err(std::io::Error::other(
            "the agent's control group is not under the hierarchy read",
        ));
    }
    Ok(())
}

/// The control group of systemd slice `slice`, under the root: each `-` of its name is a level
/// (`a-b.slice` is in `a.slice`).
pub(crate) fn slice_cgroup(slice: &str) -> std::path::PathBuf {
    let stem = slice.strip_suffix(".slice").unwrap_or(slice);
    let mut path: std::path::PathBuf = stem
        .match_indices('-')
        .map(|(i, _)| format!("{}.slice", &stem[..i]))
        .collect();
    path.push(slice);
    path
}

/// How many processes are in control group `cgroup` and every one below it, from their
/// `cgroup.procs`, under the cgroup v2 hierarchy at `root`. `cgroup` not there holds none only
/// when `missing_is_empty` (systemd says the slice runs nothing), else it is an error; a group
/// below it that goes while read holds none (the kernel does not remove one that holds a
/// process). `root` that is not a cgroup v2 hierarchy, a file that cannot be read, or more than
/// [`MAX_CGROUPS`] groups is an error.
pub(crate) fn processes_in(
    root: &Path,
    cgroup: &Path,
    missing_is_empty: bool,
) -> std::io::Result<usize> {
    if !root.join("cgroup.controllers").try_exists()? {
        return Err(std::io::Error::other(format!(
            "{} is not a cgroup v2 hierarchy",
            root.display()
        )));
    }
    if !cgroup.try_exists()? {
        return if missing_is_empty {
            Ok(0)
        } else {
            Err(std::io::Error::other(
                "the VM slice's control group is not there, and systemd does not say it stopped",
            ))
        };
    }
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let (mut groups, mut found) = (vec![cgroup.to_path_buf()], 0);
    let mut seen = 0;
    while let Some(group) = groups.pop() {
        seen += 1;
        if seen > MAX_CGROUPS {
            return Err(std::io::Error::other(
                "too many control groups in the VM slice",
            ));
        }
        match std::fs::read_to_string(group.join("cgroup.procs")) {
            Ok(procs) => found += procs.lines().filter(|l| !l.trim().is_empty()).count(),
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(e),
        }
        let entries = match std::fs::read_dir(&group) {
            Ok(entries) => entries,
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(e),
        };
        for e in entries {
            let e = e?;
            match e.file_type() {
                Ok(t) if t.is_dir() => groups.push(e.path()),
                Ok(_) => {}
                Err(e) if gone(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(found)
}

impl Runtime for QemuRuntime {
    fn kind(&self) -> Option<RuntimeKind> {
        Some(RuntimeKind::Qemu)
    }

    fn instances_kept(&self) -> std::io::Result<usize> {
        instances_kept()
    }

    fn keeps_state(&self, uid: Uuid) -> bool {
        Path::new(&state_dir(uid)).try_exists().unwrap_or(true)
    }

    async fn console(
        &self,
        uid: Uuid,
    ) -> Result<Box<dyn crate::hub::ConsoleIo>, crate::hub::AttachError> {
        use crate::hub::AttachError;
        match self.connect_own(uid, CONSOLE_SOCKET).await {
            Ok((stream, _)) => Ok(Box::new(stream)),
            // Started by an older version, with its console in a file only.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(AttachError::NoConsole),
            Err(e) => Err(AttachError::Failed(format!("console: {e}"))),
        }
    }

    async fn console_output(&self, uid: Uuid, max: u64) -> Result<Vec<u8>, String> {
        let path = console_log(uid);
        tokio::task::spawn_blocking(move || crate::console::tail(Path::new(&path), max))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }

    async fn start(&self, inst: &Instance, disks: &[Disk]) -> Result<(), String> {
        let uid = inst.metadata.uid;
        if let Some(c) = inst
            .spec
            .capabilities
            .iter()
            .find(|c| !SUPPORTED.contains(c))
        {
            return Err(format!("capability {c:?} is not available on this node"));
        }
        // Defense in depth: the controller validated the spec, but this process spends real
        // resources on it.
        inst.spec.validate().map_err(|e| e.to_string())?;
        if effective_uid().map_err(|e| e.to_string())? != 0 {
            return Err("instances need the agent to run as root".into());
        }
        if self.is_running(uid).await? {
            return Ok(());
        }
        for f in [&self.cfg.firmware, &self.cfg.firmware_vars] {
            if !Path::new(f).is_file() {
                return Err(format!("the UEFI firmware {f} is missing (package ovmf)"));
            }
        }
        // A socket left without its unit (an interrupted start) would refuse the new one; a unit
        // that failed before is kept until this.
        let _ = output(SYSTEMCTL, &["stop", &socket_unit(uid)]).await;
        let _ = output(SYSTEMCTL, &["reset-failed", &unit(uid), &socket_unit(uid)]).await;
        // Its two files, at its first start (QEMU cannot make them).
        if !state_made(uid)? {
            let init = run_args(
                &format!("{UNIT_PREFIX}init-{uid}.service"),
                &["--wait"],
                &[],
                &init_properties(uid),
                init_command(uid, &self.cfg),
            );
            let init: Vec<&str> = init.iter().map(String::as_str).collect();
            output(SYSTEMD_RUN, &init)
                .await
                .map_err(|e| format!("cannot make the instance's state: {e}"))?;
            if !state_made(uid)? {
                return Err("the instance's state was not made".into());
            }
        }
        // A log of an older version (holes punched, its size kept) would pass QEMU's file size
        // limit at its first write.
        let log = console_log(uid);
        tokio::task::spawn_blocking(move || crate::console::trim(Path::new(&log)))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("cannot trim the console log: {e}"))?;
        // Closed (and gone) if the start fails before QEMU has them.
        let own = self.remove_taps(uid).await?;
        if !own {
            return Err(crate::runtime::INTERFACES_TAKEN.into());
        }
        let mut taps = open_taps(inst).await?;
        self.started_set().remove(&uid);
        self.given_map().remove(&uid);
        self.limited_map().remove(&uid);
        self.failing_map().remove(&uid);
        let run = unit_command(inst, &self.cfg);
        let run: Vec<&str> = run.iter().map(String::as_str).collect();
        output(SYSTEMD_RUN, &run).await?;

        // QEMU answers on QMP (it can still exit after starting, e.g. when memory or KVM
        // initialisation fails), then gets its disks and runs the guest.
        let deadline = tokio::time::Instant::now() + START_TIMEOUT;
        let mut failure = None;
        while tokio::time::Instant::now() < deadline {
            if self.status(uid).await.is_ok() {
                let disks = disks.to_vec();
                let taps = std::mem::take(&mut taps);
                match self
                    .qmp(uid, START_TIMEOUT, move |q| {
                        attach_and_run(q, uid, &disks, &taps)
                    })
                    .await
                {
                    Ok((sizes, limited)) => {
                        self.started_set().insert(uid);
                        self.given_map().insert(uid, sizes);
                        self.limited_map().insert(uid, limited);
                        return Ok(());
                    }
                    Err(e) => {
                        failure = Some(e.to_string());
                        break;
                    }
                }
            }
            // The cleanup below also runs when systemctl fails.
            if !matches!(self.is_running(uid).await, Ok(true)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Do not leave a half-started VM behind.
        let _ = self.stop_unit(uid).await;
        Err(match failure {
            Some(e) => format!("cannot give the instance its disks and interfaces: {e}"),
            None => format!("qemu failed to start: {}", self.log_tail(uid).await),
        })
    }

    async fn attach(&self, uid: Uuid, disks: &[Disk]) -> Result<(), String> {
        // Nothing new since they were given (unknown after the agent restarted: QEMU is asked).
        let known = {
            let limited = self.limited_map();
            let applied = limited.get(&uid);
            self.given_map().get(&uid).is_some_and(|had| {
                disks.iter().all(|d| {
                    had.get(&d.volume).is_some_and(|s| *s >= d.size)
                        && applied.and_then(|a| a.get(&d.volume)) == Some(&d.throttle)
                })
            })
        };
        if known {
            self.failing_map().remove(&uid);
            return Ok(());
        }
        self.held_off(uid)?;
        let list = disks.to_vec();
        let applied = self.limited_map().get(&uid).cloned().unwrap_or_default();
        let r = self
            .qmp(uid, QMP_SESSION, move |q| update_disks(q, &list, applied))
            .await;
        let failure = match r {
            Ok((sizes, limited, failure)) => {
                self.given_map().entry(uid).or_default().extend(sizes);
                self.limited_map().entry(uid).or_default().extend(limited);
                failure
            }
            Err(error) => Some(Failure { error, qemu: true }),
        };
        match failure {
            None => {
                self.failing_map().remove(&uid);
                Ok(())
            }
            // QEMU is asked again only after a while; the node's own failures are retried as usual.
            Some(f) if f.qemu => Err(self.failed(uid, f.error.to_string())),
            Some(f) => Err(f.error.to_string()),
        }
    }

    async fn forget(&self, keep: &BTreeSet<Uuid>) {
        let keep = keep.clone();
        // Emptied first by a unit as the instance's own user: the agent cannot remove another
        // user's files (no CAP_DAC_OVERRIDE). Then the empty directories are removed below.
        let stale = {
            let keep = keep.clone();
            tokio::task::spawn_blocking(move || stale_dirs(Path::new(PRIVATE_STATE_ROOT), &keep))
                .await
                .unwrap_or_default()
        };
        for uid in stale {
            let run = run_args(
                &forget_unit(uid),
                &["--wait"],
                &[],
                &forget_properties(uid),
                forget_command(state_dir(uid)),
            );
            let run: Vec<&str> = run.iter().map(String::as_str).collect();
            if let Err(e) = output(SYSTEMD_RUN, &run).await {
                tracing::warn!(%uid, error = %e, "cannot empty the state of an instance no longer here");
            }
        }
        let r = tokio::task::spawn_blocking(move || {
            for uid in forget_state(Path::new(PRIVATE_STATE_ROOT), &keep) {
                tracing::info!(%uid, "removed the state of an instance no longer here");
            }
            // Their links, and the directories of their sockets (empty once their unit stopped).
            forget_state(Path::new(STATE_ROOT), &keep);
            forget_state(Path::new(CONTROL_ROOT), &keep);
        });
        if let Err(e) = r.await {
            tracing::error!(error = %e, "cannot remove instances' state");
        }
    }

    async fn stop(&self, uid: Uuid) -> Result<(), String> {
        self.halt(uid).await?;
        self.remove_taps(uid).await.map(drop)
    }

    async fn running(&self) -> Vec<Uuid> {
        let units = match self.list_units().await {
            Ok(u) => u,
            Err(e) => {
                if self.not_listed(Instant::now()) {
                    tracing::warn!(error = %e, "cannot list instance units");
                }
                // Nothing is known to run, nor known not to: nothing of theirs is removed.
                self.unsettled.store(true, Ordering::Relaxed);
                return vec![];
            }
        };
        self.unlisted_at().0 = None;
        self.started_set().retain(|u| units.contains(u));
        self.given_map().retain(|u, _| units.contains(u));
        self.limited_map().retain(|u, _| units.contains(u));
        self.failing_map().retain(|u, _| units.contains(u));
        let mut running = Vec::with_capacity(units.len());
        let mut unsettled = false;
        for uid in units {
            if self.started_set().contains(&uid) {
                running.push(uid);
                continue;
            }
            // QEMU did not answer a short while ago: not asked again yet.
            if self.held_off(uid).is_err() {
                unsettled = true;
                running.push(uid);
                continue;
            }
            let status = self.status(uid).await;
            match &status {
                Ok(_) => {
                    self.failing_map().remove(&uid);
                }
                Err(e) => {
                    self.failed(uid, e.to_string());
                }
            }
            match status.as_deref() {
                // Its start was interrupted: it never ran, so it is started again.
                Ok("prelaunch") => {
                    tracing::warn!(%uid, "instance left paused before it ran: stopping it");
                    if let Err(e) = self.stop_unit(uid).await {
                        tracing::warn!(%uid, error = %e, "cannot stop it");
                        running.push(uid);
                    }
                }
                Ok(_) => {
                    self.started_set().insert(uid);
                    running.push(uid);
                }
                // Not answering (yet): looked at again soon.
                Err(_) => {
                    unsettled = true;
                    running.push(uid);
                }
            }
        }
        self.unsettled.store(unsettled, Ordering::Relaxed);
        running
    }

    fn unsettled(&self) -> bool {
        self.unsettled.load(Ordering::Relaxed)
    }

    fn unlisted_for(&self) -> Option<Duration> {
        self.unlisted_at().0.map(|since| since.elapsed())
    }
}

/// Uids of the running instances in `systemctl list-units --plain --no-legend` output
/// (UNIT LOAD ACTIVE SUB DESCRIPTION).
fn parse_units(out: &str) -> Vec<Uuid> {
    out.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let name = f.next()?;
            let active = f.nth(1)?;
            let uid = name.strip_prefix(UNIT_PREFIX)?.strip_suffix(".service")?;
            if !running_state(active) {
                return None;
            }
            Uuid::parse_str(uid).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::qmp::tests::{Sent, as_root, fake};

    /// RR-5 (#240): the sweep stops the VM units by systemd's pattern, then the slice, without
    /// looking at the node's own list of instance state (here: none at all), through `systemctl`
    /// (a script that records what it is asked).
    #[tokio::test]
    async fn the_sweep_stops_every_vm_unit_then_the_slice_through_systemd() {
        use crate::sweep::Sweeper;
        let t = tempfile::tempdir().unwrap();
        let (sweep, systemd) = fake_systemd(t.path());
        systemd.shows(
            "ControlGroup=/torngat.slice/torngat-vms.slice\nActiveState=active\nLoadState=loaded\n",
        );
        sweep.stop_units().await.unwrap();
        assert_eq!(
            systemd.stops(),
            "stop torngat-vm-*\nstop torngat-vms.slice\n"
        );
        // A stop that fails is said, and the slice is stopped all the same (also when systemd
        // does not say what the slice is).
        systemd.failing();
        assert!(sweep.stop_units().await.is_err());
        assert_eq!(
            systemd.stops(),
            "stop torngat-vm-*\nstop torngat-vms.slice\n"
        );
    }

    /// A `systemctl` for tests: `show` prints what [`FakeSystemd::shows`] wrote (fails without
    /// it), `stop` is recorded ([`FakeSystemd::stops`]) and fails after [`FakeSystemd::failing`].
    struct FakeSystemd(std::path::PathBuf);

    impl FakeSystemd {
        fn shows(&self, text: &str) {
            std::fs::write(self.0.join("show"), text).unwrap();
        }

        fn failing(&self) {
            let _ = std::fs::remove_file(self.0.join("show"));
            std::fs::write(self.0.join("fail"), "").unwrap();
            let _ = std::fs::remove_file(self.0.join("asked"));
        }

        /// The stops asked since the last call.
        fn stops(&self) -> String {
            let log = self.0.join("asked");
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            let _ = std::fs::remove_file(&log);
            text
        }
    }

    /// A sweep through a [`FakeSystemd`], with the control groups under `dir/cg` (cgroup v2) and
    /// the agent's own group `/system.slice/torngatd.service` there.
    fn fake_systemd(dir: &Path) -> (SystemdSweep, FakeSystemd) {
        let script = dir.join("systemctl");
        let d = dir.display();
        std::fs::write(
            &script,
            format!(
                "case \"$1\" in\n\
                 show) exec cat {d}/show ;;\n\
                 stop) echo \"$*\" >>{d}/asked; [ ! -e {d}/fail ] ;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        let root = dir.join("cg");
        std::fs::create_dir_all(root.join("system.slice/torngatd.service")).unwrap();
        std::fs::write(root.join("cgroup.controllers"), "cpu memory\n").unwrap();
        std::fs::write(
            root.join("system.slice/torngatd.service/cgroup.procs"),
            "7\n",
        )
        .unwrap();
        let own = dir.join("own");
        std::fs::write(&own, "0::/system.slice/torngatd.service\n").unwrap();
        let sweep = SystemdSweep::at(&["/bin/sh", script.to_str().unwrap()], &root, &own);
        (sweep, FakeSystemd(dir.to_path_buf()))
    }

    /// Writes `procs` as the processes of control group `rel` under `root`.
    fn cgroup(root: &Path, rel: &str, procs: &str) {
        let d = root.join(rel);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("cgroup.procs"), procs).unwrap();
    }

    /// RR-5 (#240, round 1): the slice is read where systemd says its control group is, as found
    /// before the stop; derived from its name only when systemd answers that it has none; and
    /// not read at all (an error, never empty) when systemd does not answer, or names a group
    /// that is not one.
    #[tokio::test]
    async fn the_slice_is_read_where_systemd_says_it_is() {
        use crate::sweep::Sweeper;
        let t = tempfile::tempdir().unwrap();
        let (sweep, systemd) = fake_systemd(t.path());
        let root = t.path().join("cg");
        let inactive = "ControlGroup=\nActiveState=inactive\nLoadState=loaded\n";
        // systemd's path, not the derived one.
        systemd.shows("ControlGroup=/elsewhere.slice/torngat-vms.slice\nActiveState=active\nLoadState=loaded\n");
        cgroup(&root, "elsewhere.slice/torngat-vms.slice", "");
        cgroup(&root, "elsewhere.slice/torngat-vms.slice/x.scope", "41\n");
        sweep.stop_units().await.unwrap();
        systemd.shows("ControlGroup=/elsewhere.slice/torngat-vms.slice\nActiveState=deactivating\nLoadState=loaded\n");
        assert_eq!(sweep.left().await.unwrap(), 1);
        // The path found before the stop, even when systemd names none after it.
        sweep.stop_units().await.unwrap();
        systemd.shows(inactive);
        assert_eq!(sweep.left().await.unwrap(), 1);
        // No group named: the derived one.
        cgroup(&root, "torngat.slice/torngat-vms.slice", "42\n43\n");
        sweep.stop_units().await.unwrap();
        assert_eq!(sweep.left().await.unwrap(), 2);
        // systemd does not answer: not read.
        systemd.failing();
        let _ = sweep.stop_units().await;
        assert!(sweep.left().await.is_err());
        // A group that is not one. The second would resolve to a group that is there (with two
        // processes): refused for its `..`, not because nothing is found.
        let through = "/elsewhere.slice/../torngat.slice/torngat-vms.slice";
        assert_eq!(
            processes_in(&root, &root.join(&through[1..]), false).unwrap(),
            2
        );
        for bad in [
            "torngat.slice/torngat-vms.slice",
            through,
            "/torngat.slice/../torngat-vms.slice",
            "/torngat.slice//torngat-vms.slice",
            "/torngat.slice/other.slice",
            "/",
        ] {
            systemd.shows(&format!(
                "ControlGroup={bad}\nActiveState=active\nLoadState=loaded\n"
            ));
            // The stops still fail here (`failing` above); what matters is the read.
            let _ = sweep.stop_units().await;
            assert!(sweep.left().await.is_err(), "{bad}");
        }
    }

    /// RR-5 (#240, round 1): a slice whose group is not there is empty only when systemd says it
    /// runs nothing (inactive, or no such unit loaded); a slice systemd has no unit of is not
    /// stopped (no error).
    #[tokio::test]
    async fn a_missing_slice_is_empty_only_when_systemd_says_it_stopped() {
        use crate::sweep::Sweeper;
        let t = tempfile::tempdir().unwrap();
        let (sweep, systemd) = fake_systemd(t.path());
        let active =
            "ControlGroup=/torngat.slice/torngat-vms.slice\nActiveState=active\nLoadState=loaded\n";
        systemd.shows(active);
        sweep.stop_units().await.unwrap();
        assert!(sweep.left().await.is_err(), "active, and no group");
        systemd.shows(active);
        sweep.stop_units().await.unwrap();
        systemd.shows("ControlGroup=\nActiveState=inactive\nLoadState=loaded\n");
        assert_eq!(sweep.left().await.unwrap(), 0, "stopped");
        systemd.stops();
        systemd.shows("ControlGroup=\nActiveState=inactive\nLoadState=not-found\n");
        sweep.stop_units().await.unwrap();
        assert_eq!(systemd.stops(), "stop torngat-vm-*\n", "no slice to stop");
        assert_eq!(sweep.left().await.unwrap(), 0, "never there");
        // Nor what systemd does not say: not read.
        systemd.shows("ControlGroup=\n");
        assert!(sweep.left().await.is_err());
    }

    /// RR-5 (#240, round 1): the slice is not read unless the agent's own control group is one
    /// of the host's hierarchy that is there under the root: not in a cgroup v2 hierarchy, at a
    /// namespace's root or outside it, or not under the root read, it is an error (never empty).
    #[tokio::test]
    async fn the_slice_is_read_only_in_the_host_s_hierarchy() {
        use crate::sweep::Sweeper;
        let t = tempfile::tempdir().unwrap();
        let (sweep, systemd) = fake_systemd(t.path());
        let stopped = "ControlGroup=\nActiveState=inactive\nLoadState=loaded\n";
        systemd.shows(stopped);
        assert_eq!(sweep.left().await.unwrap(), 0);
        let own = t.path().join("own");
        for bad in [
            "0::/\n",
            "0::/../system.slice/torngatd.service\n",
            "0::/system.slice/other.service\n",
            "12:pids:/system.slice/torngatd.service\n",
            "",
        ] {
            std::fs::write(&own, bad).unwrap();
            assert!(sweep.left().await.is_err(), "{bad:?}");
        }
        std::fs::write(&own, "0::/system.slice/torngatd.service\n").unwrap();
        assert_eq!(sweep.left().await.unwrap(), 0);
    }

    /// RR-5 (#240): the VM slice's control group, by systemd's naming (each `-` a level).
    #[test]
    fn the_vm_slice_is_under_its_parent_slice() {
        assert_eq!(
            slice_cgroup(SLICE),
            Path::new("torngat.slice/torngat-vms.slice")
        );
        assert_eq!(
            slice_cgroup("a-b-c.slice"),
            Path::new("a.slice/a-b.slice/a-b-c.slice")
        );
        assert_eq!(slice_cgroup("system.slice"), Path::new("system.slice"));
    }

    /// RR-5 (#240): the processes of the slice are those of its group and of every group below
    /// it; a group that is gone holds none; a root that is not cgroup v2, or a group that cannot
    /// be read, is an error (never "empty").
    #[test]
    fn the_processes_left_in_the_slice_are_read_from_every_group_below_it() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        let slice = root.join(slice_cgroup(SLICE));
        let group = |rel: &str, procs: &str| {
            let d = slice.join(rel);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("cgroup.procs"), procs).unwrap();
        };
        // Not a cgroup v2 hierarchy: an error, even with nothing there.
        assert!(processes_in(root, &slice, true).is_err());
        std::fs::write(root.join("cgroup.controllers"), "cpu memory\n").unwrap();
        assert_eq!(processes_in(root, &slice, true).unwrap(), 0, "gone: none");
        assert!(
            processes_in(root, &slice, false).is_err(),
            "gone, and systemd does not say the slice stopped: not empty"
        );
        group("", "");
        group("torngat-vm-a.service", "101\n102\n");
        group("torngat-vm-a.service/inner", "103\n");
        group("run-x.scope", "");
        assert_eq!(processes_in(root, &slice, true).unwrap(), 3);
        group("torngat-vm-a.service", "");
        group("torngat-vm-a.service/inner", "");
        assert_eq!(processes_in(root, &slice, true).unwrap(), 0);
        // A group whose list cannot be read.
        std::fs::remove_file(slice.join("run-x.scope/cgroup.procs")).unwrap();
        std::fs::create_dir(slice.join("run-x.scope/cgroup.procs")).unwrap();
        assert!(processes_in(root, &slice, true).is_err());
    }

    #[test]
    fn state_of_instances_no_longer_here_goes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vm");
        let (kept, gone, file) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        for u in [kept, gone] {
            std::fs::create_dir_all(root.join(u.to_string())).unwrap();
            std::fs::write(root.join(u.to_string()).join("console.log"), "x").unwrap();
        }
        // What the instance's user left: a link out is removed, not followed.
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("precious"), "y").unwrap();
        std::os::unix::fs::symlink(&outside, root.join(gone.to_string()).join("link")).unwrap();
        // Not an instance's directory.
        std::fs::create_dir(root.join("other")).unwrap();
        let upper = Uuid::now_v7().to_string().to_uppercase();
        std::fs::create_dir(root.join(&upper)).unwrap();
        std::fs::write(root.join(file.to_string()), "z").unwrap();

        // As systemd makes them: links to the directories.
        let links = dir.path().join("links");
        std::fs::create_dir(&links).unwrap();
        for u in [kept, gone] {
            std::os::unix::fs::symlink(root.join(u.to_string()), links.join(u.to_string()))
                .unwrap();
        }

        let removed = forget_state(&root, &BTreeSet::from([kept]));
        assert_eq!(removed, vec![gone]);
        assert_eq!(forget_state(&links, &BTreeSet::from([kept])), vec![gone]);
        assert!(links.join(kept.to_string()).exists());
        assert!(std::fs::symlink_metadata(links.join(gone.to_string())).is_err());
        assert!(root.join(kept.to_string()).join("console.log").exists());
        assert!(!root.join(gone.to_string()).exists());
        assert!(outside.join("precious").exists());
        for n in ["other", &upper, &file.to_string()] {
            assert!(root.join(n).exists(), "{n}");
        }
        assert!(forget_state(&dir.path().join("none"), &BTreeSet::new()).is_empty());
    }

    /// The instances a node keeps state of are counted as `forget_state` removes them: entries
    /// named after a uid, directories or links; nothing else. None at all is none; a root that
    /// cannot be read is an error, not none.
    #[test]
    fn the_instances_kept_are_those_with_state() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vm");
        assert_eq!(count_state(&root).unwrap(), 0);
        std::fs::create_dir(&root).unwrap();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        std::fs::create_dir(root.join(a.to_string())).unwrap();
        std::os::unix::fs::symlink(dir.path(), root.join(b.to_string())).unwrap();
        std::fs::create_dir(root.join("other")).unwrap();
        std::fs::create_dir(root.join(Uuid::now_v7().to_string().to_uppercase())).unwrap();
        std::fs::write(root.join(Uuid::now_v7().to_string()), "file").unwrap();
        assert_eq!(count_state(&root).unwrap(), 2);
        forget_state(&root, &BTreeSet::from([a]));
        assert_eq!(count_state(&root).unwrap(), 1);
        forget_state(&root, &BTreeSet::new());
        assert_eq!(count_state(&root).unwrap(), 0);
        std::fs::write(dir.path().join("plain"), "").unwrap();
        assert!(count_state(&dir.path().join("plain")).is_err());
    }
    use std::collections::BTreeSet;
    use torngat_api::compute::{InstanceSpec, PowerState};
    use torngat_api::{Name, Object, ObjectMeta, Scope};

    fn inst(name: &str, vcpus: u32, mem: u64, caps: &[Capability]) -> Instance {
        Object {
            metadata: ObjectMeta {
                name: Name::new(name).unwrap(),
                scope: Scope::Project {
                    org: Name::new("acme").unwrap(),
                    project: Name::new("web").unwrap(),
                },
                uid: Uuid::now_v7(),
                cell: None,
                labels: Default::default(),
                generation: 1,
                etag: None,
                create_time: None,
                update_time: None,
                delete_time: None,
            },
            spec: InstanceSpec {
                vcpus,
                memory_mib: mem,
                capabilities: caps.iter().copied().collect::<BTreeSet<_>>(),
                power_state: PowerState::Running,
                claims: vec![],
                boot_disk: None,
                disks: vec![],
                interfaces: vec![],
                ssh_keys: vec![],
                user_data: None,
            },
            status: Default::default(),
        }
    }

    #[test]
    fn args_use_only_validated_fields_and_sandbox() {
        let i = inst("vm-1", 2, 512, &[]);
        let a = args(&i, &QemuConfig::default());
        assert!(a.windows(2).any(|w| w[0] == "-smp" && w[1] == "2"));
        assert!(a.windows(2).any(|w| w[0] == "-m" && w[1] == "512M"));
        assert!(a.iter().any(|x| x.starts_with("on,obsolete=deny")));
        assert!(a.contains(&"-nodefaults".to_string()));
        // The user-chosen instance name never reaches the command line.
        assert!(!a.iter().any(|x| x.contains("vm-1")));
        assert!(!properties(&i).iter().any(|x| x.contains("vm-1")));
    }

    #[test]
    fn a_port_for_each_interface() {
        let mut i = inst("vm-1", 1, 256, &[]);
        i.spec.interfaces = ["lan", "wan"]
            .iter()
            .map(|n| torngat_api::network::InterfaceRef {
                network: Name::new(*n).unwrap(),
            })
            .collect();
        let a = args(&i, &QemuConfig::default());
        let ports: Vec<&String> = a
            .iter()
            .filter(|x| x.starts_with("pcie-root-port"))
            .collect();
        assert_eq!(ports.len(), DISK_PORTS + 2);
        assert!(
            ports
                .iter()
                .any(|p| p.starts_with("pcie-root-port,id=nic1,"))
        );
        // Each port its own chassis.
        let chassis: BTreeSet<&str> = ports
            .iter()
            .filter_map(|p| p.split("chassis=").nth(1))
            .collect();
        assert_eq!(chassis.len(), ports.len());
    }

    #[test]
    fn units_are_confined_and_limited() {
        let i = inst("vm-1", 2, 1024, &[]);
        let p = properties(&i);
        for want in [
            "DynamicUser=yes",
            "LimitCORE=0",
            "DevicePolicy=closed",
            "DeviceAllow=/dev/kvm rw",
            "PrivateNetwork=yes",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "Restart=no",
        ] {
            assert!(p.iter().any(|x| x == want), "missing {want}");
        }
        let gib = 1024 * MIB;
        let mem = format!("MemoryMax={}", gib + 256 * MIB + gib / 16);
        assert!(p.contains(&mem), "{p:?}");
        assert!(p.contains(&"TasksMax=72".to_string()));
        assert!(p.contains(&format!("StateDirectory=torngat-vm/{}", i.metadata.uid)));
        // Its guest is shut down before QEMU is stopped with the node.
        assert!(p.contains(&format!("Before={GUESTS_UNIT}")));
        // QEMU makes no socket: systemd hands it its two, from a directory it cannot see.
        assert!(!p.iter().any(|x| x.starts_with("RuntimeDirectory")));
        assert!(p.contains(&format!("InaccessiblePaths=-{CONTROL_ROOT}")));
        let a = args(&i, &QemuConfig::default());
        assert_eq!((socket_fd(QMP_SOCKET), socket_fd(CONSOLE_SOCKET)), (3, 4));
        assert!(a.iter().any(|x| x.starts_with("socket,id=qmp,fd=3,")));
        assert!(a.iter().any(|x| x.starts_with("socket,id=console,fd=4,")));
        assert!(!a.iter().any(|x| x.contains("path=") || x == "-qmp"));
        let uid = i.metadata.uid;
        let s = socket_properties(uid);
        assert_eq!(
            &s[..2],
            [
                format!("ListenStream={CONTROL_ROOT}/{uid}/qmp.sock"),
                format!("ListenStream={CONTROL_ROOT}/{uid}/console.sock"),
            ]
        );
        for want in ["SocketMode=0600", "DirectoryMode=0700", "RemoveOnStop=yes"] {
            assert!(s.iter().any(|x| x == want), "missing {want}");
        }
        assert!(s.contains(&format!("BindsTo={}", unit(uid))));
    }

    /// The values `props` give the setting `key`, in order.
    fn values<'a>(props: &'a [String], key: &str) -> Vec<&'a str> {
        props
            .iter()
            .filter_map(|p| p.split_once('='))
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .collect()
    }

    /// The sandbox of SECURITY-NOTES, **compute**, setting by setting, with nothing added to a
    /// setting that lets more in: what QEMU's unit has in common with the units that make and
    /// empty its state, what they see of the host's files included, then QEMU's own. What systemd
    /// makes of it is looked at in the lab, for the user, capabilities, namespaces, files seen,
    /// CPU limit, core dumps and seccomp (`instances_are_units_of_their_own` in
    /// `tests/qemu_units.rs`).
    #[test]
    fn each_unit_of_an_instance_has_the_whole_sandbox() {
        let i = inst("vm-1", 2, 1024, &[]);
        let uid = i.metadata.uid;
        let (qemu, init) = (properties(&i), init_properties(uid));
        for p in [&qemu, &init, &forget_properties(uid)] {
            for (key, want) in [
                ("DynamicUser", &["yes"][..]),
                ("User", &[]),
                ("CapabilityBoundingSet", &[""]),
                ("AmbientCapabilities", &[""]),
                ("NoNewPrivileges", &["yes"]),
                ("PrivateDevices", &["yes"]),
                ("PrivateIPC", &["yes"]),
                ("PrivateNetwork", &["yes"]),
                ("RestrictAddressFamilies", &["AF_UNIX"]),
                ("IPAddressDeny", &["any"]),
                ("RestrictNamespaces", &["yes"]),
                ("MemoryDenyWriteExecute", &["yes"]),
                ("ProtectSystem", &["strict"]),
                ("ProtectHome", &["yes"]),
                ("ProtectProc", &["invisible"]),
                ("ProcSubset", &["pid"]),
                ("ProtectControlGroups", &["yes"]),
                ("ProtectKernelTunables", &["yes"]),
                ("ProtectKernelModules", &["yes"]),
                ("ProtectKernelLogs", &["yes"]),
                ("BindReadOnlyPaths", &["-/etc/ld.so.cache"]),
                (
                    "TemporaryFileSystem",
                    &["/var:ro /etc:ro /run:ro", "/tmp /var/tmp"],
                ),
                ("LimitCORE", &["0"]),
                ("LimitFSIZE", &["268435456"]),
                (
                    "SystemCallFilter",
                    &["@system-service", "~@privileged @resources"],
                ),
            ] {
                assert_eq!(values(p, key), want, "{key}");
            }
            let hidden = values(p, "InaccessiblePaths").join(" ");
            for path in [
                "/run/dbus",
                "/run/systemd/private",
                "/boot",
                "/efi",
                "/srv",
                "/opt",
                "/mnt",
                "/media",
                "/sys/fs/cgroup",
                CONTROL_ROOT,
            ] {
                assert!(
                    hidden.split(' ').any(|h| h.strip_prefix('-') == Some(path)),
                    "{path} seen: {hidden}"
                );
            }
        }
        // The short units write in the instance's state directory only.
        for p in [&init, &forget_properties(uid)] {
            assert_eq!(values(p, "ReadWritePaths"), [&state_dir(uid)]);
            assert!(values(p, "BindPaths").is_empty());
        }
        assert_eq!(values(&init, "RuntimeMaxSec"), ["30"]);
        assert!(values(&init, "SupplementaryGroups").is_empty());

        let (vars, log) = (uefi_vars(uid), unit_console_log(uid));
        for (key, want) in [
            ("SupplementaryGroups", &["kvm"][..]),
            ("DevicePolicy", &["closed"]),
            ("DeviceAllow", &["/dev/kvm rw"]),
            ("BindPaths", &["/dev/kvm"]),
            ("ReadOnlyPaths", &[&state_dir(uid)]),
            ("ReadWritePaths", &[&format!("{vars} {log}")]),
            ("MemorySwapMax", &["0"]),
            ("CPUQuota", &["250%"]),
            ("SyslogLevelPrefix", &["no"]),
            ("LogRateLimitIntervalSec", &["30"]),
            ("LogRateLimitBurst", &["100"]),
        ] {
            assert_eq!(values(&qemu, key), want, "{key}");
        }
        let a = args(&i, &QemuConfig::default());
        assert!(a.windows(2).any(|w| w[0] == "-sandbox"
            && w[1] == "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"));
    }

    /// An instance whose UEFI variables or console log is something else than a file (here a link
    /// to one) is not started.
    #[test]
    fn a_link_in_place_of_a_state_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
        std::fs::write(at("file"), "").unwrap();
        std::os::unix::fs::symlink(at("file"), at("link")).unwrap();
        assert!(files_made(&at("link"), &at("file")).is_err());
        assert!(files_made(&at("file"), &at("link")).is_err());
    }

    /// systemd would apply a limit of the unit to the whole disk of the node, its guests' volumes
    /// included: none is set. A guest's disk has its volume type's limits, in QEMU.
    #[test]
    fn disk_io_is_limited_per_guest_disk_and_not_per_unit() {
        let p = properties(&inst("vm-1", 2, 1024, &[]));
        assert!(
            !p.iter()
                .any(|x| x.starts_with("IO") || x.starts_with("BlockIO")),
            "{p:?}"
        );
        if as_root() {
            return;
        }
        let d = Disk {
            throttle: Throttle {
                iops: 500,
                bps_wr: 1 << 20,
                ..Default::default()
            },
            ..disk("/dev/null")
        };
        let (mut q, qemu) = fake(|_| json!({}));
        let now = throttle_disks(&mut q, &[&d], &Limited::new(), &mut |e| panic!("{e}"));
        assert_eq!(now, Limited::from([(d.volume, d.throttle)]));
        drop(q);
        let sent = qemu.join().unwrap();
        assert_eq!(commands(&sent), ["block_set_io_throttle"]);
        let a = &sent[0].0["arguments"];
        assert_eq!(
            (&a["iops"], &a["bps_wr"], &a["bps"]),
            (&json!(500), &json!(1 << 20), &json!(0))
        );
    }

    fn disk(path: &str) -> Disk {
        Disk {
            volume: Uuid::now_v7(),
            attachment: crate::storage::Attachment::writable(path),
            boot: false,
            size: 1,
            throttle: Throttle::default(),
        }
    }

    fn commands(sent: &Sent) -> Vec<&str> {
        sent.iter()
            .map(|(c, _)| c["execute"].as_str().unwrap())
            .collect()
    }

    /// Whether the file `passed` along is `file`.
    fn same_file(passed: Option<&std::fs::File>, file: &std::fs::File) -> bool {
        use std::os::unix::fs::MetadataExt;
        let id = |f: &std::fs::File| f.metadata().map(|m| (m.dev(), m.ino())).unwrap();
        passed.is_some_and(|p| id(p) == id(file))
    }

    /// QEMU starts paused and its guest runs last, once it has its interfaces: each an open file
    /// the agent passes, with the interface's MAC, and nothing more (no tap's name, no
    /// vhost-net). With a disk that cannot be given, the guest never runs.
    #[test]
    fn a_guest_runs_only_once_it_has_what_the_agent_passed() {
        let i = inst("vm-1", 1, 256, &[]);
        let uid = i.metadata.uid;
        assert!(args(&i, &QemuConfig::default()).contains(&"-S".to_owned()));
        if as_root() {
            return;
        }
        let tap = tempfile::tempfile().unwrap();
        let taps = [OwnedFd::from(tap.try_clone().unwrap())];
        let (mut q, qemu) = fake(|_| json!([]));
        attach_and_run(&mut q, uid, &[], &taps).unwrap();
        drop(q);
        let sent = qemu.join().unwrap();
        assert_eq!(
            commands(&sent),
            [
                "getfd",
                "netdev_add",
                "device_add",
                "query-named-block-nodes",
                "cont"
            ]
        );
        assert!(same_file(sent[0].1.as_ref(), &tap));
        assert_eq!(
            sent[1].0["arguments"],
            json!({ "type": "tap", "id": "net0", "fd": "tap0" })
        );
        assert_eq!(sent[2].0["arguments"]["mac"], json!(mac_of(uid, 0)));

        let (mut q, qemu) = fake(|_| json!([]));
        assert!(attach_and_run(&mut q, uid, &[disk("/dev/null")], &taps).is_err());
        drop(q);
        assert!(qemu.join().unwrap().is_empty());
    }

    /// QEMU gets a disk as the file the agent opened, never as a path of the node; what is not a
    /// block device is not opened for it.
    #[test]
    fn a_disk_is_passed_to_qemu_as_an_open_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "x").unwrap();
        for not in [path.to_str().unwrap(), "/dev/null"] {
            let e = open_disk(&disk(not)).unwrap_err().to_string();
            assert!(e.contains("not a block device"), "{e}");
        }
        if as_root() {
            return;
        }
        let (d, file) = (disk("/dev/a-volume"), std::fs::File::open(&path).unwrap());
        let (mut q, qemu) = fake(|_| json!({}));
        add_disk(&mut q, 3, &d, &file).unwrap();
        drop(q);
        let sent = qemu.join().unwrap();
        assert_eq!(
            commands(&sent),
            ["remove-fd", "add-fd", "blockdev-add", "device_add"]
        );
        assert!(same_file(sent[1].1.as_ref(), &file));
        assert_eq!(sent[2].0["arguments"]["file"]["filename"], "/dev/fdset/3");
        assert!(
            sent.iter()
                .all(|(c, _)| !c.to_string().contains("a-volume")),
            "{sent:?}"
        );
    }

    /// What a running QEMU says of its disks only decides where the agent tries: nothing is done
    /// for a volume it claims that is not its instance's, and a disk it does not have is still
    /// checked by the agent before anything is passed.
    #[test]
    fn what_qemu_says_of_its_disks_gives_it_nothing() {
        if as_root() {
            return;
        }
        let not_a_device = tempfile::NamedTempFile::new().unwrap();
        let claimed = Uuid::now_v7();
        for disks in [vec![], vec![disk(not_a_device.path().to_str().unwrap())]] {
            let (mut q, qemu) = fake(move |command| match command {
                "query-pci" => json!([{ "devices": [{ "qdev_id": "disk0", "pci_bridge":
                    { "devices": [{ "qdev_id": format!("disk-{claimed}") }] } }] }]),
                _ => {
                    json!([{ "node-name": disk_names(claimed).0, "image": { "virtual-size": 1 } }])
                }
            });
            let (known, limited, failure) = update_disks(&mut q, &disks, Limited::new()).unwrap();
            assert!(known.is_empty() && limited.is_empty());
            // The node's own refusal, not QEMU's.
            assert_eq!(failure.map(|f| f.qemu), disks.first().map(|_| false));
            drop(q);
            let sent = qemu.join().unwrap();
            assert!(
                commands(&sent).iter().all(|c| c.starts_with("query-")),
                "{sent:?}"
            );
        }
    }

    /// A QEMU that fails is asked again only after a wait that doubles up to 5 minutes; until
    /// then its last failure is the answer.
    #[tokio::test]
    async fn a_qemu_that_fails_is_asked_again_after_a_growing_wait() {
        let (r, uid) = (QemuRuntime::new(QemuConfig::default()), Uuid::now_v7());
        assert_eq!(r.held_off(uid), Ok(()));
        for want in [10, 20, 40, 80, 160, 300, 300] {
            let begun = Instant::now();
            r.failed(uid, "stalled".into());
            let (until, wait, _) = r.failing_map()[&uid].clone();
            assert_eq!(wait, Duration::from_secs(want));
            assert!(until >= begun + wait);
            assert_eq!(r.attach(uid, &[]).await, Err("stalled".into()));
        }
        assert_eq!(r.held_off(Uuid::now_v7()), Ok(()), "another instance");
    }

    /// A QEMU that cannot be asked at all (here: no such unit) starts the wait too.
    #[tokio::test]
    async fn a_failure_to_give_disks_starts_the_wait() {
        let (r, uid) = (QemuRuntime::new(QemuConfig::default()), Uuid::now_v7());
        let e = r.attach(uid, &[]).await.unwrap_err();
        assert_eq!(r.held_off(uid), Err(e));
    }

    /// What runs not being listed is logged at most once per [`SAY_EVERY`], counted from the first
    /// failure, and a list that succeeds ends it.
    #[test]
    fn a_list_that_keeps_failing_is_logged_now_and_then() {
        let r = QemuRuntime::new(QemuConfig::default());
        assert_eq!(r.unlisted_for(), None);
        let first = Instant::now();
        assert!(r.not_listed(first));
        assert!(!r.not_listed(first + SAY_EVERY / 2));
        assert_eq!(r.unlisted_at().0, Some(first));
        r.unlisted_at().0 = None;
        assert!(!r.not_listed(first + SAY_EVERY * 3 / 4), "one that flaps");
        assert!(r.not_listed(first + SAY_EVERY));
        in_order(
            source("async fn running(&self)", "\n    }\n"),
            &[
                "self.list_units().await",
                "self.not_listed(",
                "return vec![];",
                "self.unlisted_at().0 = None;",
            ],
        );
    }

    /// This file without its tests.
    fn code() -> &'static str {
        let end = include_str!("qemu.rs").split_once("\n#[cfg(test)]\nmod tests");
        end.expect("the tests").0
    }

    /// The body of the function of this file that starts with `f`, which ends at `end`.
    fn source(f: &str, end: &str) -> &'static str {
        let body = code().split_once(f).expect(f).1;
        body.split_once(end).expect(f).0
    }

    /// That `body` has each of `steps`, in this order.
    fn in_order(body: &str, steps: &[&str]) {
        let mut rest = body;
        for s in steps {
            rest = rest
                .split_once(s)
                .unwrap_or_else(|| panic!("no {s:?} in its place: {body}"))
                .1;
        }
    }

    /// A unit whose guest was seen running is not asked again, one that failed to answer only
    /// after its wait, which its failure starts; one still paused is stopped. A source check:
    /// `running` lists systemd's units.
    #[test]
    fn a_unit_found_is_asked_once_and_not_again_before_its_wait() {
        in_order(
            source("async fn running(&self)", "\n    }\n"),
            &[
                "if self.started_set().contains(&uid) {",
                "continue;",
                "if self.held_off(uid).is_err() {",
                "continue;",
                "let status = self.status(uid).await;",
                "Err(e) => {",
                "self.failed(uid, e.to_string());",
                "Ok(\"prelaunch\") => {",
                "self.stop_unit(uid).await",
                "Ok(_) => {",
                "self.started_set().insert(uid);",
            ],
        );
    }

    /// `start` runs QEMU's unit only once `state_made` found the instance's two files, and not
    /// something else in their place. A source check: `start` needs root and systemd.
    #[test]
    fn an_instance_starts_only_with_its_two_files() {
        in_order(
            source("async fn start(&self, inst", "\n    }\n"),
            &[
                "if !state_made(uid)? {",
                "init_command(uid, &self.cfg)",
                "if !state_made(uid)? {",
                "return Err(",
                "output(SYSTEMD_RUN, &run).await?;",
            ],
        );
    }

    /// Both control sockets are reached through `connect_own`: it connects within a timeout, only
    /// while the unit runs, and gives the connection only if its peer is the unit's main process
    /// and not root. A source check: the sockets are systemd's, with a QEMU behind them.
    #[test]
    fn a_control_socket_is_used_only_if_its_peer_is_the_unit_s_process() {
        assert_eq!(code().matches("UnixStream::connect(").count(), 1);
        in_order(
            source("async fn connect_own(", "\n    }\n"),
            &[
                "if main <= 0 {",
                "return Err(",
                "tokio::time::timeout(QMP_TIMEOUT, UnixStream::connect(path))",
                "let peer = rustix::net::sockopt::socket_peercred(&stream)?;",
                "if peer.pid.as_raw_nonzero().get() != main || peer.uid.is_root() {",
                "return Err(",
                "Ok((stream, main))",
            ],
        );
    }

    /// An instance's taps are removed before it starts and once it is stopped, and are not made
    /// persistent. A source check: making a tap needs root (`tests/guests.rs` does).
    #[test]
    fn an_instance_s_taps_are_removed_before_its_start_and_after_its_stop() {
        in_order(
            source("async fn start(&self, inst", "\n    }\n"),
            &[
                "remove_taps(uid).await?;",
                "open_taps(inst).await?;",
                "output(SYSTEMD_RUN, &run).await?;",
            ],
        );
        in_order(
            source("async fn stop(&self, uid", "\n    }\n"),
            &["self.halt(uid).await?;", "remove_taps(uid).await"],
        );
        assert!(!source("async fn open_taps(", "\n}\n").contains("persist"));
    }

    /// No tap is removed while an instance runs whose interfaces have the same names (#571), and
    /// an instance is then not started. A source check, as above; with real ones:
    /// `a_running_instance_keeps_its_interfaces` (`tests/qemu_units.rs`).
    #[test]
    fn a_running_instance_s_taps_are_never_removed_for_another() {
        in_order(
            source("async fn remove_taps(", "\n    }\n"),
            &[
                "self.list_units().await?;",
                "same_ports(*o, uid)",
                "return Ok(false);",
                "\"link\", \"del\"",
            ],
        );
        assert_eq!(code().matches("\"link\", \"del\"").count(), 1);
        in_order(
            source("async fn start(&self, inst", "\n    }\n"),
            &[
                "self.remove_taps(uid).await?;",
                "if !own {",
                "return Err(crate::runtime::INTERFACES_TAKEN.into());",
                "open_taps(inst).await?;",
            ],
        );
    }
    /// Q57 a: every unit of an instance gives its state directory mode 0711 (the agent, without
    /// CAP_DAC_OVERRIDE, searches it as "other"), as its own dynamic user, files private by default.
    #[test]
    fn an_instance_s_state_directory_is_searchable_by_the_agent_only_as_other() {
        let uid = Uuid::now_v7();
        for p in [
            properties(&inst("vm-1", 1, 512, &[])),
            init_properties(uid),
            forget_properties(uid),
        ] {
            for want in ["DynamicUser=yes", "StateDirectoryMode=0711", "UMask=0077"] {
                assert_eq!(p.iter().filter(|x| *x == want).count(), 1, "{want}: {p:?}");
            }
            assert!(!p.iter().any(|x| x == "StateDirectoryMode=0700"));
            assert!(
                p.iter()
                    .any(|x| x.starts_with("StateDirectory=torngat-vm/")),
                "{p:?}"
            );
        }
    }

    /// Q57 a: the first-start command makes the UEFI variables private and the console log 0606
    /// (the agent reads and trims it as "other"), and gives a log of another mode 0606 again
    /// without touching the variables; [`files_made`] counts a log of another mode as not made, so
    /// that the command runs again.
    #[test]
    fn the_first_start_makes_the_console_log_0606_and_the_variables_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
        std::fs::write(at("template"), b"vars").unwrap();
        let (vars, log) = (at("uefi-vars.fd"), at("console.log"));
        let cfg = QemuConfig {
            firmware_vars: at("template"),
            ..Default::default()
        };
        let mode = |p: &str| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let run = || {
            // As the unit runs it: its UMask, the instance's paths.
            let cmd = init_command(Uuid::now_v7(), &cfg);
            assert_eq!(cmd[..2], ["/bin/sh", "-c"]);
            let status = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(format!("umask 077; {}", cmd[2]))
                .args([&cfg.firmware_vars, &vars, &log])
                .status()
                .unwrap();
            assert!(status.success());
        };
        assert_eq!(files_made(&vars, &log), Ok(false));
        run();
        assert_eq!((mode(&vars), mode(&log)), (0o600, 0o606));
        assert_eq!(files_made(&vars, &log), Ok(true));
        std::fs::write(&vars, b"booted").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(files_made(&vars, &log), Ok(false), "a log of another mode");
        run();
        assert_eq!(mode(&log), 0o606);
        assert_eq!(
            std::fs::read(&vars).unwrap(),
            b"booted",
            "the variables kept"
        );
        assert_eq!(files_made(&vars, &log), Ok(true));
        std::fs::remove_file(&log).unwrap();
        std::fs::create_dir(&log).unwrap();
        assert!(files_made(&vars, &log).is_err());
    }

    /// Q57 a: a deleted instance's state is emptied by a unit as its own user, which removes
    /// everything in the directory and follows no link (what its QEMU left there), then the agent
    /// removes the empty directory. Only directories named after an instance not kept are
    /// emptied.
    #[test]
    fn a_deleted_instance_s_state_is_emptied_as_its_own_user() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vm");
        let (kept, gone) = (Uuid::now_v7(), Uuid::now_v7());
        let state = root.join(gone.to_string());
        std::fs::create_dir_all(state.join("sub")).unwrap();
        std::fs::create_dir(root.join(kept.to_string())).unwrap();
        std::fs::write(state.join("console.log"), "x").unwrap();
        std::fs::write(state.join("sub/deep"), "x").unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("precious"), "y").unwrap();
        std::os::unix::fs::symlink(&outside, state.join("link")).unwrap();
        // Not an instance's directory, a link, a file.
        std::fs::create_dir(root.join("other")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(Uuid::now_v7().to_string())).unwrap();
        std::fs::write(root.join(Uuid::now_v7().to_string()), "z").unwrap();

        assert_eq!(stale_dirs(&root, &BTreeSet::from([kept])), vec![gone]);

        let p = forget_properties(gone);
        assert!(p.contains(&format!("StateDirectory=torngat-vm/{gone}")));
        assert!(p.contains(&"DynamicUser=yes".to_string()));
        assert!(forget_unit(gone).starts_with(UNIT_PREFIX));
        assert_eq!(forget_command(state_dir(gone))[1], state_dir(gone));
        let cmd = forget_command(state.to_str().unwrap().to_owned());
        let status = std::process::Command::new(&cmd[0])
            .args(&cmd[1..])
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_dir(&state).unwrap().count(), 0, "emptied");
        assert!(outside.join("precious").exists(), "a link followed");
        // The agent's part: the empty directory (its parent is root's).
        assert!(forget_state(&root, &BTreeSet::from([kept])).contains(&gone));
        assert!(!state.exists());
        assert!(stale_dirs(&root, &BTreeSet::from([kept])).is_empty());
    }

    /// On a node the agent is "other" to an instance's state directory (mode 0711: searchable,
    /// not readable) and has no `CAP_DAC_OVERRIDE`: once the forget unit has emptied it, the agent
    /// removes it without listing it. Here the test's user loses read on its own directory. Run
    /// as root, this proves nothing (root reads the directory anyway); the lab case
    /// `a_deleted_instance_s_state_is_removed_under_the_agent_s_bound` (`tests/qemu_units.rs`)
    /// runs it under the real bound.
    #[test]
    fn an_emptied_state_directory_is_removed_without_reading_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("vm");
        let gone = Uuid::now_v7();
        let state = root.join(gone.to_string());
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("console.log"), "x").unwrap();
        let cmd = forget_command(state.to_str().unwrap().to_owned());
        let status = std::process::Command::new(&cmd[0])
            .args(&cmd[1..])
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o311)).unwrap();
        assert_eq!(forget_state(&root, &BTreeSet::new()), vec![gone]);
        assert!(!state.exists());
    }

    #[test]
    fn disk_names_fit_qemu() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let (node, id, serial) = disk_names(a);
        assert!(node.len() <= 31 && node.starts_with('v'));
        assert_eq!(serial.len(), 20);
        assert_eq!(id, format!("disk-{a}"));
        // Made in the same millisecond, still told apart.
        assert_ne!(disk_names(b).2, serial);
        assert_ne!(disk_names(b).0, node);
    }

    #[test]
    fn units_are_found_again() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        let out = format!(
            "torngat-vm-{a}.service loaded active running Torngat instance {a}\n\
             torngat-vm-{b}.service loaded failed failed Torngat instance {b}\n\
             torngat-vm-x.service loaded active running other\n\
             torngatd.service loaded active running Torngat node daemon\n"
        );
        assert_eq!(parse_units(&out), vec![a]);
    }

    #[tokio::test]
    async fn refuses_unsupported_capabilities() {
        let r = QemuRuntime::new(QemuConfig::default());
        let e = r
            .start(&inst("vm-gpu", 1, 128, &[Capability::Gpu]), &[])
            .await
            .unwrap_err();
        assert!(e.contains("not available"), "{e}");
    }
}
