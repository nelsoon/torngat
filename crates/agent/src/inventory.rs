//! Hardware inventory from /proc and /sys (Linux).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use torngat_api::node::{Arch, Inventory, NodeStatus, NumaNode};

fn read(p: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// Parses a Linux CPU list such as `0-3,8,10-11`.
pub fn parse_cpulist(s: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>())
                    && a <= b
                    && b - a < 65536
                {
                    out.extend(a..=b);
                }
            }
            None => out.extend(part.parse::<u32>().ok()),
        }
    }
    out
}

/// Parses the `MemTotal` line of a meminfo file (system or per NUMA node) into bytes.
pub fn parse_memtotal_kb(s: &str) -> Option<u64> {
    s.lines()
        .find(|l| l.contains("MemTotal:"))?
        .split_whitespace()
        .rev()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|kb| kb * 1024)
}

fn numa_nodes() -> Vec<NumaNode> {
    let mut out = Vec::new();
    if let Ok(dir) = std::fs::read_dir("/sys/devices/system/node") {
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name
                .strip_prefix("node")
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let base = e.path();
            let mut hugepages = BTreeMap::new();
            if let Ok(hp) = std::fs::read_dir(base.join("hugepages")) {
                for h in hp.flatten() {
                    let n = h.file_name().to_string_lossy().into_owned();
                    let size = n
                        .strip_prefix("hugepages-")
                        .and_then(|s| s.strip_suffix("kB"))
                        .and_then(|s| s.parse::<u64>().ok());
                    let count = read(h.path().join("nr_hugepages"))
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    if let (Some(size), Some(count)) = (size, count) {
                        hugepages.insert(size, count);
                    }
                }
            }
            out.push(NumaNode {
                id,
                cpus: read(base.join("cpulist"))
                    .map(|s| parse_cpulist(&s))
                    .unwrap_or_default(),
                memory_bytes: read(base.join("meminfo"))
                    .and_then(|s| parse_memtotal_kb(&s))
                    .unwrap_or(0),
                hugepages,
                reserved_cpus: vec![],
            });
        }
    }
    if out.is_empty() {
        // Kernels without NUMA sysfs: one node with everything.
        let cpus = read("/sys/devices/system/cpu/online")
            .map(|s| parse_cpulist(&s))
            .unwrap_or_default();
        let mem = read("/proc/meminfo")
            .and_then(|s| parse_memtotal_kb(&s))
            .unwrap_or(0);
        out.push(NumaNode {
            id: 0,
            cpus,
            memory_bytes: mem,
            ..Default::default()
        });
    }
    out.sort_by_key(|n| n.id);
    out
}

/// Whether the root file system of the host image protects what is on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskProtection {
    /// Neither marker: sealed, or not the host image (its disk is the operator's business).
    NoMarker,
    /// `torngat-seal-root` has not run yet: the disk key is still next to it.
    Provisional,
    /// Made without a TPM: the disk key is on the boot partition.
    Unprotected,
}

/// Says how this host's root file system is protected. The markers are the host image's.
pub fn disk_protection() -> DiskProtection {
    // An error (e.g. no permission to look) counts as present.
    let there = |f: &str| {
        !matches!(
            Path::new("/var/lib/torngat-seal").join(f).try_exists(),
            Ok(false)
        )
    };
    if there("unprotected") {
        DiskProtection::Unprotected
    } else if there("provisional.key") {
        DiskProtection::Provisional
    } else {
        DiskProtection::NoMarker
    }
}

/// The peer protocol number this node reports (0: none), set once by the daemon that runs the
/// agent, which knows the peer transport; the agent does not depend on it.
static PEER_PROTOCOL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Sets the peer protocol number reported from now on.
pub fn set_peer_protocol(number: u32) {
    PEER_PROTOCOL.store(number, std::sync::atomic::Ordering::Relaxed);
}

/// The ids of the keys a leader needs that this node holds, as it reports them
/// (`status.controller_keys`): set by the daemon once it holds and checked them (a controller
/// member that does not vote yet), `None` otherwise.
static CONTROLLER_KEYS: std::sync::Mutex<Option<torngat_api::node::ControllerKeys>> =
    std::sync::Mutex::new(None);

/// Sets the controller key ids reported from now on (sent within [`crate::HOST_EVERY`]).
pub fn set_controller_keys(ids: Option<torngat_api::node::ControllerKeys>) {
    *CONTROLLER_KEYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = ids;
}

/// The controller key ids reported now.
pub fn controller_keys() -> Option<torngat_api::node::ControllerKeys> {
    CONTROLLER_KEYS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Whether this node runs the controller's services, as it reports it (`status.runs_controller`):
/// set by the daemon once they run.
static RUNS_CONTROLLER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Sets whether this node runs the controller's services, sent at once (the status loop is woken)
/// when it changed (#564: a leader being removed reads it to choose whom it hands leadership to).
pub fn set_runs_controller(runs: bool) {
    if RUNS_CONTROLLER.swap(runs, std::sync::atomic::Ordering::Relaxed) != runs {
        CHANGED.notify_one();
    }
}

/// Whether this node runs the controller's services, as reported now (`None`: no).
pub fn runs_controller() -> Option<bool> {
    RUNS_CONTROLLER
        .load(std::sync::atomic::Ordering::Relaxed)
        .then_some(true)
}

/// Why the node's controller program refuses to start, as the node reports it
/// (`status.controller_refusal`): set by the daemon from the program's exit status, `None` once
/// it reports again (or for a node that holds no membership).
static CONTROLLER_REFUSAL: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);

/// Sets the controller program's refusal reported from now on (sent within
/// [`crate::HOST_EVERY`]); the one it replaces.
pub fn set_controller_refusal(refusal: Option<&'static str>) -> Option<&'static str> {
    std::mem::replace(
        &mut *CONTROLLER_REFUSAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        refusal,
    )
}

/// The controller program's refusal, as reported now.
pub fn controller_refusal() -> Option<&'static str> {
    *CONTROLLER_REFUSAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What is wrong with the node's copy of the store, as its member's replica says
/// (`status.member_fault`, #141): set by the daemon from the controller program's fresh report,
/// `None` without one.
static MEMBER_FAULT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Sets the member fault reported from now on, sent at once (the status loop is woken) when it
/// changed.
pub fn set_member_fault(fault: Option<String>) {
    let changed = {
        let mut f = MEMBER_FAULT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = *f != fault;
        *f = fault;
        changed
    };
    if changed {
        CHANGED.notify_one();
    }
}

/// The member fault, as reported now.
pub fn member_fault() -> Option<String> {
    MEMBER_FAULT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// What the node reports of its membership of the store (`status.membership`): set by the daemon
/// from `node.json` and its wipes of the controller's directory; `None` until it is set (and on a
/// process that sets none).
static MEMBERSHIP: std::sync::Mutex<Option<torngat_api::node::MembershipReport>> =
    std::sync::Mutex::new(None);

/// Told when a field of the status that is sent at once changed ([`set_membership`],
/// [`set_member_fault`], [`set_runs_controller`]): the status loop wakes then, not at its next
/// look.
static CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Sets the membership reported from now on, sent at once (the status loop is woken); whether it
/// changed.
pub fn set_membership(report: Option<torngat_api::node::MembershipReport>) -> bool {
    let changed = {
        let mut m = MEMBERSHIP
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = *m != report;
        *m = report;
        changed
    };
    if changed {
        CHANGED.notify_one();
    }
    changed
}

/// The membership, as reported now.
pub fn membership() -> Option<torngat_api::node::MembershipReport> {
    MEMBERSHIP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Waits until a field sent at once changed (a change made before the wait, and not waited for
/// yet, ends it at once).
pub(crate) async fn changed() {
    CHANGED.notified().await;
}

/// Collects this host's inventory.
pub fn collect(agent_version: &str) -> NodeStatus {
    let arch = match std::env::consts::ARCH {
        "aarch64" => Arch::Aarch64,
        "riscv64" => Arch::Riscv64,
        _ => Arch::X86_64,
    };
    let mut traits = BTreeSet::new();
    if accelerated(Path::new("/")) {
        traits.insert("kvm".to_owned());
    }
    if Path::new("/dev/tpmrm0").exists() {
        traits.insert("tpm2".to_owned());
    }
    if disk_protection() != DiskProtection::NoMarker {
        traits.insert("disk-not-protected".to_owned());
    }
    NodeStatus {
        phase: Default::default(),
        agent_version: Some(agent_version.to_owned()),
        peer_protocol: Some(PEER_PROTOCOL.load(std::sync::atomic::Ordering::Relaxed))
            .filter(|n| *n != 0),
        inventory: Inventory {
            arch,
            cpu_model: None,
            numa_nodes: numa_nodes(),
            devices: vec![],
            traits,
        },
        // Server-set.
        certificate: None,
        // Filled by the session, which knows the certificate.
        held_certificate_expire_time: None,
        // Filled by the session (`host::collect`), which can wait for the programs it runs.
        host: None,
        // Server-set (the control protocol from the registration's own field).
        control_address: None,
        control_protocol: None,
        member: None,
        member_error: None,
        boot: None,
        controller_keys: controller_keys(),
        runs_controller: runs_controller(),
        controller_refusal: controller_refusal().map(str::to_owned),
        member_fault: member_fault(),
        // Server-set: when the controller stored a change of the member fault.
        member_fault_since: None,
        membership: membership(),
        // Server-set: when the controller stored the report.
        membership_time: None,
        // Filled by the session, from what the agent keeps (`Kept::compute_report`).
        compute: None,
        // Server-set.
        compute_since: None,
        role_removals: Vec::new(),
        roles: Vec::new(),
        reachability: None,
        // Server-set: the leader's scheduler, shown by the API on its own node only.
        scheduler: None,
    }
}

/// Whether the host under `root` (`/`, or a made-up tree in tests) has hardware acceleration for
/// its guests: `/dev/kvm` exists. It gives the inventory trait `kvm` and, while the roles kept
/// hold `compute`, the compute report's error [`torngat_api::node::COMPUTE_ERROR_NO_ACCELERATION`]
/// when it has none (#167, owner's decision Q255 b).
pub fn accelerated(root: &Path) -> bool {
    root.join("dev/kvm").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #564: a change of whether this node runs the controller's services wakes the status loop
    /// (`changed`), so that it is sent at once and not at the next look ([`crate::HOST_EVERY`]):
    /// a leader being removed reads it to choose whom it hands leadership to.
    #[tokio::test]
    async fn a_change_of_runs_controller_wakes_the_status_loop() {
        let before = runs_controller() == Some(true);
        // A wake left by an earlier change is taken first.
        let _ = tokio::time::timeout(std::time::Duration::ZERO, changed()).await;
        set_runs_controller(!before);
        let woke = tokio::time::timeout(std::time::Duration::from_secs(1), changed()).await;
        set_runs_controller(before);
        assert!(woke.is_ok(), "the status loop was not woken");
    }

    #[test]
    fn cpulist() {
        assert_eq!(parse_cpulist("0-3,8,10-11\n"), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(parse_cpulist(""), Vec::<u32>::new());
        assert_eq!(parse_cpulist("5-2,x,7"), vec![7]);
        assert_eq!(parse_cpulist("0-4294967295"), Vec::<u32>::new());
    }

    #[test]
    fn memtotal() {
        assert_eq!(
            parse_memtotal_kb("MemTotal:       16384 kB\nMemFree: 1 kB"),
            Some(16384 * 1024)
        );
        assert_eq!(
            parse_memtotal_kb("Node 0 MemTotal:  2048 kB"),
            Some(2048 * 1024)
        );
        assert_eq!(parse_memtotal_kb("nothing"), None);
    }

    #[test]
    fn collected_inventory_is_valid() {
        let s = collect("test");
        assert_eq!(s.validate(), Ok(()));
        assert!(!s.inventory.numa_nodes.is_empty());
    }
}
