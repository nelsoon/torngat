//! The agent's units as the image ships them (#144 step 1, S1-8): `torngatd.service` runs it as
//! root bounded to four capabilities, `torngatd.socket` makes its local socket. What the lab
//! shows of them is in `image/test/hardening.sh`; these hold the files to it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

const SERVICE: &str =
    include_str!("../../../image/sysext/tree/usr/lib/systemd/system/torngatd.service");
const SOCKET: &str =
    include_str!("../../../image/sysext/tree/usr/lib/systemd/system/torngatd.socket");
const ZFS: &str =
    include_str!("../../../image/sysext/tree/usr/lib/systemd/system/torngat-zfs-load.service");

/// The agent's system call filter (Q67 a, Q71 a).
const FILTER: &str = "SystemCallFilter=~@debug bpf process_vm_readv process_vm_writev \
    fanotify_init open_tree move_mount fsopen fsconfig fsmount fspick mount_setattr";

/// The unit's settings, comments left out.
fn lines(unit: &str) -> Vec<&str> {
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The values of `key` in the unit, in order.
fn values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    lines(unit)
        .into_iter()
        .filter_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .collect()
}

/// N7: the agent runs with these four capabilities at most (lab-only default), for it and all it
/// starts; never one of those that would give it the controller's files or memory.
#[test]
fn the_agent_is_root_bounded_to_four_capabilities() {
    assert_eq!(
        values(SERVICE, "CapabilityBoundingSet"),
        ["CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SYS_RAWIO CAP_IPC_LOCK"]
    );
    let l = lines(SERVICE);
    for want in [
        "AmbientCapabilities=",
        "NoNewPrivileges=yes",
        "ProtectProc=invisible",
        "DevicePolicy=closed",
        "LimitCORE=0",
        "ProtectKernelModules=yes",
        // Q67 a: no debugging calls, no BPF, no process_vm_readv/writev (in @ipc, not @debug).
        // Q71 a: no fanotify and none of the new mount calls (no idmapped mount, no file handed
        // around its modes).
        FILTER,
        // Q68 a: a refused call fails with EPERM, the same denial: a tool that probes a call
        // fails that call instead of being killed in the middle of its work.
        "SystemCallErrorNumber=EPERM",
        // No other architecture's entry points around the list.
        "SystemCallArchitectures=native",
        // Q71 a: no user namespace (in one, it would have every capability over a mount it
        // clones).
        "RestrictNamespaces=~user",
    ] {
        assert!(l.contains(&want), "{want}");
    }
    // Nothing allows them back: one filter line only (a later allow list would add to it).
    assert_eq!(
        values(SERVICE, "SystemCallFilter"),
        [FILTER.strip_prefix("SystemCallFilter=").unwrap()]
    );
    assert_eq!(values(SERVICE, "SystemCallErrorNumber"), ["EPERM"]);
    // One namespace line: a later one would replace or widen it.
    assert_eq!(values(SERVICE, "RestrictNamespaces"), ["~user"]);
    assert!(
        !l.iter()
            .any(|x| x.starts_with("User=") || x.starts_with("DynamicUser="))
    );
    // Nothing gives it a capability back (`+` runs a command as full root, only to make a
    // directory, no module loads).
    for (key, value) in l.iter().filter_map(|x| x.split_once('=')) {
        if key.starts_with("Exec") && value.starts_with('+') {
            assert!(value.starts_with("+/usr/bin/install -d "), "{key}={value}");
        }
        assert!(!value.contains("modprobe"), "{key}={value}");
    }
    let hidden: Vec<&str> = values(SERVICE, "InaccessiblePaths")
        .iter()
        .flat_map(|v| v.split_whitespace())
        .collect();
    for p in ["-/efi", "-/boot", "-/var/lib/torngat-controller"] {
        assert!(hidden.contains(&p), "{p}");
    }
}

/// Q160 a: kernel tunables stay read-only to the agent but for the network's, which it writes for
/// routers, the egress, the metadata namespace and the host (`/proc/sys/net` only; nothing else
/// of `/proc` or `/sys` writable).
#[test]
fn the_agent_writes_network_sysctls_only() {
    assert_eq!(values(SERVICE, "ProtectKernelTunables"), ["yes"]);
    let writable: Vec<&str> = values(SERVICE, "ReadWritePaths")
        .iter()
        .flat_map(|v| v.split_whitespace())
        .collect();
    assert!(writable.contains(&"/proc/sys/net"), "{writable:?}");
    for p in &writable {
        let p = p.trim_start_matches(['-', '+']);
        let kernel = p.starts_with("/proc") || p.starts_with("/sys");
        assert!(!kernel || p == "/proc/sys/net", "{p}");
    }
}

/// Its devices: block classes and the control devices it uses, never `/dev/kvm`, `/dev/mem` or a
/// class as wide as char-misc (lab-only default).
#[test]
fn the_agent_s_devices_are_listed() {
    let allowed = values(SERVICE, "DeviceAllow");
    assert!(!allowed.is_empty());
    for a in &allowed {
        let (dev, rights) = a.rsplit_once(' ').unwrap();
        assert_eq!(rights, "rw", "{a}");
        assert!(
            dev.starts_with("block-") || dev.starts_with("/dev/"),
            "a class other than block: {a}"
        );
        for never in ["/dev/kvm", "/dev/mem", "/dev/kmem", "/dev/port", "char-"] {
            assert!(!dev.starts_with(never), "{a}");
        }
    }
    for want in [
        "/dev/net/tun",
        "/dev/mapper/control",
        "/dev/tpmrm0",
        "/dev/zfs",
    ] {
        assert!(allowed.iter().any(|a| a.starts_with(want)), "{want}");
    }
    // ZFS's devices exist only once its module is loaded, before the list is set.
    let wants = values(SERVICE, "Wants").join(" ");
    let after = values(SERVICE, "After").join(" ");
    assert!(
        wants.contains("torngat-zfs-load.service") && after.contains("torngat-zfs-load.service")
    );
    let zfs = lines(ZFS);
    for want in [
        "Before=torngatd.service",
        "Type=oneshot",
        "ExecStart=-/usr/sbin/modprobe -q zfs",
        "ExecStart=-/usr/sbin/modprobe -q -a md_mod loop",
    ] {
        assert!(zfs.contains(&want), "{want}");
    }
    assert!(!zfs.contains(&"[Install]"));
}

/// `/dev/tpmrm0` as the image's udev makes it: Debian's `tpm-udev` (`60-tpm-udev.rules`, not in this
/// repository: `KERNEL=="tpmrm[0-9]*", MODE="0660", OWNER="tss", GROUP="tss"`), nothing for other
/// users. `image/test/hardening.sh` scenario `tpm` reads it on a node.
const TPM: &str = "/dev/tpmrm0";
const TPM_USER: &str = "tss";
const TPM_GROUP: &str = "tss";

/// The unit directories of the image: the host's (in `/usr` and in `/etc`), the initrd's and the
/// platform extension's.
const UNIT_DIRS: [&str; 4] = [
    "sysext/tree/usr/lib/systemd/system",
    "mkosi.extra/usr/lib/systemd/system",
    "mkosi.extra/etc/systemd/system",
    "initrd/mkosi.extra/usr/lib/systemd/system",
];

/// The service units the image ships, by name; links (masks, the `.wants` directories) left out.
/// Drop-ins are not read: none may change the agent's unit (it has no `.d` directory).
fn shipped_units() -> Vec<(String, String)> {
    let image = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../image");
    let mut units = Vec::new();
    for dir in UNIT_DIRS {
        for entry in std::fs::read_dir(image.join(dir)).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            assert!(
                !(name.starts_with("torngatd") && name.ends_with(".service.d")),
                "a drop-in directory for the agent's unit: {dir}/{name}"
            );
            if entry.file_type().unwrap().is_file() && name.ends_with(".service") {
                units.push((name, std::fs::read_to_string(entry.path()).unwrap()));
            }
        }
    }
    units
}

/// Whether the last value of boolean setting `key` is true, in any of systemd's spellings.
fn is_set(unit: &str, key: &str) -> bool {
    matches!(
        values(unit, key).last(),
        Some(&("yes" | "y" | "true" | "t" | "on" | "1"))
    )
}

/// Whether a device list entry's device can be the TPM's: its path (or a prefix or pattern of
/// it), the raw device, or a class that can hold either.
fn names_the_tpm(device: &str) -> bool {
    device.starts_with("/dev/tpm") || device.starts_with("char-tpm") || device == "char-misc"
}

/// Whether the unit's devices let it open the TPM: no private `/dev`, and no device list or one
/// that names it.
fn reaches_the_tpm(unit: &str) -> bool {
    if is_set(unit, "PrivateDevices") {
        return false;
    }
    let allowed = values(unit, "DeviceAllow");
    let closed = matches!(
        values(unit, "DevicePolicy").last(),
        Some(&("closed" | "strict"))
    );
    if allowed.is_empty() && !closed {
        return true;
    }
    allowed
        .iter()
        .filter_map(|a| a.split_whitespace().next())
        .any(names_the_tpm)
}

/// Whether the unit's process can open the TPM's device once it reaches it: as the device's user,
/// in its group, or as root with `CAP_DAC_OVERRIDE` in its bound.
fn opens_the_tpm(unit: &str) -> bool {
    let user = values(unit, "User").last().copied().unwrap_or("root");
    let dynamic = is_set(unit, "DynamicUser");
    let in_group = values(unit, "Group")
        .into_iter()
        .chain(values(unit, "SupplementaryGroups"))
        .flat_map(str::split_whitespace)
        .any(|g| g == TPM_GROUP);
    if in_group || (user == TPM_USER && !dynamic) {
        return true;
    }
    if dynamic || !matches!(user, "root" | "0") {
        return false;
    }
    let bound = values(unit, "CapabilityBoundingSet");
    assert!(
        !bound.iter().any(|b| b.starts_with('~')),
        "a negative bound is not read here: {bound:?}"
    );
    bound.is_empty()
        || bound
            .iter()
            .flat_map(|b| b.split_whitespace())
            .any(|c| c == "CAP_DAC_OVERRIDE")
}

/// Every unit the image ships that can reach the TPM can also open it: the device is `tss:tss`
/// 0660, so a unit run as root without `CAP_DAC_OVERRIDE` (the agent's, N7) needs the device's
/// group. The agent's TPM helper, its child, opens it read-write on every node with a TPM; the
/// controller's units never reach it. systemd takes a `#` within a line as part of the value (a
/// group named `#`), so no setting holds one.
#[test]
fn every_shipped_unit_that_reaches_the_tpm_can_open_it() {
    let units = shipped_units();
    for (name, unit) in &units {
        for l in lines(unit) {
            assert!(
                !l.contains('#'),
                "{name}: a '#' in a setting is part of its value, not a comment: {l}"
            );
        }
    }
    let reaching: Vec<_> = units.iter().filter(|(_, u)| reaches_the_tpm(u)).collect();
    let names: Vec<&str> = reaching.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"torngatd.service"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.starts_with("torngat-controller")),
        "{names:?}"
    );
    for (name, unit) in reaching {
        assert!(
            opens_the_tpm(unit),
            "{name} reaches {TPM} ({TPM_USER}:{TPM_GROUP} 0660) but cannot open it"
        );
    }
    let rights: Vec<&str> = values(SERVICE, "DeviceAllow")
        .into_iter()
        .filter_map(|a| a.strip_prefix(TPM)?.strip_prefix(' '))
        .collect();
    assert!(
        matches!(rights.as_slice(), [r] if r.contains('r') && r.contains('w')),
        "the agent's TPM entry: {rights:?}"
    );
}

/// Q58 b: its socket is made by systemd as the agent made it (root's, the controller's group,
/// 0660, at the path the controller asks on), and given to it as standard input; the agent is not
/// in the controller's group (its only group is the TPM's, `tss`).
#[test]
fn the_agent_s_socket_is_made_by_systemd_as_the_agent_made_it() {
    let s = lines(SOCKET);
    for want in [
        format!("ListenStream={}", torngat_local::SOCKET),
        "SocketUser=root".into(),
        "SocketGroup=torngat-controller".into(),
        "SocketMode=0660".into(),
        "Accept=no".into(),
        "PartOf=torngatd.service".into(),
    ] {
        assert!(s.contains(&want.as_str()), "{want}");
    }
    assert_eq!(values(SOCKET, "ListenStream").len(), 1, "one socket");
    assert!(!s.contains(&"[Install]"), "started only with the agent");
    let l = lines(SERVICE);
    for want in ["Requires=torngatd.socket", "StandardInput=socket"] {
        assert!(l.contains(&want), "{want}");
    }
    assert!(
        values(SERVICE, "After")
            .join(" ")
            .contains("torngatd.socket")
    );
    // Its output never goes to the socket.
    for key in ["StandardOutput", "StandardError"] {
        assert_eq!(values(SERVICE, key), ["journal"], "{key}");
    }
    // In no group but the TPM's (never the controller's, Q58 b).
    assert_eq!(values(SERVICE, "SupplementaryGroups"), [TPM_GROUP]);
    assert!(values(SERVICE, "Group").is_empty());
    // The metadata table's directory: set-group-id, of the metadata process's group.
    assert!(l.contains(
        &"ExecStartPre=+/usr/bin/install -d -m 2750 -o root -g torngat-meta /run/torngat-meta"
    ));
}
