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

/// The values of `key` in the unit, in order (systemd allows spaces around the `=`).
fn values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    lines(unit)
        .into_iter()
        .filter_map(|l| Some(l.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim()))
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
    for p in [
        "-/efi",
        "-/boot",
        "-/var/lib/torngat-controller",
        "-/var/lib/torngat-controller-serve",
        "-/var/lib/torngat-controller-platform",
        "-/var/lib/torngat-controller-tenant",
    ] {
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
    let mut units = Vec::new();
    for dir in UNIT_DIRS {
        for entry in std::fs::read_dir(image_file(dir)).unwrap() {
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

/// `openat2` always fails (`ENOSYS`) under `RestrictSUIDSGID=yes`: systemd's filter cannot read the
/// mode it is given behind a pointer, so it refuses the call whole. No test outside such a unit
/// sees that: a finished upload was opened with it, and no node could finish one. So nothing here
/// calls it, in Rust or in Go: the controller's programs, the formula program and some of the
/// agent's helpers run so, from the same crates. Dependencies that are not vendored are not read.
#[test]
fn nothing_calls_openat2_which_the_units_refuse() {
    let units = shipped_units();
    let refusing: Vec<_> = units
        .iter()
        .filter(|(_, u)| is_set(u, "RestrictSUIDSGID"))
        .map(|(n, _)| n.as_str())
        .collect();
    for name in [
        "torngat-controller-serve.service",
        "torngat-controller-platform.service",
        "torngat-controller-tenant.service",
    ] {
        assert!(refusing.contains(&name), "{name}: {refusing:?}");
    }
    let mut paths = Vec::new();
    for tree in ["api", "crates", "third_party", "formulas"] {
        walk(&image_file("..").join(tree), &mut paths);
    }
    let mut read = 0;
    for path in &paths {
        let code = path.extension().is_some_and(|e| e == "rs" || e == "go");
        if !code || path.ends_with(file!()) {
            continue;
        }
        read += 1;
        let text = std::fs::read_to_string(path).unwrap();
        for line in lines(&text).iter().filter(|l| !l.starts_with("//")) {
            let l = line.to_lowercase();
            assert!(
                !l.contains("openat2") && !l.contains("resolveflags"),
                "{}: `{line}`: openat2 fails with ENOSYS in every unit with RestrictSUIDSGID=yes \
                 ({refusing:?}). Open the path part by part with openat and O_NOFOLLOW, as \
                 open_unlinked in crates/uploads does",
                path.display()
            );
        }
    }
    assert!(read > 500, "the check looks at nothing: {read} files");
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

/// The base image's AppArmor pieces (#144 step 1, S1-9b): the loader of the agent's profiles, the
/// unit that writes the root device's rule, their scripts.
const APPARMOR_UNITS: [&str; 2] = ["torngat-apparmor.service", "torngat-apparmor-root.service"];
const APPARMOR_SCRIPTS: [&str; 2] = ["apparmor-load", "apparmor-root"];
/// The file the loader loads, and the directory its includes resolve under (the contract between
/// the base image and the platform extension).
const PROFILE_DIR: &str = "/usr/lib/torngat/apparmor.d";
const PROFILE: &str = "/usr/lib/torngat/apparmor.d/torngat-agent";

fn image_file(path: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../image")
        .join(path)
}

/// The base unit or script `name` as the image ships it (`mkosi.extra/usr/lib/DIR/NAME`).
fn base_file(dir: &str, name: &str) -> String {
    let path = image_file(&format!("mkosi.extra/usr/lib/{dir}/{name}"));
    std::fs::read_to_string(&path)
        .map_err(|e| format!("{}: {e}", path.display()))
        .unwrap()
}

/// Every path under `dir`, links not followed.
fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            walk(&path, out);
        }
        out.push(path);
    }
}

/// Q70 a, the base's half: the loader, the root device's unit and their scripts come with the
/// base image (they must be there before any extension is merged), never with the extension; no
/// profile of the agent comes with the base (they belong to the extension, signed with the agent).
#[test]
fn the_profiles_ship_with_the_agent_and_their_loader_with_the_base() {
    for unit in APPARMOR_UNITS {
        assert!(
            image_file(&format!("mkosi.extra/usr/lib/systemd/system/{unit}")).is_file(),
            "{unit} in the base"
        );
        assert!(
            !image_file(&format!("sysext/tree/usr/lib/systemd/system/{unit}")).exists(),
            "{unit} in the extension"
        );
    }
    for script in APPARMOR_SCRIPTS {
        assert!(
            image_file(&format!("mkosi.extra/usr/lib/torngat/{script}")).is_file(),
            "{script} in the base"
        );
        assert!(
            !image_file(&format!("sysext/tree/usr/lib/torngat/{script}")).exists(),
            "{script} in the extension"
        );
    }
    assert!(image_file("mkosi.extra/usr/lib/torngat/apparmor-parser.conf").is_file());
    // The extension's half: the file the loader loads, beside the agent.
    let profile = image_file(&format!("sysext/tree{PROFILE}"));
    assert!(
        profile.is_file() && std::fs::metadata(&profile).unwrap().len() > 0,
        "{PROFILE} in the extension"
    );
    let mut paths = Vec::new();
    walk(&image_file("mkosi.extra"), &mut paths);
    for path in paths {
        let in_profiles = path.components().any(|c| c.as_os_str() == "apparmor.d");
        assert!(
            !in_profiles && path.file_name().is_some_and(|n| n != "torngat-agent"),
            "a profile in the base image: {}",
            path.display()
        );
    }
}

/// `--fake-storage` (pools that are directories, for tests) is asked for by nothing the image ships:
/// neither the base nor the platform extension names it outside a comment, and the agent's unit
/// starts it without. Given by hand it is not refused: it only warns in the log.
#[test]
fn nothing_shipped_asks_for_fake_storage() {
    let mut paths = Vec::new();
    for tree in ["mkosi.extra", "sysext/tree"] {
        walk(&image_file(tree), &mut paths);
    }
    let mut read = 0;
    for path in paths.iter().filter(|p| p.is_file()) {
        let text = String::from_utf8_lossy(&std::fs::read(path).unwrap()).into_owned();
        read += 1;
        for line in lines(&text) {
            let code = line.split(" #").next().unwrap();
            assert!(!code.contains("fake-storage"), "{}: {line}", path.display());
        }
    }
    assert!(read > 50, "the check looks at nothing: {read} files");
    assert_eq!(values(SERVICE, "ExecStart"), ["/usr/bin/torngatd run"]);
}

/// The loader cannot be skipped and stops at the first error (Q73 a, Q142 a): a unit skipped by a
/// condition satisfies `Requires=`, and an ignored failure (`-`) would let the agent start without
/// its profile. It compiles every profile before it loads any (`--skip-kernel-load`, then
/// `--replace`), reads no file of `/etc` (its own empty configuration, no cache) and resolves
/// includes under the extension's directory only. Debian's own `apparmor.service`, which loads
/// `/etc/apparmor.d`, is masked (Q77 a).
#[test]
fn the_loader_fails_closed() {
    let loader = base_file("systemd/system", "torngat-apparmor.service");
    let root = base_file("systemd/system", "torngat-apparmor-root.service");
    for (name, unit) in [("loader", &loader), ("root device", &root)] {
        for l in lines(unit) {
            assert!(
                !l.starts_with("Condition") && !l.starts_with("Assert"),
                "{name}: {l}"
            );
        }
        assert_eq!(values(unit, "Type"), ["oneshot"], "{name}");
        assert_eq!(values(unit, "RemainAfterExit"), ["yes"], "{name}");
    }
    let script = "/usr/lib/torngat/apparmor-load";
    assert_eq!(values(&loader, "ExecStart"), [script]);
    assert_eq!(values(&loader, "ExecReload"), [script]);
    assert_eq!(
        values(&root, "ExecStart"),
        ["/usr/lib/torngat/apparmor-root"]
    );
    let words = |unit: &str, key: &str| -> Vec<String> {
        values(unit, key)
            .iter()
            .flat_map(|v| v.split_whitespace())
            .map(String::from)
            .collect()
    };
    assert!(words(&loader, "Requires").contains(&"torngat-apparmor-root.service".into()));
    for after in ["torngat-apparmor-root.service", "systemd-sysext.service"] {
        assert!(words(&loader, "After").contains(&after.into()), "{after}");
    }
    assert!(words(&loader, "Before").contains(&"torngatd.service".into()));
    assert!(words(&root, "Before").contains(&"torngat-apparmor.service".into()));

    let load = base_file("torngat", "apparmor-load");
    assert!(lines(&load).contains(&"set -eu"));
    let calls: Vec<Vec<&str>> = lines(&load)
        .into_iter()
        .filter(|l| l.starts_with("apparmor_parser "))
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    for (call, (step, not)) in calls.iter().zip([
        ("--skip-kernel-load", "--replace"),
        ("--replace", "--skip-kernel-load"),
    ]) {
        let has = |pair: [&str; 2]| call.windows(2).any(|w| w == pair);
        assert!(
            has(["--config-file", "/usr/lib/torngat/apparmor-parser.conf"]),
            "{call:?}"
        );
        assert!(has(["--base", PROFILE_DIR]), "{call:?}");
        assert!(call.contains(&"--skip-cache"), "{call:?}");
        assert!(call.contains(&step) && !call.contains(&not), "{call:?}");
        assert_eq!(call.last(), Some(&PROFILE), "{call:?}");
        assert!(
            !call.iter().any(|w| w.contains("||") || w.contains('&')),
            "{call:?}"
        );
    }
    for dir in [
        "mkosi.extra/usr/lib/systemd/system",
        "mkosi.extra/etc/systemd/system",
    ] {
        let mask = std::fs::read_link(image_file(&format!("{dir}/apparmor.service")));
        assert_eq!(
            mask.ok().as_deref(),
            Some(std::path::Path::new("/dev/null")),
            "{dir}/apparmor.service is not a mask"
        );
    }
    // No drop-in of either unit in the base's tree or the extension's: one could add a condition
    // or another command (the development images' drop-in is written by image/build.sh --dev and
    // checked by image/check-usr.sh).
    for tree in [
        "mkosi.extra/usr/lib/systemd/system",
        "mkosi.extra/etc/systemd/system",
        "sysext/tree/usr/lib/systemd/system",
    ] {
        for unit in APPARMOR_UNITS {
            let dropin = image_file(&format!("{tree}/{unit}.d"));
            assert!(
                !dropin.exists() && !dropin.is_symlink(),
                "{}",
                dropin.display()
            );
        }
    }
    // The loader starts on every node, joined or not (S1-9b's second step).
    let link = std::fs::read_link(image_file(
        "mkosi.extra/usr/lib/systemd/system/multi-user.target.wants/torngat-apparmor.service",
    ));
    assert_eq!(
        link.ok().as_deref(),
        Some(std::path::Path::new("../torngat-apparmor.service")),
        "the loader is not wanted by multi-user.target"
    );
}

/// The agent runs under its profile or not at all (#144 step 1, S1-9b, owner's decision Q143 a):
/// `AppArmorProfile=torngat-agent` once, without `-` (an ignored failure would start it
/// unconfined when the profile is not loaded), and it requires and is ordered after the loader (a
/// loader that failed at its start stops the agent's start).
#[test]
fn the_agent_runs_under_its_profile_or_not_at_all() {
    assert_eq!(values(SERVICE, "AppArmorProfile"), ["torngat-agent"]);
    let words = |key: &str| -> Vec<&str> {
        values(SERVICE, key)
            .into_iter()
            .flat_map(str::split_whitespace)
            .collect()
    };
    for key in ["Requires", "After"] {
        assert!(
            words(key).contains(&"torngat-apparmor.service"),
            "{key}: {:?}",
            words(key)
        );
    }
    // Still its socket: the line that names it gained the loader, it did not lose the socket.
    assert!(words("Requires").contains(&"torngatd.socket"));
    // No Wants= or BindsTo= stand-in, no second profile line in a drop-in of the extension.
    assert!(!words("Wants").contains(&"torngat-apparmor.service"));
    assert!(!image_file("sysext/tree/usr/lib/systemd/system/torngatd.service.d").exists());
}

/// The maintenance mask (Q227 b): the procedures that stop the agent mask `torngatd` only, so the
/// agent must be the one thing that starts the controller program. Its unit has no `[Install]`
/// (nothing enables it), no unit of the image (any kind, any directory) pulls it in or names it as
/// what it triggers, and no `.wants` or `.requires` link names it. Nothing else in the unit
/// directories bears its name (a `.socket`, `.path` or `.timer` of the same name would start it, an
/// alias would be a second name for it): only the unit itself and its drop-ins, which have no
/// `[Install]` either; and no link of another name points at it.
#[test]
fn only_the_agent_starts_the_controller_program() {
    // The name before the first '.' or '@': `torngat-controller.socket` and the template
    // `torngat-controller@.service` have it; `torngat-controller-wipe.service` does not (its own
    // unit, which the agent starts after a membership ends).
    const STEM: &str = "torngat-controller";
    const UNIT: &str = "torngat-controller.service";
    const STARTS: [&str; 9] = [
        "Wants",
        "Requires",
        "BindsTo",
        "Upholds",
        "OnSuccess",
        "OnFailure",
        "Unit",
        "Service",
        "Also",
    ];
    let own = image_file(&format!("sysext/tree/usr/lib/systemd/system/{UNIT}"));
    assert!(
        !lines(&std::fs::read_to_string(&own).unwrap()).contains(&"[Install]"),
        "{UNIT} has an [Install] section"
    );
    let mut paths = Vec::new();
    for dir in UNIT_DIRS {
        walk(&image_file(dir), &mut paths);
    }
    let drop_ins = own.with_extension("service.d");
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path == own {
            continue;
        }
        let in_drop_ins = path.parent() == Some(drop_ins.as_path());
        assert!(
            in_drop_ins || path == drop_ins || name.split(['.', '@']).next() != Some(STEM),
            "a unit or link of the controller's name: {}",
            path.display()
        );
        if let Ok(target) = std::fs::read_link(&path) {
            assert!(
                target.file_name().and_then(|n| n.to_str()) != Some(UNIT),
                "{} links to {UNIT}",
                path.display()
            );
        }
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !in_drop_ins || !lines(&text).contains(&"[Install]"),
            "{} gives {UNIT} an [Install] section",
            path.display()
        );
        for key in STARTS {
            for value in values(&text, key) {
                // A bare `torngat-controller` means its `.service` to systemd.
                assert!(
                    !value
                        .split_whitespace()
                        .any(|u| u.strip_suffix(".service").unwrap_or(u) == STEM),
                    "{} starts {UNIT} ({key}={value})",
                    path.display()
                );
            }
        }
    }
}

/// S6-N2 (#144 S2-6d): the serving program is started by the controller program's unit and by
/// nothing else, so that N11's mask of the agent holds for it too (only the agent starts the
/// controller program, and only its unit starts the serving program). The controller's unit wants
/// it, and no other unit of the image (any kind, any directory) names it under a key that starts
/// a unit; the controller's unit does so under `Wants=` only (`Requires=` would keep the store
/// from starting when it cannot). Nothing else in the unit directories bears its name (a
/// `.socket`, `.path` or `.timer` of it would start it, a `.wants` link would enable it): only
/// the unit itself and its drop-ins, without `[Install]`; and no link of another name points at
/// it.
#[test]
fn only_the_controller_program_s_unit_starts_the_serving_program() {
    only_the_controller_program_s_unit_starts("torngat-controller-serve");
}

/// S8-N4 (#144 S2-8c): the same of the scheduling program's unit.
#[test]
fn only_the_controller_program_s_unit_starts_the_scheduling_program() {
    only_the_controller_program_s_unit_starts("torngat-controller-schedule");
}

/// #571: the same of the operators' program's unit.
#[test]
fn only_the_controller_program_s_unit_starts_the_operators_program() {
    only_the_controller_program_s_unit_starts("torngat-controller-platform");
}

/// #571: the same of the customers' program's unit.
#[test]
fn only_the_controller_program_s_unit_starts_the_customers_program() {
    only_the_controller_program_s_unit_starts("torngat-controller-tenant");
}

/// #561: the same of the formula program's unit.
#[test]
fn only_the_controller_program_s_unit_starts_the_formula_program() {
    only_the_controller_program_s_unit_starts("torngat-formulas");
}

/// #559: the same of the unit in which that program judges the conditions of access.
#[test]
fn only_the_controller_program_s_unit_starts_the_program_for_conditions() {
    only_the_controller_program_s_unit_starts("torngat-formulas-conditions");
}

/// #558: the same of the unit of the program of the web interface's pages.
#[test]
fn only_the_controller_program_s_unit_starts_the_program_of_the_pages() {
    only_the_controller_program_s_unit_starts("torngat-web");
}

/// The rule of `only_the_controller_program_s_unit_starts_the_serving_program` for the unit
/// `<stem>.service`.
fn only_the_controller_program_s_unit_starts(stem: &str) {
    let unit = &format!("{stem}.service");
    const CONTROLLER: &str = "torngat-controller.service";
    const STARTS: [&str; 12] = [
        "Wants",
        "Requires",
        "Requisite",
        "BindsTo",
        "Upholds",
        "OnSuccess",
        "OnFailure",
        "Unit",
        "Service",
        "Also",
        "WantedBy",
        "RequiredBy",
    ];
    let names = |value: &str| {
        value
            .split_whitespace()
            .any(|u| u.strip_suffix(".service").unwrap_or(u) == stem)
    };
    let controller = image_file(&format!("sysext/tree/usr/lib/systemd/system/{CONTROLLER}"));
    let text = std::fs::read_to_string(&controller).unwrap();
    assert!(
        values(&text, "Wants").into_iter().any(names),
        "{CONTROLLER} does not want {unit}"
    );
    let own = image_file(&format!("sysext/tree/usr/lib/systemd/system/{unit}"));
    // Its own unit (#144 S2-6e) names the controller program under these two only, so that it
    // never starts it (N11) and is stopped before it.
    let text = std::fs::read_to_string(&own).unwrap();
    let mut keys: Vec<&str> = lines(&text)
        .into_iter()
        .filter_map(|l| l.split_once('='))
        .filter(|(_, v)| v.split_whitespace().any(|u| u == CONTROLLER))
        .map(|(k, _)| k)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["After", "PartOf"], "{unit} names {CONTROLLER}");
    let drop_ins = own.with_extension("service.d");
    let mut paths = Vec::new();
    for dir in UNIT_DIRS {
        walk(&image_file(dir), &mut paths);
    }
    for path in paths {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let in_drop_ins = path.parent() == Some(drop_ins.as_path());
        assert!(
            path == own
                || in_drop_ins
                || path == drop_ins
                || name.split(['.', '@']).next() != Some(stem),
            "a unit or link of {stem}'s name: {}",
            path.display()
        );
        if let Ok(target) = std::fs::read_link(&path) {
            assert!(
                target.file_name().and_then(|n| n.to_str()) != Some(unit),
                "{} links to {unit}",
                path.display()
            );
        }
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !(path == own || in_drop_ins) || !lines(&text).contains(&"[Install]"),
            "{} gives {unit} an [Install] section",
            path.display()
        );
        for key in STARTS {
            for value in values(&text, key) {
                assert!(
                    !names(value) || (path == controller && key == "Wants"),
                    "{} starts {unit} ({key}={value})",
                    path.display()
                );
            }
        }
    }
}
