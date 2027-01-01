//! Instances as systemd units, with real QEMU and KVM. Needs root, systemd, QEMU, OVMF, mtools,
//! systemd-boot-efi and /dev/kvm:
//!
//!   cargo test -p torngat-agent --test qemu_units --no-run
//!   sudo <binary> --ignored --test-threads=1
//!
//! One test at a time: a runtime stops every instance it finds paused before its guest ran, the
//! other test's too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::process::Command;

use torngat_agent::qemu::{self, QemuConfig, QemuRuntime, console_log, unit};
use torngat_agent::storage::Attachment;
use torngat_agent::{Disk, Runtime};
use torngat_api::compute::{Instance, InstanceSpec, PowerState};
use torngat_api::{Name, Object, ObjectMeta, Scope};
use uuid::Uuid;

fn inst(name: &str) -> Instance {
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
            vcpus: 1,
            memory_mib: 128,
            capabilities: BTreeSet::new(),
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

fn show(uid: Uuid, property: &str) -> String {
    let out = Command::new("systemctl")
        .args([
            "show",
            &format!("--property={property}"),
            "--value",
            &unit(uid),
        ])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A field of `/proc/<pid>/status`.
fn status(pid: &str, field: &str) -> String {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    s.lines()
        .find_map(|l| l.strip_prefix(&format!("{field}:")))
        .unwrap()
        .trim()
        .to_owned()
}

fn ns(pid: &str, kind: &str) -> std::path::PathBuf {
    std::fs::read_link(format!("/proc/{pid}/ns/{kind}")).unwrap()
}

fn rt() -> QemuRuntime {
    QemuRuntime::new(QemuConfig {
        stop_timeout: std::time::Duration::from_secs(2),
        ..Default::default()
    })
}

#[tokio::test]
#[ignore = "needs root, systemd, QEMU and /dev/kvm"]
async fn instances_are_units_of_their_own() {
    let r = rt();
    let (a, b) = (inst("a"), inst("b"));
    let (ua, ub) = (a.metadata.uid, b.metadata.uid);
    r.start(&a, &[]).await.unwrap();
    r.start(&b, &[]).await.unwrap();
    // Idempotent.
    r.start(&a, &[]).await.unwrap();

    let mut users = BTreeSet::new();
    for u in [ua, ub] {
        assert_eq!(show(u, "ActiveState"), "active");
        let pid = show(u, "MainPID");
        let ids = status(&pid, "Uid");
        let uid: u32 = ids.split_whitespace().next().unwrap().parse().unwrap();
        assert!(uid != 0, "runs as root");
        // Real, effective, saved and file system uid are all the same.
        assert!(
            ids.split_whitespace().all(|x| x == uid.to_string()),
            "{ids}"
        );
        users.insert(uid);
        assert_eq!(status(&pid, "NoNewPrivs"), "1");
        assert_eq!(status(&pid, "CapEff"), "0000000000000000");
        assert_eq!(status(&pid, "CapBnd"), "0000000000000000");
        assert_ne!(ns(&pid, "net"), ns("1", "net"), "shares the host's network");
        assert_ne!(ns(&pid, "ipc"), ns("1", "ipc"), "shares the host's IPC");
        assert_ne!(ns(&pid, "mnt"), ns("1", "mnt"), "sees the host's /dev");
        assert!(std::path::Path::new(&console_log(u)).exists());
        assert_eq!(show(u, "LimitCORE"), "0");
        // Seccomp filters (systemd's, then QEMU's own).
        assert_eq!(status(&pid, "Seccomp"), "2");
        assert_eq!(show(u, "CPUQuotaPerSecUSec"), "1.500000s");
        assert_eq!(show(u, "LogRateLimitBurst"), "100");
        assert_eq!(show(u, "LogRateLimitIntervalUSec"), "30s");
        // What it sees of the host: no configuration, no other state, no node data.
        let root = format!("/proc/{pid}/root");
        let etc: BTreeSet<_> = std::fs::read_dir(format!("{root}/etc"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(etc.iter().all(|n| n == "ld.so.cache"), "{etc:?}");
        for hidden in [
            "/var/lib/torngat",
            "/var/log",
            "/run/systemd/private",
            "/home",
            // The names of the node's other units.
            "/sys/fs/cgroup",
        ] {
            let seen = std::fs::read_dir(format!("{root}{hidden}"));
            assert!(seen.map_or(true, |d| d.count() == 0), "QEMU sees {hidden}");
        }
        // No socket of the host's at a path, which its own network namespace would not close: the
        // name resolver's first.
        let resolver = "/run/systemd/resolve/io.systemd.Resolve";
        assert!(std::path::Path::new(resolver).exists(), "no resolver here");
        assert!(!std::path::Path::new(&format!("{root}{resolver}")).exists());
        let sockets = Command::new("find")
            .args([&format!("{root}/run"), "-type", "s"])
            .output()
            .unwrap();
        assert!(sockets.status.success());
        assert_eq!(String::from_utf8_lossy(&sockets.stdout), "");
        let mounts = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap();
        // Its /tmp and /var/tmp are in its memory, not on the node's disk.
        for t in ["/tmp", "/var/tmp"] {
            let fs = mounts
                .lines()
                .rfind(|l| l.split(' ').nth(4) == Some(t))
                .and_then(|l| l.split(" - ").nth(1))
                .and_then(|l| l.split(' ').next());
            assert_eq!(fs, Some("tmpfs"), "{t}");
        }
        // Its state is read-only but for its two files.
        let dir = format!("/var/lib/private/torngat-vm/{u}");
        let opts = |path: &str| {
            mounts
                .lines()
                .rfind(|l| l.split(' ').nth(4) == Some(path))
                .map(|l| l.split(' ').nth(5).unwrap_or("").to_owned())
        };
        assert!(opts(&dir).is_some_and(|o| o.starts_with("ro")), "{mounts}");
        for f in ["uefi-vars.fd", "console.log"] {
            let o = opts(&format!("{dir}/{f}"));
            assert!(
                o.as_deref().is_some_and(|o| o.starts_with("rw")),
                "{f}: {o:?}"
            );
        }
        assert_eq!(show(u, "DynamicUser"), "yes");
    }
    assert_eq!(users.len(), 2, "two instances share a user");

    // Q57 a (#144 step 1, S1-8): the state directory is 0711 and the console log 0606, so that the
    // agent, root without CAP_DAC_OVERRIDE, reads it as "other"; but no other user reaches it:
    // `/var/lib/private` is root's alone. Opened, never printed (`: <file`).
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let opens = |who: &[&str], path: &str| {
            Command::new(who[0])
                .args(&who[1..])
                .args(["/bin/sh", "-c", ": <\"$0\"", path])
                .status()
                .unwrap()
                .success()
        };
        let private = std::fs::metadata("/var/lib/private").unwrap();
        assert_eq!(
            (private.uid(), private.permissions().mode() & 0o777),
            (0, 0o700)
        );
        let pids: Vec<String> = [ua, ub].iter().map(|u| show(*u, "MainPID")).collect();
        let ids = |pid: &str| {
            status(pid, "Uid")
                .split_whitespace()
                .next()
                .unwrap()
                .to_owned()
        };
        for (i, u) in [ua, ub].into_iter().enumerate() {
            let dir = format!("/var/lib/private/torngat-vm/{u}");
            let m = std::fs::metadata(&dir).unwrap();
            assert_eq!(
                m.permissions().mode() & 0o7777,
                0o711,
                "the state directory"
            );
            let log = format!("{dir}/console.log");
            let m = std::fs::metadata(&log).unwrap();
            assert_eq!(m.permissions().mode() & 0o7777, 0o606, "the console log");
            // The other instance's user, and nobody, cannot open it, by either path.
            let other = ids(&pids[1 - i]);
            for path in [log.as_str(), &console_log(u)] {
                for who in [other.as_str(), "65534"] {
                    let setpriv = ["setpriv", "--reuid", who, "--regid", who, "--clear-groups"];
                    assert!(!opens(&setpriv, path), "another user opens a console log");
                }
                // Root under the agent's bounding set does (no CAP_DAC_OVERRIDE there).
                let agent = [
                    "setpriv",
                    "--bounding-set",
                    "-all,+net_admin,+sys_admin,+sys_rawio,+ipc_lock",
                    "--inh-caps",
                    "-all",
                ];
                assert!(opens(&agent, path), "the agent cannot open a console log");
            }
        }
    }

    // Found again by a new agent.
    let found: BTreeSet<_> = rt().running().await.into_iter().collect();
    assert!(found.contains(&ua) && found.contains(&ub), "{found:?}");

    // The control sockets are root's, made by systemd where QEMU cannot reach: a QEMU taken over
    // by its guest cannot put another instance's socket in their place. It has them open.
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        for u in [ua, ub] {
            let dir = format!("/run/torngat-vm-control/{u}");
            let m = std::fs::metadata(&dir).unwrap();
            // Messages without the instance's uid: CodeQL takes a uid for a secret.
            assert!(
                m.uid() == 0 && m.permissions().mode() & 0o777 == 0o700,
                "the control directory"
            );
            for s in ["qmp.sock", "console.sock"] {
                let m = std::fs::symlink_metadata(format!("{dir}/{s}")).unwrap();
                assert!(m.file_type().is_socket(), "{s}");
                assert!(
                    m.uid() == 0 && m.permissions().mode() & 0o777 == 0o600,
                    "{s}"
                );
            }
            assert!(!std::path::Path::new(&format!("/run/torngat-vm/{u}")).exists());
            let pid = show(u, "MainPID");
            let seen = std::fs::metadata(format!("/proc/{pid}/root/run/torngat-vm-control"));
            assert!(
                seen.is_err() || seen.unwrap().permissions().mode() & 0o777 == 0,
                "QEMU sees the control sockets"
            );
            // The listening socket (made in the host's network namespace) is one of QEMU's files.
            let listening = std::fs::read_to_string("/proc/1/net/unix").unwrap();
            let inode = listening
                .lines()
                .find(|l| l.ends_with(&format!("{dir}/qmp.sock")))
                .and_then(|l| l.split_whitespace().nth(6))
                .unwrap()
                .to_owned();
            assert!(
                open_in(&pid).contains(std::path::Path::new(&format!("socket:[{inode}]"))),
                "QEMU does not hold its socket"
            );
        }
    }

    // A guest that quits by itself: its socket goes with it, and asking it does not start it again.
    {
        let pid = show(ua, "MainPID");
        let _ = qmp(ua, &pid).execute("quit", None);
        for _ in 0..50 {
            if show(ua, "ActiveState") != "active" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(!r.running().await.contains(&ua));
        assert!(!std::path::Path::new(&format!("/run/torngat-vm-control/{ua}/qmp.sock")).exists());
        assert_ne!(show(ua, "ActiveState"), "active");
        r.start(&a, &[]).await.unwrap();
    }

    // Stopped: the unit is gone, the console log stays; it starts again.
    r.stop(ua).await.unwrap();
    assert!(!r.running().await.contains(&ua));
    assert_eq!(show(ua, "LoadState"), "not-found");
    assert!(std::path::Path::new(&console_log(ua)).exists());
    r.start(&a, &[]).await.unwrap();
    assert!(r.running().await.contains(&ua));

    for u in [ua, ub] {
        r.stop(u).await.unwrap();
        r.stop(u).await.unwrap();
    }
    assert!(!r.running().await.iter().any(|u| *u == ua || *u == ub));
}

/// The number of the host interface `name`: another one made with its name has another.
fn ifindex(name: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()
}

/// Two instances whose uids end alike have the same names for their taps (#571): the running
/// one's stay as they are when the other is started, which is refused, or stopped, also by an
/// agent started again; once it stopped, the other starts.
#[tokio::test]
#[ignore = "needs root, systemd, QEMU and /dev/kvm"]
async fn a_running_instance_keeps_its_interfaces() {
    let (mut a, mut b) = (inst("a"), inst("b"));
    let mut uid = *a.metadata.uid.as_bytes();
    uid[0] ^= 1;
    b.metadata.uid = Uuid::from_bytes(uid);
    for i in [&mut a, &mut b] {
        i.spec.interfaces =
            serde_json::from_value(serde_json::json!([{"network": "lan"}])).unwrap();
    }
    let (ua, ub) = (a.metadata.uid, b.metadata.uid);
    let port = torngat_agent::net::port_name(ua, 0);
    assert_eq!(port, torngat_agent::net::port_name(ub, 0));
    rt().start(&a, &[]).await.unwrap();
    let there = ifindex(&port);
    assert!(there.is_some(), "no tap {port}");
    // Each a runtime that knows nothing of the starts before it.
    let refused = rt().start(&b, &[]).await.unwrap_err();
    rt().stop(ub).await.unwrap();
    let (kept, runs) = (ifindex(&port), show(ua, "ActiveState"));
    rt().stop(ua).await.unwrap();
    let gone = ifindex(&port);
    let then = rt().start(&b, &[]).await;
    rt().stop(ub).await.unwrap();
    rt().forget(&BTreeSet::new()).await;
    assert_eq!(refused, torngat_agent::runtime::INTERFACES_TAKEN);
    assert_eq!((kept, runs.as_str()), (there, "active"));
    assert_eq!(gone, None);
    then.unwrap();
}

/// The loader a UEFI guest boots: systemd-boot (package systemd-boot-efi).
const LOADER: &str = "/usr/lib/systemd/boot/efi/systemd-bootx64.efi";

/// A disk a UEFI guest boots from: a FAT file system (no partition table) with the loader as
/// `\EFI\BOOT\BOOTX64.EFI`, made with mtools.
fn esp(dir: &std::path::Path) -> Vec<u8> {
    let f = dir.join("esp");
    std::fs::write(&f, vec![0u8; 8 << 20]).unwrap();
    let img = f.to_str().unwrap();
    for args in [
        vec!["mformat", "-i", img, "::"],
        vec!["mmd", "-i", img, "::/EFI", "::/EFI/BOOT"],
        vec!["mcopy", "-i", img, LOADER, "::/EFI/BOOT/BOOTX64.EFI"],
    ] {
        let ok = Command::new(args[0])
            .args(&args[1..])
            .status()
            .unwrap()
            .success();
        assert!(ok, "{args:?}");
    }
    std::fs::read(&f).unwrap()
}

/// A loop device over a new file of at least 1 MiB that starts with `head`, standing for a
/// volume.
struct Loop(String, std::path::PathBuf, Uuid);

impl Loop {
    fn new(dir: &std::path::Path, name: &str, head: &[u8]) -> Self {
        let f = dir.join(name);
        let mut data = head.to_vec();
        data.resize(data.len().max(1 << 20), 0);
        std::fs::write(&f, data).unwrap();
        let out = Command::new("losetup")
            .args(["--find", "--show"])
            .arg(&f)
            .output()
            .unwrap();
        assert!(out.status.success());
        Self(
            String::from_utf8(out.stdout).unwrap().trim().to_owned(),
            f,
            Uuid::now_v7(),
        )
    }

    fn size(&self) -> u64 {
        std::fs::metadata(&self.1).unwrap().len()
    }

    fn disk(&self, boot: bool) -> Disk {
        Disk {
            volume: self.2,
            attachment: Attachment::writable(&self.0),
            boot,
            size: self.size(),
            throttle: Default::default(),
        }
    }

    /// Grows the file and the device.
    fn grow(&self, size: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.1)
            .unwrap()
            .set_len(size)
            .unwrap();
        assert!(
            Command::new("losetup")
                .args(["-c", &self.0])
                .status()
                .unwrap()
                .success()
        );
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("losetup").args(["-d", &self.0]).status();
    }
}

async fn console_line(uid: Uuid, f: impl Fn(&str) -> bool) -> bool {
    for _ in 0..100 {
        let log = std::fs::read(console_log(uid)).unwrap_or_default();
        if String::from_utf8_lossy(&log).lines().any(&f) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    false
}

#[tokio::test]
#[ignore = "needs root, systemd, QEMU and /dev/kvm"]
async fn instances_boot_from_their_disks() {
    let dir = tempfile::Builder::new()
        .prefix("torngat-disks")
        .tempdir_in("/var/tmp")
        .unwrap();
    let boot = Loop::new(dir.path(), "boot", &esp(dir.path()));
    let data = Loop::new(dir.path(), "data", &[]);
    let r = rt();

    // Given its disks open, as files: it cannot open devices itself.
    let a = inst("a");
    let ua = a.metadata.uid;
    r.start(&a, &[boot.disk(true), data.disk(false)])
        .await
        .unwrap();
    // The firmware starts the loader from the boot disk (a PCI device), not one of its own.
    assert!(
        console_line(ua, |l| l.contains("BdsDxe: starting Boot0001")
            && l.contains("PciRoot"))
        .await,
        "did not boot from its disk"
    );
    // Its UEFI variables are its own, kept across restarts.
    let vars = format!("/var/lib/private/torngat-vm/{ua}/uefi-vars.fd");
    let size = std::fs::metadata(&vars).map(|m| m.len()).ok();
    assert_eq!(
        size,
        Some(540672),
        "UEFI variables missing or of the wrong size"
    );
    let pid = show(ua, "MainPID");
    let open = open_in(&pid);
    for d in [&boot.0, &data.0] {
        assert!(
            open.contains(std::path::Path::new(d)),
            "{d} not open: {open:?}"
        );
    }

    // Added while it runs, on a free port; and grown.
    let extra = Loop::new(dir.path(), "extra", &[]);
    r.attach(ua, &[boot.disk(true), data.disk(false), extra.disk(false)])
        .await
        .unwrap();
    assert!(
        open_in(&pid).contains(std::path::Path::new(&extra.0)),
        "not added"
    );
    data.grow(2 << 20);
    r.attach(ua, &[boot.disk(true), data.disk(false), extra.disk(false)])
        .await
        .unwrap();
    assert_eq!(qemu_size(ua, &pid, data.2), 2 << 20, "not grown");
    // Limited while it runs, with a burst; then the limits change, and go.
    let limited = |iops: u64, bps_wr: u64, burst: u64| Disk {
        throttle: torngat_api::storage::Throttle {
            iops,
            bps_wr,
            burst: (burst > 0).then_some(torngat_api::storage::Burst {
                factor: burst as u32,
                seconds: 30,
            }),
            ..Default::default()
        },
        ..data.disk(false)
    };
    for (iops, bps_wr, burst) in [(500, 1 << 20, 2), (800, 0, 0), (0, 0, 0)] {
        r.attach(
            ua,
            &[
                boot.disk(true),
                limited(iops, bps_wr, burst),
                extra.disk(false),
            ],
        )
        .await
        .unwrap();
        let t = qemu_throttle(ua, &pid, data.2);
        assert_eq!(
            (t["iops"].as_u64(), t["bps_wr"].as_u64(), t["bps"].as_u64()),
            (Some(iops), Some(bps_wr), Some(0)),
            "{t}"
        );
        let max = t
            .get("iops_max")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        assert_eq!(max, iops * burst, "{t}");
    }
    // Also from an agent that restarted, which asks QEMU what it has: nothing changes.
    let again = rt();
    again.running().await;
    again
        .attach(ua, &[boot.disk(true), data.disk(false), extra.disk(false)])
        .await
        .unwrap();
    assert_eq!(qemu_size(ua, &pid, extra.2), 1 << 20);
    assert_eq!(show(ua, "MainPID"), pid);

    // An agent that restarts finds it again: it ran, so it is not started again.
    assert!(rt().running().await.contains(&ua));
    assert_eq!(show(ua, "MainPID"), pid);

    // A disk that cannot be given: it does not start, and nothing is left.
    let b = inst("b");
    let ub = b.metadata.uid;
    let bad = Disk {
        volume: Uuid::now_v7(),
        attachment: Attachment::writable(dir.path().join("boot")),
        boot: true,
        size: 0,
        throttle: Default::default(),
    };
    let e = r.start(&b, &[bad]).await.unwrap_err();
    assert!(e.contains("not a block device"), "{e}");
    assert!(!r.running().await.contains(&ub));

    // Left paused before its guest ran (the agent stopped while starting it): stopped, so that
    // it is started again.
    let c = inst("c");
    let uc = c.metadata.uid;
    // Started once: its state is made.
    r.start(&c, &[]).await.unwrap();
    r.stop(uc).await.unwrap();
    let run = qemu::unit_command(&c, &QemuConfig::default());
    assert!(
        Command::new("systemd-run")
            .args(&run)
            .status()
            .unwrap()
            .success()
    );
    for _ in 0..50 {
        if show(uc, "ActiveState") != "activating" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(show(uc, "ActiveState"), "active");
    let mut found = true;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        found = rt().running().await.contains(&uc);
        if !found {
            break;
        }
    }
    assert!(!found, "a paused instance is taken as running");
    assert_eq!(show(uc, "LoadState"), "not-found");

    r.stop(ua).await.unwrap();
    assert!(!r.running().await.contains(&ua));

    // Deleted: its state (console log, UEFI variables) goes; that of the others stays.
    let state = |u: Uuid| std::path::PathBuf::from(format!("/var/lib/torngat-vm/{u}"));
    assert!(state(ua).join("uefi-vars.fd").exists());
    let others: BTreeSet<Uuid> = std::fs::read_dir("/var/lib/torngat-vm")
        .unwrap()
        .filter_map(|e| Uuid::parse_str(e.ok()?.file_name().to_str()?).ok())
        .filter(|u| *u != ua)
        .collect();
    r.forget(&others).await;
    assert!(!state(ua).exists(), "state left");
    for u in &others {
        assert!(state(*u).exists(), "{u} removed");
    }
}

/// The files a process has open.
fn open_in(pid: &str) -> BTreeSet<std::path::PathBuf> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.unwrap().path()).ok())
        .collect()
}

fn qmp(uid: Uuid, pid: &str) -> torngat_agent::qmp::Qmp {
    use std::time::Duration;
    let s =
        std::os::unix::net::UnixStream::connect(format!("/run/torngat-vm-control/{uid}/qmp.sock"))
            .unwrap();
    torngat_agent::qmp::Qmp::new(
        s,
        pid.parse().unwrap(),
        Duration::from_secs(5),
        Duration::from_secs(10),
    )
    .unwrap()
}

/// What QEMU says of `volume`'s disk limits (`query-block`'s `inserted`).
fn qemu_throttle(uid: Uuid, pid: &str, volume: Uuid) -> serde_json::Value {
    let blocks = qmp(uid, pid).execute("query-block", None).unwrap();
    let id = format!("disk-{volume}");
    blocks
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["qdev"].as_str().is_some_and(|q| q.contains(&id)))
        .map(|b| b["inserted"].clone())
        .unwrap_or_else(|| panic!("no disk {id} in {blocks}"))
}

/// The size QEMU gives `volume`'s disk.
fn qemu_size(uid: Uuid, pid: &str, volume: Uuid) -> u64 {
    let nodes = qmp(uid, pid)
        .execute(
            "query-named-block-nodes",
            Some(serde_json::json!({ "flat": true })),
        )
        .unwrap();
    let node = format!("v{}", &volume.simple().to_string()[2..]);
    nodes
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["node-name"] == node.as_str())
        .and_then(|n| n.pointer("/image/virtual-size"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("no node {node}"))
}

/// The agent's bounding set, as `torngatd.service` sets it (`setpriv` form).
const AGENT_BOUND: &str = "-all,+net_admin,+sys_admin,+sys_rawio,+ipc_lock";
/// Set in the copy of this test run under the agent's bound: the instance whose state it forgets.
const FORGET_UID: &str = "TORNGAT_TEST_FORGET_UID";

/// A deleted instance's state is removed by the agent under its own bound (no
/// `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH` or `CAP_FOWNER`): the forget unit empties it as the
/// instance's user, then the agent removes the directory it may only search (mode 0711). The
/// state is made as an instance's units make it; `forget` runs in a copy of this test started
/// under `setpriv --bounding-set` with the unit's list.
#[tokio::test]
#[ignore = "needs root and systemd"]
async fn a_deleted_instance_s_state_is_removed_under_the_agent_s_bound() {
    let state = |u: Uuid| std::path::PathBuf::from(format!("/var/lib/private/torngat-vm/{u}"));
    let others = |gone: Uuid| -> BTreeSet<Uuid> {
        std::fs::read_dir("/var/lib/private/torngat-vm")
            .into_iter()
            .flatten()
            .filter_map(|e| Uuid::parse_str(e.ok()?.file_name().to_str()?).ok())
            .filter(|u| *u != gone)
            .collect()
    };
    if let Ok(gone) = std::env::var(FORGET_UID) {
        // The copy under the bound: it holds none of the three capabilities.
        let caps = std::fs::read_to_string("/proc/self/status").unwrap();
        let eff = caps
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .map(|v| u64::from_str_radix(v.trim(), 16).unwrap())
            .unwrap();
        assert_eq!(
            eff & ((1 << 1) | (1 << 2) | (1 << 3)),
            0,
            "not bounded: {eff:x}"
        );
        let gone = Uuid::parse_str(&gone).unwrap();
        rt().forget(&others(gone)).await;
        assert!(!state(gone).exists(), "state left");
        return;
    }
    let gone = Uuid::now_v7();
    let props: Vec<String> = qemu::forget_properties(gone)
        .into_iter()
        .filter(|p| !p.starts_with("Description="))
        .chain(["Description=Torngat test: an instance's state".to_owned()])
        .collect();
    let mut c = Command::new("systemd-run");
    c.args(["--quiet", "--wait", "--collect"]);
    for p in &props {
        c.arg("-p").arg(p);
    }
    let made = c
        .args(["--", "/bin/sh", "-c"])
        .arg(format!(
            // The host's /etc and control groups are not seen, and the state is writable.
            "test ! -e /etc/passwd && ! ls /sys/fs/cgroup && cd /var/lib/private/torngat-vm/{gone} && : >uefi-vars.fd && : >console.log && chmod 0606 console.log && mkdir sub && : >sub/deep"
        ))
        .status()
        .unwrap();
    assert!(made.success());
    assert!(state(gone).join("console.log").exists());
    let kept = others(gone);
    let exe = std::env::current_exe().unwrap();
    let bounded = Command::new("setpriv")
        .args(["--bounding-set", AGENT_BOUND, "--inh-caps", "-all", "--"])
        .arg(exe)
        .args([
            "--ignored",
            "--exact",
            "a_deleted_instance_s_state_is_removed_under_the_agent_s_bound",
        ])
        .env(FORGET_UID, gone.to_string())
        .status()
        .unwrap();
    assert!(bounded.success(), "forget under the agent's bound");
    assert!(!state(gone).exists());
    for u in kept {
        assert!(state(u).exists(), "{u} removed");
    }
}

/// Set in the copy of [`the_forced_sweep_empties_the_vm_slice`] that sweeps under the agent's
/// bound.
const SWEEP: &str = "TORNGAT_TEST_SWEEP";

/// Whether systemd has `unit` active.
fn active(unit: &str) -> bool {
    let out = Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .unwrap();
    out.success()
}

/// RR-5 (#240), lab: the forced sweep of a removal of `compute`, through systemd and under the
/// agent's capability bound (no `CAP_KILL`): a running guest, a `torngat-vm-*` unit whose
/// instance the node keeps no state of, and a process in the VM slice outside any such unit are
/// all stopped, and the kernel then lists no process in the slice, read where systemd says it
/// is; a unit in the image tool's slice (`torngat-images.slice`) runs on. The guests' step is given a
/// few seconds here, not its 120 s (a guest without an operating system does not power off).
///
/// Stops every instance on this machine and deletes the state of all of them (console logs, UEFI
/// variables): only on a machine with nothing to keep.
///
///   cargo test -p torngat-agent --test qemu_units --no-run
///   sudo <binary> --ignored --exact the_forced_sweep_empties_the_vm_slice --test-threads=1
#[tokio::test]
#[ignore = "needs a node with KVM"]
async fn the_forced_sweep_empties_the_vm_slice() {
    use torngat_agent::sweep::Sweeper;
    let sweep = qemu::SystemdSweep::default();
    if std::env::var(SWEEP).is_ok() {
        sweep.ask_guests(std::time::Duration::from_secs(5)).await;
        sweep.stop_units().await.unwrap();
        assert_eq!(
            sweep.left().await.unwrap(),
            0,
            "processes left in the slice"
        );
        return;
    }
    let r = rt();
    let a = inst("a");
    r.start(&a, &[]).await.unwrap();
    let ghost = unit(Uuid::now_v7());
    let stray = "torngat-test-stray.service";
    // As an image import runs (its own slice): the sweep leaves it.
    let image = "torngat-image-test.service";
    for (u, slice) in [
        (ghost.as_str(), "torngat-vms.slice"),
        (stray, "torngat-vms.slice"),
        (image, "torngat-images.slice"),
    ] {
        let ran = Command::new("systemd-run")
            .args(["--quiet", "--collect", "--unit", u, "--slice", slice])
            .args(["--", "/bin/sleep", "600"])
            .status()
            .unwrap();
        assert!(ran.success(), "{u}");
    }
    let all = [unit(a.metadata.uid), ghost.clone(), stray.to_owned()];
    for u in all.iter().map(String::as_str).chain([image]) {
        assert!(active(u), "{u} runs");
    }
    // Where systemd puts the slices (the sweep reads the one systemd names).
    let group = |slice: &str| {
        let out = Command::new("systemctl")
            .args(["show", "-P", "ControlGroup", slice])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    assert_eq!(
        group("torngat-vms.slice"),
        "/torngat.slice/torngat-vms.slice"
    );
    assert_eq!(
        group("torngat-images.slice"),
        "/torngat.slice/torngat-images.slice"
    );
    assert!(sweep.left().await.unwrap() >= 3);
    let bounded = Command::new("setpriv")
        .args(["--bounding-set", AGENT_BOUND, "--inh-caps", "-all", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "the_forced_sweep_empties_the_vm_slice",
        ])
        .env(SWEEP, "1")
        .status()
        .unwrap();
    assert!(bounded.success(), "the sweep under the agent's bound");
    for u in &all {
        assert!(!active(u), "{u} still runs");
    }
    assert_eq!(sweep.left().await.unwrap(), 0);
    assert!(
        active(image),
        "the sweep stopped the image import: it must run on"
    );
    let _ = Command::new("systemctl").args(["stop", image]).status();
    // Its state stays (the sweep removes none); removed here, as a release would.
    r.forget(&BTreeSet::new()).await;
}
