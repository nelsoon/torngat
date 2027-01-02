//! The LVM driver on a volume group made on a loop device. Needs root and lvm2; removes what it made:
//!
//!   cargo test -p torngat-agent --test lvm --no-run    # then run the binary with sudo, --ignored

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/modes.rs"]
mod modes;

use std::io::{Read, Seek, SeekFrom};
use std::process::Command;

use tonic::Code;
use torngat_agent::storage::crypt::Header;
use torngat_agent::storage::{Crypt, Cryptsetup, Driver, LvmDriver};
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

const MIB: u64 = 1 << 20;

fn run(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A volume group on loop devices, removed when dropped.
struct Group {
    name: String,
    /// Loop devices and their files.
    devs: Vec<(String, tempfile::NamedTempFile)>,
}

fn loop_dev(mib: u64) -> (String, tempfile::NamedTempFile) {
    let file = tempfile::NamedTempFile::new_in("/var/tmp").unwrap();
    file.as_file().set_len(mib * MIB).unwrap();
    let dev = run(
        "losetup",
        &["--find", "--show", file.path().to_str().unwrap()],
    );
    (dev, file)
}

impl Group {
    fn new() -> Self {
        Self::on(&[512])
    }
    /// On one loop device of each size, in MiB.
    fn on(mib: &[u64]) -> Self {
        let devs: Vec<_> = mib.iter().map(|m| loop_dev(*m)).collect();
        let name = format!("tgtest{}", &Uuid::now_v7().simple().to_string()[24..]);
        let mut a = vec!["vgcreate", "--yes", &name];
        a.extend(devs.iter().map(|(d, _)| d.as_str()));
        run("lvm", &a);
        Self { name, devs }
    }
    fn lv(&self, args: &[&str]) {
        let mut a = vec!["lvcreate", "--yes", "--activate=y"];
        a.extend(args);
        a.push(&self.name);
        run("lvm", &a);
    }
    fn tags(&self, what: &str) -> String {
        let (cmd, field) = if what.contains('/') {
            ("lvs", "lv_tags")
        } else {
            ("vgs", "vg_tags")
        };
        run("lvm", &[cmd, "--noheadings", "-o", field, what])
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = Command::new("lvm")
            .args(["vgremove", "--yes", "--force", &self.name])
            .status();
        for (dev, _) in &self.devs {
            let _ = Command::new("lvm")
                .args(["pvremove", "--yes", dev])
                .status();
            let _ = Command::new("losetup").args(["--detach", dev]).status();
        }
    }
}

fn pool(g: &Group, cluster: Uuid, uid: Uuid) -> Option<Pool> {
    Some(Pool {
        uid: uid.to_string(),
        cluster_uid: cluster.to_string(),
        source: g.name.clone(),
    })
}

fn zeros_at(dev: &str, offset: u64, len: u64) -> bool {
    let mut f = std::fs::File::open(dev).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf).unwrap();
    buf.iter().all(|&b| b == 0)
}

fn junk(dev: &str, mib: u64) {
    run(
        "dd",
        &[
            "if=/dev/urandom",
            &format!("of={dev}"),
            "bs=1M",
            &format!("count={mib}"),
            "conv=fsync",
            "status=none",
        ],
    );
}

async fn attach(d: &LvmDriver, p: &Option<Pool>, uid: Uuid) -> String {
    let r = d
        .attach_volume(AttachVolumeRequest {
            pool: p.clone(),
            uid: uid.to_string(),
            mode: AttachMode::Writer.into(),
            epoch: 1,
        })
        .await
        .unwrap();
    let Some(Device::Block(b)) = r.device else {
        panic!("no block device")
    };
    b.path
}

#[tokio::test]
#[ignore = "needs root and lvm2"]
async fn volumes_in_a_volume_group() {
    let g = Group::new();
    let d = LvmDriver;
    let (cluster, uid) = (Uuid::now_v7(), Uuid::now_v7());
    let p = pool(&g, cluster, uid);
    let code = |s: tonic::Status| s.code();

    // Someone else's volume, and old data where ours will go.
    g.lv(&["--size", "64m", "--name", "other"]);
    g.lv(&["--size", "200m", "--name", "old"]);
    junk(&format!("/dev/{}/old", g.name), 200);
    run("lvm", &["lvremove", "--yes", &format!("{}/old", g.name)]);

    // Unmarked: only claiming works; another cluster's mark is refused.
    let err = d.get_pool(GetPoolRequest { pool: p.clone() }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert_eq!(g.tags(&g.name), format!("torngat:{cluster}:{uid}"));
    let other = pool(&g, Uuid::now_v7(), Uuid::now_v7());
    let err = d.claim_pool(ClaimPoolRequest { pool: other }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    let missing = Some(Pool {
        source: "tgnosuchgroup".into(),
        ..p.clone().unwrap()
    });
    let err = d
        .claim_pool(ClaimPoolRequest {
            pool: missing.clone(),
        })
        .await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::NotFound);
    // A group out of sight is not taken as released.
    let err = d.release_pool(ReleasePoolRequest { pool: missing }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::NotFound);

    // What others use is not counted.
    let info = d
        .get_pool(GetPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert_eq!(info.allocation_unit_bytes, 4 * MIB);
    assert!(info.capacity_bytes <= 512 * MIB - 64 * MIB, "{info:?}");
    assert!(info.capacity_bytes >= 400 * MIB, "{info:?}");

    // Created over old data: the first and last 16 MiB are zeros; left inactive.
    let v = Uuid::now_v7();
    let create = |uid: Uuid, size: u64| CreateVolumeRequest {
        pool: p.clone(),
        uid: uid.to_string(),
        size_bytes: size,
    };
    let size = d
        .create_volume(create(v, 63 * MIB))
        .await
        .unwrap()
        .size_bytes;
    assert_eq!(size, 64 * MIB);
    let at = format!("{}/torngat-{v}", g.name);
    assert!(!g.tags(&at).contains("zeroing"));
    assert_eq!(
        d.create_volume(create(v, 200 * MIB))
            .await
            .unwrap()
            .size_bytes,
        64 * MIB
    );
    let dev = attach(&d, &p, v).await;
    assert!(dev.starts_with("/dev/mapper/"), "{dev}");
    assert!(zeros_at(&dev, 0, 16 * MIB) && zeros_at(&dev, 48 * MIB, 16 * MIB));
    assert_eq!(
        Cryptsetup.header(dev.as_ref()).await.unwrap(),
        Header::Blank
    );

    // A creation cut short is finished.
    let w = Uuid::now_v7();
    let mark = format!("torngat:{cluster}:{uid}");
    g.lv(&[
        "--size",
        "32m",
        "--name",
        &format!("torngat-{w}"),
        "--addtag",
        &mark,
        "--addtag",
        "torngat-zeroing",
    ]);
    junk(&format!("/dev/{}/torngat-{w}", g.name), 32);
    let err = d
        .attach_volume(AttachVolumeRequest {
            pool: p.clone(),
            uid: w.to_string(),
            mode: AttachMode::Writer.into(),
            epoch: 1,
        })
        .await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    d.create_volume(create(w, 32 * MIB)).await.unwrap();
    let wdev = attach(&d, &p, w).await;
    assert!(zeros_at(&wdev, 0, 16 * MIB) && zeros_at(&wdev, 16 * MIB, 16 * MIB));

    // Only this pool's volumes are listed.
    let list = d
        .list_volumes(ListVolumesRequest { pool: p.clone() })
        .await
        .unwrap();
    let mut found: Vec<_> = list.volumes.iter().map(|x| x.uid.clone()).collect();
    found.sort();
    let mut want = vec![v.to_string(), w.to_string()];
    want.sort();
    assert_eq!(found, want);
    assert!(list.volumes.iter().all(|x| x.attached));

    // Grown while attached.
    let grown = d
        .grow_volume(GrowVolumeRequest {
            pool: p.clone(),
            uid: v.to_string(),
            size_bytes: 128 * MIB,
        })
        .await
        .unwrap();
    assert_eq!(grown.size_bytes, 128 * MIB);
    let err = d.create_volume(create(Uuid::now_v7(), 2048 * MIB)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::ResourceExhausted);

    // Open: neither detached nor deleted.
    let held = std::fs::File::open(&dev).unwrap();
    let del = |uid: Uuid| DeleteVolumeRequest {
        pool: p.clone(),
        uid: uid.to_string(),
    };
    let err = d.delete_volume(del(v)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    let det = |uid: Uuid| DetachVolumeRequest {
        pool: p.clone(),
        uid: uid.to_string(),
    };
    assert!(d.detach_volume(det(v)).await.is_err());
    drop(held);

    // A volume with our name but not our mark is never touched.
    let stranger = Uuid::now_v7();
    g.lv(&["--size", "8m", "--name", &format!("torngat-{stranger}")]);
    let err = d.delete_volume(del(stranger)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);

    // The pool keeps its mark while it holds volumes.
    let err = d.release_pool(ReleasePoolRequest { pool: p.clone() }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    for u in [v, w] {
        d.detach_volume(det(u)).await.unwrap();
        d.delete_volume(del(u)).await.unwrap();
        d.delete_volume(del(u)).await.unwrap();
        d.detach_volume(det(u)).await.unwrap();
    }
    let left = run("lvm", &["lvs", "--noheadings", "-o", "lv_name", &g.name]);
    let mut left: Vec<_> = left.split_whitespace().collect();
    left.sort();
    let stranger_name = format!("torngat-{stranger}");
    let mut expect = vec!["other", stranger_name.as_str()];
    expect.sort();
    assert_eq!(left, expect);
    d.release_pool(ReleasePoolRequest { pool: p.clone() })
        .await
        .unwrap();
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();
    assert_eq!(g.tags(&g.name), "");
}

#[tokio::test]
#[ignore = "needs root and lvm2"]
async fn a_volume_group_with_a_missing_device_is_faulted() {
    use pool_health::State;
    let mut g = Group::on(&[256, 256]);
    let d = LvmDriver;
    let p = pool(&g, Uuid::now_v7(), Uuid::now_v7());
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    let health = || async {
        d.get_pool(GetPoolRequest { pool: p.clone() })
            .await
            .unwrap()
            .health
            .unwrap()
    };
    let h = health().await;
    assert_eq!((h.state(), h.message.as_str()), (State::Healthy, ""));
    // No scrubs for a group on plain disks.
    let info = d
        .get_pool(GetPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert!(!info.capabilities.unwrap().scrubs);
    let err = d.scrub_pool(ScrubPoolRequest { pool: p.clone() }).await;
    assert_eq!(err.unwrap_err().code(), Code::FailedPrecondition);

    // The second device goes away, then comes back (on another loop device, maybe).
    let (dev, file) = g.devs.pop().unwrap();
    run("losetup", &["--detach", &dev]);
    let h = health().await;
    assert_eq!(h.state(), State::Faulted, "{h:?}");
    assert_eq!(h.message, "1 physical volume(s) missing");
    let back = run(
        "losetup",
        &["--find", "--show", file.path().to_str().unwrap()],
    );
    g.devs.push((back, file));
    run("lvm", &["pvscan", "--cache"]);
    let h = health().await;
    assert_eq!(h.state(), State::Healthy, "{h:?}");
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();
    println!("ok: faulted while a device is missing, healthy once it is back");
}

/// md arrays and what is under them, removed when dropped (with the check unit installed for the
/// test).
#[derive(Default)]
struct Md {
    arrays: Vec<String>,
    groups: Vec<String>,
    mappings: Vec<String>,
    loops: Vec<(String, tempfile::NamedTempFile)>,
}

const CHECK_UNIT: &str = "/run/systemd/system/torngat-md-check@.service";

impl Md {
    fn new() -> Self {
        let unit = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../image/sysext/tree/usr/lib/systemd/system/torngat-md-check@.service"
        );
        std::fs::copy(unit, CHECK_UNIT).unwrap();
        run("systemctl", &["daemon-reload"]);
        Self::default()
    }
    fn disk(&mut self) -> String {
        let (dev, file) = loop_dev(128);
        self.loops.push((dev.clone(), file));
        dev
    }
    /// A mirror of `devs`: its device (`/dev/mdN`).
    fn mirror(&mut self, devs: &[&str]) -> String {
        let name = format!("/dev/md/tg{}", &Uuid::now_v7().simple().to_string()[26..]);
        let mut a = vec![
            "--create",
            &name,
            "--run",
            "--assume-clean",
            "--level=1",
            "--metadata=1.2",
            "--raid-devices=2",
        ];
        a.extend(devs);
        run("mdadm", &a);
        let dev = std::fs::canonicalize(&name).unwrap().display().to_string();
        self.arrays.push(dev.clone());
        dev
    }
    fn group(&mut self, dev: &str) -> String {
        let name = format!("tgtest{}", &Uuid::now_v7().simple().to_string()[24..]);
        run("lvm", &["vgcreate", "--yes", &name, dev]);
        self.groups.push(name.clone());
        name
    }
    fn sys(dev: &str, f: &str) -> String {
        let n = dev.trim_start_matches("/dev/");
        std::fs::read_to_string(format!("/sys/block/{n}/md/{f}"))
            .unwrap()
            .trim()
            .to_owned()
    }
}

impl Drop for Md {
    fn drop(&mut self) {
        let quiet = |cmd: &str, args: &[&str]| {
            let _ = Command::new(cmd).args(args).output();
        };
        for g in &self.groups {
            quiet("lvm", &["vgremove", "--yes", "--force", g]);
        }
        for a in &self.arrays {
            quiet("lvm", &["pvremove", "--yes", a]);
            quiet("mdadm", &["--stop", a]);
        }
        for m in &self.mappings {
            quiet("dmsetup", &["remove", m]);
        }
        for (dev, _) in &self.loops {
            quiet("mdadm", &["--zero-superblock", dev]);
            quiet("losetup", &["--detach", dev]);
        }
        let _ = std::fs::remove_file(CHECK_UNIT);
        quiet("systemctl", &["daemon-reload"]);
    }
}

#[tokio::test]
#[ignore = "needs root, lvm2 and mdadm"]
async fn a_volume_group_on_md_raid() {
    use pool_health::State;
    let mut md = Md::new();
    let (a, b, spare) = (md.disk(), md.disk(), md.disk());
    let array = md.mirror(&[&a, &b]);
    let vg = md.group(&array);
    let d = LvmDriver;
    let p = Some(Pool {
        uid: Uuid::now_v7().to_string(),
        cluster_uid: Uuid::now_v7().to_string(),
        source: vg.clone(),
    });
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    let info = || async {
        d.get_pool(GetPoolRequest { pool: p.clone() })
            .await
            .unwrap()
    };
    let until = |what: &'static str, f: fn(&PoolHealth) -> bool| {
        let info = &info;
        async move {
            for _ in 0..300 {
                let h = info().await.health.unwrap();
                if f(&h) {
                    return h;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            panic!("never: {what}");
        }
    };
    let i = info().await;
    assert!(i.capabilities.unwrap().scrubs);
    let h = i.health.unwrap();
    assert_eq!((h.state(), h.message.as_str()), (State::Healthy, ""));

    // A check, through the unit (the driver cannot write sysfs in its sandbox).
    d.scrub_pool(ScrubPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    until("checked", |h| h.scan.is_none()).await;
    assert_eq!(Md::sys(&array, "last_sync_action"), "check");
    println!("ok: checked through torngat-md-check@");

    // A member fails: degraded, and not checked; rebuilt onto a spare.
    run("mdadm", &[&array, "--fail", &b]);
    let h = until("degraded", |h| h.state() == State::Degraded).await;
    let n = array.trim_start_matches("/dev/");
    assert_eq!(h.message, format!("{n}: 1 of 2 device(s) missing"));
    // Nothing to check while degraded: refused, so that the node asks again later.
    let err = d.scrub_pool(ScrubPoolRequest { pool: p.clone() }).await;
    assert_eq!(err.unwrap_err().code(), Code::FailedPrecondition);
    assert_eq!(Md::sys(&array, "sync_action"), "idle");
    run("mdadm", &[&array, "--remove", &b]);
    run("mdadm", &[&array, "--add", &spare]);
    until("rebuilt", |h| {
        h.state() == State::Healthy && h.scan.is_none()
    })
    .await;
    println!("ok: degraded with a member failed, healthy once rebuilt");
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();

    // An array on a decrypted volume of an instance (a mapping with such a name) is refused.
    let under = md.disk();
    let size = run("blockdev", &["--getsz", &under]);
    let mapping = format!("torngat-vol-{}", Uuid::now_v7());
    run(
        "dmsetup",
        &[
            "create",
            &mapping,
            "--table",
            &format!("0 {size} linear {under} 0"),
        ],
    );
    md.mappings.push(mapping.clone());
    let other = md.disk();
    let bad = md.mirror(&[&format!("/dev/mapper/{mapping}"), &other]);
    let bad_vg = md.group(&bad);
    let q = Some(Pool {
        uid: Uuid::now_v7().to_string(),
        cluster_uid: Uuid::now_v7().to_string(),
        source: bad_vg.clone(),
    });
    let err = d.claim_pool(ClaimPoolRequest { pool: q.clone() }).await;
    assert_eq!(err.unwrap_err().code(), Code::FailedPrecondition);
    let tags = run("lvm", &["vgs", "--noheadings", "-o", "vg_tags", &bad_vg]);
    assert_eq!(tags, "", "a refused group is not marked");
    println!("ok: a group on an array on a volume of an instance is refused");
}

#[tokio::test]
#[ignore = "needs root and lvm2"]
async fn a_reader_s_device_is_read_only() {
    let g = Group::new();
    let (d, p) = (LvmDriver, pool(&g, Uuid::now_v7(), Uuid::now_v7()));
    let claim = ClaimPoolRequest { pool: p.clone() };
    d.claim_pool(claim).await.unwrap();
    modes::an_attach_keeps_to_its_mode(&d, &p).await;
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();
}
