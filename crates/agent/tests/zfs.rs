//! The ZFS driver on a pool made on a loop device, found through a search directory of its own.
//! Needs root and ZFS; removes what it made:
//!
//!   cargo test -p torngat-agent --test zfs --no-run    # then run the binary with sudo, --ignored

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/modes.rs"]
mod modes;

use std::io::{Read, Seek, SeekFrom};
use std::process::Command;

use tonic::Code;
use torngat_agent::storage::crypt::Header;
use torngat_agent::storage::{Crypt, Cryptsetup, Driver, ZfsDriver};
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

const MIB: u64 = 1 << 20;

fn run(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Waits until udev is done: ZFS can deadlock when a pool goes while it still makes zvol devices.
fn settle() {
    run("udevadm", &["settle"]);
}

/// A loop device on a file, detached when dropped.
struct Loop {
    dev: String,
    _file: tempfile::NamedTempFile,
}

impl Loop {
    fn new(mib: u64) -> Self {
        let file = tempfile::NamedTempFile::new_in("/var/tmp").unwrap();
        file.as_file().set_len(mib * MIB).unwrap();
        let dev = run(
            "losetup",
            &["--find", "--show", file.path().to_str().unwrap()],
        );
        Self { dev, _file: file }
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = Command::new("losetup")
            .args(["--detach", &self.dev])
            .status();
    }
}

/// A ZFS pool on a loop device, linked from a search directory of its own; destroyed when
/// dropped, with the decoy's device-mapper table.
struct Zpool {
    name: String,
    search: tempfile::TempDir,
    disk: Loop,
    /// The other half of a mirror.
    mirror: Option<Loop>,
    decoy: Option<(String, Loop)>,
}

impl Zpool {
    fn new() -> Self {
        Self::with(false)
    }
    /// On one disk, or on a mirror of two.
    fn with(mirror: bool) -> Self {
        run("modprobe", &["zfs"]);
        let disk = Loop::new(1024);
        let mirror = mirror.then(|| Loop::new(1024));
        let name = format!("tgtest{}", &Uuid::now_v7().simple().to_string()[24..]);
        let mut args = vec![
            "create",
            "-o",
            "cachefile=none",
            "-O",
            "mountpoint=none",
            &name,
        ];
        if let Some(m) = &mirror {
            args.extend(["mirror", &disk.dev, &m.dev]);
        } else {
            args.push(&disk.dev);
        }
        run("zpool", &args);
        let search = tempfile::tempdir().unwrap();
        let z = Self {
            name,
            search,
            disk,
            mirror,
            decoy: None,
        };
        z.link(true);
        z
    }
    /// Shows the pool's disk in the search directory, or hides it.
    fn link(&self, shown: bool) {
        let at = self.search.path().join("disk");
        let _ = std::fs::remove_file(&at);
        if shown {
            std::os::unix::fs::symlink(&self.disk.dev, at).unwrap();
        }
    }
    fn get(&self, prop: &str, what: &str) -> String {
        run("zfs", &["get", "-H", "-p", "-o", "value", prop, what])
    }
    fn zvol(&self, name: &str, size: &str) {
        run(
            "zfs",
            &["create", "-V", size, &format!("{}/{name}", self.name)],
        );
    }
    fn imported(name: &str) -> bool {
        Command::new("zpool")
            .args(["list", name])
            .output()
            .unwrap()
            .status
            .success()
    }
}

impl Drop for Zpool {
    fn drop(&mut self) {
        settle();
        let _ = Command::new("zpool")
            .args(["destroy", "-f", &self.name])
            .status();
        if let Some((mapping, _)) = &self.decoy {
            if Zpool::imported("tgdecoy") {
                let _ = Command::new("zpool")
                    .args(["export", "-f", "tgdecoy"])
                    .status();
            }
            let _ = Command::new("dmsetup").args(["remove", mapping]).output();
        }
        let _ = Command::new("dmsetup")
            .args(["remove", &format!("{}-hold", self.name)])
            .output();
    }
}

fn pool(name: &str, cluster: Uuid, uid: Uuid) -> Option<Pool> {
    Some(Pool {
        uid: uid.to_string(),
        cluster_uid: cluster.to_string(),
        source: name.into(),
    })
}

fn zeros_at(dev: &str, offset: u64, len: u64) -> bool {
    let mut f = std::fs::File::open(dev).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf).unwrap();
    buf.iter().all(|&b| b == 0)
}

async fn attach(d: &ZfsDriver, p: &Option<Pool>, uid: Uuid) -> String {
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
#[ignore = "needs root and ZFS"]
async fn volumes_in_a_zfs_pool() {
    let mut z = Zpool::new();
    let d = ZfsDriver::new(z.search.path());
    let (cluster, uid) = (Uuid::now_v7(), Uuid::now_v7());
    let p = pool(&z.name, cluster, uid);
    let mark = format!("{cluster}:{uid}");
    let code = |s: tonic::Status| s.code();

    // Someone else's volume.
    z.zvol("other", "64M");

    // Unmarked: only claiming works; another cluster's mark is refused.
    let err = d.get_pool(GetPoolRequest { pool: p.clone() }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert_eq!(z.get("torngat:pool", &z.name), mark);
    let other = pool(&z.name, Uuid::now_v7(), Uuid::now_v7());
    let err = d.claim_pool(ClaimPoolRequest { pool: other }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    let missing = pool("tgnosuchpool", cluster, uid);
    let err = d
        .claim_pool(ClaimPoolRequest {
            pool: missing.clone(),
        })
        .await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::NotFound);
    // A pool out of sight is not taken as released.
    let err = d.release_pool(ReleasePoolRequest { pool: missing }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::NotFound);

    // What others use is not counted.
    let info = d
        .get_pool(GetPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert_eq!(info.allocation_unit_bytes, 16 << 10);
    assert!(info.capabilities.unwrap().checksums);
    assert!(info.capacity_bytes <= 1024 * MIB - 64 * MIB, "{info:?}");
    assert!(info.capacity_bytes >= 700 * MIB, "{info:?}");

    // Made thick, with its settings; it reads as zeros.
    let v = Uuid::now_v7();
    let create = |uid: Uuid, size: u64| CreateVolumeRequest {
        pool: p.clone(),
        uid: uid.to_string(),
        size_bytes: size,
    };
    let size = d
        .create_volume(create(v, 63 * MIB + 1))
        .await
        .unwrap()
        .size_bytes;
    assert_eq!(size, 63 * MIB + (16 << 10));
    let at = format!("{}/torngat-{v}", z.name);
    for (prop, want) in [
        ("volmode", "dev"),
        ("compression", "off"),
        ("primarycache", "metadata"),
        ("sync", "standard"),
        ("volblocksize", "16384"),
        ("torngat:pool", mark.as_str()),
    ] {
        assert_eq!(z.get(prop, &at), want, "{prop}");
    }
    assert!(z.get("refreservation", &at).parse::<u64>().unwrap() >= size);
    assert_eq!(
        d.create_volume(create(v, 200 * MIB))
            .await
            .unwrap()
            .size_bytes,
        size
    );
    let dev = attach(&d, &p, v).await;
    assert!(dev.starts_with("/dev/zd"), "{dev}");
    assert!(zeros_at(&dev, 0, 16 * MIB) && zeros_at(&dev, size - 16 * MIB, 16 * MIB));
    assert_eq!(
        Cryptsetup.header(dev.as_ref()).await.unwrap(),
        Header::Blank
    );

    // Only this pool's volumes are listed: not one with our name but no mark of its own (it only
    // inherits the pool's).
    let stranger = Uuid::now_v7();
    z.zvol(&format!("torngat-{stranger}"), "8M");
    let w = Uuid::now_v7();
    d.create_volume(create(w, 32 * MIB)).await.unwrap();
    attach(&d, &p, w).await;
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
    let del = |uid: Uuid| DeleteVolumeRequest {
        pool: p.clone(),
        uid: uid.to_string(),
    };
    let err = d.delete_volume(del(stranger)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);

    // Grown, with its reservation; not past the free space.
    let grow = |size: u64| GrowVolumeRequest {
        pool: p.clone(),
        uid: v.to_string(),
        size_bytes: size,
    };
    assert_eq!(
        d.grow_volume(grow(128 * MIB)).await.unwrap().size_bytes,
        128 * MIB
    );
    assert!(z.get("refreservation", &at).parse::<u64>().unwrap() >= 128 * MIB);
    let err = d.grow_volume(grow(4096 * MIB)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::ResourceExhausted);
    let err = d.create_volume(create(Uuid::now_v7(), 4096 * MIB)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::ResourceExhausted);

    // Held by a device-mapper table (as its decrypted mapping holds it): not wiped nor deleted.
    let sectors = (128 * MIB / 512).to_string();
    let hold = format!("{}-hold", z.name);
    run(
        "dmsetup",
        &[
            "create",
            &hold,
            "--table",
            &format!("0 {sectors} linear {dev} 0"),
        ],
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/dev/mapper/{hold}"))
        .and_then(|mut f| {
            std::io::Write::write_all(&mut f, b"tenant data")?;
            f.sync_all()
        })
        .unwrap();
    let err = d.delete_volume(del(v)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    assert!(!zeros_at(&dev, 0, 11));
    run("dmsetup", &["remove", &hold]);

    // With a snapshot (which would keep the header): not wiped nor deleted.
    let snap = format!("{at}@kept");
    run("zfs", &["snapshot", &snap]);
    let err = d.delete_volume(del(v)).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    assert!(!zeros_at(&dev, 0, 11));
    run("zfs", &["destroy", &snap]);

    // Exported, as after a reboot where nothing imports it: imported again when asked for, from
    // the search directory only.
    settle();
    run("zpool", &["export", &z.name]);
    z.link(false);
    let err = d
        .get_pool(GetPoolRequest { pool: p.clone() })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);
    assert!(!Zpool::imported(&z.name));
    z.link(true);
    d.get_pool(GetPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert_eq!(
        run("zpool", &["get", "-H", "-o", "value", "cachefile", &z.name]),
        "none"
    );

    // A pool inside a volume of this platform (a tenant can write one in its disk) is never taken.
    let mapping = format!("torngat-vol-{}", Uuid::now_v7());
    let under = Loop::new(128);
    let sectors = (128 * MIB / 512).to_string();
    run(
        "dmsetup",
        &[
            "create",
            &mapping,
            "--table",
            &format!("0 {sectors} linear {} 0", under.dev),
        ],
    );
    z.decoy = Some((mapping.clone(), under));
    let inside = format!("/dev/mapper/{mapping}");
    run(
        "zpool",
        &[
            "create",
            "-o",
            "cachefile=none",
            "-O",
            "mountpoint=none",
            "tgdecoy",
            &inside,
        ],
    );
    settle();
    run("zpool", &["export", "tgdecoy"]);
    std::os::unix::fs::symlink(&inside, z.search.path().join("decoy")).unwrap();
    let decoy = pool("tgdecoy", cluster, Uuid::now_v7());
    let err = d.claim_pool(ClaimPoolRequest { pool: decoy }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    assert!(!Zpool::imported("tgdecoy"));

    // The pool keeps its mark while it holds volumes.
    let err = d.release_pool(ReleasePoolRequest { pool: p.clone() }).await;
    assert_eq!(err.map_err(code).unwrap_err(), Code::FailedPrecondition);
    let det = |uid: Uuid| DetachVolumeRequest {
        pool: p.clone(),
        uid: uid.to_string(),
    };
    for u in [v, w] {
        d.detach_volume(det(u)).await.unwrap();
        d.delete_volume(del(u)).await.unwrap();
        d.delete_volume(del(u)).await.unwrap();
    }
    let left = run(
        "zfs",
        &["list", "-H", "-o", "name", "-r", "-t", "volume", &z.name],
    );
    let mut left: Vec<_> = left.lines().collect();
    left.sort();
    let mut expect = vec![
        format!("{}/other", z.name),
        format!("{}/torngat-{stranger}", z.name),
    ];
    expect.sort();
    assert_eq!(left, expect);
    d.release_pool(ReleasePoolRequest { pool: p.clone() })
        .await
        .unwrap();
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();
    assert_eq!(z.get("torngat:pool", &z.name), "-");
}

/// Until the pool's health satisfies `f` (scans run in the background).
async fn health_until(
    d: &ZfsDriver,
    p: &Option<Pool>,
    what: &str,
    f: impl Fn(&PoolHealth) -> bool,
) -> PoolHealth {
    for _ in 0..300 {
        let h = d
            .get_pool(GetPoolRequest { pool: p.clone() })
            .await
            .unwrap()
            .health
            .unwrap();
        if f(&h) {
            return h;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("never: {what}");
}

#[tokio::test]
#[ignore = "needs root and ZFS"]
async fn health_and_scrubs_of_a_mirror() {
    use pool_health::State;
    let z = Zpool::with(true);
    let d = ZfsDriver::new(z.search.path());
    let p = pool(&z.name, Uuid::now_v7(), Uuid::now_v7());
    // Only on a pool marked as this one.
    let err = d.scrub_pool(ScrubPoolRequest { pool: p.clone() }).await;
    assert_eq!(err.unwrap_err().code(), Code::FailedPrecondition);
    d.claim_pool(ClaimPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    let info = d
        .get_pool(GetPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    assert!(info.capabilities.unwrap().scrubs);
    let h = info.health.unwrap();
    assert_eq!(h.state(), State::Healthy, "{h:?}");
    assert_eq!((h.last_scrub_end, h.scan), (0, None));

    // Asked twice: the second finds it running, or done.
    let before = time::OffsetDateTime::now_utc().unix_timestamp();
    d.scrub_pool(ScrubPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    d.scrub_pool(ScrubPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    let h = health_until(&d, &p, "scrubbed", |h| h.last_scrub_end != 0).await;
    assert!(h.last_scrub_end >= before - 1, "{h:?}");
    assert_eq!((h.last_scrub_errors, h.state()), (0, State::Healthy));
    println!("ok: scrubbed, healthy");

    // Half of the mirror gone: degraded, still scrubbed.
    let half = &z.mirror.as_ref().unwrap().dev;
    run("zpool", &["offline", &z.name, half]);
    let h = health_until(&d, &p, "degraded", |h| h.state() == State::Degraded).await;
    assert_eq!(h.message, "1 device(s) not online", "{h:?}");
    d.scrub_pool(ScrubPoolRequest { pool: p.clone() })
        .await
        .unwrap();
    run("zpool", &["online", &z.name, half]);
    let h = health_until(&d, &p, "healthy again", |h| {
        h.state() == State::Healthy && h.scan.is_none()
    })
    .await;
    assert_eq!(h.message, "");
    println!("ok: degraded with half of its mirror offline, healthy once it is back");
    settle();
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();
    println!("PASS");
}

#[tokio::test]
#[ignore = "needs root and ZFS"]
async fn a_reader_s_device_is_read_only() {
    let z = Zpool::new();
    let d = ZfsDriver::new(z.search.path());
    let p = pool(&z.name, Uuid::now_v7(), Uuid::now_v7());
    let claim = ClaimPoolRequest { pool: p.clone() };
    d.claim_pool(claim).await.unwrap();
    modes::an_attach_keeps_to_its_mode(&d, &p).await;
    d.release_pool(ReleasePoolRequest { pool: p })
        .await
        .unwrap();
}

/// The same while something else opens the pool's devices for a moment again and again, as udev does
/// after each write and each change of mode: an opening while the mode is being set puts the last one
/// back until it is closed.
#[tokio::test]
#[ignore = "needs root and ZFS"]
async fn a_device_keeps_to_its_mode_while_others_look_at_it() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    /// Ends the looking also when the test fails, before the pool goes.
    struct Looking(
        std::sync::Arc<AtomicBool>,
        Option<std::thread::JoinHandle<()>>,
    );
    impl Drop for Looking {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
            let _ = self.1.take().map(|t| t.join());
        }
    }

    let z = Zpool::new();
    let d = ZfsDriver::new(z.search.path());
    let p = pool(&z.name, Uuid::now_v7(), Uuid::now_v7());
    let claim = ClaimPoolRequest { pool: p.clone() };
    d.claim_pool(claim).await.unwrap();
    let (end, devices) = (
        std::sync::Arc::new(AtomicBool::new(false)),
        format!("/dev/zvol/{}", z.name),
    );
    let ended = end.clone();
    let look = std::thread::spawn(move || {
        while !ended.load(Ordering::Relaxed) {
            let open: Vec<_> = std::fs::read_dir(&devices)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| std::fs::File::open(e.path()).ok())
                .collect();
            std::thread::sleep(Duration::from_millis(3));
            drop(open);
            std::thread::sleep(Duration::from_millis(3));
        }
    });
    let _looking = Looking(end, Some(look));
    for _ in 0..5 {
        modes::an_attach_keeps_to_its_mode(&d, &p).await;
    }
}
