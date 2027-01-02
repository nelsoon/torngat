//! Volumes on loop devices with the real `cryptsetup`, the udev rule that keeps the host from
//! probing what is in them, a format that was cut, and the header reader on what cryptsetup writes.
//! Needs root, cryptsetup, e2fsprogs and udev; changes nothing that stays (the files behind the loop
//! devices go in `TORNGAT_LAB_DIR`, `/var/tmp` by default):
//!
//!   cargo test -p torngat-agent --test luks --no-run    # then run the binary with sudo, --ignored

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/modes.rs"]
mod modes;

use std::path::{Path, PathBuf};
use std::process::Command;

use torngat_agent::storage::crypt::{Header, Mapping};
use torngat_agent::storage::luks2::{self, Slots};
use torngat_agent::storage::{Attachment, Crypt, Cryptsetup, Driver, FileDriver, mapping};
use torngat_api::storage::VolumeUse;
use torngat_proto::storage::v1::attach_volume_response::Device;
use torngat_proto::storage::v1::*;
use uuid::Uuid;

const MIB: u64 = 1 << 20;
/// What the volumes here are opened for.
const USE: VolumeUse = VolumeUse::Instance(Uuid::from_u128(1));

/// A mapping of `size` bytes, opened for [`USE`].
fn open(size: u64) -> Mapping {
    Mapping {
        size,
        read_only: false,
        used_for: Some(USE),
    }
}

const RULE: &str = "59-torngat-volumes.rules";

fn run(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Installs the image's rule for this test only (`/run` is not kept), and removes it after.
struct UdevRule(PathBuf);

impl UdevRule {
    fn install() -> Self {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../image/mkosi.extra/usr/lib/udev/rules.d")
            .join(RULE);
        let dst = PathBuf::from("/run/udev/rules.d").join(RULE);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(src, &dst).unwrap();
        run("udevadm", &["control", "--reload"]);
        Self(dst)
    }
}

impl Drop for UdevRule {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = Command::new("udevadm")
            .args(["control", "--reload"])
            .status();
    }
}

/// Whether udev made a by-label link for `label`, after an ext4 file system with that label was
/// made in the open mapping `name`.
fn labelled(name: &str, label: &str) -> bool {
    run(
        "mkfs.ext4",
        &["-q", "-F", "-L", label, &format!("/dev/mapper/{name}")],
    );
    run(
        "udevadm",
        &["trigger", "--settle", &format!("/dev/mapper/{name}")],
    );
    Path::new("/dev/disk/by-label").join(label).exists()
}

/// Where the files behind the loop devices go: `TORNGAT_LAB_DIR` if set, `/var/tmp` otherwise.
fn scratch() -> tempfile::TempDir {
    let dir = std::env::var_os("TORNGAT_LAB_DIR")
        .map_or_else(|| PathBuf::from("/var/tmp"), PathBuf::from);
    tempfile::TempDir::new_in(dir).unwrap()
}

/// Runs cryptsetup with `key` on its standard input.
fn cryptsetup_with_key(args: &[&str], key: &[u8]) {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("cryptsetup")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(key).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "cryptsetup {}: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
}

fn pool() -> Option<Pool> {
    Some(Pool {
        uid: Uuid::now_v7().to_string(),
        cluster_uid: Uuid::now_v7().to_string(),
        source: "data".into(),
    })
}

async fn attach(d: &FileDriver, pool: &Option<Pool>, uid: Uuid) -> PathBuf {
    let r = d
        .attach_volume(AttachVolumeRequest {
            pool: pool.clone(),
            uid: uid.to_string(),
            mode: AttachMode::Writer.into(),
            epoch: 1,
        })
        .await
        .unwrap();
    let Some(Device::Block(b)) = r.device else {
        panic!("no block device")
    };
    PathBuf::from(b.path)
}

#[tokio::test]
#[ignore = "needs root, cryptsetup, e2fsprogs and udev"]
async fn volumes_on_loop_devices() {
    let _rule = UdevRule::install();
    let root = scratch();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let d = FileDriver::new(root.path(), 1 << 30, true);
    let c = Cryptsetup;
    let pool = pool();
    d.claim_pool(ClaimPoolRequest { pool: pool.clone() })
        .await
        .unwrap();
    let uid = Uuid::now_v7();
    let name = mapping(uid);
    let size = d
        .create_volume(CreateVolumeRequest {
            pool: pool.clone(),
            uid: uid.to_string(),
            size_bytes: 64 * MIB,
        })
        .await
        .unwrap()
        .size_bytes;
    assert_eq!(size, 64 * MIB);
    let dev = attach(&d, &pool, uid).await;
    assert!(
        dev.to_string_lossy().starts_with("/dev/loop"),
        "{}",
        dev.display()
    );
    // The driver answers with the same device while attached.
    assert_eq!(attach(&d, &pool, uid).await, dev);

    assert_eq!(c.header(&dev).await.unwrap(), Header::Blank);
    let key = [7u8; 32];
    c.format(&dev, &key).await.unwrap();
    assert_eq!(c.header(&dev).await.unwrap(), Header::Luks);
    c.open(&Attachment::writable(&dev), &name, USE, &key)
        .await
        .unwrap();
    assert_eq!(c.opened().await.unwrap().get(&name), Some(&open(48 * MIB)));

    // What the tenant writes is not probed; the same with another name is (the rule is what
    // stops it).
    assert!(!labelled(&name, "tgtenant"));
    let props = run(
        "udevadm",
        &["info", "--query=property", &format!("/dev/mapper/{name}")],
    );
    assert!(!props.contains("ID_FS_TYPE="), "{props}");

    // Grown while open.
    d.grow_volume(GrowVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
        size_bytes: 128 * MIB,
    })
    .await
    .unwrap();
    c.resize(&name, &key).await.unwrap();
    assert_eq!(c.opened().await.unwrap().get(&name), Some(&open(112 * MIB)));

    c.close(&name).await.unwrap();
    assert!(!c.opened().await.unwrap().contains_key(&name));
    assert!(
        c.open(&Attachment::writable(&dev), &name, USE, &[8u8; 32])
            .await
            .is_err()
    );

    // The control: a mapping with another name is probed and linked.
    let control = format!("tgtest-{}", Uuid::now_v7().simple());
    c.open(&Attachment::writable(&dev), &control, USE, &key)
        .await
        .unwrap();
    let linked = labelled(&control, "tgcontrol");
    c.close(&control).await.unwrap();
    assert!(
        linked,
        "udev did not link the control mapping: the test proves nothing"
    );

    // Something else in the header area is never formatted over.
    let other = Uuid::now_v7();
    d.create_volume(CreateVolumeRequest {
        pool: pool.clone(),
        uid: other.to_string(),
        size_bytes: 64 * MIB,
    })
    .await
    .unwrap();
    let odev = attach(&d, &pool, other).await;
    run(
        "dd",
        &[
            "if=/dev/urandom",
            &format!("of={}", odev.display()),
            "bs=4096",
            "count=1",
            "seek=100",
            "conv=fsync",
        ],
    );
    assert_eq!(c.header(&odev).await.unwrap(), Header::Other);
    // Not a block device: refused.
    let file = root.path().join("data").join(format!("{other}.img"));
    assert!(c.header(&file).await.is_err());

    for u in [uid, other] {
        let r = DeleteVolumeRequest {
            pool: pool.clone(),
            uid: u.to_string(),
        };
        // Attached volumes are not deleted.
        assert!(d.delete_volume(r.clone()).await.is_err());
        d.detach_volume(DetachVolumeRequest {
            pool: pool.clone(),
            uid: u.to_string(),
        })
        .await
        .unwrap();
        d.delete_volume(r).await.unwrap();
    }
    assert!(
        run("losetup", &["--list", "--noheadings"])
            .lines()
            .all(|l| !l.contains(&*root.path().to_string_lossy()))
    );
    d.release_pool(ReleasePoolRequest { pool }).await.unwrap();
}

/// The first 16 MiB of `dev`: the header area.
fn head(dev: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut head = vec![0u8; 16 * MIB as usize];
    std::fs::File::open(dev)
        .unwrap()
        .read_exact(&mut head)
        .unwrap();
    head
}

/// Whether the first 16 MiB of `dev` are zeros, read here: `cryptsetup isLuks` (what
/// [`Crypt::header`] runs on a device that is not blank) may write to it.
fn blank_head(dev: &Path) -> bool {
    head(dev).iter().all(|&b| b == 0)
}

/// What a cut format of a blank device leaves in the first 32 KiB: zeros or the primary header's
/// magic, then zeros or the secondary's (checked here apart from the reader's own rule).
fn cut_shape(head: &[u8]) -> bool {
    let zero = |b: &[u8]| b.iter().all(|&x| x == 0);
    (zero(&head[..0x4000]) || head.starts_with(b"LUKS\xba\xbe"))
        && (zero(&head[0x4000..0x8000]) || head[0x4000..].starts_with(b"SKUL\xba\xbe"))
}

/// Detaches a loop device the test attached if the test ends before it does (a failed assertion):
/// the mapping closed, then the loop device. Disarmed once the test detached it itself, so that a
/// loop device number given to someone else meanwhile is never touched.
struct Attached {
    dev: Option<PathBuf>,
    name: String,
}

impl Attached {
    fn new(dev: &Path, name: &str) -> Self {
        Self {
            dev: Some(dev.to_owned()),
            name: name.to_owned(),
        }
    }

    fn disarm(&mut self) {
        self.dev = None;
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        if let Some(dev) = &self.dev {
            let _ = Command::new("cryptsetup")
                .args(["close", &self.name])
                .output();
            let _ = Command::new("losetup").arg("-d").arg(dev).output();
        }
    }
}

/// A format cut by SIGKILL (the format's future is dropped: `kill_on_drop`) leaves something that
/// is neither blank nor usable, whose header the reader finds without a key slot; the device is
/// wiped and formatted again, and then opens. This covers the primitives (cut, read, wipe, format,
/// open) on the real tool, not the agent's decision, which `crates/controller/tests/storage.rs`
/// covers with the fake.
#[tokio::test]
#[ignore = "needs root and cryptsetup"]
async fn a_cut_format_is_wiped_and_formatted_again() {
    let root = scratch();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let d = FileDriver::new(root.path(), 1 << 30, true);
    let c = Cryptsetup;
    let pool = pool();
    d.claim_pool(ClaimPoolRequest { pool: pool.clone() })
        .await
        .unwrap();
    let uid = Uuid::now_v7();
    let name = mapping(uid);
    d.create_volume(CreateVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
        size_bytes: 64 * MIB,
    })
    .await
    .unwrap();
    let dev = attach(&d, &pool, uid).await;
    let mut attached = Attached::new(&dev, &name);
    let key = [7u8; 32];

    // A format takes about 0.1 s, most of it filling the key slot area with random bytes.
    // Cut formats, and those of them that left something that is not blank.
    let (mut cut, mut left, mut unjudged) = (0, 0, 0);
    for ms in (5..=150).step_by(5) {
        c.wipe(&dev).await.unwrap();
        assert!(blank_head(&dev));
        let r =
            tokio::time::timeout(std::time::Duration::from_millis(ms), c.format(&dev, &key)).await;
        if r.is_ok() {
            continue;
        }
        // Killed; the device is ours again once it has gone (the wipe opens it exclusively).
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // Read without writing, before the open (which may rewrite a header from its other copy).
        let h = head(&dev);
        let blank = h.iter().all(|&b| b == 0);
        if !blank {
            left += 1;
        }
        let slots = c.key_slots(&dev).await.unwrap();
        let judged = luks2::judged(&h);
        let completed = c
            .open(&Attachment::writable(&dev), &name, USE, &key)
            .await
            .is_ok();
        if completed {
            c.close(&name).await.unwrap();
        }
        eprintln!(
            "cut at {ms} ms: blank {blank}, primary {}, secondary {}, {slots:?}, judged {judged}, \
             the key opens it: {completed}",
            h.starts_with(b"LUKS\xba\xbe"),
            h[0x4000..].starts_with(b"SKUL\xba\xbe"),
        );
        // What the reader expects of a cut format is what a real one leaves.
        assert!(
            cut_shape(&h),
            "cut at {ms} ms: not the shape of a cut format"
        );
        // A complete format has a key slot; one that is not complete has none, where the reader
        // can judge every copy of its header (what it cannot judge counts as a key slot).
        if completed {
            assert_eq!(slots, Slots::KeySlot, "cut at {ms} ms");
        } else if judged {
            assert_ne!(slots, Slots::KeySlot, "cut at {ms} ms");
        } else {
            unjudged += 1;
        }
        let mut wiped = c.wipe(&dev).await;
        for _ in 0..50 {
            if wiped.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            wiped = c.wipe(&dev).await;
        }
        // What was left is gone: blank, and formatted again.
        wiped.unwrap();
        cut += 1;
        assert_eq!(c.header(&dev).await.unwrap(), Header::Blank);
        c.format(&dev, &key).await.unwrap();
        c.open(&Attachment::writable(&dev), &name, USE, &key)
            .await
            .unwrap();
        c.close(&name).await.unwrap();
    }
    assert!(
        left > 0,
        "no cut format ({cut} cut) left anything: the test proves nothing"
    );
    // Every real cut so far left headers the reader judges: one it could not would be a volume
    // that stays in error after a cut format.
    assert_eq!(
        unjudged, 0,
        "cut formats whose header the reader could not judge"
    );

    d.detach_volume(DetachVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
    })
    .await
    .unwrap();
    attached.disarm();
    d.delete_volume(DeleteVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
    })
    .await
    .unwrap();
    d.release_pool(ReleasePoolRequest { pool }).await.unwrap();
}

/// The header reader on what cryptsetup itself writes, with its default layout (not the agent's
/// options; a fast key derivation, which changes no layout): a blank device, a complete format,
/// and the same once its only key slot is removed.
#[tokio::test]
#[ignore = "needs root and cryptsetup"]
async fn real_headers_are_read_as_cryptsetup_wrote_them() {
    let root = scratch();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let d = FileDriver::new(root.path(), 1 << 30, true);
    let c = Cryptsetup;
    let pool = pool();
    d.claim_pool(ClaimPoolRequest { pool: pool.clone() })
        .await
        .unwrap();
    let uid = Uuid::now_v7();
    d.create_volume(CreateVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
        size_bytes: 64 * MIB,
    })
    .await
    .unwrap();
    let dev = attach(&d, &pool, uid).await;
    let mut attached = Attached::new(&dev, &mapping(uid));
    let path = dev.to_string_lossy().into_owned();

    assert_eq!(c.key_slots(&dev).await.unwrap(), Slots::Blank);
    cryptsetup_with_key(
        &[
            "luksFormat",
            "--batch-mode",
            "--type",
            "luks2",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--key-file",
            "-",
            &path,
        ],
        &[9u8; 32],
    );
    assert_eq!(c.key_slots(&dev).await.unwrap(), Slots::KeySlot);
    // Its only key slot removed: nothing can open it any more.
    run("cryptsetup", &["luksKillSlot", "--batch-mode", &path, "0"]);
    assert_eq!(c.key_slots(&dev).await.unwrap(), Slots::NoKeySlot);

    d.detach_volume(DetachVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
    })
    .await
    .unwrap();
    attached.disarm();
    d.delete_volume(DeleteVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
    })
    .await
    .unwrap();
    d.release_pool(ReleasePoolRequest { pool }).await.unwrap();
}

/// A volume opened to be read: nothing below its mapping changes, not even a damaged copy of its
/// header, which `cryptsetup` repairs when it may write. The control: opened to be written, it does.
#[tokio::test]
#[ignore = "needs root and cryptsetup"]
async fn a_reader_s_device_is_read_only() {
    use std::os::unix::fs::FileExt;
    let root = scratch();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let (d, c) = (FileDriver::new(root.path(), 1 << 30, true), Cryptsetup);
    let pool = pool();
    let claim = ClaimPoolRequest { pool: pool.clone() };
    d.claim_pool(claim).await.unwrap();
    modes::an_attach_keeps_to_its_mode(&d, &pool).await;

    let uid = Uuid::now_v7();
    let (name, key) = (mapping(uid), [7u8; 32]);
    let created = CreateVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
        size_bytes: 64 * MIB,
    };
    d.create_volume(created).await.unwrap();
    let dev = attach(&d, &pool, uid).await;
    let mut attached = Attached::new(&dev, &name);
    c.format(&dev, &key).await.unwrap();
    // A device that can be written is not opened to be read.
    let as_reader = |dev: &Path| Attachment::Block {
        path: dev.to_owned(),
        read_only: true,
    };
    let fill = VolumeUse::Read(Uuid::from_u128(2));
    let refused = c.open(&as_reader(&dev), &name, fill, &key).await;
    assert!(refused.unwrap_err().contains("can be written"));

    // The header's second copy, damaged.
    let f = std::fs::OpenOptions::new().write(true).open(&dev).unwrap();
    f.write_all_at(&[0xa5; 512], 0x4000).unwrap();
    f.sync_all().unwrap();
    drop(f);
    let damaged = head(&dev);
    let reader = modes::attach(&d, &pool, uid, AttachMode::Reader)
        .await
        .unwrap();
    attached.disarm();
    let mut attached = Attached::new(&reader, &name);
    c.open(&as_reader(&reader), &name, fill, &key)
        .await
        .unwrap();
    let opened = Mapping {
        size: 48 * MIB,
        read_only: true,
        used_for: Some(fill),
    };
    assert_eq!(c.opened().await.unwrap().get(&name), Some(&opened));
    let mapped = Path::new("/dev/mapper").join(&name);
    assert!(!modes::takes_write(&mapped, 1), "the mapping takes a write");
    c.close(&name).await.unwrap();
    assert!(head(&reader) == damaged, "its header changed");

    // The control.
    let dev = attach(&d, &pool, uid).await;
    attached.disarm();
    let mut attached = Attached::new(&dev, &name);
    c.open(&Attachment::writable(&dev), &name, USE, &key)
        .await
        .unwrap();
    assert!(modes::takes_write(&mapped, 1));
    c.close(&name).await.unwrap();
    assert!(
        head(&dev) != damaged,
        "not repaired: the test proves nothing"
    );
    let detach = DetachVolumeRequest {
        pool: pool.clone(),
        uid: uid.to_string(),
    };
    d.detach_volume(detach).await.unwrap();
    attached.disarm();
}
