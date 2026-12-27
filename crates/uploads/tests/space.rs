//! What uploads take of the disk, and how many parts come at once.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use torngat_api::Name;
use torngat_api::image::Checksum;
use torngat_uploads::{
    Disk, MAX_PART_BYTES, PARTS_AT_ONCE, PARTS_AT_ONCE_OF_ONE, Target, UploadError, Uploads,
};
use uuid::Uuid;

/// The disk of the tests is a hundred of these, so that they keep 20 free.
const UNIT: u64 = 100 << 10;

fn target(org: Option<&str>) -> Target {
    Target {
        image: Uuid::now_v7(),
        org: org.map(|n| Name::new(n).unwrap()),
        max: u64::MAX,
    }
}

fn zeros(units: u64) -> impl AsyncRead + Unpin {
    tokio::io::repeat(0).take(units * UNIT)
}

/// The bytes of all files under `dir`.
fn used(dir: &Path) -> u64 {
    let entries = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap());
    let each = entries.map(|e| match e.file_type().unwrap().is_dir() {
        true => used(&e.path()),
        false => e.metadata().unwrap().len(),
    });
    each.sum()
}

/// Uploads in `dir` on a disk of a hundred units, of which others take `others`.
fn on_a_small_disk(dir: &Path, others: &Arc<AtomicU64>) -> Uploads {
    let others = others.clone();
    Uploads::new(dir).keeping_free_of(move |root| {
        Ok(Disk {
            bytes: 100 * UNIT,
            free: (100 * UNIT - used(root)).saturating_sub(others.load(Ordering::SeqCst)),
            files: 1000,
            files_free: 1000,
        })
    })
}

/// A part whose data has begun and goes on when the test says.
async fn begun(
    u: &Uploads,
    to: &Target,
    n: u32,
    len: Option<u64>,
) -> (DuplexStream, JoinHandle<Result<u64, UploadError>>) {
    let (mut data, body) = tokio::io::duplex(1 << 10);
    let (u, of) = (u.clone(), to.clone());
    let part = tokio::spawn(async move { u.receive(of, n, len, body).await });
    // More than the pipe holds: it is read, so the part has its place.
    data.write_all(&[7; 4 << 10]).await.unwrap();
    (data, part)
}

/// Waits until `done`.
async fn until(mut done: impl AsyncFnMut() -> bool) {
    let waited = async {
        while !done().await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), waited)
        .await
        .unwrap();
}

/// A body that fails the test if it is asked for a byte.
struct Untouched;

impl AsyncRead for Untouched {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        unreachable!("the body of a refused part is not read")
    }
}

/// A part that takes its image over its size is refused at the part: before a byte is read when its
/// length is known, else at the byte that is too much. What it would replace does not count, what is
/// under way does, and the parts that were there stay.
#[tokio::test]
async fn a_part_over_the_size_of_its_image_is_refused_at_the_part() {
    let dir = tempfile::TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let to = Target {
        max: 10 * UNIT,
        ..target(Some("acme"))
    };
    u.receive(to.clone(), 1, Some(6 * UNIT), zeros(6))
        .await
        .unwrap();
    let parts = async || u.parts(to.image).await.unwrap();
    let over = |r: Result<u64, UploadError>| {
        assert!(
            matches!(r, Err(UploadError::TooLarge(m)) if m == to.max),
            "{r:?}"
        );
    };
    over(u.receive(to.clone(), 2, Some(5 * UNIT), Untouched).await);
    over(u.receive(to.clone(), 2, None, zeros(5)).await);
    assert_eq!(parts().await, [(1, 6 * UNIT)]);
    // Nothing of it but the organization's name.
    assert_eq!(used(dir.path()), 6 * UNIT + "acme".len() as u64);

    // As large as it may be: in place of the part that is there.
    u.receive(to.clone(), 1, Some(10 * UNIT), zeros(10))
        .await
        .unwrap();
    over(u.receive(to.clone(), 2, Some(1), Untouched).await);
    u.receive(to.clone(), 1, None, zeros(3)).await.unwrap();

    let (data, coming) = begun(&u, &to, 2, Some(6 * UNIT)).await;
    over(u.receive(to.clone(), 3, Some(2 * UNIT), Untouched).await);
    u.receive(to.clone(), 3, Some(UNIT), zeros(1))
        .await
        .unwrap();
    // It was shorter than announced: the rest is free again.
    drop(data);
    coming.await.unwrap().unwrap();
    u.receive(to.clone(), 2, Some(6 * UNIT), zeros(6))
        .await
        .unwrap();
    assert_eq!(parts().await, [(1, 3 * UNIT), (2, 6 * UNIT), (3, UNIT)]);

    let r = u.receive(to.clone(), 2, Some(MAX_PART_BYTES + 1), Untouched);
    assert!(matches!(r.await, Err(UploadError::PartTooLarge)));
}

/// One organization sends so many parts at once and no more, while another one goes on; all together
/// have a bound too, the platform's among them. A part that is done or dropped gives its place back.
#[tokio::test]
async fn one_organization_at_its_parts_leaves_the_others_theirs() {
    let dir = tempfile::TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let acme = target(Some("acme"));
    let mut held = Vec::new();
    for n in 1..=PARTS_AT_ONCE_OF_ONE {
        held.push(begun(&u, &acme, u32::try_from(n).unwrap(), None).await);
    }
    let one_more = || u.receive(target(Some("acme")), 1, None, Untouched);
    assert!(matches!(one_more().await, Err(UploadError::ShareBusy)));
    let beta = target(Some("beta"));
    u.receive(beta, 1, None, zeros(1)).await.unwrap();

    // Cut off, and nothing of it is left.
    let (_, cut) = held.pop().unwrap();
    cut.abort();
    assert!(cut.await.unwrap_err().is_cancelled());
    u.receive(target(Some("acme")), 1, None, zeros(1))
        .await
        .unwrap();
    let there = std::fs::read_dir(dir.path().join(acme.image.to_string())).unwrap();
    let temporary = there.filter(|e| {
        let name = e.as_ref().unwrap().file_name();
        name.to_str().unwrap().ends_with(".tmp")
    });
    assert_eq!(temporary.count(), PARTS_AT_ONCE_OF_ONE - 1);

    let platform = target(None);
    for n in held.len()..PARTS_AT_ONCE {
        held.push(begun(&u, &platform, u32::try_from(n + 1).unwrap(), None).await);
    }
    for to in [target(Some("beta")), target(None)] {
        let r = u.receive(to, 1, None, Untouched).await;
        assert!(matches!(r, Err(UploadError::Busy)), "{r:?}");
    }
    let (data, part) = held.pop().unwrap();
    drop(data);
    part.await.unwrap().unwrap();
    u.receive(target(Some("beta")), 1, None, zeros(1))
        .await
        .unwrap();
}

/// Uploads leave a fifth of the disk free, whoever sends them and whatever else fills it, what is
/// announced and not written yet counted; one organization leaves the others as much as it has.
#[tokio::test]
async fn uploads_leave_the_disk_room_and_each_other_too() {
    let dir = tempfile::TempDir::new().unwrap();
    let others = Arc::default();
    let u = on_a_small_disk(dir.path(), &others);
    let (acme, beta) = (target(Some("acme")), target(Some("beta")));
    let put = async |to: &Target, n, units: u64| {
        u.receive(to.clone(), n, Some(units * UNIT), zeros(units))
            .await
    };
    let full = |r: Result<u64, UploadError>| {
        assert!(matches!(r, Err(UploadError::DiskFull(_))), "{r:?}");
    };
    let share = |r: Result<u64, UploadError>| {
        assert!(matches!(r, Err(UploadError::ShareFull)), "{r:?}");
    };
    // 80 for uploads: alone, an organization has half, in one image or several.
    put(&acme, 1, 30).await.unwrap();
    share(put(&acme, 2, 11).await);
    share(put(&target(Some("acme")), 1, 11).await);
    share(u.receive(acme.clone(), 2, None, zeros(11)).await);
    put(&acme, 2, 9).await.unwrap();
    assert_eq!(u.parts(acme.image).await.unwrap().len(), 2);

    // The other one goes on: with half of what is left.
    share(put(&beta, 1, 21).await);
    put(&beta, 1, 10).await.unwrap();
    // The platform has no share, and the floor.
    let platform = target(None);
    let (data, coming) = begun(&u, &platform, 1, Some(20 * UNIT)).await;
    full(put(&platform, 2, 11).await);
    share(put(&beta, 2, 1).await);
    drop(data);
    coming.await.unwrap().unwrap();
    // What did not come is free again.
    put(&platform, 2, 30).await.unwrap();
    full(put(&platform, 3, 1).await);
    full(put(&beta, 2, 1).await);
    assert!(used(dir.path()) <= 80 * UNIT);

    // Of an image that is gone, all is free again.
    u.remove(platform.image).await.unwrap();
    put(&beta, 2, 5).await.unwrap();
    // What others write counts.
    others.store(26 * UNIT, Ordering::SeqCst);
    full(put(&target(None), 1, 1).await);
}

/// The count is what is on the disk: a program that starts again has it.
#[tokio::test]
async fn the_share_holds_after_a_restart() {
    let dir = tempfile::TempDir::new().unwrap();
    let others = Arc::default();
    let acme = target(Some("acme"));
    let u = on_a_small_disk(dir.path(), &others);
    u.receive(acme.clone(), 1, None, zeros(35)).await.unwrap();
    // Sent again it counts once, and once it is put together too.
    let small = target(Some("acme"));
    for _ in 0..3 {
        u.receive(small.clone(), 1, None, zeros(1)).await.unwrap();
    }
    let sum = torngat_pki::hex_sha256(&vec![0; usize::try_from(UNIT).unwrap()]);
    let sum = Checksum::Sha256(sum);
    u.finish(small.image, &sum, u64::MAX).await.unwrap();
    for u in [u, on_a_small_disk(dir.path(), &others)] {
        let r = u.receive(acme.clone(), 2, None, zeros(9)).await;
        assert!(matches!(r, Err(UploadError::ShareFull)), "{r:?}");
        u.receive(acme.clone(), 2, None, zeros(3)).await.unwrap();
        u.receive(acme.clone(), 2, None, zeros(0)).await.unwrap();
        u.receive(target(Some("beta")), 1, None, zeros(1))
            .await
            .unwrap();
    }
}

/// An upload is put together beside its parts: that needs its size again, above the floor. Without it
/// nothing is lost, and it is put together once there is room.
#[tokio::test]
async fn an_upload_is_put_together_only_where_there_is_room() {
    let dir = tempfile::TempDir::new().unwrap();
    let others: Arc<AtomicU64> = Arc::default();
    let u = on_a_small_disk(dir.path(), &others);
    let to = target(Some("acme"));
    u.receive(to.clone(), 1, None, zeros(30)).await.unwrap();
    others.store(21 * UNIT, Ordering::SeqCst);
    let sum = torngat_pki::hex_sha256(&vec![0; usize::try_from(30 * UNIT).unwrap()]);
    let sum = Checksum::Sha256(sum);
    let r = u.finish(to.image, &sum, u64::MAX).await;
    assert!(matches!(r, Err(UploadError::DiskFull(_))), "{r:?}");
    assert_eq!(u.parts(to.image).await.unwrap(), [(1, 30 * UNIT)]);
    others.store(19 * UNIT, Ordering::SeqCst);
    assert_eq!(u.finish(to.image, &sum, u64::MAX).await.unwrap(), 30 * UNIT);
    assert_eq!(used(dir.path()), 30 * UNIT + "acme".len() as u64);
}

/// A part that is still coming when its upload is put together is refused at its end, and leaves
/// nothing beside the file.
#[tokio::test]
async fn a_part_that_ends_after_the_upload_was_put_together_leaves_nothing() {
    let dir = tempfile::TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let to = target(None);
    u.receive(to.clone(), 1, None, &b"abc"[..]).await.unwrap();
    let (data, late) = begun(&u, &to, 2, None).await;
    let sum = Checksum::Sha256(torngat_pki::hex_sha256(b"abc"));
    assert_eq!(u.finish(to.image, &sum, u64::MAX).await.unwrap(), 3);
    drop(data);
    let r = late.await.unwrap();
    assert!(matches!(r, Err(UploadError::Finished)), "{r:?}");
    until(async || used(dir.path()) == 3).await;
}

/// Parts without a byte count for something, so that nobody fills the disk's table of files; and when
/// few files are left, uploads leave those.
#[tokio::test]
async fn tiny_parts_are_not_free() {
    let dir = tempfile::TempDir::new().unwrap();
    let disk = |files_free| Disk {
        bytes: 20 * UNIT,
        free: 20 * UNIT,
        files: 1000,
        files_free,
    };
    let u = Uploads::new(dir.path()).keeping_free_of(move |_| Ok(disk(200)));
    let to = target(Some("acme"));
    let mut n = 0;
    let refused = loop {
        n += 1;
        match u.receive(to.clone(), n, None, &b""[..]).await {
            Ok(_) => assert!(n < 100),
            Err(e) => break e,
        }
    };
    assert!(matches!(refused, UploadError::ShareFull), "{refused:?}");
    assert_eq!(n, 26, "16 units above the floor, 64 KiB each");

    let u = Uploads::new(dir.path()).keeping_free_of(move |_| Ok(disk(199)));
    let r = u.receive(target(None), 1, None, zeros(1)).await;
    assert!(matches!(r, Err(UploadError::DiskFull(_))), "{r:?}");
}

/// The figures that `docs/SECURITY-NOTES.md` and the guides state, and the disk as it is.
#[tokio::test]
async fn what_uploads_leave_free_is_pinned() {
    let floor = |gib: u64| {
        let disk = Disk {
            bytes: gib << 30,
            free: 0,
            files: 0,
            files_free: 0,
        };
        disk.floor() >> 30
    };
    assert_eq!([40, 250, 2000].map(floor), [8, 50, 50]);
    let dir = tempfile::TempDir::new().unwrap();
    let disk = Disk::of(dir.path()).unwrap();
    assert!(disk.free > 0 && disk.free <= disk.bytes, "{disk:?}");
    let u = Uploads::new(dir.path());
    assert!(!u.keeps_free() && u.keeping_free().keeps_free());
}
