//! A finished upload is its parts and the list of them: what is read of it, and what is refused.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::task::JoinHandle;
use torngat_api::Name;
use torngat_api::image::Checksum;
use torngat_uploads::{
    Disk, FINISHES_AT_ONCE, MAX_PART_BYTES, MAX_PARTS, Target, UploadError, Uploads, Verdict,
};
use uuid::Uuid;

fn sum(data: &[u8]) -> Checksum {
    Checksum::Sha256(torngat_pki::hex_sha256(data))
}

/// An upload of these parts, finished, and its directory.
async fn finished(u: &Uploads, dir: &TempDir, parts: &[&[u8]]) -> (Uuid, PathBuf) {
    let image = Uuid::now_v7();
    for (n, part) in (1..).zip(parts) {
        u.put_part(image, n, *part).await.unwrap();
    }
    let all = parts.concat();
    let len = u.finish(image, &sum(&all), u64::MAX).await.unwrap();
    assert_eq!(len, all.len() as u64);
    (image, dir.path().join(image.to_string()))
}

async fn read(u: &Uploads, image: Uuid, offset: u64) -> std::io::Result<Vec<u8>> {
    let mut got = Vec::new();
    let mut whole = u.open(image, offset).await.map_err(std::io::Error::other)?;
    whole.read_to_end(&mut got).await?;
    Ok(got)
}

/// It is read from part to part, from any offset, an empty part among them; nothing was copied.
#[tokio::test]
async fn a_finished_upload_is_read_from_part_to_part() {
    let dir = TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let parts: [&[u8]; 4] = [b"abc", b"", b"defgh", b"i"];
    let (image, at) = finished(&u, &dir, &parts).await;
    let all = b"abcdefghi";
    for offset in 0..=all.len() {
        let got = read(&u, image, offset as u64).await.unwrap();
        assert_eq!(got, all[offset..], "from {offset}");
    }
    assert_eq!(read(&u, image, 100).await.unwrap(), b"");
    assert_eq!(std::fs::read(at.join("part-00003")).unwrap(), b"defgh");
    // The parts are the upload's own now.
    assert!(u.parts(image).await.unwrap().is_empty());
    let late = u.put_part(image, 5, &b"j"[..]).await;
    assert!(matches!(late, Err(UploadError::Finished)));
    // Asked for with another checksum it is not that image.
    let other = u.finish(image, &sum(b"other"), u64::MAX).await;
    assert!(matches!(other, Err(UploadError::Checksum)));
}

/// A part that is not as it was listed ends the read with an error, and nothing follows it: one that
/// is shorter, longer or gone, a link, or a second name of another file.
#[tokio::test]
async fn a_part_that_changed_after_the_finish_is_an_error() {
    let dir = TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let secret = dir.path().join("api.key");
    std::fs::write(&secret, b"def").unwrap();
    type Change = fn(&std::path::Path, &std::path::Path);
    let changes: [(&str, Change); 5] = [
        ("shorter", |p, _| std::fs::write(p, b"de").unwrap()),
        ("longer", |p, _| std::fs::write(p, b"defg").unwrap()),
        ("gone", |p, _| std::fs::remove_file(p).unwrap()),
        ("a link", |p, secret| {
            std::fs::remove_file(p).unwrap();
            std::os::unix::fs::symlink(secret, p).unwrap();
        }),
        ("a second name", |p, secret| {
            std::fs::remove_file(p).unwrap();
            std::fs::hard_link(secret, p).unwrap();
        }),
    ];
    for (what, change) in changes {
        let (image, at) = finished(&u, &dir, &[b"abc", b"def", b"ghi"]).await;
        change(&at.join("part-00002"), &secret);
        let mut whole = u.open(image, 0).await.unwrap();
        let mut got = [0; 3];
        whole.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"abc", "{what}");
        for _ in 0..2 {
            assert!(whole.read(&mut got).await.is_err(), "{what}");
        }
        // What is before or after it can be read.
        assert_eq!(read(&u, image, 6).await.unwrap(), b"ghi", "{what}");
    }
}

/// Only a whole list of the version that is known makes an upload finished; one that a crash left
/// under its temporary name does not, and the upload is finished when that is asked again.
#[tokio::test]
async fn only_a_whole_list_makes_an_upload_finished() {
    let dir = TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let (image, at) = finished(&u, &dir, &[b"abc"]).await;
    let list = at.join("file");
    let text = std::fs::read_to_string(&list).unwrap();
    let hex = torngat_pki::hex_sha256(b"abc");
    let as_written = format!(r#"{{"version":1,"checksum":{{"sha256":"{hex}"}},"sizes":[3]}}"#);
    assert_eq!(text, as_written);

    let newer = text.replace("\"version\":1", "\"version\":2");
    // More than parts can be: too many, one too large, and what no sum holds.
    let sizes = |s: &str| text.replace("[3]", &format!("[{s}]"));
    let many = sizes(&vec!["0"; MAX_PARTS as usize + 1].join(","));
    let large = sizes(&(MAX_PART_BYTES + 1).to_string());
    let sum_over = sizes(&format!("{0},{0}", u64::MAX));
    let damaged = |e: &std::io::Error| e.kind() == std::io::ErrorKind::InvalidData;
    let cut = &text[..text.len() - 1];
    for bad in [cut, "", &newer, &many, &large, &sum_over] {
        std::fs::write(&list, bad).unwrap();
        let opened = u.open(image, 0).await;
        assert!(
            matches!(&opened, Err(UploadError::Io(e)) if damaged(e)),
            "{bad}"
        );
        let again = u.finish(image, &sum(b"abc"), u64::MAX).await;
        assert!(matches!(again, Err(UploadError::Io(_))), "{bad}");
    }

    let cut = at.join(format!("file.{}.tmp", Uuid::now_v7()));
    std::fs::rename(&list, &cut).unwrap();
    let opened = u.open(image, 0).await;
    assert!(matches!(opened, Err(UploadError::NotFinished)));
    assert_eq!(u.parts(image).await.unwrap(), [(1, 3)]);
    assert_eq!(
        u.finish(image, &sum(b"abc"), u64::MAX).await.unwrap(),
        3,
        "asked again"
    );
    assert_eq!(read(&u, image, 0).await.unwrap(), b"abc");
}

fn target(org: &str) -> Target {
    Target {
        image: Uuid::now_v7(),
        org: Some(Name::new(org).unwrap()),
    }
}

/// Adds parts 2 to 64 to `to`, files without data: long to read, soon made.
fn lengthen(dir: &TempDir, to: &Target) {
    for n in 2..=64 {
        let path = dir.path().join(to.image.to_string());
        let part = std::fs::File::create(path.join(format!("part-{n:05}"))).unwrap();
        part.set_len(MAX_PART_BYTES).unwrap();
    }
}

/// A finish of `to`, with a wrong checksum, that has begun to read.
async fn finishing(u: &Uploads, to: &Target) -> JoinHandle<Result<u64, UploadError>> {
    let finish = tokio::spawn({
        let (u, image) = (u.clone(), to.image);
        async move { u.finish(image, &sum(b"wrong"), u64::MAX).await }
    });
    // A body that fails: until the finish has begun, nothing of it is taken either.
    let refused = async || u.receive(to.clone(), 1, None, Broken).await.unwrap_err();
    while !matches!(refused().await, UploadError::Finishing) {
        assert!(!finish.is_finished(), "{:?}", finish.await);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    finish
}

/// An upload whose last part came long ago is not taken for one that was given up while it is
/// finished, however long that takes.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_is_being_finished_is_not_swept() {
    let dir = TempDir::new().unwrap();
    let to = target("acme");
    let u = Uploads::new(dir.path());
    u.receive(to.clone(), 1, None, &b"abc"[..]).await.unwrap();
    lengthen(&dir, &to);
    let at = dir.path().join(to.image.to_string());
    let old = SystemTime::now() - Duration::from_secs(7200);
    let parts = std::fs::read_dir(&at).unwrap().map(|e| e.unwrap().path());
    for path in parts.collect::<Vec<_>>() {
        let part = std::fs::File::options().write(true).open(path).unwrap();
        part.set_modified(old).unwrap();
    }
    std::fs::File::open(&at).unwrap().set_modified(old).unwrap();

    // Without room, so that the parts that `finishing` tries change nothing in the directory.
    let u = Uploads::new(dir.path()).keeping_free_of(|_| {
        Ok(Disk {
            bytes: 100 << 30,
            free: 0,
            files: 1000,
            files_free: 1000,
        })
    });
    let finish = finishing(&u, &to).await;
    let hour = Duration::from_secs(3600);
    let swept = u.sweep(&[to.image], |_| Verdict::InProgress, hour).await;
    assert!(swept.failed.is_empty(), "{:?}", swept.failed);
    assert_eq!(swept.removed, 0);
    assert!(at.join("part-00064").exists());
    assert!(!finish.is_finished(), "the test needs a longer upload");
    finish.abort();
}

/// Uploads of so many organizations are finished at once and no more; one that ends or is given up
/// gives its place to another.
#[tokio::test(flavor = "multi_thread")]
async fn so_many_uploads_are_finished_at_once() {
    let dir = TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let mut held = Vec::new();
    for n in 0..FINISHES_AT_ONCE {
        let to = target(&format!("org-{n}"));
        u.receive(to.clone(), 1, None, &b"abc"[..]).await.unwrap();
        lengthen(&dir, &to);
        held.push(finishing(&u, &to).await);
    }
    let platform = Target {
        image: Uuid::now_v7(),
        org: None,
    };
    for one_more in [target("beta"), platform] {
        u.receive(one_more.clone(), 1, None, &b"abc"[..])
            .await
            .unwrap();
        let r = u.finish(one_more.image, &sum(b"abc"), u64::MAX).await;
        assert!(matches!(r, Err(UploadError::FinishesBusy)), "{r:?}");
        assert!(held.iter().all(|f| !f.is_finished()), "longer uploads");
        let given_up = held.pop().unwrap();
        given_up.abort();
        assert!(given_up.await.unwrap_err().is_cancelled());
        // Twice: what is done has given its place back.
        for _ in 0..2 {
            let done = u.finish(one_more.image, &sum(b"abc"), u64::MAX).await;
            assert_eq!(done.unwrap(), 3);
        }
        let again = target("gamma");
        u.receive(again.clone(), 1, None, &b"abc"[..])
            .await
            .unwrap();
        lengthen(&dir, &again);
        held.push(finishing(&u, &again).await);
    }
    held.iter().for_each(JoinHandle::abort);
}

/// While an upload is read to finish it, it takes no part, not even the end of one that was under
/// way, and is not finished twice at once; nor is another one of its organization, which could keep
/// the disk busy so. Another organization's is.
#[tokio::test(flavor = "multi_thread")]
async fn one_upload_of_an_organization_is_finished_at_once() {
    let dir = TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let [large, small, other] = ["acme", "acme", "beta"].map(target);
    for to in [&large, &small, &other] {
        u.receive(to.clone(), 1, None, &b"abc"[..]).await.unwrap();
    }
    lengthen(&dir, &large);
    let (data, body) = tokio::io::duplex(16);
    let under_way = tokio::spawn({
        let (u, to) = (u.clone(), large.clone());
        async move { u.receive(to, 1, None, body).await }
    });
    let part_begun = async || {
        let mut names = std::fs::read_dir(dir.path().join(large.image.to_string())).unwrap();
        names.any(|n| n.unwrap().path().extension().is_some_and(|e| e == "tmp"))
    };
    while !part_begun().await {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let finish = finishing(&u, &large).await;
    let again = u.finish(large.image, &sum(b"wrong"), u64::MAX).await;
    assert!(matches!(again, Err(UploadError::Finishing)), "{again:?}");
    let of_one = u.finish(small.image, &sum(b"abc"), u64::MAX).await;
    assert!(
        matches!(of_one, Err(UploadError::ShareFinishing)),
        "{of_one:?}"
    );
    let theirs = u.finish(other.image, &sum(b"abc"), u64::MAX).await;
    assert_eq!(theirs.unwrap(), 3);
    drop(data);
    let ended = under_way.await.unwrap();
    assert!(matches!(ended, Err(UploadError::Finishing)), "{ended:?}");
    assert!(!finish.is_finished(), "the test needs a longer upload");

    // Given up, it holds nothing back.
    finish.abort();
    assert!(finish.await.unwrap_err().is_cancelled());
    assert!(!part_begun().await);
    let done = u.finish(small.image, &sum(b"abc"), u64::MAX).await;
    assert_eq!(done.unwrap(), 3);
    u.receive(large, 1, None, &b"abcd"[..]).await.unwrap();
}

/// A body that breaks at its first byte.
struct Broken;

impl tokio::io::AsyncRead for Broken {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("broken")))
    }
}
