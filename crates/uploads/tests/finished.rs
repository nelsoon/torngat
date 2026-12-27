//! A finished upload is its parts and the list of them: what is read of it, and what is refused.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use torngat_api::Name;
use torngat_api::image::Checksum;
use torngat_uploads::{MAX_PART_BYTES, Target, UploadError, Uploads};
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
    for bad in [&text[..text.len() - 1], "", &newer] {
        std::fs::write(&list, bad).unwrap();
        let opened = u.open(image, 0).await;
        assert!(matches!(opened, Err(UploadError::Io(_))), "{bad}");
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

/// While an upload is read to finish it, it takes no part, not even the end of one that was under
/// way, and is not finished twice at once; nor is another one of its organization, which could keep
/// the disk busy so. Another organization's is.
#[tokio::test(flavor = "multi_thread")]
async fn one_upload_of_an_organization_is_finished_at_once() {
    let dir = TempDir::new().unwrap();
    let u = Uploads::new(dir.path());
    let target = |org| Target {
        image: Uuid::now_v7(),
        org: Some(Name::new(org).unwrap()),
    };
    let [large, small, other] = ["acme", "acme", "beta"].map(target);
    for to in [&large, &small, &other] {
        u.receive(to.clone(), 1, None, &b"abc"[..]).await.unwrap();
    }
    // Files without data: long to read, soon made.
    for n in 2..=64 {
        let path = dir.path().join(large.image.to_string());
        let part = std::fs::File::create(path.join(format!("part-{n:05}"))).unwrap();
        part.set_len(MAX_PART_BYTES).unwrap();
    }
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

    let finish = tokio::spawn({
        let (u, image) = (u.clone(), large.image);
        async move { u.finish(image, &sum(b"wrong"), u64::MAX).await }
    });
    // A body that fails: until the finish has begun, nothing of it is taken either.
    let refused = async || {
        let sent = u.receive(large.clone(), 1, None, Broken).await;
        sent.unwrap_err()
    };
    while !matches!(refused().await, UploadError::Finishing) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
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
