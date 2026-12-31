//! The clean-up of image uploads (#443): on every controller that runs the controller's services,
//! the serving program ([`run`]) and since #571 the customers' program ([`run_for_projects`])
//! each remove, from their own upload directory, the uploads that no image takes any more, whether it
//! leads or not. Nothing about uploads is written to the store, and no controller asks another to
//! remove anything.
//!
//! One pass ([`sweep_once`]), in this order, which is its safety rule:
//! 1. the uploads on this controller's disk are listed (none: the pass ends, nothing is read);
//! 2. every image and every suspension is read linearizably, after the listing ([`read_images`]): on
//!    the leader through the store, on another controller behind a read index of the leader asked
//!    now. A read that fails removes nothing; this replica's copy as it is is never read;
//! 3. each upload listed, and only those, is decided from that read ([`verdict`]): its image gone,
//!    being deleted, ready, failed or downloaded from its URL, it goes; pending or importing, it
//!    stays (unless never finished and untouched for [`UPLOAD_STALE`]).
//!
//! While the operator suspends the image's project or organization (#552), nobody can go on with its
//! upload: it stays, and has the whole [`UPLOAD_STALE`] again from the last pass that found the
//! suspension.
//!
//! Why it never removes an upload in progress: the API makes an upload's directory only after it
//! read the image linearizably, so the image's creation was committed before the directory was
//! listed, and a read made after the listing holds it, or its deletion (a uid is never given
//! twice). An image's phase only goes forward and its source never changes, so one read as taking
//! no upload never takes one again. An upload made after the listing is not looked at.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use torngat_api::image::{Image, ImagePhase};
use torngat_members::leader::Current;
use torngat_seam::record::Record;
use torngat_seam::{Seam, holds};
use torngat_store::{Key, Leadership as _, Rows};
use torngat_uploads::{Uploads, Verdict};
use uuid::Uuid;

use crate::{Serving, keys};

/// How often each controller cleans up its uploads (owner's decision Q375 a): with the read, an
/// upload goes within two minutes of its image being deleted, imported or failed.
pub const UPLOADS_EVERY: Duration = Duration::from_secs(60);

/// An upload that is not finished in this time is removed, even while its image is pending.
pub const UPLOAD_STALE: Duration = Duration::from_secs(24 * 3600);

/// How long a read of the images behind the leader may take.
const READ_WITHIN: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum CleanUpError {
    #[error("the uploads could not be listed: {0}")]
    List(torngat_uploads::UploadError),
    #[error("the images could not be read behind the leader: {0}")]
    Read(String),
}

/// What becomes of an upload whose image is `image` (`None`: no image of its uid in the read).
pub(crate) fn verdict(image: Option<&Image>) -> Verdict {
    match image {
        Some(i)
            if i.metadata.delete_time.is_none()
                && i.spec.source.url.is_none()
                && matches!(i.status.phase, ImagePhase::Pending | ImagePhase::Importing) =>
        {
            Verdict::InProgress
        }
        _ => Verdict::Done,
    }
}

/// The images of one read, by uid, as uploads see them.
struct Images {
    by_uid: BTreeMap<Uuid, Verdict>,
    /// Records that do not decode as an image (written by a later release).
    undecoded: usize,
    /// Of those, records whose uid cannot be read either.
    blind: usize,
}

impl Images {
    fn of(rows: &Rows) -> Self {
        let mut images = Self {
            by_uid: BTreeMap::new(),
            undecoded: 0,
            blind: 0,
        };
        // By its key, whatever its record holds.
        let is_suspension = |key: &Key| holds::suspended_at(key).is_some();
        let suspensions: BTreeSet<_> = rows
            .iter()
            .map(|(k, _)| k)
            .filter(|k| is_suspension(k))
            .collect();
        let suspended = |i: &Image| {
            let over = holds::keys_over(&i.metadata.scope);
            over.is_ok_and(|over| over.iter().any(|key| suspensions.contains(key)))
        };
        for (k, v) in rows.iter().filter(|(k, _)| !is_suspension(k)) {
            let (uid, verdict) = match Image::decode(k, &v.value) {
                Ok(i) => match verdict(Some(&i)) {
                    Verdict::InProgress if suspended(&i) => (i.metadata.uid, Verdict::Held),
                    verdict => (i.metadata.uid, verdict),
                },
                Err(_) => {
                    images.undecoded += 1;
                    match torngat_seam::record::uid(&v.value) {
                        Some(uid) => (uid, Verdict::Unknown),
                        None => {
                            images.blind += 1;
                            continue;
                        }
                    }
                }
            };
            // Of two records with one uid either may be the upload's (#571): it stays.
            images
                .by_uid
                .entry(uid)
                .and_modify(|v| *v = Verdict::Unknown)
                .or_insert(verdict);
        }
        images
    }

    /// The verdict on the upload of image `uid`: one missing from the read is gone, unless a
    /// record's uid could not be read (it may be that one's).
    fn verdict(&self, uid: Uuid) -> Verdict {
        match self.by_uid.get(&uid) {
            Some(v) => *v,
            None if self.blind == 0 => verdict(None),
            None => Verdict::Unknown,
        }
    }
}

/// One clean-up of `uploads`: lists them, then calls `read` for every image record and every
/// suspension (it must read linearizably, and is called only after the listing, only if there is
/// something listed), then removes the uploads listed that no image takes any more. Returns how
/// many it removed. A failed read removes nothing ([`CleanUpError::Read`]); an upload that cannot
/// be removed is logged and tried again at the next pass.
pub async fn sweep_once<F>(
    uploads: &Uploads,
    read: impl FnOnce() -> F,
) -> Result<usize, CleanUpError>
where
    F: Future<Output = Result<Rows, String>>,
{
    let listed = uploads.listing().await.map_err(CleanUpError::List)?;
    if listed.is_empty() {
        return Ok(0);
    }
    let images = Images::of(&read().await.map_err(CleanUpError::Read)?);
    if images.undecoded > 0 {
        tracing::warn!(
            count = images.undecoded,
            unnamed = images.blind,
            "image records that this release cannot read: their uploads are kept"
        );
    }
    let swept = uploads
        .sweep(&listed, |uid| images.verdict(uid), UPLOAD_STALE)
        .await;
    for (image, e) in &swept.failed {
        tracing::warn!(%image, error = %e, "cannot remove an upload: tried again at the next pass");
    }
    Ok(swept.removed)
}

/// What a clean-up reads the images by: every image's record, or with `projects` those of projects'
/// images alone. An upload of an image it does not read is removed.
struct Read {
    seam: Seam,
    current: Current,
    projects: bool,
}

/// The image records of `by` and every suspension in force, read linearizably: through the store while
/// this replica takes itself for the leader (refused if it does not lead), otherwise behind a read
/// index of the leader asked now ([`torngat_members::leader::Current::read_prefixes`]), by
/// [`READ_WITHIN`]. Never from this replica's copy as it is.
async fn read_images(by: &Read) -> Result<Rows, String> {
    let images = if by.projects {
        keys::project_images()
    } else {
        keys::all_images()
    };
    let all = [images, holds::prefix()].into_iter();
    let all: Vec<_> = all.collect::<Result<_, _>>().map_err(|e| e.to_string())?;
    let read = if by.seam.believes_leader() {
        by.seam.read_prefixes(&all).await.map_err(|e| e.to_string())
    } else {
        let deadline = tokio::time::Instant::now() + READ_WITHIN;
        by.current
            .read_prefixes(all, deadline)
            .await
            .map_err(|e| e.to_string())
    };
    read.map(|(rows, _)| rows)
}

/// Cleans up `uploads`, those of `ctl`'s program, by every image, every `every` ([`clean_up`]).
pub async fn run(ctl: impl Into<Serving>, uploads: Uploads, every: Duration) {
    let Serving { seam, current, .. } = ctl.into();
    let by = Read {
        seam,
        current,
        projects: false,
    };
    clean_up(by, uploads, every).await;
}

/// Cleans up `uploads`, which are of projects' images alone (the customers' program's, #571), by
/// those images, every `every` ([`clean_up`]).
pub async fn run_for_projects(seam: Seam, current: Current, uploads: Uploads, every: Duration) {
    let by = Read {
        seam,
        current,
        projects: true,
    };
    clean_up(by, uploads, every).await;
}

/// Cleans up `uploads` every `every`, the first time at once ([`sweep_once`]), never ending by
/// itself: in `torngatd` its task stops with the process. A pass that cannot read is logged each
/// time; the first that reads again after one is logged once.
async fn clean_up(by: Read, uploads: Uploads, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing = false;
    loop {
        tick.tick().await;
        match sweep_once(&uploads, || read_images(&by)).await {
            Ok(n) => {
                if failing {
                    tracing::info!("uploads are cleaned up again");
                    failing = false;
                }
                if n > 0 {
                    tracing::info!(count = n, "uploads removed");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "uploads not cleaned up: nothing removed, tried again");
                failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    use serde_json::json;
    use torngat_api::Scope;
    use torngat_store::{Precondition, Versioned};

    use super::*;

    fn image(phase: &str, url: Option<&str>, deleting: bool) -> Image {
        let mut v = json!({
            "metadata": {"name": "up", "scope": Scope::Platform, "uid": Uuid::now_v7(),
                         "generation": 1},
            "spec": {"source": {"url": url, "checksum": {"sha256": "0".repeat(64)}},
                     "volume_type": "fast"},
            "status": {"phase": phase},
        });
        if deleting {
            v["metadata"]["delete_time"] = json!("2026-12-17T00:00:00Z");
        }
        serde_json::from_value(v).unwrap()
    }

    fn row(n: u64, value: Vec<u8>) -> (Key, Versioned) {
        let key = keys::image(
            &Scope::Platform,
            &torngat_api::Name::new(format!("i{n}")).unwrap(),
        )
        .unwrap();
        (key, Versioned { revision: n, value })
    }

    fn rows(images: &[&Image]) -> Rows {
        images
            .iter()
            .enumerate()
            .map(|(n, i)| {
                let n = n as u64 + 1;
                let mut i = (*i).clone();
                i.metadata.name = torngat_api::Name::new(format!("i{n}")).unwrap();
                row(n, serde_json::to_vec(&i).unwrap())
            })
            .collect()
    }

    /// #443 (U1, the images' half of the table): absent, being deleted, ready, failed, from a URL
    /// make an upload go; pending and importing keep it.
    #[test]
    fn the_verdict_of_each_image() {
        use Verdict::{Done, InProgress};
        assert_eq!(verdict(None), Done);
        for (phase, url, deleting, want) in [
            ("pending", None, false, InProgress),
            ("importing", None, false, InProgress),
            ("pending", None, true, Done),
            ("importing", None, true, Done),
            ("deleting", None, true, Done),
            ("deleting", None, false, Done),
            ("ready", None, false, Done),
            ("failed", None, false, Done),
            ("pending", Some("https://cloud.example/a.raw"), false, Done),
        ] {
            let i = image(phase, url, deleting);
            assert_eq!(
                verdict(Some(&i)),
                want,
                "{phase}, url {url:?}, deleting {deleting}"
            );
        }
    }

    /// Uploads under a directory of their own, each image's with one part.
    async fn with_parts(uids: &[Uuid]) -> (tempfile::TempDir, Uploads) {
        let dir = tempfile::TempDir::new().unwrap();
        let uploads = Uploads::new(dir.path().join("uploads"));
        for uid in uids {
            uploads.put_part(*uid, 1, &b"a"[..]).await.unwrap();
        }
        (dir, uploads)
    }

    async fn held(uploads: &Uploads) -> Vec<Uuid> {
        let mut l = uploads.listing().await.unwrap();
        l.sort_unstable();
        l
    }

    /// #443 (C1): a read that fails (a controller cut off, no leader) removes nothing.
    #[tokio::test]
    async fn a_failed_read_removes_nothing() {
        let gone = Uuid::now_v7();
        let (_dir, uploads) = with_parts(&[gone]).await;
        let r = sweep_once(&uploads, || async { Err("no leader known".to_string()) }).await;
        assert!(matches!(r, Err(CleanUpError::Read(_))), "{r:?}");
        assert_eq!(held(&uploads).await, vec![gone]);
    }

    /// #443 (C2): with no upload on the disk, a pass reads nothing.
    #[tokio::test]
    async fn no_upload_costs_no_read() {
        let (_dir, uploads) = with_parts(&[]).await;
        let read = AtomicBool::new(false);
        let r = sweep_once(&uploads, || async {
            read.store(true, SeqCst);
            Ok(Rows::new())
        })
        .await;
        assert_eq!(r.unwrap(), 0);
        assert!(!read.load(SeqCst), "the images were read");
    }

    /// #443 (C3): the images are read after the listing, and only what was listed is decided: an
    /// upload made while the read is under way (an image the read does not have) stays, and one
    /// listed whose image is gone goes.
    #[tokio::test]
    async fn the_read_comes_after_the_listing() {
        let (gone, later) = (Uuid::now_v7(), Uuid::now_v7());
        let (_dir, uploads) = with_parts(&[gone]).await;
        let u = uploads.clone();
        let r = sweep_once(&uploads, || async move {
            u.put_part(later, 1, &b"b"[..]).await.unwrap();
            Ok(Rows::new())
        })
        .await;
        assert_eq!(r.unwrap(), 1);
        assert_eq!(held(&uploads).await, vec![later]);
    }

    /// #443 (C4): an image record this release cannot read keeps its upload; one whose uid cannot
    /// be read either keeps every upload whose image is not in the read, and only those.
    #[tokio::test]
    async fn an_image_that_does_not_decode_is_kept() {
        let ready = image("ready", None, false);
        let pending = image("pending", None, false);
        let later = json!({"metadata": {"uid": Uuid::now_v7(), "name": "up"},
                           "status": {"phase": "resting"}});
        let later_uid: Uuid = serde_json::from_value(later["metadata"]["uid"].clone()).unwrap();
        let absent = Uuid::now_v7();
        let all = [ready.metadata.uid, pending.metadata.uid, later_uid, absent];
        let (_dir, uploads) = with_parts(&all).await;
        let mut read = rows(&[&ready, &pending]);
        read.push(row(9, serde_json::to_vec(&later).unwrap()));
        // The later release's record keeps its own upload; an image missing from the read goes.
        let r = sweep_once(&uploads, || async { Ok(read.clone()) }).await;
        assert_eq!(r.unwrap(), 2);
        let mut kept = vec![pending.metadata.uid, later_uid];
        kept.sort_unstable();
        assert_eq!(held(&uploads).await, kept);
        // A record with no uid that can be read: an upload whose image is missing stays.
        uploads.put_part(absent, 1, &b"a"[..]).await.unwrap();
        read.push(row(10, b"not json".to_vec()));
        let r = sweep_once(&uploads, || async { Ok(read.clone()) }).await;
        assert_eq!(r.unwrap(), 0);
        assert!(held(&uploads).await.contains(&absent));
    }

    /// #552: the upload of an image whose project or organization is suspended stays for as long, and
    /// has its whole time again after the suspension ends. An image being deleted keeps none, suspended or not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_outlasts_a_suspension() {
        use crate::node_index::tests::{projects, store};
        let web = projects()[0].clone();
        for suspension in holds::keys_over(&web).unwrap() {
            let (_store_dir, store) = store().await;
            let key = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
            let ctl = Serving::from(crate::Controller::new(store.clone(), key));
            let by = Read {
                seam: ctl.seam,
                current: ctl.current,
                projects: false,
            };
            let mut up = image("pending", None, false);
            up.metadata.scope = web.clone();
            let uid = up.metadata.uid;
            let at = keys::image(&web, &up.metadata.name).unwrap();
            let any = Precondition::None;
            let put = async |key: &Key, value: Vec<u8>| {
                store.put(key.clone(), value, any).await.unwrap();
            };
            put(&at, serde_json::to_vec(&up).unwrap()).await;
            let (dir, uploads) = with_parts(&[uid]).await;
            let days_pass = || {
                let old = std::time::SystemTime::now() - 3 * UPLOAD_STALE;
                let of = dir.path().join("uploads").join(uid.to_string());
                for path in [of.join("part-00001"), of] {
                    let file = std::fs::File::open(path).unwrap();
                    file.set_modified(old).unwrap();
                }
            };
            let sweep = async || sweep_once(&uploads, || read_images(&by)).await.unwrap();

            days_pass();
            put(&suspension, b"no record".to_vec()).await;
            assert_eq!(sweep().await, 0, "{suspension:?}");
            store.delete(suspension.clone(), any).await.unwrap();
            assert_eq!(sweep().await, 0, "just lifted: {suspension:?}");
            days_pass();
            let other = Key::new("holds", ["orgs", "acme", "projects", "other"]).unwrap();
            put(&other, b"no record".to_vec()).await;
            assert_eq!(sweep().await, 1, "long lifted: {suspension:?}");

            uploads.put_part(uid, 1, &b"a"[..]).await.unwrap();
            put(&suspension, b"no record".to_vec()).await;
            up.metadata.delete_time = Some(time::OffsetDateTime::UNIX_EPOCH);
            put(&at, serde_json::to_vec(&up).unwrap()).await;
            assert_eq!(sweep().await, 1, "being deleted: {suspension:?}");
            store.shutdown().await.unwrap();
        }
    }

    /// #571: an upload stays while two image records say its uid, whichever comes first and whatever they
    /// say.
    #[tokio::test]
    async fn an_upload_stays_while_two_records_say_its_uid() {
        let pending = image("pending", None, false);
        let mut other = image("ready", None, false);
        other.metadata.uid = pending.metadata.uid;
        let (_dir, uploads) = with_parts(&[pending.metadata.uid]).await;
        for read in [[&pending, &other], [&other, &pending], [&other, &other]] {
            let r = sweep_once(&uploads, || async { Ok(rows(&read)) }).await;
            assert_eq!(r.unwrap(), 0);
        }
        let r = sweep_once(&uploads, || async { Ok(rows(&[&other])) }).await;
        assert_eq!(r.unwrap(), 1);
    }

    /// #443 (S2, owner's decision Q377 a): the scheduler's image pass touches no upload; one
    /// place decides, this one. A scan of the source, so a signal.
    #[test]
    fn the_image_pass_touches_no_upload() {
        let src = include_str!("images.rs");
        for call in ["torngat_uploads", ".uploads", ".sweep(", ".remove("] {
            assert!(!src.contains(call), "images.rs names {call}");
        }
    }
}
