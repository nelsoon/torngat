//! Image imports on the node.
//!
//! Each image assigned here goes through steps, each in a task of its own (off the session loop),
//! whose result is reported to the controller:
//! 1. the length of the download;
//! 2. once the staging volume is open: the download into it, checked against the image's checksum,
//!    then its format (by its first bytes) and the size of its disk;
//! 3. once the image's volume is open: the copy of the disk into it.
//!
//! A step that was interrupted (the agent stopped, the session ended) starts over. qemu-img reads
//! what tenants sent: it runs in a sandbox (see [`QemuImg`]).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tonic::transport::Channel;
use torngat_api::Scope;
use torngat_api::image::{Checksum, Image, ImageFormat};
use torngat_api::settings::ImageSettings;
use torngat_proto::v1::ImageReport;
use torngat_proto::v1::control_client::ControlClient;
use uuid::Uuid;

use crate::budget::HeldBack;
use crate::fetch::{Fetcher, Limits, Reach};
use crate::sanitize;
use crate::storage::org_project;

/// How often a step that goes on is reported, so that the controller knows the import moves on.
const PROGRESS_EVERY: Duration = Duration::from_secs(60);
/// How long a read of an upload waits for the controller, for its answer and for each message:
/// longer than a read may wait there for its place (12 minutes, `torngat_seam::channel::uploads`).
/// A read that hangs would hold the turn of all images of its kind.
const UPLOAD_WAIT: Duration = Duration::from_secs(20 * 60);
/// The start of a qcow2 file.
const QCOW2_MAGIC: &[u8; 4] = b"QFI\xfb";

/// Downloads, reads and converts disk images.
pub trait ImageTool: Clone + Send + Sync + 'static {
    /// The length of the file at `url`.
    fn length(
        &self,
        url: &str,
        reach: Reach,
        max: u64,
    ) -> impl Future<Output = Result<u64, String>> + Send;

    /// Writes the file at `url` to `out`: `length` bytes that match `checksum`.
    fn download(
        &self,
        url: &str,
        reach: Reach,
        max: u64,
        length: u64,
        checksum: &Checksum,
        out: &mut tokio::fs::File,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// The size of the disk in the qcow2 image held by the first `len` bytes of `src`. Refuses one
    /// with a backing file or a data file.
    fn qcow2_size(
        &self,
        task: Uuid,
        src: &Path,
        len: u64,
    ) -> impl Future<Output = Result<u64, String>> + Send;

    /// Writes the disk in the image (`format`) held by the first `len` bytes of `src` onto `dst`.
    fn convert(
        &self,
        task: Uuid,
        src: &Path,
        len: u64,
        format: ImageFormat,
        dst: &Path,
    ) -> impl Future<Output = Result<(), String>> + Send;

    /// Stops what runs for `task`, if anything.
    fn stop(&self, task: Uuid) -> impl Future<Output = ()> + Send;
}

/// What a step found.
#[derive(Debug)]
enum Done {
    Length(u64),
    Info(ImageFormat, u64),
    Converted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Length,
    Download,
    Convert,
}

impl Step {
    fn doing(self) -> &'static str {
        match self {
            Step::Length => "asking for its length",
            Step::Download => "downloading",
            Step::Convert => "copying it into its volume",
        }
    }
}

#[derive(Debug)]
struct Task {
    step: Step,
    handle: JoinHandle<Result<Done, String>>,
    reported: Instant,
    /// It waits for its turn to read its upload.
    waits: Arc<AtomicBool>,
}

impl Task {
    fn doing(&self) -> &'static str {
        match self.waits.load(Ordering::Relaxed) {
            true => "waiting to read its upload: another one is read",
            false => self.step.doing(),
        }
    }
}

/// Where an image's volumes are open: path and size.
pub type Opened = Option<(PathBuf, u64)>;

#[derive(Debug)]
pub struct Importer<T> {
    tool: T,
    tasks: HashMap<Uuid, Task>,
    /// Steps whose result was reported, until the controller's answer comes: not started again
    /// meanwhile (unless the answer takes long: the report may have been lost).
    reported: HashMap<Uuid, (Step, Instant)>,
    /// Results not yet delivered.
    pending: HashMap<Uuid, (Step, ImageReport)>,
    /// Volumes filled from their image here, until the controller has it.
    filled: BTreeSet<Uuid>,
    fills: HashMap<Uuid, JoinHandle<Result<(), String>>>,
    /// Fills that failed, and when: tried again after a while.
    fill_failed: HashMap<Uuid, (Instant, String)>,
    /// Told when a task ends.
    done: Arc<Notify>,
    upload_turns: UploadTurns,
}

/// The turns of the steps that read an upload from the controller: one read at once for the
/// projects' images and one for the platform's (so that a project's that stalls holds up none of
/// these); the next waits, without a call. They share the session's connection with its
/// heartbeats: it has 32 streams, and a window (5 MiB) that two reads not taken (2 MiB each) do
/// not fill.
#[derive(Debug)]
struct UploadTurns {
    projects: Arc<Semaphore>,
    platform: Arc<Semaphore>,
}

impl UploadTurns {
    fn of(&self, scope: &Scope) -> Arc<Semaphore> {
        match scope {
            Scope::Project { .. } => self.projects.clone(),
            Scope::Platform | Scope::Organization { .. } => self.platform.clone(),
        }
    }
}

fn report_of(image: &Image) -> ImageReport {
    let (org, project) = org_project(&image.metadata.scope).unwrap_or_default();
    ImageReport {
        org,
        project,
        name: image.metadata.name.to_string(),
        uid: image.metadata.uid.to_string(),
        ..Default::default()
    }
}

impl<T: ImageTool> Importer<T> {
    pub fn new(tool: T) -> Self {
        Self {
            tool,
            tasks: HashMap::new(),
            reported: HashMap::new(),
            pending: HashMap::new(),
            filled: BTreeSet::new(),
            fills: HashMap::new(),
            fill_failed: HashMap::new(),
            done: Arc::new(Notify::new()),
            upload_turns: UploadTurns {
                projects: Arc::new(Semaphore::new(1)),
                platform: Arc::new(Semaphore::new(1)),
            },
        }
    }

    /// Volumes filled here that the controller may not know of yet: their reports say so.
    pub fn filled(&self) -> &BTreeSet<Uuid> {
        &self.filled
    }

    /// Why the last fill of volume `uid` failed, if it did.
    pub fn fill_error(&self, uid: Uuid) -> Option<&str> {
        self.fill_failed.get(&uid).map(|(_, e)| e.as_str())
    }

    /// Fills `fills` (volume, image volume's device, volume's device, bytes): a copy each, in the
    /// sandbox. Those no longer listed are stopped (or the controller has them).
    pub async fn fill(&mut self, fills: Vec<(Uuid, PathBuf, PathBuf, u64)>) {
        let listed: BTreeSet<Uuid> = fills.iter().map(|f| f.0).collect();
        self.filled.retain(|u| listed.contains(u));
        self.fill_failed.retain(|u, _| listed.contains(u));
        let gone: Vec<Uuid> = self
            .fills
            .keys()
            .filter(|u| !listed.contains(u))
            .copied()
            .collect();
        for uid in gone {
            if let Some(h) = self.fills.remove(&uid) {
                h.abort();
                self.tool.stop(uid).await;
            }
        }
        for (uid, src, dst, size) in fills {
            if self.filled.contains(&uid) {
                continue;
            }
            if let Some(h) = self.fills.get(&uid) {
                if !h.is_finished() {
                    continue;
                }
                if let Some(h) = self.fills.remove(&uid) {
                    match h.await.unwrap_or_else(|e| Err(e.to_string())) {
                        Ok(()) => {
                            tracing::info!(volume = %uid, "volume filled from its image");
                            self.filled.insert(uid);
                        }
                        Err(e) => {
                            tracing::warn!(volume = %uid, error = %e, "cannot fill a volume from its image");
                            self.fill_failed.insert(uid, (Instant::now(), e));
                        }
                    }
                }
                continue;
            }
            if self
                .fill_failed
                .get(&uid)
                .is_some_and(|(t, _)| t.elapsed() < PROGRESS_EVERY)
            {
                continue;
            }
            let (tool, done) = (self.tool.clone(), self.done.clone());
            self.fills.insert(
                uid,
                tokio::spawn(async move {
                    let r = tool.convert(uid, &src, size, ImageFormat::Raw, &dst).await;
                    done.notify_one();
                    r
                }),
            );
        }
    }

    /// Whether an import of image `uid` still runs here (tests).
    #[cfg(test)]
    pub fn importing(&self, uid: Uuid) -> bool {
        self.tasks.contains_key(&uid)
    }

    /// Wakes the session loop when a step ends.
    pub fn notifier(&self) -> Arc<Notify> {
        self.done.clone()
    }

    /// Stops the steps that run: the session ended, and what they find could not be reported.
    /// Results not yet delivered are kept for the next session.
    pub async fn stop_all(&mut self) {
        self.reported.clear();
        for (uid, h) in self.fills.drain() {
            h.abort();
            self.tool.stop(uid).await;
        }
        for (uid, t) in self.tasks.drain() {
            t.handle.abort();
            self.tool.stop(uid).await;
        }
    }

    /// Starts, follows and reports the steps of `images`, and stops those of other images.
    /// `opened(image, staging)` tells where its staging volume (or its image volume) is open.
    /// Reports are sent only as `holdback` allows ([`crate::budget`]): a result held back, or
    /// refused for the write budget, stays pending and is sent once the wait is over.
    pub async fn reconcile(
        &mut self,
        client: &mut ControlClient<Channel>,
        images: &[Image],
        settings: &ImageSettings,
        opened: impl Fn(&Image, bool) -> Opened,
        holdback: &mut HeldBack,
    ) {
        let gone: Vec<Uuid> = self
            .tasks
            .keys()
            .filter(|u| !images.iter().any(|i| i.metadata.uid == **u))
            .copied()
            .collect();
        let listed = |u: &Uuid| images.iter().any(|i| i.metadata.uid == *u);
        self.reported.retain(|u, _| listed(u));
        self.pending.retain(|u, _| listed(u));
        for uid in gone {
            if let Some(t) = self.tasks.remove(&uid) {
                t.handle.abort();
                self.tool.stop(uid).await;
            }
        }

        for image in images {
            let uid = image.metadata.uid;
            let staging = opened(image, true);
            let target = opened(image, false);
            let want = if image.status.download_bytes.is_none() {
                Some(Step::Length)
            } else if image.status.format.is_none() {
                staging.is_some().then_some(Step::Download)
            } else {
                (staging.is_some() && target.is_some()).then_some(Step::Convert)
            };
            match self.reported.get(&uid) {
                Some((step, at)) if Some(*step) == want && at.elapsed() < PROGRESS_EVERY => {
                    continue;
                }
                _ => {
                    self.reported.remove(&uid);
                }
            }
            if let Some(t) = self.tasks.get_mut(&uid) {
                if Some(t.step) != want {
                    // The controller moved on, or a volume closed.
                    t.handle.abort();
                    self.tasks.remove(&uid);
                    self.tool.stop(uid).await;
                } else if !t.handle.is_finished() {
                    if t.reported.elapsed() >= PROGRESS_EVERY {
                        t.reported = Instant::now();
                        let mut r = report_of(image);
                        r.message = t.doing().into();
                        if let Sent::Error(e) = send(client, r, holdback).await {
                            tracing::warn!(image = %uid, error = %e, "cannot report progress");
                        }
                    }
                    continue;
                } else if let Some(t) = self.tasks.remove(&uid) {
                    let result = t.handle.await.unwrap_or_else(|e| Err(e.to_string()));
                    let mut r = report_of(image);
                    match result {
                        Ok(Done::Length(n)) => {
                            r.download_bytes = n;
                            r.message = "waiting for room to download it".into();
                        }
                        Ok(Done::Info(f, size)) => {
                            r.format = f.as_str().into();
                            r.size_bytes = size;
                            r.message = "waiting for its volume".into();
                        }
                        Ok(Done::Converted) => r.done = true,
                        Err(e) => {
                            tracing::warn!(image = %uid, error = %e, "image import failed");
                            r.failed = true;
                            r.message = sanitize(&e);
                            if r.message.is_empty() {
                                r.message = "failed".into();
                            }
                        }
                    }
                    self.pending.insert(uid, (t.step, r));
                }
            }
            // A result is sent until the controller has it: a finished download is never lost
            // to a controller that could not answer.
            if let Some((step, r)) = self.pending.remove(&uid) {
                match send(client, r.clone(), holdback).await {
                    Sent::Delivered => {}
                    // What the controller will not take fails the import, rather than having the
                    // step done again and again.
                    Sent::Refused(why) if !r.failed => {
                        let mut f = report_of(image);
                        f.failed = true;
                        f.message = sanitize(&format!("the result was refused: {why}"));
                        match send(client, f.clone(), holdback).await {
                            // Sent once the wait is over, as any result held back.
                            Sent::Held => {
                                self.pending.insert(uid, (step, f));
                                continue;
                            }
                            Sent::Error(e) => {
                                tracing::warn!(image = %uid, error = %e, "cannot report a failure");
                            }
                            Sent::Delivered | Sent::Refused(_) => {}
                        }
                    }
                    Sent::Refused(_) => {}
                    // Sent again once the wait is over.
                    Sent::Held => {
                        self.pending.insert(uid, (step, r));
                        continue;
                    }
                    Sent::Error(e) => {
                        tracing::warn!(image = %uid, error = %e, "cannot report; trying again");
                        self.pending.insert(uid, (step, r));
                        continue;
                    }
                }
                // The next step starts once the controller answered with the new state.
                self.reported.insert(uid, (step, Instant::now()));
                continue;
            }
            let Some(step) = want else { continue };
            let waits = Arc::new(AtomicBool::new(false));
            let job = Job {
                tool: self.tool.clone(),
                client: client.clone(),
                upload_turn: self.upload_turns.of(&image.metadata.scope),
                waits: waits.clone(),
                report: report_of(image),
                uid,
                url: image.spec.source.url.clone(),
                checksum: image.spec.source.checksum.clone(),
                length: image.status.download_bytes.unwrap_or(0),
                format: image.status.format,
                size: image.status.size_bytes,
                reach: if image.metadata.scope == Scope::Platform
                    && settings.platform_private_sources
                {
                    Reach::Private
                } else {
                    Reach::Public
                },
                max: settings.max_image_bytes(),
                staging,
                target,
            };
            let done = self.done.clone();
            let handle = tokio::spawn(async move {
                let r = job.run(step).await;
                done.notify_one();
                r
            });
            tracing::info!(image = %uid, step = step.doing(), "image import step started");
            self.tasks.insert(
                uid,
                Task {
                    step,
                    handle,
                    reported: Instant::now(),
                    waits,
                },
            );
        }
    }
}

enum Sent {
    Delivered,
    /// The controller will not take it, now or later.
    Refused(String),
    /// It could not answer: try again.
    Error(tonic::Status),
    /// Not sent, or refused, for the write budget ([`crate::budget`]): try again once the wait
    /// is over.
    Held,
}

async fn send(
    client: &mut ControlClient<Channel>,
    r: ImageReport,
    holdback: &mut HeldBack,
) -> Sent {
    let now = tokio::time::Instant::now;
    if !holdback.allows(false, now()) {
        return Sent::Held;
    }
    match client.report_image(r).await {
        Ok(_) => {
            holdback.taken();
            Sent::Delivered
        }
        Err(s) if holdback.refused(&s, now(), crate::backoff::spread_seed()) => Sent::Held,
        Err(s)
            if matches!(
                s.code(),
                tonic::Code::FailedPrecondition
                    | tonic::Code::InvalidArgument
                    | tonic::Code::PermissionDenied
            ) =>
        {
            tracing::warn!(error = %s.message(), "image report refused");
            Sent::Refused(s.message().to_owned())
        }
        Err(s) => Sent::Error(s),
    }
}

/// What a step needs, copied out of the image.
struct Job<T> {
    tool: T,
    /// To read an uploaded image from the controller.
    client: ControlClient<Channel>,
    upload_turn: Arc<Semaphore>,
    /// Told to its [`Task`].
    waits: Arc<AtomicBool>,
    report: ImageReport,
    uid: Uuid,
    url: Option<String>,
    checksum: Checksum,
    length: u64,
    format: Option<ImageFormat>,
    size: u64,
    reach: Reach,
    max: u64,
    staging: Opened,
    target: Opened,
}

impl<T: ImageTool> Job<T> {
    async fn run(self, step: Step) -> Result<Done, String> {
        match step {
            Step::Length => {
                // An upload's length is known from the start.
                let url = self.url.as_deref().ok_or("no URL to download")?;
                let n = self.tool.length(url, self.reach, self.max).await?;
                if n == 0 {
                    return Err("the file is empty".into());
                }
                Ok(Done::Length(n))
            }
            Step::Download => {
                let (path, room) = self.staging.clone().ok_or("no staging volume")?;
                if room < padded(self.length) {
                    return Err("the staging volume is too small".into());
                }
                let mut out = tokio::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .await
                    .map_err(|e| format!("cannot open the staging volume: {e}"))?;
                match self.url.as_deref() {
                    Some(url) => {
                        let (reach, max) = (self.reach, self.max);
                        self.tool
                            .download(url, reach, max, self.length, &self.checksum, &mut out)
                            .await?;
                    }
                    None => self.read_upload(&mut out).await?,
                }
                // qemu-img reads whole sectors: what follows the file, up to the next one, is zeros.
                {
                    use tokio::io::AsyncWriteExt;
                    let pad = padded(self.length) - self.length;
                    out.write_all(&vec![0u8; usize::try_from(pad).unwrap_or(0)])
                        .await
                        .map_err(|e| format!("cannot write the staging volume: {e}"))?;
                }
                out.sync_all()
                    .await
                    .map_err(|e| format!("cannot write the staging volume: {e}"))?;
                drop(out);
                let format = detect(&path, self.length).await?;
                let size = match format {
                    ImageFormat::Raw => padded(self.length),
                    ImageFormat::Qcow2 => {
                        self.tool
                            .qcow2_size(self.uid, &path, padded(self.length))
                            .await?
                    }
                };
                if size == 0 || size > self.max {
                    return Err(format!(
                        "its disk is {size} bytes: more than the {} allowed",
                        self.max
                    ));
                }
                Ok(Done::Info(format, size))
            }
            Step::Convert => {
                let (src, _) = self.staging.clone().ok_or("no staging volume")?;
                let (dst, room) = self.target.clone().ok_or("no image volume")?;
                let format = self.format.ok_or("no format")?;
                if room < self.size {
                    return Err("the image's volume is too small".into());
                }
                self.tool
                    .convert(self.uid, &src, padded(self.length), format, &dst)
                    .await?;
                Ok(Done::Converted)
            }
        }
    }
}

impl<T> Job<T> {
    /// Copies the image's upload from the controller into `out` once it is its turn, checking its
    /// length and checksum again.
    async fn read_upload(&self, out: &mut tokio::fs::File) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        self.waits.store(true, Ordering::Relaxed);
        let turn = self.upload_turn.acquire().await;
        self.waits.store(false, Ordering::Relaxed);
        let _turn = turn.map_err(|_| "the upload could not be read")?;
        let r = &self.report;
        let req = torngat_proto::v1::ReadUploadRequest {
            org: r.org.clone(),
            project: r.project.clone(),
            name: r.name.clone(),
            uid: r.uid.clone(),
            offset: 0,
        };
        let lost = |e: tonic::Status| {
            tracing::warn!(error = %e, "cannot read an upload from the controller");
            "the upload could not be read".to_owned()
        };
        let stalled = |_| {
            tracing::warn!(image = %self.uid, "the controller says nothing of an upload: given up");
            let minutes = UPLOAD_WAIT.as_secs() / 60;
            format!("the upload could not be read: nothing came for {minutes} minutes")
        };
        let mut client = self.client.clone();
        let answer = tokio::time::timeout(UPLOAD_WAIT, client.read_upload(req)).await;
        let mut stream = answer.map_err(stalled)?.map_err(lost)?.into_inner();
        let mut hash = crate::fetch::Hasher::new(&self.checksum);
        let mut got: u64 = 0;
        while let Some(chunk) = tokio::time::timeout(UPLOAD_WAIT, stream.message())
            .await
            .map_err(stalled)?
            .map_err(lost)?
        {
            got = got.saturating_add(chunk.data.len() as u64);
            if got > self.length {
                return Err("the upload is longer than announced".into());
            }
            hash.update(&chunk.data);
            out.write_all(&chunk.data)
                .await
                .map_err(|e| format!("cannot write the staging volume: {e}"))?;
        }
        if got != self.length {
            return Err("the upload is shorter than announced".into());
        }
        if !hash.matches(&self.checksum) {
            return Err("the checksum does not match".into());
        }
        Ok(())
    }
}

/// `len` rounded up to whole sectors, as qemu-img reads them.
fn padded(len: u64) -> u64 {
    len.div_ceil(512).saturating_mul(512)
}

/// The format of the image in the first `len` bytes of `path`, from its first bytes. A qcow2
/// image with a backing file or an external data file is refused here, before qemu-img opens it
/// (it would open the file that the image names).
async fn detect(path: &Path, len: u64) -> Result<ImageFormat, String> {
    let unreadable = |e: std::io::Error| {
        tracing::warn!(path = %path.display(), error = %e, "cannot read the staging volume");
        "cannot read the download".to_owned()
    };
    let mut f = tokio::fs::File::open(path).await.map_err(unreadable)?;
    let mut header = [0u8; QCOW2_HEADER];
    let n = usize::try_from(len.min(QCOW2_HEADER as u64)).unwrap_or(QCOW2_HEADER);
    f.read_exact(&mut header[..n]).await.map_err(unreadable)?;
    if n < 4 || &header[..4] != QCOW2_MAGIC {
        return Ok(ImageFormat::Raw);
    }
    qcow2_header(&header[..n])?;
    Ok(ImageFormat::Qcow2)
}

/// Bytes of a qcow2 header that are looked at.
const QCOW2_HEADER: usize = 80;

/// Refuses a qcow2 header that names another file.
fn qcow2_header(h: &[u8]) -> Result<(), String> {
    let be32 = |at: usize| {
        h.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let be64 = |at: usize| {
        h.get(at..at + 8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    };
    let bad = || "not a valid qcow2 image".to_owned();
    let version = be32(4).ok_or_else(bad)?;
    if !(2..=3).contains(&version) {
        return Err("a qcow2 version that is not supported".into());
    }
    if be64(8).ok_or_else(bad)? != 0 {
        return Err("the image has a backing file: refused".into());
    }
    // Version 3: incompatible features, bit 2 is an external data file.
    if version == 3 && be64(72).ok_or_else(bad)? & (1 << 2) != 0 {
        return Err("the image has a data file: refused".into());
    }
    Ok(())
}

/// The block device options for qemu-img: the first `len` bytes of `src` as an image of `format`.
/// A backing file is never opened.
pub fn source_options(src: &Path, len: u64, format: ImageFormat) -> String {
    let file = serde_json::json!({"driver": "host_device", "filename": src});
    let bounded = serde_json::json!({"driver": "raw", "size": len, "file": file});
    let opts = match format {
        ImageFormat::Raw => bounded,
        ImageFormat::Qcow2 => {
            serde_json::json!({"driver": "qcow2", "backing": null, "file": bounded})
        }
    };
    format!("json:{opts}")
}

/// Whether `qemu-img info` output describes a qcow2 image with no backing or data file, and its
/// disk size if so.
pub fn qcow2_info(out: &[u8]) -> Result<u64, String> {
    let v: serde_json::Value =
        serde_json::from_slice(out).map_err(|_| "qemu-img info: unexpected output".to_owned())?;
    if v.get("format").and_then(|f| f.as_str()) != Some("qcow2") {
        return Err("not a qcow2 image".into());
    }
    if v.get("backing-filename").is_some() || v.get("full-backing-filename").is_some() {
        return Err("the image has a backing file: refused".into());
    }
    if v.pointer("/format-specific/data/data-file").is_some() {
        return Err("the image has a data file: refused".into());
    }
    v.get("virtual-size")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "qemu-img info: no size".to_owned())
}

/// qemu-img in a transient unit: no network, no capabilities, nothing of the host's but the
/// two devices it works on (read-only for the source), and time and memory limits.
#[derive(Debug, Clone)]
pub struct QemuImg {
    /// `/usr/bin/qemu-img`.
    pub program: PathBuf,
    pub runtime_max: Duration,
}

impl Default for QemuImg {
    fn default() -> Self {
        Self {
            program: "/usr/bin/qemu-img".into(),
            runtime_max: Duration::from_secs(6 * 3600),
        }
    }
}

/// Longest output read from qemu-img.
const MAX_OUTPUT: u64 = 1 << 20;

/// The device node behind `p` (a `/dev/mapper` link). Errors name no path: tenants see them.
fn canonical(p: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(p).map_err(|e| {
        tracing::warn!(path = %p.display(), error = %e, "volume not found");
        "the volume is not open".to_owned()
    })
}

fn unit(task: Uuid) -> String {
    format!("torngat-image-{task}")
}

/// The slice the image tool runs in: its own, never the instances' ([`crate::qemu::SLICE`]),
/// which a forced removal of `compute` stops whole ([`crate::sweep`]).
pub(crate) const SLICE: &str = "torngat-images.slice";

impl QemuImg {
    /// The sandbox's properties, with `read` readable and `write` writable.
    pub fn properties(&self, read: &Path, write: Option<&Path>) -> Vec<String> {
        let mut p = vec![
            "Description=Torngat image tool".into(),
            "DynamicUser=yes".into(),
            // Device nodes are the disk group's; only those allowed below can be opened.
            "SupplementaryGroups=disk".into(),
            "PrivateDevices=yes".into(),
            "DevicePolicy=closed".into(),
            format!("BindReadOnlyPaths={}", read.display()),
            format!("DeviceAllow={} r", read.display()),
            "MemoryMax=2G".into(),
            "MemorySwapMax=0".into(),
            "TasksMax=64".into(),
            "LimitCORE=0".into(),
            "UMask=0077".into(),
            format!("RuntimeMaxSec={}", self.runtime_max.as_secs()),
            "RestrictSUIDSGID=yes".into(),
            "SystemCallFilter=@system-service".into(),
        ];
        p.extend(crate::qemu::confined());
        if let Some(w) = write {
            p.push(format!("BindPaths={}", w.display()));
            p.push(format!("DeviceAllow={} rw", w.display()));
        }
        p
    }

    /// `systemd-run`'s arguments before the program: task `task`'s unit, in [`SLICE`], with the
    /// sandbox's properties.
    fn run_args(&self, task: Uuid, read: &Path, write: Option<&Path>) -> Vec<String> {
        let mut a: Vec<String> = [
            "--wait",
            "--pipe",
            "--collect",
            "--quiet",
            "--service-type=exec",
        ]
        .map(str::to_owned)
        .into();
        a.push(format!("--unit={}", unit(task)));
        a.push(format!("--slice={SLICE}"));
        for p in self.properties(read, write) {
            a.extend(["-p".to_owned(), p]);
        }
        a.push("--".into());
        a
    }

    /// Runs qemu-img with `args` in the sandbox; returns its output.
    async fn run(
        &self,
        task: Uuid,
        read: &Path,
        write: Option<&Path>,
        args: &[String],
    ) -> Result<Vec<u8>, String> {
        // The device node itself, not the /dev/mapper link: that is what is bound and allowed.
        let read = canonical(read)?;
        let write = write.map(canonical).transpose()?;
        // A unit left by an agent that stopped.
        self.stop(task).await;
        let mut cmd = tokio::process::Command::new(crate::qemu::SYSTEMD_RUN);
        cmd.args(self.run_args(task, &read, write.as_deref()))
            .arg(&self.program)
            .args(args);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| format!("systemd-run: {e}"))?;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (o, e) = (child.stdout.take(), child.stderr.take());
        let read_out = async {
            if let Some(o) = o {
                let _ = o.take(MAX_OUTPUT).read_to_end(&mut out).await;
            }
        };
        let read_err = async {
            if let Some(e) = e {
                let _ = e.take(MAX_OUTPUT).read_to_end(&mut err).await;
            }
        };
        let (status, (), ()) = tokio::join!(child.wait(), read_out, read_err);
        let status = status.map_err(|e| format!("systemd-run: {e}"))?;
        if !status.success() {
            // Its own words name host paths and come from what the tenant sent: logged only.
            let text = String::from_utf8_lossy(&err);
            let last = text
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("");
            tracing::warn!(task = %task, error = %last, "qemu-img failed");
            return Err("the image cannot be read: it is damaged or of an unsupported kind".into());
        }
        Ok(out)
    }
}

fn fetcher(reach: Reach, max: u64) -> Result<Fetcher, String> {
    let limits = Limits {
        max_bytes: max,
        ..Default::default()
    };
    Fetcher::new(reach, limits).map_err(|e| e.to_string())
}

impl ImageTool for QemuImg {
    async fn length(&self, url: &str, reach: Reach, max: u64) -> Result<u64, String> {
        fetcher(reach, max)?
            .length(url)
            .await
            .map_err(|e| e.to_string())
    }

    async fn download(
        &self,
        url: &str,
        reach: Reach,
        max: u64,
        length: u64,
        checksum: &Checksum,
        out: &mut tokio::fs::File,
    ) -> Result<(), String> {
        fetcher(reach, max)?
            .download(url, length, checksum, out)
            .await
            .map_err(|e| e.to_string())
    }

    async fn qcow2_size(&self, task: Uuid, src: &Path, len: u64) -> Result<u64, String> {
        let node = canonical(src)?;
        let args = vec![
            "info".into(),
            "--output=json".into(),
            source_options(&node, len, ImageFormat::Qcow2),
        ];
        let out = self.run(task, &node, None, &args).await?;
        qcow2_info(&out)
    }

    async fn convert(
        &self,
        task: Uuid,
        src: &Path,
        len: u64,
        format: ImageFormat,
        dst: &Path,
    ) -> Result<(), String> {
        let (s, d) = (canonical(src)?, canonical(dst)?);
        let target = format!(
            "driver=raw,file.driver=host_device,file.filename={}",
            d.display()
        );
        let args = vec![
            "convert".into(),
            // The target exists; holes are written as zeros (the device is not blank).
            "-n".into(),
            "--target-image-opts".into(),
            source_options(&s, len, format),
            target,
        ];
        self.run(task, &s, Some(&d), &args).await.map(|_| ())
    }

    async fn stop(&self, task: Uuid) {
        let _ = tokio::process::Command::new(crate::qemu::SYSTEMCTL)
            .args(["stop", "--quiet"])
            .arg(format!("{}.service", unit(task)))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
    }
}

/// For tests: files are served from memory, by URL (with no check of where it leads); raw images
/// are copied, qcow2 ones only measured (from their header).
#[derive(Debug, Clone, Default)]
pub struct FakeImageTool {
    pub files: Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>,
}

impl FakeImageTool {
    fn file(&self, url: &str) -> Result<Vec<u8>, String> {
        self.files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url)
            .cloned()
            .ok_or_else(|| "the server answered 404".to_owned())
    }
}

impl ImageTool for FakeImageTool {
    async fn length(&self, url: &str, _reach: Reach, max: u64) -> Result<u64, String> {
        let n = self.file(url)?.len() as u64;
        if n > max {
            return Err(format!("the file is larger than {max} bytes"));
        }
        Ok(n)
    }

    async fn download(
        &self,
        url: &str,
        _reach: Reach,
        _max: u64,
        length: u64,
        checksum: &Checksum,
        out: &mut tokio::fs::File,
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let f = self.file(url)?;
        if f.len() as u64 != length {
            return Err("the length changed".into());
        }
        let want = match checksum {
            Checksum::Sha256(h) => h.clone(),
            Checksum::Sha512(_) => return Err("the fake tool checks sha256 only".into()),
        };
        if torngat_pki::hex_sha256(&f) != want {
            return Err("the checksum does not match".into());
        }
        out.write_all(&f).await.map_err(|e| e.to_string())
    }

    async fn qcow2_size(&self, _task: Uuid, src: &Path, _len: u64) -> Result<u64, String> {
        let mut f = tokio::fs::File::open(src)
            .await
            .map_err(|e| e.to_string())?;
        let mut header = [0u8; 32];
        f.read_exact(&mut header).await.map_err(|e| e.to_string())?;
        // The disk size is at bytes 24..32, big-endian.
        let mut size = [0u8; 8];
        size.copy_from_slice(&header[24..32]);
        Ok(u64::from_be_bytes(size))
    }

    async fn convert(
        &self,
        _task: Uuid,
        src: &Path,
        len: u64,
        format: ImageFormat,
        dst: &Path,
    ) -> Result<(), String> {
        if format != ImageFormat::Raw {
            return Err("the fake tool copies raw images only".into());
        }
        let mut from = tokio::fs::File::open(src)
            .await
            .map_err(|e| e.to_string())?;
        let mut to = tokio::fs::OpenOptions::new()
            .write(true)
            .open(dst)
            .await
            .map_err(|e| e.to_string())?;
        tokio::io::copy(&mut (&mut from).take(len), &mut to)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn stop(&self, _task: Uuid) {}
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::testing::{Answered, HttpRequest, served};

    /// An import runs while its image is listed, and stops once it left the list: what a `Remove`
    /// of the image does on the node (`crate::synced`).
    #[tokio::test]
    async fn an_import_runs_until_its_image_leaves_the_list() {
        let mut imp = Importer::new(FakeImageTool::default());
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy();
        let mut client = ControlClient::new(channel);
        let uid = Uuid::from_u128(7);
        let image: Image = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "i1", "scope": Scope::Platform, "uid": uid, "generation": 1},
            "spec": {"source": {"url": "https://example.com/i.raw",
                                "checksum": {"sha256": "ab".repeat(32)}},
                     "volume_type": "t0"},
            "status": {"phase": "importing", "node": "n1"},
        }))
        .unwrap();
        let settings = ImageSettings::default();
        assert!(!imp.importing(uid));
        let mut holdback = HeldBack::default();
        imp.reconcile(
            &mut client,
            std::slice::from_ref(&image),
            &settings,
            |_, _| None,
            &mut holdback,
        )
        .await;
        assert!(imp.importing(uid), "its first step runs");
        imp.reconcile(&mut client, &[], &settings, |_, _| None, &mut holdback)
            .await;
        assert!(!imp.importing(uid), "stopped once it left the list");
    }

    /// An image tool that does nothing but note where a download may reach.
    #[derive(Clone, Default)]
    struct Reaches(Arc<std::sync::Mutex<Vec<Reach>>>);

    impl ImageTool for Reaches {
        async fn length(&self, _: &str, reach: Reach, _: u64) -> Result<u64, String> {
            self.0.lock().unwrap().push(reach);
            Err("notes only".into())
        }
        async fn download(
            &self,
            _: &str,
            reach: Reach,
            _: u64,
            _: u64,
            _: &Checksum,
            _: &mut tokio::fs::File,
        ) -> Result<(), String> {
            self.0.lock().unwrap().push(reach);
            Err("notes only".into())
        }
        async fn qcow2_size(&self, _: Uuid, _: &Path, _: u64) -> Result<u64, String> {
            Err("notes only".into())
        }
        async fn convert(
            &self,
            _: Uuid,
            _: &Path,
            _: u64,
            _: ImageFormat,
            _: &Path,
        ) -> Result<(), String> {
            Err("notes only".into())
        }
        async fn stop(&self, _: Uuid) {}
    }

    /// An import reaches public addresses only. The one exception is a platform image while the
    /// operator has `platform_private_sources` set (off by default): never a project's image.
    #[tokio::test]
    async fn only_a_platform_image_reaches_private_addresses_and_only_by_the_setting() {
        assert!(!ImageSettings::default().platform_private_sources);
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy();
        let mut client = ControlClient::new(channel);
        let project = Scope::Project {
            org: torngat_api::Name::new("acme").unwrap(),
            project: torngat_api::Name::new("web").unwrap(),
        };
        for (scope, set, want) in [
            (Scope::Platform, false, Reach::Public),
            (Scope::Platform, true, Reach::Private),
            (project.clone(), false, Reach::Public),
            (project, true, Reach::Public),
        ] {
            let image: Image = serde_json::from_value(serde_json::json!({
                "metadata": {"name": "i1", "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
                "spec": {"source": {"url": "https://example.com/i.raw",
                                    "checksum": {"sha256": "ab".repeat(32)}},
                         "volume_type": "t0"},
                "status": {"phase": "importing", "node": "n1"},
            }))
            .unwrap();
            let settings = ImageSettings {
                platform_private_sources: set,
                ..Default::default()
            };
            let tool = Reaches::default();
            let mut imp = Importer::new(tool.clone());
            let images = std::slice::from_ref(&image);
            let mut holdback = HeldBack::default();
            imp.reconcile(&mut client, images, &settings, |_, _| None, &mut holdback)
                .await;
            imp.done.notified().await;
            assert_eq!(*tool.0.lock().unwrap(), [want], "{scope:?}, set: {set}");
        }
    }

    /// A result to report while reports are held back for the write budget: not sent (nothing is
    /// dialed), kept pending, and sent once the wait is over.
    #[tokio::test]
    async fn a_result_held_back_stays_pending_until_the_wait_is_over() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        let channel = tonic::transport::Endpoint::from_shared(at)
            .unwrap()
            .connect_lazy();
        let mut client = ControlClient::new(channel);
        let uid = Uuid::from_u128(8);
        let image: Image = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "i1", "scope": Scope::Platform, "uid": uid, "generation": 1},
            "spec": {"source": {"url": "https://example.com/i.raw",
                                "checksum": {"sha256": "ab".repeat(32)}},
                     "volume_type": "t0"},
            "status": {"phase": "importing", "node": "n1"},
        }))
        .unwrap();
        let settings = ImageSettings::default();
        let mut imp = Importer::new(FakeImageTool::default());
        let mut done = report_of(&image);
        done.download_bytes = 1024;
        imp.pending.insert(uid, (Step::Length, done));
        let mut holdback = HeldBack::default();
        let mut refusal = tonic::Status::resource_exhausted("too many writes");
        refusal
            .metadata_mut()
            .insert(torngat_proto::leader::RETRY_AFTER, "60000".parse().unwrap());
        assert!(holdback.refused(&refusal, tokio::time::Instant::now(), 0));
        let images = std::slice::from_ref(&image);
        imp.reconcile(&mut client, images, &settings, |_, _| None, &mut holdback)
            .await;
        assert!(imp.pending.contains_key(&uid), "still to be sent");
        assert!(!imp.importing(uid), "its next step waits for the report");
        let dialed = tokio::time::timeout(Duration::from_millis(300), l.accept()).await;
        assert!(dialed.is_err(), "nothing sent while held back");
        // The wait over: sent (this controller never answers, so the pass is cut once dialed).
        holdback.release();
        let sent = tokio::select! {
            () = imp.reconcile(&mut client, images, &settings, |_, _| None, &mut holdback) => false,
            a = l.accept() => a.is_ok(),
        };
        assert!(sent, "the report was not sent");
    }

    /// A control service that answers each `ReportImage` with the next status of its list, and
    /// counts them.
    #[derive(Clone)]
    struct Answers(Arc<std::sync::Mutex<std::collections::VecDeque<tonic::Status>>>);

    impl tonic::server::NamedService for Answers {
        const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
    }

    impl tower::Service<tonic::codegen::http::Request<tonic::body::Body>> for Answers {
        type Response = tonic::codegen::http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: tonic::codegen::http::Request<tonic::body::Body>) -> Self::Future {
            let next = self.0.lock().unwrap().pop_front();
            let s = next.unwrap_or_else(|| tonic::Status::internal("no answer left"));
            std::future::ready(Ok(s.into_http()))
        }
    }

    /// A result the controller will not take is followed by a failure report; held back for the
    /// write budget, that failure stays pending (sent once the wait is over), not dropped with
    /// the image left importing.
    #[tokio::test]
    async fn a_failure_report_held_back_stays_pending() {
        let mut refusal = tonic::Status::resource_exhausted("too many writes");
        refusal
            .metadata_mut()
            .insert(torngat_proto::leader::RETRY_AFTER, "60000".parse().unwrap());
        let answers = Answers(Arc::new(std::sync::Mutex::new(
            [tonic::Status::failed_precondition("not now"), refusal].into(),
        )));
        let mut client = served(answers.clone()).await;
        let uid = Uuid::from_u128(9);
        let image: Image = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "i1", "scope": Scope::Platform, "uid": uid, "generation": 1},
            "spec": {"source": {"url": "https://example.com/i.raw",
                                "checksum": {"sha256": "ab".repeat(32)}},
                     "volume_type": "t0"},
            "status": {"phase": "importing", "node": "n1"},
        }))
        .unwrap();
        let mut imp = Importer::new(FakeImageTool::default());
        let mut done = report_of(&image);
        done.download_bytes = 1024;
        imp.pending.insert(uid, (Step::Length, done));
        let mut holdback = HeldBack::default();
        let settings = ImageSettings::default();
        let images = std::slice::from_ref(&image);
        imp.reconcile(&mut client, images, &settings, |_, _| None, &mut holdback)
            .await;
        assert!(answers.0.lock().unwrap().is_empty(), "both reports sent");
        assert!(holdback.until().is_some(), "held back");
        let failure = imp.pending.get(&uid);
        assert!(failure.is_some(), "the failure is still to be sent");
        let (_, failure) = failure.unwrap();
        assert!(failure.failed);
        assert!(
            failure
                .message
                .starts_with("the result was refused: not now"),
            "{}",
            failure.message
        );
        assert!(!imp.importing(uid), "its step is not started again");
    }

    /// A control service that keeps each `ReadUpload` it was asked waiting, notes the messages of
    /// the images' reports and answers every call but `ReadUpload` at once.
    #[derive(Clone)]
    struct StalledUploads {
        /// A read is answered, then waits with nothing said; otherwise it waits for its answer.
        begins: bool,
        asked: Arc<std::sync::atomic::AtomicUsize>,
        /// A read waits for a permit of it, then ends as failed.
        go_on: Arc<Semaphore>,
        said: Said,
    }

    /// The name of each image reported, with the report's message.
    #[derive(Clone, Default)]
    struct Said(Arc<std::sync::Mutex<Vec<(String, String)>>>);

    impl tonic::server::UnaryService<ImageReport> for Said {
        type Response = torngat_proto::v1::ReportResponse;
        type Future = std::future::Ready<Result<tonic::Response<Self::Response>, tonic::Status>>;

        fn call(&mut self, r: tonic::Request<ImageReport>) -> Self::Future {
            let r = r.into_inner();
            self.0.lock().unwrap().push((r.name, r.message));
            std::future::ready(Ok(tonic::Response::new(Self::Response {})))
        }
    }

    impl tonic::server::NamedService for StalledUploads {
        const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
    }

    impl tower::Service<HttpRequest> for StalledUploads {
        type Response = tonic::codegen::http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = Answered;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, r: HttpRequest) -> Self::Future {
            let this = self.clone();
            Box::pin(async move {
                let path = r.uri().path();
                if path.ends_with("/ReportImage") {
                    let codec = torngat_proto::codec::BoundedCodec::default();
                    let mut grpc = tonic::server::Grpc::new(codec);
                    return Ok(grpc.unary(this.said, r).await);
                }
                if path.ends_with("/ReadUpload") {
                    this.asked.fetch_add(1, Ordering::SeqCst);
                    if this.begins {
                        let nothing = tokio_stream::pending::<Result<_, tonic::Status>>();
                        let nothing: http_body_util::StreamBody<_> =
                            http_body_util::StreamBody::new(tokio_stream::StreamExt::map(
                                nothing,
                                |b: Result<bytes::Bytes, _>| b.map(hyper::body::Frame::data),
                            ));
                        let mut answer =
                            tonic::codegen::http::Response::new(tonic::body::Body::new(nothing));
                        let grpc =
                            tonic::codegen::http::HeaderValue::from_static("application/grpc");
                        answer.headers_mut().insert("content-type", grpc);
                        return Ok(answer);
                    }
                    this.go_on.acquire().await.unwrap().forget();
                }
                Ok(tonic::Status::aborted("answered").into_http())
            })
        }
    }

    impl StalledUploads {
        fn new(begins: bool) -> Self {
            Self {
                begins,
                asked: Arc::default(),
                go_on: Arc::new(Semaphore::new(0)),
                said: Said::default(),
            }
        }

        /// Until `n` reads were asked in all.
        async fn reaches(&self, n: usize) {
            let asked = async {
                while self.asked.load(Ordering::SeqCst) < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let asked = tokio::time::timeout(Duration::from_secs(10), asked).await;
            assert!(
                asked.is_ok(),
                "{} of {n}",
                self.asked.load(Ordering::SeqCst)
            );
        }
    }

    /// `n` images of a project, each with an upload to be read, named `i0` and so on.
    fn uploaded(n: usize) -> Vec<Image> {
        let one = |i: usize| {
            serde_json::from_value(serde_json::json!({
                "metadata": {"name": format!("i{i}"), "uid": Uuid::from_u128(i as u128 + 1),
                             "scope": {"kind": "project", "org": "acme", "project": "web"},
                             "generation": 1},
                "spec": {"source": {"checksum": {"sha256": "ab".repeat(32)}},
                         "volume_type": "t0"},
                "status": {"phase": "importing", "node": "n1", "uploaded": true,
                           "download_bytes": 1024},
            }))
            .unwrap()
        };
        (0..n).map(one).collect()
    }

    /// A pass of `imp` over `images`, whose staging volumes are the file `staging`.
    async fn pass(
        imp: &mut Importer<FakeImageTool>,
        client: &mut ControlClient<Channel>,
        images: &[Image],
        staging: &Path,
    ) {
        let opened = |_: &Image, staged: bool| staged.then(|| (staging.to_owned(), 4096));
        let (settings, mut holdback) = (ImageSettings::default(), HeldBack::default());
        imp.reconcile(client, images, &settings, opened, &mut holdback)
            .await;
    }

    /// A node that imports more uploads at once than its connection has streams (32,
    /// `control_server` of the controller) still sends its heartbeats on it: one upload is
    /// asked for, and the others after it. A platform image does not wait for the projects'.
    #[tokio::test]
    async fn uploads_that_wait_leave_the_connection_to_the_heartbeats() {
        const IMAGES: usize = 33;
        let service = StalledUploads::new(false);
        let mut client = served(service.clone()).await;
        // The first, so that the client knows the connection's limit.
        assert!(crate::testing::beats(&client).await);

        let staging = tempfile::NamedTempFile::new().unwrap();
        let mut images = uploaded(IMAGES);
        images[0].metadata.scope = Scope::Platform;
        let mut imp = Importer::new(FakeImageTool::default());
        pass(&mut imp, &mut client, &images[1..], staging.path()).await;
        service.reaches(1).await;
        // Time for the others to be asked, if they do not wait.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let asked = service.asked.load(Ordering::SeqCst);
        assert!(
            crate::testing::beats(&client).await,
            "{asked} uploads asked"
        );
        assert_eq!(asked, 1);
        pass(&mut imp, &mut client, &images, staging.path()).await;
        service.reaches(2).await;

        // None is forgotten.
        service.go_on.add_permits(IMAGES);
        service.reaches(IMAGES).await;
    }

    /// A read that hangs, before its answer or after, is given up after [`UPLOAD_WAIT`] with a
    /// reason, and the next one gets its turn.
    #[tokio::test]
    async fn a_read_that_hangs_gives_its_turn_to_the_next() {
        for begins in [false, true] {
            let service = StalledUploads::new(begins);
            let mut client = served(service.clone()).await;
            let staging = tempfile::NamedTempFile::new().unwrap();
            let images = uploaded(2);
            let mut imp = Importer::new(FakeImageTool::default());
            pass(&mut imp, &mut client, &images, staging.path()).await;
            service.reaches(1).await;
            // Until its answer began to be waited past.
            tokio::time::sleep(Duration::from_millis(200)).await;
            tokio::time::pause();
            tokio::time::advance(UPLOAD_WAIT - Duration::from_secs(10)).await;
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            assert_eq!(service.asked.load(Ordering::SeqCst), 1, "given up early");
            let reads = &imp.tasks[&images[0].metadata.uid].handle;
            assert!(!reads.is_finished(), "given up early");
            tokio::time::advance(Duration::from_secs(20)).await;
            tokio::time::resume();
            service.reaches(2).await;
            pass(&mut imp, &mut client, &images, staging.path()).await;
            let said = service.said.0.lock().unwrap().clone();
            let why = "the upload could not be read: nothing came for 20 minutes";
            assert_eq!(said, [("i0".to_owned(), why.to_owned())], "{begins}");
        }
    }

    /// The turn of an image that is deleted while its upload is read goes to the next one.
    #[tokio::test]
    async fn a_deleted_image_gives_its_turn_to_the_next() {
        let service = StalledUploads::new(false);
        let mut client = served(service.clone()).await;
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = uploaded(2);
        let mut imp = Importer::new(FakeImageTool::default());
        pass(&mut imp, &mut client, &images, staging.path()).await;
        service.reaches(1).await;
        assert!(
            !imp.tasks[&images[0].metadata.uid]
                .waits
                .load(Ordering::Relaxed)
        );
        pass(&mut imp, &mut client, &images[1..], staging.path()).await;
        assert!(!imp.importing(images[0].metadata.uid));
        service.reaches(2).await;
    }

    /// An image that waits for its turn says so in its progress, not that it is downloading.
    #[tokio::test]
    async fn an_image_that_waits_for_its_turn_says_so() {
        let service = StalledUploads::new(false);
        let mut client = served(service.clone()).await;
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = uploaded(2);
        let mut imp = Importer::new(FakeImageTool::default());
        pass(&mut imp, &mut client, &images, staging.path()).await;
        service.reaches(1).await;
        for t in imp.tasks.values_mut() {
            t.reported = t.reported.checked_sub(PROGRESS_EVERY).unwrap();
        }
        pass(&mut imp, &mut client, &images, staging.path()).await;
        let said = service.said.0.lock().unwrap().clone();
        let waits = "waiting to read its upload: another one is read";
        let expected = [("i0", "downloading"), ("i1", waits)];
        assert_eq!(said, expected.map(|(i, m)| (i.to_owned(), m.to_owned())));
    }

    #[test]
    fn options() {
        let o = source_options(Path::new("/dev/dm-3"), 1000, ImageFormat::Qcow2);
        let v: serde_json::Value = serde_json::from_str(o.strip_prefix("json:").unwrap()).unwrap();
        assert_eq!(v["driver"], "qcow2");
        assert!(v["backing"].is_null() && v.get("backing").is_some());
        assert_eq!(v["file"]["driver"], "raw");
        assert_eq!(v["file"]["size"], 1000);
        assert_eq!(v["file"]["file"]["filename"], "/dev/dm-3");
        let o = source_options(Path::new("/dev/dm-3"), 7, ImageFormat::Raw);
        assert!(o.starts_with(r#"json:{"driver":"raw""#) || o.contains(r#""driver":"raw""#));
    }

    #[test]
    fn info() {
        let ok = br#"{"format":"qcow2","virtual-size":3221225472,"format-specific":{"type":"qcow2","data":{"compat":"1.1"}}}"#;
        assert_eq!(qcow2_info(ok), Ok(3221225472));
        for bad in [
            &br#"{"format":"qcow2","virtual-size":1,"backing-filename":"/etc/shadow"}"#[..],
            br#"{"format":"qcow2","virtual-size":1,"format-specific":{"data":{"data-file":"/dev/sda"}}}"#,
            br#"{"format":"raw","virtual-size":1}"#,
            br#"{"format":"qcow2"}"#,
            b"not json",
        ] {
            assert!(qcow2_info(bad).is_err());
        }
    }

    #[test]
    fn sandbox() {
        let p = QemuImg::default().properties(Path::new("/dev/dm-1"), Some(Path::new("/dev/dm-2")));
        for want in [
            "DynamicUser=yes",
            "PrivateDevices=yes",
            "DevicePolicy=closed",
            "PrivateNetwork=yes",
            "CapabilityBoundingSet=",
            "ProtectSystem=strict",
            "BindReadOnlyPaths=/dev/dm-1",
            "DeviceAllow=/dev/dm-1 r",
            "BindPaths=/dev/dm-2",
            "DeviceAllow=/dev/dm-2 rw",
        ] {
            assert!(p.iter().any(|x| x == want), "{want}");
        }
        let ro = QemuImg::default().properties(Path::new("/dev/dm-1"), None);
        assert!(
            !ro.iter()
                .any(|x| x.contains(" rw") || x.starts_with("BindPaths="))
        );
    }

    /// RR-5 (#240, round 1): the image tool (imports, volume fills) runs in a slice of its own
    /// under `torngat.slice`, not in the instances' slice that a forced removal of `compute`
    /// stops whole, nor below it; and its unit is not one of the `torngat-vm-*` units it stops.
    #[test]
    fn an_import_is_not_in_the_vm_slice() {
        let task = Uuid::now_v7();
        let a = QemuImg::default().run_args(task, Path::new("/dev/dm-1"), None);
        assert!(
            a.contains(&"--slice=torngat-images.slice".to_owned()),
            "{a:?}"
        );
        assert_eq!(a.iter().filter(|x| x.starts_with("--slice=")).count(), 1);
        assert_eq!(a.last().map(String::as_str), Some("--"));
        let (vms, images) = (
            crate::qemu::slice_cgroup(crate::qemu::SLICE),
            crate::qemu::slice_cgroup(SLICE),
        );
        assert_eq!(images, Path::new("torngat.slice/torngat-images.slice"));
        assert!(!images.starts_with(&vms) && !vms.starts_with(&images));
        assert!(!unit(task).starts_with(crate::qemu::UNIT_PREFIX));
    }

    #[tokio::test]
    async fn formats_by_content() {
        let dir = tempfile::TempDir::new().unwrap();
        let p = dir.path().join("f");
        let header = |version: u32, backing: u64, features: u64| {
            let mut q = QCOW2_MAGIC.to_vec();
            q.extend_from_slice(&version.to_be_bytes());
            q.extend_from_slice(&backing.to_be_bytes());
            q.resize(72, 0);
            q.extend_from_slice(&features.to_be_bytes());
            q.resize(512, 0);
            q
        };
        std::fs::write(&p, header(3, 0, 0)).unwrap();
        assert_eq!(detect(&p, 512).await, Ok(ImageFormat::Qcow2));
        std::fs::write(&p, header(2, 0, 4)).unwrap();
        assert_eq!(detect(&p, 512).await, Ok(ImageFormat::Qcow2));
        for bad in [
            header(3, 512, 0),
            header(3, 0, 4),
            header(1, 0, 0),
            header(2, 7, 0),
        ] {
            std::fs::write(&p, &bad).unwrap();
            assert!(detect(&p, 512).await.is_err());
        }
        // Too short for a header.
        std::fs::write(&p, &header(3, 0, 0)[..20]).unwrap();
        assert!(detect(&p, 20).await.is_err());
        std::fs::write(&p, b"QFI").unwrap();
        assert_eq!(detect(&p, 3).await, Ok(ImageFormat::Raw));
        std::fs::write(&p, [0u8; 512]).unwrap();
        assert_eq!(detect(&p, 512).await, Ok(ImageFormat::Raw));
    }
}
