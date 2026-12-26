//! Image imports on the node.
//!
//! Each image assigned here goes through steps, each in a task of its own (off the session loop),
//! whose result is reported to the controller:
//! 1. the length of the download;
//! 2. once the staging volume is open: the download into it, checked against the image's checksum,
//!    then its format (by its first bytes) and the size of its disk;
//! 3. once the image's volume is open: the copy of the disk into it.
//!
//! A step that was interrupted (the agent stopped, the session ended) starts over, the read
//! of an upload too: within one step it goes on where it was ([`Upload`]). qemu-img reads what
//! tenants sent: it runs in a sandbox (see [`QemuImg`]).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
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
/// How long a node tries to read an upload without a new byte of it, in one session, the waits
/// between two tries included and those for its turn not: then its import fails.
const UPLOAD_QUIET: Duration = Duration::from_secs(30 * 60);
/// How long a read of an upload may take in all, from its first turn on, in all sessions: as long as
/// the controller keeps an upload that is not finished.
const UPLOAD_WITHIN: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest wait before an upload is asked for again: after the first failure and, doubled at
/// each one, after many. At least half of it is waited.
const UPLOAD_AGAIN: (Duration, Duration) = (Duration::from_secs(10), Duration::from_secs(60));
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
    /// It waits to read its upload: for its turn, or to ask again.
    waits: Arc<AtomicBool>,
    /// What is seen of the read of its upload, if this step is one.
    read: Arc<Mutex<Read>>,
}

impl Task {
    fn doing(&self) -> String {
        if !self.waits.load(Ordering::Relaxed) {
            return self.step.doing().into();
        }
        match locked(&self.read).failed {
            Some(why) => format!("waiting to read its upload again: {why}"),
            None => "waiting to read its upload: another one is read".into(),
        }
    }
}

/// What a step that reads an upload shows of it.
#[derive(Debug, Default, Clone, Copy)]
struct Read {
    /// Its first turn, in this session or an earlier one.
    began: Option<tokio::time::Instant>,
    /// Why its last try failed.
    failed: Option<&'static str>,
}

fn locked(r: &Mutex<Read>) -> MutexGuard<'_, Read> {
    r.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How far a step's read of an upload is, kept from one try to the next. Not longer than the step,
/// nor than its one handle on the staging volume: the kernel tells a write that failed later to the
/// handles of that time, once. A step that went on from bytes of another handle could end well with
/// a hole in the image.
struct Upload {
    /// The bytes written, and their checksum so far.
    got: u64,
    hash: crate::fetch::Hasher,
    /// Its first turn, and whether that was in an earlier session.
    began: tokio::time::Instant,
    moved: bool,
    /// Began again from the start, as what was read in parts was not the upload.
    restarted: bool,
    /// How long it was tried since its last new byte ([`UPLOAD_QUIET`]), up to the last try.
    quiet: Duration,
    /// When the last try began, or got a new byte.
    since: tokio::time::Instant,
}

impl Upload {
    /// How long the next try may wait for a byte. Zero: it is over.
    fn left(&self) -> Duration {
        let within = UPLOAD_WITHIN.saturating_sub(self.began.elapsed());
        UPLOAD_QUIET.saturating_sub(self.quiet).min(within)
    }
}

/// How a try to read an upload failed.
enum Unread {
    /// Asked again later, from where it is: why, as its image says it.
    Again(&'static str),
    /// What was read is not the upload.
    Wrong(&'static str),
    /// Its import fails.
    Failed(String),
}

impl Unread {
    /// By the controller's answer `s`; `moved`: the read began in an earlier session. The upload is
    /// only on the controller that took it: another one says that it is not there, until the first
    /// leads again.
    fn of(s: &tonic::Status, moved: bool) -> Self {
        use tonic::Code;
        match s.code() {
            Code::ResourceExhausted => Self::Again("the controller has too many uploads to read"),
            Code::DeadlineExceeded => Self::Again("the controller did not answer in time"),
            Code::Internal => Self::Again("the controller could not read it"),
            Code::Unavailable => {
                Self::Again("the controller could not be reached or could not answer now")
            }
            // `Unknown` is a connection that was cut.
            Code::Aborted | Code::Cancelled | Code::Unknown => {
                Self::Again("the controller's answer was cut")
            }
            Code::FailedPrecondition if moved => {
                Self::Again("this controller does not have it: another one took it")
            }
            _ => Self::Failed("the upload could not be read".into()),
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
    /// When the reads of uploads that an earlier session did not end had their first turn, by image.
    began: HashMap<Uuid, tokio::time::Instant>,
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
            began: HashMap::new(),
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
    /// Results not yet delivered are kept for the next session, and since when uploads are read.
    pub async fn stop_all(&mut self) {
        self.reported.clear();
        for (uid, h) in self.fills.drain() {
            h.abort();
            self.tool.stop(uid).await;
        }
        for (uid, t) in self.tasks.drain() {
            t.handle.abort();
            // Copied out: what a step still does until it stops is not seen by the next session.
            if let Some(at) = locked(&t.read).began {
                self.began.insert(uid, at);
            }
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
        self.began.retain(|u, _| listed(u));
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
                    self.began.remove(&uid);
                    self.tool.stop(uid).await;
                } else if !t.handle.is_finished() {
                    if t.reported.elapsed() >= PROGRESS_EVERY {
                        t.reported = Instant::now();
                        let mut r = report_of(image);
                        r.message = t.doing();
                        if let Sent::Error(e) = send(client, r, holdback).await {
                            tracing::warn!(image = %uid, error = %e, "cannot report progress");
                        }
                    }
                    continue;
                } else if let Some(t) = self.tasks.remove(&uid) {
                    self.began.remove(&uid);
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
            let read = Arc::new(Mutex::new(Read {
                began: self.began.get(&uid).copied(),
                failed: None,
            }));
            let job = Job {
                tool: self.tool.clone(),
                client: client.clone(),
                upload_turn: self.upload_turns.of(&image.metadata.scope),
                waits: waits.clone(),
                read: read.clone(),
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
                    read,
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
    /// Shown by its [`Task`].
    read: Arc<Mutex<Read>>,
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
    /// Copies the image's upload from the controller into `out`, checking its length and checksum
    /// again. A read that failed for now is tried again, from where it is, once its turn comes
    /// again: other images read meanwhile.
    async fn read_upload(&self, out: &mut tokio::fs::File) -> Result<(), String> {
        let now = tokio::time::Instant::now;
        let before = locked(&self.read).began;
        let mut u = Upload {
            got: 0,
            hash: crate::fetch::Hasher::new(&self.checksum),
            began: before.unwrap_or_else(now),
            moved: before.is_some(),
            restarted: false,
            quiet: Duration::ZERO,
            since: now(),
        };
        let mut most = UPLOAD_AGAIN.0;
        loop {
            self.waits.store(true, Ordering::Relaxed);
            let turn = self.upload_turn.acquire().await;
            self.waits.store(false, Ordering::Relaxed);
            let turn = turn.map_err(|_| "the upload could not be read")?;
            u.began = *locked(&self.read).began.get_or_insert_with(now);
            let before = u.got;
            let tried = self.read_on(&mut u, out).await;
            drop(turn);
            let why = match tried {
                Ok(()) => return Ok(()),
                Err(Unread::Failed(why)) => return Err(why),
                Err(Unread::Wrong(why)) => {
                    // Read in parts, they may be of two uploads: once more, whole.
                    if u.restarted || before == 0 {
                        return Err(why.into());
                    }
                    u.restarted = true;
                    u.got = 0;
                    u.hash = crate::fetch::Hasher::new(&self.checksum);
                    why
                }
                Err(Unread::Again(why)) => why,
            };
            if u.got > before {
                most = UPLOAD_AGAIN.0;
            }
            let wait = most / 2 + crate::backoff::phase(most / 2, crate::backoff::spread_seed());
            u.quiet += u.since.elapsed() + wait;
            if u.left().is_zero() {
                let bound = if u.quiet >= UPLOAD_QUIET {
                    let minutes = UPLOAD_QUIET.as_secs() / 60;
                    format!("nothing new came for {minutes} minutes")
                } else {
                    format!("not whole after {} hours", UPLOAD_WITHIN.as_secs() / 3600)
                };
                return Err(format!(
                    "the upload could not be read: {bound}; at last: {why}"
                ));
            }
            most = (most * 2).min(UPLOAD_AGAIN.1);
            tracing::warn!(image = %self.uid, why, "an upload is not read whole: asked again");
            locked(&self.read).failed = Some(why);
            self.waits.store(true, Ordering::Relaxed);
            tokio::time::sleep(wait).await;
        }
    }

    /// One try to read the rest of the upload `u` into `out`. What is counted in `u` was written.
    async fn read_on(&self, u: &mut Upload, out: &mut tokio::fs::File) -> Result<(), Unread> {
        let now = tokio::time::Instant::now;
        let written =
            |e: std::io::Error| Unread::Failed(format!("cannot write the staging volume: {e}"));
        u.since = now();
        let (offset, moved) = (u.got, u.moved);
        let r = &self.report;
        let req = torngat_proto::v1::ReadUploadRequest {
            org: r.org.clone(),
            project: r.project.clone(),
            name: r.name.clone(),
            uid: r.uid.clone(),
            offset,
        };
        let lost = |e: tonic::Status| {
            tracing::warn!(error = %e, "cannot read an upload from the controller");
            Unread::of(&e, moved)
        };
        let stalled = |_| {
            tracing::warn!(image = %self.uid, "the controller says nothing of an upload: given up");
            Unread::Again("the controller said nothing")
        };
        out.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(written)?;
        // By when the next byte must be here.
        let until = |left: Duration| now() + left.min(UPLOAD_WAIT);
        let mut deadline = until(u.left());
        // None once all was read and only the end was cut.
        let mut stream = None;
        if offset < self.length || offset == 0 {
            let mut client = self.client.clone();
            let answer = tokio::time::timeout_at(deadline, client.read_upload(req)).await;
            let answer = answer.map_err(stalled)?;
            stream = Some(answer.map_err(lost)?.into_inner());
        }
        while let Some(stream) = &mut stream {
            if u.left().is_zero() {
                return Err(Unread::Again("it was still being read"));
            }
            let next = tokio::time::timeout_at(deadline, stream.message()).await;
            let Some(chunk) = next.map_err(stalled)?.map_err(lost)? else {
                break;
            };
            let data = chunk.data;
            if data.is_empty() {
                continue;
            }
            let got = u.got.saturating_add(data.len() as u64);
            if got > self.length {
                return Err(Unread::Wrong("the upload is longer than announced"));
            }
            out.write_all(&data).await.map_err(written)?;
            // Taken by the kernel before it is counted: the next try goes on after it.
            out.flush().await.map_err(written)?;
            u.got = got;
            u.hash.update(&data);
            u.quiet = Duration::ZERO;
            u.since = now();
            deadline = until(u.left());
        }
        if u.got < self.length {
            return Err(Unread::Again("the upload is shorter than announced"));
        }
        let hash = std::mem::replace(&mut u.hash, crate::fetch::Hasher::new(&self.checksum));
        if !hash.matches(&self.checksum) {
            return Err(Unread::Wrong("the checksum does not match"));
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
            // No socket of the host's, as for QEMU (see [`crate::qemu::confined`]).
            "TemporaryFileSystem=/run:ro".into(),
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
    use torngat_proto::v1::{ReadUploadRequest, UploadChunk};

    use crate::testing::{Answered, HttpRequest, near, served};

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

    /// A read that hangs, before its answer or after, is given up after [`UPLOAD_WAIT`], and the
    /// next one gets its turn. It is asked again after that one, and fails its image with a reason
    /// once nothing came for [`UPLOAD_QUIET`].
    #[tokio::test]
    async fn a_read_that_hangs_gives_its_turn_to_the_next() {
        for begins in [false, true] {
            let service = StalledUploads::new(begins);
            let mut client = served(service.clone()).await;
            let staging = tempfile::NamedTempFile::new().unwrap();
            let images = uploaded(2);
            let mut imp = Importer::new(FakeImageTool::default());
            // The first alone, until it has the turn: two begun together may take it in any order.
            pass(&mut imp, &mut client, &images[..1], staging.path()).await;
            service.reaches(1).await;
            pass(&mut imp, &mut client, &images, staging.path()).await;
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
            assert!(imp.importing(images[0].metadata.uid), "asked again");
            // The next one hangs too; then the first has 10 minutes less its wait left.
            tokio::time::sleep(Duration::from_millis(200)).await;
            for (n, wait) in [(3, UPLOAD_WAIT), (4, UPLOAD_QUIET - UPLOAD_WAIT)] {
                tokio::time::pause();
                tokio::time::advance(wait + Duration::from_secs(10)).await;
                tokio::time::resume();
                service.reaches(n).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            pass(&mut imp, &mut client, &images, staging.path()).await;
            let said = service.said.0.lock().unwrap().clone();
            let why = "the upload could not be read: nothing new came for 30 minutes; at last: \
                       the controller said nothing";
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
        // The first alone, until it has the turn: two begun together may take it in any order.
        pass(&mut imp, &mut client, &images[..1], staging.path()).await;
        service.reaches(1).await;
        pass(&mut imp, &mut client, &images, staging.path()).await;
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
        // The first alone, until it has the turn: two begun together may take it in any order.
        pass(&mut imp, &mut client, &images[..1], staging.path()).await;
        service.reaches(1).await;
        pass(&mut imp, &mut client, &images, staging.path()).await;
        let waits = imp.tasks[&images[1].metadata.uid].waits.clone();
        let waiting = async {
            while !waits.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let waiting = tokio::time::timeout(Duration::from_secs(10), waiting).await;
        assert!(waiting.is_ok(), "the second does not wait");
        for t in imp.tasks.values_mut() {
            t.reported = t.reported.checked_sub(PROGRESS_EVERY).unwrap();
        }
        pass(&mut imp, &mut client, &images, staging.path()).await;
        let said = service.said.0.lock().unwrap().clone();
        let waits = "waiting to read its upload: another one is read";
        let expected = [("i0", "downloading"), ("i1", waits)];
        assert_eq!(said, expected.map(|(i, m)| (i.to_owned(), m.to_owned())));
    }

    /// What a [`Keeper`] does with one read.
    #[derive(Clone, Copy)]
    enum Play {
        /// The rest of the upload, whole.
        Rest,
        /// Its answer, cut after this many bytes on the wire, headers of its messages included.
        Cut(usize),
        /// This many messages, then an end as of a whole one.
        Short(usize),
        /// The rest of another upload of the same length.
        Other,
        /// A byte a minute.
        Slow,
        /// No answer.
        Hangs,
        Refused(tonic::Code),
    }

    /// A controller that has the upload [`content`], in messages of 1000 bytes. It does `plays` in
    /// turn, then `then` each time.
    #[derive(Clone)]
    struct Keeper {
        plays: Arc<Mutex<std::collections::VecDeque<Play>>>,
        then: Play,
        /// The image's name and the offset of each read.
        asked: Arc<Mutex<Vec<(String, u64)>>>,
        said: Said,
    }

    fn content() -> Vec<u8> {
        (0..3500u32).map(|i| (i * 7 % 251) as u8).collect()
    }

    type Chunks = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = Result<UploadChunk, tonic::Status>> + Send>,
    >;

    /// One read's answer, and where its body is cut.
    struct Reads(Keeper, Arc<Mutex<Option<usize>>>);

    impl tonic::server::ServerStreamingService<ReadUploadRequest> for Reads {
        type Response = UploadChunk;
        type ResponseStream = Chunks;
        type Future = std::pin::Pin<
            Box<dyn Future<Output = Result<tonic::Response<Chunks>, tonic::Status>> + Send>,
        >;

        fn call(&mut self, r: tonic::Request<ReadUploadRequest>) -> Self::Future {
            use tokio_stream::StreamExt;
            let r = r.into_inner();
            self.0.asked.lock().unwrap().push((r.name, r.offset));
            let play = self.0.plays.lock().unwrap().pop_front();
            let play = play.unwrap_or(self.0.then);
            let at = usize::try_from(r.offset).unwrap();
            let mut data = content().split_off(at);
            let mut size = 1000;
            match play {
                Play::Cut(n) => *self.1.lock().unwrap() = Some(n),
                Play::Short(n) => data.truncate(n * size),
                Play::Other => data.reverse(),
                Play::Slow => size = 1,
                Play::Rest | Play::Hangs | Play::Refused(_) => {}
            }
            Box::pin(async move {
                match play {
                    Play::Hangs => std::future::pending().await,
                    Play::Refused(c) => return Err(tonic::Status::new(c, "a reason of its own")),
                    _ => {}
                }
                let parts: Vec<_> = data.chunks(size).map(<[u8]>::to_vec).collect();
                let chunks = tokio_stream::iter(parts).then(move |data| async move {
                    if size == 1 {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    Ok(UploadChunk { data })
                });
                Ok(tonic::Response::new(Box::pin(chunks) as Chunks))
            })
        }
    }

    impl tonic::server::NamedService for Keeper {
        const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
    }

    impl tower::Service<HttpRequest> for Keeper {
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
            use http_body_util::BodyExt;
            use tokio_stream::StreamExt;
            let this = self.clone();
            Box::pin(async move {
                if r.uri().path().ends_with("/ReportImage") {
                    let codec = torngat_proto::codec::BoundedCodec::default();
                    let mut grpc = tonic::server::Grpc::new(codec);
                    return Ok(grpc.unary(this.said, r).await);
                }
                let codec = torngat_proto::codec::BoundedCodec::default();
                let mut grpc = tonic::server::Grpc::new(codec);
                let cut = Arc::new(Mutex::new(None));
                let answer = grpc.server_streaming(Reads(this, cut.clone()), r).await;
                let cut = cut.lock().unwrap().take();
                let Some(cut) = cut else {
                    return Ok(answer);
                };
                let (head, body) = answer.into_parts();
                let whole = body.collect().await.unwrap().to_bytes();
                let frames = [
                    Ok(hyper::body::Frame::data(whole.slice(..cut))),
                    Err(tonic::Status::aborted("cut")),
                ];
                // Each a moment after the one before, so that the bytes are sent before the cut.
                let frames = tokio_stream::iter(frames).then(|f| async move {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    f
                });
                let body = tonic::body::Body::new(http_body_util::StreamBody::new(frames));
                Ok(tonic::codegen::http::Response::from_parts(head, body))
            })
        }
    }

    impl Keeper {
        fn new(plays: &[Play], then: Play) -> Self {
            Self {
                plays: Arc::new(Mutex::new(plays.iter().copied().collect())),
                then,
                asked: Arc::default(),
                said: Said::default(),
            }
        }

        fn offsets(&self) -> Vec<u64> {
            self.asked.lock().unwrap().iter().map(|a| a.1).collect()
        }

        /// Until `n` reads were asked, on a clock that is moved on.
        async fn reaches(&self, n: usize) {
            let asked = async {
                while self.offsets().len() < n {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let asked = tokio::time::timeout(UPLOAD_AGAIN.1, asked).await;
            assert!(asked.is_ok(), "{:?} of {n}", self.offsets());
        }

        fn last_said(&self) -> Option<String> {
            self.said.0.lock().unwrap().last().map(|s| s.1.clone())
        }
    }

    /// `n` images whose upload is [`content`].
    fn kept(n: usize) -> Vec<Image> {
        let mut images = uploaded(n);
        for i in &mut images {
            i.spec.source.checksum = Checksum::Sha256(torngat_pki::hex_sha256(&content()));
            i.status.download_bytes = Some(content().len() as u64);
        }
        images
    }

    /// Imports the first image of a node from `keeper`, on a clock that is moved on: what it then
    /// said, how long it took, and what is in its staging volume.
    async fn imported(keeper: &Keeper) -> (String, Duration, Vec<u8>) {
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = kept(1);
        let mut client = near(keeper.clone());
        let mut imp = Importer::new(FakeImageTool::default());
        let from = tokio::time::Instant::now();
        pass(&mut imp, &mut client, &images, staging.path()).await;
        ends(&imp, &images[0]).await;
        let took = from.elapsed();
        pass(&mut imp, &mut client, &images, staging.path()).await;
        let mut there = std::fs::read(staging.path()).unwrap();
        there.truncate(content().len());
        (keeper.last_said().unwrap(), took, there)
    }

    /// Until the step of `image` ended.
    async fn ends(imp: &Importer<FakeImageTool>, image: &Image) {
        while !imp.tasks[&image.metadata.uid].handle.is_finished() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    const READ: &str = "waiting for its volume";

    /// A read that is refused for now, cut in the middle of a message, ended too soon or hangs is
    /// asked again from the last whole message on, and the upload is what it should be: the
    /// checksum over all its parts matches.
    #[tokio::test(start_paused = true)]
    async fn an_upload_read_in_parts_is_whole() {
        // A message of 1000 bytes takes 1008 on the wire.
        let plays = [
            Play::Refused(tonic::Code::ResourceExhausted),
            Play::Cut(1508),
            Play::Hangs,
            Play::Short(1),
            Play::Cut(3),
            Play::Cut(1008),
            Play::Refused(tonic::Code::Internal),
        ];
        let keeper = Keeper::new(&plays, Play::Rest);
        let (said, took, there) = imported(&keeper).await;
        assert_eq!(said, READ);
        assert_eq!(keeper.offsets(), [0, 0, 1000, 1000, 2000, 2000, 3000, 3000]);
        assert!(there == content());
        assert!(took > UPLOAD_WAIT, "{took:?}");
    }

    /// All its bytes came and only the end was cut: nothing is asked again.
    #[tokio::test(start_paused = true)]
    async fn an_upload_cut_at_its_end_is_whole() {
        // Three messages of 1008 bytes and one of 508 on the wire.
        let keeper = Keeper::new(&[Play::Cut(3 * 1008 + 508)], Play::Hangs);
        let (said, _, there) = imported(&keeper).await;
        assert_eq!((said.as_str(), keeper.offsets()), (READ, vec![0]));
        assert!(there == content());
    }

    /// Parts of two uploads: read again from the start, once.
    #[tokio::test(start_paused = true)]
    async fn an_upload_that_is_another_one_is_read_whole_once() {
        let two = [Play::Cut(1508), Play::Other];
        let keeper = Keeper::new(&two, Play::Rest);
        let (said, _, there) = imported(&keeper).await;
        assert_eq!((said.as_str(), keeper.offsets()), (READ, vec![0, 1000, 0]));
        assert!(there == content());

        let wrong = "the checksum does not match";
        let keeper = Keeper::new(&two, Play::Other);
        let (said, _, _) = imported(&keeper).await;
        assert_eq!((said.as_str(), keeper.offsets()), (wrong, vec![0, 1000, 0]));
        // Whole at first and wrong: as before.
        let keeper = Keeper::new(&[], Play::Other);
        let (said, _, _) = imported(&keeper).await;
        assert_eq!((said.as_str(), keeper.offsets()), (wrong, vec![0]));
    }

    /// A new session reads the upload from the start, from its own controller. That one may not have
    /// it yet: only in the session a read began in is that the end.
    #[tokio::test(start_paused = true)]
    async fn a_read_begins_again_in_the_next_session() {
        let absent = Play::Refused(tonic::Code::FailedPrecondition);
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = kept(1);
        let mut imp = Importer::new(FakeImageTool::default());
        let first = Keeper::new(&[Play::Cut(1508)], Play::Hangs);
        pass(&mut imp, &mut near(first.clone()), &images, staging.path()).await;
        first.reaches(2).await;
        imp.stop_all().await;

        let second = Keeper::new(&[absent, Play::Cut(1008), absent], Play::Rest);
        let mut client = near(second.clone());
        pass(&mut imp, &mut client, &images, staging.path()).await;
        ends(&imp, &images[0]).await;
        pass(&mut imp, &mut client, &images, staging.path()).await;
        assert_eq!(second.last_said().unwrap(), READ);
        assert_eq!(first.offsets(), [0, 1000]);
        assert_eq!(second.offsets(), [0, 0, 1000, 1000]);
        assert!(std::fs::read(staging.path()).unwrap()[..content().len()] == content());

        let keeper = Keeper::new(&[], absent);
        let (said, _, _) = imported(&keeper).await;
        let failed = "the upload could not be read";
        assert_eq!((said.as_str(), keeper.offsets()), (failed, vec![0]));
    }

    /// A session that ends once all bytes came, before the step's result is taken: the next one
    /// reads and writes them all again. What the first wrote may have failed on its way to the disk,
    /// which only the first's handle was told: here it is lost, and the image is whole all the same.
    #[tokio::test(start_paused = true)]
    async fn bytes_of_an_ended_session_are_never_taken_as_written() {
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = kept(1);
        let mut imp = Importer::new(FakeImageTool::default());
        let first = Keeper::new(&[], Play::Rest);
        pass(&mut imp, &mut near(first.clone()), &images, staging.path()).await;
        ends(&imp, &images[0]).await;
        imp.stop_all().await;
        std::fs::write(staging.path(), [0; 4096]).unwrap();

        let second = Keeper::new(&[], Play::Rest);
        let mut client = near(second.clone());
        pass(&mut imp, &mut client, &images, staging.path()).await;
        ends(&imp, &images[0]).await;
        pass(&mut imp, &mut client, &images, staging.path()).await;
        assert_eq!((first.offsets(), second.offsets()), (vec![0], vec![0]));
        assert_eq!(second.last_said().unwrap(), READ);
        assert!(std::fs::read(staging.path()).unwrap()[..content().len()] == content());
    }

    /// All tries of a session write through the one handle the step opened, so that its last
    /// `sync_all` is told of a write of any of them that failed: another file put in the volume's
    /// place between two tries gets nothing.
    #[tokio::test(start_paused = true)]
    async fn the_tries_of_a_session_write_through_one_handle() {
        let dir = tempfile::tempdir().unwrap();
        let (volume, kept_aside) = (dir.path().join("volume"), dir.path().join("aside"));
        std::fs::write(&volume, []).unwrap();
        let images = kept(1);
        let mut imp = Importer::new(FakeImageTool::default());
        let keeper = Keeper::new(&[Play::Cut(1508), Play::Hangs], Play::Rest);
        let mut client = near(keeper.clone());
        pass(&mut imp, &mut client, &images, &volume).await;
        keeper.reaches(2).await;
        std::fs::rename(&volume, &kept_aside).unwrap();
        std::fs::write(&volume, []).unwrap();
        ends(&imp, &images[0]).await;
        assert_eq!(keeper.offsets(), [0, 1000, 1000]);
        assert!(std::fs::read(&kept_aside).unwrap()[..content().len()] == content());
        assert_eq!(std::fs::read(&volume).unwrap(), Vec::<u8>::new());
    }

    /// The 24 hours are of all sessions, the 30 minutes of one.
    #[tokio::test(start_paused = true)]
    async fn sessions_that_end_do_not_make_a_read_last_for_ever() {
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = kept(1);
        let mut imp = Importer::new(FakeImageTool::default());
        let keeper = Keeper::new(&[], Play::Hangs);
        let mut client = near(keeper.clone());
        let from = tokio::time::Instant::now();
        // Sessions of 21 minutes, each ended before the read's 30, until the read ends by itself.
        let session = UPLOAD_WAIT + UPLOAD_AGAIN.1;
        loop {
            pass(&mut imp, &mut client, &images, staging.path()).await;
            tokio::time::sleep(session).await;
            if imp.tasks[&images[0].metadata.uid].handle.is_finished() {
                break;
            }
            assert!(from.elapsed() < UPLOAD_WITHIN + session, "it goes on");
            imp.stop_all().await;
        }
        assert!(from.elapsed() >= UPLOAD_WITHIN, "{:?}", from.elapsed());
        pass(&mut imp, &mut client, &images, staging.path()).await;
        let said = keeper.last_said().unwrap();
        let bound = "the upload could not be read: not whole after 24 hours; at last: ";
        assert!(said.starts_with(bound), "{said}");
    }

    /// What will not be otherwise later ends the import at once.
    #[tokio::test(start_paused = true)]
    async fn a_read_refused_for_good_is_not_asked_again() {
        use tonic::Code;
        for code in [
            Code::PermissionDenied,
            Code::InvalidArgument,
            Code::NotFound,
            Code::Unauthenticated,
            Code::Unimplemented,
        ] {
            let keeper = Keeper::new(&[Play::Cut(1508)], Play::Refused(code));
            let (said, _, _) = imported(&keeper).await;
            assert_eq!(said, "the upload could not be read", "{code:?}");
            assert_eq!(keeper.offsets(), [0, 1000], "{code:?}");
        }
    }

    /// A controller that fails for ever ends the import after [`UPLOAD_QUIET`] without a new byte,
    /// with the last cause in words of the agent's own; a read that never ends, after
    /// [`UPLOAD_WITHIN`].
    #[tokio::test(start_paused = true)]
    async fn a_read_that_never_succeeds_ends() {
        use tonic::Code;
        for (code, why) in [
            (Code::Internal, "the controller could not read it"),
            (
                Code::DeadlineExceeded,
                "the controller did not answer in time",
            ),
            (
                Code::ResourceExhausted,
                "the controller has too many uploads to read",
            ),
            (
                Code::Unavailable,
                "the controller could not be reached or could not answer now",
            ),
            (Code::Aborted, "the controller's answer was cut"),
        ] {
            let keeper = Keeper::new(&[Play::Cut(1508)], Play::Refused(code));
            let (said, took, _) = imported(&keeper).await;
            let bound = "the upload could not be read: nothing new came for 30 minutes; at last: ";
            assert_eq!(said, format!("{bound}{why}"));
            let early = UPLOAD_QUIET - 2 * UPLOAD_AGAIN.1;
            assert!(
                took > early && took < UPLOAD_QUIET + UPLOAD_AGAIN.1,
                "{took:?}"
            );
            // Not in step, and not all the time.
            let tries = keeper.offsets().len();
            assert!((30..=65).contains(&tries), "{tries}");
        }
        let keeper = Keeper::new(&[], Play::Slow);
        let (said, took, _) = imported(&keeper).await;
        assert!(
            said.starts_with("the upload could not be read: not whole after 24 hours; at last: "),
            "{said}"
        );
        let late = UPLOAD_WITHIN + UPLOAD_AGAIN.1;
        assert!(took >= UPLOAD_WITHIN && took < late, "{took:?}");
    }

    /// While a read waits to be asked again, another image has its turn, and its own progress says
    /// why it waits.
    #[tokio::test(start_paused = true)]
    async fn a_read_that_waits_to_ask_again_gives_its_turn_on() {
        let keeper = Keeper::new(&[Play::Refused(tonic::Code::ResourceExhausted)], Play::Rest);
        let staging = tempfile::NamedTempFile::new().unwrap();
        let images = kept(2);
        let mut client = near(keeper.clone());
        let mut imp = Importer::new(FakeImageTool::default());
        // The first alone, as two begun together may take the turn in any order.
        pass(&mut imp, &mut client, &images[..1], staging.path()).await;
        keeper.reaches(1).await;
        pass(&mut imp, &mut client, &images, staging.path()).await;
        keeper.reaches(2).await;
        let first = imp.tasks.get_mut(&images[0].metadata.uid).unwrap();
        first.reported = first.reported.checked_sub(PROGRESS_EVERY).unwrap();
        pass(&mut imp, &mut client, &images[..1], staging.path()).await;
        let why = "waiting to read its upload again: the controller has too many uploads to read";
        assert_eq!(keeper.last_said().unwrap(), why);
        ends(&imp, &images[0]).await;
        let asked: Vec<_> = keeper.asked.lock().unwrap().clone();
        let names: Vec<_> = asked.iter().map(|a| a.0.as_str()).collect();
        assert_eq!(names, ["i0", "i1", "i0"]);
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
        // No network does not close a socket at a path, and those of the host are in /run (the
        // name resolver's): it has an empty one. Nothing else is said of /run but what is hidden:
        // systemd drops the empty one beside a `ReadOnlyPaths=/run`.
        let run: Vec<&String> = p
            .iter()
            .filter(|x| x.contains("/run") && !x.starts_with("InaccessiblePaths="))
            .collect();
        assert_eq!(run, ["TemporaryFileSystem=/run:ro"]);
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
