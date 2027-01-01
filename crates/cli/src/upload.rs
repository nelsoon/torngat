//! `torngat image upload`: an image made from a local file. The file's checksums are taken before
//! anything is sent, the image is created with one, the file is sent in parts through the API's upload
//! routes, and the API checks the whole against it. The file is read one part at a time.
//!
//! A run that ended early is taken up by the same command: parts that the API already holds, of the
//! size that this command sends, are not sent again. Nothing here deletes an image. Every request goes
//! by the image's name, so what is said of it is said only once its uid was seen to be the one begun
//! with.

use std::collections::HashMap;
use std::fs::File;
use std::io::{IsTerminal as _, Read as _, Seek as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use hyper::body::Bytes;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha512};
use tokio::time::Instant;
use torngat_api::Name;
use torngat_api::image::{Checksum, ImageSource, ImageSpec};

use crate::Cli;
use crate::common::{Kind, answer, parse, parse_name, print_json};
use crate::compute::checksum;
use crate::http::{ApiError, Client, local, settled};
use crate::input::path_arg;
use crate::operation::{WaitArgs, follow};
use crate::output::{self, FileArg};

/// The API's bounds of an upload: `torngat_uploads::MAX_PART_BYTES` and `MAX_PARTS`.
const MAX_PART: u64 = 64 << 20;
const MAX_PARTS: u64 = 10_000;
/// The part sent, unless the file needs larger ones to fit in [`MAX_PARTS`].
const PART: u64 = 16 << 20;
/// How long the API has to answer a part: enough for a slow line.
const PART_WITHIN: Duration = Duration::from_secs(15 * 60);
/// The API reads the whole image before it answers a finish.
const FINISH_WITHIN: Duration = Duration::from_secs(60 * 60);
/// How long a request that failed, or did not reach the API, is sent again ([`again`]).
const FAILING: Duration = Duration::from_secs(2 * 60);
/// The same of a part while the API says that it is busy.
const PART_BUSY: Duration = Duration::from_secs(5 * 60);
/// The same of a finish, which can wait until other images were read whole.
const FINISH_BUSY: Duration = Duration::from_secs(60 * 60);
/// The longest wait between two tries, unless the API says a longer one.
const MAX_PAUSE: Duration = Duration::from_secs(30);
/// How often the parts are sent at most, when the API no longer holds some at the finish.
const ROUNDS: usize = 3;

#[derive(Args, Debug)]
pub(crate) struct ImageUpload {
    #[arg(value_parser = parse_name)]
    name: Name,
    /// The image file (qcow2 or raw)
    #[arg(value_parser = path_arg())]
    file: PathBuf,
    /// The publisher's SHA-256 of the file, lowercase hex: compared before anything is sent
    #[arg(long, conflicts_with = "sha512")]
    sha256: Option<String>,
    /// The publisher's SHA-512 of the file, lowercase hex: compared before anything is sent
    #[arg(long)]
    sha512: Option<String>,
    /// Volume type that keeps the image
    #[arg(long = "type", value_parser = parse_name)]
    volume_type: Name,
    #[arg(long)]
    description: Option<String>,
    #[command(flatten)]
    wait: WaitArgs,
}

/// Both checksums of bytes as they pass: an earlier run may have created the image with either.
#[derive(Default)]
struct Hashes(Sha256, Sha512);

impl Hashes {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
        self.1.update(data);
    }

    fn sums(self) -> [Checksum; 2] {
        [
            Checksum::Sha256(torngat_pki::hex(&self.0.finalize())),
            Checksum::Sha512(torngat_pki::hex(&self.1.finalize())),
        ]
    }
}

fn shown(sum: &Checksum) -> String {
    match sum {
        Checksum::Sha256(hex) => format!("SHA-256 {hex}"),
        Checksum::Sha512(hex) => format!("SHA-512 {hex}"),
    }
}

/// A file that can be uploaded.
struct Source {
    file: File,
    len: u64,
    shown: FileArg,
}

/// The size of the parts of a file of `len` bytes: the same at every run, so that a run can be taken
/// up.
fn part_bytes(len: u64) -> u64 {
    len.div_ceil(MAX_PARTS).max(PART)
}

impl Source {
    /// Refuses what is not a file, an empty one, and one that is larger than `most`.
    fn open(path: &std::path::Path, most: u64) -> Result<Self, String> {
        let shown = FileArg::given(path.to_owned(), "FILE");
        let cannot = |e| format!("cannot read {shown}: {e}");
        // Looked at before it is opened: a pipe would not open.
        if !std::fs::metadata(path).map_err(cannot)?.is_file() {
            return Err(format!(
                "{shown} is not a regular file (a folder, a device or a pipe cannot be uploaded)"
            ));
        }
        let file = File::open(path).map_err(cannot)?;
        let len = file.metadata().map_err(cannot)?.len();
        if len == 0 {
            return Err(format!("{shown} is empty"));
        }
        if len > most {
            return Err(format!(
                "{shown} is {len} bytes; an image that is uploaded is at most {most}"
            ));
        }
        Ok(Self { file, len, shown })
    }

    fn cannot_read(&self, e: &std::io::Error) -> String {
        format!("cannot read {}: {e}", self.shown)
    }

    /// The parts it is sent in: their numbers and sizes.
    fn parts(&self) -> impl Iterator<Item = (u64, u64)> + use<> {
        let (len, size) = (self.len, part_bytes(self.len));
        (1..=len.div_ceil(size)).map(move |n| (n, size.min(len - (n - 1) * size)))
    }

    /// The file's checksums, from its beginning, reading `len` bytes of it.
    fn sums(&mut self, progress: &mut Progress) -> std::io::Result<[Checksum; 2]> {
        let mut hashes = Hashes::default();
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0;
        self.file.rewind()?;
        while done < self.len {
            let want = usize::try_from(self.len - done).map_or(buf.len(), |n| n.min(buf.len()));
            self.file.read_exact(&mut buf[..want])?;
            hashes.update(&buf[..want]);
            done += want as u64;
            progress.show("checking", done, self.len);
        }
        progress.end();
        Ok(hashes.sums())
    }
}

/// A line on standard error that is written over, only when that is a terminal.
struct Progress {
    on: bool,
    open: bool,
    percent: u64,
}

impl Progress {
    fn new() -> Self {
        Self {
            on: std::io::stderr().is_terminal(),
            open: false,
            percent: u64::MAX,
        }
    }

    fn show(&mut self, what: &str, done: u64, of: u64) {
        let percent = done.saturating_mul(100) / of.max(1);
        if !self.on || (self.open && percent == self.percent) {
            return;
        }
        (self.open, self.percent) = (true, percent);
        let _ = write!(
            std::io::stderr(),
            "\r{what}: {percent}% ({} of {} MiB)",
            done >> 20,
            of >> 20
        );
    }

    /// Ends the line, before anything else is said.
    fn end(&mut self) {
        if std::mem::take(&mut self.open) {
            eprintln!();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.end();
    }
}

fn spec(a: &ImageUpload, checksum: Checksum) -> Result<ImageSpec, String> {
    let spec = ImageSpec {
        source: ImageSource {
            url: None,
            checksum,
        },
        volume_type: a.volume_type.clone(),
        description: a.description.clone().unwrap_or_default(),
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

/// `send`, again while the API may answer otherwise a little later: for [`FAILING`] when it fails or
/// was not reached, for `busy` when it has no room now or still works on what it got. Each counts from
/// the first failure on, and no try begins after it. Between two of these tries it waits as long as the
/// API said (`Retry-After`); within one, the client may ask its addresses twice.
async fn again<T>(
    progress: &mut Progress,
    busy: Duration,
    send: impl AsyncFn() -> Result<T, ApiError>,
) -> Result<T, ApiError> {
    let (mut spent_busy, mut spent_failing) = (Duration::ZERO, Duration::ZERO);
    let mut last: Option<Instant> = None;
    let mut pause = Duration::from_secs(1);
    let mut told = String::new();
    loop {
        let e = match send().await {
            // `408`: the part did not arrive in time, and nothing was done.
            Err(e) if e.may_pass() || matches!(e.status, 408 | 409) => e,
            answer => return answer,
        };
        let (spent, most) = match e.status {
            409 | 429 => (&mut spent_busy, busy),
            _ => (&mut spent_failing, FAILING),
        };
        *spent += last.map_or(Duration::ZERO, |last| last.elapsed());
        last = Some(Instant::now());
        let wait = pause.max(e.retry_after.unwrap_or_default());
        if spent.saturating_add(wait) > most {
            return Err(e);
        }
        if told != e.text {
            progress.end();
            eprintln!("note: sending again: {}", output::one_line(&e.text));
            told = e.text;
        }
        tokio::time::sleep(wait).await;
        pause = (pause * 2).min(MAX_PAUSE);
    }
}

/// The image at `path` as it is, if there is one.
async fn read(c: &Client, path: &str) -> Result<Option<Value>, ApiError> {
    match c.request("GET", path, None).await {
        Ok(image) => parse(&image).map(Some).map_err(local),
        Err(e) if e.status == 404 => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether `--description` is given and is not the image's.
fn describes_otherwise(a: &ImageUpload, image: &Value) -> bool {
    let given = a.description.as_ref();
    given.is_some_and(|d| image["spec"]["description"] != **d)
}

/// Refuses an image that is there already and is no upload of this file, or one that came to nothing.
fn check_earlier(
    a: &ImageUpload,
    image: &Value,
    sums: &[Checksum; 2],
    delete: &str,
) -> Result<(), String> {
    let (name, spec, status) = (&a.name, &image["spec"], &image["status"]);
    if !image["metadata"]["delete_time"].is_null() {
        return Err(format!(
            "image {name} is being deleted: run the command again once it is gone"
        ));
    }
    let checksum = serde_json::from_value(spec["source"]["checksum"].clone());
    let by_upload = spec["source"]["url"].is_null();
    let uploaded = status["uploaded"] == true;
    let same = by_upload
        && checksum.is_ok_and(|of| sums.contains(&of))
        && spec["volume_type"] == *a.volume_type.as_str()
        && (uploaded || !describes_otherwise(a, image));
    if !same {
        // Not of one that somebody may use.
        let or = if by_upload && !uploaded {
            format!(", or delete it with: {delete}")
        } else {
            String::new()
        };
        return Err(format!(
            "image {name} exists already, and it is not an upload of this file with this --type and \
             --description: give another name{or}"
        ));
    }
    if status["phase"] == "failed" {
        let why = output::one_line(&output::field(status, "/message"));
        return Err(format!(
            "image {name} was made from this file and failed: {why}. To upload the file again, \
             delete the image first: {delete}"
        ));
    }
    Ok(())
}

/// Why an upload ended before its end.
struct Stop {
    why: String,
    /// Whether the same command can go on with it.
    goes_on: bool,
}

impl From<String> for Stop {
    fn from(why: String) -> Self {
        Self { why, goes_on: true }
    }
}

impl From<ApiError> for Stop {
    fn from(e: ApiError) -> Self {
        e.text.into()
    }
}

/// An upload under way.
struct Upload<'a> {
    c: &'a Client,
    /// The image's path.
    image: &'a str,
    uid: &'a str,
    /// The one of `sums` that the API compares with.
    checksum: &'a Checksum,
    sums: &'a [Checksum; 2],
    /// The command that deletes the image.
    delete: &'a str,
}

impl Upload<'_> {
    /// Whether `image` is the one begun with: its name may have passed to another.
    fn is_ours(&self, image: &Value) -> bool {
        image["metadata"]["uid"] == *self.uid
    }

    fn is_done(&self, image: &Value) -> bool {
        self.is_ours(image) && image["status"]["uploaded"] == true
    }

    /// The parts that the API holds, by number, with their sizes.
    async fn held(&self, from: &Source) -> Result<HashMap<u64, u64>, Stop> {
        let image = read(self.c, self.image).await?;
        if !image.is_some_and(|i| self.is_ours(&i)) {
            return Err("the upload cannot go on".to_owned().into());
        }
        let path = format!("{}/upload", self.image);
        let upload = parse(&self.c.request("GET", &path, None).await?)?;
        let parts = upload["parts"].as_array().into_iter().flatten();
        let parts: HashMap<u64, u64> = parts
            .filter_map(|p| Some((p["part"].as_u64()?, p["bytes"].as_u64()?)))
            .collect();
        let count = from.parts().count() as u64;
        if parts.keys().any(|n| *n > count) {
            return Err(Stop {
                why: "the image exists already with parts past the end of this file, and a part \
                      cannot be taken out"
                    .into(),
                goes_on: false,
            });
        }
        Ok(parts)
    }

    /// Sends the parts that are not `held`, and hashes all of the file on the way: refused if it is
    /// not what was hashed before.
    async fn send(
        &self,
        from: &mut Source,
        held: &HashMap<u64, u64>,
        progress: &mut Progress,
    ) -> Result<(), Stop> {
        let changed = Stop {
            why: format!(
                "{} changed while it was being sent, so no image comes of it (once the file is \
                 complete and the image is deleted, run the command again)",
                from.shown
            ),
            goes_on: false,
        };
        from.file.rewind().map_err(|e| from.cannot_read(&e))?;
        let mut hashes = Hashes::default();
        let mut done = 0;
        for (n, len) in from.parts() {
            let mut part = Vec::new();
            let read = (&from.file).take(len).read_to_end(&mut part);
            read.map_err(|e| from.cannot_read(&e))?;
            if part.len() as u64 != len {
                return Err(changed);
            }
            hashes.update(&part);
            if held.get(&n) != Some(&len) {
                let path = format!("{}/upload/parts/{n}", self.image);
                let part = Bytes::from(part);
                let put = async || {
                    let part = Some(part.clone());
                    self.c.send_bytes("PUT", &path, part, PART_WITHIN).await
                };
                again(progress, PART_BUSY, put).await?;
            }
            done += len;
            progress.show("sending", done, from.len);
        }
        progress.end();
        // It may have grown.
        let more = from.file.read(&mut [0]).map_err(|e| from.cannot_read(&e))?;
        if more != 0 || hashes.sums() != *self.sums {
            return Err(changed);
        }
        Ok(())
    }

    /// Finishes the upload: the API compares what it holds with the checksum.
    async fn finish(&self, progress: &mut Progress) -> Result<(), ApiError> {
        let path = format!("{}/upload:finish", self.image);
        let finish = async || {
            let sent = self.c.send_bytes("POST", &path, None, FINISH_WITHIN).await;
            let (image, e) = match sent {
                Ok(image) => {
                    let other = "the upload that was finished is another image's";
                    (parse(&image).ok(), settled(other.into()))
                }
                // The answer of an earlier try may have been lost after it was done.
                Err(e) => (read(self.c, self.image).await.ok().flatten(), e),
            };
            match image {
                Some(image) if self.is_done(&image) => Ok(()),
                _ => Err(e),
            }
        };
        again(progress, FINISH_BUSY, finish).await
    }

    /// Sends what the API does not hold, and finishes; once more when parts that it held are gone by
    /// then. `begun`: an earlier run made the image.
    async fn run(
        &self,
        from: &mut Source,
        begun: bool,
        progress: &mut Progress,
    ) -> Result<(), Stop> {
        let mut held = HashMap::new();
        if begun {
            held = self.held(from).await?;
            // None is shown also after a finish that matched and could not say so of the image. Then
            // no part is taken, and only a finish goes on.
            if held.is_empty() {
                match self.finish(progress).await {
                    Err(e) if e.status == 400 => {}
                    done => return done.map_err(Stop::from),
                }
            }
        }
        let mut refused = String::new();
        for _ in 0..ROUNDS {
            self.send(from, &held, progress).await?;
            refused = match self.finish(progress).await {
                Err(e) if e.status == 400 => e.text,
                done => return done.map_err(Stop::from),
            };
            held = self.held(from).await?;
            if from.parts().all(|(n, len)| held.get(&n) == Some(&len)) {
                return Err(self.not_taken(&refused));
            }
            eprintln!("note: parts are gone: {}", output::one_line(&refused));
        }
        Err(refused.into())
    }

    /// Of a finish refused with every part there.
    fn not_taken(&self, refused: &str) -> Stop {
        let why = if refused.contains("checksum does not match") {
            format!(
                "the API's check did not match: what it holds is not the file, whose {} (once the \
                 image is deleted, the same command sends the file again)",
                shown(self.checksum)
            )
        } else {
            format!("the API does not take this upload: {refused}")
        };
        Stop {
            why,
            goes_on: false,
        }
    }

    /// The message of a run that stopped: why, and what can be done about the image as it is now.
    async fn left(&self, stop: Stop) -> String {
        let delete = self.delete;
        let then = match read(self.c, self.image).await {
            Err(_) => "To go on, run the same command again".into(),
            Ok(Some(i)) if self.is_done(&i) => {
                "Another run has uploaded the image meanwhile".into()
            }
            Ok(Some(i)) if self.is_ours(&i) && stop.goes_on => format!(
                "The image is there, with what was sent of it: to go on, run the same command again; \
                 to remove it: {delete}"
            ),
            Ok(Some(i)) if self.is_ours(&i) => format!(
                "The image is there, and this command cannot go on with it: delete it with: {delete}"
            ),
            Ok(_) => {
                "The image was deleted meanwhile, or another one has its name now: nothing is \
                      left of this upload"
                    .into()
            }
        };
        format!("{}. {then}", stop.why)
    }
}

/// The largest file the API takes: the parts' bounds, and for a platform image the operator's limit,
/// where the caller may read it.
async fn largest(c: &Client, platform: bool) -> u64 {
    let most = MAX_PART * MAX_PARTS;
    if !platform {
        return most;
    }
    let read = c.request("GET", "/v1/platform/settings/images", None).await;
    let set = read.ok().and_then(|b| parse(&b).ok());
    let gib = set.and_then(|v| v["max_image_gib"].as_u64());
    gib.map_or(most, |gib| most.min(gib.saturating_mul(1 << 30)))
}

/// Makes the image `kind` from the file and sends it; then as `image import` answers, or waits.
pub(crate) async fn run(
    c: &Client,
    cli: &Cli,
    kind: &Kind,
    a: &ImageUpload,
) -> Result<ExitCode, String> {
    let project = kind.project_of(cli)?;
    let collection = kind.collection_path(project)?;
    let given = checksum(a.sha256.as_ref(), a.sha512.as_ref());
    // The API's checks of the image's spec, before the file is read.
    let any = || Checksum::Sha256("0".repeat(64));
    spec(a, given.clone().unwrap_or_else(any))?;
    let mut from = Source::open(&a.file, largest(c, project.is_none()).await)?;
    let mut progress = Progress::new();
    let sums = from.sums(&mut progress);
    let sums = sums.map_err(|e| from.cannot_read(&e))?;
    if let Some(given) = given.as_ref().filter(|g| !sums.contains(g)) {
        return Err(format!(
            "{} does not have the {} that was given: it has {} and {}. Nothing was sent",
            from.shown,
            shown(given),
            shown(&sums[0]),
            shown(&sums[1])
        ));
    }
    let delete = match project {
        Some(p) => format!("torngat image delete {} --project {p}", a.name),
        None => format!("torngat image --platform delete {}", a.name),
    };
    let path = format!("{collection}/{}", a.name);
    let found = read(c, &path).await?;
    let begun = found.is_some();
    let (image, operation) = if let Some(image) = found {
        check_earlier(a, &image, &sums, &delete)?;
        let operation = match image["status"]["pending_operation"].as_str() {
            Some(id) => {
                let id = output::one_line(id);
                let path = format!("{}/operations/{id}", kind.within(project)?);
                Some(c.request("GET", &path, None).await?)
            }
            None => None,
        };
        (image, operation)
    } else {
        let sum = given.unwrap_or_else(|| sums[0].clone());
        let body = json!({ "spec": spec(a, sum)? }).to_string().into_bytes();
        let create = format!("{collection}?image_id={}", a.name);
        let taken_up = "If the image was made, the same command takes it up";
        let made = c.request("POST", &create, Some(body)).await;
        let operation = made.map_err(|e| {
            if e.is_unknown() {
                format!("{e}. {taken_up}")
            } else {
                e.text
            }
        })?;
        // The one made here names the create's operation.
        let id = parse(&operation)?["id"].take();
        let image = read(c, &path).await;
        let image = image.map_err(|e| format!("{e}. {taken_up}"))?;
        let image = image.filter(|i| i["status"]["pending_operation"] == id);
        let image = image.ok_or("the image was deleted as soon as it was made")?;
        (image, Some(operation))
    };
    let checksum = serde_json::from_value(image["spec"]["source"]["checksum"].clone());
    let checksum: Checksum = checksum.map_err(|_| "the API's image has no checksum")?;
    if image["status"]["uploaded"] == true {
        let (name, sum) = (&a.name, shown(&checksum));
        eprintln!("image {name} is uploaded already: {sum}");
        if describes_otherwise(a, &image) {
            eprintln!("note: its description is not changed");
        }
    } else {
        let up = Upload {
            c,
            image: &path,
            uid: image["metadata"]["uid"].as_str().unwrap_or_default(),
            checksum: &checksum,
            sums: &sums,
            delete: &delete,
        };
        if let Err(stop) = up.run(&mut from, begun, &mut progress).await {
            return Err(up.left(stop).await);
        }
        eprintln!("the API's check matched: {}", shown(&checksum));
    }
    let Some(operation) = operation else {
        // It is over: the image says how it is.
        print_json(&image);
        return Ok(ExitCode::SUCCESS);
    };
    if let Some(limit) = a.wait.limit() {
        return follow(c, cli, kind, &operation, limit).await;
    }
    answer(&operation);
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bounds are those of the API's upload store.
    #[test]
    fn the_bounds_are_the_api_s() {
        let store = include_str!("../../uploads/src/lib.rs");
        assert!(store.contains("pub const MAX_PART_BYTES: u64 = 64 << 20;"));
        assert!(store.contains("pub const MAX_PARTS: u32 = 10_000;"));
        assert_eq!((MAX_PART, MAX_PARTS), (64 << 20, 10_000));
    }

    #[test]
    fn every_size_fits_the_parts() {
        for len in [
            1,
            PART,
            PART + 1,
            160 << 30,
            161 << 30,
            MAX_PART * MAX_PARTS,
        ] {
            let size = part_bytes(len);
            assert!((PART..=MAX_PART).contains(&size), "{len}");
            assert!(len.div_ceil(size) <= MAX_PARTS, "{len}");
        }
    }

    /// Each answer is asked again for its own time and no longer, and never before `Retry-After`.
    #[tokio::test(start_paused = true)]
    async fn a_request_is_sent_again_for_a_bounded_time() {
        let secs = Duration::from_secs;
        for (status, retry_after, busy, from, to) in [
            (503, None, FINISH_BUSY, secs(90), FAILING),
            (408, None, FINISH_BUSY, secs(90), FAILING),
            (0, None, PART_BUSY, secs(90), FAILING),
            (429, Some(60), PART_BUSY, secs(240), PART_BUSY),
            (409, None, PART_BUSY, secs(240), PART_BUSY),
            (429, Some(1), FINISH_BUSY, secs(3500), FINISH_BUSY),
            (409, None, FINISH_BUSY, secs(3500), FINISH_BUSY),
            // Later than it would be asked at all.
            (429, Some(u64::MAX), FINISH_BUSY, secs(0), secs(0)),
            // A refusal.
            (400, None, FINISH_BUSY, secs(0), secs(0)),
        ] {
            let retry_after = retry_after.map(secs);
            let (begun, last) = (Instant::now(), std::cell::Cell::new(None));
            let send = async || {
                let waited = last.replace(Some(Instant::now())).map(|l| l.elapsed());
                assert!(waited.is_none() || waited >= retry_after, "{waited:?}");
                Err::<(), _>(ApiError {
                    status,
                    retry_after,
                    ..local(String::new())
                })
            };
            let end = again(&mut Progress::new(), busy, send).await;
            assert_eq!(end.map_err(|e| e.status), Err(status));
            let took = begun.elapsed();
            assert!((from..=to).contains(&took), "{status}: {took:?}");
        }
    }
}
