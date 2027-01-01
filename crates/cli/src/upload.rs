//! `torngat image upload`: an image made from a local file. The file's SHA-256 is taken before
//! anything is sent, the image is created with it, the file is sent in parts through the API's upload
//! routes, and the API checks the whole against it. The file is read one part at a time.
//!
//! A run that ended early is taken up by the same command: parts that the API already holds, of the
//! size that this command sends, are not sent again.

use std::collections::HashMap;
use std::fs::File;
use std::io::{IsTerminal as _, Read as _, Seek as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use hyper::body::Bytes;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use torngat_api::Name;
use torngat_api::image::{Checksum, ImageSource, ImageSpec};

use crate::Cli;
use crate::common::{Kind, answer, parse, parse_name};
use crate::http::{ApiError, Client};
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
/// The waits before a part, or the finish, is sent again.
const PAUSES: [u64; 5] = [1, 2, 4, 8, 16];

#[derive(Args, Debug)]
pub(crate) struct ImageUpload {
    #[arg(value_parser = parse_name)]
    name: Name,
    /// The image file (qcow2 or raw)
    #[arg(value_parser = path_arg())]
    file: PathBuf,
    /// The publisher's SHA-256 of the file: compared with the file before anything is sent
    #[arg(long)]
    checksum: Option<String>,
    /// Volume type that keeps the image
    #[arg(long = "type", value_parser = parse_name)]
    volume_type: Name,
    #[arg(long)]
    description: Option<String>,
    #[command(flatten)]
    wait: WaitArgs,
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

    fn changed(&self) -> String {
        format!("{} changed while it was being sent", self.shown)
    }

    /// The file's SHA-256, from its beginning, reading `len` bytes of it.
    fn sha256(&mut self, progress: &mut Progress) -> Result<String, String> {
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0;
        self.file
            .rewind()
            .map_err(|e| format!("cannot read {}: {e}", self.shown))?;
        while done < self.len {
            let want = usize::try_from(self.len - done).map_or(buf.len(), |n| n.min(buf.len()));
            self.file
                .read_exact(&mut buf[..want])
                .map_err(|e| format!("cannot read {}: {e}", self.shown))?;
            hash.update(&buf[..want]);
            done += want as u64;
            progress.show("checking", done, self.len);
        }
        progress.end();
        Ok(torngat_pki::hex(&hash.finalize()))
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

/// `--checksum`, as the API writes one.
fn publisher_checksum(given: &str) -> Result<String, String> {
    let hex = given.to_ascii_lowercase();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--checksum is a SHA-256: 64 hex digits".into());
    }
    Ok(hex)
}

fn spec(a: &ImageUpload, sha256: String) -> Result<ImageSpec, String> {
    let spec = ImageSpec {
        source: ImageSource {
            url: None,
            checksum: Checksum::Sha256(sha256),
        },
        volume_type: a.volume_type.clone(),
        description: a.description.clone().unwrap_or_default(),
    };
    spec.validate().map_err(|e| e.to_string())?;
    Ok(spec)
}

/// What is known of one upload once the file was checked.
struct Upload<'a> {
    c: &'a Client,
    /// The image's path.
    image: String,
    /// The operations' of its project, or of the platform.
    operations: String,
    sha256: String,
    /// The command that deletes the image.
    delete: String,
}

/// An image that takes the file's parts, or did.
struct Made {
    /// The operation of its create, as the API answered it.
    operation: Vec<u8>,
    /// The parts that the API holds, by number.
    parts: HashMap<u64, u64>,
    uploaded: bool,
}

/// `send`, again while the API may answer otherwise a little later: it is busy, was not reached, or
/// is still reading what it got.
async fn again<T>(
    progress: &mut Progress,
    send: impl AsyncFn() -> Result<T, ApiError>,
) -> Result<T, ApiError> {
    for pause in PAUSES {
        match send().await {
            Err(e) if e.may_pass() || e.status == 409 => {
                progress.end();
                eprintln!("note: sending again: {}", output::one_line(&e.text));
                tokio::time::sleep(Duration::from_secs(pause)).await;
            }
            answer => return answer,
        }
    }
    send().await
}

impl Upload<'_> {
    async fn get(&self, path: &str) -> Result<Value, String> {
        parse(&self.c.request("GET", path, None).await?)
    }

    /// The image as it is, if there is one.
    async fn there(&self) -> Result<Option<Value>, String> {
        match self.c.request("GET", &self.image, None).await {
            Ok(image) => parse(&image).map(Some),
            Err(e) if e.status == 404 => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The image that an earlier run of this command made, to be taken up; refused if `image` is
    /// not that.
    async fn earlier(&self, a: &ImageUpload, image: &Value, count: u64) -> Result<Made, String> {
        let spec = &image["spec"];
        let status = &image["status"];
        let upload = self.get(&format!("{}/upload", self.image)).await?;
        let uploaded = upload["uploaded"] == true;
        let same = spec["source"]["url"].is_null()
            && spec["source"]["checksum"]["sha256"] == *self.sha256
            && spec["volume_type"] == *a.volume_type.as_str()
            && a.description
                .as_ref()
                .is_none_or(|d| spec["description"] == **d);
        let open = image["metadata"]["delete_time"].is_null()
            && (status["phase"] == "pending" || uploaded);
        let parts = upload["parts"].as_array().into_iter().flatten();
        let parts: HashMap<u64, u64> = parts
            .filter_map(|p| Some((p["part"].as_u64()?, p["bytes"].as_u64()?)))
            .collect();
        // A part past the file's last could not be taken out of the upload.
        let fits = parts.keys().all(|n| *n <= count);
        let operation = status["pending_operation"].as_str();
        let (true, true, true, Some(operation)) = (same, open, fits, operation) else {
            return Err(format!(
                "image {} exists already, and it is not an unfinished upload of this file with \
                 this --type and --description: give another name, or delete it with: {}",
                a.name, self.delete
            ));
        };
        let operation = format!("{}/{}", self.operations, output::one_line(operation));
        let operation = self.c.request("GET", &operation, None).await?;
        Ok(Made {
            operation,
            parts,
            uploaded,
        })
    }

    /// Sends the parts that the API does not hold, and hashes all of the file on the way: refused if
    /// it is not what was hashed before.
    async fn send(
        &self,
        from: &mut Source,
        held: &HashMap<u64, u64>,
        progress: &mut Progress,
    ) -> Result<(), Stopped> {
        let size = part_bytes(from.len);
        from.file
            .rewind()
            .map_err(|e| Stopped::Failed(format!("cannot read {}: {e}", from.shown)))?;
        let mut hash = Sha256::new();
        let mut done = 0;
        for n in 1..=from.len.div_ceil(size) {
            let len = size.min(from.len - done);
            let mut part = Vec::new();
            let read = (&from.file).take(len).read_to_end(&mut part);
            read.map_err(|e| Stopped::Failed(format!("cannot read {}: {e}", from.shown)))?;
            if part.len() as u64 != len {
                return Err(Stopped::Changed);
            }
            hash.update(&part);
            if held.get(&n) != Some(&len) {
                let path = format!("{}/upload/parts/{n}", self.image);
                let part = Bytes::from(part);
                let put = async || {
                    let part = Some(part.clone());
                    self.c.send_bytes("PUT", &path, part, PART_WITHIN).await
                };
                let sent = again(progress, put).await;
                sent.map_err(|e| Stopped::Failed(e.text))?;
            }
            done += len;
            progress.show("sending", done, from.len);
        }
        progress.end();
        // It may have grown.
        let more = from.file.read(&mut [0]);
        let more = more.map_err(|e| Stopped::Failed(format!("cannot read {}: {e}", from.shown)))?;
        if more != 0 || torngat_pki::hex(&hash.finalize()) != self.sha256 {
            return Err(Stopped::Changed);
        }
        Ok(())
    }

    /// Finishes the upload: the API compares what it holds with the checksum.
    async fn finish(&self, progress: &mut Progress) -> Result<(), String> {
        let path = format!("{}/upload:finish", self.image);
        let upload = format!("{}/upload", self.image);
        let finish = async || {
            let done = self.c.send_bytes("POST", &path, None, FINISH_WITHIN).await;
            let Err(e) = done else { return Ok(()) };
            // The answer of an earlier try may have been lost after it was done.
            match self.get(&upload).await {
                Ok(v) if v["uploaded"] == true => Ok(()),
                _ => Err(e),
            }
        };
        let done = again(progress, finish).await;
        done.map_err(|e| {
            if e.status == 400 && e.text.contains("checksum does not match") {
                format!(
                    "the API's check did not match: what it holds is not the file, whose SHA-256 \
                     is {}. To send the file again, delete the image with `{}` and run the command \
                     again",
                    self.sha256, self.delete
                )
            } else {
                self.left(&e.text)
            }
        })
    }

    /// What a failure after the create adds to its message.
    fn left(&self, why: &str) -> String {
        format!(
            "{why}. The image is there, with what was sent of it: to go on, run the same command \
             again; to remove it: {}",
            self.delete
        )
    }

    /// Deletes the image, as its file is not what its checksum says: the message of the refusal.
    async fn cancel(&self, why: String) -> String {
        match self.c.request("DELETE", &self.image, None).await {
            Ok(_) => format!(
                "{why}: the upload is cancelled, and no image comes of it. Run the command again \
                 once the file is complete"
            ),
            Err(e) => format!(
                "{why}, and the image could not be deleted ({e}); delete it with: {}",
                self.delete
            ),
        }
    }
}

/// Why the parts were not all sent.
enum Stopped {
    /// The file is not what it was.
    Changed,
    Failed(String),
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
    let expected = a.checksum.as_deref().map(publisher_checksum).transpose()?;
    // The API's checks of the name's spec, before the file is read.
    spec(a, "0".repeat(64))?;
    let platform = project.is_none();
    let mut from = Source::open(&a.file, largest(c, platform).await)?;
    let mut progress = Progress::new();
    let sha256 = from.sha256(&mut progress)?;
    if let Some(expected) = expected.filter(|e| *e != sha256) {
        return Err(format!(
            "the SHA-256 of {} is {sha256}, not the {expected} of --checksum: nothing was sent",
            from.shown
        ));
    }
    let delete = match project {
        Some(p) => format!("torngat image delete {} --project {p}", a.name),
        None => format!("torngat image --platform delete {}", a.name),
    };
    let up = Upload {
        c,
        image: format!("{collection}/{}", a.name),
        operations: format!("{}/operations", kind.within(project)?),
        sha256,
        delete,
    };
    let made = match up.there().await? {
        Some(image) => {
            let count = from.len.div_ceil(part_bytes(from.len));
            up.earlier(a, &image, count).await?
        }
        None => {
            let body = json!({ "spec": spec(a, up.sha256.clone())? });
            let path = format!("{collection}?image_id={}", a.name);
            let made = c
                .request("POST", &path, Some(body.to_string().into_bytes()))
                .await;
            let operation = made.map_err(|e| {
                if e.is_unknown() {
                    format!("{e}. If the image was made, the same command takes it up")
                } else {
                    e.text
                }
            })?;
            Made {
                operation,
                parts: HashMap::new(),
                uploaded: false,
            }
        }
    };
    if !made.uploaded {
        match up.send(&mut from, &made.parts, &mut progress).await {
            Ok(()) => {}
            Err(Stopped::Changed) => {
                progress.end();
                return Err(up.cancel(from.changed()).await);
            }
            Err(Stopped::Failed(why)) => {
                progress.end();
                return Err(up.left(&why));
            }
        }
        up.finish(&mut progress).await?;
    }
    eprintln!("the API's check matched: SHA-256 {}", up.sha256);
    if let Some(limit) = a.wait.limit() {
        return follow(c, cli, kind, &made.operation, limit).await;
    }
    answer(&made.operation);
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
}
