//! Finished uploads across the channel: an API program's server of its own ([`Server`]), and the
//! node-facing program's reader ([`Reader`]), which gives a node one stream whatever breaks
//! between the two programs.
//!
//! For what serves nodes with it: a read whose node stalls keeps about two chunks in memory on
//! each side after its place is given back (for [`MAX_READS`] of them about 128 MiB each); and a
//! reader and a server of two releases end a read for good ([`ReadError::Version`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Code, Request, Response, Status};
use torngat_api::image::Checksum;
use torngat_proto::console::{UPLOAD_CHUNK, v1};
use torngat_uploads::{Digest, Finished, UploadError, Uploads};
use uuid::Uuid;
use v1::finished_part::Part;
use v1::uploads_client::UploadsClient;
use v1::uploads_server::UploadsServer;

use super::{Config, Connection, NAMES, connection, stopping, taken};
use crate::local;
use crate::server::{RELEASE, Socket};
use crate::wire::Wire;

/// Files read at once by a server, over all its connections; one more waits for its place.
pub const MAX_STREAMS: usize = 8;

/// Reads at once of a reader, those that wait for a place at the server included and those that
/// wait for their turn not; one more waits. Also the calls a server takes at once on a connection.
pub const MAX_READS: usize = 64;

/// The flow-control window of one call: what a reader that is not read has of it in this
/// process, beyond the chunk it holds.
const WINDOW: u32 = 256 << 10;

/// The times of uploads across the channel (judgement; the owner's plan names the third, fourth
/// and fifth, and 5 minutes for the first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The wait for a place among [`MAX_STREAMS`], once the server is asked: long enough for eight
    /// large images before it, and an end for a read that would never get one. The wait for a turn
    /// before it has no limit.
    pub place_within: Duration,
    /// A chunk is taken within this, or the server ends the call: a node that takes none holds no
    /// place. (One that takes each just in time keeps its place: whoever reads for nodes bounds
    /// what each holds, [`Reader::read_in_turn`].)
    pub chunk_within: Duration,
    /// The reader waits this long for the head of the server's answer, and for its next chunk;
    /// never counted while a node takes one.
    pub silent_after: Duration,
    /// Between a break and the next call.
    pub ask_every: Duration,
    /// How long without a new byte the reader asks again, waits for a place aside.
    pub ask_for: Duration,
    /// A node takes a chunk within this, or its read is given up: the import has failed by then.
    pub node_within: Duration,
}

/// The times in a running program.
pub const TIMING: Timing = Timing {
    place_within: Duration::from_secs(12 * 60),
    chunk_within: Duration::from_secs(30),
    silent_after: Duration::from_secs(30),
    ask_every: Duration::from_secs(1),
    ask_for: Duration::from_secs(60),
    node_within: Duration::from_secs(15 * 60),
};

/// What the reader waits for a place beyond [`Timing::place_within`].
pub(super) const MARGIN: Duration = Duration::from_secs(5);

/// An API program's side: the finished uploads of its own directory.
#[derive(Debug)]
pub struct Server {
    uploads: Uploads,
    timing: Timing,
    places: Arc<Semaphore>,
    stopping: watch::Sender<bool>,
    /// The release a call must name: [`RELEASE`].
    release: &'static str,
}

type Parts = mpsc::Sender<Result<v1::FinishedPart, Status>>;

impl Server {
    pub fn new(uploads: Uploads) -> Self {
        Self {
            uploads,
            timing: TIMING,
            places: Arc::new(Semaphore::new(MAX_STREAMS)),
            stopping: watch::Sender::new(false),
            release: RELEASE,
        }
    }

    /// The same, with `timing` in place of [`TIMING`] (tests).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// The same, naming `release` in place of [`RELEASE`] (tests).
    #[cfg(test)]
    pub(super) fn with_release(mut self, release: &'static str) -> Self {
        self.release = release;
        self
    }

    /// Serves `socket` (bound with [`Socket::bind_named`] and [`super::UPLOADS_SOCKET`] for the
    /// node-facing program's user) until `stop` completes: then every call ends at once, the
    /// connections within a second, and the socket's file is removed.
    pub async fn serve(
        self,
        socket: Socket,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), tonic::transport::Error> {
        let stopping = self.stopping.clone();
        let gate = local::Gate {
            names: NAMES,
            release: self.release,
        };
        let service = UploadsServer::with_interceptor(Serves(Arc::new(self)), gate);
        let router = local::builder(MAX_READS as u32).add_service(service);
        local::serve(socket, router, stopping, stop).await
    }

    /// Answers one call: waits for its place, then says the upload's size and its bytes.
    async fn give(&self, image: Uuid, offset: u64, tx: &Parts) -> Result<(), Status> {
        let (_place, file, size) = self.open(image, offset).await?;
        self.send(file, size, size - offset, tx).await
    }

    /// A place among [`MAX_STREAMS`], and the finished upload of `image` at `offset` with its
    /// size.
    async fn open(
        &self,
        image: Uuid,
        offset: u64,
    ) -> Result<(OwnedSemaphorePermit, Finished, u64), Status> {
        let place = self.places.clone().acquire_owned();
        let place = tokio::time::timeout(self.timing.place_within, place)
            .await
            .map_err(|_| Status::resource_exhausted("no place in time"))?
            .map_err(|_| stopping())?;
        let (file, size) = self.uploads.finished(image).await.map_err(|e| {
            tracing::warn!(image = %image, error = %e, "a finished upload is not served");
            unread(&e)
        })?;
        if offset > size {
            return Err(Status::out_of_range("past the end of the upload"));
        }
        Ok((place, file.at(offset), size))
    }

    /// Sends the `left` last bytes of `file`, whose size is `size`, each chunk whole.
    async fn send(
        &self,
        mut file: Finished,
        size: u64,
        mut left: u64,
        tx: &Parts,
    ) -> Result<(), Status> {
        let part = |p| Ok(v1::FinishedPart { part: Some(p) });
        let late = || Status::unavailable("a chunk was not taken in time: ask again");
        let within = self.timing.chunk_within;
        if !taken(tx, part(Part::Opening(v1::Opening { size })), within).await {
            return Err(late());
        }
        while left > 0 {
            let mut data = vec![0; chunk(left)];
            file.read_exact(&mut data).await.map_err(|e| {
                tracing::warn!(error = %e, "a finished upload cannot be read to its end");
                unread(&e.into())
            })?;
            left -= data.len() as u64;
            if !taken(tx, part(Part::Data(data)), within).await {
                return Err(late());
            }
        }
        Ok(())
    }
}

/// Why an upload is not read, for the reader: what is not a finished upload, however often it is
/// asked for, is not there; the rest may be read later.
fn unread(e: &UploadError) -> Status {
    let there = match e {
        UploadError::NotFinished | UploadError::NotOurs => false,
        UploadError::Io(e) => e.kind() != std::io::ErrorKind::InvalidData,
        _ => true,
    };
    match there {
        true => Status::unavailable("the upload cannot be read now"),
        false => Status::not_found("no such upload"),
    }
}

/// The size of the next chunk of a file with `left` bytes to come.
fn chunk(left: u64) -> usize {
    usize::try_from(left).map_or(UPLOAD_CHUNK, |l| l.min(UPLOAD_CHUNK))
}

/// The `Uploads` service.
struct Serves(Arc<Server>);

#[tonic::async_trait]
impl v1::uploads_server::Uploads for Serves {
    type FinishedStream = ReceiverStream<Result<v1::FinishedPart, Status>>;

    /// The answer's head is sent at once, the opening once the call has its place: a reader tells
    /// a server that does not answer from the wait.
    async fn finished(
        &self,
        r: Request<v1::FinishedRequest>,
    ) -> Result<Response<Self::FinishedStream>, Status> {
        let q = r.into_inner();
        let image =
            Uuid::from_wire(q.image).map_err(|_| Status::invalid_argument("not an image's id"))?;
        let server = self.0.clone();
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let mut stop = server.stopping.subscribe();
            let ended = tokio::select! {
                e = server.give(image, q.offset, &tx) => e,
                () = tx.closed() => Ok(()),
                _ = stop.wait_for(|s| *s) => Err(stopping()),
            };
            // Said if there is room: a reader counts what it got in any case.
            if let Err(e) = ended {
                let _ = tx.try_send(Err(e));
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// The upload of an image as its record says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub image: Uuid,
    /// The file's size.
    pub size: u64,
    pub checksum: Checksum,
}

/// Why a read ended before the whole was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("the image is larger than allowed")]
    TooLarge,
    #[error("past the end of the upload")]
    Offset,
    /// No place at the server within [`Timing::place_within`].
    #[error("too many uploads are read at once")]
    Busy,
    #[error("the upload is not there")]
    NotThere,
    #[error("the upload is not of the size its image's record names")]
    Size,
    #[error("the upload has not the checksum its image's record names")]
    Checksum,
    #[error("the uploads' server is of another protocol or release")]
    Version,
    #[error("the uploads' socket is not the expected program's")]
    WrongServer,
    /// No new byte for [`Timing::ask_for`], the reader's caller took too long, or the read was
    /// ended ([`Reading::ender`]).
    #[error("the upload could not be read to its end")]
    Broken,
}

/// The node-facing program's side: the reader of one API program's uploads.
#[derive(Debug, Clone)]
pub struct Reader {
    client: UploadsClient<Connection>,
    /// What answers at the socket is not the server.
    wrong: Arc<AtomicBool>,
    timing: Timing,
    reads: Arc<Semaphore>,
}

impl Reader {
    /// A reader of the server of `config`, connected at its first read and again after a break.
    /// Must be called within a tokio runtime.
    pub fn new(config: &Config) -> Self {
        let (channel, wrong) = connection(config, WINDOW, MAX_READS as u32);
        Self {
            client: UploadsClient::new(channel),
            wrong,
            timing: TIMING,
            reads: Arc::new(Semaphore::new(MAX_READS)),
        }
    }

    /// The same, with `timing` in place of [`TIMING`] (tests).
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// Reads `upload` from `offset`, refused if its record's size is over `most` (the operator's
    /// bound). What comes is never past the record's size, whatever the server sends. A read from
    /// the beginning gives its last bytes only once the whole has the record's checksum; one from
    /// an offset cannot tell, and the node's own check is all there is. The read waits for a
    /// permit of `turn` (what one node's reads share), then to be one of [`MAX_READS`], before it
    /// asks the server for a place, and keeps both until it ends. That wait has no limit: it ends
    /// with the caller, or by [`Reading::ender`].
    pub fn read_in_turn(
        &self,
        upload: Recorded,
        offset: u64,
        most: u64,
        turn: Arc<Semaphore>,
    ) -> Result<Reading, ReadError> {
        if upload.size > most {
            return Err(ReadError::TooLarge);
        }
        let left = upload.size.checked_sub(offset).ok_or(ReadError::Offset)?;
        let (tx, rx) = mpsc::channel(1);
        let (says_why, why) = oneshot::channel();
        let mut run = Run {
            reader: self.clone(),
            digest: (offset == 0).then(|| Digest::new(&upload.checksum)),
            upload,
            at: offset,
            tx,
            idle: Duration::ZERO,
            waited: Duration::ZERO,
        };
        let task = tokio::spawn(async move {
            let gone = run.tx.clone();
            let ended = tokio::select! {
                e = run.whole(&turn) => e,
                () = gone.closed() => return,
            };
            if let Err(e) = ended {
                tracing::warn!(image = %run.upload.image, at = run.at, error = %e,
                    "an upload could not be read from the program that keeps it");
                // Beside the chunks, so that one not taken keeps nothing waiting here.
                let _ = says_why.send(e);
            }
        });
        Ok(Reading {
            rx,
            why,
            left,
            failed: false,
            task: task.abort_handle(),
        })
    }

    /// The same, with no turn to wait for (tests).
    #[cfg(test)]
    pub(super) fn read(
        &self,
        upload: Recorded,
        offset: u64,
        most: u64,
    ) -> Result<Reading, ReadError> {
        self.read_in_turn(upload, offset, most, Arc::new(Semaphore::new(1)))
    }
}

/// A read under way: chunks of at most 1 MiB. Dropping it ends it.
#[derive(Debug)]
pub struct Reading {
    rx: mpsc::Receiver<Vec<u8>>,
    /// Why it ended early, said before `rx` closes.
    why: oneshot::Receiver<ReadError>,
    left: u64,
    failed: bool,
    task: AbortHandle,
}

impl Reading {
    /// Ends the read from elsewhere, and tells whether it is over: its places are free then.
    pub fn ender(&self) -> AbortHandle {
        self.task.clone()
    }

    /// The next bytes, as the stream gives them.
    pub async fn next(&mut self) -> Option<Result<Vec<u8>, ReadError>> {
        StreamExt::next(self).await
    }
}

/// The bytes; it ends only once every byte was given, never after a part or an error.
impl Stream for Reading {
    type Item = Result<Vec<u8>, ReadError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(data) = ready!(self.rx.poll_recv(cx)) {
            self.left = self.left.saturating_sub(data.len() as u64);
            return Poll::Ready(Some(Ok(data)));
        }
        let why = self.why.try_recv().ok();
        self.failed |= why.is_some() || self.left > 0;
        let failed = self.failed;
        Poll::Ready(failed.then(|| Err(why.unwrap_or(ReadError::Broken))))
    }
}

/// One read, over as many calls as it takes.
struct Run {
    reader: Reader,
    upload: Recorded,
    /// What passed, if the read began at the beginning.
    digest: Option<Digest>,
    at: u64,
    tx: mpsc::Sender<Vec<u8>>,
    /// Since the last new byte: the time without an answer, and the time waited for
    /// a place.
    idle: Duration,
    waited: Duration,
}

/// How a call ended before the last byte.
enum Cut {
    /// Asked again at the offset reached.
    Broken,
    For(ReadError),
}

impl Run {
    /// Gives every byte once `turn` has a permit and then the reader, asking again after each
    /// break until no new byte came for [`Timing::ask_for`].
    async fn whole(&mut self, turn: &Semaphore) -> Result<(), ReadError> {
        // The turn first: a read that waits for it takes nothing from other nodes' reads.
        let reads = self.reader.reads.clone();
        let (Ok(_turn), Ok(_read)) = (turn.acquire().await, reads.acquire().await) else {
            return Err(ReadError::Broken);
        };
        let Timing {
            ask_every, ask_for, ..
        } = self.reader.timing;
        while self.at < self.upload.size {
            match self.call().await {
                Ok(()) => {}
                Err(Cut::For(e)) => return Err(e),
                Err(Cut::Broken) if self.idle >= ask_for => return Err(ReadError::Broken),
                Err(Cut::Broken) => {
                    tokio::time::sleep(ask_every).await;
                    self.idle += ask_every;
                }
            }
        }
        // Checked with the last chunk, unless there was none.
        match self.upload.size {
            0 => self.checked(),
            _ => Ok(()),
        }
    }

    /// Whether what passed, now whole, has the record's checksum; a read from an offset cannot
    /// tell.
    fn checked(&mut self) -> Result<(), ReadError> {
        let is = |d: Digest| d.is(&self.upload.checksum);
        match self.digest.take().is_none_or(is) {
            true => Ok(()),
            false => Err(ReadError::Checksum),
        }
    }

    /// One call from the offset reached: every chunk given on, until the last byte or a break.
    async fn call(&mut self) -> Result<(), Cut> {
        let timing = self.reader.timing;
        let asked = v1::FinishedRequest {
            image: self.upload.image.as_bytes().to_vec(),
            offset: self.at,
        };
        let began = Instant::now();
        let head = self.reader.client.finished(asked);
        let mut parts = match tokio::time::timeout(timing.silent_after, head).await {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(s)) => return Err(self.cut(&s)),
            Err(_) => return self.broke(began),
        };
        // The opening comes once the server has a place for the call.
        let began = Instant::now();
        let may_wait = (timing.place_within + MARGIN).saturating_sub(self.waited);
        let first = tokio::time::timeout(may_wait, parts.message()).await;
        self.waited += began.elapsed();
        match first {
            Ok(Ok(Some(v1::FinishedPart {
                part: Some(Part::Opening(o)),
            }))) if o.size == self.upload.size => {}
            Ok(Ok(Some(v1::FinishedPart {
                part: Some(Part::Opening(_)),
            }))) => return Err(Cut::For(ReadError::Size)),
            Ok(Ok(_)) => return Err(Cut::Broken),
            Ok(Err(s)) => return Err(self.cut(&s)),
            Err(_) => return Err(Cut::For(ReadError::Busy)),
        }
        let mut since = Instant::now();
        while self.at < self.upload.size {
            let part = tokio::time::timeout(timing.silent_after, parts.message()).await;
            let left = self.upload.size - self.at;
            let mut data = match part {
                // Whole, so that a server cannot hold a read with a byte at a time.
                Ok(Ok(Some(v1::FinishedPart {
                    part: Some(Part::Data(d)),
                }))) if d.len() >= chunk(left) => d,
                Ok(Err(s)) => {
                    let _ = self.broke(since);
                    return Err(self.cut(&s));
                }
                _ => return self.broke(since),
            };
            // Never past the record's size.
            data.truncate(chunk(left));
            if let Some(d) = &mut self.digest {
                d.update(&data);
            }
            let next = self.at + data.len() as u64;
            if next == self.upload.size {
                self.checked().map_err(Cut::For)?;
            }
            if !taken(&self.tx, data, timing.node_within).await {
                return Err(Cut::For(ReadError::Broken));
            }
            self.at = next;
            (self.idle, self.waited) = (Duration::ZERO, Duration::ZERO);
            since = Instant::now();
        }
        Ok(())
    }

    /// The call broke, nothing new having come since `since`.
    fn broke(&mut self, since: Instant) -> Result<(), Cut> {
        self.idle += since.elapsed();
        Err(Cut::Broken)
    }

    /// What a status in place of an answer means.
    fn cut(&self, s: &Status) -> Cut {
        match s.code() {
            Code::NotFound => Cut::For(ReadError::NotThere),
            Code::OutOfRange => Cut::For(ReadError::Size),
            Code::ResourceExhausted => Cut::For(ReadError::Busy),
            Code::FailedPrecondition => Cut::For(ReadError::Version),
            _ if self.reader.wrong.load(Ordering::Acquire) => Cut::For(ReadError::WrongServer),
            _ => Cut::Broken,
        }
    }
}
