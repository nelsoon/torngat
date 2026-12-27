//! The tests of finished uploads on the local channel (#571 AS-4).

use tokio::sync::mpsc;
use torngat_api::image::Checksum;
use torngat_proto::console::UPLOAD_CHUNK;
use torngat_uploads::Uploads;
use uuid::Uuid;

use super::super::uploads::{MAX_READS, MAX_STREAMS, ReadError, Reader, Reading, Recorded};
use super::super::{UPLOADS_SOCKET, uploads};
use super::*;

fn serve_uploads(server: uploads::Server, socket: Socket) -> Running {
    Running::of(|stop| server.serve(socket, stopped(stop)))
}

/// The same of the uploads' socket.
#[tokio::test(flavor = "multi_thread")]
async fn the_upload_socket_admits_only_the_node_facing_user() {
    let kept = Kept::new(b"abc").await;
    let timing = uploads::Timing {
        ask_every: Duration::from_millis(10),
        ask_for: Duration::from_millis(50),
        ..uploads::TIMING
    };
    let serve = |socket| serve_uploads(uploads::Server::new(kept.uploads.clone()), socket);
    let call = |config: super::super::Config| {
        let upload = kept.recorded.clone();
        async move {
            let reader = Reader::new(&config).with_timing(timing);
            all(reader.read(upload, 0, u64::MAX).unwrap()).await
        }
    };
    let (wrong, right) = at_wrong_sockets(UPLOADS_SOCKET, serve, call).await;
    let mut wrong = wrong.into_iter().map(Result::unwrap_err);
    // Not admitted: it cannot tell why.
    assert_eq!(wrong.next(), Some(ReadError::Broken));
    assert_eq!(wrong.collect::<Vec<_>>(), [ReadError::WrongServer; 3]);
    assert_eq!(right.unwrap(), b"abc");
}

/// The same of the uploads.
#[tokio::test(flavor = "multi_thread")]
async fn another_release_of_the_uploads_is_refused() {
    let dir = ChannelDir::default();
    let kept = Kept::new(b"abc").await;
    let server = uploads::Server::new(kept.uploads.clone()).with_release("0.0.1");
    let _uploads = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let reader = Reader::new(&dir.config(UPLOADS_SOCKET));
    let read = all(reader.read(kept.recorded.clone(), 0, 100).unwrap()).await;
    assert_eq!(read, Err(ReadError::Version));
}

/// A finished upload in a directory of the test's, as `Uploads` makes it.
struct Kept {
    uploads: Uploads,
    recorded: Recorded,
    dir: tempfile::TempDir,
}

impl Kept {
    async fn new(data: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let uploads = Uploads::new(dir.path());
        let recorded = recorded(data);
        for (n, part) in (1..).zip(data.chunks(32 << 20)) {
            uploads.put_part(recorded.image, n, part).await.unwrap();
        }
        let checksum = &recorded.checksum;
        let finished = uploads.finish(recorded.image, checksum, u64::MAX).await;
        assert_eq!(finished.unwrap(), recorded.size);
        Self {
            uploads,
            recorded,
            dir,
        }
    }
}

fn recorded(data: &[u8]) -> Recorded {
    Recorded {
        image: Uuid::now_v7(),
        size: data.len() as u64,
        checksum: Checksum::Sha256(torngat_pki::hex_sha256(data)),
    }
}

/// `chunks` chunks and a bit.
fn bytes(chunks: usize) -> Vec<u8> {
    let len = chunks * UPLOAD_CHUNK + 1000;
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Everything `reading` gives, or why it ended before the whole.
async fn all(mut reading: Reading) -> Result<Vec<u8>, ReadError> {
    let mut got = Vec::new();
    while let Some(data) = timeout(SOON * 2, reading.next()).await.expect("in time") {
        got.extend(data?);
    }
    Ok(got)
}

/// Quick times: the reader asks again every 20 ms, for 2 s.
fn quick() -> uploads::Timing {
    uploads::Timing {
        ask_every: Duration::from_millis(20),
        ask_for: Duration::from_secs(2),
        ..uploads::TIMING
    }
}

fn reader(dir: &ChannelDir, timing: uploads::Timing) -> Reader {
    Reader::new(&dir.config(UPLOADS_SOCKET)).with_timing(timing)
}

/// An upload is read whole, and from an offset; one that is not there, not finished, or a link is
/// not; nor one over the operator's bound, nor one past its end.
#[tokio::test(flavor = "multi_thread")]
async fn a_finished_upload_crosses_the_channel() {
    let data = bytes(3);
    let kept = Kept::new(&data).await;
    let dir = ChannelDir::default();
    let server = uploads::Server::new(kept.uploads.clone());
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let reader = reader(&dir, quick());
    let read = |r: &Recorded, at| reader.read(r.clone(), at, data.len() as u64);
    assert!(all(read(&kept.recorded, 0).unwrap()).await.unwrap() == data);
    let at = UPLOAD_CHUNK + 5;
    let rest = all(read(&kept.recorded, at as u64).unwrap()).await;
    assert!(rest.unwrap() == data[at..]);
    let end = all(read(&kept.recorded, data.len() as u64).unwrap()).await;
    assert_eq!(end.unwrap(), b"");

    let past = read(&kept.recorded, data.len() as u64 + 1);
    assert_eq!(past.unwrap_err(), ReadError::Offset);
    let over = reader.read(kept.recorded.clone(), 0, data.len() as u64 - 1);
    assert_eq!(over.unwrap_err(), ReadError::TooLarge);
    let absent = recorded(b"absent");
    let r = all(read(&absent, 0).unwrap()).await;
    assert_eq!(r, Err(ReadError::NotThere));
    let part = kept.uploads.put_part(absent.image, 1, &b"absent"[..]).await;
    part.unwrap();
    let r = all(read(&absent, 0).unwrap()).await;
    assert_eq!(r, Err(ReadError::NotThere), "not finished");
    let secret = kept.dir.path().join("api.key");
    std::fs::write(&secret, b"absent").unwrap();
    let file = kept.dir.path().join(absent.image.to_string()).join("file");
    std::os::unix::fs::symlink(secret, file).unwrap();
    let r = all(read(&absent, 0).unwrap()).await;
    assert_eq!(r, Err(ReadError::NotThere), "a link");
}

/// What will not be a finished upload when it is asked for again is said to be none, at once: the file
/// that an earlier version made in the place of the list, and one whose part is not as listed.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_no_retry_mends_is_not_there() {
    type Change = fn(&std::path::Path);
    let changes: [(&str, Change); 3] = [
        ("one file", |d| {
            std::fs::write(d.join("file"), bytes(1)).unwrap();
        }),
        ("a part cut", |d| {
            std::fs::write(d.join("part-00001"), b"abc").unwrap();
        }),
        ("a part gone", |d| {
            std::fs::remove_file(d.join("part-00001")).unwrap();
        }),
    ];
    for (what, change) in changes {
        let kept = Kept::new(&bytes(1)).await;
        let dir = ChannelDir::default();
        let server = uploads::Server::new(kept.uploads.clone());
        let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
        change(&kept.dir.path().join(kept.recorded.image.to_string()));
        let reading = reader(&dir, quick()).read(kept.recorded.clone(), 0, u64::MAX);
        let r = all(reading.unwrap()).await;
        assert_eq!(r, Err(ReadError::NotThere), "{what}");
    }
}

/// What the record does not say is never given as the whole: a file of another size is not
/// begun, and one of another content lacks its end.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_is_not_its_record_s_is_never_given_whole() {
    let data = bytes(1);
    let kept = Kept::new(&data).await;
    let dir = ChannelDir::default();
    let server = uploads::Server::new(kept.uploads.clone());
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let reader = reader(&dir, quick());
    for size in [data.len() as u64 - 1, data.len() as u64 + 1] {
        let other = Recorded {
            size,
            ..kept.recorded.clone()
        };
        let mut reading = reader.read(other, 0, u64::MAX).unwrap();
        assert_eq!(reading.next().await, Some(Err(ReadError::Size)));
        // Asked again after its error, it does not say that all was given.
        assert_eq!(reading.next().await, Some(Err(ReadError::Broken)));
    }
    let other = Recorded {
        checksum: Checksum::Sha512("ab".repeat(64)),
        ..kept.recorded.clone()
    };
    let mut reading = reader.read(other, 0, u64::MAX).unwrap();
    assert_eq!(reading.next().await.unwrap().unwrap().len(), UPLOAD_CHUNK);
    assert_eq!(reading.next().await, Some(Err(ReadError::Checksum)));
    assert_eq!(reading.next().await, Some(Err(ReadError::Broken)));
    // Nor when nothing was to be given.
    let empty = Recorded {
        size: 0,
        ..kept.recorded.clone()
    };
    let mut reading = reader.read(empty, 0, u64::MAX).unwrap();
    assert_eq!(reading.next().await, Some(Err(ReadError::Checksum)));
    assert_eq!(reading.next().await, Some(Err(ReadError::Broken)));
}

type Said = mpsc::Receiver<Result<v1::FinishedPart, Status>>;

/// An uploads' server that says what the test does, for each call its offset.
struct Scripted<F>(F);

#[tonic::async_trait]
impl<F: Fn(u64) -> Said + Send + Sync + 'static> v1::uploads_server::Uploads for Scripted<F> {
    type FinishedStream = ReceiverStream<Result<v1::FinishedPart, Status>>;

    async fn finished(
        &self,
        r: Request<v1::FinishedRequest>,
    ) -> Result<Response<Self::FinishedStream>, Status> {
        let said = (self.0)(r.into_inner().offset);
        Ok(Response::new(ReceiverStream::new(said)))
    }
}

fn scripted(dir: &ChannelDir, says: impl Fn(u64) -> Said + Send + Sync + 'static) -> Running {
    let service = v1::uploads_server::UploadsServer::new(Scripted(says));
    serve_script(
        dir,
        UPLOADS_SOCKET,
        crate::local::builder(64).add_service(service),
    )
}

fn opening(size: u64) -> v1::finished_part::Part {
    v1::finished_part::Part::Opening(v1::Opening { size })
}

/// A call that says `parts`, then ends, or then says nothing more (`open`).
fn says(parts: Vec<v1::finished_part::Part>, open: bool) -> Said {
    let (tx, rx) = mpsc::channel(parts.len() + 1);
    for p in parts {
        tx.try_send(Ok(v1::FinishedPart { part: Some(p) })).unwrap();
    }
    if open {
        tokio::spawn(async move { tx.closed().await });
    }
    rx
}

/// E14: a server that sends more than the record's size is cut there.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_stream_longer_than_its_record_is_cut() {
    use v1::finished_part::Part::Data;
    let data = bytes(1);
    let size = data.len() as u64;
    let dir = ChannelDir::default();
    let first = data[..UPLOAD_CHUNK].to_vec();
    let mut rest = data[UPLOAD_CHUNK..].to_vec();
    rest.resize(UPLOAD_CHUNK, 9);
    let _running = scripted(&dir, move |_| {
        let more = Data(vec![9; UPLOAD_CHUNK]);
        let parts = vec![
            opening(size),
            Data(first.clone()),
            Data(rest.clone()),
            more.clone(),
            more,
        ];
        says(parts, false)
    });
    let read = reader(&dir, quick()).read(recorded(&data), 0, size);
    assert!(all(read.unwrap()).await.unwrap() == data);
}

/// A server that ends early, says nothing, or sends a byte at a time gives no part as the whole:
/// it is asked again at the offset reached, and no longer than its time without a new byte.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_does_not_go_on_ends_as_broken() {
    use v1::finished_part::Part::Data;
    let data = bytes(1);
    let size = data.len() as u64;
    let timing = uploads::Timing {
        silent_after: Duration::from_millis(100),
        ask_for: Duration::from_millis(500),
        ..quick()
    };
    for (what, then, open) in [
        ("ends", None, false),
        ("is silent", None, true),
        ("trickles", Some(Data(vec![1])), true),
        ("sends nothing", Some(Data(vec![])), true),
        ("opens again", Some(opening(size)), true),
    ] {
        let dir = ChannelDir::default();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (seen, first) = (asked.clone(), data[..UPLOAD_CHUNK].to_vec());
        let _running = scripted(&dir, move |offset| {
            seen.lock().unwrap().push(offset);
            let mut parts = vec![opening(size)];
            if offset == 0 {
                parts.push(Data(first.clone()));
            }
            parts.extend(then.clone());
            says(parts, open)
        });
        let read = reader(&dir, timing).read(recorded(&data), 0, size);
        let mut reading = read.unwrap();
        assert_eq!(reading.next().await.unwrap().unwrap().len(), UPLOAD_CHUNK);
        let next = timeout(SOON, reading.next()).await.expect(what);
        assert_eq!(next, Some(Err(ReadError::Broken)), "{what}");
        let asked = asked.lock().unwrap();
        assert_eq!(asked[0], 0, "{what}");
        assert!(asked.len() > 1, "{what}: {asked:?}");
        let on = asked[1..].iter().all(|o| *o == UPLOAD_CHUNK as u64);
        assert!(on, "{what}: {asked:?}");
    }
}

/// A server that takes the connection and says nothing at all is silent, not busy: it is given up
/// in the time of a break, not in that of the wait for a place.
#[tokio::test(flavor = "multi_thread")]
async fn an_uploads_server_that_never_answers_is_not_waited_for_as_a_place() {
    let dir = ChannelDir::default();
    // Bound, and never served.
    let _silent = dir.bind(UPLOADS_SOCKET, None);
    let timing = uploads::Timing {
        silent_after: Duration::from_millis(100),
        ask_for: Duration::from_millis(500),
        ..quick()
    };
    let read = reader(&dir, timing).read(recorded(b"abc"), 0, 3);
    assert_eq!(all(read.unwrap()).await, Err(ReadError::Broken));
}

/// E16: the program that keeps the upload restarts in the middle of a read: the read goes on at
/// its offset and its caller sees one stream; without that program for too long, it ends.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_read_goes_on_at_its_offset_after_a_restart() {
    let data = bytes(12);
    let kept = Kept::new(&data).await;
    let dir = ChannelDir::default();
    let serve = || {
        let server = uploads::Server::new(kept.uploads.clone());
        serve_uploads(server, dir.bind(UPLOADS_SOCKET, None))
    };
    let running = serve();
    let reader = reader(&dir, quick());
    let mut reading = reader.read(kept.recorded.clone(), 0, u64::MAX).unwrap();
    let mut got = Vec::new();
    for _ in 0..2 {
        got.extend(reading.next().await.unwrap().unwrap());
    }
    running.stop().await;
    let later = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        serve()
    };
    let (running, rest) = tokio::join!(later, all(reading));
    got.extend(rest.unwrap());
    assert!(got == data);

    let mut reading = reader.read(kept.recorded.clone(), 0, u64::MAX).unwrap();
    reading.next().await.unwrap().unwrap();
    running.stop().await;
    assert_eq!(all(reading).await, Err(ReadError::Broken));
}

/// `reads` reads under way, each of which gave its first chunk and is not read further.
async fn hold(reader: &Reader, upload: &Recorded, reads: usize) -> Vec<Reading> {
    let mut held = Vec::new();
    for _ in 0..reads {
        let mut r = reader.read(upload.clone(), 0, u64::MAX).unwrap();
        r.next().await.unwrap().unwrap();
        held.push(r);
    }
    held
}

/// E16a: a ninth stream waits for a place and is not refused; one that waited too long is. The
/// reader asks for at most [`MAX_READS`] at once: one more waits too, without asking.
#[tokio::test(flavor = "multi_thread")]
async fn a_ninth_upload_stream_waits_for_a_place() {
    let data = bytes(8);
    let kept = Kept::new(&data).await;
    let dir = ChannelDir::default();
    let server = uploads::Server::new(kept.uploads.clone());
    let running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let first = reader(&dir, quick());
    let mut held = hold(&first, &kept.recorded, MAX_STREAMS).await;
    let mut ninth = first.read(kept.recorded.clone(), 0, u64::MAX).unwrap();
    // Longer than it asks again without an answer: the wait for a place is not counted.
    let waits = timeout(Duration::from_secs(3), ninth.next()).await;
    assert!(waits.is_err(), "it did not wait");
    drop(held.pop());
    assert!(all(ninth).await.unwrap() == data);

    held.extend(hold(&first, &kept.recorded, 1).await);
    // Asked, it would have no answer (the server takes no more calls) and end as broken.
    let timing = uploads::Timing {
        silent_after: Duration::from_millis(300),
        ask_for: Duration::from_millis(600),
        ..quick()
    };
    let full = reader(&dir, timing);
    let read = || full.read(kept.recorded.clone(), 0, u64::MAX).unwrap();
    let waiting: Vec<_> = (0..MAX_READS).map(|_| read()).collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut over = read();
    let waits = timeout(Duration::from_secs(3), over.next()).await;
    assert!(waits.is_err(), "it did not wait");
    drop((waiting, held));
    assert!(all(over).await.unwrap() == data);
    running.stop().await;

    let timing = uploads::Timing {
        place_within: Duration::from_millis(200),
        ..quick()
    };
    let server = uploads::Server::new(kept.uploads.clone()).with_timing(timing);
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let second = reader(&dir, quick());
    let _held = hold(&second, &kept.recorded, MAX_STREAMS).await;
    let r = all(second.read(kept.recorded.clone(), 0, u64::MAX).unwrap()).await;
    assert_eq!(r, Err(ReadError::Busy));
}

/// Nodes slower than every time between the programs: their streams go on, and meanwhile they
/// hold no place, so that a ninth is served.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_node_does_not_end_its_upload_stream() {
    // More than waits between the two sides.
    let data = bytes(12);
    let kept = Kept::new(&data).await;
    let dir = ChannelDir::default();
    // The times are for what the two programs do, which takes long on a busy machine: 8 chunks at
    // once took half a second there. The nodes are slower than all of them.
    let timing = uploads::Timing {
        chunk_within: Duration::from_millis(500),
        silent_after: Duration::from_secs(3),
        ask_for: Duration::from_secs(5),
        ..quick()
    };
    let slower = timing.ask_for + Duration::from_secs(1);
    let server = uploads::Server::new(kept.uploads.clone()).with_timing(timing);
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let reader = reader(&dir, timing);
    let slow = hold(&reader, &kept.recorded, MAX_STREAMS).await;
    // Nothing is taken from the eight meanwhile: were their places not free, this would never end.
    let ninth = reader.read(kept.recorded.clone(), 0, u64::MAX).unwrap();
    assert!(all(ninth).await.unwrap() == data);
    let mut nodes = tokio::task::JoinSet::new();
    for mut reading in slow {
        nodes.spawn(async move {
            let mut got = UPLOAD_CHUNK;
            // At its first chunk, and once more with another call under way.
            for pause_at in [1, 7] {
                while got < pause_at * UPLOAD_CHUNK {
                    got += reading.next().await.unwrap().unwrap().len();
                }
                tokio::time::sleep(slower).await;
            }
            while let Some(d) = reading.next().await {
                got += d.unwrap().len();
            }
            got
        });
    }
    while let Some(got) = nodes.join_next().await {
        assert_eq!(got.unwrap(), data.len());
    }
}

/// A caller that takes nothing for too long is given up, and is not told it had the whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_takes_nothing_is_given_up() {
    let data = bytes(5);
    let kept = Kept::new(&data).await;
    let dir = ChannelDir::default();
    let server = uploads::Server::new(kept.uploads.clone());
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let timing = uploads::Timing {
        node_within: Duration::from_millis(100),
        ..quick()
    };
    let read = reader(&dir, timing).read(kept.recorded.clone(), 0, u64::MAX);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(all(read.unwrap()).await, Err(ReadError::Broken));
}

/// The place of a read given up is free at once, though its caller never asks why it ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_given_up_has_no_place() {
    let kept = Kept::new(&bytes(3)).await;
    let dir = ChannelDir::default();
    let server = uploads::Server::new(kept.uploads.clone());
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let timing = uploads::Timing {
        node_within: Duration::from_secs(3),
        ..quick()
    };
    let reader = reader(&dir, timing);
    let began = Instant::now();
    // Each has its place once it gave a chunk.
    let _held = hold(&reader, &kept.recorded, MAX_READS).await;
    let mut next = reader.read(kept.recorded.clone(), 0, u64::MAX).unwrap();
    // Were the places not given back, it would never come: this only ends the test then.
    let first = timeout(SOON * 2, next.next()).await;
    assert!(first.expect("still held").unwrap().is_ok());
    assert!(began.elapsed() >= timing.node_within, "not held at all");
}

/// The wait for a turn has no limit, unlike the one for a place: a node's last image is read
/// however long the ones before it took.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_that_comes_after_the_wait_for_a_place_is_still_used() {
    let kept = Kept::new(b"abc").await;
    let dir = ChannelDir::default();
    let server = uploads::Server::new(kept.uploads.clone());
    let _running = serve_uploads(server, dir.bind(UPLOADS_SOCKET, None));
    let timing = uploads::Timing {
        place_within: Duration::from_millis(100),
        ..quick()
    };
    let turn = Arc::new(tokio::sync::Semaphore::new(1));
    let before = turn.clone().acquire_owned().await.unwrap();
    let reader = reader(&dir, timing);
    let read = reader.read_in_turn(kept.recorded.clone(), 0, u64::MAX, turn);
    let mut read = read.unwrap();
    // Past all that a read waits for a place.
    let long = timing.place_within + uploads::MARGIN + Duration::from_secs(1);
    let waits = timeout(long, read.next()).await;
    assert!(waits.is_err(), "it did not wait: {waits:?}");
    drop(before);
    assert_eq!(all(read).await.unwrap(), b"abc");
}
