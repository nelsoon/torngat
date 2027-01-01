//! The local channel's tests (#571 AS-4), over real sockets. Times are the running program's
//! unless a test is about one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod on_nodes;
mod uploads;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Router;
use tonic::{Request, Response, Status};
use torngat_api::Name;
use torngat_proto::console::{CHUNK, MAX_OUTPUT, v1};

use super::consoles::{
    Answer, Client, Consoles, Cut, InstancePath, MAX_OUTPUTS, MAX_SESSIONS, Refused, Session,
};
use super::{CONSOLE_SOCKET, consoles};
use crate::server::Socket;
use crate::testing::ChannelDir;

const SOON: Duration = Duration::from_secs(10);

/// A server's task, stopped by [`Running::stop`] or when dropped.
struct Running {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Running {
    fn of<F>(serve: impl FnOnce(oneshot::Receiver<()>) -> F) -> Self
    where
        F: Future<Output = Result<(), tonic::transport::Error>> + Send + 'static,
    {
        let (stop, stopped) = oneshot::channel();
        Self {
            stop,
            task: tokio::spawn(serve(stopped)),
        }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        timeout(SOON, self.task).await.unwrap().unwrap().unwrap();
    }
}

async fn stopped(stop: oneshot::Receiver<()>) {
    let _ = stop.await;
}

fn serve_consoles(server: consoles::Server, socket: Socket) -> Running {
    Running::of(|stop| server.serve(socket, stopped(stop)))
}

/// Serves `router` at the socket `name`: a server that says what a test does.
fn serve_script(dir: &ChannelDir, name: &str, router: Router) -> Running {
    let socket = dir.bind(name, None);
    let stopping = tokio::sync::watch::Sender::new(false);
    Running::of(|stop| crate::local::serve(socket, router, stopping, stopped(stop)))
}

fn path(instance: &str) -> InstancePath {
    let n = |s| Name::new(s).unwrap();
    InstancePath {
        org: n("acme"),
        project: n("web"),
        instance: n(instance),
        uid: None,
    }
}

/// The node's side of a session: what was typed comes out, what the guest writes goes in.
struct NodeSide {
    typed: mpsc::Receiver<Vec<u8>>,
    shows: mpsc::Sender<Vec<u8>>,
}

/// Consoles of a node the test plays: each session opened is handed to the test.
struct Played {
    opened: mpsc::UnboundedSender<NodeSide>,
    /// What an output answers; `None`: nothing, ever.
    output: Option<Vec<u8>>,
    asked: Arc<AtomicUsize>,
}

impl Consoles for Played {
    fn output(&self, _: InstancePath, _: u32) -> Answer<'_, Vec<u8>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            match &self.output {
                Some(o) => Ok(o.clone()),
                None => std::future::pending().await,
            }
        })
    }

    fn open(&self, of: InstancePath, _: bool) -> Answer<'_, Session> {
        Box::pin(async move {
            match of.instance.as_str() {
                "taken" => return Err(Refused::Taken),
                "silent" => std::future::pending().await,
                _ => {}
            }
            let (input, typed) = mpsc::channel(1);
            let (shows, output) = mpsc::channel(1);
            self.opened.send(NodeSide { typed, shows }).unwrap();
            let cut = match of.instance.as_str() {
                "lost" => Cut::unless_the_node_ends_it(),
                _ => Cut::default(),
            };
            Ok(Session { input, output, cut })
        })
    }
}

/// A console server on a new socket, its client, and the sessions its node is asked for.
struct Channel {
    dir: ChannelDir,
    server: Running,
    client: Client,
    opened: mpsc::UnboundedReceiver<NodeSide>,
    asked: Arc<AtomicUsize>,
}

fn channel(output: Option<Vec<u8>>, timing: consoles::Timing) -> Channel {
    let dir = ChannelDir::default();
    let (tx, opened) = mpsc::unbounded_channel();
    let asked = Arc::new(AtomicUsize::new(0));
    let played = Played {
        opened: tx,
        output,
        asked: asked.clone(),
    };
    let server = consoles::Server::new(Arc::new(played)).with_timing(timing);
    Channel {
        server: serve_consoles(server, dir.bind(CONSOLE_SOCKET, None)),
        client: Client::new(&dir.config(CONSOLE_SOCKET)).with_timing(timing),
        opened,
        asked,
        dir,
    }
}

impl Channel {
    async fn session(&mut self) -> (Session, NodeSide) {
        let session = self.client.open(&path("vm-1"), true).await.unwrap();
        (session, self.opened.recv().await.unwrap())
    }
}

/// That `rx` closes soon.
async fn closes<T>(rx: &mut mpsc::Receiver<T>, what: &str) {
    let closed = timeout(SOON, async { while rx.recv().await.is_some() {} }).await;
    assert!(closed.is_ok(), "still open: {what}");
}

/// Asks `call` of a socket bound for another user, of one whose server is not the user expected,
/// of a link to a good one, and of one with another mode; the answer of each, and at last that of
/// the good one.
async fn at_wrong_sockets<T, F>(
    name: &str,
    serve: impl Fn(Socket) -> Running,
    call: impl Fn(super::Config) -> F,
) -> (Vec<T>, T)
where
    F: Future<Output = T>,
{
    let me = rustix::process::geteuid().as_raw();
    let mut wrong = Vec::new();
    let dir = ChannelDir::default();
    let other = serve(dir.bind(name, Some(me + 1)));
    let config = dir.config(name);
    wrong.push(call(config.clone()).await);
    // Closed before a byte is read.
    let mut raw = tokio::net::UnixStream::connect(&config.path).await.unwrap();
    let mut byte = [0; 1];
    let read = tokio::io::AsyncReadExt::read(&mut raw, &mut byte);
    let read = timeout(SOON, read).await.expect("closed at once");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    other.stop().await;

    let good = serve(dir.bind(name, None));
    let mut expects_another = config.clone();
    expects_another.server_uid = me + 1;
    wrong.push(call(expects_another).await);
    let link = config.path.with_file_name("link.sock");
    std::os::unix::fs::symlink(&config.path, &link).unwrap();
    let mut linked = config.clone();
    linked.path = link;
    wrong.push(call(linked).await);
    let mode = |m| {
        let p = std::os::unix::fs::PermissionsExt::from_mode(m);
        std::fs::set_permissions(&config.path, p).unwrap();
    };
    mode(0o666);
    wrong.push(call(config.clone()).await);
    mode(0o660);
    let right = call(config).await;
    good.stop().await;
    (wrong, right)
}

/// The client checks the socket's owner and who answers there each on its own: with one user
/// here, each is asked for another in turn.
#[tokio::test]
async fn a_socket_s_owner_and_who_answers_are_each_checked() {
    let me = rustix::process::geteuid().as_raw();
    let dir = ChannelDir::default();
    let _bound = dir.bind(CONSOLE_SOCKET, None);
    let path = dir.config(CONSOLE_SOCKET).path;
    for (owner, server, good) in [(me, me, true), (me + 1, me, false), (me, me + 1, false)] {
        let stream = super::dial(&path, owner, server).await.unwrap();
        assert_eq!(stream.is_some(), good, "owner {owner}, server {server}");
    }
}

/// The server admits one user, and the client uses only a socket of the expected program's: its
/// owner, its mode, no link, and who answers. (Both real users: the lab's.)
#[tokio::test(flavor = "multi_thread")]
async fn the_console_socket_admits_only_the_customers_user() {
    let asked = Arc::new(AtomicUsize::new(0));
    let serve = |socket| {
        let played = Played {
            opened: mpsc::unbounded_channel().0,
            output: Some(b"login:".to_vec()),
            asked: asked.clone(),
        };
        serve_consoles(consoles::Server::new(Arc::new(played)), socket)
    };
    let call = |config| async move { Client::new(&config).output(&path("vm-1"), 100).await };
    let (wrong, right) = at_wrong_sockets(CONSOLE_SOCKET, serve, call).await;
    assert_eq!(wrong, vec![Err(Refused::Unreachable); 4]);
    assert_eq!(right.unwrap(), b"login:");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "asked through a wrong one");
}

/// Another release is refused before a call is served.
#[tokio::test(flavor = "multi_thread")]
async fn another_release_of_the_channel_is_refused() {
    let dir = ChannelDir::default();
    let asked = Arc::new(AtomicUsize::new(0));
    let played = Played {
        opened: mpsc::unbounded_channel().0,
        output: Some(vec![]),
        asked: asked.clone(),
    };
    let server = consoles::Server::new(Arc::new(played)).with_release("0.0.1");
    let _console = serve_consoles(server, dir.bind(CONSOLE_SOCKET, None));
    let client = Client::new(&dir.config(CONSOLE_SOCKET));
    let r = client.output(&path("vm-1"), 100).await;
    assert_eq!(r, Err(Refused::Unreachable));
    let r = client.open(&path("vm-1"), true).await;
    assert_eq!(r.unwrap_err(), Refused::Unreachable);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// Input, output and the end of the log cross; a refusal comes back as what it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_console_crosses_the_channel() {
    let log: Vec<u8> = (0..MAX_OUTPUT).map(|i| (i % 251) as u8).collect();
    let mut c = channel(Some(log.clone()), consoles::TIMING);
    let read = c.client.output(&path("vm-1"), MAX_OUTPUT).await;
    assert!(read.unwrap() == log);
    // More than was asked is no answer.
    let read = c.client.output(&path("vm-1"), MAX_OUTPUT - 1).await;
    assert_eq!(read, Err(Refused::Failed));
    let r = c.client.open(&path("taken"), true).await;
    assert_eq!(r.unwrap_err(), Refused::Taken);

    let (mut session, mut node) = c.session().await;
    let piece = vec![7; CHUNK];
    session.input.send(piece.clone()).await.unwrap();
    assert_eq!(node.typed.recv().await.unwrap(), piece);
    node.shows.send(piece.clone()).await.unwrap();
    assert_eq!(session.output.recv().await.unwrap(), piece);
}

/// A session ends on both sides when the node ends it, when the client drops it, when the
/// node-facing program stops (within its second), and when the customers' program is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_console_ends_on_both_sides_when_either_ends() {
    let mut c = channel(None, consoles::TIMING);
    let (mut session, node) = c.session().await;
    drop(node);
    closes(&mut session.output, "the node ended it").await;

    let (session, mut node) = c.session().await;
    drop(session);
    closes(&mut node.typed, "the client dropped it").await;
    timeout(SOON, node.shows.closed()).await.unwrap();

    // One half is enough.
    let (session, mut node) = c.session().await;
    drop(session.input);
    closes(&mut node.typed, "the client closed its input").await;

    let (mut session, mut node) = c.session().await;
    let began = Instant::now();
    c.server.stop().await;
    closes(&mut session.output, "the server stopped").await;
    closes(&mut node.typed, "the server stopped, the node's side").await;
    // The stop limit of a serving program is 5 s; the channel takes at most one of them.
    assert!(began.elapsed() < Duration::from_secs(3), "{began:?}");
    let r = c.client.open(&path("vm-1"), true).await;
    assert_eq!(r.unwrap_err(), Refused::Unreachable, "nobody serves");
    assert!(!c.dir.config(CONSOLE_SOCKET).path.exists());

    // The client's whole program gone: its runtime ends with its connection.
    let mut c = channel(None, consoles::TIMING);
    let config = c.dir.config(CONSOLE_SOCKET);
    let (told, opened) = oneshot::channel();
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let program = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let session = rt.block_on(async { Client::new(&config).open(&path("vm-1"), true).await });
        told.send(()).unwrap();
        ended.recv().unwrap();
        rt.shutdown_background();
        drop(session);
    });
    opened.await.unwrap();
    let mut node = c.opened.recv().await.unwrap();
    end.send(()).unwrap();
    closes(&mut node.typed, "the customers' program is gone").await;
    program.join().unwrap();
}

/// Whose end it was is known once a session is closed: not cut when the node ended it, with what it
/// showed before; cut when the node-facing program lost the node; cut when that program stops, also
/// when that ended the node's side first or when more was shown than the client has read; and cut when
/// it is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_console_that_is_cut_off_says_so() {
    let mut c = channel(None, consoles::TIMING);
    let (mut session, node) = c.session().await;
    node.shows.send(b"bye".to_vec()).await.unwrap();
    drop(node);
    assert_eq!(session.output.recv().await.unwrap(), b"bye");
    closes(&mut session.output, "the node ended it").await;
    assert!(!session.cut.is_cut(), "the node's own end");

    // The node-facing program lost the node: seen as nothing more is shown, or as nobody takes what is
    // typed.
    for typing in [false, true] {
        let mut session = c.client.open(&path("lost"), true).await.unwrap();
        let NodeSide { typed, shows } = c.opened.recv().await.unwrap();
        shows.send(b"last".to_vec()).await.unwrap();
        let held = if typing {
            drop(typed);
            session.input.send(b"x".to_vec()).await.unwrap();
            Some(shows)
        } else {
            drop(shows);
            None
        };
        assert_eq!(session.output.recv().await.unwrap(), b"last");
        closes(&mut session.output, "the node was lost").await;
        assert!(session.cut.is_cut(), "the node was lost, typing: {typing}");
        drop(held);
    }

    let (mut stopped, _node) = c.session().await;
    let (mut first, its_node) = c.session().await;
    let (mut behind, busy) = c.session().await;
    let full = Duration::from_millis(300);
    while busy.shows.send_timeout(vec![0; CHUNK], full).await.is_ok() {}
    assert!(!stopped.cut.is_cut(), "still open");
    drop(its_node);
    c.server.stop().await;
    for (session, what) in [
        (&mut stopped, "stopped"),
        (&mut first, "the node's side first"),
        (&mut behind, "not read"),
    ] {
        closes(&mut session.output, what).await;
        assert!(session.cut.is_cut(), "{what}");
    }

    let dir = ChannelDir::default();
    let socket_of = dir.config(CONSOLE_SOCKET);
    let (opened, mut nodes) = mpsc::unbounded_channel();
    let played = Played {
        opened,
        output: None,
        asked: Arc::default(),
    };
    // Of one thread: once it is dropped nothing of it runs, as when a program is gone.
    let program = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let socket = {
        let _on = program.enter();
        dir.bind(CONSOLE_SOCKET, None)
    };
    let server = consoles::Server::new(Arc::new(played));
    let (end, ended) = oneshot::channel::<()>();
    std::thread::spawn(move || {
        program.spawn(server.serve(socket, std::future::pending()));
        let _ = program.block_on(ended);
    });
    let client = Client::new(&socket_of);
    let mut session = client.open(&path("vm-1"), true).await.unwrap();
    let _node = nodes.recv().await.unwrap();
    drop(end);
    closes(&mut session.output, "the program is gone").await;
    assert!(session.cut.is_cut(), "gone");
}

/// A session whose node was lost says so also to a client that is behind, and takes nothing more for
/// longer than the time a side has once the other ended (5 s, twice here: for the node's end, which is
/// seen as something is typed, and for the word of it).
#[tokio::test(flavor = "multi_thread")]
async fn a_console_that_is_cut_off_says_so_to_a_client_that_is_behind() {
    let mut c = channel(None, consoles::TIMING);
    let mut session = c.client.open(&path("lost"), true).await.unwrap();
    let node = c.opened.recv().await.unwrap();
    let full = Duration::from_millis(300);
    while node.shows.send_timeout(vec![0; CHUNK], full).await.is_ok() {}
    drop(node);
    session.input.send(b"x".to_vec()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(12)).await;
    closes(&mut session.output, "the node was lost").await;
    assert!(session.cut.is_cut(), "taken for the node's own end");
}

/// What a caller typed before it dropped its session reaches the node.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_typed_before_a_console_was_dropped_arrives() {
    let mut c = channel(None, consoles::TIMING);
    for round in 0..10 {
        let (session, mut node) = c.session().await;
        for i in 0..4 {
            session.input.send(vec![i]).await.unwrap();
        }
        drop(session);
        for i in 0..4 {
            let typed = timeout(SOON, node.typed.recv()).await.unwrap();
            assert_eq!(typed, Some(vec![i]), "round {round}");
        }
        closes(&mut node.typed, "dropped").await;
    }
}

/// What the guest wrote before its node ended the session is read to its end, though the caller
/// types meanwhile: once all of it is on its way, and while the node-facing program still has some.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_shown_before_a_console_ended_is_read() {
    let mut c = channel(None, consoles::TIMING);
    for pieces in [6, 24] {
        let (mut session, NodeSide { typed, shows }) = c.session().await;
        drop(typed);
        tokio::spawn(async move {
            for i in 0..pieces {
                shows.send(vec![i; CHUNK]).await.unwrap();
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        for _ in 0..4 {
            let _ = timeout(SOON, session.input.send(b"x".to_vec())).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for i in 0..pieces {
            let shown = timeout(SOON, session.output.recv()).await.unwrap();
            assert_eq!(shown, Some(vec![i; CHUNK]), "{i} of {pieces}");
        }
        closes(&mut session.output, "the node ended it").await;
    }
}

/// A node that does not answer is given up by the server, for a session and an output, before
/// the client's own longer time.
#[tokio::test(flavor = "multi_thread")]
async fn a_console_that_is_not_answered_is_given_up() {
    let timing = consoles::Timing {
        answer_within: Duration::from_millis(200),
        ..consoles::TIMING
    };
    let mut c = channel(None, timing);
    c.client = Client::new(&c.dir.config(CONSOLE_SOCKET));
    let of = path("silent");
    let r = timeout(SOON, c.client.output(&of, 1)).await;
    assert_eq!(r.expect("given up"), Err(Refused::Unreachable));
    let r = timeout(SOON, c.client.open(&of, true)).await;
    let r = r.expect("given up").unwrap_err();
    assert_eq!(r, Refused::Unreachable);
}

/// A consoles' server whose outputs say what the test does, then end, or say nothing more
/// (`open`).
struct ScriptedOutput {
    parts: Vec<v1::output_part::Part>,
    open: bool,
}

#[tonic::async_trait]
impl v1::consoles_server::Consoles for ScriptedOutput {
    type OutputStream = ReceiverStream<Result<v1::OutputPart, Status>>;
    type SessionStream = ReceiverStream<Result<v1::Shown, Status>>;

    async fn output(
        &self,
        _: Request<v1::OutputRequest>,
    ) -> Result<Response<Self::OutputStream>, Status> {
        let (tx, rx) = mpsc::channel(self.parts.len() + 1);
        for p in &self.parts {
            let part = Some(p.clone());
            tx.try_send(Ok(v1::OutputPart { part })).unwrap();
        }
        if self.open {
            tokio::spawn(async move { tx.closed().await });
        }
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn session(
        &self,
        _: Request<tonic::Streaming<v1::Typed>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        Err(Status::unimplemented("not of this test"))
    }
}

/// An output with fewer or more bytes than it said, or than were asked, is no answer; one with
/// more is not read on.
#[tokio::test(flavor = "multi_thread")]
async fn an_output_that_is_not_as_long_as_it_says_is_no_answer() {
    use v1::output_part::Part::{Data, Size};
    let data = |n| Data(vec![7; n]);
    let cases = [
        (vec![Size(3), data(1), data(2)], false, true),
        (vec![Size(3), data(2)], false, false),
        (vec![Size(3), data(4)], true, false),
        (vec![Size(3), data(2), data(2)], true, false),
        (vec![Size(3), data(3), Size(3)], true, false),
        (vec![Size(101), data(101)], false, false),
        (vec![data(3)], true, false),
        (vec![], false, false),
    ];
    for (case, (parts, open, good)) in cases.into_iter().enumerate() {
        let dir = ChannelDir::default();
        let script = ScriptedOutput { parts, open };
        let service = v1::consoles_server::ConsolesServer::new(script);
        let router = crate::local::builder(4).add_service(service);
        let _running = serve_script(&dir, CONSOLE_SOCKET, router);
        let client = Client::new(&dir.config(CONSOLE_SOCKET));
        let read = client.output(&path("vm-1"), 100).await;
        let want = good.then(|| vec![7; 3]).ok_or(Refused::Failed);
        assert_eq!(read, want, "case {case}");
    }
}

/// Sessions and outputs are bounded over the socket: one more is refused at once, and a place is
/// free again when its session ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_65th_console_is_refused_at_once() {
    let mut c = channel(None, consoles::TIMING);
    let mut open = Vec::new();
    for _ in 0..MAX_SESSIONS {
        open.push(c.session().await);
    }
    // A second connection has no places of its own.
    let second = Client::new(&c.dir.config(CONSOLE_SOCKET));
    for client in [&c.client, &second] {
        let r = timeout(Duration::from_secs(3), client.open(&path("vm-1"), true)).await;
        assert_eq!(r.unwrap().unwrap_err(), Refused::Busy);
    }
    let (session, mut node) = open.pop().unwrap();
    drop(session);
    closes(&mut node.typed, "dropped").await;
    let until = Instant::now() + SOON;
    while c.client.open(&path("vm-1"), true).await.is_err() {
        assert!(Instant::now() < until, "its place is not free again");
    }

    let outputs: Vec<_> = (0..MAX_OUTPUTS)
        .map(|_| {
            let client = c.client.clone();
            tokio::spawn(async move { client.output(&path("vm-1"), 1).await })
        })
        .collect();
    let until = Instant::now() + SOON;
    while c.asked.load(Ordering::SeqCst) < MAX_OUTPUTS {
        assert!(Instant::now() < until, "not asked");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let r = timeout(Duration::from_secs(3), c.client.output(&path("vm-1"), 1)).await;
    assert_eq!(r.unwrap(), Err(Refused::Busy));
    outputs.iter().for_each(tokio::task::JoinHandle::abort);
}

/// Every place but one taken by sessions whose client reads nothing while their guests write
/// without end, or whose nodes take no input: the last session and an output are served, and the
/// server ends the others once a piece was not taken in time (their client would wait on).
#[tokio::test(flavor = "multi_thread")]
async fn a_console_nobody_reads_holds_up_no_other() {
    let timing = consoles::Timing {
        take_within: Duration::from_secs(4),
        ..consoles::TIMING
    };
    let mut c = channel(Some(vec![1; MAX_OUTPUT as usize]), timing);
    c.client = Client::new(&c.dir.config(CONSOLE_SOCKET));
    let mut stuck = Vec::new();
    for i in 1..MAX_SESSIONS {
        let (session, NodeSide { typed, shows }) = c.session().await;
        let (input, showing) = (session.input.clone(), shows.clone());
        // One way each, so that no session ends for the other.
        let sends = match i % 2 {
            0 => showing,
            _ => input,
        };
        let sends = tokio::spawn(async move { while sends.send(vec![0; CHUNK]).await.is_ok() {} });
        stuck.push((session, typed, shows, sends));
    }
    // Their windows are full by now.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let served = async {
        let (mut session, mut node) = c.session().await;
        for _ in 0..50 {
            session.input.send(vec![1; CHUNK]).await.unwrap();
            assert_eq!(node.typed.recv().await.unwrap().len(), CHUNK);
            node.shows.send(vec![2; CHUNK]).await.unwrap();
            assert_eq!(session.output.recv().await.unwrap().len(), CHUNK);
        }
        let read = c.client.output(&path("vm-1"), MAX_OUTPUT).await;
        assert_eq!(read.unwrap().len(), MAX_OUTPUT as usize);
    };
    timeout(Duration::from_secs(2), served).await.unwrap();
    for (_session, _typed, _shows, sends) in stuck {
        timeout(SOON, sends).await.expect("ended").unwrap();
    }
}

/// A piece over 4 KiB, either way, and input of a session that may only watch end the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_piece_over_its_bound_ends_the_console() {
    let mut c = channel(None, consoles::TIMING);
    let (mut session, mut node) = c.session().await;
    session.input.send(vec![0; CHUNK + 1]).await.unwrap();
    closes(&mut session.output, "too much typed").await;
    assert_eq!(node.typed.recv().await, None, "nothing of it passed on");

    let (mut session, node) = c.session().await;
    node.shows.send(vec![0; CHUNK + 1]).await.unwrap();
    assert_eq!(session.output.recv().await, None, "nothing of it passed on");

    let mut session = c.client.open(&path("vm-1"), false).await.unwrap();
    let mut node = c.opened.recv().await.unwrap();
    session.input.send(b"x".to_vec()).await.unwrap();
    closes(&mut session.output, "a watcher typed").await;
    assert_eq!(node.typed.recv().await, None, "a watcher's input passed on");
}

/// A call that names no instance in time ends, and asks nothing of a node; so does one that
/// names what is no name.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_names_nothing_ends() {
    let timing = consoles::Timing {
        open_within: Duration::from_millis(200),
        ..consoles::TIMING
    };
    let mut c = channel(None, timing);
    let (channel, _) = super::connection(&c.dir.config(CONSOLE_SOCKET), 1 << 16, 4);
    let mut raw = v1::consoles_client::ConsolesClient::new(channel);
    let (_silent, rx) = mpsc::channel(1);
    let silent = raw.session(ReceiverStream::new(rx)).await;
    let ended = timeout(SOON, silent.unwrap().into_inner().message()).await;
    let status = ended.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::DeadlineExceeded);

    let bad = v1::Instance {
        project: "web/../..".into(),
        ..path("vm-1").to_wire()
    };
    let short = v1::Instance {
        uid: Some(vec![1; 15]),
        ..path("vm-1").to_wire()
    };
    let (up, rx) = mpsc::channel(1);
    let open = v1::Open {
        instance: Some(bad.clone()),
        may_type: true,
    };
    let message = Some(v1::typed::Message::Open(open));
    up.send(v1::Typed { message }).await.unwrap();
    let named = raw.session(ReceiverStream::new(rx)).await;
    let ended = timeout(SOON, named.unwrap().into_inner().message()).await;
    let status = ended.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    for (instance, max_bytes) in [
        (Some(bad), 1),
        (Some(short), 1),
        (None, 1),
        (Some(path("vm-1").to_wire()), 0),
        (Some(path("vm-1").to_wire()), MAX_OUTPUT + 1),
    ] {
        let r = raw.output(v1::OutputRequest {
            instance,
            max_bytes,
        });
        assert_eq!(r.await.unwrap_err().code(), tonic::Code::InvalidArgument);
    }
    assert!(c.opened.try_recv().is_err(), "a node was asked");
    assert_eq!(c.asked.load(Ordering::SeqCst), 0);
}

/// Nothing of a console's content and no name a client chose is logged, at any level, whatever
/// goes well or wrong.
#[tokio::test]
async fn nothing_of_a_console_is_logged() {
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Logged {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logged = Logged::default();
    let writer = logged.clone();
    // With one subscriber alone, a line first reached on another test's thread would be cached as
    // of no interest, and be lost here.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    // This test's runtime runs on this thread alone, both programs included.
    let _on = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let secret = b"hunter2-content".to_vec();
    let mut c = channel(Some(secret.clone()), consoles::TIMING);
    let named = path("hunter2-name");
    c.client.output(&named, 100).await.unwrap();
    c.client.output(&named, 3).await.unwrap_err();
    let mut session = c.client.open(&named, true).await.unwrap();
    let mut node = c.opened.recv().await.unwrap();
    session.input.send(secret.clone()).await.unwrap();
    assert_eq!(node.typed.recv().await.unwrap(), secret);
    node.shows.send(secret.clone()).await.unwrap();
    assert_eq!(session.output.recv().await.unwrap(), secret);
    session.input.send(secret.repeat(400)).await.unwrap();
    closes(&mut session.output, "too much typed").await;
    c.server.stop().await;
    c.client.output(&named, 100).await.unwrap_err();
    let text = String::from_utf8_lossy(&logged.0.lock().unwrap()).into_owned();
    assert!(text.contains("a console could not be asked for"), "{text}");
    let bytes = format!("{:?}", &secret[..7]);
    let shown = bytes.trim_matches(['[', ']']);
    for what in ["hunter2", shown] {
        let line = text.lines().find(|l| l.contains(what));
        assert_eq!(line, None, "logged");
    }
}
