//! Interactive consoles. QEMU takes one connection on an instance's console: the agent shares it
//! between the sessions on it (one may type, the others watch), connects for the first and
//! closes after the last.
//!
//! The guest's output is always read, whatever the sessions do: a session that falls behind is
//! closed, never the guest held back. Input is written on its own, so a guest that does not read
//! it does not stop its output either.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc};
use tokio::task::JoinHandle;
use torngat_api::Scope;
use uuid::Uuid;

/// A console's byte stream (QEMU's serial socket, or a fake one in tests).
pub trait ConsoleIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> ConsoleIo for T {}

/// Sessions on one console at once.
pub const MAX_SESSIONS: usize = 8;
/// Sessions on a node at once. Each is a stream of the connection to the controller, which has 32:
/// with the 2 reads of uploads (`crate::import`) and the 6 other calls the agent has at once
/// (heartbeat, `Sync`, `Requests`, inventory, renewal, the worker's one report or question) it is
/// 24, so that a heartbeat never waits for a stream.
pub const NODE_SESSIONS: usize = 16;
/// Sessions of one project on a node at once, so that one does not take all of the node's.
pub const PROJECT_SESSIONS: usize = 8;
/// Largest piece of input or output passed on at once.
pub const CHUNK: usize = 4096;
/// Output pieces a session may be behind before it is closed.
const BEHIND: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    #[error("another session types on this console")]
    Taken,
    /// Also when the node or the project has too many.
    #[error("too many console sessions")]
    Full,
    /// The instance has no interactive console (started by an older version).
    #[error("no interactive console: restart the instance")]
    NoConsole,
    #[error("{0}")]
    Failed(String),
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The places of a node's console sessions ([`NODE_SESSIONS`], [`PROJECT_SESSIONS`]).
#[derive(Debug)]
pub struct Places {
    node: Arc<Semaphore>,
    /// By project; `None`: the sessions of instances whose project the node does not know.
    projects: Mutex<HashMap<Option<Scope>, Arc<Semaphore>>>,
}

/// One session's places, given back when dropped.
#[derive(Debug)]
pub struct Place(#[expect(dead_code, reason = "held")] [OwnedSemaphorePermit; 2]);

impl Default for Places {
    fn default() -> Self {
        Self {
            node: Arc::new(Semaphore::new(NODE_SESSIONS)),
            projects: Mutex::default(),
        }
    }
}

impl Places {
    /// A place for a session on an instance of `project`.
    pub fn take(&self, project: Option<Scope>) -> Result<Place, AttachError> {
        let full = |_| AttachError::Full;
        let mut projects = lock(&self.projects);
        projects.retain(|_, p| p.available_permits() < PROJECT_SESSIONS);
        let of = projects
            .entry(project)
            .or_insert_with(|| Arc::new(Semaphore::new(PROJECT_SESSIONS)));
        let of = of.clone().try_acquire_owned().map_err(full)?;
        let node = self.node.clone().try_acquire_owned().map_err(full)?;
        Ok(Place([of, node]))
    }
}

/// The interactive consoles of a node's instances.
#[derive(Debug, Default)]
pub struct Hubs(Mutex<HashMap<Uuid, Weak<Hub>>>);

#[derive(Debug, Default)]
struct Counts {
    sessions: usize,
    writer: bool,
}

#[derive(Debug)]
pub struct Hub {
    /// `None` once the console closed: then its sessions see the end, and new ones connect again.
    out: Arc<Mutex<Option<broadcast::Sender<Bytes>>>>,
    input: mpsc::Sender<Vec<u8>>,
    counts: Mutex<Counts>,
    tasks: [JoinHandle<()>; 2],
}

impl Hub {
    fn open(&self) -> bool {
        lock(&self.out).is_some()
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        // Closes the connection to QEMU.
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// One session on a console. Dropping it leaves the console.
#[derive(Debug)]
pub struct Attached {
    hub: Arc<Hub>,
    pub output: broadcast::Receiver<Bytes>,
    write: bool,
}

impl Attached {
    /// Where typed input goes: `None` if this session only watches.
    pub fn input(&self) -> Option<mpsc::Sender<Vec<u8>>> {
        self.write.then(|| self.hub.input.clone())
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        let mut c = lock(&self.hub.counts);
        c.sessions -= 1;
        if self.write {
            c.writer = false;
        }
    }
}

impl Hubs {
    /// The open console of instance `uid`, if a session is on it.
    fn live(&self, uid: Uuid) -> Option<Arc<Hub>> {
        lock(&self.0)
            .get(&uid)
            .and_then(Weak::upgrade)
            .filter(|h| h.open())
    }

    /// Joins the console of instance `uid`, connecting with `connect` if no session is on it.
    pub async fn attach<F, Fut>(
        &self,
        uid: Uuid,
        write: bool,
        connect: F,
    ) -> Result<Attached, AttachError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Box<dyn ConsoleIo>, AttachError>>,
    {
        // The session that connects takes the receiver made with the console, before its reader
        // runs: what the guest says from then on is not lost (a later subscribe would miss it).
        let (hub, first) = match self.live(uid) {
            Some(h) => (h, None),
            None => {
                let (hub, first) = Hub::start(connect().await?);
                // Another session connected meanwhile: QEMU takes one connection, keep the first.
                match self.live(uid) {
                    Some(h) => (h, None),
                    None => {
                        let mut m = lock(&self.0);
                        m.retain(|_, w| w.strong_count() > 0);
                        m.insert(uid, Arc::downgrade(&hub));
                        (hub, Some(first))
                    }
                }
            }
        };
        let output = match first {
            Some(o) => o,
            None => lock(&hub.out)
                .as_ref()
                .map(broadcast::Sender::subscribe)
                .ok_or_else(|| AttachError::Failed("the console closed".into()))?,
        };
        {
            let mut c = lock(&hub.counts);
            if c.sessions >= MAX_SESSIONS {
                return Err(AttachError::Full);
            }
            if write && c.writer {
                return Err(AttachError::Taken);
            }
            c.sessions += 1;
            c.writer |= write;
        }
        Ok(Attached { hub, output, write })
    }
}

impl Hub {
    /// Connects the console's reader and writer; with the first receiver of its output.
    fn start(io: Box<dyn ConsoleIo>) -> (Arc<Self>, broadcast::Receiver<Bytes>) {
        let (out, first) = broadcast::channel(BEHIND);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(16);
        let (mut r, mut w) = tokio::io::split(io);
        let tx = out.clone();
        let out = Arc::new(Mutex::new(Some(out)));
        let slot = out.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0; CHUNK];
            // No session listening is fine.
            while let Ok(n @ 1..) = r.read(&mut buf).await {
                let _ = tx.send(Bytes::copy_from_slice(&buf[..n]));
            }
            // Sessions see the end once every sender is gone (this one at the end of the task).
            lock(&slot).take();
        });
        let writer = tokio::spawn(async move {
            while let Some(d) = input_rx.recv().await {
                if w.write_all(&d).await.is_err() {
                    return;
                }
            }
        });
        let hub = Hub {
            out,
            input,
            counts: Mutex::default(),
            tasks: [reader, writer],
        };
        (Arc::new(hub), first)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A console that echoes, counting the connections made to it.
    fn echo(
        connects: &AtomicUsize,
    ) -> impl Future<Output = Result<Box<dyn ConsoleIo>, AttachError>> {
        connects.fetch_add(1, Ordering::SeqCst);
        async {
            let (ours, mut guest) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut b = [0; 64];
                while let Ok(n @ 1..) = guest.read(&mut b).await {
                    let _ = guest.write_all(&b[..n]).await;
                }
            });
            Ok(Box::new(ours) as Box<dyn ConsoleIo>)
        }
    }

    #[tokio::test]
    async fn sessions_share_one_connection_and_one_types() {
        let hubs = Hubs::default();
        let n = AtomicUsize::new(0);
        let uid = Uuid::now_v7();
        let mut a = hubs.attach(uid, true, || echo(&n)).await.unwrap();
        let mut w = hubs.attach(uid, false, || echo(&n)).await.unwrap();
        assert!(matches!(
            hubs.attach(uid, true, || echo(&n)).await,
            Err(AttachError::Taken)
        ));
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert!(w.input().is_none());
        a.input().unwrap().send(b"hi".to_vec()).await.unwrap();
        assert_eq!(&a.output.recv().await.unwrap()[..], b"hi");
        assert_eq!(&w.output.recv().await.unwrap()[..], b"hi");
        // The writer left: another may type, on the same connection.
        drop(a);
        let b = hubs.attach(uid, true, || echo(&n)).await.unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 1);
        // All left: the next session connects again.
        drop((w, b));
        let _c = hubs.attach(uid, false, || echo(&n)).await.unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }

    /// A project has 8 sessions on a node, all of them 16, and a session that ends gives its
    /// place back. The instances of unknown projects count as one project's.
    #[test]
    fn a_node_and_a_project_have_so_many_sessions() {
        let places = Places::default();
        let project = |p: &str| {
            Some(Scope::Project {
                org: torngat_api::Name::new("acme").unwrap(),
                project: torngat_api::Name::new(p).unwrap(),
            })
        };
        let full = |p| matches!(places.take(p), Err(AttachError::Full));
        let mut web: Vec<_> = (0..8)
            .map(|_| places.take(project("web")).unwrap())
            .collect();
        assert!(full(project("web")));
        let mut unknown: Vec<_> = (0..8).map(|_| places.take(None).unwrap()).collect();
        assert!(full(None));
        assert!(full(project("db")), "the node has 16");
        unknown.pop();
        assert!(full(project("web")), "the project has 8 still");
        let db = places.take(project("db")).unwrap();
        assert!(full(None), "the node has 16");
        drop(db);
        web.pop();
        unknown.push(places.take(None).unwrap());
        web.push(places.take(project("web")).unwrap());
        assert!(full(project("db")));
    }

    #[tokio::test]
    async fn sessions_are_limited_and_end_with_the_console() {
        let hubs = Hubs::default();
        let uid = Uuid::now_v7();
        let (ours, guest) = tokio::io::duplex(1024);
        let mut io = Some(Box::new(ours) as Box<dyn ConsoleIo>);
        let refuse = || std::future::ready(Err(AttachError::Failed(String::new())));
        let mut first = hubs
            .attach(uid, false, || std::future::ready(Ok(io.take().unwrap())))
            .await
            .unwrap();
        let mut more = vec![];
        for _ in 1..MAX_SESSIONS {
            more.push(hubs.attach(uid, false, refuse).await.unwrap());
        }
        assert!(matches!(
            hubs.attach(uid, false, refuse).await,
            Err(AttachError::Full)
        ));
        // The guest's side closes (QEMU stopped): sessions see the end, a new one connects again.
        drop(guest);
        assert!(first.output.recv().await.is_err());
        let n = AtomicUsize::new(0);
        let _again = hubs.attach(uid, false, || echo(&n)).await.unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    /// What the guest says once the console is connected (a greeting, a prompt) reaches the
    /// session that connected it, even when the console's reader runs at once on another thread
    /// (#139). The window was short: many consoles, from outside the runtime's workers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_first_session_sees_output_from_the_connection_on() {
        let hubs = Hubs::default();
        for _ in 0..1000 {
            let (ours, mut guest) = tokio::io::duplex(64);
            guest.write_all(b"login: ").await.unwrap();
            // Then the console closes: a lost greeting ends the session at once, not after a wait.
            drop(guest);
            let io = Box::new(ours) as Box<dyn ConsoleIo>;
            let connect = || std::future::ready(Ok(io));
            let mut a = hubs.attach(Uuid::now_v7(), false, connect).await.unwrap();
            assert_eq!(&a.output.recv().await.unwrap()[..], b"login: ");
        }
    }

    /// A session that does not read falls behind: the guest is never held back (all it writes is
    /// read), and the session sees its end at its next read (the agent's loop over the output then
    /// closes it), while a session that keeps up goes on.
    #[tokio::test]
    async fn a_session_that_falls_behind_is_closed() {
        let hubs = Hubs::default();
        let uid = Uuid::now_v7();
        let (ours, mut guest) = tokio::io::duplex(CHUNK);
        let mut io = Some(Box::new(ours) as Box<dyn ConsoleIo>);
        let mut slow = hubs
            .attach(uid, false, || std::future::ready(Ok(io.take().unwrap())))
            .await
            .unwrap();
        let refuse = || std::future::ready(Err(AttachError::Failed(String::new())));
        let mut fast = hubs.attach(uid, false, refuse).await.unwrap();
        // Many more pieces than a session may be behind: each one read by the session that keeps
        // up before the guest writes the next, so that each is a piece of its own.
        for _ in 0..4 * BEHIND {
            let wait = std::time::Duration::from_secs(5);
            tokio::time::timeout(wait, guest.write_all(b"x"))
                .await
                .expect("the guest is held back")
                .unwrap();
            let got = tokio::time::timeout(wait, fast.output.recv()).await;
            assert_eq!(
                &got.unwrap().unwrap()[..],
                b"x",
                "the session that keeps up"
            );
        }
        assert!(
            matches!(
                slow.output.recv().await,
                Err(broadcast::error::RecvError::Lagged(_))
            ),
            "the slow session is not told it fell behind"
        );
    }

    #[tokio::test]
    async fn output_flows_while_the_guest_does_not_read_input() {
        let hubs = Hubs::default();
        let uid = Uuid::now_v7();
        // The guest never reads: input fills the pipe.
        let (ours, mut guest) = tokio::io::duplex(64);
        let mut io = Some(Box::new(ours) as Box<dyn ConsoleIo>);
        let mut a = hubs
            .attach(uid, true, || std::future::ready(Ok(io.take().unwrap())))
            .await
            .unwrap();
        let input = a.input().unwrap();
        for _ in 0..4 {
            let _ = input.try_send(vec![b'x'; 64]);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        guest.write_all(b"still here").await.unwrap();
        assert_eq!(&a.output.recv().await.unwrap()[..], b"still here");
    }
}
