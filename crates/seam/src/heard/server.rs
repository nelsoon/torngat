//! The liveness stream's server: the serving program's side (`Heard.Listen`).

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use torngat_proto::heard::{MAX_NODES, REPLACED, v1};
use uuid::Uuid;

use super::{TIMING, Table, Timing, stamp};
use crate::local::{self, warns};
use crate::server::{RELEASE, Socket};

/// The serving program's side of the liveness stream: its table.
pub struct Server {
    table: Arc<dyn Table>,
    timing: Timing,
    /// The release the call must name: [`RELEASE`].
    release: &'static str,
    /// The number of the last call: a newer one replaces the older.
    calls: tokio::sync::watch::Sender<u64>,
    /// When a call last read the whole table ([`Timing::open_every`]).
    read: Mutex<Option<Instant>>,
    stopping: tokio::sync::watch::Sender<bool>,
    /// When a call ended at a gap was last warned of.
    warned_gap: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    /// A server of `table`.
    pub fn new(table: Arc<dyn Table>) -> Self {
        Self {
            table,
            timing: TIMING,
            release: RELEASE,
            calls: tokio::sync::watch::Sender::default(),
            read: Mutex::new(None),
            stopping: tokio::sync::watch::Sender::new(false),
            warned_gap: Mutex::new(None),
        }
    }

    /// The same, with `timing` in place of [`TIMING`] (tests).
    #[cfg(any(test, feature = "test-util"))]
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

    /// Serves `socket` (bound with [`Socket::bind_named`] and [`super::SOCKET_NAME`] for the
    /// scheduling program's user) until `stop` completes: then its call ends, every connection is
    /// cut, and its socket's file is removed (if it is still this server's).
    pub async fn serve(
        self,
        socket: Socket,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), tonic::transport::Error> {
        let stopping = self.stopping.clone();
        let gate = local::Gate {
            names: super::NAMES,
            release: self.release,
        };
        let service =
            v1::heard_server::HeardServer::with_interceptor(Listens(Arc::new(self)), gate);
        let router = local::builder(4).add_service(service);
        local::serve(socket, router, stopping, stop).await
    }

    /// Waits until the whole table may be read again: one reading each [`Timing::open_every`], for
    /// however many calls. A call replaced while it waits reads nothing and holds up no other.
    async fn may_read(&self) {
        loop {
            let wait = {
                let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
                let wait = read.map_or(std::time::Duration::ZERO, |r| {
                    self.timing.open_every.saturating_sub(r.elapsed())
                });
                if wait.is_zero() {
                    *read = Some(Instant::now());
                    return;
                }
                wait
            };
            tokio::time::sleep(wait).await;
        }
    }
}

/// The `Heard` service.
struct Listens(Arc<Server>);

/// The batch of `nodes` (at most [`MAX_NODES`]), stamped now.
fn batch(nodes: &[(Uuid, Instant)]) -> v1::Hears {
    v1::Hears {
        message: Some(v1::hears::Message::Nodes(v1::Nodes {
            sent: stamp(Instant::now()),
            nodes: nodes
                .iter()
                .map(|(id, at)| v1::Node {
                    id: id.as_bytes().to_vec(),
                    heard: stamp(*at),
                })
                .collect(),
        })),
    }
}

/// Why a call's answers ended.
enum Down {
    /// The transport did not take a message in time.
    NotTaken,
    /// The call is gone.
    Gone,
    /// The table cannot tell since when it listens, or tells another time than at the opening.
    Gap,
}

/// `Ok` while `table` has listened since `opened` without a break ([`Table::since`]).
fn unbroken(table: &dyn Table, opened: Instant) -> Result<(), Down> {
    (table.since() == Some(opened))
        .then_some(())
        .ok_or(Down::Gap)
}

/// Sends `message`, if the transport takes it within `within`.
async fn send(
    tx: &mpsc::Sender<Result<v1::Hears, Status>>,
    message: v1::Hears,
    within: std::time::Duration,
) -> Result<(), Down> {
    match tokio::time::timeout(within, tx.send(Ok(message))).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(Down::Gone),
        Err(_) => Err(Down::NotTaken),
    }
}

/// Sends `nodes` in batches of at most [`MAX_NODES`]; one empty batch if there are none.
async fn send_nodes(
    tx: &mpsc::Sender<Result<v1::Hears, Status>>,
    nodes: &[(Uuid, Instant)],
    within: std::time::Duration,
) -> Result<(), Down> {
    if nodes.is_empty() {
        return send(tx, batch(&[]), within).await;
    }
    for chunk in nodes.chunks(MAX_NODES) {
        send(tx, batch(chunk), within).await?;
    }
    Ok(())
}

impl Server {
    /// What a call answers on `tx`: `opening`, the whole table (no sooner than
    /// [`Server::may_read`] lets it), `opened`, then a batch every [`Timing::batch_every`], each
    /// built once the last one was taken. The table is asked since when it listens before it is
    /// read for the opening, and again after each reading and before `opened`: a gap ends the
    /// call before anything read after it is sent as heard without one.
    async fn down(&self, tx: mpsc::Sender<Result<v1::Hears, Status>>) -> Down {
        let marker = |m| v1::Hears { message: Some(m) };
        let (table, within) = (&*self.table, self.timing.take_within);
        let sent = async {
            use v1::hears::Message;
            let since = table.since().ok_or(Down::Gap)?;
            send(&tx, marker(Message::Opening(v1::Unit {})), within).await?;
            self.may_read().await;
            let (all, mut mark) = table.heard_after(0);
            send_nodes(&tx, &all, within).await?;
            unbroken(table, since)?;
            send(&tx, marker(Message::Opened(v1::Unit {})), within).await?;
            let mut every = tokio::time::interval(self.timing.batch_every);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            every.tick().await;
            loop {
                every.tick().await;
                let (heard, after) = table.heard_after(mark);
                mark = after;
                unbroken(table, since)?;
                send_nodes(&tx, &heard, within).await?;
            }
        };
        match sent.await {
            Ok(()) => Down::Gone,
            Err(d) => d,
        }
    }
}

#[tonic::async_trait]
impl v1::heard_server::Heard for Listens {
    type ListenStream = ReceiverStream<Result<v1::Hears, Status>>;

    /// One call, in place of the one open: its head is answered at once and a task holds it until
    /// it ends (the table's side ends it, the scheduling program goes away, a newer call replaces
    /// it, `ABORTED`, or the server stops).
    async fn listen(
        &self,
        _: Request<v1::ListenRequest>,
    ) -> Result<Response<Self::ListenStream>, Status> {
        let server = self.0.clone();
        let mut call = 0;
        server.calls.send_modify(|c| {
            *c += 1;
            call = *c;
        });
        let (tx, rx) = mpsc::channel(1);
        let mut calls = server.calls.subscribe();
        let mut stopping = server.stopping.subscribe();
        tokio::spawn(async move {
            let ended = tx.clone();
            let status = tokio::select! {
                d = server.down(tx) => match d {
                    Down::NotTaken => {
                        tracing::warn!("the scheduling program took no message of its liveness \
                            stream in time: the stream is ended");
                        None
                    }
                    Down::Gone => None,
                    Down::Gap => {
                        if warns(&server.warned_gap) {
                            tracing::warn!("heartbeats may be missed: the scheduling program gets \
                                no liveness stream until none is (said at most once a minute)");
                        }
                        Some(Status::unavailable("heartbeats may be missed: call again"))
                    }
                },
                () = ended.closed() => None,
                _ = calls.wait_for(|c| *c != call) => Some(Status::aborted(REPLACED)),
                _ = stopping.wait_for(|s| *s) => None,
            };
            // Sent, so that a replaced client knows it was (and does not call again), if its
            // reader takes it in time.
            if let Some(s) = status {
                let _ = tokio::time::timeout(server.timing.take_within, ended.send(Err(s))).await;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
