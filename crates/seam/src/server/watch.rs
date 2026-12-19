//! A watch's server side (`rpc Watch` in `seam.proto`): the store's watch, its groups sent in
//! order, and the marks that let a client know what was sent.
//!
//! The store queues a write's changes for every watch before the write returns
//! (`torngat_store::Store::watch`). So a mark i is sent only after every group queued for this
//! watch was sent: after a write of this connection is answered (its revision), and after this
//! replica has applied an entry a client asked about (`progress`).

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;

use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tonic::{Status, Streaming};
use torngat_proto::seam::v1::{self, watch_message::Message, watch_request::Request};
use torngat_store::{Event, StoreError, Watch};

use crate::View;
use crate::bounds::CALL_WITHIN;
use crate::wire::Wire;

pub(super) type Sent = mpsc::Sender<Result<v1::WatchMessage, Status>>;

/// Why a watch's task ended: the client gone, or its stream ended with a last message.
struct Ended;

/// One watch's state, from `subscribed` on.
pub(super) struct Task {
    pub(super) watch: Watch,
    pub(super) requests: Streaming<v1::WatchRequest>,
    pub(super) tx: Sent,
    /// The revision of this connection's last write answered.
    pub(super) written: watch::Receiver<u64>,
    pub(super) view: View,
    pub(super) stopping: watch::Receiver<bool>,
    /// Its place among the connection's watches.
    pub(super) _place: OwnedSemaphorePermit,
}

type Applied = Pin<Box<dyn Future<Output = bool> + Send>>;

impl Task {
    /// Sends `message`, or ends the watch with `watch_lagged` when the client has not taken
    /// what was sent before (the last place is kept for that end).
    fn send(&self, message: Message) -> Result<(), Ended> {
        if self.tx.capacity() <= 1 {
            self.end(StoreError::WatchLagged);
            return Err(Ended);
        }
        self.tx
            .try_send(Ok(v1::WatchMessage {
                message: Some(message),
            }))
            .map_err(|_| Ended)
    }

    /// Ends the watch with `e`, its last message.
    fn end(&self, e: StoreError) {
        let _ = self.tx.try_send(Ok(v1::WatchMessage {
            message: Some(Message::Ended(e.to_wire())),
        }));
    }

    fn group(&self, group: Vec<Event>) -> Result<(), Ended> {
        self.send(Message::Group(group.to_wire()))
    }

    /// Sends every group already queued for this watch.
    fn drain(&mut self) -> Result<(), Ended> {
        while let Some(g) = self.watch.try_next_group() {
            match g {
                Ok(group) => self.group(group)?,
                Err(e) => {
                    self.end(e);
                    return Err(Ended);
                }
            }
        }
        Ok(())
    }

    /// Sends every group queued, then the mark `at`.
    fn mark(&mut self, at: u64) -> Result<(), Ended> {
        self.drain()?;
        self.send(Message::Progress(at))
    }

    /// Runs the watch until its client goes, its stream ends, or the server stops.
    pub(super) async fn run(mut self) {
        let _ = self.serve().await;
    }

    async fn serve(&mut self) -> Result<(), Ended> {
        // The highest mark sent: marks never go down.
        let mut marked = 0;
        // Progress asked and not answered yet, in order; the first one's wait.
        let mut asked: VecDeque<u64> = VecDeque::new();
        let mut waiting: Option<Applied> = None;
        let mut requests_open = true;
        let mut writes_open = true;
        loop {
            if waiting.is_none()
                && let Some(&i) = asked.front()
            {
                let view = self.view.clone();
                let deadline = tokio::time::Instant::now() + CALL_WITHIN;
                waiting = Some(Box::pin(
                    async move { view.applied_up_to(i, deadline).await },
                ));
            }
            tokio::select! {
                group = self.watch.next_group() => match group {
                    Ok(group) => self.group(group)?,
                    Err(e) => {
                        self.end(e);
                        return Err(Ended);
                    }
                },
                changed = self.written.changed(), if writes_open => match changed {
                    Ok(()) => {
                        let at = *self.written.borrow_and_update();
                        if at > marked {
                            marked = at;
                            self.mark(at)?;
                        }
                    }
                    Err(_) => writes_open = false,
                },
                request = self.requests.message(), if requests_open => match request {
                    Ok(Some(v1::WatchRequest { request: Some(Request::Progress(i)) })) => {
                        asked.push_back(i);
                    }
                    // A second `subscribe`, or a request left unset.
                    Ok(Some(_)) => {
                        let _ = self.tx.try_send(Err(Status::invalid_argument(
                            "a watch takes `subscribe` once, first, then `progress`",
                        )));
                        return Err(Ended);
                    }
                    // Closing the request side does not end the watch.
                    Ok(None) => requests_open = false,
                    Err(_) => return Err(Ended),
                },
                applied = async {
                    match waiting.as_mut() {
                        Some(w) => w.await,
                        None => false,
                    }
                }, if waiting.is_some() => {
                    waiting = None;
                    let Some(i) = asked.pop_front() else { continue };
                    if !applied {
                        self.end(StoreError::Unavailable);
                        return Err(Ended);
                    }
                    marked = marked.max(i);
                    self.mark(marked)?;
                }
                () = self.tx.closed() => return Err(Ended),
                () = async { let _ = self.stopping.wait_for(|s| *s).await; } => {
                    self.end(StoreError::Closed);
                    return Err(Ended);
                }
            }
        }
    }
}
