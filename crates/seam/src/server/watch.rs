//! A watch's server side (`rpc Watch` in `seam.proto`): the store's watch, its groups sent in
//! order, and the marks that let a client know what was sent.
//!
//! The store queues a write's changes for every watch before the write returns
//! (`torngat_store::Store::watch`). So a mark i is sent only after every group queued for this
//! watch was sent: after a write of this connection is answered (its revision), and after this
//! replica has applied an entry a client asked about (`progress`). A mark answers every ask it
//! covers, a write's mark included, also an ask that comes after it, as the client counts them: the
//! two sides count a watch's unanswered asks alike, so a client within [`WATCH_QUEUE`] is never
//! refused for too many.
//!
//! A group is taken from the store's watch only once a place in the client's queue
//! ([`WATCH_QUEUE`]) is free for it: a client that reads too slowly leaves the groups in the
//! store's watch, which ends with `watch_lagged` past its own buffer, the point where a watch in
//! one process lags.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;

use tokio::sync::mpsc::OwnedPermit;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tonic::{Status, Streaming};
use torngat_proto::seam::v1::{self, watch_message::Message, watch_request::Request};
use torngat_store::{Event, StoreError};

use crate::bounds::{CALL_WITHIN, WATCH_QUEUE};
use crate::wire::Wire;
use crate::{View, Watch};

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
    /// Tests: while `true`, no group is sent but by a mark's drain ([`Task::mark`]).
    #[cfg(any(test, feature = "test-util"))]
    pub(super) hold_groups: Option<watch::Receiver<bool>>,
}

type Applied = Pin<Box<dyn Future<Output = bool> + Send>>;

type Answer = Result<v1::WatchMessage, Status>;

fn message(m: Message) -> Answer {
    Ok(v1::WatchMessage { message: Some(m) })
}

/// Sends a group of the store's watch in `place`, or ends the watch with its error.
fn group(place: OwnedPermit<Answer>, group: Result<Vec<Event>, StoreError>) -> Result<(), Ended> {
    match group {
        Ok(group) => {
            place.send(message(Message::Group(group.to_wire())));
            Ok(())
        }
        Err(e) => {
            place.send(message(Message::Ended(e.to_wire())));
            Err(Ended)
        }
    }
}

impl Task {
    /// A place in the client's queue, once one is free: `Ended` once the client is gone.
    async fn place(&self) -> Result<OwnedPermit<Answer>, Ended> {
        self.tx.clone().reserve_owned().await.map_err(|_| Ended)
    }

    /// Ends the watch with `e`, its last message, once a place is free for it.
    async fn end(&self, e: StoreError) -> Ended {
        if let Ok(place) = self.place().await {
            place.send(message(Message::Ended(e.to_wire())));
        }
        Ended
    }

    /// Sends every group already queued for this watch, each once a place is free for it, then
    /// the mark `at`.
    async fn mark(&mut self, at: u64) -> Result<(), Ended> {
        loop {
            let place = self.place().await?;
            match self.watch.try_next_group() {
                Some(g) => group(place, g)?,
                None => {
                    place.send(message(Message::Progress(at)));
                    return Ok(());
                }
            }
        }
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
                // A place first, then a group: no group is taken that has no place.
                (place, g) = async {
                    #[cfg(any(test, feature = "test-util"))]
                    if let Some(mut held) = self.hold_groups.clone() {
                        let _ = held.wait_for(|h| !*h).await;
                    }
                    let place = self.tx.clone().reserve_owned().await;
                    (place, self.watch.next_group().await)
                } => group(place.map_err(|_| Ended)?, g)?,
                changed = self.written.changed(), if writes_open => match changed {
                    Ok(()) => {
                        let at = *self.written.borrow_and_update();
                        if at > marked {
                            marked = at;
                            // The mark answers every ask it covers, as the client counts them.
                            let front = asked.front().copied();
                            asked.retain(|&i| i > marked);
                            if asked.front().copied() != front {
                                waiting = None;
                            }
                            self.mark(at).await?;
                        }
                    }
                    Err(_) => writes_open = false,
                },
                request = self.requests.message(), if requests_open => match request {
                    Ok(Some(v1::WatchRequest { request: Some(Request::Progress(i)) })) => {
                        // Asked before the last mark reached the client, which takes it as the
                        // answer: it is on its way already. (0, none sent: a client begins there.)
                        if i <= marked {
                            continue;
                        }
                        if asked.len() >= WATCH_QUEUE {
                            let _ = self.tx.send(Err(Status::resource_exhausted(
                                "too many progress requests unanswered on one watch",
                            ))).await;
                            return Err(Ended);
                        }
                        asked.push_back(i);
                    }
                    // A second `subscribe`, or a request left unset.
                    Ok(Some(_)) => {
                        let _ = self.tx.send(Err(Status::invalid_argument(
                            "a watch takes `subscribe` once, first, then `progress`",
                        ))).await;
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
                        return Err(self.end(StoreError::Unavailable).await);
                    }
                    marked = marked.max(i);
                    self.mark(marked).await?;
                }
                () = self.tx.closed() => return Err(Ended),
                // The server stops: list again, from this server or another (spec 4.5).
                () = async { let _ = self.stopping.wait_for(|s| *s).await; } => {
                    return Err(self.end(StoreError::WatchLagged).await);
                }
            }
        }
    }
}
