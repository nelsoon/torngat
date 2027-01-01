//! A watch's client side: the groups the server sent, queued for the reader, and the marks a write
//! and a progress request ([`ClientWatch::reached`]) wait for. One task reads the server's stream
//! and queues each group before it takes a later mark, so a mark never overtakes a change it
//! covers (the order etcd's progress notifications had to be given, spec-144-s2-4 10.1 fact 3).

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};

use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::timeout_at;
use tonic::Streaming;
use torngat_proto::seam::v1::{self, watch_message::Message};
use torngat_store::{Event, StoreError};

use crate::bounds::{CLIENT_WATCH_QUEUE, WATCH_QUEUE};
use crate::watch::Toward;
use crate::wire::Wire;

/// What a write waits for on a watch: the highest mark received, and whether the watch ended.
#[derive(Debug)]
pub(super) struct Marks {
    pub(super) state: watch::Sender<(u64, bool)>,
    task: OnceLock<AbortHandle>,
}

impl Marks {
    /// Ends the watch: its reader gets what was queued, then `WatchLagged` (list again).
    pub(super) fn end(&self) {
        self.state.send_modify(|s| s.1 = true);
        if let Some(t) = self.task.get() {
            t.abort();
        }
    }
}

/// A watch of the store's changes under some prefixes, as the seam's server sends them: the
/// methods of `torngat_store::Watch`, the same groups in the same order. A lost connection, a
/// group this version cannot read, or a reader that lets [`CLIENT_WATCH_QUEUE`] groups wait ends
/// it with [`StoreError::WatchLagged`] (list again), after the groups queued before, and so does
/// a server that stops; another end the server sends comes as itself (`Closed` when the store
/// itself shut down).
pub struct ClientWatch {
    rx: mpsc::Receiver<Result<Vec<Event>, StoreError>>,
    pending: VecDeque<Event>,
    pub(super) marks: Arc<Marks>,
    /// The watch's request stream, open while the watch lives: dropped with it, it ends the
    /// stream's request side, which does not end the watch on the server (its reader's end does).
    requests: mpsc::Sender<v1::WatchRequest>,
    /// The progress asked and not answered yet, in the order asked (rising).
    asked: VecDeque<u64>,
}

/// Shows how many changes are held back, never a change: a value may be secret.
impl std::fmt::Debug for ClientWatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientWatch")
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ClientWatch {
    fn drop(&mut self) {
        self.marks.end();
    }
}

impl ClientWatch {
    /// Starts reading `stream`, whose `subscribed` was received, holding `place` until it ends;
    /// `requests` is its request stream's sender.
    pub(super) fn start(
        stream: Streaming<v1::WatchMessage>,
        place: OwnedSemaphorePermit,
        requests: mpsc::Sender<v1::WatchRequest>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(CLIENT_WATCH_QUEUE);
        let marks = Arc::new(Marks {
            state: watch::Sender::new((0, false)),
            task: OnceLock::new(),
        });
        let task = tokio::spawn(read(stream, tx, marks.clone(), place));
        let _ = marks.task.set(task.abort_handle());
        Self {
            rx,
            pending: VecDeque::new(),
            marks,
            requests,
            asked: VecDeque::new(),
        }
    }

    /// Returns once this watch's queue holds every change since it was subscribed up to `index`
    /// (owner's decision Q403 a): once a mark of at least `index` came, which the reader takes
    /// only after it queued every group the server sent before it, and the server sends only
    /// after its replica applied `index` and every group of this watch up to it was sent. Asks
    /// the server `progress(index)` unless a request for as much is still unanswered; at most
    /// [`WATCH_QUEUE`] are, as the server holds (past them, `Unavailable` and nothing sent).
    /// `Unavailable` at `by`; `WatchLagged` once the watch ended (list again).
    pub async fn reached(
        &mut self,
        index: u64,
        by: tokio::time::Instant,
    ) -> Result<(), StoreError> {
        let Some(mut state) = self.ask(index)? else {
            return Ok(());
        };
        let marked = state.wait_for(|&(at, ended)| ended || at >= index);
        match timeout_at(by, marked).await {
            Ok(Ok(s)) if s.0 >= index => Ok(()),
            Ok(_) => Err(StoreError::WatchLagged),
            Err(_) => Err(StoreError::Unavailable),
        }
    }

    /// [`ClientWatch::reached`], but gives a change that comes before ([`Toward`]): called again
    /// after each, for a reader that keeps the queue from running over while it waits.
    pub async fn toward(&mut self, index: u64, by: tokio::time::Instant) -> Toward {
        let mut state = match self.ask(index) {
            Ok(None) => return Toward::Reached,
            Ok(Some(state)) => state,
            // What was queued before the end, then the end.
            Err(StoreError::WatchLagged) => return Toward::Change(self.next().await),
            Err(_) => return Toward::Late,
        };
        let marked = async {
            let marked = state.wait_for(|&(at, ended)| ended || at >= index);
            timeout_at(by, marked).await.map(|s| s.map(|s| s.0))
        };
        tokio::select! {
            biased;
            at = marked => match at {
                Ok(Ok(at)) if at >= index => Toward::Reached,
                Ok(_) => Toward::Change(self.next().await),
                Err(_) => Toward::Late,
            },
            change = self.next() => Toward::Change(change),
        }
    }

    /// Asks the server `progress(index)` as [`ClientWatch::reached`] says: the marks to wait for one
    /// of at least `index` on, or `None` if it came already.
    fn ask(&mut self, index: u64) -> Result<Option<watch::Receiver<(u64, bool)>>, StoreError> {
        let mut state = self.marks.state.subscribe();
        let (at, ended) = *state.borrow_and_update();
        if at >= index {
            return Ok(None);
        }
        if ended {
            return Err(StoreError::WatchLagged);
        }
        self.asked.retain(|&i| i > at);
        if self.asked.back().is_none_or(|&i| i < index) {
            if self.asked.len() >= WATCH_QUEUE {
                return Err(StoreError::Unavailable);
            }
            let progress = v1::WatchRequest {
                request: Some(v1::watch_request::Request::Progress(index)),
            };
            self.requests
                .try_send(progress)
                .map_err(|_| StoreError::Unavailable)?;
            self.asked.push_back(index);
        }
        Ok(Some(state))
    }

    /// As `torngat_store::Watch::next_group`.
    pub async fn next_group(&mut self) -> Result<Vec<Event>, StoreError> {
        if !self.pending.is_empty() {
            return Ok(std::mem::take(&mut self.pending).into());
        }
        self.rx.recv().await.unwrap_or(Err(StoreError::WatchLagged))
    }

    /// As `torngat_store::Watch::next`.
    pub async fn next(&mut self) -> Result<Event, StoreError> {
        if self.pending.is_empty() {
            self.pending = self.next_group().await?.into();
        }
        self.take_pending()
    }

    /// As `torngat_store::Watch::try_next`: `None` once nothing is queued.
    pub fn try_next(&mut self) -> Option<Result<Event, StoreError>> {
        if self.pending.is_empty() {
            match self.rx.try_recv() {
                Ok(Ok(group)) => self.pending = group.into(),
                Ok(Err(e)) => return Some(Err(e)),
                Err(mpsc::error::TryRecvError::Empty) => return None,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Some(Err(StoreError::WatchLagged));
                }
            }
        }
        Some(self.take_pending())
    }

    /// As `torngat_store::Watch::try_next_group`: `None` once nothing is queued.
    pub fn try_next_group(&mut self) -> Option<Result<Vec<Event>, StoreError>> {
        if self.pending.is_empty() {
            let first = match self.try_next()? {
                Ok(e) => e,
                Err(e) => return Some(Err(e)),
            };
            self.pending.push_front(first);
        }
        Some(Ok(std::mem::take(&mut self.pending).into()))
    }

    fn take_pending(&mut self) -> Result<Event, StoreError> {
        self.pending
            .pop_front()
            .ok_or_else(|| StoreError::Raft("an empty group of changes".into()))
    }
}

/// Reads the server's stream into the reader's queue until it ends; then the watch has ended.
async fn read(
    mut stream: Streaming<v1::WatchMessage>,
    tx: mpsc::Sender<Result<Vec<Event>, StoreError>>,
    marks: Arc<Marks>,
    _place: OwnedSemaphorePermit,
) {
    while let Ok(Some(m)) = stream.message().await {
        match m.message {
            Some(Message::Group(g)) => {
                // Not readable, or not taken: list again.
                let Ok(group) = Vec::<Event>::from_wire(g) else {
                    break;
                };
                if tx.try_send(Ok(group)).is_err() {
                    break;
                }
            }
            // A mark, received after every group it covers was queued.
            Some(Message::Progress(at)) => marks.state.send_modify(|s| s.0 = s.0.max(at)),
            Some(Message::Ended(f)) => {
                let _ = tx.try_send(Err(
                    StoreError::from_wire(f).unwrap_or(StoreError::WatchLagged)
                ));
                break;
            }
            // A second `subscribed`, or a message this version does not know: a lost watch.
            Some(Message::Subscribed(_)) | None => break,
        }
    }
    marks.state.send_modify(|s| s.1 = true);
}
