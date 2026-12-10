//! Requests to nodes. Nodes only connect out: each keeps a `Requests` stream open to the
//! controller, which sends requests down it and matches the answers by id.
//!
//! What a node answers is not trusted: its size is checked and its text never passed on.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use torngat_api::Name;
use torngat_proto::v1::{
    BootQuote, ConsoleOutputRequest, NodeAnswer, NodeRequest, OpenConsoleRequest, ProveBootRequest,
    console_refused::Reason, node_answer, node_request,
};
use uuid::Uuid;

/// How long a node has to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// Requests waiting for a node's answer at once.
const MAX_PENDING: usize = 16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("the node is not connected to this controller")]
    NotConnected,
    #[error("too many requests to the node; retry")]
    Busy,
    #[error("the node did not answer")]
    NoAnswer,
    #[error("the node could not answer")]
    Failed,
    #[error("another session types on this console")]
    Taken,
    #[error("too many sessions on this console")]
    Full,
    #[error("the instance has no interactive console: restart it")]
    NoConsole,
}

/// An open console session: input typed goes in, what the guest writes comes out (each piece at
/// most [`CONSOLE_CHUNK`]). Dropping both ends closes it.
#[derive(Debug)]
pub struct ConsoleSession {
    pub input: mpsc::Sender<Vec<u8>>,
    pub output: mpsc::Receiver<Vec<u8>>,
}

/// Largest piece of console input or output.
pub const CONSOLE_CHUNK: usize = 4096;

type Waiting = Arc<Mutex<HashMap<(Name, u64), oneshot::Sender<ConsoleSession>>>>;

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<NodeAnswer>>>>;

#[derive(Debug)]
struct Link {
    /// Which of the node's streams this is: a newer one replaces it.
    stream: u64,
    tx: mpsc::Sender<NodeRequest>,
    pending: Pending,
}

/// The open `Requests` stream of each node connected to this controller.
#[derive(Debug, Clone, Default)]
pub struct Links {
    links: Arc<Mutex<HashMap<Name, Link>>>,
    ids: Arc<AtomicU64>,
    /// Console sessions asked of a node, until it opens their stream.
    waiting: Waiting,
}

/// A node's stream, held by the service while it is open. Dropping it closes the link.
pub(crate) struct Opened {
    links: Links,
    node: Name,
    stream: u64,
    pending: Pending,
}

impl Links {
    /// Opens `node`'s link, replacing any older one; requests come out of the receiver.
    pub(crate) fn open(&self, node: &Name) -> (Opened, mpsc::Receiver<NodeRequest>) {
        let (tx, rx) = mpsc::channel(MAX_PENDING);
        let stream = self.ids.fetch_add(1, Ordering::Relaxed);
        let pending = Pending::default();
        let link = Link {
            stream,
            tx,
            pending: pending.clone(),
        };
        // The older stream's requests go unanswered: their callers see the link closed.
        self.lock().insert(node.clone(), link);
        let opened = Opened {
            links: self.clone(),
            node: node.clone(),
            stream,
            pending,
        };
        (opened, rx)
    }

    /// The id of `node`'s open stream, if it has one: a new one for each of its sessions.
    pub fn stream_of(&self, node: &Name) -> Option<u64> {
        self.lock().get(node).map(|l| l.stream)
    }

    /// Requests waiting for `node`'s answers (for tests).
    #[cfg(test)]
    pub(crate) fn pending(&self, node: &Name) -> usize {
        self.lock().get(node).map_or(0, |l| lock(&l.pending).len())
    }

    /// For tests, here and in other crates (feature `test-util`): plays `node` on a `Requests`
    /// stream opened as its agent's would be. At each boot proof request, `before` runs first (what
    /// changes while the proof is in flight), then `answer` answers it (nothing for `None`). The
    /// number of boot proof requests it got.
    #[cfg(any(test, feature = "test-util"))]
    pub fn answer_proofs<F, Fut>(
        &self,
        node: &Name,
        before: F,
        answer: impl Fn(Vec<u8>) -> Option<node_answer::Answer> + Send + 'static,
    ) -> Arc<std::sync::atomic::AtomicUsize>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (opened, mut rx) = self.open(node);
        let count = asked.clone();
        tokio::spawn(async move {
            while let Some(r) = rx.recv().await {
                let Some(node_request::Request::ProveBoot(p)) = r.request else {
                    continue;
                };
                count.fetch_add(1, Ordering::SeqCst);
                before().await;
                if let Some(a) = answer(p.nonce) {
                    opened.answer(NodeAnswer {
                        id: r.id,
                        answer: Some(a),
                    });
                }
            }
        });
        asked
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Name, Link>> {
        lock(&self.links)
    }

    async fn ask(
        &self,
        node: &Name,
        request: node_request::Request,
    ) -> Result<NodeAnswer, LinkError> {
        Ok(self.ask_on(node, request).await?.0)
    }

    /// [`Links::ask`], with the stream the request went down and its answer came up (the id
    /// [`Links::stream_of`] gives while that stream is open).
    async fn ask_on(
        &self,
        node: &Name,
        request: node_request::Request,
    ) -> Result<(NodeAnswer, u64), LinkError> {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let (tx, pending, rx, stream) = {
            let links = self.lock();
            let link = links.get(node).ok_or(LinkError::NotConnected)?;
            let mut p = lock(&link.pending);
            if p.len() >= MAX_PENDING {
                return Err(LinkError::Busy);
            }
            let (atx, arx) = oneshot::channel();
            p.insert(id, atx);
            (link.tx.clone(), link.pending.clone(), arx, link.stream)
        };
        let forget = Forget {
            pending: &pending,
            id,
        };
        // Not kept while waiting: a replaced stream ends at once.
        let sent = tx.try_send(NodeRequest {
            id,
            request: Some(request),
        });
        drop(tx);
        sent.map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => LinkError::Busy,
            mpsc::error::TrySendError::Closed(_) => LinkError::NotConnected,
        })?;
        let answer = match tokio::time::timeout(ANSWER_TIMEOUT, rx).await {
            Ok(Ok(a)) => Ok(a),
            // The stream closed before the answer.
            Ok(Err(_)) => Err(LinkError::NotConnected),
            Err(_) => Err(LinkError::NoAnswer),
        };
        drop(forget);
        answer.map(|a| (a, stream))
    }

    /// The last `max_bytes` (at most) of the console log of instance `uid`, on `node`.
    pub async fn console_output(
        &self,
        node: &Name,
        uid: Uuid,
        max_bytes: u32,
    ) -> Result<Vec<u8>, LinkError> {
        let request = node_request::Request::ConsoleOutput(ConsoleOutputRequest {
            uid: uid.to_string(),
            max_bytes,
        });
        match self.ask(node, request).await?.answer {
            Some(node_answer::Answer::ConsoleOutput(o))
                if o.data.len() <= usize::try_from(max_bytes).unwrap_or(usize::MAX) =>
            {
                Ok(o.data)
            }
            _ => Err(LinkError::Failed),
        }
    }

    /// Opens a console session on instance `uid`, on `node`; `write`: it may type (one at a time).
    pub async fn open_console(
        &self,
        node: &Name,
        uid: Uuid,
        write: bool,
    ) -> Result<ConsoleSession, LinkError> {
        let session = self.ids.fetch_add(1, Ordering::Relaxed);
        let key = (node.clone(), session);
        let (tx, mut rx) = oneshot::channel();
        lock(&self.waiting).insert(key.clone(), tx);
        let _forget = Unwait {
            waiting: &self.waiting,
            key: &key,
        };
        let request = node_request::Request::OpenConsole(OpenConsoleRequest {
            session,
            uid: uid.to_string(),
            write,
        });
        match self.ask(node, request).await?.answer {
            // The node opened the stream before it answered.
            Some(node_answer::Answer::ConsoleOpened(_)) => {
                rx.try_recv().map_err(|_| LinkError::Failed)
            }
            Some(node_answer::Answer::ConsoleRefused(r)) => Err(match r.reason() {
                Reason::Taken => LinkError::Taken,
                Reason::Full => LinkError::Full,
                Reason::NoConsole => LinkError::NoConsole,
                Reason::Unspecified => LinkError::Failed,
            }),
            _ => Err(LinkError::Failed),
        }
    }

    /// Asks `node` for a proof of its boot over `nonce` ([`crate::boot::prove_boot`] checks it),
    /// and the stream that carried it. `Failed` when the node could not answer or does not know
    /// the request (an older release).
    pub(crate) async fn prove_boot(
        &self,
        node: &Name,
        nonce: &[u8],
    ) -> Result<(BootQuote, u64), LinkError> {
        let request = node_request::Request::ProveBoot(ProveBootRequest {
            nonce: nonce.to_vec(),
        });
        let (answer, stream) = self.ask_on(node, request).await?;
        match answer.answer {
            Some(node_answer::Answer::BootQuote(q)) => Ok((q, stream)),
            _ => Err(LinkError::Failed),
        }
    }

    /// Where the stream of console session `session` goes, if `node` was asked to open it.
    pub(crate) fn console_waiting(
        &self,
        node: &Name,
        session: u64,
    ) -> Option<oneshot::Sender<ConsoleSession>> {
        lock(&self.waiting).remove(&(node.clone(), session))
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Forgets a console session asked of a node however `open_console` ends.
struct Unwait<'a> {
    waiting: &'a Waiting,
    key: &'a (Name, u64),
}

impl Drop for Unwait<'_> {
    fn drop(&mut self) {
        lock(self.waiting).remove(self.key);
    }
}

/// Removes a request from the pending ones however `ask` ends (answer, timeout or cancel).
struct Forget<'a> {
    pending: &'a Pending,
    id: u64,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        lock(self.pending).remove(&self.id);
    }
}

impl Opened {
    /// Hands an answer to the request waiting for it; answers to no pending request are dropped.
    pub(crate) fn answer(&self, a: NodeAnswer) {
        let waiting = lock(&self.pending).remove(&a.id);
        if let Some(w) = waiting {
            let _ = w.send(a);
        }
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let mut links = self.links.lock();
        if links
            .get(&self.node)
            .is_some_and(|l| l.stream == self.stream)
        {
            links.remove(&self.node);
        }
        // Waiting callers see the link closed.
        lock(&self.pending).clear();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_proto::v1::Failed;

    fn node() -> Name {
        Name::new("n1").unwrap()
    }

    /// Answers each request with `answer(request)`, as a node would.
    fn serve(
        opened: Opened,
        mut rx: mpsc::Receiver<NodeRequest>,
        answer: impl Fn(NodeRequest) -> Option<node_answer::Answer> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(r) = rx.recv().await {
                let id = r.id;
                if let Some(a) = answer(r) {
                    opened.answer(NodeAnswer {
                        id,
                        answer: Some(a),
                    });
                }
            }
        })
    }

    fn output(data: &[u8]) -> Option<node_answer::Answer> {
        Some(node_answer::Answer::ConsoleOutput(
            torngat_proto::v1::ConsoleOutput {
                data: data.to_vec(),
            },
        ))
    }

    #[tokio::test]
    async fn console_output_is_asked_of_the_node() {
        let links = Links::default();
        let uid = Uuid::now_v7();
        assert_eq!(
            links.console_output(&node(), uid, 10).await,
            Err(LinkError::NotConnected)
        );
        let (opened, rx) = links.open(&node());
        let want = uid.to_string();
        serve(opened, rx, move |r| match r.request {
            Some(node_request::Request::ConsoleOutput(c)) if c.uid == want => {
                output(&b"hello world"[..c.max_bytes as usize])
            }
            _ => Some(node_answer::Answer::Failed(Failed {})),
        });
        assert_eq!(
            links.console_output(&node(), uid, 5).await.unwrap(),
            b"hello"
        );
        assert_eq!(
            links.console_output(&node(), Uuid::now_v7(), 5).await,
            Err(LinkError::Failed)
        );
    }

    #[tokio::test]
    async fn a_node_answer_larger_than_asked_is_refused() {
        let links = Links::default();
        let (opened, rx) = links.open(&node());
        serve(opened, rx, |_| output(b"too long"));
        assert_eq!(
            links.console_output(&node(), Uuid::now_v7(), 3).await,
            Err(LinkError::Failed)
        );
    }

    #[tokio::test]
    async fn a_closed_or_replaced_link_ends_its_requests() {
        let links = Links::default();
        let (first, rx1) = links.open(&node());
        // Never answered: the caller waits until the link closes.
        let ask = tokio::spawn({
            let links = links.clone();
            async move { links.console_output(&node(), Uuid::now_v7(), 5).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (second, rx2) = links.open(&node());
        drop(first);
        drop(rx1);
        assert_eq!(ask.await.unwrap(), Err(LinkError::NotConnected));
        // The older stream closing does not close the newer one.
        serve(second, rx2, |_| output(b"ok"));
        assert_eq!(
            links
                .console_output(&node(), Uuid::now_v7(), 5)
                .await
                .unwrap(),
            b"ok"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_request_times_out_and_is_forgotten() {
        let links = Links::default();
        let (opened, _rx) = links.open(&node());
        assert_eq!(
            links.console_output(&node(), Uuid::now_v7(), 5).await,
            Err(LinkError::NoAnswer)
        );
        assert!(opened.pending.lock().unwrap().is_empty());
    }
}
