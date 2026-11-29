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
use torngat_proto::v1::{ConsoleOutputRequest, NodeAnswer, NodeRequest, node_answer, node_request};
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
}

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

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Name, Link>> {
        self.links.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn ask(
        &self,
        node: &Name,
        request: node_request::Request,
    ) -> Result<NodeAnswer, LinkError> {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let (tx, pending, rx) = {
            let links = self.lock();
            let link = links.get(node).ok_or(LinkError::NotConnected)?;
            let mut p = link.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if p.len() >= MAX_PENDING {
                return Err(LinkError::Busy);
            }
            let (atx, arx) = oneshot::channel();
            p.insert(id, atx);
            (link.tx.clone(), link.pending.clone(), arx)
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
        answer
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
}

/// Removes a request from the pending ones however `ask` ends (answer, timeout or cancel).
struct Forget<'a> {
    pending: &'a Pending,
    id: u64,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

impl Opened {
    /// Hands an answer to the request waiting for it; answers to no pending request are dropped.
    pub(crate) fn answer(&self, a: NodeAnswer) {
        let waiting = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&a.id);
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
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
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
