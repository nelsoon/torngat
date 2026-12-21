//! The seam's client, the two services the controller program asks of the serving program
//! (protocol 6, #144 S2-6b): the boot proof's relay ([`Client::serve_relay`]) and the serving
//! program's state ([`Client::report_serving`]). The serving program opens each once and keeps it
//! open; each returns when its call ends, and opening it again is the serving program's.

use std::sync::Arc;

use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use torngat_proto::seam::v1;
use uuid::Uuid;

use super::{Client, StoreError};
use crate::relay::{BootRelay, IN_FLIGHT, RelayFailure, proved_to_wire};
use crate::wire::Wire;

/// A request of the controller program on the relay, converted.
enum Asked {
    Prove(Uuid, Vec<u8>),
    StreamOf(Uuid),
}

/// `request` converted, with its id; `None` for one that does not convert (unset, or a node id
/// that is not 16 bytes).
fn asked(request: v1::RelayRequest) -> Option<(u64, Asked)> {
    use v1::relay_request::Request;
    let asked = match request.request? {
        Request::Prove(p) => Asked::Prove(Uuid::from_wire(p.uid).ok()?, p.nonce),
        Request::StreamOf(s) => Asked::StreamOf(Uuid::from_wire(s.uid).ok()?),
    };
    Some((request.id, asked))
}

/// The answer of `relay` to `asked`, or that no room was left for it (`busy`: a proof is
/// [`RelayFailure::Busy`], a stream's question no stream).
async fn answer(relay: &dyn BootRelay, asked: Asked, busy: bool) -> v1::relay_answer::Answer {
    use v1::relay_answer::Answer;
    match asked {
        Asked::Prove(..) if busy => Answer::Failed(RelayFailure::Busy.to_wire()),
        Asked::StreamOf(_) if busy => Answer::Stream(v1::RelayStream { stream: None }),
        Asked::Prove(node, nonce) => match relay.prove(node, &nonce).await {
            Ok((quote, stream)) => Answer::Proved(proved_to_wire(quote, stream)),
            Err(e) => Answer::Failed(e.to_wire()),
        },
        Asked::StreamOf(node) => Answer::Stream(v1::RelayStream {
            stream: relay.stream_of(node).await,
        }),
    }
}

impl Client {
    /// Serves the controller program's boot proof requests (`Relay.ProveBoot`) with `relay`, the
    /// serving program's own links, until the call ends: `Ok` when the controller program ended
    /// it (a newer call replaced it, or its server stopped), [`StoreError::Unavailable`] for a
    /// status or a lost connection (a fault among them, [`Client::fault`]), or a request that
    /// does not convert. Each request is answered in a task of its own, at most [`IN_FLIGHT`] at
    /// once (one more is answered busy, or with no stream).
    pub async fn serve_relay(&self, relay: Arc<dyn BootRelay>) -> Result<(), StoreError> {
        let (tx, rx) = mpsc::channel(IN_FLIGHT);
        let mut requests = self
            .0
            .relay
            .clone()
            .prove_boot(ReceiverStream::new(rx))
            .await
            .map_err(|s| self.lost(&s))?
            .into_inner();
        let places = Arc::new(Semaphore::new(IN_FLIGHT));
        loop {
            let request = match requests.message().await {
                Ok(Some(r)) => r,
                Ok(None) => return Ok(()),
                Err(s) => return Err(self.lost(&s)),
            };
            let Some((id, asked)) = asked(request) else {
                tracing::warn!(
                    "the controller program asked its relay what this version cannot read"
                );
                return Err(StoreError::Unavailable);
            };
            let place = places.clone().try_acquire_owned().ok();
            let (relay, tx) = (relay.clone(), tx.clone());
            tokio::spawn(async move {
                let answer = answer(&*relay, asked, place.is_none()).await;
                let _ = tx
                    .send(v1::RelayAnswer {
                        id,
                        answer: Some(answer),
                    })
                    .await;
                drop(place);
            });
        }
    }

    /// Says the serving program's state (`Serving.State`): each value of `state`, the one it holds
    /// now first, until `state`'s sender is dropped or the call ends. `Ok` when it ended without
    /// a status (the controller program replaced or stopped it, or `state` ended);
    /// [`StoreError::Unavailable`] for a status or a lost connection. The controller program takes
    /// the end of the call, of any kind, for "not serving".
    pub async fn report_serving(
        &self,
        mut state: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), StoreError> {
        let (tx, rx) = mpsc::channel(1);
        let forward = tokio::spawn(async move {
            loop {
                let serving = *state.borrow_and_update();
                if tx.send(v1::ServingState { serving }).await.is_err() {
                    return;
                }
                if state.changed().await.is_err() {
                    return;
                }
            }
        });
        let answered = self.0.serving.clone().state(ReceiverStream::new(rx)).await;
        forward.abort();
        answered.map(drop).map_err(|s| self.lost(&s))
    }
}
