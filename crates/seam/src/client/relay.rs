//! The seam's client, the two services the controller program asks of the serving program
//! (protocol 6, #144 S2-6b): the boot attestation's relay ([`Client::serve_relay`]) and the serving
//! program's state ([`Client::report_serving`]). The serving program opens each once and keeps it
//! open; each returns when its call ends, and opening it again is the serving program's.

use std::sync::Arc;

use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Response, Status, Streaming};
use torngat_proto::seam::{REPLACED, v1};
use uuid::Uuid;

use super::{Client, StoreError};
use crate::SchedulerStatusHandle;
use crate::relay::{BootRelay, IN_FLIGHT, RelayFailure, proved_to_wire};
use crate::scheduler_state::{SAID_AGAIN, SAID_EVERY};
use crate::wire::Wire;

/// How a relay or state call ended without a fault (#144 S2-6b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// With no status: the controller program's server stopped (or, for the state, the state's
    /// sender was dropped). Opened again, it meets the controller program's next run, or a fault.
    Closed,
    /// A newer call of the same service replaced it (`ABORTED`, [`REPLACED`]): another serving
    /// program, or this one, holds the newer; this one is not opened again.
    Replaced,
}

/// A status in place of the next message: the end of a call that was replaced, or what
/// [`Client::lost`] makes of any other.
fn ended(client: &Client, status: &Status) -> Result<Ended, StoreError> {
    if status.code() == tonic::Code::Aborted && status.message() == REPLACED {
        Ok(Ended::Replaced)
    } else {
        Err(client.lost(status))
    }
}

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

/// The answer to `asked` when no room was left for it: a proof is [`RelayFailure::Busy`], a
/// stream's question no stream.
fn busy(asked: &Asked) -> v1::relay_answer::Answer {
    use v1::relay_answer::Answer;
    match asked {
        Asked::Prove(..) => Answer::Failed(RelayFailure::Busy.to_wire()),
        Asked::StreamOf(_) => Answer::Stream(v1::RelayStream { stream: None }),
    }
}

/// The answer of `relay` to `asked`.
async fn answer(relay: &dyn BootRelay, asked: Asked) -> v1::relay_answer::Answer {
    use v1::relay_answer::Answer;
    match asked {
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
    /// Serves the controller program's boot attestation requests (`Relay.ProveBoot`) with `relay`, the
    /// serving program's own links, until the call ends: [`Ended`] when the controller program
    /// ended it (its server stopped, or a newer call replaced it), [`StoreError::Unavailable`]
    /// for any other status or a lost connection (a fault among them, [`Client::fault`]), or a
    /// request that does not convert. Each request is answered in a task of its own, at most
    /// [`IN_FLIGHT`] at once: one more is answered busy (or with no stream) here, without a
    /// task, so that the tasks running never number more than [`IN_FLIGHT`]. Each task ends with
    /// its answer: the links bound a proof's time themselves (`torngat_controller::links`), and
    /// a stream's question is answered at once.
    pub async fn serve_relay(&self, relay: Arc<dyn BootRelay>) -> Result<Ended, StoreError> {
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
                Ok(None) => return Ok(Ended::Closed),
                Err(s) => return ended(self, &s),
            };
            let Some((id, asked)) = asked(request) else {
                tracing::warn!(
                    "the controller program asked its relay what this version cannot read"
                );
                return Err(StoreError::Unavailable);
            };
            let Ok(place) = places.clone().try_acquire_owned() else {
                let answer = busy(&asked);
                if tx
                    .send(v1::RelayAnswer {
                        id,
                        answer: Some(answer),
                    })
                    .await
                    .is_err()
                {
                    return Err(StoreError::Unavailable);
                }
                continue;
            };
            let (relay, tx) = (relay.clone(), tx.clone());
            tokio::spawn(async move {
                let answer = answer(&*relay, asked).await;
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
    /// now first, until `state`'s sender is dropped or the call ends: [`Ended`] when it ended
    /// without a fault (the server stopped, `state` ended, or a newer call replaced it),
    /// [`StoreError::Unavailable`] for any other status or a lost connection. The controller
    /// program takes the end of the call, of any kind, for "not serving". The call is not bound
    /// in time: the server answers its head at once.
    pub async fn report_serving(
        &self,
        mut state: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Ended, StoreError> {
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
        let mut rpc = self.0.serving.clone();
        let ended = self.state_ends(rpc.state(ReceiverStream::new(rx))).await;
        forward.abort();
        ended
    }

    /// Says that the customers' program serves (`Serving.State` on its own socket, protocol 17,
    /// #571), as [`Client::report_serving`] says it of the serving program. The controller program
    /// decides nothing from it.
    pub async fn report_customers(
        &self,
        state: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Ended, StoreError> {
        self.report_serving(state).await
    }

    /// Says the scheduler's state (`Scheduling.State`, protocol 16, the scheduling caller's): the one
    /// `state` holds now, then each change, the changes within [`SAID_EVERY`] coalesced, and without
    /// one the same again every [`SAID_AGAIN`] (the server drops one that fails its checks), until the
    /// call ends, as [`Client::report_serving`]'s does. A state this version does not know is not
    /// sent. The controller program takes the end of the call for "no scheduling program".
    pub async fn report_scheduler(
        &self,
        state: SchedulerStatusHandle,
    ) -> Result<Ended, StoreError> {
        let (tx, rx) = mpsc::channel(1);
        // Ended with this call, also when its caller drops it.
        let mut forward = tokio::task::JoinSet::new();
        forward.spawn(async move {
            let mut changes = state.changes();
            loop {
                let now = changes.borrow_and_update().clone().to_wire();
                if now.state.is_some() && tx.send(now).await.is_err() {
                    return;
                }
                tokio::time::sleep(SAID_EVERY).await;
                // Its sender is `state`, held here: it changed, or it is time to say it again.
                let _ = tokio::time::timeout(SAID_AGAIN, changes.changed()).await;
            }
        });
        let mut rpc = self.0.scheduling.clone();
        self.state_ends(rpc.state(ReceiverStream::new(rx))).await
    }

    /// Waits for the end of the state call that `opened` opens.
    async fn state_ends(
        &self,
        opened: impl Future<Output = Result<Response<Streaming<v1::StateAnswer>>, Status>>,
    ) -> Result<Ended, StoreError> {
        let mut answers = opened.await.map_err(|s| self.lost(&s))?.into_inner();
        loop {
            // The server sends nothing on it: only its end counts.
            match answers.message().await {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(Ended::Closed),
                Err(s) => return ended(self, &s),
            }
        }
    }
}
