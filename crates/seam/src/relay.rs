//! The boot proof's relay (#144 S2-4c, S2-6b; spec-144-s2-6 3.5 point 2): what carries a boot
//! proof's request from the controller program to a node's `Requests` stream and the node's quote
//! back. It decides nothing: the controller program makes the nonce, takes it once and checks the
//! quote (`torngat_controller::boot`); what a relay answers is the node's, untrusted, and the
//! stream it names is the serving program's word.
//!
//! Two implementations of one trait ([`BootRelay`]): the node links of the serving code
//! (`torngat_controller::links::Links`), in the process that holds them; and [`RelayOverSeam`],
//! the controller program's side of `seam.proto`'s `Relay` service, which asks the serving
//! program's links across the socket (the serving program answers with its own `Links`,
//! [`crate::client::Client::serve_relay`]). Nothing in a running program uses the second yet
//! (S2-6e).
//!
//! [`RelayOverSeam`] holds one relay call at a time: a newer one replaces the older, whose
//! requests in flight fail as a closed link ([`RelayFailure::NotConnected`]); and a proof is bound
//! to the call that carried it: [`BootRelay::stream_of`] answers a node's stream only while the
//! call that carried a proof of that node is the one open, and nothing otherwise. So a serving program started
//! again between a proof and the check of its connection gives no stream, and the keys a leader
//! needs are refused (`ConnectionChanged`). It bounds its requests in flight ([`IN_FLIGHT`]); the
//! bound of a proof's time is the boot proof's code's, which waits for [`BootRelay::prove`] no
//! longer than its own bound, so that a silent relay frees its nonce.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tonic::Status;
use torngat_proto::seam::v1;
use uuid::Uuid;

use crate::wire::{Wire, WireError, refused};

/// A node's quote as it answered a boot proof's request (the control protocol's message, with the
/// attestation key it names), untrusted.
pub type NodeQuote = torngat_proto::v1::BootQuote;

/// What [`BootRelay::prove`] answers, later: the node's quote and the number of the `Requests`
/// stream it came on.
pub type RelayFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(NodeQuote, u64), RelayFailure>> + Send + 'a>>;

/// What [`BootRelay::stream_of`] answers, later.
pub type StreamFuture<'a> = Pin<Box<dyn Future<Output = Option<u64>> + Send + 'a>>;

/// What carries a boot proof's request to a node and its answer back (#144 S2-4c, spec-144-s2-4
/// 5.2): the serving code's links in one process, [`RelayOverSeam`] across the seam (S2-6b).
pub trait BootRelay: Send + Sync + std::fmt::Debug {
    /// Sends `nonce` to the node of id `node` on its `Requests` stream: its quote, and the stream
    /// it came on.
    fn prove<'a>(&'a self, node: Uuid, nonce: &'a [u8]) -> RelayFuture<'a>;
    /// The number of the node's open `Requests` stream, if it has one.
    fn stream_of(&self, node: Uuid) -> StreamFuture<'_>;
}

/// Why a relay gave no quote: a node's link's failure, as `seam.proto`'s `LinkFailure` carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayFailure {
    /// The node is not connected, or its stream (or the relay) closed before the answer.
    #[error("the node is not connected to this controller")]
    NotConnected,
    /// Too many requests to the node, or on the relay.
    #[error("too many requests to the node; retry")]
    Busy,
    /// The node did not answer in time.
    #[error("the node did not answer")]
    NoAnswer,
    /// The node could not answer, or answered something else.
    #[error("the node could not answer")]
    Failed,
}

/// Requests in flight on the relay of one socket: one more is answered [`RelayFailure::Busy`]
/// (a proof) or no stream (a stream's question). As many proofs as the controller program's
/// nonces outstanding allow (`torngat_attest::boot::MAX_NONCES`, 256) would not all be answered
/// within a node's ten seconds anyway; 64 is a starting judgement, as the seam's other bounds.
pub const IN_FLIGHT: usize = 64;

/// How long [`RelayOverSeam`]'s [`BootRelay::stream_of`] waits for its answer: past it, no stream
/// (the check of the connection then refuses, it fails closed).
pub const STREAM_OF_WITHIN: Duration = Duration::from_secs(10);

/// An answer waited for, by the request's id.
#[derive(Debug)]
enum Waiter {
    /// A proof of the node of this id.
    Prove(
        Uuid,
        oneshot::Sender<Result<(NodeQuote, u64), RelayFailure>>,
    ),
    StreamOf(oneshot::Sender<Option<u64>>),
}

/// The relay call open now.
#[derive(Debug)]
struct Attached {
    /// Its number among the calls attached.
    call: u64,
    /// Its answer stream: the requests, and the status it ends with.
    requests: mpsc::Sender<Result<v1::RelayRequest, Status>>,
    waiting: HashMap<u64, Waiter>,
    /// The nodes a proof of which this call carried.
    carried: HashSet<Uuid>,
}

#[derive(Debug, Default)]
struct Hub {
    current: Option<Attached>,
    /// The calls attached so far: the number of the last.
    calls: u64,
    /// The id of the last request.
    ids: u64,
}

/// The controller program's side of the seam's `Relay` service (#144 S2-6b): a [`BootRelay`]
/// whose requests go to the serving program's relay call on the serving socket. Cheap to clone:
/// clones share the call. The seam's server attaches each call it is asked
/// ([`crate::server::Server::relay`]).
#[derive(Debug, Clone, Default)]
pub struct RelayOverSeam(Arc<Mutex<Hub>>);

/// Takes a request's waiter out when its caller stops waiting, answered or not.
struct Forget<'a> {
    relay: &'a RelayOverSeam,
    call: u64,
    id: u64,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        let mut hub = self.relay.lock();
        if let Some(a) = hub.current.as_mut().filter(|a| a.call == self.call) {
            a.waiting.remove(&self.id);
        }
    }
}

impl RelayOverSeam {
    fn lock(&self) -> std::sync::MutexGuard<'_, Hub> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Attaches a new relay call in place of the one open (its requests in flight fail as a closed
    /// link, and the proofs it carried no longer name a stream): its number, and the stream of
    /// its requests.
    pub(crate) fn attach(&self) -> (u64, mpsc::Receiver<Result<v1::RelayRequest, Status>>) {
        let (tx, rx) = mpsc::channel(IN_FLIGHT);
        let mut hub = self.lock();
        hub.calls += 1;
        let call = hub.calls;
        hub.current = Some(Attached {
            call,
            requests: tx,
            waiting: HashMap::new(),
            carried: HashSet::new(),
        });
        (call, rx)
    }

    /// Ends call `call` if it is still the one open: its requests in flight fail as a closed link,
    /// and its answer stream ends, with `status` if one is given and there is room for it.
    pub(crate) fn detach(&self, call: u64, status: Option<Status>) {
        let mut hub = self.lock();
        if hub.current.as_ref().is_some_and(|a| a.call == call) {
            if let (Some(a), Some(s)) = (&hub.current, status) {
                let _ = a.requests.try_send(Err(s));
            }
            hub.current = None;
        }
    }

    /// Whether a relay call is open (tests).
    #[cfg(any(test, feature = "test-util"))]
    pub fn attached(&self) -> bool {
        self.lock().current.is_some()
    }

    /// The answer `answer` of call `call`: given to its request's waiter, if that call is still
    /// the one open and the request is still waited for; dropped otherwise. An answer that does
    /// not convert, or that answers another kind of request, is refused: the caller ends the call.
    pub(crate) fn answer(&self, call: u64, answer: v1::RelayAnswer) -> Result<(), WireError> {
        use v1::relay_answer::Answer;
        let kind = answer
            .answer
            .ok_or_else(|| refused("a relay's answer left unset"))?;
        let mut hub = self.lock();
        let Some(a) = hub.current.as_mut().filter(|a| a.call == call) else {
            return Ok(());
        };
        let Some(waiter) = a.waiting.remove(&answer.id) else {
            return Ok(());
        };
        match (waiter, kind) {
            (Waiter::Prove(node, tx), Answer::Proved(p)) => {
                let proved = proved(p)?;
                a.carried.insert(node);
                let _ = tx.send(Ok(proved));
            }
            (Waiter::Prove(_, tx), Answer::Failed(f)) => {
                let _ = tx.send(Err(RelayFailure::from_wire(f)?));
            }
            (Waiter::StreamOf(tx), Answer::Stream(s)) => {
                let _ = tx.send(s.stream);
            }
            _ => return Err(refused("a relay's answer of another kind than its request")),
        }
        Ok(())
    }

    /// Sends `request` on the call open, its answer to be given to the waiter `waiter` makes:
    /// the call's number and the request's id, or the refusal (no call open: `NotConnected`; too
    /// many in flight: `Busy`).
    fn send(
        &self,
        request: v1::relay_request::Request,
        waiter: Waiter,
    ) -> Result<(u64, u64), RelayFailure> {
        let mut hub = self.lock();
        hub.ids += 1;
        let id = hub.ids;
        let a = hub.current.as_mut().ok_or(RelayFailure::NotConnected)?;
        if a.waiting.len() >= IN_FLIGHT {
            return Err(RelayFailure::Busy);
        }
        a.requests
            .try_send(Ok(v1::RelayRequest {
                id,
                request: Some(request),
            }))
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => RelayFailure::Busy,
                mpsc::error::TrySendError::Closed(_) => RelayFailure::NotConnected,
            })?;
        a.waiting.insert(id, waiter);
        Ok((a.call, id))
    }
}

/// A proof's answer, converted: the quote is required, and comes back with the attestation key the
/// node named.
fn proved(p: v1::RelayProved) -> Result<(NodeQuote, u64), WireError> {
    let q = p
        .quote
        .ok_or_else(|| refused("a relay's quote left unset"))?;
    Ok((
        NodeQuote {
            quote: q.quote,
            signature: q.signature,
            pcr7: q.pcr7,
            pcr11: q.pcr11,
            event_log: q.event_log,
            ak_public: p.ak_public,
        },
        p.stream,
    ))
}

/// The answer of the serving program's side to a proof (the node's quote, as
/// [`crate::client::Client::serve_relay`] sends it).
pub(crate) fn proved_to_wire(quote: NodeQuote, stream: u64) -> v1::RelayProved {
    v1::RelayProved {
        quote: Some(v1::BootQuote {
            quote: quote.quote,
            signature: quote.signature,
            pcr7: quote.pcr7,
            pcr11: quote.pcr11,
            event_log: quote.event_log,
        }),
        ak_public: quote.ak_public,
        stream,
    }
}

impl BootRelay for RelayOverSeam {
    fn prove<'a>(&'a self, node: Uuid, nonce: &'a [u8]) -> RelayFuture<'a> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let request = v1::relay_request::Request::Prove(v1::ProveRequest {
                uid: node.to_wire(),
                nonce: nonce.to_vec(),
            });
            let (call, id) = self.send(request, Waiter::Prove(node, tx))?;
            let _forget = Forget {
                relay: self,
                call,
                id,
            };
            // The call replaced or ended before the answer: a closed link.
            rx.await.unwrap_or(Err(RelayFailure::NotConnected))
        })
    }

    fn stream_of(&self, node: Uuid) -> StreamFuture<'_> {
        Box::pin(async move {
            let carried = {
                let hub = self.lock();
                hub.current
                    .as_ref()
                    .is_some_and(|a| a.carried.contains(&node))
            };
            // A node no proof of which this call carried: no stream.
            if !carried {
                return None;
            }
            let (tx, rx) = oneshot::channel();
            let request = v1::relay_request::Request::StreamOf(v1::StreamOfRequest {
                uid: node.to_wire(),
            });
            let (call, id) = self.send(request, Waiter::StreamOf(tx)).ok()?;
            let _forget = Forget {
                relay: self,
                call,
                id,
            };
            let stream = tokio::time::timeout(STREAM_OF_WITHIN, rx)
                .await
                .ok()?
                .ok()?;
            // Asked of the call that carried the proof, and answered by it: still that call.
            let still = self
                .lock()
                .current
                .as_ref()
                .is_some_and(|a| a.call == call && a.carried.contains(&node));
            stream.filter(|_| still)
        })
    }
}
