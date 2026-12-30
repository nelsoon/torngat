//! The boot attestation's relay (#144 S2-4c, S2-6b; spec-144-s2-6 3.5 point 2): what carries a boot
//! attestation's request from the controller program to a node's `Requests` stream and the node's quote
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
//! requests in flight fail as a closed link ([`RelayFailure::NotConnected`]) and which ends
//! `ABORTED` ([`torngat_proto::seam::REPLACED`]). A proof is bound to the call that carried it and
//! to the stream the serving program named: the stream number [`BootRelay::prove`] answers is the
//! controller program's own, made for that call and that serving stream, never made twice (a
//! serving program started again numbers its streams from the start). [`BootRelay::stream_of`]
//! answers a node's stream only while the call that carried the node's last proof is the one
//! open, and only when the serving program still names the stream of that proof: the number made
//! for it. A proof the relay answered with a failure marks nothing. So a serving program started
//! again between a proof and the check of its connection gives another number, or none, and the
//! keys a leader needs are refused (`ConnectionChanged`). It bounds its requests in flight
//! ([`IN_FLIGHT`]); the bound of a proof's time is the boot attestation's code's, which waits for
//! [`BootRelay::prove`] no longer than its own bound, so that a silent relay frees its nonce.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tonic::Status;
use torngat_proto::seam::{REPLACED, v1};
use uuid::Uuid;

use crate::wire::{Wire, WireError, refused};

/// A node's quote as it answered a boot attestation's request (the control protocol's message, with the
/// attestation key it names), untrusted.
pub type NodeQuote = torngat_proto::v1::BootQuote;

/// What [`BootRelay::prove`] answers, later: the node's quote and the number of the `Requests`
/// stream it came on.
pub type RelayFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(NodeQuote, u64), RelayFailure>> + Send + 'a>>;

/// What [`BootRelay::stream_of`] answers, later.
pub type StreamFuture<'a> = Pin<Box<dyn Future<Output = Option<u64>> + Send + 'a>>;

/// What carries a boot attestation's request to a node and its answer back (#144 S2-4c, spec-144-s2-4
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
    /// The stream of each node's last proof this call carried.
    carried: HashMap<Uuid, Carried>,
}

/// The stream of a node's last proof: the serving program's number, and the controller
/// program's own for it.
#[derive(Debug, Clone, Copy)]
struct Carried {
    serving: u64,
    local: u64,
}

#[derive(Debug, Default)]
struct Hub {
    current: Option<Attached>,
    /// The calls attached so far: the number of the last.
    calls: u64,
    /// The id of the last request.
    ids: u64,
    /// The last stream number made ([`Carried::local`]).
    locals: u64,
}

/// The hub and the number of the call open, which a call's task watches to end once replaced.
#[derive(Debug)]
struct Shared {
    hub: Mutex<Hub>,
    calls: watch::Sender<u64>,
}

/// The controller program's side of the seam's `Relay` service (#144 S2-6b): a [`BootRelay`]
/// whose requests go to the serving program's relay call on the serving socket. Cheap to clone:
/// clones share the call. The controller program makes one, gives it to the seam's server
/// ([`crate::server::Server::with_relay`]), which attaches each call it is asked, and to its boot
/// attestation.
#[derive(Debug, Clone)]
pub struct RelayOverSeam(Arc<Shared>);

impl Default for RelayOverSeam {
    fn default() -> Self {
        Self(Arc::new(Shared {
            hub: Mutex::default(),
            calls: watch::Sender::new(0),
        }))
    }
}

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
        self.0.hub.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Attaches a new relay call in place of the one open (its requests in flight fail as a closed
    /// link, the proofs it carried no longer name a stream, and its answer stream ends `ABORTED`):
    /// its number, and the stream of its requests. Each stream has a place more than the requests
    /// it may hold ([`RelayOverSeam::send`]), so that its end's status always has room.
    pub(crate) fn attach(&self) -> (u64, mpsc::Receiver<Result<v1::RelayRequest, Status>>) {
        let (tx, rx) = mpsc::channel(IN_FLIGHT + 1);
        let mut hub = self.lock();
        hub.calls += 1;
        let call = hub.calls;
        let older = hub.current.replace(Attached {
            call,
            requests: tx,
            waiting: HashMap::new(),
            carried: HashMap::new(),
        });
        if let Some(older) = older {
            let _ = older.requests.try_send(Err(Status::aborted(REPLACED)));
        }
        self.0.calls.send_replace(call);
        (call, rx)
    }

    /// The number of the call open, or of the last one attached: a call's task ends once it is
    /// another.
    pub(crate) fn calls(&self) -> watch::Receiver<u64> {
        self.0.calls.subscribe()
    }

    /// Ends call `call` if it is still the one open: its requests in flight fail as a closed link,
    /// and its answer stream ends, with `status` if one is given (its place is kept for it).
    pub(crate) fn detach(&self, call: u64, status: Option<Status>) {
        let mut hub = self.lock();
        if let Some(a) = hub.current.take_if(|a| a.call == call)
            && let Some(s) = status
        {
            let _ = a.requests.try_send(Err(s));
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
        let Hub {
            current, locals, ..
        } = &mut *hub;
        let Some(a) = current.as_mut().filter(|a| a.call == call) else {
            return Ok(());
        };
        let Some(waiter) = a.waiting.remove(&answer.id) else {
            return Ok(());
        };
        match (waiter, kind) {
            (Waiter::Prove(node, tx), Answer::Proved(p)) => {
                let (quote, serving) = proved(p)?;
                // The number made for this call and this stream, or a new one.
                let local = match a.carried.get(&node) {
                    Some(c) if c.serving == serving => c.local,
                    _ => {
                        *locals += 1;
                        *locals
                    }
                };
                a.carried.insert(node, Carried { serving, local });
                let _ = tx.send(Ok((quote, local)));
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
        // The stream's last place is its end's status ([`RelayOverSeam::attach`]).
        if a.waiting.len() >= IN_FLIGHT || a.requests.capacity() <= 1 {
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
            // A node no proof of which the call open carried: no stream.
            let carried = |hub: &Hub| {
                let a = hub.current.as_ref()?;
                Some((a.call, *a.carried.get(&node)?))
            };
            let (asked_on, _) = carried(&self.lock())?;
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
                .ok()??;
            // Answered by the call asked, still open, and naming the stream of the node's last
            // proof it carried: the number made for that stream.
            let (now, last) = carried(&self.lock())?;
            (now == call && call == asked_on && last.serving == stream).then_some(last.local)
        })
    }
}
