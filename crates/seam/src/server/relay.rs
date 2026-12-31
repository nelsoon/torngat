//! The two services the controller program asks of the serving program (protocol 6, #144 S2-6b),
//! on the serving socket (the gate refuses them to the scheduling caller by name): the boot
//! attestation's relay (`Relay.ProveBoot`, [`Relays`]) and the serving program's state
//! (`Serving.State`, [`States`]); the second also on the customers' program's socket, for that
//! program's state (protocol 17, #571). Each is one call per connection and one at a time on the
//! socket: a newer call replaces the older, which ends `ABORTED` ([`REPLACED`]). Neither is among
//! the calls in flight. Each handler answers the call's head at once and leaves the call to a
//! task, so that the 30 s bound of a call does not cut it; the task ends with the call, once
//! replaced, or when the server stops (its answer stream then ends with no status), and holds
//! the connection's place for the call until then. On the scheduling socket alone, the
//! scheduler's state (`Scheduling.State`, [`SchedulerStates`], protocol 16) is held the same way.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};
use torngat_proto::seam::{REPLACED, v1};

use super::{Server, conn, invalid, place};
use crate::scheduler_state::TAKEN_EVERY;

/// The `Relay` service: each call attaches to the server's relay ([`Server::relay`]).
pub(super) struct Relays(pub(super) Arc<Server>);

/// The `Serving` service: each call is the state of the program on this socket ([`Server::serving`]).
pub(super) struct States(pub(super) Arc<Server>);

/// The `Scheduling` service: each call is the scheduler's state ([`crate::SchedulerSays`]).
pub(super) struct SchedulerStates(pub(super) Arc<Server>);

#[tonic::async_trait]
impl v1::scheduling_server::Scheduling for SchedulerStates {
    type StateStream = ReceiverStream<Result<v1::StateAnswer, Status>>;

    /// The scheduler's state: each message sets it, at most one every [`TAKEN_EVERY`], while this
    /// call is the one open; its end, of any kind, is "no scheduling program". Its answer stream
    /// sends nothing and ends as the serving program's state's does. A program that is gone ends it
    /// at once, whatever it left unread.
    async fn state(
        &self,
        r: Request<Streaming<v1::SchedulerState>>,
    ) -> Result<Response<Self::StateStream>, Status> {
        let says =
            self.0.seam.scheduler_says().ok_or_else(|| {
                Status::unimplemented("this seam server takes no scheduler's state")
            })?;
        let place = place(&conn(&r)?.states, "state calls")?;
        let call = says.came();
        let mut states = r.into_inner();
        let mut stopping = self.0.stopping.subscribe();
        let (end, answers) = mpsc::channel(1);
        tokio::spawn(async move {
            let _place = place;
            let mut next = tokio::time::Instant::now();
            let status = loop {
                let state = async {
                    tokio::time::sleep_until(next).await;
                    states.message().await
                };
                tokio::select! {
                    state = state => match state {
                        Ok(Some(s)) => call.said(s),
                        Ok(None) | Err(_) => break None,
                    },
                    () = call.replaced() => break Some(Status::aborted(REPLACED)),
                    // Its client ended it, or its connection is gone: seen here at once, on the
                    // stream itself only after the states before it, one every `TAKEN_EVERY`.
                    () = end.closed() => break None,
                    _ = stopping.wait_for(|s| *s) => break None,
                }
                next = tokio::time::Instant::now() + TAKEN_EVERY;
            };
            if let Some(s) = status {
                let _ = end.try_send(Err(s));
            }
        });
        Ok(Response::new(ReceiverStream::new(answers)))
    }
}

#[tonic::async_trait]
impl v1::relay_server::Relay for Relays {
    type ProveBootStream = ReceiverStream<Result<v1::RelayRequest, Status>>;

    /// Attaches the call to the server's relay (in place of the one open), sends the relay's
    /// requests on its answer stream and gives the answers that come on its request stream to
    /// their requests. It ends, and its requests in flight fail as a closed link, when its
    /// request stream ends or fails, when an answer does not convert (`INVALID_ARGUMENT`), when a
    /// newer call replaces it, or when the server stops.
    async fn prove_boot(
        &self,
        r: Request<Streaming<v1::RelayAnswer>>,
    ) -> Result<Response<Self::ProveBootStream>, Status> {
        let place = place(&conn(&r)?.relays, "relays")?;
        let mut answers = r.into_inner();
        let relay = self.0.relay.clone();
        let mut stopping = self.0.stopping.subscribe();
        let mut calls = relay.calls();
        let (call, requests) = relay.attach();
        tokio::spawn(async move {
            let _place = place;
            let status = loop {
                tokio::select! {
                    // Replaced: the newer call's attach ended this one's answer stream.
                    _ = calls.wait_for(|c| *c != call) => break None,
                    answer = answers.message() => match answer {
                        Ok(Some(a)) => {
                            if let Err(e) = relay.answer(call, a) {
                                tracing::warn!(error = %e, "the serving program's relay answered \
                                    what this version cannot read: the relay is closed");
                                break Some(invalid(e));
                            }
                        }
                        Ok(None) | Err(_) => break None,
                    },
                    _ = stopping.wait_for(|s| *s) => break None,
                }
            };
            relay.detach(call, status);
        });
        Ok(Response::new(ReceiverStream::new(requests)))
    }
}

/// Sets the server's state `false` when its state call `call` ends, if no newer call replaced it,
/// however it ends (its handler's future dropped among them).
struct StateEnds<'a> {
    server: &'a Server,
    call: u64,
}

impl Drop for StateEnds<'_> {
    fn drop(&mut self) {
        self.server.set_serving(self.call, false);
    }
}

impl Server {
    /// A new state call, in place of the one open: its number. The state is `false` until it says
    /// otherwise.
    fn attach_state(&self) -> u64 {
        let mut call = 0;
        self.state_calls.send_modify(|c| {
            *c += 1;
            call = *c;
            self.serving.send_replace(false);
        });
        call
    }

    /// Sets the state to `serving` if `call` is still the state call open.
    fn set_serving(&self, call: u64, serving: bool) {
        // Read under the calls' lock: a newer call cannot attach meanwhile.
        let calls = self.state_calls.borrow();
        if *calls == call {
            self.serving.send_replace(serving);
        }
    }
}

#[tonic::async_trait]
impl v1::serving_server::Serving for States {
    type StateStream = ReceiverStream<Result<v1::StateAnswer, Status>>;

    /// The serving program's state: each message sets it, at most one every [`TAKEN_EVERY`], while
    /// this call is the one open; its end, of any kind, is "not serving". Its answer stream sends nothing and ends when its
    /// request stream ends or fails, when the server stops (with no status), or when a newer
    /// call replaced it (`ABORTED`).
    async fn state(
        &self,
        r: Request<Streaming<v1::ServingState>>,
    ) -> Result<Response<Self::StateStream>, Status> {
        let place = place(&conn(&r)?.states, "state calls")?;
        let mut states = r.into_inner();
        let server = self.0.clone();
        let call = server.attach_state();
        let mut calls = server.state_calls.subscribe();
        let mut stopping = server.stopping.subscribe();
        let (end, answers) = mpsc::channel(1);
        tokio::spawn(async move {
            let _place = place;
            let _ends = StateEnds {
                server: &server,
                call,
            };
            let mut next = tokio::time::Instant::now();
            let status = loop {
                let state = async {
                    tokio::time::sleep_until(next).await;
                    states.message().await
                };
                tokio::select! {
                    state = state => match state {
                        Ok(Some(s)) => server.set_serving(call, s.serving),
                        Ok(None) | Err(_) => break None,
                    },
                    _ = calls.wait_for(|c| *c != call) => break Some(Status::aborted(REPLACED)),
                    _ = stopping.wait_for(|s| *s) => break None,
                }
                next = tokio::time::Instant::now() + TAKEN_EVERY;
            };
            if let Some(s) = status {
                let _ = end.try_send(Err(s));
            }
        });
        Ok(Response::new(ReceiverStream::new(answers)))
    }
}
