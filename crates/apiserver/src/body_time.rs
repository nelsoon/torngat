//! The time a client has to send a request's body. A request holds its place ([`crate::places`])
//! while its body is read, and a client that vanished says nothing: without a bound here its
//! request would hold the place until the program ends.
//!
//! Once, in the gate ([`crate::auth::gate`]), for every request that takes a place: any body ends
//! after [`BODY_IDLE`] without a byte, and one that is not an image part after [`BODY_TIME`] in
//! all, or [`SIGN_IN_BODY_TIME`]. The request is then answered `408` ([`crate::ApiError::BodyTooSlow`]) whatever its handler
//! made of the cut body, and its connection is closed.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use hyper::body::{Frame, SizeHint};
use tokio::time::{Instant, Sleep};

/// How long a body may send nothing while it is waited for. The time this server takes with what
/// came (writing a part to disk) does not count.
pub const BODY_IDLE: Duration = Duration::from_secs(30);
/// How long a body that is not an image part may take in all.
pub const BODY_TIME: Duration = Duration::from_secs(30);
/// The same of a request for a session, the one body that somebody without any role may send: a few
/// hundred bytes. Chosen, not measured.
pub const SIGN_IN_BODY_TIME: Duration = Duration::from_secs(5);

/// Whether a body was cut because it took too long.
#[derive(Debug, Clone, Default)]
pub(crate) struct Late(Arc<AtomicBool>);

impl Late {
    pub(crate) fn is_late(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// `body` within its time: [`BODY_IDLE`], and `in_all` from now if given.
pub(crate) fn within(body: Body, in_all: Option<Duration>) -> (Body, Late) {
    let late = Late::default();
    let timed = Timed {
        body,
        idle: Box::pin(tokio::time::sleep(BODY_IDLE)),
        waiting: false,
        end: in_all.map(|t| Box::pin(tokio::time::sleep(t))),
        late: late.clone(),
    };
    (Body::new(timed), late)
}

struct Timed {
    body: Body,
    /// Counts from the last byte that came, while `waiting`.
    idle: Pin<Box<Sleep>>,
    waiting: bool,
    end: Option<Pin<Box<Sleep>>>,
    late: Late,
}

#[derive(Debug, thiserror::Error)]
#[error("the body did not arrive in time")]
struct TooSlow;

impl HttpBody for Timed {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.body).poll_frame(cx) {
            self.waiting = false;
            return Poll::Ready(frame);
        }
        if !self.waiting {
            self.waiting = true;
            self.idle.as_mut().reset(Instant::now() + BODY_IDLE);
        }
        let idle = self.idle.as_mut().poll(cx).is_ready();
        let ended = |end: &mut Pin<Box<Sleep>>| end.as_mut().poll(cx).is_ready();
        if !idle && !self.end.as_mut().is_some_and(ended) {
            return Poll::Pending;
        }
        self.late.0.store(true, Ordering::Relaxed);
        Poll::Ready(Some(Err(axum::Error::new(TooSlow))))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
