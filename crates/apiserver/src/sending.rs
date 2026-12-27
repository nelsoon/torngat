//! An answer on its way to its client, in its request's place ([`crate::places`]).
//!
//! The place is held until the system took the answer's last byte, or the connection ended: an answer
//! that nobody reads stays in this program's memory, so it must count. Its body alone does not say
//! when: hyper drops it once it has the bytes in a buffer of its own. It flushes the connection only
//! once that buffer is empty, so a flush that is done says that all before it was taken
//! ([`OnWire`]).
//!
//! Clients that do not read would then hold the places. So a connection ends once an answer that holds
//! one has waited [`UNREAD_AT_MOST`] for its client with nothing taken. What the client takes shows
//! here when a write goes on. The system would let one go on only after megabytes, and a client that
//! is slow would be cut, so it is told to take little ahead of the client ([`AHEAD`]). Its own limit
//! (`TCP_USER_TIMEOUT`) is no help: it cuts a client that makes room for less than a segment at a
//! time, however steadily (`a_slow_reader_is_not_cut`).

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::StatusCode;
use axum::response::Response;
use hyper::body::{Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Sleep, sleep};
use tokio_rustls::server::TlsStream;

use crate::places::Held;

/// How long a client may take nothing of an answer that waits for it: as a body may send nothing
/// ([`crate::body_time::BODY_IDLE`]), and as long as a console's client.
pub const UNREAD_AT_MOST: Duration = Duration::from_secs(30);

/// What the system takes of a connection's bytes before they can be sent, about: it ends the
/// segment that it fills, of 64 KiB at most. With as much in the TLS layer, a write goes on for each
/// 128 KiB that the client takes, at the latest. What is sent and not yet acknowledged is not in it,
/// so it slows nobody.
const AHEAD: u32 = 16 << 10;

/// The answers of one connection that hold places. In its requests' extensions, for the gate. The
/// places go with the connection: nothing else keeps this.
#[derive(Debug, Clone, Default)]
pub(crate) struct Answers(Arc<Mutex<State>>);

#[derive(Debug, Default)]
struct State {
    /// Those whose body hyper has not taken whole.
    begun: usize,
    /// The places of those that it has, until its buffer is empty.
    buffered: Vec<Arc<Held>>,
}

impl Answers {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `answer`, which holds `place` until it is sent. An upgrade is no answer to wait for: the console
    /// that follows holds none.
    pub(crate) fn hold(self, answer: Response, place: Arc<Held>) -> Response {
        if answer.status() == StatusCode::SWITCHING_PROTOCOLS {
            return answer;
        }
        self.lock().begun += 1;
        answer.map(|body| {
            Body::new(Holding {
                body,
                place: Some(place),
                answers: self,
            })
        })
    }

    fn are_waited_for(&self) -> bool {
        let st = self.lock();
        st.begun > 0 || !st.buffered.is_empty()
    }

    /// All that hyper had in its buffer was taken.
    fn flushed(&self) {
        // Dropped once the lock is free.
        let _sent = std::mem::take(&mut self.lock().buffered);
    }
}

/// An answer's body, and the place it holds.
struct Holding {
    body: Body,
    place: Option<Arc<Held>>,
    answers: Answers,
}

impl Drop for Holding {
    fn drop(&mut self) {
        let mut st = self.answers.lock();
        st.begun -= 1;
        st.buffered.extend(self.place.take());
    }
}

impl HttpBody for Holding {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// What a connection is served on.
pub(crate) trait Wire: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// The system takes at most about `bytes` more than it can send.
    fn take_ahead(&self, bytes: u32) -> io::Result<()>;
}

impl Wire for TlsStream<TcpStream> {
    fn take_ahead(&self, bytes: u32) -> io::Result<()> {
        socket2::SockRef::from(self.get_ref().0).set_tcp_notsent_lowat(bytes)
    }
}

/// A test's, whose buffer is small.
#[cfg(test)]
impl Wire for tokio::io::DuplexStream {
    fn take_ahead(&self, _: u32) -> io::Result<()> {
        Ok(())
    }
}

/// A connection's IO, which tells its [`Answers`] when they are sent, and ends when one is not read.
pub(crate) struct OnWire<IO> {
    io: IO,
    answers: Answers,
    unread_at_most: Duration,
    /// Runs while an answer waits for the client, from the last write that went on.
    unread: Option<Pin<Box<Sleep>>>,
    /// Its place among the open connections, released when the IO is dropped.
    _permit: OwnedSemaphorePermit,
}

impl<IO: Wire> OnWire<IO> {
    pub(crate) fn new(
        io: IO,
        answers: Answers,
        unread_at_most: Duration,
        permit: OwnedSemaphorePermit,
    ) -> io::Result<Self> {
        io.take_ahead(AHEAD)?;
        Ok(Self {
            io,
            answers,
            unread_at_most,
            unread: None,
            _permit: permit,
        })
    }

    /// `write`, what a write or a flush said: one that waits, waits for the client.
    fn within<T>(
        &mut self,
        cx: &mut Context<'_>,
        write: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if write.is_ready() || !self.answers.are_waited_for() {
            self.unread = None;
            return write;
        }
        let unread = self
            .unread
            .get_or_insert_with(|| Box::pin(sleep(self.unread_at_most)));
        ready!(unread.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<IO: Wire> AsyncRead for OnWire<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<IO: Wire> AsyncWrite for OnWire<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let write = Pin::new(&mut self.io).poll_write(cx, buf);
        self.within(cx, write)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flush = Pin::new(&mut self.io).poll_flush(cx);
        if matches!(flush, Poll::Ready(Ok(()))) {
            self.answers.flushed();
        }
        self.within(cx, flush)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let write = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.within(cx, write)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}
