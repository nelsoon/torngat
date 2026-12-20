//! What one member can hold open on a listener: established connections (per member and in all),
//! held only while the listener's check keeps them ([`Connections::open`], [`Close`]), and the
//! time a unary request's body may take to arrive.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::task::AtomicWaker;
use rustls::pki_types::CertificateDer;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::server::TlsStream;
use tonic::transport::server::{Connected, TcpConnectInfo, TlsConnectInfo};
use torngat_api::Name;

/// Established connections on one listener: at most `per_member` of one member (named by its
/// certificate) and `total` in all; and each one's certificate chain and close flag, for the
/// listener's check.
#[derive(Debug)]
pub(crate) struct Connections {
    per_member: usize,
    total: Arc<Semaphore>,
    members: Arc<Mutex<HashMap<Name, usize>>>,
    open: Arc<Mutex<HashMap<u64, Open>>>,
    next: AtomicU64,
}

/// An established connection as the listener's check sees it.
#[derive(Debug, Clone)]
pub(crate) struct Open {
    pub certs: Vec<CertificateDer<'static>>,
    pub close: Arc<Close>,
    pub made: std::time::Instant,
}

/// The flag that closes a connection: once set, its reads and writes fail, and an idle one is
/// woken to see it. Also what a removed member's connection has been through on a listener that
/// takes no former address (Q461 c): when the check first judged it removed, and when a call on it
/// was refused as removed.
#[derive(Debug, Default)]
pub(crate) struct Close {
    set: AtomicBool,
    reader: AtomicWaker,
    removed: Mutex<Removed>,
}

/// When a connection was first judged removed, and when a call on it was refused as removed.
#[derive(Debug, Default)]
struct Removed {
    since: Option<Instant>,
    heard: Option<Instant>,
}

impl Close {
    pub(crate) fn close(&self) {
        self.set.store(true, Ordering::SeqCst);
        self.reader.wake();
    }

    /// A call on this connection was refused as removed (its answer is made now).
    pub(crate) fn heard_removed(&self) {
        let mut r = self.removed.lock().unwrap_or_else(PoisonError::into_inner);
        r.heard.get_or_insert_with(Instant::now);
    }

    /// The check judges this connection removed now (on a listener that takes no former address):
    /// whether to close it, once a call on it was refused as removed about one check ago (at least
    /// `answered`: its answer has had that long to be written), or `grace` after the check first
    /// judged it removed (so up to about one check more after this replica knew).
    pub(crate) fn removed_due(&self, answered: Duration, grace: Duration) -> bool {
        let mut r = self.removed.lock().unwrap_or_else(PoisonError::into_inner);
        let since = *r.since.get_or_insert_with(Instant::now);
        r.heard.is_some_and(|t| t.elapsed() >= answered) || since.elapsed() >= grace
    }

    fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }
}

/// A connection's places, given back when it closes, and its entry among the open ones.
#[derive(Debug)]
pub(crate) struct Place {
    _total: OwnedSemaphorePermit,
    node: Name,
    members: Arc<Mutex<HashMap<Name, usize>>>,
    id: u64,
    open: Arc<Mutex<HashMap<u64, Open>>>,
    close: Arc<Close>,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
        let mut m = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.node) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.node);
            }
        }
    }
}

impl Connections {
    pub(crate) fn new(per_member: usize, total: usize) -> Self {
        Self {
            per_member,
            total: Arc::new(Semaphore::new(total)),
            members: Arc::default(),
            open: Arc::default(),
            next: AtomicU64::new(0),
        }
    }

    /// A place for a connection of `node`, whose client presented `certs`, if one is left for it
    /// and in all.
    pub(crate) fn take(&self, node: Name, certs: Vec<CertificateDer<'static>>) -> Option<Place> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        {
            let mut m = self.members.lock().unwrap_or_else(PoisonError::into_inner);
            let n = m.entry(node.clone()).or_insert(0);
            if *n >= self.per_member {
                return None;
            }
            *n += 1;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let close = Arc::new(Close::default());
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                Open {
                    certs,
                    close: close.clone(),
                    made: std::time::Instant::now(),
                },
            );
        Some(Place {
            _total: total,
            node,
            members: self.members.clone(),
            id,
            open: self.open.clone(),
            close,
        })
    }

    /// The established connections now.
    pub(crate) fn open(&self) -> Vec<Open> {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }
}

/// A TLS connection that holds its place until it closes. Once its place's [`Close`] is set,
/// its reads and writes fail (`ConnectionAborted`), so that the server drops it.
#[derive(Debug)]
pub(crate) struct Counted {
    inner: TlsStream<TcpStream>,
    place: Place,
}

impl Counted {
    pub(crate) fn new(inner: TlsStream<TcpStream>, place: Place) -> Self {
        Self { inner, place }
    }

    fn closed(&self) -> Option<std::io::Error> {
        self.place.close.is_set().then(|| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "closed by the listener's check",
            )
        })
    }
}

/// What the gate learns of a call's connection: its TLS details (the client's certificates) and
/// its [`Close`], on which a refusal as removed is noted (Q461 c).
#[derive(Debug, Clone)]
pub(crate) struct PeerConnectInfo {
    pub tls: TlsConnectInfo<TcpConnectInfo>,
    pub close: Arc<Close>,
}

impl Connected for Counted {
    type ConnectInfo = PeerConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        PeerConnectInfo {
            tls: self.inner.connect_info(),
            close: self.place.close.clone(),
        }
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // Registered before the flag is read: a close set after the read wakes this reader.
        this.place.close.reader.register(cx.waker());
        if let Some(e) = this.closed() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.closed() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.closed() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.closed() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.closed() {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// A request body that must have arrived whole within a time limit: past it, the call ends with
/// `DEADLINE_EXCEEDED` and what was buffered for it is dropped.
pub(crate) struct Timed {
    inner: tonic::body::Body,
    limit: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl Timed {
    pub(crate) fn new(inner: tonic::body::Body, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            sleep: Box::pin(tokio::time::sleep(limit)),
        }
    }
}

impl http_body::Body for Timed {
    type Data = Bytes;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, tonic::Status>>> {
        let this = self.get_mut();
        if let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) {
            return Poll::Ready(frame);
        }
        if this.sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(tonic::Status::deadline_exceeded(format!(
                "the request did not arrive within {} ms",
                this.limit.as_millis()
            )))));
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}
