//! What the servers and clients of the local sockets that are not the seam's share: the liveness
//! stream's ([`crate::heard`]) and the channel's for consoles and uploads ([`crate::channel`]).
//! The socket itself, and who is admitted, is [`crate::server::Socket`]'s.

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::{Request, Status};
use torngat_proto::http2::{
    KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, MAX_HEADER_LIST_BYTES, MAX_LOCAL_ERROR_RESETS,
    MAX_PENDING_ACCEPT_RESETS,
};

use crate::server::{RELEASE, Socket};

/// The least time between two warnings of one thing.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// How long a stopping server's connections have to end before they are cut.
const STOP_GRACE: Duration = Duration::from_secs(1);

/// Whether to warn again, at most every [`WARN_EVERY`], of what `last` says when it was last warned
/// of.
pub(crate) fn warns(last: &Mutex<Option<Instant>>) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last.is_none_or(|w| w.elapsed() >= WARN_EVERY);
    if due {
        *last = Some(Instant::now());
    }
    due
}

/// The protocol number each call of a protocol names, and where; as a client's interceptor, adds
/// it and the release to a call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Names {
    pub(crate) protocol: u32,
    pub(crate) protocol_header: &'static str,
    pub(crate) release_header: &'static str,
    /// What the server is, for its refusal.
    pub(crate) server: &'static str,
}

impl tonic::service::Interceptor for Names {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let metadata = request.metadata_mut();
        metadata.insert(self.protocol_header, MetadataValue::from(self.protocol));
        metadata.insert(self.release_header, MetadataValue::from_static(RELEASE));
        Ok(request)
    }
}

/// A server's: checks the protocol number and the release a call names, before its body is decoded.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Gate {
    pub(crate) names: Names,
    /// The release a call must name.
    pub(crate) release: &'static str,
}

impl tonic::service::Interceptor for Gate {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let header = |name| request.metadata().get(name).and_then(|v| v.to_str().ok());
        let Names { protocol, .. } = self.names;
        if header(self.names.protocol_header) != Some(protocol.to_string().as_str())
            || header(self.names.release_header) != Some(self.release)
        {
            return Err(Status::failed_precondition(format!(
                "this {} server speaks protocol {protocol} of release {} only",
                self.names.server, self.release
            )));
        }
        Ok(request)
    }
}

/// A second handle on each connection's socket, to cut those still open when the server stops.
#[derive(Clone, Default)]
pub(crate) struct Cuts(Arc<Mutex<Vec<std::sync::Weak<std::os::unix::net::UnixStream>>>>);

impl Cuts {
    /// What the accept loop keeps of a connection admitted: its stream, and a handle on it held
    /// as long as the connection, listed here.
    fn keep(
        self,
    ) -> impl FnMut(
        tokio::net::UnixStream,
    )
        -> std::io::Result<(tokio::net::UnixStream, Arc<std::os::unix::net::UnixStream>)>
    + Send
    + 'static {
        move |stream| {
            let stream = stream.into_std()?;
            let handle = Arc::new(stream.try_clone()?);
            let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            all.retain(|c| c.strong_count() > 0);
            all.extend([Arc::downgrade(&handle)]);
            Ok((tokio::net::UnixStream::from_std(stream)?, handle))
        }
    }

    /// Cuts every connection still open.
    fn cut_all(&self) {
        let all = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        for c in all.iter().filter_map(std::sync::Weak::upgrade) {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// A server's transport, taking `streams` calls at once on a connection.
pub(crate) fn builder(streams: u32) -> tonic::transport::Server {
    tonic::transport::Server::builder()
        .http2_max_header_list_size(MAX_HEADER_LIST_BYTES)
        .http2_max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESETS))
        .http2_max_pending_accept_reset_streams(Some(MAX_PENDING_ACCEPT_RESETS))
        .http2_keepalive_interval(Some(KEEPALIVE_INTERVAL))
        .http2_keepalive_timeout(Some(KEEPALIVE_TIMEOUT))
        .max_concurrent_streams(streams)
}

/// Serves `router` on `socket` until `stop` completes: then `stopping` says so (the server's calls
/// end on it), connections still open after [`STOP_GRACE`] are cut, and the socket's file is
/// removed (if it is still this server's).
pub(crate) async fn serve(
    socket: Socket,
    router: tonic::transport::server::Router,
    stopping: tokio::sync::watch::Sender<bool>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Result<(), tonic::transport::Error> {
    let bound = socket.bound();
    let mut stopped = stopping.subscribe();
    let cuts = Cuts::default();
    let incoming = socket.admit(cuts.clone().keep());
    let serve = router.serve_with_incoming_shutdown(ReceiverStream::new(incoming), async move {
        stop.await;
        stopping.send_replace(true);
    });
    tokio::pin!(serve);
    let ended = tokio::select! {
        r = &mut serve => Some(r),
        _ = stopped.wait_for(|s| *s) => None,
    };
    let served = match ended {
        Some(r) => r,
        None => match tokio::time::timeout(STOP_GRACE, &mut serve).await {
            Ok(r) => r,
            Err(_) => {
                cuts.cut_all();
                serve.await
            }
        },
    };
    cuts.cut_all();
    bound.remove();
    served
}
