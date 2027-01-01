//! Torngat API server.
//!
//! REST/JSON following Google's API Improvement Proposals (AIP): resource-oriented paths, standard
//! methods, etags for concurrency (AIP-154), long-running operations (AIP-151), `request_id` for
//! idempotent creates (AIP-155), AIP-193 errors.
//!
//! Security rules enforced here (see docs/SECURITY-NOTES.md):
//! - every request is authenticated before routing: the key its connection's client proved in the
//!   TLS handshake must be one of the administrator keys the store keeps ([`admin_keys`]). A person's
//!   session is a credential too ([`auth`]), which they have for the token of their organization's
//!   identity provider ([`tokens`]), where the program gives the API the keys to check that with
//!   ([`customers_router`]): the customers' listener on the network. There a service account's key is
//!   one too, in the place of an administrator's;
//! - every route names the permission it needs and the scope it is asked on, or says that any
//!   authenticated caller may call it ([`routes::Access`]), checked before its handler runs and
//!   before the body is read ([`auth::gate`]);
//! - every route has a group, which says where it is served ([`routes`]): on a controller that
//!   does not lead, the administrator is sent to the leader (`307`) before the body is read;
//! - a create or an update with an unknown field or with what only the server sets is refused;
//! - all user input is validated at this boundary (names in paths, specs, labels, sizes).
//!
//! The API is served over TLS only ([`serve_tls`]), with the API's certificate from the cluster
//! CA, each side ([`routes::Side`]) on listeners of its own ([`Listener`]): one on the network, and the
//! operators' one on a loopback address too (the controller's own machine). There is no plain HTTP. Both bound
//! what a caller can make the server hold before it is authenticated: open connections, the size of
//! a request's head and the time to send it, each listener on its own. The network listener also
//! limits refused requests per address ([`auth`]); the loopback one does not, so that it stays the
//! operator's way in, and serves callers from a loopback address only. A request's body is not read
//! before it is authenticated. What a caller can make the server hold once it is authenticated is
//! bounded by [`places`]: requests served at once, in total and for one principal, with some kept
//! for the loopback listener; and what is read to decide whether it may make a request by [`load`].

#![forbid(unsafe_code)]

mod access_requests;
pub mod admin_keys;
mod allowed;
mod answer;
pub mod auth;
pub mod body_time;
mod catalog;
mod conditions;
mod console;
mod constraints;
mod creates;
mod crud;
mod custom_constraints;
mod custom_roles;
mod deny_rules;
#[cfg(feature = "describe")]
pub mod describe;
mod eligibilities;
mod error;
mod external;
mod formulas;
mod groups;
mod handlers;
mod identity_providers;
mod images;
pub mod load;
mod local_users;
mod merge;
mod networks;
mod pages;
pub mod places;
mod platform;
mod power;
mod query;
mod quotas;
pub mod revision;
mod role_bindings;
mod roles;
pub mod routes;
mod sending;
mod service_accounts;
mod shape;
pub mod shares;
mod storage;
mod super_admin;
mod suspensions;
mod tag_bindings;
mod tags;
mod tenancy;
#[cfg(feature = "test-util")]
pub mod testing;
pub mod tokens;
mod troubleshoot;
mod trusts;
mod users;
pub mod web;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use futures_util::{Stream, StreamExt};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use torngat_iam::{Evaluator, Roles};
use tower::ServiceExt;

pub use auth::{Authorized, ClientKey};
pub use console::{
    ConsoleError, ConsoleNode, Consoles, LEADS_EVERY, NO_LONGER_LEADS, Session as ConsoleSession,
};
pub use error::{ApiError, ErrorKind};
pub use formulas::Formulas;
pub use platform::backup::Backup;
pub use tenancy::{
    LOOK_EVERY, PlatformOrganization, ensure_platform_organization, ensure_while_leading,
};
pub use web::SignIns;

/// How long a connection to the web interface's pages lives ([`serve_pages_until`]): they are fetched
/// in seconds, and a browser makes another connection by itself.
pub const PAGES_CONNECTION: Duration = Duration::from_secs(120);
/// Largest accepted request body.
pub const MAX_BODY: usize = 256 * 1024;
/// Connections open at once on one listener; more are closed at once.
pub const MAX_CONNECTIONS: usize = 1024;
/// Largest request line and headers, in bytes; larger ones are answered `431` and the connection
/// closed.
pub const MAX_HEAD: usize = 64 * 1024;
/// The same on [`Listener::Pages`], which anybody may ask and which takes no credential. No more is read
/// ahead from a connection there either.
pub const PAGES_HEAD: usize = 16 * 1024;
/// Time a client has to send a request's line and headers, the first and each one after it on
/// the same connection; a connection idle for longer is closed.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Time a connection that had no request yet has for its first one once the server stops
/// ([`serve_tls_until`]).
pub const STOP_FIRST_REQUEST: Duration = Duration::from_millis(250);

#[derive(Clone, Debug)]
pub struct AppState {
    /// Its program's handle on the store (#144 S2-2): every call checked against its
    /// lists; the named operations of the controller program through it. It also names the node
    /// this controller runs on (`Seam::node`), which cannot be removed through the API nor be
    /// given a renewal token. Nodes have no `controller` role yet (#74): once they do, refuse
    /// removing a node that holds it instead.
    pub seam: torngat_seam::Seam,
    /// The administrator keys as last read, shared by every request ([`admin_keys::KeyCache`]).
    pub admin_keys: admin_keys::KeyCache,
    /// Pin of the cluster CA, embedded in the join tokens this server hands out.
    pub ca_hash: torngat_pki::CaHash,
    /// The uid of the store's cluster, in every revision token (etag) this server gives
    /// ([`revision`]): a restore makes a new one, so a token from before it is refused.
    pub cluster: torngat_store::ClusterUid,
    pub backup: Backup,
    /// Where image uploads are kept; `None`: uploads are refused.
    pub uploads: Option<torngat_uploads::Uploads>,
    /// Reads instances' console output from their nodes.
    pub consoles: Consoles,
    /// Who leads the store's group, as this replica sees it: where a request that needs the
    /// leader is sent ([`routes`]).
    pub leader: torngat_members::leader::Leader,
    /// Whether this controller is current as the leader (not used by a route yet).
    pub current: torngat_members::leader::Current,
    /// The instances on a node, from the index that this controller keeps for its nodes: what holds a
    /// removal of `compute` is shown from it. Empty in a program that keeps none: every instance is then
    /// read for that.
    pub on_nodes: torngat_seam::InstancesByNode,
    /// What kind of member serves it ([`Runs`]).
    pub runs: Runs,
    /// The requests of this side served at once, both its listeners together ([`places`]).
    pub places: places::Places,
    /// The reads for decisions of this side at once, both its listeners together ([`load`]).
    pub loads: load::Loads,
    /// The program that checks and runs customers' formulas ([`formulas`]): on the customers' side
    /// alone, whose program alone can reach it.
    pub formulas: Formulas,
}

/// What the program that serves the customers' side makes its state of ([`AppState::customers`]).
#[derive(Debug)]
pub struct Customers {
    pub seam: torngat_seam::Seam,
    pub ca_hash: torngat_pki::CaHash,
    pub cluster: torngat_store::ClusterUid,
    pub uploads: torngat_uploads::Uploads,
    pub consoles: Consoles,
    pub leader: torngat_members::leader::Leader,
    pub current: torngat_members::leader::Current,
    /// Kept by the program too, which logs what they held back ([`places::Places::log_every_minute`]).
    pub places: places::Places,
    pub formulas: Formulas,
}

/// What the operators' program makes its state of ([`AppState::operators`]).
#[derive(Debug)]
pub struct Operators {
    /// The program's handle, on which the controller program makes its backups too.
    pub seam: torngat_seam::Seam,
    pub ca_hash: torngat_pki::CaHash,
    pub cluster: torngat_store::ClusterUid,
    /// `None` on a member that does not run the controller's services: it takes no upload.
    pub uploads: Option<torngat_uploads::Uploads>,
    pub consoles: Consoles,
    pub leader: torngat_members::leader::Leader,
    pub current: torngat_members::leader::Current,
    /// As [`AppState::on_nodes`].
    pub on_nodes: torngat_seam::InstancesByNode,
    pub runs: Runs,
    /// As [`Customers::places`].
    pub places: places::Places,
}

impl AppState {
    /// The state of the operators' side: the one way a program makes it (#571). It runs no
    /// formula: those are customers'.
    pub fn operators(of: Operators) -> Result<Self, torngat_store::KeyError> {
        let Operators {
            seam,
            ca_hash,
            cluster,
            uploads,
            consoles,
            leader,
            current,
            on_nodes,
            runs,
            places,
        } = of;
        Ok(Self {
            admin_keys: admin_keys::KeyCache::new()?,
            ca_hash,
            cluster,
            backup: Backup::through(seam.clone()),
            seam,
            uploads,
            consoles,
            leader,
            current,
            on_nodes,
            runs,
            places,
            loads: load::Loads::default(),
            formulas: Formulas::default(),
        })
    }

    /// The state of the customers' side on a controller that runs the controller's services: the
    /// one way a program makes it (#571). It makes no backup: that is the operators' side's.
    pub fn customers(of: Customers) -> Result<Self, torngat_store::KeyError> {
        let Customers {
            seam,
            ca_hash,
            cluster,
            uploads,
            consoles,
            leader,
            current,
            places,
            formulas,
        } = of;
        Ok(Self {
            seam,
            admin_keys: admin_keys::KeyCache::new()?,
            ca_hash,
            cluster,
            backup: Backup::none(),
            uploads: Some(uploads),
            consoles,
            leader,
            current,
            on_nodes: torngat_seam::InstancesByNode::default(),
            runs: Runs::Services,
            places,
            loads: load::Loads::default(),
            formulas,
        })
    }
}

/// What kind of member serves the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// A controller that runs the controller's services (a voter, or a learner being promoted).
    Services,
    /// A member that does not run them (a standby, a controller member before it holds the keys,
    /// #144 8c): it answers only its version, sends everything else to the leader or answers that
    /// none is known, also when its replica takes itself for the leader, and checks a key from its
    /// own copy only ([`routes::place_on`], [`auth`]).
    NoServices,
}

async fn not_found() -> ApiError {
    ApiError::NotFound("resource".into())
}

/// Builds the HTTP router: every route of [`routes`], of both sides, each request through the gate
/// first and then served here or sent to the leader ([`auth::gate`]). For tests alone: a listener
/// serves one side ([`serve_tls`]).
#[cfg(any(test, feature = "test-util"))]
pub fn router(state: AppState) -> Router {
    router_with(state, Arc::new(Roles::default()))
}

/// [`router`], its permissions decided by `evaluator`.
#[cfg(any(test, feature = "test-util"))]
pub(crate) fn router_with(state: AppState, evaluator: Arc<dyn Evaluator>) -> Router {
    router_for(None, state, evaluator)
}

/// The customers' side of [`router`], which takes the sessions of the people that organizations'
/// identity providers sign in, on the network listener; and at the exchange, which gives them one,
/// their provider's token ([`tokens`]), checked with `keys`. It takes the keys of organizations'
/// service accounts there too.
///
/// Where there is a web interface, its pages read the answers on the listener for browsers, and its
/// sessions are taken there in their cookie ([`web`]). One router for all these listeners, so that
/// what bounds its reads bounds those of all of them.
pub fn customers_router(state: AppState, keys: impl Into<SignIns>) -> Router {
    let with = keys.into();
    let web = with.web.clone().map(Arc::new);
    let tokens = tokens::SignIn::new(with);
    let roles = Arc::new(Roles::default());
    let app = gated(Some(routes::Side::Tenant), state, roles, Some(tokens));
    match web {
        // Outside the gate: a refusal is read too.
        Some(web) => app.layer(middleware::from_fn_with_state(web, web::across_origins)),
        None => app,
    }
}

/// The routes of the side `only` (`None`: of both), each request through the gate first: what is not
/// a route of that side is an unknown path. A request the operators' side sends on goes to the
/// leader's operators' listener: the address is chosen here, by the side that answers, never by the
/// path asked.
pub(crate) fn router_for(
    only: Option<routes::Side>,
    mut state: AppState,
    evaluator: Arc<dyn Evaluator>,
) -> Router {
    if only == Some(routes::Side::Platform) {
        state.leader = state.leader.for_platform();
    }
    gated(only, state, evaluator, None)
}

/// [`router_for`]; with `tokens`, a person's token is a credential too.
fn gated(
    only: Option<routes::Side>,
    state: AppState,
    evaluator: Arc<dyn Evaluator>,
    tokens: Option<tokens::SignIn>,
) -> Router {
    let (routes, table) = routes::all(only);
    let gate = Gate {
        state: state.clone(),
        table: Arc::new(table),
        evaluator,
        tokens,
        only,
    };
    routes
        // Unknown paths go through authentication too, so they cannot be used to probe the API.
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(gate, auth::gate))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

/// What [`auth::gate`] needs: the state, the routes with what each asks, and who decides.
#[derive(Clone, Debug)]
pub struct Gate {
    state: AppState,
    table: Arc<routes::Table>,
    evaluator: Arc<dyn Evaluator>,
    /// `None`: no token is a credential, and no key but an administrator's.
    tokens: Option<tokens::SignIn>,
    /// The side it is the gate of (`None`: of both, in tests), whose organizations alone it lets in.
    only: Option<routes::Side>,
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("the TLS listener stopped")]
    Stopped,
}

/// Which of the API's listeners connections come to. All take TLS connections only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// On the network: refused requests, and requests whose key is being checked at once, are
    /// limited per source ([`auth::RefusalLimit`]).
    Network,
    /// On a loopback address, the operator's way in on the controller itself: no refusal limit
    /// and no cap on key checks in flight, and a connection from any other address is closed at
    /// once.
    Loopback,
    /// The customers' on the network for browsers (#558): limited as [`Listener::Network`]. The only
    /// one that takes a session's cookie and the requests of the sign-in's pages, and it takes no
    /// other credential ([`web`]).
    Browsers,
    /// None of the API's: the web interface's pages, given to anybody ([`serve_pages_until`]).
    Pages,
}

impl Listener {
    /// Whether a connection from `peer` is served.
    fn admits(self, peer: IpAddr) -> bool {
        match self {
            Self::Network | Self::Browsers | Self::Pages => true,
            // An IPv4 client of a dual-stack socket is `::ffff:a.b.c.d`.
            Self::Loopback => peer.to_canonical().is_loopback(),
        }
    }

    /// Whether anybody can reach the API there, so that what one address and one caller take is limited.
    fn is_limited(self) -> bool {
        matches!(self, Self::Network | Self::Browsers)
    }
}

/// Serves the routes of `side` (#571) on TLS connections (handshake done, by the caller) until
/// `incoming` ends: only TLS streams are taken, so there is no way to fall back to plain HTTP. On
/// the [`Network`] listener refused requests, and key checks in flight, are limited per address
/// ([`auth::RefusalLimit`]); the [`Loopback`] one serves loopback callers only. Each request
/// carries the key its connection's client proved in the handshake ([`ClientKey`]): the server's
/// TLS must check that proof ([`torngat_pki::admin::AdminVerifier`]).
///
/// [`Network`]: Listener::Network
/// [`Loopback`]: Listener::Loopback
pub async fn serve_tls<S>(
    incoming: S,
    side: routes::Side,
    state: AppState,
    listener: Listener,
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    let never = (std::future::pending(), Duration::ZERO);
    serve_app(incoming, side_of(side, state), listener, never).await
}

/// [`serve_tls`] until `stop`: then `incoming` is dropped, which closes its listener, so new
/// connections are refused at once, and a request under way has `grace` to be answered, its
/// connection closed after it; a connection that had no request yet has [`STOP_FIRST_REQUEST`] for
/// it. `Ok` once every connection has ended, or `grace` after the stop. When `incoming` ends by
/// itself, its connections end the same way, then it is [`ServeError::Stopped`]. A WebSocket console
/// is not waited for: it ends with the process.
pub async fn serve_tls_until<S>(
    incoming: S,
    side: routes::Side,
    state: AppState,
    listener: Listener,
    stop: impl Future<Output = ()>,
    grace: Duration,
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    serve_app(incoming, side_of(side, state), listener, (stop, grace)).await
}

/// What the customers' listeners on the network serve ([`customers_router`]), shared by its clones.
#[derive(Clone, Debug)]
pub struct CustomersApi(Router);

impl CustomersApi {
    /// Of `state`, the credentials of organizations checked with what is in `keys`.
    pub fn new(state: AppState, keys: SignIns) -> Self {
        let app = customers_router(state, keys);
        Self(app)
    }
}

/// [`serve_tls_until`] of `customers` on `listener`, one of the customers' on the network, whose gate
/// takes the credentials of organizations too. What is left of the connections of
/// [`Listener::Browsers`] once this has ended, or is dropped, is closed, answered or not.
pub async fn serve_customers_until<S>(
    incoming: S,
    customers: CustomersApi,
    listener: Listener,
    stop: impl Future<Output = ()>,
    grace: Duration,
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    serve_app(incoming, customers.0, listener, (stop, grace)).await
}

/// Serves `pages`, which are no part of the API, as [`serve_tls_until`] does a side of it: with the
/// same bounds, and each connection closed after [`PAGES_CONNECTION`], whatever is under way. So who
/// asks for a large file and reads it slowly holds a place for that long, not for ever. Who reads
/// nothing of it is cut sooner, as on the API's listeners ([`sending::UNREAD_AT_MOST`]).
pub async fn serve_pages_until<S>(
    incoming: S,
    pages: Router,
    stop: impl Future<Output = ()>,
    grace: Duration,
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    serve_app(incoming, pages, Listener::Pages, (stop, grace)).await
}

/// The router a listener of `side` serves.
fn side_of(side: routes::Side, state: AppState) -> Router {
    router_for(Some(side), state, Arc::new(Roles::default()))
}

/// [`serve_tls_until`] of `app`: the router of a side, or (tests) of both, or a layer around one.
pub(crate) async fn serve_app<S>(
    incoming: S,
    app: Router,
    listener: Listener,
    (stop, grace): (impl Future<Output = ()>, Duration),
) -> Result<(), ServeError>
where
    S: Stream<Item = std::io::Result<tokio_rustls::server::TlsStream<TcpStream>>>,
{
    let conns = Connections::new(app, MAX_CONNECTIONS, listener);
    let mut incoming = Box::pin(incoming);
    let mut stop = std::pin::pin!(stop);
    let ended = loop {
        let conn = tokio::select! {
            () = &mut stop => break Ok(()),
            conn = incoming.next() => match conn {
                Some(conn) => conn,
                None => break Err(ServeError::Stopped),
            },
        };
        let Ok(tls) = conn else { continue };
        let Ok(peer) = tls.get_ref().0.peer_addr() else {
            continue;
        };
        if !listener.admits(peer.ip()) {
            tracing::warn!(%peer, "API connection from outside on the loopback listener: closed");
            continue;
        }
        let key = client_key(tls.get_ref().1.peer_certificates());
        conns.serve(tls, peer, key);
    };
    drop(incoming);
    conns.stopping.send_replace(Stopping::Answering);
    // Each connection's task holds a receiver until it ends.
    let _ = tokio::time::timeout(grace, conns.stopping.closed()).await;
    ended
}

/// The key of the certificate a client presented (and proved: the server's verifier checked that),
/// if any. One that is not an administrator key's kind is none (the verifier refuses such a one).
fn client_key(chain: Option<&[tokio_rustls::rustls::pki_types::CertificateDer<'_>]>) -> ClientKey {
    ClientKey(
        chain
            .and_then(|c| c.first())
            .and_then(|c| torngat_pki::admin::AdminFingerprint::of_cert(c).ok()),
    )
}

/// The connections of one listener, at most a number at once ([`MAX_CONNECTIONS`]), and its limit
/// on refused requests if it has one (the network listener's).
struct Connections {
    router: Router,
    open: Arc<Semaphore>,
    listener: Listener,
    limit: Option<auth::RefusalLimit>,
    /// How long a client may take nothing of an answer.
    unread_at_most: Duration,
    stopping: tokio::sync::watch::Sender<Stopping>,
}

/// How far the stop of a listener's connections is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stopping {
    No,
    /// They end once their request under way is answered.
    Answering,
    /// They end now.
    Closed,
}

/// The program goes on without the lead, and a browser asks the new leader only once its connection to
/// this one is closed: none outlives the serving of [`Listener::Browsers`], however that ends.
impl Drop for Connections {
    fn drop(&mut self) {
        if self.listener == Listener::Browsers {
            self.stopping.send_replace(Stopping::Closed);
        }
    }
}

impl Connections {
    fn new(router: Router, max: usize, listener: Listener) -> Self {
        Self {
            router,
            open: Arc::new(Semaphore::new(max)),
            listener,
            limit: listener.is_limited().then(auth::RefusalLimit::default),
            unread_at_most: sending::UNREAD_AT_MOST,
            stopping: tokio::sync::watch::Sender::new(Stopping::No),
        }
    }

    /// Serves HTTP/1.1 on `io` from `peer` in a task of its own, or closes it if too many are open.
    /// Requests carry `key`, the listener they came to, the peer's address and, with a limit, it and
    /// where they are counted, for [`auth`].
    fn serve<IO>(&self, io: IO, peer: SocketAddr, key: ClientKey)
    where
        IO: sending::Wire,
    {
        let Ok(permit) = self.open.clone().try_acquire_owned() else {
            tracing::debug!(%peer, "too many API connections: connection dropped");
            return;
        };
        let limited = self.limit.clone().map(|limit| auth::Limited {
            limit,
            source: auth::Source::of(peer.ip()),
        });
        let (listener, from) = (self.listener, auth::Peer::of(peer.ip()));
        let answers = sending::Answers::default();
        // The permit goes with the connection's IO, so it is held as long as the connection is
        // open, also once it is upgraded (a WebSocket console takes the IO with it).
        let io = match sending::OnWire::new(io, answers.clone(), self.unread_at_most, permit) {
            Ok(io) => io,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "API connection dropped");
                return;
            }
        };
        // Told at each request: one is enough for the stop below.
        let asked = Arc::new(tokio::sync::Notify::new());
        let asks = asked.clone();
        let svc = self.router.clone().map_request(
            move |mut req: axum::extract::Request<hyper::body::Incoming>| {
                asks.notify_one();
                if let Some(l) = &limited {
                    req.extensions_mut().insert(l.clone());
                }
                req.extensions_mut().insert(key);
                req.extensions_mut().insert(listener);
                req.extensions_mut().insert(from);
                req.extensions_mut().insert(answers.clone());
                req
            },
        );
        let mut stopping = self.stopping.subscribe();
        tokio::spawn(async move {
            let mut http = hyper::server::conn::http1::Builder::new();
            http.timer(TokioTimer::new())
                .header_read_timeout(HEAD_TIMEOUT)
                .max_header_size(MAX_HEAD);
            if listener == Listener::Pages {
                http.max_header_size(PAGES_HEAD).max_buf_size(PAGES_HEAD);
            }
            let conn = http
                .serve_connection(
                    TokioIo::new(io),
                    hyper_util::service::TowerToHyperService::new(svc),
                )
                // WebSocket consoles.
                .with_upgrades();
            let mut conn = std::pin::pin!(conn);
            // Held until the connection's end: a stop waits for its drop.
            let mut closed = stopping.clone();
            let ended = async {
                // The connection first: a request that came by now is read before it is told to end.
                tokio::select! {
                    biased;
                    r = &mut conn => r,
                    () = reached(&mut stopping, Stopping::Answering) => {
                        // hyper closes a connection it has read nothing from yet: its first request may
                        // be on its way, sent as soon as the client's side of the handshake ended.
                        let first = tokio::time::timeout(STOP_FIRST_REQUEST, asked.notified());
                        tokio::select! {
                            biased;
                            r = &mut conn => r,
                            _ = first => {
                                conn.as_mut().graceful_shutdown();
                                conn.await
                            }
                        }
                    }
                }
            };
            let life = async {
                match listener {
                    Listener::Pages => tokio::time::sleep(PAGES_CONNECTION).await,
                    _ => std::future::pending().await,
                }
            };
            let ended = tokio::select! {
                r = ended => r,
                () = reached(&mut closed, Stopping::Closed) => return,
                () = life => return,
            };
            if let Err(e) = ended {
                tracing::debug!(%peer, error = %e, "API connection ended");
            }
        });
    }
}

/// Once the stop is at `step`. A sender dropped is no stop: the connection goes on.
async fn reached(stopping: &mut tokio::sync::watch::Receiver<Stopping>, step: Stopping) {
    if stopping.wait_for(|s| *s >= step).await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// What the server answers on `c` until it closes it.
    async fn answer(c: &mut DuplexStream) -> String {
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&got).into_owned()
    }

    /// A connection to `conns`, from the client's end.
    fn connect(conns: &Connections) -> DuplexStream {
        let (client, server) = tokio::io::duplex(4096);
        conns.serve(
            server,
            SocketAddr::from(([192, 0, 2, 1], 1)),
            ClientKey(None),
        );
        client
    }

    #[test]
    fn the_loopback_listener_admits_loopback_callers_only() {
        for (peer, admitted) in [
            ("127.0.0.1", true),
            ("127.3.2.1", true),
            ("::1", true),
            ("::ffff:127.0.0.1", true),
            ("192.0.2.1", false),
            ("::ffff:192.0.2.1", false),
            ("0.0.0.0", false),
            ("::", false),
            ("2001:db8::1", false),
        ] {
            let ip: IpAddr = peer.parse().unwrap();
            assert_eq!(Listener::Loopback.admits(ip), admitted, "{peer}");
            assert!(Listener::Network.admits(ip), "{peer}");
        }
    }

    #[test]
    fn the_listeners_limits_are_pinned() {
        assert_eq!(MAX_CONNECTIONS, 1024);
        assert_eq!(MAX_HEAD, 64 * 1024);
        assert_eq!(PAGES_HEAD, 16 * 1024);
        assert_eq!(HEAD_TIMEOUT, Duration::from_secs(10));
        assert_eq!(PAGES_CONNECTION, Duration::from_secs(120));
    }

    #[tokio::test]
    async fn the_pages_take_a_small_head_alone() {
        for (listener, bytes, answer) in [
            (Listener::Pages, 15 * 1024, "200"),
            (Listener::Pages, 17 * 1024, "431"),
            (Listener::Network, 60 * 1024, "200"),
        ] {
            let conns = Connections::new(Router::new().route("/", get(|| async {})), 1, listener);
            let mut c = connect(&conns);
            let much = "x".repeat(bytes);
            let head = format!("GET / HTTP/1.1\r\nHost: x\r\nX-Much: {much}\r\n\r\n");
            // It may be closed before all of it is sent.
            let _ = c.write_all(head.as_bytes()).await;
            let mut start = [0; 12];
            c.read_exact(&mut start).await.unwrap();
            let start = String::from_utf8_lossy(&start);
            assert_eq!(start, format!("HTTP/1.1 {answer}"), "{listener:?} {bytes}");
        }
    }

    /// Who reads the pages slowly, too fast to be cut for it ([`sending`]), holds a place for a time, not
    /// for ever.
    #[tokio::test(start_paused = true)]
    async fn a_connection_to_the_pages_ends() {
        for (listener, ends) in [(Listener::Pages, true), (Listener::Network, false)] {
            let large = || async { vec![b'x'; 1 << 20] };
            let conns = Connections::new(Router::new().route("/", get(large)), 1, listener);
            let mut c = connect(&conns);
            c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            for _ in 1..PAGES_CONNECTION.as_secs() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_ne!(c.read(&mut [0; 4096]).await.unwrap(), 0, "{listener:?}");
            }
            assert_eq!(conns.open.available_permits(), 0, "{listener:?}");
            tokio::time::sleep(Duration::from_secs(2)).await;
            let free = conns.open.available_permits() == 1;
            assert_eq!(free, ends, "{listener:?}");
        }
    }

    /// A WebSocket keeps its connection's place until it is closed.
    #[tokio::test]
    async fn an_upgraded_connection_stays_counted() {
        use axum::extract::ws::WebSocketUpgrade;
        let app = Router::new().route(
            "/ws",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut s| async move { while let Some(Ok(_)) = s.recv().await {} })
            }),
        );
        let conns = Connections::new(app, 1, Listener::Loopback);
        let mut ws = connect(&conns);
        ws.write_all(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        let mut b = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(
            b[..n].starts_with(b"HTTP/1.1 101"),
            "{:?}",
            String::from_utf8_lossy(&b[..n])
        );
        // Upgraded and open: still counted, the next connection is closed unanswered.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(conns.open.available_permits(), 0);
        let mut other = connect(&conns);
        assert_eq!(answer(&mut other).await, "");
        // Closed: its place is free again.
        drop(ws);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while conns.open.available_permits() == 0 {
            assert!(tokio::time::Instant::now() < deadline, "still counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn connections_are_bounded_in_number() {
        let app = Router::new().route("/", get(|| async { "ok" }));
        let conns = Connections::new(app, 1, Listener::Loopback);
        let mut first = connect(&conns);
        // Over the bound: closed at once, unanswered.
        let mut second = connect(&conns);
        assert_eq!(answer(&mut second).await, "");
        first
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(answer(&mut first).await.starts_with("HTTP/1.1 200 OK"));
        // Once it is closed, the next one is served.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while conns.open.available_permits() == 0 {
            assert!(tokio::time::Instant::now() < deadline, "still counted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut third = connect(&conns);
        third
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        assert!(answer(&mut third).await.starts_with("HTTP/1.1 200 OK"));
    }

    /// What [`sending`] does not cut; the rest of its tests are in `places/tests/answers.rs`.
    mod answers {
        use super::*;
        use axum::Extension;
        use axum::body::Bytes;
        use axum::extract::ws::WebSocketUpgrade;
        use axum::routing::post;

        /// More than any clock of a connection.
        const LONG: Duration = Duration::from_secs(300);

        /// Only what waits for the client counts: not a handler, nor a body that is still to come.
        #[tokio::test(start_paused = true)]
        async fn an_answer_that_has_not_begun_is_waited_for() {
            let app = Router::new()
                .route("/slow", get(|| tokio::time::sleep(LONG)))
                .route("/upload", post(|body: Bytes| async move { body }));
            let conns = Connections::new(app, 2, Listener::Network);
            let mut got = [0; 12];
            let mut c = connect(&conns);
            c.write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"HTTP/1.1 200");
            let mut c = connect(&conns);
            c.write_all(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n")
                .await
                .unwrap();
            for _ in 0..4 {
                tokio::time::sleep(LONG).await;
                c.write_all(b"x").await.unwrap();
            }
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"HTTP/1.1 200");
        }

        /// What a console sends at once in [`console`].
        const SENT: usize = 64 << 10;

        /// A connection of which `buffer` bytes fit unread, that asked for a console, and its server. The
        /// console keeps one of `sessions`.
        async fn console(buffer: usize, sessions: Arc<Semaphore>) -> (DuplexStream, Connections) {
            type Answers = Extension<sending::Answers>;
            let places = places::Places::default();
            let open = |ws: WebSocketUpgrade, Extension(answers): Answers| async move {
                let place = places.take(Listener::Network, &testing::principal());
                let session = sessions.try_acquire_owned().unwrap();
                let answer = ws.on_upgrade(|mut s| async move {
                    s.send(vec![b'x'; SENT].into()).await.unwrap();
                    while let Some(Ok(_)) = s.recv().await {}
                    drop(session);
                });
                answers.hold(answer, Arc::new(place.unwrap()))
            };
            let app = Router::new().route("/ws", get(open));
            let conns = Connections::new(app, 1, Listener::Network);
            let (mut c, served) = tokio::io::duplex(buffer);
            conns.serve(served, ([192, 0, 2, 1], 1).into(), ClientKey(None));
            c.write_all(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
                  Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .await
            .unwrap();
            (c, conns)
        }

        /// A console has a time of its own ([`crate::console`]) once the client's side has its `101`: its
        /// connection is not cut for what waits.
        #[tokio::test(start_paused = true)]
        async fn a_console_that_is_not_read_keeps_its_connection() {
            let (mut c, _conns) = console(4096, Arc::new(Semaphore::new(1))).await;
            tokio::time::sleep(LONG).await;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(c.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"HTTP/1.1 101"));
            // The message, and the ten bytes ahead of it.
            c.read_exact(&mut [0; SENT + 10]).await.unwrap();
        }

        /// A `101` that waits for its client is an answer as any other: the console has not begun, and
        /// what it was opened with, its session on the node, goes with the connection.
        #[tokio::test(start_paused = true)]
        async fn a_console_whose_101_is_not_read_ends() {
            let sessions = Arc::new(Semaphore::new(1));
            let (_c, conns) = console(64, sessions.clone()).await;
            let free = || (conns.open.available_permits(), sessions.available_permits());
            tokio::time::sleep(sending::UNREAD_AT_MOST - Duration::from_secs(1)).await;
            assert_eq!(free(), (0, 0));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(free(), (1, 1));
        }
    }
}
