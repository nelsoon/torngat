//! Authentication of the administrator, until IAM: the key the client proved in the TLS handshake
//! ([`ClientKey`]) must be one of the administrator keys the store keeps ([`crate::admin_keys`]):
//! refused from a list at most a second old, taken only after a read of the store.
//!
//! Where the API takes the credentials of an organization ([`crate::customers_router`]), a key that is
//! none of those can be a service account's there (`account`), and a person has a session. What one
//! address can make it read for these is bounded besides (`bounds`).
//!
//! Every request passes [`gate`], in three steps: limits and placement, authentication, which gives
//! the caller as a [`Principal`], and authorization, by the permission its route names and the roles
//! the store keeps ([`crate::load`]); between the last two, one served here takes its place among
//! those served at once ([`crate::places`]).
//! Then it is served here or, on a controller that does not lead, the administrator is sent to the
//! leader ([`crate::routes`]). On a listener that limits refusals (the network
//! one: [`crate::Listener::Network`]), a caller whose address had [`MAX_REFUSALS`] requests refused
//! within [`REFUSAL_WINDOW`] is answered `429` without its credentials being looked at, until the
//! window has passed, and an address has at most [`MAX_CHECKS_IN_FLIGHT`] requests whose key is
//! being checked at once; one more is answered `429` too, and counts nothing ([`RefusalLimit`],
//! #157). The loopback listener ([`crate::Listener::Loopback`]) has neither limit: it is the
//! operator's way in when their network address is held back.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::RequestExt;
use axum::body::Body;
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::http::{Extensions, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use torngat_api::iam::{AccountOwner, Node, RoleName, RoleOwner};
use torngat_api::tenancy::State as Life;
use torngat_api::{Name, Scope};
use torngat_iam::{
    Account, By, CatalogueError, Evaluator, Facts, Give, Gives, Outcome, Permission, Principal,
    StoredRoles, Undecided, UnderSuspension, Who,
};
use torngat_members::leader::{Follow, Leading};
use torngat_pki::admin::AdminFingerprint;
use tracing::field::{DisplayValue, display};
use uuid::Uuid;

use crate::admin_keys::admin_keys_key;
use crate::conditions::{Question, judge};
use crate::error::WouldDo;
use crate::handlers::{name, project_scope};
use crate::load::switched::{CheckedBy, Guest};
use crate::load::{AskedFor, Loaded, Loads, NodeRead, Stamp};
use crate::places::Held;
use crate::role_bindings::role_as;
use crate::routes::{self, Access, Place, ScopeFrom, Side};
use crate::sending::Answers;
use crate::tenancy::{path, scope_of};
use crate::tokens::{self, Presented, SignIn, SignedInBy, Vouched};
use crate::web::take_cookies;
use crate::{ApiError, AppState, Gate, Listener, body_time, places, query};

pub(crate) mod account;
pub(crate) mod bounds;
pub(crate) mod browser;
pub mod exchange;
pub(crate) mod passkey;
pub(crate) mod proof;
pub(crate) mod session;
pub(crate) mod switch;

pub(crate) use account::is_from;
use bounds::{UnknownKey, UnknownKeys};
use exchange::Exchange;
use proof::{Again, Proof};
use session::NotIn;
use switch::Switch;

/// Refused requests a source may have in one [`REFUSAL_WINDOW`]; past it, it gets `429`.
pub const MAX_REFUSALS: u32 = 10;
/// The window refusals are counted in, from a source's first refusal.
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(60);
/// Requests of one source whose key is being checked at once, at most; one more gets `429`
/// ([`ApiError::TooManyInFlight`]) and counts nothing (#157). With [`MAX_REFUSALS`], it bounds how
/// many keys are judged per source's count (its own, or the overflow's) before it is held back:
/// `MAX_REFUSALS + MAX_CHECKS_IN_FLIGHT - 1` a window.
pub const MAX_CHECKS_IN_FLIGHT: u32 = 128;
/// Sources counted one by one at most. Past that, new sources share one count (the overflow), with
/// the same limits.
pub const MAX_SOURCES: usize = 4096;
/// How often, at most, sources whose window has passed are dropped to make room (the scan is work
/// that callers make, under the lock).
pub const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Where a request comes from: an IPv4 address, or an IPv6 /64 (what one host usually has to
/// itself), as for renewal tokens on the join endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl Source {
    pub(crate) fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(a),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                // An IPv4 client of a dual-stack socket.
                Some(v4) => Self::V4(v4),
                None => {
                    let mut net = [0; 8];
                    net.copy_from_slice(&a.octets()[..8]);
                    Self::V6(net)
                }
            },
        }
    }
}

/// What a source's counts are kept in: its own, or the ones the overflow shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Own(Source),
    Overflow,
}

/// Where a request from `source` is counted: its own counts while the table has room or holds
/// them, the overflow's otherwise.
fn bucket_of(sources: &HashMap<Source, Window>, source: Source) -> Bucket {
    if sources.len() < MAX_SOURCES || sources.contains_key(&source) {
        Bucket::Own(source)
    } else {
        Bucket::Overflow
    }
}

/// Refused requests and key checks in flight counted per source, for one listener (see the
/// module's documentation), or for one route ([`passkey::providers`]).
#[derive(Debug, Clone)]
pub struct RefusalLimit(Arc<Mutex<Counts>>);

#[derive(Debug)]
struct Counts {
    /// Refusals that a source may have in one window.
    most: u32,
    sources: HashMap<Source, Window>,
    overflow: Window,
    last_sweep: Instant,
}

impl Counts {
    /// The counts a request from `source` would be counted in now: its own (if it has any yet),
    /// or the overflow's when the table is full and holds none of `source`.
    fn of(&self, source: Source) -> Option<&Window> {
        match bucket_of(&self.sources, source) {
            Bucket::Own(s) => self.sources.get(&s),
            Bucket::Overflow => Some(&self.overflow),
        }
    }
}

/// A source's counts: its refusals in the window that started at `start`, and its key checks in
/// flight, which belong to no window.
#[derive(Debug)]
struct Window {
    start: Instant,
    refused: u32,
    in_flight: u32,
    /// In that window. Each counted when it came first.
    unknown: UnknownKeys,
}

impl Window {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            refused: 0,
            in_flight: 0,
            unknown: UnknownKeys::default(),
        }
    }

    fn open(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.start) < REFUSAL_WINDOW
    }

    fn full(&self, now: Instant, most: u32) -> bool {
        self.open(now) && self.refused >= most
    }

    /// Whether the counts hold anything worth keeping at `now`: a check in flight, or a refusal
    /// in a window that runs.
    fn holds(&self, now: Instant) -> bool {
        self.in_flight > 0 || (self.open(now) && self.refused > 0)
    }
}

/// A request admitted to its key check ([`RefusalLimit::admit`]), one of its source's checks in
/// flight until it ends: with a refusal counted ([`Check::refused`]), or with nothing counted
/// when dropped (its key matched; its key could not be checked now, #442; or the request was
/// cancelled while its key was checked: it had no answer, so learned nothing).
#[derive(Debug)]
#[must_use]
pub(crate) struct Check {
    limit: RefusalLimit,
    bucket: Bucket,
    /// The refusal of the request, if it was refused.
    refused: Option<Refusal>,
}

#[derive(Debug)]
struct Refusal {
    at: Instant,
    /// The key that nobody recorded, if it is that.
    of: Option<UnknownKey>,
}

impl Check {
    /// The request is refused: one more in its source's count at `now` (a new window if the one
    /// it would count in has passed), in the step that ends its check.
    pub(crate) fn refused(mut self, now: Instant) {
        self.refused = Some(Refusal { at: now, of: None });
    }

    /// The same of a key that nobody recorded, which counts once ([`UnknownKeys::refused`]).
    fn refused_unknown(mut self, key: UnknownKey, now: Instant) {
        let of = Some(key);
        self.refused = Some(Refusal { at: now, of });
    }

    /// Whether `key` was refused so often that it is not looked at now ([`bounds::MAX_ASKS`]).
    fn spent(&self, key: &UnknownKey, now: Instant) -> bool {
        let c = self.limit.lock();
        let window = match self.bucket {
            Bucket::Own(s) => c.sources.get(&s),
            Bucket::Overflow => Some(&c.overflow),
        };
        window.is_some_and(|w| w.open(now) && w.unknown.spent(key))
    }
}

impl Drop for Check {
    fn drop(&mut self) {
        self.limit.end(self.bucket, self.refused.take());
    }
}

impl Default for RefusalLimit {
    fn default() -> Self {
        Self::at(Instant::now())
    }
}

/// One that lets a source have `most` refusals in a window.
impl From<u32> for RefusalLimit {
    fn from(most: u32) -> Self {
        let new = Self::default();
        new.lock().most = most;
        new
    }
}

impl RefusalLimit {
    fn at(now: Instant) -> Self {
        Self(Arc::new(Mutex::new(Counts {
            most: MAX_REFUSALS,
            sources: HashMap::new(),
            overflow: Window::new(now),
            last_sweep: now,
        })))
    }

    /// Admits a request from `source` at `now` to its key check, in one step under the lock:
    /// refused `429` ([`ApiError::TooManyRefusals`]) if its count is full, `429`
    /// ([`ApiError::TooManyInFlight`]) if it has [`MAX_CHECKS_IN_FLIGHT`] checks in flight.
    /// Neither counts anything.
    pub(crate) fn admit(&self, source: Source, now: Instant) -> Result<Check, ApiError> {
        let mut c = self.lock();
        let Counts {
            most,
            sources,
            overflow,
            last_sweep,
        } = &mut *c;
        if sources.len() >= MAX_SOURCES
            && !sources.contains_key(&source)
            && now.saturating_duration_since(*last_sweep) >= SWEEP_EVERY
        {
            sources.retain(|_, w| w.holds(now));
            *last_sweep = now;
        }
        let bucket = bucket_of(sources, source);
        let window = match bucket {
            Bucket::Own(s) => sources.entry(s).or_insert(Window::new(now)),
            Bucket::Overflow => overflow,
        };
        if window.full(now, *most) {
            return Err(ApiError::TooManyRefusals);
        }
        if window.in_flight >= MAX_CHECKS_IN_FLIGHT {
            return Err(ApiError::TooManyInFlight);
        }
        window.in_flight += 1;
        Ok(Check {
            limit: self.clone(),
            bucket,
            refused: None,
        })
    }

    /// Whether a request from `source` at `now` would be refused for a full count, admitting
    /// nothing: for a request that must wait before its key is looked at (a copy that catches up),
    /// which is admitted only then ([`RefusalLimit::admit`]). Its own count, or the overflow's
    /// when the table is full and holds no count of `source` (before the sweep that
    /// [`RefusalLimit::admit`] may make: this may say full where a sweep would free a place).
    pub(crate) fn full(&self, source: Source, now: Instant) -> bool {
        let c = self.lock();
        c.of(source).is_some_and(|w| w.full(now, c.most))
    }

    /// Ends a check counted in `bucket`, with the refusal `refused` if there is one. A source
    /// whose counts then hold nothing is dropped; one that is gone is left so (the sweep keeps
    /// sources with checks in flight, so it does not happen).
    fn end(&self, bucket: Bucket, refused: Option<Refusal>) {
        let mut c = self.lock();
        let window = match bucket {
            Bucket::Own(s) => c.sources.get_mut(&s),
            Bucket::Overflow => Some(&mut c.overflow),
        };
        let Some(w) = window else { return };
        w.in_flight = w.in_flight.saturating_sub(1);
        let now = refused.as_ref().map_or_else(Instant::now, |r| r.at);
        if let Some(refusal) = refused {
            // The window opens at the first refusal, not when the counts were made (#157).
            if !w.open(now) || w.refused == 0 {
                w.start = now;
                w.refused = 0;
                w.unknown = UnknownKeys::default();
            }
            if refusal.of.is_none_or(|key| w.unknown.refused(key)) {
                w.refused = w.refused.saturating_add(1);
            }
        }
        if let Bucket::Own(s) = bucket
            && !w.holds(now)
        {
            c.sources.remove(&s);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The checks in flight of `source`'s counts (its own, or the overflow's).
    #[cfg(test)]
    fn in_flight(&self, source: Source) -> u32 {
        self.lock().of(source).map_or(0, |w| w.in_flight)
    }
}

/// The address that a request's connection comes from, put on it by every listener: of the peer, or of
/// what stands before the API and makes its own connection. No header is asked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Peer(pub IpAddr);

impl Peer {
    /// An IPv4 client of a dual-stack socket is known by its IPv4 address.
    pub(crate) fn of(ip: IpAddr) -> Self {
        Self(ip.to_canonical())
    }
}

/// Put on a request by a listener that limits refusals: the limit and where the request comes from.
#[derive(Debug, Clone)]
pub(crate) struct Limited {
    pub limit: RefusalLimit,
    pub source: Source,
}

/// The key a connection's client proved in its TLS handshake, as its fingerprint: `None` when it
/// presented no certificate. [`crate::serve_tls`] puts it on every request of the connection, from
/// the handshake that made the session; nothing else does. A server that mounts [`crate::router`]
/// itself must set it from a handshake that checked the client's proof of the key
/// ([`torngat_pki::admin::AdminVerifier`]), or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientKey(pub Option<AdminFingerprint>);

/// The API's gate, which every request passes before its handler and before its body is read:
/// limits and placement ([`admit`]), authentication ([`authenticate`]), authorization
/// ([`authorize`]); then the request is served here or sent to the leader. In detail:
///
/// 1. On a listener that limits refusals, a caller whose count is full is answered `429` first;
///    the others are admitted to their key check just before it, within their address's checks
///    in flight ([`RefusalLimit::admit`]), and a refusal is counted as their check ends (#157).
/// 2. Where its route is served ([`routes::place`]) decides how the caller's key is checked
///    ([`key_check`]): on the controller that leads, and for anything served off the leader but
///    the version, against [`crate::admin_keys::KeyCache::name_of`] (a key removed is refused from
///    the commit of its removal); on any other controller, when the request is only sent on, told
///    that the leader's address is not known or that there is none (a leader known whose address
///    this replica does not hold, or a member without the services that takes itself for the
///    leader), or answered its version, against this replica's own copy
///    ([`crate::admin_keys::KeyCache::held_here`]). A member without the controller's services
///    ([`crate::Runs::NoServices`]) serves nothing but its version and checks every key from its
///    own copy, whatever it takes itself for ([`routes::place_on`], [`key_check_on`]). A copy
///    checks a key only while it follows the leader closely (the follower half of
///    [`torngat_members::leader::Current`]): one behind first catches up with a bounded read index
///    of the leader, and one that cannot answers `503` with `Retry-After`, the version and the
///    redirect included (#144 8d, Q102 a: a member cut off from the leader answers nothing). A
///    replica that knows no leader ([`Leading::Nobody`]) answers so at once, however fresh its
///    copy, on a route that does not accept a slightly-old read (every route in this version, and
///    a request that matched no route; [`routes::wants_on`],
///    [`torngat_members::leader::Follow::under`]; Q121): it looks at no key and counts no
///    refusal. A caller refused here gets `401` and learns nothing more: no address, no
///    controller named. The caller let through is a [`Principal`], which the handlers read; the
///    raw [`ClientKey`] is taken off the request.
/// 3. A request that is served here, but the version, takes a place among those served at once
///    ([`crate::places`]), or is answered `429` and its body dropped as below: before anything is
///    read for it, its permission included. A caller refused above takes none, nor does a request
///    that is sent on. The place is held until the answer is sent ([`crate::sending`]), and
///    until the task that ends its work does ([`crate::places::carry`]).
/// 4. What the route asks of its caller ([`crate::routes::Access`]) is decided by the gate's
///    [`torngat_iam::Evaluator`], the roles ([`torngat_iam::Roles`]), from the principal, the
///    permission, the scope in the path and what is read for the decision ([`crate::load`]), also
///    on a controller that then sends the request on. A name in that scope that is none is `400`
///    before anything is read. The handler gets what was decided on ([`Authorized`]). The body of
///    a request refused here is dropped as below. An organization of the other side (#553) is an
///    unknown path on the operators' side, and on the customers' one that is not there: it is
///    refused as such a one, on nothing read, and only an administrator's key is told where it is.
///    An administrator's key on the customers' side is the platform's support ([`Principal::Support`]), and
///    has what an access that the organization approved gives. Every other request with one is refused with
///    one answer ([`ApiError::AdminKeyRefused`]).
/// 5. Then it is served here, but for a query with a parameter that the route does not take, or one
///    twice, which is `400` ([`crate::query`]); or, for the administrator on a controller that does not lead, sent
///    `307` to the same path and query on the leader's API, before the body is read (the client
///    proves its key there again; nothing is done here, nothing is written for the leader), or
///    answered `503` with `Retry-After` when no leader is known; in both cases the body is read
///    and dropped after the answer, within bounds ([`drain`]), so that a client still sending a
///    large one gets the answer.
pub async fn gate(
    State(gate): State<Gate>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let state = &gate.state;
    let mut admitted = match admit(&gate, req.method(), req.extensions()).await {
        Ok(admitted) => admitted,
        Err(e) => {
            drain_refused(&e, req.into_body());
            return Err(e);
        }
    };
    // A customer's organization is an unknown path on the operators' side, by the steps below.
    let operators = gate.only == Some(Side::Platform);
    if (admitted.route)
        .is_some_and(|r| r.access == Access::Stranger || may_have_a_code(&gate, r, &req))
        && !(operators && is_a_customer_s(&mut req).await)
    {
        req.extensions_mut().remove::<ClientKey>();
        return passkey::let_in(&gate, admitted, req, next).await;
    }
    // The raw key goes no further than this, nor does a token: a handler reads the principal.
    let presented = credential(&gate, &admitted, &mut req);
    let in_check = admitted.in_check.take();
    let caller = match identify(state, &presented, admitted.check, in_check).await {
        Ok(caller) => caller,
        Err(e) => {
            drain_refused(&e, req.into_body());
            return Err(e);
        }
    };
    // Before anything is read, and before it is sent on to the leader. Only what needs a permission can be
    // support's: for all that asks who belongs there, or whom a record names, it is nobody.
    let is_customers = gate.tokens.is_some();
    let is_refused = match caller.principal {
        Principal::AdminKey { .. } => is_customers,
        Principal::Support { .. } => {
            !(admitted.route).is_some_and(|r| matches!(r.access, Access::Needs(_)))
        }
        Principal::ServiceAccount { .. } | Principal::User(_) => false,
    };
    if is_refused {
        // In the log's line of a minute, by the key's name: a program that still uses it is found there.
        state.places.denied(&caller.principal);
        drain(req.into_body());
        return Err(ApiError::AdminKeyRefused);
    }
    let held = if admitted.place == Place::Here && routes::takes_a_place(admitted.route) {
        // One that names no listener has no part in what is kept for the loopback one.
        let from = req.extensions().get::<Listener>().copied();
        let from = from.unwrap_or(Listener::Network);
        match state.places.take(from, &caller.principal) {
            Ok(held) => Some(Arc::new(held)),
            Err(e) => {
                drain(req.into_body());
                return Err(e);
            }
        }
    } else {
        None
    };
    let answers = req.extensions().get::<Answers>().cloned();
    let answer = known(&gate, admitted, caller, presented, held.clone(), req, next).await;
    match held {
        Some(held) => Ok(answers
            .unwrap_or_default()
            .hold(answer.into_response(), held)),
        None => answer,
    }
}

/// The gate's steps from the permission on ([`gate`]), for a request of `caller`, whose place is `held`.
async fn known(
    gate: &Gate,
    admitted: Admitted<'_>,
    caller: Caller,
    presented: Credential,
    held: Option<Arc<Held>>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let state = &gate.state;
    // It was let in once: a refusal now is no guess at a key, and is not counted as one.
    let again = Again::by(state.clone(), presented, admitted.check);
    let (caller, unreadable) = match permit(gate, admitted.route, caller, again, &mut req).await {
        Ok(permitted) => permitted,
        Err(e) => {
            drain(req.into_body());
            return Err(e);
        }
    };
    if let Err(e) = read_params(req.uri(), state.cluster) {
        drain(req.into_body());
        return Err(e);
    }
    match admitted.place {
        Place::Here => {
            if let Some(answer) = unreadable {
                return Ok(answer);
            }
            // Only by who serves it: this member's version may know fewer than the leader's.
            if let Some(route) = admitted.route
                && let Err(e) = query::check(req.uri(), route.query)
            {
                drain(req.into_body());
                return Err(e);
            }
            if let Some(route) = admitted.route.filter(|r| is_logged(r)) {
                log_let_through(&caller, route, &mut req).await;
            }
            req.extensions_mut().insert(caller.principal);
            req.extensions_mut().insert(gate.only);
            let Some(held) = held else {
                return Ok(next.run(req).await);
            };
            // The body is read in the request's place: a client that stops sending it, or has
            // vanished, must not keep the place.
            let in_all = match admitted.route {
                Some(r) if r.group == routes::Group::Upload => None,
                Some(r) if makes_a_session(r) => Some(body_time::SIGN_IN_BODY_TIME),
                _ => Some(body_time::BODY_TIME),
            };
            let (head, body) = req.into_parts();
            let (body, late) = body_time::within(body, in_all);
            let req = Request::from_parts(head, body);
            let answer = places::holding(Some(held), next.run(req)).await;
            if late.is_late() {
                return Err(ApiError::BodyTooSlow);
            }
            Ok(answer)
        }
        Place::Redirect(leader) => {
            let answer = redirect(leader, req.uri());
            drain(req.into_body());
            answer
        }
        Place::NoLeader => {
            drain(req.into_body());
            Err(ApiError::NoLeader)
        }
    }
}

/// Whether the log says of each request to `route` who made it: one that may change something, or that
/// opens a console.
fn is_logged(route: &routes::Route) -> bool {
    route.verb != routes::Verb::Get || is_console(route)
}

fn is_console(route: &routes::Route) -> bool {
    route.path.ends_with("/console")
}

/// Whether `route` takes a body from somebody who may have no role at all: that of a sign-in, or of a
/// switch.
fn makes_a_session(route: &routes::Route) -> bool {
    route.access == Access::Exchange || is_switch(route)
}

/// Whether `req` is of nobody known at the exchange: a page of the sign-in that hands over a code
/// ([`exchange`]) sends no token.
fn may_have_a_code(gate: &Gate, route: &routes::Route, req: &Request) -> bool {
    let web = gate.tokens.as_ref().and_then(SignIn::web);
    route.access == Access::Exchange
        && web.is_some_and(|web| web.is_sign_in(req.headers()))
        && !req.headers().contains_key(header::AUTHORIZATION)
}

fn is_switch(route: &routes::Route) -> bool {
    route.access == Access::Session && route.verb == routes::Verb::Post
}

/// Whether `route` ends the caller's own session, and does nothing else.
fn is_sign_out(route: &routes::Route) -> bool {
    route.access == Access::Session && route.verb == routes::Verb::Delete
}

/// Whether a guest, or a service account that acts as one here, may call `route`, which asks no
/// permission, as whoever belongs there may: about their own session, and who they are; and the reads
/// whose handler asks for a permission itself, and refuses a guest who lacks it. Everything else that is
/// for whoever belongs there is not for them.
fn is_for_guests(route: &routes::Route) -> bool {
    let asked_by_its_handler = [
        routes::ELIGIBILITIES,
        routes::ELIGIBILITY,
        routes::ACCESS_REQUESTS,
        routes::ACCESS_REQUEST,
    ];
    match route.access {
        Access::Session => true,
        Access::SignedIn { .. } | Access::Named(_) => {
            route.path == routes::WHOAMI || asked_by_its_handler.contains(&route.path)
        }
        _ => false,
    }
}

/// Says in the log, once for a request, that it goes to its handler, and by whom: an administrator
/// key's name, a service account with its uid and its key's name, or a person with the id of their
/// session. Not that it changed anything: the handler may still refuse it. The names are those the
/// handler reads: in the path, and in that of what a create makes (never that name alone: S-R23), where
/// the route has a parameter for it.
async fn log_let_through(caller: &Caller, route: &routes::Route, req: &mut Request) {
    let session = caller.session_id();
    let (account_uid, acting_uid, key) = account_of(&caller.principal);
    let path = path_for_the_log(route.path, req).await;
    let mut takes = route.query.iter();
    let id = takes.find(|p| p.ends_with("_id") && **p != "request_id");
    let new = id.and_then(|id| {
        let Query(sent) = Query::<Vec<(String, String)>>::try_from_uri(req.uri()).ok()?;
        let (_, name) = sent.iter().find(|(p, _)| p == id)?;
        Some(format!("{path}/{}", for_the_log(name)))
    });
    tracing::info!(caller = %caller.principal.name(), account_uid, acting_uid, key, session,
        method = %req.method(), %path, new = new.map(tracing::field::display), "a request was allowed");
}

/// The path of `req`, which `route` is that of, with its names decoded as the handler gets them.
async fn path_for_the_log(route: &str, req: &mut Request) -> String {
    let params = req.extract_parts::<Path<Vec<(String, String)>>>().await;
    let mut params = params.into_iter().flat_map(|Path(params)| params);
    let mut shown = |part: &str| {
        if !part.starts_with('{') {
            return part.to_owned();
        }
        let (_, name) = params.next().unwrap_or_default();
        for_the_log(&name).to_owned()
    };
    let parts: Vec<_> = route.split('/').map(&mut shown).collect();
    parts.join("/")
}

/// Longer than any name in a path, or a key's fingerprint, with a custom method after it.
const MAX_NAME_IN_LOG: usize = 96;

/// `text`, or `?` when it is not written as a name: the caller chose it, and it can be long, meant to
/// look like another line, or a token put there by mistake (each has a `.`).
fn for_the_log(text: &str) -> &str {
    let named = |c: u8| c.is_ascii_alphanumeric() || b"-_:".contains(&c);
    let is_name = (1..=MAX_NAME_IN_LOG).contains(&text.len()) && text.bytes().all(named);
    if is_name { text } else { "?" }
}

/// What a request comes with to say who calls.
#[derive(Debug, Clone)]
enum Credential {
    /// The key that its connection proved, if it proved one.
    Key(Option<AdminFingerprint>),
    /// The token of a provider, for a session ([`exchange`]).
    Token(Presented),
    /// The key that its connection proved, an administrator's or a service account's of the
    /// organization in its path.
    KeyThere(account::Sent),
    /// The session of a person of the organization in its path, or a bearer or a cookie that is none. Or a
    /// switch, that of a service account with the key that its connection proved.
    Session(session::Sent),
    /// A session's cookie, sent by something else than the web interface's pages.
    OtherOrigin,
    /// Nothing, where people sign in: a browser drops its cookie as the session ends, and a page left
    /// open asks on. Or a cookie where none is looked at. Neither guesses anything, so it is refused
    /// uncounted.
    Nothing,
    /// On a controller that does not lead, a bearer with the form of a session, or any sent to a route
    /// about sessions, or a session's cookie: it cannot be judged here, so it is neither good nor refused.
    NotHere,
}

impl From<Option<AdminFingerprint>> for Credential {
    fn from(key: Option<AdminFingerprint>) -> Self {
        Self::Key(key)
    }
}

/// What `req` comes with, taken off it, `Authorization` too, whatever it holds. A bearer is a session,
/// and at the exchange, there alone, the token of a provider. It is read only
/// where the gate has what it is checked with ([`Gate::tokens`]), on the network listener, for a
/// request served here on a route that names an organization which this side serves (#553), and only
/// when the connection proved no key, or the bearer has the form of a switch: a key beside any other
/// bearer is judged alone. Every other request is one without a bearer. In the same place, but at the
/// exchange, a key can be a service account's.
///
/// On the listener for browsers a provider's token is read at the exchange too, and no other bearer and
/// no key is anything. There alone the organization's cookie is a session's, but at the exchange and at a
/// console, which has no way for it yet. It is looked at last: with no `Authorization` sent, good or
/// not. A request on either listener with none of the three, or with a cookie where none is looked at,
/// comes with nothing.
fn credential(gate: &Gate, admitted: &Admitted<'_>, req: &mut Request) -> Credential {
    let key = req.extensions_mut().remove::<ClientKey>().and_then(|k| k.0);
    let has_bearer = req.headers().contains_key(header::AUTHORIZATION);
    let token = tokens::take_token(req.headers_mut());
    let cookies = take_cookies(req.headers_mut());
    let listener = req.extensions().get::<Listener>().copied();
    // One door for each credential: a key and a bearer on the network listener, a cookie on the one for
    // browsers; a provider's token at the exchange of both.
    let network = listener == Some(Listener::Network);
    let browsers = listener == Some(Listener::Browsers);
    let here = admitted.place == Place::Here && admitted.check == KeyCheck::Current;
    let access = admitted.route.map(|r| r.access);
    let exchange = access == Some(Access::Exchange);
    let of_sessions = exchange || access == Some(Access::Session);
    let signs_out = admitted.route.is_some_and(is_sign_out);
    if let (Some(tokens), true) = (&gate.tokens, network || browsers)
        && admitted.route.is_some_and(takes_people)
        && let Some(org) = organization_in(req.uri().path())
        && gate
            .only
            .is_none_or(|side| side == Side::of_organization(org.as_str()))
    {
        let by = tokens.asked_from(req.extensions().get::<Limited>().map(|l| l.source));
        match (key, token) {
            (Some(key), token) if network && !exchange => {
                let address = req.extensions().get::<Peer>().map(|peer| peer.0);
                let switch = token.and_then(|token| token.session());
                if let Some(switch @ session::SentToken::Switch(_)) = switch {
                    let key = session::Proved { key, address };
                    return Credential::Session(session::Sent::by_key(switch, key, org, by));
                }
                return Credential::KeyThere(account::Sent {
                    key,
                    org,
                    by,
                    address,
                });
            }
            (None, Some(token))
                if !here && (exchange || network && (of_sessions || token.session().is_some())) =>
            {
                return Credential::NotHere;
            }
            (None, Some(token)) if exchange => {
                return Credential::Token(by.presented(token, org));
            }
            (None, Some(token)) if network && here => {
                let sent = session::Sent::new(token.session(), None, signs_out, org, by);
                return Credential::Session(sent);
            }
            (None, None)
                if browsers
                    && !exchange
                    && !has_bearer
                    && !admitted.route.is_some_and(is_console) =>
            {
                if let Some(web) = by.web()
                    && let Some(session) = cookies.session_at(&org)
                {
                    return match web.is_application(req.headers()) {
                        false => Credential::OtherOrigin,
                        true if !here => Credential::NotHere,
                        true => {
                            let beside = browser::Beside::new(&cookies, req.headers(), &org);
                            let sent =
                                session::Sent::new(session, Some(beside), signs_out, org, by);
                            Credential::Session(sent)
                        }
                    };
                }
            }
            _ => {}
        }
    }
    // A cookie that is looked at was answered above.
    let nothing = key.is_none() && !has_bearer;
    match gate.tokens.is_some() && (network || browsers) && nothing {
        true => Credential::Nothing,
        // No key opens anything for a browser, were one proved there.
        false => Credential::Key(key.filter(|_| !browsers)),
    }
}

/// Whether a person may call `route`, or a service account.
fn takes_people(route: &routes::Route) -> bool {
    route.credential() == routes::Credential::TenantOrAdministrator
}

/// The organization that `path` names, whatever is wrong with the rest of it: the caller is told
/// that once it is known who they are ([`permit`]). `None`: nobody's providers.
fn organization_in(path: &str) -> Option<torngat_api::Name> {
    let org = path.strip_prefix("/v1/orgs/")?.split(['/', ':']).next()?;
    torngat_api::Name::new(org).ok()
}

/// Who calls, once their credential was checked.
#[derive(Debug, Clone)]
struct Caller {
    principal: Principal,
    /// What the check rested on, as it was read then: the write that the request makes must find
    /// it so ([`proof`]). For an administrator's key the list of the keys; for a service account's
    /// its record; for a person their session's, and at the exchange their provider's. `None`: this
    /// member's own copy, with which nothing is served that writes.
    checked: Option<Stamp>,
    /// Of a person: what their provider vouched for them with.
    vouched: Option<Vouched>,
    /// Of a person who came with a session, or a service account that acts as one here.
    session: Option<Arc<session::Open>>,
    /// Of a service account: when the key that it came with ends.
    key_ends: Option<time::OffsetDateTime>,
}

impl Caller {
    /// When what they came with ends by itself: never, for an administrator's key.
    fn ends(&self) -> Option<time::OffsetDateTime> {
        match &self.principal {
            Principal::User(person) => Some(person.until),
            Principal::AdminKey { .. }
            | Principal::Support { .. }
            | Principal::ServiceAccount { .. } => {
                let session = self.session.as_ref();
                let session = session.map(|open| open.stored.expire_time());
                session.or(self.key_ends)
            }
        }
    }

    /// The holder of an administrator's key, as the customers' API knows them.
    fn into_support(mut self) -> Self {
        if let Principal::AdminKey { name, fingerprint } = self.principal {
            self.principal = Principal::Support { name, fingerprint };
        }
        self
    }

    /// The id of their session, for the log.
    fn session_id(&self) -> Option<&str> {
        self.session.as_ref().map(|open| open.id.id())
    }

    /// Of a guest, what their session rests on in their own organization.
    fn guest(&self) -> Option<&Arc<Guest>> {
        self.session.as_ref()?.guest.as_ref()
    }

    /// What a decision about them looks at again.
    fn checked_by(&self) -> CheckedBy<'_> {
        CheckedBy {
            record: self.checked.as_ref(),
            guest: self.guest(),
        }
    }

    /// Whether that time is over.
    fn is_over(&self) -> bool {
        self.ends().is_some_and(|end| end <= crate::handlers::now())
    }

    /// `now`, found by another check of what they came with. `401`: it is somebody else's now.
    fn same(&self, now: Caller) -> Result<Caller, ApiError> {
        if is_same(&self.principal, &now.principal) {
            return Ok(now);
        }
        Err(ApiError::Unauthenticated)
    }
}

/// Whether two checks of one credential found the same caller: never by a name, which another can
/// have later. An administrator is their key; a service account is its uid, whatever the key is
/// called by then, and that of the service of another organization that acts as it; a person is who a
/// provider of this uid says they are.
fn is_same(was: &Principal, now: &Principal) -> bool {
    match (was, now) {
        (
            Principal::AdminKey {
                fingerprint: was, ..
            },
            Principal::AdminKey {
                fingerprint: now, ..
            },
        )
        | (
            Principal::Support {
                fingerprint: was, ..
            },
            Principal::Support {
                fingerprint: now, ..
            },
        ) => was == now,
        (
            Principal::ServiceAccount { account: was, .. },
            Principal::ServiceAccount { account: now, .. },
        ) => {
            let uids = |a: &Account| (a.uid, a.acting_for.as_ref().map(|by| by.account_uid));
            uids(was) == uids(now)
        }
        (Principal::User(was), Principal::User(now)) => {
            (was.provider_uid, &was.subject) == (now.provider_uid, &now.subject)
        }
        (
            Principal::AdminKey { .. }
            | Principal::Support { .. }
            | Principal::ServiceAccount { .. }
            | Principal::User(_),
            _,
        ) => false,
    }
}

/// What the gate's first step ([`admit`]) found of a request.
struct Admitted<'g> {
    /// Its route: `None` for an unknown path or method.
    route: Option<&'g routes::Route>,
    /// Where it is served.
    place: Place,
    /// How its caller's key is checked.
    check: KeyCheck,
    /// Its place among its address's key checks, on a listener that limits refusals.
    in_check: Option<Check>,
}

/// The gate's first step ([`gate`]): the limits of the caller's address, where the request is
/// served, and a copy of the keys that will do. The caller's key is not looked at.
async fn admit<'g>(
    gate: &'g Gate,
    method: &Method,
    extensions: &Extensions,
) -> Result<Admitted<'g>, ApiError> {
    let state = &gate.state;
    // Only on a listener that limits refusals: checked first; the request admitted to its check
    // once the copy has caught up (below), before the caller's key is looked at.
    let limited = extensions.get::<Limited>();
    if limited.is_some_and(|l| l.limit.full(l.source, Instant::now())) {
        return Err(ApiError::TooManyRefusals);
    }
    let leading = state.leader.leading();
    let route = extensions
        .get::<MatchedPath>()
        .and_then(|p| gate.table.find(method, p.as_str()));
    let place = routes::place_on(state.runs, route, &leading);
    let check = key_check_on(state.runs, route, place, &leading);
    // Only a copy that follows the leader closely answers (Q102 a): one behind catches up first,
    // or answers every request `503`, a caller without a certificate included. It looked at no
    // key, and holds no place in the caller's counts (Q113 a): requests waiting here fill neither.
    // With no leader known, even a fresh copy answers so at once on a route that does not accept
    // a slightly-old read (Q121): there is no leader to catch up with.
    if check == KeyCheck::ThisCopy {
        if no_copy_will_do(state.runs, route, &leading) {
            log_no_leader();
            return Err(ApiError::KeyUnchecked);
        }
        if let Err(e) = state.current.catch_up().await {
            log_behind(&e);
            return Err(ApiError::KeyUnchecked);
        }
    }
    let in_check = limited
        .map(|l| l.limit.admit(l.source, Instant::now()))
        .transpose()?;
    Ok(Admitted {
        route,
        place,
        check,
        in_check,
    })
}

/// The gate's second step ([`gate`]): who calls, from what the request came with. A refusal is
/// counted as the check (`in_check`) ends: a token's as a key's, for now (#557), and
/// that of an account's key which nobody recorded, or of a session that is gone, of a cookie or beside a
/// key, once ([`UnknownKeys`]).
async fn identify(
    state: &AppState,
    presented: &Credential,
    check: KeyCheck,
    in_check: Option<Check>,
) -> Result<Caller, ApiError> {
    let mut key = match presented {
        Credential::KeyThere(sent) => Some(sent.unknown()),
        Credential::Session(sent) => sent.unknown(),
        _ => None,
    };
    if let (Some(c), Some(key)) = (&in_check, &key)
        && c.spent(key, Instant::now())
    {
        return Err(ApiError::TooManyRefusals);
    }
    let caller = match presented {
        Credential::Key(key) => return authenticate(state, *key, check, in_check).await,
        Credential::KeyThere(sent) => key_there(state, sent, check).await,
        Credential::Token(token) => signed_in(state, token, false).await,
        Credential::Session(sent) => session_there(state, sent, check).await.map_err(|e| {
            // Another secret or another key than those of a session that is there is a guess each time.
            if sent.key().is_some() && matches!(e, NotIn::Why(ApiError::Unauthenticated)) {
                key = None;
            }
            e.into()
        }),
        Credential::NotHere => return Err(ApiError::SignInUnchecked),
        Credential::OtherOrigin => return Err(ApiError::OtherOrigin),
        Credential::Nothing => return Err(ApiError::Unauthenticated),
    };
    let (Some(c), Err(e)) = (in_check, &caller) else {
        return caller;
    };
    let now = Instant::now();
    // Not one that ended ([`ApiError::SessionEnded`], [`ApiError::KeyExpired`]) or is of a disabled
    // account: it was somebody's, so it is no guess.
    match (e, key) {
        (ApiError::Unauthenticated, Some(key)) => c.refused_unknown(key, now),
        (
            ApiError::Unauthenticated | ApiError::TokenRefused(_) | ApiError::SignInRefusedForNow,
            _,
        ) => c.refused(now),
        // As in [`authenticate`].
        (ApiError::Internal(_), Some(_)) => c.refused(now),
        _ => {}
    }
    caller
}

/// Who the key `sent` is of: an administrator's before anything else, who is support here, in a customer's
/// organization; and then, only once it is known to be none of theirs, a service account's of the
/// organization in the path. Off the leader that is not looked for: the key is neither good nor refused.
async fn key_there(
    state: &AppState,
    sent: &account::Sent,
    check: KeyCheck,
) -> Result<Caller, ApiError> {
    match administrator_first(state, &sent.key, check).await? {
        Some(caller) => Ok(caller.into_support()),
        None => sent.check(state).await,
    }
}

/// Whose session `sent` is. One beside a key is looked for as an account's key is ([`key_there`]).
async fn session_there(
    state: &AppState,
    sent: &session::Sent,
    check: KeyCheck,
) -> Result<Caller, NotIn> {
    if let Some(key) = sent.key()
        && let Some(caller) = administrator_first(state, key, check).await?
    {
        return Ok(caller);
    }
    sent.check(state).await
}

/// [`administrator`], where one whose key is none of theirs is looked for in the organization of the
/// path: only on the leader.
async fn administrator_first(
    state: &AppState,
    key: &AdminFingerprint,
    check: KeyCheck,
) -> Result<Option<Caller>, ApiError> {
    let found = administrator(state, key, check).await?;
    if found.is_none() && check == KeyCheck::ThisCopy {
        return Err(ApiError::KeyUnchecked);
    }
    Ok(found)
}

/// The administrator whose key `fingerprint` is, checked as `check` says; `None`: it is none of
/// theirs.
async fn administrator(
    state: &AppState,
    fingerprint: &AdminFingerprint,
    check: KeyCheck,
) -> Result<Option<Caller>, ApiError> {
    let (seam, keys) = (&state.seam, &state.admin_keys);
    let named = match check {
        KeyCheck::Current => {
            let named = keys.name_of(seam, fingerprint).await;
            named.map(|n| n.map(|(name, revision)| (name, Some(revision))))
        }
        KeyCheck::ThisCopy => {
            let named = keys.held_here(seam, fingerprint).await;
            named.map(|n| n.map(|name| (name, None)))
        }
    };
    let Some((name, revision)) = named.map_err(unchecked)? else {
        return Ok(None);
    };
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    let fingerprint = *fingerprint;
    Ok(Some(Caller {
        principal: Principal::AdminKey { name, fingerprint },
        checked: revision.is_some().then_some(Stamp { key, revision }),
        vouched: None,
        session: None,
        key_ends: None,
    }))
}

/// Who `token` names; `again`: by the providers' records as they are now ([`Presented::check`]).
async fn signed_in(state: &AppState, token: &Presented, again: bool) -> Result<Caller, ApiError> {
    Ok(token.check(&state.seam, again).await?.into())
}

impl From<tokens::Checked> for Caller {
    fn from(by: tokens::Checked) -> Self {
        Self {
            principal: Principal::User(by.person),
            checked: Some(by.record),
            vouched: Some(by.vouched),
            session: None,
            key_ends: None,
        }
    }
}

/// Who calls, from the key the connection proved
/// (`presented`), checked as `check` says. A refusal is counted as the check (`in_check`) ends.
async fn authenticate(
    state: &AppState,
    presented: Option<AdminFingerprint>,
    check: KeyCheck,
    in_check: Option<Check>,
) -> Result<Caller, ApiError> {
    // A key not in the list read at most a second ago is refused from it; one in it is confirmed
    // by a read now (of the store, or of this replica's copy). A key that cannot be checked now
    // (the store, or the copy, does not answer; or the copy holds no keys yet) is no failed
    // authentication (#442, Q370 a, Q380 b): its check ends and nothing is counted, so an
    // administrator retrying against a controller that cannot read is not held back. Any other
    // failure counts, as a refusal does. A request cancelled meanwhile counts nothing (#157).
    let refusal = match presented {
        None => ApiError::Unauthenticated,
        Some(fingerprint) => match administrator(state, &fingerprint, check).await {
            Ok(Some(caller)) => return Ok(caller),
            Err(e @ (ApiError::KeyUnchecked | ApiError::NotCaughtUp)) => return Err(e),
            Ok(None) => ApiError::Unauthenticated,
            Err(e) => e,
        },
    };
    if let Some(c) = in_check {
        c.refused(Instant::now());
    }
    Err(refusal)
}

/// What a request asks a permission on.
#[derive(Debug, Clone, PartialEq)]
enum On {
    Node(Node),
    /// The same, by a method that a suspension does not refuse though it does refuse its permission
    /// ([`routes::Needs::past_a_suspension`]).
    PastASuspension(Node),
    /// The same, by the stop of an identity provider of the organization: nor does another one's record
    /// that cannot be read refuse it ([`routes::Needs::stops_a_provider`]).
    Stop(Node),
    /// The same, on a route for whoever belongs there that is for guests too ([`is_for_guests`]).
    WithGuests(Node),
    /// The same, by a method of [`Access::Named`] that a suspension refuses.
    UnlessSuspended(Node),
    /// A node that the operators' side serves, asked of the customers' (#553): answered as one that
    /// is not there, and nothing of it is read. An administrator's key alone is told where it is.
    Elsewhere(Node),
}

impl On {
    /// The scope `scope` of a request's path, its names checked.
    fn new(scope: torngat_iam::Scope<'_>) -> Result<Self, ApiError> {
        use torngat_iam::Scope as InPath;
        Ok(Self::Node(match scope {
            InPath::Platform => Node::Platform {},
            InPath::Organization { org } => Node::Organization {
                org: name("organization", org)?,
            },
            InPath::Project { org, project } => (&project_scope(org, project)?).into(),
            InPath::Folder { org, folder } => Node::Folder {
                org: name("organization", org)?,
                folder: name("folder", folder)?,
            },
        }))
    }

    /// The same, as a request to the side `only` asks it ([`On::Elsewhere`]).
    fn asked_of(self, only: Option<Side>) -> Self {
        let elsewhere = |of: &Node| {
            only == Some(Side::Tenant)
                && (of.org()).is_some_and(|org| Side::of_organization(org.as_str()) != Side::Tenant)
        };
        match self {
            Self::Node(of)
            | Self::PastASuspension(of)
            | Self::Stop(of)
            | Self::WithGuests(of)
            | Self::UnlessSuspended(of)
                if elsewhere(&of) =>
            {
                Self::Elsewhere(of)
            }
            on => on,
        }
    }

    fn scope(&self) -> torngat_iam::Scope<'_> {
        let (Self::Node(of)
        | Self::PastASuspension(of)
        | Self::Stop(of)
        | Self::WithGuests(of)
        | Self::UnlessSuspended(of)
        | Self::Elsewhere(of)) = self;
        of.into()
    }
}

/// What a request asks of its caller ([`needs_of`]).
enum Asked {
    /// Nothing more than to be authenticated; or it matched no route: no handler is there, and it
    /// is answered `404` or `405`.
    Nothing,
    /// A permission, or with none only to belong there ([`Access::SignedIn`], [`Access::Named`]).
    For(Option<Permission>, On),
    /// To have come with a provider's token, for a session.
    Exchange,
    /// To belong there, with a session, which the route is about.
    Session(On),
    /// A path parameter does not decode, so on what cannot be told: nothing is decided, and this
    /// answer (the one every handler's own reading of it gives) stands in for the handler's.
    Undecoded(Response),
}

/// The permission that `route` asks for `req`, and on what ([`Access`], [`routes::Route::takes_a_parent`]).
async fn needs_of(route: Option<&routes::Route>, req: &mut Request) -> Result<Asked, ApiError> {
    let access = match route.map(|r| r.access) {
        None | Some(Access::AnyCaller | Access::SignedIn { scope: None }) => {
            return Ok(Asked::Nothing);
        }
        Some(Access::Exchange) => return Ok(Asked::Exchange),
        Some(access) => access,
    };
    let params = match req.extract_parts::<Path<Vec<(String, String)>>>().await {
        Ok(Path(params)) => params,
        Err(e) => return Ok(Asked::Undecoded(e.into_response())),
    };
    let named = |from: ScopeFrom| {
        let param = |name: &str| Some(params.iter().find(|(n, _)| n == name)?.1.as_str());
        Some((None, from.of(param)?))
    };
    let asked = match access {
        Access::Needs(needs) => needs.of(&params).map(|(p, scope)| (Some(p), scope)),
        Access::SignedIn { scope } => scope.and_then(named),
        Access::Named(by) => named(by.scope),
        Access::Session => named(ScopeFrom::Organization),
        Access::AnyCaller | Access::Exchange | Access::Stranger => None,
    };
    let (permission, scope) =
        asked.ok_or_else(|| ApiError::Internal(format!("{access:?}: no scope in its path")))?;
    let parent = match route.filter(|r| r.takes_a_parent()) {
        Some(_) => query::one(req.uri(), routes::PARENT)?,
        None => None,
    };
    let scope = match (scope, &parent) {
        (torngat_iam::Scope::Organization { org }, Some(folder)) => {
            torngat_iam::Scope::Folder { org, folder }
        }
        (scope, _) => scope,
    };
    let on = match (On::new(scope)?, access) {
        (On::Node(on), Access::Needs(needs)) if needs.stops_a_provider(&params) => On::Stop(on),
        (On::Node(on), Access::Needs(needs)) if needs.passes_a_suspension(&params) => {
            On::PastASuspension(on)
        }
        (On::Node(on), Access::Named(by)) if !by.passes_a_suspension(&params) => {
            On::UnlessSuspended(on)
        }
        (On::Node(on), _) if route.is_some_and(is_for_guests) => On::WithGuests(on),
        (on, _) => on,
    };
    Ok(match access {
        Access::Session => Asked::Session(on),
        _ => Asked::For(permission, on),
    })
}

/// Whether the path of `req` is of an organization that the operators' side does not serve (#553):
/// any but the platform's own, also where its name does not decode.
async fn is_a_customer_s(req: &mut Request) -> bool {
    let matched = req.extensions().get::<MatchedPath>();
    if !matched.is_some_and(|p| p.as_str().starts_with("/v1/orgs/")) {
        return false;
    }
    let params = req.extract_parts::<Path<Vec<(String, String)>>>().await;
    let params = params.map_or_else(|_| Vec::new(), |Path(params)| params);
    let org = params.iter().find(|(name, _)| name == "org");
    // A custom method's suffix is no part of the name, which has no `:`.
    let org = org.and_then(|(_, org)| org.split(':').next());
    org.is_none_or(|org| Side::of_organization(org) != Side::Platform)
}

/// The gate's third step ([`gate`]): `caller`, once they have what `route` asks for `req`
/// ([`authorize`]), and what the handler gets of it put on the request. `Some`: the answer that
/// stands in for the handler's ([`Asked::Undecoded`]; a customer's organization on the operators'
/// side, which is an unknown path there).
async fn permit(
    gate: &Gate,
    route: Option<&routes::Route>,
    caller: Caller,
    again: Again,
    req: &mut Request,
) -> Result<(Caller, Option<Response>), ApiError> {
    // A token says who somebody is in one organization, and so does a service account's key. So they
    // call the routes that take one ([`routes::Credential`]) and nothing else: not the version, the
    // roles nor an unknown path (`404`, `405`), which ask for nothing more, and never a route of the
    // platform.
    let by_admin_key = matches!(caller.principal, Principal::AdminKey { .. });
    if !by_admin_key && !route.is_some_and(takes_people) {
        return Err(ApiError::Unauthenticated);
    }
    if gate.only == Some(Side::Platform) && is_a_customer_s(req).await {
        let unknown = crate::not_found().await.into_response();
        return Ok((caller, Some(unknown)));
    }
    let asked = needs_of(route, req).await?;
    // As on every route: a key is told of a wrong parameter before it is told that it has no session
    // and needs none.
    if let (Asked::Exchange | Asked::Session(_), Some(route)) = (&asked, route) {
        query::check(req.uri(), route.query)?;
    }
    match asked {
        Asked::Nothing => Ok((caller, None)),
        Asked::Undecoded(answer) => Ok((caller, Some(answer))),
        Asked::Exchange => {
            let source = req.extensions().get::<Limited>().map(|l| l.source);
            let of_browser = req.extensions().get::<Listener>() == Some(&Listener::Browsers);
            let web = gate.tokens.as_ref().and_then(|t| t.web());
            if of_browser && !web.is_some_and(|web| web.is_sign_in(req.headers())) {
                return Err(ApiError::OtherOrigin);
            }
            let exchange = Exchange::new(gate, caller.clone(), again, source, of_browser)?;
            req.extensions_mut().insert(exchange);
            Ok((caller, None))
        }
        Asked::Session(on) => {
            let is_switch = route.is_some_and(is_switch);
            let has_one = match caller.principal {
                Principal::User(_) => true,
                // It asks for a switch with its key.
                Principal::ServiceAccount { .. } => caller.session.is_some() || is_switch,
                Principal::AdminKey { .. } | Principal::Support { .. } => false,
            };
            if !has_one {
                return Err(ApiError::FailedPrecondition(
                    "a key has no session: it was not signed in with".into(),
                ));
            }
            let on = on.asked_of(gate.only);
            let decided = authorize(gate, caller, || again.check(), None, &on, None).await?;
            let caller = decided.caller.clone();
            if is_switch {
                let source = req.extensions().get::<Limited>().map(|l| l.source);
                let address = req.extensions().get::<Peer>().map(|peer| peer.0);
                let switch = Switch::new(gate, again, on, decided, (source, address))?;
                req.extensions_mut().insert(switch);
                return Ok((caller, None));
            }
            let current = session::Current::of(&gate.state, &caller);
            let current = current.ok_or(ApiError::Unauthenticated)?;
            req.extensions_mut().insert(current);
            Ok((caller, None))
        }
        Asked::For(permission, on) => {
            let on = on.asked_of(gate.only);
            let check = || again.check();
            let decided = authorize(gate, caller, check, permission, &on, None).await?;
            let caller = decided.caller.clone();
            let authorized = Authorized::new(gate.clone(), again, (permission, on), decided);
            req.extensions_mut().insert(authorized);
            Ok((caller, None))
        }
    }
}

/// How often a caller is checked for one request, at most, while what the check rested on changes
/// before the decision's own read.
const CALLER_CHECKS: usize = 3;

/// Whether `caller` has `permission` on `on`, and all of what they give ([`decide`]); with no
/// permission, whether they belong there ([`belongs`]). When what
/// their credential was checked against has changed since, they are checked `again`, by the same
/// credential, before anything is decided: a decision never joins the caller of one moment and the
/// grants of another.
async fn authorize<F>(
    gate: &Gate,
    mut caller: Caller,
    again: impl Fn() -> F,
    permission: Option<Permission>,
    on: &On,
    gives: Option<&Gives>,
) -> Result<Decided, ApiError>
where
    F: Future<Output = Result<Caller, ApiError>>,
{
    let (state, evaluator) = (&gate.state, &gate.evaluator);
    for checks in 1..=CALLER_CHECKS {
        let decided = match permission {
            Some(p) => decide(state, evaluator, &caller, p, on, gives, When::First).await?,
            None if gives.is_none() => belongs(state, evaluator, &caller, on).await?,
            None => {
                return Err(ApiError::Internal(
                    "a role is given with a permission".into(),
                ));
            }
        };
        if let Some(decided) = decided {
            return Ok(decided);
        }
        if checks < CALLER_CHECKS {
            caller = caller.same(again().await?)?;
        }
    }
    Err(ApiError::PermissionUnchecked)
}

/// Whether `who` is a service account of a project or of the platform. None is recorded, and what a
/// decision about one needs is not read (#558): it is refused, not told to try again.
fn is_of_no_organization(who: &Who) -> bool {
    matches!(who, Who::Account(a) if !matches!(a.owner, AccountOwner::Organization { .. }))
}

/// Whether `caller` belongs where `on` is ([`torngat_iam::belongs`]), from what the store says now.
/// The refusal is one and the same whatever is there. `None`, as of [`decide`].
async fn belongs(
    state: &AppState,
    evaluator: &Arc<dyn Evaluator>,
    caller: &Caller,
    on: &On,
) -> Result<Option<Decided>, ApiError> {
    let who = evaluator.who(&caller.principal);
    let refused = || {
        state.places.denied(&caller.principal);
        ApiError::NotOf(on.scope().to_string())
    };
    let node = match on {
        On::Node(node)
        | On::PastASuspension(node)
        | On::Stop(node)
        | On::WithGuests(node)
        | On::UnlessSuspended(node) => node,
        On::Elsewhere(_) if who == Who::Key => return Err(ApiError::OnOperatorsSide),
        On::Elsewhere(_) => return Err(refused()),
    };
    // As in [`decide`].
    if is_of_no_organization(&who) {
        return Err(refused());
    }
    let checked = caller.checked.as_ref();
    let read = state
        .loads
        .read(&state.seam, &who, node, caller.checked_by(), false, None);
    let read = read.await?;
    if read.checked.is_some() && read.checked.as_ref() != checked {
        return Ok(None);
    }
    session::still_vouched(caller, &read)?;
    let is_let_in = match on {
        On::WithGuests(_) if caller.guest().is_some() => torngat_iam::is_guest,
        _ => torngat_iam::belongs,
    };
    match is_let_in(&read.facts, &who, on.scope()) {
        Ok(true) if matches!(on, On::UnlessSuspended(_)) && read.is_suspended() => {
            let (of, hold) = read.named_suspension(false).ok_or_else(|| {
                ApiError::Internal("a refusal by a suspension that was not read".into())
            })?;
            Err(ApiError::suspended(&of, hold))
        }
        Ok(true) => Ok(Some(Decided {
            caller: caller.clone(),
            at_home: read.stamps_at_home(),
            nodes: read.nodes,
            asked_at: None,
        })),
        Ok(false) => Err(refused()),
        Err(e) => {
            tracing::error!(error = %e, "whether a caller belongs there could not be decided");
            Err(ApiError::PermissionUnchecked)
        }
    }
}

/// When [`decide`] is asked about a caller.
#[derive(Debug, Clone, Copy, PartialEq)]
enum When {
    /// Right after they were checked.
    First,
    /// Some time after, so that what they were checked against is then looked at also where nothing else
    /// is read.
    Later,
    /// The same, only to know how much is answered: a denial refuses no request, and is not counted.
    ToNarrow,
}

/// Whether `caller` has `permission` on `on`, from what the store says now, and from the same read
/// whether they hold all of what they give there (`gives`). Only an allow goes on:
/// a denial is `403`, what cannot be read or decided `503`. `None`: what the caller was checked
/// against is another now.
async fn decide(
    state: &AppState,
    evaluator: &Arc<dyn Evaluator>,
    caller: &Caller,
    permission: Permission,
    on: &On,
    gives: Option<&Gives>,
    when: When,
) -> Result<Option<Decided>, ApiError> {
    let who = evaluator.who(&caller.principal);
    let denied = |roles| {
        if when != When::ToNarrow {
            state.places.denied(&caller.principal);
        }
        // What the organization approved, and what not, is in the request for it.
        if who == Who::Support {
            return ApiError::AdminKeyRefused;
        }
        ApiError::PermissionDenied {
            permission,
            resource: on.scope().to_string(),
            roles,
        }
    };
    if is_of_no_organization(&who) {
        return Err(denied(Box::default()));
    }
    if matches!((&who, on), (Who::Key, On::Elsewhere(_))) {
        return Err(ApiError::OnOperatorsSide);
    }
    let checked = caller.checked.as_ref();
    let mut read = match on {
        On::Node(of)
        | On::PastASuspension(of)
        | On::Stop(of)
        | On::WithGuests(of)
        | On::UnlessSuspended(of) => {
            let loads = &state.loads;
            let asked = AskedFor {
                permission: Some(permission),
                stops_a_provider: matches!(on, On::Stop(_)),
            };
            loads
                .read(
                    &state.seam,
                    &who,
                    of,
                    caller.checked_by(),
                    when != When::First,
                    asked,
                )
                .await?
        }
        On::Elsewhere(on) => Loads::absent(&who, on, permission)?,
    };
    if read
        .checked
        .as_ref()
        .is_some_and(|now| Some(now) != checked)
    {
        return Ok(None);
    }
    session::still_vouched(caller, &read)?;
    if let On::PastASuspension(_) | On::Stop(_) = on {
        read.pass_suspensions();
    }
    let scope = on.scope();
    let unchecked = |e: &dyn std::fmt::Display| {
        tracing::error!(%permission, error = %e, "a permission could not be checked: refused");
        ApiError::PermissionUnchecked
    };
    let given = match gives {
        Some(Gives::Role(role, ..)) => Some(role.as_str()),
        Some(Gives::Permissions(..) | Gives::Place) | None => None,
    };
    let with_bound = with_bound_roles(state, evaluator, &read, given);
    let (with_stored, unread) = with_bound.map_err(|e| unchecked(&e))?;
    let question = Question {
        who: &who,
        permission,
        scope,
        gives,
    };
    let mut facts = std::mem::take(&mut read.facts);
    let judged = judge(
        state,
        &*with_stored,
        &mut facts,
        &mut read.places,
        &question,
    )
    .await;
    let facts = judged.facts;
    let undecided = |e: &Undecided| match e {
        Undecided::TooManyDenyRules | Undecided::UnreadableDenyRule => {
            state.loads.log_unusable_rules(facts, e);
            ApiError::DenyRulesUnreadable
        }
        // Logged with the condition ([`crate::load::Loads::log_unanswered`]).
        Undecided::NoAnswer => ApiError::ConditionUnanswered,
        e => unchecked(e),
    };
    let would_do = |lacks, refused: &Outcome| {
        let Outcome::Deny {
            held_by,
            rules,
            missing_tags,
        } = refused
        else {
            return Err(ApiError::PermissionUnchecked);
        };
        // Told to who may read the tags there are, as nothing else says what the condition needs.
        let tells = !missing_tags.is_empty() && judged.may_read_tags();
        let missing_tags = missing_tags.iter().filter(|_| tells).cloned().collect();
        // No role would do then: none is read, and none named.
        if let (Some(root), false) = (facts.chain.first(), rules.is_empty()) {
            let full_name = |r: &Name| format!("{}/denyRules/{r}", root.node);
            let rules: Vec<_> = rules.iter().map(full_name).collect();
            tracing::debug!(caller = %caller.principal.name(), permission = %lacks, ?scope, ?rules,
                "denied by a rule");
            return Ok(Box::new(WouldDo {
                rules,
                missing_tags,
                ..WouldDo::default()
            }));
        }
        let all = with_custom(state, evaluator, read.roles(|_| true)).map_err(|e| unchecked(&e))?;
        let custom = all.custom_roles(facts, &who, lacks, scope);
        Ok(Box::new(WouldDo {
            predefined: held_by.clone(),
            custom,
            missing_tags,
            ..WouldDo::default()
        }))
    };
    match &judged.outcome {
        // Nobody holds anything on what is not there.
        Ok(Outcome::Allow { .. }) if matches!(on, On::Elsewhere(_)) => Err(denied(Box::default())),
        Ok(Outcome::Allow { by }) => {
            let not_held = |lacks| {
                state.places.denied(&caller.principal);
                let why = judged.why_lacking(lacks).map_err(|e| undecided(&e))?;
                would_do(lacks, &why)
            };
            let held = judged.gives.as_ref().map(|held| held.as_ref());
            let held = held.transpose().map_err(undecided)?;
            match (gives, held) {
                (None, _) | (_, None | Some(Give::Yes)) => {}
                (Some(Gives::Permissions(..)), Some(Give::NotHeld(Some(lacks)))) => {
                    return Err(ApiError::PermissionNotHeld {
                        permission: *lacks,
                        resource: scope.to_string(),
                        roles: not_held(*lacks)?,
                    });
                }
                (Some(Gives::Role(role, owner, _)), Some(Give::NotHeld(Some(lacks)))) => {
                    return Err(ApiError::RoleNotHeld {
                        role: role_as(role, *owner),
                        permission: *lacks,
                        resource: scope.to_string(),
                        roles: not_held(*lacks)?,
                    });
                }
                (Some(Gives::Role(role, owner, _)), Some(Give::NoSuchRole)) => {
                    let own = match judged.has_own_role(role) {
                        _ if unread => Own::Unreadable,
                        false => Own::None,
                        true => Own::There,
                    };
                    return Err(no_such_role(role, *owner, own, scope));
                }
                (Some(Gives::Role(role, owner, _)), Some(Give::InactivePermission)) => {
                    return Err(crate::crud::invalid(format!(
                        "the role {} has a permission that gives nothing on this server: it can be \
                         given once that permission is taken out of it (in `system`, an \
                         administrator's key can give it as it is)",
                        role_as(role, *owner)
                    )));
                }
                (Some(_), Some(Give::OnlyForATime(permission, reach))) => {
                    state.places.denied(&caller.principal);
                    return Err(ApiError::HeldForATime {
                        permission: *permission,
                        resource: scope.to_string(),
                        reach: *reach,
                    });
                }
                // Nobody can show that they hold all of it.
                (Some(_), Some(_)) => {
                    state.places.denied(&caller.principal);
                    return Err(ApiError::AdminKeyOnlyEmptyRole);
                }
            }
            let session = caller.session_id();
            let (account_uid, acting_uid, key) = account_of(&caller.principal);
            tracing::debug!(caller = %caller.principal.name(), account_uid, acting_uid, key, session,
                %permission, ?scope,
                by = allowed_by(by, facts), "allowed");
            Ok(Some(Decided {
                caller: caller.clone(),
                at_home: read.stamps_at_home(),
                nodes: read.nodes,
                asked_at: judged.asked_at,
            }))
        }
        Ok(refused @ Outcome::Deny { .. }) => Err(denied(would_do(permission, refused)?)),
        Ok(Outcome::Suspended) => {
            let delete = permission.under_a_suspension() == UnderSuspension::RefusedUnlessDeletes;
            let (of, hold) = read.named_suspension(delete).ok_or_else(|| {
                ApiError::Internal("a refusal by a suspension that was not read".into())
            })?;
            Err(ApiError::suspended(&of, hold))
        }
        Err(e) => Err(undecided(e)),
    }
}

/// `evaluator` with the custom roles that the role bindings of `read` name and the role `given`, and whether
/// that one's record cannot be read. The role bindings that give nothing are logged: every decision about
/// what was read begins with this, and is then made by [`judge`].
pub(crate) fn with_bound_roles(
    state: &AppState,
    evaluator: &Arc<dyn Evaluator>,
    read: &Loaded,
    given: Option<&str>,
) -> Result<(Arc<dyn Evaluator>, bool), CatalogueError> {
    let stored = read.roles(|name| given == Some(name) || read.binds(name));
    let mut damaged = stored.damaged.iter();
    let unread = damaged.any(|d| given == Some(d.name.as_str()));
    let with = with_custom(state, evaluator, stored)?;
    state.loads.log_damaged(&with.damaged(&read.facts));
    Ok((with, unread))
}

/// `evaluator` with the custom roles `stored`, read for one decision.
pub(crate) fn with_custom(
    state: &AppState,
    evaluator: &Arc<dyn Evaluator>,
    stored: StoredRoles,
) -> Result<Arc<dyn Evaluator>, CatalogueError> {
    state.loads.log_damaged_roles(&stored);
    let with = evaluator.with_stored(stored)?;
    Ok(with.unwrap_or_else(|| evaluator.clone()))
}

/// For the log, of a service account: its uid, as its name can have been another one's, that of the one
/// of another organization which acts as it, and the name of the key that the caller came with.
pub(crate) fn account_of(
    by: &Principal,
) -> (
    Option<DisplayValue<Uuid>>,
    Option<DisplayValue<Uuid>>,
    Option<&str>,
) {
    match by {
        Principal::ServiceAccount { account, key } => {
            let acting = account.acting_for.as_ref();
            let acting = acting.map(|by| display(by.account_uid));
            (Some(display(account.uid)), acting, Some(key.as_str()))
        }
        Principal::AdminKey { .. } | Principal::Support { .. } | Principal::User(_) => {
            (None, None, None)
        }
    }
}

/// What allowed a request, for the log.
fn allowed_by(by: &By, facts: &Facts) -> String {
    let By::Binding { id, node, role } = by else {
        return "the administrator's key".into();
    };
    let mut stored = facts.chain.iter().flat_map(|on| &on.bindings);
    let stored = stored.find(|b| b.id == id.to_string());
    let owner = stored.and_then(|b| b.binding.as_ref()?.role_owner);
    format!("the role {}, by {id} on {node}", role_as(role, owner))
}

/// What the organization has under the name of a role that is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Own {
    None,
    There,
    /// A custom role whose record cannot be read: its name is taken all the same.
    Unreadable,
}

/// The refusal to give a role that is not found. Of a name alone, that the organization has a custom
/// role of it is said, and never taken for what was meant.
pub(crate) fn no_such_role(
    role: &RoleName,
    owner: Option<RoleOwner>,
    own: Own,
    on: impl std::fmt::Display,
) -> ApiError {
    if own == Own::Unreadable && owner == Some(RoleOwner::Organization) {
        return ApiError::FailedPrecondition(format!(
            "the custom role {} has a record that cannot be read: remove the role bindings that name \
             it, delete it, make it again and give it again",
            role_as(role, owner)
        ));
    }
    let hint = if own != Own::None && owner.is_none() {
        ": the organization has a custom role of that name, which is given with its role_owner, \
         organization"
    } else {
        ""
    };
    let custom = if owner.is_some() { "custom " } else { "" };
    let role = role_as(role, owner);
    crate::crud::invalid(format!(
        "there is no {custom}role {role} to give on {on}{hint}"
    ))
}

/// What an allow rests on.
#[derive(Debug, Clone)]
struct Decided {
    caller: Caller,
    /// From the root down; none for the administrator's key on the platform.
    nodes: Vec<NodeRead>,
    /// Of a guest, what else it rests on in their own organization ([`crate::load::switched::AtHome`]).
    at_home: Vec<Stamp>,
    /// When it was decided, if a formula had a say in it ([`Judged::asked_at`]).
    asked_at: Option<tokio::time::Instant>,
}

/// A request that was let in, for its handler: who makes it, the organization and the project in its
/// path as the decision saw them, and what its writes are made with ([`proof`]).
#[derive(Debug, Clone)]
pub struct Authorized {
    caller: Caller,
    /// As the first decision saw them: those that the request is about, whatever is decided later.
    nodes: Vec<NodeRead>,
    gate: Gate,
    proof: Proof,
}

impl Authorized {
    /// What this side checks sign-ins with; `None` where nobody signs in.
    pub(crate) fn tokens(&self) -> Option<&SignIn> {
        self.gate.tokens.as_ref()
    }

    /// Who makes the request.
    pub(crate) fn principal(&self) -> &Principal {
        &self.caller.principal
    }

    /// The same, as the evaluator knows them.
    pub(crate) fn who(&self) -> Who {
        self.gate.evaluator.who(&self.caller.principal)
    }

    /// What decides on this side.
    pub(crate) fn evaluator(&self) -> &Arc<dyn Evaluator> {
        &self.gate.evaluator
    }

    /// The nodes above [`Authorized::node`], from the top, as they were decided on.
    pub(crate) fn above(&self) -> &[NodeRead] {
        self.nodes.split_last().map_or(&[], |(_, above)| above)
    }

    /// The organization or project in the request's path as it was decided on.
    pub(crate) fn node(&self) -> Result<&NodeRead, ApiError> {
        let node = self.nodes.last();
        node.ok_or_else(|| ApiError::Internal("no organization or project was read".into()))
    }

    /// The organization or project in the request's path, to list what is in it: `NOT_FOUND` when
    /// there is none. Not asked for one object, nor for a delete: what a project that is gone left
    /// behind can still be read and deleted by its name.
    pub(crate) fn there(&self) -> Result<&Node, ApiError> {
        let of = &self.node()?.of;
        match self.uid()? {
            Some(_) => Ok(of),
            None => Err(ApiError::NotFound(path(of))),
        }
    }

    /// The same, as the scope of the resources in it.
    pub(crate) fn scope_there(&self) -> Result<Scope, ApiError> {
        scope_of(self.there()?)
    }

    /// The uid of the organization or project in the request's path, also while it is being deleted;
    /// `None`: there is none.
    pub(crate) fn uid(&self) -> Result<Option<Uuid>, ApiError> {
        let state = self.node()?.state;
        let there = state.filter(|s| !matches!(s.state, Life::Gone(_)));
        Ok(there.map(|s| s.uid))
    }
}

/// Whether even a fresh copy would not do for the key check of a request for `route` on a member
/// that `runs` and sees `leading` (Q121): no leader known, on a route that does not accept a
/// slightly-old read ([`routes::wants_on`], [`Follow::under`]). Pure.
fn no_copy_will_do(runs: crate::Runs, route: Option<&routes::Route>, leading: &Leading) -> bool {
    let wants = routes::wants_on(runs, route.map(routes::Route::copy_read));
    Follow::Fresh.under(leading, wants) != Follow::Fresh
}

/// Whether a log kept to once every [`BEHIND_LOG_EVERY`], last written at `last`, is due now.
pub(crate) fn due(last: &Mutex<Option<Instant>>) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last.is_none_or(|t| t.elapsed() >= BEHIND_LOG_EVERY);
    if due {
        *last = Some(Instant::now());
    }
    due
}

/// Logs that this member's copy cannot catch up with the leader, at most once every
/// [`BEHIND_LOG_EVERY`]: every request finds it so while it lasts.
fn log_behind(e: &torngat_members::leader::CatchUpError) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if due(&LAST) {
        tracing::info!(error = %e,
            "this member's copy cannot catch up with the leader: every request is answered 503");
    }
}

/// Logs that this member knows no leader, so checks no key on its copy (Q121), at most once every
/// [`BEHIND_LOG_EVERY`], apart from [`log_behind`]: neither hides the other.
fn log_no_leader() {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if due(&LAST) {
        tracing::info!(
            "this member knows no leader (an election): it checks no key, every request is \
             answered 503"
        );
    }
}

/// How often at most [`log_behind`] and [`log_no_leader`] log, each.
const BEHIND_LOG_EVERY: Duration = Duration::from_secs(10);

/// The read parameters of `uri`'s query ([`torngat_api::read`]), checked on every route once
/// the caller is authenticated, wherever the request is served: a value that is not one of
/// them, an empty one, a `min_revision` that is not a token of this `cluster`
/// ([`crate::revision::min_position`]) or one given twice is `400` (#144 8d). Neither changes
/// anything yet: every read is served by the leader until a call is served from a copy, and the
/// leader meets any `min_revision` ([`crate::routes::applied_first`]).
fn read_params(
    uri: &Uri,
    cluster: torngat_store::ClusterUid,
) -> Result<torngat_api::read::ReadParams, ApiError> {
    let axum::extract::Query(p): axum::extract::Query<torngat_api::read::ReadParams> =
        axum::extract::Query::try_from_uri(uri)
            .map_err(|e| ApiError::InvalidArgument(format!("invalid query: {}", e.body_text())))?;
    if let Some(text) = &p.min_revision {
        crate::revision::min_position(cluster, text)?;
    }
    Ok(p)
}

/// A key check that the store, or this replica's copy, could not answer now is said with
/// `Retry-After` ([`ApiError::KeyUnchecked`]): nothing was done. Any other failure is kept.
fn unchecked(e: ApiError) -> ApiError {
    match e {
        ApiError::Unavailable => ApiError::KeyUnchecked,
        e => e,
    }
}

/// Most of a body [`drain`] reads: the largest an upload part may be.
pub const DRAIN_MAX: u64 = torngat_uploads::MAX_PART_BYTES;
/// How long [`drain`] waits for the next bytes of a body before it gives up.
pub const DRAIN_IDLE: Duration = Duration::from_secs(2);
/// How long [`drain`] reads a body, at most.
pub const DRAIN_TIME: Duration = Duration::from_secs(30);
/// Most of a body [`drain_unknown`] reads: the longest that a request may have which is no upload.
const DRAIN_UNKNOWN_MAX: u64 = crate::MAX_BODY as u64;
/// How long [`drain_unknown`] reads a body, at most, its pauses included: far less than a connection
/// that says nothing is kept ([`crate::HEAD_TIMEOUT`]). Chosen, not measured.
const DRAIN_UNKNOWN_TIME: Duration = Duration::from_secs(1);

/// Reads and drops the body of a request answered without it (sent to the leader, told that there
/// is none, held back for want of a place, refused by the permission step, or an upload's part that is
/// not taken), after the answer: the answer was given before the
/// body was read, and a client that is still sending it would otherwise have its connection reset
/// under it (the unread bytes make the close a reset), and lose the answer with it. Bounded: [`DRAIN_MAX`] bytes, a pause of
/// [`DRAIN_IDLE`], [`DRAIN_TIME`] in all; past any bound the connection is closed as before.
/// Only for a caller whose key matched when the request came, or whose key or session was good
/// before, who must learn that it ended ([`drain_refused`]). A key removed between it and the decision is
/// refused `401` by the second check, and the body is dropped here all the same.
pub(crate) fn drain(body: Body) {
    drop_rest(body, DRAIN_MAX, DRAIN_IDLE, DRAIN_TIME);
}

/// [`drain`] for a caller of whom nothing is known yet. It holds no place and no check of its address,
/// only its connection (of the listener's [`crate::MAX_CONNECTIONS`]), and that for less time than one who
/// sends nothing at all: [`DRAIN_UNKNOWN_MAX`] bytes, [`DRAIN_UNKNOWN_TIME`] in all.
fn drain_unknown(body: Body) {
    let time = DRAIN_UNKNOWN_TIME;
    drop_rest(body, DRAIN_UNKNOWN_MAX, time, time);
}

/// What becomes of the body of a request that the gate's first two steps answer with `e`: dropped for one
/// whose key or session was good before, and, within less, after an answer that is the server's own fault (any
/// `5xx`, as when the key cannot be checked now) or the `429` of the checks in flight: neither judged the
/// caller. Whoever was judged and refused gets their connection closed at once, their body unread.
fn drain_refused(e: &ApiError, body: Body) {
    match e {
        ApiError::SessionEnded | ApiError::AccountDisabled | ApiError::KeyExpired => drain(body),
        ApiError::TooManyInFlight => drain_unknown(body),
        e if e.is_the_server_s() => drain_unknown(body),
        _ => {}
    }
}

/// Reads and drops `body` in a task of its own, within its bounds.
fn drop_rest(body: Body, most: u64, idle: Duration, in_all: Duration) {
    use futures_util::StreamExt;
    tokio::spawn(async move {
        let mut data = body.into_data_stream();
        let mut left = most;
        let _ = tokio::time::timeout(in_all, async {
            while let Ok(Some(Ok(chunk))) = tokio::time::timeout(idle, data.next()).await {
                left = left.saturating_sub(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if left == 0 {
                    return;
                }
            }
        })
        .await;
    });
}

/// How a caller's key is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyCheck {
    /// Against the store now ([`crate::admin_keys::KeyCache::name_of`]).
    Current,
    /// Against this replica's applied copy ([`crate::admin_keys::KeyCache::held_here`]).
    ThisCopy,
}

/// How the key of a request for `route`, placed at `place`, is checked on a controller that sees
/// `leading`: from this replica's copy only off the leader, and only when the request is sent on
/// ([`Place::Redirect`]), told that the leader's address is not known or that there is none
/// ([`Place::NoLeader`]: since Q121 a copy check reaches it only for a leader known whose API
/// address this replica does not hold, or on a member without the services that takes itself
/// for the leader, [`key_check_on`]), or is the version
/// (this server's own, which the keys guard nothing of). Anything else served off the leader
/// (reads from a controller's own copy, 8d) needs the current check. With no leader known, the
/// gate makes no copy check on a route that does not accept a slightly-old read
/// ([`gate`], Q121); R3, which serves such a route off the leader, must make its check a
/// copy check for that allowance to apply.
fn key_check(route: Option<&routes::Route>, place: Place, leading: &Leading) -> KeyCheck {
    if *leading == Leading::Me {
        return KeyCheck::Current;
    }
    match place {
        Place::Redirect(_) | Place::NoLeader => KeyCheck::ThisCopy,
        Place::Here if route.is_some_and(|r| r.group == routes::Group::Version) => {
            KeyCheck::ThisCopy
        }
        Place::Here => KeyCheck::Current,
    }
}

/// [`key_check`] on a member that `runs`: a member without the controller's services
/// ([`crate::Runs::NoServices`]) serves nothing the keys guard ([`routes::place_on`]), and checks a
/// key from its own copy only, whatever it takes itself for.
fn key_check_on(
    runs: crate::Runs,
    route: Option<&routes::Route>,
    place: Place,
    leading: &Leading,
) -> KeyCheck {
    match runs {
        crate::Runs::NoServices => KeyCheck::ThisCopy,
        crate::Runs::Services => key_check(route, place, leading),
    }
}

/// `307` to `uri`'s path and query on the API at `leader`: the method and body are sent again
/// there, by the client. The body was not read here.
fn redirect(leader: SocketAddr, uri: &Uri) -> Result<Response, ApiError> {
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let location = HeaderValue::try_from(format!("https://{leader}{path}"))
        .map_err(|e| ApiError::Internal(format!("redirect: {e}")))?;
    tracing::debug!(%leader, "the administrator sent to the leader's API");
    Ok((
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, location)],
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How much of a body, and for how long, is read of a caller who is not known: changed only on
    /// purpose (docs/SECURITY-NOTES.md, **callers that are not authenticated**).
    #[test]
    fn what_is_read_of_an_unknown_caller_is_pinned() {
        assert_eq!(DRAIN_UNKNOWN_MAX, 256 * 1024);
        assert_eq!(DRAIN_UNKNOWN_TIME, Duration::from_secs(1));
    }
    use routes::{Group, Route, Verb};
    use torngat_members::leader::Known;

    /// Of an account that a service of another organization acts as, who acts counts as much as the account:
    /// the account itself, and another service as the same one, are other callers.
    #[test]
    fn who_acts_as_an_account_is_part_of_who_the_caller_is() {
        let caller = |by: Option<u128>, key: &str| {
            let name = |s| Name::new(s).unwrap_or_else(|_| unreachable!());
            let mut who = crate::testing::service_account(1);
            if let Principal::ServiceAccount { account, key: its } = &mut who {
                *its = name(key);
                account.acting_for = by.map(|uid| torngat_iam::ActingFor {
                    organization: name("partner"),
                    organization_uid: uuid::Uuid::from_u128(2),
                    account: name("prog"),
                    account_uid: uuid::Uuid::from_u128(uid),
                });
            }
            who
        };
        assert!(is_same(&caller(Some(7), "a"), &caller(Some(7), "b")));
        assert!(is_same(&caller(None, "a"), &caller(None, "b")));
        for (was, now) in [(Some(7), None), (None, Some(7)), (Some(7), Some(8))] {
            assert!(!is_same(&caller(was, "a"), &caller(now, "a")), "{was:?}");
        }
    }

    /// G4: this replica's copy is used only off the leader, for a request sent on, told that no
    /// leader is known, or the version; a route of any other group served off the leader (not in
    /// this version: reads from a controller's own copy, 8d) is checked against the store now.
    #[test]
    fn this_copy_checks_a_key_only_to_send_on_or_answer_the_version() {
        let api: SocketAddr = "192.0.2.7:8443".parse().unwrap_or_else(|_| unreachable!());
        let other = Leading::Other(Known {
            id: 2,
            node: None,
            control: None,
            api: Some(api),
            join: None,
        });
        let route = |group| Route {
            verb: Verb::Get,
            path: "/v1/x",
            group,
            access: Access::AnyCaller,
            handler: "",
            refuses_others: false,
            answer: crate::routes::Answer::Shown,
            query: &[],
        };
        let groups = [
            Group::Writes,
            Group::Reads,
            Group::Operations,
            Group::Console,
            Group::Upload,
            Group::Nodes,
            Group::Security,
            Group::Backup,
            Group::Version,
        ];
        for g in groups {
            let r = route(g);
            for leading in [&other, &Leading::Nobody] {
                assert_eq!(
                    key_check(Some(&r), Place::Redirect(api), leading),
                    KeyCheck::ThisCopy
                );
                assert_eq!(
                    key_check(Some(&r), Place::NoLeader, leading),
                    KeyCheck::ThisCopy
                );
                let here = if g == Group::Version {
                    KeyCheck::ThisCopy
                } else {
                    KeyCheck::Current
                };
                assert_eq!(key_check(Some(&r), Place::Here, leading), here, "{g:?}");
            }
            // The leader always checks against the store now.
            assert_eq!(
                key_check(Some(&r), Place::Here, &Leading::Me),
                KeyCheck::Current
            );
        }
        assert_eq!(key_check(None, Place::Here, &other), KeyCheck::Current);
        assert_eq!(key_check(None, Place::NoLeader, &other), KeyCheck::ThisCopy);

        // #144 8c: a member without the controller's services checks every key from its own copy,
        // whatever it takes itself for, the leader included; a controller with them as above.
        use crate::Runs;
        for g in groups {
            let r = route(g);
            for leading in [&other, &Leading::Nobody, &Leading::Me] {
                let place = routes::place_on(Runs::NoServices, Some(&r), leading);
                assert_eq!(
                    key_check_on(Runs::NoServices, Some(&r), place, leading),
                    KeyCheck::ThisCopy,
                    "{g:?} {leading:?}"
                );
                for place in [Place::Here, Place::NoLeader, Place::Redirect(api)] {
                    assert_eq!(
                        key_check_on(Runs::Services, Some(&r), place, leading),
                        key_check(Some(&r), place, leading),
                        "{g:?} {leading:?} {place:?}"
                    );
                }
            }
        }
        assert_eq!(
            key_check_on(Runs::NoServices, None, Place::NoLeader, &Leading::Me),
            KeyCheck::ThisCopy
        );
    }

    /// Q121: the gate checks no key on a copy, however fresh, only when no leader is known
    /// ([`Leading::Nobody`]): on every route of this version and a request that matched no
    /// route, with the services or without. A member without the services whose replica takes
    /// itself for the leader ([`Leading::Me`]) is not such a member: it checks the key on its
    /// copy, as before, then answers `503` ([`Place::NoLeader`]) on every route but its version.
    /// Another leader known, with its address or without, the copy check is made as before.
    #[test]
    fn only_a_replica_that_knows_no_leader_skips_the_copy_check() {
        use crate::Runs;
        let table = routes::table();
        let other = |api| {
            Leading::Other(Known {
                id: 2,
                node: None,
                control: None,
                api,
                join: None,
            })
        };
        let api: SocketAddr = "192.0.2.7:8443".parse().unwrap_or_else(|_| unreachable!());
        let all: Vec<Option<&Route>> = table.routes().iter().map(Some).chain([None]).collect();
        for route in all {
            for runs in [Runs::Services, Runs::NoServices] {
                assert!(no_copy_will_do(runs, route, &Leading::Nobody), "{route:?}");
                for leading in [other(None), other(Some(api))] {
                    assert!(!no_copy_will_do(runs, route, &leading), "{route:?}");
                }
            }
            let version = route.is_some_and(|r| r.group == Group::Version);
            let place = routes::place_on(Runs::NoServices, route, &Leading::Me);
            assert_eq!(
                place,
                if version {
                    Place::Here
                } else {
                    Place::NoLeader
                },
                "{route:?}"
            );
            assert_eq!(
                key_check_on(Runs::NoServices, route, place, &Leading::Me),
                KeyCheck::ThisCopy
            );
            assert!(
                !no_copy_will_do(Runs::NoServices, route, &Leading::Me),
                "{route:?}"
            );
        }
    }

    fn ip(s: &str) -> Source {
        Source::of(s.parse().unwrap_or_else(|_| unreachable!()))
    }

    fn v4(i: usize) -> Source {
        Source::V4(Ipv4Addr::from(u32::try_from(i).unwrap_or(0)))
    }

    fn len(l: &RefusalLimit) -> usize {
        l.0.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sources
            .len()
    }

    /// `n` refusals from `source` at `now`: each admitted to its check, then refused.
    fn refuse(l: &RefusalLimit, source: Source, now: Instant, n: u32) {
        for i in 0..n {
            l.admit(source, now)
                .unwrap_or_else(|e| unreachable!("refusal {i}: {e}"))
                .refused(now);
        }
    }

    /// Whether a request from `source` at `now` is refused for a full count, before its check.
    fn held_back(l: &RefusalLimit, source: Source, now: Instant) -> bool {
        matches!(l.admit(source, now), Err(ApiError::TooManyRefusals))
    }

    #[test]
    fn sources_are_ipv4_addresses_or_ipv6_64s() {
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"), "one /64");
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        assert_eq!(
            ip("::ffff:192.0.2.1"),
            ip("192.0.2.1"),
            "IPv4 on a dual-stack socket"
        );
        assert_ne!(ip("192.0.2.1"), ip("192.0.2.2"));
    }

    #[test]
    fn a_source_is_refused_after_its_refusals_until_the_window_passes() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        let a = ip("192.0.2.1");
        let b = ip("192.0.2.2");
        for i in 0..MAX_REFUSALS {
            refuse(&l, a, t0 + Duration::from_secs(u64::from(i)), 1);
        }
        assert!(held_back(&l, a, t0 + Duration::from_secs(30)));
        assert!(
            l.admit(b, t0 + Duration::from_secs(30)).is_ok(),
            "others are not held back"
        );
        // The window counts from the first refusal.
        assert!(held_back(
            &l,
            a,
            t0 + REFUSAL_WINDOW - Duration::from_millis(1)
        ));
        assert!(l.admit(a, t0 + REFUSAL_WINDOW).is_ok(), "a new window");
    }

    /// The fixes of the reviews (8d), through the gate itself: requests that wait in a catch-up of
    /// their copy hold no place in their source's count (it stays empty while they wait), and
    /// requests cancelled there (their future dropped, as when the client goes) count nothing:
    /// past the limit's number of them, the same source is not held back.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn requests_waiting_or_cancelled_in_a_catch_up_hold_no_place() {
        use tower::ServiceExt as _;
        struct Slow;
        impl torngat_members::leader::ReadIndexed for Slow {
            fn apply_read_index(
                &self,
                _deadline: tokio::time::Instant,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<u64, torngat_members::leader::ReadIndexError>,
                        > + Send
                        + '_,
                >,
            > {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    Ok(1)
                })
            }
        }
        let dir = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_admin_key(&store).await;
        let mut state = crate::testing::state(&store, dir.path());
        // A member without the services checks every key against its copy, after a catch-up.
        state.runs = crate::Runs::NoServices;
        state.current = torngat_members::leader::Current::with_bounds(
            store.clone(),
            Duration::from_secs(5),
            Duration::from_secs(10),
        );
        assert!(state.current.read_from(Arc::new(Slow)));
        let app = crate::testing::both_sides(state);
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        let request = || {
            let mut r = Request::builder()
                .uri("/v1/version")
                .body(axum::body::Body::empty())
                .unwrap_or_else(|_| unreachable!());
            r.extensions_mut().insert(crate::testing::admin());
            r.extensions_mut().insert(Limited {
                limit: limit.clone(),
                source,
            });
            r
        };
        // Waiting: no place held.
        let waiting: Vec<_> = (0..MAX_REFUSALS * 2)
            .map(|_| tokio::spawn(app.clone().oneshot(request())))
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(len(&limit), 0, "places held while waiting");
        // Cancelled.
        for w in waiting {
            w.abort();
        }
        for _ in 0..MAX_REFUSALS * 2 {
            let r = tokio::time::timeout(Duration::from_millis(50), app.clone().oneshot(request()))
                .await;
            assert!(r.is_err(), "answered before its catch-up: {r:?}");
        }
        assert!(!limit.full(source, Instant::now()));
        assert_eq!(len(&limit), 0);
        // A source whose count is full is answered `429` at once: it starts no catch-up.
        refuse(&limit, source, Instant::now(), MAX_REFUSALS);
        let r = tokio::time::timeout(Duration::from_millis(500), app.clone().oneshot(request()))
            .await
            .unwrap_or_else(|_| unreachable!("a full count waited in a catch-up"))
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(r.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        store.shutdown().await.unwrap_or_else(|_| unreachable!());
    }

    /// `GET /v1/version` with `key`, from `source` counted in `limit`.
    #[cfg(feature = "test-util")]
    fn version_request(limit: &RefusalLimit, source: Source, key: ClientKey) -> Request {
        let mut r = Request::builder()
            .uri("/v1/version")
            .body(axum::body::Body::empty())
            .unwrap_or_else(|_| unreachable!());
        r.extensions_mut().insert(key);
        r.extensions_mut().insert(Limited {
            limit: limit.clone(),
            source,
        });
        r
    }

    /// The status of `GET /v1/version` sent to `app` with `key`, from `source` counted in `limit`.
    #[cfg(feature = "test-util")]
    async fn send_version(
        app: &axum::Router,
        limit: &RefusalLimit,
        source: Source,
        key: ClientKey,
    ) -> StatusCode {
        use tower::ServiceExt as _;
        app.clone()
            .oneshot(version_request(limit, source, key))
            .await
            .unwrap_or_else(|_| unreachable!())
            .status()
    }

    /// `n` requests [`version_request`] sent to `app` at once, each in a task of its own,
    /// returned once each of them is answered or in its key check (counted in `limit`'s checks in
    /// flight of `source`). Waits for that state, not for a time.
    #[cfg(feature = "test-util")]
    async fn send_at_once(
        app: &axum::Router,
        limit: &RefusalLimit,
        source: Source,
        key: ClientKey,
        n: u32,
    ) -> Vec<tokio::task::JoinHandle<Response>> {
        use tower::ServiceExt as _;
        let before = limit.in_flight(source);
        let tasks: Vec<_> = (0..n)
            .map(|_| {
                let answer = app.clone().oneshot(version_request(limit, source, key));
                tokio::spawn(async move { answer.await.unwrap_or_else(|_| unreachable!()) })
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let answered = tasks.iter().filter(|t| t.is_finished()).count();
            let in_check = limit.in_flight(source).saturating_sub(before);
            if u32::try_from(answered)
                .unwrap_or(u32::MAX)
                .saturating_add(in_check)
                == n
            {
                return tasks;
            }
            assert!(
                Instant::now() < deadline,
                "{answered} answered, {in_check} in their check"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The answers of `tasks`, in order.
    #[cfg(feature = "test-util")]
    async fn answers(tasks: Vec<tokio::task::JoinHandle<Response>>) -> Vec<Response> {
        let mut out = Vec::with_capacity(tasks.len());
        for t in tasks {
            out.push(t.await.unwrap_or_else(|e| unreachable!("{e}")));
        }
        out
    }

    /// Whether `r` is the answer over the cap on checks in flight (#157): `429` with its own
    /// message and `Retry-After: 1`, its connection kept.
    #[cfg(feature = "test-util")]
    async fn is_over_the_in_flight_cap(r: Response) -> bool {
        let (parts, body) = r.into_parts();
        let body = axum::body::to_bytes(body, 64 * 1024)
            .await
            .unwrap_or_default();
        parts.status == StatusCode::TOO_MANY_REQUESTS
            && parts.headers.get(header::RETRY_AFTER) == Some(&HeaderValue::from_static("1"))
            && parts.headers.get(header::CONNECTION).is_none()
            && String::from_utf8_lossy(&body).contains(&ApiError::TooManyInFlight.to_string())
    }

    /// A gate on a store whose administrator keys' next read can be made to wait
    /// (`Store::pause_next_get`): requests that check a key wait for that one read (the cached
    /// list is read by one caller at a time, the others waiting for it), so they stay in their
    /// check until it is let go.
    #[cfg(feature = "test-util")]
    struct HeldGate {
        app: axum::Router,
        store: torngat_store::Store,
        /// The router's cache of the administrator keys.
        keys: crate::admin_keys::KeyCache,
        _dir: tempfile::TempDir,
    }

    #[cfg(feature = "test-util")]
    impl HeldGate {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
            let store = crate::testing::open_store(dir.path()).await;
            crate::testing::write_admin_key(&store).await;
            let state = crate::testing::state(&store, dir.path());
            let keys = state.admin_keys.clone();
            let app = crate::testing::both_sides(state);
            Self {
                app,
                store,
                keys,
                _dir: dir,
            }
        }

        /// Makes the next read of the administrator keys wait: its two channels.
        fn pause(
            &self,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let key = crate::admin_keys::admin_keys_key().unwrap_or_else(|_| unreachable!());
            self.store.pause_next_get(key)
        }
    }

    /// #442 (Q370 a): a key that cannot be checked now because this controller cannot read (the
    /// store, or this replica's copy, does not answer) is no failed authentication: answered `503`
    /// (`KeyUnchecked`) any number of times, the administrator's key or another, it takes nothing
    /// from the caller's count, on a member that `runs`: with the services and leading, the gate
    /// checks the key against the store now; without them, against this replica's copy (fresh
    /// here). With `no_keys_yet` (Q380 b), the store answers but this replica's copy holds no keys
    /// yet (`NotCaughtUp`, `503`): the same. A real refusal still counts as before, meanwhile: a
    /// caller without a certificate is refused `401` [`MAX_REFUSALS`] times, then the source gets
    /// `429`, the administrator included.
    #[cfg(feature = "test-util")]
    async fn a_key_that_cannot_be_checked_now_counts_no_refusal(
        runs: crate::Runs,
        no_keys_yet: bool,
    ) {
        /// A leader that answers every read index at once.
        struct Answers;
        impl torngat_members::leader::ReadIndexed for Answers {
            fn apply_read_index(
                &self,
                _deadline: tokio::time::Instant,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<u64, torngat_members::leader::ReadIndexError>,
                        > + Send
                        + '_,
                >,
            > {
                Box::pin(async { Ok(1) })
            }
        }
        let dir = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let store = crate::testing::open_store(dir.path()).await;
        crate::testing::write_admin_key(&store).await;
        let mut state = crate::testing::state(&store, dir.path());
        state.runs = runs;
        assert!(state.current.read_from(Arc::new(Answers)));
        let app = crate::testing::both_sides(state);
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        let status = |key| send_version(&app, &limit, source, key);
        if no_keys_yet {
            let key = crate::admin_keys::admin_keys_key().unwrap_or_else(|_| unreachable!());
            store
                .delete(key, torngat_store::Precondition::None)
                .await
                .unwrap_or_else(|_| unreachable!());
        } else {
            store.shutdown().await.unwrap_or_else(|_| unreachable!());
        }
        let stranger = ClientKey(Some(AdminFingerprint([9; 32])));
        for i in 0..3 * MAX_REFUSALS {
            let key = if i % 2 == 0 {
                crate::testing::admin()
            } else {
                stranger
            };
            assert_eq!(
                status(key).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{runs:?} request {i}"
            );
        }
        assert!(!limit.full(source, Instant::now()), "{runs:?}");
        assert_eq!(len(&limit), 0, "{runs:?}: nothing counted");
        for i in 0..MAX_REFUSALS {
            assert_eq!(
                status(ClientKey(None)).await,
                StatusCode::UNAUTHORIZED,
                "{runs:?} refusal {i}"
            );
        }
        assert_eq!(
            status(crate::testing::admin()).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{runs:?}"
        );
        if no_keys_yet {
            store.shutdown().await.unwrap_or_else(|_| unreachable!());
        }
    }

    /// [`a_key_that_cannot_be_checked_now_counts_no_refusal`], checked against the store now.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_the_store_cannot_check_now_counts_no_refusal() {
        a_key_that_cannot_be_checked_now_counts_no_refusal(crate::Runs::Services, false).await;
    }

    /// [`a_key_that_cannot_be_checked_now_counts_no_refusal`], checked against this replica's
    /// copy.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_this_copy_cannot_check_now_counts_no_refusal() {
        a_key_that_cannot_be_checked_now_counts_no_refusal(crate::Runs::NoServices, false).await;
    }

    /// Q380 b: [`a_key_that_cannot_be_checked_now_counts_no_refusal`] on a copy that holds no
    /// keys yet (`NotCaughtUp`).
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_copy_without_keys_yet_counts_no_refusal() {
        a_key_that_cannot_be_checked_now_counts_no_refusal(crate::Runs::NoServices, true).await;
    }

    /// #442: only a key that cannot be checked now is given back. Stored keys that cannot be read
    /// as keys (here, none at all) are `500`, and that still counts: past [`MAX_REFUSALS`] of them
    /// the source gets `429`.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreadable_stored_keys_still_count() {
        let dir = tempfile::tempdir().unwrap_or_else(|_| unreachable!());
        let store = crate::testing::open_store(dir.path()).await;
        let key = crate::admin_keys::admin_keys_key().unwrap_or_else(|_| unreachable!());
        store
            .delete(key, torngat_store::Precondition::None)
            .await
            .unwrap_or_else(|_| unreachable!());
        let app = crate::testing::both_sides(crate::testing::state(&store, dir.path()));
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        for i in 0..MAX_REFUSALS {
            assert_eq!(
                send_version(&app, &limit, source, crate::testing::admin()).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "request {i}"
            );
        }
        assert_eq!(
            send_version(&app, &limit, source, crate::testing::admin()).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        store.shutdown().await.unwrap_or_else(|_| unreachable!());
    }

    /// #157 (owner 2026-12-19): an administrator's requests in flight are not counted as
    /// refusals. 64 with the administrator's key from one source, all held in their check at
    /// once, all pass; meanwhile the count is not full, and nothing is kept after. Before, the
    /// eleventh was `429`.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sixty_four_valid_requests_in_flight_from_one_address_all_pass() {
        let h = HeldGate::new().await;
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        let (reached, release) = h.pause();
        let tasks = send_at_once(&h.app, &limit, source, crate::testing::admin(), 64).await;
        assert!(reached.await.is_ok());
        let answered = tasks.iter().filter(|t| t.is_finished()).count();
        assert_eq!(answered, 0, "answered before their key was checked");
        assert_eq!(limit.in_flight(source), 64);
        assert!(!limit.full(source, Instant::now()));
        let _ = release.send(());
        for (i, r) in answers(tasks).await.into_iter().enumerate() {
            assert_eq!(r.status(), StatusCode::OK, "request {i}");
        }
        assert_eq!(len(&limit), 0);
        h.store.shutdown().await.unwrap_or_else(|_| unreachable!());
    }

    /// #157 (owner 2026-12-19): parallel guessing is bounded by the refusals and the checks in
    /// flight. More bad keys at once than [`MAX_CHECKS_IN_FLIGHT`]: that many are admitted and
    /// held, the count not full; the others, and the administrator meanwhile, get the `429` of
    /// the cap. Released: no more than [`MAX_REFUSALS`] + [`MAX_CHECKS_IN_FLIGHT`] - 1 are judged
    /// (here exactly the cap's number, each `401`); then the administrator gets the `429` of a
    /// full count, until the window ends.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_bad_keys_are_bounded_by_the_refusals_and_the_checks_in_flight() {
        let h = HeldGate::new().await;
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        let stranger = ClientKey(Some(AdminFingerprint([9; 32])));
        let (reached, release) = h.pause();
        let bad = send_at_once(
            &h.app,
            &limit,
            source,
            stranger,
            MAX_CHECKS_IN_FLIGHT + MAX_REFUSALS,
        )
        .await;
        assert!(reached.await.is_ok());
        assert!(
            !limit.full(source, Instant::now()),
            "checks in flight counted as refusals"
        );
        let probe = send_at_once(&h.app, &limit, source, crate::testing::admin(), 1).await;
        let _ = release.send(());
        let mut all = answers(bad).await;
        all.extend(answers(probe).await);
        let judged = all
            .iter()
            .filter(|r| r.status() == StatusCode::UNAUTHORIZED)
            .count();
        // The bound.
        assert!(
            judged <= (MAX_REFUSALS + MAX_CHECKS_IN_FLIGHT - 1) as usize,
            "{judged} keys judged"
        );
        assert_eq!(judged, MAX_CHECKS_IN_FLIGHT as usize);
        let mut shed = 0;
        for r in all {
            if r.status() != StatusCode::UNAUTHORIZED {
                assert!(is_over_the_in_flight_cap(r).await);
                shed += 1;
            }
        }
        assert_eq!(shed, MAX_REFUSALS + 1);
        // The count is full: the `429` of a full count, its connection closed.
        let r = answers(send_at_once(&h.app, &limit, source, crate::testing::admin(), 1).await)
            .await
            .remove(0);
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
        assert!(!limit.full(source, Instant::now() + REFUSAL_WINDOW));
        h.store.shutdown().await.unwrap_or_else(|_| unreachable!());
    }

    /// #157: a request cancelled while its key is checked (its future dropped, as when the
    /// client goes) gives its check in flight back and counts nothing: [`MAX_CHECKS_IN_FLIGHT`]
    /// held, aborted, then as many again are admitted, and pass.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_cancelled_while_its_key_is_checked_gives_its_place_back() {
        let h = HeldGate::new().await;
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        let admin = crate::testing::admin();
        let (reached, _release) = h.pause();
        let tasks = send_at_once(&h.app, &limit, source, admin, MAX_CHECKS_IN_FLIGHT).await;
        assert!(reached.await.is_ok());
        assert!(tasks.iter().all(|t| !t.is_finished()), "some were shed");
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        assert_eq!(limit.in_flight(source), 0);
        assert_eq!(len(&limit), 0);
        // The held read was the cached list's; when its request was aborted, one still waiting
        // may have read the list unheld before its own abort, so it may be kept now. Kept, each
        // request below would skip that read and make its own: one held, the others answered.
        h.keys.forget().await;
        let (reached, release) = h.pause();
        let tasks = send_at_once(&h.app, &limit, source, admin, MAX_CHECKS_IN_FLIGHT).await;
        assert!(reached.await.is_ok());
        assert!(tasks.iter().all(|t| !t.is_finished()), "some were shed");
        let _ = release.send(());
        for (i, r) in answers(tasks).await.into_iter().enumerate() {
            assert_eq!(r.status(), StatusCode::OK, "request {i}");
        }
        assert_eq!(len(&limit), 0);
        h.store.shutdown().await.unwrap_or_else(|_| unreachable!());
    }

    /// #157, #442: a key that cannot be checked now ends its check and counts nothing: more
    /// requests than [`MAX_CHECKS_IN_FLIGHT`], one after another, against a store that does not
    /// answer, are all `503`, never either `429`.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_check_that_cannot_be_made_now_gives_its_place_back_and_counts_nothing() {
        let h = HeldGate::new().await;
        h.store.shutdown().await.unwrap_or_else(|_| unreachable!());
        let limit = RefusalLimit::default();
        let source = ip("192.0.2.1");
        let stranger = ClientKey(Some(AdminFingerprint([9; 32])));
        for i in 0..MAX_CHECKS_IN_FLIGHT + MAX_REFUSALS {
            let key = if i % 2 == 0 {
                crate::testing::admin()
            } else {
                stranger
            };
            assert_eq!(
                send_version(&h.app, &limit, source, key).await,
                StatusCode::SERVICE_UNAVAILABLE,
                "request {i}"
            );
        }
        assert_eq!(limit.in_flight(source), 0);
        assert_eq!(len(&limit), 0);
    }

    /// `full` takes no place: asked any number of times, the count is as it was; it says full
    /// once the source's count is.
    #[test]
    fn full_only_looks() {
        let l = RefusalLimit::default();
        let a = ip("192.0.2.1");
        for _ in 0..MAX_REFUSALS * 3 {
            assert!(!l.full(a, Instant::now()));
        }
        assert_eq!(len(&l), 0);
        refuse(&l, a, Instant::now(), MAX_REFUSALS);
        assert!(l.full(a, Instant::now()));
        assert!(!l.full(ip("192.0.2.2"), Instant::now()));
    }

    /// The fix of the first review (8d): a place held for a request is given back when it is
    /// dropped (a key matched, or the request cancelled while its key was checked: its future
    /// dropped), and kept only when the refusal is counted.
    #[test]
    fn a_place_held_is_given_back_unless_the_refusal_counts() {
        let limited = Limited {
            limit: RefusalLimit::default(),
            source: ip("192.0.2.1"),
        };
        let hold = || {
            limited
                .limit
                .admit(limited.source, Instant::now())
                .unwrap_or_else(|e| unreachable!("refused too early: {e}"))
        };
        for _ in 0..MAX_REFUSALS * 3 {
            drop(hold());
        }
        for _ in 0..MAX_REFUSALS {
            hold().refused(Instant::now());
        }
        assert!(held_back(&limited.limit, limited.source, Instant::now()));
    }

    /// #157 (owner 2026-12-19): a request whose key matches takes nothing from its source's
    /// count. Before, it held a place in the count while its key was looked at; that assertion
    /// went with the decision (see
    /// [`valid_requests_in_flight_take_nothing_from_the_refusal_count`]).
    #[test]
    fn an_authenticated_request_gives_its_place_back() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        let a = ip("192.0.2.1");
        for _ in 0..3 * MAX_REFUSALS {
            let r = l.admit(a, t0).unwrap_or_else(|e| unreachable!("{e}"));
            drop(r);
        }
        assert_eq!(len(&l), 0, "nothing kept for callers that were not refused");
        refuse(&l, a, t0, MAX_REFUSALS - 1);
        let r = l.admit(a, t0).unwrap_or_else(|e| unreachable!("{e}"));
        drop(r);
        assert!(l.admit(a, t0).is_ok());
        // A check admitted in a window that has passed gives nothing to the next one.
        let old = l
            .admit(ip("192.0.2.9"), t0)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let later = t0 + REFUSAL_WINDOW;
        refuse(&l, ip("192.0.2.9"), later, MAX_REFUSALS);
        drop(old);
        assert!(held_back(&l, ip("192.0.2.9"), later));
    }

    /// #157: the successor of `parallel_requests_cannot_pass_the_limit_together`. Parallel
    /// requests cannot pass the cap on checks in flight together: 8 threads asking
    /// [`MAX_CHECKS_IN_FLIGHT`] admissions each, and holding them, get that many in all.
    #[test]
    fn parallel_checks_cannot_pass_the_in_flight_cap_together() {
        let l = RefusalLimit::default();
        let a = ip("192.0.2.1");
        let now = Instant::now();
        let held: Vec<Check> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let l = &l;
                    s.spawn(move || {
                        (0..MAX_CHECKS_IN_FLIGHT)
                            .filter_map(|_| l.admit(a, now).ok())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect()
        });
        assert_eq!(held.len(), MAX_CHECKS_IN_FLIGHT as usize);
        assert!(matches!(l.admit(a, now), Err(ApiError::TooManyInFlight)));
        drop(held);
        assert_eq!(len(&l), 0);
    }

    /// #157 (owner 2026-12-19): checks in flight take nothing from the refusal count. With
    /// [`MAX_REFUSALS`] - 1 refusals counted, [`MAX_CHECKS_IN_FLIGHT`] checks are admitted and
    /// held, none refused; one more real refusal then fills the count.
    #[test]
    fn valid_requests_in_flight_take_nothing_from_the_refusal_count() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        let a = ip("192.0.2.1");
        refuse(&l, a, t0, MAX_REFUSALS - 1);
        let held: Vec<Check> = (0..MAX_CHECKS_IN_FLIGHT)
            .map(|i| {
                l.admit(a, t0)
                    .unwrap_or_else(|e| unreachable!("check {i}: {e}"))
            })
            .collect();
        assert!(!l.full(a, t0));
        assert_eq!(l.in_flight(a), MAX_CHECKS_IN_FLIGHT);
        let mut held = held.into_iter();
        held.next().unwrap_or_else(|| unreachable!()).refused(t0);
        assert!(l.full(a, t0));
        assert!(held_back(&l, a, t0));
        drop(held);
        assert_eq!(l.in_flight(a), 0);
        assert!(l.full(a, t0), "the checks that ended counted nothing back");
    }

    /// #157: past the sources counted one by one, newcomers share one cap on checks in flight as
    /// they share one count: together [`MAX_CHECKS_IN_FLIGHT`], the next answered so; a counted
    /// source keeps its own.
    #[test]
    fn the_overflow_shares_one_in_flight_cap() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        for i in 0..MAX_SOURCES {
            refuse(&l, v4(i), t0, 1);
        }
        let (x, y) = (v4(MAX_SOURCES), v4(MAX_SOURCES + 1));
        let held: Vec<Check> = (0..MAX_CHECKS_IN_FLIGHT)
            .map(|i| {
                let s = if i % 2 == 0 { x } else { y };
                l.admit(s, t0)
                    .unwrap_or_else(|e| unreachable!("check {i}: {e}"))
            })
            .collect();
        assert!(held.iter().all(|c| c.bucket == Bucket::Overflow));
        for s in [x, y] {
            assert!(matches!(l.admit(s, t0), Err(ApiError::TooManyInFlight)));
        }
        let own: Vec<Check> = (0..MAX_CHECKS_IN_FLIGHT)
            .map(|i| {
                l.admit(v4(0), t0)
                    .unwrap_or_else(|e| unreachable!("own check {i}: {e}"))
            })
            .collect();
        assert!(own.iter().all(|c| c.bucket == Bucket::Own(v4(0))));
        assert!(matches!(l.admit(v4(0), t0), Err(ApiError::TooManyInFlight)));
        drop(held);
        assert!(l.admit(x, t0).is_ok());
    }

    /// #157: the sweep keeps a source with a check in flight, whatever its window; that check's
    /// refusal is then counted in the source's own entry.
    #[test]
    fn the_sweep_keeps_sources_with_checks_in_flight() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        let kept = v4(0);
        let check = l.admit(kept, t0).unwrap_or_else(|e| unreachable!("{e}"));
        for i in 1..MAX_SOURCES {
            refuse(&l, v4(i), t0, 1);
        }
        assert_eq!(len(&l), MAX_SOURCES);
        // Every window has passed: a newcomer's admission sweeps.
        let later = t0 + REFUSAL_WINDOW + SWEEP_EVERY;
        let x = v4(MAX_SOURCES);
        let newcomer = l.admit(x, later).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(newcomer.bucket, Bucket::Own(x));
        assert_eq!(len(&l), 2, "the source with a check in flight was dropped");
        check.refused(later);
        refuse(&l, kept, later, MAX_REFUSALS - 1);
        assert!(
            l.full(kept, later),
            "the refusal was not counted in its entry"
        );
    }

    /// #157: a source's window opens at its first refusal, however long it has had checks in
    /// flight: refused [`MAX_REFUSALS`] times 50 s after a check it still holds began, it is held
    /// back for a whole [`REFUSAL_WINDOW`] from that first refusal, not until a minute after the
    /// check began. The overflow's window too.
    #[test]
    fn the_window_opens_at_the_first_refusal() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let l = RefusalLimit::at(t0);
        let a = ip("192.0.2.1");
        let _held = l.admit(a, t0).unwrap_or_else(|e| unreachable!("{e}"));
        refuse(&l, a, at(50), MAX_REFUSALS);
        assert!(held_back(&l, a, at(61)), "the window began with the check");
        assert!(!held_back(&l, a, at(111)));

        // The overflow, whose counts exist from the start.
        let l = RefusalLimit::at(t0);
        for i in 0..MAX_SOURCES {
            refuse(&l, v4(i), at(50), 1);
        }
        let x = v4(MAX_SOURCES);
        refuse(&l, x, at(50), MAX_REFUSALS);
        assert!(
            held_back(&l, x, at(61)),
            "the overflow's window began at t0"
        );
    }

    /// The limits as SECURITY-NOTES states them (#157).
    #[test]
    fn the_refusal_limits_are_pinned() {
        assert_eq!(MAX_REFUSALS, 10);
        assert_eq!(REFUSAL_WINDOW, Duration::from_secs(60));
        assert_eq!(MAX_CHECKS_IN_FLIGHT, 128);
        assert_eq!(MAX_SOURCES, 4096);
        assert_eq!(SWEEP_EVERY, Duration::from_secs(1));
        assert_eq!((bounds::READS_EACH, bounds::PROVIDER_READS_EACH), (8, 4));
        assert_eq!((bounds::MAX_ASKS, bounds::MAX_REMEMBERED), (120, 16));
    }

    /// A key refused 120 times is looked at again when its address's minute ends: it may be recorded by
    /// then. One that nobody knows counts once in that time, and again after.
    #[test]
    fn a_key_that_is_good_again_waits_a_minute_at_most() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        let key = |n| UnknownKey {
            key: AdminFingerprint([n; 32]).into(),
            org: torngat_api::Name::new("acme").unwrap_or_else(|_| unreachable!()),
        };
        let admit = |source, now| l.admit(source, now).unwrap_or_else(|e| unreachable!("{e}"));
        let (a, late) = (ip("192.0.2.1"), t0 + REFUSAL_WINDOW - SWEEP_EVERY);
        for n in 0..bounds::MAX_ASKS {
            assert!(!admit(a, late).spent(&key(1), late), "{n}");
            let now = if n == 0 { t0 } else { late };
            admit(a, now).refused_unknown(key(1), now);
        }
        assert!(admit(a, late).spent(&key(1), late));
        assert!(!admit(a, late).spent(&key(2), late));
        assert!(!admit(ip("192.0.2.2"), late).spent(&key(1), late));
        for n in 1..=MAX_REFUSALS {
            let now = t0 + REFUSAL_WINDOW * n;
            assert!(!admit(a, now).spent(&key(1), now));
            for _ in 0..2 {
                admit(a, now).refused_unknown(key(1), now);
                assert_eq!(l.lock().of(a).map(|w| w.refused), Some(1));
            }
        }
    }

    #[test]
    fn past_the_counted_sources_newcomers_share_one_count() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        for i in 0..MAX_SOURCES {
            refuse(&l, v4(i), t0, MAX_REFUSALS);
        }
        assert_eq!(len(&l), MAX_SOURCES);
        // Two newcomers share the overflow: together they get one source's refusals.
        let (x, y) = (v4(MAX_SOURCES), v4(MAX_SOURCES + 1));
        refuse(&l, x, t0, MAX_REFUSALS / 2);
        refuse(&l, y, t0, MAX_REFUSALS - MAX_REFUSALS / 2);
        assert!(held_back(&l, x, t0) && held_back(&l, y, t0));
        assert!(held_back(&l, v4(0), t0), "the counted ones stay limited");
        assert_eq!(len(&l), MAX_SOURCES);
        // Once the windows have passed, a sweep (at most once per SWEEP_EVERY) makes room.
        let later = t0 + REFUSAL_WINDOW;
        let _check = l.admit(x, later).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(len(&l), 1);
    }

    #[test]
    fn the_sweep_runs_at_most_once_per_interval() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        for i in 0..MAX_SOURCES {
            refuse(&l, v4(i), t0, 1);
        }
        let x = v4(MAX_SOURCES);
        let admit = |t| l.admit(x, t).unwrap_or_else(|e| unreachable!("{e}"));
        // Just before their windows pass: a sweep, which frees nothing.
        let t1 = t0 + REFUSAL_WINDOW - SWEEP_EVERY / 2;
        assert_eq!(admit(t1).bucket, Bucket::Overflow);
        // Their windows have passed, but the last sweep is too recent: no scan.
        assert_eq!(admit(t0 + REFUSAL_WINDOW).bucket, Bucket::Overflow);
        assert_eq!(len(&l), MAX_SOURCES);
        // The next one sweeps.
        let check = admit(t1 + SWEEP_EVERY);
        assert_eq!(check.bucket, Bucket::Own(x));
        assert_eq!(len(&l), 1);
    }

    /// The gate's third step, and what handlers get of the second.
    #[cfg(feature = "test-util")]
    mod authorization {
        #![allow(clippy::unwrap_used)]
        use std::sync::atomic::{AtomicBool, Ordering};

        use axum::body::{Body, Bytes, to_bytes};
        use axum::routing::on;
        use serde_json::Value;
        use torngat_api::iam::RoleName;
        use torngat_iam::{By, Facts, Roles, Undecided, Who};
        use tower::ServiceExt as _;

        use super::*;

        /// Refuses everything, or cannot decide.
        #[derive(Debug, Clone, Copy)]
        enum Refuses {
            Denies,
            Fails,
        }

        impl Evaluator for Refuses {
            fn decide(
                &self,
                _: &Facts,
                _: &Who,
                _: Permission,
                _: torngat_iam::Scope<'_>,
            ) -> Result<Outcome, Undecided> {
                match self {
                    Self::Denies => Ok(Outcome::Deny {
                        held_by: vec![RoleName::new("a-role").unwrap()],
                        rules: Vec::new(),
                        missing_tags: Default::default(),
                    }),
                    Self::Fails => Err(Undecided::BrokenChain),
                }
            }
        }

        /// Allows everything, and keeps what it was asked.
        #[derive(Debug, Default)]
        struct Records(Mutex<Vec<String>>);

        impl Records {
            /// What it was asked since the last call.
            fn asked(&self) -> Vec<String> {
                std::mem::take(&mut *self.0.lock().unwrap())
            }
        }

        impl Evaluator for Records {
            fn who(&self, principal: &Principal) -> Who {
                self.0.lock().unwrap().push(principal.name().to_string());
                principal.into()
            }

            fn decide(
                &self,
                _: &Facts,
                _: &Who,
                permission: Permission,
                scope: torngat_iam::Scope<'_>,
            ) -> Result<Outcome, Undecided> {
                let mut asked = self.0.lock().unwrap();
                let who = asked.pop().unwrap();
                asked.push(format!("{who} {permission} {scope}"));
                Ok(Outcome::Allow { by: By::AdminKey })
            }
        }

        struct Env {
            state: AppState,
            store: torngat_store::Store,
            _dir: tempfile::TempDir,
        }

        async fn env() -> Env {
            let dir = tempfile::tempdir().unwrap();
            let store = crate::testing::open_store(dir.path()).await;
            Env {
                state: crate::testing::state(&store, dir.path()),
                store,
                _dir: dir,
            }
        }

        impl Env {
            fn app(&self, evaluator: impl Evaluator + 'static) -> axum::Router {
                crate::router_with(self.state.clone(), Arc::new(evaluator))
            }
        }

        fn request(method: Method, uri: &str, body: Body) -> Request {
            let r = Request::builder().method(method).uri(uri);
            r.header(header::CONTENT_TYPE, "application/json")
                .extension(crate::testing::admin())
                .body(body)
                .unwrap()
        }

        /// The answer to `req`: its status and headers, and its body.
        async fn send(app: &axum::Router, req: Request) -> (Response<()>, Bytes) {
            let (parts, body) = app.clone().oneshot(req).await.unwrap().into_parts();
            let body = to_bytes(body, usize::MAX).await.unwrap();
            (Response::from_parts(parts, ()), body)
        }

        /// `answer` is a refusal of `evaluator`: `403`, or `503` to try again, with no word of why
        /// it could not decide.
        fn assert_refused(evaluator: Refuses, answer: &(Response<()>, Bytes), what: &str) {
            let (head, body) = answer;
            let error = serde_json::from_slice::<Value>(body).unwrap_or_default();
            let (status, text) = match evaluator {
                Refuses::Denies => (StatusCode::FORBIDDEN, "PERMISSION_DENIED"),
                Refuses::Fails => (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE"),
            };
            assert_eq!(head.status(), status, "{what}: {error}");
            assert_eq!(error["error"]["status"], text, "{what}");
            let retry = head.headers().get(header::RETRY_AFTER);
            assert_eq!(retry.is_some(), matches!(evaluator, Refuses::Fails));
            assert!(head.headers().get(header::LOCATION).is_none(), "{what}");
            let why = Undecided::BrokenChain.to_string();
            assert!(!error.to_string().contains(&why));
        }

        /// N1: a caller without the permission, or whose permission cannot be evaluated, is
        /// answered before the handler runs and before a byte of the body is read; what the client
        /// still sends is read and dropped after the answer, so that it gets the answer. The
        /// control: the same request allowed reads it.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_refused_caller_s_body_is_not_read() {
            let e = env().await;
            let uri = "/v1/platform/volumeTypes?volume_type_id=t1";
            let read = Arc::new(AtomicBool::new(false));
            // The body comes once it is let go: no answer that waits for it comes before.
            let go = Arc::new(tokio::sync::Semaphore::new(0));
            let body = || {
                let (read, go) = (read.clone(), go.clone());
                Body::from_stream(futures_util::stream::once(async move {
                    go.acquire().await.unwrap().forget();
                    read.store(true, Ordering::SeqCst);
                    Ok::<_, std::io::Error>(Bytes::from_static(b"{}"))
                }))
            };
            let (_, writes) = e.store.op_counts();
            for evaluator in [Refuses::Denies, Refuses::Fails] {
                let answer = send(&e.app(evaluator), request(Method::POST, uri, body())).await;
                assert_refused(evaluator, &answer, uri);
                assert!(
                    !read.load(Ordering::SeqCst),
                    "{evaluator:?}: the body was read"
                );
                go.add_permits(1);
                let dropped = async {
                    while !read.swap(false, Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                let dropped = tokio::time::timeout(Duration::from_secs(10), dropped).await;
                assert!(dropped.is_ok(), "{evaluator:?}: the body was left unread");
            }
            assert_eq!(e.store.op_counts().1, writes, "nothing written");
            go.add_permits(1);
            let answer = send(&e.app(Roles::default()), request(Method::POST, uri, body())).await;
            assert!(read.load(Ordering::SeqCst), "{answer:?}");
            e.store.shutdown().await.unwrap();
        }

        /// Every route that names a permission is refused when the evaluator denies it, and when
        /// it cannot decide: never served. The version and the roles, which name none, are answered;
        /// those of an organization by whether it is there, as the administrator's key belongs to all.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn an_evaluator_error_refuses() {
            let e = env().await;
            for evaluator in [Refuses::Denies, Refuses::Fails] {
                let app = e.app(evaluator);
                for r in routes::table().routes() {
                    let uri = r.path.replace(['{', '}'], "");
                    let answer = send(&app, request(r.verb.method(), &uri, Body::empty())).await;
                    // What asks for no permission has nothing for an evaluator to refuse.
                    if r.access == Access::AnyCaller {
                        assert_eq!(answer.0.status(), StatusCode::OK, "{r:?}");
                    } else if let Access::SignedIn { scope } = r.access {
                        // There is no organization `org`, and no role `role`.
                        let one = scope.is_some() || r.path.ends_with("/{role}");
                        let want = if one { 404 } else { 200 };
                        assert_eq!(answer.0.status(), want, "{r:?}");
                    } else if let Access::Named(_) = r.access {
                        // Nothing is asked with an empty body, and a request has custom methods alone.
                        let one = r.path.ends_with("/{request}");
                        let want = if one { 404 } else { 400 };
                        assert_eq!(answer.0.status(), want, "{r:?}");
                    } else if matches!(r.access, Access::Exchange | Access::Session) {
                        // An administrator's key needs no session, and has none.
                        assert_eq!(answer.0.status(), StatusCode::BAD_REQUEST, "{r:?}");
                    } else if r.access == Access::Stranger {
                        // Nobody signs in so here, and no credential is looked at.
                        assert_eq!(answer.0.status(), StatusCode::UNAUTHORIZED, "{r:?}");
                    } else {
                        assert_refused(evaluator, &answer, &format!("{r:?}"));
                    }
                }
            }
            e.store.shutdown().await.unwrap();
        }

        /// A denial names the permission and the scope, from the route and the path; a caller who
        /// is not authenticated is refused as before, and learns neither.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_denial_names_the_permission_and_the_scope() {
            let e = env().await;
            let app = e.app(Refuses::Denies);
            let uri = "/v1/orgs/acme/projects/web/instances";
            let (_, body) = send(&app, request(Method::GET, uri, Body::empty())).await;
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                body["error"]["message"],
                "compute.instances.list is not granted on orgs/acme/projects/web"
            );
            let mut req = request(Method::GET, uri, Body::empty());
            req.extensions_mut().insert(ClientKey(None));
            let (head, body) = send(&app, req).await;
            assert_eq!(head.status(), StatusCode::UNAUTHORIZED);
            assert!(!String::from_utf8_lossy(&body).contains("compute"));
            e.store.shutdown().await.unwrap();
        }

        /// A member that does not serve the request authorizes it too, with the name its own copy
        /// gives the key: a caller refused is told so, and nothing of the leader.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_member_that_does_not_serve_refuses_too() {
            struct Answers;
            impl torngat_members::leader::ReadIndexed for Answers {
                fn apply_read_index(
                    &self,
                    _: tokio::time::Instant,
                ) -> std::pin::Pin<
                    Box<
                        dyn Future<Output = Result<u64, torngat_members::leader::ReadIndexError>>
                            + Send
                            + '_,
                    >,
                > {
                    Box::pin(async { Ok(1) })
                }
            }
            let mut e = env().await;
            e.state.runs = crate::Runs::NoServices;
            assert!(e.state.current.read_from(Arc::new(Answers)));
            let get = || request(Method::GET, "/v1/platform/nodes", Body::empty());
            let answer = send(&e.app(Refuses::Denies), get()).await;
            assert_refused(Refuses::Denies, &answer, "off the leader");
            let records = Arc::new(Records::default());
            let app = crate::router_with(e.state.clone(), records.clone());
            let (head, _) = send(&app, get()).await;
            assert_eq!(head.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(records.asked(), ["test platform.nodes.list platform"]);
            e.store.shutdown().await.unwrap();
        }

        /// What the gate's third step says to `principal` on a route of `access` at `path`.
        async fn permitted(
            e: &Env,
            principal: Principal,
            route: Option<&Route>,
            path: &str,
        ) -> Result<Option<Response>, ApiError> {
            let gate = Gate {
                state: e.state.clone(),
                table: Arc::default(),
                evaluator: Arc::new(Records::default()),
                tokens: None,
                only: None,
            };
            let caller = Caller {
                principal,
                checked: None,
                vouched: None,
                session: None,
                key_ends: None,
            };
            let again = proof::Again::answering(|| Err(ApiError::KeyUnchecked));
            let mut req = request(Method::GET, path, Body::empty());
            let permitted = permit(&gate, route, caller, again, &mut req).await;
            permitted.map(|(_, answer)| answer)
        }

        /// A person is refused `401` on every route but those of an organization and of what is in
        /// it, the version and an unknown path too, by an evaluator that allows everyone
        /// everything: never `503`, which would have them try again. What the others answer them is
        /// in `a_person_without_a_role_is_denied_on_every_route_of_an_organization`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_person_is_refused_where_no_token_is_taken() {
            let e = env().await;
            let table = routes::table();
            let routes = table.routes().iter().map(Some);
            let of_people = |r: &Route| r.path.starts_with("/v1/orgs/");
            for route in routes.chain([None]).filter(|r| !r.is_some_and(of_people)) {
                for ann in [crate::testing::person, crate::testing::operator] {
                    let told = permitted(&e, ann(7, "ann"), route, "/v1/x").await;
                    let refused = matches!(told, Err(ApiError::Unauthenticated));
                    assert!(refused, "{route:?}: {told:?}");
                }
            }
            e.store.shutdown().await.unwrap();
        }

        /// What `whoami` asks is not taken for "any authenticated caller": it refuses who does not
        /// belong to the organization, and every service account, as none is told apart there yet
        /// (#558). The administrator's key it lets in.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn whoami_is_for_who_belongs_to_the_organization() {
            let e = env().await;
            let table = routes::table();
            let mut whoami = table.routes().iter().copied();
            let whoami = whoami.find(|r| r.path == "/v1/orgs/{org}/whoami").unwrap();
            let gate = proof::test_gate(&e.state);
            // The parameters of a path are the router's.
            let told = async |principal| {
                let caller = Caller {
                    principal,
                    checked: None,
                    vouched: None,
                    session: None,
                    key_ends: None,
                };
                let gate = gate.clone();
                let again = proof::Again::answering(|| Err(ApiError::KeyUnchecked));
                let answer = std::sync::Arc::new(Mutex::new(None));
                let said = answer.clone();
                let ask = move |mut req: Request| async move {
                    let told = permit(&gate, Some(&whoami), caller, again, &mut req).await;
                    let on = req.extensions().get::<Authorized>().cloned();
                    *said.lock().unwrap() = Some(told.map(|_| on));
                };
                let app = axum::Router::new().route(whoami.path, axum::routing::get(ask));
                let req = request(Method::GET, "/v1/orgs/acme/whoami", Body::empty());
                app.oneshot(req).await.unwrap();
                answer.lock().unwrap().take().unwrap()
            };
            for who in [
                crate::testing::person(7, "ann"),
                crate::testing::operator(7, "ann"),
                crate::testing::service_account(1),
            ] {
                let told = told(who).await;
                assert!(matches!(told, Err(ApiError::NotOf(_))), "{told:?}");
            }
            // The handler gets the organization as it was read: there is none.
            let key = told(crate::testing::principal()).await.unwrap().unwrap();
            assert_eq!(key.node().unwrap().of, acme());
            assert!(matches!(key.there(), Err(ApiError::NotFound(_))));
            e.store.shutdown().await.unwrap();
        }

        /// Who belongs to an organization: its own people, by its uid and through a provider of it
        /// that is there and not disabled. Anyone else gets one refusal, the same for an
        /// organization that is not there and where something stored cannot be read; its own people
        /// are told to try again then. The administrator's key belongs everywhere, and a person of
        /// the platform to no organization, also when a provider there has the uid of theirs.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn only_who_belongs_to_an_organization_is_signed_in_there() {
            let e = env().await;
            for org in ["acme", "other"] {
                crate::testing::write_project(&e.store, org, "web").await;
            }
            let key = crate::tenancy::state_key(acme()).unwrap();
            let state = e.store.get(&key).await.unwrap().unwrap();
            let state = crate::tenancy::read_state(acme(), &state).unwrap();
            let idp = crate::handlers::store_key("iam", &["orgs", "acme", "providers", "idp"]);
            let idp = idp.unwrap();
            let put = async |value: Vec<u8>| {
                let any = torngat_store::Precondition::None;
                e.store.put(idp.clone(), value, any).await.unwrap();
            };
            let provider = |disabled: bool| {
                let uid = uuid::Uuid::from_u128(7);
                let record = serde_json::json!({
                    "metadata": {"name": "idp", "scope": acme(), "uid": uid},
                    "spec": {"issuer": "https://idp.example", "audiences": ["torngat"],
                             "disabled": disabled},
                });
                record.to_string().into_bytes()
            };
            let person = |org_uid, provider| {
                let Principal::User(mut p) = crate::testing::person(provider, "ann") else {
                    unreachable!()
                };
                p.owner = torngat_iam::PersonOwner::Organization {
                    name: torngat_api::Name::new("acme").unwrap(),
                    uid: org_uid,
                };
                Principal::User(p)
            };
            let ask = async |principal: Principal, org: &str| {
                let gate = proof::test_gate(&e.state);
                let caller = Caller {
                    principal,
                    checked: None,
                    vouched: None,
                    session: None,
                    key_ends: None,
                };
                let on = On::Node(Node::Organization {
                    org: torngat_api::Name::new(org).unwrap(),
                });
                let again = || std::future::ready(Err(ApiError::KeyUnchecked));
                let decided = authorize(&gate, caller, again, None, &on, None).await;
                decided.map(|d| d.nodes.last().unwrap().state.map(|s| s.uid))
            };
            let (own, key) = (|| person(state.uid, 7), crate::testing::principal);
            let stranger = || person(uuid::Uuid::from_u128(1), 7);
            let operator = || crate::testing::operator(7, "ann");
            assert_eq!(e.state.places.denied_so_far(), 0);
            let not_there = ask(own(), "none").await.unwrap_err().to_string();
            // Counted for the line of a minute in the log.
            assert_eq!(e.state.places.denied_so_far(), 1);
            let is_refused = async |who: Principal, org: &str| {
                let told = ask(who, org).await.unwrap_err();
                assert!(matches!(told, ApiError::NotOf(_)), "{told:?}");
                assert_eq!(told.to_string().replace(org, "none"), not_there);
            };
            // No provider of the organization yet.
            is_refused(own(), "acme").await;
            put(provider(false)).await;
            assert_eq!(ask(own(), "acme").await.unwrap(), Some(state.uid));
            assert_eq!(ask(key(), "acme").await.unwrap(), Some(state.uid));
            assert_eq!(ask(key(), "none").await.unwrap(), None);
            assert_eq!(
                e.state.places.denied_so_far(),
                2,
                "who is let in is not counted"
            );
            is_refused(own(), "other").await;
            is_refused(operator(), "acme").await;
            is_refused(operator(), "none").await;
            is_refused(person(state.uid, 8), "acme").await;
            is_refused(stranger(), "acme").await;
            put(provider(true)).await;
            is_refused(own(), "acme").await;
            put(b"no json".to_vec()).await;
            let told = ask(own(), "acme").await;
            assert!(
                matches!(told, Err(ApiError::PermissionUnchecked)),
                "{told:?}"
            );
            is_refused(stranger(), "acme").await;
            is_refused(operator(), "acme").await;
            e.store.shutdown().await.unwrap();
        }

        /// #553: on the customers' side nobody belongs to the platform's own organization. They are
        /// refused as of one that is not there, and the administrator's key is told where it is;
        /// nothing of it is read.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn nobody_belongs_to_the_platform_organization_on_the_customers_side() {
            let e = env().await;
            let ask = async |principal: Principal, org: &str| {
                let gate = Gate {
                    state: e.state.clone(),
                    table: Arc::default(),
                    evaluator: Arc::new(Roles::default()),
                    tokens: None,
                    only: Some(Side::Tenant),
                };
                let caller = Caller {
                    principal,
                    checked: None,
                    vouched: None,
                    session: None,
                    key_ends: None,
                };
                let on = On::Node(Node::Organization {
                    org: torngat_api::Name::new(org).unwrap(),
                });
                let again = || std::future::ready(Err(ApiError::KeyUnchecked));
                let on = on.asked_of(gate.only);
                let decided = authorize(&gate, caller, again, None, &on, None).await;
                decided.map(|_| ()).unwrap_err()
            };
            let everyone = || {
                [
                    crate::testing::person(7, "ann"),
                    crate::testing::operator(7, "ann"),
                    crate::testing::service_account(1),
                ]
            };
            let mut not_there = Vec::new();
            for who in everyone() {
                not_there.push(ask(who, "none").await.to_string());
            }
            // Whoever reads now is told to try again.
            e.store.shutdown().await.unwrap();
            for (who, not_there) in everyone().into_iter().zip(not_there) {
                let told = ask(who, "system").await;
                assert!(matches!(told, ApiError::NotOf(_)), "{told:?}");
                assert_eq!(told.to_string().replace("system", "none"), not_there);
            }
            assert_eq!(e.state.places.denied_so_far(), 6);
            let key = ask(crate::testing::principal(), "system").await;
            assert!(matches!(key, ApiError::OnOperatorsSide), "{key:?}");
        }

        /// An authorization of the administrator's `GET` of the organization `acme`, the caller
        /// checked against `checked`.
        async fn of_acme(e: &Env, checked: Option<Stamp>) -> Result<Authorized, ApiError> {
            let key = Some(crate::testing::admin_key().1);
            let again = || authenticate(&e.state, key, KeyCheck::Current, None);
            checked_again_by(e, checked, again).await
        }

        /// The same, the caller checked again by `again`.
        async fn checked_again_by<F: Future<Output = Result<Caller, ApiError>>>(
            e: &Env,
            checked: Option<Stamp>,
            again: impl Fn() -> F,
        ) -> Result<Authorized, ApiError> {
            let gate = Gate {
                state: e.state.clone(),
                table: Arc::default(),
                evaluator: Arc::new(Roles::default()),
                tokens: None,
                only: None,
            };
            let caller = Caller {
                principal: crate::testing::principal(),
                checked,
                vouched: None,
                session: None,
                key_ends: None,
            };
            let (read, on) = (Permission::TenancyOrganizationsGet, On::Node(acme()));
            let decided = authorize(&gate, caller, again, Some(read), &on, None).await?;
            let key = Some(crate::testing::admin_key().1);
            let again = Again::by(e.state.clone(), key, KeyCheck::Current);
            Ok(Authorized::new(gate, again, (Some(read), on), decided))
        }

        /// What the check rests on changes each time: the caller is checked three times in all,
        /// then the request is to be sent again; nothing is decided.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_caller_is_checked_three_times_at_most() {
            let e = env().await;
            crate::testing::write_project(&e.store, "acme", "web").await;
            let stale = || Caller {
                principal: crate::testing::principal(),
                checked: Some(Stamp {
                    key: admin_keys_key().unwrap(),
                    revision: None,
                }),
                vouched: None,
                session: None,
                key_ends: None,
            };
            let checks = std::cell::Cell::new(1);
            let again = || {
                checks.set(checks.get() + 1);
                std::future::ready(Ok(stale()))
            };
            let refused = checked_again_by(&e, stale().checked, again).await;
            assert!(
                matches!(refused, Err(ApiError::PermissionUnchecked)),
                "{refused:?}"
            );
            assert_eq!(checks.get(), 3);
            e.store.shutdown().await.unwrap();
        }

        fn acme() -> Node {
            Node::Organization {
                org: torngat_api::Name::new("acme").unwrap(),
            }
        }

        /// A decision's read that finds the key the caller's check rested on at another revision
        /// sends the request back to that check, by the same credential, not to the read alone:
        /// one taken back in between is refused, one still good goes on as it is now.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_caller_checked_against_another_state_is_checked_again() {
            let e = env().await;
            crate::testing::write_project(&e.store, "acme", "web").await;
            let key = crate::tenancy::state_key(acme()).unwrap();
            let now = e.store.get(&key).await.unwrap().unwrap().revision;
            let at = |revision| {
                Some(Stamp {
                    key: key.clone(),
                    revision,
                })
            };
            let same = of_acme(&e, at(Some(now))).await.unwrap();
            assert_eq!(same.caller.checked, at(Some(now)), "not checked again");
            let keys = e
                .store
                .get(&admin_keys_key().unwrap())
                .await
                .unwrap()
                .unwrap();
            for before in [Some(now - 1), None] {
                let again = of_acme(&e, at(before)).await.unwrap();
                let checked = again.caller.checked.unwrap();
                assert_eq!(checked.key, admin_keys_key().unwrap());
                assert_eq!(checked.revision, Some(keys.revision));
            }
            let other = crate::admin_keys::AdminKeys::one(
                torngat_api::Name::new("other").unwrap(),
                AdminFingerprint([9; 32]),
            );
            crate::testing::write_keys(&e.store, &other).await;
            let refused = of_acme(&e, at(Some(now - 1))).await;
            assert!(
                matches!(refused, Err(ApiError::Unauthenticated)),
                "{refused:?}"
            );
            e.store.shutdown().await.unwrap();
        }

        /// The same with what the check of an administrator's key does rest on, the list of the
        /// keys: a key taken off it before the decision's read is refused, and one still on the
        /// list goes on with the list as it is now.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_key_removed_before_the_decision_s_read_is_refused() {
            use crate::admin_keys::{AdminKey, AdminKeys};
            let e = env().await;
            crate::testing::write_project(&e.store, "acme", "web").await;
            let key = admin_keys_key().unwrap();
            let list = async || Stamp {
                key: key.clone(),
                revision: Some(e.store.get(&key).await.unwrap().unwrap().revision),
            };
            let named = |name: &str, fingerprint| AdminKey {
                name: torngat_api::Name::new(name).unwrap(),
                fingerprint,
            };
            let ours = named("test", crate::testing::admin_key().1);
            let other = named("other", AdminFingerprint([9; 32]));
            let was = list().await;
            let both = AdminKeys::new(vec![ours, other.clone()]).unwrap();
            crate::testing::write_keys(&e.store, &both).await;
            let goes_on = of_acme(&e, Some(was)).await.unwrap();
            let now = list().await;
            assert_eq!(goes_on.caller.checked, Some(now.clone()));
            let without = AdminKeys::new(vec![other]).unwrap();
            crate::testing::write_keys(&e.store, &without).await;
            let refused = of_acme(&e, Some(now)).await;
            assert!(
                matches!(refused, Err(ApiError::Unauthenticated)),
                "{refused:?}"
            );
            e.store.shutdown().await.unwrap();
        }

        /// A second check is one decision with the gate's only while what both read is the same:
        /// changed in between, the request is to be sent again.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_second_check_holds_only_with_the_first_s_state() {
            let e = env().await;
            crate::testing::write_project(&e.store, "acme", "web").await;
            let first = of_acme(&e, None).await.unwrap();
            let web = Node::Project {
                org: torngat_api::Name::new("acme").unwrap(),
                project: torngat_api::Name::new("web").unwrap(),
            };
            let ask = async |on: &Node| {
                let update = Permission::TenancyProjectsUpdate;
                first.also(update, on).await
            };
            assert!(ask(&web).await.is_ok());
            let key = crate::tenancy::state_key(acme()).unwrap();
            let v = e.store.get(&key).await.unwrap().unwrap().value;
            let put = e.store.put(key, v, torngat_store::Precondition::None);
            put.await.unwrap();
            for on in [&web, &acme()] {
                let told = ask(on).await;
                assert!(
                    matches!(told, Err(ApiError::PermissionUnchecked)),
                    "{told:?}"
                );
            }
            assert!(ask(&Node::Platform {}).await.is_ok(), "nothing both read");
            e.store.shutdown().await.unwrap();
        }

        /// An organization that is gone is not there to list in, though its state key is.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn what_is_gone_is_not_there() {
            use torngat_api::tenancy::StateKey;
            let e = env().await;
            crate::testing::write_project(&e.store, "acme", "web").await;
            assert_eq!(of_acme(&e, None).await.unwrap().there().unwrap(), &acme());
            let gone = StateKey {
                uid: uuid::Uuid::now_v7(),
                state: Life::Gone(time::OffsetDateTime::UNIX_EPOCH),
            };
            let key = crate::tenancy::state_key(acme()).unwrap();
            let put = torngat_store::Precondition::None;
            let put = e.store.put(key, gone.encode().unwrap(), put);
            put.await.unwrap();
            let gone = of_acme(&e, None).await.unwrap();
            assert!(matches!(gone.there(), Err(ApiError::NotFound(_))));
            e.store.shutdown().await.unwrap();
        }

        /// What the evaluator is asked: the principal by its key's name in the store, the
        /// permission of the method asked for (a custom method by its suffix, decoded as the
        /// handler gets it), the scope as the path has it. Nothing for the version, or for a
        /// request that matched no route.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn the_evaluator_is_asked_what_the_request_needs() {
            const VOLUMES: &str = "/v1/orgs/a/projects/b/volumes";
            let e = env().await;
            let records = Arc::new(Records::default());
            let app = crate::router_with(e.state.clone(), records.clone());
            let node = |method: &str| format!("/v1/platform/nodes/n{method}");
            let member = |method: &str| format!("/v1/platform/members/n{method}");
            for (method, uri, asked) in [
                (
                    Method::GET,
                    format!("{VOLUMES}/v"),
                    "storage.volumes.get orgs/a/projects/b",
                ),
                (
                    Method::HEAD,
                    VOLUMES.into(),
                    "storage.volumes.list orgs/a/projects/b",
                ),
                (
                    Method::GET,
                    "/v1/orgs/%61/projects/b/volumes".into(),
                    "storage.volumes.list orgs/a/projects/b",
                ),
                (
                    Method::GET,
                    "/v1/orgs/a/projects/b/operations/7".into(),
                    "ops.operations.get orgs/a/projects/b",
                ),
                (
                    Method::GET,
                    "/v1/platform/operations/7".into(),
                    "platform.operations.get platform",
                ),
                (
                    Method::POST,
                    node(":renewalToken"),
                    "platform.nodes.createRenewalToken platform",
                ),
                (
                    Method::POST,
                    node(":forceRemoveRole"),
                    "platform.nodes.forceRemoveRole platform",
                ),
                (
                    Method::POST,
                    node("%3AforceRemoveRol%65"),
                    "platform.nodes.forceRemoveRole platform",
                ),
                (
                    Method::POST,
                    node(":cancelForceRemoveRole"),
                    "platform.nodes.cancelForceRemoveRole platform",
                ),
                (
                    Method::POST,
                    member(":renew"),
                    "platform.members.renew platform",
                ),
                (
                    Method::POST,
                    member(":remove"),
                    "platform.members.remove platform",
                ),
                (
                    Method::POST,
                    "/v1/orgs/a/identityProviders/p:disable".into(),
                    "iam.identityProviders.update orgs/a",
                ),
                (
                    Method::POST,
                    "/v1/orgs/a/identityProviders/p:enable".into(),
                    "iam.identityProviders.update orgs/a",
                ),
                (Method::GET, "/v1/version".into(), ""),
                (Method::GET, "/v1/nothing".into(), ""),
                (Method::PUT, "/v1/platform/nodes".into(), ""),
            ] {
                send(&app, request(method, &uri, Body::empty())).await;
                let got = records.asked();
                let want = if asked.is_empty() {
                    vec![]
                } else {
                    vec![format!("test {asked}")]
                };
                assert_eq!(got, want, "{uri}");
            }
            e.store.shutdown().await.unwrap();
        }

        /// A path parameter that does not decode has no scope: the request is answered `400` as
        /// its handler's own reading of the path answers it, and is never served without a
        /// decision.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_path_that_does_not_decode_is_answered_as_its_handler_did() {
            let e = env().await;
            let handler = on(
                axum::routing::MethodFilter::GET,
                |Path(_): Path<String>| async { "served" },
            );
            let bare = axum::Router::new().route("/v1/platform/nodes/{node}", handler);
            let get = || request(Method::GET, "/v1/platform/nodes/%FF", Body::empty());
            let (want, text) = send(&bare, get()).await;
            assert_eq!(want.status(), StatusCode::BAD_REQUEST);
            for app in [e.app(Roles::default()), e.app(Refuses::Denies)] {
                let (got, body) = send(&app, get()).await;
                assert_eq!(got.status(), want.status());
                assert_eq!(got.headers(), want.headers());
                assert_eq!(body, text);
            }
            e.store.shutdown().await.unwrap();
        }

        /// A handler gets the principal, and not the raw key: the gate takes that off the request.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_handler_gets_the_principal_and_not_the_raw_key() {
            let e = env().await;
            let state = Gate {
                state: e.state.clone(),
                table: Arc::new(routes::table()),
                evaluator: Arc::new(Roles::default()),
                tokens: None,
                only: None,
            };
            let app = axum::Router::new()
                .fallback(|req: Request| async move {
                    let raw = req.extensions().get::<ClientKey>().is_some();
                    let principal = req.extensions().get::<Principal>().cloned();
                    assert_eq!(principal, Some(crate::testing::principal()));
                    format!("raw: {raw}")
                })
                .layer(axum::middleware::from_fn_with_state(state, gate));
            let (_, body) = send(&app, request(Method::GET, "/x", Body::empty())).await;
            assert_eq!(body, "raw: false");
            e.store.shutdown().await.unwrap();
        }
    }

    /// No handler reads the raw key of the connection, so none decides by it, past the principal:
    /// `ClientKey` is named only here, where the gate checks it, in `lib.rs`, where the connection
    /// puts it on its requests, and in the test helpers. Tests are left out.
    #[test]
    fn no_handler_reads_the_raw_key() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut naming = Vec::new();
        let mut dirs = vec![src.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap_or_else(|_| unreachable!()) {
                let path = entry.unwrap_or_else(|_| unreachable!()).path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap_or_else(|_| unreachable!());
                let code = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
                if code.contains("ClientKey") || code.contains("peer_certificates") {
                    let name = path.strip_prefix(&src).unwrap_or(&path);
                    naming.push(name.to_string_lossy().into_owned());
                }
            }
        }
        naming.sort();
        assert_eq!(naming, ["auth.rs", "lib.rs", "testing.rs"]);
    }
}
