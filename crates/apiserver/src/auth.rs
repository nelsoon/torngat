//! Authentication of the administrator, until IAM: the key the client proved in the TLS handshake
//! ([`ClientKey`]) must be one of the administrator keys the store keeps ([`crate::admin_keys`]):
//! refused from a list at most a second old, taken only after a read of the store.
//!
//! Every request is authenticated before it is served; then it is served here or, on a controller
//! that does not lead, the administrator is sent to the leader ([`require_admin`],
//! [`crate::routes`]). On a listener that limits refusals (the network
//! one: [`crate::Listener::Network`]), a caller whose address had [`MAX_REFUSALS`] requests refused
//! within [`REFUSAL_WINDOW`] is answered `429` without its credentials being looked at, until the
//! window has passed ([`RefusalLimit`]). The loopback listener ([`crate::Listener::Loopback`]) has
//! no such limit: it is the operator's way in when their network address is held back.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use torngat_members::leader::{Follow, Leading};
use torngat_pki::admin::AdminFingerprint;

use crate::routes::{self, Place};
use crate::{ApiError, Gate};

/// Refused requests a source may have in one [`REFUSAL_WINDOW`]; past it, it gets `429`.
pub const MAX_REFUSALS: u32 = 10;
/// The window refusals are counted in, from a source's first refusal.
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(60);
/// Sources counted one by one at most. Past that, new sources share one count (the overflow), with
/// the same limit.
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

/// What a source's count is kept in: its own, or the one the overflow shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bucket {
    Own(Source),
    Overflow,
}

/// Where a request from `source` is counted: its own count while the table has room or holds it,
/// the overflow's otherwise.
fn bucket_of(sources: &HashMap<Source, Window>, source: Source) -> Bucket {
    if sources.len() < MAX_SOURCES || sources.contains_key(&source) {
        Bucket::Own(source)
    } else {
        Bucket::Overflow
    }
}

/// Refused requests counted per source, for one listener (see the module's documentation).
#[derive(Debug, Clone)]
pub struct RefusalLimit(Arc<Mutex<Counts>>);

#[derive(Debug)]
struct Counts {
    sources: HashMap<Source, Window>,
    overflow: Window,
    last_sweep: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    start: Instant,
    refused: u32,
}

impl Window {
    fn open(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.start) < REFUSAL_WINDOW
    }

    /// Takes one from the window at `now` (a new window if this one has passed), unless it is
    /// full. The start of the window it was taken from.
    fn take(&mut self, now: Instant) -> Option<Instant> {
        if !self.open(now) {
            *self = Window {
                start: now,
                refused: 0,
            };
        }
        if self.refused >= MAX_REFUSALS {
            return None;
        }
        self.refused += 1;
        Some(self.start)
    }

    /// Gives back what was taken from the window that started at `start`, if it still runs.
    fn give_back(&mut self, start: Instant) {
        if self.start == start {
            self.refused = self.refused.saturating_sub(1);
        }
    }
}

/// A request's place in its source's count, taken before its credentials are looked at: one
/// check-and-count under the lock, so that parallel requests cannot pass the limit together.
/// Given back if the request is authenticated, or its key cannot be checked now
/// ([`RefusalLimit::release`]); kept if it is refused.
#[derive(Debug)]
#[must_use]
pub(crate) struct Reservation {
    bucket: Bucket,
    start: Instant,
}

impl Default for RefusalLimit {
    fn default() -> Self {
        Self::at(Instant::now())
    }
}

impl RefusalLimit {
    fn at(now: Instant) -> Self {
        let empty = Window {
            start: now,
            refused: 0,
        };
        Self(Arc::new(Mutex::new(Counts {
            sources: HashMap::new(),
            overflow: empty,
            last_sweep: now,
        })))
    }

    /// Takes a place for a request from `source` at `now`, or `None` if its count is full.
    pub(crate) fn reserve(&self, source: Source, now: Instant) -> Option<Reservation> {
        let mut c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Counts {
            sources,
            overflow,
            last_sweep,
        } = &mut *c;
        if sources.len() >= MAX_SOURCES
            && !sources.contains_key(&source)
            && now.saturating_duration_since(*last_sweep) >= SWEEP_EVERY
        {
            sources.retain(|_, w| w.open(now) && w.refused > 0);
            *last_sweep = now;
        }
        let bucket = bucket_of(sources, source);
        let window = match bucket {
            Bucket::Own(s) => sources.entry(s).or_insert(Window {
                start: now,
                refused: 0,
            }),
            Bucket::Overflow => overflow,
        };
        let start = window.take(now)?;
        Some(Reservation { bucket, start })
    }

    /// Whether a request from `source` at `now` would be refused for a full count, taking no
    /// place: for a request that must wait before its key is looked at (a copy that catches up),
    /// which takes its place only then ([`RefusalLimit::reserve`]). Its own count, or the
    /// overflow's when the table is full and holds no count of `source` (before the sweep that
    /// [`RefusalLimit::reserve`] may make: this may say full where a sweep would free a place).
    pub(crate) fn full(&self, source: Source, now: Instant) -> bool {
        let c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let window = match bucket_of(&c.sources, source) {
            Bucket::Own(s) => c.sources.get(&s),
            Bucket::Overflow => Some(&c.overflow),
        };
        window.is_some_and(|w| w.open(now) && w.refused >= MAX_REFUSALS)
    }

    /// Gives back the place of a request that was authenticated.
    pub(crate) fn release(&self, r: Reservation) {
        let mut c = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match r.bucket {
            Bucket::Overflow => c.overflow.give_back(r.start),
            Bucket::Own(source) => {
                if let Some(w) = c.sources.get_mut(&source) {
                    w.give_back(r.start);
                    if w.refused == 0 {
                        c.sources.remove(&source);
                    }
                }
            }
        }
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

/// Authenticates every request, then serves it here or sends it to the leader.
///
/// 1. On a listener that limits refusals, a place in the caller's count is taken first.
/// 2. Where its route is served ([`routes::place`]) decides how the caller's key is checked
///    ([`key_check`]): on the controller that leads, and for anything served off the leader but
///    the version, against [`crate::admin_keys::KeyCache::holds`] (a key removed is refused from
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
///    controller named.
/// 3. Then it is served here or, for the administrator on a controller that does not lead, sent
///    `307` to the same path and query on the leader's API, before the body is read (the client
///    proves its key there again; nothing is done here, nothing is written for the leader), or
///    answered `503` with `Retry-After` when no leader is known; in both cases the body is read
///    and dropped after the answer, within bounds ([`drain`]), so that a client still sending a
///    large one gets the answer.
pub async fn require_admin(
    State(gate): State<Gate>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let state = &gate.state;
    // Only on a listener that limits refusals: checked first; a place reserved once the copy has
    // caught up (below), before the caller's key is looked at.
    let limited = req.extensions().get::<Limited>();
    if limited.is_some_and(|l| l.limit.full(l.source, Instant::now())) {
        return Err(ApiError::TooManyRefusals);
    }
    let leading = state.leader.leading();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .and_then(|p| gate.table.find(req.method(), p.as_str()));
    let place = routes::place_on(state.runs, route, &leading);
    // No header is read: a bearer token is not a credential.
    let presented = req.extensions().get::<ClientKey>().and_then(|k| k.0);
    let check = key_check_on(state.runs, route, place, &leading);
    // Only a copy that follows the leader closely answers (Q102 a): one behind catches up first,
    // or answers every request `503`, a caller without a certificate included. It looked at no
    // key, and took no place in the caller's count (Q113 a): requests waiting here do not fill it.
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
    let reserved = limited
        .map(|l| {
            l.limit
                .reserve(l.source, Instant::now())
                .ok_or(ApiError::TooManyRefusals)
        })
        .transpose()?;
    let place_held = Held { limited, reserved };
    // A key not in the list read at most a second ago is refused from it; one in it is confirmed
    // by a read now (of the store, or of this replica's copy). A key that cannot be checked now
    // (the store, or the copy, does not answer; or the copy holds no keys yet) is no failed
    // authentication (#442, Q370 a, Q380 b): its place is given back, so an administrator
    // retrying against a controller that cannot read is not held back. Any other failure keeps
    // its place, as a refusal does.
    let checked = match presented {
        None => Ok(false),
        Some(fp) => match check {
            KeyCheck::Current => state.admin_keys.holds(&state.seam, &fp).await,
            KeyCheck::ThisCopy => state.admin_keys.held_here(&state.seam, &fp).await,
        }
        .map_err(unchecked),
    };
    match checked {
        Ok(true) => drop(place_held),
        Err(e @ (ApiError::KeyUnchecked | ApiError::NotCaughtUp)) => {
            drop(place_held);
            return Err(e);
        }
        Ok(false) => {
            place_held.count();
            return Err(ApiError::Unauthenticated);
        }
        Err(e) => {
            place_held.count();
            return Err(e);
        }
    }
    if let Err(e) = read_params(req.uri(), state.cluster) {
        drain(req.into_body());
        return Err(e);
    }
    match place {
        Place::Here => Ok(next.run(req).await),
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

/// A caller's place in its refusal count, taken before its key is looked at (after its copy
/// caught up): given back when dropped (its key matched; its key could not be checked now, #442;
/// or the request was cancelled while its key was checked: it had no answer, so learned nothing),
/// unless the refusal is counted ([`Held::count`]).
struct Held<'a> {
    limited: Option<&'a Limited>,
    reserved: Option<Reservation>,
}

impl Held<'_> {
    /// The refusal counts: the place is kept.
    fn count(mut self) {
        self.reserved = None;
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if let (Some(l), Some(r)) = (self.limited, self.reserved.take()) {
            l.limit.release(r);
        }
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
fn due(last: &Mutex<Option<Instant>>) -> bool {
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

/// Reads and drops the body of a request answered without it (sent to the leader, or told that
/// there is none), after the answer: the answer was given before the body was read, and a client
/// that is still sending it would otherwise have its connection reset under it (the unread bytes
/// make the close a reset), and lose the answer with it. Bounded: [`DRAIN_MAX`] bytes, a pause of
/// [`DRAIN_IDLE`], [`DRAIN_TIME`] in all; past any bound the connection is closed as before.
/// Only for the administrator: a caller refused gets its connection closed at once.
fn drain(body: axum::body::Body) {
    use futures_util::StreamExt;
    tokio::spawn(async move {
        let mut data = body.into_data_stream();
        let mut left = DRAIN_MAX;
        let _ = tokio::time::timeout(DRAIN_TIME, async {
            while let Ok(Some(Ok(chunk))) = tokio::time::timeout(DRAIN_IDLE, data.next()).await {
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
    /// Against the store now ([`crate::admin_keys::KeyCache::holds`]).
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
/// ([`require_admin`], Q121); R3, which serves such a route off the leader, must make its check a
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
    use routes::{Group, Route, Verb};
    use torngat_members::leader::Known;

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

    /// `n` refusals from `source` at `now`.
    fn refuse(l: &RefusalLimit, source: Source, now: Instant, n: u32) {
        for i in 0..n {
            assert!(l.reserve(source, now).is_some(), "refusal {i}");
        }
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
            let _kept = l
                .reserve(a, t0 + Duration::from_secs(u64::from(i)))
                .unwrap_or_else(|| unreachable!("refusal {i}"));
        }
        assert!(l.reserve(a, t0 + Duration::from_secs(30)).is_none());
        assert!(
            l.reserve(b, t0 + Duration::from_secs(30)).is_some(),
            "others are not held back"
        );
        // The window counts from the first refusal.
        assert!(
            l.reserve(a, t0 + REFUSAL_WINDOW - Duration::from_millis(1))
                .is_none()
        );
        assert!(l.reserve(a, t0 + REFUSAL_WINDOW).is_some(), "a new window");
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
        let app = crate::router(state);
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
        for _ in 0..MAX_REFUSALS {
            let _kept = limit
                .reserve(source, Instant::now())
                .unwrap_or_else(|| unreachable!());
        }
        let r = tokio::time::timeout(Duration::from_millis(500), app.clone().oneshot(request()))
            .await
            .unwrap_or_else(|_| unreachable!("a full count waited in a catch-up"))
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(r.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        store.shutdown().await.unwrap_or_else(|_| unreachable!());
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
        let mut r = Request::builder()
            .uri("/v1/version")
            .body(axum::body::Body::empty())
            .unwrap_or_else(|_| unreachable!());
        r.extensions_mut().insert(key);
        r.extensions_mut().insert(Limited {
            limit: limit.clone(),
            source,
        });
        app.clone()
            .oneshot(r)
            .await
            .unwrap_or_else(|_| unreachable!())
            .status()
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
        let app = crate::router(state);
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
        let app = crate::router(crate::testing::state(&store, dir.path()));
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
        for _ in 0..MAX_REFUSALS {
            let _kept = l
                .reserve(a, Instant::now())
                .unwrap_or_else(|| unreachable!());
        }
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
        let hold = || Held {
            limited: Some(&limited),
            reserved: Some(
                limited
                    .limit
                    .reserve(limited.source, Instant::now())
                    .unwrap_or_else(|| unreachable!("refused too early")),
            ),
        };
        for _ in 0..MAX_REFUSALS * 3 {
            drop(hold());
        }
        for _ in 0..MAX_REFUSALS {
            hold().count();
        }
        assert!(
            limited
                .limit
                .reserve(limited.source, Instant::now())
                .is_none()
        );
    }

    #[test]
    fn an_authenticated_request_gives_its_place_back() {
        let t0 = Instant::now();
        let l = RefusalLimit::at(t0);
        let a = ip("192.0.2.1");
        for _ in 0..3 * MAX_REFUSALS {
            let r = l.reserve(a, t0).unwrap_or_else(|| unreachable!());
            l.release(r);
        }
        assert_eq!(len(&l), 0, "nothing kept for callers that were not refused");
        refuse(&l, a, t0, MAX_REFUSALS - 1);
        let r = l.reserve(a, t0).unwrap_or_else(|| unreachable!());
        assert!(
            l.reserve(a, t0).is_none(),
            "the place is taken while it is looked at"
        );
        l.release(r);
        assert!(l.reserve(a, t0).is_some());
        // A place taken in a window that has passed is not given back to the next one.
        let old = l
            .reserve(ip("192.0.2.9"), t0)
            .unwrap_or_else(|| unreachable!());
        let later = t0 + REFUSAL_WINDOW;
        refuse(&l, ip("192.0.2.9"), later, MAX_REFUSALS);
        l.release(old);
        assert!(l.reserve(ip("192.0.2.9"), later).is_none());
    }

    #[test]
    fn parallel_requests_cannot_pass_the_limit_together() {
        let l = RefusalLimit::default();
        let a = ip("192.0.2.1");
        let now = Instant::now();
        let taken: u32 = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let l = &l;
                    s.spawn(move || {
                        (0..MAX_REFUSALS)
                            .filter(|_| l.reserve(a, now).is_some())
                            .count()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| u32::try_from(h.join().unwrap_or(0)).unwrap_or(0))
                .sum()
        });
        assert_eq!(taken, MAX_REFUSALS);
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
        assert!(l.reserve(x, t0).is_none() && l.reserve(y, t0).is_none());
        assert!(
            l.reserve(v4(0), t0).is_none(),
            "the counted ones stay limited"
        );
        assert_eq!(len(&l), MAX_SOURCES);
        // Once the windows have passed, a sweep (at most once per SWEEP_EVERY) makes room.
        let later = t0 + REFUSAL_WINDOW;
        assert!(l.reserve(x, later).is_some());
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
        let bucket = |t| l.reserve(x, t).unwrap_or_else(|| unreachable!()).bucket;
        // Just before their windows pass: a sweep, which frees nothing.
        let t1 = t0 + REFUSAL_WINDOW - SWEEP_EVERY / 2;
        assert_eq!(bucket(t1), Bucket::Overflow);
        // Their windows have passed, but the last sweep is too recent: no scan.
        assert_eq!(bucket(t0 + REFUSAL_WINDOW), Bucket::Overflow);
        assert_eq!(len(&l), MAX_SOURCES);
        // The next one sweeps.
        assert_eq!(bucket(t1 + SWEEP_EVERY), Bucket::Own(x));
        assert_eq!(len(&l), 1);
    }
}
