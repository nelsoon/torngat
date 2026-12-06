//! Bootstrap authentication: a single admin bearer token (M0 only; replaced by OIDC and IAM).
//!
//! Every request is authenticated before routing. On a listener that limits refusals (the network
//! one: [`crate::Listener::Network`]), a caller whose address had [`MAX_REFUSALS`] requests refused
//! within [`REFUSAL_WINDOW`] is answered `429` without its credentials being looked at, until the
//! window has passed ([`RefusalLimit`]). The loopback listener ([`crate::Listener::Loopback`]) has
//! no such limit: it is the operator's way in when their network address is held back.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::header::AUTHORIZATION;
use axum::middleware::Next;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use torngat_store::{Cached, Key, KeyError, Store};

use crate::{ApiError, AppState};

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
/// Given back if the request is authenticated ([`RefusalLimit::release`]); kept if it is refused.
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
        let bucket = if sources.len() < MAX_SOURCES || sources.contains_key(&source) {
            Bucket::Own(source)
        } else {
            Bucket::Overflow
        };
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

/// Minimum length of the bootstrap token, to rule out guessable values.
pub const MIN_TOKEN_LEN: usize = 32;

/// Where the cluster keeps the admin token's digest: `platform/settings/admintoken`. Written by
/// `torngatd init`, carried by backups; the token itself is only in the file `init` wrote.
pub fn admin_token_key() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "admintoken"])
}

/// The format version of the stored digest.
const DIGEST_VERSION: u32 = 1;

/// The stored form of the admin token's digest: `{"version":1,"sha256":"<64 lowercase hex>"}`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDigest {
    version: u32,
    sha256: String,
}

/// The SHA-256 of the admin token. Never shown, and compared only in constant time
/// ([`TokenDigest::matches`]): no `PartialEq`.
#[derive(Clone)]
pub struct TokenDigest([u8; 32]);

impl std::fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenDigest(<redacted>)")
    }
}

impl TokenDigest {
    /// `token`'s digest; refused for a token shorter than [`MIN_TOKEN_LEN`].
    pub fn of(token: &str) -> Result<Self, String> {
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "admin token must be at least {MIN_TOKEN_LEN} characters"
            ));
        }
        Ok(Self(Sha256::digest(token.as_bytes()).into()))
    }

    /// Its stored form.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let sha256 = self.0.iter().map(|b| format!("{b:02x}")).collect();
        serde_json::to_vec(&StoredDigest {
            version: DIGEST_VERSION,
            sha256,
        })
    }

    /// A stored digest of format 1; `None` for any other version or shape.
    pub fn decode(value: &[u8]) -> Option<Self> {
        let v: StoredDigest = serde_json::from_slice(value).ok()?;
        let hex = v.sha256.as_bytes();
        if v.version != DIGEST_VERSION
            || hex.len() != 64
            || !hex
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return None;
        }
        let mut d = [0; 32];
        for (i, pair) in hex.chunks(2).enumerate() {
            let pair = std::str::from_utf8(pair).ok()?;
            d[i] = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(Self(d))
    }

    /// Constant-time check. Comparing digests also hides the token length.
    fn matches(&self, presented: &str) -> bool {
        let d: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        bool::from(self.0.ct_eq(&d))
    }
}

/// The expected token: the digest the store keeps ([`admin_token_key`]), read linearizably and
/// served from memory for at most [`torngat_store::cached::MAX_AGE`] (so a request does not ask
/// the leader each time); a request is refused when it cannot be read.
#[derive(Clone)]
pub struct AdminToken(Arc<Cached<Option<TokenDigest>>>);

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminToken(<redacted>)")
    }
}

impl AdminToken {
    /// The token whose digest the store keeps.
    pub fn stored() -> Result<Self, KeyError> {
        Ok(Self(Arc::new(Cached::new(admin_token_key()?))))
    }

    /// Whether `presented` is the token. An error when the digest cannot be read now (the store
    /// does not answer: `503`), or is missing or unreadable (`500`): never a match, and counted
    /// against the caller's address as a refusal is.
    async fn matches(&self, store: &Store, presented: &str) -> Result<bool, ApiError> {
        let digest = self
            .0
            .get(store, |v| v.and_then(TokenDigest::decode))
            .await?;
        match digest.as_ref() {
            Some(d) => Ok(d.matches(presented)),
            None => Err(ApiError::Internal(
                "the admin token's digest is missing from the store, or unreadable".into(),
            )),
        }
    }
}

pub async fn require_admin(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // Only on a listener that limits refusals; reserved before the token is looked at.
    let limited = req.extensions().get::<Limited>();
    let reserved = limited
        .map(|l| {
            l.limit
                .reserve(l.source, Instant::now())
                .ok_or(ApiError::TooManyRefusals)
        })
        .transpose()?;
    let presented = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim());
    let ok = match presented {
        None => false,
        // A token that cannot be checked now (the store does not answer) keeps its place in the
        // caller's count, as a refusal does: a store outage gives no free tries.
        Some(t) => state.token.matches(&state.store, t).await?,
    };
    if !ok {
        // The reservation is kept: it counts the refusal.
        return Err(ApiError::Unauthenticated);
    }
    if let (Some(l), Some(r)) = (limited, reserved) {
        l.limit.release(r);
    }
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_rules() {
        assert!(TokenDigest::of("short").is_err());
        let t = TokenDigest::of(&"x".repeat(40)).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(t.matches(&"x".repeat(40)));
        assert!(!t.matches(&"x".repeat(39)));
        assert!(!format!("{t:?}").contains('x'));
        let stored = AdminToken::stored().unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(format!("{stored:?}"), "AdminToken(<redacted>)");
    }

    /// Known answers: only ever added to. A change here is a change of an at-rest format.
    #[test]
    fn the_stored_digest_known_answer() {
        let token = "0123456789abcdef0123456789abcdef";
        let text = r#"{"version":1,"sha256":"3eb1bd439947eb762998e566ccc2e099c791118b2f40579cc4f7da2b5061b7f9"}"#;
        let d = TokenDigest::of(token).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            String::from_utf8(d.encode().unwrap_or_default()).unwrap_or_default(),
            text
        );
        let back = TokenDigest::decode(text.as_bytes());
        assert!(back.is_some_and(|b| b.matches(token)));
        assert_eq!(
            admin_token_key()
                .unwrap_or_else(|e| unreachable!("{e}"))
                .as_str(),
            "platform/settings/admintoken"
        );
    }

    #[test]
    fn other_versions_and_shapes_of_the_digest_are_refused() {
        let hex = "ab".repeat(32);
        for bad in [
            format!(r#"{{"version":2,"sha256":"{hex}"}}"#),
            format!(r#"{{"version":1,"sha256":"{}"}}"#, hex.to_uppercase()),
            format!(r#"{{"version":1,"sha256":"{}"}}"#, &hex[..62]),
            format!(r#"{{"version":1,"sha256":"{hex}ab"}}"#),
            format!(r#"{{"version":1,"sha256":"{}zz"}}"#, &hex[..62]),
            format!(r#"{{"version":1,"sha256":"{hex}","more":1}}"#),
            format!(r#"{{"sha256":"{hex}"}}"#),
            "{}".into(),
            hex.clone(),
        ] {
            assert!(TokenDigest::decode(bad.as_bytes()).is_none(), "{bad}");
        }
        assert!(
            TokenDigest::decode(format!(r#"{{"version":1,"sha256":"{hex}"}}"#).as_bytes())
                .is_some()
        );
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
