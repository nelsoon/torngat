//! Bootstrap authentication: a single admin bearer token (M0 only; replaced by OIDC and IAM).
//!
//! Every request is authenticated before routing. A caller whose address had [`MAX_REFUSALS`]
//! requests refused within [`REFUSAL_WINDOW`] is answered `429` without its credentials being
//! looked at, until the window has passed ([`RefusalLimit`]).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::middleware::Next;
use axum::response::Response;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{ApiError, AppState};

/// Refused requests a source may have in one [`REFUSAL_WINDOW`]; past it, it gets `429`.
pub const MAX_REFUSALS: u32 = 10;
/// The window refusals are counted in, from a source's first refusal.
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(60);
/// Sources counted at most. When that many have refusals in their window, a new source is not
/// counted (and so not limited) rather than one forgotten or every newcomer refused.
pub const MAX_SOURCES: usize = 4096;

/// Where a request comes from: an IPv4 address, or an IPv6 /64 (what one host usually has to
/// itself), as for renewal tokens on the join endpoint. `Unknown` when the server did not record
/// the peer (the router mounted without [`crate::serve`] or [`crate::serve_tls`]): such callers
/// share one count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    V4(Ipv4Addr),
    V6([u8; 8]),
    Unknown,
}

impl Source {
    fn of(ip: Option<IpAddr>) -> Self {
        match ip {
            None => Self::Unknown,
            Some(IpAddr::V4(a)) => Self::V4(a),
            Some(IpAddr::V6(a)) => match a.to_ipv4_mapped() {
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

/// Refused requests counted per source (see the module's documentation). Shared by every listener
/// of one server.
#[derive(Debug, Clone, Default)]
pub struct RefusalLimit(Arc<Mutex<HashMap<Source, Window>>>);

#[derive(Debug, Clone, Copy)]
struct Window {
    start: Instant,
    refused: u32,
}

impl Window {
    fn open(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.start) < REFUSAL_WINDOW
    }
}

impl RefusalLimit {
    /// Whether a request from `source` may be looked at, at `now`.
    fn allows(&self, source: Source, now: Instant) -> bool {
        let counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        counts
            .get(&source)
            .is_none_or(|w| !w.open(now) || w.refused < MAX_REFUSALS)
    }

    /// Counts a refused request from `source` at `now`.
    fn refused(&self, source: Source, now: Instant) {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.len() >= MAX_SOURCES && !counts.contains_key(&source) {
            counts.retain(|_, w| w.open(now));
            if counts.len() >= MAX_SOURCES {
                return;
            }
        }
        let w = counts.entry(source).or_insert(Window {
            start: now,
            refused: 0,
        });
        if !w.open(now) {
            *w = Window {
                start: now,
                refused: 0,
            };
        }
        w.refused = w.refused.saturating_add(1);
    }
}

/// Minimum length of the bootstrap token, to rule out guessable values.
pub const MIN_TOKEN_LEN: usize = 32;

/// The expected token, stored only as a SHA-256 digest.
#[derive(Clone)]
pub struct AdminToken([u8; 32]);

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminToken(<redacted>)")
    }
}

impl AdminToken {
    pub fn new(token: &str) -> Result<Self, String> {
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "admin token must be at least {MIN_TOKEN_LEN} characters"
            ));
        }
        Ok(Self(Sha256::digest(token.as_bytes()).into()))
    }

    /// Constant-time check. Comparing digests also hides the token length.
    fn matches(&self, presented: &str) -> bool {
        let d: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        bool::from(self.0.ct_eq(&d))
    }
}

pub async fn require_admin(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let source = Source::of(peer);
    let now = Instant::now();
    if !state.refusals.allows(source, now) {
        return Err(ApiError::TooManyRefusals);
    }
    let ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim())
        .is_some_and(|t| state.token.matches(t));
    if !ok {
        state.refusals.refused(source, now);
        return Err(ApiError::Unauthenticated);
    }
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_rules() {
        assert!(AdminToken::new("short").is_err());
        let t = AdminToken::new(&"x".repeat(40)).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(t.matches(&"x".repeat(40)));
        assert!(!t.matches(&"x".repeat(39)));
        assert!(!format!("{t:?}").contains('x'));
    }

    fn ip(s: &str) -> Source {
        Source::of(Some(s.parse().unwrap_or_else(|_| unreachable!())))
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
        assert_eq!(Source::of(None), Source::Unknown);
    }

    #[test]
    fn a_source_is_refused_after_its_refusals_until_the_window_passes() {
        let l = RefusalLimit::default();
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        let b = ip("192.0.2.2");
        for i in 0..MAX_REFUSALS {
            assert!(l.allows(a, t0), "refusal {i}");
            l.refused(a, t0 + Duration::from_secs(u64::from(i)));
        }
        assert!(!l.allows(a, t0 + Duration::from_secs(30)));
        assert!(
            l.allows(b, t0 + Duration::from_secs(30)),
            "others are not held back"
        );
        // The window counts from the first refusal.
        assert!(!l.allows(a, t0 + REFUSAL_WINDOW - Duration::from_millis(1)));
        assert!(l.allows(a, t0 + REFUSAL_WINDOW));
        // A new window starts with the next refusal.
        l.refused(a, t0 + REFUSAL_WINDOW);
        assert!(l.allows(a, t0 + REFUSAL_WINDOW));
    }

    #[test]
    fn sources_are_bounded_in_number() {
        let l = RefusalLimit::default();
        let t0 = Instant::now();
        let n = |i: usize| Source::V4(Ipv4Addr::from(u32::try_from(i).unwrap_or(0)));
        for i in 0..MAX_SOURCES {
            for _ in 0..MAX_REFUSALS {
                l.refused(n(i), t0);
            }
        }
        assert_eq!(
            l.0.lock().unwrap_or_else(PoisonError::into_inner).len(),
            MAX_SOURCES
        );
        // Full of sources in their window: a newcomer is not counted, the others stay limited.
        let new = n(MAX_SOURCES);
        for _ in 0..MAX_REFUSALS {
            l.refused(new, t0);
        }
        assert!(l.allows(new, t0));
        assert!(!l.allows(n(0), t0));
        assert_eq!(
            l.0.lock().unwrap_or_else(PoisonError::into_inner).len(),
            MAX_SOURCES
        );
        // Once their windows have passed, they make room.
        let later = t0 + REFUSAL_WINDOW;
        l.refused(new, later);
        assert_eq!(l.0.lock().unwrap_or_else(PoisonError::into_inner).len(), 1);
    }
}
