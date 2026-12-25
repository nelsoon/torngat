//! The liveness stream (#144 S2-8a, spec-144-s2-8 3.4 and 3.5; `heard.proto`, owner's decisions
//! Q311 a and Q524 a): the serving program tells the scheduling program which nodes it heard, and
//! the scheduling program tells the serving program its scheduler's state, on one call over a
//! Unix socket the serving program binds (S2-8b). The scheduling program (`torngatd schedule`,
//! S2-8c) runs its client.
//!
//! - **The server** ([`Server`]) serves the serving program's table ([`Table`]): at a call's
//!   opening the whole of it, then every [`Timing::batch_every`] the nodes heard since, also none
//!   (a batch that says only when it was sent). One call at a time: a newer one replaces the
//!   older. A message the transport does not take within [`Timing::take_within`] ends the call:
//!   nothing is queued without bound. While the table cannot tell since when it has listened
//!   ([`Table::since`]), and once it tells another time (it may have missed a heartbeat), a call
//!   is ended (`UNAVAILABLE`), so that the client's next opening is after the gap. It takes
//!   the scheduler's state from the call, checked as input from another program ([`checked`]), and
//!   puts it in a [`crate::SchedulerStatusHandle`]; when its call ends, nothing is in it. What it
//!   knows of its calls ([`Calls`]) tells a scheduling program that is away from one that is not
//!   given the table. The whole table is read at most once each [`Timing::open_every`], for
//!   however many calls.
//! - **The client** ([`Listener`]) is the scheduling program's: its table of when each node was
//!   last heard, and since when it has listened without a break. Before a call's `opened`, and
//!   from any end of it, **it cannot tell** (`since` is `None`, no node was heard); at each
//!   `opened` it takes the call's table whole, and its opening is that moment on its own clock,
//!   later after every gap. A stale call (a message sent more than [`Timing::stale_after`] ago, a
//!   batch sent or a node heard more than [`Timing::ahead`] in the future, or none for
//!   [`Timing::stale_after`]) is a broken one; once its last message is older than that, it cannot
//!   tell, even before its reader runs again. It holds at most [`MAX_TABLE`] nodes. It sends the
//!   scheduler's state after each `opened` and at each change, coalesced.
//! - **The clock**: times cross as stamps of the host's monotonic clock ([`stamp`], [`instant`]).
//! - **Faults**: another protocol number or release, or a socket served by another user than the
//!   serving program's, end the client for good ([`Fault`]); so does a newer call of another
//!   client in its place ([`Ended::Replaced`]). Its program ends on either.

mod client;
mod server;

#[cfg(test)]
mod tests;

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use torngat_api::node::{SchedulerRunState, SchedulerStatus};
use torngat_proto::heard::v1;
use uuid::Uuid;

pub use client::{Config, Listener};
pub use server::{Calls, Server};

/// The socket's name in its directory (`/run/torngat-controller/heard`, made by a root step of the
/// serving program's unit).
pub const SOCKET_NAME: &str = "heard.sock";

/// What a call names, and how its server says what it speaks.
const NAMES: crate::local::Names = crate::local::Names {
    protocol: torngat_proto::heard::HEARD_PROTOCOL,
    protocol_header: torngat_proto::heard::HEARD_PROTOCOL_HEADER,
    release_header: torngat_proto::heard::HEARD_RELEASE_HEADER,
    server: "liveness",
};

/// The nodes the serving program heard: what the stream's server sends.
pub trait Table: Send + Sync + std::fmt::Debug {
    /// Every node counted after the count `mark` (0: every node), with when it was last heard,
    /// and the mark of the last count. A node counted again since is in the answer once, with its
    /// last time.
    fn heard_after(&self, mark: u64) -> (Vec<(Uuid, Instant)>, u64);

    /// Since when the table has listened without a break that its source can see; `None` while it
    /// sees one. After a break, a later time than before it, also when nobody asked meanwhile. The
    /// server sends a table only while this says one time: at `None`, or another, it ends the
    /// call. Which breaks the serving program's table sees, and how late, is in
    /// `docs/SECURITY-NOTES.md` (S8-N3).
    fn since(&self) -> Option<Instant>;
}

/// The stream's times (spec-144-s2-8 9.8: judgement; S2-7's load runs may move them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Between two batches of the server (Q311 a).
    pub batch_every: Duration,
    /// The least time between two readings of the whole table by the server, one at each call's
    /// opening: each holds the lock heartbeats are counted under.
    pub open_every: Duration,
    /// The time the transport has to take a message of the server before the call ends.
    pub take_within: Duration,
    /// A message older than this when read, or no message for this long, ends the call on the
    /// reader's side; the client cannot tell once its last message taken is older.
    pub stale_after: Duration,
    /// A batch sent, or a node heard, this far ahead of the reader's clock ends the call on its
    /// side.
    pub ahead: Duration,
    /// The least and the most time between two calls of the reader after a break.
    pub backoff: (Duration, Duration),
    /// How long a scheduling program is away before the server's program says so, and how long a
    /// call must live to count as one that is there ([`Calls::last`]): more than that program's
    /// restart (2 s) and the reader's longest wait between two calls.
    pub away_after: Duration,
}

/// The stream's times in a running program.
pub const TIMING: Timing = Timing {
    batch_every: Duration::from_millis(500),
    open_every: Duration::from_millis(100),
    take_within: Duration::from_secs(5),
    stale_after: Duration::from_secs(2),
    ahead: Duration::from_millis(100),
    backoff: (Duration::from_millis(100), Duration::from_secs(2)),
    away_after: Duration::from_secs(5),
};

/// Most states of the scheduler a second on one call; one more ends it.
pub const MAX_STATES_A_SECOND: usize = 20;

/// The least time between two states the client sends: the changes between are coalesced, so
/// that it stays well within [`MAX_STATES_A_SECOND`].
const STATE_EVERY: Duration = Duration::from_millis(100);

/// Most characters of a pause's reason.
pub const MAX_REASON: usize = 64;

/// How far ahead of the serving program's wall clock a pause's time may be.
pub const SINCE_AHEAD: Duration = Duration::from_secs(5);

/// Most nodes the client's table holds, and its opening: a call that sends more ends. The
/// controller's bound on the nodes it remembers per node (`write_budget::MAX_NODES` in
/// `torngat_controller`, pinned equal by its test), far above a cluster's nodes.
pub const MAX_TABLE: usize = 65_536;

/// A fault the client cannot get over: its program ends and is started again.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// The server refused this client's protocol number or release (`FAILED_PRECONDITION`), with
    /// its text.
    #[error("the liveness stream's server speaks another protocol or release: {0}")]
    Version(String),
    /// The socket is served by another user than the serving program's.
    #[error("the liveness socket is served by another user than the serving program's")]
    WrongServer,
    /// The client's task panicked: it can no longer tell.
    #[error("the liveness stream's client panicked")]
    Panicked,
}

/// Why a client stopped for good.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Fault(Fault),
    /// A newer call replaced its call: another client holds the stream.
    Replaced,
}

/// The monotonic clock's value now, in nanoseconds.
fn monotonic_ns() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let secs = u64::try_from(t.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(t.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

/// Most samples [`anchor`] takes; it stops at the first whose reads are less than
/// [`ANCHOR_CLOSE`] apart.
const ANCHOR_READS: usize = 16;

/// A sample whose two reads are this close is taken at once.
const ANCHOR_CLOSE: u64 = 1_000_000;

/// One `Instant` of this process and the monotonic clock's stamp of the same moment: `Instant`
/// reads that clock on Linux, so this pair turns one into the other. Taken once, from the
/// narrowest of a few samples ([`narrowest`]), so that a thread preempted between two reads does
/// not shift every stamp of the process.
fn anchor() -> (Instant, u64) {
    static ANCHOR: OnceLock<(Instant, u64)> = OnceLock::new();
    *ANCHOR.get_or_init(|| {
        narrowest(
            || {
                let before = monotonic_ns();
                let now = Instant::now();
                (before, now, monotonic_ns())
            },
            ANCHOR_READS,
        )
    })
}

/// Of at most `reads` samples of `read` (a stamp before, the `Instant`, a stamp after), the one
/// whose stamps are closest, stopping at one closer than [`ANCHOR_CLOSE`]: its `Instant` and the
/// mean of its stamps.
fn narrowest(mut read: impl FnMut() -> (u64, Instant, u64), reads: usize) -> (Instant, u64) {
    let sample = |(before, at, after): (u64, Instant, u64)| {
        let gap = after.saturating_sub(before);
        (gap, at, before.saturating_add(gap / 2))
    };
    let mut best = sample(read());
    for _ in 1..reads {
        if best.0 < ANCHOR_CLOSE {
            break;
        }
        let next = sample(read());
        if next.0 < best.0 {
            best = next;
        }
    }
    (best.1, best.2)
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// `at` as a stamp of the monotonic clock, in nanoseconds; an instant before the clock's zero
/// (made by subtracting from a real one) stamps as 0.
pub fn stamp(at: Instant) -> u64 {
    let (i, ns) = anchor();
    match at.checked_duration_since(i) {
        Some(after) => ns.saturating_add(nanos(after)),
        None => ns.saturating_sub(nanos(i.duration_since(at))),
    }
}

/// The stamp `stamp` as an `Instant` of this process; `None` if it is not one.
pub fn instant(stamp: u64) -> Option<Instant> {
    let (i, ns) = anchor();
    if stamp >= ns {
        i.checked_add(Duration::from_nanos(stamp - ns))
    } else {
        i.checked_sub(Duration::from_nanos(ns - stamp))
    }
}

/// A pause's time as a stream carries it: milliseconds since the Unix epoch, 0 for none.
pub(crate) fn unix_ms(since: Option<OffsetDateTime>) -> i64 {
    since.map_or(0, |t| {
        i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
    })
}

/// The scheduler's state as the stream carries it: `None` for a state this release does not
/// send (a later release's `unknown`).
fn to_wire(status: Option<&SchedulerStatus>) -> Option<v1::State> {
    use v1::state::State;
    let state = match status {
        None => State::None(v1::Unit {}),
        Some(s) => match s.state {
            SchedulerRunState::Placing => State::Placing(v1::Unit {}),
            SchedulerRunState::Paused => State::Paused(v1::Paused {
                reason: s.reason.clone().unwrap_or_default(),
                since_unix_ms: unix_ms(s.since),
            }),
            SchedulerRunState::Unknown => return None,
        },
    };
    Some(v1::State { state: Some(state) })
}

/// Why a state was not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unchecked {
    #[error("a state left unset")]
    Unset,
    #[error("a reason that is not a lowercase token of at most 64 characters")]
    Reason,
    #[error("a time before 1970, more than 5 s ahead of this program's clock, or not a time")]
    Since,
}

/// A pause another program says, checked at `now` (the reader's wall clock): its reason is a
/// lowercase token (`a` to `z`, `0` to `9`, `_`) of 1 to [`MAX_REASON`] characters, and its time is
/// not before the Unix epoch (an earlier year may not be written in the API's format) nor more than
/// [`SINCE_AHEAD`] ahead of `now`.
pub(crate) fn paused(
    reason: String,
    since_unix_ms: i64,
    now: OffsetDateTime,
) -> Result<SchedulerStatus, Unchecked> {
    let token = |r: &str| {
        (1..=MAX_REASON).contains(&r.len())
            && r.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    if !token(&reason) {
        return Err(Unchecked::Reason);
    }
    if since_unix_ms < 0 {
        return Err(Unchecked::Since);
    }
    let since = OffsetDateTime::from_unix_timestamp_nanos(i128::from(since_unix_ms) * 1_000_000)
        .map_err(|_| Unchecked::Since)?;
    if since > now + SINCE_AHEAD {
        return Err(Unchecked::Since);
    }
    Ok(SchedulerStatus {
        state: SchedulerRunState::Paused,
        reason: Some(reason),
        since: Some(since),
    })
}

/// The state `state` from the scheduling program, checked as input from another program at `now`
/// (the serving program's wall clock): a pause as [`paused`] says. `Ok(None)`: this scheduler does
/// not lead.
pub fn checked(
    state: v1::State,
    now: OffsetDateTime,
) -> Result<Option<SchedulerStatus>, Unchecked> {
    use v1::state::State;
    match state.state.ok_or(Unchecked::Unset)? {
        State::None(_) => Ok(None),
        State::Placing(_) => Ok(Some(SchedulerStatus {
            state: SchedulerRunState::Placing,
            reason: None,
            since: None,
        })),
        State::Paused(p) => paused(p.reason, p.since_unix_ms, now).map(Some),
    }
}
