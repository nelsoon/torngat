//! What one caller can make the seam's server hold (#144 S2-5b, spec H4), in one place: the server
//! refuses a call over a bound at once (`RESOURCE_EXHAUSTED`), never queues it; the client holds
//! the same numbers and queues on its side, so that a client of this version is never refused.
//!
//! A starting judgement, not the result of a load run: S2-7 sets the values from its runs, with
//! the classes of calls and the write rate, which are not here. The scheduling caller's bounds
//! come with it (S2-5d).

use std::time::Duration;

/// Connections of the one admitted user at once, on one socket; one more is closed at once.
pub const CONNECTIONS: usize = 2;

/// Calls in flight on one connection, the streams below aside: a write or an operation holds
/// its place until it ends, also after its caller went away.
pub const CALLS_IN_FLIGHT: usize = 1024;

/// Watches open on one connection.
pub const WATCHES: usize = 16;

/// View streams open on one connection.
pub const VIEWS: usize = 2;

/// Full readings in flight on one socket, all its connections together: `ReadPrefixes` and
/// `ReadBehindLeader`.
pub const FULL_READINGS: usize = 4;

/// The time a call has to answer, as the control endpoint's (`crates/controller/src/lib.rs`). A
/// time a call names that is longer (`within_ms`, `ConfirmWithin`) is cut to it.
pub const CALL_WITHIN: Duration = Duration::from_secs(30);

/// The messages a watch's server queues for its client. When they are all waiting the server
/// takes no more from the store's watch, so that a client that reads too slowly lags where the
/// store's own watch lags (`torngat_store::Watch`), never buffered without bound. Also the
/// progress requests a watch holds unanswered; one more ends it (`RESOURCE_EXHAUSTED`).
pub const WATCH_QUEUE: usize = 64;

/// The groups of changes a watch's client holds for its reader; past them it ends with
/// `WatchLagged`, as the store's own watch does past its buffer.
pub const CLIENT_WATCH_QUEUE: usize = 4096;

/// The client's HTTP/2 keepalive: a ping every second on its connection, and a connection whose
/// ping is not answered within three is closed, as between members (`torngat_peer`'s, design
/// §2.8). A server that hangs then ends the client's view within about four seconds, so the view
/// fails closed (no leader known) about when the hung member would lose its lead, not 30 s later.
pub const KEEPALIVE: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(3));

/// The streams HTTP/2 lets one connection open at once: every bound above, so that it is the
/// server's refusals that bound a client, not HTTP/2's queue.
pub const STREAMS: u32 = (CALLS_IN_FLIGHT + WATCHES + VIEWS + FULL_READINGS) as u32;
