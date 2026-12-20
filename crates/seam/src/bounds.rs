//! What one caller can make the seam's server hold (#144 S2-5b, spec H4), in one place: the server
//! refuses a call over a bound at once (`RESOURCE_EXHAUSTED`), never queues it; the client holds
//! the same numbers and queues on its side, so that a write of a client of this version is not
//! refused while the server's places and the client's are given back together. They are not
//! always: a read its caller cancels gives the client's place back before the server has seen
//! the reset; a call the server's [`CALL_WITHIN`] cuts gives the client's place back while the
//! server's task still holds its own until the call ends; and the calls of a connection that was
//! cut run on, among [`RUNNING`], while the client sends on a new one. A call sent then can be
//! refused (`Unavailable` to its caller).
//!
//! A starting judgement, not the result of a load run: S2-7 sets the values from its runs, with
//! the classes of calls and the write rate, which are not here. The scheduling caller's bounds
//! come with its caller, after S2-4.

use std::time::Duration;

/// Connections of the one admitted user at once, on one socket; one more is closed at once.
pub const CONNECTIONS: usize = 2;

/// Calls in flight on one connection, the streams below aside: a write or an operation holds
/// its place until it ends, also after its caller went away.
pub const CALLS_IN_FLIGHT: usize = 1024;

/// Writes and operations running on one socket, every connection together, also those of a
/// connection that was cut or of a call whose time ran out: each runs to its end (Q413 a) and
/// holds one of these places until then. As many as the connections' calls in flight together;
/// one more is refused (`RESOURCE_EXHAUSTED`) until one ends, so a client that reconnects gets
/// no new room past them. A server that stops waits for them, within its grace.
pub const RUNNING: usize = CONNECTIONS * CALLS_IN_FLIGHT;

/// Watches open on one connection.
pub const WATCHES: usize = 16;

/// View streams open on one connection.
pub const VIEWS: usize = 2;

/// Full readings in flight on one socket, all its connections together: `ReadPrefixes`,
/// `ReadBehindLeader` and `Backup.Make` (S2-5c).
pub const FULL_READINGS: usize = 4;

/// Backups in flight on one socket, among its full readings: one at a time, as the API makes
/// them; a second is answered `conflict` (`torngat_seam::BACKUP_BUSY`), not refused by status.
pub const BACKUPS: usize = 1;

/// A backup's parts queued to be sent: the server sends the answer's head at once and the parts
/// as the backup is made, so that it holds the sealed backup and at most these parts and one
/// more being sent besides, not a second copy of it. A part not queued within [`CALL_WITHIN`],
/// or the last parts not taken from the queue within [`CALL_WITHIN`] more, end the sending (the
/// bound is each part's, not the whole backup's): the parts queued are dropped and the backup's
/// places are given back.
pub const BACKUP_PARTS_QUEUED: usize = 2;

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

/// The scheduler's placements written and not answered yet (#157, owner's decision Q297 a+; its
/// `WINDOW`): one of the two windows the scheduling caller's bounds are taken from (S2-5d-3,
/// spec-144-s2-4 P8). The lab run of #157 picks the value.
pub const PLACE_WINDOW: usize = 64;

/// The scheduler's completions of operations in flight (#157 PR B2; its `COMPLETE_WINDOW`): the
/// other window.
pub const COMPLETE_WINDOW: usize = 64;

/// The streams HTTP/2 lets one connection open at once: every bound above, so that it is the
/// server's refusals that bound a client, not HTTP/2's queue.
pub const STREAMS: u32 = (CALLS_IN_FLIGHT + WATCHES + VIEWS + FULL_READINGS) as u32;
