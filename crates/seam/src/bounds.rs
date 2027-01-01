//! What one caller can make the seam's server hold (#144 S2-5b, spec H4), in one place: the server
//! refuses a call over a bound at once (`RESOURCE_EXHAUSTED`), never queues it; the client holds
//! the same numbers and queues on its side, so that a call or a full reading of a client of this
//! version is not refused: the server gives an answer's place back before the client can see the
//! answer's end, and the client gives its own back at that end. Three cases are left for them: a
//! read its caller cancels gives the client's place back before the server has seen the reset; a
//! call the server's [`CALL_WITHIN`] cuts gives the client's place back while the server's task
//! still holds its own until the call ends; and the calls of a connection that was cut run on,
//! among [`RUNNING`], while the client sends on a new one. One sent then can be refused
//! (`Unavailable` to its caller). Two more beside them: a backup's place among the calls is not
//! counted by the client, and a watch's belongs to the server's task, which ends after the client
//! has dropped its own.
//!
//! A starting judgement, not the result of a load run: S2-7 sets the values from its runs, with
//! the classes of calls and the write rate, which are not here. The constants below without a
//! caller's name are the serving caller's ([`SERVING`]); the scheduling caller's differ in its
//! calls in flight and its watches ([`SCHEDULING`], S2-5d-3), and each side of the API has a set
//! of its own ([`TENANT`], [`PLATFORM`], #571). The connections and the watch's queues are the
//! same for all.

use std::time::Duration;

use crate::Caller;

/// Connections of the one admitted user at once, on one socket; one more is closed at once.
pub const CONNECTIONS: usize = 2;

/// Calls in flight on one connection, the streams below aside (`ReadSet` among them, whose answer
/// is at most `torngat_store::MAX_SET_BYTES` and holds its place until HTTP/2 has taken its last
/// chunk): a write or an operation holds its place until it ends, also after its caller went away.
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

/// Relay calls (`Relay.ProveBoot`, protocol 6) open on one connection: one, and one at a time on
/// the socket (a newer one replaces the older, [`crate::relay::RelayOverSeam`]). Not among the
/// calls in flight.
pub const RELAYS: usize = 1;

/// State calls (`Serving.State`, protocol 6; the scheduling caller's `Scheduling.State`, protocol
/// 11) open on one connection: one, and one at a time on the socket (a newer one replaces the older). Not among the calls in flight.
pub const STATES: usize = 1;

/// Full readings in flight on one socket, all its connections together: `ReadPrefixes`,
/// `ReadBehindLeader` and `Backup.Make` (S2-5c).
pub const FULL_READINGS: usize = 4;

/// Backups in flight on one socket, among its full readings: one at a time, as the API makes
/// them; a second is answered `conflict` (`torngat_seam::BACKUP_BUSY`), not refused by status.
pub const BACKUPS: usize = 1;

/// `Project.End`s running on one socket (#555): each reads every volume's key record. One more is
/// answered `conflict`, not refused by status, until the first ends, also when its caller left.
pub const PROJECT_ENDS: usize = 1;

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

/// The scheduling caller's calls in flight on one connection (S2-5d-3, spec-144-s2-4 P8): a
/// placement of each place of its window and a completion of each place of the other, written at
/// once by the scheduler's two windows, and 64 more for the round's passes beside them (their
/// reads, their own writes, a barrier, a confirmation, the question on a volume's key).
pub const SCHEDULING_CALLS_IN_FLIGHT: usize = PLACE_WINDOW + COMPLETE_WINDOW + 64;

/// The scheduling caller's watches open on one connection: the scheduler's view watches one set of
/// prefixes, and a view is built again (a new watch) before the last one's is dropped.
pub const SCHEDULING_WATCHES: usize = 8;

/// The operators' API's calls in flight on one connection (#571): few people and their scripts.
pub const PLATFORM_CALLS_IN_FLIGHT: usize = 256;

/// The operators' API's full readings in flight on its socket (#571), its backup among them.
pub const PLATFORM_FULL_READINGS: usize = 2;

/// The uids the controller program keeps for the customers' API at once (#571): given for something
/// about to be made and not used yet. One more is refused until one is used or too old.
pub const UIDS_UNSPENT: usize = 4096;

/// How long one is kept for its use.
pub const UID_KEPT: Duration = Duration::from_secs(600);

/// How many are given in any second. A node names a port by the last 40 bits of an instance's uid,
/// and each uid tried has a chance of an end that is in use: this bounds how many are.
pub const UIDS_A_SECOND: usize = 50;

/// How many may wait for their turn among [`UIDS_A_SECOND`]: about 5 seconds for the last of them.
/// One more is refused.
pub const UIDS_WAITED_FOR: usize = 5 * UIDS_A_SECOND;

/// The bounds of one caller's connections, which its server refuses past and its client queues at.
/// Zero: of a call that is not on the caller's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Calls in flight on one connection, the streams aside.
    pub calls_in_flight: usize,
    /// Watches open on one connection.
    pub watches: usize,
    /// View streams open on one connection.
    pub views: usize,
    /// Full readings in flight on one socket.
    pub full_readings: usize,
    /// Backups in flight on one socket.
    pub backups: usize,
    /// `Project.End`s running on one socket.
    pub project_ends: usize,
}

/// The serving caller's: [`CALLS_IN_FLIGHT`], [`WATCHES`], [`VIEWS`], [`FULL_READINGS`].
pub const SERVING: Bounds = Bounds {
    calls_in_flight: CALLS_IN_FLIGHT,
    watches: WATCHES,
    views: VIEWS,
    full_readings: FULL_READINGS,
    backups: 0,
    project_ends: 0,
};

/// The customers' API's (#571): the serving caller's, on a socket of its own, so that its requests
/// take no place of another side's; and [`PROJECT_ENDS`].
pub const TENANT: Bounds = Bounds {
    project_ends: PROJECT_ENDS,
    ..SERVING
};

/// The operators' API's (#571): [`PLATFORM_CALLS_IN_FLIGHT`], [`PLATFORM_FULL_READINGS`],
/// [`BACKUPS`], [`PROJECT_ENDS`].
pub const PLATFORM: Bounds = Bounds {
    calls_in_flight: PLATFORM_CALLS_IN_FLIGHT,
    full_readings: PLATFORM_FULL_READINGS,
    backups: BACKUPS,
    project_ends: PROJECT_ENDS,
    ..SERVING
};

/// The scheduling caller's: [`SCHEDULING_CALLS_IN_FLIGHT`], [`SCHEDULING_WATCHES`], [`VIEWS`],
/// [`FULL_READINGS`].
pub const SCHEDULING: Bounds = Bounds {
    calls_in_flight: SCHEDULING_CALLS_IN_FLIGHT,
    watches: SCHEDULING_WATCHES,
    views: VIEWS,
    full_readings: FULL_READINGS,
    backups: 0,
    project_ends: 0,
};

impl Bounds {
    /// The bounds of `caller`'s socket.
    pub const fn of(caller: Caller) -> Self {
        match caller {
            Caller::Serving => SERVING,
            Caller::Scheduling => SCHEDULING,
            Caller::Tenant => TENANT,
            Caller::Platform => PLATFORM,
        }
    }

    /// Writes and operations running on one socket, every connection together: as [`RUNNING`].
    pub const fn running(self) -> usize {
        CONNECTIONS * self.calls_in_flight
    }

    /// The streams HTTP/2 lets one connection open at once: every bound of the caller, so that it
    /// is the server's refusals that bound a client, not HTTP/2's queue.
    pub const fn streams(self) -> u32 {
        (self.calls_in_flight + self.watches + self.views + self.full_readings + RELAYS + STATES)
            as u32
    }
}
