//! Who leads, and whether this controller is current: the two answers that routing to the leader
//! needs, for nodes (the control endpoint) and for the API, kept in one place so that both decide
//! the same way.
//!
//! - [`Leader`] answers [`Leading`]: this replica, another member (its node, Raft id and
//!   addresses), or nobody known. From this replica's Raft state and the member records it has
//!   applied, without a quorum round: it decides where a caller is sent, never whether an act may
//!   be done (every act that needs the leader keeps its `Store::confirm_leader`).
//! - [`Current`] answers whether this controller was current lately ([`Lead`]). The leader's half:
//!   a quorum confirmed it as the leader less than `confirmed_for` ago (3 s); not confirmed for
//!   `grace` (10 s), or known not to lead, it has lost. The half for a member that does not lead
//!   ([`Follow`]): it applied a read index of the leader asked less than `confirmed_for` ago;
//!   none for `grace`, it has lost. [`follow_leader`] records it, a read index each second
//!   ([`FOLLOW_EVERY`]), taken through [`ReadIndexed`] (the peer transport gives it: this crate
//!   does not depend on it).
//!
//! Lives here, under the crates that route (`torngat_controller` for nodes, `torngat_apiserver`
//! for the API), because neither of those depends on the other.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use torngat_api::Name;
use torngat_store::{Leadership, NodeId, Prefix, ReadSet, Rows, SetRead, Unconfirmed};

use crate::{
    API_PORT, CONTROL_PORT, JOIN_PORT, PLATFORM_PORT, api_address, control_address, join_address,
};

/// Who leads, as this replica sees it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leading {
    /// This replica takes itself for the leader (not proof: see [`Current`]).
    Me,
    /// Another member.
    Other(Known),
    /// No leader known now (an election, or a replica cut off).
    Nobody,
}

/// A member that leads, as far as this replica's records tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub id: NodeId,
    /// Its node; `None` when this replica has no current record of that id with an address (not
    /// applied yet, or a member of an earlier release made without a peer address).
    pub node: Option<Name>,
    /// Its control endpoint, which nodes dial; `None` as `node`.
    pub control: Option<SocketAddr>,
    /// Its API on the network, the customers' side or the operators' ([`Leader::for_platform`]);
    /// `None` as `node`.
    pub api: Option<SocketAddr>,
    /// Its join endpoint, where a controller that does not lead passes join connections on;
    /// `None` as `node`.
    pub join: Option<SocketAddr>,
}

/// The node and peer address of member `id`, from the records this replica applied: `None` for
/// an id with no current record with an address.
pub type Records = Arc<dyn Fn(NodeId) -> Option<(Name, SocketAddr)> + Send + Sync>;

/// Answers [`Leading`] for one replica.
#[derive(Clone)]
pub struct Leader {
    view: Arc<dyn Leadership>,
    records: Records,
    control_port: u16,
    api_port: u16,
    platform_port: u16,
    join_port: u16,
}

impl std::fmt::Debug for Leader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leader")
            .field("control_port", &self.control_port)
            .field("api_port", &self.api_port)
            .field("platform_port", &self.platform_port)
            .field("join_port", &self.join_port)
            .finish_non_exhaustive()
    }
}

impl Leader {
    /// Who leads the group `view` sees, the members named from `records`, their addresses at
    /// [`CONTROL_PORT`], [`API_PORT`] and [`JOIN_PORT`].
    pub fn new(view: impl Leadership, records: Records) -> Self {
        Self {
            view: Arc::new(view),
            records,
            control_port: CONTROL_PORT,
            api_port: API_PORT,
            platform_port: PLATFORM_PORT,
            join_port: JOIN_PORT,
        }
    }

    /// A leader known by its id only: no records (a controller without its peer transport, as in
    /// tests that run one controller).
    pub fn unnamed(view: impl Leadership) -> Self {
        Self::new(view, Arc::new(|_| None))
    }

    /// The same, with the controllers' control endpoints at `control` and their API at `api`
    /// (tests: controllers that share one machine).
    pub fn with_ports(mut self, control: u16, api: u16) -> Self {
        self.control_port = control;
        self.api_port = api;
        self
    }

    /// The same, with the controllers' operators' API at `platform` (tests).
    pub fn with_platform_port(mut self, platform: u16) -> Self {
        self.platform_port = platform;
        self
    }

    /// The same, for the operators' side of the API: [`Known::api`] is the leader's operators'
    /// listener, so that a request is sent on to the side it came to (#571).
    pub fn for_platform(mut self) -> Self {
        self.api_port = self.platform_port;
        self
    }

    /// The same, with the controllers' join endpoints at `join` (tests).
    pub fn with_join_port(mut self, join: u16) -> Self {
        self.join_port = join;
        self
    }

    /// The port of every controller's control endpoint.
    pub fn control_port(&self) -> u16 {
        self.control_port
    }

    /// Who leads now.
    pub fn leading(&self) -> Leading {
        match self.view.known_leader() {
            None => Leading::Nobody,
            Some(id) if id == self.view.id() => Leading::Me,
            Some(id) => {
                let found = (self.records)(id);
                Leading::Other(Known {
                    id,
                    control: found
                        .as_ref()
                        .map(|(_, a)| control_address(*a, self.control_port)),
                    api: found.as_ref().map(|(_, a)| api_address(*a, self.api_port)),
                    join: found
                        .as_ref()
                        .map(|(_, a)| join_address(*a, self.join_port)),
                    node: found.map(|(n, _)| n),
                })
            }
        }
    }
}

/// What a controller may do as the leader, from its last confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lead {
    /// Confirmed less than `confirmed_for` ago: it serves.
    Serving,
    /// Not confirmed lately, but not known to have lost: it sends nothing.
    Waiting,
    /// Known not to lead (another leader, Raft stopped), or unconfirmed past `grace`.
    Lost,
}

/// A confirmation younger than this makes the leader current.
pub const CONFIRMED_FOR: Duration = Duration::from_secs(3);

/// Without a confirmation for this long, but no definite answer either, the leader has lost.
/// Eight times the longest election timeout.
pub const CONFIRM_GRACE: Duration = Duration::from_secs(10);

/// How often a leader is confirmed: by the node index's task while it serves, by [`confirm_lead`].
pub const CONFIRM_EVERY: Duration = Duration::from_secs(1);

/// How long a quorum may take to acknowledge this replica as the leader. Past it the answer is
/// late, not negative: a leader cut off from its quorum, or an overloaded one, is never told.
/// About the election timeout (600 to 1200 ms): a healthy quorum answers in milliseconds.
pub const CONFIRM_QUORUM: Duration = Duration::from_secs(1);

/// How long this replica may take to apply what was committed before a confirmation (a slow
/// disk or a large batch): also late, not negative.
pub const CONFIRM_APPLY: Duration = Duration::from_secs(2);

/// Whether this controller is current: as the leader ([`Lead`]), shared by whoever confirms it
/// (the node index's task, or [`confirm_lead`] in a program without one) and whoever asks; and as a member that does not lead ([`Follow`]),
/// recorded by [`follow_leader`].
#[derive(Clone)]
pub struct Current(Arc<CurrentState>);

struct CurrentState {
    view: Arc<dyn Leadership>,
    confirmed_for: Duration,
    grace: Duration,
    held: Mutex<Confirmation>,
    /// Where a read index of the leader comes from, for the follower half; set once
    /// ([`Current::read_from`]). None: this member cannot catch up, and is never fresh.
    source: std::sync::OnceLock<Arc<dyn ReadIndexed>>,
    /// One catch-up at a time ([`Current::catch_up`]): requests that find the copy behind wait for
    /// the one in flight instead of each asking the leader. Holds the last attempt that failed:
    /// when it ended, and why, which a request that asked before then takes as its own answer.
    catching: tokio::sync::Mutex<Option<(Instant, CatchUpError)>>,
}

#[derive(Debug, Default)]
struct Confirmation {
    /// When this replica was last confirmed as the leader (a quorum acknowledged it and what was
    /// committed before was applied); taken before the try started.
    at: Option<Instant>,
    /// When the confirmation that last said definitely that it does not lead started; `None`
    /// until one does, and after one started at or after it succeeds ([`Current::record`]).
    lost: Option<Instant>,
    /// When the read index of the leader this replica last applied was asked: taken before the
    /// request left, so the copy holds every write acknowledged before then.
    followed: Option<Instant>,
    /// The last run of confirmations answered in time ([`Current::unbroken_since`]).
    run: Option<Run>,
}

/// A run of confirmations that each left this replica [`Lead::Serving`] when recorded, none
/// started `grace` or more after the one before: a time in which what it asks its store, or its
/// controller program, is answered.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// When its first confirmation was recorded.
    began: Instant,
    /// When its last one started; `None` once a definite answer that this replica does not lead
    /// ended it.
    last: Option<Instant>,
}

impl Run {
    fn goes_on(&self, grace: Duration) -> bool {
        self.last.is_some_and(|at| at.elapsed() < grace)
    }
}

/// What a member that does not lead may do from its own copy, from the last read index of the
/// leader it applied ([`Current::follow`]). Apart from [`Lead`]: the leader's half and this one
/// are recorded by different tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// A read index of the leader applied, asked less than `confirmed_for` ago: the copy holds
    /// every write acknowledged up to then, and may serve.
    Fresh,
    /// Older, within `grace`: it serves nothing from its copy without a new read index.
    Behind,
    /// None for `grace`, or never: what it holds from the leader (a stream, 7d) ends.
    Lost,
}

/// What a caller of [`Follow::under`] accepts from this member's copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wants {
    /// A slightly-old answer: the copy as it is while fresh, a leader known or not (a semi-stale
    /// read, and the API gate's key check on a route built for one).
    SlightlyOld,
    /// The current state: a fresh copy only while this replica knows a leader (the API gate's
    /// key check on every other route; 7d's streams).
    Current,
}

impl Follow {
    /// This state of the copy ([`Current::follow`]) as it serves a caller that `wants`, while this
    /// replica sees `leading` (Q121, owner 2026-12-12): a replica that knows no leader
    /// ([`Leading::Nobody`], as in an election) serves nothing current from its copy, however
    /// fresh, so [`Follow::Fresh`] is [`Follow::Behind`] there for [`Wants::Current`]; anything
    /// else is as it is. Pure. Callers: the API gate (what the route accepts), 7d's streams
    /// ([`Wants::Current`]).
    pub fn under(self, leading: &Leading, wants: Wants) -> Follow {
        match (self, leading, wants) {
            (Follow::Fresh, Leading::Nobody, Wants::Current) => Follow::Behind,
            _ => self,
        }
    }
}

/// How often [`follow_leader`] asks the leader for a read index.
pub const FOLLOW_EVERY: Duration = Duration::from_secs(1);

/// Why a read index was not applied ([`ReadIndexed::apply_read_index`]): for the log only.
pub type ReadIndexError = Box<dyn std::error::Error + Send + Sync>;

/// What a [`ReadIndexed`] answers, later.
pub type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, ReadIndexError>> + Send + 'a>>;

/// A read behind a read index ([`ReadIndexed::read_prefixes`]): the rows, and the index of the
/// last entry applied in the view they were read from.
pub type Read = (Rows, Option<u64>);

/// Applies a read index of the leader on this replica: asks the leader for one after the call
/// began, and waits until this replica has applied it, by `deadline`. The peer transport gives it
/// (`torngat_peer::read::ReadIndexClient`, under its rules for an index that crosses between
/// members); tests give their own.
pub trait ReadIndexed: Send + Sync + 'static {
    /// One read index, applied: its answer is the log index this replica waited for (every entry
    /// up to it is applied here, and queued for this replica's watchers).
    fn apply_read_index(&self, deadline: tokio::time::Instant) -> Answer<'_, u64>;

    /// One read of every key under each of `prefixes`, from one view of this replica, behind a
    /// read index of the leader asked after the call (one index, one read), by `deadline`: the
    /// rows and the index of the last entry applied in that view, as
    /// `torngat_store::Store::read_prefixes` gives them. A source that makes no reads refuses.
    fn read_prefixes(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Answer<'_, Read> {
        let _ = (prefixes, deadline);
        Box::pin(async { Err("this source makes no reads".into()) })
    }

    /// One read of `set`, as [`ReadIndexed::read_prefixes`] (one index, one view, by `deadline`)
    /// and within the set's bounds, as `torngat_store::Store::read_set` gives it: over one, the
    /// error is that [`torngat_store::StoreError::SetTooLarge`] itself, boxed. A source that makes
    /// no reads refuses.
    fn read_set(&self, set: ReadSet, deadline: tokio::time::Instant) -> Answer<'_, SetRead> {
        let _ = (set, deadline);
        Box::pin(async { Err("this source makes no reads".into()) })
    }
}

/// Why a member could not catch up with the leader ([`Current::catch_up`]). Shared by every
/// request that waited for the same attempt.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CatchUpError {
    /// No read index source was given ([`Current::read_from`]).
    #[error("no way to ask the leader for a read index")]
    NoSource,
    #[error("no read index of the leader applied: {0}")]
    ReadIndex(Arc<dyn std::error::Error + Send + Sync>),
    /// Not done within `confirmed_for`: the read index, or the wait for another request's.
    #[error("no read index of the leader applied in time")]
    TimedOut,
}

/// Records the follower half of `current` while it runs: every `every`, unless this replica takes
/// itself for the leader (whose half the leader's confirmations record), a read index of the
/// leader from the source given to `current` ([`Current::read_from`]), bounded by its
/// `confirmed_for` (one that took longer could not make the copy fresh). Each change of
/// [`Follow`] is logged once. Runs until dropped.
pub async fn follow_leader(current: Current, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut was = current.follow();
    loop {
        tick.tick().await;
        if current.0.view.believes_leader() {
            continue;
        }
        let outcome = current
            .apply_read_index(tokio::time::Instant::now() + current.0.confirmed_for)
            .await;
        let now = current.follow();
        if now != was {
            if now == Follow::Fresh {
                tracing::info!("this member's copy follows the leader again");
            } else {
                let error = outcome.err().map(|e| e.to_string());
                tracing::warn!(?error, state = ?now,
                    "this member's copy does not follow the leader now: nothing is served from it");
            }
            was = now;
        }
    }
}

/// Records the leader's half of `current` while it runs, in a program without a node index (whose
/// task records it otherwise): every `every`, while this replica takes itself for the leader (else
/// [`follow_leader`] records the other half), the outcome of `confirm` (a confirmation bounded by
/// [`CONFIRM_QUORUM`] and [`CONFIRM_APPLY`]). Without it nothing here ever says that a leader cut
/// off from its quorum has lost ([`Current::lost_since`]). Runs until dropped.
pub async fn confirm_lead<F>(current: Current, every: Duration, confirm: impl Fn() -> F)
where
    F: Future<Output = Result<u64, Unconfirmed>>,
{
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if current.0.view.believes_leader() {
            let at = Instant::now();
            current.record(at, &confirm().await.map(drop));
        }
    }
}

impl std::fmt::Debug for Current {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Current")
            .field("lead", &self.lead())
            .field("follow", &self.follow())
            .finish_non_exhaustive()
    }
}

impl Current {
    /// Never confirmed yet, with [`CONFIRMED_FOR`] and [`CONFIRM_GRACE`].
    pub fn new(view: impl Leadership) -> Self {
        Self::with_bounds(view, CONFIRMED_FOR, CONFIRM_GRACE)
    }

    /// Never confirmed yet, with other bounds (tests).
    pub fn with_bounds(view: impl Leadership, confirmed_for: Duration, grace: Duration) -> Self {
        Self(Arc::new(CurrentState {
            view: Arc::new(view),
            confirmed_for,
            grace,
            held: Mutex::default(),
            source: std::sync::OnceLock::new(),
            catching: tokio::sync::Mutex::new(None),
        }))
    }

    /// Takes read indexes of the leader from `source` from now on, for the follower half
    /// ([`follow_leader`], [`Current::catch_up`]). Set once: `false`, and nothing changed, when a
    /// source was given already.
    pub fn read_from(&self, source: Arc<dyn ReadIndexed>) -> bool {
        self.0.source.set(source).is_ok()
    }

    /// Makes this member's copy fresh, if it is not ([`Follow::Fresh`]): a read index of the
    /// leader, recorded once applied. For the API on a member that does not lead (Q102 a): a copy
    /// that cannot catch up answers nothing. Every request is answered within `confirmed_for` of
    /// its call (its bound: the wait for another's attempt and its own attempt both end there,
    /// [`CatchUpError::TimedOut`]). One attempt at a time: a request that finds another under way
    /// waits for it, then looks at the copy again ([`Current::follow`]: fresh, it is answered `Ok`
    /// without asking), then takes the last failure as its own answer, not asking again, when that
    /// failure ended less than [`FOLLOW_EVERY`] before its call or after it; only otherwise does it
    /// ask itself. So requests that pile up behind a leader that does not answer share one
    /// failure, and requests that keep coming while the leader refuses at once ask at most about
    /// once a second (as the `Retry-After: 1` they get). A read index the recorder applies
    /// meanwhile is not lost: the next request finds the copy fresh.
    pub async fn catch_up(&self) -> Result<(), CatchUpError> {
        // Not an answer of the leader: never kept as one.
        if self.0.source.get().is_none() {
            return Err(CatchUpError::NoSource);
        }
        let asked = Instant::now();
        let bound = tokio::time::Instant::now() + self.0.confirmed_for;
        let mut last = tokio::time::timeout_at(bound, self.0.catching.lock())
            .await
            .map_err(|_| CatchUpError::TimedOut)?;
        if self.follow() == Follow::Fresh {
            return Ok(());
        }
        if let Some((ended, e)) = &*last
            && asked.saturating_duration_since(*ended) < FOLLOW_EVERY
        {
            return Err(e.clone());
        }
        let outcome = self.apply_read_index(bound).await.map(drop);
        *last = outcome.clone().err().map(|e| (Instant::now(), e));
        outcome
    }

    /// One read index of the leader asked now, applied within `confirmed_for` and recorded as
    /// [`follow_leader`] records it: the log index applied. Never answered from the copy as it is,
    /// fresh or not, and shared with no request of another caller (unlike [`Current::catch_up`]):
    /// for what must be as of a moment after its call, as a batch of the node index on a member
    /// that does not lead (7d), which shares it only among the calls all made before it asks.
    pub async fn read_index(&self) -> Result<u64, CatchUpError> {
        self.apply_read_index(tokio::time::Instant::now() + self.0.confirmed_for)
            .await
    }

    /// One read of every key under each of `prefixes`, behind a read index of the leader asked
    /// now, by `deadline`, recorded as [`Current::read_index`] records it: the rows and the index
    /// applied in that view ([`ReadIndexed::read_prefixes`]).
    pub async fn read_prefixes(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
    ) -> Result<Read, CatchUpError> {
        let source = self.0.source.get().ok_or(CatchUpError::NoSource)?;
        let at = Instant::now();
        let read = tokio::time::timeout_at(deadline, source.read_prefixes(prefixes, deadline))
            .await
            .map_err(|_| CatchUpError::TimedOut)?
            .map_err(|e| CatchUpError::ReadIndex(e.into()))?;
        self.record_read_index(at);
        Ok(read)
    }

    /// One read index of the leader from the source, by `deadline` (also for a source that does not
    /// keep to the deadline it is given), recorded with the time it was asked once applied: the
    /// log index applied.
    async fn apply_read_index(&self, deadline: tokio::time::Instant) -> Result<u64, CatchUpError> {
        let source = self.0.source.get().ok_or(CatchUpError::NoSource)?;
        let at = Instant::now();
        let index = tokio::time::timeout_at(deadline, source.apply_read_index(deadline))
            .await
            .map_err(|_| CatchUpError::TimedOut)?
            .map_err(|e| CatchUpError::ReadIndex(e.into()))?;
        self.record_read_index(at);
        Ok(index)
    }

    /// What this controller may do as the leader now.
    pub fn lead(&self) -> Lead {
        self.lead_of(&self.held())
    }

    /// Whether this controller has lost the lead it held, for something that began at `since` (a
    /// console session): [`Lead::Lost`] after a confirmation was recorded, or a definite answer
    /// that it does not lead, and either a confirmation started at or after `since` was recorded
    /// (one that succeeded, or one that said definitely it does not lead), or `since` is older
    /// than the grace. So what was recorded before `since` (a loss, or a confirmation grown old,
    /// as just after this controller takes the lead back) is not taken for a loss until a
    /// confirmation since then had the time to come; and a loss from a confirmation that started
    /// before `since` is deferred the same way, though recorded after it. The lead is lost at
    /// most the grace after the later of `since` and the last confirmation. One never
    /// confirmed (nothing records its confirmations yet, as at its start or in tests) has not lost
    /// it: whoever asks also looks at [`Leader::leading`].
    pub fn lost_since(&self, since: Instant) -> bool {
        let held = self.held();
        (held.at.is_some() || held.lost.is_some())
            && self.lead_of(&held) == Lead::Lost
            && (held.at.is_some_and(|at| at >= since)
                || held.lost.is_some_and(|at| at >= since)
                || since.elapsed() >= self.0.grace)
    }

    /// Whether the last confirmation said definitely that this replica does not lead (another
    /// leader, Raft stopped): until one started since then succeeds, whatever its Raft state still
    /// says.
    pub fn told_not_leader(&self) -> bool {
        self.held().lost.is_some()
    }

    /// Records the outcome of a confirmation started at `at`: what it was a moment before (the
    /// last confirmation grown old included) and what it is now. Outcomes are ordered by their
    /// starts, not by when they are recorded: today one task records them, one after the other,
    /// but a second recorder (a follower's state, 7d) could finish an older one later, which must
    /// not undo a newer one. So a confirmation keeps the latest start recorded (an older one does
    /// not age it); a definite "not the leader" answer to one that started before the last
    /// confirmation is ignored (it does not end the lead that one confirmed); and a confirmation
    /// clears a loss only if it started at or after the loss's start. Of two outcomes with the
    /// same start, the one recorded last stands.
    pub fn record(&self, at: Instant, outcome: &Result<(), Unconfirmed>) -> (Lead, Lead) {
        let mut held = self.held();
        let before = self.lead_of(&held);
        match outcome {
            Ok(()) => {
                held.at = Some(held.at.map_or(at, |t| t.max(at)));
                if held.lost.is_some_and(|lost| lost <= at) {
                    held.lost = None;
                }
                // Confirmed as the leader: what it applied as a follower before no longer counts
                // (deposed soon after, it is not fresh as a follower on that strength, 7d). A
                // read index asked after this confirmation (a slow one) is kept.
                if held.followed.is_some_and(|f| f <= at) {
                    held.followed = None;
                }
                // One that took too long to leave it serving counts for no run.
                if self.lead_of(&held) == Lead::Serving {
                    let run = held.run.filter(|r| r.goes_on(self.0.grace));
                    held.run = Some(Run {
                        began: run.map_or_else(Instant::now, |r| r.began),
                        last: held.at,
                    });
                }
            }
            Err(e) if e.is_definite() => {
                if held.at.is_none_or(|confirmed| confirmed <= at) {
                    held.lost = Some(held.lost.map_or(at, |t| t.max(at)));
                    if let Some(run) = &mut held.run {
                        run.last = None;
                    }
                }
            }
            // Late: the last confirmation ages.
            Err(_) => {}
        }
        (before, self.lead_of(&held))
    }

    /// Since when what listens since `opened`, and needs this member's calls answered to hear (a
    /// heartbeat is checked with them), has listened without a break that its confirmations show:
    /// the later of `opened` and the beginning of the last run of confirmations answered in time.
    /// `None` while this replica takes itself for the leader and that run is over, or none began:
    /// no confirmation that left it [`Lead::Serving`] when recorded started within the grace, or
    /// one said definitely that it does not lead. So [`Lead::Lost`] is always `None` here, and so
    /// are confirmations that do come but take `confirmed_for` or longer each, which keep it
    /// [`Lead::Waiting`]. The next one in time begins a new run, so what is told after a break is
    /// later than what was told before it, also when nobody asked in between. A member that does
    /// not take itself for the leader is never `None`: its confirmations tell nothing.
    pub fn unbroken_since(&self, opened: Instant) -> Option<Instant> {
        let held = self.held();
        if self.0.view.believes_leader() && !held.run.is_some_and(|r| r.goes_on(self.0.grace)) {
            return None;
        }
        Some(held.run.map_or(opened, |r| r.began.max(opened)))
    }

    /// What this member may do from its own copy now, as a member that does not lead.
    pub fn follow(&self) -> Follow {
        match self.held().followed.map(|t| t.elapsed()) {
            Some(age) if age < self.0.confirmed_for => Follow::Fresh,
            Some(age) if age < self.0.grace => Follow::Behind,
            _ => Follow::Lost,
        }
    }

    /// Records a read index of the leader applied, asked at `at`. The latest start is kept: one
    /// that ends after a later one does not age it. One asked before this member's last
    /// confirmation as the leader is not recorded (that confirmation ended the follower half).
    fn record_read_index(&self, at: Instant) {
        let mut held = self.held();
        if held.at.is_some_and(|confirmed| confirmed >= at) {
            return;
        }
        held.followed = Some(held.followed.map_or(at, |t| t.max(at)));
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Confirmation> {
        self.0.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lead_of(&self, c: &Confirmation) -> Lead {
        if c.lost.is_some() || !self.0.view.believes_leader() {
            return Lead::Lost;
        }
        match c.at.map(|t| t.elapsed()) {
            Some(age) if age < self.0.confirmed_for => Lead::Serving,
            Some(age) if age < self.0.grace => Lead::Waiting,
            _ => Lead::Lost,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::collections::BTreeMap;
    use torngat_store::Store;
    use torngat_store::testnet::TestNet;

    async fn single(dir: &std::path::Path) -> Store {
        let net = TestNet::default();
        let store = Store::open(dir, 1, torngat_store::default_config(), net.factory(1))
            .await
            .unwrap();
        net.register(1, store.raft().clone());
        store
            .initialize(BTreeMap::from([(1, torngat_store::Node::default())]))
            .await
            .unwrap();
        store
            .raft()
            .wait(Some(Duration::from_secs(10)))
            .current_leader(1, "leader")
            .await
            .unwrap();
        store
    }

    /// The addresses of a controller are the IP address of its peer listener at the control,
    /// API and join ports.
    #[test]
    fn a_controller_is_reached_at_its_peer_address_on_the_ports() {
        let peer: SocketAddr = "192.0.2.7:7444".parse().unwrap();
        assert_eq!(
            control_address(peer, CONTROL_PORT),
            "192.0.2.7:7443".parse().unwrap()
        );
        assert_eq!(
            api_address(peer, API_PORT),
            "192.0.2.7:8443".parse().unwrap()
        );
        let v6: SocketAddr = "[2001:db8::7]:7444".parse().unwrap();
        assert_eq!(
            control_address(v6, CONTROL_PORT),
            "[2001:db8::7]:7443".parse().unwrap()
        );
        assert_eq!(
            join_address(v6, JOIN_PORT),
            "[2001:db8::7]:7444".parse().unwrap()
        );
        assert_eq!(
            join_address("192.0.2.7:7445".parse().unwrap(), JOIN_PORT),
            "192.0.2.7:7444".parse().unwrap()
        );
        assert_eq!((CONTROL_PORT, API_PORT, JOIN_PORT), (7443, 8443, 7444));
        assert_eq!(
            api_address(v6, PLATFORM_PORT),
            "[2001:db8::7]:8444".parse().unwrap()
        );
    }

    /// The single voter leads itself.
    #[tokio::test]
    async fn a_single_voter_leads_itself() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let leader = Leader::unnamed(store.clone());
        assert_eq!(leader.leading(), Leading::Me);
        store.shutdown().await.unwrap();
    }

    /// The leader as the current one: serving while confirmed within the bound, waiting after it,
    /// lost after the grace or on a definite answer, and serving again once confirmed.
    #[tokio::test]
    async fn the_leader_is_current_only_while_confirmed_lately() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_millis(200),
            Duration::from_millis(400),
        );
        assert_eq!(current.lead(), Lead::Lost, "never confirmed");
        let (before, after) = current.record(Instant::now(), &Ok(()));
        assert_eq!((before, after), (Lead::Lost, Lead::Serving));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(current.lead(), Lead::Waiting);
        // A late answer changes nothing at once.
        assert_eq!(
            current.record(Instant::now(), &Err(Unconfirmed::QuorumLate)),
            (Lead::Waiting, Lead::Waiting)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(current.lead(), Lead::Lost);
        current.record(Instant::now(), &Ok(()));
        assert_eq!(current.lead(), Lead::Serving);
        let definite = Err(Unconfirmed::NotLeader { leader: Some(2) });
        assert_eq!(
            current.record(Instant::now(), &definite),
            (Lead::Serving, Lead::Lost)
        );
        assert!(current.lost_since(Instant::now().checked_sub(Duration::from_secs(60)).unwrap()));
        store.shutdown().await.unwrap();
    }

    /// Lost only after the lead was held: never confirmed is not lost (nothing records yet);
    /// confirmed, then unconfirmed past the grace, or told definitely, is. What was recorded before
    /// `since` counts only once a confirmation since then is recorded, or past the grace.
    #[tokio::test]
    async fn only_a_lead_once_held_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let grace = Duration::from_millis(300);
        let current = Current::with_bounds(store.clone(), Duration::from_millis(100), grace);
        let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
        assert_eq!(current.lead(), Lead::Lost);
        assert!(!current.lost_since(long_ago), "never confirmed");
        current.record(Instant::now(), &Ok(()));
        assert!(!current.lost_since(long_ago));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(current.lead(), Lead::Waiting);
        assert!(!current.lost_since(long_ago), "within the grace");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(current.lost_since(long_ago), "past the grace");
        // Grown old before `since`: not lost until the grace from `since`, or a later loss.
        let since = Instant::now();
        assert!(!current.lost_since(since), "grown old before since");
        current.record(Instant::now(), &Ok(()));
        assert!(!current.lost_since(since), "confirmed since");
        tokio::time::sleep(grace + Duration::from_millis(50)).await;
        assert!(
            current.lost_since(since),
            "confirmed since, then past the grace"
        );
        let told = Current::new(store.clone());
        let told_at = Instant::now();
        told.record(told_at, &Err(Unconfirmed::NotLeader { leader: Some(2) }));
        assert!(told.lost_since(long_ago), "a definite answer");
        assert!(
            !told.lost_since(told_at + Duration::from_millis(5)),
            "a definite answer recorded before since"
        );
        store.shutdown().await.unwrap();
    }

    /// #262: a definite "not the leader" answer to a confirmation that started after a session
    /// opened ends it at once, not at the grace; one that started before it still waits.
    #[tokio::test]
    async fn a_definite_answer_to_a_confirmation_begun_after_the_session_ends_it_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::new(store.clone());
        // Explicit offsets: no two of these starts tie.
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let (confirmed, before, since, after, again) = (start, at(5), at(10), at(15), at(20));
        current.record(confirmed, &Ok(()));
        let definite = Err(Unconfirmed::NotLeader { leader: Some(2) });
        current.record(before, &definite);
        assert!(
            !current.lost_since(since),
            "begun before the session: deferred to the grace"
        );
        current.record(after, &definite);
        assert!(
            current.lost_since(since),
            "begun after the session: lost at once"
        );
        current.record(again, &Ok(()));
        assert!(!current.lost_since(since), "confirmed again: not lost");
        store.shutdown().await.unwrap();
    }

    /// #262: outcomes recorded out of order. A definite "not the leader" answer to a confirmation
    /// that started before the last success is recorded is ignored: it does not end the lead
    /// that success confirmed.
    #[tokio::test]
    async fn a_definite_answer_older_than_the_last_success_does_not_end_the_lead() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::new(store.clone());
        let newer = Instant::now();
        let older = newer.checked_sub(Duration::from_millis(10)).unwrap();
        let since = older.checked_sub(Duration::from_millis(10)).unwrap();
        current.record(newer, &Ok(()));
        let definite = Err(Unconfirmed::NotLeader { leader: Some(2) });
        assert_eq!(
            current.record(older, &definite),
            (Lead::Serving, Lead::Serving)
        );
        assert!(!current.told_not_leader());
        assert!(!current.lost_since(since));
        store.shutdown().await.unwrap();
    }

    /// #262: outcomes recorded out of order. A success of a confirmation that started before the
    /// last definite "not the leader" answer's does not clear that loss.
    #[tokio::test]
    async fn a_success_older_than_the_last_definite_answer_does_not_clear_the_loss() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::new(store.clone());
        let newer = Instant::now();
        let older = newer.checked_sub(Duration::from_millis(10)).unwrap();
        let since = older.checked_sub(Duration::from_millis(10)).unwrap();
        let definite = Err(Unconfirmed::NotLeader { leader: Some(2) });
        current.record(newer, &definite);
        assert_eq!(current.record(older, &Ok(())), (Lead::Lost, Lead::Lost));
        assert!(current.told_not_leader());
        assert!(current.lost_since(since));
        // One that started at or after it does.
        assert_eq!(current.record(newer, &Ok(())), (Lead::Lost, Lead::Serving));
        store.shutdown().await.unwrap();
    }

    /// A confirmation recorded after a later one does not age it: the latest start is kept.
    #[tokio::test]
    async fn an_older_confirmation_recorded_late_does_not_age_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            std::time::Duration::from_secs(3),
            std::time::Duration::from_secs(10),
        );
        let now = Instant::now();
        let old = now.checked_sub(std::time::Duration::from_secs(5)).unwrap();
        current.record(now, &Ok(()));
        assert_eq!(current.lead(), Lead::Serving);
        current.record(old, &Ok(()));
        assert_eq!(current.lead(), Lead::Serving, "still the newer start");
        store.shutdown().await.unwrap();
    }

    /// Q121: every state of the copy, every leading state (another leader with and without its
    /// API address) and both wants: only a fresh copy, no leader known and the current state
    /// wanted changes (to behind); everything else is served as it is.
    #[test]
    fn a_member_that_knows_no_leader_serves_nothing_current_from_its_copy() {
        let other = |api: Option<SocketAddr>| {
            Leading::Other(Known {
                id: 2,
                node: None,
                control: None,
                api,
                join: None,
            })
        };
        let api: SocketAddr = "192.0.2.7:8443".parse().unwrap();
        let mut cases = 0;
        for follow in [Follow::Fresh, Follow::Behind, Follow::Lost] {
            for leading in [Leading::Me, Leading::Nobody, other(None), other(Some(api))] {
                for wants in [Wants::SlightlyOld, Wants::Current] {
                    cases += 1;
                    let want = if (follow, &leading, wants)
                        == (Follow::Fresh, &Leading::Nobody, Wants::Current)
                    {
                        Follow::Behind
                    } else {
                        follow
                    };
                    assert_eq!(
                        follow.under(&leading, wants),
                        want,
                        "{follow:?} {leading:?} {wants:?}"
                    );
                }
            }
        }
        assert_eq!(cases, 24);
    }

    /// A store of one replica that knows no leader (not initialized): a member that does not lead.
    async fn no_leader(dir: &std::path::Path) -> Store {
        let net = TestNet::default();
        Store::open(dir, 1, torngat_store::default_config(), net.factory(1))
            .await
            .unwrap()
    }

    /// A read index of the leader that applies or fails as told, counting the requests.
    #[derive(Default)]
    struct Source {
        fail: std::sync::atomic::AtomicBool,
        asked: std::sync::atomic::AtomicUsize,
        /// How long an answer takes, in ms (30 at least), whatever the deadline.
        delay_ms: std::sync::atomic::AtomicU64,
    }

    impl ReadIndexed for Source {
        fn apply_read_index(
            &self,
            _deadline: tokio::time::Instant,
        ) -> Pin<Box<dyn Future<Output = Result<u64, ReadIndexError>> + Send + '_>> {
            use std::sync::atomic::Ordering::SeqCst;
            self.asked.fetch_add(1, SeqCst);
            let fail = self.fail.load(SeqCst);
            let delay = Duration::from_millis(self.delay_ms.load(SeqCst).max(30));
            Box::pin(async move {
                // As a leader's answer: not at once.
                tokio::time::sleep(delay).await;
                if fail { Err("no leader".into()) } else { Ok(1) }
            })
        }
    }

    /// #144 S2-8b: what listens through this member's calls has done so without a break since the
    /// later of its opening and the run of confirmations in time. The run goes on over late ones
    /// within the grace; a loss that began and ended while nobody asked gives a later time, and so
    /// does a definite answer; confirmations that come but each took too long to leave it
    /// serving (never [`Lead::Lost`]) end it.
    #[tokio::test]
    async fn a_break_of_the_confirmations_is_told_later() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let (prompt, grace) = (Duration::from_millis(500), Duration::from_secs(2));
        let current = Current::with_bounds(store.clone(), prompt, grace);
        let ago = |d: Duration| Instant::now().checked_sub(d).unwrap();
        let opened = Instant::now();
        assert_eq!(current.unbroken_since(opened), None, "never confirmed");
        current.record(Instant::now(), &Ok(()));
        let first = current.unbroken_since(opened).unwrap();
        assert!(first >= opened);
        let later = Instant::now() + Duration::from_secs(60);
        assert_eq!(current.unbroken_since(later), Some(later));
        // A run of confirmations, slow ones and a late one among them: one time throughout.
        for i in 0..12 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            match i % 3 {
                0 => current.record(Instant::now(), &Ok(())),
                1 => current.record(ago(Duration::from_millis(80)), &Ok(())),
                _ => current.record(Instant::now(), &Err(Unconfirmed::QuorumLate)),
            };
            assert_eq!(current.unbroken_since(opened), Some(first), "{i}");
        }
        // A loss nobody saw.
        tokio::time::sleep(grace + Duration::from_millis(50)).await;
        current.record(Instant::now(), &Ok(()));
        let second = current.unbroken_since(opened).unwrap();
        assert!(second > first, "a loss between two looks");
        // Each took too long: waiting, never lost, and yet no heartbeat is checked in time.
        let end = Instant::now() + grace + Duration::from_millis(100);
        while Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(100)).await;
            current.record(ago(prompt + Duration::from_millis(50)), &Ok(()));
            assert_ne!(current.lead(), Lead::Lost);
        }
        assert_eq!(current.unbroken_since(opened), None, "each took too long");
        current.record(Instant::now(), &Ok(()));
        let third = current.unbroken_since(opened).unwrap();
        assert!(third > second);
        // Told that it does not lead, and confirmed again at once.
        let not_leader = Err(Unconfirmed::NotLeader { leader: Some(2) });
        current.record(Instant::now(), &not_leader);
        assert_eq!(current.unbroken_since(opened), None, "told definitely");
        current.record(Instant::now(), &Ok(()));
        assert!(current.unbroken_since(opened).unwrap() > third);
        store.shutdown().await.unwrap();
        // A member that does not take itself for the leader: nothing is confirmed.
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::new(store.clone());
        assert_eq!(current.unbroken_since(opened), Some(opened));
        store.shutdown().await.unwrap();
    }

    /// The follower half (3.2 of the spec): fresh while a read index of the leader was applied,
    /// asked less than the bound ago; behind after it; lost after the grace, or never recorded. A
    /// read index recorded late does not age a newer one. Apart from the leader's half.
    #[tokio::test]
    async fn a_member_follows_while_it_applied_a_read_index_lately() {
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_millis(200),
            Duration::from_millis(400),
        );
        assert_eq!(current.follow(), Follow::Lost, "never recorded");
        current.record_read_index(Instant::now());
        assert_eq!(current.follow(), Follow::Fresh);
        assert_eq!(current.lead(), Lead::Lost, "the leader's half is apart");
        let old = Instant::now().checked_sub(Duration::from_secs(5)).unwrap();
        current.record_read_index(old);
        assert_eq!(current.follow(), Follow::Fresh, "still the newer start");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(current.follow(), Follow::Behind);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(current.follow(), Follow::Lost);
        current.record_read_index(Instant::now());
        assert_eq!(current.follow(), Follow::Fresh);
        store.shutdown().await.unwrap();
    }

    /// The recorder (Q40 a, Q91 a): on a member that does not lead it asks for a read index at
    /// each tick and records the ones applied, so the copy stays fresh; once they fail, it goes
    /// behind, then lost; applied again, fresh again.
    #[tokio::test]
    async fn the_recorder_keeps_a_member_fresh_while_read_indexes_apply() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_millis(300),
            Duration::from_millis(600),
        );
        let source = Arc::new(Source::default());
        assert!(current.read_from(source.clone()));
        let task = tokio::spawn(follow_leader(current.clone(), Duration::from_millis(50)));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(current.follow(), Follow::Fresh, "kept fresh past the bound");
        assert!(
            source.asked.load(SeqCst) >= 5,
            "{}",
            source.asked.load(SeqCst)
        );
        source.fail.store(true, SeqCst);
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(current.follow(), Follow::Behind);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(current.follow(), Follow::Lost);
        source.fail.store(false, SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(current.follow(), Follow::Fresh);
        task.abort();
        store.shutdown().await.unwrap();
    }

    /// Q102 a, `catch_up`: a fresh copy asks nothing; one behind asks one read index for any
    /// number of requests at once, and is fresh after it; one whose read index fails stays
    /// behind and says so; without a source it cannot catch up.
    #[tokio::test]
    async fn a_copy_behind_catches_up_once_for_many_requests() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_millis(300),
            Duration::from_millis(600),
        );
        assert!(matches!(
            current.catch_up().await,
            Err(CatchUpError::NoSource)
        ));
        let source = Arc::new(Source::default());
        assert!(current.read_from(source.clone()));
        assert!(!current.read_from(source.clone()), "set once");
        let all = catch_up_at_once(10, &current).await;
        assert!(all.iter().all(Result::is_ok), "{all:?}");
        assert_eq!(source.asked.load(SeqCst), 1, "one for all");
        assert_eq!(current.follow(), Follow::Fresh);
        current.catch_up().await.unwrap();
        assert_eq!(source.asked.load(SeqCst), 1, "fresh: nothing asked");
        tokio::time::sleep(Duration::from_millis(350)).await;
        source.fail.store(true, SeqCst);
        assert!(matches!(
            current.catch_up().await,
            Err(CatchUpError::ReadIndex(_))
        ));
        assert_eq!(current.follow(), Follow::Behind);
        source.fail.store(false, SeqCst);
        // A failure is shared for FOLLOW_EVERY after it ended.
        tokio::time::sleep(FOLLOW_EVERY).await;
        current.catch_up().await.unwrap();
        assert_eq!(current.follow(), Follow::Fresh);
        assert_eq!(source.asked.load(SeqCst), 3);
        store.shutdown().await.unwrap();
    }

    /// 7d, case 19 (the members' half): `read_index` asks the leader at each call, also while the
    /// copy is fresh (a read index asked before the call is never used), records what it applied
    /// as the recorder does, and answers the index applied; a failure records nothing. A source
    /// that makes no reads refuses `read_prefixes`.
    #[tokio::test]
    async fn a_read_index_is_asked_at_each_call_even_while_fresh() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_millis(300),
            Duration::from_millis(600),
        );
        assert!(matches!(
            current.read_index().await,
            Err(CatchUpError::NoSource)
        ));
        let source = Arc::new(Source::default());
        assert!(current.read_from(source.clone()));
        assert_eq!(current.read_index().await.unwrap(), 1);
        assert_eq!(current.follow(), Follow::Fresh);
        assert_eq!(current.read_index().await.unwrap(), 1);
        assert_eq!(source.asked.load(SeqCst), 2, "asked again though fresh");
        tokio::time::sleep(Duration::from_millis(350)).await;
        source.fail.store(true, SeqCst);
        assert!(current.read_index().await.is_err());
        assert_eq!(
            current.follow(),
            Follow::Behind,
            "a failure records nothing"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        assert!(matches!(
            current.read_prefixes(vec![], deadline).await,
            Err(CatchUpError::ReadIndex(_))
        ));
        store.shutdown().await.unwrap();
    }

    /// #144 7d, review round 2: a confirmation as the leader ends the follower half (a member
    /// that took over and is deposed soon after is not fresh as a follower on the strength of a
    /// read index it applied before it led), and a read index asked before that confirmation,
    /// applied after it, does not make it fresh again.
    #[tokio::test]
    async fn a_confirmation_as_the_leader_ends_the_follower_half() {
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        assert!(current.read_from(Arc::new(Source::default())));
        let before = Instant::now();
        current.read_index().await.unwrap();
        assert_eq!(current.follow(), Follow::Fresh);
        current.record(Instant::now(), &Ok(()));
        assert_eq!(
            current.follow(),
            Follow::Lost,
            "cleared by the leader's half"
        );
        current.record_read_index(before);
        assert_eq!(current.follow(), Follow::Lost, "asked before it led");
        current.read_index().await.unwrap();
        assert_eq!(current.follow(), Follow::Fresh, "asked after: fresh again");
        store.shutdown().await.unwrap();
    }

    /// #144 7d, review round 3: a confirmation as the leader that was asked before the read index
    /// recorded last (a slow one, started before it was deposed) leaves the follower half as it
    /// is: only a later one ends it.
    #[tokio::test]
    async fn an_older_confirmation_leaves_a_later_read_index() {
        let dir = tempfile::tempdir().unwrap();
        let store = no_leader(dir.path()).await;
        let current = Current::with_bounds(
            store.clone(),
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        assert!(current.read_from(Arc::new(Source::default())));
        let started = Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;
        current.read_index().await.unwrap();
        current.record(started, &Ok(()));
        assert_eq!(
            current.follow(),
            Follow::Fresh,
            "asked before the read index"
        );
        current.record(Instant::now(), &Ok(()));
        assert_eq!(current.follow(), Follow::Lost, "asked after it");
        store.shutdown().await.unwrap();
    }

    /// The bound of the tests below: wide margins, for a loaded machine.
    const BOUND: Duration = Duration::from_secs(1);
    const MARGIN: Duration = Duration::from_millis(500);

    /// A member with [`BOUND`], reading from a `Source` that answers after `delay_ms` and fails
    /// when `fail`.
    async fn bounded(
        dir: &std::path::Path,
        delay_ms: u64,
        fail: bool,
    ) -> (Store, Current, Arc<Source>) {
        use std::sync::atomic::Ordering::SeqCst;
        let store = no_leader(dir).await;
        let current = Current::with_bounds(store.clone(), BOUND, BOUND * 3);
        let source = Arc::new(Source::default());
        source.fail.store(fail, SeqCst);
        source.delay_ms.store(delay_ms, SeqCst);
        assert!(current.read_from(source.clone()));
        (store, current, source)
    }

    /// The fix of the first review (8d): requests that pile up behind a read index that fails
    /// share its failure. With a source that fails after most of the bound, ten requests at once
    /// ask once, and all are answered within about one bound of their call, not one bound each
    /// in turn.
    #[tokio::test]
    async fn requests_behind_a_failed_catch_up_share_its_failure() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let (store, current, source) = bounded(dir.path(), 700, true).await;
        let started = Instant::now();
        let all = catch_up_at_once(10, &current).await;
        let took = started.elapsed();
        assert!(
            all.iter()
                .all(|r| matches!(r, Err(CatchUpError::ReadIndex(_)))),
            "{all:?}"
        );
        assert_eq!(source.asked.load(SeqCst), 1, "one ask for all");
        assert!(took < BOUND + MARGIN, "{took:?}");
        store.shutdown().await.unwrap();
    }

    /// The fix of the second review (8d): while the leader refuses at once, requests that keep
    /// coming one after another ask about once a second, not at the round trip's rate: a failure
    /// is everyone's answer for `FOLLOW_EVERY` after it ended; after that, a request asks again.
    #[tokio::test]
    async fn a_failure_answers_every_request_for_a_second() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let (store, current, source) = bounded(dir.path(), 0, true).await;
        let started = Instant::now();
        while started.elapsed() < FOLLOW_EVERY / 2 {
            assert!(matches!(
                current.catch_up().await,
                Err(CatchUpError::ReadIndex(_))
            ));
        }
        assert_eq!(source.asked.load(SeqCst), 1, "one ask in half a second");
        tokio::time::sleep(FOLLOW_EVERY).await;
        assert!(current.catch_up().await.is_err());
        assert_eq!(source.asked.load(SeqCst), 2, "asked again after it");
        store.shutdown().await.unwrap();
    }

    /// A catch-up is bounded by `confirmed_for` whatever its source does: a source that ignores
    /// its deadline is cut at the bound, and a request that waits for another's catch-up waits
    /// at most the bound from its own call.
    #[tokio::test]
    async fn a_catch_up_is_answered_within_its_bound() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let (store, current, source) = bounded(dir.path(), 10_000, false).await;
        let started = Instant::now();
        let r = current.catch_up().await;
        assert!(matches!(r, Err(CatchUpError::TimedOut)), "{r:?}");
        let took = started.elapsed();
        assert!(took >= BOUND && took < BOUND + MARGIN, "{took:?}");
        // Another catch-up under way for longer than the bound: this one does not wait for it.
        let (taken, rx) = tokio::sync::oneshot::channel();
        let holder = tokio::spawn({
            let current = current.clone();
            async move {
                let _held = current.0.catching.lock().await;
                let _ = taken.send(());
                tokio::time::sleep(BOUND * 3).await;
            }
        });
        rx.await.unwrap();
        let started = Instant::now();
        let r = current.catch_up().await;
        assert!(matches!(r, Err(CatchUpError::TimedOut)), "{r:?}");
        let took = started.elapsed();
        assert!(took >= BOUND && took < BOUND + MARGIN, "{took:?}");
        holder.await.unwrap();
        assert_eq!(source.asked.load(SeqCst), 1);
        store.shutdown().await.unwrap();
    }

    /// The fix of the second review (8d): a request that must make its own attempt, after the one
    /// it waited for ended without an answer (its request cancelled late), makes it within its
    /// own bound, counted from its call: answered within one bound, not the rest of the other's
    /// wait plus a bound of its own.
    #[tokio::test]
    async fn a_request_s_own_attempt_ends_at_its_own_bound() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let (store, current, source) = bounded(dir.path(), 10_000, false).await;
        let first = tokio::spawn({
            let current = current.clone();
            async move { current.catch_up().await }
        });
        // The first one asks; the second one waits for it.
        while source.asked.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let started = Instant::now();
        let second = tokio::spawn({
            let current = current.clone();
            async move { current.catch_up().await }
        });
        tokio::time::sleep(BOUND * 9 / 10).await;
        first.abort();
        let r = second.await.unwrap();
        let took = started.elapsed();
        assert!(matches!(r, Err(CatchUpError::TimedOut)), "{r:?}");
        assert_eq!(source.asked.load(SeqCst), 2, "its own attempt");
        assert!(took < BOUND + MARGIN, "{took:?}");
        store.shutdown().await.unwrap();
    }

    /// `n` catch-ups of `current` at once.
    async fn catch_up_at_once(n: usize, current: &Current) -> Vec<Result<(), CatchUpError>> {
        let tasks: Vec<_> = (0..n)
            .map(|_| {
                let c = current.clone();
                tokio::spawn(async move { c.catch_up().await })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        out
    }

    /// A replica that takes itself for the leader asks no read index (its half is the leader's).
    #[tokio::test]
    async fn the_leader_asks_itself_no_read_index() {
        use std::sync::atomic::Ordering::SeqCst;
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let current = Current::new(store.clone());
        let source = Arc::new(Source::default());
        assert!(current.read_from(source.clone()));
        let task = tokio::spawn(follow_leader(current.clone(), Duration::from_millis(20)));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(source.asked.load(SeqCst), 0);
        assert_eq!(current.follow(), Follow::Lost);
        task.abort();
        store.shutdown().await.unwrap();
    }
}
