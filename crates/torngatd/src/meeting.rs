//! The meeting rule (#234, PR 10c): what happens when a controller forced to run alone by
//! `torngatd recover-store` and the voters of the membership its recovery replaced meet again.
//! Owner's decision (point 15 a): the old side wins only if its leader has led since before the
//! recovery (the forced controller then stops for good, [`crate::recover`]'s phase `void`);
//! otherwise the old voters leave, are wiped and rejoin as new members. One cluster either way.
//!
//! - [`Watch`]: what one replica knows of its leaders, kept in memory for the whole process: the
//!   last time a working leader was confirmed (a read behind the leader's read index, which a
//!   quorum confirms; sampled every [`Timing::sample`]), and since when this replica has led
//!   without a break in its current term.
//! - [`Guard`] (the leave guard, on every member): an instruction that ends this member's
//!   membership (a leave of its id, a join of a later id) is acted on only when its own replica
//!   agrees (its record `removing` or `removed` at its last read behind the leader, or it is
//!   not in its replica's committed membership: not a voter for a controller, not a voter nor a
//!   learner for a member that does not vote), or its replica has had no working leader for
//!   [`Timing::no_leader`], counted from the process start. Otherwise it is refused and tried
//!   again.
//! - [`OldVoter`] (on every controller's peer listener): the answer to `Cluster.Recovered`
//!   ([`decide`]); a voter that answers `left` writes its leave first, and never answers otherwise
//!   again.
//! - [`lineage`] (on every controller): reads the recovery record. On the forced controller,
//!   while it leads and the record is active, it calls every old voter still `waiting`, every
//!   [`Timing::round`] (every [`Timing::slow_round`] after [`Timing::slow_after`]); the first
//!   round runs before the controller serves any node. One `refused` makes the record `void`. On
//!   any controller of the forced lineage, a void record makes it stand down: `recover.json` phase
//!   `void` is written and the run ends.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use openraft::async_runtime::WatchReceiver;
use tokio::time::Instant;
use torngat_api::node::MemberState;
use torngat_members::recovery::{OldVoterState, Recovery, RecoveryState, RefusedBy};
use torngat_peer::Wired;
use torngat_peer::recovered::{Answer, Meeting, Told};
use torngat_store::NodeId;

use crate::{Res, member};

/// The rule's durations. [`Timing::DEFAULT`] is production's (spec §6.2, proposed starting values,
/// not owner decisions); tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timing {
    /// How often a replica checks that it has a working leader.
    pub sample: Duration,
    /// How long without a working leader before a member leaves when told (or answers `left`),
    /// and the margin a leader must have led by beyond the recovery's age to refuse it.
    pub no_leader: Duration,
    /// How often the forced controller calls the old voters, then after `slow_after`.
    pub round: Duration,
    pub slow_round: Duration,
    pub slow_after: Duration,
    /// The bound of the first round, before the controller serves any node.
    pub first_round: Duration,
    /// The bound of one call to an old voter.
    pub call: Duration,
}

impl Timing {
    /// Tests: the same rule in about a second.
    #[cfg(test)]
    pub(crate) const QUICK: Timing = Timing {
        sample: Duration::from_millis(100),
        no_leader: Duration::from_secs(1),
        round: Duration::from_millis(200),
        slow_round: Duration::from_millis(500),
        slow_after: Duration::from_secs(600),
        first_round: Duration::from_secs(10),
        call: Duration::from_secs(8),
    };

    pub(crate) const DEFAULT: Timing = Timing {
        sample: Duration::from_secs(10),
        no_leader: Duration::from_secs(60),
        round: Duration::from_secs(10),
        slow_round: Duration::from_secs(60),
        slow_after: Duration::from_secs(600),
        first_round: Duration::from_secs(10),
        call: Duration::from_secs(8),
    };
}

/// What one replica knows of its leaders ([`Watch::start`]).
#[derive(Debug)]
pub(crate) struct Watch {
    wired: Arc<Wired>,
    timing: Timing,
    /// The process start: "no working leader" is counted from here at the latest.
    started: Instant,
    /// The last time a working leader was confirmed.
    working: Mutex<Option<Instant>>,
    /// The term this replica leads in, and since when it has led in it, without a break.
    led: Mutex<Option<(u64, Instant)>>,
    /// The members whose record was `removing` or `removed` at the last confirmed read.
    ended: Mutex<std::collections::BTreeSet<NodeId>>,
}

/// What a replica is now, confirmed ([`Watch::now`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Now {
    /// It leads, a quorum confirmed it now, and has led for this long without a break.
    Leads(Duration),
    /// It follows a working leader.
    Follows(NodeId),
    /// No working leader now, for this long (counted from the process start at the latest).
    NoLeader(Duration),
}

impl Watch {
    /// Starts watching `wired`'s replica: its leadership as Raft's metrics show it, and a check of
    /// a working leader every [`Timing::sample`]. Both end once the store has closed.
    pub(crate) fn start(wired: Arc<Wired>, started: Instant, timing: Timing) -> Arc<Self> {
        let watch = Arc::new(Self {
            wired,
            timing,
            started,
            working: Mutex::default(),
            led: Mutex::default(),
            ended: Mutex::default(),
        });
        let w = watch.clone();
        tokio::spawn(async move {
            let mut metrics = w.wired.store.raft().metrics();
            loop {
                w.see_leadership();
                if metrics.changed().await.is_err() {
                    return;
                }
            }
        });
        let w = Arc::downgrade(&watch);
        tokio::spawn(async move {
            loop {
                let Some(w) = w.upgrade() else { return };
                if let Err(torngat_peer::read::ReadError::Store(
                    torngat_store::StoreError::Closed,
                )) = w.confirm().await
                {
                    return;
                }
                let every = w.timing.sample;
                drop(w);
                tokio::time::sleep(every).await;
            }
        });
        watch
    }

    /// Notes this replica's leadership from Raft's metrics: since when it leads in its term.
    fn see_leadership(&self) {
        let (leads, term) = {
            let m = self.wired.store.raft().metrics();
            let m = m.borrow_watched();
            (
                m.current_leader == Some(self.wired.store.id()) && m.state.is_leader(),
                m.current_term,
            )
        };
        let mut led = self.led.lock().unwrap_or_else(PoisonError::into_inner);
        match (*led, leads) {
            (Some((t, _)), true) if t == term => {}
            (_, true) => *led = Some((term, Instant::now())),
            (_, false) => *led = None,
        }
    }

    /// A read behind the leader's read index, now: a working leader if it is made, and the member
    /// records as that read gives them (the members whose membership ended there).
    async fn confirm(&self) -> Result<(), torngat_peer::read::ReadError> {
        let read = crate::linearized(&self.wired).await?;
        *self.working.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        let rows = torngat_members::records_prefix()
            .ok()
            .and_then(|p| read.read_prefixes(&[p]).ok());
        if let Some((rows, _)) = rows {
            let members = torngat_members::Members::from_rows(rows);
            *self.ended.lock().unwrap_or_else(PoisonError::into_inner) = members
                .records()
                .filter(|(_, r)| matches!(r.state, MemberState::Removing | MemberState::Removed))
                .map(|(id, _)| id)
                .collect();
        }
        Ok(())
    }

    /// How long this replica has had no working leader, as last sampled.
    pub(crate) fn without_leader(&self) -> Duration {
        let last = *self.working.lock().unwrap_or_else(PoisonError::into_inner);
        Instant::now().saturating_duration_since(last.unwrap_or(self.started).max(self.started))
    }

    /// What this replica is now, confirmed by a read behind the leader's read index made now.
    pub(crate) async fn now(&self) -> Now {
        if self.confirm().await.is_err() {
            return Now::NoLeader(self.without_leader());
        }
        self.see_leadership();
        let store = &self.wired.store;
        let led = *self.led.lock().unwrap_or_else(PoisonError::into_inner);
        match (store.known_leader(), led) {
            (Some(l), Some((_, since))) if l == store.id() => {
                Now::Leads(Instant::now().saturating_duration_since(since))
            }
            (Some(l), _) if l != store.id() => Now::Follows(l),
            // Confirmed, but the metrics moved meanwhile: not an answer to act on.
            _ => Now::NoLeader(self.without_leader()),
        }
    }
}

/// An old voter's answer to a forced controller whose recovery is `age` old, from what it is now
/// (spec §6.2 c): it alone decides. A leader confirmed now refuses only if it has led for longer
/// than `age` plus `no_leader`; a leader for a shorter time leaves, as a voter without a working
/// leader for `no_leader` or more; one without a working leader for less waits.
pub(crate) fn decide(now: Now, age: Duration, no_leader: Duration) -> Answer {
    match now {
        Now::Follows(l) => Answer::Follows(Some(l)),
        Now::Leads(led) if led > age.saturating_add(no_leader) => Answer::Refused,
        Now::Leads(_) => Answer::Left,
        Now::NoLeader(d) if d >= no_leader => Answer::Left,
        Now::NoLeader(_) => Answer::Wait,
    }
}

/// The leave guard of one member ([`Guard::allows`]): its replica's [`Watch`] once its store runs.
#[derive(Debug, Clone)]
pub(crate) struct Guard {
    started: Instant,
    timing: Timing,
    replica: Arc<Mutex<Option<Arc<Watch>>>>,
}

impl Guard {
    /// The guard of a process started at `started`, with no replica yet.
    pub(crate) fn new(started: Instant, timing: Timing) -> Self {
        Self {
            started,
            timing,
            replica: Arc::default(),
        }
    }

    /// Tests: a guard with no replica whose process started [`Timing::QUICK`]'s `no_leader` ago:
    /// it allows every leave (for tests of what a leave does, not of the guard).
    #[cfg(test)]
    pub(crate) fn open() -> Self {
        let t = Timing::QUICK;
        let now = Instant::now();
        Self::new(now.checked_sub(t.no_leader).unwrap_or(now), t)
    }

    /// Watches `wired`, its replica from now on ([`Watch::start`], from the process start).
    pub(crate) fn follow(&self, wired: Arc<Wired>) -> Arc<Watch> {
        let watch = Watch::start(wired, self.started, self.timing);
        *self.replica.lock().unwrap_or_else(PoisonError::into_inner) = Some(watch.clone());
        watch
    }

    /// Whether member `id` may act on an instruction that ends its membership: its own replica
    /// agrees (its record `removing` or `removed` at the last read behind the leader, or it is
    /// out of the committed membership: not a voter when `votes`, in it neither as a voter nor as
    /// a learner otherwise), or its
    /// replica has had no working leader for [`Timing::no_leader`] (from the process start at the
    /// latest; a member without a replica counts from there). `Err`: why not, to be tried again.
    pub(crate) fn allows(&self, id: NodeId, votes: bool) -> Result<(), Held> {
        let replica = self
            .replica
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let without = match &replica {
            Some(w) => {
                if confirms(w, id, votes) {
                    return Ok(());
                }
                w.without_leader()
            }
            None => Instant::now().saturating_duration_since(self.started),
        };
        if without >= self.timing.no_leader {
            return Ok(());
        }
        Err(Held(format!(
            "this member's own copy of the store still holds it as a member and has had a working \
             leader {}s ago (a member leaves on an instruction its copy does not confirm only \
             after {}s without one): not acted on, tried again",
            without.as_secs(),
            self.timing.no_leader.as_secs()
        )))
    }

    /// How long before an instruction that failed with `e` is tried again: a leave the guard held
    /// back at its replica's next check ([`Timing::sample`]), any other failure after `other`.
    pub(crate) fn retry_after(
        &self,
        e: &(dyn std::error::Error + Send + Sync + 'static),
        other: Duration,
    ) -> Duration {
        if e.is::<Held>() {
            self.timing.sample
        } else {
            other
        }
    }
}

/// A leave the guard held back ([`Guard::allows`]): why. Tried again ([`Guard::retry_after`]).
#[derive(Debug)]
pub(crate) struct Held(String);

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Held {}

/// Whether `w`'s replica says that member `id`'s membership is over: its own record was
/// `removing` or `removed` at the last read behind the leader's read index, or it is out of the
/// replica's committed membership, when that has voters (`votes`: not a voter; otherwise: neither
/// a voter nor a learner).
fn confirms(w: &Watch, id: NodeId, votes: bool) -> bool {
    if w.ended
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&id)
    {
        return true;
    }
    let m = w.wired.store.raft().metrics();
    let m = m.borrow_watched();
    let committed = m.committed_membership_config.membership();
    // A replica that has committed no membership yet (it knows no voter) confirms nothing.
    if committed.voter_ids().next().is_none() {
        return false;
    }
    let voter = committed.voter_ids().any(|v| v == id);
    if votes {
        !voter
    } else {
        !voter && committed.get_node(&id).is_none()
    }
}

/// A controller's answer to the meeting rule's call ([`OldVoter::meeting`]).
pub(crate) struct OldVoter {
    watch: Arc<Watch>,
    data: PathBuf,
    timing: Timing,
    /// Set once it answered `left`: told to its run, which ends (`torngatd` restarts as a plain
    /// node, wiped at its start).
    left: tokio::sync::watch::Sender<bool>,
    /// One answer at a time.
    answering: tokio::sync::Mutex<()>,
}

impl OldVoter {
    pub(crate) fn new(
        watch: Arc<Watch>,
        data: PathBuf,
        timing: Timing,
        left: tokio::sync::watch::Sender<bool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            watch,
            data,
            timing,
            left,
            answering: tokio::sync::Mutex::new(()),
        })
    }

    /// The answer for its peer listener.
    pub(crate) fn meeting(self: &Arc<Self>) -> Meeting {
        let me = self.clone();
        Arc::new(move |told| {
            let me = me.clone();
            Box::pin(async move { me.answer(told).await })
        })
    }

    async fn answer(&self, told: Told) -> Answer {
        let _one = self.answering.lock().await;
        if *self.left.borrow() {
            return Answer::Left;
        }
        let now = self.watch.now().await;
        let mut answer = decide(now, told.age, self.timing.no_leader);
        if answer == Answer::Left {
            match member::leave_as_controller(&self.data) {
                Ok(()) => {
                    let _ = self.left.send(true);
                }
                Err(e) => {
                    tracing::error!(error = %e, caller = told.caller,
                        "told by a controller recovered alone that it replaced this membership, \
                         and cannot leave: asked again");
                    answer = Answer::Wait;
                }
            }
        }
        tracing::warn!(caller = told.caller, generation = told.generation,
            forced = %told.forced, age_s = told.age.as_secs(), ?now, ?answer,
            "a controller recovered alone (`torngatd recover-store`) says it replaced this \
             membership");
        answer
    }
}

/// Where a controller that stood down sends nodes: the old leader that refused the recovery.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pointed {
    pub id: NodeId,
    pub node: torngat_api::Name,
    /// Its control endpoint, from its peer address in the recovery record; `None` without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<std::net::SocketAddr>,
}

impl Pointed {
    /// The old leader a void record names.
    fn of(r: &Recovery) -> Option<Self> {
        let by = r.refused_by.as_ref()?;
        let address = r
            .old_voters
            .iter()
            .find(|v| v.id == by.id)
            .and_then(|v| v.address);
        Some(Self {
            id: by.id,
            node: by.node.clone(),
            control: address
                .map(|a| torngat_members::control_address(a, torngat_members::CONTROL_PORT)),
        })
    }
}

/// [`Round::Void`] of a void record.
fn void(r: Recovery) -> Res<Round> {
    let p = Pointed::of(&r).ok_or("a void recovery record that names no leader")?;
    Ok(Round::Void(r.forced, p))
}

/// What one round found ([`round`]).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Round {
    /// Go on (asked again later, or nothing to ask).
    On,
    /// The recovery record is void (its forced position, the leader that refused): this controller
    /// stands down.
    Void(torngat_store::LogPosition, Pointed),
}

/// What a forced controller does with the answers of one round, in the record's order: one
/// `refused` makes the record void, naming the first voter that refused; `left` marks that
/// voter; anything else changes nothing.
pub(crate) fn settle(r: &mut Recovery, answers: &[(NodeId, Answer)]) -> bool {
    let mut changed = false;
    for (id, a) in answers {
        if *a == Answer::Left
            && let Some(v) = r.old_voters.iter_mut().find(|v| v.id == *id)
            && v.state != OldVoterState::Left
        {
            v.state = OldVoterState::Left;
            changed = true;
        }
    }
    let refused = answers.iter().find(|(_, a)| *a == Answer::Refused);
    if let Some((id, _)) = refused
        && r.state == RecoveryState::Active
        && let Some(v) = r.old_voters.iter().find(|v| v.id == *id)
    {
        r.state = RecoveryState::Void;
        r.refused_by = Some(RefusedBy {
            id: v.id,
            node: v.node.clone(),
        });
        changed = true;
    }
    changed
}

/// One round on controller `m` of `wired`'s store: the recovery record read behind the leader's
/// read index (no read, no leader: nothing done); void: [`Round::Void`]. Active, of this
/// controller, while it leads: every old voter still `waiting` with an address is called, and the
/// answers settled through Raft ([`settle`]).
pub(crate) async fn round(wired: &Wired, m: &member::MemberConfig, timing: Timing) -> Res<Round> {
    let key = torngat_members::recovery::recovery_key()?;
    let read = match crate::linearized(wired).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "no read behind a leader: the recovery record not read");
            return Ok(Round::On);
        }
    };
    let Some(v) = read.get(&key)? else {
        return Ok(Round::On);
    };
    let r = torngat_members::recovery::decode_recovery(&v.value)
        .map_err(|_| format!("{key}: a recovery record this release does not read"))?;
    if r.state == RecoveryState::Void {
        return void(r);
    }
    if r.id != m.id || !wired.store.believes_leader() {
        return Ok(Round::On);
    }
    let age = (time::OffsetDateTime::now_utc() - r.time)
        .try_into()
        .unwrap_or(Duration::ZERO);
    // Called together: one that does not answer delays no other.
    let mut calls = tokio::task::JoinSet::new();
    for (i, v) in r.old_voters.iter().enumerate() {
        let (OldVoterState::Waiting, Some(address)) = (v.state, v.address) else {
            continue;
        };
        let to = torngat_peer::Member {
            id: v.id,
            node: v.node.clone(),
            address,
            spki_sha256: v.spki_sha256.clone(),
            kind: torngat_peer::Kind::Controller,
            removed: false,
        };
        let (dialer, generation, forced) = (wired.dialer.clone(), r.generation, r.forced);
        calls.spawn(async move {
            let a =
                torngat_peer::recovered::tell(&dialer, &to, generation, forced, age, timing.call)
                    .await;
            (i, to, a)
        });
    }
    let mut answers = Vec::new();
    while let Some(Ok((i, to, a))) = calls.join_next().await {
        match a {
            Ok(a) => {
                tracing::info!(member = to.id, node = %to.node, answer = ?a,
                    "an old voter answered this recovered controller");
                answers.push((i, to.id, a));
            }
            Err(e) => tracing::debug!(member = to.id, error = %e,
                "an old voter did not answer this recovered controller: asked again"),
        }
    }
    // In the record's order, so that the voter named by a void record does not depend on timing.
    answers.sort_by_key(|(i, ..)| *i);
    let answers: Vec<_> = answers.into_iter().map(|(_, id, a)| (id, a)).collect();
    let updated = torngat_members::recovery::update_recovery(&wired.store, r.generation, |r| {
        settle(r, &answers)
    })
    .await?;
    match updated {
        Some(r) if r.state == RecoveryState::Void => void(r),
        _ => Ok(Round::On),
    }
}

/// [`round`] on controller `m` for the whole run, every [`Timing::round`] (every
/// [`Timing::slow_round`] after [`Timing::slow_after`]); `first` is told once the first round is
/// done. Ends, with why, once the recovery record is void: `recover.json` phase `void` written
/// first (the run then ends, and `torngatd run` starts only the controller that stood down). A
/// failed round is logged and tried again.
pub(crate) async fn lineage(
    wired: Arc<Wired>,
    data: PathBuf,
    m: member::MemberConfig,
    timing: Timing,
    first: tokio::sync::oneshot::Sender<()>,
) -> Res<&'static str> {
    let start = Instant::now();
    let mut first = Some(first);
    loop {
        if first.is_some() {
            // The first round waits for a leader (the forced controller elects itself at once).
            let _ =
                tokio::time::timeout(timing.first_round, crate::leader_known(&wired.store)).await;
        }
        match round(&wired, &m, timing).await {
            Ok(Round::On) => {}
            Ok(Round::Void(forced, p)) => {
                crate::recover::write_void(&data, &m, forced, &p)?;
                tracing::error!(leader = p.id, node = %p.node, control = ?p.control,
                    "the recovery of this store was refused by the leader of the controllers it \
                     replaced, which led since before it: this controller stands down for good \
                     (it serves no store and no API, and sends nodes to that leader)");
                return Ok("this controller stood down: its store's recovery was refused");
            }
            Err(e) => tracing::warn!(error = %e, "cannot read or settle the recovery record"),
        }
        if let Some(f) = first.take() {
            let _ = f.send(());
        }
        let every = if start.elapsed() < timing.slow_after {
            timing.round
        } else {
            timing.slow_round
        };
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests;
