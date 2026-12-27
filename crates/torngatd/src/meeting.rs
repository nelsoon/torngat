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
//!   no longer in its replica's committed membership after it was seen there: not a voter for a
//!   controller, not a voter nor a learner for a member that does not vote), or a voter of its
//!   committed membership refuses its key as a removed member's: the leader at its read, or, when
//!   no read was made, the one voter it asks at that sample (Q10-2 a′, [`Watch::probe`]). Each is
//!   a fact no later state undoes (but for a standby re-added under the same id: [`Seen`]), kept
//!   for good once recorded (S1-6b, B1).
//!   Otherwise it is refused and tried again. Since #144 step 1, S1-6b (owner's decision Q6 a,
//!   2026-12-10), a replica without a working leader for [`Timing::no_leader`] no longer allows
//!   it: an old standby of a forced recovery, or a voter the recovered controller never called,
//!   keeps its copy until `torngatd member reset`. What allows it is the evidence the program
//!   records before it tells the agent ([`crate::kept::Evidence`]).
//! - [`OldVoter`] (on every controller's peer listener): the answer to `Cluster.Recovered`
//!   ([`decide`]); a voter that answers `left` writes its leave first, and never answers otherwise
//!   again.
//! - [`Watch::ask`] (on every member, #141): after a sample with no working leader, one round of
//!   `Cluster.Leader` to the voters this replica knows ([`torngat_peer::leader`]); a leader a
//!   majority of them name, which its records do not hold, is introduced to its listeners. After
//!   [`Timing::no_leader`] without a working leader and no agreed leader, once its replica has seen
//!   its own id in its committed membership (Q280 b: a joining member reports nothing), the round
//!   of the last failed sample decides the report ([`Watch::report`], Q273 b); a sample that made
//!   none reports nothing. Some voter named a leader, none gave an answer it can use, or none
//!   could be asked: the member cannot catch up by itself, logged at error once a minute. Every
//!   answer `NONE`: the cluster has no leader, logged at warn. [`naming`] (on every controller's
//!   peer listener) answers the call.
//! - [`lineage`] (on every controller): reads the recovery record. On the forced controller,
//!   while it leads and the record is active, it calls every old voter still `waiting`, every
//!   [`Timing::round`] (every [`Timing::slow_round`] after [`Timing::slow_after`]); the first
//!   round runs before the controller serves any node. One `refused` makes the record `void`. On
//!   any controller of the forced lineage, a void record makes it stand down: `recover.json` phase
//!   `void` is written and the run ends.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use openraft::async_runtime::WatchReceiver;
use tokio::time::Instant;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::Record;
use torngat_members::recovery::{OldVoterState, Recovery, RecoveryState, RefusedBy};
use torngat_peer::Wired;
use torngat_peer::leader::{Named, Said, Taken, Tally};
use torngat_peer::recovered::{Answer, Failure, Followed, Meeting, Recorded, Told};
use torngat_store::NodeId;

use crate::kept::Evidence;
use crate::{Res, member};

/// The rule's durations. [`Timing::DEFAULT`] is production's (spec §6.2, proposed starting values,
/// not owner decisions); tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Timing {
    /// How often a replica checks that it has a working leader.
    pub sample: Duration,
    /// How long without a working leader before an old voter answers `left` to a controller
    /// recovered alone, and the margin a leader must have led by beyond the recovery's age to
    /// refuse it. (Before S1-6b, also how long before a member told to leave left without its
    /// replica's agreement.)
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

    /// Production's values. What they must keep ([`Timing::holds`], tested):
    /// - `no_leader` is many election timeouts (openraft elects within about a second), so that
    ///   an election is never taken for a minute without a leader, and it is the margin a refusing
    ///   leader must have led by beyond the recovery's age, so a clock step smaller than it never
    ///   turns a refusal into a leave or back;
    /// - `sample` is at most a third of `no_leader`: a working leader is confirmed several times
    ///   within the margin (about twice when members take connections and never answer, as a
    ///   sample then lasts longer), and a held leave is tried again at that pace;
    /// - `call` is below `round` and below `first_round`: one round's calls end before the next
    ///   round starts, and an answer can arrive within the first round. A round can make two
    ///   stages of calls (the old voters, then the leaders they place: up to about 16 s), and the
    ///   services wait at most `first_round` for the first;
    /// - `round` is at most `slow_round`, and `slow_round` at most `no_leader`: an old voter that
    ///   comes back is called within a minute.
    pub(crate) const DEFAULT: Timing = Timing {
        sample: Duration::from_secs(10),
        no_leader: Duration::from_secs(60),
        round: Duration::from_secs(10),
        slow_round: Duration::from_secs(60),
        slow_after: Duration::from_secs(600),
        first_round: Duration::from_secs(10),
        call: Duration::from_secs(8),
    };

    /// Whether these durations keep what [`Timing::DEFAULT`] says they must.
    #[cfg(test)]
    pub(crate) fn holds(&self) -> bool {
        self.sample.saturating_mul(3) <= self.no_leader
            && self.call < self.round
            && self.call <= self.first_round
            && self.round <= self.slow_round
            && self.slow_round <= self.no_leader
    }
}

/// What one replica knows of its leaders ([`Watch::start`]).
#[derive(Debug)]
pub(crate) struct Watch {
    wired: Arc<Wired>,
    timing: Timing,
    /// The later of the process start and this watch's start (a standby's replica started again):
    /// "no working leader" is counted from here at the latest.
    started: Instant,
    /// The last time a working leader was confirmed.
    working: Mutex<Option<Instant>>,
    /// The term this replica leads in, and since when it has led in it, without a break.
    led: Mutex<Option<(u64, Instant)>>,
    /// The member records as the last confirmed read gave them, each with the key pinned for it
    /// ([`records_of`]).
    records: Mutex<BTreeMap<NodeId, Record>>,
    /// Set for good once a voter refused this replica's member as removed (the leader at a read,
    /// or the voter a probe asked): a key pinned for a removed record of its node, the member's own
    /// (the gate's rule), and a removed record never comes back. Never cleared.
    refused: std::sync::atomic::AtomicBool,
    /// How many probes this watch has made: the next voter asked ([`Watch::probe`]).
    probes: std::sync::atomic::AtomicUsize,
    /// The members this replica has seen in its committed membership ([`Watch::see_membership`]).
    seen: Mutex<Seen>,
    /// What its rounds of `Cluster.Leader` gave ([`Watch::ask`]).
    rounds: Mutex<Rounds>,
    /// How many times it logged that it cannot catch up ([`Watch::tell_stuck`]; tests).
    stuck_lines: std::sync::atomic::AtomicUsize,
    /// How many times it logged that the controllers it reaches have no leader (tests).
    no_leader_lines: std::sync::atomic::AtomicUsize,
    /// The text of the last line saying that it cannot catch up (tests).
    last_stuck_line: Mutex<Option<&'static str>>,
}

/// Why a member cannot catch up by itself (#141, Q273 b), from the last round's answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stuck {
    /// Some voter it knows named a leader, but no majority agreed on one, or the one agreed on
    /// was dropped.
    Named,
    /// Voters were asked, and none gave an answer it can use.
    Unanswered,
    /// No voter could be asked: none it knows is askable, or its records cannot be read.
    Unasked,
}

/// What the rounds of a replica without a working leader say for its report (#141, Q273 b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Report {
    /// It cannot catch up by itself.
    Stuck(Stuck),
    /// Every voter that answered has no leader: nothing to catch up to.
    NoLeader,
}

/// The warn line of [`Report::NoLeader`].
const NO_LEADER_LINE: &str = "the controllers this member reaches have no leader";
/// The error line of [`Stuck::Named`].
const NAMED_LINE: &str = "no leader a majority of the controllers this member knows name could \
     be taken: it cannot catch up by itself; see the admin guide, 'A controller that was away too \
     long'";
/// The error line of [`Stuck::Unanswered`].
const UNANSWERED_LINE: &str = "no controller this member knows gave an answer it can use: it \
     cannot catch up by itself; check the network to the controllers it knows first, then see the \
     admin guide, 'A controller that was away too long'";
/// The error line of [`Stuck::Unasked`].
const UNASKED_LINE: &str = "this member has no controller it knows that it can ask, or cannot \
     read its records: it cannot catch up by itself; see the admin guide, 'A controller that was \
     away too long'";

/// What the last sample's round of `Cluster.Leader` was (#141, [`Watch::ask`]).
#[derive(Debug, Default)]
enum Last {
    /// No round since the last read made: that read was made, or the sample's read failed for
    /// another cause than a leader (a store error, no randomness, a member not asked), or this
    /// replica is noted refused, or the round was made before this replica saw its own id in its
    /// committed membership (Q280 b). Nothing to report.
    #[default]
    None,
    /// A round was due, and no voter could be asked ([`Stuck::Unasked`]).
    Unasked,
    /// The round made.
    Made(Tally),
}

impl Last {
    /// What this round says for [`Watch::report`], once one is due.
    fn report(&self) -> Option<Report> {
        Some(match self {
            Last::None => return None,
            Last::Unasked => Report::Stuck(Stuck::Unasked),
            Last::Made(t) if t.no_leader => Report::NoLeader,
            Last::Made(t) if t.answered > 0 => Report::Stuck(Stuck::Named),
            Last::Made(_) => Report::Stuck(Stuck::Unanswered),
        })
    }
}

/// What a replica's rounds of `Cluster.Leader` gave (#141, [`Watch::ask`]).
#[derive(Debug, Default)]
struct Rounds {
    /// When a round last agreed on a leader, known here or introduced.
    agreed: Option<Instant>,
    /// The last failed sample's round; a report is made only from it ([`Watch::report`]).
    last: Last,
    /// The lines already logged, at most once per [`Timing::slow_round`] per member and cause.
    noted: Noted,
}

/// The members a replica has seen in its committed membership since its watch started: as voters,
/// and in it at all (voters and learners). Out of the membership is evidence only for a member
/// seen in it first (#144 step 1, S1-6b, B1): a learner that replays its log from the start goes
/// through earlier memberships that do not hold it yet.
///
/// - A voter taken out does not come back as a voter while its record is current: only a record
///   `removing` is demoted (`torngat_controller::membership::demotion`). This relies on no
///   production caller of `Store::change_voters_if` (openraft's `ReplaceAllVoters`), which can
///   take out any voter: today only tests call it. In a joint membership `voter_ids()` is the
///   union of both sets, so a voter is out only once the joint change is over.
/// - A learner taken out can come back under the same id: the membership reconciler adds again a
///   learner whose record is current when Raft no longer has it (after a restore, or a snapshot
///   of an older lineage). For a standby, out after in is therefore not always for good, and its
///   `Records` evidence, once recorded, outlives such a re-add. That only weakens the check behind
///   a later leave, an authenticated instruction of its own cluster's controller (which may end
///   the membership anyway): no unauthenticated actor gains anything.
#[derive(Debug, Default)]
struct Seen {
    voters: std::collections::BTreeSet<NodeId>,
    members: std::collections::BTreeSet<NodeId>,
    /// When this replica first saw its own id in `members` (Q283 a: a joined member's time
    /// without a leader is counted from then at the earliest, [`Watch::report`]).
    joined: Option<Instant>,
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
    /// a working leader every [`Timing::sample`]. Both end once the store has closed. "No working
    /// leader" is counted from now at the latest (`started`, the process start, if later).
    pub(crate) fn start(wired: Arc<Wired>, started: Instant, timing: Timing) -> Arc<Self> {
        let watch = Arc::new(Self {
            wired,
            timing,
            started: started.max(Instant::now()),
            working: Mutex::default(),
            led: Mutex::default(),
            records: Mutex::default(),
            refused: std::sync::atomic::AtomicBool::new(false),
            probes: std::sync::atomic::AtomicUsize::new(0),
            seen: Mutex::default(),
            rounds: Mutex::default(),
            stuck_lines: std::sync::atomic::AtomicUsize::new(0),
            no_leader_lines: std::sync::atomic::AtomicUsize::new(0),
            last_stuck_line: Mutex::default(),
        });
        let w = watch.clone();
        tokio::spawn(async move {
            let mut metrics = w.wired.store.raft().metrics();
            loop {
                w.see_leadership();
                w.see_membership(&w.committed());
                if metrics.changed().await.is_err() {
                    return;
                }
            }
        });
        let w = Arc::downgrade(&watch);
        tokio::spawn(async move {
            loop {
                let Some(w) = w.upgrade() else { return };
                match w.confirm().await {
                    Err(torngat_peer::read::ReadError::Store(
                        torngat_store::StoreError::Closed,
                    )) => return,
                    Err(e) => {
                        w.probe(&e).await;
                        w.ask(&e).await;
                        w.tell_stuck();
                    }
                    Ok(()) => {}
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

    /// This replica's committed membership, from one borrow of Raft's metrics: its voters, and all
    /// its members (voters and learners). The borrow ends here: no lock is ever taken while Raft's
    /// metrics are borrowed (a writer-preferring lock that Raft's core waits on to publish: held
    /// across another lock, it could block that core; S1-6b fix round 3, B3).
    fn committed(&self) -> (Vec<NodeId>, Vec<NodeId>) {
        let m = self.wired.store.raft().metrics();
        let m = m.borrow_watched();
        let committed = m.committed_membership_config.membership();
        (
            committed.voter_ids().collect(),
            committed.nodes().map(|(id, _)| *id).collect(),
        )
    }

    /// Whether this replica has seen its own id in its committed membership, as a voter or a
    /// learner ([`Seen`]): a member restarted with a membership that holds it has, at its watch's
    /// start; a joining one only once its addition is committed and in its copy (Q280 b).
    fn joined(&self) -> bool {
        self.joined_at().is_some()
    }

    /// When [`Watch::joined`] first held ([`Seen`]).
    fn joined_at(&self) -> Option<Instant> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .joined
    }

    /// Notes the members of `committed` ([`Watch::committed`]) as seen ([`Seen`]).
    fn see_membership(&self, (voters, members): &(Vec<NodeId>, Vec<NodeId>)) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.voters.extend(voters);
        seen.members.extend(members);
        if seen.joined.is_none() && seen.members.contains(&self.wired.store.id()) {
            seen.joined = Some(Instant::now());
        }
    }

    /// A read behind the leader's read index, now: a working leader if it is made, and the member
    /// records as that read gives them; a refusal of this member as removed noted for good.
    async fn confirm(&self) -> Result<(), torngat_peer::read::ReadError> {
        let read = crate::linearized(&self.wired).await.inspect_err(|e| {
            if e.removed() {
                self.refused
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        })?;
        *self.working.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        // A read made: no round of an earlier sample is reported once it fails again.
        self.rounds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last = Last::None;
        let rows = torngat_members::raft_prefix()
            .ok()
            .and_then(|p| read.read_prefixes(&[p]).ok());
        if let Some((rows, _)) = rows {
            *self.records.lock().unwrap_or_else(PoisonError::into_inner) = records_of(rows);
        }
        Ok(())
    }

    /// After a read behind a leader that was not made with `failed` (no leader named, a leader
    /// that is not a voter, or a call that failed), while no refusal is noted: asks one voter of
    /// this replica's committed membership other than itself whether it refuses this member as
    /// removed ([`torngat_peer::read::ReadIndexClient::removed_at`], within [`Timing::call`]); a
    /// refusal is noted for good, as at a read (Q10-2 a′). The voters in id order, one per sample,
    /// in turn. Nothing else is taken from it, and nothing from time without a leader: a probe
    /// that gets no refusal gives nothing, however long.
    async fn probe(&self, failed: &torngat_peer::read::ReadError) {
        use std::sync::atomic::Ordering;
        if !self.asks_after(failed) {
            return;
        }
        let own = self.wired.store.id();
        let mut voters: Vec<NodeId> = self.committed().0;
        voters.retain(|v| *v != own);
        voters.sort_unstable();
        if voters.is_empty() {
            return;
        }
        let voter = voters[self.probes.fetch_add(1, Ordering::SeqCst) % voters.len()];
        let asked = torngat_peer::read::ReadIndexClient::new(
            self.wired.dialer.clone(),
            self.wired.store.clone(),
        )
        .removed_at(voter, Instant::now() + self.timing.call)
        .await;
        if matches!(asked, Ok(true)) && !self.refused.swap(true, Ordering::SeqCst) {
            tracing::warn!(
                voter,
                "a voter of this replica's membership refuses this member as removed: its \
                 membership is over (the leave guard's evidence), though no leader was reached"
            );
        }
    }

    /// Whether a read behind a leader that failed with `failed` (no leader named, a leader that is
    /// not a voter, or a call that failed) leads this replica to ask the voters it knows: only
    /// while no refusal of it as removed is noted ([`Watch::probe`], [`Watch::ask`]).
    fn asks_after(&self, failed: &torngat_peer::read::ReadError) -> bool {
        use torngat_peer::read::ReadError;
        matches!(
            failed,
            ReadError::NoLeader | ReadError::NotVoter(_) | ReadError::Call(_)
        ) && !self.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// After a read behind a leader that was not made with `failed`, once [`Watch::probe`] has
    /// run, while no refusal is noted (#141): one round of `Cluster.Leader` to every voter of this
    /// replica's committed membership it can ask, within [`Timing::call`]
    /// ([`torngat_peer::leader::round`]). A leader a majority of them agree on is taken by the
    /// replica ([`Wired::take_agreed`]): nothing when its records hold it, else introduced to its
    /// listeners, unless it is dropped. Answers are never kept from one round to the next.
    async fn ask(&self, failed: &torngat_peer::read::ReadError) {
        if !self.asks_after(failed) {
            self.rounds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last = Last::None;
            return;
        }
        // Q280 b: a round started before this replica saw its own id in its committed membership
        // is a joining member's (no voter it could ask yet): never reported, even once it joined.
        // Read before the round, so that one ending after the join is not taken for a member's.
        let joined = self.joined();
        let tally = torngat_peer::leader::round(&self.wired, self.timing.call).await;
        let taken = tally
            .as_ref()
            .and_then(|t| t.agreed.as_ref())
            .map(|l| (l.clone(), self.wired.take_agreed(l)));
        let own = self.wired.store.id();
        let every = self.timing.slow_round;
        let mut rounds = self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
        match &taken {
            Some((l, Taken::Introduced(true))) => tracing::info!(
                leader = l.id, node = %l.at.node, address = %l.at.address,
                "a majority of the controllers this member knows name a leader that its copy of \
                 the store does not hold yet: that leader may send it appends and a snapshot \
                 until its copy holds it"
            ),
            Some((l, Taken::Dropped(why))) if rounds.noted.due(l.id, "dropped", every) => {
                tracing::warn!(
                    leader = l.id,
                    why,
                    "a majority of the controllers this member knows name a leader that is not \
                     taken"
                )
            }
            _ => {}
        }
        if let Some(t) = &tally
            && !t.disagreeing.is_empty()
            && rounds.noted.due(own, "disagree", every)
        {
            tracing::warn!(leaders = ?t.disagreeing,
                "controllers this member knows name one leader with another node, address or \
                 key: one of them lags or lies, and neither is taken");
        }
        // A dropped leader is no agreed one: the member cannot catch up from it.
        if matches!(taken, Some((_, Taken::Known | Taken::Introduced(_)))) {
            rounds.agreed = Some(Instant::now());
        }
        rounds.last = match tally {
            _ if !joined => Last::None,
            None => Last::Unasked,
            Some(t) => Last::Made(t),
        };
    }

    /// Why this replica cannot catch up by itself, if it cannot ([`Watch::report`]; tests).
    #[cfg(test)]
    pub(crate) fn stuck(&self) -> Option<Stuck> {
        match self.report() {
            Some(Report::Stuck(s)) => Some(s),
            _ => None,
        }
    }

    /// What this replica reports (Q273 b), once it has had no working leader for
    /// [`Timing::no_leader`] (counted from its join at the earliest, Q283 a), no refusal of it as
    /// removed is noted and no round in that time agreed on a leader (known or introduced; a
    /// dropped one is none), from the round of the last failed sample only ([`Last`]; a round made
    /// before this replica saw its own id in its committed membership is none, Q280 b: a member
    /// still joining reports nothing and its role shows `starting`): none made, nothing; every
    /// answer `NONE`, whatever their number, is [`Report::NoLeader`]; some voter naming a leader is
    /// [`Stuck::Named`]; no answer it can use is [`Stuck::Unanswered`]; no voter to ask is
    /// [`Stuck::Unasked`].
    fn report(&self) -> Option<Report> {
        // Q283 a: counted from the join at the earliest; a member joined at its watch's start (a
        // restart with a membership that holds it) counts from its start, as before.
        let since_joined = self.joined_at().map_or(Duration::ZERO, |j| j.elapsed());
        if self.refused.load(std::sync::atomic::Ordering::SeqCst)
            || self.without_leader().min(since_joined) < self.timing.no_leader
        {
            return None;
        }
        let rounds = self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
        if rounds
            .agreed
            .is_some_and(|t| t.elapsed() < self.timing.no_leader)
        {
            return None;
        }
        rounds.last.report()
    }

    /// What this replica reports in its node's status (`status.member_fault`, #141 PR 2): that it
    /// cannot catch up by itself whenever [`Watch::report`] says so, whatever the cause
    /// ([`Stuck`]); nothing otherwise, nor when the controllers it reaches have no leader.
    pub(crate) fn fault(&self) -> Option<&'static str> {
        matches!(self.report(), Some(Report::Stuck(_)))
            .then_some(torngat_api::node::MEMBER_FAULT_CANNOT_CATCH_UP)
    }

    /// Logs, at most once per [`Timing::slow_round`], what [`Watch::report`] says: at error that
    /// this replica cannot catch up by itself, with why ([`Stuck`]) and the voters it knows, asked
    /// and that answered; at warn that the controllers it reaches have no leader.
    fn tell_stuck(&self) {
        let line = match self.report() {
            None => return,
            Some(Report::NoLeader) => {
                let own = self.wired.store.id();
                let mut rounds = self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
                if rounds.noted.due(own, "no leader", self.timing.slow_round) {
                    drop(rounds);
                    self.no_leader_lines
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tracing::warn!("{NO_LEADER_LINE}");
                }
                return;
            }
            Some(Report::Stuck(Stuck::Named)) => NAMED_LINE,
            Some(Report::Stuck(Stuck::Unanswered)) => UNANSWERED_LINE,
            Some(Report::Stuck(Stuck::Unasked)) => UNASKED_LINE,
        };
        let known = self.committed().0.len();
        let own = self.wired.store.id();
        let mut rounds = self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
        let (asked, answered) = match &rounds.last {
            Last::Made(t) => (t.asked, t.answered),
            _ => (0, 0),
        };
        if !rounds
            .noted
            .due(own, "cannot catch up", self.timing.slow_round)
        {
            return;
        }
        drop(rounds);
        self.stuck_lines
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self
            .last_stuck_line
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(line);
        tracing::error!(known, asked, answered, "{line}");
    }

    /// What this replica answers to `Cluster.Leader` (#141): from a read behind the leader's read
    /// index made now ([`Watch::now`]), the leader it follows as that read's records hold it,
    /// only when that record is a controller's, neither `removing` nor `removed`, with an address
    /// and a pin; that it leads; else none.
    async fn said(&self) -> Said {
        match self.now().await {
            Now::Leads(_) => Said::Leads,
            Now::Follows(l) => self
                .leader_record(l)
                .map_or(Said::None, |at| Said::Follows(Named { id: l, at })),
            Now::NoLeader(_) => Said::None,
        }
    }

    /// Member `id` as the last confirmed read holds it, if its record is a controller's, neither
    /// `removing` nor `removed`, with an address and a pin.
    fn leader_record(&self, id: NodeId) -> Option<Recorded> {
        let records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        let controller = records
            .get(&id)
            .is_some_and(|r| r.kind == MemberKind::Controller);
        (controller && !ended(&records, id))
            .then(|| recorded(&records, id))
            .flatten()
    }

    /// Whether member `id`'s record was `removing` or `removed` at the last confirmed read.
    fn ended(&self, id: NodeId) -> bool {
        ended(
            &self.records.lock().unwrap_or_else(PoisonError::into_inner),
            id,
        )
    }

    /// Member `id` as the last confirmed read holds it, if its record has an address and a pin.
    fn recorded(&self, id: NodeId) -> Option<Recorded> {
        recorded(
            &self.records.lock().unwrap_or_else(PoisonError::into_inner),
            id,
        )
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
        // Since when it leads first, then who leads, from a later read of the metrics: not to be
        // merged into one. The watch notes the leadership too, so what is noted here can be older
        // than what it has just noted: a lead already lost can be noted again as one that begins
        // now. The later read then names another leader or none; without it, this would be a lead
        // of no time, on which a long-time leader answers `left` ([`decide`]).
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

/// The member records in `rows` (a read of the members' prefix, the pins included), each with
/// `spki_sha256` the peer key pinned for that member (the key its peer listener presents, which
/// the meeting rule dials it for and compares the old voters' answers with), never its node key;
/// empty when none is pinned, which no key matches.
fn records_of(rows: torngat_store::Rows) -> BTreeMap<NodeId, Record> {
    let members = torngat_members::Members::from_rows(rows);
    members
        .records()
        .map(|(id, r)| {
            let spki_sha256 = members.pin(id).unwrap_or_default().to_owned();
            (
                id,
                Record {
                    spki_sha256,
                    ..r.clone()
                },
            )
        })
        .collect()
}

/// Member `id` among `records`, if its record has an address and a pin.
fn recorded(records: &BTreeMap<NodeId, Record>, id: NodeId) -> Option<Recorded> {
    let r = records.get(&id).filter(|r| !r.spki_sha256.is_empty())?;
    Some(Recorded {
        node: r.node.clone(),
        address: r.address?,
        spki_sha256: r.spki_sha256.clone(),
    })
}

/// The answer of a controller's peer listener to `Cluster.Leader` (#141): what `watch`'s replica
/// says now ([`Watch::said`]). The listener asks it only while that replica votes in its own
/// committed membership.
pub(crate) fn naming(watch: Arc<Watch>) -> torngat_peer::leader::Naming {
    Arc::new(move || {
        let w = watch.clone();
        Box::pin(async move { w.said().await })
    })
}

/// Whether member `id`'s record among `records` is `removing` or `removed`.
fn ended(records: &BTreeMap<NodeId, Record>, id: NodeId) -> bool {
    records
        .get(&id)
        .is_some_and(|r| matches!(r.state, MemberState::Removing | MemberState::Removed))
}

/// An old voter's answer to a forced controller whose recovery is `age` old, from what it is now
/// (spec §6.2 c): it alone decides. A leader confirmed now refuses only if it has led for longer
/// than `age` plus `no_leader`; a leader for a shorter time leaves, as a voter without a working
/// leader for `no_leader` or more; one without a working leader for less waits.
pub(crate) fn decide(now: Now, age: Duration, no_leader: Duration) -> Answer {
    match now {
        Now::Follows(l) => Answer::Follows(Some(Followed { id: l, at: None })),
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
    /// Tests: allows every leave ([`Guard::open`]).
    #[cfg(test)]
    open: bool,
}

impl Guard {
    /// The guard of a process started at `started`, with no replica yet.
    pub(crate) fn new(started: Instant, timing: Timing) -> Self {
        Self {
            started,
            timing,
            replica: Arc::default(),
            #[cfg(test)]
            open: false,
        }
    }

    /// Tests: a guard with no replica that allows every leave, with the evidence of its records
    /// (for tests of what a leave does, not of the guard).
    #[cfg(test)]
    pub(crate) fn open() -> Self {
        Self {
            open: true,
            ..Self::new(Instant::now(), Timing::QUICK)
        }
    }

    /// Watches `wired`, its replica from now on ([`Watch::start`], from the process start).
    pub(crate) fn follow(&self, wired: Arc<Wired>) -> Arc<Watch> {
        let watch = Watch::start(wired, self.started, self.timing);
        *self.replica.lock().unwrap_or_else(PoisonError::into_inner) = Some(watch.clone());
        watch
    }

    /// Whether member `id` may act on an instruction that ends its membership ([`Self::evidence`]).
    pub(crate) fn allows(&self, id: NodeId, votes: bool) -> Result<(), Held> {
        self.evidence(id, votes).map(drop)
    }

    /// The evidence that member `id`'s membership ended, if its replica has it: its own record
    /// `removing` or `removed` at the last read behind the leader, or it is out of the committed
    /// membership after it was seen in it (not a voter when `votes`, in it neither as a voter nor
    /// as a learner otherwise; [`confirms`]); or a voter refused its key as a removed member's (the
    /// leader at a read, or the voter a probe asked: [`Watch::probe`]). A member without a replica
    /// has none (S1-6b: time without a working leader is no evidence). `Err`: why not, to be tried
    /// again.
    pub(crate) fn evidence(&self, id: NodeId, votes: bool) -> Result<Evidence, Held> {
        #[cfg(test)]
        if self.open {
            return Ok(Evidence::Records);
        }
        let replica = self
            .replica
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(why) = replica.as_ref().and_then(|w| confirms(w, id, votes)) {
            return Ok(why);
        }
        Err(Held(format!(
            "this member's own copy of the store {} and the leader has not refused it as a \
             removed member: not acted on, tried again (if the membership is over for good, \
             `torngatd member reset` clears it)",
            match &replica {
                Some(w) => format!(
                    "still holds it as a member (it had a working leader {}s ago),",
                    w.without_leader().as_secs()
                ),
                None => "is not running,".to_owned(),
            }
        )))
    }

    /// What its replica reports in the node's status ([`Watch::fault`]); nothing without one.
    pub(crate) fn fault(&self) -> Option<&'static str> {
        self.replica
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|w| w.fault())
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

/// What `w`'s replica says that member `id`'s membership is over, if it does, each a fact no later
/// state undoes but for a standby re-added under the same id ([`Seen`]; B1: the evidence is kept
/// for good): a voter (the leader at a read, or the voter a probe asked) refused this replica's own
/// member as removed ([`Evidence::Refused`]); its own record was `removing` or `removed` at the
/// last read behind the leader's read index, or it is out of the replica's committed membership
/// after the replica saw it in it (`votes`: as a voter; otherwise: as a voter or a learner;
/// [`Seen`]) ([`Evidence::Records`]).
fn confirms(w: &Watch, id: NodeId, votes: bool) -> Option<Evidence> {
    confirms_around(w, id, votes, || ())
}

/// [`confirms`], with `between` run between its two reads of the membership (tests).
fn confirms_around(w: &Watch, id: NodeId, votes: bool, between: impl FnOnce()) -> Option<Evidence> {
    if id == w.wired.store.id() && w.refused.load(std::sync::atomic::Ordering::SeqCst) {
        return Some(Evidence::Refused);
    }
    if w.ended(id) {
        return Some(Evidence::Records);
    }
    // What was seen first, then the membership now: all that was seen came from earlier reads of
    // the same Raft's metrics, whose committed membership only moves forward, so a member seen and
    // not in this later read has left. The other way round, the watch can note a member as seen
    // after the membership was read without it (just added, or the metrics of a store just opened,
    // empty until Raft first reports), and a member that came in is taken for one that left (#139).
    let was_in = {
        let seen = w.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if votes { &seen.voters } else { &seen.members }.contains(&id)
    };
    between();
    let committed = w.committed();
    w.see_membership(&committed);
    (was_in && is_out(id, votes, &committed)).then_some(Evidence::Records)
}

/// Whether member `id` is out of the committed membership `(voters, members)`: not a voter when
/// `votes`, else neither a voter nor a learner. Nobody is out of an empty one: it is no membership
/// but the lack of one (a store whose Raft has not reported yet).
fn is_out(id: NodeId, votes: bool, (voters, members): &(Vec<NodeId>, Vec<NodeId>)) -> bool {
    !members.is_empty() && !if votes { voters } else { members }.contains(&id)
}

/// How a controller that answers `left` writes its node's leave first.
pub(crate) enum Leave {
    /// In `node.json` of the node's state directory, by this process (tests of one process).
    #[cfg(test)]
    Node(PathBuf),
    /// Through the agent (#144 step 1, S1-6): the controller program records its answer as the
    /// evidence that member `id`'s membership ended, in its directory `data` (S1-6b), then
    /// reports `left`, and the agent writes `node.json` before it answers the report.
    Agent {
        agent: Arc<crate::program::Agent>,
        reports: crate::program::Reports,
        id: NodeId,
        data: PathBuf,
    },
}

/// A controller's answer to the meeting rule's call ([`OldVoter::meeting`]).
pub(crate) struct OldVoter {
    watch: Arc<Watch>,
    leave: Leave,
    timing: Timing,
    /// Set once it answered `left`: told to its run, which ends (the agent then stops the
    /// controller program and empties its directory).
    left: tokio::sync::watch::Sender<bool>,
    /// One answer at a time.
    answering: tokio::sync::Mutex<()>,
}

impl OldVoter {
    /// [`OldVoter::with`] whose leave is written in `node.json` in `data` (tests of one process).
    #[cfg(test)]
    pub(crate) fn new(
        watch: Arc<Watch>,
        data: PathBuf,
        timing: Timing,
        left: tokio::sync::watch::Sender<bool>,
    ) -> Arc<Self> {
        Self::with(watch, Leave::Node(data), timing, left)
    }

    pub(crate) fn with(
        watch: Arc<Watch>,
        leave: Leave,
        timing: Timing,
        left: tokio::sync::watch::Sender<bool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            watch,
            leave,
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
        // Where the caller can call the leader it follows: as this voter's records hold it.
        if let Answer::Follows(Some(f)) = &mut answer {
            f.at = self.watch.recorded(f.id);
        }
        if answer == Answer::Left {
            let written = match &self.leave {
                #[cfg(test)]
                Leave::Node(data) => member::leave_as_controller(data, None),
                Leave::Agent {
                    agent,
                    reports,
                    id,
                    data,
                } => reports.left(agent, data, *id).await,
            };
            match written {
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
            forced = %told.forced, age_s = told.age.as_secs(), ?now, answer = ?answer,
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
        let address = by.address.or_else(|| {
            r.old_voters
                .iter()
                .find(|v| v.id == by.id)
                .and_then(|v| v.address)
        });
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

/// What a forced controller does with the answers of one round: `answers`, the old voters' at
/// their recorded addresses in the record's order, then `beyond`, those of the calls made where an
/// old voter's records place a member ([`beyond`]), each with that place. One `refused` makes the
/// record void, naming the first that refused with the address it answered at; `left` marks that
/// old voter; anything else changes nothing.
pub(crate) fn settle(
    r: &mut Recovery,
    answers: &[(NodeId, Answer)],
    beyond: &[(NodeId, Recorded, Answer)],
) -> bool {
    let mut changed = false;
    let all = answers
        .iter()
        .map(|(id, a)| (*id, a))
        .chain(beyond.iter().map(|(id, _, a)| (*id, a)));
    for (id, a) in all {
        if *a == Answer::Left
            && let Some(v) = r.old_voters.iter_mut().find(|v| v.id == id)
            && v.state != OldVoterState::Left
        {
            v.state = OldVoterState::Left;
            changed = true;
        }
    }
    let by = answers
        .iter()
        .filter(|(_, a)| *a == Answer::Refused)
        .find_map(|(id, _)| {
            let v = r.old_voters.iter().find(|v| v.id == *id)?;
            Some(RefusedBy {
                id: *id,
                node: v.node.clone(),
                address: v.address,
            })
        })
        .or_else(|| {
            let (id, at, _) = beyond.iter().find(|(_, _, a)| *a == Answer::Refused)?;
            Some(RefusedBy {
                id: *id,
                node: at.node.clone(),
                address: Some(at.address),
            })
        });
    if let Some(by) = by
        && r.state == RecoveryState::Active
    {
        r.state = RecoveryState::Void;
        r.refused_by = Some(by);
        changed = true;
    }
    changed
}

/// The most entries [`Noted`] keeps: some of the ids it is keyed by come from old voters' answers.
pub(crate) const NOTED_MAX: usize = 256;

/// The failed calls already logged, at most once per [`Timing::slow_round`] per member and cause,
/// and never more than [`NOTED_MAX`] of them.
#[derive(Debug, Default)]
pub(crate) struct Noted(HashMap<(NodeId, &'static str), Instant>);

impl Noted {
    /// Whether to log `cause` for member `id` now (and it is noted as logged). Full: the entries
    /// older than `every` go, then the oldest.
    fn due(&mut self, id: NodeId, cause: &'static str, every: Duration) -> bool {
        let now = Instant::now();
        let key = (id, cause);
        if let Some(at) = self.0.get(&key) {
            if now.saturating_duration_since(*at) < every {
                return false;
            }
        } else if self.0.len() >= NOTED_MAX {
            self.0
                .retain(|_, at| now.saturating_duration_since(*at) < every);
            if self.0.len() >= NOTED_MAX
                && let Some(k) = self.0.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k)
            {
                self.0.remove(&k);
            }
        }
        self.0.insert(key, now);
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

/// How old a recovery made at `made` is at `now`, as the forced controller states it: by its wall
/// clock, but never less than `up`, how long this process has run on the monotonic clock (it
/// started after the recovery). Also whether the wall clock puts the recovery in the future (a
/// clock that went back).
pub(crate) fn recovery_age(
    now: time::OffsetDateTime,
    made: time::OffsetDateTime,
    up: Duration,
) -> (Duration, bool) {
    let wall = now - made;
    let age = Duration::try_from(wall).unwrap_or(Duration::ZERO);
    (age.max(up), wall.is_negative())
}

/// The results of `set`'s tasks, in the order of their index. A task that panicked or was
/// cancelled is logged and left out: the others are still taken.
pub(crate) async fn in_order<T: Send + 'static>(
    mut set: tokio::task::JoinSet<(usize, T)>,
) -> Vec<T> {
    let mut done = Vec::new();
    while let Some(r) = set.join_next().await {
        match r {
            Ok(d) => done.push(d),
            Err(e) => tracing::error!(error = %e, "a call to an old voter failed: asked again"),
        }
    }
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, t)| t).collect()
}

/// Calls each of `to` (a member, where to call it) together (one that does not answer delays no
/// other), telling it recovery `r` of age `age`: the answers, in the order of `to`. What failed is
/// logged ([`note`]).
async fn call_all(
    wired: &Wired,
    r: &Recovery,
    age: Duration,
    timing: Timing,
    to: Vec<(NodeId, Recorded)>,
    noted: &mut Noted,
) -> Vec<(NodeId, Recorded, Answer)> {
    let mut calls = tokio::task::JoinSet::new();
    for (i, (id, at)) in to.into_iter().enumerate() {
        let (dialer, generation, forced) = (wired.dialer.clone(), r.generation, r.forced);
        calls.spawn(async move {
            let to = at.member(id);
            let a =
                torngat_peer::recovered::tell(&dialer, &to, generation, forced, age, timing.call)
                    .await;
            (i, (id, at, a))
        });
    }
    let mut answers = Vec::new();
    for (id, at, a) in in_order(calls).await {
        match a {
            Ok(a) => {
                tracing::info!(member = id, node = %at.node, answer = ?a,
                    "an old voter answered this recovered controller");
                answers.push((id, at, a));
            }
            Err(f) => note(noted, id, &at.node, &f, timing.slow_round),
        }
    }
    answers
}

/// Logs a call to member `member` (`node`) that got no answer: unreachable at debug (a member
/// that is off), anything else at most once per `every` per member and cause.
fn note(
    noted: &mut Noted,
    member: NodeId,
    node: &torngat_api::Name,
    f: &torngat_peer::recovered::Failed,
    every: Duration,
) {
    let cause = match f.failure {
        Failure::Unreachable => {
            tracing::debug!(member, %node, error = %f,
                "an old voter did not answer this recovered controller: asked again");
            return;
        }
        Failure::ClosedBeforeTls => "closed",
        Failure::Removed => "removed",
        Failure::Unknown => "unknown",
        Failure::Tls => "tls",
        Failure::Other => "other",
    };
    if !noted.due(member, cause, every) {
        return;
    }
    match f.failure {
        Failure::ClosedBeforeTls => tracing::error!(member, %node, error = %f,
            "the connection to an old voter closed before TLS: its side removed this controller \
             (as during a split), or its listener closed the connection (it was stopping). If its \
             side removed this controller, this controller does not stand down for that: the two \
             sides are two clusters until one is reset by hand (`torngatd member reset`)"),
        // Q10-2 a′: a voter's listener takes this controller's former address, and its gate
        // refuses it as removed, where before it closed it before TLS.
        Failure::Removed => tracing::error!(member, %node, error = %f,
            "an old voter refused this controller as removed: its side removed this controller \
             (as during a split). This controller does not stand down for that: the two sides \
             are two clusters until one is reset by hand (`torngatd member reset`)"),
        Failure::Unknown => tracing::warn!(member, %node, error = %f,
            "an old voter does not know the call (an earlier release, or it runs no store): \
             asked again; until it does, it is not told"),
        Failure::Tls => tracing::warn!(member, %node, error = %f,
            "an old voter's listener is not that member, or not with its pinned key: asked \
             again"),
        _ => tracing::warn!(member, %node, error = %f,
            "an old voter refused this recovered controller's call: asked again"),
    }
}

/// The most places called for one member ([`beyond`]): each distinct place the old voters give
/// for it, up to this many, so that one voter's place cannot hide another's.
pub(crate) const PLACES_MAX: usize = 3;

/// Where to call beyond the record's addresses, from the old voters' `answers` and `own` (this
/// replica's member records, from the same read as the record): the leader an old voter follows,
/// at the place that voter's records give for it, when it is
/// - an old voter of the record still `waiting` that has no recorded address: only at a place
///   with the record's name and key;
/// - a member `own` holds as removed (one the old side may still have): only at a place with the
///   name and key `own` holds;
/// - a member `own` does not hold: with the name and key the place gives.
///
/// Never the forced controller, an old voter called at its recorded address or that left, or a
/// member `own` holds that is not removed (a member of this cluster). Each distinct place is
/// taken, up to [`PLACES_MAX`] per member. What is not taken is logged, at most once per `every`
/// per member and cause.
pub(crate) fn beyond(
    r: &Recovery,
    answers: &[(NodeId, Answer)],
    own: &BTreeMap<NodeId, Record>,
    noted: &mut Noted,
    every: Duration,
) -> Vec<(NodeId, Recorded)> {
    let mut calls: Vec<(NodeId, Recorded)> = Vec::new();
    for (by, a) in answers {
        let Answer::Follows(Some(f)) = a else {
            continue;
        };
        if f.id == r.id {
            continue;
        }
        // The name and key its place must have, when this replica knows the member.
        let known = match r.old_voters.iter().find(|v| v.id == f.id) {
            Some(v) if v.state == OldVoterState::Waiting && v.address.is_none() => {
                Some((&v.node, &v.spki_sha256))
            }
            Some(_) => continue,
            None => match own.get(&f.id) {
                Some(o) if o.state == MemberState::Removed => Some((&o.node, &o.spki_sha256)),
                Some(_) => continue,
                None => None,
            },
        };
        let Some(at) = &f.at else {
            if noted.due(f.id, "unplaced", every) {
                tracing::warn!(
                    member = by,
                    leader = f.id,
                    "an old voter follows a leader that its own records do not place: that \
                     leader is not called"
                );
            }
            continue;
        };
        if let Some((node, spki)) = known
            && (at.node != *node || at.spki_sha256 != *spki)
        {
            if noted.due(f.id, "other key", every) {
                tracing::warn!(member = by, leader = f.id, node = %at.node,
                    "an old voter places the leader it follows under a name or key that this \
                     controller's records do not give that member: not called there");
            }
            continue;
        }
        let places = calls.iter().filter(|(id, _)| *id == f.id);
        if places.clone().any(|(_, p)| p == at) {
            continue;
        }
        if places.count() >= PLACES_MAX {
            if noted.due(f.id, "places", every) {
                tracing::warn!(
                    member = by,
                    leader = f.id,
                    "the old voters give more places than are called for the leader they \
                     follow: this one is not called"
                );
            }
            continue;
        }
        calls.push((f.id, at.clone()));
    }
    calls
}

/// On a leader of the forced lineage that is not the recovered controller `to` (the recovered
/// cluster grew and leadership moved): hands leadership back to `to`, which alone calls the old
/// voters, if it is a voter in reach (caught up, heard from); else nothing, logged.
async fn hand_back(wired: &Wired, to: NodeId, timing: Timing, noted: &mut Noted) {
    let (raft, _) = torngat_controller::membership::RaftView::of(&wired.store);
    if !(raft.voters.contains(&to) && raft.in_reach(to)) {
        if noted.due(to, "hand back", timing.slow_round) {
            tracing::warn!(
                member = to,
                "old voters still wait to be called, and the recovered controller that calls \
                 them is not a voter in reach: leadership stays here"
            );
        }
        return;
    }
    tracing::info!(
        member = to,
        "old voters still wait to be called: leadership handed back to the recovered controller"
    );
    if let Err(e) = wired.store.transfer_leader(to, timing.call).await {
        tracing::warn!(member = to, error = %e,
            "leadership not handed back to the recovered controller: tried again");
    }
}

/// One round on controller `m` of `wired`'s store, `up` after its start: the recovery record and
/// the member records read behind the leader's read index (no read, no leader: nothing done);
/// void: [`Round::Void`]. Active, with an old voter still `waiting` with an address, on this
/// lineage's leader: the recovered controller calls every such voter, then where their answers
/// place a member to call ([`beyond`]), and the answers are settled through Raft ([`settle`]);
/// another leader hands leadership back to it ([`hand_back`]), unless its record is `removing` or
/// `removed` (then nobody calls the old voters, logged).
pub(crate) async fn round(
    wired: &Wired,
    m: &member::MemberConfig,
    timing: Timing,
    up: Duration,
    noted: &mut Noted,
) -> Res<Round> {
    let key = torngat_members::recovery::recovery_key()?;
    let read = match crate::linearized(wired).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "no read behind a leader: the recovery record not read");
            return Ok(Round::On);
        }
    };
    let (rows, _) = read.read_prefixes(&[torngat_members::raft_prefix()?])?;
    let Some((_, v)) = rows.iter().find(|(k, _)| *k == key) else {
        return Ok(Round::On);
    };
    let r = torngat_members::recovery::decode_recovery(&v.value)
        .map_err(|_| format!("{key}: a recovery record this release does not read"))?;
    if r.state == RecoveryState::Void {
        return void(r);
    }
    let waiting: Vec<_> = r
        .old_voters
        .iter()
        .filter_map(|v| match (v.state, v.address) {
            (OldVoterState::Waiting, Some(address)) => Some((
                v.id,
                Recorded {
                    node: v.node.clone(),
                    address,
                    spki_sha256: v.spki_sha256.clone(),
                },
            )),
            _ => None,
        })
        .collect();
    if waiting.is_empty() || !wired.store.believes_leader() {
        return Ok(Round::On);
    }
    let own = records_of(rows);
    if r.id != m.id {
        if !ended(&own, r.id) {
            hand_back(wired, r.id, timing, noted).await;
        } else if noted.due(r.id, "gone", timing.slow_round) {
            tracing::error!(
                member = r.id,
                "old voters still wait to be called, and the recovered controller that calls them \
                 is being removed: nobody calls them any more (one that comes back must be reset \
                 by hand, `torngatd member reset`)"
            );
        }
        return Ok(Round::On);
    }
    let (age, behind) = recovery_age(time::OffsetDateTime::now_utc(), r.time, up);
    if behind && noted.due(r.id, "clock", timing.slow_round) {
        tracing::error!(recovery = %r.time,
            "the recovery is in this controller's future by its wall clock (the clock went \
             back): the age it states is how long it has run");
    }
    let answers: Vec<_> = call_all(wired, &r, age, timing, waiting, noted)
        .await
        .into_iter()
        .map(|(id, _, a)| (id, a))
        .collect();
    let places = beyond(&r, &answers, &own, noted, timing.slow_round);
    let beyond = if places.is_empty() {
        Vec::new()
    } else {
        call_all(wired, &r, age, timing, places, noted).await
    };
    let updated = torngat_members::recovery::update_recovery(&wired.store, r.generation, |r| {
        settle(r, &answers, &beyond)
    })
    .await?;
    match updated {
        Some(r) if r.state == RecoveryState::Void => void(r),
        _ => Ok(Round::On),
    }
}

/// Whether `id` is the only voter of `store`'s membership as its replica loaded it from disk: read
/// from the state of Raft's core (asked once it runs), not from its metrics, which show no
/// membership until the core first reports (as [`torngat_peer::wired::knows_voters`] reads it). A
/// replica with no membership (a controller not yet added), or whose core has stopped, is not.
pub(crate) async fn only_voter(store: &torngat_store::Store, id: NodeId) -> bool {
    store
        .raft()
        .with_raft_state(move |st| {
            st.membership_state
                .effective()
                .membership()
                .voter_ids()
                .eq([id])
        })
        .await
        .unwrap_or(false)
}

/// [`round`] on controller `m` for the whole run, every [`Timing::round`] (every
/// [`Timing::slow_round`] after [`Timing::slow_after`]). `first` is told once the first round is
/// done on the only voter of its replica as loaded from disk ([`only_voter`]: the forced controller
/// until its recovered cluster grows; its first round waits for its leadership), on any other
/// controller (one with no membership yet included) as soon as Raft's core answers what it
/// loaded. Ends, with why, once the recovery record is
/// void: `recover.json` phase `void` written first (the run then ends, and `torngatd run` starts
/// only the controller that stood down), `first` dropped untold. A failed round is logged and
/// tried again.
pub(crate) async fn lineage(
    wired: Arc<Wired>,
    data: PathBuf,
    m: member::MemberConfig,
    timing: Timing,
    first: tokio::sync::oneshot::Sender<()>,
) -> Res<&'static str> {
    let start = Instant::now();
    let mut noted = Noted::default();
    let mut first = Some(first);
    if !only_voter(&wired.store, m.id).await
        && let Some(f) = first.take()
    {
        let _ = f.send(());
    }
    loop {
        if first.is_some() {
            // The forced controller elects itself at once.
            let _ =
                tokio::time::timeout(timing.first_round, crate::leader_known(&wired.store)).await;
        }
        match round(&wired, &m, timing, start.elapsed(), &mut noted).await {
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
