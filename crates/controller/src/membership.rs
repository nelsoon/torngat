//! The membership reconciler: on the leader, it moves the store's Raft membership after the
//! member records (`torngat_members`), one step at a time.
//!
//! Each pass reads the records (a linearizable read), Raft's committed membership and, on the
//! leader, how far each member has replicated ([`RaftView::confirmed`]: never older than a change
//! this replica was sent before), and plans ([`plan`]) what each member's next step is. Every step starts from what the store and Raft say then, and is
//! idempotent: a record moves only by compare-and-swap from the state it was planned from
//! (`torngat_members::set_state`), and a change of Raft's membership is made only while the
//! effective membership is the committed one (no change in progress) and only if it still is the
//! one planned from (`change_membership_if` with the last membership log id). So a crash or a
//! leader change anywhere is resumed by the next leader's next pass, and a step that was done
//! already is planned no more (or refused by its precondition). At most one change of Raft's
//! membership per pass, removals first.
//!
//! The sequences:
//! - **Add**: a record `adding` whose node exists, is active, holds the role of the record's kind
//!   (`standby-controller` for a non-voting member, `controller` for a controller) and is enrolled
//!   with the key the record holds is added to Raft as a learner; once Raft's committed membership
//!   has it, its record is `learner`. A non-voting member's is `ready` once it has replicated to
//!   within [`READY_LAG`] entries of the leader's last log. A controller's stays `learner` here: it
//!   is `ready` once it holds the keys a leader needs (`crate::controller_keys`).
//! - **Promotion** ([`promotion`]): a controller record `ready` that is a learner of the committed
//!   membership, while no change is in progress, is made a voter (one voter at a time, by
//!   `change_membership_if` conditioned on the membership planned from, as every change here)
//!   once all of this holds: its node passes the add's checks, the level gate included (#217),
//!   and reports that it runs the controller's services (`status.runs_controller`, which the
//!   node's `run` sets once they serve; its node is told to by its instruction); it is in reach
//!   (it matched an entry within [`READY_LAG`] of the last, heard from within [`CONTACT`]); and
//!   every voter has its record's `ready` write, or, [`READY_WAIT`] after it, a majority of them
//!   ("does not lead too early"). The node's checks are read again just before the change. Once
//!   Raft's committed membership has it as a voter, its record is `voter`.
//! - **Remove**: a record `removing` is taken out of Raft's membership (a learner needs no answer
//!   from the member it removes, so an unreachable one is removed too); once the committed
//!   membership no longer has it, its record is `removed`, for good. A record that a restore
//!   marked `removing` is never added: only `adding` records are.
//!
//! A record goes to `removed` only while no change of Raft's membership is in progress. A
//! `learner` or `ready` record whose member Raft no longer has is added again under the same
//! checks (nothing here removes a member whose record is current, so this is a repair; a node
//! that no longer passes the checks is logged at each pass until its role is taken away). A
//! learner in Raft's membership with no current record is taken out of it. A voter is taken out
//! of the voters only for its record `removing`, under [`demotion`]'s checks, and made one only
//! under [`promotion`]'s. A record this version cannot read stops every step (it could be
//! anyone's).
//! A record `adding` is added only if its node reports a release at least the cluster level (a
//! controller's as a standby's); a
//! stored level that does not decode holds every add (logged once per member) and nothing else:
//! removals go on.
//!
//! What the gate of the peer transport sees changes only through what Raft committed and its
//! replica applied: the records are written through Raft, and Raft's membership is its own.
//!
//! **The records follow the roles** ([`follow_roles`], after the steps of each pass), for what
//! changes without an update of the node (the API makes the records follow the roles at each
//! update): a node that holds the role `standby-controller` and whose non-voting records are all
//! removed (a renewed member: `torngat member renew`) gets a new member, a new id, under the
//! checks the API applies when the role is given (`torngat_members::admit::admissible`, one
//! function for both); a non-voting record whose node no longer holds the role, or is being
//! removed, is marked `removing` (a record made while the role was being taken away). So the role
//! and the record agree, and taking the role away ends the membership for good. A controller
//! record is left alone by this rule: only an administrator's update of the node makes one, turns
//! a standby's into one, or marks one `removing`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use openraft::async_runtime::WatchReceiver;
use openraft::{ChangeMembers, Precondition};
use time::OffsetDateTime;
use torngat_api::node::{MemberKind, MemberState, NodePhase};
use torngat_members::level::{Level, LevelError};
use torngat_members::{MemberError, Members, Record};
use torngat_store::{Node, NodeId, Store, StoreError, TypeConfig};

/// A learner is `ready` once it has replicated to within this many entries of the leader's last
/// log. Proposed starting value: a few appends' worth (the store sends at most
/// `MAX_PAYLOAD_ENTRIES`, 16, per append), so that a learner that follows a busy leader still
/// counts as caught up.
pub const READY_LAG: u64 = 64;

/// Whether a member whose last matched index is `matched` (`None`: it has matched nothing, so has
/// received no data) is caught up with the leader's last log index `last_log`: it has matched an
/// entry, and is at most [`READY_LAG`] entries behind (Q126 a; the same test as the keys a leader
/// needs, `crate::controller_keys`).
pub(crate) fn caught_up(matched: Option<u64>, last_log: u64) -> bool {
    matched.is_some_and(|m| last_log.saturating_sub(m) <= READY_LAG)
}

/// How long a change of Raft's membership may take before the pass gives up on it (it may still
/// be committed: the next pass reads what Raft says).
const CHANGE_TIMEOUT: Duration = torngat_store::WRITE_TIMEOUT;

/// How long [`RaftView::confirmed`] waits for Raft's core and its metrics, both together: as long
/// as a linearizable read.
pub const VIEW_WAIT: Duration = torngat_store::READ_TIMEOUT;

/// Raft's membership as the reconciler plans from it, read on the leader.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RaftView {
    /// The committed membership's voters and learners.
    pub voters: BTreeSet<NodeId>,
    pub learners: BTreeSet<NodeId>,
    /// No membership change in progress: the effective membership is the committed one.
    pub settled: bool,
    /// The leader's replication: each member's last matched index (absent: it matched nothing).
    pub matched: BTreeMap<NodeId, u64>,
    /// The leader's last log index.
    pub last_log: u64,
    /// On the leader: how long ago each other member last acknowledged a heartbeat or an append
    /// (absent: never).
    pub contact: BTreeMap<NodeId, Duration>,
}

impl RaftView {
    /// [`RaftView::of`], once it shows every change of the membership that this replica's Raft
    /// was sent before this call, answered or not (one that timed out may still be queued): what
    /// the steps of a pass are planned from. Raft's core takes its messages in order and publishes
    /// its metrics only between two rounds of them, so it can answer a change, and linearizable
    /// reads made after one, before the metrics show it. The core is asked, behind what is queued,
    /// which memberships it holds, and the metrics are awaited until they show those: both within
    /// [`VIEW_WAIT`], else [`ReconcileError::ViewLate`] (a stalled core, or one that dropped that
    /// membership since because it no longer leads: a later call asks again). No lock is held
    /// while it waits.
    pub async fn confirmed(
        store: &Store,
    ) -> Result<(Self, Option<openraft::alias::LogIdOf<TypeConfig>>), ReconcileError> {
        let raft = store.raft();
        let stopped = |e: &dyn std::fmt::Display| ReconcileError::Raft(e.to_string());
        let shown = async {
            let (effective, committed) = raft
                .with_raft_state(|st| {
                    let m = &st.membership_state;
                    (*m.effective().log_id(), *m.committed().log_id())
                })
                .await
                .map_err(|e| stopped(&e))?;
            raft.wait(None)
                .metrics(
                    |m| {
                        *m.membership_config.log_id() >= effective
                            && *m.committed_membership_config.log_id() >= committed
                    },
                    "the memberships the core holds",
                )
                .await
                .map_err(|e| stopped(&e))
        };
        tokio::time::timeout(VIEW_WAIT, shown)
            .await
            .map_err(|_| ReconcileError::ViewLate)??;
        Ok(Self::of(store))
    }

    /// What the metrics of `store`'s Raft say now, with the log id of its effective membership
    /// (the precondition of a change). They can be older than a change already answered: no step is
    /// planned from this ([`RaftView::confirmed`]).
    pub fn of(store: &Store) -> (Self, Option<openraft::alias::LogIdOf<TypeConfig>>) {
        use openraft::Instant as _;
        let m = store.raft().metrics();
        let m = m.borrow_watched();
        let committed = m.committed_membership_config.membership();
        let voters: BTreeSet<NodeId> = committed.voter_ids().collect();
        let view = Self {
            learners: committed
                .nodes()
                .map(|(id, _)| *id)
                .filter(|id| !voters.contains(id))
                .collect(),
            voters,
            // A joint membership is a change in progress too. This reconciler changes one voter
            // at a time, which openraft makes in one entry, so it never leaves one; a joint
            // membership found holds every change and record step that waits for a settled one.
            settled: m.committed_membership_config.log_id() == m.membership_config.log_id()
                && committed.get_joint_config().len() == 1,
            matched: m
                .replication
                .iter()
                .flatten()
                .filter_map(|(id, l)| Some((*id, l.as_ref()?.index)))
                .collect(),
            last_log: m.last_log_index.unwrap_or(0),
            contact: m
                .heartbeat
                .iter()
                .flatten()
                .filter_map(|(id, t)| Some((*id, t.as_ref()?.elapsed())))
                .collect(),
        };
        (view, *m.membership_config.log_id())
    }

    fn has(&self, id: NodeId) -> bool {
        self.voters.contains(&id) || self.learners.contains(&id)
    }

    /// Whether member `id` is caught up (`caught_up`: it matched an entry, within [`READY_LAG`]
    /// entries of the leader's last log; one that matched nothing is not, however short the log,
    /// Q129) and acknowledged the leader within [`CONTACT`]: one that can vote at once.
    pub fn in_reach(&self, id: NodeId) -> bool {
        caught_up(self.matched.get(&id).copied(), self.last_log) && self.heard(id)
    }

    /// Whether member `id` acknowledged the leader within [`CONTACT`].
    pub fn heard(&self, id: NodeId) -> bool {
        self.contact.get(&id).is_some_and(|c| *c <= CONTACT)
    }

    /// Whether the voters have the entry at `index` (a controller record's `ready` write), as the
    /// leader `leader` sees their replication: every voter, or, once `waited`, a majority of them
    /// (the leader counts: it wrote it).
    pub fn voters_have(&self, leader: NodeId, index: u64, waited: bool) -> bool {
        let have = self
            .voters
            .iter()
            .filter(|v| **v == leader || self.matched.get(v).is_some_and(|m| *m >= index))
            .count();
        have == self.voters.len() || (waited && have * 2 > self.voters.len())
    }
}

/// How long the leader waits, from a controller record's `ready` write, for every voter to have
/// it before it makes that member a voter with a majority of them having it ("does not lead too
/// early": a member that knows the new voter has its record, which is in the log before the
/// change of voters).
pub const READY_WAIT: Duration = Duration::from_secs(10);

/// A member is in reach when it acknowledged the leader within this long.
pub const CONTACT: Duration = torngat_members::CONTACT;

/// How long the leader waits for the voter it hands leadership to before a pass gives up on it
/// (the next pass, on whichever replica leads then, goes on).
pub const HAND_OVER_WAIT: Duration = Duration::from_secs(10);

/// One step of one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Its record is `adding` and Raft's committed membership has it: `learner`.
    Learner(NodeId),
    /// A learner caught up: `ready`.
    Ready(NodeId),
    /// Its record is `removing` and Raft's committed membership no longer has it: `removed`.
    Removed(NodeId),
    /// Add it to Raft's membership as a learner (its record is `adding`).
    Add(NodeId),
    /// Take this learner out of Raft's membership (its record is `removing`, or it has no
    /// current record).
    Remove(NodeId),
    /// A new member was made for a node that holds the role and has no current record
    /// ([`follow_roles`]): its new id.
    Made(NodeId),
    /// The record of a node that no longer holds the role (or is being removed) was marked
    /// `removing` ([`follow_roles`]).
    Unwanted(NodeId),
    /// Make this `ready` controller, a learner, a voter of Raft's membership ([`promotion`]).
    Promote(NodeId),
    /// A `ready` controller that Raft's committed membership has as a voter: `voter`.
    Voter(NodeId),
    /// Take this voter, whose controller record is `removing`, out of the voters (it stays a
    /// learner, which the removal of a learner then takes out: [`demotion`]).
    Demote(NodeId),
    /// This leader's own record is `removing`: hand leadership to this voter first
    /// ([`demotion`]).
    HandOver(NodeId),
}

impl Step {
    /// Whether it changes Raft's membership (at most one such step per pass).
    pub fn changes_raft(self) -> bool {
        matches!(
            self,
            Step::Add(_) | Step::Remove(_) | Step::Promote(_) | Step::Demote(_) | Step::HandOver(_)
        )
    }
}

/// What each member's next step is, from `members` and `raft`; `may_join` says whether a record's
/// node may be added now (it exists, is active, and is enrolled with the record's key). The
/// record steps first, then at most one change of Raft's membership (removals before additions),
/// and only while no change is in progress. Nothing while a record cannot be read.
pub fn plan(
    members: &Members,
    raft: &RaftView,
    may_join: impl Fn(NodeId, &Record) -> bool,
) -> Vec<Step> {
    if members.unreadable().next().is_some() {
        return Vec::new();
    }
    let mut records = Vec::new();
    let mut removals = Vec::new();
    let mut additions = Vec::new();
    let mut current = BTreeSet::new();
    for (id, r) in members.records() {
        if r.is_current() {
            current.insert(id);
        }
        let learner = raft.learners.contains(&id);
        match r.state {
            MemberState::Removing if learner => removals.push(Step::Remove(id)),
            // A voter being removed: [`demotion`] takes it out of the voters, under its own
            // checks; it is then a learner, removed by the arm above.
            MemberState::Removing if raft.voters.contains(&id) => {}
            // Only once no change is in progress: an add still in flight could commit after.
            MemberState::Removing if raft.settled => records.push(Step::Removed(id)),
            MemberState::Removing => {}
            MemberState::Adding if raft.has(id) => records.push(Step::Learner(id)),
            // Wanted in Raft and not there: a record `adding`, or a learner that Raft no longer
            // has (nothing here removes one whose record is current), added again under the same
            // checks as a new one; its record stays as it is, and its node takes the data it
            // misses from the leader.
            _ if wanted_in_raft(r) && !raft.has(id) => {
                if r.address.is_some() && may_join(id, r) {
                    additions.push(Step::Add(id));
                }
            }
            // Made a voter ([`promotion`]): its record follows, once no change is in progress.
            MemberState::Ready
                if r.kind == MemberKind::Controller
                    && raft.voters.contains(&id)
                    && raft.settled =>
            {
                records.push(Step::Voter(id));
            }
            // A controller's is `ready` only once it holds the keys (`crate::controller_keys`).
            MemberState::Learner
                if learner
                    && r.kind == MemberKind::NonVoting
                    && caught_up(raft.matched.get(&id).copied(), raft.last_log) =>
            {
                records.push(Step::Ready(id));
            }
            _ => {}
        }
    }
    // A learner of no current record: what the records say is gone stays gone.
    for id in &raft.learners {
        if !current.contains(id) && !removals.contains(&Step::Remove(*id)) {
            removals.push(Step::Remove(*id));
        }
    }
    if raft.settled
        && let Some(change) = removals.into_iter().chain(additions).next()
    {
        records.push(change);
    }
    records
}

/// The promotion to plan from `members` and `raft`, read on the leader `leader` at `now`, if
/// any: the first `ready` controller record that is a learner of Raft's committed membership,
/// while no change is in progress, whose member is in reach ([`RaftView::in_reach`]) and whose
/// `ready` write the voters have ([`RaftView::voters_have`]: all of them, or a majority once
/// [`READY_WAIT`] has passed since it, by the record's own time); `may_promote` says whether its
/// node may vote now (the node's checks, its report that it runs the controller's services, the
/// level gate). One voter at a time: the next is planned only from the membership this one made.
/// Nothing while a record cannot be read.
pub fn promotion(
    members: &Members,
    raft: &RaftView,
    leader: NodeId,
    now: OffsetDateTime,
    may_promote: impl Fn(NodeId, &Record) -> bool,
) -> Option<Step> {
    if !raft.settled || members.unreadable().next().is_some() {
        return None;
    }
    members
        .records()
        .filter(|(id, r)| {
            r.kind == MemberKind::Controller
                && r.state == MemberState::Ready
                && raft.learners.contains(id)
                && raft.in_reach(*id)
        })
        .find(|(id, r)| {
            let waited = now - r.since >= READY_WAIT;
            members
                .revision(*id)
                .is_some_and(|written| raft.voters_have(leader, written, waited))
                && may_promote(*id, r)
        })
        .map(|(id, _)| Step::Promote(id))
}

/// The removal of a voter to plan from `members` and `raft`, read on the leader `leader`, if any:
/// each controller record `removing` that is a voter of the committed membership is judged in id
/// order, while no change is in progress, and the first that may be taken out
/// ([`torngat_members::voter_removal`]: any voter, the first controller included, but never the
/// last voter, nor when the voters that remain could not form their majority with those in reach)
/// gives the step ([`Step::Demote`]; [`Step::HandOver`] first when it is the leader itself:
/// [`hand_over_to`], with `runs`, whether a voter's node reports that it runs the controller's
/// services). Why each is not taken out only when none may be. Nothing while a record cannot be
/// read.
pub fn demotion(
    members: &Members,
    raft: &RaftView,
    leader: NodeId,
    runs: impl Fn(NodeId) -> bool,
) -> Option<Result<Step, Vec<(NodeId, torngat_members::VoterRemoval)>>> {
    if !raft.settled || members.unreadable().next().is_some() {
        return None;
    }
    let reach = |v: NodeId| v == leader || raft.heard(v);
    let mut refused = Vec::new();
    for (id, r) in members.records() {
        if r.kind != MemberKind::Controller
            || r.state != MemberState::Removing
            || !raft.voters.contains(&id)
        {
            continue;
        }
        if let Err(why) = torngat_members::voter_removal(&raft.voters, reach, id) {
            refused.push((id, why));
            continue;
        }
        if id != leader {
            return Some(Ok(Step::Demote(id)));
        }
        // With no voter to hand leadership to (not expected: the rule needs other voters heard
        // from), the next voter being removed may still go.
        if let Some(to) = hand_over_to(members, raft, id, &runs) {
            return Some(Ok(Step::HandOver(to)));
        }
    }
    (!refused.is_empty()).then_some(Err(refused))
}

/// Who the leader `leader`, being removed, hands leadership to: a voter that can lead at once, in
/// reach ([`RaftView::in_reach`]: caught up, and heard from), comes before one only heard from;
/// within each group, a voter whose record in `members` is not `removing` comes before one that is
/// (#235), then a voter whose node reports that it runs the controller's services (`runs`, #564:
/// a leader whose services have not started serves no API and no control endpoint) comes before
/// one whose node does not, then the lowest id; `runs` is a preference only, never a filter. A
/// voter being removed comes after a staying one even when it runs the services, because it would
/// hand leadership over again, a second change of leader; a staying voter without the services
/// starts them within about 1 s of becoming the leader (#564, owner's decision Q517 b). So a
/// caught-up voter being removed is chosen over a staying voter that is behind; it hands
/// leadership over in turn, and the hand-overs are bounded by the number of caught-up voters being
/// removed. The first controller counts as any other voter.
fn hand_over_to(
    members: &Members,
    raft: &RaftView,
    leader: NodeId,
    runs: impl Fn(NodeId) -> bool,
) -> Option<NodeId> {
    let removing: BTreeSet<NodeId> = members
        .records()
        .filter(|(_, r)| r.state == MemberState::Removing)
        .map(|(id, _)| id)
        .collect();
    // In reach implies heard from: false sorts first.
    raft.voters
        .iter()
        .copied()
        .filter(|v| *v != leader && raft.heard(*v))
        .min_by_key(|v| (!raft.in_reach(*v), removing.contains(v), !runs(*v), *v))
}

#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    #[error("not the leader")]
    NotLeader,
    #[error(transparent)]
    Member(#[from] MemberError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Key(#[from] torngat_store::KeyError),
    #[error(transparent)]
    Level(#[from] torngat_members::level::LevelError),
    #[error("raft: {0}")]
    Raft(String),
    #[error("the change of Raft's membership did not answer in time (it may still be committed)")]
    Timeout,
    #[error("Raft did not show its current membership in time: nothing was planned")]
    ViewLate,
}

/// The value of `key`, if it is there and decodes as `T`.
async fn read<T: serde::de::DeserializeOwned>(
    store: &Store,
    key: &torngat_store::Key,
) -> Result<Option<T>, ReconcileError> {
    let v = store.get(key).await?;
    Ok(v.and_then(|v| serde_json::from_slice(&v.value).ok()))
}

/// Whether a node that reported `agent_version` and the peer protocol number `peer_protocol` may
/// be added to the group at `level`: its release is known and at least the level, and its peer
/// numbers accept the one the level asks for (a node that reports no number counts as 1). A store
/// with no level, as only a test has, asks nothing. A member below the level would send in a
/// number the others no longer take, and one that cannot accept the level's would not understand
/// them.
pub fn may_be_added_at(
    level: Option<Level>,
    agent_version: Option<&str>,
    peer_protocol: Option<u32>,
) -> bool {
    level.is_none_or(|l| {
        agent_version.and_then(crate::level::of_version) >= Some(l)
            && torngat_peer::accepts(
                peer_protocol.unwrap_or(1),
                torngat_members::level::peer_protocol(l),
            )
            .is_ok()
    })
}

/// Why a member's node may not join now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Refused {
    /// Its node is not active, does not hold the role of the record's kind, or is enrolled with
    /// another key than the record's.
    Node,
    /// A record `adding` whose node reports no release, one below the cluster level, or a peer
    /// protocol number that does not accept the level's.
    Release,
    /// A record `adding` while the stored cluster level does not decode: no member is added.
    Level,
    /// A `ready` controller whose node does not report that it runs the controller's services
    /// (`status.runs_controller`): it is not made a voter.
    NotRunning,
}

/// The adds that waited ([`Refused::Release`], [`Refused::Level`]) at the last pass, so that each
/// wait is logged once, and again only after it ended (its record left `adding`, was added, or is
/// no longer judged).
static WAITS: std::sync::Mutex<BTreeSet<(NodeId, Refused)>> =
    std::sync::Mutex::new(BTreeSet::new());

/// Whether the member of `r` should be in Raft's membership (as a learner, then for a
/// controller a voter): its record is `adding`, `learner` or `ready`. Whether its address is
/// required too differs by caller.
fn wanted_in_raft(r: &Record) -> bool {
    matches!(
        r.state,
        MemberState::Adding | MemberState::Learner | MemberState::Ready
    )
}

/// Whether `record`'s node may become a member now: its node record exists, is active and holds
/// the role of the record's kind, its identity holds the key the record holds, and, for a record
/// that is `adding`, its reported
/// release is at least the cluster level ([`may_be_added_at`]; the record stays `adding` until
/// it is). The level is read only for a record `adding`; one that does not decode holds the add.
async fn may_join(store: &Store, record: &Record) -> Result<Result<(), Refused>, ReconcileError> {
    let level = record.state == MemberState::Adding;
    Ok(node_admits(store, record, level).await?.map(|_| ()))
}

/// Whether the member of `record`, a `ready` controller, may be made a voter now: the checks of
/// [`may_join`] with the level gate always (#217: the same check as an add), and its node reports
/// that it runs the controller's services (`status.runs_controller`, the node's word: it can only
/// keep itself from voting, or vote as the controller an administrator made it).
async fn may_promote(
    store: &Store,
    record: &Record,
) -> Result<Result<(), Refused>, ReconcileError> {
    Ok(node_admits(store, record, true).await?.and_then(|n| {
        if n.status.runs_controller == Some(true) {
            Ok(())
        } else {
            Err(Refused::NotRunning)
        }
    }))
}

/// The voters other than this leader (`store`'s) whose node reports that it runs the controller's
/// services (`status.runs_controller`, the node's word), as [`demotion`] takes them for its
/// hand-over (#564). Read only while this leader's own record in `members` is `removing`: empty,
/// with nothing read, otherwise. A preference's input, never a filter: a node record that is not
/// there or does not decode counts as not running them (silently: `read` gives none), one that
/// cannot be read too (logged at debug), and it never fails the pass.
pub async fn hand_over_serving(
    store: &Store,
    members: &Members,
    raft: &RaftView,
) -> BTreeSet<NodeId> {
    let leader = store.id();
    let mut serving = BTreeSet::new();
    if !members
        .records()
        .any(|(id, r)| id == leader && r.state == MemberState::Removing)
    {
        return serving;
    }
    for (id, r) in members.records() {
        if id == leader || !raft.voters.contains(&id) {
            continue;
        }
        let node = match crate::keys::node(&r.node) {
            Ok(k) => read::<torngat_api::node::Node>(store, &k).await,
            Err(e) => Err(e.into()),
        };
        match node {
            Ok(Some(n)) if n.status.runs_controller == Some(true) => {
                serving.insert(id);
            }
            Ok(_) => {}
            Err(e) => tracing::debug!(member = id, error = %e,
                "a voter's node record cannot be read: it counts as not running the \
                 controller's services for the hand-over"),
        }
    }
    serving
}

/// [`may_join`]'s checks, with the level gate when `level`; the node record when they pass.
async fn node_admits(
    store: &Store,
    record: &Record,
    level: bool,
) -> Result<Result<torngat_api::node::Node, Refused>, ReconcileError> {
    let node: Option<torngat_api::node::Node> =
        read(store, &crate::keys::node(&record.node)?).await?;
    let Some(node) = node.filter(|n| {
        n.status.phase == NodePhase::Active
            && n.spec
                .roles
                .iter()
                .any(|r| r.member_kind() == Some(record.kind))
    }) else {
        return Ok(Err(Refused::Node));
    };
    if level {
        let level = match torngat_members::level::read(store).await {
            Ok(l) => l.map(|(s, _)| s.level),
            Err(LevelError::Format(_)) => return Ok(Err(Refused::Level)),
            Err(e) => return Err(e.into()),
        };
        if !may_be_added_at(
            level,
            node.status.agent_version.as_deref(),
            node.status.peer_protocol,
        ) {
            return Ok(Err(Refused::Release));
        }
    }
    let identity: Option<torngat_pki::NodeIdentity> =
        read(store, &crate::keys::node_identity(&record.node)?).await?;
    let same =
        identity.is_some_and(|i| torngat_pki::digest_eq(&i.spki_sha256, &record.spki_sha256));
    Ok(if same { Ok(node) } else { Err(Refused::Node) })
}

/// Whether member `id` is one to add now, as its record and its node are read now: a current
/// record `adding`, `learner` or `ready`, with an address, whose node may join ([`may_join`]).
async fn addable(store: &Store, id: NodeId) -> Result<bool, ReconcileError> {
    let Some(v) = store.get(&torngat_members::record_key(id)?).await? else {
        return Ok(false);
    };
    let Ok(r) = torngat_members::decode(&v.value) else {
        return Ok(false);
    };
    Ok(wanted_in_raft(&r) && r.address.is_some() && may_join(store, &r).await?.is_ok())
}

/// The removals of voters refused at the last pass (none of them could be made), so that each is
/// logged once, and again only after it changed.
static REFUSED_REMOVAL: std::sync::Mutex<Vec<(NodeId, torngat_members::VoterRemoval)>> =
    std::sync::Mutex::new(Vec::new());

/// Logs each of `now`, this pass's refused removals of voters, that the last pass did not refuse
/// for the same reason.
fn log_refused_removal(now: Vec<(NodeId, torngat_members::VoterRemoval)>) {
    let mut last = REFUSED_REMOVAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (id, why) in now.iter().filter(|r| !last.contains(r)) {
        tracing::warn!(member = id, error = %why,
            "a voter being removed is not taken out of the voters now (it stays removing)");
    }
    *last = now;
}

/// Whether member `id` is one to make a voter now, as its record and its node are read now: a
/// current controller record `ready` whose node may vote ([`may_promote`]).
async fn promotable_now(store: &Store, id: NodeId) -> Result<bool, ReconcileError> {
    let Some(v) = store.get(&torngat_members::record_key(id)?).await? else {
        return Ok(false);
    };
    let Ok(r) = torngat_members::decode(&v.value) else {
        return Ok(false);
    };
    let wanted = r.kind == MemberKind::Controller && r.state == MemberState::Ready;
    Ok(wanted && may_promote(store, &r).await?.is_ok())
}

/// Confirms that this replica leads ([`ReconcileError::NotLeader`] when it does not).
pub(crate) async fn confirm(store: &impl torngat_store::Kv) -> Result<(), ReconcileError> {
    store.confirm_leader().await.map_err(not_leader)
}

/// A store call refused because this replica does not lead is [`ReconcileError::NotLeader`]
/// (nothing failed: the leader does the work).
pub(crate) fn not_leader(e: StoreError) -> ReconcileError {
    match e {
        StoreError::NotLeader { .. } => ReconcileError::NotLeader,
        e => e.into(),
    }
}

/// One pass: plans from what the store and Raft say now, and makes each step, this replica
/// confirmed as the leader before each one. The steps made.
pub async fn reconcile_once(
    store: &Store,
    now: OffsetDateTime,
) -> Result<Vec<Step>, ReconcileError> {
    confirm(store).await?;
    let members = torngat_members::read(store).await?;
    let (raft, membership) = RaftView::confirmed(store).await?;
    // The nodes that may be added, read only for the records that would be.
    let mut joinable = BTreeSet::new();
    // The adds that wait, and those the last pass logged.
    let mut waits = BTreeSet::new();
    let logged = WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    for (id, r) in members.records() {
        if !wanted_in_raft(r) || raft.has(id) {
            continue;
        }
        match may_join(store, r).await? {
            Ok(()) => {
                joinable.insert(id);
            }
            Err(Refused::Node) if r.state != MemberState::Adding => {
                // Not left silent: a member whose node no longer passes the checks waits here.
                tracing::warn!(member = id, state = ?r.state,
                    "a member is not in the store's Raft group, and its node cannot be added \
                     back (not active, enrolled with another key, or without the role): take its \
                     role away to remove it");
            }
            Err(Refused::Node) => {}
            Err(why) => {
                if !logged.contains(&(id, why)) {
                    let reason = if why == Refused::Level {
                        "the stored cluster level cannot be read"
                    } else {
                        "its node reports no release, one below the cluster level, or a peer protocol that does not accept the level's"
                    };
                    tracing::warn!(member = id, node = %r.node, "a member is not added: {reason}");
                }
                waits.insert((id, why));
            }
        }
    }
    // The `ready` controllers that are learners: whether each may vote now, read only for those.
    let mut promotable = BTreeSet::new();
    for (id, r) in members.records() {
        if r.kind != MemberKind::Controller
            || r.state != MemberState::Ready
            || !raft.learners.contains(&id)
        {
            continue;
        }
        match may_promote(store, r).await? {
            Ok(()) => {
                promotable.insert(id);
            }
            Err(why) => {
                if !logged.contains(&(id, why)) {
                    tracing::info!(member = id, node = %r.node, reason = ?why,
                        "a controller member that holds the keys is not made a voter yet: its \
                         node must be active with the role, enrolled with its record's key, \
                         report a release at least the cluster level, and run the controller's \
                         services");
                }
                waits.insert((id, why));
            }
        }
    }
    *WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = waits;
    let mut steps = plan(&members, &raft, |id, _| joinable.contains(&id));
    let serving = hand_over_serving(store, &members, &raft).await;
    let refused = match demotion(&members, &raft, store.id(), |id| serving.contains(&id)) {
        Some(Ok(step)) if !steps.iter().any(|s| s.changes_raft()) => {
            steps.push(step);
            Vec::new()
        }
        Some(Err(why)) => why,
        _ => Vec::new(),
    };
    log_refused_removal(refused);
    if !steps.iter().any(|s| s.changes_raft())
        && let Some(p) = promotion(&members, &raft, store.id(), now, |id, _| {
            promotable.contains(&id)
        })
    {
        steps.push(p);
    }
    for step in &steps {
        confirm(store).await?;
        apply(store, *step, membership, now).await?;
    }
    // Leadership handed over: the rest is the next leader's.
    if steps.iter().any(|s| matches!(s, Step::HandOver(_))) {
        return Ok(steps);
    }
    steps.extend(follow_roles(store, now).await?);
    Ok(steps)
}

/// The nodes that hold the role and could not be made a member at the last completed pass, with
/// why: a refusal is logged when it is not in this set (new, or with another reason), and the set
/// is replaced at the end of each completed pass by that pass's refusals, as a wait set would be.
/// So a node refused again after it was made a member, or after a pass in which it was not
/// refused, is logged again; the set holds no more than the nodes refused now.
static REFUSED: std::sync::Mutex<BTreeMap<torngat_api::Name, String>> =
    std::sync::Mutex::new(BTreeMap::new());

/// The refusals of `now` (a completed pass) that `before` (the previous pass) did not hold: those
/// to log.
fn new_refusals<'a>(
    before: &BTreeMap<torngat_api::Name, String>,
    now: &'a BTreeMap<torngat_api::Name, String>,
) -> Vec<(&'a torngat_api::Name, &'a String)> {
    now.iter()
        .filter(|(n, w)| before.get(*n) != Some(*w))
        .collect()
}

/// What a node's record makes of its roles here.
enum Holds {
    /// It holds the role and is not being removed.
    Yes(Box<torngat_api::node::Node>),
    /// It does not hold the role, is being removed, or has no node record (gone).
    No,
    /// Its node record does not decode: nothing is decided.
    Unknown,
}

async fn holds_role(store: &Store, node: &torngat_api::Name) -> Result<Holds, ReconcileError> {
    let Some(v) = store.get(&crate::keys::node(node)?).await? else {
        return Ok(Holds::No);
    };
    let Ok(n) = serde_json::from_slice::<torngat_api::node::Node>(&v.value) else {
        return Ok(Holds::Unknown);
    };
    let holds = n
        .spec
        .roles
        .contains(&torngat_api::node::Role::StandbyController)
        && n.status.phase != NodePhase::Decommissioned;
    Ok(if holds {
        Holds::Yes(Box::new(n))
    } else {
        Holds::No
    })
}

/// Makes the records follow the nodes' roles (see the module's documentation), from the records
/// as read now: a new member for each node that holds the role, has a non-voting record and none
/// that is not removed, and passes the checks of the role's grant (its address chosen as at the
/// grant: `spec.peer_address`, else its control connection's; a refusal logged at warn while it
/// is new to the previous pass's refusals, [`REFUSED`]); `removing` for each current
/// non-voting record (`adding`, `learner` or `ready`) whose node no longer holds the role or is
/// being removed, or whose node record is gone. Nothing while a record cannot be read, and nothing
/// for a node whose node record does not decode. Each write confirms the leadership first and
/// keeps the records'
/// rules (`create` reads one view, `set_state` is a compare-and-swap from the state read).
pub async fn follow_roles(store: &Store, now: OffsetDateTime) -> Result<Vec<Step>, ReconcileError> {
    let members = torngat_members::read(store).await?;
    if members.unreadable().next().is_some() {
        return Ok(Vec::new());
    }
    let mut steps = Vec::new();
    let mut refused = BTreeMap::new();
    let nodes: BTreeSet<_> = members
        .records()
        .filter(|(_, r)| r.kind == MemberKind::NonVoting)
        .map(|(_, r)| r.node.clone())
        .collect();
    for node in nodes {
        let current = match members.current(&node) {
            Ok(c) => c,
            // Two current records: nothing is decided for that node.
            Err(_) => continue,
        };
        match current {
            None => {
                let Holds::Yes(n) = holds_role(store, &node).await? else {
                    continue;
                };
                let grant = torngat_members::admit::Grant::NewMember;
                let new =
                    match torngat_members::admit::admissible(store, n.as_ref(), &members, grant)
                        .await
                    {
                        Ok(new) if new.kind == MemberKind::NonVoting => new,
                        Ok(_) => continue,
                        Err(e) => {
                            refused.insert(node.clone(), e.to_string());
                            continue;
                        }
                    };
                confirm(store).await?;
                match torngat_members::create(store, &new, now).await {
                    Ok(id) => {
                        tracing::info!(%node, member = id, "member record made for the role (adding)");
                        steps.push(Step::Made(id));
                    }
                    Err(MemberError::AlreadyMember { .. }) => {}
                    // The member gate's first half, in `create`'s own view (a record of the node
                    // made and ended since this pass read the records): a refusal of this node,
                    // not of the pass. `BadForm` is one of the node's cleared marks that cannot be
                    // read; an unreadable counter is `Format`, which fails the pass (below).
                    Err(e @ (MemberError::NotCleared { .. } | MemberError::BadForm { .. })) => {
                        refused.insert(node.clone(), e.to_string());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Some((id, _, r))
                if r.kind == MemberKind::NonVoting
                    && matches!(
                        r.state,
                        MemberState::Adding | MemberState::Learner | MemberState::Ready
                    ) =>
            {
                // A node record that is gone counts as one that does not hold the role: a
                // record made while its node was being deleted ends.
                let Holds::No = holds_role(store, &node).await? else {
                    continue;
                };
                confirm(store).await?;
                // A standby's record only: one made a controller's meanwhile is left as it is.
                match torngat_members::set_state_of(
                    store,
                    id,
                    MemberKind::NonVoting,
                    &[r.state],
                    MemberState::Removing,
                    now,
                )
                .await
                {
                    Ok(_) => {
                        tracing::info!(%node, member = id,
                            "member record marked removing: its node no longer holds the role");
                        steps.push(Step::Unwanted(id));
                    }
                    Err(MemberError::State { .. } | MemberError::Removed(_)) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Some(_) => {}
        }
    }
    let mut last = REFUSED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (node, why) in new_refusals(&last, &refused) {
        tracing::warn!(%node, error = %why,
            "a node holds the role standby-controller but cannot become a member now: it will \
             when it passes the role's checks (or take the role away)");
    }
    *last = refused;
    Ok(steps)
}

/// Makes `step`, from the effective membership at `membership` for a change of Raft's.
pub async fn apply(
    store: &Store,
    step: Step,
    membership: Option<openraft::alias::LogIdOf<TypeConfig>>,
    now: OffsetDateTime,
) -> Result<(), ReconcileError> {
    // `ready` is a standby's step only: a record made a controller's meanwhile is left as it is
    // (the kind is part of the compare-and-swap).
    let set = |id, kind: Option<MemberKind>, from, to| async move {
        let moved = match kind {
            Some(k) => torngat_members::set_state_of(store, id, k, &[from], to, now).await,
            None => torngat_members::set_state(store, id, &[from], to, now).await,
        };
        match moved {
            Ok(_) => {
                tracing::info!(member = id, state = ?to, "member record moved");
                Ok(())
            }
            // Moved already (by an earlier pass or another leader), or removed for good: nothing
            // to do.
            Err(MemberError::State { .. } | MemberError::Removed(_)) => Ok(()),
            Err(e) => Err(ReconcileError::from(e)),
        }
    };
    let edit = match step {
        Step::Learner(id) => {
            return set(id, None, MemberState::Adding, MemberState::Learner).await;
        }
        Step::Ready(id) => {
            let standby = Some(MemberKind::NonVoting);
            return set(id, standby, MemberState::Learner, MemberState::Ready).await;
        }
        Step::Removed(id) => {
            return set(id, None, MemberState::Removing, MemberState::Removed).await;
        }
        Step::Voter(id) => {
            let controller = Some(MemberKind::Controller);
            return set(id, controller, MemberState::Ready, MemberState::Voter).await;
        }
        Step::Promote(id) => {
            // Read again just before the change: a record moved on since the pass read it (its
            // role taken away: `removing`) or a node that no longer passes is not made a voter.
            if !promotable_now(store, id).await? {
                tracing::info!(member = id, "no longer to be made a voter: skipped");
                return Ok(());
            }
            ChangeMembers::AddVoterIds(BTreeSet::from([id]))
        }
        // Planned from a record `removing` (a removed record never comes back, and a voter's is
        // `removing` only once the API checked it): the voter stays a learner, then is removed.
        Step::Demote(id) => ChangeMembers::RemoveVoters(BTreeSet::from([id])),
        Step::HandOver(to) => {
            tracing::info!(to, "this leader is being removed: handing leadership over");
            return match store.transfer_leader(to, HAND_OVER_WAIT).await {
                // Not seen in time: the next pass, on whichever replica leads, goes on.
                Ok(()) | Err(StoreError::Unavailable) => Ok(()),
                Err(StoreError::NotLeader { .. }) => Err(ReconcileError::NotLeader),
                Err(e) => Err(e.into()),
            };
        }
        // Made by `follow_roles`, never planned.
        Step::Made(_) | Step::Unwanted(_) => return Ok(()),
        Step::Add(id) => {
            // Read again just before the change: a record moved on since the pass read it (its
            // role taken away: `removing`) or a node that no longer passes is not added.
            if !addable(store, id).await? {
                tracing::info!(member = id, "no longer to be added: skipped");
                return Ok(());
            }
            ChangeMembers::AddNodes(BTreeMap::from([(id, Node::default())]))
        }
        Step::Remove(id) => ChangeMembers::RemoveNodes(BTreeSet::from([id])),
    };
    let precondition = Precondition::LastMembershipLogId {
        last_membership_log_id: membership,
    };
    tracing::info!(?step, "changing the store's Raft membership");
    // A voter taken out stays a learner (`retain`): the removal of a learner ends it.
    let retain = matches!(step, Step::Demote(_));
    tokio::time::timeout(
        CHANGE_TIMEOUT,
        store
            .raft()
            .change_membership_if(edit, retain, [precondition]),
    )
    .await
    .map_err(|_| ReconcileError::Timeout)?
    .map_err(|e| ReconcileError::Raft(e.to_string()))?;
    Ok(())
}

/// The reconciler's loop: a pass every `every` while this replica takes itself for the leader
/// (each pass confirms it), until the store closes.
pub async fn run(store: Store, every: Duration) {
    loop {
        if store.believes_leader() {
            match reconcile_once(&store, OffsetDateTime::now_utc()).await {
                Ok(_) | Err(ReconcileError::NotLeader) => {}
                Err(ReconcileError::Store(StoreError::Closed)) => return,
                Err(e) => tracing::warn!(error = %e, "membership pass failed"),
            }
        }
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests;
