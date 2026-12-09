//! Offline work on a stopped store whose Raft group lost its majority (#234): what the store holds
//! ([`summary`]) and the forced entry that makes one surviving voter the only voter
//! ([`force_single_voter`]).
//!
//! Both run on a stopped store's directory, with no Raft core. They are for the recovery command
//! only, which runs them on a copy of the survivor's store, never on the original: the forced
//! write is Raft state written by hand. What follows from it is in `docs/SECURITY-NOTES.md`
//! (**store**).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use openraft::alias::{EntryOf, LogIdOf, StoredMembershipOf, VoteOf};
use openraft::entry::RaftEntry;
use openraft::impls::leader_id_adv::LeaderId;
use openraft::storage::{IOFlushed, RaftLogStorage, RaftStateMachine};
use openraft::type_config::TypeConfigExt;
use openraft::{EntryPayload, LogId, Membership, RaftLogReader, Vote};
use openraft_log_wal::WalLogStore;

use crate::sm::StateMachine;
use crate::types::{Node, NodeId, TypeConfig};

/// The position of a log entry: the term and node of the leader that wrote it, and its index.
/// Ordered as Raft orders log ids (term, then node, then index).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogPosition {
    pub term: u64,
    pub leader: NodeId,
    pub index: u64,
}

impl std::fmt::Display for LogPosition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}-{}", self.term, self.leader, self.index)
    }
}

impl From<&LogIdOf<TypeConfig>> for LogPosition {
    fn from(l: &LogIdOf<TypeConfig>) -> Self {
        Self {
            term: l.leader_id.term,
            leader: l.leader_id.node_id,
            index: l.index,
        }
    }
}

impl LogPosition {
    fn log_id(self) -> LogIdOf<TypeConfig> {
        LogId {
            leader_id: LeaderId {
                term: self.term,
                node_id: self.leader,
            },
            index: self.index,
        }
    }
}

/// A replica's stored vote: the term, the node voted for, and whether a quorum granted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StoredVote {
    pub term: u64,
    pub node: NodeId,
    pub committed: bool,
}

impl std::fmt::Display for StoredVote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = if self.committed {
            "committed"
        } else {
            "not committed"
        };
        write!(f, "term {} for {} ({state})", self.term, self.node)
    }
}

impl From<&VoteOf<TypeConfig>> for StoredVote {
    fn from(v: &VoteOf<TypeConfig>) -> Self {
        Self {
            term: v.leader_id.term,
            node: v.leader_id.node_id,
            committed: v.committed,
        }
    }
}

/// A membership a stopped store holds: the one its state machine applied, or a membership entry
/// of its log after that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldMembership {
    /// The entry that made it (`None`: the state machine holds no membership).
    pub at: Option<LogPosition>,
    /// Its voter sets: one, or two during a joint change.
    pub voters: Vec<BTreeSet<NodeId>>,
    /// Its members that are not voters.
    pub learners: BTreeSet<NodeId>,
}

impl HeldMembership {
    fn of(at: Option<&LogIdOf<TypeConfig>>, m: &Membership<NodeId, Node>) -> Self {
        let voters: BTreeSet<NodeId> = m.voter_ids().collect();
        Self {
            at: at.map(LogPosition::from),
            voters: m.get_joint_config().clone(),
            learners: m
                .nodes()
                .map(|(id, _)| *id)
                .filter(|id| !voters.contains(id))
                .collect(),
        }
    }
}

/// What a stopped store holds of its Raft state ([`summary`]). Log positions only: no key, no
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Its stored vote (`None`: it never voted nor was initialized).
    pub vote: Option<StoredVote>,
    /// Its log's last entry (after a purge of every entry: the purged one).
    pub last_log: Option<LogPosition>,
    /// The last entry purged from its log (its snapshot covers it).
    pub purged: Option<LogPosition>,
    /// The commit its log recorded, which may be behind the real one (it is not flushed on its
    /// own).
    pub committed: Option<LogPosition>,
    /// The last entry its state machine applied.
    pub applied: Option<LogPosition>,
    /// The memberships it holds: the applied one, then each membership entry of its log after the
    /// applied entry, in log order. The last one is what Raft takes as its membership at start.
    pub memberships: Vec<HeldMembership>,
}

impl Summary {
    /// Every voter of every membership it holds.
    pub fn voters(&self) -> BTreeSet<NodeId> {
        self.memberships
            .iter()
            .flat_map(|m| m.voters.iter().flatten().copied())
            .collect()
    }

    /// Whether `id` is a voter in every membership it holds (in each voter set of a joint one),
    /// and it holds one.
    pub fn votes_in_each(&self, id: NodeId) -> bool {
        !self.memberships.is_empty()
            && self
                .memberships
                .iter()
                .all(|m| m.voters.iter().all(|set| set.contains(&id)))
    }

    /// How many entries its log holds after the applied one: what Raft applies once it commits
    /// them.
    pub fn tail_len(&self) -> u64 {
        let applied = self.applied.map_or(0, |a| a.index + 1);
        self.last_log
            .map_or(0, |l| (l.index + 1).saturating_sub(applied))
    }
}

/// Why [`summary`] or [`force_single_voter`] refused, or failed. Names log positions only.
#[derive(Debug, thiserror::Error)]
pub enum OfflineError {
    /// Another store, in this process or another, holds the directory open.
    #[error("{0}: the store is open")]
    Open(String),
    /// The directory holds no store, or one that was never initialized (no vote, no log, no
    /// membership).
    #[error("{0}: no initialized store")]
    NotInitialized(String),
    /// The vote or the last entry is not the one the caller read: the store changed since.
    #[error("the store changed since it was read: its vote is {vote}, its last entry {last}")]
    Moved { vote: StoredVote, last: LogPosition },
    /// The node named is not a voter in every membership the store holds.
    #[error("member {0} is not a voter in every membership the store holds")]
    NotAVoter(NodeId),
    /// The state machine applied an entry past the log's last one (a log entry lost in a crash
    /// after its commit was applied). Raft repairs it at its next start (it purges the log up to
    /// the applied entry); started once with no network and stopped, the store can be read again.
    #[error(
        "the state machine applied {applied}, past the log's last entry {last}: start the store \
         once with no network so that Raft repairs its log, then read it again"
    )]
    LogBehindApplied {
        last: LogPosition,
        applied: LogPosition,
    },
    /// The vote is below the log's last entry: no Raft replica writes that.
    #[error("the vote ({vote}) is below the log's last entry ({last})")]
    VoteBelowLog { vote: StoredVote, last: LogPosition },
    #[error("storage: {0}")]
    Io(#[from] io::Error),
}

/// The log and the state machine of a stopped store, opened with no Raft core.
struct Opened {
    log: WalLogStore<TypeConfig>,
    sm: StateMachine,
}

impl Opened {
    /// Opens the store in `dir`, refused while it is open elsewhere. It never makes a store: a
    /// directory without a log and a database is [`OfflineError::NotInitialized`].
    fn open(dir: &Path) -> Result<Self, OfflineError> {
        let name = || dir.display().to_string();
        let (log_dir, sm_dir) = (dir.join("log"), dir.join("sm"));
        if !log_dir.is_dir() || !sm_dir.is_dir() {
            return Err(OfflineError::NotInitialized(name()));
        }
        match crate::lock(dir) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(OfflineError::Open(name()));
            }
            Err(e) => return Err(e.into()),
            // Released at once: the log and the database take the same locks when they open.
            Ok(_held) => {}
        }
        let log_dir = log_dir.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "data directory path is not valid UTF-8",
            )
        })?;
        Ok(Self {
            log: WalLogStore::open(log_dir)?,
            sm: StateMachine::open(sm_dir)?,
        })
    }

    /// What it holds ([`Summary`]), and the last membership it holds (what Raft takes at start).
    async fn read(&mut self) -> Result<(Summary, Option<Membership<NodeId, Node>>), OfflineError> {
        let vote = self.log.read_vote().await?;
        let state = self.log.get_log_state().await?;
        let committed = self.log.read_committed().await?;
        let (applied, applied_membership): (_, StoredMembershipOf<TypeConfig>) =
            self.sm.applied_state().await?;
        let mut memberships = Vec::new();
        let mut last_membership = None;
        if applied_membership.log_id().is_some() {
            memberships.push(HeldMembership::of(
                applied_membership.log_id().as_ref(),
                applied_membership.membership(),
            ));
            last_membership = Some(applied_membership.membership().clone());
        }
        // The log's entries after the applied one (none before its purged one), a bounded number
        // at a time.
        let from = [applied.as_ref(), state.last_purged_log_id.as_ref()]
            .into_iter()
            .flatten()
            .map(|l| l.index + 1)
            .max()
            .unwrap_or(0);
        let end = state.last_log_id.as_ref().map_or(0, |l| l.index + 1);
        let mut start = from;
        while start < end {
            let to = end.min(start + 64);
            let entries: Vec<EntryOf<TypeConfig>> = self.log.try_get_log_entries(start..to).await?;
            if entries.len() as u64 != to - start {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the log has a gap in [{start}, {to})"),
                )
                .into());
            }
            for e in &entries {
                if let Some(m) = e.get_membership() {
                    memberships.push(HeldMembership::of(Some(&e.log_id), &m));
                    last_membership = Some(m);
                }
            }
            start = to;
        }
        let summary = Summary {
            vote: vote.as_ref().map(StoredVote::from),
            last_log: state.last_log_id.as_ref().map(LogPosition::from),
            purged: state.last_purged_log_id.as_ref().map(LogPosition::from),
            committed: committed.as_ref().map(LogPosition::from),
            applied: applied.as_ref().map(LogPosition::from),
            memberships,
        };
        Ok((summary, last_membership))
    }

    /// Closes both and waits until their directory locks are free again.
    async fn close(self) {
        let (log_released, sm_released) = (self.log.released(), self.sm.released());
        drop(self);
        let _ = log_released.await;
        let _ = sm_released.await;
    }
}

/// What a stopped store holds of its Raft state: its vote, its log's last, purged and committed
/// entries, its state machine's applied entry, and each membership it holds ([`Summary`]).
///
/// It opens the store's log and database with no Raft core and changes no Raft state, but
/// opening them may write their own files (as [`crate::applied_rows`] says): run it on a copy
/// where the original must stay as it was. Refused while the store is open
/// ([`OfflineError::Open`]); a directory without a store is [`OfflineError::NotInitialized`].
pub async fn summary(dir: &Path) -> Result<Summary, OfflineError> {
    let mut opened = Opened::open(dir)?;
    let read = opened.read().await;
    opened.close().await;
    Ok(read?.0)
}

/// What [`force_single_voter`] wrote, or found already written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forced {
    /// The vote written: `expected_vote`'s term + 1, for this node, committed.
    pub vote: StoredVote,
    /// The forced membership entry: at that term and node, at the index after
    /// `expected_last`.
    pub entry: LogPosition,
    /// `false` when both were already there (a second run): nothing was written.
    pub written: bool,
}

/// What [`force_single_voter`] writes for the forced entry `at` (whose leader is the node made the
/// only voter, with its `node`): that node's committed vote at the entry's term, and the entry, a
/// membership whose only voter is that node.
fn forced(at: LogPosition, node: Node) -> io::Result<(VoteOf<TypeConfig>, EntryOf<TypeConfig>)> {
    let id = at.leader;
    let membership = Membership::new(vec![BTreeSet::from([id])], BTreeMap::from([(id, node)]))
        .map_err(io::Error::other)?;
    let entry = EntryOf::<TypeConfig> {
        log_id: at.log_id(),
        payload: EntryPayload::Membership(membership),
    };
    Ok((Vote::new_committed(at.term, id), entry))
}

/// Makes `id` the only voter of the stopped store in `dir`, which must have voted `expected_vote`
/// and whose log must end at `expected_last` (what the caller read with [`summary`] and showed),
/// by writing, with no Raft core:
///
/// 1. the vote `(expected_vote.term + 1, id, committed)`, flushed;
/// 2. after `expected_last`, one entry under that term and `id`: a membership whose only voter is
///    `id` (its node as the last membership the store holds has it), no learner; flushed.
///
/// Nothing else: no commit, nothing in the state machine, no snapshot. It is what Raft's own
/// `initialize` writes, at that term and index instead of the first ones. When the store starts
/// as `id`, its vote is its own and committed, so it campaigns at once a term above, is the only
/// voter, leads, and its first entry commits everything before it: the whole log after the
/// applied entry, entries that were never committed included, then the forced entry.
///
/// Why no other node can hold an entry with the forced entry's log id: the id names its leader
/// `(term, id)`; only `id` writes entries under its own leader id, and only after it stored a
/// vote of that term, which never goes down; its stored vote was below that term. So the forced
/// entry is the only entry ever written under it.
///
/// Refused, with nothing written:
/// - [`OfflineError::Open`] while the store is open, [`OfflineError::NotInitialized`] for a
///   directory without an initialized store;
/// - [`OfflineError::Moved`] when its vote or its last entry is not what the caller read;
/// - [`OfflineError::NotAVoter`] when `id` is not a voter in every membership the store holds;
/// - [`OfflineError::LogBehindApplied`] when its state machine applied past its log;
/// - [`OfflineError::VoteBelowLog`] for a vote below the log's last entry.
///
/// Run again on a store that already holds this vote and this entry as its last: nothing is
/// written ([`Forced::written`] `false`). A store that holds the vote and not the entry (a stop
/// between the two) is [`OfflineError::Moved`]: the copy it was made in is thrown away.
pub async fn force_single_voter(
    dir: &Path,
    id: NodeId,
    expected_last: LogPosition,
    expected_vote: StoredVote,
) -> Result<Forced, OfflineError> {
    let mut opened = Opened::open(dir)?;
    let res = force(&mut opened, dir, id, expected_last, expected_vote).await;
    opened.close().await;
    res
}

async fn force(
    opened: &mut Opened,
    dir: &Path,
    id: NodeId,
    expected_last: LogPosition,
    expected_vote: StoredVote,
) -> Result<Forced, OfflineError> {
    let (summary, membership) = opened.read().await?;
    let done = Forced {
        vote: StoredVote {
            term: expected_vote.term + 1,
            node: id,
            committed: true,
        },
        entry: LogPosition {
            term: expected_vote.term + 1,
            leader: id,
            index: expected_last.index + 1,
        },
        written: false,
    };
    let (Some(vote), Some(last)) = (summary.vote, summary.last_log) else {
        return Err(OfflineError::NotInitialized(dir.display().to_string()));
    };
    if vote == done.vote && last == done.entry {
        // A second run: the last entry must be the forced membership itself.
        let held = summary.memberships.last();
        if held.is_some_and(|m| {
            m.at == Some(done.entry)
                && m.voters == vec![BTreeSet::from([id])]
                && m.learners.is_empty()
        }) {
            return Ok(done);
        }
    }
    if vote != expected_vote || last != expected_last {
        return Err(OfflineError::Moved { vote, last });
    }
    if let Some(applied) = summary.applied
        && applied.index > last.index
    {
        return Err(OfflineError::LogBehindApplied { last, applied });
    }
    if vote.term < last.term {
        return Err(OfflineError::VoteBelowLog { vote, last });
    }
    let node = membership
        .and_then(|m| m.get_node(&id).cloned())
        .filter(|_| summary.votes_in_each(id))
        .ok_or(OfflineError::NotAVoter(id))?;
    let (forced_vote, entry) = forced(done.entry, node)?;

    opened.log.save_vote(&forced_vote).await?;
    let (tx, rx) = TypeConfig::oneshot();
    opened.log.append([entry], IOFlushed::signal(tx)).await?;
    rx.await.map_err(io::Error::other)??;
    Ok(Forced {
        written: true,
        ..done
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The forced entry as the log stores it (MessagePack with names, as `openraft-log-wal`'s
    /// codec writes it). Known-answer vector: only ever added to. An upgrade of openraft that
    /// changes this encoding fails here.
    #[test]
    fn the_forced_entry_known_answer() {
        let at = LogPosition {
            term: 7,
            leader: 2,
            index: 42,
        };
        let node = Node {
            addr: "member-2".into(),
        };
        let (v, entry) = forced(at, node).unwrap();
        assert_eq!(
            StoredVote::from(&v),
            StoredVote {
                term: 7,
                node: 2,
                committed: true
            }
        );
        assert_eq!(LogPosition::from(&entry.log_id), at);
        let bytes = rmp_serde::to_vec_named(&entry).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        // {log_id: {leader_id: {term: 7, node_id: 2}, index: 42},
        //  payload: {Membership: {configs: [[2]], nodes: {2: {addr: "member-2"}}}}}
        let known = "82a66c6f675f696482a96c65616465725f696482a47465726d07a76e6f64655f696402a5696e6465782a\
                     a77061796c6f616481aa4d656d6265727368697082a7636f6e66696773919102a56e6f646573810281\
                     a461646472a86d656d6265722d32";
        assert_eq!(hex, known);
        // And these bytes read back as the same entry.
        let read: EntryOf<TypeConfig> = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(read, entry);
    }

    /// A store whose vote is below its log's last entry (no Raft replica writes that; made here
    /// by hand) is refused before anything is written: the forced term would not be above the
    /// log's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_vote_below_the_log_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut log =
            WalLogStore::<TypeConfig>::open(dir.path().join("log").to_str().unwrap()).unwrap();
        log.save_vote(&Vote::new(1, 1)).await.unwrap();
        let last = LogPosition {
            term: 3,
            leader: 2,
            index: 0,
        };
        let entry = EntryOf::<TypeConfig> {
            log_id: last.log_id(),
            payload: EntryPayload::Membership(Membership::new_with_defaults(
                vec![BTreeSet::from([1, 2, 3])],
                [],
            )),
        };
        let (tx, rx) = TypeConfig::oneshot();
        log.append([entry], IOFlushed::signal(tx)).await.unwrap();
        rx.await.unwrap().unwrap();
        let released = log.released();
        drop(log);
        let _ = released.await;
        drop(StateMachine::open(dir.path().join("sm")).unwrap());

        let seen = summary(dir.path()).await.unwrap();
        let vote = StoredVote {
            term: 1,
            node: 1,
            committed: false,
        };
        assert_eq!((seen.vote, seen.last_log), (Some(vote), Some(last)));
        let res = force_single_voter(dir.path(), 1, last, vote).await;
        assert!(
            matches!(res, Err(OfflineError::VoteBelowLog { .. })),
            "{res:?}"
        );
        assert_eq!(summary(dir.path()).await.unwrap(), seen);
    }
}
