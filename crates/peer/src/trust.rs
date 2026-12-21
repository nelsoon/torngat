//! What Raft would take on trust from another member, checked before it does (#205): pure
//! checks, without I/O.
//!
//! - A vote's term is bounded ([`term_within`], [`crate::MAX_TERM_JUMP`]): on the listener
//!   against this replica's own term, on the dialer against the term of the request an answer
//!   answers; any on the listener of a replica that is joining, from its named or introduced
//!   leader alone (another voter it already knows is bounded). So no voter can bring the term of
//!   a replica that has joined to its end with one message.
//! - An append's answer is checked against the request it answers ([`check_append_answer`]):
//!   openraft 0.10.2 asserts on an acknowledgement outside the request only in debug builds, and
//!   unwraps on a conflict answered to a heartbeat without a previous log id (its heartbeat task
//!   then panics).
//! - A vote's claim of a hand-over (`leadership_transfer_from`) is honoured only once this
//!   replica has noted that hand-over for that candidate ([`HandOvers`]).

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use openraft::alias::{LogIdOf, VoteOf};
use torngat_store::{NodeId, TypeConfig};

use crate::service::AppendAnswer;

/// The dialer's refusal of an answer whose vote is too far above the request's term.
pub(crate) const ANSWER_TERM_TOO_FAR: &str = "a vote too far above the request's term";
/// The listener's refusal of a request whose vote is too far above this replica's term.
pub(crate) const REQUEST_TERM_TOO_FAR: &str = "a vote too far above this replica's term";

/// The dialer's refusals of an append's answer that does not answer its request.
pub(crate) const ACCEPTED_OUTSIDE: &str = "an acknowledgement outside the request";
pub(crate) const CONFLICT_ELSEWHERE: &str = "a conflict not at the request's previous log id";
pub(crate) const VOTE_NOT_HIGHER: &str = "a higher vote that is not higher";

/// Whether a vote at the term `theirs` may be taken by a party at the term `own`: at most `jump`
/// above it. No exemption at term 0: a request never carries term 0 (a candidate's and a
/// pre-vote's term are its own plus one, a leader's at least 1), and a replica's metrics show 0
/// before its core has read its stored vote.
pub(crate) fn term_within(own: u64, theirs: u64, jump: u64) -> bool {
    theirs <= own.saturating_add(jump)
}

/// Whether the listener takes a request at the term `theirs` on a replica whose metrics show the
/// term `own`: any when its caller `leads_joining` (the replica has not applied its own addition
/// and the caller is its named or introduced leader, whose term may be far ahead of its own:
/// [`crate::auth::Authority::leads_joining`]), else [`term_within`]. Never inferred from
/// `own == 0`: a restarted voter shows 0 until its core has started.
pub(crate) fn request_term(
    leads_joining: impl FnOnce() -> bool,
    own: u64,
    theirs: u64,
    jump: u64,
) -> bool {
    // The bound first: whether the caller leads a joining replica is read only past it.
    term_within(own, theirs, jump) || leads_joining()
}

/// An append's answer, checked against the request it answers: its previous log id `prev`, its
/// last log id `last` (its last entry's, else `prev`) and its vote. `Err` names why it is refused.
///
/// - `Accepted(m)`: `prev <= m <= last` (an absent log id is below every log id), as openraft
///   asserts in debug builds only (`network/stream_append_trait.rs`).
/// - `Conflict { log_id, .. }`: the request had a previous log id and `log_id` is it, as
///   openraft's `AppendError::Conflict` documents ("the `prev_log_id` of the rejected request");
///   its heartbeat task unwraps the request's previous log id on a conflict. The hint is not
///   checked: openraft compares each sample with its own log before it uses one.
/// - `HigherVote(v)`: `v` is above the request's vote, and its term within `jump` of the
///   request's ([`term_within`]).
pub(crate) fn check_append_answer(
    prev: Option<&LogIdOf<TypeConfig>>,
    last: Option<&LogIdOf<TypeConfig>>,
    vote: &VoteOf<TypeConfig>,
    jump: u64,
    answer: &AppendAnswer,
) -> Result<(), &'static str> {
    match answer {
        AppendAnswer::Accepted(m) => {
            if prev <= m.as_ref() && m.as_ref() <= last {
                Ok(())
            } else {
                Err(ACCEPTED_OUTSIDE)
            }
        }
        AppendAnswer::Conflict { log_id, .. } => {
            if prev == Some(log_id) {
                Ok(())
            } else {
                Err(CONFLICT_ELSEWHERE)
            }
        }
        AppendAnswer::HigherVote(v) => {
            if v <= vote {
                Err(VOTE_NOT_HIGHER)
            } else {
                answer_term(vote, v, jump)
            }
        }
    }
}

/// The vote `theirs` of an answer to a request that carried `ours`: within `jump` of its term.
pub(crate) fn answer_term(
    ours: &VoteOf<TypeConfig>,
    theirs: &VoteOf<TypeConfig>,
    jump: u64,
) -> Result<(), &'static str> {
    if term_within(ours.leader_id.term, theirs.leader_id.term, jump) {
        Ok(())
    } else {
        Err(ANSWER_TERM_TOO_FAR)
    }
}

/// The hand-overs this replica has noted (#205 205-A): for each ordering leader (its vote's node),
/// the vote it ordered under and the member it named, [`crate::MAX_HAND_OVERS_NOTED`] at most (the
/// oldest is dropped for one more). Noted when a hand-over is taken from its leader (whose vote
/// names the caller, so a member writes only its own entry) and, on the leader, when it sends one
/// (it never receives its own broadcast). Shared by the replica's dialer and its listeners.
///
/// No lifetime: openraft honours a claim only while it is the voter's own vote, and a leader that
/// ordered a hand-over never leads on under that vote. In memory only: a restart forgets them.
#[derive(Debug, Default)]
pub struct HandOvers {
    noted: Mutex<Vec<(VoteOf<TypeConfig>, NodeId)>>,
    /// Woken at each note, for the claims that wait for one ([`HandOvers::wait_ordered`]).
    changed: tokio::sync::Notify,
}

impl HandOvers {
    /// Notes that the leader of `vote` handed over to `to`, in place of that leader's last note.
    pub(crate) fn note(&self, vote: VoteOf<TypeConfig>, to: NodeId) {
        {
            let mut noted = self.noted.lock().unwrap_or_else(PoisonError::into_inner);
            noted.retain(|(v, _)| v.leader_id.node_id != vote.leader_id.node_id);
            if noted.len() >= crate::MAX_HAND_OVERS_NOTED {
                noted.remove(0);
            }
            noted.push((vote, to));
        }
        self.changed.notify_waiters();
    }

    /// Whether the hand-over of exactly `vote` to `candidate` is noted.
    pub(crate) fn ordered(&self, vote: &VoteOf<TypeConfig>, candidate: NodeId) -> bool {
        self.noted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(v, to)| v == vote && *to == candidate)
    }

    /// Whether the hand-over of `vote` to `candidate` is noted now or within `within`. Holds no
    /// lock while it waits; dropping it ends the wait.
    pub(crate) async fn wait_ordered(
        &self,
        vote: &VoteOf<TypeConfig>,
        candidate: NodeId,
        within: Duration,
    ) -> bool {
        tokio::time::timeout(within, async {
            loop {
                // Registered before the check: a note made between the two still wakes it.
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.ordered(vote, candidate) {
                    return;
                }
                changed.await;
            }
        })
        .await
        .is_ok()
    }
}
