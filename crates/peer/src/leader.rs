//! A member that was away repairs itself by asking the voters it knows (#141).
//!
//! A replica that missed the whole addition of a controller refuses that controller's calls (its
//! records do not hold it): if that controller leads, the replica never catches up by itself. So
//! a replica with no working leader asks every voter of its committed membership which leader it
//! follows (`Cluster.Leader`, [`round`]), and takes a leader its records do not hold only when a
//! majority of those voters name the same one ([`count`]).
//!
//! - **Who answers** (Q260 a): only a controller's listener is given the answer ([`Naming`]), and
//!   it names a leader only while this replica is a voter of its own committed membership; else
//!   `NONE`. The answer comes from a read behind the leader's read index made for that request.
//! - **Who asks**: every member with no working leader, a controller that votes and a standby
//!   alike. It asks each voter of its committed membership other than itself whose record here is
//!   a controller's and not removed, all at once, each over the dialer's kept connection to that
//!   voter (the one Raft uses, Q271 a: a round makes no new handshake on a voter once it is
//!   made), which verifies that voter's name and pinned key, each with a nonce of its own, within
//!   one deadline for the round.
//! - **The count** (Q259 a, Q269 a): the total is the number of voters of the committed membership
//!   (the union of both sets of a joint one), the asker included when it votes; it gives no
//!   answer. A leader is agreed when more than half of that total name it in one round, the same
//!   on four values: its id, node, address and key hash. A voter counts once; `LEADS` counts for
//!   its sender, at this replica's own record of it; `FOLLOWS` that names the asker or its sender
//!   is dropped; `NONE`, a refusal, a failure and a timeout count for no one. No answer is kept from
//!   one round to the next.
//! - **The introduction** ([`Introductions`]): an agreed leader with no record here, which passes
//!   [`screen`], is held in memory (one at a time, for every listener of the replica) for
//!   [`crate::INTRODUCTION_LIFE`] from the last round that agreed on it. While it is held its
//!   address reaches the handshake, and a caller whose certificate names its node with its key
//!   may make an append or a snapshot under its id, and no other call ([`crate::auth`]). It ends
//!   once the records hold its id, at the end of its life, when a round agrees on another leader,
//!   and with the process.
//!
//! It does not change Raft's trust in a voter (docs/SECURITY-NOTES.md): a voter this replica knows
//! can still send it its own log. What the majority takes away is one voter naming another key.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use tonic::Request;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_proto::peer::v1::leader_reply::Answer as Wire;
use torngat_proto::peer::v1::{LeaderReply, LeaderRequest};
use torngat_store::NodeId;

use crate::MAX_REPLY_BYTES;
use crate::dial::{CallError, Dialer};
use crate::members::{Kind, LeftOut, Member, Records};
use crate::recovered::Recorded;
use crate::service::NONCE_LEN;
use crate::wired::Wired;

/// A leader as a voter names it: its id, and where it is as that voter's records hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub id: NodeId,
    pub at: Recorded,
}

impl Named {
    /// Whether `self` and `other` name one leader: all four values equal (the key hash compared
    /// as [`torngat_pki::digest_eq`] does).
    pub fn same(&self, other: &Named) -> bool {
        self.id == other.id
            && self.at.node == other.at.node
            && self.at.address == other.at.address
            && torngat_pki::digest_eq(&self.at.spki_sha256, &other.at.spki_sha256)
    }

    /// The member it names, a controller.
    pub fn member(&self) -> Member {
        self.at.member(self.id)
    }
}

/// What a voter answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// It follows a working leader.
    Follows(Named),
    /// It leads itself, confirmed now.
    Leads,
    /// No working leader now, one it cannot name whole, or it does not vote.
    None,
}

/// A controller's answer for its listener ([`crate::listen::PeerListener::with_leader`]): what
/// this replica is now, from a read behind the leader's read index made for the request. Asked
/// only while this replica votes in its own committed membership (else the listener answers
/// [`Said::None`] itself).
pub type Naming = Arc<dyn Fn() -> BoxFuture<'static, Said> + Send + Sync>;

/// `s` as the reply's fields (the envelope and the nonce aside).
pub(crate) fn to_wire(s: Said) -> LeaderReply {
    let (answer, named) = match s {
        Said::Follows(n) => (Wire::Follows, Some(n)),
        Said::Leads => (Wire::Leads, None),
        Said::None => (Wire::None, None),
    };
    let mut reply = LeaderReply {
        answer: answer.into(),
        ..LeaderReply::default()
    };
    if let Some(n) = named {
        reply.leader_id = n.id;
        reply.leader_node = n.at.node.to_string();
        reply.leader_address = n.at.address.to_string();
        reply.leader_spki_sha256 = n.at.spki_sha256;
    }
    reply
}

/// The answer a reply carries; `None` for an answer this release does not know, or a `FOLLOWS`
/// that does not name a leader whole (an id, a node name, an address, 64 lowercase hex digits).
pub(crate) fn from_wire(r: &LeaderReply) -> Option<Said> {
    Some(match Wire::try_from(r.answer).ok()? {
        Wire::Follows => {
            if r.leader_id == 0 {
                return None;
            }
            Said::Follows(Named {
                id: r.leader_id,
                at: Recorded::parse(&r.leader_node, &r.leader_address, &r.leader_spki_sha256)?,
            })
        }
        Wire::Leads => Said::Leads,
        Wire::None => Said::None,
        Wire::Unspecified => return None,
    })
}

/// Asks `voter` (its record here) which leader it follows, with `nonce`, by `deadline`: its
/// answer, if it comes in time with this cluster's envelope from that voter and this nonce. The
/// connection is the dialer's kept one to that voter (made again when its record changes),
/// verified for the voter's name and pinned key, from this member's own recorded address.
pub(crate) async fn ask(
    dialer: &Dialer,
    voter: &Member,
    nonce: &[u8; NONCE_LEN],
    deadline: tokio::time::Instant,
) -> Result<Said, CallError> {
    let id = voter.id;
    let mut client =
        ClusterClient::new(dialer.channel(voter.id)?).max_decoding_message_size(MAX_REPLY_BYTES);
    let envelope = dialer.envelope(id);
    let sent = envelope.protocol;
    let mut req = Request::new(LeaderRequest {
        envelope: Some(envelope),
        nonce: nonce.to_vec(),
    });
    req.set_timeout(deadline.saturating_duration_since(tokio::time::Instant::now()));
    let reply = tokio::time::timeout_at(deadline, client.leader(req))
        .await
        .map_err(|_| CallError::Timeout(id))?
        .map_err(|s| CallError::status(id, &s))?
        .into_inner();
    dialer.accept_leader(id, sent, nonce, &reply)
}

impl Dialer {
    /// The answer in `reply`, if it answers the request of `nonce` made to `voter` in the
    /// protocol number `sent`: this cluster's envelope from that voter, the nonce of that request,
    /// and an answer this release reads whole ([`from_wire`]).
    pub(crate) fn accept_leader(
        &self,
        voter: NodeId,
        sent: u32,
        nonce: &[u8; NONCE_LEN],
        reply: &LeaderReply,
    ) -> Result<Said, CallError> {
        self.check_answer(voter, sent, reply.envelope.as_ref())?;
        if reply.nonce.as_slice() != nonce.as_slice() {
            return Err(CallError::Answer(voter, "the answer of another request"));
        }
        from_wire(reply).ok_or(CallError::Answer(voter, "a malformed answer"))
    }
}

/// What one round gave ([`count`], [`round`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally {
    /// The voters of this replica's committed membership, the asker included when it votes.
    pub total: usize,
    /// More than half of `total`.
    pub needed: usize,
    /// The voters asked ([`round`]; set by it).
    pub asked: usize,
    /// The well-formed answers of voters of the membership, each voter once, `NONE` included.
    pub answered: usize,
    /// The leader `needed` of them named the same, if one was.
    pub agreed: Option<Named>,
    /// At least one voter answered, and every answer was `NONE`, whatever their number (Q273 b):
    /// the voters this replica reaches have no leader now.
    pub no_leader: bool,
    /// Ids two answers named with another node, address or key (a voter lags or lies).
    pub disagreeing: Vec<NodeId>,
}

/// The count of one round (a pure function): `voters`, the voter ids of this replica's committed
/// membership; `own`, this replica's id (in `voters` when it votes; it gives no answer);
/// `answers`, the well-formed answers that came back, each with the voter it came from; `records`,
/// this replica's own member records (where a `LEADS` puts its sender).
pub fn count(
    voters: &[NodeId],
    own: NodeId,
    answers: &[(NodeId, Said)],
    records: &[Member],
) -> Tally {
    let mut voters = voters.to_vec();
    voters.sort_unstable();
    voters.dedup();
    let total = voters.len();
    let needed = total / 2 + 1;
    let mut seen = Vec::new();
    // Each leader named, with the voters that named it.
    let mut groups: Vec<(Named, usize)> = Vec::new();
    let (mut answered, mut nones) = (0, 0);
    for (from, said) in answers {
        if *from == own || !voters.contains(from) || seen.contains(from) {
            continue;
        }
        let named = match said {
            Said::None => None,
            // A voter that leads is named at this replica's own record of it.
            Said::Leads => match records.by_id(*from) {
                Some(m)
                    if m.kind == Kind::Controller && !m.removed && !m.spki_sha256.is_empty() =>
                {
                    Some(Named {
                        id: *from,
                        at: Recorded {
                            node: m.node.clone(),
                            address: m.address,
                            spki_sha256: m.spki_sha256.clone(),
                        },
                    })
                }
                _ => continue,
            },
            // A voter never names the asker, nor itself as one it follows.
            Said::Follows(n) if n.id == own || n.id == *from => continue,
            Said::Follows(n) => Some(n.clone()),
        };
        seen.push(*from);
        answered += 1;
        let Some(named) = named else {
            nones += 1;
            continue;
        };
        match groups.iter_mut().find(|(n, _)| n.same(&named)) {
            Some((_, votes)) => *votes += 1,
            None => groups.push((named, 1)),
        }
    }
    let mut disagreeing: Vec<NodeId> = groups
        .iter()
        .map(|(n, _)| n.id)
        .filter(|id| groups.iter().filter(|(n, _)| n.id == *id).count() > 1)
        .collect();
    disagreeing.sort_unstable();
    disagreeing.dedup();
    Tally {
        total,
        needed,
        asked: 0,
        answered,
        agreed: groups
            .into_iter()
            .find(|(_, votes)| *votes >= needed)
            .map(|(n, _)| n),
        no_leader: answered > 0 && nones == answered,
        disagreeing,
    }
}

/// The voters a round asks, decided before any dial (a pure function): each of `voters` (this
/// replica's committed membership) other than `own` whose record among `records` is a
/// controller's and not removed.
pub fn askable(voters: &[NodeId], own: NodeId, records: &[Member]) -> Vec<Member> {
    voters
        .iter()
        .filter(|id| **id != own)
        .filter_map(|id| records.by_id(*id))
        .filter(|m| m.kind == Kind::Controller && !m.removed)
        .cloned()
        .collect()
}

/// One round on `wired`'s replica, within `wait`: every voter [`askable`] asked at once; then
/// [`count`]. `None` when no round is made: no one to ask, or the records cannot be read.
pub async fn round(wired: &Wired, wait: Duration) -> Option<Tally> {
    let own = wired.store.id();
    let voters = voters_of(
        wired
            .store
            .raft()
            .metrics()
            .borrow_watched()
            .committed_membership_config
            .membership(),
    );
    let records = crate::members::Roster::members(wired.roster.as_ref())?;
    let asked = askable(&voters, own, &records);
    if asked.is_empty() {
        return None;
    }
    let deadline = tokio::time::Instant::now() + wait;
    let asks = asked.iter().map(|m| async move {
        let nonce = torngat_pki::random::<NONCE_LEN>().ok()?;
        match ask(&wired.dialer, m, &nonce, deadline).await {
            Ok(said) => Some((m.id, said)),
            Err(e) => {
                tracing::debug!(member = m.id, error = %e, "a voter did not name a leader");
                None
            }
        }
    });
    let answers: Vec<(NodeId, Said)> = futures::future::join_all(asks)
        .await
        .into_iter()
        .flatten()
        .collect();
    Some(Tally {
        asked: asked.len(),
        ..count(&voters, own, &answers, &records)
    })
}

/// The voters a round counts in `membership` (this replica's committed one): the union of both
/// sets of a joint membership, each voter once. During an addition that union is the incoming set
/// (a superset of the outgoing one), which owns the cluster once the change ends; during a
/// removal, the outgoing set.
pub fn voters_of(membership: &openraft::Membership<NodeId, torngat_store::Node>) -> Vec<NodeId> {
    membership.voter_ids().collect()
}

/// Whether `id` is a voter of `store`'s effective membership (what Raft acts on; either set of a
/// joint one), as the gate reads a caller's standing.
pub(crate) fn votes_here(store: &torngat_store::Store, id: NodeId) -> bool {
    store
        .raft()
        .metrics()
        .borrow_watched()
        .membership_config
        .membership()
        .get_joint_config()
        .iter()
        .any(|c| c.contains(&id))
}

/// Whether `rows` hold a record of member `id`, whether it can be read or not.
pub(crate) fn has_record(rows: &torngat_store::Rows, id: NodeId) -> bool {
    rows.iter()
        .any(|(k, _)| torngat_members::id_of(k) == Some(id))
}

/// Why an agreed leader is not introduced ([`screen`]).
pub type Dropped = &'static str;

/// Whether `leader`, agreed by a round, may be introduced on a replica whose `platform/raft` rows
/// (its records, their pins and the id counter, as it applied them) are `rows`: not when a record
/// here has its id (the records decide), when its id is below the id counter (ids only go up), when
/// its key is pinned for any record here (removed or not), or when a record or the counter cannot
/// be read (whose it is cannot be told).
pub fn screen(leader: &Named, rows: torngat_store::Rows) -> Result<(), Dropped> {
    if has_record(&rows, leader.id) {
        return Err("its id has a record here");
    }
    let counter = torngat_members::Members::from_rows(rows.clone())
        .counter()
        .map_err(|_| "the id counter cannot be read")?;
    if leader.id < counter.0 {
        return Err("its id is below the id counter");
    }
    let (records, left_out) = crate::stored::members(rows);
    if left_out.unreadable {
        return Err("a member record cannot be read");
    }
    if records
        .iter()
        .any(|m| torngat_pki::digest_eq(&m.spki_sha256, &leader.at.spki_sha256))
    {
        return Err("its key is pinned for a member record here");
    }
    Ok(())
}

/// What a replica makes of a round's agreed leader ([`judge`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Judged {
    /// Its records take it: its record is its node's, a controller's, not removed, pinned with its
    /// key, and its id is a voter here.
    Known,
    /// The introduction decides for it.
    Introduce,
}

/// What a replica whose `platform/raft` rows are `rows` makes of `leader`, agreed by a round;
/// `votes` says whether `leader`'s id is a voter of the replica's effective membership. With no
/// record of its id, [`screen`] decides. With one, the introduction decides for it while the
/// bootstrap rule would for a named leader (`auth::takes_named`, Q153 a: its node's record, neither
/// removed nor removing, unpinned or pinned with its key, while it is not a voter here or the
/// record is not a controller's), and its key is pinned for no other record; the records take it
/// once its record is pinned with its key, a controller's, and it votes here. Anything else (its
/// id recorded for another node or key, ended, or a later record of its node) is dropped, as is
/// any leader while a record cannot be read.
pub(crate) fn judge(
    leader: &Named,
    rows: torngat_store::Rows,
    votes: bool,
) -> Result<Judged, Dropped> {
    if !has_record(&rows, leader.id) {
        return screen(leader, rows).map(|()| Judged::Introduce);
    }
    let (records, left_out) = crate::stored::members(rows);
    if left_out.unreadable {
        return Err("a member record cannot be read");
    }
    let me = leader.member();
    if crate::auth::takes_named(&me, &records, &left_out, votes) {
        if pinned_for_another(&me, &records) {
            return Err("its key is pinned for another member record here");
        }
        return Ok(Judged::Introduce);
    }
    // The records take it under this id only while no later record of its node is there (they
    // would take the node under that one).
    let later = records.iter().any(|m| m.node == me.node && m.id > me.id);
    let known = !later
        && records.by_id(me.id).is_some_and(|m| {
            m.node == me.node
                && !m.removed
                && m.kind == Kind::Controller
                && !m.spki_sha256.is_empty()
                && torngat_pki::digest_eq(&m.spki_sha256, &me.spki_sha256)
                && votes
        });
    if known {
        Ok(Judged::Known)
    } else {
        Err("its record here is of another node or key, or ended")
    }
}

/// Whether `leader`'s key is pinned for a record of another id among `records`.
fn pinned_for_another(leader: &Member, records: &[Member]) -> bool {
    records
        .iter()
        .any(|m| m.id != leader.id && torngat_pki::digest_eq(&m.spki_sha256, &leader.spki_sha256))
}

/// What a round's agreed leader became ([`Wired::take_agreed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// The records take it: they decide (a held introduction ends).
    Known,
    /// Held as the introduction: `true` when it replaced none or another one, `false` when it
    /// renewed the one held.
    Introduced(bool),
    /// Not introduced, and why (a held introduction ends).
    Dropped(Dropped),
}

/// The leader introduced on one replica, shared by its listeners ([`Wired`]): one at a time, in
/// memory only.
#[derive(Debug)]
pub struct Introductions {
    held: Mutex<Option<(Member, Instant)>>,
    life: Duration,
}

impl Default for Introductions {
    fn default() -> Self {
        Self::with_life(crate::INTRODUCTION_LIFE)
    }
}

impl Introductions {
    /// A slot whose introductions last `life` from the round that last agreed on them.
    pub fn with_life(life: Duration) -> Self {
        Self {
            held: Mutex::default(),
            life,
        }
    }

    /// Holds `leader` from `now`: renews it when it is the one held (`false`), else replaces
    /// whatever was held (`true`).
    pub(crate) fn hold(&self, leader: Member, now: Instant) -> bool {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let renewed = held.as_ref().is_some_and(|(h, _)| *h == leader);
        *held = Some((leader, now + self.life));
        !renewed
    }

    /// Ends the introduction held, if any.
    pub(crate) fn end(&self) {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The leader introduced at `now`, judged on `records` (and what was left out of them), with
    /// `votes` saying whether an id is a voter of this replica's effective membership: while its
    /// life lasts and the bootstrap rule would take it as a named leader (`auth::takes_named`,
    /// Q153 a: no record of its id; or its node's record, neither removed nor removing, unpinned or
    /// pinned with its key, while the id is not a voter here or the record is not a controller's).
    /// It ends for good at the end of its life, once the records take it, once they hold its id
    /// for another node or key, ended, or a later record of its node, and once its key is pinned
    /// for a record of another id (as [`judge`] drops it). While a record cannot be
    /// read, none is introduced, and it is judged again once it can.
    pub(crate) fn current(
        &self,
        records: &[Member],
        left_out: &LeftOut,
        votes: impl FnOnce(NodeId) -> bool,
        now: Instant,
    ) -> Option<Member> {
        // `votes` reads the store: it is called with the lock released.
        let (leader, until) = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        if left_out.unreadable && now < until {
            return None;
        }
        let lasts = now < until
            && crate::auth::takes_named(&leader, records, left_out, votes(leader.id))
            && !pinned_for_another(&leader, records);
        if !lasts {
            // Ends the one judged: an introduction held again meanwhile is judged on its own.
            let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
            if held.as_ref() == Some(&(leader, until)) {
                *held = None;
            }
            return None;
        }
        Some(leader)
    }

    /// Whether `ip` is the address of the leader introduced at `now` ([`Introductions::current`],
    /// on the same terms: the source filter closes when the introduction ends).
    pub(crate) fn admits(
        &self,
        ip: IpAddr,
        records: &[Member],
        left_out: &LeftOut,
        votes: impl FnOnce(NodeId) -> bool,
        now: Instant,
    ) -> bool {
        self.current(records, left_out, votes, now)
            .is_some_and(|l| crate::members::same_ip(l.address.ip(), ip))
    }

    /// The leader held, whatever its life (tests).
    #[cfg(test)]
    pub(crate) fn held(&self) -> Option<Member> {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(m, _)| m.clone())
    }
}
