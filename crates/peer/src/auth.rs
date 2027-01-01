//! Authorization of every call on the peer listener.
//!
//! In order, before the request's body is read ([`Gate`], a layer in front of every service):
//! 1. the client's certificate (the one of the connection's first handshake: a resumed session
//!    keeps it) is a peer certificate (the listener's TLS checked its chain to the cluster CA, its
//!    validity then and the peer profile; [`torngat_pki::member::peer_name`] again here);
//! 2. it is valid now, on this replica's clock;
//! 3. the member it names has a record here, which is not removed;
//! 4. its key is the one pinned for that member (`platform/raft/peerkeys/<id>`, its own peer key,
//!    never its node key; constant-time comparison of the hashes): a member without a pin is
//!    refused as one that presents another key. The refusal as removed (a distinct one) is only
//!    for a key pinned for one of the node's removed records (its membership ended, or an
//!    earlier one a renewal ended): any other key of a node whose record here is removed is
//!    refused as another key, so that a leader whose records lag never tells a live member that
//!    it was removed;
//! 5. that member is in this replica's Raft membership with the role the call needs: a vote, a
//!    pre-vote, an append, a snapshot or a leader hand-over from a voter whose record says
//!    controller (a standby is a learner by design: it never votes nor leads, even if Raft's
//!    voters list it), and the meeting rule's `Recovered` from such a voter too; a read index
//!    the renewal of a peer certificate (`RenewPeer`) and the API certificate's call
//!    (`IssueApiCertificate`) from any member (voter or learner); the
//!    keys a leader needs (`TakeControllerKeys`) only from a learner whose record is a
//!    controller's (a voter already holds them; the leader checks its record again). Until this
//!    replica has applied its own addition to the membership (Q125 a), the leader its promotion
//!    named ([`Bootstrap`]: its id, node and pinned key) may make an append or a snapshot, and no
//!    other call: while it knows no voter, it is the only caller taken; once it knows one, the
//!    named leader is judged by its own id (Q141 a; its first data can stop anywhere in the
//!    history of its records): taken by that rule only when no record here cannot be read or has
//!    no address (Q159: none of this release lacks one), and its node has no record of a higher
//!    id; and then either this replica holds no record of that id, or that record, of any kind,
//!    is its node's, neither `removed` nor `removing`, and has no pin yet, or the pin it was named
//!    with while that id is not a voter here or that record is not a controller's (Q153 a); never
//!    by a key pinned for one of its node's removed records; every other caller as above. While
//!    a leader is introduced to this replica (#141, [`crate::leader`]: a majority of the voters it
//!    knows named it in one round, and its records do not hold it), the caller whose certificate
//!    names its node and carries its key may make an append or a snapshot under its id, and no
//!    other call: judged before its node's records (never by a key pinned for one of its node's
//!    removed records, nor while a record here cannot be read), and deciding no other caller. On a
//!    joining replica with no data, the leader its named leader names (#404,
//!    [`crate::Wired::take_named`]) is held the same way, and also ends once this replica has
//!    applied its own addition, where the named leader's own rule ends;
//!    A call of the customers' API that a controller passes on ([`crate::customers`]) is taken from a
//!    voter whose record says controller, as Raft's own are;
//! 6. that member has fewer than [`crate::Limits::in_flight_per_member`] calls in progress here,
//!    and an append fewer than [`crate::Limits::appends_per_member`] appends. A customers' call
//!    counts among [`crate::Limits::customers_per_member`] alone, from here until it was made, also
//!    when its caller went away: it never takes a place of another call;
//! 7. a unary call's request arrives whole within [`crate::Limits::request_timeout`].
//!
//! Then, once the message is decoded and before its body is ([`Authority::check_envelope`]): its
//! envelope names a protocol this member supports, this cluster's uid, the caller as sender and
//! this replica as receiver; and the openraft request names the caller as its leader or candidate.
//!
//! Every check reads this replica's own state, never Raft through the leader (a call between
//! members must not wait for Raft): it can be behind, in one direction only (a member removed
//! since is refused here once this replica has applied it; the leader that wrote it refuses at
//! once).

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use rustls::pki_types::CertificateDer;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use torngat_pki::Validity;
use torngat_proto::peer::v1::Envelope;
use torngat_store::{ClusterUid, NodeId, Store};

use crate::conn::PeerConnectInfo;
use crate::listen::Stats;
use crate::members::{Kind, LeftOut, Member, Records, Roster};
use crate::{Limits, LogLimit, Protocol, ProtocolGap, Who, accepts};

/// This replica's clock, for certificates' validity.
pub type Clock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Why a call was refused. Its text is the status message the caller gets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("no client certificate")]
    NoCertificate,
    #[error("not a peer certificate")]
    NotPeer,
    #[error("the certificate is expired or not yet valid")]
    Expired,
    #[error("not a member")]
    NotMember,
    #[error("a removed member")]
    Removed,
    #[error("the certificate's key is not the one pinned for this member")]
    KeyChanged,
    #[error("not in this replica's membership")]
    NotInMembership,
    #[error("this member may not make this call")]
    NotAllowed,
    #[error("unknown call")]
    UnknownCall,
    #[error("the membership cannot be read now")]
    Unavailable,
    #[error("too many calls of this member in progress")]
    Busy,
    #[error("too many appends of this member in progress")]
    BusyAppends,
    #[error("too many customers' calls of this member in progress")]
    BusyCustomers,
    #[error("this controller's services do not run now")]
    NotServing,
    #[error("the message has no envelope")]
    NoEnvelope,
    #[error("the message is of another cluster")]
    OtherCluster,
    #[error("the message names another sender")]
    WrongSender,
    #[error("the message is for another member")]
    WrongReceiver,
    #[error(transparent)]
    Protocol(#[from] ProtocolGap),
}

impl Refusal {
    /// A short name of the refusal, for logs.
    pub fn cause(&self) -> &'static str {
        use Refusal::*;
        match self {
            NoCertificate => "no certificate",
            NotPeer => "not a peer certificate",
            Expired => "expired",
            NotMember => "not a member",
            Removed => "removed",
            KeyChanged => "key changed",
            NotInMembership => "not in membership",
            NotAllowed => "not allowed",
            UnknownCall => "unknown call",
            Unavailable => "unavailable",
            Busy => "busy",
            BusyAppends => "busy appends",
            BusyCustomers => "busy customers",
            NotServing => "not serving",
            NoEnvelope => "no envelope",
            OtherCluster => "other cluster",
            WrongSender => "wrong sender",
            WrongReceiver => "wrong receiver",
            Protocol(_) => "protocol",
        }
    }

    pub fn status(&self) -> tonic::Status {
        use Refusal::*;
        let msg = self.to_string();
        match self {
            NoCertificate | NotPeer | Expired => tonic::Status::unauthenticated(msg),
            NotMember | Removed | KeyChanged | NotInMembership | NotAllowed | OtherCluster => {
                tonic::Status::permission_denied(msg)
            }
            UnknownCall => tonic::Status::unimplemented(msg),
            Unavailable | NotServing => tonic::Status::unavailable(msg),
            Busy | BusyAppends | BusyCustomers => tonic::Status::resource_exhausted(msg),
            NoEnvelope | WrongSender | WrongReceiver => tonic::Status::invalid_argument(msg),
            Protocol(_) => tonic::Status::failed_precondition(msg),
        }
    }
}

/// The calls of the peer listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    Append,
    Vote,
    PreVote,
    TransferLeader,
    Snapshot,
    ReadIndex,
    /// The meeting rule's call ([`crate::recovered`]).
    Recovered,
    /// The renewal of the caller's peer certificate ([`crate::renew`]).
    RenewPeer,
    /// The keys a leader needs, for a controller member ([`crate::keys`]).
    ControllerKeys,
    /// The certificate of the caller's API listeners ([`crate::api_cert`]).
    ApiCertificate,
    /// Which leader this member follows, asked by a member with none ([`crate::leader`]).
    Leader,
    /// A call of the customers' API, passed on to the leader ([`crate::customers`]).
    Customers,
}

impl Call {
    /// The call a gRPC path names; `None` for any other.
    pub fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "/torngat.peer.v1.Replication/AppendEntries" => Self::Append,
            "/torngat.peer.v1.Election/Vote" => Self::Vote,
            "/torngat.peer.v1.Election/PreVote" => Self::PreVote,
            "/torngat.peer.v1.Election/TransferLeader" => Self::TransferLeader,
            "/torngat.peer.v1.Snapshot/InstallSnapshot" => Self::Snapshot,
            "/torngat.peer.v1.Cluster/ReadIndex" => Self::ReadIndex,
            "/torngat.peer.v1.Cluster/Recovered" => Self::Recovered,
            "/torngat.peer.v1.Cluster/RenewPeer" => Self::RenewPeer,
            "/torngat.peer.v1.Cluster/TakeControllerKeys" => Self::ControllerKeys,
            "/torngat.peer.v1.Cluster/IssueApiCertificate" => Self::ApiCertificate,
            "/torngat.peer.v1.Cluster/Leader" => Self::Leader,
            "/torngat.peer.v1.Customers/PassOn" => Self::Customers,
            _ => return None,
        })
    }

    /// Every call, each once ([`Authority::keeps`] judges a connection by all of them).
    pub const ALL: [Call; 12] = [
        Self::Append,
        Self::Vote,
        Self::PreVote,
        Self::TransferLeader,
        Self::Snapshot,
        Self::ReadIndex,
        Self::Recovered,
        Self::RenewPeer,
        Self::ControllerKeys,
        Self::ApiCertificate,
        Self::Leader,
        Self::Customers,
    ];
}

/// Whether an established connection keeps its place ([`Authority::keeps`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Keeps {
    /// The gate would take one of its calls at least.
    Yes,
    /// The gate would refuse every one of its calls: the first call's refusal, and who it was
    /// about.
    No(Refusal, Who),
    /// The records or Raft cannot be read now: no judgement.
    Unknown,
    /// Refused as removed on a listener that takes no former address: the removed member could
    /// not connect again here, so the connection is kept until a call on it has been refused as
    /// removed, or [`crate::Limits::removed_grace`] without one (Q461 c;
    /// [`crate::conn::Close::removed_due`]).
    ToHearRemoval(Who),
}

/// Whose address a connection comes from ([`Authority::source`]): which handshake places it counts
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// That of a member that is not removed.
    Member,
    /// That of a former member, or of a named or introduced leader, and no current member's.
    Other,
}

/// The member a call was authorized for, set by [`Gate`] before the handler runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub id: NodeId,
    /// The SHA-256 (lowercase hex) of the key of the peer certificate it presented: the one pinned
    /// for it as this replica knew the pin when it admitted the call. A handler that acts on the
    /// leader's linearizable state checks it there again.
    pub spki_sha256: String,
}

/// The leader that the promotion of this replica named: until this replica has applied its own
/// addition to the membership, it may make an append or a snapshot by the bootstrap rule (check 5
/// of the module's documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bootstrap {
    pub leader: Member,
}

/// What every call on the peer listener is checked against: this replica's store (its id and
/// its Raft membership), the cluster's uid, the member records and the clock.
pub struct Authority {
    store: Store,
    cluster: ClusterUid,
    roster: Arc<dyn Roster>,
    bootstrap: Option<Bootstrap>,
    /// Set for good once this replica has applied its own addition: bootstrap never comes back.
    /// Shared by every authority of one replica ([`Authority::with_latch`]).
    ended: Arc<BootstrapEnded>,
    clock: Clock,
    protocol: Protocol,
    /// A voter's listener (`torngatd`'s controller run): the address of a removed record also
    /// reaches the handshake, while the roster allows it ([`Roster::with_formers`]; Q10-2 a′).
    formers: bool,
    /// The leader introduced to this replica, if any (#141): shared by every authority of one
    /// replica ([`Authority::with_introductions`]).
    introductions: Arc<crate::leader::Introductions>,
    /// The hand-overs this replica has noted (#205 205-A), shared with its dialer
    /// ([`Authority::with_hand_overs`]).
    hand_overs: Arc<crate::trust::HandOvers>,
}

/// A one-way latch: once a replica has applied its own addition
/// ([`crate::wired::applied_own_addition`]), its bootstrap leader is never taken again, whatever
/// its membership says later.
#[derive(Debug, Default)]
pub(crate) struct BootstrapEnded(std::sync::atomic::AtomicBool);

impl BootstrapEnded {
    /// Whether bootstrap has ended, given whether this replica has applied its addition now.
    pub(crate) fn ends(&self, applied_own_addition: bool) -> bool {
        if applied_own_addition {
            self.end();
        }
        self.0.load(Ordering::SeqCst)
    }

    /// Ends bootstrap for good.
    pub(crate) fn end(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("id", &self.store.id())
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

/// What one reading of this replica's Raft metrics says for the gate.
#[derive(Debug, Clone, Copy)]
struct View {
    /// The caller's standing (none when no id was asked for).
    standing: Standing,
    /// The named leader's own id is a voter here.
    leader_votes: bool,
    /// This replica knows a voter: it has had its first data.
    knows_voters: bool,
    /// It has applied its own addition ([`crate::wired::applied_own_addition`]).
    added: bool,
}

/// Whether the bootstrap rule takes the named leader `b`, once this replica knows voters, judged by
/// its own id (Q141 a). Never when a record here cannot be read or has no address (whose it is
/// cannot be told, Q136 a; Q159: none of this release lacks one), nor when its node has a record
/// of a higher id here (a later membership: ids only go up). Otherwise: with no record of id
/// `b.id` here (every record of its node is then an earlier membership's); or with that record,
/// of any kind, while it is its node's, neither `removed` nor `removing`, and has no pin yet, or
/// the pin it was named with while `b.id` is not a voter here (`voter_here`) or the record is not
/// a controller's (Q153 a). Each batch of its first data can stop anywhere in the history of its
/// records: a standby made a controller under the same id, a node that was a member before.
pub(crate) fn takes_named(
    b: &Member,
    records: &[Member],
    left_out: &LeftOut,
    voter_here: bool,
) -> bool {
    let later = records.iter().any(|m| m.node == b.node && m.id > b.id);
    if left_out.unreadable || later {
        return false;
    }
    // Not pinned yet, the records cannot take it, a voter here or not (a first controller is one
    // from the first entry, its pin a later entry than its record); pinned with the named key, the
    // records take it once it votes here and its record is a controller's, with every call a
    // voter makes. Until then the rule does (Q153 a: Raft's membership here is the appended one,
    // the records the applied ones, so a standby made a controller can be a voter here while its
    // record is still a standby's).
    records.by_id(b.id).is_none_or(|m| {
        m.node == b.node
            && !m.removed
            && !m.removing
            && (m.spki_sha256.is_empty()
                || ((!voter_here || m.kind != Kind::Controller)
                    && torngat_pki::digest_eq(&m.spki_sha256, &b.spki_sha256)))
    })
}

/// A member's place in this replica's Raft membership (the effective one: what Raft itself acts
/// on), read for that member alone: nothing is collected per call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Standing {
    pub voter: bool,
    /// In the membership without being a voter.
    pub learner: bool,
}

/// Whether `member` (its record found, not removed, its key checked) may make `call`, given its
/// standing: check 5 of the module's documentation. `bootstrap` is the leader named by this
/// replica's promotion when the bootstrap rule decides the call (until this replica has applied
/// its own addition, and then only as [`Authority::admit`] says); it is recognized by its id and
/// pinned key.
pub(crate) fn may_call(
    member: &Member,
    standing: Standing,
    bootstrap: Option<&Member>,
    call: Call,
) -> Result<(), Refusal> {
    let allowed = if let Some(leader) = bootstrap {
        leader.id == member.id
            && torngat_pki::digest_eq(&leader.spki_sha256, &member.spki_sha256)
            && leader.kind == Kind::Controller
            && member.kind == Kind::Controller
            && matches!(call, Call::Append | Call::Snapshot)
    } else {
        if !standing.voter && !standing.learner {
            return Err(Refusal::NotInMembership);
        }
        match call {
            Call::Vote
            | Call::PreVote
            | Call::Append
            | Call::Snapshot
            | Call::TransferLeader
            | Call::Recovered
            | Call::Customers => standing.voter && member.kind == Kind::Controller,
            Call::ReadIndex | Call::RenewPeer | Call::ApiCertificate | Call::Leader => true,
            // `learner` is never a voter.
            Call::ControllerKeys => standing.learner && member.kind == Kind::Controller,
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(Refusal::NotAllowed)
    }
}

impl Authority {
    pub fn new(store: Store, cluster: ClusterUid, roster: Arc<dyn Roster>) -> Self {
        Self {
            store,
            cluster,
            roster,
            bootstrap: None,
            ended: Arc::default(),
            clock: Arc::new(OffsetDateTime::now_utc),
            protocol: Protocol::current(),
            formers: false,
            introductions: Arc::default(),
            hand_overs: Arc::default(),
        }
    }

    /// The authority of a voter's listener: a connection from the address of a removed record
    /// also reaches the handshake, while the roster allows it ([`Roster::with_formers`]), so that
    /// a member removed while it was stopped is refused there as removed (its leave guard's
    /// evidence, Q10-2 a′). Nothing is authorized by address: every call goes through the gate.
    pub(crate) fn with_formers(mut self) -> Self {
        self.formers = true;
        self
    }

    /// Names the leader this replica takes its first data from (its promotion's instruction).
    pub fn with_bootstrap(mut self, bootstrap: Bootstrap) -> Self {
        self.bootstrap = Some(bootstrap);
        self
    }

    /// The replica's latch, shared with its other authorities (a listener made again keeps it):
    /// once one has seen a voter, none takes a bootstrap leader again.
    pub(crate) fn with_latch(mut self, latch: Arc<BootstrapEnded>) -> Self {
        self.ended = latch;
        self
    }

    /// The replica's introductions, shared with its other authorities (#141): a leader a round
    /// introduced is taken by every listener of the replica.
    pub fn with_introductions(mut self, introductions: Arc<crate::leader::Introductions>) -> Self {
        self.introductions = introductions;
        self
    }

    /// The replica's noted hand-overs, its dialer's ([`crate::dial::Dialer::hand_overs`]): the
    /// leader notes the hand-overs it sends there. Without it, an authority holds its own, which
    /// its listener alone fills.
    pub fn with_hand_overs(mut self, hand_overs: Arc<crate::trust::HandOvers>) -> Self {
        self.hand_overs = hand_overs;
        self
    }

    pub(crate) fn hand_overs(&self) -> &crate::trust::HandOvers {
        &self.hand_overs
    }

    /// Another clock than the system's (tests).
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The member's protocol numbers (by default [`Protocol::current`]): a request is accepted in
    /// its own number and the previous one.
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = protocol;
        self
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    /// `id`'s standing in Raft's membership on this replica, whether `leader` is a voter there,
    /// whether this replica knows any voter and whether it has applied its own addition; `None`
    /// once Raft has stopped here.
    fn view(&self, id: Option<NodeId>, leader: Option<NodeId>) -> Option<View> {
        let m = self.store.raft().metrics();
        let m = m.borrow_watched();
        m.running_state.as_ref().ok()?;
        let config = m.membership_config.membership();
        let configs = config.get_joint_config();
        let knows_voters = configs.iter().any(|c| !c.is_empty());
        let voter = |id: &NodeId| configs.iter().any(|c| c.contains(id));
        let standing = id.map_or(Standing::default(), |id| Standing {
            voter: voter(&id),
            learner: !voter(&id) && config.get_node(&id).is_some(),
        });
        Some(View {
            standing,
            leader_votes: leader.is_some_and(|l| voter(&l)),
            knows_voters,
            added: crate::wired::applied_own_addition(&m),
        })
    }

    /// The bootstrap leader until this replica has applied its own addition. Once it has, a
    /// leader the named leader introduced (#404) ends too: the named leader's word counts no longer
    /// than its own rule.
    fn bootstrapping(&self, added: bool) -> Option<&Member> {
        if self.ended.ends(added) {
            self.introductions.end_named();
            return None;
        }
        self.bootstrap.as_ref().map(|b| &b.leader)
    }

    /// Whether this listener still takes a named leader (its replica is joining: it has not
    /// applied its own addition, as last seen), for the level of its source refusals' log lines
    /// (#404).
    pub(crate) fn joining(&self) -> bool {
        self.bootstrap.is_some() && !self.ended.ends(false)
    }

    /// Whether `caller` is the leader a joining replica takes any term from ([`Self::joining`]):
    /// its named leader, or the leader introduced to it, under the key it was named or introduced
    /// with. Whatever the gate admits: once this replica knows voters, every voter of its
    /// membership is admitted for its calls while it is still joining.
    pub(crate) fn leads_joining(&self, caller: &Caller) -> bool {
        // Joining read from the latch and from Raft's metrics now: no caller once this replica
        // has applied its own addition, even before any call has ended bootstrap.
        let added =
            crate::wired::applied_own_addition(&self.store.raft().metrics().borrow_watched());
        if self.bootstrap.is_none() || self.ended.ends(added) {
            return false;
        }
        let is = |m: &Member| {
            m.id == caller.id && torngat_pki::digest_eq(&m.spki_sha256, &caller.spki_sha256)
        };
        self.bootstrap.as_ref().is_some_and(|b| is(&b.leader))
            || self
                .roster
                .members_with_left_out()
                .and_then(|(records, left_out)| {
                    self.introductions.current(
                        &records,
                        &left_out,
                        |id| crate::leader::votes_here(&self.store, id),
                        std::time::Instant::now(),
                    )
                })
                .is_some_and(|i| is(&i))
    }

    /// Whether a connection from `ip` may start a TLS handshake (`None`: it may not), and as whose:
    /// the address of a member that is not removed, whoever else's it is ([`Source::Member`]); else
    /// ([`Source::Other`]) of the bootstrap leader, until this replica has applied its own addition;
    /// or, on a voter's listener, of a removed record while the roster allows it
    /// ([`Self::with_formers`]); or of the leader introduced to this replica while it is held (#141).
    /// Decided at once from the copy, never waiting (the accept loop calls it): on a miss once
    /// this replica knows voters, a refresh is started in the background
    /// ([`Roster::refresh_soon`]), so that a member this replica has just learned of (its first
    /// data) is taken when its dialer tries again.
    pub(crate) fn source(&self, ip: std::net::IpAddr) -> Option<Source> {
        if self.roster.members().is_some_and(|m| m.admits(ip)) {
            return Some(Source::Member);
        }
        if self.formers
            && self
                .roster
                .with_formers()
                .is_some_and(|m| m.admits_former(ip))
        {
            return Some(Source::Other);
        }
        // The latch is read before the introduction: once this replica has applied its own
        // addition, a leader its named leader introduced is not taken (#404).
        let view = self.view(None, None);
        let bootstrap = self
            .bootstrapping(view.is_some_and(|v| v.added))
            .map(|b| b.address.ip());
        if self
            .roster
            .members_with_left_out()
            .is_some_and(|(records, left_out)| {
                self.introductions.admits(
                    ip,
                    &records,
                    &left_out,
                    |id| crate::leader::votes_here(&self.store, id),
                    std::time::Instant::now(),
                )
            })
        {
            return Some(Source::Other);
        }
        if view?.knows_voters {
            self.roster.clone().refresh_soon();
        }
        bootstrap
            .is_some_and(|b| crate::members::same_ip(b, ip))
            .then_some(Source::Other)
    }

    /// Whether [`Self::source`] takes `ip` (tests).
    #[cfg(test)]
    pub(crate) fn admits_source(&self, ip: std::net::IpAddr) -> bool {
        self.source(ip).is_some()
    }

    /// [`Authority::admit_as`], reading the records again once when the caller has no record and
    /// this replica knows voters ([`Roster::refresh`]), then deciding again from them: the answer
    /// still comes only from the stored records, and the bootstrap rule is unchanged.
    pub(crate) async fn admit_refreshing(
        &self,
        certs: Option<&[CertificateDer<'_>]>,
        call: Call,
        who: &mut Who,
    ) -> Result<Caller, Refusal> {
        match self.admit_as(certs, call, who) {
            Err(Refusal::NotMember) if self.view(None, None).is_some_and(|v| v.knows_voters) => {
                self.roster.refresh().await;
                *who = Who::Unknown;
                self.admit_as(certs, call, who)
            }
            r => r,
        }
    }

    /// Whether each connection whose client presented `all[i]` keeps its place: it does while the
    /// gate would take at least one call of it ([`Self::admit_as`] for each of [`Call::ALL`], the
    /// bootstrap leader and an introduced leader included). As the gate does, the records are read
    /// again when no record names one and this replica knows voters: once for the whole sweep.
    /// While Raft or a member record cannot be read, only the certificate itself (none, not a
    /// peer's, expired) and a removal of its key, which is final, are judged: every other refusal
    /// is [`Keeps::Unknown`]. A connection refused as
    /// removed on a listener that takes no former address is [`Keeps::ToHearRemoval`]: the removed
    /// member could not connect again to hear its refusal. Silent: the caller logs.
    pub(crate) async fn keeps(&self, all: &[&[CertificateDer<'_>]]) -> Vec<Keeps> {
        let mut judged: Vec<Keeps> = all.iter().map(|certs| self.judge(certs)).collect();
        let no_record = |k: &Keeps| matches!(k, Keeps::No(Refusal::NotMember, _));
        if judged.iter().any(no_record) && self.view(None, None).is_some_and(|v| v.knows_voters) {
            self.roster.refresh().await;
            for (k, certs) in judged.iter_mut().zip(all) {
                if no_record(k) {
                    *k = self.judge(certs);
                }
            }
        }
        judged
    }

    fn judge(&self, certs: &[CertificateDer<'_>]) -> Keeps {
        let mut first = None;
        for call in Call::ALL {
            let mut who = Who::Unknown;
            match self.admit_as(Some(certs), call, &mut who) {
                Ok(_) => return Keeps::Yes,
                Err(Refusal::Unavailable) => return Keeps::Unknown,
                Err(r) => {
                    first.get_or_insert((r, who));
                }
            }
        }
        match first {
            Some((r @ (Refusal::NoCertificate | Refusal::NotPeer | Refusal::Expired), who)) => {
                Keeps::No(r, who)
            }
            // A removal of the caller's own key is final ([`Records::removed_with_key`]): judged
            // whatever else cannot be read.
            Some((Refusal::Removed, who)) if !self.takes_formers() => Keeps::ToHearRemoval(who),
            Some((r @ Refusal::Removed, who)) => Keeps::No(r, who),
            Some(_) if self.records_unreadable() => Keeps::Unknown,
            Some((r, who)) => Keeps::No(r, who),
            None => Keeps::Unknown,
        }
    }

    /// Whether this listener takes the address of a removed record now ([`Self::with_formers`]).
    fn takes_formers(&self) -> bool {
        self.formers && self.roster.with_formers().is_some()
    }

    /// Whether a member record could not be read in the roster's last reading.
    fn records_unreadable(&self) -> bool {
        self.roster
            .members_with_left_out()
            .is_none_or(|(_, left_out)| left_out.unreadable)
    }

    /// Who may make `call` with the client certificate chain `certs`: checks 1 to 5 of the
    /// module's documentation.
    pub fn admit(
        &self,
        certs: Option<&[CertificateDer<'_>]>,
        call: Call,
    ) -> Result<Caller, Refusal> {
        self.admit_as(certs, call, &mut Who::Unknown)
    }

    /// [`Authority::admit`], which also says in `who` who the caller is as far as it got: the node
    /// its certificate names, then the member's Raft id (for the logs of a refusal).
    pub(crate) fn admit_as(
        &self,
        certs: Option<&[CertificateDer<'_>]>,
        call: Call,
        who: &mut Who,
    ) -> Result<Caller, Refusal> {
        let leaf = certs
            .and_then(|c| c.first())
            .ok_or(Refusal::NoCertificate)?;
        let node = torngat_pki::member::peer_name(leaf).map_err(|_| Refusal::NotPeer)?;
        *who = Who::Node(node.clone());
        let valid = Validity::of(leaf).map_err(|_| Refusal::NotPeer)?;
        if !valid.contains((self.clock)()) {
            return Err(Refusal::Expired);
        }
        let spki = torngat_pki::spki_sha256(leaf).map_err(|_| Refusal::NotPeer)?;
        let (records, left_out) = self
            .roster
            .members_with_left_out()
            .ok_or(Refusal::Unavailable)?;
        let record = records.by_name(&node);
        if let Some(m) = record {
            *who = Who::Member(m.id);
        }
        // One reading of Raft's membership: the record's standing (none without a record, where
        // only the bootstrap leader can be taken), whether the leader named on this node is a
        // voter, whether any voter is known and whether this replica has applied its own addition.
        let named_here = self
            .bootstrap
            .as_ref()
            .map(|b| &b.leader)
            .filter(|b| b.node == node);
        let view = self
            .view(record.map(|m| m.id), named_here.map(|b| b.id))
            .ok_or(Refusal::Unavailable)?;
        // The bootstrap rule: every caller while no voter is known; once one is, only the named
        // leader, judged by its own id (Q141 a: its first data stops at any batch, whatever the
        // records of its node said then), its key checked against the pin it was named with.
        let rule = self.bootstrapping(view.added).filter(|b| {
            !view.knows_voters
                || (b.node == node && takes_named(b, &records, &left_out, view.leader_votes))
        });
        // Judged by the rule: the named leader, once a voter is known (before, its record if it
        // has one). Decided before its node's records, so that a removed record of its node (an
        // earlier membership) does not refuse it.
        let named = rule.filter(|b| b.node == node && (view.knows_voters || record.is_none()));
        // The leader introduced to this replica (#141): its node and key, judged before the node's
        // records (an earlier, removed record of its node does not refuse it; nor does its own
        // record while that does not let it lead here, as for a named leader, Q153 a), for an
        // append or a snapshot only, under its own id. Never while a record here cannot be read,
        // nor by a key pinned for one of its node's removed records. It decides no other caller.
        if named.is_none()
            && !left_out.unreadable
            && let Some(i) = self.introductions.current(
                &records,
                &left_out,
                |id| crate::leader::votes_here(&self.store, id),
                std::time::Instant::now(),
            )
            && i.node == node
            && torngat_pki::digest_eq(&spki, &i.spki_sha256)
        {
            *who = Who::Member(i.id);
            if records.removed_with_key(&node, &spki) {
                return Err(Refusal::Removed);
            }
            if !matches!(call, Call::Append | Call::Snapshot) {
                return Err(Refusal::NotAllowed);
            }
            return Ok(Caller {
                id: i.id,
                spki_sha256: spki,
            });
        }
        // Refused as removed only for a key pinned for one of the node's removed records: a removal
        // of the caller's own key, which no later record undoes, so that its replica may keep it
        // for good (#144 step 1, S1-6b, B1). A leader whose records lag (they hold the node's
        // earlier, removed record, not yet the one the caller is a member under) refuses another
        // key as another key.
        if named.is_none() && record.is_some_and(|m| m.removed) {
            return Err(if records.removed_with_key(&node, &spki) {
                Refusal::Removed
            } else {
                Refusal::KeyChanged
            });
        }
        let member = match (named, record) {
            // A key pinned for one of the node's removed records is never taken by the rule: a
            // superseded key.
            (Some(b), _) => {
                if records.removed_with_key(&node, &spki) {
                    return Err(Refusal::Removed);
                }
                b
            }
            (None, Some(m)) => m,
            (None, None) => return Err(Refusal::NotMember),
        };
        if !torngat_pki::digest_eq(&spki, &member.spki_sha256) {
            // The key of an earlier membership of this node, which ended (a renewal made it a
            // new member under a key of its own): refused as removed, the refusal that tells its
            // replica its end for good (#144 step 1, S1-6b: its leave guard's evidence).
            if records.removed_with_key(&node, &spki) {
                return Err(Refusal::Removed);
            }
            return Err(Refusal::KeyChanged);
        }
        may_call(member, view.standing, rule, call)?;
        Ok(Caller {
            id: member.id,
            spki_sha256: spki,
        })
    }

    /// Checks a decoded message's envelope against its caller; the protocol number to answer in.
    pub fn check_envelope(
        &self,
        caller: &Caller,
        envelope: Option<&Envelope>,
    ) -> Result<u32, Refusal> {
        let e = envelope.ok_or(Refusal::NoEnvelope)?;
        accepts(self.protocol.own(), e.protocol)?;
        if e.cluster_uid.as_slice() != self.cluster.as_bytes() {
            return Err(Refusal::OtherCluster);
        }
        if e.from_id != caller.id {
            return Err(Refusal::WrongSender);
        }
        if e.to_id != self.store.id() {
            return Err(Refusal::WrongReceiver);
        }
        Ok(e.protocol)
    }

    /// The envelope of an answer to `caller`, in the request's protocol `protocol`.
    pub(crate) fn answer(&self, caller: &Caller, protocol: u32) -> Envelope {
        Envelope {
            protocol,
            cluster_uid: self.cluster.as_bytes().to_vec(),
            from_id: self.store.id(),
            to_id: caller.id,
        }
    }
}

/// Calls in progress per member on one listener.
#[derive(Debug)]
struct InFlight {
    max: usize,
    refusal: Refusal,
    members: Mutex<HashMap<NodeId, Arc<Semaphore>>>,
}

impl InFlight {
    fn new(max: usize, refusal: Refusal) -> Self {
        Self {
            max,
            refusal,
            members: Mutex::default(),
        }
    }

    fn take(&self, id: NodeId) -> Result<OwnedSemaphorePermit, Refusal> {
        let sem = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id)
            .or_insert_with(|| Arc::new(Semaphore::new(self.max)))
            .clone();
        sem.try_acquire_owned().map_err(|_| self.refusal.clone())
    }
}

/// A call's places among its member's calls (and appends) in progress.
type Places = (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>);

/// A customers' call's place, which its handler holds too: until the call was made, also when its
/// caller went away and the gate has let go of its own.
#[derive(Debug, Clone)]
pub(crate) struct Place {
    _held: Arc<Places>,
}

/// The layer in front of every service of the peer listener: authorizes each call before its
/// body is read, hands the handler its [`Caller`], bounds the time a unary call's request may take
/// to arrive, and holds the call's places among its member's calls in progress until its answer
/// is made.
#[derive(Debug, Clone)]
pub(crate) struct Gate {
    authority: Arc<Authority>,
    calls: Arc<InFlight>,
    appends: Arc<InFlight>,
    customers: Arc<InFlight>,
    request_timeout: Duration,
    stats: Arc<Stats>,
    log: Arc<LogLimit>,
}

impl Gate {
    pub(crate) fn new(authority: Arc<Authority>, limits: &Limits, stats: Arc<Stats>) -> Self {
        Self {
            authority,
            calls: Arc::new(InFlight::new(limits.in_flight_per_member, Refusal::Busy)),
            appends: Arc::new(InFlight::new(
                limits.appends_per_member,
                Refusal::BusyAppends,
            )),
            customers: Arc::new(InFlight::new(
                limits.customers_per_member,
                Refusal::BusyCustomers,
            )),
            request_timeout: limits.request_timeout,
            stats,
            log: Arc::default(),
        }
    }

    /// The call's caller and places, or why it is refused and who asked (as far as known).
    async fn admit(
        &self,
        call: Option<Call>,
        certs: Option<Arc<Vec<CertificateDer<'static>>>>,
        who: &mut Who,
    ) -> Result<(Call, Caller, Places), Refusal> {
        let call = call.ok_or(Refusal::UnknownCall)?;
        let caller = self
            .authority
            .admit_refreshing(certs.as_deref().map(Vec::as_slice), call, who)
            .await?;
        let class = match call {
            Call::Customers => &self.customers,
            _ => &self.calls,
        };
        let permit = class.take(caller.id)?;
        let append = match call {
            Call::Append => Some(self.appends.take(caller.id)?),
            _ => None,
        };
        Ok((call, caller, (permit, append)))
    }
}

impl<S> tower::Layer<S> for Gate {
    type Service = Gated<S>;

    fn layer(&self, inner: S) -> Gated<S> {
        Gated {
            inner,
            gate: self.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Gated<S> {
    inner: S,
    gate: Gate,
}

impl<S> tower::Service<http::Request<tonic::body::Body>> for Gated<S>
where
    S: tower::Service<
            http::Request<tonic::body::Body>,
            Response = http::Response<tonic::body::Body>,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        // The service that was made ready, leaving a fresh clone in its place.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let gate = self.gate.clone();
        let call = Call::from_path(req.uri().path());
        let info = req.extensions().get::<PeerConnectInfo>();
        let certs = info.and_then(|i| i.tls.peer_certs());
        let close = info.map(|i| i.close.clone());
        Box::pin(async move {
            let mut who = Who::Unknown;
            match gate.admit(call, certs, &mut who).await {
                Ok((call, caller, places)) => {
                    gate.stats.admitted_calls.fetch_add(1, Ordering::Relaxed);
                    let limit = gate.request_timeout;
                    let mut req = match call {
                        // A transfer has bounds of its own (the wait for each chunk, its whole
                        // time).
                        Call::Snapshot => req,
                        _ => req.map(|b| tonic::body::Body::new(crate::conn::Timed::new(b, limit))),
                    };
                    req.extensions_mut().insert(caller);
                    let places = Arc::new(places);
                    if call == Call::Customers {
                        let _held = places.clone();
                        req.extensions_mut().insert(Place { _held });
                    }
                    let answer = inner.call(req).await;
                    drop(places);
                    answer
                }
                Err(refusal) => {
                    gate.stats.refused_calls.fetch_add(1, Ordering::Relaxed);
                    if refusal == Refusal::Removed
                        && let Some(close) = &close
                    {
                        close.heard_removed();
                    }
                    // Security events: at warn, once a minute per cause and caller (its Raft id,
                    // else the node its certificate names), with how many were held back since.
                    if let Some(held) = gate.log.due(refusal.cause(), who) {
                        tracing::warn!(%refusal, held, "peer call refused");
                    }
                    Ok(refusal.status().into_http())
                }
            }
        })
    }
}
