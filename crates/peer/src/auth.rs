//! Authorization of every call on the peer listener.
//!
//! In order, before the request's body is read ([`Gate`], a layer in front of every service):
//! 1. the client's certificate (the one of the connection's first handshake: a resumed session
//!    keeps it) is a peer certificate (the listener's TLS checked its chain to the cluster CA, its
//!    validity then and the peer profile; [`torngat_pki::member::peer_name`] again here);
//! 2. it is valid now, on this replica's clock;
//! 3. the member it names has a record here, which is not removed (a distinct refusal);
//! 4. its key is the one recorded for that member (constant-time comparison of the hashes);
//! 5. that member is in this replica's Raft membership with the role the call needs: a vote or a
//!    pre-vote from a voter; an append, a snapshot or a leader hand-over from a voter that is a
//!    controller (only those lead); a read index from any member (voter or learner). A replica
//!    that knows no membership yet (a learner before its first data) takes an append or a
//!    snapshot only from the leader its promotion named ([`Bootstrap`]);
//! 6. that member has fewer than [`crate::Limits::in_flight_per_member`] calls in progress here.
//!
//! Then, once the message is decoded and before its body is ([`Authority::check_envelope`]): its
//! envelope names a protocol this member serves, this cluster's uid, the caller as sender and this
//! replica as receiver; and the openraft request names the caller as its leader or candidate.
//!
//! Every check reads this replica's own state, never Raft through the leader (a call between
//! members must not wait for Raft): it can be behind, in one direction only (a member removed
//! since is refused here once this replica has applied it; the leader that wrote it refuses at
//! once).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use openraft::async_runtime::WatchReceiver;
use rustls::pki_types::CertificateDer;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use torngat_pki::Validity;
use torngat_proto::peer::v1::Envelope;
use torngat_store::{ClusterUid, NodeId, Store};

use crate::members::{Kind, Member, Records, Roster};
use crate::{PEER_PROTOCOL, ProtocolGap, accepts};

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
    #[error("the certificate's key is not the one recorded for this member")]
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
    pub fn status(&self) -> tonic::Status {
        use Refusal::*;
        let msg = self.to_string();
        match self {
            NoCertificate | NotPeer | Expired => tonic::Status::unauthenticated(msg),
            NotMember | Removed | KeyChanged | NotInMembership | NotAllowed | OtherCluster => {
                tonic::Status::permission_denied(msg)
            }
            UnknownCall => tonic::Status::unimplemented(msg),
            Unavailable => tonic::Status::unavailable(msg),
            Busy => tonic::Status::resource_exhausted(msg),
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
}

impl Call {
    /// The call a gRPC path names; `None` for any other.
    pub fn from_path(path: &str) -> Option<Self> {
        Some(match path {
            "/torngat.peer.v1.Peer/AppendEntries" => Self::Append,
            "/torngat.peer.v1.Peer/Vote" => Self::Vote,
            "/torngat.peer.v1.Peer/PreVote" => Self::PreVote,
            "/torngat.peer.v1.Peer/TransferLeader" => Self::TransferLeader,
            "/torngat.peer.v1.Peer/InstallSnapshot" => Self::Snapshot,
            "/torngat.peer.v1.Cluster/ReadIndex" => Self::ReadIndex,
            _ => return None,
        })
    }
}

/// The member a call was authorized for, set by [`Gate`] before the handler runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub id: NodeId,
}

/// The leader that the promotion of this replica named: until this replica knows a membership
/// (it has received its first data), an append or a snapshot is taken from it alone.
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
    clock: Clock,
    protocol: u32,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("id", &self.store.id())
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

/// This replica's Raft membership, as it knows it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Membership {
    pub voters: Vec<NodeId>,
    pub learners: Vec<NodeId>,
}

/// Whether `member` (its record found, not removed, its key checked) may make `call`, given this
/// replica's membership: check 5 of the module's documentation. `bootstrap` is the leader named by
/// this replica's promotion while it knows no voter.
pub(crate) fn may_call(
    member: &Member,
    membership: &Membership,
    bootstrap: Option<&Member>,
    call: Call,
) -> Result<(), Refusal> {
    let allowed = if let Some(leader) = bootstrap {
        leader == member && matches!(call, Call::Append | Call::Snapshot)
    } else {
        let voter = membership.voters.contains(&member.id);
        if !voter && !membership.learners.contains(&member.id) {
            return Err(Refusal::NotInMembership);
        }
        match call {
            Call::Vote | Call::PreVote => voter,
            Call::Append | Call::Snapshot | Call::TransferLeader => {
                voter && member.kind == Kind::Controller
            }
            Call::ReadIndex => true,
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
            clock: Arc::new(OffsetDateTime::now_utc),
            protocol: PEER_PROTOCOL,
        }
    }

    /// Names the leader this replica takes its first data from (its promotion's instruction).
    pub fn with_bootstrap(mut self, bootstrap: Bootstrap) -> Self {
        self.bootstrap = Some(bootstrap);
        self
    }

    /// Another clock than the system's (tests).
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Speaks another protocol number than [`PEER_PROTOCOL`] (tests of the acceptance rule).
    #[cfg(test)]
    pub(crate) fn with_protocol(mut self, protocol: u32) -> Self {
        self.protocol = protocol;
        self
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    /// Raft's membership on this replica (the effective one: what Raft itself acts on), or
    /// `None` once Raft has stopped here.
    fn membership(&self) -> Option<Membership> {
        let m = self.store.raft().metrics();
        let m = m.borrow_watched();
        m.running_state.as_ref().ok()?;
        let config = m.membership_config.membership();
        Some(Membership {
            voters: config.voter_ids().collect(),
            learners: config.non_write_voter_ids().collect(),
        })
    }

    /// The bootstrap leader while this replica knows no voter.
    fn bootstrapping(&self, membership: &Membership) -> Option<&Member> {
        if !membership.voters.is_empty() {
            return None;
        }
        self.bootstrap.as_ref().map(|b| &b.leader)
    }

    /// Whether a connection from `ip` may start a TLS handshake: the address of a member that is
    /// not removed (or of the bootstrap leader, while this replica knows no membership).
    pub(crate) fn admits_source(&self, ip: std::net::IpAddr) -> bool {
        if self.roster.members().is_some_and(|m| m.admits(ip)) {
            return true;
        }
        self.membership()
            .as_ref()
            .and_then(|m| self.bootstrapping(m))
            .is_some_and(|b| crate::members::same_ip(b.address.ip(), ip))
    }

    /// Who may make `call` with the client certificate chain `certs`: checks 1 to 5 of the
    /// module's documentation.
    pub fn admit(
        &self,
        certs: Option<&[CertificateDer<'_>]>,
        call: Call,
    ) -> Result<Caller, Refusal> {
        let leaf = certs
            .and_then(|c| c.first())
            .ok_or(Refusal::NoCertificate)?;
        let node = torngat_pki::member::peer_name(leaf).map_err(|_| Refusal::NotPeer)?;
        let valid = Validity::of(leaf).map_err(|_| Refusal::NotPeer)?;
        if !valid.contains((self.clock)()) {
            return Err(Refusal::Expired);
        }
        let spki = torngat_pki::spki_sha256(leaf).map_err(|_| Refusal::NotPeer)?;
        let records = self.roster.members().ok_or(Refusal::Unavailable)?;
        let membership = self.membership().ok_or(Refusal::Unavailable)?;
        let bootstrap = self.bootstrapping(&membership);
        let member = match records.by_name(&node) {
            Some(m) if m.removed => return Err(Refusal::Removed),
            Some(m) => m,
            None => bootstrap
                .filter(|b| b.node == node)
                .ok_or(Refusal::NotMember)?,
        };
        if !torngat_pki::digest_eq(&spki, &member.spki_sha256) {
            return Err(Refusal::KeyChanged);
        }
        may_call(member, &membership, bootstrap, call)?;
        Ok(Caller { id: member.id })
    }

    /// Checks a decoded message's envelope against its caller; the protocol number to answer in.
    pub fn check_envelope(
        &self,
        caller: &Caller,
        envelope: Option<&Envelope>,
    ) -> Result<u32, Refusal> {
        let e = envelope.ok_or(Refusal::NoEnvelope)?;
        accepts(self.protocol, e.protocol)?;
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
    members: Mutex<HashMap<NodeId, Arc<Semaphore>>>,
}

impl InFlight {
    fn take(&self, id: NodeId) -> Result<OwnedSemaphorePermit, Refusal> {
        let sem = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id)
            .or_insert_with(|| Arc::new(Semaphore::new(self.max)))
            .clone();
        sem.try_acquire_owned().map_err(|_| Refusal::Busy)
    }
}

/// The layer in front of every service of the peer listener: authorizes each call before its
/// body is read, hands the handler its [`Caller`], and holds the call's place among its member's
/// calls in progress until its answer is made.
#[derive(Debug, Clone)]
pub(crate) struct Gate {
    authority: Arc<Authority>,
    in_flight: Arc<InFlight>,
    refused: Arc<std::sync::atomic::AtomicU64>,
}

impl Gate {
    pub(crate) fn new(
        authority: Arc<Authority>,
        in_flight_per_member: usize,
        refused: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self {
            authority,
            in_flight: Arc::new(InFlight {
                max: in_flight_per_member,
                members: Mutex::default(),
            }),
            refused,
        }
    }

    fn admit<B>(&self, req: &http::Request<B>) -> Result<(Caller, OwnedSemaphorePermit), Refusal> {
        let call = Call::from_path(req.uri().path()).ok_or(Refusal::UnknownCall)?;
        let certs = req
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .and_then(|i| i.peer_certs());
        let caller = self
            .authority
            .admit(certs.as_deref().map(Vec::as_slice), call)?;
        let permit = self.in_flight.take(caller.id)?;
        Ok((caller, permit))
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

impl<S, B> tower::Service<http::Request<B>> for Gated<S>
where
    S: tower::Service<http::Request<B>, Response = http::Response<tonic::body::Body>>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        match self.gate.admit(&req) {
            Ok((caller, permit)) => {
                req.extensions_mut().insert(caller);
                // The service that was made ready, leaving a fresh clone in its place.
                let clone = self.inner.clone();
                let mut inner = std::mem::replace(&mut self.inner, clone);
                Box::pin(async move {
                    let answer = inner.call(req).await;
                    drop(permit);
                    answer
                })
            }
            Err(refusal) => {
                self.gate
                    .refused
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::debug!(%refusal, "peer call refused");
                let answer = refusal.status().into_http();
                Box::pin(async move { Ok(answer) })
            }
        }
    }
}
