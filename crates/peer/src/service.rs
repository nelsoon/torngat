//! The handlers of the peer listener. Each one runs after [`crate::auth::Gate`] authorized its
//! caller; it checks the envelope ([`Authority::check_envelope`]), then that the openraft request
//! names the caller as its leader or candidate, with a vote at most [`Limits::term_jump`] above
//! this replica's term, any from its named or introduced leader while it is joining
//! ([`crate::trust::request_term`]), then (an append, a snapshot) what Raft would assert on or the
//! store would refuse, before Raft sees it.

use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use openraft::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::async_runtime::WatchReceiver;
use openraft::raft::{AppendError, AppendResult, ConflictHint, TransferLeaderRequest, VoteRequest};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status, Streaming};
use torngat_proto::peer::v1::cluster_server::Cluster;
use torngat_proto::peer::v1::election_server::Election;
use torngat_proto::peer::v1::replication_server::Replication;
use torngat_proto::peer::v1::snapshot_server::Snapshot;
use torngat_proto::peer::v1::{
    ApiCertificateReply, ApiCertificateRequest, ControllerKeysReply, ControllerKeysRequest,
    LeaderReply, LeaderRequest, MemberApiRole, RaftReply, RaftRequest, ReadIndexReply,
    ReadIndexRequest, RecoveredReply, RecoveredRequest, RenewPeerReply, RenewPeerRequest,
    SnapshotChunk,
};
use torngat_store::{NodeId, Raft, StoreError, TypeConfig};

use crate::auth::{Authority, Call, Caller, Refusal};
use crate::conn::PeerConnectInfo;
use crate::listen::Stats;
use crate::{Form, HAND_OVER_WAIT, Limits, LogLimit, Who};

/// Length of a read index request's nonce.
pub(crate) const NONCE_LEN: usize = 16;

pub(crate) fn caller<T>(req: &Request<T>) -> Result<Caller, Status> {
    // Set by the gate in front of every service: a handler reached without it is a mistake in
    // how the server was built, and refuses.
    req.extensions()
        .get::<Caller>()
        .cloned()
        .ok_or_else(|| Status::internal("call not authorized"))
}

/// A body of the wire form `form`.
pub(crate) fn decode<T: DeserializeOwned>(form: Form, body: &[u8]) -> Result<T, Status> {
    match form {
        Form::MsgpackOpenraft0_10 => {
            rmp_serde::from_slice(body).map_err(|_| Status::invalid_argument("malformed body"))
        }
    }
}

/// `v` in the wire form `form`.
pub(crate) fn encode<T: Serialize>(form: Form, v: &T) -> Result<Vec<u8>, Status> {
    match form {
        Form::MsgpackOpenraft0_10 => {
            rmp_serde::to_vec_named(v).map_err(|_| Status::internal("cannot encode the answer"))
        }
    }
}

/// The openraft request names `claimed` as its leader or candidate: it must be the caller.
fn sent_by(caller: &Caller, claimed: NodeId) -> Result<(), Status> {
    if claimed == caller.id {
        Ok(())
    } else {
        Err(Refusal::WrongSender.status())
    }
}

/// openraft's answer to an append (`AppendResult`), whose error type has no serde form: the same
/// three outcomes, field for field. Part of the peer protocol: a change of it takes a new number.
/// Its variant and field names are pinned (they are the wire form, whatever the Rust names).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub(crate) enum AppendAnswer {
    #[serde(rename = "Accepted")]
    Accepted(Option<LogIdOf<TypeConfig>>),
    #[serde(rename = "Conflict")]
    Conflict {
        #[serde(rename = "log_id")]
        log_id: LogIdOf<TypeConfig>,
        #[serde(rename = "hint")]
        hint: Option<Vec<LogIdOf<TypeConfig>>>,
    },
    #[serde(rename = "HigherVote")]
    HigherVote(VoteOf<TypeConfig>),
}

impl From<AppendResult<TypeConfig>> for AppendAnswer {
    fn from(r: AppendResult<TypeConfig>) -> Self {
        match r {
            Ok(matched) => Self::Accepted(matched),
            Err(AppendError::Conflict { log_id, hint }) => Self::Conflict {
                log_id,
                hint: hint.map(|h| h.log_ids),
            },
            Err(AppendError::HigherVote(vote)) => Self::HigherVote(vote),
        }
    }
}

impl From<AppendAnswer> for AppendResult<TypeConfig> {
    fn from(a: AppendAnswer) -> Self {
        match a {
            AppendAnswer::Accepted(matched) => Ok(matched),
            AppendAnswer::Conflict { log_id, hint } => Err(AppendError::Conflict {
                log_id,
                hint: hint.map(ConflictHint::new),
            }),
            AppendAnswer::HigherVote(vote) => Err(AppendError::HigherVote(vote)),
        }
    }
}

/// Raft's errors as the caller gets them: no detail (they are this replica's). Logged at warn,
/// naming the caller, once a minute per caller.
fn raft_status(log: &LogLimit, caller: &Caller, e: impl std::fmt::Display) -> Status {
    if let Some(held) = log.due("raft refused", Who::Member(caller.id)) {
        tracing::warn!(member = caller.id, error = %e, held, "raft refused a peer call");
    }
    Status::unavailable("raft cannot answer")
}

/// A call refused by its handler (its envelope, its body, its bounds), as a security event: at
/// warn, once a minute per kind and member, with how many were held back since. Its text is this
/// replica's own. "Not the leader" and Raft's answers are not refusals.
pub(crate) fn refused(log: &LogLimit, stats: &Stats, member: NodeId, s: &Status) {
    use tonic::Code;
    let cause = match s.code() {
        Code::InvalidArgument => "invalid",
        Code::PermissionDenied => "denied",
        Code::FailedPrecondition if s.message() != crate::read::not_leader_answer().message() => {
            "precondition"
        }
        Code::ResourceExhausted => "busy",
        Code::DeadlineExceeded => "late",
        _ => return,
    };
    stats.refused_in_handlers.fetch_add(1, Ordering::Relaxed);
    if let Some(held) = log.due(cause, Who::Member(member)) {
        tracing::warn!(member, refusal = s.message(), held, "peer call refused");
    }
}

pub(crate) struct PeerService {
    authority: Arc<Authority>,
    limits: Limits,
    receiving: Arc<Semaphore>,
    stats: Arc<Stats>,
    log: LogLimit,
}

impl PeerService {
    pub(crate) fn new(authority: Arc<Authority>, limits: Limits, stats: Arc<Stats>) -> Self {
        Self {
            authority,
            limits,
            receiving: Arc::new(Semaphore::new(limits.snapshots_receiving)),
            stats,
            log: LogLimit::default(),
        }
    }

    fn raft(&self) -> &Raft {
        self.authority.store().raft()
    }

    /// `vote`'s term is at most [`Limits::term_jump`] above this replica's own, read from Raft's
    /// metrics; any from `caller` when it is the named or introduced leader of this replica while
    /// it is joining (it has not applied its own addition: [`Authority::leads_joining`]), never
    /// because the metrics show term 0, as they do before Raft's core has read the stored vote
    /// ([`crate::trust::request_term`]).
    fn term_ok(&self, caller: &Caller, vote: &VoteOf<TypeConfig>) -> Result<(), Status> {
        let own = self.raft().metrics().borrow_watched().current_term;
        let leads = || self.authority.leads_joining(caller);
        if crate::trust::request_term(leads, own, vote.leader_id.term, self.limits.term_jump) {
            Ok(())
        } else {
            Err(Status::invalid_argument(crate::trust::REQUEST_TERM_TOO_FAR))
        }
    }

    /// The caller, the protocol to answer in and the body of a checked request.
    fn open(&self, req: Request<RaftRequest>) -> Result<(Caller, u32, Vec<u8>), Status> {
        let caller = caller(&req)?;
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        Ok((caller, protocol, msg.body))
    }

    fn reply<T: Serialize>(
        &self,
        caller: &Caller,
        protocol: u32,
        answer: &T,
    ) -> Result<Response<RaftReply>, Status> {
        Ok(Response::new(RaftReply {
            envelope: Some(self.authority.answer(caller, protocol)),
            body: encode(Form::of(protocol), answer)?,
        }))
    }

    /// The next message of a snapshot transfer, by `until` (the wait for a chunk, or the end of
    /// the whole transfer's time, whichever comes first).
    async fn next(
        &self,
        stream: &mut Streaming<SnapshotChunk>,
        until: tokio::time::Instant,
    ) -> Result<Option<SnapshotChunk>, Status> {
        tokio::time::timeout_at(until, stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("no snapshot data in time"))?
    }

    /// Adds a chunk to the snapshot's data, within its bounds and its declared length.
    fn add(
        &self,
        data: &mut Vec<u8>,
        total: usize,
        hash: &mut Sha256,
        chunk: &[u8],
    ) -> Result<(), Status> {
        if chunk.len() > self.limits.max_snapshot_chunk {
            return Err(Status::invalid_argument(format!(
                "a snapshot chunk of more than {} bytes",
                self.limits.max_snapshot_chunk
            )));
        }
        if data.len().saturating_add(chunk.len()) > total {
            return Err(Status::invalid_argument(
                "a snapshot longer than its declared length",
            ));
        }
        hash.update(chunk);
        data.extend_from_slice(chunk);
        Ok(())
    }

    /// An election call: its caller, protocol and decoded body, which names the caller with a
    /// vote that is a leader's (`leader`: a hand-over) or a candidate's (a vote, a pre-vote).
    fn election<T: DeserializeOwned>(
        &self,
        req: Request<RaftRequest>,
        vote: impl FnOnce(&T) -> &VoteOf<TypeConfig>,
        leader: bool,
    ) -> Result<(Caller, u32, T), Status> {
        let (caller, protocol, body) = self.open(req)?;
        let rpc: T = decode(Form::of(protocol), &body)?;
        let v = vote(&rpc);
        sent_by(&caller, v.leader_id.node_id)?;
        self.term_ok(&caller, v)?;
        if v.committed != leader {
            return Err(Status::invalid_argument(if leader {
                "a hand-over whose vote is not a leader's"
            } else {
                "a vote request with a leader's vote"
            }));
        }
        Ok((caller, protocol, rpc))
    }

    /// `r`, its refusal logged.
    fn logged<T>(&self, member: NodeId, r: Result<T, Status>) -> Result<T, Status> {
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }

    async fn append(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, body) = self.open(req)?;
        let rpc = crate::append::decode(Form::of(protocol), &body)?;
        // The entries are decoded: their encoded form is not kept while Raft writes them.
        drop(body);
        sent_by(&caller, rpc.vote.leader_id.node_id)?;
        self.term_ok(&caller, &rpc.vote)?;
        let committed = self.raft().metrics().borrow_watched().local_committed;
        crate::append::check(&rpc, committed.as_ref())?;
        let answer = self
            .raft()
            .append_entries(rpc)
            .await
            .map_err(|e| raft_status(&self.log, &caller, e))?;
        self.reply(&caller, protocol, &AppendAnswer::from(answer))
    }

    async fn vote_or_pre_vote(
        &self,
        req: Request<RaftRequest>,
        pre: bool,
    ) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, mut rpc) =
            self.election(req, |r: &VoteRequest<TypeConfig>| &r.vote, false)?;
        let answer = if pre {
            self.raft().pre_vote(rpc).await
        } else {
            self.claim(&caller, &mut rpc).await;
            self.raft().vote(rpc).await
        }
        .map_err(|e| raft_status(&self.log, &caller, e))?;
        self.reply(&caller, protocol, &answer)
    }

    /// A vote's claim of a hand-over (#205 205-A), kept only when this replica has noted the
    /// hand-over of exactly that leader's vote to the caller, now or within [`HAND_OVER_WAIT`]
    /// (the vote can overtake the hand-over); else dropped, and the vote is an ordinary one, which
    /// the lease judges. The wait holds no lock and nothing of Raft's, and ends with the call.
    /// Not called for a pre-vote, whose claim openraft ignores.
    async fn claim(&self, caller: &Caller, rpc: &mut VoteRequest<TypeConfig>) {
        let Some(from) = &rpc.leadership_transfer_from else {
            return;
        };
        if self
            .authority
            .hand_overs()
            .wait_ordered(from, caller.id, HAND_OVER_WAIT)
            .await
        {
            return;
        }
        rpc.leadership_transfer_from = None;
        self.stats
            .unordered_transfers
            .fetch_add(1, Ordering::Relaxed);
        if let Some(held) = self.log.due("unordered hand-over", Who::Member(caller.id)) {
            tracing::info!(
                member = caller.id,
                held,
                "a vote claimed a hand-over not noted here: taken as an ordinary vote"
            );
        }
    }

    /// A leader's hand-over, which openraft broadcasts to every voter: each one that holds this
    /// leader's vote (openraft acts only then, and the vote names the caller) stops honouring the
    /// leader's lease, and the one named campaigns. Noted first ([`crate::trust::HandOvers`]):
    /// the named member's vote may claim it.
    async fn hand_over(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, rpc) = self.election(
            req,
            |r: &TransferLeaderRequest<TypeConfig>| r.from_leader(),
            true,
        )?;
        self.authority
            .hand_overs()
            .note(*rpc.from_leader(), *rpc.to_node_id());
        self.stats.transfers_handled.fetch_add(1, Ordering::Relaxed);
        let answer = self
            .raft()
            .handle_transfer_leader(rpc)
            .await
            .map_err(|e| raft_status(&self.log, &caller, e))?;
        self.reply(&caller, protocol, &answer)
    }
}

/// What openraft would assert on (its core stops) or the store would refuse (which stops the core
/// too), checked before the snapshot reaches Raft: data of this release's format, a leader's vote,
/// a membership with a voter in each configuration (after one without, this replica would know
/// no voter), a last log id, none past the vote of the leader that sends it, and none that
/// contradicts what this replica has committed (a later log id at an index not past it). The rest of the data (keys, values,
/// revisions) is checked by the store, whose refusal stops this replica's Raft core.
pub(crate) fn check_snapshot(
    meta: &SnapshotMetaOf<TypeConfig>,
    vote: &VoteOf<TypeConfig>,
    data: &[u8],
    committed: Option<&LogIdOf<TypeConfig>>,
) -> Result<(), Status> {
    torngat_store::snapshot::check_header(data)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
    if !vote.committed {
        return Err(Status::invalid_argument(
            "a snapshot whose vote is not a leader's",
        ));
    }
    if crate::append::has_no_voter(meta.last_membership.membership().get_joint_config()) {
        return Err(Status::invalid_argument(
            "a snapshot whose membership has a configuration of no voter",
        ));
    }
    let last = meta
        .last_log_id
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("a snapshot without a last log id"))?;
    if last.committed_leader_id() > &vote.leader_id {
        return Err(Status::invalid_argument(
            "a snapshot past the vote of the leader that sends it",
        ));
    }
    if let Some(c) = committed
        && last > c
        && last.index <= c.index
    {
        return Err(Status::invalid_argument(
            "a snapshot that contradicts what this replica committed",
        ));
    }
    Ok(())
}

#[tonic::async_trait]
impl Replication for PeerService {
    async fn append_entries(
        &self,
        req: Request<RaftRequest>,
    ) -> Result<Response<RaftReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.append(req).await;
        self.logged(member, r)
    }
}

#[tonic::async_trait]
impl Election for PeerService {
    async fn vote(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.vote_or_pre_vote(req, false).await;
        self.logged(member, r)
    }

    async fn pre_vote(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.vote_or_pre_vote(req, true).await;
        self.logged(member, r)
    }

    async fn transfer_leader(
        &self,
        req: Request<RaftRequest>,
    ) -> Result<Response<RaftReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.hand_over(req).await;
        self.logged(member, r)
    }
}

#[tonic::async_trait]
impl Snapshot for PeerService {
    async fn install_snapshot(
        &self,
        req: Request<Streaming<SnapshotChunk>>,
    ) -> Result<Response<RaftReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.receive_snapshot(req).await;
        self.logged(member, r)
    }
}

impl PeerService {
    async fn receive_snapshot(
        &self,
        req: Request<Streaming<SnapshotChunk>>,
    ) -> Result<Response<RaftReply>, Status> {
        let caller = caller(&req)?;
        // Set by the server for every connection, as the gate's caller is: refused without it.
        let (certs, close) = req
            .extensions()
            .get::<PeerConnectInfo>()
            .map(|i| (i.tls.peer_certs(), i.close.clone()))
            .ok_or_else(|| Status::internal("call not authorized"))?;
        let mut stream = req.into_inner();
        let started = tokio::time::Instant::now();
        let first = self
            .next(&mut stream, started + self.limits.snapshot_idle)
            .await?
            .ok_or_else(|| Status::invalid_argument("an empty snapshot transfer"))?;
        let protocol = self
            .authority
            .check_envelope(&caller, first.envelope.as_ref())
            .map_err(|r| r.status())?;
        let total = usize::try_from(first.total_len).unwrap_or(usize::MAX);
        if total > self.limits.max_snapshot {
            return Err(Status::invalid_argument(format!(
                "a snapshot of more than {} bytes",
                self.limits.max_snapshot
            )));
        }
        let sha256: [u8; 32] = first
            .sha256
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("a snapshot without its SHA-256"))?;
        // Held until Raft has installed it: the data is in memory meanwhile.
        let _receiving = self
            .receiving
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("a snapshot is being received already"))?;
        self.stats.snapshots_started.fetch_add(1, Ordering::Relaxed);
        // Decoded only now, holding the slot: its membership bounded while decoding.
        let (vote, meta) = decode_head(Form::of(protocol), &first.head)?;
        sent_by(&caller, vote.leader_id.node_id)?;
        self.term_ok(&caller, &vote)?;
        let deadline = started + self.limits.snapshot_time(total);
        // Allocated once, at the declared length.
        let mut data = Vec::with_capacity(total);
        let mut hash = Sha256::new();
        self.add(&mut data, total, &mut hash, &first.data)?;
        drop(first);
        loop {
            let idle = tokio::time::Instant::now() + self.limits.snapshot_idle;
            let Some(chunk) = self.next(&mut stream, idle.min(deadline)).await? else {
                break;
            };
            if chunk.envelope.is_some()
                || !chunk.head.is_empty()
                || chunk.total_len != 0
                || !chunk.sha256.is_empty()
            {
                return Err(Status::invalid_argument(
                    "a snapshot head after the first message",
                ));
            }
            self.add(&mut data, total, &mut hash, &chunk.data)?;
        }
        if data.len() != total {
            return Err(Status::invalid_argument(
                "a snapshot shorter than its declared length",
            ));
        }
        if <[u8; 32]>::from(hash.finalize()) != sha256 {
            return Err(Status::invalid_argument(
                "a snapshot whose SHA-256 is not the one declared",
            ));
        }
        // The caller judged again, as the gate would judge a snapshot now: a transfer begun
        // before its member was removed (whose connection a listener may keep, Q461 c) is not
        // installed after. Only a removal refuses it: the gate judges a call once, when it starts
        // (#141 spec §2.4, §4.4), so a transfer begun under an introduction that ended since runs
        // to its end.
        let again = self
            .authority
            .admit(certs.as_deref().map(Vec::as_slice), Call::Snapshot);
        if let Err(Refusal::Removed) = again {
            // Heard as the gate's refusal is: the kept connection then goes at the next check.
            close.heard_removed();
            return Err(Refusal::Removed.status());
        }
        // Read just before the install: what can move unseen is the handover to Raft's core.
        let committed = self.raft().metrics().borrow_watched().local_committed;
        check_snapshot(&meta, &vote, &data, committed.as_ref())?;
        let snapshot = SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
            meta,
            snapshot: Cursor::new(data),
        };
        let answer = self
            .raft()
            .install_full_snapshot(vote, snapshot)
            .await
            .map_err(|e| raft_status(&self.log, &caller, e))?;
        self.reply(&caller, protocol, &answer)
    }
}

/// A snapshot's head (vote and meta) of the wire form `form`, its membership bounded while
/// decoding.
pub(crate) fn decode_head(
    form: Form,
    head: &[u8],
) -> Result<(VoteOf<TypeConfig>, SnapshotMetaOf<TypeConfig>), Status> {
    let decoded = match form {
        Form::MsgpackOpenraft0_10 => {
            crate::wire::decode_head(&mut rmp_serde::Deserializer::from_read_ref(head))
        }
    };
    decoded.map_err(|e| {
        Status::invalid_argument(
            crate::wire::membership_refusal(&e).unwrap_or_else(|| "malformed body".to_owned()),
        )
    })
}

pub(crate) struct ClusterService {
    authority: Arc<Authority>,
    stats: Arc<Stats>,
    log: LogLimit,
    meeting: Option<crate::recovered::Meeting>,
    renewal: Option<crate::renew::Signer>,
    keys: Option<crate::keys::Giver>,
    api: Option<crate::api_cert::Signer>,
    leader: Option<crate::leader::Naming>,
}

/// What a [`ClusterService`] answers with, beside the read index: each call without its own is
/// refused as unknown.
#[derive(Default)]
pub(crate) struct Answers {
    pub meeting: Option<crate::recovered::Meeting>,
    pub renewal: Option<crate::renew::Signer>,
    pub keys: Option<crate::keys::Giver>,
    pub api: Option<crate::api_cert::Signer>,
    pub leader: Option<crate::leader::Naming>,
}

impl ClusterService {
    pub(crate) fn new(authority: Arc<Authority>, stats: Arc<Stats>, answers: Answers) -> Self {
        let Answers {
            meeting,
            renewal,
            keys,
            api,
            leader,
        } = answers;
        Self {
            authority,
            stats,
            log: LogLimit::default(),
            meeting,
            renewal,
            keys,
            api,
            leader,
        }
    }
}

#[tonic::async_trait]
impl Cluster for ClusterService {
    async fn read_index(
        &self,
        req: Request<ReadIndexRequest>,
    ) -> Result<Response<ReadIndexReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer_read_index(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }

    async fn recovered(
        &self,
        req: Request<RecoveredRequest>,
    ) -> Result<Response<RecoveredReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer_recovered(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }

    async fn renew_peer(
        &self,
        req: Request<RenewPeerRequest>,
    ) -> Result<Response<RenewPeerReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer_renew_peer(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }

    async fn take_controller_keys(
        &self,
        req: Request<ControllerKeysRequest>,
    ) -> Result<Response<ControllerKeysReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer_controller_keys(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }

    async fn issue_api_certificate(
        &self,
        req: Request<ApiCertificateRequest>,
    ) -> Result<Response<ApiCertificateReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer_api_certificate(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }

    async fn leader(&self, req: Request<LeaderRequest>) -> Result<Response<LeaderReply>, Status> {
        let member = caller(&req)?.id;
        let r = self.answer_leader(req).await;
        if let Err(s) = &r {
            refused(&self.log, &self.stats, member, s);
        }
        r
    }
}

impl ClusterService {
    /// The meeting rule's call, from a voter whose record is a controller's (the gate): its
    /// envelope and its forced entry checked, then this member's answer ([`crate::recovered`]).
    /// Without a [`crate::recovered::Meeting`] it is refused as unknown, as a member of an earlier
    /// release refuses it.
    async fn answer_recovered(
        &self,
        req: Request<RecoveredRequest>,
    ) -> Result<Response<RecoveredReply>, Status> {
        let caller = caller(&req)?;
        let Some(meeting) = &self.meeting else {
            return Err(Refusal::UnknownCall.status());
        };
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        let told = crate::recovered::told(caller.id, &msg)?;
        let answer = meeting(told).await;
        Ok(Response::new(RecoveredReply {
            envelope: Some(self.authority.answer(&caller, protocol)),
            ..crate::recovered::to_wire(answer, self.authority.store().id())
        }))
    }

    /// The renewal of the caller's peer certificate (any member the gate admitted): its envelope
    /// checked, then the signer's answer ([`crate::renew`]). Without a [`crate::renew::Signer`]
    /// it is refused as unknown, as a member of an earlier release refuses it.
    async fn answer_renew_peer(
        &self,
        req: Request<RenewPeerRequest>,
    ) -> Result<Response<RenewPeerReply>, Status> {
        let caller = caller(&req)?;
        let Some(signer) = &self.renewal else {
            return Err(Refusal::UnknownCall.status());
        };
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        let chain_pem = signer(caller.id, msg.csr_der).await?;
        Ok(Response::new(RenewPeerReply {
            envelope: Some(self.authority.answer(&caller, protocol)),
            chain_pem,
        }))
    }

    /// The certificate of the caller's operators' API listeners (any member the gate admitted): its
    /// envelope and the role it asks for checked, then the signer's answer ([`crate::api_cert`]),
    /// which hears the caller as the gate admitted it. Without a [`crate::api_cert::Signer`] it is
    /// refused as unknown, as a member of an earlier release refuses it.
    async fn answer_api_certificate(
        &self,
        req: Request<ApiCertificateRequest>,
    ) -> Result<Response<ApiCertificateReply>, Status> {
        let caller = caller(&req)?;
        let Some(signer) = &self.api else {
            return Err(Refusal::UnknownCall.status());
        };
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        if msg.role() != MemberApiRole::Platform {
            return Err(Status::invalid_argument(
                "only the certificate of the operators' API (platform.torngat) is issued to a \
                 member: a member of this release asks for it",
            ));
        }
        let envelope = self.authority.answer(&caller, protocol);
        let chain_pem = signer(caller, msg.csr_der).await?;
        Ok(Response::new(ApiCertificateReply {
            envelope: Some(envelope),
            chain_pem,
        }))
    }

    /// The keys a leader needs, for the caller (a controller member the gate admitted): its
    /// envelope checked, then the giver's answer ([`crate::keys`]), which hears the caller as the
    /// gate admitted it. Without a [`crate::keys::Giver`] it is refused as unknown, as a member of
    /// an earlier release refuses it.
    async fn answer_controller_keys(
        &self,
        req: Request<ControllerKeysRequest>,
    ) -> Result<Response<ControllerKeysReply>, Status> {
        let caller = caller(&req)?;
        let Some(giver) = &self.keys else {
            return Err(Refusal::UnknownCall.status());
        };
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        let envelope = self.authority.answer(&caller, protocol);
        let mut reply = giver(caller).await?;
        reply.envelope = Some(envelope);
        Ok(Response::new(reply))
    }

    /// Which leader this replica follows (any member the gate admitted, #141): its envelope and
    /// nonce checked, then [`crate::leader::Said::None`] unless this replica is a voter of its own
    /// committed membership (a controller still a learner names no one), else the answer of its
    /// [`crate::leader::Naming`]. Without one (a listener of a member that does not vote) it is
    /// refused as unknown, as a member of an earlier release refuses it.
    async fn answer_leader(
        &self,
        req: Request<LeaderRequest>,
    ) -> Result<Response<LeaderReply>, Status> {
        let caller = caller(&req)?;
        let Some(naming) = &self.leader else {
            return Err(Refusal::UnknownCall.status());
        };
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        if msg.nonce.len() != NONCE_LEN {
            return Err(Status::invalid_argument("a nonce of another length"));
        }
        let store = self.authority.store();
        let votes = store
            .raft()
            .metrics()
            .borrow_watched()
            .committed_membership_config
            .membership()
            .voter_ids()
            .any(|v| v == store.id());
        let said = if votes {
            naming().await
        } else {
            crate::leader::Said::None
        };
        Ok(Response::new(LeaderReply {
            envelope: Some(self.authority.answer(&caller, protocol)),
            nonce: msg.nonce,
            ..crate::leader::to_wire(said)
        }))
    }

    /// A read index of this replica, which must lead: in the answer to this one request, never
    /// cached nor shared between requests.
    async fn answer_read_index(
        &self,
        req: Request<ReadIndexRequest>,
    ) -> Result<Response<ReadIndexReply>, Status> {
        let caller = caller(&req)?;
        let msg = req.into_inner();
        let protocol = self
            .authority
            .check_envelope(&caller, msg.envelope.as_ref())
            .map_err(|r| r.status())?;
        if msg.nonce.len() != NONCE_LEN {
            return Err(Status::invalid_argument("a nonce of another length"));
        }
        let index = self
            .authority
            .store()
            .read_index()
            .await
            .map_err(|e| match e {
                StoreError::NotLeader { .. } => crate::read::not_leader_answer(),
                StoreError::Unavailable | StoreError::Closed => {
                    Status::unavailable("no read index in time")
                }
                e => raft_status(&self.log, &caller, e),
            })?;
        Ok(Response::new(ReadIndexReply {
            envelope: Some(self.authority.answer(&caller, protocol)),
            nonce: msg.nonce,
            index: encode(Form::of(protocol), &index)?,
        }))
    }
}
