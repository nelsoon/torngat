//! The handlers of the peer listener. Each one runs after [`crate::auth::Gate`] authorized its
//! caller; it checks the envelope ([`Authority::check_envelope`]), then that the openraft request
//! names the caller as its leader or candidate, before Raft sees it.

use std::io::Cursor;
use std::sync::Arc;

use openraft::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::async_runtime::WatchReceiver;
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, ConflictHint, TransferLeaderRequest,
    VoteRequest,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status, Streaming};
use torngat_proto::peer::v1::cluster_server::Cluster;
use torngat_proto::peer::v1::peer_server::Peer;
use torngat_proto::peer::v1::{
    RaftReply, RaftRequest, ReadIndexReply, ReadIndexRequest, SnapshotChunk,
};
use torngat_store::{NodeId, Raft, StoreError, TypeConfig};

use crate::Limits;
use crate::auth::{Authority, Caller, Refusal};

/// Length of a read index request's nonce.
pub(crate) const NONCE_LEN: usize = 16;

fn caller<T>(req: &Request<T>) -> Result<Caller, Status> {
    // Set by the gate in front of every service: a handler reached without it is a mistake in
    // how the server was built, and refuses.
    req.extensions()
        .get::<Caller>()
        .cloned()
        .ok_or_else(|| Status::internal("call not authorized"))
}

pub(crate) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, Status> {
    rmp_serde::from_slice(body).map_err(|_| Status::invalid_argument("malformed body"))
}

pub(crate) fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, Status> {
    rmp_serde::to_vec_named(v).map_err(|_| Status::internal("cannot encode the answer"))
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub(crate) enum AppendAnswer {
    Accepted(Option<LogIdOf<TypeConfig>>),
    Conflict {
        log_id: LogIdOf<TypeConfig>,
        hint: Option<Vec<LogIdOf<TypeConfig>>>,
    },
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

/// Raft's errors as the caller gets them: no detail (they are this replica's).
fn raft_status(e: impl std::fmt::Display) -> Status {
    tracing::warn!(error = %e, "raft refused a peer call");
    Status::unavailable("raft cannot answer")
}

pub(crate) struct PeerService {
    authority: Arc<Authority>,
    limits: Limits,
    receiving: Arc<Semaphore>,
}

impl PeerService {
    pub(crate) fn new(authority: Arc<Authority>, limits: Limits) -> Self {
        Self {
            authority,
            limits,
            receiving: Arc::new(Semaphore::new(limits.snapshots_receiving)),
        }
    }

    fn raft(&self) -> &Raft {
        self.authority.store().raft()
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
            body: encode(answer)?,
        }))
    }

    /// The next message of a snapshot transfer, within the idle bound.
    async fn next(
        &self,
        stream: &mut Streaming<SnapshotChunk>,
    ) -> Result<Option<SnapshotChunk>, Status> {
        tokio::time::timeout(self.limits.snapshot_idle, stream.message())
            .await
            .map_err(|_| {
                Status::deadline_exceeded(format!(
                    "no snapshot data for {} ms",
                    self.limits.snapshot_idle.as_millis()
                ))
            })?
    }

    /// Adds a chunk to the snapshot's data, within its bounds.
    fn add(&self, data: &mut Vec<u8>, chunk: &[u8]) -> Result<(), Status> {
        if chunk.len() > self.limits.max_snapshot_chunk {
            return Err(Status::invalid_argument(format!(
                "a snapshot chunk of more than {} bytes",
                self.limits.max_snapshot_chunk
            )));
        }
        if data.len().saturating_add(chunk.len()) > self.limits.max_snapshot {
            return Err(Status::invalid_argument(format!(
                "a snapshot of more than {} bytes",
                self.limits.max_snapshot
            )));
        }
        data.extend_from_slice(chunk);
        Ok(())
    }
}

/// What openraft would assert on (its core stops) or the store would refuse (which stops the core
/// too), checked before the snapshot reaches Raft: data of this release's format, a last log id,
/// none past the vote of the leader that sends it, and none that contradicts what this replica has
/// committed (a later log id at an index not past it). The rest of the data (keys, values,
/// revisions) is checked by the store, whose refusal stops this replica's Raft core.
pub(crate) fn check_snapshot(
    meta: &SnapshotMetaOf<TypeConfig>,
    vote: &VoteOf<TypeConfig>,
    data: &[u8],
    committed: Option<&LogIdOf<TypeConfig>>,
) -> Result<(), Status> {
    torngat_store::snapshot::check_header(data)
        .map_err(|e| Status::invalid_argument(e.to_string()))?;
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
impl Peer for PeerService {
    async fn append_entries(
        &self,
        req: Request<RaftRequest>,
    ) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, body) = self.open(req)?;
        let rpc: AppendEntriesRequest<TypeConfig> = decode(&body)?;
        sent_by(&caller, rpc.vote.leader_id.node_id)?;
        let answer = self.raft().append_entries(rpc).await.map_err(raft_status)?;
        self.reply(&caller, protocol, &AppendAnswer::from(answer))
    }

    async fn vote(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, body) = self.open(req)?;
        let rpc: VoteRequest<TypeConfig> = decode(&body)?;
        sent_by(&caller, rpc.vote.leader_id.node_id)?;
        let answer = self.raft().vote(rpc).await.map_err(raft_status)?;
        self.reply(&caller, protocol, &answer)
    }

    async fn pre_vote(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, body) = self.open(req)?;
        let rpc: VoteRequest<TypeConfig> = decode(&body)?;
        sent_by(&caller, rpc.vote.leader_id.node_id)?;
        let answer = self.raft().pre_vote(rpc).await.map_err(raft_status)?;
        self.reply(&caller, protocol, &answer)
    }

    async fn transfer_leader(
        &self,
        req: Request<RaftRequest>,
    ) -> Result<Response<RaftReply>, Status> {
        let (caller, protocol, body) = self.open(req)?;
        let rpc: TransferLeaderRequest<TypeConfig> = decode(&body)?;
        sent_by(&caller, rpc.from_leader().leader_id.node_id)?;
        if *rpc.to_node_id() != self.authority.store().id() {
            return Err(Refusal::WrongReceiver.status());
        }
        let answer = self
            .raft()
            .handle_transfer_leader(rpc)
            .await
            .map_err(raft_status)?;
        self.reply(&caller, protocol, &answer)
    }

    async fn install_snapshot(
        &self,
        req: Request<Streaming<SnapshotChunk>>,
    ) -> Result<Response<RaftReply>, Status> {
        let caller = caller(&req)?;
        let mut stream = req.into_inner();
        let first = self
            .next(&mut stream)
            .await?
            .ok_or_else(|| Status::invalid_argument("an empty snapshot transfer"))?;
        let protocol = self
            .authority
            .check_envelope(&caller, first.envelope.as_ref())
            .map_err(|r| r.status())?;
        let (vote, meta): (VoteOf<TypeConfig>, SnapshotMetaOf<TypeConfig>) = decode(&first.head)?;
        sent_by(&caller, vote.leader_id.node_id)?;
        // Held until Raft has installed it: the data is in memory meanwhile.
        let _receiving = self
            .receiving
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("a snapshot is being received already"))?;
        let mut data = Vec::new();
        self.add(&mut data, &first.data)?;
        while let Some(chunk) = self.next(&mut stream).await? {
            if chunk.envelope.is_some() || !chunk.head.is_empty() {
                return Err(Status::invalid_argument(
                    "a snapshot head after the first message",
                ));
            }
            self.add(&mut data, &chunk.data)?;
        }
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
            .map_err(raft_status)?;
        self.reply(&caller, protocol, &answer)
    }
}

pub(crate) struct ClusterService {
    authority: Arc<Authority>,
}

impl ClusterService {
    pub(crate) fn new(authority: Arc<Authority>) -> Self {
        Self { authority }
    }
}

#[tonic::async_trait]
impl Cluster for ClusterService {
    /// A read index of this replica, which must lead: in the answer to this one request, never
    /// cached nor shared between requests.
    async fn read_index(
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
                StoreError::NotLeader { .. } => Status::failed_precondition("not the leader"),
                StoreError::Unavailable | StoreError::Closed => {
                    Status::unavailable("no read index in time")
                }
                e => raft_status(e),
            })?;
        Ok(Response::new(ReadIndexReply {
            envelope: Some(self.authority.answer(&caller, protocol)),
            nonce: msg.nonce,
            index: encode(&index)?,
        }))
    }
}
