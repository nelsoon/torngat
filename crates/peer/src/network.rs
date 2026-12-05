//! The store's Raft network over the peer transport: what `Store::open` takes on a member.
//!
//! Each of openraft's calls is one gRPC call of the `Peer` service to the target's listener,
//! within openraft's own bound for it (`RPCOption::hard_ttl`); a snapshot is streamed in chunks
//! of at most [`MAX_SNAPSHOT_CHUNK_BYTES`]. Every answer's envelope is checked (this cluster, from
//! the target, to this member, in the protocol of the request) before its body is decoded. Every
//! failure is reported to openraft as "unreachable", which backs off before it tries again.

use std::future::Future;
use std::sync::Arc;

use openraft::alias::{SnapshotOf, VoteOf};
use openraft::errors::{ReplicationClosed, StreamingError, Unreachable};
use openraft::network::RPCOption;
use openraft::network::v2::RaftNetworkV2;
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::{OptionalSend, RaftNetworkFactory};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tonic::Request;
use torngat_proto::peer::v1::peer_client::PeerClient;
use torngat_proto::peer::v1::{RaftReply, RaftRequest, SnapshotChunk};
use torngat_store::types::SnapshotData;
use torngat_store::{Node, NodeId, TypeConfig};

use crate::auth::Call;
use crate::dial::{CallError, Dialer};
use crate::service::{AppendAnswer, decode, encode};
use crate::{MAX_MESSAGE_BYTES, MAX_REPLY_BYTES, MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_CHUNK_BYTES};

type RpcError = openraft::errors::RPCError<TypeConfig>;

fn unreachable(e: CallError) -> Unreachable<TypeConfig> {
    Unreachable::new(&e)
}

/// The network factory of a member's store.
#[derive(Debug, Clone)]
pub struct PeerNetwork {
    dialer: Arc<Dialer>,
}

impl PeerNetwork {
    pub fn new(dialer: Arc<Dialer>) -> Self {
        Self { dialer }
    }
}

impl RaftNetworkFactory<TypeConfig> for PeerNetwork {
    type Network = PeerConn;

    async fn new_client(&mut self, target: NodeId, _node: &Node) -> PeerConn {
        PeerConn {
            dialer: self.dialer.clone(),
            target,
        }
    }
}

/// Raft's calls to one member.
#[derive(Debug)]
pub struct PeerConn {
    dialer: Arc<Dialer>,
    target: NodeId,
}

impl PeerConn {
    fn client(&self) -> Result<PeerClient<tonic::transport::Channel>, CallError> {
        Ok(PeerClient::new(self.dialer.channel(self.target)?)
            .max_decoding_message_size(MAX_REPLY_BYTES)
            .max_encoding_message_size(MAX_MESSAGE_BYTES))
    }

    /// One unary call: `rpc` encoded in an envelope, the answer checked and decoded.
    async fn call<Q: Serialize, A: DeserializeOwned>(
        &self,
        call: Call,
        rpc: &Q,
        option: &RPCOption,
    ) -> Result<A, CallError> {
        let id = self.target;
        let body =
            encode(rpc).map_err(|_| CallError::Answer(id, "a request that cannot be encoded"))?;
        let message = RaftRequest {
            envelope: Some(self.dialer.envelope(id)),
            body,
        };
        let size = prost::Message::encoded_len(&message);
        if size > MAX_MESSAGE_BYTES {
            return Err(CallError::TooLarge(size, MAX_MESSAGE_BYTES));
        }
        let ttl = option.hard_ttl();
        let mut client = self.client()?;
        let mut req = Request::new(message);
        req.set_timeout(ttl);
        let answer = tokio::time::timeout(ttl, async move {
            match call {
                Call::Append => client.append_entries(req).await,
                Call::Vote => client.vote(req).await,
                Call::PreVote => client.pre_vote(req).await,
                Call::TransferLeader => client.transfer_leader(req).await,
                Call::Snapshot | Call::ReadIndex => {
                    Err(tonic::Status::internal("not a unary Raft call"))
                }
            }
        })
        .await
        .map_err(|_| CallError::Timeout(id))?
        .map_err(|s| CallError::status(id, &s))?;
        self.open(answer.into_inner())
    }

    fn open<A: DeserializeOwned>(&self, reply: RaftReply) -> Result<A, CallError> {
        self.dialer
            .check_answer(self.target, reply.envelope.as_ref())?;
        decode(&reply.body).map_err(|_| CallError::Answer(self.target, "a malformed body"))
    }
}

impl RaftNetworkV2<TypeConfig> for PeerConn {
    type SnapshotData = SnapshotData;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RpcError> {
        let answer: AppendAnswer = self
            .call(Call::Append, &rpc, &option)
            .await
            .map_err(unreachable)?;
        Ok(answer.into())
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        Ok(self
            .call(Call::Vote, &rpc, &option)
            .await
            .map_err(unreachable)?)
    }

    /// Carried for real: openraft's default grants every pre-vote, which would let a member that
    /// was cut off raise its term and unseat the leader when it is back.
    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        Ok(self
            .call(Call::PreVote, &rpc, &option)
            .await
            .map_err(unreachable)?)
    }

    /// Carried for real: openraft's default refuses it, and moving leadership off a member before
    /// it restarts (an update) needs it.
    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RpcError> {
        Ok(self
            .call(Call::TransferLeader, &req, &option)
            .await
            .map_err(unreachable)?)
    }

    /// The vote and the snapshot's meta first, then its data in chunks; no bound on the whole
    /// transfer's time (its size bounds it), the receiver bounds the wait for each chunk.
    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let id = self.target;
        let data = snapshot.snapshot.into_inner();
        if data.len() > MAX_SNAPSHOT_BYTES {
            return Err(unreachable(CallError::TooLarge(data.len(), MAX_SNAPSHOT_BYTES)).into());
        }
        let head = encode(&(&vote, &snapshot.meta)).map_err(|_| {
            unreachable(CallError::Answer(
                id,
                "a snapshot head that cannot be encoded",
            ))
        })?;
        let messages = chunks(self.dialer.envelope(id), head, data);
        let mut client = self.client().map_err(unreachable)?;
        let sent = async move {
            client
                .install_snapshot(Request::new(tokio_stream::iter(messages)))
                .await
                .map_err(|s| CallError::status(id, &s))
        };
        let reply = tokio::select! {
            r = sent => r.map_err(unreachable)?,
            closed = cancel => return Err(StreamingError::Closed(closed)),
        };
        Ok(self.open(reply.into_inner()).map_err(unreachable)?)
    }
}

/// A snapshot's messages: the envelope and the head in the first, the data in chunks of at most
/// [`MAX_SNAPSHOT_CHUNK_BYTES`] (one empty chunk for empty data), each copied when it is sent.
pub(crate) fn chunks(
    envelope: torngat_proto::peer::v1::Envelope,
    head: Vec<u8>,
    data: Vec<u8>,
) -> impl Iterator<Item = SnapshotChunk> + Send + 'static {
    let count = data.len().div_ceil(MAX_SNAPSHOT_CHUNK_BYTES).max(1);
    let mut first = Some((envelope, head));
    (0..count).map(move |i| {
        let start = i * MAX_SNAPSHOT_CHUNK_BYTES;
        let end = data.len().min(start + MAX_SNAPSHOT_CHUNK_BYTES);
        let (envelope, head) = first
            .take()
            .map_or((None, Vec::new()), |(e, h)| (Some(e), h));
        SnapshotChunk {
            envelope,
            head,
            data: data.get(start..end).unwrap_or_default().to_vec(),
        }
    })
}
