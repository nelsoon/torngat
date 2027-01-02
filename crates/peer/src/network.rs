//! The store's Raft network over the peer transport: what `Store::open` takes on a member.
//!
//! Each of openraft's calls is one gRPC call (`Replication`, `Election`, `Snapshot` services) to
//! the target's listener, in the member's active protocol number and its wire form, within
//! openraft's own bound for it (`RPCOption::hard_ttl`); a snapshot is streamed in chunks of at
//! most [`MAX_SNAPSHOT_CHUNK_BYTES`], its first message carrying the data's length and SHA-256.
//! Every answer's envelope is checked (this cluster, from the target, to this member, in the
//! number of the request) before its body is decoded; then the vote an answer carries is bounded
//! by the request's term, and an append's answer is checked against its request
//! ([`crate::trust`]), before openraft sees them. Every failure is reported to openraft as
//! "unreachable", which backs off before it tries again; those no retry repairs (a snapshot over
//! the bound, this member refused as removed, a protocol number the other does not support, an
//! answer these checks refuse) are also logged at error ([`Dialer::report`]).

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
use sha2::{Digest, Sha256};
use tonic::Request;
use tonic::transport::Channel;
use torngat_proto::peer::v1::election_client::ElectionClient;
use torngat_proto::peer::v1::replication_client::ReplicationClient;
use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
use torngat_proto::peer::v1::{Envelope, RaftReply, RaftRequest, SnapshotChunk};
use torngat_store::types::SnapshotData;
use torngat_store::{Node, NodeId, TypeConfig};

use crate::auth::Call;
use crate::dial::{CallError, Dialer};
use crate::service::{AppendAnswer, decode, encode};
use crate::trust;
use crate::{
    Form, MAX_ELECTION_MESSAGE_BYTES, MAX_MESSAGE_BYTES, MAX_REPLY_BYTES, MAX_SNAPSHOT_BYTES,
    MAX_SNAPSHOT_CHUNK_BYTES,
};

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
    fn channel(&self) -> Result<Channel, CallError> {
        self.dialer.channel(self.target)
    }

    /// One unary call: `rpc` encoded in an envelope of the active protocol number, the answer
    /// checked and decoded in that number's form.
    async fn call<Q: Serialize, A: DeserializeOwned>(
        &self,
        call: Call,
        rpc: &Q,
        option: &RPCOption,
    ) -> Result<A, CallError> {
        let r = self.try_call(call, rpc, option).await;
        if let Err(e) = &r {
            self.dialer.report(e);
        }
        r
    }

    async fn try_call<Q: Serialize, A: DeserializeOwned>(
        &self,
        call: Call,
        rpc: &Q,
        option: &RPCOption,
    ) -> Result<A, CallError> {
        let id = self.target;
        let envelope = self.dialer.envelope(id);
        let sent = envelope.protocol;
        let form = Form::of(sent);
        let body = encode(form, rpc)
            .map_err(|_| CallError::Answer(id, "a request that cannot be encoded"))?;
        let message = RaftRequest {
            envelope: Some(envelope),
            body,
        };
        let limit = match call {
            Call::Append => MAX_MESSAGE_BYTES,
            _ => MAX_ELECTION_MESSAGE_BYTES,
        };
        let size = prost::Message::encoded_len(&message);
        if size > limit {
            return Err(CallError::TooLarge(size, limit));
        }
        let ttl = option.hard_ttl();
        let channel = self.channel()?;
        let mut req = Request::new(message);
        req.set_timeout(ttl);
        let answer = tokio::time::timeout(ttl, async move {
            let election =
                || ElectionClient::new(channel.clone()).max_decoding_message_size(MAX_REPLY_BYTES);
            match call {
                Call::Append => {
                    ReplicationClient::new(channel.clone())
                        .max_decoding_message_size(MAX_REPLY_BYTES)
                        .max_encoding_message_size(MAX_MESSAGE_BYTES)
                        .append_entries(req)
                        .await
                }
                Call::Vote => election().vote(req).await,
                Call::PreVote => election().pre_vote(req).await,
                Call::TransferLeader => election().transfer_leader(req).await,
                Call::Snapshot
                | Call::ReadIndex
                | Call::Recovered
                | Call::RenewPeer
                | Call::ControllerKeys
                | Call::ApiCertificate
                | Call::Leader
                | Call::Customers => Err(tonic::Status::internal("not a unary Raft call")),
            }
        })
        .await
        .map_err(|_| CallError::Timeout(id))?
        .map_err(|s| CallError::status(id, &s))?;
        self.open(sent, answer.into_inner())
    }

    /// `check` of an answer that arrived, a refusal reported as a failed call's is.
    fn checked<A>(&self, answer: A, check: Result<(), &'static str>) -> Result<A, CallError> {
        let r = check
            .map(|()| answer)
            .map_err(|why| CallError::Answer(self.target, why));
        if let Err(e) = &r {
            self.dialer.report(e);
        }
        r
    }

    /// A vote answer (to a vote or a pre-vote): its vote within the term bound of the request's.
    async fn vote_call(
        &self,
        call: Call,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        let answer: VoteResponse<TypeConfig> =
            self.call(call, &rpc, &option).await.map_err(unreachable)?;
        let check = trust::answer_term(&rpc.vote, &answer.vote, self.dialer.term_jump());
        Ok(self.checked(answer, check).map_err(unreachable)?)
    }

    fn open<A: DeserializeOwned>(&self, sent: u32, reply: RaftReply) -> Result<A, CallError> {
        self.dialer
            .check_answer(self.target, sent, reply.envelope.as_ref())?;
        decode(Form::of(sent), &reply.body)
            .map_err(|_| CallError::Answer(self.target, "a malformed body"))
    }

    async fn snapshot(
        &self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
    ) -> Result<SnapshotResponse<TypeConfig>, CallError> {
        let id = self.target;
        let data = snapshot.snapshot.into_inner();
        if data.len() > MAX_SNAPSHOT_BYTES {
            return Err(CallError::TooLarge(data.len(), MAX_SNAPSHOT_BYTES));
        }
        let envelope = self.dialer.envelope(id);
        let sent = envelope.protocol;
        let head = encode(Form::of(sent), &(&vote, &snapshot.meta))
            .map_err(|_| CallError::Answer(id, "a snapshot head that cannot be encoded"))?;
        let messages = chunks(envelope, head, data);
        let reply = SnapshotClient::new(self.channel()?)
            .max_decoding_message_size(MAX_REPLY_BYTES)
            .install_snapshot(Request::new(tokio_stream::iter(messages)))
            .await
            .map_err(|s| CallError::status(id, &s))?;
        let answer: SnapshotResponse<TypeConfig> = self.open(sent, reply.into_inner())?;
        trust::answer_term(&vote, &answer.vote, self.dialer.term_jump())
            .map_err(|why| CallError::Answer(id, why))?;
        Ok(answer)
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
        let last = rpc
            .entries
            .last()
            .map(|e| &e.log_id)
            .or(rpc.prev_log_id.as_ref());
        let check = trust::check_append_answer(
            rpc.prev_log_id.as_ref(),
            last,
            &rpc.vote,
            self.dialer.term_jump(),
            &answer,
        );
        Ok(self.checked(answer, check).map_err(unreachable)?.into())
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        self.vote_call(Call::Vote, rpc, option).await
    }

    /// Carried for real: openraft's default grants every pre-vote, which would let a member that
    /// was cut off raise its term and unseat the leader when it is back.
    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        self.vote_call(Call::PreVote, rpc, option).await
    }

    /// Carried for real: openraft's default refuses it, and moving leadership off a member before
    /// it restarts (an update) needs it.
    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RpcError> {
        // Noted before it is sent: the member named campaigns as soon as it has it, and this
        // leader, which never receives its own broadcast, takes that vote's claim only noted.
        self.dialer
            .hand_overs()
            .note(*req.from_leader(), *req.to_node_id());
        Ok(self
            .call(Call::TransferLeader, &req, &option)
            .await
            .map_err(unreachable)?)
    }

    /// The vote, the snapshot's meta, the data's length and SHA-256 first, then its data in
    /// chunks; the receiver bounds the wait for each chunk and the whole transfer's time.
    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let r = tokio::select! {
            r = self.snapshot(vote, snapshot) => r,
            closed = cancel => return Err(StreamingError::Closed(closed)),
        };
        r.map_err(|e| {
            self.dialer.report(&e);
            unreachable(e).into()
        })
    }
}

/// A snapshot's messages: the envelope, the head, the data's length and SHA-256 in the first, the
/// data in chunks of at most [`MAX_SNAPSHOT_CHUNK_BYTES`] (one empty chunk for empty data), each
/// copied when it is sent.
pub(crate) fn chunks(
    envelope: Envelope,
    head: Vec<u8>,
    data: Vec<u8>,
) -> impl Iterator<Item = SnapshotChunk> + Send + 'static {
    let count = data.len().div_ceil(MAX_SNAPSHOT_CHUNK_BYTES).max(1);
    let sha256 = Sha256::digest(&data).to_vec();
    let mut first = Some((envelope, head, data.len() as u64, sha256));
    (0..count).map(move |i| {
        let start = i * MAX_SNAPSHOT_CHUNK_BYTES;
        let end = data.len().min(start + MAX_SNAPSHOT_CHUNK_BYTES);
        let (envelope, head, total_len, sha256) = first
            .take()
            .map_or((None, Vec::new(), 0, Vec::new()), |(e, h, n, d)| {
                (Some(e), h, n, d)
            });
        SnapshotChunk {
            envelope,
            head,
            data: data.get(start..end).unwrap_or_default().to_vec(),
            total_len,
            sha256,
        }
    })
}
