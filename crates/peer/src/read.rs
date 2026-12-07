//! A read on a member that is not the leader (a follower or a learner), behind a read index of
//! the leader: [`ReadIndexClient::read`] asks the leader (`Cluster.ReadIndex`) after the read
//! began, waits until this replica has applied it, and gives one read.
//!
//! The rules of `ReadIndex` for its crossing between members, enforced here: the index comes from
//! the member this replica takes for the leader, which is a voter in this replica's committed
//! membership, over a connection that verified its name and recorded key; the request and its
//! answer are bound to this cluster's uid and to a nonce of this request alone; the index is used
//! for one read and never leaves this module ([`torngat_store::Store::linearized`] takes it by
//! value); this member sets the deadline of its wait.

use std::sync::Arc;

use openraft::async_runtime::WatchReceiver;
use tonic::Request;
use torngat_proto::peer::v1::cluster_client::ClusterClient;
use torngat_proto::peer::v1::{ReadIndexReply, ReadIndexRequest};
use torngat_store::{Linearized, NodeId, ReadIndex, Store, StoreError};

use crate::dial::{CallError, Dialer};
use crate::service::{NONCE_LEN, decode};
use crate::{Form, MAX_REPLY_BYTES};

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("no leader known")]
    NoLeader,
    #[error("the leader {0} is not a voter of this replica's committed membership")]
    NotVoter(NodeId),
    #[error("randomness unavailable")]
    Random,
    #[error(transparent)]
    Call(#[from] CallError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl ReadError {
    /// Whether the leader refused this member because its record is removed there (its gate's
    /// [`Refusal::Removed`](crate::auth::Refusal::Removed)): the one refusal that says for good
    /// that this member's membership is over. Any other refusal (not a member there yet, not in its
    /// membership, another cluster, another key, ...) and a read not made now are not. The kind
    /// crosses the wire only as the refusal's code and fixed text, both compared here.
    pub fn removed(&self) -> bool {
        let removed = crate::auth::Refusal::Removed.status();
        matches!(
            self,
            ReadError::Call(CallError::Status { code, message, .. })
                if *code == removed.code() && message == removed.message()
        )
    }
}

/// Reads on this replica behind the leader's read index.
#[derive(Debug, Clone)]
pub struct ReadIndexClient {
    dialer: Arc<Dialer>,
    store: Store,
}

impl ReadIndexClient {
    pub fn new(dialer: Arc<Dialer>, store: Store) -> Self {
        Self { dialer, store }
    }

    /// One read of this replica that holds every write acknowledged before this call, by
    /// `deadline`.
    pub async fn read(&self, deadline: tokio::time::Instant) -> Result<Linearized, ReadError> {
        let (leader, voter) = {
            let m = self.store.raft().metrics();
            let m = m.borrow_watched();
            let leader = m.current_leader.ok_or(ReadError::NoLeader)?;
            let voter = m
                .committed_membership_config
                .membership()
                .voter_ids()
                .any(|v| v == leader);
            (leader, voter)
        };
        if leader == self.store.id() {
            let index = self.store.read_index().await?;
            return Ok(self.store.linearized(index, deadline).await?);
        }
        if !voter {
            return Err(ReadError::NotVoter(leader));
        }
        let nonce = torngat_pki::random::<NONCE_LEN>().map_err(|_| ReadError::Random)?;
        let (sent, reply) = self.ask(leader, &nonce, deadline).await?;
        let index = self.dialer.accept_read_index(leader, sent, &nonce, reply)?;
        Ok(self.store.linearized(index, deadline).await?)
    }

    async fn ask(
        &self,
        leader: NodeId,
        nonce: &[u8; NONCE_LEN],
        deadline: tokio::time::Instant,
    ) -> Result<(u32, ReadIndexReply), CallError> {
        let mut client = ClusterClient::new(self.dialer.channel(leader)?)
            .max_decoding_message_size(MAX_REPLY_BYTES);
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        let envelope = self.dialer.envelope(leader);
        let sent = envelope.protocol;
        let mut req = Request::new(ReadIndexRequest {
            envelope: Some(envelope),
            nonce: nonce.to_vec(),
        });
        req.set_timeout(wait);
        let answer = tokio::time::timeout_at(deadline, client.read_index(req))
            .await
            .map_err(|_| CallError::Timeout(leader))?
            .map_err(|s| CallError::status(leader, &s));
        if let Err(e) = &answer {
            self.dialer.report(e);
        }
        Ok((sent, answer?.into_inner()))
    }
}

impl Dialer {
    /// The read index in `reply`, if it answers the request of `nonce` made to `leader` in the
    /// protocol number `sent`.
    pub(crate) fn accept_read_index(
        &self,
        leader: NodeId,
        sent: u32,
        nonce: &[u8; NONCE_LEN],
        reply: ReadIndexReply,
    ) -> Result<ReadIndex, CallError> {
        self.check_answer(leader, sent, reply.envelope.as_ref())?;
        if reply.nonce.as_slice() != nonce.as_slice() {
            return Err(CallError::Answer(leader, "the answer of another request"));
        }
        decode(Form::of(sent), &reply.index)
            .map_err(|_| CallError::Answer(leader, "a malformed read index"))
    }
}
