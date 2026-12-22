//! A read on a member that is not the leader (a follower or a learner), behind a read index of
//! the leader: [`ReadIndexClient::read`] asks the leader (`Cluster.ReadIndex`) after the read
//! began, waits until this replica has applied it, and gives one read.
//!
//! The rules of `ReadIndex` for its crossing between members, enforced here: the index comes from
//! the member this replica takes for the leader, which is a voter in this replica's committed
//! membership, over a connection that verified its name and pinned key; the request and its
//! answer are bound to this cluster's uid and to a nonce of this request alone; the index is used
//! for one read and never leaves this module ([`torngat_store::Store::linearized`] takes it by
//! value); this member sets the deadline of its wait.
//!
//! [`ReadIndexClient::removed_at`] (Q10-2 a′, the probe) sends the same request to another voter
//! of this replica's committed membership, only to learn whether that voter refuses this member as
//! removed: its answer, if any, is dropped undecoded, and no index leaves this module.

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
    /// The probe ([`ReadIndexClient::removed_at`]) does not ask that member; nothing was dialed.
    #[error("member {0} is not asked: {1}")]
    NotAsked(NodeId, &'static str),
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
        matches!(
            self,
            ReadError::Call(CallError::Status { code, message, .. }) if is_removed(*code, message)
        )
    }

    /// Whether the member asked answered that it no longer leads ([`not_leader_answer`]: a leader
    /// change in progress, a read not made now). Only that answer: no other `FAILED_PRECONDITION`
    /// (a peer protocol gap) is one. Compared by its code and fixed text, as [`Self::removed`].
    pub fn not_leader(&self) -> bool {
        let answer = not_leader_answer();
        matches!(
            self,
            ReadError::Call(CallError::Status { code, message, .. })
                if *code == answer.code() && message == answer.message()
        )
    }
}

/// What a member that does not lead answers a read index (`Cluster.ReadIndex`): a fixed text,
/// which [`ReadError::not_leader`] compares.
pub fn not_leader_answer() -> tonic::Status {
    tonic::Status::failed_precondition("not the leader")
}

/// Whether a status of `code` and `message` is the gate's refusal as removed
/// ([`Refusal::Removed`](crate::auth::Refusal::Removed)): its code and fixed text.
pub(crate) fn is_removed(code: tonic::Code, message: &str) -> bool {
    let removed = crate::auth::Refusal::Removed.status();
    code == removed.code() && message == removed.message()
}

/// Whether the status `s` that ended a call is the gate's refusal as removed (as
/// [`ReadError::removed`] compares it).
pub(crate) fn refused_as_removed(s: &tonic::Status) -> bool {
    is_removed(s.code(), s.message())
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
        self.read_at(deadline).await.map(|(read, _)| read)
    }

    /// [`ReadIndexClient::read`], with the log index of the read index it waited for: a plain
    /// number, which says how far this replica had applied; the index itself stays here.
    async fn read_at(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(Linearized, u64), ReadError> {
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
        let index = if leader == self.store.id() {
            self.store.read_index().await?
        } else {
            if !voter {
                return Err(ReadError::NotVoter(leader));
            }
            let nonce = torngat_pki::random::<NONCE_LEN>().map_err(|_| ReadError::Random)?;
            let (sent, reply) = self.ask(leader, &nonce, deadline).await?;
            self.dialer.accept_read_index(leader, sent, &nonce, reply)?
        };
        let at = index.index();
        Ok((self.store.linearized(index, deadline).await?, at))
    }

    /// Whether `voter` refuses this replica's member as removed, by `deadline` (Q10-2 a′, the
    /// probe of a replica whose read behind a leader was not made). Refused before any dial
    /// ([`ReadError::NotAsked`], or the record's [`CallError`]): `voter` is this replica, is not a
    /// voter of its committed membership, or has no record here that is not removed. Otherwise one
    /// `Cluster.ReadIndex` with a fresh nonce over a connection of its own, not kept (the voter's
    /// name and pinned key verified, from this member's recorded address): `true` only for the
    /// gate's refusal as removed, compared as [`ReadError::removed`] compares it; any other
    /// outcome (an answer, "not the leader", another refusal, a TLS failure, a timeout) is
    /// `false`. An answer is dropped undecoded: no index is taken and no read made from it.
    pub async fn removed_at(
        &self,
        voter: NodeId,
        deadline: tokio::time::Instant,
    ) -> Result<bool, ReadError> {
        if voter == self.store.id() {
            return Err(ReadError::NotAsked(voter, "this replica"));
        }
        let is_voter = {
            let m = self.store.raft().metrics();
            let m = m.borrow_watched();
            m.committed_membership_config
                .membership()
                .voter_ids()
                .any(|v| v == voter)
        };
        if !is_voter {
            return Err(ReadError::NotAsked(
                voter,
                "not a voter of this replica's committed membership",
            ));
        }
        let member = self.dialer.current(voter)?;
        let nonce = torngat_pki::random::<NONCE_LEN>().map_err(|_| ReadError::Random)?;
        let mut client = ClusterClient::new(self.dialer.channel_to(&member)?)
            .max_decoding_message_size(MAX_REPLY_BYTES);
        let mut req = Request::new(ReadIndexRequest {
            envelope: Some(self.dialer.envelope(voter)),
            nonce: nonce.to_vec(),
        });
        req.set_timeout(deadline.saturating_duration_since(tokio::time::Instant::now()));
        Ok(
            match tokio::time::timeout_at(deadline, client.read_index(req)).await {
                Ok(Err(s)) => refused_as_removed(&s),
                Ok(Ok(_)) | Err(_) => false,
            },
        )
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

/// The follower half of `Current` (`torngat_members::leader::follow_leader`): one read index of
/// the leader, under this module's rules, applied on this replica; the read it gives is not made,
/// and only the log index it waited for is answered. Also one read of prefixes behind one read
/// index of its own (the node index of a member that does not lead, 7d).
impl torngat_members::leader::ReadIndexed for ReadIndexClient {
    fn apply_read_index(
        &self,
        deadline: tokio::time::Instant,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<u64, torngat_members::leader::ReadIndexError>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            self.read_at(deadline)
                .await
                .map(|(_, index)| index)
                .map_err(Into::into)
        })
    }

    fn read_prefixes(
        &self,
        prefixes: Vec<torngat_store::Prefix>,
        deadline: tokio::time::Instant,
    ) -> torngat_members::leader::Answer<'_, torngat_members::leader::Read> {
        Box::pin(async move { Ok(self.read(deadline).await?.read_prefixes(&prefixes)?) })
    }

    fn read_set(
        &self,
        set: torngat_store::ReadSet,
        deadline: tokio::time::Instant,
    ) -> torngat_members::leader::Answer<'_, torngat_store::SetRead> {
        Box::pin(async move { Ok(self.read(deadline).await?.read_set(&set)?) })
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
