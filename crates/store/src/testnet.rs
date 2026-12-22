//! In-process network for multi-node tests, with link partitions, seeded message faults, leader
//! transfer, and the refusal of members removed from the cluster.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use openraft::alias::{SnapshotOf, VoteOf};
use openraft::async_runtime::WatchReceiver;
use openraft::errors::{ReplicationClosed, StreamingError, Unreachable};
use openraft::network::RPCOption;
use openraft::network::v2::RaftNetworkV2;
use openraft::raft::{
    AppendEntriesRequest, AppendResult, SnapshotResponse, TransferLeaderRequest,
    TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::{OptionalSend, RaftNetworkFactory};

use crate::recover::LogPosition;
use crate::types::{Node, NodeId, Raft, SnapshotData, TypeConfig};

type RpcError = openraft::errors::RPCError<TypeConfig>;

/// SplitMix64: a tiny seedable generator, so fault schedules replay from a seed without a
/// dependency.
#[derive(Debug, Clone)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (`n` must be non-zero; the modulo bias is irrelevant here).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

/// Message faults applied to every RPC.
#[derive(Debug)]
struct Faults {
    drop_per_mille: u32,
    max_delay: Duration,
    rng: SplitMix64,
}

#[derive(Default)]
struct Inner {
    nodes: BTreeMap<NodeId, Raft>,
    /// Directed links that drop every message.
    cut: BTreeSet<(NodeId, NodeId)>,
    /// Directed links to cut once the next append that carries entries is answered on them
    /// ([`TestNet::cut_after_next_append`]).
    cut_after_append: BTreeSet<(NodeId, NodeId)>,
    /// Directed links to cut as the next vote request goes out on them, that request let through
    /// ([`TestNet::cut_after_next_vote`]).
    cut_after_vote: BTreeSet<(NodeId, NodeId)>,
    faults: Option<Faults>,
    /// Nodes removed from the cluster: every message from or to one is refused, as the peer
    /// service refuses a member whose record says `removed`. Never undone (ids are not reused).
    removed: BTreeSet<NodeId>,
    /// Messages refused because one end was removed, by sender.
    refused: BTreeMap<NodeId, u64>,
    /// Vote and pre-vote requests delivered, by sender.
    votes: BTreeMap<NodeId, u64>,
    /// Snapshots handed to a node that had not committed up to them, by the last entry each
    /// covers ([`TestNet::sent_snapshot`]).
    snapshots: BTreeSet<(NodeId, LogPosition)>,
}

/// Shared routing table. Clone it into every node's network factory.
#[derive(Clone, Default)]
pub struct TestNet(Arc<Mutex<Inner>>);

impl std::fmt::Debug for TestNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestNet")
    }
}

impl TestNet {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn register(&self, id: NodeId, raft: Raft) {
        self.lock().nodes.insert(id, raft);
    }

    pub fn unregister(&self, id: NodeId) {
        self.lock().nodes.remove(&id);
    }

    /// Cuts both directions between `node` and every other node.
    pub fn isolate(&self, node: NodeId) {
        let mut g = self.lock();
        let others: Vec<NodeId> = g.nodes.keys().copied().filter(|n| *n != node).collect();
        for o in others {
            g.cut.insert((node, o));
            g.cut.insert((o, node));
        }
    }

    /// Cuts every link between nodes in different `groups` (both directions). Nodes in the same
    /// group, and nodes in no group, keep their links. Adds to existing cuts; see [`Self::heal`].
    pub fn partition(&self, groups: &[&[NodeId]]) {
        let mut g = self.lock();
        for (i, a) in groups.iter().enumerate() {
            for b in &groups[i + 1..] {
                for &x in *a {
                    for &y in *b {
                        g.cut.insert((x, y));
                        g.cut.insert((y, x));
                    }
                }
            }
        }
    }

    /// Cuts the one direction from `from` to `to`: what `from` sends to `to`, its requests and its
    /// answers to `to`'s requests alike, is dropped; the other direction keeps working (so `to`'s
    /// requests reach `from` and are handled there, unanswered). Adds to existing cuts; see
    /// [`Self::heal`].
    pub fn cut(&self, from: NodeId, to: NodeId) {
        self.lock().cut.insert((from, to));
    }

    /// Cuts the direction from `from` to `to` (as [`Self::cut`]) as soon as `to` has answered
    /// the next append from `from` that carries entries: `to` holds those entries and `from`
    /// learns it, and nothing `from` sends afterwards reaches `to`, the commit of those entries
    /// included. (`from` sends its appends to `to` one at a time, so the next one leaves after
    /// the cut.)
    pub fn cut_after_next_append(&self, from: NodeId, to: NodeId) {
        self.lock().cut_after_append.insert((from, to));
    }

    /// Cuts the direction from `from` to `to` (as [`Self::cut`]) as the next vote request from
    /// `from` (not a pre-vote) goes out, that request let through: `to` sees `from` campaign, and
    /// nothing `from` sends from then on reaches it, `from`'s appends as the leader included, even
    /// those sent while `to` still handles the vote. The answer still reaches `from` (it goes
    /// from `to` to `from`, which stays open).
    pub fn cut_after_next_vote(&self, from: NodeId, to: NodeId) {
        self.lock().cut_after_vote.insert((from, to));
    }

    pub fn heal(&self) {
        let mut g = self.lock();
        g.cut.clear();
        g.cut_after_append.clear();
        g.cut_after_vote.clear();
    }

    /// Marks `node` as removed from the cluster, for good: from now on every message it sends,
    /// and every message sent to it, Raft's and [`Self::call`]'s alike, is refused (as
    /// unreachable), as the peer service refuses a member whose record is `removed`. It may keep
    /// running; it can no longer reach, or be reached by, anyone. [`Self::heal`] does not undo it.
    pub fn remove(&self, node: NodeId) {
        self.lock().removed.insert(node);
    }

    /// How many messages were refused so far because their sender or receiver was removed.
    pub fn refused(&self) -> u64 {
        self.lock().refused.values().sum()
    }

    /// How many messages that `from` sent were refused so far because it, or their receiver,
    /// was removed.
    pub fn refused_from(&self, from: NodeId) -> u64 {
        self.lock().refused.get(&from).copied().unwrap_or(0)
    }

    /// How many vote and pre-vote requests from `from` were delivered so far: what can move
    /// another node's term.
    pub fn votes_delivered(&self, from: NodeId) -> u64 {
        self.lock().votes.get(&from).copied().unwrap_or(0)
    }

    /// Whether a leader's snapshot whose last entry is `last` was handed to `to` while `to` had
    /// not committed that entry: only then does openraft install it (it ignores one at or below
    /// its committed log).
    pub fn sent_snapshot(&self, to: NodeId, last: LogPosition) -> bool {
        self.lock().snapshots.contains(&(to, last))
    }

    /// Sends a vote or pre-vote request: [`Self::request`], counted once delivered.
    async fn vote_request(
        &self,
        from: NodeId,
        to: NodeId,
    ) -> Result<Raft, Unreachable<TypeConfig>> {
        let raft = self.request(from, to).await?;
        *self.lock().votes.entry(from).or_default() += 1;
        Ok(raft)
    }

    /// Makes every message, request and response alike, fail as unreachable with probability
    /// `drop_per_mille` / 1000 and otherwise delays it by a random duration in `[0, max_delay]`.
    /// A dropped response leaves the request applied but unacknowledged. The choices come from a
    /// generator seeded with `seed`, so a seed replays the same sequence of decisions (which
    /// message meets each decision still depends on task scheduling).
    pub fn set_faults(&self, drop_per_mille: u32, max_delay: Duration, seed: u64) {
        let mut g = self.lock();
        g.faults = Some(Faults {
            drop_per_mille,
            max_delay,
            rng: SplitMix64::new(seed),
        });
    }

    /// Turns message faults off.
    pub fn clear_faults(&self) {
        self.lock().faults = None;
    }

    /// A factory for node `from`.
    pub fn factory(&self, from: NodeId) -> NetFactory {
        NetFactory {
            net: self.clone(),
            from,
        }
    }

    /// Decides the fate of one message from `from` to `to`: dropped or refused (an error), or
    /// delivered after a delay. A request also looks up its target node.
    fn hop(
        &self,
        from: NodeId,
        to: NodeId,
        request: bool,
    ) -> Result<(Duration, Option<Raft>), Unreachable<TypeConfig>> {
        let mut g = self.lock();
        let mut delay = Duration::ZERO;
        if let Some(f) = g.faults.as_mut() {
            if f.rng.below(1000) < u64::from(f.drop_per_mille) {
                return Err(Unreachable::new(&std::io::Error::other("dropped")));
            }
            let max = u64::try_from(f.max_delay.as_micros()).unwrap_or(u64::MAX);
            if max > 0 {
                delay = Duration::from_micros(f.rng.below(max.saturating_add(1)));
            }
        }
        if g.removed.contains(&from) || g.removed.contains(&to) {
            *g.refused.entry(from).or_default() += 1;
            return Err(Unreachable::new(&std::io::Error::other("removed")));
        }
        if g.cut.contains(&(from, to)) {
            return Err(Unreachable::new(&std::io::Error::other("partitioned")));
        }
        let node = if request {
            let raft = g.nodes.get(&to).cloned();
            Some(raft.ok_or_else(|| Unreachable::new(&std::io::Error::other("node down")))?)
        } else {
            None
        };
        Ok((delay, node))
    }

    /// Sends a request: applies faults, then returns the target node. A message already on the
    /// wire is still delivered to the node it was addressed to if a link is cut meanwhile.
    async fn request(&self, from: NodeId, to: NodeId) -> Result<Raft, Unreachable<TypeConfig>> {
        let (delay, node) = self.hop(from, to, true)?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        node.ok_or_else(|| Unreachable::new(&std::io::Error::other("node down")))
    }

    /// Carries one call of the application from `from` to `to` (what the peer service will carry,
    /// such as a read index asked of the leader), under the same cuts, losses and delays as Raft's
    /// messages: a lost request runs nothing, a lost answer leaves the call done but unanswered,
    /// and a node that is down is unreachable.
    pub async fn call<T>(
        &self,
        from: NodeId,
        to: NodeId,
        call: impl Future<Output = T>,
    ) -> Result<T, Unreachable<TypeConfig>> {
        self.request(from, to).await?;
        let out = call.await;
        self.respond(from, to).await?;
        Ok(out)
    }

    /// Returns the response of a request that `from` sent to `to`, subject to the same faults.
    async fn respond(&self, from: NodeId, to: NodeId) -> Result<(), Unreachable<TypeConfig>> {
        let (delay, _) = self.hop(to, from, false)?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct NetFactory {
    net: TestNet,
    from: NodeId,
}

impl RaftNetworkFactory<TypeConfig> for NetFactory {
    type Network = Conn;

    async fn new_client(&mut self, target: NodeId, _node: &Node) -> Conn {
        Conn {
            net: self.net.clone(),
            from: self.from,
            to: target,
        }
    }
}

#[derive(Debug)]
pub struct Conn {
    net: TestNet,
    from: NodeId,
    to: NodeId,
}

fn unreachable(e: impl std::error::Error + 'static) -> RpcError {
    RpcError::Unreachable(Unreachable::new(&e))
}

impl RaftNetworkV2<TypeConfig> for Conn {
    type SnapshotData = SnapshotData;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _o: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RpcError> {
        let carries = !rpc.entries.is_empty();
        let raft = self.net.request(self.from, self.to).await?;
        let res = raft.append_entries(rpc).await.map_err(unreachable)?;
        self.net.respond(self.from, self.to).await?;
        if carries {
            let mut g = self.net.lock();
            if g.cut_after_append.remove(&(self.from, self.to)) {
                g.cut.insert((self.from, self.to));
            }
        }
        Ok(res)
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _o: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        let raft = self.net.vote_request(self.from, self.to).await?;
        {
            let mut g = self.net.lock();
            if g.cut_after_vote.remove(&(self.from, self.to)) {
                g.cut.insert((self.from, self.to));
            }
        }
        let res = raft.vote(rpc).await.map_err(unreachable)?;
        self.net.respond(self.from, self.to).await?;
        Ok(res)
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _o: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RpcError> {
        let raft = self.net.vote_request(self.from, self.to).await?;
        let res = raft.pre_vote(rpc).await.map_err(unreachable)?;
        self.net.respond(self.from, self.to).await?;
        Ok(res)
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, SnapshotData>,
        _cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        _o: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let raft = self.net.request(self.from, self.to).await?;
        // Metrics lag at most behind the commit, so no snapshot that is installed is missed.
        let committed = raft.metrics().borrow_watched().local_committed;
        if let Some(last) = &snapshot.meta.last_log_id
            && committed.as_ref() < Some(last)
        {
            let sent = (self.to, LogPosition::from(last));
            self.net.lock().snapshots.insert(sent);
        }
        let res = raft
            .install_full_snapshot(vote, snapshot)
            .await
            .map_err(|e| StreamingError::from(Unreachable::new(&e)))?;
        self.net.respond(self.from, self.to).await?;
        Ok(res)
    }

    /// Carries a leader's hand-over (`Raft::trigger().transfer_leader`) to its target, which
    /// then campaigns at once instead of after an election timeout. openraft's default refuses
    /// it, which leaves the old leader to step down and campaign itself.
    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<TypeConfig>,
        _o: RPCOption,
    ) -> Result<TransferLeaderResponse<TypeConfig>, RpcError> {
        let raft = self.net.request(self.from, self.to).await?;
        let res = raft
            .handle_transfer_leader(req)
            .await
            .map_err(unreachable)?;
        self.net.respond(self.from, self.to).await?;
        Ok(res)
    }
}
