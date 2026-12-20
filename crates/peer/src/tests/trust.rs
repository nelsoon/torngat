//! What the dialer takes from another member's answer (#205 items 2 and 4, `crate::trust`),
//! against a member that lies: a listener of the test's own on real TLS, which answers each Raft
//! call with what the test chooses, in a correct envelope. Its answers reach openraft only through
//! [`PeerNetwork`], as a member's do.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, Once, PoisonError};

use openraft::alias::{EntryOf, LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::async_runtime::WatchReceiver;
use openraft::errors::ReplicationClosed;
use openraft::impls::leader_id_adv::LeaderId;
use openraft::network::RPCOption;
use openraft::network::v2::RaftNetworkV2;
use openraft::raft::{AppendEntriesRequest, SnapshotResponse, VoteRequest, VoteResponse};
use openraft::{EntryPayload, RaftNetworkFactory};
use tonic::{Request, Response, Status, Streaming};
use torngat_proto::peer::v1::election_server::{Election, ElectionServer};
use torngat_proto::peer::v1::replication_server::{Replication, ReplicationServer};
use torngat_proto::peer::v1::snapshot_server::{Snapshot, SnapshotServer};
use torngat_proto::peer::v1::{RaftReply, RaftRequest, SnapshotChunk};
use torngat_store::TypeConfig;

use super::*;
use crate::Form;
use crate::auth::Call;
use crate::network::PeerConn;
use crate::service::AppendAnswer;
use crate::trust;

/// What a lying member answers to a call and the body of its request: the answer's body, or a
/// status.
type Answer = Arc<dyn Fn(Call, &[u8]) -> Result<Vec<u8>, Status> + Send + Sync>;

/// A member that answers what the test chooses. It counts the calls it answered.
struct Liar {
    answer: Answer,
    answered: AtomicU64,
}

impl Liar {
    fn reply(
        &self,
        call: Call,
        envelope: Option<Envelope>,
        body: &[u8],
    ) -> Result<RaftReply, Status> {
        let e = envelope.ok_or_else(|| Status::invalid_argument("no envelope"))?;
        let body = (self.answer)(call, body)?;
        self.answered.fetch_add(1, Ordering::SeqCst);
        Ok(RaftReply {
            // The answer to the request's sender, from the member it asked: what the dialer's
            // check of the envelope takes.
            envelope: Some(Envelope {
                protocol: e.protocol,
                cluster_uid: e.cluster_uid,
                from_id: e.to_id,
                to_id: e.from_id,
            }),
            body,
        })
    }

    fn unary(&self, call: Call, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        let m = req.into_inner();
        self.reply(call, m.envelope, &m.body).map(Response::new)
    }
}

#[tonic::async_trait]
impl Replication for Liar {
    async fn append_entries(
        &self,
        req: Request<RaftRequest>,
    ) -> Result<Response<RaftReply>, Status> {
        self.unary(Call::Append, req)
    }
}

#[tonic::async_trait]
impl Election for Liar {
    async fn vote(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        self.unary(Call::Vote, req)
    }

    async fn pre_vote(&self, req: Request<RaftRequest>) -> Result<Response<RaftReply>, Status> {
        self.unary(Call::PreVote, req)
    }

    async fn transfer_leader(
        &self,
        req: Request<RaftRequest>,
    ) -> Result<Response<RaftReply>, Status> {
        self.unary(Call::TransferLeader, req)
    }
}

#[tonic::async_trait]
impl Snapshot for Liar {
    async fn install_snapshot(
        &self,
        req: Request<Streaming<SnapshotChunk>>,
    ) -> Result<Response<RaftReply>, Status> {
        let mut stream = req.into_inner();
        let first = stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("an empty snapshot transfer"))?;
        while stream.message().await?.is_some() {}
        self.reply(Call::Snapshot, first.envelope, &first.head)
            .map(Response::new)
    }
}

/// A running liar, stopped when dropped.
struct Running {
    liar: Arc<Liar>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Running {
    fn answered(&self) -> u64 {
        self.liar.answered.load(Ordering::SeqCst)
    }
}

/// Member `id` of `c` (added, not started) as a liar on its own address, with its own peer
/// certificate: it answers what `answer` gives.
fn liar(
    c: &mut Cluster,
    id: NodeId,
    answer: impl Fn(Call, &[u8]) -> Result<Vec<u8>, Status> + Send + Sync + 'static,
) -> Running {
    let tcp = c.take_listener(id);
    let config = crate::listen::server_config(c.ca.cert_der(), c.creds[&id].cert(&c.ca)).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let incoming = futures::stream::unfold((tcp, acceptor), |(tcp, acceptor)| async move {
        loop {
            let (s, _) = tcp.accept().await.ok()?;
            if let Ok(tls) = acceptor.accept(s).await {
                return Some((Ok::<_, std::io::Error>(tls), (tcp, acceptor)));
            }
        }
    });
    let liar = Arc::new(Liar {
        answer: Arc::new(answer),
        answered: AtomicU64::new(0),
    });
    let server = tonic::transport::Server::builder()
        .add_service(ReplicationServer::from_arc(liar.clone()))
        .add_service(ElectionServer::from_arc(liar.clone()))
        .add_service(SnapshotServer::from_arc(liar.clone()));
    let task = tokio::spawn(async move {
        let _ = server.serve_with_incoming(incoming).await;
    });
    Running { liar, task }
}

fn enc<T: serde::Serialize>(v: &T) -> Vec<u8> {
    crate::service::encode(Form::MsgpackOpenraft0_10, v).unwrap()
}

fn dec<T: serde::de::DeserializeOwned>(body: &[u8]) -> T {
    crate::service::decode(Form::MsgpackOpenraft0_10, body).unwrap()
}

fn log_id(term: u64, node_id: u64, index: u64) -> LogIdOf<TypeConfig> {
    LogIdOf::<TypeConfig>::new(LeaderId { term, node_id }, index)
}

fn blank(term: u64, node_id: u64, index: u64) -> EntryOf<TypeConfig> {
    EntryOf::<TypeConfig> {
        log_id: log_id(term, node_id, index),
        payload: EntryPayload::Blank,
    }
}

/// An append of member 2 as leader of term 5, after `prev`, of blank entries at `indexes`.
fn append(prev: Option<u64>, indexes: &[u64]) -> AppendEntriesRequest<TypeConfig> {
    AppendEntriesRequest {
        vote: VoteOf::<TypeConfig>::new_committed(5, 2),
        prev_log_id: prev.map(|i| log_id(5, 2, i)),
        entries: indexes.iter().map(|i| blank(5, 2, *i)).collect(),
        leader_commit: None,
    }
}

fn option() -> RPCOption {
    RPCOption::new(Duration::from_secs(5))
}

/// Member 2's Raft calls to member 1, a liar whose next answer to every call is what `next`
/// holds; with `c.limits.term_jump` as the dialer's term bound.
async fn conn_to_liar(c: &mut Cluster) -> (PeerConn, Running, Arc<Mutex<Vec<u8>>>) {
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    let next = Arc::new(Mutex::new(Vec::new()));
    let n = next.clone();
    let running = liar(c, 1, move |_, _| {
        Ok(n.lock().unwrap_or_else(PoisonError::into_inner).clone())
    });
    let mut network = PeerNetwork::new(Arc::new(c.dialer(2)));
    let conn = network.new_client(1, &Node::default()).await;
    (conn, running, next)
}

fn set(next: &Mutex<Vec<u8>>, body: Vec<u8>) {
    *next.lock().unwrap_or_else(PoisonError::into_inner) = body;
}

/// #205 item 4 (F3): an append's answer that does not answer its request is refused before
/// openraft sees it, each with its reason: an acknowledgement past the request's last log id,
/// below its previous one, or of nothing when it had a previous one; a conflict at another log
/// id than its previous one, or to a request without one (which openraft 0.10.2's heartbeat task
/// unwraps); a "higher" vote equal to or below the request's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_append_answer_is_checked_against_its_request() {
    let mut c = Cluster::new();
    let (mut conn, _liar, next) = conn_to_liar(&mut c).await;
    let conflict = |log_id| AppendAnswer::Conflict { log_id, hint: None };
    let cases = [
        (
            append(Some(10), &[11, 12]),
            AppendAnswer::Accepted(Some(log_id(5, 2, 13))),
            trust::ACCEPTED_OUTSIDE,
        ),
        (
            append(Some(10), &[11, 12]),
            AppendAnswer::Accepted(Some(log_id(5, 2, 9))),
            trust::ACCEPTED_OUTSIDE,
        ),
        (
            append(Some(10), &[]),
            AppendAnswer::Accepted(None),
            trust::ACCEPTED_OUTSIDE,
        ),
        (
            append(Some(10), &[11, 12]),
            conflict(log_id(5, 2, 9)),
            trust::CONFLICT_ELSEWHERE,
        ),
        (
            append(None, &[]),
            conflict(log_id(1, 1, 1)),
            trust::CONFLICT_ELSEWHERE,
        ),
        (
            append(Some(10), &[]),
            AppendAnswer::HigherVote(VoteOf::<TypeConfig>::new_committed(5, 2)),
            trust::VOTE_NOT_HIGHER,
        ),
        (
            append(Some(10), &[]),
            AppendAnswer::HigherVote(VoteOf::<TypeConfig>::new(4, 1)),
            trust::VOTE_NOT_HIGHER,
        ),
    ];
    for (rpc, answer, why) in cases {
        set(&next, enc(&answer));
        let e = conn
            .append_entries(rpc, option())
            .await
            .map(|_| answer.clone());
        let e = e.expect_err("an answer that does not answer its request reached openraft");
        assert!(e.to_string().contains(why), "{answer:?}: {e}");
    }
}

/// What an honest member answers passes whole: a heartbeat acknowledged at its previous log id
/// (and one without, with nothing), an append acknowledged at its last entry or within its range,
/// a conflict at its previous log id with a hint, a higher vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn honest_append_answers_pass() {
    let mut c = Cluster::new();
    let (mut conn, _liar, next) = conn_to_liar(&mut c).await;
    let cases = [
        (
            append(Some(10), &[]),
            AppendAnswer::Accepted(Some(log_id(5, 2, 10))),
        ),
        (append(None, &[]), AppendAnswer::Accepted(None)),
        (
            append(Some(10), &[11, 12]),
            AppendAnswer::Accepted(Some(log_id(5, 2, 12))),
        ),
        (
            append(Some(10), &[11, 12]),
            AppendAnswer::Accepted(Some(log_id(5, 2, 11))),
        ),
        (
            append(Some(10), &[11, 12]),
            AppendAnswer::Conflict {
                log_id: log_id(5, 2, 10),
                hint: Some(vec![log_id(3, 1, 4), log_id(4, 1, 8)]),
            },
        ),
        (
            append(Some(10), &[11]),
            AppendAnswer::HigherVote(VoteOf::<TypeConfig>::new(6, 1)),
        ),
    ];
    for (rpc, answer) in cases {
        set(&next, enc(&answer));
        let got = conn.append_entries(rpc, option()).await.unwrap();
        assert_eq!(AppendAnswer::from(got), answer);
    }
}

/// #205 item 2, on the dialer: the vote an answer carries (a higher vote to an append, the vote
/// of a vote's, a pre-vote's and a snapshot's answer) is refused when its term is more than the
/// bound above the request's (here 3 above 5), and taken at the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_far_above_the_requests_term_is_refused() {
    let mut c = Cluster::new();
    c.limits.term_jump = 3;
    let (mut conn, _liar, next) = conn_to_liar(&mut c).await;
    let request = VoteRequest::<TypeConfig>::new(VoteOf::<TypeConfig>::new(5, 2), None);
    let snapshot = || SnapshotOf::<TypeConfig, torngat_store::types::SnapshotData> {
        meta: SnapshotMetaOf::<TypeConfig> {
            last_log_id: Some(log_id(5, 2, 10)),
            last_membership: Default::default(),
        },
        snapshot: std::io::Cursor::new(vec![1, 2, 3]),
    };
    let never = || std::future::pending::<ReplicationClosed>();
    for (term, taken) in [(8, true), (9, false)] {
        let vote = VoteOf::<TypeConfig>::new(term, 1);
        let refused = |r: Result<(), String>| {
            if taken {
                r.unwrap();
            } else {
                let e = r.expect_err("a vote past the bound reached openraft");
                assert!(e.contains(trust::ANSWER_TERM_TOO_FAR), "{e}");
            }
        };
        set(&next, enc(&AppendAnswer::HigherVote(vote)));
        refused(
            conn.append_entries(append(Some(10), &[]), option())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
        );
        set(
            &next,
            enc(&VoteResponse::<TypeConfig>::new(vote, None, false)),
        );
        refused(
            conn.vote(request.clone(), option())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
        );
        refused(
            conn.pre_vote(request.clone(), option())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
        );
        set(&next, enc(&SnapshotResponse::<TypeConfig>::new(vote)));
        refused(
            conn.full_snapshot(
                VoteOf::<TypeConfig>::new_committed(5, 2),
                snapshot(),
                never(),
                option(),
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        );
    }
}

/// Panics raised in openraft's heartbeat task, in any test of this process.
static HEARTBEAT_PANICS: AtomicUsize = AtomicUsize::new(0);

/// Counts the panics raised in openraft's heartbeat task (a panic of a spawned task fails no
/// test by itself), then lets the hook in place before handle the panic as it did.
fn count_heartbeat_panics() {
    // The hook is process-wide and stays: it only counts, then hands every panic on unchanged.
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info
                .location()
                .is_some_and(|l| l.file().contains("core/heartbeat"))
            {
                HEARTBEAT_PANICS.fetch_add(1, Ordering::SeqCst);
            }
            before(info);
        }));
    });
}

/// #205 F3: a member that answers a leader's heartbeat (an append without entries, whose previous
/// log id is the leader's last match for that member: none before the first) with a conflict
/// panics openraft 0.10.2's heartbeat task (`core/heartbeat/worker.rs`: "Safe unwrap(): a None
/// never conflict"). The dialer refuses that answer: the leader's heartbeats go on, no panic, and
/// the leader still writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conflict_answered_to_a_heartbeat_does_not_panic_the_leader() {
    count_heartbeat_panics();
    let mut c = Cluster::new();
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Standby).await;
    let lies = Arc::new(AtomicU64::new(0));
    let told = lies.clone();
    // Member 2 never takes entries (so that the leader never has a match for it), and answers a
    // heartbeat without a previous log id with a conflict.
    let _liar = liar(&mut c, 2, move |call, body| {
        let rpc: AppendEntriesRequest<TypeConfig> = match call {
            Call::Append => dec(body),
            _ => return Err(Status::unavailable("not now")),
        };
        if !rpc.entries.is_empty() || rpc.prev_log_id.is_some() {
            return Err(Status::unavailable("not now"));
        }
        told.fetch_add(1, Ordering::SeqCst);
        Ok(enc(&AppendAnswer::Conflict {
            log_id: log_id(1, 1, 1),
            hint: None,
        }))
    });
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    let before = HEARTBEAT_PANICS.load(Ordering::SeqCst);
    c.store(1)
        .raft()
        .add_learner(2, Node::default(), false)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while lies.load(Ordering::SeqCst) < 5 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no heartbeat answered"
        );
        assert_eq!(
            HEARTBEAT_PANICS.load(Ordering::SeqCst),
            before,
            "openraft's heartbeat task panicked on a conflict"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        HEARTBEAT_PANICS.load(Ordering::SeqCst),
        before,
        "openraft's heartbeat task panicked on a conflict"
    );
    c.store(1)
        .put(key("a"), b"a".to_vec(), torngat_store::Precondition::None)
        .await
        .unwrap();
    c.stop_all().await;
}

/// The term bound refuses only real jumps (spec 205 §7a): a candidate whose pre-vote is refused
/// with a vote at most the bound above its request's term takes that term, as openraft and etcd
/// do (a cohort behind in terms finds the higher term this way); one past the bound is refused
/// and the candidate stays at its term (1, its initialization's election). Member 1 is the candidate, member 3 a voter that never
/// grants and answers with its request's term plus `k`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_pre_vote_inside_the_bound_raises_the_candidates_term_and_one_past_it_does_not() {
    for (k, taken) in [(3, true), (4, false)] {
        let mut c = Cluster::new();
        c.limits.term_jump = 3;
        c.add(1, Kind::Controller).await;
        c.add(3, Kind::Controller).await;
        let liar = liar(&mut c, 3, move |call, body| match call {
            Call::Vote | Call::PreVote => {
                let rpc: VoteRequest<TypeConfig> = dec(body);
                let theirs = VoteOf::<TypeConfig>::new(rpc.vote.leader_id.term + k, 3);
                Ok(enc(&VoteResponse::<TypeConfig>::new(theirs, None, false)))
            }
            _ => Err(Status::unavailable("not now")),
        });
        c.start(1, None).await;
        init_voters(c.store(1), &[1, 3]).await;
        let term = || c.store(1).raft().metrics().borrow_watched().current_term;
        if taken {
            // Its first election (its initialization's, at term 1) is not a jump.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while term() < 1 + k {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the term was not taken"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } else {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while liar.answered() < 3 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no pre-vote answered"
                );
                assert!(term() <= 1, "a term past the bound was taken: {}", term());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(term() <= 1, "a term past the bound was taken: {}", term());
        }
        c.stop_all().await;
    }
}

/// The listener's check of a request's term (`trust::request_term`): a replica that has not
/// applied its own addition takes any term from its named or introduced leader; any other at
/// most the bound above the term its metrics show, also when they still show 0. `Raft::new`
/// publishes term 0 until its core has read the stored vote (openraft 0.10.2 `raft/mod.rs:611`),
/// so a restarted voter at term N, asked in that window, refuses a term past N + bound (and
/// past 0 + bound: stricter, for that window only) instead of taking any.
#[test]
fn a_restarted_replica_whose_metrics_show_term_0_takes_no_term_past_the_bound() {
    let jump = 3;
    let n = 100;
    assert!(!trust::request_term(|| false, 0, n + jump + 1, jump));
    assert!(!trust::request_term(|| false, 0, jump + 1, jump));
    assert!(trust::request_term(|| false, 0, jump, jump));
    assert!(trust::request_term(|| true, 0, u64::MAX, jump));
    assert!(trust::request_term(|| true, n, u64::MAX, jump));
}

/// `term_within`: at most the bound above, no exemption at term 0, no overflow.
#[test]
fn a_term_is_within_the_bound_and_never_overflows() {
    assert!(trust::term_within(5, 8, 3));
    assert!(!trust::term_within(5, 9, 3));
    assert!(trust::term_within(5, 1, 3));
    assert!(!trust::term_within(0, 4, 3));
    assert!(trust::term_within(0, 3, 3));
    assert!(trust::term_within(u64::MAX - 1, u64::MAX, 3));
    assert!(!trust::term_within(
        1,
        1 + crate::MAX_TERM_JUMP + 1,
        crate::MAX_TERM_JUMP
    ));
    assert!(trust::term_within(
        1,
        1 + crate::MAX_TERM_JUMP,
        crate::MAX_TERM_JUMP
    ));
}

/// #205 pre-PR: a request the other member refused for a term too far above its own is a lasting
/// failure, logged at error naming that member (the leader's line for a standby that was away,
/// which never votes), as an answer too far above the request's term is; another refusal of the
/// same code is not.
#[test]
fn a_request_refused_for_its_term_is_reported_as_a_term() {
    use crate::dial::{CallError, lasting};
    let refused = |message: &str| CallError::Status {
        id: 3,
        code: tonic::Code::InvalidArgument,
        message: message.to_owned(),
    };
    assert_eq!(
        lasting(&refused(trust::REQUEST_TERM_TOO_FAR)),
        Some(("term", crate::Who::Member(3)))
    );
    assert_eq!(
        lasting(&CallError::Answer(3, trust::ANSWER_TERM_TOO_FAR)),
        Some(("term", crate::Who::Member(3)))
    );
    assert_eq!(lasting(&refused("malformed body")), None);
}
