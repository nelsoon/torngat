//! Customers' calls passed on to the leader (`Customers.PassOn`, #571): who may make one, the places
//! they take and never take, and when the controller that asks sends one again.

use std::collections::BTreeSet;
use std::sync::Mutex;

use futures::FutureExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tonic::{Code, Status};
use torngat_proto::peer::v1::customers_client::CustomersClient;
use torngat_proto::peer::v1::customers_reply::Answer;
use torngat_proto::peer::v1::customers_request::Call;
use torngat_proto::peer::v1::{CustomersReply, CustomersRequest};
use torngat_proto::seam::{SEAM_PROTOCOL, v1 as seam};

use super::sockets::{authorized, dial, get, peer_config, sized, until};
use super::*;
use crate::auth::{Caller, Refusal};
use crate::customers::{AGAIN_AFTER, Answerer, NotAnswered, NotMade, Sender};
use crate::dial::CallError;
use crate::*;

fn put() -> Call {
    Call::Put(seam::PutRequest {
        key: "compute/orgs/acme/projects/web/instances/a".into(),
        value: b"a stored value".to_vec(),
        precondition: Some(seam::Precondition::default()),
    })
}

fn written(answer: seam::write_answer::Answer) -> Answer {
    Answer::Written(seam::WriteAnswer {
        answer: Some(answer),
    })
}

fn done() -> Answer {
    written(seam::write_answer::Answer::Revision(7))
}

fn failed(kind: seam::store_failure::Kind) -> seam::StoreFailure {
    seam::StoreFailure { kind: Some(kind) }
}

fn not_leader(leader: Option<NodeId>) -> seam::StoreFailure {
    failed(seam::store_failure::Kind::NotLeader(seam::NotLeader {
        leader,
    }))
}

/// The callers an answerer heard.
type Heard = Arc<Mutex<Vec<Caller>>>;

/// An answerer that answers [`done`], and whom it heard.
fn answering() -> (Answerer, Heard) {
    let heard = Heard::default();
    let h = heard.clone();
    let answerer: Answerer = Arc::new(move |caller, _| {
        h.lock().unwrap().push(caller);
        async { Ok(done()) }.boxed()
    });
    (answerer, heard)
}

/// An answerer whose answers each wait for a permit of the semaphore, and how many wait.
fn held() -> (Answerer, Arc<Semaphore>, Arc<AtomicUsize>) {
    let go = Arc::new(Semaphore::new(0));
    let holds = Arc::new(AtomicUsize::new(0));
    let (g, n) = (go.clone(), holds.clone());
    let answerer: Answerer = Arc::new(move |_, _| {
        let (g, n) = (g.clone(), n.clone());
        n.fetch_add(1, Ordering::SeqCst);
        async move {
            g.acquire().await.unwrap().forget();
            n.fetch_sub(1, Ordering::SeqCst);
            Ok(done())
        }
        .boxed()
    });
    (answerer, go, holds)
}

/// The request of member `from` to member 1 that passes on a [`put`].
fn request(c: &Cluster, from: NodeId) -> CustomersRequest {
    CustomersRequest {
        envelope: Some(envelope(&c.uid, from, 1)),
        seam_protocol: SEAM_PROTOCOL,
        call: Some(put()),
    }
}

/// The answer to `request` on `ch`, within 30 s: a call that waits where it should be refused fails
/// its test.
async fn ask(ch: &Channel, request: CustomersRequest) -> Result<CustomersReply, Status> {
    let mut client = CustomersClient::new(ch.clone());
    let answer = tokio::time::timeout(Duration::from_secs(30), client.pass_on(request));
    answer.await.expect("no answer").map(|r| r.into_inner())
}

fn is_refused(r: Result<CustomersReply, Status>, refusal: Refusal) {
    let (s, want) = (r.unwrap_err(), refusal.status());
    assert_eq!((s.code(), s.message()), (want.code(), want.message()));
}

/// A connection of member `id` to member 1.
fn from(c: &Cluster, id: NodeId) -> Channel {
    dial(c, &peer_config(c, id, 1), 1, id as u8)
}

/// Member 1 with `answerer`, in a membership whose voters are 1 and 2, controllers both (no quorum:
/// it never leads).
async fn solo_answering(limits: Limits, answerer: Answerer) -> Cluster {
    let mut c = Cluster::new();
    c.limits = limits;
    c.customers.insert(1, answerer);
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    c
}

/// A customers' call is taken from a controller that votes, which the answerer hears as the gate
/// admitted it, and from nobody else: not a standby, also one that Raft lists as a voter, not a
/// controller that does not vote yet, not one outside the membership, a removed one, or one that
/// presents another key than the one pinned for it. The answerer hears nothing of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_customers_call_is_taken_only_from_a_voting_controller() {
    let mut c = Cluster::new();
    let (answerer, heard) = answering();
    c.customers.insert(1, answerer);
    for (id, kind) in [
        (1, Kind::Controller),
        (2, Kind::Controller),
        (3, Kind::Standby),
        (4, Kind::Controller),
        (5, Kind::Standby),
        (6, Kind::Controller),
    ] {
        c.add(id, kind).await;
    }
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    let raft = c.store(1).raft().clone();
    for id in 2..=5 {
        raft.add_learner(id, Node::default(), false).await.unwrap();
    }
    // The voters 2 and 3 do not run, so the change is never committed: a member uses the membership
    // that it appended.
    let r = raft.clone();
    let change =
        tokio::spawn(async move { r.change_membership(BTreeSet::from([1, 2, 3]), true).await });
    let wait = raft.wait(Some(Duration::from_secs(20)));
    let votes = wait.metrics(
        |m| m.membership_config.membership().voter_ids().any(|v| v == 2),
        "voters",
    );
    votes.await.unwrap();

    let answer = ask(&from(&c, 2), request(&c, 2)).await.unwrap();
    assert_eq!(answer.answer, Some(done()));
    let e = answer.envelope.unwrap();
    assert_eq!((e.from_id, e.to_id), (1, 2));
    let caller = Caller {
        id: 2,
        spki_sha256: c.record(2).spki_sha256,
    };
    assert_eq!(*heard.lock().unwrap(), [caller]);

    for (id, why, refusal) in [
        (3, "a standby among the voters", Refusal::NotAllowed),
        (4, "a controller that learns", Refusal::NotAllowed),
        (5, "a standby", Refusal::NotAllowed),
        (6, "outside the membership", Refusal::NotInMembership),
    ] {
        let s = ask(&from(&c, id), request(&c, id)).await.unwrap_err();
        assert_eq!(s.message(), refusal.status().message(), "{why}");
    }
    let pinned = c.record(2).spki_sha256;
    let ch = from(&c, 2);
    c.change(2, |m| m.spki_sha256 = "11".repeat(32));
    is_refused(ask(&ch, request(&c, 2)).await, Refusal::KeyChanged);
    c.change(2, |m| {
        m.spki_sha256 = pinned;
        m.removed = true;
    });
    is_refused(ask(&ch, request(&c, 2)).await, Refusal::Removed);
    assert_eq!(heard.lock().unwrap().len(), 1, "only the voter was heard");
    change.abort();
}

/// What a request must say before its call is made: its envelope, the seam's protocol number, a
/// call; and the service's bound on its size. A listener without an answerer
/// refuses the call as unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_customers_call_is_checked_before_it_is_made() {
    let (answerer, heard) = answering();
    let c = solo_answering(Limits::DEFAULT, answerer).await;
    let ch = from(&c, 2);
    let with = |change: &dyn Fn(&mut CustomersRequest)| {
        let mut r = request(&c, 2);
        change(&mut r);
        r
    };
    for (r, code) in [
        (with(&|r| r.envelope = None), Code::InvalidArgument),
        (with(&|r| r.seam_protocol -= 1), Code::FailedPrecondition),
        (with(&|r| r.seam_protocol += 1), Code::FailedPrecondition),
        (with(&|r| r.call = None), Code::InvalidArgument),
    ] {
        assert_eq!(ask(&ch, r).await.unwrap_err().code(), code);
    }
    let big = |size| {
        sized(request(&c, 2), size, |r, n| {
            if let Some(Call::Put(p)) = &mut r.call {
                p.value.extend(std::iter::repeat_n(1, n));
            }
        })
    };
    let over = ask(&ch, big(MAX_CUSTOMERS_MESSAGE_BYTES + 1)).await;
    assert_eq!(over.unwrap_err().code(), Code::OutOfRange);
    assert!(heard.lock().unwrap().is_empty());
    ask(&ch, big(MAX_CUSTOMERS_MESSAGE_BYTES)).await.unwrap();

    let without = super::sockets::solo(Limits::DEFAULT).await;
    let r = ask(&from(&without, 2), request(&without, 2)).await;
    is_refused(r, Refusal::UnknownCall);
}

/// The bounds of the customers' calls; the seam's largest write fits them, with an envelope of
/// the largest numbers.
#[test]
fn the_customers_bounds_are_pinned() {
    use prost::Message;
    assert_eq!(MAX_CUSTOMERS_PER_MEMBER, 64);
    assert_eq!(MAX_CUSTOMERS_MESSAGE_BYTES, (1 << 20) + (65 << 10));
    assert_eq!(PASS_ON_WITHIN, Duration::from_secs(10));
    assert_eq!(
        Limits::DEFAULT.customers_per_member,
        MAX_CUSTOMERS_PER_MEMBER
    );
    // Raft's share of a connection's streams is as it was, and each customers' call has one beside.
    assert_eq!(Limits::DEFAULT.streams(), 8 + 64);
    let largest = torngat_proto::seam::max_bytes::<seam::PutRequest>().unwrap();
    let head = CustomersRequest {
        envelope: Some(Envelope {
            protocol: u32::MAX,
            cluster_uid: vec![1; 16],
            from_id: u64::MAX,
            to_id: u64::MAX,
        }),
        seam_protocol: u32::MAX,
        call: None,
    };
    // And the call's tag and length.
    assert!(head.encoded_len() + 1 + 5 + largest <= MAX_CUSTOMERS_MESSAGE_BYTES);
}

/// Neither a request nor its call shows what it carries: a stored value, a client secret.
#[test]
fn a_customers_call_shows_nothing_of_itself() {
    let mut sealed = seam::ProviderSealSecretRequest::default();
    sealed.client_secret = b"s3cret".to_vec();
    let call = Call::ProviderSealSecret(sealed);
    assert_eq!(format!("{call:?}"), "Call(<redacted>)");
    let request = CustomersRequest {
        call: Some(call),
        ..Default::default()
    };
    assert_eq!(format!("{request:?}"), "CustomersRequest(<redacted>)");
}

/// With every place of the class taken, all on one connection, one more is refused at once, on that
/// connection and on another; once one of them was made there is room again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_class_is_refused_at_once() {
    let (answerer, go, holds) = held();
    let c = solo_answering(Limits::DEFAULT, answerer).await;
    let ch = from(&c, 2);
    let mut calls = JoinSet::new();
    for _ in 0..MAX_CUSTOMERS_PER_MEMBER {
        let (ch, r) = (ch.clone(), request(&c, 2));
        calls.spawn(async move { ask(&ch, r).await });
    }
    let all = || holds.load(Ordering::SeqCst) == MAX_CUSTOMERS_PER_MEMBER;
    until("all held", all).await;
    for ch in [ch.clone(), from(&c, 2)] {
        let more = tokio::time::timeout(Duration::from_secs(5), ask(&ch, request(&c, 2)));
        is_refused(more.await.unwrap(), Refusal::BusyCustomers);
    }
    go.add_permits(1);
    calls.join_next().await.unwrap().unwrap().unwrap();
    go.add_permits(MAX_CUSTOMERS_PER_MEMBER);
    ask(&ch, request(&c, 2)).await.unwrap();
    while let Some(call) = calls.join_next().await {
        call.unwrap().unwrap();
    }
}

/// A full class of customers' calls takes no place and no stream of the member's other calls: on that
/// very connection a read index is answered, and as many others as ever are in progress. And those
/// take no place of a customers' call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn customers_calls_never_hold_a_raft_call_s_place() {
    use torngat_proto::peer::v1::SnapshotChunk;
    use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
    let (answerer, go, holds) = held();
    let c = solo_answering(Limits::DEFAULT, answerer).await;
    let ch = from(&c, 2);
    let mut calls = JoinSet::new();
    let customers = |calls: &mut JoinSet<_>, n: usize| {
        for _ in 0..n {
            let (ch, r) = (ch.clone(), request(&c, 2));
            calls.spawn(async move { ask(&ch, r).await });
        }
    };
    customers(&mut calls, MAX_CUSTOMERS_PER_MEMBER);
    let all = || holds.load(Ordering::SeqCst) == MAX_CUSTOMERS_PER_MEMBER;
    until("all held", all).await;
    let read = ask_read_index(ch.clone(), envelope(&c.uid, 2, 1));
    let read = tokio::time::timeout(Duration::from_secs(5), read).await;
    authorized(read.expect("a read index waits behind the customers' calls"));

    let stats = c.stats(1);
    let admitted = get(&stats.admitted_calls);
    let mut others = JoinSet::new();
    for _ in 0..MAX_IN_FLIGHT_PER_MEMBER {
        let mut client = SnapshotClient::new(ch.clone());
        others.spawn(async move {
            let nothing = futures::stream::pending::<SnapshotChunk>();
            client.install_snapshot(nothing).await
        });
    }
    let n = MAX_IN_FLIGHT_PER_MEMBER as u64;
    until("the others", || get(&stats.admitted_calls) == admitted + n).await;

    // A customers' call is taken while those are held.
    go.add_permits(1);
    calls.join_next().await.unwrap().unwrap().unwrap();
    customers(&mut calls, 1);
    until("one more", all).await;
    assert_eq!(get(&stats.refused_calls), 0);
}

/// A call whose caller went away runs to its end, as on the customers' socket, and keeps its place
/// until then: callers that leave make no room for more calls than the class has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_keeps_its_place_until_it_was_made() {
    let limits = Limits {
        customers_per_member: 1,
        ..Limits::DEFAULT
    };
    let (answerer, go, holds) = held();
    let c = solo_answering(limits, answerer).await;
    let ch = from(&c, 2);
    let (on, r) = (ch.clone(), request(&c, 2));
    let left = tokio::spawn(async move { ask(&on, r).await });
    until("held", || holds.load(Ordering::SeqCst) == 1).await;
    left.abort();
    // The listener has heard of it by then.
    tokio::time::sleep(Duration::from_millis(300)).await;
    is_refused(ask(&ch, request(&c, 2)).await, Refusal::BusyCustomers);
    go.add_permits(1);
    until("made", || holds.load(Ordering::SeqCst) == 0).await;
    go.add_permits(1);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while let Err(s) = ask(&ch, request(&c, 2)).await {
        assert!(tokio::time::Instant::now() < deadline, "{s:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What each member answers, and how often it was asked.
type Answers = Arc<Mutex<BTreeMap<NodeId, (Result<Answer, Status>, usize)>>>;

/// Three voters that run: the leader, the one that asks, and the third.
struct Three {
    c: Cluster,
    leader: NodeId,
    asks: NodeId,
    third: NodeId,
    answers: Answers,
}

impl Three {
    /// Each answering what `answers` says.
    async fn new() -> Self {
        let answers = Answers::default();
        let a = answers.clone();
        Self::of(Cluster::new(), answers, move |id| {
            let a = a.clone();
            Arc::new(move |_, _| {
                let mut all = a.lock().unwrap();
                let (answer, asked) = all.get_mut(&id).unwrap();
                *asked += 1;
                let answer = answer.clone();
                async move { answer }.boxed()
            })
        })
        .await
    }

    async fn of(mut c: Cluster, answers: Answers, answerer: impl Fn(NodeId) -> Answerer) -> Self {
        for id in 1..=3 {
            c.customers.insert(id, answerer(id));
        }
        super::cluster::form_three(&mut c).await;
        let leader = leader_of(&[c.store(1), c.store(2), c.store(3)], None).await;
        let mut others = (1..=3).filter(|id| *id != leader);
        let (asks, third) = (others.next().unwrap(), others.next().unwrap());
        // The one that asks has heard of the leader.
        let wait = c.store(asks).raft().wait(Some(Duration::from_secs(20)));
        wait.current_leader(leader, "the leader").await.unwrap();
        Self {
            c,
            leader,
            asks,
            third,
            answers,
        }
    }

    fn sender(&mut self, id: NodeId) -> Sender {
        Sender::new(Arc::new(self.c.dialer(id)), self.c.store(id).clone())
    }

    /// What the sender gets when the leader answers `first` and the third `second`, and how often
    /// each of them was asked.
    async fn asked(
        &mut self,
        first: Result<Answer, Status>,
        second: Result<Answer, Status>,
    ) -> (Result<Answer, NotAnswered>, [usize; 2]) {
        let (leader, third) = (self.leader, self.third);
        *self.answers.lock().unwrap() =
            BTreeMap::from([(leader, (first, 0)), (third, (second, 0))]);
        let sender = self.sender(self.asks);
        let answer = sender.pass_on(put()).await;
        let answers = self.answers.lock().unwrap();
        (answer, [leader, third].map(|id| answers[&id].1))
    }
}

/// A call is sent again once, and only when it is certain that nothing was done: to the leader that
/// the member asked names, or to the leader again when that did not serve yet or was not reached.
/// After anything else it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_is_sent_again_only_after_a_definite_refusal_and_once() {
    use seam::store_failure::Kind as Failure;
    use seam::write_answer::Answer::Failed;
    let mut t = Three::new().await;
    let (asks, leader, third) = (t.asks, t.leader, t.third);
    let moved = |to| written(Failed(not_leader(to)));

    // The answer; and a leader that moved: to the one named, once, also when that names another.
    assert_eq!(t.asked(Ok(done()), Ok(done())).await, (Ok(done()), [1, 0]));
    let named = t.asked(Ok(moved(Some(third))), Ok(done())).await;
    assert_eq!(named, (Ok(done()), [1, 1]));
    let again = t
        .asked(Ok(moved(Some(third))), Ok(moved(Some(leader))))
        .await;
    assert_eq!(again, (Ok(moved(Some(leader))), [1, 1]), "a third time");
    // Every kind of answer says it its own way.
    let of_operation = || seam::OpFailure {
        kind: Some(seam::op_failure::Kind::Store(not_leader(Some(third)))),
    };
    for first in [
        Answer::Uid(seam::UidNewAnswer {
            answer: Some(seam::uid_new_answer::Answer::Failed(not_leader(Some(
                third,
            )))),
        }),
        Answer::Done(seam::OpAnswer {
            answer: Some(seam::op_answer::Answer::Failed(of_operation())),
        }),
        Answer::Quota(seam::QuotaUseAnswer {
            answer: Some(seam::quota_use_answer::Answer::Failed(of_operation())),
        }),
    ] {
        assert_eq!(t.asked(Ok(first), Ok(done())).await, (Ok(done()), [1, 1]));
    }
    // None named.
    let asked = t.asked(Ok(moved(None)), Ok(done())).await;
    assert_eq!(asked, (Ok(moved(None)), [1, 0]));
    // The one that asks: its own store answers then, whichever member says it.
    let leading = || Err(NotAnswered::NotMade(NotMade::Leading));
    let asked = t.asked(Ok(moved(Some(asks))), Ok(done())).await;
    assert_eq!(asked, (leading(), [1, 0]));
    let asked = t.asked(Ok(moved(Some(third))), Ok(moved(Some(asks)))).await;
    assert_eq!(asked, (leading(), [1, 1]));
    // A leader just named has a moment to know of its lead.
    let sent = std::time::Instant::now();
    t.asked(Ok(moved(Some(third))), Ok(done())).await.0.unwrap();
    assert!(sent.elapsed() >= AGAIN_AFTER);
    // Its services do not run, or its gate cannot read its member records: asked again once.
    for refusal in [Refusal::NotServing, Refusal::Unavailable] {
        let (answer, asked) = t.asked(Err(refusal.status()), Ok(done())).await;
        let not_now = matches!(answer, Err(NotAnswered::NotMade(NotMade::NotNow(_))));
        assert!(not_now, "{answer:?}");
        assert_eq!(asked, [2, 0]);
    }

    // Refused for good before it was made.
    let (answer, asked) = t
        .asked(Err(Status::invalid_argument("no")), Ok(done()))
        .await;
    let refused = matches!(answer, Err(NotAnswered::NotMade(NotMade::Call(_))));
    assert!(refused, "{answer:?}");
    assert_eq!(asked, [1, 0]);

    // May have been made: an answer that says so, and any other failure, also with the codes of the
    // refusals above.
    for failure in [
        Failure::Unavailable(seam::Unit {}),
        Failure::Raft("x".into()),
    ] {
        let answer = written(Failed(failed(failure)));
        let asked = t.asked(Ok(answer.clone()), Ok(done())).await;
        assert_eq!(asked, (Ok(answer), [1, 0]));
    }
    for status in [
        Status::unavailable("no answer"),
        Status::resource_exhausted("too much"),
        Status::internal("a call's task failed"),
        Status::cancelled("late"),
    ] {
        let (answer, asked) = t.asked(Err(status.clone()), Ok(done())).await;
        let unknown = matches!(answer, Err(NotAnswered::Unknown(_)));
        assert!(unknown, "{status:?}: {answer:?}");
        assert_eq!(asked, [1, 0], "{status:?}");
    }

    // The one that leads asks nobody.
    let leads = t.sender(leader).pass_on(put()).await;
    assert_eq!(leads, Err(NotAnswered::NotMade(NotMade::Leading)));

    // Nobody listens where the leader's record says: none of the call was sent.
    *t.answers.lock().unwrap() = BTreeMap::from([(leader, (Ok(done()), 0))]);
    let sender = t.sender(asks);
    let there = t.c.record(leader).address;
    let gone = tokio::net::TcpListener::bind((t.c.ip(9), 0)).await.unwrap();
    let nowhere = gone.local_addr().unwrap();
    drop(gone);
    t.c.change(leader, |m| m.address = nowhere);
    let unreached = sender.pass_on(put()).await;
    let not_now = matches!(
        unreached,
        Err(NotAnswered::NotMade(NotMade::NotNow(CallError::Status {
            code: Code::Unavailable,
            ..
        })))
    );
    assert!(not_now, "{unreached:?}");
    t.c.change(leader, |m| m.address = there);
    assert_eq!(sender.pass_on(put()).await, Ok(done()));
    t.c.stop_all().await;
}

/// A call to a leader whose class is full is sent twice, and made neither time. One whose connection
/// is lost once it was sent may have been made: it is sent once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_whose_answer_is_lost_is_not_sent_again() {
    let mut c = Cluster::new();
    c.limits.customers_per_member = 1;
    let (answerer, _go, holds) = held();
    let mut t = Three::of(c, Answers::default(), |_| answerer.clone()).await;
    let sender = Arc::new(t.sender(t.asks));
    let s = sender.clone();
    let lost = tokio::spawn(async move { s.pass_on(put()).await });
    until("held", || holds.load(Ordering::SeqCst) == 1).await;

    let stats = t.c.stats(t.leader);
    let refused = get(&stats.refused_calls);
    let full = sender.pass_on(put()).await;
    let not_now = matches!(
        full,
        Err(NotAnswered::NotMade(NotMade::NotNow(CallError::Status {
            code: Code::ResourceExhausted,
            ..
        })))
    );
    assert!(not_now, "{full:?}");
    assert_eq!(get(&stats.refused_calls), refused + 2);

    // The leader closes the connections of a member whose key is another one now.
    t.c.change(t.asks, |m| m.spki_sha256 = "11".repeat(32));
    let lost = tokio::time::timeout(Duration::from_secs(15), lost).await;
    let lost = lost.unwrap().unwrap();
    assert!(matches!(lost, Err(NotAnswered::Unknown(_))), "{lost:?}");
    assert_eq!(holds.load(Ordering::SeqCst), 1, "made once");
    t.c.stop_all().await;
}

/// A leader that never answers: the caller is told after [`PASS_ON_WITHIN`] that the call may have
/// been made. Until then it holds its place, and with every place held one more is not sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_waits_its_time_and_keeps_its_places() {
    let (answerer, _go, holds) = held();
    let mut t = Three::of(Cluster::new(), Answers::default(), |_| answerer.clone()).await;
    let sender = Arc::new(t.sender(t.asks));
    let sent = std::time::Instant::now();
    let mut calls = JoinSet::new();
    for _ in 0..MAX_CUSTOMERS_PER_MEMBER {
        let s = sender.clone();
        calls.spawn(async move { s.pass_on(put()).await });
    }
    let all = || holds.load(Ordering::SeqCst) == MAX_CUSTOMERS_PER_MEMBER;
    until("all held", all).await;
    let refused = get(&t.c.stats(t.leader).refused_calls);
    let more = sender.pass_on(put()).await;
    assert_eq!(more, Err(NotAnswered::NotMade(NotMade::TooMany)));
    assert_eq!(get(&t.c.stats(t.leader).refused_calls), refused);
    let ended = tokio::time::timeout(PASS_ON_WITHIN + Duration::from_secs(5), async {
        while let Some(call) = calls.join_next().await {
            let answer = call.unwrap();
            assert!(matches!(answer, Err(NotAnswered::Unknown(_))), "{answer:?}");
        }
    });
    ended.await.expect("a call waits on");
    assert!(sent.elapsed() >= PASS_ON_WITHIN);
    t.c.stop_all().await;
}

/// A controller that knows no leader sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_leader_nothing_is_sent() {
    let (answerer, heard) = answering();
    let mut c = solo_answering(Limits::DEFAULT, answerer).await;
    let sender = Sender::new(Arc::new(c.dialer(1)), c.store(1).clone());
    let answer = sender.pass_on(put()).await;
    assert_eq!(answer, Err(NotAnswered::NotMade(NotMade::NoLeader)));
    assert!(heard.lock().unwrap().is_empty());
}

/// Customers' calls have a connection of their own: one of up to 1 MiB stands before none of Raft's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn customers_calls_go_on_a_connection_of_their_own() {
    let mut t = Three::new().await;
    let (leader, asks) = (t.leader, t.asks);
    *t.answers.lock().unwrap() = BTreeMap::from([(leader, (Ok(done()), 0))]);
    let dialer = Arc::new(t.c.dialer(asks));
    let stats = t.c.stats(leader);
    let handshakes = || get(&stats.full_handshakes) + get(&stats.resumed_handshakes);
    let sender = Sender::new(dialer.clone(), t.c.store(asks).clone());
    let before = handshakes();
    let other = dialer.channel(leader).unwrap();
    let read = ask_read_index(other, envelope(&t.c.uid, asks, leader));
    read.await.unwrap();
    assert_eq!(handshakes(), before + 1);
    for _ in 0..2 {
        sender.pass_on(put()).await.unwrap();
    }
    assert_eq!(handshakes(), before + 2);
    t.c.stop_all().await;
}
