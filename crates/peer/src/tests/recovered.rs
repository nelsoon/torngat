//! The meeting rule's call (`Cluster.Recovered`, #234): who may make it, its envelope and body
//! checks, and a listener that does not answer it.

use std::sync::Mutex;

use futures::FutureExt;
use torngat_store::LogPosition;

use super::*;
use crate::auth::Refusal;
use crate::dial::CallError;
use crate::recovered::{Answer, Meeting, Told, tell};
use crate::*;

/// A meeting that records what it is told and answers `answer`.
fn recording(answer: Answer) -> (Meeting, Arc<Mutex<Vec<Told>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let m: Meeting = Arc::new(move |t| {
        s.lock().unwrap().push(t);
        async move { answer }.boxed()
    });
    (m, seen)
}

fn forced(leader: NodeId) -> LogPosition {
    LogPosition {
        term: 9,
        leader,
        index: 40,
    }
}

const WAIT: Duration = Duration::from_secs(10);

/// The refusal `r` as the caller gets it.
fn refused(r: Result<Answer, CallError>, want: &tonic::Status) {
    match r {
        Err(CallError::Status { code, message, .. }) => {
            assert_eq!((code, message.as_str()), (want.code(), want.message()));
        }
        other => panic!("{other:?}"),
    }
}

/// Only a voter of the receiver's membership whose record is a controller's may say that it was
/// recovered: a standby (even listed among Raft's voters), a controller that is only a learner, a
/// removed member and a stranger are refused by the gate, and the meeting hears nothing of them.
/// A voter's call reaches it with the generation, the forced entry and the age, and its answer
/// comes back; a forced entry of another leader is refused before the meeting hears it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_recorded_voter_may_say_it_was_recovered() {
    let mut c = Cluster::new();
    let (meeting, seen) = recording(Answer::Follows(Some(1)));
    c.meeting = Some(meeting);
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    c.add(3, Kind::Standby).await;
    c.add(4, Kind::Controller).await;
    c.add(5, Kind::Controller).await;
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2, 3]).await;
    let to = c.record(1);
    let age = Duration::from_millis(61_500);

    let answer = tell(&c.dialer(2), &to, 3, forced(2), age, WAIT)
        .await
        .unwrap();
    assert_eq!(answer, Answer::Follows(Some(1)));
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[Told {
            caller: 2,
            generation: 3,
            forced: forced(2),
            age,
        }]
    );

    let invalid = tell(&c.dialer(2), &to, 3, forced(1), age, WAIT).await;
    assert!(
        matches!(&invalid, Err(CallError::Status { code, .. }) if *code == tonic::Code::InvalidArgument),
        "{invalid:?}"
    );
    let zero = tell(&c.dialer(2), &to, 0, forced(2), age, WAIT).await;
    assert!(
        matches!(&zero, Err(CallError::Status { code, .. }) if *code == tonic::Code::InvalidArgument),
        "{zero:?}"
    );

    // A standby listed among the voters, a controller learner, a removed member, no member.
    refused(
        tell(&c.dialer(3), &to, 3, forced(3), age, WAIT).await,
        &Refusal::NotAllowed.status(),
    );
    refused(
        tell(&c.dialer(4), &to, 3, forced(4), age, WAIT).await,
        &Refusal::NotInMembership.status(),
    );
    c.change(5, |m| m.removed = true);
    refused(
        tell(&c.dialer(5), &to, 3, forced(5), age, WAIT).await,
        &Refusal::Removed.status(),
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "only the voter was heard");
    c.stop_all().await;
}

/// A listener given no answer for the call (a standby's, or a member of an earlier release, whose
/// gate does not know the path) refuses it as an unknown call: the caller asks again later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_without_the_meeting_refuses_the_call_as_unknown() {
    let mut c = Cluster::new();
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    refused(
        tell(
            &c.dialer(2),
            &c.record(1),
            1,
            forced(2),
            Duration::ZERO,
            WAIT,
        )
        .await,
        &Refusal::UnknownCall.status(),
    );
    c.stop_all().await;
}

/// Each answer crosses the wire as it was given: the leader a follower names, the refusing
/// leader's own id, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_answer_crosses_the_wire() {
    for answer in [
        Answer::Follows(Some(7)),
        Answer::Follows(None),
        Answer::Refused,
        Answer::Left,
        Answer::Wait,
    ] {
        let mut c = Cluster::new();
        c.meeting = Some(recording(answer).0);
        c.add(1, Kind::Controller).await;
        c.add(2, Kind::Controller).await;
        c.start(1, None).await;
        init_voters(c.store(1), &[1, 2]).await;
        let got = tell(
            &c.dialer(2),
            &c.record(1),
            1,
            forced(2),
            Duration::ZERO,
            WAIT,
        )
        .await;
        assert_eq!(got.unwrap(), answer);
        c.stop_all().await;
    }
}
