//! The meeting rule's call (`Cluster.Recovered`, #234): who may make it, its envelope and body
//! checks, and a listener that does not answer it.

use std::sync::Mutex;

use futures::FutureExt;
use torngat_store::LogPosition;

use super::*;
use crate::auth::Refusal;
use crate::dial::CallError;
use crate::recovered::{Answer, Failed, Failure, Followed, Meeting, Recorded, Told, tell};
use crate::*;

/// A meeting that records what it is told and answers `answer`.
fn recording(answer: Answer) -> (Meeting, Arc<Mutex<Vec<Told>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let m: Meeting = Arc::new(move |t| {
        s.lock().unwrap().push(t);
        let answer = answer.clone();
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

fn follows(id: NodeId) -> Answer {
    Answer::Follows(Some(Followed { id, at: None }))
}

/// The refusal `r` as the caller gets it.
fn refused(r: Result<Answer, Failed>, want: &tonic::Status) {
    match r {
        Err(Failed {
            error: CallError::Status { code, message, .. },
            ..
        }) => {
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
    let (meeting, seen) = recording(follows(1));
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
    assert_eq!(answer, follows(1));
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
        matches!(&invalid, Err(Failed { error: CallError::Status { code, .. }, .. }) if *code == tonic::Code::InvalidArgument),
        "{invalid:?}"
    );
    let zero = tell(&c.dialer(2), &to, 0, forced(2), age, WAIT).await;
    assert!(
        matches!(&zero, Err(Failed { error: CallError::Status { code, .. }, .. }) if *code == tonic::Code::InvalidArgument),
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
    c.take_localhost();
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
    let r = tell(
        &c.dialer(2),
        &c.record(1),
        1,
        forced(2),
        Duration::ZERO,
        WAIT,
    )
    .await;
    assert!(
        matches!(
            &r,
            Err(Failed {
                failure: Failure::Unknown,
                ..
            })
        ),
        "{r:?}"
    );
    refused(r, &Refusal::UnknownCall.status());
    c.stop_all().await;
}

/// The caller tells apart why a call got no answer (#234, 10c round 1: what it logs): nothing
/// listening is unreachable; a connection closed before any TLS byte (a listener that does not
/// take the caller's address: it was removed there) is told as such; a listener that is not the
/// member named, or not with its recorded key, fails TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_fails_says_why() {
    let mut c = Cluster::new();
    c.meeting = Some(recording(Answer::Wait).0);
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    let d = c.dialer(2);
    let call = |to: crate::members::Member| {
        let d = &d;
        async move {
            tell(d, &to, 1, forced(2), Duration::ZERO, WAIT)
                .await
                .map_err(|f| f.failure)
        }
    };
    assert_eq!(call(c.record(1)).await, Ok(Answer::Wait));

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = closed.local_addr().unwrap();
    let closing = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = closed.accept().await else {
                return;
            };
            drop(tcp);
        }
    });
    let mut to = c.record(1);
    to.address = at;
    assert_eq!(call(to.clone()).await, Err(Failure::ClosedBeforeTls));
    closing.abort();
    let _ = closing.await;
    assert_eq!(call(to).await, Err(Failure::Unreachable));

    let mut to = c.record(1);
    to.spki_sha256 = "ab".repeat(32);
    assert_eq!(call(to).await, Err(Failure::Tls));
    c.stop_all().await;
}

/// Each answer crosses the wire as it was given: the leader a follower names, the refusing
/// leader's own id, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_answer_crosses_the_wire() {
    let at = Recorded {
        node: Name::new("c7").unwrap(),
        address: "192.0.2.7:7445".parse().unwrap(),
        spki_sha256: "7a".repeat(32),
    };
    for answer in [
        follows(7),
        Answer::Follows(Some(Followed {
            id: 7,
            at: Some(at.clone()),
        })),
        Answer::Follows(None),
        Answer::Refused,
        Answer::Left,
        Answer::Wait,
    ] {
        let mut c = Cluster::new();
        c.meeting = Some(recording(answer.clone()).0);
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

/// 10c round 3: a leader's record in a `follows` reply is taken only whole and valid. A node name
/// with a control character (or anything a name does not allow) never reaches a log line or a
/// dial: the record is left out, the leader's id kept.
#[test]
fn a_leader_s_record_that_does_not_parse_is_left_out() {
    let good = torngat_proto::peer::v1::RecoveredReply {
        answer: torngat_proto::peer::v1::recovered_reply::Answer::Follows as i32,
        leader_id: 4,
        leader_node: "c4".into(),
        leader_address: "192.0.2.4:7445".into(),
        leader_spki_sha256: "ab".repeat(32),
        ..Default::default()
    };
    let Some(Answer::Follows(Some(f))) = crate::recovered::from_wire(&good) else {
        panic!("a valid record");
    };
    assert_eq!(
        (f.id, f.at.map(|a| a.node.to_string())),
        (4, Some("c4".into()))
    );
    let bad = |change: fn(&mut torngat_proto::peer::v1::RecoveredReply)| {
        let mut r = good.clone();
        change(&mut r);
        crate::recovered::from_wire(&r)
    };
    for change in [
        (|r| r.leader_node = "c4\nforged log line".into())
            as fn(&mut torngat_proto::peer::v1::RecoveredReply),
        |r| r.leader_node = "c4\u{1b}[31m".into(),
        |r| r.leader_node = "c4\r".into(),
        |r| r.leader_node = "C4".into(),
        |r| r.leader_node = String::new(),
        |r| r.leader_address = "c4:7445".into(),
        |r| r.leader_spki_sha256 = "AB".repeat(32),
        |r| r.leader_spki_sha256 = "ab".repeat(31),
    ] {
        assert_eq!(bad(change), Some(follows(4)));
    }
}
/// Q10-2 a′: a voter's listener takes the address of a member it holds removed, and its gate
/// refuses that member as removed: the meeting rule's call tells it apart (before: `Other`), so
/// that the recovered controller logs what it logged for a connection closed before TLS. Any other
/// refusal of the gate (here: another key of the node) is still `Other`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_refused_as_removed_is_told_apart() {
    let mut c = Cluster::new();
    c.formers = true;
    c.meeting = Some(recording(Answer::Wait).0);
    c.add(1, Kind::Controller).await;
    c.add(2, Kind::Controller).await;
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    // Member 2's own records hold it as a member: it dials from its recorded address.
    let own = StaticRoster::new(c.roster.members().unwrap().to_vec());
    let dialer = |cert| crate::dial::Dialer::new(2, c.uid, c.ca.cert_der(), cert, own.clone());
    let call = |d: crate::dial::Dialer| {
        let to = c.record(1);
        async move {
            tell(&d, &to, 1, forced(2), Duration::ZERO, WAIT)
                .await
                .map_err(|f| f.failure)
        }
    };
    assert_eq!(
        call(dialer(c.creds[&2].cert(&c.ca))).await,
        Ok(Answer::Wait)
    );
    c.change(2, |m| m.removed = true);
    assert_eq!(
        call(dialer(c.creds[&2].cert(&c.ca))).await,
        Err(Failure::Removed)
    );
    let other = Cred::new(&c.ca, "m2", time::OffsetDateTime::now_utc());
    assert_eq!(call(dialer(other.cert(&c.ca))).await, Err(Failure::Other));
    c.stop_all().await;
}
