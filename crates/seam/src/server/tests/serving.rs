//! Protocol 6 over a real socket (#144 S2-6b, spec-144-s2-6 3.5 and section 7's S2-6b row): the
//! run and the release `Describe` gives, the server that refuses a handle of the second form, the
//! boot attestation's relay and the serving program's state, both the serving socket's only. Since protocol
//! 11 (#571 AS-3) the scheduler's state, the scheduling socket's only.

use std::sync::Mutex;

use tokio_stream::wrappers::ReceiverStream;
use torngat_api::node::{SchedulerRunState, SchedulerStatus};
use torngat_proto::seam::{OTHER_RUN, run_header};

use super::*;
use crate::relay::{BootRelay, IN_FLIGHT, NodeQuote, RelayFailure, RelayFuture, StreamFuture};
use crate::{SchedulerSays, SchedulerStatusHandle};

/// Spec S2-6b (fails first: protocol 5 was this server's): a client of protocol 5, the number
/// before the run, the release and the services asked the other way, is refused as any other
/// number (`FAILED_PRECONDITION` with this server's), which a client takes as `Fault::Version`.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_of_protocol_5_is_refused() {
    let s = serve(With::default()).await;
    let status = numbered(channel(&s.path), Some("5"))
        .get(get("compute/a"))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
    let ours = format!("protocol {SEAM_PROTOCOL}");
    assert!(status.message().contains(&ours), "{status:?}");
    s.stop().await;
}

/// A client of the generated code that names the harness's store and `run` (none: no header).
#[derive(Clone)]
struct OfRun(Option<String>);

impl Interceptor for OfRun {
    fn call(&mut self, mut r: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        r.metadata_mut()
            .insert(SEAM_PROTOCOL_HEADER, number().parse().unwrap());
        r.metadata_mut()
            .insert(SEAM_STORE_HEADER, harness_store().parse().unwrap());
        if let Some(run) = &self.0 {
            r.metadata_mut()
                .insert(SEAM_RUN_HEADER, run.parse().unwrap());
        }
        Ok(r)
    }
}

/// Spec S2-6b, Q519 a (fails first with the gate's check of the run taken out): a call that names
/// another run of the controller program, or none, is refused `FAILED_PRECONDITION` with the fixed
/// first words before its body is decoded (a body over its bound would be `INVALID_ARGUMENT`),
/// after the store's check; `Describe` gives the run, the mode and the release.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_for_another_run_is_refused_before_its_body() {
    let s = serve(With::default()).await;
    let one = channel(&s.path);
    let of = |run: Option<String>| {
        v1::store_client::StoreClient::with_interceptor(one.clone(), OfRun(run))
    };
    for run in [Some(run_header(&[5; 16])), None] {
        let status = of(run.clone()).put(over_bound_put()).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{run:?}");
        assert!(status.message().starts_with(OTHER_RUN), "{status:?}");
        assert!(status.message().contains(&harness_run()), "{status:?}");
    }
    let described = of(None).describe(describe()).await.unwrap().into_inner();
    assert_eq!(run_header(&described.run), harness_run());
    assert_eq!(described.mode, v1::Mode::Services as i32);
    assert_eq!(described.release, RELEASE);
    let status = of(Some(harness_run()))
        .put(over_bound_put())
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    s.stop().await;
}

/// Spec S2-6b, E19 (fails first: a client did not read the release): a controller program of
/// another release is a fault the client's program ends on (`Fault::Version`, with both releases
/// said), at its connection; the client does not connect.
#[tokio::test(flavor = "multi_thread")]
async fn another_release_is_a_fault() {
    let s = serve(With {
        release: Some("1999.1.0"),
        ..Default::default()
    })
    .await;
    let refused = Client::connect(Config {
        path: s.path.clone(),
        server_uid: me().0,
        caller: Caller::Serving,
    })
    .await;
    match refused {
        Err(ConnectError::Fault(Fault::Version(m))) => {
            assert!(m.contains("1999.1.0") && m.contains(RELEASE), "{m}");
        }
        r => panic!("{:?}", r.map(|_| "connected")),
    }
    s.stop().await;
    // The same release: connected.
    let s = serve(With::default()).await;
    let c = s.client().await;
    assert_eq!((c.fault(), c.mode()), (None, crate::Mode::Services));
    s.stop().await;
}

/// Spec S2-6b (fails first: `new` took any handle): a server of a handle of the second form (the
/// client of another server) is refused, as it would check nothing itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_refuses_a_handle_of_the_second_form() {
    let s = serve(With::default()).await;
    let there = Seam::connected(s.client().await);
    let refused = Server::new(
        there,
        s.source.clone(),
        Arc::new(|_| None),
        ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
        harness_program(),
    );
    assert!(matches!(refused, Err(SecondForm)));
    s.stop().await;
}

/// Spec S2-6b, H22 (fails first: the scheduling socket had no list without them): the scheduling
/// socket refuses the relay and the state by name (`PERMISSION_DENIED`), before anything is
/// attached; the serving socket's lists hold both.
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduling_socket_has_no_relay_and_no_state() {
    const ASKED: [&str; 2] = [
        "/torngat.seam.v1.Relay/ProveBoot",
        "/torngat.seam.v1.Serving/State",
    ];
    let s = serve(With {
        scheduling: Some(Arc::new(Questions::default())),
        ..Default::default()
    })
    .await;
    let one = channel(&s.path);
    for call in ASKED {
        assert!(
            !SCHEDULING_CALLS.iter().any(|l| l.contains(&call)),
            "{call}"
        );
        assert!(SERVING_CALLS.iter().any(|l| l.contains(&call)), "{call}");
        let status = call_by_path(&one, call).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{call}");
    }
    // A client of the scheduling caller is refused both by the server.
    let c = s.client().await;
    let (_tx, state) = tokio::sync::watch::channel(true);
    assert!(matches!(
        c.report_serving(state).await,
        Err(StoreError::Unavailable)
    ));
    assert!(matches!(
        c.serve_relay(Arc::new(Quoting::default())).await,
        Err(StoreError::Unavailable)
    ));
    assert_eq!(c.fault(), None);
    s.stop().await;
}

/// The serving program's links, as a test plays them: each node of `streams` is connected on that
/// stream and quotes over the nonce it is sent; a proof of another node is `NotConnected`. With
/// `hold`, each proof waits for a permit of its own.
#[derive(Debug, Default)]
struct Quoting {
    streams: Mutex<BTreeMap<uuid::Uuid, u64>>,
    hold: Option<Arc<Semaphore>>,
    asked: AtomicUsize,
}

impl Quoting {
    fn with(nodes: &[(uuid::Uuid, u64)]) -> Self {
        Self {
            streams: Mutex::new(nodes.iter().copied().collect()),
            ..Default::default()
        }
    }

    fn held(nodes: &[(uuid::Uuid, u64)]) -> (Self, Arc<Semaphore>) {
        let hold = Arc::new(Semaphore::new(0));
        let q = Self {
            hold: Some(hold.clone()),
            ..Self::with(nodes)
        };
        (q, hold)
    }
}

impl BootRelay for Quoting {
    fn prove<'a>(&'a self, node: uuid::Uuid, nonce: &'a [u8]) -> RelayFuture<'a> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if let Some(h) = &self.hold {
                // One permit per proof: taken for good.
                h.acquire().await.unwrap().forget();
            }
            let stream = self.streams.lock().unwrap().get(&node).copied();
            let stream = stream.ok_or(RelayFailure::NotConnected)?;
            Ok((
                NodeQuote {
                    quote: nonce.to_vec(),
                    signature: vec![1],
                    pcr7: vec![7; 32],
                    pcr11: vec![11; 32],
                    event_log: vec![2; 3],
                    ak_public: vec![3],
                },
                stream,
            ))
        })
    }

    fn stream_of(&self, node: uuid::Uuid) -> StreamFuture<'_> {
        let stream = self.streams.lock().unwrap().get(&node).copied();
        Box::pin(std::future::ready(stream))
    }
}

/// A server of the serving caller whose relay a client serves with `relay` (on a connection of its
/// own): the server, the controller program's side of the relay, the client and its relay's task.
async fn relayed(
    relay: Arc<dyn BootRelay>,
) -> (
    Served,
    crate::relay::RelayOverSeam,
    Client,
    tokio::task::JoinHandle<Result<crate::client::Ended, StoreError>>,
) {
    let s = serve(With::default()).await;
    let over = s.relay.clone();
    let c = s.client().await;
    let task = tokio::spawn({
        let c = c.clone();
        async move { c.serve_relay(relay).await }
    });
    eventually_attached(&over).await;
    (s, over, c, task)
}

/// Waits until a relay call is attached (at most 10 s).
async fn eventually_attached(over: &crate::relay::RelayOverSeam) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !over.attached() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

/// Spec S2-6b, 3.5 point 2: the controller program's relay carries a proof's nonce to the serving
/// program's links and its quote back, each field as the node sent it, with a number of the
/// controller program's own for the stream it came on (the same for each proof on that stream);
/// it names that number for the node afterwards while the links still name that stream, and none
/// once they name another, until a proof on the other gives it a number of its own; a node the
/// links do not have is `NotConnected`; without a relay call every proof is `NotConnected` and
/// no stream is named.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_carries_a_proof_and_names_its_stream() {
    let (n1, n2) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let quoting = Arc::new(Quoting::with(&[(n1, 41)]));
    let idle = crate::relay::RelayOverSeam::default();
    assert_eq!(idle.prove(n1, b"n").await, Err(RelayFailure::NotConnected));
    assert_eq!(idle.stream_of(n1).await, None);
    let (s, over, _c, _task) = relayed(quoting.clone()).await;
    let (quote, stream) = over.prove(n1, b"nonce").await.unwrap();
    assert_eq!(over.prove(n1, b"again").await.unwrap().1, stream);
    assert_eq!(
        (
            quote.quote,
            quote.signature,
            quote.ak_public,
            quote.event_log
        ),
        (b"nonce".to_vec(), vec![1], vec![3], vec![2; 3])
    );
    assert_eq!((quote.pcr7, quote.pcr11), (vec![7; 32], vec![11; 32]));
    assert_eq!(over.stream_of(n1).await, Some(stream));
    // The links' word, asked again: a stream replaced since is not the proof's.
    quoting.streams.lock().unwrap().insert(n1, 42);
    assert_eq!(over.stream_of(n1).await, None);
    let (_, other) = over.prove(n1, b"n").await.unwrap();
    assert_ne!(other, stream);
    assert_eq!(over.stream_of(n1).await, Some(other));
    assert_eq!(over.prove(n2, b"n").await, Err(RelayFailure::NotConnected));
    // No proof of n2 carried: no stream named for it, and the links are not asked.
    quoting.streams.lock().unwrap().insert(n2, 50);
    assert_eq!(over.stream_of(n2).await, None);
    s.stop().await;
}

/// Spec S2-6b, N4 at the seam (fails first: the relay had no binding): a proof is bound to the
/// relay call that carried it. A newer relay call (a serving program started again) replaces the
/// older, which ends `ABORTED` (`Ended::Replaced`): a proof in flight on the older fails as a
/// closed link, and the stream of a node whose last proof the older carried is not named any
/// more, even though the links still have it; once the newer call carried that node's proof on
/// a stream of the same number in the links (which number theirs from the start), it is named
/// by another number than the older's (S1 of review round 1).
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_replaced_names_no_stream_for_the_proofs_the_older_carried() {
    let n1 = uuid::Uuid::new_v4();
    let (first, hold) = Quoting::held(&[(n1, 41)]);
    let first = Arc::new(first);
    let (s, over, _c, old) = relayed(first.clone()).await;
    hold.add_permits(1);
    let (_, first_stream) = over.prove(n1, b"a").await.unwrap();
    assert_eq!(over.stream_of(n1).await, Some(first_stream));
    // A proof in flight, held by the older call's links.
    let in_flight = tokio::spawn({
        let over = over.clone();
        async move { over.prove(n1, b"b").await }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while first.asked.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // A newer call, on a connection of its own.
    let second = Arc::new(Quoting::with(&[(n1, 41)]));
    let c2 = s.client().await;
    let new = tokio::spawn({
        let second = second.clone();
        async move { c2.serve_relay(second).await }
    });
    tokio::time::timeout(Duration::from_secs(10), in_flight)
        .await
        .unwrap()
        .map(|r| assert_eq!(r, Err(RelayFailure::NotConnected)))
        .unwrap();
    eventually_attached(&over).await;
    assert_eq!(over.stream_of(n1).await, None);
    // The older call was ended by the controller program, as replaced: its client's task
    // returns.
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), old)
            .await
            .unwrap()
            .unwrap()
            .ok(),
        Some(crate::client::Ended::Replaced)
    );
    // The newer call carries a proof on a stream of the same number (its links' own): another
    // number than the older call's.
    let (_, second_stream) = over.prove(n1, b"c").await.unwrap();
    assert_ne!(second_stream, first_stream);
    assert_eq!(over.stream_of(n1).await, Some(second_stream));
    hold.add_permits(Semaphore::MAX_PERMITS / 2);
    s.stop().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(40), new)
            .await
            .unwrap()
            .unwrap()
            .ok(),
        Some(crate::client::Ended::Closed)
    );
}

/// Spec S2-6b: the relay's bounds. Past [`IN_FLIGHT`] requests waiting on the serving program's
/// links, a proof is `Busy` at once; a second relay call on one connection is refused
/// (`RESOURCE_EXHAUSTED`) and leaves the first attached.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_s_requests_and_calls_are_bounded() {
    let n1 = uuid::Uuid::new_v4();
    let (held, hold) = Quoting::held(&[(n1, 1)]);
    let held = Arc::new(held);
    let (s, over, c, _task) = relayed(held.clone()).await;
    let waiting: Vec<_> = (0..IN_FLIGHT)
        .map(|_| {
            let over = over.clone();
            tokio::spawn(async move { over.prove(n1, b"n").await })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(10), async {
        while held.asked.load(Ordering::SeqCst) < IN_FLIGHT {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(over.prove(n1, b"n").await, Err(RelayFailure::Busy));
    // A second call on the same connection.
    let second = c.serve_relay(Arc::new(Quoting::default())).await;
    assert!(matches!(second, Err(StoreError::Unavailable)), "{second:?}");
    assert!(over.attached());
    hold.add_permits(Semaphore::MAX_PERMITS / 2);
    for w in waiting {
        assert!(w.await.unwrap().is_ok());
    }
    s.stop().await;
}

/// Spec S2-6b ("unset fields refused"): an answer the controller program cannot read (left unset,
/// a proof without its quote, an unstated failure, or another kind than its request) ends the
/// relay call with `INVALID_ARGUMENT`, and the request it answered fails as a closed link; an
/// answer to no request in flight is dropped, and the call goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_answer_that_does_not_convert_ends_the_call() {
    use v1::relay_answer::Answer;
    let n1 = uuid::Uuid::new_v4();
    let wrong = [
        None,
        Some(Answer::Proved(v1::RelayProved {
            quote: None,
            ak_public: vec![],
            stream: 1,
        })),
        Some(Answer::Failed(0)),
        Some(Answer::Stream(v1::RelayStream { stream: Some(1) })),
    ];
    for answer in wrong {
        let s = serve(With::default()).await;
        let over = s.relay.clone();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let mut requests = v1::relay_client::RelayClient::with_interceptor(
            channel(&s.path),
            Number(Some(number())),
        )
        .prove_boot(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
        eventually_attached(&over).await;
        let asked = tokio::spawn({
            let over = over.clone();
            async move { over.prove(n1, b"n").await }
        });
        let request = requests.message().await.unwrap().unwrap();
        // An answer to no request: dropped.
        tx.send(v1::RelayAnswer {
            id: request.id + 1000,
            answer: Some(Answer::Failed(v1::LinkFailure::Busy as i32)),
        })
        .await
        .unwrap();
        tx.send(v1::RelayAnswer {
            id: request.id,
            answer: answer.clone(),
        })
        .await
        .unwrap();
        let status = requests.message().await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{answer:?}");
        assert_eq!(asked.await.unwrap(), Err(RelayFailure::NotConnected));
        assert!(!over.attached());
        s.stop().await;
    }
}

/// Spec S2-6b, Q521 a (fails first: there was no state): the serving program's state is `false`
/// until its state call says otherwise, follows each message, and is `false` again once the call
/// ends in any way: its sender dropped, its connection cut, or a newer call in its place (whose
/// messages then rule, and the older's count for nothing).
#[tokio::test(flavor = "multi_thread")]
async fn a_state_stream_that_ends_says_not_serving() {
    let s = serve(With::default()).await;
    let mut serving = s.serving.clone();
    let wait = Duration::from_secs(10);
    let is = async |serving: &mut tokio::sync::watch::Receiver<bool>, v: bool| {
        tokio::time::timeout(wait, serving.wait_for(|s| *s == v))
            .await
            .unwrap()
            .unwrap();
    };
    assert!(!*serving.borrow());
    // Said, then its sender dropped: the call ends, not serving.
    let c = s.client().await;
    let (tx, state) = tokio::sync::watch::channel(false);
    let call = tokio::spawn({
        let c = c.clone();
        async move { c.report_serving(state).await }
    });
    tx.send(true).unwrap();
    is(&mut serving, true).await;
    tx.send(false).unwrap();
    is(&mut serving, false).await;
    tx.send(true).unwrap();
    is(&mut serving, true).await;
    drop(tx);
    is(&mut serving, false).await;
    assert_eq!(call.await.unwrap().ok(), Some(crate::client::Ended::Closed));
    // Said, then its connection cut.
    let (tx, state) = tokio::sync::watch::channel(true);
    let call = tokio::spawn({
        let c = c.clone();
        async move { c.report_serving(state).await }
    });
    is(&mut serving, true).await;
    cut_all(&s.conns);
    is(&mut serving, false).await;
    let _ = tokio::time::timeout(wait, call).await.unwrap();
    // This client too: it would connect again and hold one of the socket's two places, which the
    // two clients below take.
    drop((tx, c));
    // Replaced by a newer call (another connection): the older's word counts for nothing.
    let (old_tx, old_state) = tokio::sync::watch::channel(true);
    let old = tokio::spawn({
        let c = s.client().await;
        async move { c.report_serving(old_state).await }
    });
    is(&mut serving, true).await;
    let (new_tx, new_state) = tokio::sync::watch::channel(false);
    let new = tokio::spawn({
        let c = s.client().await;
        async move { c.report_serving(new_state).await }
    });
    // The older call is answered once replaced, `ABORTED`.
    assert_eq!(
        tokio::time::timeout(wait, old).await.unwrap().unwrap().ok(),
        Some(crate::client::Ended::Replaced)
    );
    is(&mut serving, false).await;
    let _ = old_tx.send(true);
    new_tx.send(true).unwrap();
    is(&mut serving, true).await;
    // The server stops: not serving, and the call is answered.
    s.stop().await;
    assert!(!*serving.borrow());
    assert!(tokio::time::timeout(wait, new).await.is_ok());
}

/// A chain of an operators' API certificate the cluster CA `ca` signed for a fresh key, and its
/// expiry.
fn api_chain(ca: &torngat_pki::Ca) -> (String, time::OffsetDateTime) {
    let issued = ca.issue_server(torngat_pki::ServerRole::Platform).unwrap();
    (issued.chain_pem.clone(), issued.not_after)
}

/// Spec S2-6b, 3.5 point 4 (fails first: a handle without the operations that sign refused both
/// roles, and its client did not ask): on a member without the CA, `Server.Certificate` of the
/// role `platform` is asked of the leader (the function it is given) with the caller's CSR, and its
/// chain comes back with its leaf's expiry; the roles `controller` and `api` (#571) are refused and
/// the leader is not asked; the leader's refusal comes back as itself. In both forms of the handle:
/// across the socket the client asks the server, though `Describe` says it does not sign.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_without_the_ca_answers_the_platform_role_from_its_leader_and_refuses_the_others()
{
    use crate::{FromLeader, OpError};
    let ca = torngat_pki::Ca::generate().unwrap();
    let (chain, not_after) = api_chain(&ca);
    let asked: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ask: crate::AskLeader = {
        let (asked, refuse, chain) = (asked.clone(), refuse.clone(), chain.clone());
        Arc::new(move |csr| {
            asked.lock().unwrap().push(csr);
            let answer = if refuse.load(Ordering::SeqCst) {
                Err(OpError::Unimplemented(
                    "the leader does not know the call".into(),
                ))
            } else {
                Ok(chain.clone())
            };
            Box::pin(std::future::ready(answer))
        })
    };
    let s = serve(With {
        member_certificates: Some(Arc::new(FromLeader::new(ask))),
        ..operators()
    })
    .await;
    // As its serving program would ask, were there one on such a member: the other role it has not.
    let serving = s.here.clone().of_caller(Caller::Serving);
    let there = Seam::connected(s.client().await);
    assert!(!there.client().unwrap().signs());
    for seam in [s.here.clone(), there] {
        let before = asked.lock().unwrap().len();
        let got = seam
            .server_certificate(torngat_pki::ServerRole::Platform, b"csr".to_vec())
            .await
            .unwrap();
        assert_eq!((got.chain_pem, got.not_after), (chain.clone(), not_after));
        assert_eq!(asked.lock().unwrap().len(), before + 1);
        assert_eq!(asked.lock().unwrap().last().unwrap(), b"csr");
        let controller = torngat_pki::ServerRole::Controller;
        match serving
            .server_certificate(controller, b"csr".to_vec())
            .await
        {
            Err(OpError::Unimplemented(m)) => {
                assert!(m.contains("no controller certificate"), "{m}");
            }
            r => panic!("{r:?}"),
        }
        // Neither the control endpoint's nor the customers' API's is the operators' caller's to ask,
        // anywhere (#571).
        for other in [controller, torngat_pki::ServerRole::Api] {
            match seam.server_certificate(other, b"csr".to_vec()).await {
                Err(OpError::Store(torngat_store::StoreError::Refused(_))) => {}
                r => panic!("{r:?}"),
            }
        }
        assert_eq!(asked.lock().unwrap().len(), before + 1, "not asked");
        refuse.store(true, Ordering::SeqCst);
        match seam
            .server_certificate(torngat_pki::ServerRole::Platform, b"csr".to_vec())
            .await
        {
            Err(OpError::Unimplemented(m)) => assert_eq!(m, "the leader does not know the call"),
            r => panic!("{r:?}"),
        }
        refuse.store(false, Ordering::SeqCst);
        // The other operations that sign stay refused.
        assert!(seam.renews_certificates().is_err());
    }
    s.stop().await;
}

/// Review round 1, B1 (fails first: the state's handler ran the call, and the server's bound of a
/// call cut it, which said "not serving"): the state's call and the relay's are not bound by the
/// time a call has to answer. With that time 300 ms, a state said `true` is still `true` after
/// more than a second, its call still open, and the relay still carries a proof.
#[tokio::test(flavor = "multi_thread")]
async fn the_state_and_the_relay_outlive_the_bound_of_a_call() {
    let s = serve(With {
        call_within: Some(Duration::from_millis(300)),
        ..Default::default()
    })
    .await;
    let n1 = uuid::Uuid::new_v4();
    let over = s.relay.clone();
    let relay = tokio::spawn({
        let c = s.client().await;
        async move { c.serve_relay(Arc::new(Quoting::with(&[(n1, 1)]))).await }
    });
    eventually_attached(&over).await;
    let mut serving = s.serving.clone();
    let (_tx, state) = tokio::sync::watch::channel(true);
    let call = tokio::spawn({
        let c = s.client().await;
        async move { c.report_serving(state).await }
    });
    tokio::time::timeout(Duration::from_secs(10), serving.wait_for(|s| *s))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(*serving.borrow());
    assert!(!call.is_finished() && !relay.is_finished());
    assert!(over.prove(n1, b"n").await.is_ok());
    s.stop().await;
}

/// Review round 1, S2 (fails first: the server sent no keepalive): a serving program that hangs
/// with its connection open (here, a proxy in front of the socket that stops forwarding) is
/// noticed by the server's HTTP/2 keepalive: its state is "not serving" and its relay call ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_serving_program_that_hangs_ends_its_state_and_its_relay() {
    let s = serve(With::default()).await;
    let (proxy, hang, _dir) = hanging_proxy(&s);
    let c = Client::connect(Config {
        path: proxy,
        server_uid: me().0,
        caller: Caller::Serving,
    })
    .await
    .unwrap();
    let over = s.relay.clone();
    let n1 = uuid::Uuid::new_v4();
    let _relay = tokio::spawn({
        let c = c.clone();
        async move { c.serve_relay(Arc::new(Quoting::with(&[(n1, 1)]))).await }
    });
    eventually_attached(&over).await;
    let (_tx, state) = tokio::sync::watch::channel(true);
    let _call = tokio::spawn(async move { c.report_serving(state).await });
    let mut serving = s.serving.clone();
    let wait = Duration::from_secs(20);
    tokio::time::timeout(wait, serving.wait_for(|s| *s))
        .await
        .unwrap()
        .unwrap();
    hang.send_replace(true);
    tokio::time::timeout(wait, serving.wait_for(|s| !*s))
        .await
        .unwrap()
        .unwrap();
    eventually(async || !over.attached()).await;
    assert_eq!(over.prove(n1, b"n").await, Err(RelayFailure::NotConnected));
    s.stop().await;
}

/// Review round 1, S3 (fails first: a replaced call's task stayed until its client closed it, and
/// held its connection's place): a relay call replaced by a newer one ends `ABORTED` at once, its
/// task ends and gives its connection's place back, so that the same connection can open a
/// relay call again (which replaces the newer in turn), though the older's links still hold a
/// proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_relay_call_gives_its_place_back() {
    let n1 = uuid::Uuid::new_v4();
    let (held, hold) = Quoting::held(&[(n1, 1)]);
    let held = Arc::new(held);
    let (s, over, c, first) = relayed(held.clone()).await;
    let waiting = tokio::spawn({
        let over = over.clone();
        async move { over.prove(n1, b"n").await }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while held.asked.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let newer = tokio::spawn({
        let c2 = s.client().await;
        async move { c2.serve_relay(Arc::new(Quoting::with(&[(n1, 1)]))).await }
    });
    let wait = Duration::from_secs(10);
    assert_eq!(
        tokio::time::timeout(wait, first)
            .await
            .unwrap()
            .unwrap()
            .ok(),
        Some(crate::client::Ended::Replaced)
    );
    assert_eq!(waiting.await.unwrap(), Err(RelayFailure::NotConnected));
    eventually_attached(&over).await;
    // The first connection (the oldest) has its place back, though the proof is still held: its
    // client can see the call's end a moment before the server's task ends (#139).
    eventually(async || {
        let first = s.conns.lock().unwrap()[0].upgrade();
        first.is_some_and(|c| c.relays.available_permits() == crate::bounds::RELAYS)
    })
    .await;
    // It opens a relay call again.
    let again = tokio::spawn({
        let c = c.clone();
        async move { c.serve_relay(Arc::new(Quoting::with(&[(n1, 1)]))).await }
    });
    assert_eq!(
        tokio::time::timeout(wait, newer)
            .await
            .unwrap()
            .unwrap()
            .ok(),
        Some(crate::client::Ended::Replaced)
    );
    assert!(!again.is_finished());
    assert!(over.prove(n1, b"n").await.is_ok());
    hold.add_permits(Semaphore::MAX_PERMITS / 2);
    s.stop().await;
}

/// Review round 1, S4: a server given a relay attaches its calls to that relay, which the
/// controller program's boot attestation holds too.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_given_a_relay_attaches_its_calls_to_it() {
    let given = crate::relay::RelayOverSeam::default();
    let s = serve(With {
        relay: Some(given.clone()),
        ..Default::default()
    })
    .await;
    let n1 = uuid::Uuid::new_v4();
    let _task = tokio::spawn({
        let c = s.client().await;
        async move { c.serve_relay(Arc::new(Quoting::with(&[(n1, 1)]))).await }
    });
    eventually_attached(&given).await;
    let (_, stream) = given.prove(n1, b"n").await.unwrap();
    assert_eq!(s.relay.stream_of(n1).await, Some(stream));
    s.stop().await;
}

/// Review round 1 (fails first: a call's stream had as many places as requests, and the status
/// of its end could find none): with every request place taken and none read, a call's end still
/// sends its status, after the requests, whether the call ends with one (`detach`) or is
/// replaced (`ABORTED`); one more proof is `Busy`.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_s_end_has_room_for_its_status() {
    let n1 = uuid::Uuid::new_v4();
    for replaced in [false, true] {
        let over = crate::relay::RelayOverSeam::default();
        let (call, mut requests) = over.attach();
        let proofs: Vec<_> = (0..IN_FLIGHT)
            .map(|_| {
                let over = over.clone();
                tokio::spawn(async move { over.prove(n1, b"n").await })
            })
            .collect();
        tokio::time::timeout(Duration::from_secs(10), async {
            while requests.len() < IN_FLIGHT {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(over.prove(n1, b"n").await, Err(RelayFailure::Busy));
        let code = if replaced {
            drop(over.attach());
            tonic::Code::Aborted
        } else {
            over.detach(call, Some(Status::invalid_argument("refused")));
            tonic::Code::InvalidArgument
        };
        for _ in 0..IN_FLIGHT {
            assert!(requests.recv().await.unwrap().is_ok());
        }
        let end = requests.recv().await.unwrap().unwrap_err();
        assert_eq!(end.code(), code, "{end:?}");
        for p in proofs {
            assert_eq!(p.await.unwrap(), Err(RelayFailure::NotConnected));
        }
    }
}

const PLACING: SchedulerStatus = SchedulerStatus {
    state: SchedulerRunState::Placing,
    reason: None,
    since: None,
};

/// Until `says` shows [`PLACING`], or, not `placing`, until it no longer does: then nothing, or
/// after 5 s that no scheduling program runs.
async fn eventually_shown(says: &SchedulerSays, placing: bool) {
    let shown = async {
        while (says.shown() == Some(PLACING)) != placing {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let within = tokio::time::timeout(Duration::from_secs(20), shown).await;
    assert!(within.is_ok(), "placing is not {placing}");
}

/// The customers' program says on its own socket that it serves (protocol 17, #571): said while its
/// call is open, and not when the connection is cut or the server stops. The relay stays the serving
/// socket's, and the operators' API has neither.
#[tokio::test(flavor = "multi_thread")]
async fn the_customers_program_says_on_its_socket_that_it_serves() {
    for (api, says) in [(Caller::Tenant, true), (Caller::Platform, false)] {
        let s = serve(With {
            api: Some(api),
            ..Default::default()
        })
        .await;
        let one = channel(&s.path);
        let relay = call_by_path(&one, "/torngat.seam.v1.Relay/ProveBoot").await;
        assert_eq!(
            relay.unwrap_err().code(),
            tonic::Code::PermissionDenied,
            "{api:?}"
        );
        let mut serving = s.serving.clone();
        assert!(!*serving.borrow());
        let (_tx, state) = tokio::sync::watch::channel(true);
        let c = s.client().await;
        if !says {
            let refused = c.report_customers(state).await;
            assert!(matches!(refused, Err(StoreError::Unavailable)), "{api:?}");
            s.stop().await;
            continue;
        }
        let call = tokio::spawn(async move { c.report_customers(state).await });
        let wait = Duration::from_secs(10);
        let said = tokio::time::timeout(wait, serving.wait_for(|s| *s)).await;
        assert!(said.is_ok_and(|s| s.is_ok()), "never said");
        cut_all(&s.conns);
        let gone = tokio::time::timeout(wait, serving.wait_for(|s| !*s)).await;
        assert!(gone.is_ok_and(|s| s.is_ok()), "still said");
        let _ = tokio::time::timeout(wait, call).await.unwrap();
        s.stop().await;
    }
}

/// The words of a `Serving.State` call are taken one every 50 ms at most, however many wait (fails
/// first: they were taken as they came): of eleven sent at once the last is taken half a second
/// later. The call stays open.
#[tokio::test(flavor = "multi_thread")]
async fn the_state_s_words_are_taken_slowly() {
    let s = serve(With {
        api: Some(Caller::Tenant),
        ..Default::default()
    })
    .await;
    let mut serving = s.serving.clone();
    let words = (0..11).map(|i| v1::ServingState { serving: i == 10 });
    // The stream stays open after the last.
    let sent = tokio_stream::StreamExt::chain(tokio_stream::iter(words), tokio_stream::pending());
    let mut rpc = v1::serving_client::ServingClient::with_interceptor(
        channel(&s.path),
        Number(Some(number())),
    );
    let began = std::time::Instant::now();
    let mut answers = rpc.state(sent).await.unwrap().into_inner();
    let last = tokio::time::timeout(Duration::from_secs(10), serving.wait_for(|s| *s)).await;
    assert!(last.is_ok_and(|s| s.is_ok()), "never taken");
    assert!(began.elapsed() >= Duration::from_millis(500));
    let ended = tokio::time::timeout(Duration::from_millis(200), answers.message()).await;
    assert!(ended.is_err(), "not open any more: {ended:?}");
    s.stop().await;
}

/// The scheduler's state (protocol 16) is the scheduling socket's only: the serving socket and one
/// of each side of the API refuse it by name, before a call is taken. A scheduling
/// server given no place to keep it answers that it takes none.
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduler_s_state_is_the_scheduling_socket_s_only() {
    const STATE: &str = "/torngat.seam.v1.Scheduling/State";
    for api in [None, Some(Caller::Tenant), Some(Caller::Platform)] {
        let says = SchedulerSays::default();
        let s = serve(With {
            api,
            says: Some(says.clone()),
            ..Default::default()
        })
        .await;
        let status = call_by_path(&channel(&s.path), STATE).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{api:?}");
        let handle = SchedulerStatusHandle::default();
        handle.set(Some(PLACING));
        let reported = s.client().await.report_scheduler(handle).await;
        assert!(reported.is_err(), "{api:?}: {reported:?}");
        assert_eq!(says.calls(), 0, "{api:?}: a call was taken");
        s.stop().await;
    }
    let s = serve(With {
        scheduling: Some(Arc::new(Questions::default())),
        ..Default::default()
    })
    .await;
    let status = call_by_path(&channel(&s.path), STATE).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unimplemented);
    s.stop().await;
}

/// The scheduler's state call is not bound by the time a call has to answer, and its states are
/// taken one every 50 ms at most, however many wait: of eleven sent at once the last is taken half
/// a second later, and those before it, which fail their checks, do not end the call.
#[tokio::test(flavor = "multi_thread")]
async fn the_scheduler_s_state_outlives_the_bound_of_a_call_and_is_taken_slowly() {
    let says = SchedulerSays::default();
    let s = serve(With {
        scheduling: Some(Arc::new(Questions::default())),
        says: Some(says.clone()),
        call_within: Some(Duration::from_millis(300)),
        ..Default::default()
    })
    .await;
    let failing = std::iter::repeat_n(v1::SchedulerState { state: None }, 10);
    let last = crate::wire::Wire::to_wire(Some(PLACING));
    // The stream stays open after the last.
    let sent = tokio_stream::StreamExt::chain(
        tokio_stream::iter(failing.chain([last])),
        tokio_stream::pending::<v1::SchedulerState>(),
    );
    let mut rpc = v1::scheduling_client::SchedulingClient::with_interceptor(
        channel(&s.path),
        Number(Some(number())),
    );
    let began = std::time::Instant::now();
    let mut answers = rpc.state(sent).await.unwrap().into_inner();
    eventually_shown(&says, true).await;
    assert!(began.elapsed() >= Duration::from_millis(500));
    let ended = tokio::time::timeout(Duration::from_millis(1500), answers.message()).await;
    assert!(ended.is_err(), "not open any more: {ended:?}");
    assert_eq!(says.shown(), Some(PLACING));
    // The server's end is the end of what was said.
    s.stop().await;
    eventually_shown(&says, false).await;
}

/// #571 AS-3b: a program of another protocol number, or of another run of the controller program, is
/// refused before its state's call is one: it is not a scheduling program that is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_state_call_is_no_scheduling_program_that_is_there() {
    use v1::scheduling_client::SchedulingClient;
    let says = SchedulerSays::default();
    let s = serve(With {
        scheduling: Some(Arc::new(Questions::default())),
        says: Some(says.clone()),
        ..Default::default()
    })
    .await;
    let placing: v1::SchedulerState = crate::wire::Wire::to_wire(Some(PLACING));
    let sent = || {
        let one = tokio_stream::iter([placing.clone()]);
        tokio_stream::StreamExt::chain(one, tokio_stream::pending())
    };
    let one = channel(&s.path);
    let mut refused = Vec::new();
    for other in [Some("5"), None] {
        let mut rpc = SchedulingClient::with_interceptor(one.clone(), Number(other));
        refused.push(rpc.state(sent()).await.map(|_| ()));
    }
    let run = OfRun(Some(run_header(&[5; 16])));
    let mut rpc = SchedulingClient::with_interceptor(one.clone(), run);
    refused.push(rpc.state(sent()).await.map(|_| ()));
    for r in refused {
        let code = r.unwrap_err().code();
        assert_eq!(code, tonic::Code::FailedPrecondition);
    }
    assert_eq!((says.calls(), says.shown()), (0, None));
    // One of its own is.
    let mut rpc = SchedulingClient::with_interceptor(one, Number(Some(number())));
    let answers = rpc.state(sent()).await.unwrap();
    eventually_shown(&says, true).await;
    assert_eq!(says.calls(), 1);
    drop(answers);
    s.stop().await;
}

/// #571 AS-3 (fails first while the end of a call was seen only after the states before it, one
/// every 50 ms: 1,000 of them for 50 s): what a scheduling program that is gone left unread is not
/// taken, and what it said is shown no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduling_program_that_is_gone_leaves_no_state_to_take() {
    let says = SchedulerSays::default();
    let s = serve(With {
        scheduling: Some(Arc::new(Questions::default())),
        says: Some(says.clone()),
        ..Default::default()
    })
    .await;
    let placing: v1::SchedulerState = crate::wire::Wire::to_wire(Some(PLACING));
    let sent = tokio_stream::StreamExt::chain(
        tokio_stream::iter(std::iter::repeat_n(placing, 1000)),
        tokio_stream::pending(),
    );
    // The program is a runtime of its own: its connection and its tasks go with it, as with a kill.
    let program = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let path = s.path.clone();
    program.spawn(async move {
        let mut rpc = v1::scheduling_client::SchedulingClient::with_interceptor(
            channel(&path),
            Number(Some(number())),
        );
        let _answers = rpc.state(sent).await.unwrap();
        std::future::pending::<()>().await;
    });
    eventually_shown(&says, true).await;
    // All of them sent by then, few taken.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let gone = std::time::Instant::now();
    program.shutdown_background();
    eventually_shown(&says, false).await;
    assert!(
        gone.elapsed() < Duration::from_secs(5),
        "{:?}",
        gone.elapsed()
    );
    s.stop().await;
}

/// A scheduling program that hangs with its connection open is noticed by the server's HTTP/2
/// keepalive: what it said is shown no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduling_program_that_hangs_says_nothing_any_more() {
    let says = SchedulerSays::default();
    let s = serve(With {
        scheduling: Some(Arc::new(Questions::default())),
        says: Some(says.clone()),
        ..Default::default()
    })
    .await;
    let (proxy, hang, _dir) = hanging_proxy(&s);
    let c = Client::connect(Config {
        path: proxy,
        server_uid: me().0,
        caller: Caller::Scheduling,
    })
    .await
    .unwrap();
    let handle = SchedulerStatusHandle::default();
    handle.set(Some(PLACING));
    let _call = tokio::spawn(async move { c.report_scheduler(handle).await });
    eventually_shown(&says, true).await;
    hang.send_replace(true);
    eventually_shown(&says, false).await;
    s.stop().await;
}
