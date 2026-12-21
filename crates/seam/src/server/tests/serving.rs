//! Protocol 6 over a real socket (#144 S2-6b, spec-144-s2-6 3.5 and section 7's S2-6b row): the
//! run and the release `Describe` gives, the server that refuses a handle of the second form, the
//! boot proof's relay and the serving program's state, both the serving socket's only.

use std::sync::Mutex;

use tokio_stream::wrappers::ReceiverStream;
use torngat_proto::seam::{OTHER_RUN, run_header};

use super::*;
use crate::relay::{BootRelay, IN_FLIGHT, NodeQuote, RelayFailure, RelayFuture, StreamFuture};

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
    assert!(status.message().contains("protocol 6"), "{status:?}");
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
    tokio::task::JoinHandle<Result<(), StoreError>>,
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
/// program's links and its quote back, with the stream it came on, each field as the node sent
/// it; it names that stream for the node afterwards; a node the links do not have is
/// `NotConnected`; without a relay call every proof is `NotConnected` and no stream is named.
#[tokio::test(flavor = "multi_thread")]
async fn the_relay_carries_a_proof_and_names_its_stream() {
    let (n1, n2) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let quoting = Arc::new(Quoting::with(&[(n1, 41)]));
    let idle = crate::relay::RelayOverSeam::default();
    assert_eq!(idle.prove(n1, b"n").await, Err(RelayFailure::NotConnected));
    assert_eq!(idle.stream_of(n1).await, None);
    let (s, over, _c, _task) = relayed(quoting.clone()).await;
    let (quote, stream) = over.prove(n1, b"nonce").await.unwrap();
    assert_eq!(stream, 41);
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
    assert_eq!(over.stream_of(n1).await, Some(41));
    // The links' word, asked again: a stream replaced since is the one named.
    quoting.streams.lock().unwrap().insert(n1, 42);
    assert_eq!(over.stream_of(n1).await, Some(42));
    assert_eq!(over.prove(n2, b"n").await, Err(RelayFailure::NotConnected));
    // No proof of n2 carried: no stream named for it, and the links are not asked.
    quoting.streams.lock().unwrap().insert(n2, 50);
    assert_eq!(over.stream_of(n2).await, None);
    s.stop().await;
}

/// Spec S2-6b, N4 at the seam (fails first: the relay had no binding): a proof is bound to the
/// relay call that carried it. A newer relay call (a serving program started again) replaces the
/// older: a proof in flight on the older fails as a closed link, and the stream of a node whose
/// last proof the older carried is not named any more, even though the links still have it;
/// once the newer call carried that node's proof, it is named again.
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_replaced_names_no_stream_for_the_proofs_the_older_carried() {
    let n1 = uuid::Uuid::new_v4();
    let (first, hold) = Quoting::held(&[(n1, 41)]);
    let first = Arc::new(first);
    let (s, over, _c, old) = relayed(first.clone()).await;
    hold.add_permits(1);
    over.prove(n1, b"a").await.unwrap();
    assert_eq!(over.stream_of(n1).await, Some(41));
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
    // The older call was ended by the controller program: its client's task returns.
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(10), old)
            .await
            .unwrap()
            .unwrap(),
        Ok(())
    ));
    over.prove(n1, b"c").await.unwrap();
    assert_eq!(over.stream_of(n1).await, Some(41));
    hold.add_permits(Semaphore::MAX_PERMITS / 2);
    s.stop().await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(40), new)
            .await
            .unwrap()
            .unwrap(),
        Ok(())
    ));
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
    assert!(matches!(call.await.unwrap(), Ok(())));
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
    drop(tx);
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
    // The older call is answered once replaced.
    assert!(matches!(
        tokio::time::timeout(wait, old).await.unwrap().unwrap(),
        Ok(())
    ));
    is(&mut serving, false).await;
    let _ = old_tx.send(true);
    new_tx.send(true).unwrap();
    is(&mut serving, true).await;
    // The server stops: not serving, and the call is answered.
    s.stop().await;
    assert!(!*serving.borrow());
    assert!(tokio::time::timeout(wait, new).await.is_ok());
}

/// A chain of an API certificate the cluster CA `ca` signed for a fresh key, and its expiry.
fn api_chain(ca: &torngat_pki::Ca) -> (String, time::OffsetDateTime) {
    let issued = ca.issue_server(torngat_pki::ServerRole::Api).unwrap();
    (issued.chain_pem.clone(), issued.not_after)
}

/// Spec S2-6b, 3.5 point 4 (fails first: a handle without the operations that sign refused both
/// roles, and its client did not ask): on a member without the CA, `Server.Certificate` of the
/// role `api` is asked of the leader (the function it is given) with the caller's CSR, and its
/// chain comes back with its leaf's expiry; the role `controller` is refused and the leader is not
/// asked; the leader's refusal comes back as itself. In both forms of the handle: across the
/// socket the client asks the server, though `Describe` says it does not sign.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_without_the_ca_answers_the_api_role_from_its_leader_and_refuses_the_other() {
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
        ..Default::default()
    })
    .await;
    let there = Seam::connected(s.client().await);
    assert!(!there.client().unwrap().signs());
    for seam in [s.here.clone(), there] {
        let before = asked.lock().unwrap().len();
        let got = seam
            .server_certificate(torngat_pki::ServerRole::Api, b"csr".to_vec())
            .await
            .unwrap();
        assert_eq!((got.chain_pem, got.not_after), (chain.clone(), not_after));
        assert_eq!(asked.lock().unwrap().len(), before + 1);
        assert_eq!(asked.lock().unwrap().last().unwrap(), b"csr");
        match seam
            .server_certificate(torngat_pki::ServerRole::Controller, b"csr".to_vec())
            .await
        {
            Err(OpError::Unimplemented(m)) => {
                assert!(m.contains("no controller certificate"), "{m}");
            }
            r => panic!("{r:?}"),
        }
        assert_eq!(asked.lock().unwrap().len(), before + 1, "not asked");
        refuse.store(true, Ordering::SeqCst);
        match seam
            .server_certificate(torngat_pki::ServerRole::Api, b"csr".to_vec())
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
