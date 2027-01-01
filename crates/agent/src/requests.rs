//! What the controller asks of the node: console output, consoles, a proof of its boot.

use crate::session::View;
use crate::{AgentError, NodeKey, Runtime, hub};
use std::time::Duration;
use tonic::transport::Channel;
use torngat_api::Scope;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::*;
use uuid::Uuid;

/// Answers the controller's requests, one at a time, until the stream ends (which ends the
/// session, as the sync stream does); never ends without a stream. `listed`: the instances here,
/// whose projects the console sessions are counted by.
pub(crate) async fn answer_requests<R: Runtime>(
    runtime: &R,
    key: &NodeKey,
    client: &ControlClient<Channel>,
    listed: &tokio::sync::watch::Receiver<Option<std::sync::Arc<View>>>,
    requests: Option<&mut tonic::Streaming<NodeRequest>>,
    answers: &tokio::sync::mpsc::Sender<NodeAnswer>,
) -> Result<(), AgentError> {
    let Some(requests) = requests else {
        return std::future::pending().await;
    };
    let (hubs, places) = (hub::Hubs::default(), hub::Places::default());
    // Console sessions and a boot attestation in progress end with the controller session.
    let mut sessions = tokio::task::JoinSet::new();
    while let Some(r) = requests.message().await? {
        while sessions.try_join_next().is_some() {}
        let answer = match r.request {
            Some(node_request::Request::ConsoleOutput(c)) => console_output(runtime, &c).await,
            Some(node_request::Request::OpenConsole(c)) => {
                let project = |uid| {
                    let view = listed.borrow();
                    let mut listed = view.iter().flat_map(|v| &v.instances);
                    let on = listed.find(|i| i.metadata.uid == uid);
                    on.map(|i| i.metadata.scope.clone())
                };
                match open_console(runtime, &hubs, &places, project, &c).await {
                    // Answered once its stream is open.
                    Ok((attached, place)) => {
                        sessions.spawn(console_session(
                            client.clone(),
                            r.id,
                            c.session,
                            (attached, place),
                            answers.clone(),
                        ));
                        continue;
                    }
                    Err(a) => *a,
                }
            }
            // Beside the other requests: a slow TPM does not hold back console requests.
            Some(node_request::Request::ProveBoot(p)) => {
                if let Some(done) = ProofDone::begin() {
                    let (key, answers, id) = (key.clone(), answers.clone(), r.id);
                    sessions.spawn(async move {
                        let answer = prove_boot(key, p.nonce, done).await;
                        let a = NodeAnswer {
                            id,
                            answer: Some(answer),
                        };
                        let _ = answers.send(a).await;
                    });
                    continue;
                }
                tracing::warn!("a boot attestation is already in progress: this one is refused");
                node_answer::Answer::Failed(Failed {})
            }
            // From a newer controller.
            None => node_answer::Answer::Failed(Failed {}),
        };
        let a = NodeAnswer {
            id: r.id,
            answer: Some(answer),
        };
        if answers.send(a).await.is_err() {
            break;
        }
    }
    Ok(())
}

/// Joins the console `c` names, whose instance is of the project `project` gives, with the
/// session's place on the node.
async fn open_console<R: Runtime>(
    runtime: &R,
    hubs: &hub::Hubs,
    places: &hub::Places,
    project: impl FnOnce(Uuid) -> Option<Scope>,
    c: &OpenConsoleRequest,
) -> Result<(hub::Attached, hub::Place), Box<node_answer::Answer>> {
    use console_refused::Reason;
    use hub::AttachError;
    let Ok(uid) = Uuid::parse_str(&c.uid) else {
        return Err(Box::new(node_answer::Answer::Failed(Failed {})));
    };
    let connect = || async {
        tokio::time::timeout(Duration::from_secs(5), runtime.console(uid))
            .await
            .unwrap_or_else(|_| Err(AttachError::Failed("timed out".into())))
    };
    let refused =
        |r: Reason| node_answer::Answer::ConsoleRefused(ConsoleRefused { reason: r.into() });
    let joined = async {
        let place = places.take(project(uid))?;
        Ok((hubs.attach(uid, c.write, connect).await?, place))
    };
    joined.await.map_err(|e| {
        Box::new(match e {
            AttachError::Taken => refused(Reason::Taken),
            AttachError::Full => refused(Reason::Full),
            AttachError::NoConsole => refused(Reason::NoConsole),
            AttachError::Failed(e) => {
                tracing::warn!(%uid, error = %e, "cannot open a console");
                node_answer::Answer::Failed(Failed {})
            }
        })
    })
}

/// How long typed input may wait for the guest to take it before the session ends.
const INPUT_WAIT: Duration = Duration::from_secs(5);

/// How long the controller may take to read a session's stream to its end.
const END_WAIT: Duration = Duration::from_secs(5);

/// Passes one session's output up and its input down, each on its own, until either ends; then ends
/// the stream, which tells the controller that the session ended here.
async fn console_session(
    mut client: ControlClient<Channel>,
    request: u64,
    session: u64,
    // The place is kept until the session's stream is over.
    (mut attached, _place): (hub::Attached, hub::Place),
    answers: tokio::sync::mpsc::Sender<NodeAnswer>,
) {
    let answer = |a| NodeAnswer {
        id: request,
        answer: Some(a),
    };
    let (up, up_rx) = tokio::sync::mpsc::channel(16);
    let _ = up.try_send(ConsoleUp {
        session,
        data: vec![],
    });
    let mut down = match client
        .console(tokio_stream::wrappers::ReceiverStream::new(up_rx))
        .await
    {
        Ok(d) => d.into_inner(),
        Err(e) => {
            tracing::warn!(error = %e, "cannot open a console stream");
            let _ = answers
                .send(answer(node_answer::Answer::Failed(Failed {})))
                .await;
            return;
        }
    };
    let opened = answer(node_answer::Answer::ConsoleOpened(ConsoleOpened {}));
    if answers.send(opened).await.is_err() {
        return;
    }
    let input = attached.input();
    let output = async {
        // Behind (a slow client) or closed: the session ends.
        while let Ok(data) = attached.output.recv().await {
            let data = data.to_vec();
            if up.send(ConsoleUp { session: 0, data }).await.is_err() {
                return;
            }
        }
    };
    let typed = async {
        while let Ok(Some(d)) = down.message().await {
            if d.data.len() > hub::CHUNK {
                return;
            }
            // A watcher's input is dropped.
            let Some(input) = &input else { continue };
            // A guest that does not take it ends the session, rather than keep it stuck.
            match tokio::time::timeout(INPUT_WAIT, input.send(d.data)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
        }
    };
    tokio::select! {
        () = output => {}
        () = typed => {}
    }
    // The console is free at once. The controller's half is kept until it ended too: dropped before, it
    // can reset the stream, and what was written last be lost.
    drop((attached, input, up));
    let theirs = async { while let Ok(Some(_)) = down.message().await {} };
    let _ = tokio::time::timeout(END_WAIT, theirs).await;
}

/// Nonces taken for a boot attestation: the controller sends 32 bytes; a TPM takes at most 64 as
/// qualifying data.
const BOOT_NONCE: std::ops::RangeInclusive<usize> = 16..=64;

/// Set while this process's TPM quotes for a boot attestation, until the TPM call returns (also past
/// the answer's timeout): one at a time in the process, whatever the controller connection that
/// asks (a reconnect during a stuck quote does not start another).
static BOOT_PROOF_IN_PROGRESS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A boot attestation in progress ([`BOOT_PROOF_IN_PROGRESS`]); clears it when dropped, once the TPM
/// call is over.
struct ProofDone(());

impl ProofDone {
    /// The right to quote now, unless a boot attestation is in progress already.
    fn begin() -> Option<Self> {
        (!BOOT_PROOF_IN_PROGRESS.swap(true, std::sync::atomic::Ordering::SeqCst))
            .then_some(Self(()))
    }
}

impl Drop for ProofDone {
    fn drop(&mut self) {
        BOOT_PROOF_IN_PROGRESS.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The node's proof of its boot over `nonce` ([`NodeKey::prove_boot`]), or `Failed` when it has
/// none (a file key, no attestation key, a TPM error: said in this node's log only). `done` is
/// dropped when the TPM call returns, which may be after the answer (a TPM that hangs): the
/// signatures of the node key wait behind it meanwhile, in the same TPM helper.
async fn prove_boot(key: NodeKey, nonce: Vec<u8>, done: ProofDone) -> node_answer::Answer {
    if !BOOT_NONCE.contains(&nonce.len()) {
        return node_answer::Answer::Failed(Failed {});
    }
    let quote = tokio::task::spawn_blocking(move || {
        let _done = done;
        key.prove_boot(&nonce)
    });
    // Shorter than the controller waits.
    match tokio::time::timeout(Duration::from_secs(8), quote).await {
        Ok(Ok(Ok(q))) => node_answer::Answer::BootQuote(q),
        Ok(Ok(Err(e))) => {
            tracing::warn!(error = %e, "cannot prove the boot");
            node_answer::Answer::Failed(Failed {})
        }
        _ => {
            tracing::warn!(
                "cannot prove the boot: the TPM did not answer within 8 seconds (the quote goes \
                 on; no other boot attestation starts until it ends)"
            );
            node_answer::Answer::Failed(Failed {})
        }
    }
}

async fn console_output<R: Runtime>(runtime: &R, c: &ConsoleOutputRequest) -> node_answer::Answer {
    let Ok(uid) = Uuid::parse_str(&c.uid) else {
        return node_answer::Answer::Failed(Failed {});
    };
    // Shorter than the controller waits: a stuck read does not hold back the next requests long.
    let read = tokio::time::timeout(
        Duration::from_secs(5),
        runtime.console_output(uid, c.max_bytes.into()),
    );
    match read.await.unwrap_or_else(|_| Err("timed out".into())) {
        Ok(data) => node_answer::Answer::ConsoleOutput(ConsoleOutput { data }),
        Err(e) => {
            tracing::warn!(%uid, error = %e, "cannot read a console log");
            node_answer::Answer::Failed(Failed {})
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::FakeRuntime;
    use crate::testing::{self, started};

    /// A controller that asks `ask` of the node, keeps its console streams open and answers any
    /// other call at once.
    #[derive(Clone)]
    struct Asks {
        ask: Vec<NodeRequest>,
        answers: std::sync::Arc<std::sync::Mutex<Vec<NodeAnswer>>>,
    }

    type Streamed<T> =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<T, tonic::Status>> + Send>>;

    impl tonic::server::StreamingService<NodeAnswer> for Asks {
        type Response = NodeRequest;
        type ResponseStream = Streamed<NodeRequest>;
        type Future =
            std::future::Ready<Result<tonic::Response<Streamed<NodeRequest>>, tonic::Status>>;

        fn call(&mut self, r: tonic::Request<tonic::Streaming<NodeAnswer>>) -> Self::Future {
            use tokio_stream::StreamExt;
            let (mut up, answers) = (r.into_inner(), self.answers.clone());
            tokio::spawn(async move {
                while let Ok(Some(a)) = up.message().await {
                    answers.lock().unwrap().push(a);
                }
            });
            let ask = tokio_stream::iter(self.ask.clone().into_iter().map(Ok));
            let down = ask.chain(tokio_stream::pending());
            std::future::ready(Ok(tonic::Response::new(Box::pin(down))))
        }
    }

    /// A console stream on which the controller says nothing.
    struct Silent;

    impl tonic::server::StreamingService<ConsoleUp> for Silent {
        type Response = ConsoleDown;
        type ResponseStream = Streamed<ConsoleDown>;
        type Future =
            std::future::Ready<Result<tonic::Response<Streamed<ConsoleDown>>, tonic::Status>>;

        fn call(&mut self, r: tonic::Request<tonic::Streaming<ConsoleUp>>) -> Self::Future {
            let mut up = r.into_inner();
            tokio::spawn(async move { while let Ok(Some(_)) = up.message().await {} });
            let down = Box::pin(tokio_stream::pending());
            std::future::ready(Ok(tonic::Response::new(down)))
        }
    }

    impl tonic::server::NamedService for Asks {
        const NAME: &'static str = torngat_proto::v1::control_server::SERVICE_NAME;
    }

    impl tower::Service<testing::HttpRequest> for Asks {
        type Response = tonic::codegen::http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = testing::Answered;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, r: testing::HttpRequest) -> Self::Future {
            use torngat_proto::codec::BoundedCodec;
            let this = self.clone();
            Box::pin(async move {
                let path = r.uri().path();
                Ok(if path.ends_with("/Requests") {
                    let mut grpc = tonic::server::Grpc::new(BoundedCodec::default());
                    grpc.streaming(this, r).await
                } else if path.ends_with("/Console") {
                    let mut grpc = tonic::server::Grpc::new(BoundedCodec::default());
                    grpc.streaming(Silent, r).await
                } else {
                    tonic::Status::aborted("answered").into_http()
                })
            })
        }
    }

    /// As many console sessions as the connection has streams, 8 on each of 4 instances: a
    /// project gets 8 and the node 16, the others are refused as full, and a heartbeat still has
    /// its stream.
    #[tokio::test]
    async fn consoles_leave_the_connection_to_the_heartbeats() {
        let runtime = FakeRuntime::default();
        let mut instances = Vec::new();
        for project in ["web", "web", "db", "ci"] {
            let mut i = started(&runtime).await;
            i.metadata.uid = Uuid::now_v7();
            i.metadata.scope = Scope::Project {
                org: torngat_api::Name::new("acme").unwrap(),
                project: torngat_api::Name::new(project).unwrap(),
            };
            runtime.start(&i, &[]).await.unwrap();
            instances.push(i);
        }
        let ask = |id: u64| NodeRequest {
            id,
            request: Some(node_request::Request::OpenConsole(OpenConsoleRequest {
                session: id,
                uid: instances[id as usize / 8].metadata.uid.to_string(),
                write: false,
            })),
        };
        let asks = Asks {
            ask: (0..32).map(ask).collect(),
            answers: std::sync::Arc::default(),
        };
        let client = testing::served(asks.clone()).await;
        assert!(testing::beats(&client).await);
        let (answers, up) = tokio::sync::mpsc::channel(4);
        let up = tokio_stream::wrappers::ReceiverStream::new(up);
        let requests = client.clone().requests(up).await;
        let mut requests = requests.unwrap().into_inner();
        let (_views, listed) = tokio::sync::watch::channel(Some(std::sync::Arc::new(View {
            stream: 1,
            instances: instances.clone(),
            holds: Default::default(),
            assigned: None,
            networks: None,
            member: None,
        })));
        let key = NodeKey::File(Vec::new());
        let answering = answer_requests(
            &runtime,
            &key,
            &client,
            &listed,
            Some(&mut requests),
            &answers,
        );
        let answered = async {
            let all = async {
                while asks.answers.lock().unwrap().len() < 32 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(3), all).await;
            assert!(testing::beats(&client).await, "no stream for a heartbeat");
            assert_eq!(asks.answers.lock().unwrap().len(), 32, "answers");
        };
        tokio::select! {
            r = answering => panic!("ended: {r:?}"),
            () = answered => {}
        }
        let mut opened = [0; 4];
        for a in asks.answers.lock().unwrap().iter() {
            match a.answer.as_ref().unwrap() {
                node_answer::Answer::ConsoleOpened(_) => opened[a.id as usize / 8] += 1,
                node_answer::Answer::ConsoleRefused(r)
                    if r.reason() == console_refused::Reason::Full => {}
                a => unreachable!("{a:?}"),
            }
        }
        assert_eq!(opened, [8, 0, 8, 0]);
    }
}
