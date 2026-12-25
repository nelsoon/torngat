//! The node-facing side of the local channel (#571 AS-4), over its real sockets, the node played.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use torngat_proto::v1::{ConsoleOpened, ConsoleOutput, NodeAnswer, node_answer, node_request};
use torngat_seam::channel::CONSOLE_SOCKET;
use torngat_seam::channel::consoles::{Client, Server};
use torngat_seam::testing::ChannelDir;
use torngat_store::{Precondition, Store};

use super::*;
use crate::links::ConsoleSession;
use crate::node_index::tests::{caller, enrolled, ikey, instance_uid, n, node_uid, store};

/// Plays the node `name` on its `Requests` stream: it answers every console output with its name
/// and echoes what is typed in a session; the number of requests it got.
fn node(links: &Links, name: &'static str) -> Arc<AtomicUsize> {
    let me = caller(name);
    let (opened, mut rx) = links.open(&me);
    let asked = Arc::new(AtomicUsize::new(0));
    let (count, links) = (asked.clone(), links.clone());
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            count.fetch_add(1, Ordering::SeqCst);
            let answer = match r.request {
                Some(node_request::Request::ConsoleOutput(q)) => {
                    assert_eq!(q.uid, instance_uid("vm-1"));
                    let data = name.as_bytes().to_vec();
                    node_answer::Answer::ConsoleOutput(ConsoleOutput { data })
                }
                Some(node_request::Request::OpenConsole(o)) => {
                    let waiting = links.console_waiting(&me, o.session).unwrap();
                    let (input, mut typed) = mpsc::channel(1);
                    let (shows, output) = mpsc::channel(1);
                    waiting.send(ConsoleSession { input, output }).unwrap();
                    tokio::spawn(async move {
                        while let Some(d) = typed.recv().await {
                            let _ = shows.send(d).await;
                        }
                    });
                    node_answer::Answer::ConsoleOpened(ConsoleOpened {})
                }
                r => panic!("asked {r:?}"),
            };
            opened.answer(NodeAnswer {
                id: r.id,
                answer: Some(answer),
            });
        }
    });
    asked
}

fn path(project: &str, instance: &str) -> InstancePath {
    InstancePath {
        org: n("acme"),
        project: n(project),
        instance: n(instance),
        uid: None,
    }
}

/// Writes `vm-1` with `status`.
async fn vm(store: &Store, status: serde_json::Value) {
    let scope = json!({"kind": "project", "org": "acme", "project": "web"});
    let v = json!({
        "metadata": {"name": "vm-1", "scope": scope, "uid": instance_uid("vm-1"),
                     "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": status,
    });
    let v = serde_json::to_vec(&v).unwrap();
    store
        .put(ikey("vm-1"), v, Precondition::None)
        .await
        .unwrap();
}

/// E11 (#181): what the customers' program names is an instance; its node is the one whose record
/// holds the instance's `node_uid`, and no node is asked otherwise, neither the new one of an old
/// name nor another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_is_refused_unless_the_node_holds_the_instance() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    enrolled(&store, &ca, "n2").await;
    let links = Links::default();
    let (n1, n2) = (node(&links, "n1"), node(&links, "n2"));
    let dir = ChannelDir::default();
    let seam = Seam::serving(store.clone(), None);
    let server = Server::new(Consoles::new(seam, links.clone()));
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(server.serve(dir.bind(CONSOLE_SOCKET, None), async {
        let _ = stopped.await;
    }));
    let client = Client::new(&dir.config(CONSOLE_SOCKET));
    let refused = async |of: InstancePath, why: Refused| {
        assert_eq!(client.output(&of, 100).await, Err(why));
        assert_eq!(client.open(&of, true).await.unwrap_err(), why);
    };

    refused(path("web", "vm-1"), Refused::NotFound).await;
    vm(&store, json!({"phase": "pending"})).await;
    refused(path("web", "vm-1"), Refused::NotPlaced).await;
    for (node, uid) in [
        // An earlier node of the name, no id, another node's id, a node that is gone.
        ("n1", Some(Uuid::now_v7())),
        ("n1", None),
        ("n1", Some(node_uid("n2"))),
        ("n3", Some(node_uid("n3"))),
    ] {
        let status = json!({"phase": "running", "node": node, "node_uid": uid});
        vm(&store, status).await;
        refused(path("web", "vm-1"), Refused::NoNode).await;
    }
    let asked = || (n1.load(Ordering::SeqCst), n2.load(Ordering::SeqCst));
    assert_eq!(asked(), (0, 0), "a node was asked");

    // The control: on its node, that node alone is asked.
    let status = json!({"phase": "running", "node": "n1", "node_uid": node_uid("n1")});
    vm(&store, status).await;
    refused(path("other", "vm-1"), Refused::NotFound).await;
    // Not the one the caller authorized: made again under the same names since.
    let of = |uid| InstancePath {
        uid: Some(uid),
        ..path("web", "vm-1")
    };
    refused(of(Uuid::now_v7()), Refused::NotFound).await;
    assert_eq!(asked(), (0, 0), "a node was asked");
    let its = instance_uid("vm-1").parse().unwrap();
    let read = client.output(&of(its), 100).await;
    assert_eq!(read.unwrap(), b"n1");
    let session = client.open(&path("web", "vm-1"), true).await;
    let mut session = session.unwrap();
    session.input.send(b"ls".to_vec()).await.unwrap();
    assert_eq!(session.output.recv().await.unwrap(), b"ls");
    assert_eq!(asked(), (2, 0));

    // A node that is not connected.
    let status = json!({"phase": "running", "node": "n4", "node_uid": node_uid("n4")});
    enrolled(&store, &ca, "n4").await;
    vm(&store, status).await;
    refused(path("web", "vm-1"), Refused::Unreachable).await;
    let _ = stop.send(());
    served.await.unwrap().unwrap();
    store.shutdown().await.unwrap();
}
