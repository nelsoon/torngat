//! The node-facing side of the local channel (#571 AS-4), over its real sockets, the node played.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::{StreamExt, StreamMap};
use torngat_api::image::Checksum;
use torngat_proto::v1::{ConsoleOpened, ConsoleOutput, NodeAnswer, node_answer, node_request};
use torngat_seam::channel::consoles::{Client, Cut, Server};
use torngat_seam::channel::{CONSOLE_SOCKET, UPLOADS_SOCKET, uploads};
use torngat_seam::testing::ChannelDir;
use torngat_store::{Precondition, Store};
use torngat_uploads::Uploads;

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
                    let cut = Cut::default();
                    let session = ConsoleSession { input, output, cut };
                    waiting.send(session).unwrap();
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
    let server = Server::new(Consoles::new(Side::Customers, seam, links.clone()));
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

/// #571 (fails first: the customers' program was given the consoles of `system`'s instances): each
/// side's program opens and reads the consoles of its own side's instances only, whatever it asks for.
/// Another's is not found, as one that is not there, and no node is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_side_s_program_is_given_its_own_side_s_consoles_only() {
    use torngat_api::tenancy::SYSTEM_ORGANIZATION;
    use torngat_seam::channel::consoles::Consoles as _;
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let links = Links::default();
    let asked = node(&links, "n1");
    let of = |org: &str| InstancePath {
        org: n(org),
        ..path("web", "vm-1")
    };
    for org in ["acme", SYSTEM_ORGANIZATION] {
        let scope = Scope::Project {
            org: n(org),
            project: n("web"),
        };
        let v = json!({
            "metadata": {"name": "vm-1", "scope": scope, "uid": instance_uid("vm-1"),
                         "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"phase": "running", "node": "n1", "node_uid": node_uid("n1")},
        });
        let key = keys::instance(&scope, &n("vm-1")).unwrap();
        let v = serde_json::to_vec(&v).unwrap();
        store.put(key, v, Precondition::None).await.unwrap();
    }
    for (side, its, other) in [
        (Side::Customers, "acme", SYSTEM_ORGANIZATION),
        (Side::Operators, SYSTEM_ORGANIZATION, "acme"),
    ] {
        let consoles = Consoles::new(side, Seam::serving(store.clone(), None), links.clone());
        let before = asked.load(Ordering::SeqCst);
        let read = consoles.output(of(other), 100).await;
        assert_eq!(read, Err(Refused::NotFound), "{side:?}");
        let session = consoles.open(of(other), true).await;
        assert_eq!(session.unwrap_err(), Refused::NotFound, "{side:?}");
        assert_eq!(asked.load(Ordering::SeqCst), before, "{side:?}: asked");
        // The control: its own.
        assert_eq!(consoles.output(of(its), 100).await.unwrap(), b"n1");
        consoles.open(of(its), true).await.unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), before + 2, "{side:?}");
    }
    store.shutdown().await.unwrap();
}

/// #571 (fails first: nothing was said): a node that could not answer for a console is named in the
/// log, with the instance's id and no name a customer chose, once for many failures.
#[tokio::test]
async fn a_node_that_fails_a_console_is_named_once() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    // With one subscriber in the process, `tracing` asks only the thread that first reaches a log
    // line whether the line is wanted, and keeps the answer for all. With two it asks both (#139).
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let to_file = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::fs::File::create(&log).unwrap());
    let _set = tracing::subscriber::set_default(to_file.finish());

    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    enrolled(&store, &ca, "n1").await;
    let status = json!({"phase": "running", "node": "n1", "node_uid": node_uid("n1")});
    vm(&store, status).await;
    let links = Links::default();
    let (opened, mut rx) = links.open(&caller("n1"));
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            let failed = node_answer::Answer::Failed(torngat_proto::v1::Failed {});
            opened.answer(NodeAnswer {
                id: r.id,
                answer: Some(failed),
            });
        }
    });
    let consoles = Consoles::new(Side::Customers, Seam::serving(store.clone(), None), links);
    for _ in 0..3 {
        use torngat_seam::channel::consoles::Consoles as _;
        let read = consoles.output(path("web", "vm-1"), 100).await;
        assert_eq!(read, Err(Refused::Failed));
        let session = consoles.open(path("web", "vm-1"), true).await;
        assert_eq!(session.unwrap_err(), Refused::Failed);
    }
    let said = std::fs::read_to_string(&log).unwrap();
    let mut lines = said.lines().filter(|l| l.contains("console"));
    let line = lines.next().unwrap();
    assert!(line.contains("node=n1"), "{line}");
    let instance = format!("instance={}", instance_uid("vm-1"));
    assert!(line.contains(&instance), "{line}");
    assert!(!["acme", "web", "vm-1"].iter().any(|n| line.contains(n)));
    assert_eq!(lines.next(), None);
    store.shutdown().await.unwrap();
}

/// A program that keeps uploads: its reader, and its directories.
struct Program {
    reader: Reader,
    _dirs: (tempfile::TempDir, ChannelDir),
}

/// One that keeps `data` finished as the upload of each of `images`.
async fn program(images: &[Image], data: &[u8]) -> Program {
    let root = tempfile::TempDir::new().unwrap();
    let kept = Uploads::new(root.path());
    for i in images {
        let (uid, checksum) = (i.metadata.uid, &i.spec.source.checksum);
        kept.put_part(uid, 1, data).await.unwrap();
        kept.finish(uid, checksum, u64::MAX).await.unwrap();
    }
    let dir = ChannelDir::default();
    let socket = dir.bind(UPLOADS_SOCKET, None);
    tokio::spawn(uploads::Server::new(kept).serve(socket, std::future::pending()));
    Program {
        reader: Reader::new(&dir.config(UPLOADS_SOCKET)),
        _dirs: (root, dir),
    }
}

/// An image being imported, its upload `data` finished.
fn image(data: &[u8]) -> Image {
    serde_json::from_value(json!({
        "metadata": {"name": "m", "scope": Scope::Platform, "uid": Uuid::now_v7(),
                     "generation": 1},
        "spec": {"source": {"checksum": Checksum::Sha256(torngat_pki::hex_sha256(data))},
                 "volume_type": "t0"},
        "status": {"phase": "importing", "uploaded": true, "download_bytes": data.len()},
    }))
    .unwrap()
}

fn project() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

/// What `reading` gives, to its end.
async fn whole(mut reading: Reading) -> Result<Vec<u8>, ReadError> {
    let mut got = Vec::new();
    let soon = Duration::from_secs(10);
    while let Some(d) = tokio::time::timeout(soon, reading.next())
        .await
        .expect("in time")
    {
        got.extend(d?);
    }
    Ok(got)
}
/// E13: a project's image is read from the customers' program, a platform image from the
/// operators' and never from the customers', which holds here a file under its id too.
#[tokio::test(flavor = "multi_thread")]
async fn a_platform_image_is_never_read_from_the_customers_socket() {
    let data = b"an image";
    let image = image(data);
    let node = node_uid("n1");
    let read = async |from: &FinishedUploads, scope: &Scope| {
        whole(from.read(node, scope, &image, 0, 100)?).await
    };
    let holds = program(std::slice::from_ref(&image), data).await;
    let without = program(&[], data).await;
    let from = |customers: &Program, operators: Option<&Program>| {
        FinishedUploads::new(
            customers.reader.clone(),
            operators.map(|o| o.reader.clone()),
        )
    };
    let alone = from(&holds, None);
    assert_eq!(read(&alone, &project()).await.unwrap(), data);
    let r = read(&alone, &Scope::Platform).await;
    assert_eq!(r, Err(ReadError::NotThere), "no operators' program");
    let r = read(&from(&holds, Some(&without)), &Scope::Platform).await;
    assert_eq!(r, Err(ReadError::NotThere), "asked of the customers'");
    let from = from(&without, Some(&holds));
    assert_eq!(read(&from, &Scope::Platform).await.unwrap(), data);
    assert_eq!(read(&from, &project()).await, Err(ReadError::NotThere));

    // Nor an image in a project of the platform's own organization (#553).
    let system = Scope::Project {
        org: n("system"),
        project: n("web"),
    };
    assert_eq!(read(&alone, &system).await, Err(ReadError::NotThere));
    assert_eq!(read(&from, &system).await.unwrap(), data);

    // Nor one whose record does not say it is finished, and how large it is.
    for unfinished in [json!({"uploaded": true}), json!({"download_bytes": 8})] {
        let mut image = image.clone();
        let mut status = unfinished;
        status["phase"] = json!("importing");
        image.status = serde_json::from_value(status).unwrap();
        let r = from.read(node, &Scope::Platform, &image, 0, 100);
        assert_eq!(r.unwrap_err(), ReadError::NotThere);
    }
}

/// More than waits between the two programs, so that a read not taken keeps its place.
fn large() -> Vec<u8> {
    vec![7; 9 << 20]
}

/// A node that asks for one image again and again has one place for it: each read ends the one
/// before, and another node's image is read meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_reads_one_image_twice_has_one_place() {
    let data = large();
    let images = [image(&data), image(&data)];
    let program = program(&images, &data).await;
    let from = FinishedUploads::new(program.reader.clone(), None);
    let read = |node, i: &Image| from.read(node_uid(node), &project(), i, 0, u64::MAX);
    let mut older = read("n1", &images[0]).unwrap();
    older.next().await.unwrap().unwrap();
    let mut newer = read("n1", &images[0]).unwrap();
    assert_eq!(whole(older).await, Err(ReadError::Broken), "it goes on");
    // With two turns, a third would wait if the older ones kept theirs.
    for _ in 0..uploads::MAX_STREAMS {
        newer = read("n1", &images[0]).unwrap();
        newer.next().await.unwrap().unwrap();
    }
    assert!(whole(read("n2", &images[1]).unwrap()).await.unwrap() == data);
    // The last is untouched by the others' ends.
    assert_eq!(whole(newer).await.unwrap().len(), data.len() - (1 << 20));
}

/// A node that takes nothing of many images holds two places of the eight: another's is read at
/// once. Its other images wait for their turn, in no order that is promised, and none is refused.
#[tokio::test(flavor = "multi_thread")]
async fn one_slow_node_leaves_places_for_the_others() {
    let data = large();
    let images: Vec<_> = (0..=uploads::MAX_STREAMS).map(|_| image(&data)).collect();
    let program = program(&images, &data).await;
    let from = FinishedUploads::new(program.reader.clone(), None);
    let read = |node, i: &Image| from.read(node_uid(node), &project(), i, 0, u64::MAX);
    let (other, its) = images.split_first().unwrap();
    let mut held = Vec::new();
    for i in &its[..NODE_READS] {
        let mut r = read("n1", i).unwrap();
        r.next().await.unwrap().unwrap();
        held.push(r);
    }
    let mut waiting: StreamMap<_, _> = its[NODE_READS..]
        .iter()
        .map(|i| read("n1", i).unwrap())
        .enumerate()
        .collect();
    let mut got = vec![Vec::new(); waiting.len()];
    assert!(whole(read("n2", other).unwrap()).await.unwrap() == data);
    let third = tokio::time::timeout(Duration::from_secs(1), waiting.next()).await;
    assert!(third.is_err(), "more than its turns");
    drop(held);
    // All are taken from at once: whichever have the turns come to their end, and leave them.
    let soon = Duration::from_secs(10);
    while let Some((i, d)) = tokio::time::timeout(soon, waiting.next())
        .await
        .expect("in time")
    {
        got[i].extend(d.unwrap());
    }
    assert!(got.iter().all(|g| *g == data));
}

/// The images of a node that wait for their turn, more than a reader reads at once, keep no other
/// node's from being read.
#[tokio::test(flavor = "multi_thread")]
async fn many_waiting_images_of_a_node_leave_another_node_served() {
    let data = large();
    let images: Vec<_> = (0..=NODE_READS).map(|_| image(&data)).collect();
    let program = program(&images, &data).await;
    let from = FinishedUploads::new(program.reader.clone(), None);
    let read = |node, i: &Image| from.read(node_uid(node), &project(), i, 0, u64::MAX);
    let (other, its) = images.split_first().unwrap();
    let mut held = Vec::new();
    for i in its {
        let mut r = read("n1", i).unwrap();
        r.next().await.unwrap().unwrap();
        held.push(r);
    }
    let _waiting: Vec<_> = (0..uploads::MAX_READS)
        .map(|_| read("n1", &image(b"not there")).unwrap())
        .collect();
    // Each waits by now for what it waits for.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(whole(read("n2", other).unwrap()).await.unwrap() == data);
}

/// The customers' program, stalling every read a node may have of it, or with an image of a
/// platform image's id, keeps the node from none of the platform's.
#[tokio::test(flavor = "multi_thread")]
async fn stalled_project_images_leave_a_node_its_platform_images() {
    let data = large();
    let images: Vec<_> = (0..NODE_READS).map(|_| image(&data)).collect();
    let customers = program(&images, &data).await;
    let operators = program(&images[..1], &data).await;
    let from = FinishedUploads::new(customers.reader.clone(), Some(operators.reader.clone()));
    let read = |scope: &Scope, i: &Image| from.read(node_uid("n1"), scope, i, 0, u64::MAX);
    let mut platform = read(&Scope::Platform, &images[0]).unwrap();
    let mut got = platform.next().await.unwrap().unwrap();
    let mut held = Vec::new();
    for i in &images {
        let mut r = read(&project(), i).unwrap();
        r.next().await.unwrap().unwrap();
        held.push(r);
    }
    // Under way, it is not ended by the project's image of its id.
    got.extend(whole(platform).await.unwrap());
    assert!(got == data);
    let again = read(&Scope::Platform, &images[0]).unwrap();
    assert!(whole(again).await.unwrap() == data);
}
