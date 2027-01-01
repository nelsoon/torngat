//! `ReadUpload` from the finished uploads of the two programs of the API (#571): over the real control
//! endpoint and the local channel's real sockets, those programs played.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{Env, env, n, node_cfg, node_uid, served};
use serde_json::json;
use tonic::transport::Channel;
use tonic::{Code, Status, Streaming};
use torngat_api::Scope;
use torngat_api::image::{Checksum, Image};
use torngat_controller::local_channel::{FinishedUploads, NODE_READS};
use torngat_controller::uploads::run_for_projects;
use torngat_controller::{Serving, Stop, TlsConfig, keys};
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{ReadUploadRequest, UploadChunk};
use torngat_seam::testing::ChannelDir;
use torngat_store::Precondition;
use torngat_uploads::Uploads;
use uuid::Uuid;

/// The longest a call to the control endpoint may take to be answered (`CONTROL_LIMITS`).
const CALL: Duration = Duration::from_secs(30);

fn project() -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

/// An image of `scope` that `n1` imports, its upload `data` finished: in `kept`, if given.
async fn image(e: &Env, scope: &Scope, name: &str, data: &[u8], kept: Option<&Uploads>) -> Image {
    let checksum = Checksum::Sha256(torngat_pki::hex_sha256(data));
    let v = json!({
        "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"source": {"checksum": checksum}, "volume_type": "fast"},
        "status": {"phase": "importing", "uploaded": true, "download_bytes": data.len(),
                   "node": "n1", "node_uid": node_uid("n1")},
    });
    let key = keys::image(scope, &n(name)).unwrap();
    let stored = serde_json::to_vec(&v).unwrap();
    e.store.put(key, stored, Precondition::None).await.unwrap();
    let image: Image = serde_json::from_value(v).unwrap();
    if let Some(kept) = kept {
        let uid = image.metadata.uid;
        kept.put_part(uid, 1, data).await.unwrap();
        kept.finish(uid, &checksum, u64::MAX).await.unwrap();
    }
    image
}

/// The uploads of the customers' program and of the operators', served; and `n1`'s client of a
/// control endpoint of `e` that reads them.
struct Channelled {
    kept: Uploads,
    operators: Uploads,
    n1: ControlClient<Channel>,
    _dirs: (tempfile::TempDir, [ChannelDir; 2]),
}

async fn channelled(e: &Env) -> Channelled {
    let root = tempfile::TempDir::new().unwrap();
    let kept = Uploads::new(root.path().join("uploads"));
    let operators = Uploads::new(root.path().join("operators"));
    let ((dir, customers_reader), (other, operators_reader)) = (served(&kept), served(&operators));
    let from = FinishedUploads::new(customers_reader, operators_reader);
    let serving = Serving::from(e.ctl.clone()).with_uploads(from);
    let tls = TlsConfig {
        cert: e.cert.clone(),
        client_ca_pem: e.ca.cert_pem().as_bytes().to_vec(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = listener.local_addr().unwrap();
    tokio::spawn(torngat_controller::serve(
        serving,
        listener,
        tls,
        Stop::never(),
    ));
    let mut cfg = node_cfg(e, "n1", "active").await;
    cfg.controller_url = format!("https://{control}");
    Channelled {
        kept,
        operators,
        n1: torngat_agent::connect(&cfg).await.unwrap(),
        _dirs: (root, [dir, other]),
    }
}

impl Channelled {
    async fn read(&self, i: &Image) -> Result<Streaming<UploadChunk>, Status> {
        let (org, project) = match &i.metadata.scope {
            Scope::Project { org, project } => (org.to_string(), project.to_string()),
            _ => <(String, String)>::default(),
        };
        let r = ReadUploadRequest {
            org,
            project,
            name: i.metadata.name.to_string(),
            uid: i.metadata.uid.to_string(),
            offset: 0,
        };
        Ok(self.n1.clone().read_upload(r).await?.into_inner())
    }
}

/// What `s` gives, to its end.
async fn whole(mut s: Streaming<UploadChunk>) -> Result<Vec<u8>, Status> {
    let mut got = Vec::new();
    while let Some(c) = s.message().await? {
        got.extend(c.data);
    }
    Ok(got)
}

/// A node that imports three images at once reads two; the third read is answered at once and its
/// bytes come when a turn is free, here after the time in which a call must be answered: were the
/// turn waited for before the answer, the call would be cut and the import fail for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_whose_turn_comes_after_the_call_limit_is_served() {
    let e = env(vec![], false).await;
    let c = channelled(&e).await;
    // More than waits on the way, so that a read not taken keeps its turn.
    let data = vec![7; 9 << 20];
    let mut held = Vec::new();
    for i in 0..NODE_READS {
        let i = image(&e, &project(), &format!("i{i}"), &data, Some(&c.kept)).await;
        let mut read = c.read(&i).await.unwrap();
        read.message().await.unwrap().unwrap();
        held.push(read);
    }
    let last = image(&e, &project(), "last", &data, Some(&c.kept)).await;
    let asked = Instant::now();
    let mut read = c.read(&last).await.unwrap();
    assert!(asked.elapsed() < CALL / 2, "not answered at once");
    let waits = CALL + Duration::from_secs(2);
    let early = tokio::time::timeout(waits, read.message()).await;
    assert!(early.is_err(), "it did not wait");
    drop(held);
    let got = tokio::time::timeout(CALL, whole(read)).await;
    assert!(got.expect("a turn").unwrap() == data);
}

/// A project's image is read from the customers' program alone and a platform's from the operators'
/// program alone, whatever the other holds under its id; one that is not there or larger than allowed
/// is said so, as not to be asked again.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_s_upload_comes_from_the_customers_program_only() {
    let e = env(vec![], false).await;
    let c = channelled(&e).await;
    let read = async |i: &Image| whole(c.read(i).await?).await;
    let failed = async |i: &Image| read(i).await.unwrap_err().code();

    let ours = image(&e, &project(), "ours", b"a project's", Some(&c.kept)).await;
    assert_eq!(read(&ours).await.unwrap(), b"a project's");
    let elsewhere = image(&e, &project(), "elsewhere", b"x", Some(&c.operators)).await;
    assert_eq!(failed(&elsewhere).await, Code::FailedPrecondition);
    let kept = Some(&c.operators);
    let platform = image(&e, &Scope::Platform, "p", b"a platform's", kept).await;
    assert_eq!(read(&platform).await.unwrap(), b"a platform's");
    let theirs = image(&e, &Scope::Platform, "theirs", b"x", Some(&c.kept)).await;
    assert_eq!(failed(&theirs).await, Code::FailedPrecondition);

    // The operator's bound, against the size the record names.
    let mut large = image(&e, &project(), "large", b"x", None).await;
    large.status.download_bytes = Some(u64::MAX);
    let key = keys::image(&project(), &n("large")).unwrap();
    let stored = serde_json::to_vec(&large).unwrap();
    e.store.put(key, stored, Precondition::None).await.unwrap();
    let refused = read(&large).await.unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert!(refused.message().contains("larger than allowed"));
}

/// #553 (fails first: every project's image was asked of the customers' program): an image in a
/// project of the platform's own organization is the operators', whose program keeps its upload; what
/// the customers' program holds under its id is never read.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_of_a_platform_project_is_never_asked_of_the_customers_program() {
    let e = env(vec![], false).await;
    let c = channelled(&e).await;
    let system = Scope::Project {
        org: n("system"),
        project: n("web"),
    };
    let ours = image(&e, &system, "ours", b"the operators'", Some(&c.operators)).await;
    let read = whole(c.read(&ours).await.unwrap()).await;
    assert_eq!(read.unwrap(), b"the operators'");
    let theirs = image(&e, &system, "theirs", b"x", Some(&c.kept)).await;
    // Said in the stream, as of every upload of another program.
    let refused = whole(c.read(&theirs).await.unwrap()).await.unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition);
}

/// The clean-up of the customers' program's uploads keeps the one of a project's image that waits
/// for it, and removes one whose image is gone and one of a platform's image, which is none of its.
#[tokio::test(flavor = "multi_thread")]
async fn the_customers_clean_up_goes_by_the_projects_images_only() {
    let e = env(vec![], false).await;
    let root = tempfile::TempDir::new().unwrap();
    let kept = Uploads::new(root.path().join("uploads"));
    let live = image(&e, &project(), "live", b"x", Some(&kept)).await;
    let platform = image(&e, &Scope::Platform, "p", b"x", Some(&kept)).await;
    let gone = Uuid::now_v7();
    kept.put_part(gone, 1, &b"x"[..]).await.unwrap();
    let live = live.metadata.uid;
    let mut all = vec![live, platform.metadata.uid, gone];
    all.sort_unstable();
    let held = async || {
        let mut l = kept.listing().await.unwrap();
        l.sort_unstable();
        l
    };
    assert_eq!(held().await, all);

    let of = Serving::from(e.ctl.clone());
    let every = Duration::from_millis(50);
    let cleanup = tokio::spawn(run_for_projects(of.seam, of.current, kept.clone(), every));
    let end = Instant::now() + Duration::from_secs(20);
    while held().await != [live] {
        assert!(Instant::now() < end, "{:?}", held().await);
        tokio::time::sleep(every).await;
    }
    // Some more passes.
    tokio::time::sleep(every * 10).await;
    assert_eq!(held().await, [live]);
    assert!(!cleanup.is_finished());
}
