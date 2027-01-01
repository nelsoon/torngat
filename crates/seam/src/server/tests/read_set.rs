//! `Store.ReadSet` over the socket (#556 R3-5b): one view, the caller's lists, the bounds, a
//! call's place, a replica that does not lead.

use std::collections::BTreeSet;

use torngat_store::testnet::TestNet;
use torngat_store::{
    MAX_OPERATIONS, MAX_SET_BYTES, MAX_SET_KEYS, MAX_SET_PREFIXES, MAX_SET_ROWS, SetBound,
    Versioned,
};

use super::*;

fn soon() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(10)
}

fn set(keys: &[&str], prefixes: &[&str]) -> ReadSet {
    ReadSet::new(
        keys.iter().map(|k| key(k)).collect(),
        prefixes.iter().map(|p| prefix(p)).collect(),
    )
    .unwrap()
}

async fn put(store: &Store, path: &str, value: Vec<u8>) -> u64 {
    store
        .put(key(path), value, Precondition::None)
        .await
        .unwrap()
}

/// Both forms of the handle over `s`'s store: in one process and across the socket.
pub(super) async fn forms(s: &Served) -> [Seam; 2] {
    [s.here.clone(), Seam::connected(s.client().await)]
}

/// Each key's value or its absence and each prefix's rows, in the order asked, with the index of
/// the view: the same in both forms, and the store's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_set_crosses_the_socket_in_the_order_asked() {
    let s = serve(operators()).await;
    let one = put(&s.store, "compute/s/1", b"one".to_vec()).await;
    // Another segment than `compute/s`.
    put(&s.store, "compute/s-other", b"no".to_vec()).await;
    let last = put(&s.store, "images/big", vec![5; MAX_VALUE_LEN / 2]).await;
    let asked = set(
        &["images/big", "compute/none", "compute/s/1"],
        &["compute/none", "compute/s", "images"],
    );
    for seam in forms(&s).await {
        let read = seam.read_set(asked.clone(), soon()).await.unwrap();
        assert_eq!(read, s.store.read_set(&asked).await.unwrap());
        assert_eq!(read.index, last);
        let small = Versioned {
            revision: one,
            value: b"one".to_vec(),
        };
        assert_eq!(read.keys[1], None);
        assert_eq!(read.keys[2], Some(small.clone()));
        assert_eq!(read.prefixes[0], vec![]);
        assert_eq!(read.prefixes[1], vec![(key("compute/s/1"), small)]);
        assert_eq!(read.prefixes[2][0].1.value.len(), MAX_VALUE_LEN / 2);
        // Nothing asked: nothing found, at an index.
        let none = seam.read_set(set(&[], &[]), soon()).await.unwrap();
        assert!(none.keys.is_empty() && none.prefixes.is_empty() && none.index >= last);
    }
    s.stop().await;
}

/// Each key and each prefix is checked against the caller's read list before anything is asked
/// or read: one off it, wherever it stands, refuses the whole call in both forms.
#[tokio::test(flavor = "multi_thread")]
async fn one_key_or_prefix_off_the_list_refuses_the_whole_set() {
    let s = serve(operators()).await;
    put(&s.store, "keys/platform", b"secret".to_vec()).await;
    put(&s.store, "compute/a", b"a".to_vec()).await;
    let forms = forms(&s).await;
    let reads = s.store.op_counts().0;
    let off = ["keys/platform", "platform/raft/recovery"];
    // A prefix wider than the list, and one with an excepted key under it.
    let wide = ["keys", "platform", "platform/settings"];
    let sets = off
        .iter()
        .flat_map(|k| {
            [
                set(&["compute/a", k], &[]),
                set(&[k, "compute/a"], &["compute"]),
            ]
        })
        .chain(wide.iter().flat_map(|p| {
            [
                set(&["compute/a"], &["compute", p]),
                set(&["compute/a"], &[p, "compute"]),
            ]
        }));
    for asked in sets {
        for seam in &forms {
            let refused = seam.read_set(asked.clone(), soon()).await;
            assert!(
                matches!(refused, Err(StoreError::Refused(_))),
                "{asked:?}: {refused:?}"
            );
        }
    }
    assert_eq!(s.entered(), 0, "no read index was asked");
    assert_eq!(s.store.op_counts().0, reads, "nothing was read");
    let read = forms[1].read_set(set(&["compute/a"], &["compute"]), soon());
    assert_eq!(read.await.unwrap().prefixes[0].len(), 1);
    assert_eq!(s.entered(), 1);
    s.stop().await;
}

/// A set over a bound is refused with the bound it passed, never answered in part: the rows of a
/// prefix and the bytes in all, each at its bound and one past it, in both forms; too many keys
/// or prefixes from a client that does not count them are a request refused, unread.
#[tokio::test(flavor = "multi_thread")]
async fn a_set_over_a_bound_is_refused_across_the_socket() {
    let s = serve(operators()).await;
    for first in (0..MAX_SET_ROWS).step_by(MAX_OPERATIONS) {
        let rows = (first..first + MAX_OPERATIONS).map(|i| format!("ops/r/{i:04}"));
        put_together(&s.store, rows, b"v").await;
    }
    // Three rows of a third each: half of the bound is more than a value may have.
    const { assert!(MAX_SET_BYTES.is_multiple_of(3)) };
    let third = MAX_SET_BYTES / 3 - "compute/b/1".len();
    for i in 1..=3 {
        put(&s.store, &format!("compute/b/{i}"), vec![i; third]).await;
    }
    let (rows, bytes) = (set(&[], &["ops/r"]), set(&[], &["compute/b"]));
    let forms = forms(&s).await;
    for seam in &forms {
        let read = seam.read_set(rows.clone(), soon()).await.unwrap();
        assert_eq!(read.prefixes[0].len(), MAX_SET_ROWS);
        let read = seam.read_set(bytes.clone(), soon()).await.unwrap();
        assert_eq!(read.prefixes[0].len(), 3);
    }
    put(&s.store, "ops/r/one-more", b"v".to_vec()).await;
    // Its key alone is past the bound.
    put(&s.store, "compute/b/4", vec![]).await;
    for seam in &forms {
        for (asked, bound) in [(&rows, SetBound::Rows), (&bytes, SetBound::Bytes)] {
            let refused = seam.read_set(asked.clone(), soon()).await;
            assert!(
                matches!(refused, Err(StoreError::SetTooLarge(b)) if b == bound),
                "{bound:?}: {refused:?}"
            );
        }
    }
    let entered = s.entered();
    // One connection for both calls: with the handle's, as many as the socket takes.
    let mut r = raw(&s.path);
    for (keys, prefixes) in [(MAX_SET_KEYS + 1, 0), (0, MAX_SET_PREFIXES + 1)] {
        let status = r
            .read_set(v1::ReadSetRequest {
                keys: vec!["compute/a".into(); keys],
                prefixes: vec!["compute".into(); prefixes],
                within_ms: 10_000,
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status:?}");
    }
    assert_eq!(s.entered(), entered);
    s.stop().await;
}

/// A set takes a place among its connection's calls, refused when all are taken, and none of the
/// four full readings, which it neither waits for nor uses; it gives the place back.
#[tokio::test(flavor = "multi_thread")]
async fn a_set_holds_a_call_s_place_and_no_full_reading_s() {
    let s = serve(With {
        hold: true,
        ..customers()
    })
    .await;
    let r = raw(&s.path);
    let ask = || {
        let mut r = r.clone();
        tokio::spawn(async move {
            r.read_set(v1::ReadSetRequest {
                keys: vec!["compute/orgs/a".into()],
                prefixes: vec![],
                within_ms: 30_000,
            })
            .await
        })
    };
    let held: Vec<_> = (0..CALLS_IN_FLIGHT).map(|_| ask()).collect();
    eventually(async || s.entered() == CALLS_IN_FLIGHT).await;
    assert_eq!(free_calls(&s), [0]);
    assert_eq!(s.readings.available_permits(), FULL_READINGS);
    let status = ask().await.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status:?}");
    s.release();
    for h in held {
        assert!(h.await.unwrap().is_ok());
    }
    eventually(async || free_calls(&s) == [CALLS_IN_FLIGHT]).await;
    s.stop().await;
}

/// A read index that does not come by the deadline is `Unavailable`, in both forms, a deadline
/// already passed too.
#[tokio::test(flavor = "multi_thread")]
async fn a_set_is_answered_by_its_deadline() {
    let s = serve(With {
        hold: true,
        ..operators()
    })
    .await;
    let client = Seam::connected(s.client().await);
    let behind = s.here.clone().with_read_index(s.source.clone());
    for seam in [behind, client] {
        for wait in [Duration::ZERO, Duration::from_millis(200)] {
            let by = tokio::time::Instant::now() + wait;
            let read = seam.read_set(set(&["compute/a"], &[]), by);
            let read = tokio::time::timeout(Duration::from_secs(10), read).await;
            assert!(matches!(read, Ok(Err(StoreError::Unavailable))), "{read:?}");
        }
    }
    s.stop().await;
}

/// A set that a source leaves without an answer past the deadline says so in this program's log.
#[tokio::test]
async fn a_set_past_its_deadline_is_logged() {
    let s = serve(With {
        hold: true,
        ..operators()
    })
    .await;
    let path = s._root.path().join("log");
    // This test's runtime runs on this thread alone.
    let _second = crate::tests::second_subscriber();
    let _on = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(Arc::new(std::fs::File::create(&path).unwrap()))
            .finish(),
    );
    let logged = || {
        let text = std::fs::read_to_string(&path).unwrap();
        text.matches("a read of a set did not end by its deadline")
            .count()
    };
    let behind = s.here.clone().with_read_index(s.source.clone());
    // Another test's deadline, on a thread without a subscriber, reaches the log line first.
    let elsewhere = behind.clone();
    let late = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        runtime.unwrap().block_on(async {
            let by = tokio::time::Instant::now();
            elsewhere.read_set(set(&["compute/a"], &[]), by).await
        })
    });
    assert!(late.join().unwrap().is_err());
    assert_eq!(logged(), 0);
    let by = tokio::time::Instant::now() + Duration::from_millis(50);
    assert!(behind.read_set(set(&["compute/a"], &[]), by).await.is_err());
    assert_eq!(logged(), 1);
    s.release();
    assert!(
        behind
            .read_set(set(&["compute/a"], &[]), soon())
            .await
            .is_ok()
    );
    assert_eq!(logged(), 1);
    s.stop().await;
}

/// The deadline holds whatever a set waits for on the client's side too: a server that answers
/// nothing, and a place among the calls in flight, which others hold for longer. Asked of the
/// client as a read index source, a set crosses the same way.
#[tokio::test(flavor = "multi_thread")]
async fn a_set_waits_past_its_deadline_for_no_server_and_no_place() {
    let s = serve(customers()).await;
    let (path, hang, _dir) = hanging_proxy(&s);
    let client = Client::connect(Config {
        path,
        server_uid: me().0,
        caller: Caller::Tenant,
    })
    .await
    .unwrap();
    let asked = set(&["compute/orgs/a"], &["ops/operations/orgs"]);
    let source: &dyn ReadIndexed = &client;
    let read = source.read_set(asked.clone(), soon()).await.unwrap();
    assert_eq!(read, s.store.read_set(&asked).await.unwrap());

    hang.send_replace(true);
    let seam = Seam::connected(client.clone());
    let in_time = async || {
        let from = tokio::time::Instant::now();
        let read = seam.read_set(asked.clone(), from + Duration::from_millis(200));
        let read = tokio::time::timeout(Duration::from_secs(2), read).await;
        assert!(matches!(read, Ok(Err(StoreError::Unavailable))), "{read:?}");
    };
    in_time().await;
    let held: Vec<_> = (0..CALLS_IN_FLIGHT)
        .map(|_| {
            let (client, asked) = (client.clone(), asked.clone());
            tokio::spawn(async move { client.read_set(asked, soon()).await })
        })
        .collect();
    eventually(async || client.free_calls() == 0).await;
    in_time().await;
    for h in held {
        h.abort();
    }
    s.stop().await;
}

/// The replicas of a cluster of three, and the read indexes of its leader applied on another,
/// as the peer transport gives them; none while `cut`.
struct Behind {
    leader: Store,
    follower: Store,
    cut: std::sync::atomic::AtomicBool,
}

impl ReadIndexed for Behind {
    fn apply_read_index(&self, _: tokio::time::Instant) -> Later<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, deadline: tokio::time::Instant) -> Later<'_, SetRead> {
        Box::pin(async move {
            if self.cut.load(Ordering::SeqCst) {
                return Err(StoreError::NotLeader { leader: None }.into());
            }
            let index = self.leader.read_index().await?;
            Ok(self
                .follower
                .linearized(index, deadline)
                .await?
                .read_set(&set)?)
        })
    }
}

/// On a replica that does not lead, a set is read behind the leader's read index: it holds every
/// write answered before the call, and all its parts are of one entry while a writer changes them
/// together. A failure there is `Unavailable`, whatever it was; without a source, the store's own
/// refusal of a replica that does not lead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_that_does_not_lead_answers_a_set_from_one_view() {
    let root = tempfile::tempdir().unwrap();
    let net = TestNet::default();
    let mut stores = vec![];
    // The leader found first is used to the end: a loaded machine must not make it lose its lead.
    let mut config = torngat_store::default_config();
    (config.election_timeout_min, config.election_timeout_max) = (3_000, 4_000);
    for id in 1..=3 {
        let dir = root.path().join(id.to_string());
        std::fs::create_dir(&dir).unwrap();
        let store = Store::open(&dir, id, config.clone(), net.factory(id))
            .await
            .unwrap();
        net.register(id, store.raft().clone());
        stores.push(store);
    }
    let voters: BTreeMap<_, _> = (1..=3)
        .map(|i| (i, torngat_store::Node::default()))
        .collect();
    stores[0].initialize(voters).await.unwrap();
    let mut led = 0;
    eventually(async || {
        led = stores
            .iter()
            .position(Leadership::believes_leader)
            .unwrap_or(3);
        led < 3 && stores[led].confirm_leader().await.is_ok()
    })
    .await;
    let source = Arc::new(Behind {
        leader: stores[led].clone(),
        follower: stores[(led + 1) % 3].clone(),
        cut: false.into(),
    });
    let alone = Seam::serving(source.follower.clone(), None).for_operators();
    let dir = socket_dir(root.path(), "serve");
    let (uid, gid) = me();
    let socket = Socket::bind(&dir, gid, uid).unwrap();
    let path = socket.path().to_owned();
    let server = Server::new(
        alone.clone(),
        source.clone(),
        Arc::new(|_| None),
        ClusterUid::from_bytes([7; 16]),
        String::new(),
        harness_program(),
    )
    .unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(socket, async {
        let _ = stopped.await;
    }));
    let client = Client::connect(Config {
        path,
        server_uid: uid,
        caller: Caller::Platform,
    })
    .await
    .unwrap();
    let seam = Seam::connected(client);

    let asked = set(&["compute/k"], &["images/p", "ops/p"]);
    let parts = ["compute/k", "images/p/1", "images/p/2", "ops/p/1"];
    let writing = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let writer = tokio::spawn({
        let (leader, writing) = (source.leader.clone(), writing.clone());
        async move {
            while writing.load(Ordering::SeqCst) {
                put_together(&leader, parts.map(String::from), b"v").await;
            }
        }
    });
    let mut views = BTreeSet::new();
    for _ in 0..50 {
        // A write answered before the call, beside the writer's.
        let before = put(&source.leader, "compute/other", b"o".to_vec()).await;
        let read = seam.read_set(asked.clone(), soon()).await.unwrap();
        assert!(read.index >= before, "{} < {before}", read.index);
        let of = |v: &Versioned| v.revision;
        let mut revisions: Vec<_> = read.keys.iter().map(|v| v.as_ref().map(of)).collect();
        for rows in &read.prefixes {
            revisions.extend(rows.iter().map(|(_, v)| Some(of(v))));
        }
        // Before the writer's first entry the one key is absent, and there are no rows.
        assert!(revisions.len() == parts.len() || revisions == [None]);
        assert!(revisions.iter().all(|r| *r == revisions[0]), "{read:?}");
        assert!(revisions[0].is_none_or(|r| r <= read.index));
        views.insert(revisions[0]);
    }
    writing.store(false, Ordering::SeqCst);
    writer.await.unwrap();
    assert!(views.len() > 1, "nothing changed between the reads");

    assert!(matches!(
        alone.read_set(asked.clone(), soon()).await,
        Err(StoreError::NotLeader { .. })
    ));
    source.cut.store(true, Ordering::SeqCst);
    assert!(matches!(
        seam.read_set(asked, soon()).await,
        Err(StoreError::Unavailable)
    ));
    let _ = stop.send(());
    drop(seam);
    task.await.unwrap().unwrap();
}

/// A program of protocol 6, before `ReadSet`, is told apart, both ways: its call is refused as any
/// other number (`FAILED_PRECONDITION` with this server's), which a client takes as
/// `Fault::Version` and its program ends on (`the_version_s_refusal_is_a_fault`): an old server
/// gives a new client that same refusal, before it looks at the call.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_of_protocol_6_is_refused() {
    let s = serve(operators()).await;
    let status = numbered(channel(&s.path), Some("6"))
        .read_set(v1::ReadSetRequest::default())
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{status:?}");
    let ours = format!("protocol {SEAM_PROTOCOL}");
    assert!(status.message().contains(&ours), "{status:?}");
    s.stop().await;
}
