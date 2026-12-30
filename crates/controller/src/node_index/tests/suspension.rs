//! What the index makes of the operator's suspensions (#552 R3-12): what each node is told of them,
//! and which nodes a suspension wakes.

use torngat_api::node::{HeldOrg, HeldProject, HoldLevel, NodeHolds};

use super::*;

fn acme() -> Scope {
    Scope::Organization { org: n("acme") }
}

/// An index over nodes `n1` to `n3`: an instance of acme/web on n1, of acme/db on n2, none on n3.
async fn three_nodes(store: &Store) -> NodeIndex {
    for x in ["n1", "n2", "n3"] {
        let key = keys::node(&n(x)).unwrap();
        let record = node_record(x, node_uid(x));
        store.put(key, record, Precondition::None).await.unwrap();
    }
    for (i, node) in ["n1", "n2"].into_iter().enumerate() {
        let scope = &projects()[i];
        let key = keys::instance(scope, &n("vm")).unwrap();
        let value = in_project(scope, instance("vm", Some(node), &[]));
        store.put(key, value, Precondition::None).await.unwrap();
    }
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    index
}

fn told(index: &NodeIndex, node: &str) -> NodeHolds {
    serde_json::from_slice(&index.set_for(&n(node)).unwrap().holds.unwrap()).unwrap()
}

/// A suspension and its resume wake the nodes that have an instance under it, and no other; a suspension
/// written again wakes none, nor one that refuses changes alone, but when it began or ends to stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_nodes_of_a_scope_are_woken() {
    let (_dir, store) = store().await;
    let index = three_nodes(&store).await;
    let nodes = ["n1", "n2", "n3"];
    let mut w: Vec<NodeWatch> = nodes.iter().map(|x| index.watch(&n(x))).collect();
    for x in &mut w {
        x.seen();
    }
    let mut expect = async |want: [bool; 3], what: &str| {
        assert!(index.sync().await);
        let mut got = [false; 3];
        for (i, x) in w.iter_mut().enumerate() {
            got[i] = woken(x).await;
        }
        assert_eq!(got, want, "{what}");
        for x in nodes {
            let want = oracle::set_for(&store, &n(x)).await.unwrap();
            assert_eq!(index.set_for(&n(x)), Some(want), "{what}: {x}");
        }
    };
    let other = Scope::Organization { org: n("acme-2") };
    suspension(&store, &other).await;
    expect([false; 3], "an organization with no instance").await;
    suspension(&store, &projects()[1]).await;
    expect([false, true, false], "acme/db").await;
    suspension(&store, &projects()[1]).await;
    expect([false; 3], "acme/db, suspended already").await;
    suspension(&store, &acme()).await;
    expect([true, true, false], "acme").await;
    resume(&store, &projects()[1]).await;
    expect([false, true, false], "acme/db resumed, acme not").await;
    resume(&store, &acme()).await;
    expect([true, true, false], "acme resumed").await;
    // One that refuses changes alone is told to no node.
    suspension_at(&store, &acme(), "changes").await;
    expect([false; 3], "acme, its changes alone").await;
    assert_eq!(told(&index, "n1"), NodeHolds::default());
    suspension(&store, &projects()[1]).await;
    expect([false, true, false], "acme/db stopped under it").await;
    suspension(&store, &acme()).await;
    expect([true, true, false], "acme made to stop").await;
    suspension_at(&store, &acme(), "changes").await;
    expect([true, true, false], "acme, its changes alone again").await;
    assert_eq!(told(&index, "n1"), NodeHolds::default());
    assert!(told(&index, "n2").covers(&projects()[1]), "by its own");
    store.shutdown().await.unwrap();
}

/// A record that does not decode suspends the scope its key names, read at the build or seen
/// later. A node is told only of what is on it, of its organization and of its project alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspension_record_that_does_not_decode_suspensions_its_scope() {
    let (_dir, store) = store().await;
    suspension_with(&store, &acme(), b"not a record".to_vec()).await;
    let index = three_nodes(&store).await;
    let level = HoldLevel::Stopped;
    let org = HeldOrg {
        org: n("acme"),
        level,
    };
    let by_org = NodeHolds {
        orgs: vec![org],
        ..Default::default()
    };
    assert_eq!(told(&index, "n1"), by_org);
    assert_eq!(told(&index, "n2"), by_org);
    assert_eq!(told(&index, "n3"), NodeHolds::default());
    suspension_with(&store, &projects()[0], b"{\"v\":9}".to_vec()).await;
    assert!(index.sync().await);
    let web = HeldProject {
        org: n("acme"),
        project: n("web"),
        level,
    };
    assert_eq!(told(&index, "n1").projects, [web]);
    assert_eq!(told(&index, "n2"), by_org);
    store.shutdown().await.unwrap();
}

/// An instance that does not decode may be on the node it names: that node is told of its
/// project's suspension, so that an older copy it holds is stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_is_told_of_the_suspension_of_an_instance_that_does_not_decode() {
    let (_dir, store) = store().await;
    let index = three_nodes(&store).await;
    suspension(&store, &projects()[0]).await;
    let key = keys::instance(&projects()[0], &n("bad")).unwrap();
    let bad = br#"{"metadata": 7, "status": {"node": "n3"}}"#.to_vec();
    store.put(key, bad, Precondition::None).await.unwrap();
    assert!(index.sync().await);
    assert!(told(&index, "n3").covers(&projects()[0]));
    assert!(!told(&index, "n2").covers(&projects()[0]));
    store.shutdown().await.unwrap();
}

/// What node `n1` is told of `suspensions` suspensions with the longest names, all of what is on it.
fn longest(suspensions: usize) -> Vec<u8> {
    let layout = Layout::new().unwrap();
    let mut rows = vec![(
        keys::node(&n("n1")).unwrap(),
        node_record("n1", node_uid("n1")),
    )];
    for i in 0..suspensions {
        let name = n(&format!("{}{i:05}", "a".repeat(58)));
        assert_eq!(name.as_str().len(), 63, "the longest name");
        let scope = Scope::Project {
            org: name.clone(),
            project: name,
        };
        let vm = keys::instance(&scope, &n("vm")).unwrap();
        rows.push((vm, in_project(&scope, instance("vm", Some("n1"), &[]))));
        rows.push((suspension_key(&scope), b"any".to_vec()));
    }
    let rows = rows
        .into_iter()
        .map(|(k, value)| (k, Versioned { revision: 1, value }))
        .collect();
    let world = World::build(&layout, rows, HashMap::new(), 1);
    world.holds_of(&n("n1")).unwrap()
}

/// The bound on suspensions (owner's decision, #552): that many of the longest entries, all on one
/// node, are one object a node takes, and its message is within what one message may be.
#[test]
fn the_most_suspensions_fit_one_put() {
    use prost::Message as _;
    let json = longest(torngat_seam::holds::MAX_SUSPENSIONS);
    let told: NodeHolds = serde_json::from_slice(&json).unwrap();
    assert_eq!(told.projects.len(), torngat_seam::holds::MAX_SUSPENSIONS);
    let put = torngat_proto::v1::Put {
        kind: torngat_proto::v1::Kind::Holds as i32,
        id: String::new(),
        revision: u64::MAX,
        json,
    };
    let message = torngat_proto::v1::SyncDown {
        seq: u64::MAX,
        msg: Some(torngat_proto::v1::sync_down::Msg::Put(put)),
    };
    let len = message.encoded_len();
    assert!(
        len <= torngat_proto::sync::MAX_OBJECT_BYTES,
        "{len} bytes with its envelope"
    );
}

/// Past the bound (records no route wrote), what cannot be sent is an error in the log that names
/// the node and the kind; the rest of the comparison goes.
#[test]
fn suspensions_too_large_to_send_are_an_error_that_names_the_node() {
    use crate::sync_plan::{Change, Declared, Wanted, plan};
    use torngat_proto::v1::Kind as PKind;
    let json = longest(torngat_seam::holds::MAX_SUSPENSIONS + 500);
    assert!(json.len() > torngat_proto::sync::MAX_OBJECT_BYTES);
    let revision = 5;
    let wanted = BTreeMap::from([
        ((PKind::Holds, String::new()), Wanted { revision, json }),
        (
            (PKind::Instance, "a".to_owned()),
            Wanted {
                revision,
                json: b"{}".to_vec(),
            },
        ),
    ]);
    let plan = plan(&wanted, &[], &Declared::all_kinds(false), 9).unwrap();
    let [Change::Put { kind, .. }] = &plan.messages[..] else {
        panic!("{} messages", plan.messages.len());
    };
    assert_eq!(*kind, PKind::Instance);
    let lines = logged(|| log_faults(&n("n1"), &plan.faults, &Counters::default()));
    assert!(lines.contains("ERROR"), "{lines}");
    for part in ["node=n1", "kind=Holds", "TooLarge"] {
        assert!(lines.contains(part), "{part}: {lines}");
    }
}
