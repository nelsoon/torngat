#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, default_config};

use super::*;

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn at(s: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(s).unwrap()
}

fn new(node: &str) -> NewMember {
    NewMember {
        node: name(node),
        kind: MemberKind::NonVoting,
        address: Some("10.0.0.2:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
    }
}

async fn open(net: &TestNet, dir: &Path, id: NodeId, timeouts: Duration) -> Store {
    let s = Store::open(dir, id, default_config(), net.factory(id))
        .await
        .unwrap()
        .with_timeouts(timeouts, timeouts);
    net.register(id, s.raft().clone());
    s
}

/// One replica, leading, with the first member and the counter as `init` writes them.
async fn one(dir: &Path) -> Store {
    let net = TestNet::default();
    let s = open(&net, dir, 1, torngat_store::READ_TIMEOUT).await;
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    init_first(&s, new("c1"), at(0)).await.unwrap();
    s
}

/// Known answers: only ever added to. A change here is a change of an at-rest format.
#[test]
fn stored_forms_known_answers() {
    let r = Record {
        node: name("n2"),
        kind: MemberKind::NonVoting,
        state: MemberState::Adding,
        address: Some("10.0.0.2:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
        since: at(1_798_761_600),
        keys_sent: None,
    };
    let text = format!(
        r#"{{"version":1,"node":"n2","kind":"non_voting","state":"adding","address":"10.0.0.2:7445","spki_sha256":"{}","since":"2027-01-01T00:00:00Z"}}"#,
        "ab".repeat(32)
    );
    assert_eq!(String::from_utf8(encode(&r).unwrap()).unwrap(), text);
    assert_eq!(decode(text.as_bytes()).unwrap(), r);
    // Without an address (the first member made without one), and an IPv6 address.
    let first = Record {
        node: name("c1"),
        kind: MemberKind::Controller,
        state: MemberState::Voter,
        address: None,
        ..r.clone()
    };
    let text = format!(
        r#"{{"version":1,"node":"c1","kind":"controller","state":"voter","spki_sha256":"{}","since":"2027-01-01T00:00:00Z"}}"#,
        "ab".repeat(32)
    );
    assert_eq!(String::from_utf8(encode(&first).unwrap()).unwrap(), text);
    assert_eq!(decode(text.as_bytes()).unwrap(), first);
    // A controller that was given the keys (added with controller members).
    let given = Record {
        state: MemberState::Learner,
        keys_sent: Some(at(1_798_761_660)),
        ..first.clone()
    };
    let text = format!(
        r#"{{"version":1,"node":"c1","kind":"controller","state":"learner","spki_sha256":"{}","since":"2027-01-01T00:00:00Z","keys_sent":"2027-01-01T00:01:00Z"}}"#,
        "ab".repeat(32)
    );
    assert_eq!(String::from_utf8(encode(&given).unwrap()).unwrap(), text);
    assert_eq!(decode(text.as_bytes()).unwrap(), given);
    let v6 = Record {
        address: Some("[2001:db8::2]:7445".parse().unwrap()),
        state: MemberState::Removed,
        ..r
    };
    let text = String::from_utf8(encode(&v6).unwrap()).unwrap();
    assert!(
        text.contains(r#""address":"[2001:db8::2]:7445""#) && text.contains(r#""state":"removed""#)
    );
    assert_eq!(decode(text.as_bytes()).unwrap(), v6);
    // The counter.
    assert_eq!(
        String::from_utf8(encode_next_id(2).unwrap()).unwrap(),
        r#"{"version":1,"next":2}"#
    );
    assert_eq!(decode_next_id(br#"{"version":1,"next":7}"#), Ok(7));
    // The keys.
    assert_eq!(next_id_key().unwrap().as_str(), "platform/raft/nextid");
    assert_eq!(record_key(12).unwrap().as_str(), "platform/raft/members/12");
}

#[test]
fn other_versions_and_shapes_are_refused() {
    let good = |f: &str, v: &str| {
        let mut m: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&format!(
            r#"{{"version":1,"node":"n2","kind":"non_voting","state":"adding","spki_sha256":"{}","since":"2027-01-01T00:00:00Z"}}"#,
            "ab".repeat(32)
        ))
        .unwrap();
        if v.is_empty() {
            m.remove(f);
        } else {
            m.insert(f.into(), serde_json::from_str(v).unwrap());
        }
        serde_json::to_vec(&m).unwrap()
    };
    assert!(decode(&good("version", "1")).is_ok());
    for (field, value) in [
        ("version", "2"),
        ("version", ""),
        ("node", r#""N2""#),
        ("node", r#""a.b""#),
        ("kind", r#""standby""#),
        ("state", r#""gone""#),
        ("address", r#""10.0.0.2""#),
        ("spki_sha256", r#""AB""#),
        ("spki_sha256", &format!(r#""{}""#, "AB".repeat(32))),
        ("spki_sha256", &format!(r#""{}""#, "ab".repeat(31))),
        ("since", r#""yesterday""#),
        ("keys_sent", r#""yesterday""#),
        ("keys_sent", "1"),
        ("more", "1"),
    ] {
        assert_eq!(
            decode(&good(field, value)),
            Err(FormatError),
            "{field}: {value}"
        );
    }
    for bad in [
        r#"{"version":2,"next":2}"#,
        r#"{"version":1,"next":1}"#,
        r#"{"version":1,"next":0}"#,
        r#"{"version":1,"next":2,"more":1}"#,
        r#"{"next":2}"#,
        "{}",
    ] {
        assert_eq!(decode_next_id(bad.as_bytes()), Err(FormatError), "{bad}");
    }
    // A record with a key that is not a SHA-256 is not written either.
    let mut r = decode(&good("version", "1")).unwrap();
    r.spki_sha256 = "x".into();
    assert_eq!(encode(&r), Err(FormatError));
}

#[test]
fn ids_are_read_only_from_record_keys_in_decimal() {
    let k = |s: &str| Key::try_from(s.to_owned()).unwrap();
    assert_eq!(id_of(&k("platform/raft/members/1")), Some(1));
    assert_eq!(id_of(&k("platform/raft/members/120")), Some(120));
    for other in [
        "platform/raft/members/01",
        "platform/raft/members/0x1",
        "platform/raft/members/1-2",
        "platform/raft/members/99999999999999999999999",
        "platform/raft/nextid",
        "platform/raft/members",
        "platform/raft/members/1/x",
        "platform/nodes/1",
    ] {
        assert_eq!(id_of(&k(other)), None, "{other}");
    }
}

/// `init` takes id 1 and leaves 2; the next member takes 2, the one after 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn init_takes_the_first_id_and_members_take_the_next_ones() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let m = read(&s).await.unwrap();
    assert_eq!(m.counter().unwrap().0, 2);
    let (id, _, r) = m.current(&name("c1")).unwrap().unwrap();
    assert_eq!(
        (id, r.kind, r.state),
        (1, MemberKind::Controller, MemberState::Voter)
    );
    assert_eq!(create(&s, &new("n2"), at(1)).await.unwrap(), 2);
    assert_eq!(create(&s, &new("n3"), at(2)).await.unwrap(), 3);
    assert_eq!(read(&s).await.unwrap().counter().unwrap().0, 4);
    // `init` again finds them: nothing is replaced.
    assert!(init_first(&s, new("other"), at(3)).await.is_err());
    s.shutdown().await.unwrap();
}

/// A store without a counter (made before member records existed) gets no member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_without_a_counter_gets_no_member() {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = open(&net, dir.path(), 1, torngat_store::READ_TIMEOUT).await;
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    assert!(matches!(
        create(&s, &new("n2"), at(1)).await,
        Err(MemberError::NoCounter)
    ));
    assert!(read(&s).await.unwrap().records().next().is_none());
    s.shutdown().await.unwrap();
}

/// A removed record is a tombstone: it never changes again, a new record of its node takes a new
/// id, and nothing in this crate deletes a key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_record_is_never_changed_replaced_or_deleted() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let id = create(&s, &new("n2"), at(1)).await.unwrap();
    // One record that is not removed per node.
    assert!(matches!(
        create(&s, &new("n2"), at(2)).await,
        Err(MemberError::AlreadyMember { id: i, .. }) if i == id
    ));
    // `adding` is only where a record starts.
    assert!(matches!(
        set_state(
            &s,
            id,
            &[MemberState::Removing],
            MemberState::Removed,
            at(2)
        )
        .await,
        Err(MemberError::State {
            state: MemberState::Adding,
            ..
        })
    ));
    set_state(&s, id, &[MemberState::Adding], MemberState::Removing, at(3))
        .await
        .unwrap();
    // Removing still counts as the node's record.
    assert!(matches!(
        create(&s, &new("n2"), at(4)).await,
        Err(MemberError::AlreadyMember { .. })
    ));
    set_state(
        &s,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        at(5),
    )
    .await
    .unwrap();
    let before = s.get(&record_key(id).unwrap()).await.unwrap().unwrap();
    for to in [
        MemberState::Adding,
        MemberState::Learner,
        MemberState::Voter,
        MemberState::Removing,
        MemberState::Removed,
    ] {
        assert!(matches!(
            set_state(&s, id, &[MemberState::Removed], to, at(6)).await,
            Err(MemberError::Removed(i)) if i == id
        ));
    }
    // The node is a member again only under a new id, once that removal is cleared (role
    // removal's gate); the tombstone is as it was.
    let cleared = crate::cleared::Mark::new(crate::cleared::How::Reported, at(7));
    crate::cleared::mark(&s, id, &cleared).await.unwrap();
    let again = create(&s, &new("n2"), at(7)).await.unwrap();
    assert!(again > id);
    let after = s.get(&record_key(id).unwrap()).await.unwrap().unwrap();
    assert_eq!(after, before);
    assert_eq!(decode(&after.value).unwrap().state, MemberState::Removed);
    let m = read(&s).await.unwrap();
    assert_eq!(m.current(&name("n2")).unwrap().unwrap().0, again);
    s.shutdown().await.unwrap();

    // No delete here: a source check of this crate's code (its tests aside).
    let src = include_str!("lib.rs");
    let code = &src[..src.find("#[cfg(test)]").unwrap()];
    assert!(!code.contains(".delete("), "this crate deletes a key");
    assert!(code.contains("Precondition::Absent"));
}

/// A creator that stopped after writing its record and before raising the counter: the next
/// creator raises the counter past that record and takes the id after it.
/// A standby becomes a controller member under the same id, only from `learner` or `ready`, and
/// is then a `learner` (a controller is `ready` only once it holds the keys); never from `adding`,
/// `removing`, a removed record or a controller's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_becomes_a_controller_only_once_it_holds_a_copy() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let id = create(&s, &new("n1"), at(1)).await.unwrap();
    assert!(matches!(
        make_controller(&s, id, at(2), &[]).await,
        Err(MemberError::State { .. })
    ));
    set_state(&s, id, &[MemberState::Adding], MemberState::Learner, at(3))
        .await
        .unwrap();
    set_state(&s, id, &[MemberState::Learner], MemberState::Ready, at(4))
        .await
        .unwrap();
    let r = make_controller(&s, id, at(5), &[]).await.unwrap();
    assert_eq!(
        r,
        Record {
            kind: MemberKind::Controller,
            state: MemberState::Learner,
            since: at(5),
            ..Record {
                node: name("n1"),
                kind: MemberKind::NonVoting,
                state: MemberState::Ready,
                address: new("n1").address,
                spki_sha256: "ab".repeat(32),
                since: at(4),
                keys_sent: None,
            }
        }
    );
    let m = read(&s).await.unwrap();
    assert_eq!(
        m.current(&name("n1"))
            .unwrap()
            .map(|(i, _, r)| (i, r.clone())),
        Some((id, r))
    );
    // A controller's membership is not renewed.
    assert!(matches!(
        renew(&s, &name("n1"), at(6), &[]).await,
        Err(MemberError::Controller(i)) if i == id
    ));
    // A controller already, the first member (a voter), one being removed, a removed one.
    assert!(matches!(
        make_controller(&s, id, at(6), &[]).await,
        Err(MemberError::State { .. })
    ));
    assert!(matches!(
        make_controller(&s, FIRST_ID, at(6), &[]).await,
        Err(MemberError::State { .. })
    ));
    set_state(
        &s,
        id,
        &[MemberState::Learner],
        MemberState::Removing,
        at(7),
    )
    .await
    .unwrap();
    assert!(matches!(
        make_controller(&s, id, at(8), &[]).await,
        Err(MemberError::State { .. })
    ));
    set_state(
        &s,
        id,
        &[MemberState::Removing],
        MemberState::Removed,
        at(9),
    )
    .await
    .unwrap();
    assert!(matches!(
        make_controller(&s, id, at(10), &[]).await,
        Err(MemberError::Removed(_))
    ));
    s.shutdown().await.unwrap();
}

/// The keys are marked given once per record, before they are sent: only on a controller's
/// record that is a `learner`; a second mark, a standby's, a controller still `adding` or one
/// `ready` or removed are refused and leave the record as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_marked_given_once_per_controller_record() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let standby = create(&s, &new("n1"), at(1)).await.unwrap();
    set_state(
        &s,
        standby,
        &[MemberState::Adding],
        MemberState::Learner,
        at(2),
    )
    .await
    .unwrap();
    assert!(matches!(
        mark_keys_sent(&s, standby, at(3)).await,
        Err(MemberError::State { .. })
    ));
    let controller = NewMember {
        kind: MemberKind::Controller,
        ..new("n2")
    };
    let id = create(&s, &controller, at(1)).await.unwrap();
    assert!(matches!(
        mark_keys_sent(&s, id, at(3)).await,
        Err(MemberError::State { .. })
    ));
    set_state(&s, id, &[MemberState::Adding], MemberState::Learner, at(4))
        .await
        .unwrap();
    let r = mark_keys_sent(&s, id, at(5)).await.unwrap();
    assert_eq!(
        (r.kind, r.state, r.keys_sent, r.since),
        (
            MemberKind::Controller,
            MemberState::Learner,
            Some(at(5)),
            at(4)
        )
    );
    let stored = s.get(&record_key(id).unwrap()).await.unwrap().unwrap();
    assert!(matches!(
        mark_keys_sent(&s, id, at(6)).await,
        Err(MemberError::KeysSent(i)) if i == id
    ));
    assert_eq!(
        s.get(&record_key(id).unwrap()).await.unwrap().unwrap(),
        stored
    );
    // A later state keeps the mark.
    let ready = set_state(&s, id, &[MemberState::Learner], MemberState::Ready, at(7))
        .await
        .unwrap();
    assert_eq!(ready.keys_sent, Some(at(5)));
    assert!(matches!(
        mark_keys_sent(&s, id, at(8)).await,
        Err(MemberError::State { .. })
    ));
    s.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_left_at_the_counter_is_stepped_over() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let left = Record {
        node: name("n2"),
        kind: MemberKind::NonVoting,
        state: MemberState::Adding,
        address: None,
        spki_sha256: "cd".repeat(32),
        since: at(1),
        keys_sent: None,
    };
    s.put(
        record_key(2).unwrap(),
        encode(&left).unwrap(),
        Precondition::Absent,
    )
    .await
    .unwrap();
    assert_eq!(create(&s, &new("n3"), at(2)).await.unwrap(), 3);
    // And the one that stopped is the node's record: its node gets no second one.
    assert!(matches!(
        create(&s, &new("n2"), at(3)).await,
        Err(MemberError::AlreadyMember { id: 2, .. })
    ));
    assert_eq!(read(&s).await.unwrap().counter().unwrap().0, 4);
    s.shutdown().await.unwrap();
}

/// A record this version cannot read stops every creation (it could be the node's own), and is
/// shown as unreadable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_record_stops_creation() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    s.put(record_key(2).unwrap(), b"{}".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    assert!(matches!(
        create(&s, &new("n3"), at(2)).await,
        Err(MemberError::Format { .. })
    ));
    assert_eq!(
        read(&s).await.unwrap().unreadable().collect::<Vec<_>>(),
        [2]
    );
    s.shutdown().await.unwrap();
}

/// Many creators at once, on one replica: every id is given once, each node gets one record (the
/// creators of one node: one wins, the others are told its id), and the counter is past them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_creators_never_share_an_id_nor_a_node() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let mut tasks = Vec::new();
    for i in 0..24 {
        let s = s.clone();
        // Twelve nodes of their own, and twelve creators of one shared node.
        let node = if i % 2 == 0 {
            format!("n{i}")
        } else {
            "shared".into()
        };
        tasks.push(tokio::spawn(async move {
            loop {
                match create(&s, &new(&node), at(i)).await {
                    Ok(id) => return (node, id, true),
                    Err(MemberError::AlreadyMember { id, .. }) => return (node, id, false),
                    // So many writers at once that this one lost every round: as a client would.
                    Err(MemberError::Contended) => continue,
                    Err(e) => panic!("{node}: {e}"),
                }
            }
        }));
    }
    let mut won: Vec<(String, NodeId)> = Vec::new();
    let mut shared = BTreeSet::new();
    for t in tasks {
        let (node, id, created) = t.await.unwrap();
        if node == "shared" {
            shared.insert(id);
        }
        if created {
            won.push((node, id));
        }
    }
    check(&read(&s).await.unwrap(), 14);
    assert_eq!(shared.len(), 1, "every creator of one node is told one id");
    let ids: BTreeSet<NodeId> = won.iter().map(|(_, id)| *id).collect();
    assert_eq!(ids.len(), won.len(), "an id given twice: {won:?}");
    assert_eq!(won.iter().filter(|(n, _)| n == "shared").count(), 1);
    s.shutdown().await.unwrap();
}

/// The rules over a whole view: each record's id once (the keys), one record that is not removed
/// per node, `nodes` nodes in all, and the counter past every id.
fn check(m: &Members, nodes: usize) {
    let mut per_node: BTreeMap<Name, usize> = BTreeMap::new();
    for (_, r) in m.records() {
        *per_node.entry(r.node.clone()).or_default() += usize::from(r.is_current());
    }
    assert_eq!(m.unreadable().count(), 0);
    assert_eq!(per_node.len(), nodes, "{per_node:?}");
    assert!(per_node.values().all(|n| *n == 1), "{per_node:?}");
    for n in per_node.keys() {
        m.current(n).unwrap().unwrap();
    }
    let (next, _) = m.counter().unwrap();
    assert!(m.highest().unwrap() < next, "the counter is past every id");
}

/// The leader among `stores`, other than `exclude`.
async fn leader(stores: &[Store], exclude: Option<NodeId>) -> Store {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        for s in stores {
            if Some(s.id()) != exclude
                && s.raft().is_leader()
                && s.raft().current_leader().await == Some(s.id())
            {
                return s.clone();
            }
        }
        assert!(Instant::now() < deadline, "no leader");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// [`leader`], once it has committed a write of its own term: a leader just elected may lose the
/// election's aftermath to another one on a loaded machine, and answer its first write
/// `NotLeader` (#139).
async fn settled_leader(stores: &[Store]) -> Store {
    let key = torngat_store::Key::new("test", ["settled"]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let s = leader(stores, None).await;
        match s.put(key.clone(), b"1".to_vec(), Precondition::None).await {
            Ok(_) => return s,
            Err(e) => assert!(Instant::now() < deadline, "no leader commits a write: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Concurrent creators on three replicas while the leader is cut off and another is elected (half
/// of them start before the cut, half while it lasts, so that some write to the old leader and get
/// no answer): writes whose answer was lost are read back, and the rules hold over the result: no
/// id given twice, one record per node, the counter past every id.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_rules_hold_through_a_leader_change() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(open(&net, d.path(), i as NodeId + 1, Duration::from_secs(1)).await);
    }
    stores[0]
        .initialize((1..=3).map(|id| (id, Node::default())).collect())
        .await
        .unwrap();
    let first = settled_leader(&stores).await;
    init_first(&first, new("c1"), at(0)).await.unwrap();

    let spawn = |i: i64| {
        let stores = stores.clone();
        let node = if i % 3 == 0 {
            "shared".to_owned()
        } else {
            format!("n{i}")
        };
        tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                let s = leader(&stores, None).await;
                match create(&s, &new(&node), at(i)).await {
                    Ok(id) => return (node, id, true),
                    Err(MemberError::AlreadyMember { id, .. }) => return (node, id, false),
                    // No answer, or no longer the leader: the outcome is read back next time.
                    Err(MemberError::Store(_) | MemberError::Contended) => {
                        assert!(Instant::now() < deadline, "{node}: never written");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(e) => panic!("{node}: {e}"),
                }
            }
        })
    };
    let mut tasks: Vec<_> = (0..9).map(spawn).collect();
    // Cut the leader off while they run; more creators come while it is cut off; then it is back.
    tokio::time::sleep(Duration::from_millis(20)).await;
    net.isolate(first.id());
    tasks.extend((9..18).map(spawn));
    let second = leader(&stores, Some(first.id())).await;
    assert_ne!(second.id(), first.id());
    tokio::time::sleep(Duration::from_millis(500)).await;
    net.heal();

    let mut shared = BTreeSet::new();
    let mut won = Vec::new();
    for t in tasks {
        let (node, id, created) = t.await.unwrap();
        if node == "shared" {
            shared.insert(id);
        }
        if created {
            won.push(id);
        }
    }
    let m = read(&leader(&stores, None).await).await.unwrap();
    // 12 nodes of their own, the shared one and the first member.
    check(&m, 14);
    assert_eq!(
        shared.len(),
        1,
        "one record for the shared node: {shared:?}"
    );
    let distinct: BTreeSet<_> = won.iter().collect();
    assert_eq!(distinct.len(), won.len(), "an id given twice: {won:?}");
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// One replica, leading, empty: a store a restore writes into.
async fn empty(dir: &Path) -> Store {
    let net = TestNet::default();
    let s = open(&net, dir, 1, torngat_store::READ_TIMEOUT).await;
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    s
}

/// What the store holds under the records' prefix, key by key (revisions left out: a restore
/// writes the backup's values anew).
async fn raft_values(s: &Store) -> BTreeMap<String, Vec<u8>> {
    s.read_prefixes(&[raft_prefix().unwrap()])
        .await
        .unwrap()
        .0
        .into_iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.value))
        .collect()
}

/// Writes `values` as a restore writes a backup's keys.
async fn write_backup(s: &Store, values: &BTreeMap<String, Vec<u8>>) {
    for (k, v) in values {
        s.put(
            Key::try_from(k.clone()).unwrap(),
            v.clone(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    }
}

/// A restore of a backup of this release: the restored node is a new member, a voter under a new
/// id past every id the backup gave, with its new key, its address kept, and named the first
/// controller; its old record (member 1) is ended, and so is a standby, kept or not, and no other
/// member is made (the running leader's reconciler makes a kept one again); a removed record and
/// one being removed are as the backup has them, and the counter is past the new id, so no id is
/// given again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_makes_the_restored_node_a_new_member_and_ends_the_others() {
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    let gone = create(&old, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        set_state(&old, gone, &[from], to, at(2)).await.unwrap();
    }
    let standby = create(&old, &new("n3"), at(3)).await.unwrap();
    let leaving = create(&old, &new("n5"), at(4)).await.unwrap();
    set_state(
        &old,
        leaving,
        &[MemberState::Adding],
        MemberState::Removing,
        at(5),
    )
    .await
    .unwrap();
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    let key = "ef".repeat(32);
    let keep = BTreeSet::from([name("n3")]);
    let restored = restore(&s, &name("c1"), &key, &"9a".repeat(32), None, &keep, at(10))
        .await
        .unwrap();
    let after = raft_values(&s).await;
    let m = read(&s).await.unwrap();
    let (id, _, first) = m.current(&name("c1")).unwrap().unwrap();
    assert_eq!(id, leaving + 1, "a new id, past every id the backup gave");
    assert_eq!(restored.id, id);
    assert_eq!(
        (first.kind, first.state, &first.spki_sha256, first.since),
        (MemberKind::Controller, MemberState::Voter, &key, at(10))
    );
    assert_eq!(first.address, new("c1").address, "its address is kept");
    assert_eq!(Some(restored.address), first.address);
    assert_eq!(m.first().unwrap(), Some(id), "named the first controller");
    assert_eq!(m.counter().unwrap().0, id + 1);
    // Its old record, member 1, is ended.
    let old_first = decode(&after[record_key(FIRST_ID).unwrap().as_str()]).unwrap();
    assert_eq!(
        (old_first.state, old_first.since),
        (MemberState::Removed, at(10))
    );
    // The tombstone and a member already removing are as in the backup.
    for k in [record_key(gone).unwrap(), record_key(leaving).unwrap()] {
        assert_eq!(after[k.as_str()], backup[k.as_str()], "{k}");
    }
    // The old cluster's non-voting member is ended, kept or not: restore makes no member.
    let old = decode(&after[record_key(standby).unwrap().as_str()]).unwrap();
    assert_eq!((old.state, old.since), (MemberState::Removed, at(10)));
    assert!(m.current(&name("n3")).unwrap().is_none());
    assert_eq!(
        restored.standbys,
        vec![RestoredStandby {
            node: name("n3"),
            old: standby,
            kept: true,
        }]
    );
    // One record more, the restored controller's, and the pin of its member key (#144 S1-3); and
    // since role removal (RR-3), a cleared mark `restore` for each record of the backup (all four
    // had none), none for the restored controller's new record.
    let backup_ids = [FIRST_ID, gone, standby, leaving];
    assert_eq!(after.len(), backup.len() + 2 + backup_ids.len());
    for old_id in backup_ids {
        let mark = m.cleared(old_id).unwrap().unwrap();
        assert_eq!(
            (mark.how, mark.time, mark.by.clone()),
            (crate::cleared::How::Restore, at(10), None)
        );
    }
    assert_eq!(m.cleared(id).unwrap(), None);
    assert_eq!(m.pin(id), Some("9a".repeat(32).as_str()));
    // The next member takes the id after the restored one, never one given before.
    assert_eq!(create(&s, &new("n4"), at(11)).await.unwrap(), id + 1);
    s.shutdown().await.unwrap();
}

/// A standby ended by a restore stays removed, byte for byte, when the restored cluster's backup is
/// restored again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tombstone_made_by_a_restore_stays_as_it_is_when_restored_again() {
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    let lost = create(&old, &new("n2"), at(1)).await.unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Learner),
        (MemberState::Learner, MemberState::Ready),
    ] {
        set_state(&old, lost, &[from], to, at(2)).await.unwrap();
    }
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        None,
        &BTreeSet::from([name("n2")]),
        at(5),
    )
    .await
    .unwrap();
    let m = read(&s).await.unwrap();
    assert!(m.current(&name("n2")).unwrap().is_none());
    // Only the restored controller's id is taken: no standby is made.
    assert_eq!(m.current(&name("c1")).unwrap().unwrap().0, lost + 1);
    assert_eq!(m.counter().unwrap().0, lost + 2, "no other id taken");
    let ended = raft_values(&s).await;
    let k = record_key(lost).unwrap();
    assert_eq!(
        decode(&ended[k.as_str()]).unwrap().state,
        MemberState::Removed
    );
    s.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &ended).await;
    restore(
        &s,
        &name("c1"),
        &"ab".repeat(32),
        &"9a".repeat(32),
        None,
        &BTreeSet::new(),
        at(9),
    )
    .await
    .unwrap();
    assert_eq!(raft_values(&s).await[k.as_str()], ended[k.as_str()]);
    s.shutdown().await.unwrap();
}

/// Every standby is ended, named or not, and reported as kept or not; a name that is not a standby
/// of the backup (a node without a record, one being removed, member 1) refuses the restore before
/// anything is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_keeps_only_the_standbys_named() {
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    let kept = create(&old, &new("n2"), at(1)).await.unwrap();
    let dropped = create(&old, &new("n3"), at(1)).await.unwrap();
    let leaving = create(&old, &new("n4"), at(1)).await.unwrap();
    set_state(
        &old,
        leaving,
        &[MemberState::Adding],
        MemberState::Removing,
        at(2),
    )
    .await
    .unwrap();
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();
    for bad in ["n9", "n4", "c1"] {
        let dir = TempDir::new().unwrap();
        let s = empty(dir.path()).await;
        write_backup(&s, &backup).await;
        let keep = BTreeSet::from([name("n2"), name(bad)]);
        let r = restore(
            &s,
            &name("c1"),
            &"ef".repeat(32),
            &"9a".repeat(32),
            None,
            &keep,
            at(5),
        )
        .await;
        assert!(
            matches!(&r, Err(MemberError::Restore(m)) if m.contains(bad) && m.contains("not a standby")),
            "{bad}: {r:?}"
        );
        let checked = Members::from_rows(backup.iter().map(|(k, v)| {
            (
                Key::try_from(k.clone()).unwrap(),
                Versioned {
                    revision: 0,
                    value: v.clone(),
                },
            )
        }))
        .keepable(&keep, &name("c1"));
        assert!(
            checked.is_err(),
            "{bad}: refused before anything is written too"
        );
        assert_eq!(raft_values(&s).await, backup, "{bad}: nothing written");
        s.shutdown().await.unwrap();
    }
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    let keep = BTreeSet::from([name("n2")]);
    let r = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        None,
        &keep,
        at(5),
    )
    .await
    .unwrap();
    assert_eq!(
        r.standbys,
        vec![
            RestoredStandby {
                node: name("n2"),
                old: kept,
                kept: true,
            },
            RestoredStandby {
                node: name("n3"),
                old: dropped,
                kept: false,
            },
        ]
    );
    let m = read(&s).await.unwrap();
    assert!(
        m.current(&name("n2")).unwrap().is_none(),
        "restore makes no member"
    );
    assert!(
        m.current(&name("n3")).unwrap().is_none(),
        "not kept: no member"
    );
    let after = raft_values(&s).await;
    let k = record_key(leaving).unwrap();
    assert_eq!(
        after[k.as_str()],
        backup[k.as_str()],
        "a record being removed stays as it is"
    );
    s.shutdown().await.unwrap();
}

/// `restore --peer-address`: the restored member 1 takes the address given (a machine with
/// another address), and so does a member 1 made for a backup without records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_takes_the_peer_address_given() {
    let given: SocketAddr = "192.0.2.20:7446".parse().unwrap();
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    let got = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        Some(given),
        &BTreeSet::new(),
        at(10),
    )
    .await
    .unwrap();
    assert_eq!(got.address, given);
    let m = read(&s).await.unwrap();
    assert_eq!(
        m.current(&name("c1")).unwrap().unwrap().2.address,
        Some(given)
    );
    s.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        Some(given),
        &BTreeSet::new(),
        at(1),
    )
    .await
    .unwrap();
    let m = read(&s).await.unwrap();
    assert_eq!(
        m.current(&name("c1")).unwrap().unwrap().2.address,
        Some(given)
    );
    s.shutdown().await.unwrap();
}

/// A restore that would make the restored controller's record without a peer address (none given,
/// and none in the backup: one without records, or whose record of the node has none) is refused
/// before anything is written (Q159): no member could join a controller without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_without_a_peer_address_is_refused() {
    let restore_none = |s: Store| async move {
        let before = raft_values(&s).await;
        let r = restore(
            &s,
            &name("c1"),
            &"ef".repeat(32),
            &"9a".repeat(32),
            None,
            &BTreeSet::new(),
            at(10),
        )
        .await;
        assert!(
            matches!(&r, Err(e) if e.to_string().contains("--peer-address")),
            "{:?}",
            r.as_ref().map(|r| r.id)
        );
        assert_eq!(raft_values(&s).await, before, "nothing written");
        s.shutdown().await.unwrap();
    };
    // A backup without records.
    let dir = TempDir::new().unwrap();
    restore_none(empty(dir.path()).await).await;
    // A backup whose record of the node has no address (made by an earlier release).
    let dir = TempDir::new().unwrap();
    let old = empty(dir.path()).await;
    let mut first = new("c1");
    first.kind = MemberKind::Controller;
    first.address = None;
    init_first(&old, first, at(0)).await.unwrap();
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    restore_none(s).await;
}

/// A member's address is set only while it is `adding`; in any other state it is refused and the
/// record is as it was (member 1 too: `init` gives it one, Q159); an address other members
/// cannot reach is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_changes_only_while_adding() {
    let a: SocketAddr = "192.0.2.5:7445".parse().unwrap();
    let b: SocketAddr = "192.0.2.6:7445".parse().unwrap();
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    init_first(&s, new("c1"), at(0)).await.unwrap();
    // Member 1, a voter: fixed.
    let before = s.get(&record_key(FIRST_ID).unwrap()).await.unwrap();
    assert!(matches!(
        set_address(&s, FIRST_ID, b, &[]).await,
        Err(MemberError::AddressFixed {
            state: MemberState::Voter,
            ..
        })
    ));
    assert_eq!(s.get(&record_key(FIRST_ID).unwrap()).await.unwrap(), before);
    // A member adding: corrected, again and again; once removing, fixed.
    let id = create(&s, &new("n2"), at(1)).await.unwrap();
    assert_eq!(set_address(&s, id, a, &[]).await.unwrap().address, Some(a));
    assert_eq!(set_address(&s, id, b, &[]).await.unwrap().address, Some(b));
    assert!(matches!(
        set_address(&s, id, "127.0.0.1:7445".parse().unwrap(), &[]).await,
        Err(MemberError::BadAddress)
    ));
    set_state(&s, id, &[MemberState::Adding], MemberState::Removing, at(2))
        .await
        .unwrap();
    let before = s.get(&record_key(id).unwrap()).await.unwrap();
    assert!(matches!(
        set_address(&s, id, a, &[]).await,
        Err(MemberError::AddressFixed {
            state: MemberState::Removing,
            ..
        })
    ));
    assert_eq!(s.get(&record_key(id).unwrap()).await.unwrap(), before);
    // A controller's record past `adding` (here being removed): fixed as well.
    let mut controller = new("c2");
    controller.kind = MemberKind::Controller;
    let c2 = create(&s, &controller, at(3)).await.unwrap();
    set_state(&s, c2, &[MemberState::Adding], MemberState::Removing, at(4))
        .await
        .unwrap();
    assert!(matches!(
        set_address(&s, c2, a, &[]).await,
        Err(MemberError::AddressFixed {
            state: MemberState::Removing,
            ..
        })
    ));
    s.shutdown().await.unwrap();
}

/// A backup made before member records existed: the restore makes the counter and member 1, as
/// `init` does, at the peer address given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_of_a_backup_without_records_makes_member_1() {
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        Some("192.0.2.20:7445".parse().unwrap()),
        &BTreeSet::new(),
        at(1),
    )
    .await
    .unwrap();
    let m = read(&s).await.unwrap();
    assert_eq!(m.counter().unwrap().0, 2);
    let (id, _, first) = m.current(&name("c1")).unwrap().unwrap();
    assert_eq!(
        (id, first.address),
        (FIRST_ID, Some("192.0.2.20:7445".parse().unwrap()))
    );
    assert_eq!(first.spki_sha256, "ef".repeat(32));
    s.shutdown().await.unwrap();
}

/// A restore ends the backup's controller members that never voted (`adding`, `learner`,
/// `ready`: `removed`, as standbys are) and never keeps one (a name to keep that is a controller
/// member is refused before anything is written); one being removed is left as it is (the
/// reconciler ends it); the restored node's own record, member 1, is ended too, and it votes under
/// a new id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_ends_controller_members_that_never_voted() {
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    let record = |node: &str, kind, state| {
        encode(&Record {
            node: name(node),
            kind,
            state,
            address: None,
            spki_sha256: "ab".repeat(32),
            since: at(0),
            keys_sent: (kind == MemberKind::Controller).then(|| at(1)),
        })
        .unwrap()
    };
    use MemberKind::*;
    use MemberState::*;
    let mut backup: BTreeMap<String, Vec<u8>> = [
        (1, record("c1", Controller, Voter)),
        (2, record("k2", Controller, Learner)),
        (3, record("k3", Controller, Adding)),
        (4, record("k4", Controller, Ready)),
        (5, record("k5", Controller, Removing)),
    ]
    .into_iter()
    .map(|(id, v)| (record_key(id).unwrap().as_str().to_owned(), v))
    .collect();
    backup.insert(
        next_id_key().unwrap().as_str().to_owned(),
        encode_next_id(6).unwrap(),
    );
    write_backup(&s, &backup).await;
    let keep = BTreeSet::from([name("k2")]);
    let e = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        None,
        &keep,
        at(9),
    )
    .await
    .unwrap_err();
    assert!(
        e.to_string().contains("a controller member is never kept"),
        "{e}"
    );
    assert_eq!(raft_values(&s).await, backup, "nothing written");
    let r = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        Some("192.0.2.20:7445".parse().unwrap()),
        &BTreeSet::new(),
        at(9),
    )
    .await
    .unwrap();
    assert_eq!(
        r.controllers,
        [("k2", 2), ("k3", 3), ("k4", 4)].map(|(n, old)| RestoredController { node: name(n), old })
    );
    assert!(r.standbys.is_empty());
    assert_eq!(
        r.removing_controllers,
        [RestoredController {
            node: name("k5"),
            old: 5
        }]
    );
    let m = read(&s).await.unwrap();
    let state = |id| m.records().find(|(i, _)| *i == id).unwrap().1.state;
    assert_eq!(
        [1, 2, 3, 4, 5, 6].map(state),
        [Removed, Removed, Removed, Removed, Removing, Voter]
    );
    s.shutdown().await.unwrap();
}

/// A state change for a record of one kind: a standby made a controller meanwhile (between the
/// read that planned the change and the change) is left as it is, in the same compare-and-swap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_change_of_a_kind_leaves_a_record_of_another_kind() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let id = create(&s, &new("n1"), at(1)).await.unwrap();
    set_state(&s, id, &[MemberState::Adding], MemberState::Learner, at(2))
        .await
        .unwrap();
    make_controller(&s, id, at(3), &[]).await.unwrap();
    let before = s.get(&record_key(id).unwrap()).await.unwrap();
    for to in [MemberState::Ready, MemberState::Removing] {
        assert!(matches!(
            set_state_of(
                &s,
                id,
                MemberKind::NonVoting,
                &[MemberState::Learner],
                to,
                at(4)
            )
            .await,
            Err(MemberError::State { .. })
        ));
    }
    assert_eq!(s.get(&record_key(id).unwrap()).await.unwrap(), before);
    let r = set_state_of(
        &s,
        id,
        MemberKind::Controller,
        &[MemberState::Learner],
        MemberState::Ready,
        at(5),
    )
    .await
    .unwrap();
    assert_eq!(
        (r.kind, r.state),
        (MemberKind::Controller, MemberState::Ready)
    );
    s.shutdown().await.unwrap();
}

/// Members a restore cannot take are refused, with nothing written: two current records of one
/// node, records without a counter, a record that cannot be read, a first controller's id that
/// cannot be read. (A restore takes any voters, of any node: `a_restore_takes_any_voters_of_any_node`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_refuses_members_it_cannot_take() {
    // Each case with the error it must get, from the restore and from the check made before
    // anything is written alike: no case passes on another one's error.
    let refused =
        async |backup: BTreeMap<String, Vec<u8>>, why: &str, expected: fn(&MemberError) -> bool| {
            let dir = TempDir::new().unwrap();
            let s = empty(dir.path()).await;
            write_backup(&s, &backup).await;
            let r = restore(
                &s,
                &name("c1"),
                &"ef".repeat(32),
                &"9a".repeat(32),
                None,
                &BTreeSet::new(),
                at(9),
            )
            .await;
            assert!(r.as_ref().is_err_and(expected), "{why}: {r:?}");
            let checked = Members::from_rows(backup.iter().map(|(k, v)| {
                (
                    Key::try_from(k.clone()).unwrap(),
                    Versioned {
                        revision: 0,
                        value: v.clone(),
                    },
                )
            }))
            .restorable(&name("c1"))
            .map(|_| ());
            assert!(
                checked.as_ref().is_err_and(expected),
                "{why}: refused before anything is written too: {checked:?}"
            );
            assert_eq!(raft_values(&s).await, backup, "{why}: nothing written");
            s.shutdown().await.unwrap();
        };
    let record = |node: &str, kind, state| {
        encode(&Record {
            node: name(node),
            kind,
            state,
            address: None,
            spki_sha256: "ab".repeat(32),
            since: at(0),
            keys_sent: None,
        })
        .unwrap()
    };
    let backup = |records: &[(NodeId, Vec<u8>)], counter: Option<NodeId>| {
        let mut b: BTreeMap<String, Vec<u8>> = records
            .iter()
            .map(|(id, v)| (record_key(*id).unwrap().as_str().to_owned(), v.clone()))
            .collect();
        if let Some(n) = counter {
            b.insert(
                next_id_key().unwrap().as_str().to_owned(),
                encode_next_id(n).unwrap(),
            );
        }
        b
    };
    use MemberKind::*;
    use MemberState::*;
    refused(
        backup(&[(1, record("c1", Controller, Voter))], None),
        "records without a counter",
        |e| matches!(e, MemberError::Restore(m) if m.contains("no Raft id counter")),
    )
    .await;
    let mut unreadable = backup(&[(1, record("c1", Controller, Voter))], Some(3));
    unreadable.insert(record_key(2).unwrap().as_str().to_owned(), b"{}".to_vec());
    refused(
        unreadable,
        "a record that cannot be read",
        |e| matches!(e, MemberError::Format { key, .. } if key == "platform/raft/members/2"),
    )
    .await;
    let mut first = backup(&[(1, record("c1", Controller, Voter))], Some(2));
    first.insert(
        first_key().unwrap().as_str().to_owned(),
        br#"{"version":2,"id":1}"#.to_vec(),
    );
    refused(
        first,
        "a first controller's id that cannot be read",
        |e| matches!(e, MemberError::Format { key, .. } if key == "platform/raft/first"),
    )
    .await;
    refused(
        backup(
            &[
                (1, record("c1", Controller, Voter)),
                (2, record("n2", NonVoting, Adding)),
                (3, record("n2", NonVoting, Learner)),
            ],
            Some(4),
        ),
        "two current records of one node",
        |e| matches!(e, MemberError::Duplicate(n) if n.as_str() == "n2"),
    )
    .await;
}

/// A restore takes any voters, of any node, and ends every membership: backups that the restore of
/// one controller refused (member 1 of another node, removed, removing or adding, several voting
/// controllers, a backup made on a leader other than member 1) are restored; every current record
/// that is not being removed is `removed`, voters included, the restored node's own whatever its
/// state; a voter of another node being removed is left as it is (the reconciler ends it); the
/// restored node votes alone under a new id, named the first controller, and the counter is past
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_takes_any_voters_of_any_node() {
    use MemberKind::*;
    use MemberState::*;
    let record = |node: &str, kind, state| {
        encode(&Record {
            node: name(node),
            kind,
            state,
            address: None,
            spki_sha256: "ab".repeat(32),
            since: at(0),
            keys_sent: None,
        })
        .unwrap()
    };
    // Each backup: its records, its counter, and the states every record must be in after.
    type Case<'a> = (
        &'a str,
        Vec<(NodeId, &'a str, MemberState)>,
        NodeId,
        Vec<MemberState>,
    );
    let cases: [Case; 6] = [
        (
            "member 1 of another node",
            vec![(1, "other", Voter)],
            2,
            vec![Removed],
        ),
        (
            "member 1 removed",
            vec![(1, "c1", Removed)],
            2,
            vec![Removed],
        ),
        (
            "member 1 removing",
            vec![(1, "c1", Removing)],
            2,
            vec![Removed],
        ),
        ("member 1 adding", vec![(1, "c1", Adding)], 2, vec![Removed]),
        (
            "three voters, restored on the second",
            vec![(1, "c1", Voter), (2, "c2", Voter), (3, "c3", Voter)],
            4,
            vec![Removed, Removed, Removed],
        ),
        (
            "a voter being removed is left to the reconciler",
            vec![(1, "c1", Voter), (2, "c3", Removing), (5, "c2", Learner)],
            4,
            vec![Removed, Removing, Removed],
        ),
    ];
    for (why, records, counter, after) in cases {
        let dir = TempDir::new().unwrap();
        let s = empty(dir.path()).await;
        let mut backup: BTreeMap<String, Vec<u8>> = records
            .iter()
            .map(|(id, n, st)| {
                let key = record_key(*id).unwrap().as_str().to_owned();
                (key, record(n, Controller, *st))
            })
            .collect();
        backup.insert(
            next_id_key().unwrap().as_str().to_owned(),
            encode_next_id(counter).unwrap(),
        );
        write_backup(&s, &backup).await;
        let restored = name(if why.contains("second") { "c2" } else { "c1" });
        let rows = Members::from_rows(backup.iter().map(|(k, v)| {
            let v = Versioned {
                revision: 0,
                value: v.clone(),
            };
            (Key::try_from(k.clone()).unwrap(), v)
        }));
        let checked = rows.restorable(&restored).unwrap();
        let highest = records.iter().map(|(id, _, _)| *id).max().unwrap();
        assert_eq!(checked.id, counter.max(highest + 1), "{why}");
        let r = restore(
            &s,
            &restored,
            &"ef".repeat(32),
            &"9a".repeat(32),
            Some("192.0.2.20:7445".parse().unwrap()),
            &BTreeSet::new(),
            at(9),
        )
        .await
        .unwrap();
        assert_eq!(r.id, checked.id, "{why}: the id the check gave");
        let m = read(&s).await.unwrap();
        for ((id, _, _), want) in records.iter().zip(&after) {
            let got = m.records().find(|(i, _)| i == id).unwrap().1;
            assert_eq!(got.state, *want, "{why}: member {id}");
        }
        let (id, _, me) = m.current(&restored).unwrap().unwrap();
        assert_eq!(
            (id, me.kind, me.state, me.spki_sha256.as_str()),
            (r.id, Controller, Voter, "ef".repeat(32).as_str()),
            "{why}"
        );
        assert_eq!(m.first().unwrap(), Some(r.id), "{why}");
        assert_eq!(m.counter().unwrap().0, r.id + 1, "{why}");
        // Every other controller that was current is listed as ended, none as kept.
        let ended: Vec<NodeId> = r.controllers.iter().map(|c| c.old).collect();
        let expected: Vec<NodeId> = records
            .iter()
            .filter(|(_, n, st)| name(n) != restored && matches!(st, Voter | Learner | Adding))
            .map(|(id, _, _)| *id)
            .collect();
        assert_eq!(ended, expected, "{why}");
        s.shutdown().await.unwrap();
    }
}

/// Known answers: only ever added to. The first controller's id, as `init` and a restore write it.
#[test]
fn the_first_controller_known_answer() {
    assert_eq!(first_key().unwrap().as_str(), "platform/raft/first");
    assert_eq!(
        String::from_utf8(encode_first(7).unwrap()).unwrap(),
        r#"{"version":1,"id":7}"#
    );
    assert_eq!(decode_first(br#"{"version":1,"id":1}"#), Ok(1));
    for bad in [
        &br#"{"version":2,"id":1}"#[..],
        br#"{"version":1,"id":0}"#,
        br#"{"version":1,"id":1,"more":1}"#,
        br#"{"version":1}"#,
    ] {
        assert_eq!(decode_first(bad), Err(FormatError), "{bad:?}");
    }
}

/// `init` names member 1 the first controller, in the same view as the records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn init_names_member_1_the_first_controller() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    assert_eq!(read(&s).await.unwrap().first().unwrap(), Some(FIRST_ID));
    s.shutdown().await.unwrap();
}

/// A voter is taken out of the voters only when another voter remains and the voters that remain
/// have a majority in reach; any voter, member 1 (the first controller) included, whatever the
/// store records as the first controller (the rule does not read it); a voter that does not answer
/// is taken out when the others can.
#[test]
fn a_voter_is_removed_only_when_the_others_keep_a_majority() {
    let voters = |ids: &[NodeId]| ids.iter().copied().collect::<BTreeSet<_>>();
    let all = |_: NodeId| true;
    // The first controller, member 1, is removed as any voter.
    assert_eq!(voter_removal(&voters(&[1, 2]), all, 1), Ok(()));
    assert_eq!(
        voter_removal(&voters(&[1]), all, 1),
        Err(VoterRemoval::Last(1))
    );
    // A store whose only voter is not the first controller.
    assert_eq!(
        voter_removal(&voters(&[2]), all, 2),
        Err(VoterRemoval::Last(2))
    );
    assert_eq!(voter_removal(&voters(&[1, 2]), all, 2), Ok(()));
    let up = |ids: &'static [NodeId]| move |v: NodeId| ids.contains(&v);
    // Three voters, the one removed down: the two others are a majority of two.
    assert_eq!(voter_removal(&voters(&[1, 2, 3]), up(&[1, 3]), 2), Ok(()));
    // Four voters, one of the three that remain down: two of three.
    assert_eq!(
        voter_removal(&voters(&[1, 2, 3, 4]), up(&[1, 3]), 2),
        Ok(())
    );
    // Three voters, another one down: one of the two that remain is not a majority.
    assert_eq!(
        voter_removal(&voters(&[1, 2, 3]), up(&[1, 2]), 2),
        Err(VoterRemoval::NoMajority {
            remaining: 2,
            reachable: 1
        })
    );
    // Four voters, two of the three that remain down.
    assert_eq!(
        voter_removal(&voters(&[1, 2, 3, 4]), up(&[1, 2]), 2),
        Err(VoterRemoval::NoMajority {
            remaining: 3,
            reachable: 1
        })
    );
    // The first controller, the one it would leave down: refused as any voter.
    assert_eq!(
        voter_removal(&voters(&[1, 2, 3]), up(&[1, 2]), 1),
        Err(VoterRemoval::NoMajority {
            remaining: 2,
            reachable: 1
        })
    );
}

mod level_tests {
    use super::*;
    use crate::level::{self, Level, LevelError, Stored};

    fn lv(y: u16, r: u16) -> Level {
        Level::new(y, r).unwrap()
    }

    /// Known answers: only ever added to. A change here is a change of an at-rest format.
    #[test]
    fn the_stored_level_known_answers() {
        assert_eq!(level::key().unwrap().as_str(), "platform/settings/level");
        for (stored, text) in [
            (
                Stored {
                    level: lv(2026, 1),
                    hold: false,
                },
                r#"{"version":1,"year":2026,"release":1,"hold":false}"#,
            ),
            (
                Stored {
                    level: lv(2026, 12),
                    hold: true,
                },
                r#"{"version":1,"year":2026,"release":12,"hold":true}"#,
            ),
        ] {
            assert_eq!(
                String::from_utf8(level::encode(&stored).unwrap()).unwrap(),
                text
            );
            assert_eq!(level::decode(text.as_bytes()).unwrap(), stored);
        }
        assert_eq!(lv(2026, 1).to_string(), "2026.1");
        assert_eq!(lv(5, 12).to_string(), "0005.12");
    }

    /// Literals: a later release raising the peer crate's constant does not move these levels.
    #[test]
    fn a_level_maps_to_a_literal_peer_number() {
        for (year, release) in [(2026, 1), (2026, 9), (2030, 2), (0, 1), (9999, 999)] {
            assert_eq!(level::peer_protocol(lv(year, release)), 1);
        }
    }

    /// Another version, a missing or extra field, a level out of its bounds and anything that is
    /// not that shape are refused, never read as something else.
    #[test]
    fn other_versions_and_shapes_of_the_level_are_refused() {
        for bad in [
            r#"{"version":2,"year":2026,"release":1,"hold":false}"#,
            r#"{"version":0,"year":2026,"release":1,"hold":false}"#,
            r#"{"year":2026,"release":1,"hold":false}"#,
            r#"{"version":1,"year":2026,"release":1}"#,
            r#"{"version":1,"year":2026,"hold":false}"#,
            r#"{"version":1,"year":2026,"release":1,"hold":false,"more":1}"#,
            r#"{"version":1,"year":2026,"release":0,"hold":false}"#,
            r#"{"version":1,"year":2026,"release":1000,"hold":false}"#,
            r#"{"version":1,"year":10000,"release":1,"hold":false}"#,
            r#"{"version":1,"year":-1,"release":1,"hold":false}"#,
            r#"{"version":1,"year":2026,"release":1,"hold":"no"}"#,
            r#"{"version":1,"year":"2026","release":1,"hold":false}"#,
            r#"{"version":1,"year":2026,"release":1,"hold":false} x"#,
            "[]",
            "null",
            "",
        ] {
            assert_eq!(
                level::decode(bad.as_bytes()),
                Err(level::FormatError),
                "{bad}"
            );
        }
        assert!(Level::new(10_000, 1).is_none() && Level::new(2026, 0).is_none());
        assert!(Level::new(2026, 1000).is_none());
        assert!(Level::new(9999, 999).is_some() && Level::new(0, 1).is_some());
        assert!(lv(2026, 12) > lv(2026, 2) && lv(2027, 1) > lv(2026, 999));
    }

    /// Writes are by compare-and-swap and never lower: made once and only by `init`, raised
    /// only above, refused on a stale revision or while held, and a hold keeps the level.
    #[tokio::test]
    async fn the_level_is_made_once_raised_only_and_changed_by_compare_and_swap() {
        let dir = TempDir::new().unwrap();
        let s = one(dir.path()).await;
        assert!(level::read(&s).await.unwrap().is_none());
        assert!(matches!(
            level::set_hold(&s, true, &[]).await,
            Err(LevelError::Missing)
        ));
        level::write_first(&s, lv(2026, 2)).await.unwrap();
        assert!(
            level::write_first(&s, lv(2026, 3)).await.is_err(),
            "made once"
        );
        let (st, rev) = level::read(&s).await.unwrap().unwrap();
        assert_eq!((st.level, st.hold), (lv(2026, 2), false));

        // Not above: nothing written.
        for to in [lv(2026, 2), lv(2026, 1), lv(2025, 9)] {
            assert!(!level::raise(&s, st, rev, to).await.unwrap());
        }
        assert_eq!(level::read(&s).await.unwrap().unwrap(), (st, rev));
        // Above: written; the same revision again is stale.
        assert!(level::raise(&s, st, rev, lv(2026, 3)).await.unwrap());
        assert!(
            !level::raise(&s, st, rev, lv(2026, 4)).await.unwrap(),
            "stale"
        );
        let (now, rev2) = level::read(&s).await.unwrap().unwrap();
        assert_eq!(now.level, lv(2026, 3));

        // Held: kept, not raised; the level stays.
        assert_eq!(
            level::set_hold(&s, true, &[]).await.unwrap().level,
            lv(2026, 3)
        );
        let (held, rev3) = level::read(&s).await.unwrap().unwrap();
        assert!(held.hold && rev3 > rev2);
        assert!(!level::raise(&s, held, rev3, lv(2027, 1)).await.unwrap());
        // Setting what is set writes nothing.
        level::set_hold(&s, true, &[]).await.unwrap();
        assert_eq!(level::read(&s).await.unwrap().unwrap(), (held, rev3));
        level::set_hold(&s, false, &[]).await.unwrap();
        let (open, rev4) = level::read(&s).await.unwrap().unwrap();
        assert_eq!((open.level, open.hold), (lv(2026, 3), false));
        assert!(level::raise(&s, open, rev4, lv(2027, 1)).await.unwrap());

        // A value this version does not read is an error, and nothing is decided from it.
        s.put(level::key().unwrap(), b"{}".to_vec(), Precondition::None)
            .await
            .unwrap();
        assert!(matches!(level::read(&s).await, Err(LevelError::Format(_))));
        assert!(level::set_hold(&s, true, &[]).await.is_err());
        s.shutdown().await.unwrap();
    }
}

mod force_forget;
mod gate;
mod role_removal;

mod recovery_tests {
    use super::*;
    use crate::recovery::*;
    use torngat_store::{LogPosition, StoredVote};

    fn sample() -> Recovery {
        Recovery {
            generation: 1,
            time: at(1_798_761_600),
            id: 1,
            forced: LogPosition {
                term: 7,
                leader: 1,
                index: 42,
            },
            vote_before: StoredVote {
                term: 6,
                node: 2,
                committed: true,
            },
            old_voters: vec![
                OldVoter {
                    id: 2,
                    node: name("c2"),
                    address: Some("10.0.0.2:7445".parse().unwrap()),
                    spki_sha256: "ab".repeat(32),
                    state: OldVoterState::Waiting,
                },
                OldVoter {
                    id: 3,
                    node: name("c3"),
                    address: None,
                    spki_sha256: "cd".repeat(32),
                    state: OldVoterState::Left,
                },
            ],
            state: RecoveryState::Active,
            refused_by: None,
        }
    }

    /// Known answer of the recovery record: only ever added to. A change here is a change of an
    /// at-rest format. Another version, an unknown field or state, generation 0 and a key that is
    /// not a SHA-256 in lowercase hex are refused.
    #[test]
    fn the_recovery_record_known_answer() {
        let text = format!(
            r#"{{"version":1,"generation":1,"time":"2027-01-01T00:00:00Z","id":1,"forced":{{"term":7,"leader":1,"index":42}},"vote_before":{{"term":6,"node":2,"committed":true}},"old_voters":[{{"id":2,"node":"c2","address":"10.0.0.2:7445","spki_sha256":"{}","state":"waiting"}},{{"id":3,"node":"c3","spki_sha256":"{}","state":"left"}}],"state":"active"}}"#,
            "ab".repeat(32),
            "cd".repeat(32)
        );
        assert_eq!(
            String::from_utf8(encode_recovery(&sample()).unwrap()).unwrap(),
            text
        );
        assert_eq!(decode_recovery(text.as_bytes()).unwrap(), sample());
        for bad in [
            text.replace(r#""version":1"#, r#""version":2"#),
            text.replace(r#""state":"active"}"#, r#""state":"active","x":1}"#),
            text.replace(r#""generation":1"#, r#""generation":0"#),
            text.replace(&"ab".repeat(32), &"AB".repeat(32)),
            text.replace(r#""state":"active""#, r#""state":"void""#),
        ] {
            assert!(decode_recovery(bad.as_bytes()).is_err(), "{bad}");
        }
        let mut zero = sample();
        zero.generation = 0;
        assert!(encode_recovery(&zero).is_err());
        assert_eq!(recovery_key().unwrap().as_str(), "platform/raft/recovery");
        // Not a member record: a view of the members leaves it out.
        let m = Members::from_rows([(
            recovery_key().unwrap(),
            Versioned {
                revision: 1,
                value: text.into_bytes(),
            },
        )]);
        assert_eq!(m.records().count() + m.unreadable().count(), 0);
    }

    /// Known answer of a void recovery record (10c, same version 1): the old leader that refused
    /// it is named; a void record without it, or an active one with it, is refused. Only ever
    /// added to.
    #[test]
    fn the_void_recovery_record_known_answer() {
        let text = format!(
            r#"{{"version":1,"generation":1,"time":"2027-01-01T00:00:00Z","id":1,"forced":{{"term":7,"leader":1,"index":42}},"vote_before":{{"term":6,"node":2,"committed":true}},"old_voters":[{{"id":2,"node":"c2","address":"10.0.0.2:7445","spki_sha256":"{}","state":"waiting"}},{{"id":3,"node":"c3","spki_sha256":"{}","state":"left"}}],"state":"void","refused_by":{{"id":2,"node":"c2"}}}}"#,
            "ab".repeat(32),
            "cd".repeat(32)
        );
        let void = Recovery {
            state: RecoveryState::Void,
            refused_by: Some(RefusedBy {
                id: 2,
                node: name("c2"),
                address: None,
            }),
            ..sample()
        };
        assert_eq!(
            String::from_utf8(encode_recovery(&void).unwrap()).unwrap(),
            text
        );
        assert_eq!(decode_recovery(text.as_bytes()).unwrap(), void);
        for bad in [
            text.replace(r#""state":"void""#, r#""state":"active""#),
            text.replace(r#","refused_by":{"id":2,"node":"c2"}"#, ""),
            text.replace(r#""node":"c2"}}"#, r#""node":"c2","x":1}}"#),
        ] {
            assert!(decode_recovery(bad.as_bytes()).is_err(), "{bad}");
        }
        for wrong in [
            Recovery {
                refused_by: None,
                ..void.clone()
            },
            Recovery {
                state: RecoveryState::Active,
                ..void.clone()
            },
        ] {
            assert!(encode_recovery(&wrong).is_err());
        }
    }

    /// A void record refused by a leader that is not an old voter of the record (one an old voter
    /// followed): its address is recorded with it (10c round 1). Known answer, added.
    #[test]
    fn the_void_recovery_record_with_the_refusing_address_known_answer() {
        let text = format!(
            r#"{{"version":1,"generation":1,"time":"2027-01-01T00:00:00Z","id":1,"forced":{{"term":7,"leader":1,"index":42}},"vote_before":{{"term":6,"node":2,"committed":true}},"old_voters":[{{"id":2,"node":"c2","address":"10.0.0.2:7445","spki_sha256":"{}","state":"waiting"}},{{"id":3,"node":"c3","spki_sha256":"{}","state":"left"}}],"state":"void","refused_by":{{"id":9,"node":"c9","address":"10.0.0.9:7445"}}}}"#,
            "ab".repeat(32),
            "cd".repeat(32)
        );
        let void = Recovery {
            state: RecoveryState::Void,
            refused_by: Some(RefusedBy {
                id: 9,
                node: name("c9"),
                address: Some("10.0.0.9:7445".parse().unwrap()),
            }),
            ..sample()
        };
        assert_eq!(
            String::from_utf8(encode_recovery(&void).unwrap()).unwrap(),
            text
        );
        assert_eq!(decode_recovery(text.as_bytes()).unwrap(), void);
        let bad = text.replace(r#""address":"10.0.0.9:7445""#, r#""address":"x""#);
        assert!(decode_recovery(bad.as_bytes()).is_err(), "{bad}");
    }

    /// The record is changed only for its own generation, by compare-and-swap, and only when the
    /// change says it changed it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_recovery_record_is_changed_only_for_its_generation() {
        let dir = TempDir::new().unwrap();
        let s = one(dir.path()).await;
        assert_eq!(update_recovery(&s, 1, |_| true).await.unwrap(), None);
        write_recovery(&s, sample()).await.unwrap();
        let rev = |s: &Store| {
            let s = s.clone();
            async move {
                s.get(&recovery_key().unwrap())
                    .await
                    .unwrap()
                    .unwrap()
                    .revision
            }
        };
        let before = rev(&s).await;
        let other = update_recovery(&s, 2, |r| {
            r.old_voters[0].state = OldVoterState::Left;
            true
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(other, sample(), "another generation: unchanged");
        assert_eq!(
            update_recovery(&s, 1, |_| false).await.unwrap(),
            Some(sample())
        );
        assert_eq!(rev(&s).await, before, "nothing written");
        let left = update_recovery(&s, 1, |r| {
            r.old_voters[0].state = OldVoterState::Left;
            true
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(left.old_voters[0].state, OldVoterState::Left);
        assert_eq!(read_recovery(&s).await.unwrap().unwrap().0, left);
        s.shutdown().await.unwrap();
    }

    /// The recovery record's generation is 1, then one more for each recovery; a stored record
    /// that cannot be read is refused, with nothing written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn each_recovery_record_is_one_generation_up() {
        let dir = TempDir::new().unwrap();
        let s = one(dir.path()).await;
        let first = write_recovery(&s, sample()).await.unwrap();
        assert_eq!(first.generation, 1);
        let mut again = sample();
        again.generation = 9;
        let second = write_recovery(&s, again).await.unwrap();
        assert_eq!(second.generation, 2);
        let stored = s.get(&recovery_key().unwrap()).await.unwrap().unwrap();
        assert_eq!(decode_recovery(&stored.value).unwrap(), second);

        s.put(recovery_key().unwrap(), b"{}".to_vec(), Precondition::None)
            .await
            .unwrap();
        let before = s.get(&recovery_key().unwrap()).await.unwrap().unwrap();
        let r = write_recovery(&s, sample()).await;
        assert!(matches!(r, Err(MemberError::Format { .. })), "{r:?}");
        assert_eq!(
            s.get(&recovery_key().unwrap()).await.unwrap().unwrap(),
            before
        );
        s.shutdown().await.unwrap();
    }

    /// A recovery onto member 1: every other current record is ended, controllers (a voter, one
    /// that never voted) and standbys (kept or not); one being removed and a removed one are left
    /// as they are; member 1's own record is kept byte for byte; it is named the first
    /// controller; the counter goes `ID_GAP` past the highest id, and the next member takes that
    /// id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_recovery_keeps_this_member_and_ends_the_others() {
        let dir = TempDir::new().unwrap();
        let s = one(dir.path()).await;
        let controller = |node: &str| NewMember {
            kind: MemberKind::Controller,
            ..new(node)
        };
        let voter = create(&s, &controller("c2"), at(1)).await.unwrap();
        set_state(&s, voter, &[MemberState::Adding], MemberState::Voter, at(1))
            .await
            .unwrap();
        let learner = create(&s, &controller("c3"), at(1)).await.unwrap();
        let kept = create(&s, &new("s4"), at(1)).await.unwrap();
        let ended = create(&s, &new("s5"), at(1)).await.unwrap();
        let leaving = create(&s, &controller("c6"), at(1)).await.unwrap();
        set_state(
            &s,
            leaving,
            &[MemberState::Adding],
            MemberState::Removing,
            at(1),
        )
        .await
        .unwrap();
        let gone = create(&s, &new("s7"), at(1)).await.unwrap();
        for (from, to) in [
            (MemberState::Adding, MemberState::Removing),
            (MemberState::Removing, MemberState::Removed),
        ] {
            set_state(&s, gone, &[from], to, at(1)).await.unwrap();
        }
        let before = raft_values(&s).await;
        let keep = BTreeSet::from([name("s4")]);

        let r = recover(&s, FIRST_ID, &keep, at(10)).await.unwrap();
        let after = raft_values(&s).await;
        let m = read(&s).await.unwrap();
        let state = |id| m.records().find(|(i, _)| *i == id).unwrap().1.state;
        for id in [voter, learner, kept, ended] {
            assert_eq!(state(id), MemberState::Removed, "member {id}");
        }
        for id in [FIRST_ID, leaving, gone] {
            let k = record_key(id).unwrap();
            assert_eq!(
                after[k.as_str()],
                before[k.as_str()],
                "member {id} kept as it was"
            );
        }
        assert_eq!(m.first().unwrap(), Some(FIRST_ID));
        assert_eq!(r.next, gone + 1 + ID_GAP);
        assert_eq!(m.counter().unwrap().0, r.next);
        assert_eq!(
            r.controllers,
            vec![
                RestoredController {
                    node: name("c2"),
                    old: voter
                },
                RestoredController {
                    node: name("c3"),
                    old: learner
                }
            ]
        );
        assert_eq!(
            r.removing_controllers,
            vec![RestoredController {
                node: name("c6"),
                old: leaving
            }]
        );
        assert_eq!(
            r.standbys,
            vec![
                RestoredStandby {
                    node: name("s4"),
                    old: kept,
                    kept: true
                },
                RestoredStandby {
                    node: name("s5"),
                    old: ended,
                    kept: false
                }
            ]
        );
        // No record more: the recovered controller keeps its own.
        assert_eq!(after.len(), before.len());
        assert_eq!(create(&s, &new("n8"), at(11)).await.unwrap(), r.next);
        s.shutdown().await.unwrap();
    }

    /// What a recovery cannot take is refused before anything is written, on the rows and on the
    /// store alike: a member that is not a controller voter, a standby to keep that is not one,
    /// a record that cannot be read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_recovery_refuses_members_it_cannot_take() {
        let dir = TempDir::new().unwrap();
        let s = one(dir.path()).await;
        let standby = create(&s, &new("s2"), at(1)).await.unwrap();
        let controller = NewMember {
            kind: MemberKind::Controller,
            ..new("c3")
        };
        let controller = create(&s, &controller, at(1)).await.unwrap();
        let cases: Vec<(NodeId, BTreeSet<Name>, &str)> = vec![
            (standby, BTreeSet::new(), "a standby"),
            (controller, BTreeSet::new(), "a controller that never voted"),
            (99, BTreeSet::new(), "a member without a record"),
            (
                FIRST_ID,
                BTreeSet::from([name("c3")]),
                "a controller to keep",
            ),
            (FIRST_ID, BTreeSet::from([name("c1")]), "itself to keep"),
            (
                FIRST_ID,
                BTreeSet::from([name("x9")]),
                "a node not a member",
            ),
        ];
        let check = async |s: &Store, id, keep: &BTreeSet<Name>, why: &str| {
            let before = raft_values(s).await;
            let rows = s.read_prefixes(&[raft_prefix().unwrap()]).await.unwrap().0;
            let checked = Members::from_rows(rows).recoverable(id, keep);
            assert!(checked.is_err(), "{why}: {checked:?}");
            let r = recover(s, id, keep, at(9)).await;
            assert!(r.is_err(), "{why}: {r:?}");
            assert_eq!(raft_values(s).await, before, "{why}: nothing written");
        };
        for (id, keep, why) in &cases {
            check(&s, *id, keep, why).await;
        }
        s.put(record_key(7).unwrap(), b"{}".to_vec(), Precondition::Absent)
            .await
            .unwrap();
        check(
            &s,
            FIRST_ID,
            &BTreeSet::new(),
            "a record that cannot be read",
        )
        .await;
        s.shutdown().await.unwrap();
    }
}
/// Known answers: only ever added to. The peer key pinned for a member (#144, S1-3), its key and
/// what is refused.
#[test]
fn the_peer_key_pin_known_answer() {
    assert_eq!(pin_key(12).unwrap().as_str(), "platform/raft/peerkeys/12");
    let text = format!(r#"{{"version":1,"spki_sha256":"{}"}}"#, "ab".repeat(32));
    assert_eq!(
        String::from_utf8(peerkeys::encode_pin(&"ab".repeat(32)).unwrap()).unwrap(),
        text
    );
    assert_eq!(peerkeys::decode_pin(text.as_bytes()), Ok("ab".repeat(32)));
    for bad in [
        format!(r#"{{"version":2,"spki_sha256":"{}"}}"#, "ab".repeat(32)),
        format!(r#"{{"version":1,"spki_sha256":"{}"}}"#, "AB".repeat(32)),
        format!(r#"{{"version":1,"spki_sha256":"{}"}}"#, "ab".repeat(31)),
        format!(
            r#"{{"version":1,"spki_sha256":"{}","more":1}}"#,
            "ab".repeat(32)
        ),
        r#"{"version":1}"#.to_owned(),
    ] {
        assert_eq!(
            peerkeys::decode_pin(bad.as_bytes()),
            Err(FormatError),
            "{bad}"
        );
    }
    assert_eq!(peerkeys::encode_pin("ab"), Err(FormatError));
    for (key, id) in [
        ("platform/raft/peerkeys/7", Some(7)),
        ("platform/raft/peerkeys/07", None),
        ("platform/raft/peerkeys/7/x", None),
        ("platform/raft/members/7", None),
    ] {
        assert_eq!(
            peerkeys::pin_id_of(&Key::try_from(key.to_owned()).unwrap()),
            id,
            "{key}"
        );
    }
}

/// A pin is written once: the same key is taken again, another is refused and leaves the pin as
/// it was, byte for byte (#144 N2: the leader never signs another key for that id).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pin_is_written_once_and_takes_no_other_key() {
    let dir = TempDir::new().unwrap();
    let s = one(dir.path()).await;
    let k = pin_key(2).unwrap();
    assert!(s.get(&k).await.unwrap().is_none());
    pin(&s, 2, &"cd".repeat(32)).await.unwrap();
    let first = s.get(&k).await.unwrap().unwrap();
    // The same key again (an answer that was lost): taken, nothing written.
    pin(&s, 2, &"cd".repeat(32)).await.unwrap();
    assert_eq!(s.get(&k).await.unwrap().unwrap().revision, first.revision);
    assert!(matches!(
        pin(&s, 2, &"ef".repeat(32)).await,
        Err(MemberError::OtherKey(2))
    ));
    let after = s.get(&k).await.unwrap().unwrap();
    assert_eq!((after.revision, after.value), (first.revision, first.value));
    // One view of the members reads it; a member without one has none.
    let m = read(&s).await.unwrap();
    assert_eq!(m.pin(2), Some("cd".repeat(32).as_str()));
    assert_eq!(m.pin(1), None);
    // A pin that does not decode gives no key; a pin is never written over it.
    s.put(pin_key(3).unwrap(), b"{}".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    assert_eq!(read(&s).await.unwrap().pin(3), None);
    assert!(matches!(
        pin(&s, 3, &"cd".repeat(32)).await,
        Err(MemberError::Format { .. })
    ));
    s.shutdown().await.unwrap();
}

/// A restore pins the restored controller's member key under its new id, with its record; the
/// backup's pins stay as they are, for ids whose records are all ended (B3, #144).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_pins_the_restored_controller_and_keeps_the_ended_pins() {
    let dir = TempDir::new().unwrap();
    let old = one(dir.path()).await;
    pin(&old, 1, &"11".repeat(32)).await.unwrap();
    let n2 = create(&old, &new("n2"), at(1)).await.unwrap();
    pin(&old, n2, &"22".repeat(32)).await.unwrap();
    let backup = raft_values(&old).await;
    old.shutdown().await.unwrap();

    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    write_backup(&s, &backup).await;
    let restored = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        None,
        &BTreeSet::new(),
        at(5),
    )
    .await
    .unwrap();
    let m = read(&s).await.unwrap();
    assert_eq!(m.pin(restored.id), Some("9a".repeat(32).as_str()));
    let values = raft_values(&s).await;
    for id in [1, n2] {
        let k = pin_key(id).unwrap();
        assert_eq!(
            values[k.as_str()],
            backup[k.as_str()],
            "pin {id} as the backup has it"
        );
        let (_, r) = m.records().find(|(i, _)| *i == id).unwrap();
        assert_eq!(r.state, MemberState::Removed, "member {id} ended");
    }
    s.shutdown().await.unwrap();

    // A backup made before member records existed: member 1 and its pin.
    let dir = TempDir::new().unwrap();
    let s = empty(dir.path()).await;
    let restored = restore(
        &s,
        &name("c1"),
        &"ef".repeat(32),
        &"9a".repeat(32),
        Some("192.0.2.20:7445".parse().unwrap()),
        &BTreeSet::new(),
        at(5),
    )
    .await
    .unwrap();
    assert_eq!(restored.id, FIRST_ID);
    assert_eq!(
        read(&s).await.unwrap().pin(FIRST_ID),
        Some("9a".repeat(32).as_str())
    );
    s.shutdown().await.unwrap();
}

/// #144 S2-3c: every member error is sorted by both lists, [`MemberError::is_refusal`] (an
/// operation's refusal) and [`MemberError::renewal_refusal`] (what a renewal says it cannot be
/// renewed for), and the second is part of the first. The match below has no wildcard: a new
/// variant does not build until it is sorted here as well.
#[test]
fn every_member_error_is_sorted_as_a_refusal_or_not() {
    use torngat_api::node::Role;
    let key_error = torngat_store::Key::new("platform", ["a/b"]).unwrap_err();
    let (id, node) = (2, name("n1"));
    let all = [
        MemberError::AlreadyMember {
            node: node.clone(),
            id,
        },
        MemberError::NoCounter,
        MemberError::NoRecord(id),
        MemberError::Removed(id),
        MemberError::State {
            id,
            state: MemberState::Adding,
        },
        MemberError::Format {
            key: "k".into(),
            error: FormatError,
        },
        MemberError::Duplicate(node.clone()),
        MemberError::ProofMoved,
        MemberError::Contended,
        MemberError::AddressFixed {
            id,
            state: MemberState::Ready,
        },
        MemberError::BadAddress,
        MemberError::NoPeerAddress,
        MemberError::Restore("r".into()),
        MemberError::Recover("r".into()),
        MemberError::NotMember(node.clone()),
        MemberError::Controller(id),
        MemberError::KeysSent(id),
        MemberError::OtherKey(id),
        MemberError::Removal(removal::NotAStep { key: "k".into() }),
        MemberError::BadForm {
            what: Form::ClearedMark,
            key: "k".into(),
        },
        MemberError::NotEnded {
            id,
            state: MemberState::Ready,
        },
        MemberError::NotCleared {
            node: node.clone(),
            id,
        },
        MemberError::OtherNode {
            node: node.clone(),
            id,
        },
        MemberError::OtherRole {
            id,
            kind: MemberKind::NonVoting,
            role: Role::Controller,
        },
        MemberError::StillMember {
            node: node.clone(),
            id,
        },
        MemberError::ReportAhead {
            node: node.clone(),
            reported: at(400),
            now: at(0),
        },
        MemberError::AlreadyEnded {
            id,
            how: cleared::How::Forced,
            time: at(0),
        },
        MemberError::NoRemovalRecord("storage".into()),
        MemberError::Key(key_error),
        MemberError::Store(torngat_store::StoreError::Unavailable),
    ];
    let kinds: BTreeSet<String> = all
        .iter()
        .map(|e| format!("{:?}", std::mem::discriminant(e)))
        .collect();
    assert_eq!(kinds.len(), all.len(), "one value of each variant");
    for e in &all {
        // (an operation's refusal, a renewal's refusal)
        let sorted = match e {
            MemberError::NoCounter
            | MemberError::Contended
            | MemberError::AddressFixed { .. }
            | MemberError::BadAddress
            | MemberError::NotMember(_)
            | MemberError::Controller(_)
            | MemberError::State { .. }
            | MemberError::NotCleared { .. }
            | MemberError::BadForm { .. }
            | MemberError::NotEnded { .. }
            | MemberError::OtherNode { .. }
            | MemberError::OtherRole { .. }
            | MemberError::StillMember { .. }
            | MemberError::ReportAhead { .. }
            | MemberError::AlreadyEnded { .. } => (true, true),
            MemberError::AlreadyMember { .. }
            | MemberError::NoRecord(_)
            | MemberError::Removed(_)
            | MemberError::KeysSent(_)
            | MemberError::OtherKey(_)
            | MemberError::Removal(_)
            | MemberError::NoRemovalRecord(_) => (true, false),
            MemberError::Format { .. }
            | MemberError::Duplicate(_)
            | MemberError::NoPeerAddress
            | MemberError::Restore(_)
            | MemberError::Recover(_)
            | MemberError::Key(_)
            | MemberError::ProofMoved
            | MemberError::Store(_) => (false, false),
        };
        assert_eq!((e.is_refusal(), e.renewal_refusal()), sorted, "{e:?}");
        assert!(!e.renewal_refusal() || e.is_refusal(), "{e:?}");
    }
}
