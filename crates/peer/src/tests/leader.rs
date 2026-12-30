//! A member that was away asks the voters it knows which leader they follow (#141,
//! [`crate::leader`]): the count of a round (a table, without sockets), the introduction's rules
//! on a replica with stored records, the gate and the source filter while one is held, a snapshot
//! transfer that outlives it, and the call between members on loopback sockets.

use std::time::Instant;

use futures::StreamExt;
use openraft::alias::VoteOf;
use openraft::raft::AppendEntriesRequest;
use sha2::Digest;
use tonic::{Code, Request};
use torngat_api::node::{MemberKind, MemberState};
use torngat_proto::peer::v1::replication_client::ReplicationClient;
use torngat_proto::peer::v1::snapshot_client::SnapshotClient;
use torngat_proto::peer::v1::{LeaderReply, RaftRequest, SnapshotChunk};
use torngat_store::{Precondition, TypeConfig};

use super::sockets::{get, head, peer_config, until};
use super::*;
use crate::Form;
use crate::Wired;
use crate::auth::{Call, Caller, Refusal};
use crate::leader::{Introductions, Named, Said, Taken, askable, count, screen};
use crate::members::{LeftOut, Records, Roster};
use crate::recovered::Recorded;

fn hex(id: NodeId) -> String {
    format!("{:02x}", id as u8).repeat(32)
}

fn at(id: NodeId) -> Recorded {
    Recorded {
        node: name(&format!("m{id}")),
        address: SocketAddr::new(ip(id as u8), 7445),
        spki_sha256: hex(id),
    }
}

fn named(id: NodeId) -> Named {
    Named { id, at: at(id) }
}

fn follows(id: NodeId) -> Said {
    Said::Follows(named(id))
}

fn record(id: NodeId, kind: Kind) -> Member {
    Member {
        kind,
        ..at(id).member(id)
    }
}

fn controllers(ids: &[NodeId]) -> Vec<Member> {
    ids.iter().map(|i| record(*i, Kind::Controller)).collect()
}

/// The voter ids `1..=n`.
fn voters(n: u64) -> Vec<NodeId> {
    (1..=n).collect()
}

/// Q259 a, Q269 a (spec §4.3's table): the total is the voters of the committed membership, the
/// asker included when it votes and never among the answers; more than half of it must name the
/// same leader. A standby's total is the voters it knows. A voter that cannot be asked still
/// counts in the total; `LEADS` counts for its sender, at the asker's own record of it; `NONE`
/// counts for no one; a voter counts once; an answer of a member that is not a voter here counts
/// for no one.
#[test]
fn a_leader_is_agreed_only_by_a_majority_of_the_known_voters() {
    let records = controllers(&[1, 2, 3, 4, 5]);
    let f9 =
        |ids: &[NodeId]| -> Vec<(NodeId, Said)> { ids.iter().map(|i| (*i, follows(9))).collect() };
    // (voters, asker, answers, needed, agreed)
    type Row = (Vec<NodeId>, NodeId, Vec<(NodeId, Said)>, usize, bool);
    let rows: Vec<Row> = vec![
        // Itself alone: no one to ask, no agreement.
        (voters(1), 1, vec![], 1, false),
        // Two: never (the other alone could not have added a controller).
        (voters(2), 1, f9(&[2]), 2, false),
        // Three: both others.
        (voters(3), 1, f9(&[2, 3]), 2, true),
        (voters(3), 1, f9(&[2]), 2, false),
        // Four: all three others.
        (voters(4), 1, f9(&[2, 3, 4]), 3, true),
        (voters(4), 1, f9(&[2, 3]), 3, false),
        // Five: three of the four others.
        (voters(5), 1, f9(&[2, 3, 5]), 3, true),
        (voters(5), 1, f9(&[2, 3]), 3, false),
        // A standby (7) that knows three voters: any two of them.
        (voters(3), 7, f9(&[1, 3]), 2, true),
        (voters(3), 7, f9(&[2]), 2, false),
    ];
    for (i, (v, own, answers, needed, agreed)) in rows.into_iter().enumerate() {
        let t = count(&v, own, &answers, &records);
        assert_eq!((t.total, t.needed), (v.len(), needed), "row {i}");
        assert_eq!(t.agreed.is_some(), agreed, "row {i}: {t:?}");
        if agreed {
            assert_eq!(t.agreed, Some(named(9)), "row {i}");
        }
    }
    // The asker's own answer (it has no leader) never counts.
    let t = count(&voters(3), 1, &[(1, follows(9)), (2, follows(9))], &records);
    assert_eq!((t.agreed, t.answered), (None, 1));
    // An answer from a member that is not a voter here counts for no one.
    let t = count(&voters(3), 1, &[(2, follows(9)), (8, follows(9))], &records);
    assert_eq!((t.agreed, t.answered), (None, 1));
    // A voter counts once.
    let t = count(&voters(3), 1, &[(2, follows(9)), (2, follows(9))], &records);
    assert_eq!((t.agreed, t.answered), (None, 1));
    // `NONE` counts for no one, and is an answer.
    let t = count(&voters(3), 1, &[(2, Said::None), (3, follows(9))], &records);
    assert_eq!((t.agreed, t.answered, t.no_leader), (None, 2, false));
    // `LEADS` counts for its sender, at the asker's own record of it.
    let t = count(
        &voters(3),
        1,
        &[(2, Said::Leads), (3, follows(2))],
        &records,
    );
    assert_eq!(t.agreed, Some(named(2)));
    // ... and for no one when the asker's record of it is removed, a standby's, or missing.
    for held in [
        vec![Member {
            removed: true,
            ..record(2, Kind::Controller)
        }],
        vec![record(2, Kind::Standby)],
        vec![],
    ] {
        let t = count(&voters(3), 1, &[(2, Said::Leads), (3, follows(2))], &held);
        assert_eq!(t.agreed, None, "{held:?}");
    }
    // Every answer `NONE`, whatever their number (Q273 b): the voters it reaches have no leader.
    // Not with no answer, nor when one names a leader.
    let t = count(&voters(3), 1, &[(2, Said::None), (3, Said::None)], &records);
    assert!(t.no_leader && t.agreed.is_none());
    let t = count(&voters(3), 1, &[(2, Said::None)], &records);
    assert!(t.no_leader);
    let t = count(&voters(3), 1, &[], &records);
    assert!(!t.no_leader);
    let t = count(&voters(3), 1, &[(2, Said::None), (3, follows(9))], &records);
    assert!(!t.no_leader);
    // Four voters (as a joint membership of {1, 2, 3} and {1, 2, 3, 4} counts them): two of the
    // three others are not enough.
    let t = count(&[1, 2, 3, 4], 1, &f9(&[2, 3]), &records);
    assert_eq!((t.needed, t.agreed), (3, None));
}

/// A round counts both sets of a joint membership, each voter once (openraft's own `Membership`,
/// as the committed one gives it): during an addition, the incoming set.
#[test]
fn a_round_counts_both_sets_of_a_joint_membership() {
    let joint = openraft::Membership::<NodeId, Node>::new_with_defaults(
        vec![
            std::collections::BTreeSet::from([1, 2, 3]),
            std::collections::BTreeSet::from([1, 2, 3, 4, 5]),
        ],
        [6],
    );
    assert_eq!(crate::leader::voters_of(&joint), vec![1, 2, 3, 4, 5]);
    let records = controllers(&[1, 2, 3, 4, 5]);
    let f9 =
        |ids: &[NodeId]| -> Vec<(NodeId, Said)> { ids.iter().map(|i| (*i, follows(9))).collect() };
    let t = count(&crate::leader::voters_of(&joint), 1, &f9(&[4, 5]), &records);
    assert_eq!((t.total, t.needed, t.agreed), (5, 3, None));
    let t = count(
        &crate::leader::voters_of(&joint),
        1,
        &f9(&[2, 4, 5]),
        &records,
    );
    assert_eq!(t.agreed, Some(named(9)));
    let removal = openraft::Membership::<NodeId, Node>::new_with_defaults(
        vec![
            std::collections::BTreeSet::from([1, 2, 3, 4]),
            std::collections::BTreeSet::from([1, 2, 3]),
        ],
        [],
    );
    assert_eq!(crate::leader::voters_of(&removal), vec![1, 2, 3, 4]);
}

/// The owner's two cases: one voter alone names no leader, whether the other is silent or names
/// another; nor does a member that is no longer a voter here (removed without the asker knowing).
#[test]
fn one_voter_alone_names_no_leader() {
    let records = controllers(&[1, 2, 3]);
    for answers in [
        vec![(2, follows(9))],
        vec![(2, follows(9)), (3, follows(10))],
        vec![(2, follows(9)), (3, Said::None)],
        vec![(2, follows(9)), (4, follows(9))],
    ] {
        let t = count(&voters(3), 1, &answers, &records);
        assert_eq!(t.agreed, None, "{answers:?}");
    }
}

/// Two answers are one leader only when its id, node, address and key are all the same: another
/// of any one is another leader for the count, and the id is reported as disagreeing. An answer
/// that names the asker itself, or its own sender, is dropped as malformed.
#[test]
fn voters_that_disagree_agree_on_no_one() {
    let records = controllers(&[1, 2, 3]);
    let other = |change: fn(&mut Recorded)| {
        let mut n = named(9);
        change(&mut n.at);
        Said::Follows(n)
    };
    for changed in [
        other(|a| a.spki_sha256 = hex(8)),
        other(|a| a.address = SocketAddr::new(ip(8), 7445)),
        other(|a| a.node = name("m8")),
    ] {
        let t = count(
            &voters(3),
            1,
            &[(2, follows(9)), (3, changed.clone())],
            &records,
        );
        assert_eq!(t.agreed, None, "{changed:?}");
        assert_eq!(t.disagreeing, vec![9], "{changed:?}");
    }
    // Naming the asker, or its own sender.
    let t = count(&voters(3), 1, &[(2, follows(1)), (3, follows(1))], &records);
    assert_eq!((t.agreed, t.answered), (None, 0));
    let t = count(&voters(3), 1, &[(2, follows(2)), (3, follows(2))], &records);
    assert_eq!((t.agreed, t.answered), (None, 1));
}

/// Who a round asks, before any dial: each voter of the committed membership other than itself
/// whose record here is a controller's and not removed. Never itself, a learner (not a voter), a
/// voter whose record is a standby's or removed, or one with no record here.
#[test]
fn a_round_asks_only_the_voters_it_holds_as_controllers() {
    let mut records = controllers(&[1, 2, 5, 7]);
    records.push(record(3, Kind::Standby));
    records.push(Member {
        removed: true,
        ..record(4, Kind::Controller)
    });
    // 7 is a learner: in the records, not among the voters.
    let asked: Vec<NodeId> = askable(&[1, 2, 3, 4, 5, 6], 1, &records)
        .iter()
        .map(|m| m.id)
        .collect();
    assert_eq!(asked, vec![2, 5]);
    assert_eq!(askable(&[1], 1, &records), Vec::<Member>::new());
}

/// An answer counts only with this cluster's envelope, from the voter asked, to this member, in
/// the protocol sent, with the request's nonce, and whole.
#[test]
fn an_answer_is_taken_only_for_the_request_it_answers() {
    let c = Cluster::new();
    let d = Dialer::new(
        1,
        c.uid,
        c.ca.cert_der(),
        Cred::new(&c.ca, "m1", OffsetDateTime::now_utc()).cert(&c.ca),
        StaticRoster::new(Vec::new()),
    );
    let nonce = [7u8; 16];
    let good = LeaderReply {
        envelope: Some(envelope(&c.uid, 2, 1)),
        nonce: nonce.to_vec(),
        ..crate::leader::to_wire(follows(9))
    };
    assert_eq!(
        d.accept_leader(2, PEER_PROTOCOL, &nonce, &good),
        Ok(follows(9))
    );
    let bad = |change: fn(&mut LeaderReply)| {
        let mut r = good.clone();
        change(&mut r);
        d.accept_leader(2, PEER_PROTOCOL, &nonce, &r)
    };
    for change in [
        (|r: &mut LeaderReply| r.nonce = vec![8; 16]) as fn(&mut LeaderReply),
        |r| r.envelope.as_mut().unwrap().cluster_uid = vec![0; 16],
        |r| r.envelope.as_mut().unwrap().from_id = 3,
        |r| r.envelope.as_mut().unwrap().to_id = 3,
        |r| r.envelope = None,
        |r| r.leader_spki_sha256 = "AB".repeat(32),
        |r| r.leader_id = 0,
        |r| r.answer = 0,
    ] {
        assert!(bad(change).is_err());
    }
}

// ---------- a replica with stored records ----------

fn new_member(cred: &Cred, k: u8) -> torngat_members::NewMember {
    torngat_members::NewMember {
        node: cred.node.clone(),
        kind: MemberKind::Controller,
        address: Some(SocketAddr::new(ip(k), 7445)),
        spki_sha256: cred.spki(),
    }
}

fn stored(cred: &Cred, k: u8, state: MemberState) -> torngat_members::Record {
    torngat_members::Record {
        node: cred.node.clone(),
        kind: MemberKind::Controller,
        state,
        address: Some(SocketAddr::new(ip(k), 7445)),
        spki_sha256: cred.spki(),
        since: OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    }
}

/// A replica on the peer transport (member 1, its only voter) whose records hold member 1, a
/// controller 2, a controller 3 `removed` and a controller 4 `removing` (each pinned), with the
/// id counter at 8 (ids 5 to 7 went to members whose records this replica never held).
struct Replica {
    wired: Wired,
    creds: BTreeMap<NodeId, Cred>,
    _dir: TempDir,
}

async fn replica(c: &Cluster) -> Replica {
    let now = OffsetDateTime::now_utc();
    let creds: BTreeMap<NodeId, Cred> = (1..=4)
        .map(|i| (i, Cred::new(&c.ca, &format!("m{i}"), now)))
        .collect();
    let dir = TempDir::new().unwrap();
    let wired = Wired::open(
        dir.path(),
        1,
        c.uid,
        c.ca.cert_der(),
        creds[&1].cert(&c.ca),
        torngat_store::default_config(),
    )
    .await
    .unwrap();
    let s = wired.store.clone();
    lead_alone(&s).await;
    torngat_members::init_first(&s, new_member(&creds[&1], 1), now)
        .await
        .unwrap();
    for (id, state) in [
        (2, MemberState::Voter),
        (3, MemberState::Removed),
        (4, MemberState::Removing),
    ] {
        s.put(
            torngat_members::record_key(id).unwrap(),
            torngat_members::encode(&stored(&creds[&id], id as u8, state)).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    }
    for (id, cred) in &creds {
        torngat_members::pin(&s, *id, &cred.spki()).await.unwrap();
    }
    let last = s
        .put(
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(8).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    applied(&s, last).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !wired.roster.members().is_some_and(|m| m.len() == 4) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the records never showed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Replica {
        wired,
        creds,
        _dir: dir,
    }
}

impl Replica {
    fn rows(&self) -> torngat_store::Rows {
        self.wired
            .store
            .local_view(&[torngat_members::raft_prefix().unwrap()])
            .unwrap()
            .into_stale_rows()
    }

    /// Writes member `id`'s record (a controller of `cred`'s node at `127.0.0.<id>`, in `state`),
    /// pinned with `cred`'s key when `pinned`, and waits until the stored roster shows it so.
    async fn put_record(&self, id: NodeId, cred: &Cred, state: MemberState, pinned: bool) {
        let s = &self.wired.store;
        s.put(
            torngat_members::record_key(id).unwrap(),
            torngat_members::encode(&stored(cred, id as u8, state)).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
        if pinned {
            torngat_members::pin(s, id, &cred.spki()).await.unwrap();
        }
        let removed = state == MemberState::Removed;
        let pin = if pinned { cred.spki() } else { String::new() };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !self.wired.roster.members().is_some_and(|m| {
            m.by_id(id)
                .is_some_and(|m| m.removed == removed && m.spki_sha256 == pin)
        }) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "record {id} never showed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// A leader named by `cred` under id `id`, at `127.0.0.<k>`.
fn named_by(id: NodeId, cred: &Cred, k: u8) -> Named {
    Named {
        id,
        at: Recorded {
            node: cred.node.clone(),
            address: SocketAddr::new(ip(k), 7445),
            spki_sha256: cred.spki(),
        },
    }
}

/// An agreed leader never overrides a record: dropped for an id with a record here (current,
/// `removing`, removed), for an id below the id counter, for a key pinned for any record (removed
/// or not), and while a record or the counter cannot be read. A new id at or past the counter,
/// with a key pinned for no one, passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_introduction_never_overrides_a_record() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let d = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
    screen(&named_by(9, &d, 9), r.rows()).unwrap();
    screen(&named_by(8, &d, 9), r.rows()).unwrap();
    for id in [1, 2, 3, 4] {
        assert!(screen(&named_by(id, &d, 9), r.rows()).is_err(), "{id}");
    }
    for id in [5, 6, 7] {
        assert!(
            screen(&named_by(id, &d, 9), r.rows()).is_err(),
            "{id}: below the counter"
        );
    }
    for id in [1, 2, 3, 4] {
        assert!(
            screen(&named_by(9, &r.creds[&id], 9), r.rows()).is_err(),
            "the key of {id}"
        );
    }
    // A record that cannot be read, then no counter.
    let counter = torngat_members::next_id_key().unwrap();
    let mut rows = r.rows();
    let not_a_record = rows.iter().find(|(k, _)| *k == counter).unwrap().1.clone();
    rows.insert(0, (torngat_members::record_key(10).unwrap(), not_a_record));
    assert!(screen(&named_by(9, &d, 9), rows).is_err(), "unreadable");
    let rows: torngat_store::Rows = r
        .rows()
        .into_iter()
        .filter(|(k, _)| *k != counter)
        .collect();
    assert!(screen(&named_by(9, &d, 9), rows).is_err(), "no counter");

    // On the replica: a leader its records take (a controller pinned with its key, a voter
    // here: member 1) is known; one dropped is not held.
    assert_eq!(
        r.wired.take_agreed(&named_by(1, &r.creds[&1], 1)),
        Taken::Known
    );
    assert!(matches!(
        r.wired.take_agreed(&named_by(9, &r.creds[&3], 9)),
        Taken::Dropped(_)
    ));
    assert_eq!(r.wired.introduced(), None);
    assert_eq!(
        r.wired.take_agreed(&named_by(9, &d, 9)),
        Taken::Introduced(true)
    );
    r.wired.store.shutdown().await.unwrap();
}

/// An introduction lasts its life from the round that last agreed on it: a round that agrees on
/// it again renews it, one that agrees on another replaces it. While a record of its id is its
/// node's with its key and does not let it lead here (a learner's, or a controller that does not
/// vote here), it lasts; it ends once the records take it (a controller pinned with its key and a
/// voter here), and once they end it (removed). (A round with no agreed leader does not touch it:
/// [`Wired::take_agreed`] is only called with one.) The source filter takes its address only while
/// it lasts.
#[test]
fn an_introduction_ends_with_its_life_and_with_its_record() {
    let slot = Introductions::with_life(Duration::from_secs(60));
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let none = LeftOut::default();
    let no = |_: NodeId| false;
    let yes = |_: NodeId| true;
    let d = record(9, Kind::Controller);
    assert!(slot.hold(d.clone(), t0));
    assert_eq!(slot.current(&[], &none, no, t0 + s(59)), Some(d.clone()));
    assert!(slot.admits(ip(9), &[], &none, no, t0 + s(59)));
    assert!(!slot.admits(ip(8), &[], &none, no, t0 + s(59)));
    assert_eq!(slot.current(&[], &none, no, t0 + s(61)), None);
    assert!(!slot.admits(ip(9), &[], &none, no, t0 + s(61)));
    // Renewed by a round that agrees on it again.
    assert!(slot.hold(d.clone(), t0));
    assert!(!slot.hold(d.clone(), t0 + s(50)));
    assert_eq!(slot.current(&[], &none, no, t0 + s(109)), Some(d.clone()));
    // Replaced by another.
    let e = record(10, Kind::Controller);
    assert!(slot.hold(e.clone(), t0 + s(50)));
    assert_eq!(slot.current(&[], &none, no, t0 + s(60)), Some(e.clone()));
    assert!(!slot.admits(ip(9), &[], &none, no, t0 + s(60)));
    // Its record, with its key, while it does not vote here, or is a standby's: it lasts.
    let held = vec![e.clone()];
    assert_eq!(slot.current(&held, &none, no, t0 + s(60)), Some(e.clone()));
    let standby = vec![Member {
        kind: Kind::Standby,
        ..e.clone()
    }];
    assert_eq!(
        slot.current(&standby, &none, yes, t0 + s(60)),
        Some(e.clone())
    );
    // Not judged while a record cannot be read, and not ended by it.
    let unreadable = LeftOut { unreadable: true };
    assert_eq!(slot.current(&held, &unreadable, no, t0 + s(60)), None);
    assert!(!slot.admits(ip(10), &held, &unreadable, no, t0 + s(60)));
    assert_eq!(slot.held(), Some(e.clone()));
    // The records take it (a controller pinned with its key, a voter here): ended, for good.
    assert_eq!(slot.current(&held, &none, yes, t0 + s(60)), None);
    assert_eq!(slot.current(&[], &none, no, t0 + s(60)), None);
    assert_eq!(slot.held(), None);
    // Its record ended, or of another key: ended, and the source filter closes.
    for ended in [
        Member {
            removed: true,
            ..e.clone()
        },
        Member {
            removing: true,
            ..e.clone()
        },
        Member {
            spki_sha256: hex(11),
            ..e.clone()
        },
    ] {
        assert!(slot.hold(e.clone(), t0 + s(50)));
        assert!(slot.admits(ip(10), &[], &none, no, t0 + s(60)));
        assert!(
            !slot.admits(ip(10), std::slice::from_ref(&ended), &none, no, t0 + s(60)),
            "{ended:?}"
        );
        assert_eq!(slot.held(), None, "{ended:?}");
    }
}

/// While a leader is introduced, the caller whose certificate names its node with its key may
/// make an append or a snapshot under its id, and no other call; its name with another key, or
/// its key under another name, is not it; another id in the envelope is refused; a key pinned for
/// a removed record of its node is refused as removed. Every other member is judged by its record
/// as before, held or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_introduced_leader_makes_an_append_or_a_snapshot_and_nothing_else() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let now = OffsetDateTime::now_utc();
    let d = Cred::new(&c.ca, "m9", now);
    let certs = |cred: &Cred| chain(&c.ca, &cred.issued);
    let gate = r.wired.authority(None);
    let all = [
        Call::Append,
        Call::Vote,
        Call::PreVote,
        Call::TransferLeader,
        Call::Snapshot,
        Call::ReadIndex,
        Call::Recovered,
        Call::RenewPeer,
        Call::ControllerKeys,
        Call::ApiCertificate,
        Call::Leader,
    ];
    let others = |gate: &Authority| -> Vec<Result<Caller, Refusal>> {
        [1, 2, 3, 4]
            .iter()
            .flat_map(|i| {
                all.iter()
                    .map(|call| gate.admit(Some(&certs(&r.creds[i])), *call))
            })
            .collect()
    };
    let before = others(&gate);
    for call in all {
        assert_eq!(gate.admit(Some(&certs(&d)), call), Err(Refusal::NotMember));
    }
    assert_eq!(
        r.wired.take_agreed(&named_by(9, &d, 9)),
        Taken::Introduced(true)
    );
    for call in all {
        let got = gate.admit(Some(&certs(&d)), call);
        if matches!(call, Call::Append | Call::Snapshot) {
            assert_eq!(got.unwrap().id, 9, "{call:?}");
        } else {
            assert_eq!(got, Err(Refusal::NotAllowed), "{call:?}");
        }
    }
    assert_eq!(others(&gate), before, "another member judged otherwise");
    // Its name with another key; its key under another name.
    let renamed = Cred::new(&c.ca, "m9", now);
    assert_eq!(
        gate.admit(Some(&certs(&renamed)), Call::Append),
        Err(Refusal::NotMember)
    );
    let issued =
        c.ca.sign_peer(&name("m8"), &d.key.subject_public_key_info(), now)
            .unwrap();
    assert_eq!(
        gate.admit(Some(&chain(&c.ca, &issued)), Call::Append),
        Err(Refusal::NotMember)
    );
    // Another id in the envelope.
    let caller = gate.admit(Some(&certs(&d)), Call::Append).unwrap();
    assert_eq!(
        gate.check_envelope(&caller, Some(&envelope(&c.uid, 8, 1))),
        Err(Refusal::WrongSender)
    );
    gate.check_envelope(&caller, Some(&envelope(&c.uid, 9, 1)))
        .unwrap();
    // Held under the node of a removed record with that record's pinned key (as no screen would
    // let it): refused as removed.
    let removed = &r.creds[&3];
    r.wired
        .introductions()
        .hold(named_by(9, removed, 9).member(), Instant::now());
    assert_eq!(
        gate.admit(Some(&certs(removed)), Call::Append),
        Err(Refusal::Removed)
    );
    r.wired.store.shutdown().await.unwrap();
}

/// Fix round 1, B1 (Q153 a's rule, applied to the introduced leader): the records may hold the
/// introduced leader's id before they let it lead here. While its record is its node's, neither
/// removed nor removing, unpinned or pinned with the introduced key, and the id is not a voter
/// here (here: a learner of this replica's Raft), the introduction lasts and keeps deciding for
/// that node and key: the round's leader is introduced, not known, and its appends and snapshots
/// are taken. Once its record ends (removed), the introduction ends: no call is taken from it, its
/// address no longer reaches the handshake (Security Should: `admits` ends with the records too),
/// and the round's leader is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_introduction_lasts_while_the_records_hold_its_leader_but_do_not_let_it_lead() {
    for pinned in [true, false] {
        let c = Cluster::new();
        let r = replica(&c).await;
        let d = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
        let certs = chain(&c.ca, &d.issued);
        r.wired
            .store
            .raft()
            .add_learner(9, Node::default(), false)
            .await
            .unwrap();
        r.put_record(9, &d, MemberState::Learner, pinned).await;
        let gate = r.wired.authority(None);
        assert!(
            gate.admit(Some(&certs), Call::Append).is_err(),
            "pinned {pinned}"
        );
        assert_eq!(
            r.wired.take_agreed(&named_by(9, &d, 9)),
            Taken::Introduced(true),
            "pinned {pinned}"
        );
        for call in [Call::Append, Call::Snapshot] {
            assert_eq!(
                gate.admit(Some(&certs), call).map(|c| c.id),
                Ok(9),
                "pinned {pinned}: {call:?}"
            );
        }
        assert_eq!(
            gate.admit(Some(&certs), Call::Vote),
            Err(Refusal::NotAllowed),
            "pinned {pinned}"
        );
        assert_eq!(r.wired.introduced().map(|m| m.id), Some(9));
        assert!(gate.admits_source(ip(9)));
        // Its record removed: the introduction ends with it.
        r.put_record(9, &d, MemberState::Removed, pinned).await;
        assert_eq!(r.wired.introduced(), None, "pinned {pinned}");
        assert!(!gate.admits_source(ip(9)), "pinned {pinned}");
        assert!(gate.admit(Some(&certs), Call::Append).is_err());
        assert!(matches!(
            r.wired.take_agreed(&named_by(9, &d, 9)),
            Taken::Dropped(_)
        ));
        r.wired.store.shutdown().await.unwrap();
    }
}

/// Fix round 2: what a round's agreed leader becomes when the records hold its id
/// ([`crate::leader::judge`] through [`Wired::take_agreed`]). The replica's records: 1 (itself,
/// the only voter of its Raft), 2, 3 `removed` and 4 `removing`, each pinned with its own key; 9
/// unpinned (a learner's record). Known only when the records take it; introduced while its record
/// does not let it lead yet; dropped for a record pinned with another key, ended (removed,
/// removing), a key pinned for another id, and a later record of its node (then the records take
/// the node under that later id, not this one, even while this id still votes here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agreed_leader_with_a_record_here_is_judged_by_that_record() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let now = OffsetDateTime::now_utc();
    let d = Cred::new(&c.ca, "m9", now);
    r.put_record(9, &d, MemberState::Learner, false).await;
    // Leader `id` of `node`'s node, with `key`'s key.
    let of = |id: NodeId, node: &Cred, key: &Cred| Named {
        id,
        at: Recorded {
            node: node.node.clone(),
            address: SocketAddr::new(ip(id as u8), 7445),
            spki_sha256: key.spki(),
        },
    };
    let dropped = |t: &Taken| matches!(t, Taken::Dropped(_));
    let other_key = Cred::new(&c.ca, "m2", now);
    let cases: Vec<(&str, Named)> = vec![
        (
            "a record pinned with another key",
            of(2, &r.creds[&2], &other_key),
        ),
        ("a removed record", of(3, &r.creds[&3], &r.creds[&3])),
        ("a removing record", of(4, &r.creds[&4], &r.creds[&4])),
        ("a key pinned for another id", of(9, &d, &r.creds[&2])),
    ];
    for (case, leader) in &cases {
        let t = r.wired.take_agreed(leader);
        assert!(dropped(&t), "{case}: {t:?}");
    }
    assert_eq!(
        r.wired.take_agreed(&of(9, &d, &d)),
        Taken::Introduced(true),
        "an unpinned record"
    );
    assert_eq!(
        r.wired.take_agreed(&of(1, &r.creds[&1], &r.creds[&1])),
        Taken::Known,
        "the records take it"
    );
    // A later record of the node: of a member that does not vote here, then of one that does.
    r.put_record(5, &Cred::new(&c.ca, "m2", now), MemberState::Learner, true)
        .await;
    let t = r.wired.take_agreed(&of(2, &r.creds[&2], &r.creds[&2]));
    assert!(dropped(&t), "a later record of the node: {t:?}");
    r.put_record(6, &Cred::new(&c.ca, "m1", now), MemberState::Learner, true)
        .await;
    let t = r.wired.take_agreed(&of(1, &r.creds[&1], &r.creds[&1]));
    assert!(dropped(&t), "a later record of a voter's node: {t:?}");
    r.wired.store.shutdown().await.unwrap();
}

/// Fix round 2: the live end of an introduction once the records take its leader. Member 9, a
/// controller pinned with its key, is a learner of member 1's Raft and introduced on member 1: its
/// appends come through the introduction (a vote does not). Made a voter there, the records take
/// it: the introduction ends, and the gate takes its calls through its record (a vote included).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_introduction_ends_once_its_leader_is_made_a_voter_here() {
    let mut c = Cluster::new();
    c.add(1, Kind::Controller).await;
    c.add(9, Kind::Controller).await;
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    c.start(
        9,
        Some(crate::auth::Bootstrap {
            leader: c.record(1),
        }),
    )
    .await;
    c.store(1)
        .raft()
        .add_learner(9, Node::default(), true)
        .await
        .unwrap();
    let store1 = c.store(1).clone();
    let gate = c.authority(&store1);
    let certs = chain(&c.ca, &c.creds[&9].issued);
    c.introductions.hold(c.record(9), Instant::now());
    assert_eq!(gate.admit(Some(&certs), Call::Append).map(|c| c.id), Ok(9));
    assert_eq!(
        gate.admit(Some(&certs), Call::Vote),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(c.introductions.held(), Some(c.record(9)));
    store1
        .raft()
        .change_membership(
            openraft::ChangeMembers::AddVoterIds(std::collections::BTreeSet::from([9])),
            false,
        )
        .await
        .unwrap();
    until("9 votes on member 1", || {
        crate::leader::votes_here(&store1, 9)
    })
    .await;
    assert_eq!(gate.admit(Some(&certs), Call::Append).map(|c| c.id), Ok(9));
    assert_eq!(c.introductions.held(), None);
    assert_eq!(gate.admit(Some(&certs), Call::Vote).map(|c| c.id), Ok(9));
    c.stop_all().await;
}

/// Fix round 2, parity with [`crate::leader::judge`]: an introduction ends once its key is pinned
/// for another record here, with or without a record of its own id.
#[test]
fn an_introduction_ends_once_its_key_is_pinned_for_another_record() {
    let slot = Introductions::with_life(Duration::from_secs(60));
    let t0 = Instant::now();
    let e = record(10, Kind::Controller);
    let other = Member {
        id: 11,
        node: name("m11"),
        ..e.clone()
    };
    let unpinned_own = Member {
        spki_sha256: String::new(),
        ..e.clone()
    };
    for records in [vec![other.clone()], vec![unpinned_own, other.clone()]] {
        assert!(slot.hold(e.clone(), t0));
        assert_eq!(
            slot.current(&records, &LeftOut::default(), |_| false, t0),
            None,
            "{records:?}"
        );
        assert_eq!(slot.held(), None);
    }
}

/// Fix round 1, Security Should: the source filter takes the introduced leader's address only
/// while the introduction lasts, and it ends with the records as the gate's does (here: a record of
/// its id, removed), not only with its life.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_source_filter_closes_once_the_records_end_the_introduction() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let d = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
    let gate = r.wired.authority(None);
    r.wired
        .introductions()
        .hold(named_by(9, &d, 9).member(), Instant::now());
    assert!(gate.admits_source(ip(9)));
    r.put_record(9, &d, MemberState::Removed, true).await;
    assert!(!gate.admits_source(ip(9)));
    r.wired.store.shutdown().await.unwrap();
}

/// The introduced leader is never taken while a record here cannot be read (whose it is cannot be
/// told); taken again once it can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_introduced_leader_is_not_taken_while_a_record_cannot_be_read() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let d = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
    let certs = chain(&c.ca, &d.issued);
    let gate = r.wired.authority(None);
    assert_eq!(
        r.wired.take_agreed(&named_by(9, &d, 9)),
        Taken::Introduced(true)
    );
    assert_eq!(gate.admit(Some(&certs), Call::Append).map(|c| c.id), Ok(9));
    let key = torngat_members::record_key(10).unwrap();
    let s = &r.wired.store;
    s.put(key.clone(), b"not a record".to_vec(), Precondition::None)
        .await
        .unwrap();
    let unreadable = |want: bool| {
        r.wired
            .roster
            .members_with_left_out()
            .is_some_and(|(_, l)| l.unreadable == want)
    };
    until("the roster sees the record it cannot read", || {
        unreadable(true)
    })
    .await;
    assert!(gate.admit(Some(&certs), Call::Append).is_err());
    assert!(gate.admit(Some(&certs), Call::Snapshot).is_err());
    s.delete(key, Precondition::None).await.unwrap();
    until("the roster reads every record again", || unreadable(false)).await;
    assert_eq!(gate.admit(Some(&certs), Call::Append).map(|c| c.id), Ok(9));
    r.wired.store.shutdown().await.unwrap();
}

/// Before TLS: a stranger's address is closed; once a leader is introduced, its address reaches
/// the handshake; once a round agrees on a leader the records take, it is closed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_source_filter_takes_an_introduced_leader_s_address() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let d = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
    let gate = r.wired.authority(None);
    assert!(!gate.admits_source(ip(9)));
    assert_eq!(
        r.wired.take_agreed(&named_by(9, &d, 9)),
        Taken::Introduced(true)
    );
    assert!(gate.admits_source(ip(9)));
    assert!(!gate.admits_source(ip(8)));
    // A listener made again for the replica shares it.
    assert!(r.wired.authority(None).admits_source(ip(9)));
    assert_eq!(
        r.wired.take_agreed(&named_by(1, &r.creds[&1], 1)),
        Taken::Known
    );
    assert!(!gate.admits_source(ip(9)));
    r.wired.store.shutdown().await.unwrap();
}

/// Spec §2.4 and §4.4: the gate judges a call once, when it starts. A snapshot transfer admitted
/// while a leader was introduced runs to its end after the introduction ended (here refused only
/// by the handler, for its data, which is no snapshot); the sender's next call is judged afresh:
/// refused as no member, then taken by its record once the records hold it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_begun_under_an_introduction_ends_after_it() {
    let mut c = Cluster::new();
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    // Voters 1, 2 and 9 (no quorum: 1 never leads); 9 has no record.
    init_voters(c.store(1), &[1, 2, 9]).await;
    let d = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
    let d_spki = d.spki();
    c.creds.insert(9, d);
    let member = Member {
        id: 9,
        node: name("m9"),
        address: SocketAddr::new(c.ip(9), 7445),
        spki_sha256: d_spki,
        kind: Kind::Controller,
        removed: false,
        learns: false,
        removing: false,
    };
    c.introductions.hold(member.clone(), Instant::now());
    let ch = channel(
        peer_config(&c, 9, 1),
        &c.creds[&1].node,
        c.record(1).address,
        Some(c.ip(9)),
    );
    let data = vec![0u8; 3];
    let first = SnapshotChunk {
        envelope: Some(envelope(&c.uid, 9, 1)),
        head: head(9),
        data: vec![0],
        total_len: data.len() as u64,
        sha256: sha2::Sha256::digest(&data).to_vec(),
    };
    let (go, gone) = tokio::sync::oneshot::channel::<()>();
    let rest = futures::stream::once(async move {
        let _ = gone.await;
        SnapshotChunk {
            data: vec![0, 0],
            ..Default::default()
        }
    });
    let s = futures::stream::iter([first]).chain(rest);
    let mut client = SnapshotClient::new(ch.clone());
    let transfer = tokio::spawn(async move { client.install_snapshot(Request::new(s)).await });
    let started = &c.stats(1).snapshots_started;
    until("the transfer took the slot", || get(started) == 1).await;
    c.introductions.end();
    go.send(()).unwrap();
    let s = transfer.await.unwrap().unwrap_err();
    assert_eq!(s.code(), Code::InvalidArgument, "{s:?}");
    assert!(s.message().contains("not torngat snapshot data"), "{s:?}");

    let append = || {
        Request::new(RaftRequest {
            envelope: Some(envelope(&c.uid, 9, 1)),
            body: crate::service::encode(
                Form::MsgpackOpenraft0_10,
                &AppendEntriesRequest::<TypeConfig> {
                    vote: VoteOf::<TypeConfig>::new_committed(1, 9),
                    prev_log_id: None,
                    entries: vec![],
                    leader_commit: None,
                },
            )
            .unwrap(),
        })
    };
    let s = ReplicationClient::new(ch.clone())
        .append_entries(append())
        .await
        .unwrap_err();
    let want = Refusal::NotMember.status();
    assert_eq!((s.code(), s.message()), (want.code(), want.message()));
    c.roster.update(|m| m.push(member));
    ReplicationClient::new(ch)
        .append_entries(append())
        .await
        .unwrap();
    c.stop_all().await;
}

/// The call between members on sockets: a voter that votes in its own committed membership
/// answers with its naming; a controller that does not vote answers `NONE`; a listener without
/// a naming refuses it as unknown; a removed caller is refused as removed before the body; a
/// voter reached at another key than the one pinned here gives no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_is_named_only_to_a_member_and_only_by_a_voter_asked_at_its_pinned_key() {
    let mut c = Cluster::new();
    for id in 1..=4 {
        c.add(id, Kind::Controller).await;
    }
    c.leader = Some(Arc::new(|| Box::pin(async { follows(9) })));
    c.start(1, None).await;
    lead_alone(c.store(1)).await;
    c.store(1)
        .raft()
        .add_learner(2, Node::default(), false)
        .await
        .unwrap();
    // Member 3: listens with the naming, a learner of member 1 (it does not vote).
    c.start(
        3,
        Some(crate::auth::Bootstrap {
            leader: c.record(1),
        }),
    )
    .await;
    c.store(1)
        .raft()
        .add_learner(3, Node::default(), true)
        .await
        .unwrap();
    // Member 4: no naming, a learner of member 1 too.
    c.leader = None;
    c.start(
        4,
        Some(crate::auth::Bootstrap {
            leader: c.record(1),
        }),
    )
    .await;
    c.store(1)
        .raft()
        .add_learner(4, Node::default(), true)
        .await
        .unwrap();

    let asker = c.dialer(2);
    let store1 = c.store(1).clone();
    let gate1 = c.authority(&store1);
    let ask = |to: NodeId| {
        let voter = c.record(to);
        let asker = &asker;
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            crate::leader::ask(asker, &voter, &[3; 16], deadline).await
        }
    };
    assert_eq!(ask(1).await.unwrap(), follows(9));
    assert_eq!(ask(3).await.unwrap(), Said::None);
    let e = ask(4).await.unwrap_err();
    assert!(
        matches!(&e, crate::dial::CallError::Status { code, .. } if *code == Code::Unimplemented),
        "{e:?}"
    );
    // A removed caller: refused as removed before the body (the gate of member 1).
    c.change(2, |m| m.removed = true);
    assert_eq!(
        gate1.admit(Some(&chain(&c.ca, &c.creds[&2].issued)), Call::Leader),
        Err(Refusal::Removed)
    );
    c.change(2, |m| m.removed = false);
    // Member 1 reached at another key than the one pinned for it here.
    let other = Cred::new(&c.ca, "m1", OffsetDateTime::now_utc()).spki();
    c.change(1, |m| m.spki_sha256 = other);
    assert!(ask(1).await.is_err());
    c.stop_all().await;
}

/// Fix round 3, senior N4: an introduction lasts while its id's record here, pinned with its key,
/// is a standby's, even while that id votes here (Q153 a: the records do not let it lead); it ends
/// once that record is a controller's.
#[test]
fn an_introduction_lasts_over_a_pinned_voting_standby_record() {
    let slot = Introductions::with_life(Duration::from_secs(60));
    let t0 = Instant::now();
    let e = record(10, Kind::Controller);
    let standby = vec![record(10, Kind::Standby)];
    assert!(slot.hold(e.clone(), t0));
    assert_eq!(
        slot.current(&standby, &LeftOut::default(), |_| true, t0),
        Some(e.clone())
    );
    assert_eq!(slot.held(), Some(e.clone()));
    assert_eq!(
        slot.current(std::slice::from_ref(&e), &LeftOut::default(), |_| true, t0),
        None
    );
    assert_eq!(slot.held(), None);
}

// ---------- a joining replica with no data (#404) ----------

/// A joining replica of member 2, with no record of anyone, its store initialized with `voters`
/// (none: no data); the leader its section names (`l`, id 1 at `127.0.0.1`); and the credentials
/// of `l` and of another controller `c3`.
struct Joining {
    wired: Arc<Wired>,
    named: Member,
    l: Cred,
    c3: Cred,
    _dir: TempDir,
}

async fn joining(c: &Cluster, voters: &[NodeId]) -> Joining {
    let now = OffsetDateTime::now_utc();
    let (l, n2, c3) = (
        Cred::new(&c.ca, "l1", now),
        Cred::new(&c.ca, "n2", now),
        Cred::new(&c.ca, "c3", now),
    );
    let dir = TempDir::new().unwrap();
    let wired = Wired::open(
        dir.path(),
        2,
        c.uid,
        c.ca.cert_der(),
        n2.cert(&c.ca),
        torngat_store::default_config(),
    )
    .await
    .unwrap();
    if !voters.is_empty() {
        init_voters(&wired.store, voters).await;
    }
    // The stored roster answers once it has read the store (none before: every call refused).
    until("the roster reads the store", || {
        wired.roster.members().is_some()
    })
    .await;
    Joining {
        wired: Arc::new(wired),
        named: named_by(1, &l, 1).member(),
        l,
        c3,
        _dir: dir,
    }
}

impl Joining {
    fn bootstrap(&self) -> Bootstrap {
        Bootstrap {
            leader: self.named.clone(),
        }
    }

    /// The named leader's `FOLLOWS` of member `id`, of `cred`'s node and key, at `127.0.0.<k>`.
    fn follows(&self, id: NodeId, cred: &Cred, k: u8) -> Said {
        Said::Follows(named_by(id, cred, k))
    }

    async fn take(&self, said: Said) -> crate::leader::NameTaken {
        self.wired.take_named(&self.named, said).await
    }
}

/// Asks made at once and every 20 ms, each within 1 s, warning from the start (tests).
fn asks_now() -> crate::leader::AskTiming {
    crate::leader::AskTiming {
        first: Duration::ZERO,
        every: Duration::from_millis(20),
        wait: Duration::from_secs(1),
        quiet: Duration::ZERO,
    }
}

fn nothing(t: &crate::leader::NameTaken) -> bool {
    matches!(t, crate::leader::NameTaken::Nothing(_))
}

/// #404 U1 (Q389 b). A replica that knows a voter takes no leader on its named leader's word, nor
/// one whose bootstrap rule has ended; and the loop asks no one then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_leader_is_taken_by_name_once_voters_are_known() {
    let c = Cluster::new();
    let j = joining(&c, &[1, 2]).await;
    let t = j.take(j.follows(3, &j.c3, 3)).await;
    assert!(nothing(&t), "{t:?}");
    assert_eq!(j.wired.introductions().held(), None);
    // The loop: no call, and it ends.
    let calls = Arc::new(AtomicUsize::new(0));
    let timing = asks_now();
    let counted = calls.clone();
    tokio::time::timeout(
        Duration::from_secs(5),
        crate::leader::run_named(&j.wired, &j.named, timing, move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            async { Ok(Said::None) }
        }),
    )
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    j.wired.store.shutdown().await.unwrap();

    // No voter, the bootstrap rule ended.
    let j = joining(&c, &[]).await;
    j.wired.end_bootstrap();
    let t = j.take(j.follows(3, &j.c3, 3)).await;
    assert!(nothing(&t), "{t:?}");
    assert_eq!(j.wired.introductions().held(), None);
    j.wired.store.shutdown().await.unwrap();
}

/// #404 U2. Only the named leader's own answer introduces: one of another sender, request or
/// cluster is not taken as its answer, and a malformed one is not read; `NONE` holds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_named_leader_s_own_answer_introduces() {
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    let nonce = [5u8; 16];
    let good = LeaderReply {
        envelope: Some(envelope(&c.uid, 1, 2)),
        nonce: nonce.to_vec(),
        ..crate::leader::to_wire(j.follows(3, &j.c3, 3))
    };
    let d = &j.wired.dialer;
    let sent = d.envelope(1).protocol;
    assert_eq!(
        d.accept_leader(1, sent, &nonce, &good),
        Ok(j.follows(3, &j.c3, 3))
    );
    for change in [
        (|r: &mut LeaderReply| r.envelope.as_mut().unwrap().from_id = 3) as fn(&mut LeaderReply),
        |r| r.nonce = vec![6; 16],
        |r| r.envelope.as_mut().unwrap().cluster_uid = vec![0; 16],
        |r| r.leader_spki_sha256 = "zz".repeat(32),
        |r| r.leader_node = String::new(),
        |r| r.leader_id = 0,
    ] {
        let mut r = good.clone();
        change(&mut r);
        assert!(d.accept_leader(1, sent, &nonce, &r).is_err(), "{r:?}");
    }
    let t = j.take(Said::None).await;
    assert!(nothing(&t), "{t:?}");
    assert_eq!(j.wired.introductions().held(), None);
    j.wired.store.shutdown().await.unwrap();
}

/// #404 U3. The named leader never introduces the asker, nor itself: its id, its node under
/// another id, or its key under another id and node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_named_leader_never_names_itself_the_asker_or_its_own_key() {
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    let n2 = Cred::new(&c.ca, "n2", OffsetDateTime::now_utc());
    let own_node = Named {
        id: 9,
        at: Recorded {
            node: j.l.node.clone(),
            ..named_by(9, &j.c3, 9).at
        },
    };
    let own_key = Named {
        id: 9,
        at: Recorded {
            spki_sha256: j.l.spki(),
            ..named_by(9, &j.c3, 9).at
        },
    };
    for said in [
        j.follows(2, &n2, 2),
        j.follows(1, &j.c3, 3),
        Said::Follows(own_node),
        Said::Follows(own_key),
    ] {
        let t = j.take(said.clone()).await;
        assert!(nothing(&t), "{said:?}: {t:?}");
        assert_eq!(j.wired.introductions().held(), None, "{said:?}");
    }
    j.wired.store.shutdown().await.unwrap();
}

/// #404 U4. A leader taken by name makes an append or a snapshot under its id, and no other call;
/// its node with another key is refused; another caller is judged as before; the named leader is
/// still taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_taken_by_name_makes_an_append_or_a_snapshot_and_nothing_else() {
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    let now = OffsetDateTime::now_utc();
    let certs = |cred: &Cred| chain(&c.ca, &cred.issued);
    let gate = j.wired.authority(Some(j.bootstrap()));
    let stranger = Cred::new(&c.ca, "m7", now);
    let all = [
        Call::Append,
        Call::Vote,
        Call::PreVote,
        Call::TransferLeader,
        Call::Snapshot,
        Call::ReadIndex,
        Call::Recovered,
        Call::RenewPeer,
        Call::ControllerKeys,
        Call::ApiCertificate,
        Call::Leader,
    ];
    let judged = |gate: &Authority| -> Vec<Result<Caller, Refusal>> {
        [&j.l, &stranger]
            .iter()
            .flat_map(|cred| all.iter().map(|call| gate.admit(Some(&certs(cred)), *call)))
            .collect()
    };
    let before = judged(&gate);
    let t = j.take(j.follows(3, &j.c3, 3)).await;
    assert!(
        matches!(t, crate::leader::NameTaken::Introduced { new: true, .. }),
        "{t:?}"
    );
    assert_eq!(j.wired.introductions().held_by_name(), Some(true));
    for call in all {
        let got = gate.admit(Some(&certs(&j.c3)), call);
        if matches!(call, Call::Append | Call::Snapshot) {
            assert_eq!(got.map(|c| c.id), Ok(3), "{call:?}");
        } else {
            assert_eq!(got, Err(Refusal::NotAllowed), "{call:?}");
        }
    }
    let other_key = Cred::new(&c.ca, "c3", now);
    assert_eq!(
        gate.admit(Some(&certs(&other_key)), Call::Append),
        Err(Refusal::NotMember)
    );
    assert_eq!(judged(&gate), before, "another caller judged otherwise");
    assert_eq!(
        gate.admit(Some(&certs(&j.l)), Call::Append).map(|c| c.id),
        Ok(1)
    );
    j.wired.store.shutdown().await.unwrap();
}

/// #404 U5. A by-name introduction follows what the named leader says: the same leader again
/// renews it, another replaces it, `LEADS` ends it at once; `NONE` leaves it held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_by_name_introduction_follows_what_the_named_leader_says() {
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    let c4 = Cred::new(&c.ca, "c4", OffsetDateTime::now_utc());
    let held = || j.wired.introduced().map(|m| m.id);
    let new = |t: &crate::leader::NameTaken| match t {
        crate::leader::NameTaken::Introduced { new, .. } => Some(*new),
        _ => None,
    };
    assert_eq!(new(&j.take(j.follows(3, &j.c3, 3)).await), Some(true));
    assert_eq!(held(), Some(3));
    assert_eq!(new(&j.take(j.follows(3, &j.c3, 3)).await), Some(false));
    assert_eq!(new(&j.take(j.follows(4, &c4, 4)).await), Some(true));
    assert_eq!(held(), Some(4));
    assert!(nothing(&j.take(Said::None).await));
    assert_eq!(held(), Some(4));
    // No answer (a refusal, a timeout): the loop takes nothing, the one held is left as it is.
    let timing = asks_now();
    let failed = tokio::time::timeout(
        Duration::from_millis(300),
        crate::leader::run_named(&j.wired, &j.named, timing, |_| async {
            Err("member 1 did not answer in time".to_string())
        }),
    )
    .await;
    assert!(failed.is_err(), "the loop ended on a failed ask");
    assert_eq!(j.wired.introductions().held().map(|m| m.id), Some(4));
    assert_eq!(j.take(Said::Leads).await, crate::leader::NameTaken::Ended);
    assert_eq!(held(), None);
    j.wired.store.shutdown().await.unwrap();
}

/// #404 U6. A by-name introduction ends with its life; with a voter known, it lasts while the
/// records do not take it, as a round's does; it ends at once when the bootstrap rule ends, while
/// a round's introduction does not; it is never written: a replica opened again holds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_by_name_introduction_ends_with_its_life_its_records_and_the_addition() {
    let slot = Introductions::with_life(Duration::from_secs(60));
    let t0 = Instant::now();
    let none = LeftOut::default();
    let e = record(10, Kind::Controller);
    assert!(slot.hold_named(e.clone(), t0));
    assert_eq!(
        slot.current(&[], &none, |_| false, t0 + Duration::from_secs(59)),
        Some(e.clone())
    );
    assert_eq!(
        slot.current(&[], &none, |_| false, t0 + Duration::from_secs(61)),
        None
    );
    // Its record, pinned with its key: lasts while it does not vote here, ends once it does.
    assert!(slot.hold_named(e.clone(), t0));
    let held = vec![e.clone()];
    assert_eq!(slot.current(&held, &none, |_| false, t0), Some(e.clone()));
    assert_eq!(slot.current(&held, &none, |_| true, t0), None);
    // The bootstrap rule ends: a by-name one ends, a round's is kept.
    assert!(slot.hold_named(e.clone(), t0));
    slot.end_named();
    assert_eq!(slot.held(), None);
    assert!(slot.hold(e.clone(), t0));
    slot.end_named();
    assert_eq!(slot.held(), Some(e.clone()));

    // On a joining replica: the latch ends it for the gate and the source filter.
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    let gate = j.wired.authority(Some(j.bootstrap()));
    j.take(j.follows(3, &j.c3, 3)).await;
    assert!(gate.admits_source(ip(3)));
    j.wired.end_bootstrap();
    assert!(!gate.admits_source(ip(3)));
    assert_eq!(
        gate.admit(Some(&chain(&c.ca, &j.c3.issued)), Call::Append),
        Err(Refusal::NotMember)
    );
    assert_eq!(j.wired.introductions().held(), None);
    j.wired.store.shutdown().await.unwrap();
    // Closed by a listener's own reading (its replica's addition applied), the same.
    let j = joining(&c, &[]).await;
    let gate = j.wired.authority(Some(j.bootstrap()));
    j.take(j.follows(3, &j.c3, 3)).await;
    assert!(j.wired.latch().ends(true));
    assert!(!gate.admits_source(ip(3)));
    assert_eq!(j.wired.introductions().held(), None);
    j.wired.store.shutdown().await.unwrap();
    // Never written: a replica that held one, opened again, holds none.
    let j = joining(&c, &[]).await;
    j.take(j.follows(3, &j.c3, 3)).await;
    assert_eq!(j.wired.introductions().held().map(|m| m.id), Some(3));
    let path = j._dir.path().to_path_buf();
    j.wired.store.shutdown().await.unwrap();
    let again = Wired::open(
        &path,
        2,
        c.uid,
        c.ca.cert_der(),
        Cred::new(&c.ca, "n2", OffsetDateTime::now_utc()).cert(&c.ca),
        torngat_store::default_config(),
    )
    .await
    .unwrap();
    assert_eq!(again.introductions().held(), None);
    again.store.shutdown().await.unwrap();
}

/// #404 U7. A round replaces or ends a by-name introduction: one the records take, or one dropped,
/// ends it; another introduced replaces it, as a round's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_replaces_or_ends_a_by_name_introduction() {
    let c = Cluster::new();
    let r = replica(&c).await;
    let now = OffsetDateTime::now_utc();
    let d = Cred::new(&c.ca, "m9", now);
    let e = Cred::new(&c.ca, "m10", now);
    let slot = r.wired.introductions();
    slot.hold_named(named_by(9, &d, 9).member(), Instant::now());
    assert_eq!(
        r.wired.take_agreed(&named_by(1, &r.creds[&1], 1)),
        Taken::Known
    );
    assert_eq!(slot.held(), None);
    slot.hold_named(named_by(9, &d, 9).member(), Instant::now());
    assert!(matches!(
        r.wired.take_agreed(&named_by(9, &r.creds[&3], 9)),
        Taken::Dropped(_)
    ));
    assert_eq!(slot.held(), None);
    slot.hold_named(named_by(9, &d, 9).member(), Instant::now());
    assert_eq!(
        r.wired.take_agreed(&named_by(10, &e, 10)),
        Taken::Introduced(true)
    );
    assert_eq!(slot.held().map(|m| m.id), Some(10));
    assert_eq!(slot.held_by_name(), Some(false));
    r.wired.store.shutdown().await.unwrap();
}

/// #404 U8. Before TLS: a leader taken by name reaches the handshake from its address, no other
/// address does, and it is closed once its introduction ends (`LEADS`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_source_filter_takes_a_leader_taken_by_name_and_closes_with_it() {
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    let gate = j.wired.authority(Some(j.bootstrap()));
    assert!(gate.admits_source(ip(1)));
    assert!(!gate.admits_source(ip(3)));
    j.take(j.follows(3, &j.c3, 3)).await;
    assert!(gate.admits_source(ip(3)));
    assert!(!gate.admits_source(ip(4)));
    assert!(j.wired.authority(None).admits_source(ip(3)), "shared");
    j.take(Said::Leads).await;
    assert!(!gate.admits_source(ip(3)));
    assert!(gate.admits_source(ip(1)));
    j.wired.store.shutdown().await.unwrap();
}

/// `d`'s member asks `to` which leader it follows, as a joining member asks the leader it was
/// named: from the address `from`, within 5 s.
async fn ask_from(d: &Dialer, to: &Member, from: IpAddr) -> Result<Said, crate::dial::CallError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    crate::leader::ask_named(d, to, from, &[4; 16], deadline).await
}

/// #404 U9. On sockets: a joining member asks its named leader from its own address and gets its
/// answer (the leader's listener closes no source, admits the call). No member is at
/// `127.0.0.1`, where a dial bound to no address leaves from: such a dial would be refused before
/// TLS (shown last). One not in the named leader's membership is refused; a named leader without a
/// naming refuses the call as unknown; one that does not vote answers `NONE`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joining_member_asks_its_named_leader_from_its_own_address() {
    let mut c = Cluster::new();
    for id in 2..=6 {
        c.add(id, Kind::Controller).await;
    }
    // Member 3, the named leader.
    c.leader = Some(Arc::new(|| Box::pin(async { follows(9) })));
    c.start(3, None).await;
    lead_alone(c.store(3)).await;
    // Member 4: a naming, but a learner of member 3 (it does not vote).
    let b = Bootstrap {
        leader: c.record(3),
    };
    c.start(4, Some(b)).await;
    c.store(3)
        .raft()
        .add_learner(4, Node::default(), true)
        .await
        .unwrap();
    // Member 5: no naming.
    c.leader = None;
    let b = Bootstrap {
        leader: c.record(3),
    };
    c.start(5, Some(b)).await;
    c.store(3)
        .raft()
        .add_learner(5, Node::default(), true)
        .await
        .unwrap();
    // Member 2, the asker: a learner of member 3. Member 6 is in no membership.
    c.store(3)
        .raft()
        .add_learner(2, Node::default(), false)
        .await
        .unwrap();
    let (asker, stranger) = (c.dialer(2), c.dialer(6));
    let admitted = get(&c.stats(3).admitted_calls);
    let own = c.ip(2);
    assert_eq!(
        ask_from(&asker, &c.record(3), own).await.unwrap(),
        follows(9)
    );
    assert_eq!(get(&c.stats(3).refused_source), 0);
    assert!(get(&c.stats(3).admitted_calls) > admitted);
    let e = ask_from(&stranger, &c.record(3), c.ip(6))
        .await
        .unwrap_err();
    assert!(
        matches!(&e, crate::dial::CallError::Status { code, .. } if *code == Code::PermissionDenied),
        "{e:?}"
    );
    let e = ask_from(&asker, &c.record(5), own).await.unwrap_err();
    assert!(
        matches!(&e, crate::dial::CallError::Status { code, .. } if *code == Code::Unimplemented),
        "{e:?}"
    );
    assert_eq!(
        ask_from(&asker, &c.record(4), own).await.unwrap(),
        Said::None
    );
    // From 127.0.0.1, the address an unbound dial leaves from: closed before TLS.
    assert!(ask_from(&asker, &c.record(3), ip(1)).await.is_err());
    assert_eq!(get(&c.stats(3).refused_source), 1);
    c.stop_all().await;
}

/// #404 U10. A join that gets its first data before the first ask asks no one; once the replica
/// knows a voter, the loop ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_that_gets_its_data_in_time_asks_no_one() {
    let c = Cluster::new();
    // The first period long enough for a slow machine to make the first data before it.
    for first in [Duration::from_secs(5), Duration::ZERO] {
        let j = joining(&c, &[]).await;
        let calls = Arc::new(AtomicUsize::new(0));
        let timing = crate::leader::AskTiming {
            first,
            ..asks_now()
        };
        let (w, named, counted) = (j.wired.clone(), j.named.clone(), calls.clone());
        let task = tokio::spawn(async move {
            crate::leader::run_named(&w, &named, timing, move |_| {
                counted.fetch_add(1, Ordering::SeqCst);
                async { Ok(Said::None) }
            })
            .await;
        });
        if first.is_zero() {
            until("an ask", || calls.load(Ordering::SeqCst) >= 2).await;
        }
        // Its first data: Raft's first membership names a voter.
        init_voters(&j.wired.store, &[2]).await;
        tokio::time::timeout(first + Duration::from_secs(10), task)
            .await
            .expect("the loop did not end once a voter was known")
            .unwrap();
        if !first.is_zero() {
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "asked before its first period"
            );
        }
        j.wired.store.shutdown().await.unwrap();
    }
}

/// #404 U11. A connection closed for its source address: on a joining listener, at warn once, then
/// held back within the minute; on any other listener, at debug.
#[test]
fn a_joining_listener_warns_of_a_refused_source_once_a_minute() {
    use crate::listen::{SourceLine, source_line};
    let log = crate::LogLimit::default();
    assert_eq!(source_line(true, &log), SourceLine::Warn(0));
    assert_eq!(source_line(true, &log), SourceLine::Debug);
    assert_eq!(source_line(true, &log), SourceLine::Debug);
    let other = crate::LogLimit::default();
    assert_eq!(source_line(false, &other), SourceLine::Debug);
    assert_eq!(other.keys(), 0, "a listener not joining keeps no count");
}

/// #404 round 1 (senior, Medium; SECURITY-NOTES "A joining member with no data asks the leader it
/// was named"). A joining replica takes a leader by name only with no row and no voter, both read:
/// a row without a voter, a membership that cannot be read and rows that cannot be read each take
/// nothing (a row or a voter for good; a failed reading for now); an ended bootstrap rule decides
/// over every reading; a voter known, or an unread membership, decides before the rows.
#[test]
fn a_joining_replica_takes_nothing_by_name_with_a_row_or_a_reading_that_failed() {
    use crate::wired::{NotJoining, may_join};
    let done = |r: Result<(), NotJoining>| matches!(r, Err(NotJoining::Done(_)));
    let unread = |r: Result<(), NotJoining>| matches!(r, Err(NotJoining::Unread(_)));
    assert_eq!(may_join(false, Some(false), Some(true)), Ok(()));
    assert!(
        done(may_join(false, Some(false), Some(false))),
        "a row, no voter"
    );
    assert!(
        unread(may_join(false, None, Some(true))),
        "membership unread"
    );
    assert!(unread(may_join(false, Some(false), None)), "rows unread");
    assert!(
        done(may_join(false, Some(true), Some(true))),
        "a voter known"
    );
    // In order: the ended rule first, whatever was read.
    for knows in [Some(false), Some(true), None] {
        for rows_empty in [Some(true), Some(false), None] {
            assert_eq!(
                may_join(true, knows, rows_empty),
                Err(NotJoining::Done(
                    "this replica has applied its own addition"
                )),
                "{knows:?} {rows_empty:?}"
            );
        }
    }
    // Then the membership, before the rows.
    assert!(done(may_join(false, Some(true), None)));
    assert!(unread(may_join(false, None, Some(false))));
}

/// #404 round 1 (senior 3). A reading that fails does not end the asks: the loop skips that
/// period, asks no one, and reads again (here its store has stopped, so every reading fails); it
/// ends only for a voter known, a row held or the addition applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ask_loop_goes_on_through_a_reading_that_failed() {
    let c = Cluster::new();
    let j = joining(&c, &[]).await;
    j.wired.store.shutdown().await.unwrap();
    assert!(matches!(
        j.wired.joins_without_data().await,
        Err(crate::wired::NotJoining::Unread(_))
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let timing = asks_now();
    let counted = calls.clone();
    let ran = tokio::time::timeout(
        Duration::from_millis(500),
        crate::leader::run_named(&j.wired, &j.named, timing, move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            async { Ok(Said::None) }
        }),
    )
    .await;
    assert!(ran.is_err(), "the loop ended on a reading that failed");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "asked while it could not read"
    );
}
