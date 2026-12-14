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
use crate::members::Roster;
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
    // A majority answered, every answer `NONE`: the cluster has no leader. Not when fewer
    // answered.
    let t = count(&voters(3), 1, &[(2, Said::None), (3, Said::None)], &records);
    assert!(t.no_leader && t.agreed.is_none());
    let t = count(&voters(3), 1, &[(2, Said::None)], &records);
    assert!(!t.no_leader);
    // A joint membership counts as the union of its sets (given as `voter_ids()` gives it).
    let t = count(&[1, 2, 3, 4], 1, &f9(&[2, 3]), &records);
    assert_eq!((t.needed, t.agreed), (3, None));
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

    // On the replica: a leader its records hold is known; one dropped is not held.
    assert_eq!(
        r.wired.take_agreed(&named_by(2, &r.creds[&2], 2)),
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
/// it again renews it, one that agrees on another replaces it, and it ends once the records hold
/// its id. (A round with no agreed leader does not touch it: [`Wired::take_agreed`] is only
/// called with one.) The source filter takes its address only while it lasts.
#[test]
fn an_introduction_ends_with_its_life_and_with_its_record() {
    let slot = Introductions::with_life(Duration::from_secs(60));
    let t0 = Instant::now();
    let s = Duration::from_secs;
    let d = record(9, Kind::Controller);
    assert!(slot.hold(d.clone(), t0));
    assert_eq!(slot.current(&[], t0 + s(59)), Some(d.clone()));
    assert!(slot.admits(ip(9), t0 + s(59)));
    assert!(!slot.admits(ip(8), t0 + s(59)));
    assert_eq!(slot.current(&[], t0 + s(61)), None);
    assert!(!slot.admits(ip(9), t0 + s(61)));
    // Renewed by a round that agrees on it again.
    assert!(slot.hold(d.clone(), t0));
    assert!(!slot.hold(d.clone(), t0 + s(50)));
    assert_eq!(slot.current(&[], t0 + s(109)), Some(d.clone()));
    // Replaced by another.
    let e = record(10, Kind::Controller);
    assert!(slot.hold(e.clone(), t0 + s(50)));
    assert_eq!(slot.current(&[], t0 + s(60)), Some(e.clone()));
    assert!(!slot.admits(ip(9), t0 + s(60)));
    // Ended once the records hold its id (of any state): for good.
    let mut held = controllers(&[1]);
    held.push(Member {
        removed: true,
        ..e.clone()
    });
    assert_eq!(slot.current(&held, t0 + s(60)), None);
    assert_eq!(slot.current(&[], t0 + s(60)), None);
    assert_eq!(slot.held(), None);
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

/// Before TLS: a stranger's address is closed; once a leader is introduced, its address reaches
/// the handshake; once a round agrees on a leader the records hold, it is closed again.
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
        r.wired.take_agreed(&named_by(2, &r.creds[&2], 2)),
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
        address: SocketAddr::new(ip(9), 7445),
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
        Some(ip(9)),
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
