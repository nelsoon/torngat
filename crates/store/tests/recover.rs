//! A stopped survivor of a Raft group that lost its majority, forced to be the only voter
//! (`torngat_store::force_single_voter`, #234): what openraft does with the forced entry, and
//! what the store refuses.
//!
//! Each test runs three voters (ids 1 to 3) on the in-process network, stops them all, copies the
//! survivor's directory, forces the copy and opens it alone with no network, as the recovery
//! command will.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::time::{Duration, Instant};

use openraft::async_runtime::WatchReceiver;
use tempfile::TempDir;
use torngat_store::nonet::NoNetwork;
use torngat_store::testnet::TestNet;
use torngat_store::{
    Forced, HeldMembership, Key, LogPosition, NodeId, OfflineError, Precondition, Store,
    StoredVote, Summary, TypeConfig, default_config, force_single_voter, stored_snapshot, summary,
};
mod common;

use common::{copy_dir, files, members, open, stopped_before_purge, wait_leader};

fn key(name: &str) -> Key {
    Key::new("compute", ["orgs", "acme", "instances", name]).unwrap()
}

/// Three voters formed, with a leader that took a write and that every voter applied (so that
/// the first election is over); the store's bounds shortened so that a write without a quorum
/// answers soon.
async fn three(net: &TestNet, dirs: &[TempDir]) -> Vec<Store> {
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let s = open(net, d.path(), i as NodeId + 1).await;
        stores.push(s.with_timeouts(Duration::from_secs(2), Duration::from_secs(2)));
    }
    stores[0].initialize(members(&[1, 2, 3])).await.unwrap();
    let r = put_on(&stores, key("formed")).await;
    applied(&stores.iter().collect::<Vec<_>>(), r).await;
    stores
}

fn dirs() -> Vec<TempDir> {
    (0..3).map(|_| TempDir::new().unwrap()).collect()
}

/// The store of `id` among `stores`.
fn of(stores: &[Store], id: NodeId) -> &Store {
    stores.iter().find(|s| s.id() == id).unwrap()
}

/// The leader's id, and the two others'.
async fn roles(stores: &[Store]) -> (NodeId, NodeId, NodeId) {
    let leader = wait_leader(&stores.iter().collect::<Vec<_>>(), None).await;
    let others: Vec<NodeId> = (1..=3).filter(|i| *i != leader).collect();
    (leader, others[0], others[1])
}

/// Waits until every store in `stores` has applied `index`.
async fn applied(stores: &[&Store], index: u64) {
    for s in stores {
        s.raft()
            .wait(Some(Duration::from_secs(15)))
            .applied_index_at_least(Some(index), "applied")
            .await
            .unwrap();
    }
}

/// Waits until `s` holds an entry at `index` in its log.
async fn holds(s: &Store, index: u64) {
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .log_index_at_least(Some(index), "held")
        .await
        .unwrap();
}

async fn stop(stores: &[Store]) {
    for s in stores {
        s.shutdown().await.unwrap();
    }
}

/// A copy of the stopped store in `dir`, in a directory of its own.
fn copy_of(dir: &Path) -> TempDir {
    let copy = TempDir::new().unwrap();
    copy_dir(dir, copy.path());
    copy
}

/// Forces the copy in `dir` for `id` from what its summary shows.
async fn force(dir: &Path, id: NodeId) -> (Summary, Forced) {
    let before = summary(dir).await.unwrap();
    let forced = force_single_voter(dir, id, before.last_log.unwrap(), before.vote.unwrap())
        .await
        .unwrap();
    (before, forced)
}

/// Opens the store in `dir` as `id`, alone with no network, and waits until it leads.
async fn open_alone(dir: &Path, id: NodeId) -> Store {
    let s = Store::open(dir, id, default_config(), NoNetwork)
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .current_leader(id, "leads alone")
        .await
        .unwrap();
    s
}

fn term_of(s: &Store) -> u64 {
    s.raft().metrics().borrow_watched().current_term
}

/// The committed membership of `s`: its voter sets and its learners.
fn committed_membership(s: &Store) -> (Vec<std::collections::BTreeSet<NodeId>>, Vec<NodeId>) {
    let m = s.raft().metrics().borrow_watched().clone();
    let m = m.committed_membership_config.membership().clone();
    (
        m.get_joint_config().clone(),
        m.nodes()
            .map(|(id, _)| *id)
            .filter(|id| !m.voter_ids().any(|v| v == *id))
            .collect(),
    )
}

/// Checks what every forced copy must be once it leads: `id` alone, as voter of the committed
/// membership, in the term after the forced one, with everything up to the forced entry applied
/// and a write taken.
async fn leads_alone(s: &Store, id: NodeId, forced: &Forced) {
    // The forced entry and the leader's first entry after it are committed and applied.
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .applied_index_at_least(Some(forced.entry.index + 1), "forced entry applied")
        .await
        .unwrap();
    assert_eq!(term_of(s), forced.vote.term + 1, "it campaigned a term up");
    let (voters, learners) = committed_membership(s);
    assert_eq!(voters, vec![[id].into()], "the only voter");
    assert!(learners.is_empty(), "no learner: {learners:?}");
    let m = s.membership();
    assert_eq!(m.voters, [id].into());
    assert!(m.learners.is_empty());
    let r = s
        .put(key("after"), b"forced".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert!(
        r > forced.entry.index + 1,
        "a write after the forced entry: {r}"
    );
}

/// Row 1 of the spec, and the proof that openraft 0.10.2 starts a forced copy as the spec says
/// (its section 4.3): two of three voters lost; the survivor's copy, forced, leads alone at once,
/// with every write it held, an entry held only by the lost leader and it (never committed, never
/// applied by it) included: the whole log after its applied entry is committed and applied in
/// order, then the forced entry and the leader's first entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_copy_leads_alone_and_applies_its_tail() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, other) = roles(&stores).await;
    let r1 = of(&stores, leader)
        .put(key("acked"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&stores.iter().collect::<Vec<_>>(), r1).await;

    // The leader reaches the survivor, but nothing comes back from it, and the third is cut off:
    // the leader's next entry is held by the leader and the survivor only, and never commits.
    net.partition(&[&[leader], &[other]]);
    net.cut(survivor, leader);
    let before = of(&stores, survivor).progress().0;
    let write = {
        let l = of(&stores, leader).clone();
        tokio::spawn(async move {
            l.put(key("tail"), b"2".to_vec(), Precondition::Absent)
                .await
        })
    };
    holds(of(&stores, survivor), before + 1).await;
    assert!(
        matches!(
            write.await.unwrap(),
            Err(torngat_store::StoreError::Unavailable)
        ),
        "the tail entry was not committed"
    );
    let tail = before + 1;
    assert!(
        of(&stores, survivor).progress().1 < tail,
        "not applied on the survivor"
    );
    stop(&stores).await;

    // Without the forced entry, a copy of the survivor alone never leads (it is one of three).
    // It restores its committed vote: it first names the lost leader (`known_leader` is that
    // one), until the leader's lease and an election timeout have passed (about 2.2 s), then
    // campaigns a term up and names none. On a loaded machine that took more than 3 s (#139:
    // `Some(1)`, the lost leader): the copy is watched until it has campaigned, and for 3 s at
    // least, and it never leads meanwhile.
    let unforced = copy_of(dirs[survivor as usize - 1].path());
    let restored = summary(unforced.path()).await.unwrap().vote.unwrap().term;
    let alone = Store::open(unforced.path(), survivor, default_config(), NoNetwork)
        .await
        .unwrap();
    let watched = Instant::now();
    loop {
        let m = alone.raft().metrics().borrow_watched().clone();
        let seen = || {
            format!(
                "state {:?}, leader {:?}, vote {}; survivor {survivor}, lost leader {leader}",
                m.state, m.current_leader, m.vote
            )
        };
        assert!(
            m.state != openraft::ServerState::Leader && m.current_leader != Some(survivor),
            "an unforced copy led alone: {}",
            seen()
        );
        if m.current_term > restored && watched.elapsed() >= Duration::from_secs(3) {
            break;
        }
        assert!(
            watched.elapsed() < Duration::from_secs(30),
            "an unforced copy never campaigned: {}",
            seen()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(alone.known_leader(), None, "an unforced copy led alone");
    alone.shutdown().await.unwrap();

    // The two others are lost: the survivor's copy is forced and started alone.
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    assert!(forced.written);
    assert_eq!(seen.last_log.unwrap().index, tail);
    assert!(seen.applied.unwrap().index < tail);
    assert_eq!(seen.tail_len(), tail - seen.applied.unwrap().index);
    assert_eq!(seen.voters(), [1, 2, 3].into());
    assert_eq!(
        forced.entry,
        LogPosition {
            term: seen.vote.unwrap().term + 1,
            leader: survivor,
            index: tail + 1,
        }
    );
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    let got = s.get(&key("acked")).await.unwrap().unwrap();
    assert_eq!((got.revision, got.value.as_slice()), (r1, &b"1"[..]));
    let got = s.get(&key("tail")).await.unwrap().unwrap();
    assert_eq!((got.revision, got.value.as_slice()), (tail, &b"2"[..]));
    s.shutdown().await.unwrap();
}
/// A write the leader acknowledged with the survivor's copy of it, before the survivor learned
/// that it committed (everything the leader sent after the survivor's answer is lost): the
/// survivor holds it, has not applied it and does not know it committed. Its forced copy
/// commits and applies it: an acknowledged write is not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_acknowledged_before_the_survivor_learned_its_commit_is_kept() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, other) = roles(&stores).await;
    // The third is cut off: the leader's quorum is itself and the survivor.
    net.isolate(other);
    net.cut_after_next_append(leader, survivor);
    let r = of(&stores, leader)
        .put(key("acked"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    holds(of(&stores, survivor), r).await;
    stop(&stores).await;

    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    assert_eq!(
        seen.last_log.unwrap().index,
        r,
        "the survivor holds the write"
    );
    assert!(seen.applied.unwrap().index < r, "not applied: {seen:?}");
    assert!(
        seen.committed.is_none_or(|c| c.index < r),
        "its commit not known: {seen:?}"
    );
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    let got = s.get(&key("acked")).await.unwrap().unwrap();
    assert_eq!((got.revision, got.value.as_slice()), (r, &b"1"[..]));
    s.shutdown().await.unwrap();
}

/// A stop between the forced vote and the forced entry (only the vote written, by hand here):
/// the copy is refused as moved when forced again with what was read before, with nothing
/// written. The command throws such a copy away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_between_the_vote_and_the_entry_is_refused_as_moved() {
    use openraft::storage::RaftLogStorage;
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (_, survivor, _) = roles(&stores).await;
    stop(&stores).await;
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let seen = summary(copy.path()).await.unwrap();
    let (last, vote) = (seen.last_log.unwrap(), seen.vote.unwrap());

    let mut log = openraft_log_wal::WalLogStore::<TypeConfig>::open(
        copy.path().join("log").to_str().unwrap(),
    )
    .unwrap();
    log.save_vote(&openraft::Vote::new_committed(vote.term + 1, survivor))
        .await
        .unwrap();
    let released = log.released();
    drop(log);
    let _ = released.await;

    let half = summary(copy.path()).await.unwrap();
    assert_eq!(
        half.vote,
        Some(StoredVote {
            term: vote.term + 1,
            node: survivor,
            committed: true
        })
    );
    assert_eq!(half.last_log, Some(last));
    let bytes = files(&copy.path().join("log"));
    let res = force_single_voter(copy.path(), survivor, last, vote).await;
    assert!(matches!(res, Err(OfflineError::Moved { .. })), "{res:?}");
    assert_eq!(summary(copy.path()).await.unwrap(), half);
    assert!(
        files(&copy.path().join("log")) == bytes,
        "a refusal wrote to the log"
    );
}

/// "Leads at once": the forced copy leads without waiting for an election timeout (here a
/// minute). openraft elects at once, with no pre-vote, a node whose vote names itself and that
/// is the only voter of its effective membership (its `is_single_campaigner`): what the forced
/// vote and entry make. Leader restore (a committed vote of its own makes it elect at start,
/// on by default) is turned off here, so that this does not depend on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_copy_leads_before_any_election_timeout() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (_, survivor, _) = roles(&stores).await;
    stop(&stores).await;
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (_, forced) = force(copy.path(), survivor).await;
    let config = openraft::Config {
        election_timeout_min: 60_000,
        election_timeout_max: 61_000,
        enable_leader_restore: Some(false),
        ..default_config()
    };
    let s = Store::open(copy.path(), survivor, config, NoNetwork)
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .current_leader(survivor, "leads before an election timeout")
        .await
        .unwrap();
    leads_alone(&s, survivor, &forced).await;
    s.shutdown().await.unwrap();
}

/// Row 2: the survivor led when the others were lost. Its copy, forced, leads at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_former_leader_leads() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, _, _) = roles(&stores).await;
    let r = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    stop(&stores).await;

    let copy = copy_of(dirs[leader as usize - 1].path());
    let (seen, forced) = force(copy.path(), leader).await;
    let vote = seen.vote.unwrap();
    assert_eq!((vote.node, vote.committed), (leader, true), "its own vote");
    let s = open_alone(copy.path(), leader).await;
    leads_alone(&s, leader, &forced).await;
    assert_eq!(s.get(&key("a")).await.unwrap().unwrap().revision, r);
    s.shutdown().await.unwrap();
}

/// Row 3: the survivor followed a leader that is lost. Its vote is the lost leader's; forced, it
/// is its own, and the copy leads at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_follower_leads() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, _) = roles(&stores).await;
    let r = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&[of(&stores, survivor)], r).await;
    stop(&stores).await;

    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    let vote = seen.vote.unwrap();
    assert_eq!(
        (vote.node, vote.committed),
        (leader, true),
        "the leader's vote"
    );
    assert_eq!(
        forced.vote,
        StoredVote {
            term: vote.term + 1,
            node: survivor,
            committed: true
        }
    );
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    assert_eq!(s.get(&key("a")).await.unwrap().unwrap().revision, r);
    s.shutdown().await.unwrap();
}

/// A log id at `term` of `leader`, at `index`.
fn log_id(term: u64, leader: NodeId, index: u64) -> openraft::alias::LogIdOf<TypeConfig> {
    openraft::LogId {
        leader_id: openraft::impls::leader_id_adv::LeaderId {
            term,
            node_id: leader,
        },
        index,
    }
}

/// Row 4: the survivor had voted for a third candidate at a higher term than any entry of its
/// log (a vote that candidate never got to use). The forced term is that vote's term + 1, above
/// every term the survivor ever voted in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_copy_takes_a_term_above_its_vote() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, candidate) = roles(&stores).await;
    let r = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&[of(&stores, survivor)], r).await;
    let s = of(&stores, survivor);
    let term = term_of(s);
    for id in [leader, candidate] {
        net.unregister(id);
        of(&stores, id).shutdown().await.unwrap();
    }

    // A vote request of the candidate five terms up, whose log is ahead: granted once the
    // survivor's lease of the lost leader has run out.
    let high = term + 5;
    let request = openraft::raft::VoteRequest::new(
        openraft::Vote::new(high, candidate),
        Some(log_id(high - 1, candidate, 1_000)),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !s.raft().vote(request.clone()).await.unwrap().vote_granted {
        assert!(Instant::now() < deadline, "the vote was never granted");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    s.shutdown().await.unwrap();

    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    assert_eq!(
        seen.vote.unwrap(),
        StoredVote {
            term: high,
            node: candidate,
            committed: false
        }
    );
    assert!(seen.last_log.unwrap().term < high);
    assert_eq!(forced.vote.term, high + 1);
    assert_eq!(forced.entry.term, high + 1);
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    s.shutdown().await.unwrap();
}

/// Row 5: the lost leader went on writing after the survivor last heard from it. Its entry at
/// the index after the survivor's last and the forced entry at that index have different log ids
/// (another leader, a higher term), so no node can take one for the other; the forced copy holds
/// the forced entry there, and nothing the lost leader wrote after the cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_forced_entry_shares_no_log_id_with_the_lost_leaders() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, _) = roles(&stores).await;
    let r = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&stores.iter().collect::<Vec<_>>(), r).await;
    net.isolate(survivor);
    let lost = of(&stores, leader)
        .put(key("lost"), b"2".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    stop(&stores).await;

    let at_leader = summary(dirs[leader as usize - 1].path()).await.unwrap();
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    let last = seen.last_log.unwrap();
    assert_eq!(
        lost,
        last.index + 1,
        "the lost leader wrote at the forced entry's index"
    );
    let theirs = at_leader.last_log.unwrap();
    assert_eq!(theirs.index, forced.entry.index);
    assert_ne!(theirs, forced.entry);
    assert_eq!(theirs.leader, leader);
    assert!(forced.entry.term > theirs.term);

    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    assert!(s.get(&key("lost")).await.unwrap().is_none());
    s.shutdown().await.unwrap();
    let after = summary(copy.path()).await.unwrap();
    let held = after.memberships.last().unwrap();
    assert_eq!(
        held.at,
        Some(forced.entry),
        "the forced entry holds its index"
    );
}

/// The survivor's log, past its applied entry, gets one membership entry of the lost leader that
/// never commits: the first entry of a change of the voters to `voters` (the leader, the
/// survivor, the other voter and a learner 4 added before), a joint one. Returns the stopped
/// stores' directories, the survivor and the entry's index.
async fn tail_membership(
    voters: impl Fn(NodeId, NodeId, NodeId) -> [NodeId; 3],
) -> (Vec<TempDir>, NodeId, u64) {
    let net = TestNet::default();
    let dirs = dirs();
    let mut stores = three(&net, &dirs).await;
    let (leader, survivor, other) = roles(&stores).await;
    let learner = TempDir::new().unwrap();
    stores.push(open(&net, learner.path(), 4).await);
    of(&stores, leader)
        .raft()
        .add_learner(4, torngat_store::Node::default(), true)
        .await
        .unwrap();
    // Everything so far is applied everywhere: the survivor's last entry is known.
    let r = put_on(&stores, key("a")).await;
    applied(&stores.iter().collect::<Vec<_>>(), r).await;
    net.partition(&[&[leader], &[other, 4]]);
    net.cut(survivor, leader);
    let change = {
        let l = of(&stores, leader).clone();
        let to = voters(leader, survivor, other).into();
        tokio::spawn(async move {
            l.raft()
                .change_membership(openraft::ChangeMembers::ReplaceAllVoters(to), false)
                .await
        })
    };
    holds(of(&stores, survivor), r + 1).await;
    stop(&stores).await;
    let _ = change.await;
    (dirs, survivor, r + 1)
}

/// Row 6: the survivor's log ends with a membership entry that was never committed (the first
/// entry of a joint change, with a learner made a voter). The forced entry comes after it and is
/// what Raft takes: the survivor alone, no learner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_entry_wins_over_a_membership_in_the_tail() {
    let (dirs, survivor, at) = tail_membership(|leader, survivor, _| [leader, survivor, 4]).await;
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    let joint = seen.memberships.last().unwrap();
    assert_eq!(joint.at.unwrap().index, at);
    assert_eq!(joint.voters.len(), 2, "a joint membership: {joint:?}");
    assert_eq!(joint.voters[0], [1, 2, 3].into());
    assert!(joint.voters[1].contains(&survivor) && joint.voters[1].contains(&4));
    assert_eq!(
        seen.voters(),
        [1, 2, 3, 4].into(),
        "the union of every voter"
    );
    assert!(seen.votes_in_each(survivor));
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    s.shutdown().await.unwrap();
}

/// The survivor's log ends with a membership in which it is not a voter (a change that takes it
/// out, in a joint membership): it is not forced, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forcing_is_refused_for_a_member_that_does_not_vote_in_every_membership() {
    let (dirs, survivor, _) = tail_membership(|leader, _, other| [leader, other, 4]).await;
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let seen = summary(copy.path()).await.unwrap();
    assert!(!seen.votes_in_each(survivor), "{seen:#?}");
    let log = files(&copy.path().join("log"));
    let res = force_single_voter(
        copy.path(),
        survivor,
        seen.last_log.unwrap(),
        seen.vote.unwrap(),
    )
    .await;
    assert!(
        matches!(res, Err(OfflineError::NotAVoter(id)) if id == survivor),
        "{res:?}"
    );
    assert_eq!(summary(copy.path()).await.unwrap(), seen);
    assert!(files(&copy.path().join("log")) == log, "the log changed");
}

/// Row 7: the survivor's log holds no entry past its snapshot (every entry purged). The forced
/// entry follows the purged one, and the copy leads with its state machine's data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_copy_with_an_empty_log_leads() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, _) = roles(&stores).await;
    let mut last = 0;
    for i in 0..5 {
        last = of(&stores, leader)
            .put(key(&format!("k{i}")), vec![i], Precondition::None)
            .await
            .unwrap();
    }
    let s = of(&stores, survivor);
    applied(&[s], last).await;
    let id = log_id(term_of(of(&stores, leader)), leader, last);
    s.raft().trigger().snapshot().await.unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .snapshot(id, "snapshot")
        .await
        .unwrap();
    s.raft().trigger().purge_log(last).await.unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .purged(Some(id), "purged")
        .await
        .unwrap();
    stop(&stores).await;

    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    assert_eq!(seen.purged, seen.last_log, "nothing past the purged entry");
    assert_eq!(seen.applied, seen.last_log);
    assert_eq!(seen.tail_len(), 0);
    assert_eq!(forced.entry.index, last + 1);
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    for i in 0..5u8 {
        let v = s.get(&key(&format!("k{i}"))).await.unwrap().unwrap();
        assert_eq!(v.value, vec![i]);
    }
    s.shutdown().await.unwrap();
}

/// Rows 8 and 9, and what the forced write is: one vote and one entry, nothing else (no commit,
/// no state machine value, no purge). Run again with the same arguments it writes nothing; with
/// a last entry or a vote other than the store's it is refused, with nothing written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forcing_writes_one_vote_and_one_entry_once() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, _) = roles(&stores).await;
    let r = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&[of(&stores, survivor)], r).await;
    stop(&stores).await;
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let seen = summary(copy.path()).await.unwrap();
    let (last, vote) = (seen.last_log.unwrap(), seen.vote.unwrap());
    let rows = |dir: &Path| {
        torngat_store::applied_rows(dir, &torngat_store::Prefix::new("compute", []).unwrap())
            .unwrap()
    };
    let data = rows(copy.path());

    // Refused: another last entry or another vote. Nothing written.
    let log = files(&copy.path().join("log"));
    let other_last = [
        LogPosition {
            index: last.index - 1,
            ..last
        },
        LogPosition {
            index: last.index + 1,
            ..last
        },
        LogPosition {
            term: last.term + 1,
            ..last
        },
        LogPosition {
            leader: last.leader % 3 + 1,
            ..last
        },
    ];
    for other in other_last {
        let res = force_single_voter(copy.path(), survivor, other, vote).await;
        assert!(
            matches!(res, Err(OfflineError::Moved { .. })),
            "{other}: {res:?}"
        );
    }
    let other_vote = [
        StoredVote {
            term: vote.term - 1,
            ..vote
        },
        StoredVote {
            term: vote.term + 1,
            ..vote
        },
        StoredVote {
            node: survivor,
            ..vote
        },
        StoredVote {
            committed: !vote.committed,
            ..vote
        },
    ];
    for other in other_vote {
        let res = force_single_voter(copy.path(), survivor, last, other).await;
        assert!(
            matches!(res, Err(OfflineError::Moved { .. })),
            "{other}: {res:?}"
        );
    }
    assert_eq!(summary(copy.path()).await.unwrap(), seen);
    assert!(
        files(&copy.path().join("log")) == log,
        "a refusal wrote to the log"
    );

    // Written: the vote and one membership entry after the last; nothing else moved.
    let forced = force_single_voter(copy.path(), survivor, last, vote)
        .await
        .unwrap();
    assert!(forced.written);
    let after = summary(copy.path()).await.unwrap();
    assert_eq!(after.vote, Some(forced.vote));
    assert_eq!(after.last_log, Some(forced.entry));
    assert_eq!(
        (after.applied, after.committed, after.purged),
        (seen.applied, seen.committed, seen.purged)
    );
    let mut memberships = seen.memberships.clone();
    memberships.extend([HeldMembership {
        at: Some(forced.entry),
        voters: vec![[survivor].into()],
        learners: [].into(),
    }]);
    assert_eq!(after.memberships, memberships);
    assert_eq!(rows(copy.path()), data, "the state machine changed");

    // Again with the same arguments: already done, nothing written.
    let log = files(&copy.path().join("log"));
    let again = force_single_voter(copy.path(), survivor, last, vote)
        .await
        .unwrap();
    assert_eq!(
        again,
        Forced {
            written: false,
            ..forced
        }
    );
    assert_eq!(summary(copy.path()).await.unwrap(), after);
    assert!(
        files(&copy.path().join("log")) == log,
        "a second run wrote to the log"
    );
}

/// Row 10: refused while the store is open, by this process or another; so is the summary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forcing_is_refused_while_the_store_is_open() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (_, survivor, _) = roles(&stores).await;
    let dir = dirs[survivor as usize - 1].path();
    let res = summary(dir).await;
    assert!(matches!(res, Err(OfflineError::Open(_))), "{res:?}");
    let res = force_single_voter(dir, survivor, position(1, 1, 1), vote(1, 1)).await;
    assert!(matches!(res, Err(OfflineError::Open(_))), "{res:?}");
    // The store still runs as before.
    let r = put_on(&stores, key("still")).await;
    applied(&[of(&stores, survivor)], r).await;
    stop(&stores).await;
}

fn position(term: u64, leader: NodeId, index: u64) -> LogPosition {
    LogPosition {
        term,
        leader,
        index,
    }
}

fn vote(term: u64, node: NodeId) -> StoredVote {
    StoredVote {
        term,
        node,
        committed: true,
    }
}

/// Writes `k` through whichever store leads.
async fn put_on(stores: &[Store], k: Key) -> u64 {
    // Tried again for a while, as a client would after an election.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (leader, _, _) = roles(stores).await;
        match of(stores, leader)
            .put(k.clone(), b"x".to_vec(), Precondition::None)
            .await
        {
            Ok(r) => return r,
            Err(e) => assert!(Instant::now() < deadline, "write never accepted: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A directory without a store is refused, and nothing is made in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_directory_without_a_store_is_refused_and_left_empty() {
    let dir = TempDir::new().unwrap();
    let res = summary(dir.path()).await;
    assert!(
        matches!(res, Err(OfflineError::NotInitialized(_))),
        "{res:?}"
    );
    let res = force_single_voter(dir.path(), 1, position(1, 1, 1), vote(1, 1)).await;
    assert!(
        matches!(res, Err(OfflineError::NotInitialized(_))),
        "{res:?}"
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// A copy whose state machine applied past its log's last entry (a log entry lost in a crash
/// after its commit was applied; made here by putting an older copy's log beside a newer
/// database) is refused, with nothing written: the forced entry must come after everything
/// applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forcing_is_refused_when_the_log_is_behind_its_state_machine() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (_, survivor, _) = roles(&stores).await;
    stop(&stores).await;
    let older = copy_of(dirs[survivor as usize - 1].path());
    let net = TestNet::default();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        stores.push(open(&net, d.path(), i as NodeId + 1).await);
    }
    let r = put_on(&stores, key("a")).await;
    applied(&[of(&stores, survivor)], r).await;
    stop(&stores).await;

    let copy = copy_of(dirs[survivor as usize - 1].path());
    std::fs::remove_dir_all(copy.path().join("log")).unwrap();
    copy_dir(&older.path().join("log"), &copy.path().join("log"));
    let seen = summary(copy.path()).await.unwrap();
    assert!(seen.applied.unwrap().index > seen.last_log.unwrap().index);
    let log = files(&copy.path().join("log"));
    let res = force_single_voter(
        copy.path(),
        survivor,
        seen.last_log.unwrap(),
        seen.vote.unwrap(),
    )
    .await;
    assert!(
        matches!(res, Err(OfflineError::LogBehindApplied { .. })),
        "{res:?}"
    );
    assert_eq!(summary(copy.path()).await.unwrap(), seen);
    assert!(files(&copy.path().join("log")) == log, "the log changed");
}

/// A log that lost its tail is not taken for a stop before the purge, even when the replica's own
/// snapshot covers all it applied: no leader sent it that snapshot. The store simulation fails on
/// such a log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_log_tail_under_the_replicas_own_snapshot_is_told_apart() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, _) = roles(&stores).await;
    let dir = dirs[survivor as usize - 1].path();
    net.unregister(survivor);
    of(&stores, survivor).shutdown().await.unwrap();
    let older = copy_of(dir);
    let s = open(&net, dir, survivor).await;
    let last = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::None)
        .await
        .unwrap();
    applied(&[&s], last).await;
    s.raft().trigger().snapshot().await.unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .metrics(|m| m.snapshot.map(|l| l.index) >= Some(last), "snapshot")
        .await
        .unwrap();
    s.shutdown().await.unwrap();
    stop(&stores).await;

    let copy = copy_of(dir);
    std::fs::remove_dir_all(copy.path().join("log")).unwrap();
    copy_dir(&older.path().join("log"), &copy.path().join("log"));
    let seen = summary(copy.path()).await.unwrap();
    assert!(seen.applied.unwrap().index > seen.last_log.unwrap().index);
    assert_eq!(stored_snapshot(copy.path()).await.unwrap(), seen.applied);
    assert!(!stopped_before_purge(&net, survivor, copy.path(), &seen).await);
}

/// A replica stopped (gracefully) between the install of the leader's snapshot and the purge of
/// its log has applied past its log's last entry. Nothing is lost: the snapshot covers it. An
/// ordinary start repairs it and it follows again; its copy is refused by the forced write until
/// one start with no network, as the recovery command makes, repaired it, and then leads with
/// everything the snapshot held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_stopped_before_its_log_was_purged_is_repaired_by_a_start() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, other) = roles(&stores).await;
    let (l, s) = (of(&stores, leader), of(&stores, survivor));
    let wait = |s: &Store| s.raft().wait(Some(Duration::from_secs(15)));

    // The survivor's state machine stalls on a committed entry, so the snapshot it gets next waits
    // behind it, and the purge of its log behind the snapshot.
    s.stall_apply_until(tokio::time::Instant::now() + Duration::from_secs(10))
        .unwrap();
    let first = l
        .put(key("first"), vec![9], Precondition::None)
        .await
        .unwrap();
    wait(s)
        .metrics(
            |m| m.local_committed.map(|l| l.index) >= Some(first),
            "committed",
        )
        .await
        .unwrap();
    net.isolate(survivor);
    let mut last = 0;
    for i in 0..5 {
        last = l
            .put(key(&format!("k{i}")), vec![i], Precondition::None)
            .await
            .unwrap();
    }
    let id = log_id(term_of(l), leader, last);
    for s in [l, of(&stores, other)] {
        applied(&[s], last).await;
        s.raft().trigger().snapshot().await.unwrap();
        wait(s).snapshot(id, "snapshot").await.unwrap();
        s.raft().trigger().purge_log(last).await.unwrap();
        wait(s).purged(Some(id), "purged").await.unwrap();
    }
    net.heal();
    // Taken, not installed yet; the stop lets the state machine end what it was given.
    holds(s, last).await;
    net.unregister(survivor);
    s.shutdown().await.unwrap();

    let dir = dirs[survivor as usize - 1].path();
    let copy = copy_of(dir);
    let seen = summary(copy.path()).await.unwrap();
    let ends = seen.last_log.unwrap();
    assert!(ends.index < last, "its log was not purged: {seen:?}");
    assert_eq!(seen.applied.map(|a| a.index), Some(last));
    assert!(stopped_before_purge(&net, survivor, copy.path(), &seen).await);
    let res = force_single_voter(copy.path(), survivor, ends, seen.vote.unwrap()).await;
    assert!(
        matches!(res, Err(OfflineError::LogBehindApplied { .. })),
        "{res:?}"
    );

    // The copy: one start with no network, then forced.
    let started = Store::open(copy.path(), survivor, default_config(), NoNetwork)
        .await
        .unwrap();
    started.shutdown().await.unwrap();
    let (repaired, forced) = force(copy.path(), survivor).await;
    assert_eq!(repaired.applied, seen.applied);
    assert_eq!(repaired.last_log, seen.applied);
    let c = open_alone(copy.path(), survivor).await;
    leads_alone(&c, survivor, &forced).await;
    // The original: an ordinary start in its cluster.
    let s = open(&net, dir, survivor).await;
    let r = l
        .put(key("later"), vec![7], Precondition::None)
        .await
        .unwrap();
    applied(&[&s], r).await;
    for s in [&c, &s] {
        let rows: Vec<_> = s.local_dump().unwrap();
        let value = |name: &str| {
            let v = rows.iter().find(|(k, _)| *k == key(name));
            v.map(|(_, v)| v.value.clone())
        };
        assert_eq!(value("first"), Some(vec![9]));
        for i in 0..5 {
            assert_eq!(value(&format!("k{i}")), Some(vec![i]));
        }
        s.shutdown().await.unwrap();
    }
    stop(&stores).await;
}

/// Row 11: after the forced start the store grows again: a new member is added as a learner and
/// made a voter, and both hold what is written then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_store_grows_again() {
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, _) = roles(&stores).await;
    let r = of(&stores, leader)
        .put(key("a"), b"1".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&[of(&stores, survivor)], r).await;
    stop(&stores).await;
    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (_, forced) = force(copy.path(), survivor).await;

    // A network of its own, with a new member that never was one of the three.
    let net = TestNet::default();
    let s = open(&net, copy.path(), survivor).await;
    s.raft()
        .wait(Some(Duration::from_secs(15)))
        .current_leader(survivor, "leads")
        .await
        .unwrap();
    leads_alone(&s, survivor, &forced).await;
    let new_dir = TempDir::new().unwrap();
    let new = open(&net, new_dir.path(), 4).await;
    s.raft()
        .add_learner(4, torngat_store::Node::default(), true)
        .await
        .unwrap();
    s.change_voters_if([survivor, 4].into(), s.membership().id)
        .await
        .unwrap();
    let r = s
        .put(key("b"), b"2".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&[&s, &new], r).await;
    for st in [&s, &new] {
        let (voters, learners) = committed_membership(st);
        assert_eq!(voters, vec![[survivor, 4].into()]);
        assert!(learners.is_empty());
    }
    let rows = |st: &Store| st.local_dump().unwrap();
    assert_eq!(
        rows(&new),
        rows(&s),
        "the new voter holds what the forced one holds"
    );
    new.shutdown().await.unwrap();
    s.shutdown().await.unwrap();
}

/// The copy and the rename the recovery command relies on: a stopped store copied file by file
/// and renamed opens as it was (same rows at the same revisions, same Raft state, writes go on),
/// and the copy changes no byte of the original. A summary leaves the original's log as it was
/// and its Raft state and rows too; opening the database rewrites the database's own files (its
/// journal and keyspace versions), which is why the command reads a copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_store_copied_and_renamed_opens_as_it_was() {
    let net = TestNet::default();
    let root = TempDir::new().unwrap();
    let original = root.path().join("store");
    let s = open(&net, &original, 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;
    for i in 0..30u8 {
        s.put(key(&format!("k{}", i % 7)), vec![i], Precondition::None)
            .await
            .unwrap();
    }
    let rows = s.export().await.unwrap();
    s.shutdown().await.unwrap();
    let bytes = files(&original);

    let new = root.path().join("store.new");
    copy_dir(&original, &new);
    assert!(files(&original) == bytes, "the copy changed the original");
    let renamed = root.path().join("store.renamed");
    std::fs::rename(&new, &renamed).unwrap();
    let seen = summary(&renamed).await.unwrap();
    assert_eq!(summary(&original).await.unwrap(), seen);
    let log = |files: std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>| {
        files
            .into_iter()
            .filter(|(p, _)| p.starts_with("log"))
            .collect::<Vec<_>>()
    };
    assert!(
        log(files(&original)) == log(bytes),
        "the summary changed the original's log"
    );

    let net = TestNet::default();
    let s = open(&net, &renamed, 1).await;
    wait_leader(&[&s], None).await;
    assert_eq!(s.export().await.unwrap(), rows);
    let r = s
        .put(key("after"), b"x".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    assert!(r > seen.last_log.unwrap().index);
    s.shutdown().await.unwrap();
}

/// A transaction in the survivor's uncommitted tail (held by the lost leader and the survivor,
/// never committed, never applied by it) is applied whole by the forced copy: every key it
/// writes, at the entry's index, and its delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_copy_applies_a_transaction_of_its_tail_whole() {
    use torngat_store::{Condition, Operation, Transaction};
    let net = TestNet::default();
    let dirs = dirs();
    let stores = three(&net, &dirs).await;
    let (leader, survivor, other) = roles(&stores).await;
    let r1 = of(&stores, leader)
        .put(key("ticket"), b"t".to_vec(), Precondition::Absent)
        .await
        .unwrap();
    applied(&stores.iter().collect::<Vec<_>>(), r1).await;

    net.partition(&[&[leader], &[other]]);
    net.cut(survivor, leader);
    let before = of(&stores, survivor).progress().0;
    let write = {
        let l = of(&stores, leader).clone();
        let t = Transaction::new(
            vec![Condition::Revision {
                key: key("ticket"),
                revision: r1,
            }],
            vec![
                Operation::Delete { key: key("ticket") },
                Operation::Put {
                    key: key("redeemed"),
                    value: b"t".to_vec(),
                },
                Operation::Put {
                    key: key("node"),
                    value: b"n".to_vec(),
                },
            ],
        );
        tokio::spawn(async move { l.transact(t).await })
    };
    holds(of(&stores, survivor), before + 1).await;
    assert!(
        matches!(
            write.await.unwrap(),
            Err(torngat_store::StoreError::Unavailable)
        ),
        "the tail entry was not committed"
    );
    let tail = before + 1;
    assert!(of(&stores, survivor).progress().1 < tail, "not applied");
    stop(&stores).await;

    let copy = copy_of(dirs[survivor as usize - 1].path());
    let (seen, forced) = force(copy.path(), survivor).await;
    assert_eq!(seen.last_log.unwrap().index, tail);
    let s = open_alone(copy.path(), survivor).await;
    leads_alone(&s, survivor, &forced).await;
    assert!(s.get(&key("ticket")).await.unwrap().is_none());
    for (name, value) in [("redeemed", b"t"), ("node", b"n")] {
        let got = s.get(&key(name)).await.unwrap().unwrap();
        assert_eq!((got.revision, got.value.as_slice()), (tail, &value[..]));
    }
    s.shutdown().await.unwrap();
}
