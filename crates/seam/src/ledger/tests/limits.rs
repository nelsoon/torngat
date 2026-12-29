//! The check against the limits, and the places of the writes on their way.

use torngat_api::quota::QuotaName;
use torngat_store::{Condition, Operation, Transaction};

use super::*;
use crate::ledger::places::{Place, Put, Verdict};

const OWN: &str = "quotas/orgs/acme";

/// A record of `limits`, at the organization's key or at the defaults'.
fn limits(at: &str, limits: Value) -> Vec<u8> {
    let mut record =
        json!({"v": 1, "limits": limits, "by": "operator", "time": "2026-01-01T00:00:00Z"});
    if at != quotas::DEFAULTS {
        record["of"] = json!(Uuid::now_v7());
    }
    serde_json::to_vec(&record).unwrap()
}

fn net(name: &str) -> String {
    format!("network/{WEB}/networks/{name}")
}

/// A write: its key, what it puts and what is stored there.
type Row<'a> = (&'a str, &'a [u8], Option<&'a [u8]>);

/// What the writes of `rows` add.
fn adds(rows: &[Row<'_>]) -> Option<Adds> {
    let keys: Vec<Key> = rows.iter().map(|(k, ..)| key(k)).collect();
    let rows = keys.iter().zip(rows);
    let puts = rows.map(|(k, (_, value, stored))| (k, *value, stored.map(<[u8]>::to_vec)));
    Adds::of(puts).unwrap()
}

fn puts(rows: &[(&str, &[u8])]) -> Vec<Put> {
    let rows: Vec<_> = rows.iter().map(|(k, v)| (*k, *v, None)).collect();
    adds(&rows).map(|a| a.puts).unwrap_or_default()
}

async fn place(ledger: &Ledger, store: &Store, k: &str, v: &[u8]) -> Result<Place, StoreError> {
    ledger
        .admit(store, adds(&[(k, v, None)]).expect("it adds"))
        .await
}

fn create(k: &str, value: &[u8]) -> Transaction {
    let (key, value) = (key(k), value.to_vec());
    let absent = Condition::Absent { key: key.clone() };
    Transaction::new(vec![absent], vec![Operation::Put { key, value }])
}

/// Makes the network `name` as a customer's write does.
async fn make(ledger: &Ledger, store: &Store, name: &str) -> Result<u64, StoreError> {
    let (k, value) = (net(name), network());
    let place = place(ledger, store, &k, &value).await?;
    place.send(store, create(&k, &value)).await
}

fn is_over(answer: &Result<u64, StoreError>) -> bool {
    matches!(answer, Err(StoreError::QuotaExceeded(_)))
}

fn is_busy<T>(answer: &Result<T, StoreError>) -> bool {
    matches!(answer, Err(StoreError::QuotaBusy))
}

/// What a write adds: a create all of it, a change what it makes larger, a start its vCPUs and its memory
/// where it had given them back. A change that only lowers, a stop, a delete and the boot disk that a
/// deleted instance leaves to its customer add nothing.
#[test]
fn what_a_write_adds() {
    let uid = Uuid::now_v7();
    let (i, v) = (
        format!("compute/{WEB}/instances/a"),
        format!("storage/{WEB}/volumes/a"),
    );
    let at = |power, marks| marked(&instance(uid, 9, power, Some("n1")), marks);
    let (on, parked) = (at("running", &[][..]), at("stopped", &["parked"]));
    let starts = at("stopped", &["parked", "start_asked"]);
    let keeps = at("running", &["keep"]);
    let bigger = instance(uid, 10, "running", Some("n1"));
    let (own, kept) = (volume(9, boot_of(uid)), volume(9, Value::Null));
    for (what, k, value, stored, want) in [
        ("a create", &i, &on, None, true),
        ("a start", &i, &starts, Some(&parked), true),
        ("a boot disk's grow", &i, &bigger, Some(&on), true),
        ("no change", &i, &on, Some(&on), false),
        ("a stop", &i, &parked, Some(&on), false),
        ("a boot disk that is kept", &v, &kept, Some(&own), false),
        ("one asked to be kept", &i, &keeps, Some(&on), true),
        ("one to be kept as before", &i, &keeps, Some(&keeps), false),
        ("one not to be kept now", &i, &on, Some(&keeps), false),
        ("a grow", &v, &volume(10, Value::Null), Some(&kept), true),
        (
            "one taken back",
            &v,
            &volume(8, Value::Null),
            Some(&kept),
            false,
        ),
    ] {
        let adds = adds(&[(k, value, stored.map(Vec::as_slice))]);
        assert_eq!(adds.is_some(), want, "{what}");
    }
    let other = net("a").replace("acme", "acme-2");
    let keys = [key(&net("a")), key(&other)];
    let value = network();
    let both = Adds::of(keys.iter().map(|k| (k, value.as_slice(), None)));
    assert!(matches!(both, Err(StoreError::Refused(_))), "{both:?}");
}

/// Each name is held to its own limit: the organization's own, else the default, else what ships. What
/// is over a limit already may still take what adds to another name.
#[test]
fn each_name_is_held_to_the_nearest_limit() {
    let web = |space: &str, kind: &str, name: &str| format!("{space}/{WEB}/{kind}/{name}");
    let i = |name| web("compute", "instances", name);
    let vm = || instance(Uuid::now_v7(), 5, "running", None);
    let shipped = |name| match quotas::shipped(name) {
        torngat_api::quota::QuotaLimit::At(most) => most,
        limit => panic!("{limit:?}"),
    };
    let networks = shipped(QuotaName::Networks);
    let full: Vec<_> = (0..networks).map(|n| net(&format!("n{n}"))).collect();
    let full: Vec<_> = full.iter().map(|k| (k.as_str(), network())).collect();
    for (own, defaults, held, put, over) in [
        (None, None, 0, (net("a"), network()), vec![]),
        (
            None,
            None,
            networks,
            (net("a"), network()),
            vec![("networks", networks, 1)],
        ),
        (
            None,
            Some(json!({"networks": "unlimited"})),
            networks,
            (net("a"), network()),
            vec![],
        ),
        (
            Some(json!({"networks": 3})),
            Some(json!({"networks": "unlimited"})),
            3,
            (net("a"), network()),
            vec![("networks", 3, 1)],
        ),
        // Its own record leaves the name out.
        (
            Some(json!({"vcpus": 1})),
            Some(json!({"networks": 3})),
            3,
            (net("a"), network()),
            vec![("networks", 3, 1)],
        ),
        (
            Some(json!({"networks": 0})),
            None,
            3,
            (i("a"), vm()),
            vec![],
        ),
        (
            Some(json!({"vcpus": 1, "memory_mib": 511, "instances": 0, "storage_gib": 5})),
            None,
            0,
            (i("a"), vm()),
            vec![
                ("instances", 0, 1),
                ("vcpus", 1, 2),
                ("memory_mib", 511, 512),
            ],
        ),
    ] {
        let mut rows = full[..held as usize].to_vec();
        rows.extend(own.clone().map(|l| (OWN, limits(OWN, l))));
        let at = quotas::DEFAULTS;
        rows.extend(defaults.clone().map(|l| (at, limits(at, l))));
        let organization = of_rows(&rows);
        let what = format!("{own:?} {defaults:?} {held} {}", put.0);
        assert_eq!(organization.used(None).networks, held, "{what}");
        let own = puts(&[(&put.0, &put.1)]);
        let verdict = organization.verdict(&n("acme"), &own, [].into_iter());
        let verdict = verdict.unwrap();
        let named: Vec<_> = match &verdict {
            Verdict::Fits => vec![],
            Verdict::Over(over) => (over.iter())
                .map(|o| (o.name.as_str(), o.limit, o.asked))
                .collect(),
            other => panic!("{what}: {other:?}"),
        };
        assert_eq!(named, over, "{what}");
    }
}

/// A key on its way counts as the larger of what is stored and what is held, not as both; and a refusal
/// never rests on the places of others: with them alone in the way, the write is told to come again.
#[test]
fn a_place_counts_as_the_larger_and_refuses_nobody_for_good() {
    let v = format!("storage/{WEB}/volumes/v");
    let own = json!({"storage_gib": 100, "networks": 1});
    let organization = of_rows(&[(OWN, limits(OWN, own)), (&v, volume(60, Value::Null))]);
    let verdict = |own: &[Put], others: &[Put]| {
        let verdict = organization.verdict(&n("acme"), own, others.iter());
        verdict.unwrap()
    };
    let grow = |gib| puts(&[(&v, &volume(gib, Value::Null))]);
    assert_eq!(verdict(&grow(100), &[]), Verdict::Fits);
    assert_eq!(verdict(&grow(90), &grow(100)), Verdict::Fits, "one key");
    let small = puts(&[(&format!("{v}2"), &volume(20, Value::Null))]);
    assert_eq!(verdict(&small, &grow(80)), Verdict::Fits);
    assert_eq!(verdict(&small, &grow(81)), Verdict::Others);
    let large = puts(&[(&format!("{v}2"), &volume(41, Value::Null))]);
    assert!(matches!(verdict(&large, &grow(81)), Verdict::Over(_)));
    // Others hold more than the limit of another name: it is not asked about.
    let networks = puts(&[(&net("a"), &network()), (&net("b"), &network())]);
    assert_eq!(verdict(&small, &networks), Verdict::Fits);
    // An instance's boot disk and its volume are one, also where only one of them is on its way.
    let uid = Uuid::now_v7();
    let vm = puts(&[(
        &format!("compute/{WEB}/instances/a"),
        &instance(uid, 40, "stopped", None),
    )]);
    let boot = puts(&[(
        &format!("storage/{WEB}/volumes/a"),
        &volume(40, boot_of(uid)),
    )]);
    assert_eq!(verdict(&vm, &boot), Verdict::Fits);
}

/// Creates at once against a limit make exactly as many as it lets, and what is refused for good is
/// refused on what is stored alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_at_once_never_pass_a_limit() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    put(&store, OWN, limits(OWN, json!({"networks": 10}))).await;
    let ledger = Arc::new(Ledger::default());
    let creates: Vec<_> = (0..64)
        .map(|i| {
            let (ledger, store) = (ledger.clone(), store.clone());
            tokio::spawn(async move { make(&ledger, &store, &format!("n{i}")).await })
        })
        .collect();
    let (mut made, mut refused) = (0, 0);
    for create in creates {
        match create.await.unwrap() {
            Ok(_) => made += 1,
            answer => {
                assert!(is_over(&answer) || is_busy(&answer), "{answer:?}");
                refused += 1;
            }
        }
    }
    assert_eq!((made, refused), (10, 54));
    let used = ledger.used(&store, org("acme"), Recount).await.unwrap();
    assert_eq!(used.networks, 10);
    assert!(is_over(&make(&ledger, &store, "more").await));
    let gone = store.delete(key(OWN), Precondition::None);
    gone.await.unwrap();
    make(&ledger, &store, "more").await.unwrap();
    store.shutdown().await.unwrap();
}

/// Instances made with a boot disk to be kept, and deleted, leave no more volumes than the limit: the
/// create is what is refused, and what the delete leaves was counted before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kept_boot_disks_never_pass_the_limit_of_volumes() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    put(&store, OWN, limits(OWN, json!({"volumes": 2}))).await;
    let ledger = Ledger::default();
    for (round, want) in [(0_u64, true), (1, true), (2, false), (3, false)] {
        let uid = Uuid::now_v7();
        let i = format!("compute/{WEB}/instances/i{round}");
        let v = format!("storage/{WEB}/volumes/i{round}-boot");
        let vm = marked(&instance(uid, 1, "running", None), &["keep"]);
        let made = match place(&ledger, &store, &i, &vm).await {
            Ok(place) => place.send(&store, create(&i, &vm)).await,
            Err(e) => Err(e),
        };
        assert!(made.is_ok() == want && (want || is_over(&made)), "{made:?}");
        if want {
            // What the scheduler and the instance's end write: neither is checked.
            put(&store, &v, volume(1, boot_of(uid))).await;
            let (key, value) = (key(&v), volume(1, Value::Null));
            let gone = Operation::Delete {
                key: super::key(&i),
            };
            let left = Operation::Put { key, value };
            let end = Transaction::new(vec![], vec![gone, left]);
            store.transact(end).await.unwrap();
        }
        let used = ledger.used(&store, org("acme"), Wait).await.unwrap();
        assert_eq!((used.instances, used.volumes), (0, (round + 1).min(2)));
    }
    store.shutdown().await.unwrap();
}

/// Creates at once while the lead goes back and forth never pass the limit, in what is stored, and
/// both replicas count what is stored. A create may be told to come again, as often as it likes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_at_once_never_pass_a_limit_while_the_lead_changes() {
    const LIMIT: u64 = 10;
    let net_of = TestNet::default();
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let stores = Arc::new(replicas(&net_of, &dirs).await);
    put(&stores[0], OWN, limits(OWN, json!({"networks": LIMIT}))).await;
    let ledgers = Arc::new([Ledger::default(), Ledger::default()]);
    let creates: Vec<_> = (0..64)
        .map(|i| {
            let (ledgers, stores) = (ledgers.clone(), stores.clone());
            tokio::spawn(async move {
                for at in 0..40 {
                    let (ledger, store) = (&ledgers[at % 2], &stores[at % 2]);
                    match make(ledger, store, &format!("n{i}")).await {
                        // It landed now, or before with its answer lost.
                        Ok(_) | Err(StoreError::ConditionFailed { .. }) => return,
                        Err(StoreError::QuotaExceeded(_)) => return,
                        Err(_) => tokio::time::sleep(Duration::from_millis(i % 7 + 1)).await,
                    }
                }
            })
        })
        .collect();
    for turn in 0..4 {
        hand_over(&stores[turn % 2], &stores[(turn + 1) % 2]).await;
    }
    for create in creates {
        create.await.unwrap();
    }
    let networks = prefix("network", &["orgs", "acme"]).unwrap();
    let stored = stores[0].list(&networks, None, 100).await.unwrap().len() as u64;
    assert!((1..=LIMIT).contains(&stored), "{stored}");
    for how in [Wait, Recount] {
        let used = ledgers[0].used(&stores[0], org("acme"), how).await.unwrap();
        assert_eq!(used.networks, stored, "{how:?}");
    }
    hand_over(&stores[0], &stores[1]).await;
    let used = ledgers[1].used(&stores[1], org("acme"), Wait).await;
    assert_eq!(used.unwrap().networks, stored);
    for store in stores.iter() {
        store.shutdown().await.unwrap();
    }
}

/// A place that is given back unused, and one whose write a condition refused, are free at once; while
/// one is held, another is told to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_place_goes_with_the_answer_of_its_write() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    put(&store, OWN, limits(OWN, json!({"networks": 2}))).await;
    put(&store, &net("taken"), network()).await;
    let ledger = Ledger::default();
    let (k, value) = (net("a"), network());
    let held = place(&ledger, &store, &k, &value).await.unwrap();
    let begun = Instant::now();
    assert!(is_busy(&make(&ledger, &store, "b").await));
    assert!(
        begun.elapsed() >= Duration::from_secs(1),
        "it waits a while"
    );
    drop(held);
    let held = place(&ledger, &store, &k, &value).await.unwrap();
    let refused = held.send(&store, create(&net("taken"), &value)).await;
    let refused = matches!(refused, Err(StoreError::ConditionFailed { .. }));
    assert!(refused);
    make(&ledger, &store, "b").await.unwrap();
    assert!(is_over(&make(&ledger, &store, "c").await));
    store.shutdown().await.unwrap();
}

/// A write whose answer was lost keeps its place until a barrier has answered: while nothing is applied,
/// what it may still take is given to nobody. It landed: then it is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_without_an_answer_keeps_its_place_until_a_barrier() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let short = Duration::from_millis(300);
    let store = store.with_timeouts(Duration::from_secs(5), short);
    put(&store, OWN, limits(OWN, json!({"networks": 1}))).await;
    let ledger = Ledger::default();
    let (k, value) = (net("a"), network());
    let held = place(&ledger, &store, &k, &value).await.unwrap();
    let stalled = Instant::now() + Duration::from_secs(2);
    store.stall_apply_until(stalled).unwrap();
    let lost = held.send(&store, create(&k, &value)).await;
    assert!(matches!(lost, Err(StoreError::Unavailable)), "{lost:?}");
    let mut now = make(&ledger, &store, "b").await;
    while is_busy(&now) || matches!(now, Err(StoreError::Unavailable)) {
        now = make(&ledger, &store, "b").await;
    }
    assert!(is_over(&now), "{now:?}");
    store.shutdown().await.unwrap();
}

/// A caller that goes away while its write waits for the answer leaves the place to the barrier too; one
/// that goes before it was sent leaves it free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_whose_caller_went_away_is_counted() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    put(&store, OWN, limits(OWN, json!({"networks": 1}))).await;
    let ledger = Arc::new(Ledger::default());
    let (reached, _go) = store.pause_after_next_put(key(&net("a")));
    let caller = tokio::spawn({
        let (ledger, store) = (ledger.clone(), store.clone());
        async move { make(&ledger, &store, "a").await }
    });
    reached.await.unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    let mut now = make(&ledger, &store, "b").await;
    while is_busy(&now) {
        now = make(&ledger, &store, "b").await;
    }
    assert!(is_over(&now), "{now:?}");
    store.shutdown().await.unwrap();
}

/// The places outlive what is counted: a watch that was cut, a build that was given up and a recount leave
/// them, and a write is checked with them once its organization is counted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_places_outlive_what_is_counted() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    // The store gives no lead before it has an entry.
    put(&store, "platform/nodes/n1", b"{}".to_vec()).await;
    let (mut task, _) = a_task(&store);
    let lead = store.lead_token().unwrap();
    let value = network();
    let of = |name: &str| adds(&[(&net(name), &value, None)]).unwrap();
    let rows = || {
        let own = limits(OWN, json!({"networks": 2}));
        of_rows(&[(OWN, own), (&net("a"), network())])
    };
    let count_again = |task: &mut Task, number| {
        let found = task.admit(lead, of("c"));
        assert!(matches!(found, Admitted::Building(_)), "{number}");
        task.built(n("acme"), number, Ok(rows()));
    };
    let known = task.organizations.get_mut(&n("acme")).unwrap();
    known.built = Some(rows());
    let Admitted::Place(_held) = task.admit(lead, of("b")) else {
        panic!("there is room for one");
    };
    let full = |task: &mut Task, when: &str| {
        let now = task.admit(lead, of("c"));
        assert!(matches!(now, Admitted::Others), "{when}");
    };
    full(&mut task, "held");
    assert!(task.changed(Err(StoreError::WatchLagged)).is_continue());
    count_again(&mut task, 2);
    full(&mut task, "after a watch that was cut");
    let Found::Building(_) = task.found(org("acme"), true) else {
        panic!("a recount");
    };
    full(&mut task, "during a recount");
    task.built(n("acme"), 3, Ok(rows()));
    full(&mut task, "after a recount");
    task.organizations.remove(&n("acme"));
    let Found::Building(_) = task.found(org("acme"), false) else {
        panic!("a build");
    };
    task.organizations.get_mut(&n("acme")).unwrap().build = None;
    count_again(&mut task, 5);
    full(&mut task, "after a build that was given up");
    store.shutdown().await.unwrap();
}

/// A record of limits that cannot be read lets nothing be added to a name that it decides, until it is
/// written again: the organization's own, and the defaults wherever they are followed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_that_cannot_be_read_refuse_until_they_are_written_again() {
    keep_the_log();
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    // The store gives no lead before it has an entry.
    put(&store, "platform/nodes/n1", b"{}".to_vec()).await;
    let ledger = Ledger::default();
    make(&ledger, &store, "a").await.unwrap();
    let unreadable = |answer: Result<u64, StoreError>, what: &str| {
        let is = matches!(answer, Err(StoreError::QuotaUnreadable));
        assert!(is, "{what}: {answer:?}");
    };
    let good = limits(OWN, json!({"networks": 9}));
    let next_version = limits(OWN, json!({}));
    let next_version = String::from_utf8(next_version).unwrap();
    let next_version = next_version.replace(r#""v":1"#, r#""v":2"#).into_bytes();
    for (i, bad) in [b"Marker-51ab".to_vec(), next_version].iter().enumerate() {
        put(&store, OWN, bad.clone()).await;
        unreadable(make(&ledger, &store, "b").await, "its own");
        // A count tells what it holds all the same.
        let used = ledger.used(&store, org("acme"), Recount).await.unwrap();
        assert_eq!((used.networks, used.unreadable), (1 + i as u64, 0));
        put(&store, OWN, good.clone()).await;
        let name = format!("repaired{i}");
        make(&ledger, &store, &name).await.unwrap();
    }
    put(&store, quotas::DEFAULTS, b"Marker-51ab".to_vec()).await;
    make(&ledger, &store, "decided").await.unwrap();
    let gone = store.delete(key(OWN), Precondition::None);
    gone.await.unwrap();
    unreadable(make(&ledger, &store, "b").await, "the defaults");
    let good = limits(quotas::DEFAULTS, json!({}));
    put(&store, quotas::DEFAULTS, good).await;
    make(&ledger, &store, "b").await.unwrap();
    let said = logged_by("ledger", "the limits of a quota");
    assert!(!said.is_empty());
    assert_eq!(logged_by("", "Marker-51ab"), [] as [String; 0]);
    store.shutdown().await.unwrap();
}

/// A write is sent in the lead that its place was taken in, or not at all; and a write of the old leader
/// that landed, its answer lost, is in the first check of the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_lead_loses_no_write() {
    let net_of = TestNet::default();
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let stores = replicas(&net_of, &dirs).await;
    let (a, b) = (&stores[0], &stores[1]);
    put(a, OWN, limits(OWN, json!({"networks": 2}))).await;
    let ledgers = [Arc::new(Ledger::default()), Arc::new(Ledger::default())];
    // Both count, so that neither reads its copy again below.
    make(&ledgers[0], a, "a").await.unwrap();
    let (k, value) = (net("late"), network());
    let late = place(&ledgers[0], a, &k, &value).await.unwrap();
    hand_over(a, b).await;
    let refused = late.send(a, create(&k, &value)).await;
    let refused = matches!(refused, Err(StoreError::NotLeader { .. }));
    assert!(refused, "of another lead");

    // The answer is lost: the caller goes away once the write landed.
    let (reached, _go) = b.pause_after_next_put(key(&net("b")));
    let caller = tokio::spawn({
        let (ledger, store) = (ledgers[1].clone(), b.clone());
        async move { make(&ledger, &store, "b").await }
    });
    reached.await.unwrap();
    caller.abort();
    let _ = caller.await;
    hand_over(b, a).await;
    let answer = make(&ledgers[0], a, "c").await;
    assert!(is_over(&answer), "{answer:?}");

    // The places of a lead that ended are nobody's in the next.
    let gone = a.delete(key(&net("b")), Precondition::None);
    gone.await.unwrap();
    let _old = place(&ledgers[0], a, &k, &value).await.unwrap();
    hand_over(a, b).await;
    hand_over(b, a).await;
    make(&ledgers[0], a, "c").await.unwrap();
    for store in &stores {
        store.shutdown().await.unwrap();
    }
}
