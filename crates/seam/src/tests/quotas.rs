//! Which writes are checked against a quota (#145), in both forms of the handle. The check itself:
//! `crates/seam/src/ledger/tests/limits.rs`.

use serde_json::json;
use tempfile::TempDir;
use torngat_api::Scope;
use torngat_api::quota::{QuotaLimit, QuotaLimits, QuotaName};
use torngat_store::{Condition, Operation, Precondition, StoreError, Transaction};
use uuid::Uuid;

use super::api_callers::forms;
use super::customers_write::{Kind, issued, kinds};
use super::{code_of, key, n, open};
use crate::{Caller, OpError, QuotaAsk, Seam};

/// The limits of `acme`.
fn at_most(networks: u64) -> Vec<u8> {
    let limits = json!({"networks": networks});
    let record = json!({"v": 1, "of": Uuid::now_v7(), "limits": limits, "by": "operator",
        "time": "2026-01-01T00:00:00Z"});
    serde_json::to_vec(&record).unwrap()
}

fn is_over(answer: &Result<u64, StoreError>) -> bool {
    match answer {
        Err(StoreError::QuotaExceeded(over)) => {
            let named = |o: &torngat_store::QuotaOver| {
                [&o.name, &o.layer, &o.of] == ["networks", "organization", "orgs/acme"]
            };
            over.len() == 1 && over.iter().all(named)
        }
        _ => false,
    }
}

/// Each kind of caller, whether what it writes is what customers ask, and why not. A kind that is added
/// does not build before `Caller::writes_for_customers` names it, and fails here until it has its line.
#[test]
fn every_caller_is_classified_for_the_quotas() {
    let classified = [
        (Caller::Tenant, true, ""),
        (
            Caller::Scheduling,
            false,
            "the platform's own writes, for what was let in already",
        ),
        (
            Caller::Serving,
            false,
            "the nodes' reports, and the operators' API",
        ),
        (
            Caller::Platform,
            false,
            "the platform's own organization, which has no limit",
        ),
    ];
    for (caller, checked, why) in classified {
        // No catch-all: a new kind is added to the list above too.
        match caller {
            Caller::Tenant | Caller::Scheduling | Caller::Serving | Caller::Platform => {}
        }
        assert_eq!(caller.writes_for_customers(), checked, "{caller:?}: {why}");
        assert_eq!(why.is_empty(), checked, "{caller:?} says why it is not");
    }
}

/// A customer's create over the limit is refused, by itself and in a transaction, in both forms, and
/// gives its uid back; the same write of the platform's is not checked, and counts for the next one. The
/// two forms, and the operators' handle beside them, count as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_s_create_is_checked_and_the_platform_s_is_not() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    let operators = here.clone().for_operators();
    // The platform's own write of a customer's network is the scheduling program's.
    let scheduling = Seam::scheduling(store.clone());
    let limit = |networks| {
        let own = key("quotas/orgs/acme");
        operators.put(own, at_most(networks), Precondition::None)
    };
    let [_, _, _, network]: [Kind; 4] = kinds();
    let mut held = 0;
    for (seam, form) in [(&here, "here"), (&over.seam, "over")] {
        limit(held + 1).await.unwrap();
        network
            .make(seam, &format!("a-{form}"), issued(seam).await)
            .await
            .unwrap();
        let uid = issued(seam).await;
        let name = format!("b-{form}");
        let alone = network.make(seam, &name, uid).await;
        assert!(is_over(&alone), "{form}: {alone:?}");
        let (at, value) = (network.key(&name), network.new_record(&name, uid));
        let create = Transaction::new(
            vec![Condition::Absent { key: at.clone() }],
            vec![Operation::Put { key: at, value }],
        );
        let among = seam.transact(create).await;
        assert!(is_over(&among), "{form}: {among:?}");
        // A name that is taken is said so, as without a quota.
        limit(held + 2).await.unwrap();
        let taken = network.make(seam, &format!("a-{form}"), uid).await;
        let conflict = matches!(
            taken,
            Err(StoreError::PreconditionFailed { current: Some(_) })
        );
        assert!(conflict, "{form}: {taken:?}");
        // The uid that was refused was not used.
        network.make(seam, &name, uid).await.unwrap();
        // The platform goes on.
        let name = format!("c-{form}");
        let made = network.make(&scheduling, &name, Uuid::now_v7()).await;
        made.unwrap();
        held += 3;
        let used = |of: &Seam| {
            let of = of.clone();
            let acme = torngat_api::Scope::Organization { org: n("acme") };
            async move {
                let quota = of.quota_use(&acme, QuotaAsk::Wait).await.unwrap();
                quota.used.networks
            }
        };
        assert_eq!(used(&operators).await, held);
        let name = format!("d-{form}");
        let more = network.make(seam, &name, issued(seam).await).await;
        assert!(is_over(&more), "{form}");
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// The customers' caller reads the quota of an organization and of a project of it, with the limits of the
/// organization as they are enforced, in both forms; it may not wait for a count, nor ask a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_caller_reads_the_quota_and_waits_for_nothing() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    let acme = Scope::Organization { org: n("acme") };
    let web = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let [_, _, _, network]: [Kind; 4] = kinds();
    let made = network.make(&here, "a", issued(&here).await).await;
    made.unwrap();
    let shipped = |name| Some(crate::quotas::shipped(name));
    let own = key("quotas/orgs/acme");
    let set = |value| store.put(own.clone(), value, Precondition::None);
    for org in ["acme", "system"] {
        let of = key(&format!("tenancy/organizations/{org}"));
        let made = store.put(of, b"{}".to_vec(), Precondition::Absent).await;
        made.unwrap();
    }
    for seam in [&here, &over.seam] {
        for ask in [QuotaAsk::Wait, QuotaAsk::Recount] {
            let refused = seam.quota_use(&acme, ask).await;
            let is_refused = matches!(&refused, Err(OpError::Store(StoreError::Refused(why)))
                if why.contains(" may not "));
            assert!(is_refused, "{refused:?}");
        }
        let quota = async |of: &Scope| loop {
            match seam.quota_use(of, QuotaAsk::AtOnce).await {
                Ok(quota) => return quota,
                Err(OpError::Store(StoreError::Unavailable)) => tokio::task::yield_now().await,
                Err(e) => panic!("{e:?}"),
            }
        };
        store.delete(own.clone(), Precondition::None).await.unwrap();
        let none = quota(&acme).await;
        assert_eq!(none.used.networks, 1);
        assert_eq!(none.limits, QuotaLimits::default());
        assert_eq!(none.in_force, QuotaLimits::new(shipped));

        set(at_most(7)).await.unwrap();
        let networks = |name| (name == QuotaName::Networks).then_some(QuotaLimit::At(7));
        let limited = quota(&acme).await;
        assert_eq!(limited.limits, QuotaLimits::new(networks));
        let both = QuotaLimits::new(|name| networks(name).or_else(|| shipped(name)));
        assert_eq!(limited.in_force, both);
        let of_project = quota(&web).await;
        assert_eq!(of_project.used.networks, 1);
        assert_eq!(of_project.used.projects, 0);
        assert_eq!(of_project.in_force, both);

        // Not told as "no limit".
        set(b"damaged".to_vec()).await.unwrap();
        let unknown = quota(&acme).await;
        assert_eq!(unknown.limits, QuotaLimits::default());
        assert_eq!(unknown.in_force, QuotaLimits::default());
        let system = Scope::Organization { org: n("system") };
        let unlimited = QuotaLimits::new(|_| Some(QuotaLimit::UNLIMITED));
        assert_eq!(quota(&system).await.in_force, unlimited);
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// A write that its conditions refuse is answered as that, by position, also when the quota refuses it: at
/// the limit, and with limits that cannot be read; in both forms. The quota's answer is for one whose
/// conditions hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_that_fails_is_said_before_the_quota() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    let [_, _, _, network]: [Kind; 4] = kinds();
    let made = network.make(&here, "a", issued(&here).await).await.unwrap();
    let other = network.make(&here, "other", issued(&here).await).await;
    other.unwrap();
    let own = key("quotas/orgs/acme");
    for limits in [at_most(2), b"damaged".to_vec()] {
        let put = store.put(own.clone(), limits, Precondition::None);
        put.await.unwrap();
        for seam in [&here, &over.seam] {
            let create = async |name: &str, first: Condition| {
                let uid = issued(seam).await;
                let (at, value) = (network.key(name), network.new_record(name, uid));
                let absent = Condition::Absent { key: at.clone() };
                let put = Operation::Put { key: at, value };
                let txn = Transaction::new(vec![first, absent], vec![put]);
                seam.transact(txn).await
            };
            let there = || Condition::Exists {
                key: network.key("other"),
            };
            let failed = match create("a", there()).await {
                Err(StoreError::ConditionFailed { failed }) => failed,
                other => panic!("{other:?}"),
            };
            let failed: Vec<_> = failed.iter().map(|f| (f.position, f.current)).collect();
            assert_eq!(failed, [(1, Some(made))]);
            let alone = network.make(seam, "a", issued(seam).await).await;
            let current = match alone {
                Err(StoreError::PreconditionFailed { current }) => current,
                other => panic!("{other:?}"),
            };
            assert_eq!(current, Some(made));
            let refused = create("b", there()).await;
            let by_quota = matches!(
                refused,
                Err(StoreError::QuotaExceeded(_) | StoreError::QuotaUnreadable { .. })
            );
            assert!(by_quota, "{refused:?}");
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// A caller whose writes are checked reaches the store by no write that skips the check: the handle writes
/// at these places alone, and each that a customer's put can come to first asks what it adds.
#[test]
fn no_write_of_the_handle_skips_the_check() {
    let lib = code_of("src/lib.rs");
    let writes = [
        "store.put(",
        "store.transact(",
        "store.transact_in(",
        "store.delete(",
    ];
    let mut found = Vec::new();
    let (mut within, mut asks) = (String::new(), false);
    for line in lib[0].1.lines() {
        if let Some((_, name)) = line.split_once("fn ") {
            within = name.split(['(', '<']).next().unwrap().to_owned();
            asks = false;
        }
        asks |= line.contains("self.adds(h, ");
        if writes.iter().any(|w| line.contains(w)) {
            found.push((within.clone(), asks));
        }
    }
    let found: Vec<_> = found.iter().map(|(f, asks)| (f.as_str(), *asks)).collect();
    // A delete adds nothing; `transact_in` is the scheduling caller's alone, behind its fence.
    assert_eq!(
        found,
        [
            ("put", true),
            ("delete", false),
            ("transact", true),
            ("transact_in", false),
        ]
    );
}
