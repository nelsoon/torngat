//! Which writes are checked against a quota (#145), in both forms of the handle. The check itself:
//! `crates/seam/src/ledger/tests/limits.rs`.

use serde_json::json;
use tempfile::TempDir;
use torngat_store::{Condition, Operation, Precondition, StoreError, Transaction};
use uuid::Uuid;

use super::api_callers::forms;
use super::customers_write::{Kind, issued, kinds};
use super::{code_of, key, n, open};
use crate::{Caller, QuotaAsk, Seam};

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
    let operators = here.clone().of_caller(Caller::Serving);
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
        let made = network.make(&operators, &name, Uuid::now_v7()).await;
        made.unwrap();
        held += 3;
        let used = |of: &Seam| {
            let of = of.clone();
            let acme = torngat_api::Scope::Organization { org: n("acme") };
            async move { of.quota_use(&acme, QuotaAsk::Wait).await.unwrap().networks }
        };
        assert_eq!(used(&operators).await, held);
        let name = format!("d-{form}");
        let more = network.make(seam, &name, issued(seam).await).await;
        assert!(is_over(&more), "{form}");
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
