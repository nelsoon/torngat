//! The lists of the two callers for the API (#571), written out: here and not beside the lists, as a
//! file under `src/` that names a join's registration is one of the platform's
//! (`a_registration_is_named_only_by_the_join_and_the_api`, `crates/controller/src/join.rs`).

use std::collections::BTreeSet;

use torngat_seam::bounds::Bounds;
use torngat_seam::server::{PLATFORM_CALLS, SERVING_CALLS, TENANT_CALLS};
use torngat_seam::{Caller, List};

/// How many operations `calls` holds: which they are is pinned beside the lists of calls
/// (`crates/seam/src/tests/api_callers.rs`).
fn operations(calls: &[&[&str]]) -> usize {
    let all = calls.iter().flat_map(|l| l.iter());
    all.filter(|c| c.starts_with("/torngat.seam.v1.Operations/"))
        .count()
}

/// The calls of `Store` that every caller may make, and the four of the API's.
const STORE_CALLS: [&str; 15] = [
    "ApplyReadIndex",
    "ConfirmLeader",
    "Delete",
    "Describe",
    "Get",
    "List",
    "LocalGet",
    "Put",
    "ReadBehindLeader",
    "ReadPrefixes",
    "ReadSet",
    "Transact",
    "View",
    "WaitApplied",
    "Watch",
];

/// The lists of the two callers, whole. Each is a wall between the sides of the API: a change here
/// is a change of what a program that is taken over reaches (docs/SECURITY-NOTES.md, the seam).
#[test]
fn the_callers_lists_known_answer() {
    let platform_reads = [
        "compute",
        "holds/ended",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/orgs",
        "iam/gone/platform",
        "iam/orgs",
        "iam/platform",
        "images",
        "network",
        "ops",
        "platform/bootchecks",
        "platform/holdnotes",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/nodeidentities",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/raft/cleared",
        "platform/raft/first",
        "platform/raft/members",
        "platform/raft/nextid",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/volumetypes",
        "quotas/orgs",
        "quotas/projects/system",
        "storage",
        "tenancy",
    ];
    let platform_writes = [
        "compute/orgs/system",
        "holds/ended",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/platform",
        "iam/orgs/*/supportrequests",
        "iam/orgs/system",
        "iam/platform/providerchange",
        "iam/platform/providers",
        "iam/platform/state",
        "images/images",
        "images/orgs/system",
        "network/orgs/system",
        "ops/imagerequests/orgs/system",
        "ops/operations/orgs/system",
        "ops/operations/platform",
        "ops/requests/orgs/system",
        "ops/volumerequests/orgs/system",
        "platform/holdnotes",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/volumetypes",
        "quotas/orgs",
        "quotas/projects/system",
        "storage/orgs/system",
        "tenancy/organizations",
        "tenancy/orgs/system",
        "tenancy/requests",
        "tenancy/state/organizations",
        "tenancy/state/orgs/*/projects",
        "tenancy/state/orgs/system",
    ];
    let platform_deletes = [
        "iam/gone/orgs",
        "iam/orgs",
        "network/allocations",
        "ops/imagerequests/orgs",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
        "tenancy/orgs/*/infolder",
    ];
    let tenant_reads = [
        "compute/orgs",
        "holds/orgs",
        "iam/emergency/orgs",
        "iam/gone/orgs",
        "iam/orgs",
        "images/orgs",
        "network/orgs",
        "ops/imagerequests/orgs",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
        "platform/providernetworks",
        "platform/settings/adminkeys",
        "platform/settings/images",
        "platform/volumetypes",
        "quotas/projects",
        "storage/orgs",
        "tenancy/organizations",
        "tenancy/orgs",
        "tenancy/state/organizations",
        "tenancy/state/orgs",
    ];
    let tenant_writes = [
        "compute/orgs",
        "iam/gone/orgs",
        "iam/orgs",
        "images/orgs",
        "network/orgs",
        "ops/imagerequests/orgs",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
        "quotas/projects",
        "storage/orgs",
        "tenancy/organizations",
        "tenancy/orgs",
        "tenancy/state/organizations",
        "tenancy/state/orgs",
    ];
    let tenant_writes_but = [
        "compute/orgs/system",
        "iam/gone/orgs/system",
        "iam/orgs/system",
        "images/orgs/system",
        "network/orgs/system",
        "ops/imagerequests/orgs/system",
        "ops/operations/orgs/system",
        "ops/requests/orgs/system",
        "ops/volumerequests/orgs/system",
        "quotas/projects/system",
        "storage/orgs/system",
        "tenancy/organizations/system",
        "tenancy/orgs/system",
        "tenancy/state/organizations/system",
        "tenancy/state/orgs/system",
    ];
    let t = Caller::Tenant;
    assert_eq!(t.reads().allowed, tenant_reads);
    assert_eq!(t.writes().allowed, tenant_writes);
    assert!(t.reads().but.is_empty());
    assert_eq!(t.writes().but, tenant_writes_but);
    assert!(t.deletes_only().allowed.is_empty());
    let p = Caller::Platform;
    assert_eq!(p.reads().allowed, platform_reads);
    assert_eq!(
        p.reads().but,
        ["platform/settings/admintoken", "platform/settings/tpmroots"]
    );
    assert_eq!(p.writes().allowed, platform_writes);
    assert_eq!(
        p.writes().but,
        [
            "platform/settings/adminkeys",
            "platform/settings/admintoken",
            "platform/settings/level",
            "platform/settings/tpmroots",
        ]
    );
    assert_eq!(p.deletes_only().allowed, platform_deletes);
    assert!(p.deletes_only().but.is_empty());
    for c in [Caller::Serving, Caller::Scheduling] {
        assert!(c.deletes_only().allowed.is_empty(), "{c:?}");
    }
    for c in [t, p] {
        assert_eq!(c.local_gets(), ["platform/settings/adminkeys"], "{c:?}");
        // What it may write or delete it may read: a condition reads its key.
        for w in c.writes().allowed.iter().chain(c.deletes_only().allowed) {
            assert!(c.reads().holds_key(w), "{c:?}: {w}");
        }
    }
    // The bounds of each one's socket.
    let bounds = |calls_in_flight, full_readings, backups, project_ends| Bounds {
        calls_in_flight,
        watches: 16,
        views: 2,
        full_readings,
        backups,
        project_ends,
    };
    assert_eq!(Bounds::of(t), bounds(1024, 4, 0, 1));
    assert_eq!(Bounds::of(p), bounds(256, 2, 1, 1));
    // Of another service, the customers' program has one call: that it serves (protocol 17).
    let says: &[&str] = &["/torngat.seam.v1.Serving/State"];
    for (calls, others) in [(TENANT_CALLS, says), (PLATFORM_CALLS, &[])] {
        let store = calls.iter().flat_map(|l| l.iter());
        let mut store: Vec<_> = store
            .filter_map(|c| c.strip_prefix("/torngat.seam.v1.Store/"))
            .collect();
        store.sort_unstable();
        assert_eq!(store, STORE_CALLS);
        let all: usize = calls.iter().map(|l| l.len()).sum();
        assert_eq!(
            all,
            STORE_CALLS.len() + operations(calls) + others.len(),
            "of another service"
        );
        let held: Vec<_> = calls.iter().flat_map(|l| l.iter()).collect();
        assert!(others.iter().all(|c| held.contains(&c)), "{others:?}");
    }
}

/// Whether the caller of `of` may do to every key of `list` what `of` allows.
fn inside(list: &List, of: &List) -> bool {
    let under = |path: &str, rule: &str| {
        path.strip_prefix(rule)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    list.allowed.iter().all(|a| {
        of.allowed.iter().any(|o| under(a, o))
            // What the wider list leaves out, the narrower does not hold or leaves out too.
            && of.but.iter().all(|b| {
                !under(a, b) && (!under(b, a) || list.but.iter().any(|own| under(b, own)))
            })
    })
}

/// Until each side of the API is a program, its routes run on the serving program's handle (#571),
/// while the API's tests run on each side's own: what a side may do, the serving program may do too.
/// A key added to a side's list alone would pass those tests and be refused in the running program.
#[test]
fn each_side_s_lists_lie_inside_the_serving_caller_s() {
    let serving = Caller::Serving;
    let calls: BTreeSet<_> = SERVING_CALLS.iter().flat_map(|l| l.iter()).collect();
    for (side, its_calls) in [
        (Caller::Tenant, TENANT_CALLS),
        (Caller::Platform, PLATFORM_CALLS),
    ] {
        assert!(inside(side.reads(), serving.reads()), "{side:?} reads");
        assert!(inside(side.writes(), serving.writes()), "{side:?} writes");
        assert!(
            inside(side.deletes_only(), serving.writes()),
            "{side:?} deletes"
        );
        let mut local = side.local_gets().iter();
        assert!(local.all(|k| serving.local_gets().contains(k)), "{side:?}");
        let mut its_calls = its_calls.iter().flat_map(|l| l.iter());
        assert!(its_calls.all(|c| calls.contains(c)), "{side:?} calls");
    }
    // The check itself: a key beside the list, a wider one, and one the list leaves out.
    let of = List {
        allowed: &["a/b", "c"],
        but: &["c/no"],
    };
    let one = |allowed, but| inside(&List { allowed, but }, &of);
    assert!(one(&["a/b", "a/b/x", "c/yes"], &[]) && one(&["c"], &["c/no"]));
    for off in [&["a"][..], &["a/bc"], &["c"], &["c/no"], &["c/no/x"]] {
        assert!(!one(off, &[]), "{off:?}");
    }
}
