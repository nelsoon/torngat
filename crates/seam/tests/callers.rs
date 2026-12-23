//! The lists of the two callers for the API (#571), written out: here and not beside the lists, as a
//! file under `src/` that names a join's registration is one of the platform's
//! (`a_registration_is_named_only_by_the_join_and_the_api`, `crates/controller/src/join.rs`).

use torngat_seam::Caller;
use torngat_seam::bounds::Bounds;
use torngat_seam::server::{PLATFORM_CALLS, TENANT_CALLS};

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
        "iam/gone/orgs",
        "iam/orgs",
        "iam/platform",
        "images",
        "network",
        "ops",
        "platform/bootchecks",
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
        "storage",
        "tenancy",
    ];
    let platform_writes = [
        "images/images",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/noderegistrations",
        "platform/nodes",
        "platform/providernetworks",
        "platform/roleremovals",
        "platform/settings",
        "platform/storagepools",
        "platform/volumetypes",
        "tenancy",
    ];
    let platform_deletes = [
        "iam/gone/orgs",
        "iam/orgs",
        "network/allocations",
        "ops/operations/orgs",
        "ops/requests/orgs",
        "ops/volumerequests/orgs",
    ];
    let tenant_reads = [
        "compute/orgs",
        "iam/gone/orgs",
        "iam/orgs",
        "images/images",
        "images/orgs",
        "network/orgs",
        "ops",
        "platform/providernetworks",
        "platform/settings/adminkeys",
        "platform/settings/images",
        "platform/volumetypes",
        "storage/orgs",
        "tenancy",
    ];
    let tenant_writes = [
        "compute/orgs",
        "iam/gone/orgs",
        "iam/orgs",
        "images/orgs",
        "network/orgs",
        "ops",
        "storage/orgs",
        "tenancy",
    ];
    let t = Caller::Tenant;
    assert_eq!(t.reads().allowed, tenant_reads);
    assert_eq!(t.writes().allowed, tenant_writes);
    assert!(t.reads().but.is_empty() && t.writes().but.is_empty());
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
    assert_eq!(Bounds::of(p), bounds(256, 2, 1, 0));
    for calls in [TENANT_CALLS, PLATFORM_CALLS] {
        let store = calls.iter().flat_map(|l| l.iter());
        let mut store: Vec<_> = store
            .filter_map(|c| c.strip_prefix("/torngat.seam.v1.Store/"))
            .collect();
        store.sort_unstable();
        assert_eq!(store, STORE_CALLS);
        let all: usize = calls.iter().map(|l| l.len()).sum();
        assert_eq!(
            all,
            STORE_CALLS.len() + operations(calls),
            "of another service"
        );
    }
}
