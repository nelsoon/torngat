//! The lists of the two callers for the API and of the serving program's (#571), written out: here
//! and not beside the lists, as a file under `src/` that names a join's registration is one of the
//! platform's (`a_registration_is_named_only_by_the_join_and_the_api`, `crates/controller/src/join.rs`).

use std::collections::BTreeSet;

use torngat_seam::Caller;
use torngat_seam::bounds::Bounds;
use torngat_seam::server::{PLATFORM_CALLS, SERVING_CALLS, TENANT_CALLS};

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

/// The lists of the serving program (`torngatd serve`), whole, since each side of the API is a program
/// of its own (#571): what nodes ask and report, and the joins. A change here is a change of what that
/// program reaches once it is taken over, call by call (docs/SECURITY-NOTES.md, the seam).
#[test]
fn the_serving_caller_s_lists_known_answer() {
    let c = Caller::Serving;
    assert_eq!(
        c.reads().allowed,
        [
            "compute",
            "holds/orgs",
            "images",
            "network/allocations",
            "network/orgs",
            "ops/operations",
            "platform/hostnetworks",
            "platform/nodeidentities",
            "platform/nodes",
            "platform/providernetworks",
            "platform/raft/cleared",
            "platform/raft/first",
            "platform/raft/members",
            "platform/raft/nextid",
            "platform/raft/peerkeys",
            "platform/roleremovals",
            "platform/settings/images",
            "platform/settings/nodestreams",
            "platform/settings/nodewrites",
            "platform/storagepools",
            "platform/synchistory",
            "platform/volumetypes",
            "storage",
        ]
    );
    assert_eq!(
        c.writes().allowed,
        [
            "compute",
            "images",
            "ops/operations",
            "platform/nodes",
            "platform/storagepools",
            "platform/synchistory",
            "storage",
        ]
    );
    assert!(c.reads().but.is_empty() && c.writes().but.is_empty());
    assert!(c.deletes_only().allowed.is_empty() && c.local_gets().is_empty());
    for w in c.writes().allowed {
        assert!(c.reads().holds_key(w), "{w}");
    }
    // Two that `what_the_api_took_with_it_is_refused_to_the_serving_caller` may not name.
    for k in [
        "platform/noderegistrations/n1",
        "platform/settings/newnodes",
    ] {
        assert!(!c.reads().holds_key(k) && !c.writes().holds_key(k), "{k}");
        assert!(Caller::Platform.writes().holds_key(k), "{k}");
    }
    assert_eq!(c.server_roles(), [torngat_pki::ServerRole::Controller]);
    let bounds = Bounds {
        calls_in_flight: 1024,
        watches: 16,
        views: 2,
        full_readings: 4,
        backups: 0,
        project_ends: 0,
    };
    assert_eq!(Bounds::of(c), bounds);
    let calls: BTreeSet<_> = SERVING_CALLS
        .iter()
        .flat_map(|l| l.iter())
        .copied()
        .collect();
    assert_eq!(
        calls,
        BTreeSet::from([
            "/torngat.seam.v1.Operations/JoinBegin",
            "/torngat.seam.v1.Operations/JoinFileKey",
            "/torngat.seam.v1.Operations/JoinFinish",
            "/torngat.seam.v1.Operations/JoinRenewWithToken",
            "/torngat.seam.v1.Operations/JoinResume",
            "/torngat.seam.v1.Operations/MemberFirstCertificates",
            "/torngat.seam.v1.Operations/NodeRenewCertificate",
            "/torngat.seam.v1.Operations/ServerCertificate",
            "/torngat.seam.v1.Operations/VolumeDestroyKey",
            "/torngat.seam.v1.Operations/VolumeKey",
            "/torngat.seam.v1.Relay/ProveBoot",
            "/torngat.seam.v1.Serving/State",
            "/torngat.seam.v1.Store/ApplyReadIndex",
            "/torngat.seam.v1.Store/ConfirmLeader",
            "/torngat.seam.v1.Store/Delete",
            "/torngat.seam.v1.Store/Describe",
            "/torngat.seam.v1.Store/Get",
            "/torngat.seam.v1.Store/List",
            "/torngat.seam.v1.Store/Put",
            "/torngat.seam.v1.Store/ReadBehindLeader",
            "/torngat.seam.v1.Store/ReadPrefixes",
            "/torngat.seam.v1.Store/Transact",
            "/torngat.seam.v1.Store/View",
            "/torngat.seam.v1.Store/WaitApplied",
            "/torngat.seam.v1.Store/Watch",
        ])
    );
}
