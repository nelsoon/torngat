//! The two callers for the API, the customers' ([`Caller::Tenant`]) and the operators'
//! ([`Caller::Platform`], #571): what each may ask and is refused, in both forms of the handle. Their
//! lists written out are in `crates/seam/tests/callers.rs`. Nothing connects as them yet.

use std::collections::BTreeSet;
use std::sync::Arc;

use tempfile::TempDir;
use torngat_pki::ServerRole;
use torngat_store::{Condition, Operation, Precondition, Store, Transaction};

use super::scheduling::{Counted, every_operation, put_txn, under};
use super::{key, n, open, prefix, refused};
use crate::server::{PLATFORM_CALLS, SCHEDULING_CALLS, SERVING_CALLS, TENANT_CALLS};
use crate::{Caller, OpError, Seam};

/// The operations of `calls`, by their gRPC names.
fn operations(calls: &'static [&'static [&'static str]]) -> BTreeSet<&'static str> {
    let all = calls.iter().flat_map(|l| l.iter());
    all.filter_map(|c| c.strip_prefix(crate::server::OPERATIONS))
        .collect()
}

/// The operations a node's request asks: what the node-facing side keeps once each side of the API
/// is a program (#571).
const NODE_FACING: [&str; 10] = [
    "JoinBegin",
    "JoinFileKey",
    "JoinFinish",
    "JoinRenewWithToken",
    "JoinResume",
    "MemberFirstCertificates",
    "NodeRenewCertificate",
    "ServerCertificate",
    "VolumeDestroyKey",
    "VolumeKey",
];

/// The customers' caller writes nothing of the platform, and in a keyspace of resources nothing
/// outside an organization; it reads no platform image, node, pool, member, join token nor other
/// setting.
#[test]
fn the_tenant_lists_hold_no_platform_write() {
    let (reads, writes) = (Caller::Tenant.reads(), Caller::Tenant.writes());
    for w in writes.allowed {
        assert!(!w.starts_with("platform") && !w.starts_with("keys"), "{w}");
        let tenancy = ["tenancy/organizations", "tenancy/state"].contains(w);
        assert!(tenancy || w.ends_with("/orgs"), "{w}");
    }
    for k in [
        "images/images/debian",
        "network/allocations/provider/p1",
        "platform/providernetworks/p1",
        "platform/settings/images",
        "platform/volumetypes/fast",
        "iam/platform/state",
        "iam/platform/bindings/b1",
        "ops/operations/platform/o1",
        "tenancy/requests/organizations/r1",
    ] {
        assert!(!writes.holds_key(k), "{k}");
    }
    for p in [
        "compute",
        "iam/platform",
        "images",
        "images/images",
        "network",
        "network/allocations",
        "ops",
        "ops/operations",
        "platform/bootchecks",
        "platform/hostnetworks",
        "platform/jointokens",
        "platform/nodeidentities",
        "platform/nodes",
        "platform/raft",
        "platform/raft/members",
        "platform/settings",
        "platform/settings/boot",
        "platform/settings/tpm",
        "platform/storagepools",
        "storage",
        "tenancy",
        "tenancy/requests",
    ] {
        assert!(!reads.holds_prefix(p), "{p}");
    }
}

/// The customers' caller asks one operation beside its own server certificate. An operation is
/// added here only if it takes no evidence that the controller program does not read again itself,
/// uses no key, signs nothing and answers no secret.
#[test]
fn the_tenant_caller_s_operations_are_a_pinned_list_of_one() {
    let held = operations(TENANT_CALLS);
    assert_eq!(held, BTreeSet::from(["ProjectEnd", "ServerCertificate"]));
}

/// What a node's request asks and what an administrator's does are two lists, with the server
/// certificate alone in both; the three sides' together are the serving program's, so an
/// operation added there is given a side here. The serving program itself holds them all until each
/// side of the API is a program of its own (#571).
#[test]
fn the_node_facing_caller_holds_no_administrator_operation() {
    let node = BTreeSet::from(NODE_FACING);
    let (tenant, platform) = (operations(TENANT_CALLS), operations(PLATFORM_CALLS));
    let own = BTreeSet::from(["ServerCertificate"]);
    assert_eq!(&node & &platform, own);
    assert_eq!(&node & &tenant, own);
    assert_eq!(&tenant & &platform, own);
    assert_eq!(&(&node | &platform) | &tenant, operations(SERVING_CALLS));
    assert_eq!(
        &platform - &own,
        BTreeSet::from([
            "AdminKeysReplace",
            "BackupMake",
            "LevelHold",
            "MembersCreate",
            "MembersEndWait",
            "MembersMakeController",
            "MembersMarkRemoving",
            "MembersRenew",
            "MembersSetAddress",
            "NodeRemove",
            "NodeRenewalToken",
        ])
    );
    assert!(operations(SCHEDULING_CALLS).is_empty());
}

/// A handle of `caller` on `store` in both forms, each given every operation's fake.
async fn forms(
    store: &Store,
    caller: Caller,
    given: &Arc<Counted>,
) -> (Seam, crate::testing::OverSocket) {
    let here = Seam::serving(store.clone(), Some(n("n1")))
        .with_operations(given.clone())
        .with_platform_key_operations(given.clone())
        .with_backup_operations(given.clone())
        .of_caller(caller);
    let over = crate::testing::over_socket(
        here.clone(),
        Arc::new(crate::testing::LeaderReads(store.clone())),
        Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    assert_eq!((here.caller(), over.seam.caller()), (caller, caller));
    (here, over)
}

/// The names of the refused calls among [`every_operation`]'s, sorted.
async fn refused_operations(seam: &Seam, given: &Counted) -> BTreeSet<&'static str> {
    let answers = every_operation(seam, given).await;
    let refused = answers.into_iter().filter(|(_, a)| a.contains(" may not "));
    refused.map(|(call, _)| call).collect()
}

/// Neither side of the API is given a volume's key, a certificate of a node or a member or an
/// answer to a join, and no trait that would answer is asked; the customers' none of the
/// administrator's operations either. In both forms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_caller_cannot_ask_a_volume_key() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let node = BTreeSet::from([
        "destroy_volume_key",
        "first_certificates",
        "issues_member_certificates",
        "join_begin",
        "join_file_key",
        "join_finish",
        "join_renew_with_token",
        "join_resume",
        "renew_certificate",
        "renews_certificates",
        "volume_key",
    ]);
    let administrator = BTreeSet::from([
        "make_backup",
        "member_create",
        "member_end_wait",
        "member_make_controller",
        "member_mark_removing",
        "member_renew",
        "member_set_address",
        "remove_node",
        "renewal_token",
        "replace_admin_keys",
        "set_level_hold",
    ]);
    // `every_operation` asks the certificate of `api.torngat`.
    let platform = &node | &BTreeSet::from(["end_project", "server_certificate"]);
    for (caller, want) in [
        (Caller::Platform, platform),
        (Caller::Tenant, &node | &administrator),
    ] {
        let (here, over) = forms(&store, caller, &given).await;
        for seam in [&here, &over.seam] {
            assert_eq!(refused_operations(seam, &given).await, want, "{caller:?}");
            let id = uuid::Uuid::now_v7();
            let before = given.calls();
            let answer = seam
                .volume_key(n("n1"), id, torngat_api::Scope::Platform, n("v"), id)
                .await;
            assert!(matches!(
                answer.key,
                Err(OpError::Store(torngat_store::StoreError::Refused(_)))
            ));
            assert_eq!(given.calls(), before, "asked all the same");
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}

/// Each side of the API is given the certificate of its own name alone, in both forms: another's is
/// refused before the operation is asked. Of the other two, the serving program is given
/// the names of the listeners it has, not the operators', and the scheduling program none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_caller_gets_only_its_own_server_name() {
    const ROLES: [ServerRole; 3] = [
        ServerRole::Controller,
        ServerRole::Api,
        ServerRole::Platform,
    ];
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    for (caller, own) in [
        (Caller::Tenant, &[ServerRole::Api][..]),
        (Caller::Platform, &[ServerRole::Platform]),
        (Caller::Serving, &[ServerRole::Controller, ServerRole::Api]),
        (Caller::Scheduling, &[]),
    ] {
        assert_eq!(caller.server_roles(), own, "{caller:?}");
        let (here, over) = forms(&store, caller, &given).await;
        for seam in [&here, &over.seam] {
            for role in ROLES {
                let before = given.calls();
                let answer = seam.server_certificate(role, b"csr".to_vec()).await;
                let off = matches!(
                    answer,
                    Err(OpError::Store(torngat_store::StoreError::Refused(_)))
                );
                assert_eq!(off, !own.contains(&role), "{caller:?} {role:?}: {answer:?}");
                let asked = usize::from(!off);
                assert_eq!(given.calls() - before, asked, "{caller:?} {role:?}");
            }
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}

/// Each prefix of a caller's lists passes in both forms, and what is off them is refused for every
/// kind of read and write. A key of the list of deletes is deleted, alone and in a transaction, and
/// never put.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_side_of_the_api_reads_and_writes_only_its_lists() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let delete = |k: &torngat_store::Key| {
        Transaction::new(vec![], vec![Operation::Delete { key: k.clone() }])
    };
    for (caller, unread, read_only) in [
        (
            Caller::Tenant,
            &[
                "platform/nodes/n1",
                "network/allocations/p1",
                "iam/platform/state",
                "images/images/debian",
                "ops/operations/platform/o1",
                "tenancy/requests/organizations/r1",
            ][..],
            &["platform/volumetypes/fast"][..],
        ),
        (
            Caller::Platform,
            &["platform/raft/peerkeys/1", "platform/synchistory/n1"],
            &[
                "compute/orgs/acme/x",
                "storage/orgs/acme/x",
                "iam/platform/state",
                "tenancy/orgs/acme/projects/web",
                "tenancy/state/orgs/acme/projects/web",
            ],
        ),
    ] {
        let (here, over) = forms(&store, caller, &given).await;
        for seam in [&here, &over.seam] {
            for k in under(caller.writes().allowed) {
                seam.transact(put_txn(&k, b"1")).await.unwrap();
                seam.put(k.clone(), b"2".to_vec(), Precondition::None)
                    .await
                    .unwrap();
                seam.delete(k, Precondition::None).await.unwrap();
            }
            for p in caller.reads().allowed {
                let p = prefix(&format!("{p}/x"));
                seam.list(&p, None, 10).await.unwrap();
                seam.watch_any(vec![p]).await.unwrap();
            }
            for k in under(caller.deletes_only().allowed) {
                let put = seam.put(k.clone(), b"1".to_vec(), Precondition::None).await;
                assert!(refused(put), "{caller:?} put {k}");
                assert!(
                    refused(seam.transact(put_txn(&k, b"1")).await),
                    "{caller:?} op {k}"
                );
                assert_eq!(store.get(&k).await.unwrap(), None);
                for in_one in [false, true] {
                    store
                        .put(k.clone(), b"1".to_vec(), Precondition::None)
                        .await
                        .unwrap();
                    if in_one {
                        seam.transact(delete(&k)).await.unwrap();
                    } else {
                        seam.delete(k.clone(), Precondition::None).await.unwrap();
                    }
                    assert_eq!(store.get(&k).await.unwrap(), None, "{k}");
                }
            }
            for path in unread
                .iter()
                .chain(&["keys/platform", "platform/settings/tpmroots"])
            {
                let (k, p) = (key(path), prefix(path));
                assert!(refused(seam.get(&k).await), "{caller:?} get {path}");
                assert!(
                    refused(seam.list(&p, None, 10).await),
                    "{caller:?} list {path}"
                );
                assert!(
                    refused(seam.watch_any(vec![p]).await),
                    "{caller:?} watch {path}"
                );
                let absent = Transaction::new(vec![Condition::Absent { key: k }], vec![]);
                assert!(
                    refused(seam.transact(absent).await),
                    "{caller:?} condition {path}"
                );
            }
            for path in unread.iter().chain(read_only) {
                let k = key(path);
                store
                    .put(k.clone(), b"kept".to_vec(), Precondition::None)
                    .await
                    .unwrap();
                let put = seam.put(k.clone(), b"x".to_vec(), Precondition::None).await;
                assert!(refused(put), "{caller:?} put {path}");
                assert!(
                    refused(seam.transact(put_txn(&k, b"x")).await),
                    "{caller:?} {path}"
                );
                assert!(
                    refused(seam.transact(delete(&k)).await),
                    "{caller:?} {path}"
                );
                assert!(
                    refused(seam.delete(k.clone(), Precondition::None).await),
                    "{path}"
                );
                assert_eq!(
                    store.get(&k).await.unwrap().unwrap().value,
                    b"kept",
                    "{path}"
                );
            }
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}
