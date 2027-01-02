//! The two callers for the API, the customers' ([`Caller::Tenant`]) and the operators'
//! ([`Caller::Platform`], #571): what each may ask and is refused, in both forms of the handle; and
//! what the serving program's caller is refused since each of them is a program of its own. The
//! lists written out are in `crates/seam/tests/callers.rs`.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::tenancy::{SYSTEM_ORGANIZATION, State, StateKey};
use torngat_pki::ServerRole;
use torngat_store::{
    Condition, Operation, Precondition, ReadSet, Store, StoreError, Transaction, Versioned,
};

use super::scheduling::{Counted, every_operation, put_txn, under};
use super::{customers_write, key, n, open, prefix, refused};
use crate::server::{PLATFORM_CALLS, SCHEDULING_CALLS, SERVING_CALLS, TENANT_CALLS};
use crate::{Caller, List, OpError, Seam};

/// The operations of `calls`, by their gRPC names.
fn operations(calls: &'static [&'static [&'static str]]) -> BTreeSet<&'static str> {
    let all = calls.iter().flat_map(|l| l.iter());
    all.filter_map(|c| c.strip_prefix(crate::server::OPERATIONS))
        .collect()
}

/// The operations a node's request asks: all that the serving program has, as each side of the API
/// is a program of its own (#571).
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
/// outside an organization; it reads no platform image (but cut, by the test below), node, pool, member,
/// join token nor other setting.
#[test]
fn the_tenant_lists_hold_no_platform_write() {
    let (reads, writes) = (Caller::Tenant.reads(), Caller::Tenant.writes());
    for w in writes.allowed {
        assert!(!w.starts_with("platform") && !w.starts_with("keys"), "{w}");
        let tenancy = ["tenancy/organizations", "tenancy/state/organizations"].contains(w);
        // The limits that an organization sets its projects are by organization too, beside the
        // `quotas/orgs` that the operator sets (#145).
        let of_projects = *w == "quotas/projects";
        assert!(tenancy || of_projects || w.ends_with("/orgs"), "{w}");
    }
    for k in [
        "images/images/debian",
        "network/allocations/provider/p1",
        "platform/providernetworks/p1",
        "platform/settings/images",
        "platform/volumetypes/fast",
        "quotas/orgs/acme",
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

/// Of the platform's own organization (#553) the customers' caller writes nothing, wherever it writes
/// in every other one, and the operators' caller writes, or deletes, all of it. An organization whose
/// name only begins alike is a customer's.
#[test]
fn the_customers_caller_writes_nothing_in_the_platform_organization() {
    let of = |place: &str, org: &str| {
        let mut keys = vec![format!("{place}/{org}")];
        keys.extend((!place.ends_with("organizations")).then(|| format!("{place}/{org}/x/y")));
        keys
    };
    let (tenant, platform) = (Caller::Tenant, Caller::Platform);
    let mut left_out = BTreeSet::new();
    for place in tenant.writes().allowed {
        for k in of(place, SYSTEM_ORGANIZATION) {
            assert!(!tenant.writes().holds_key(&k), "{k}");
            assert!(tenant.reads().holds_key(&k), "a stated limit: {k}");
            let writes = platform.writes().holds_key(&k);
            assert!(writes || platform.deletes_only().holds_key(&k), "{k}");
            let but = tenant.writes().but.iter();
            left_out.extend(but.filter(|b| k.starts_with(**b)));
        }
        for k in ["system2", "acme"].iter().flat_map(|org| of(place, org)) {
            assert!(tenant.writes().holds_key(&k), "{k}");
        }
    }
    assert_eq!(left_out, tenant.writes().but.iter().collect());
    // Of any other organization the operators' caller writes these alone, wherever the customers' does
    // and in its suspensions (#552), and deletes only what a deleted one left. In `iam/orgs` it writes nothing
    // (`the_operators_caller_names_nobody_in_an_organization`).
    let places = || std::iter::once(&"holds/orgs").chain(tenant.writes().allowed);
    let of_acme = |list: &List| -> Vec<_> {
        let keys = places().flat_map(|place| of(place, "acme"));
        keys.filter(|k| list.holds_key(k)).collect()
    };
    assert_eq!(
        of_acme(platform.writes()),
        [
            "holds/orgs/acme",
            "holds/orgs/acme/x/y",
            "tenancy/organizations/acme",
            "tenancy/state/organizations/acme",
        ]
    );
    // Of the state keys in it, its projects' alone, never a folder's (#559): the operators suspend no
    // folder.
    for (k, held) in [
        ("tenancy/state/orgs/acme/projects/web", true),
        ("tenancy/state/orgs/acme/folders/eng", false),
        ("tenancy/state/orgs/acme/projectsx/web", false),
        ("tenancy/state/orgs/system/folders/eng", true),
    ] {
        assert_eq!(platform.writes().holds_key(k), held, "{k}");
        assert!(!platform.deletes_only().holds_key(k), "{k}");
    }
    assert_eq!(
        of_acme(platform.deletes_only()),
        [
            "iam/gone/orgs/acme",
            "iam/gone/orgs/acme/x/y",
            "iam/orgs/acme",
            "iam/orgs/acme/x/y",
            "ops/imagerequests/orgs/acme",
            "ops/imagerequests/orgs/acme/x/y",
            "ops/operations/orgs/acme",
            "ops/operations/orgs/acme/x/y",
            "ops/requests/orgs/acme",
            "ops/requests/orgs/acme/x/y",
            "ops/volumerequests/orgs/acme",
            "ops/volumerequests/orgs/acme/x/y",
        ]
    );
}

/// Of who may do what in an organization, the operators' caller writes the code of its super
/// admin (#557) and what support asks it for (#552), which gives nothing, and nothing beside them: no
/// administrator, no request of a member, and no provider that one signs in with.
#[test]
fn the_operators_caller_names_nobody_in_an_organization() {
    let writes = Caller::Platform.writes();
    assert!(writes.holds_key("iam/emergency/orgs/acme"));
    assert!(writes.holds_key("iam/orgs/acme/supportrequests/r1"));
    assert!(!writes.holds_key("iam/orgs/acme/supportrequestsx/r1"));
    for k in [
        "iam/orgs/acme/bindings/b1",
        "iam/orgs/acme/providerchange",
        "iam/orgs/acme/providers/corp",
        "iam/orgs",
        "iam/orgs/acme",
        "iam/orgs/acme/accounts/ci",
        "iam/orgs/acme/bindingsx/b1",
        "iam/orgs/acme/constraints",
        "iam/orgs/acme/denyrules/r1",
        "iam/orgs/acme/eligible/e1",
        "iam/orgs/acme/local/emergency/account",
        "iam/orgs/acme/local/users/u1",
        "iam/orgs/acme/local/usernames/marie",
        "iam/orgs/acme/local/accounts/u1",
        "iam/orgs/acme/local/codes/u1",
        "iam/orgs/acme/local/groups/g1",
        "iam/orgs/acme/local/groupnames/ops",
        "iam/orgs/acme/projects/bindings/b1",
        "iam/orgs/acme/requests/r1",
        "iam/orgs/acme/projects/web/bindings/b1",
        "iam/orgs/acme/projects/web/providers/corp",
        "iam/orgs/acme/roles/ops",
        "iam/gone/orgs/acme/providers/corp",
    ] {
        assert!(!writes.holds_key(k), "{k}");
    }
    // A segment is a name as it is, and none stands for any other, but for the organization of these.
    let mut with_star = Vec::new();
    for caller in [
        Caller::Serving,
        Caller::Scheduling,
        Caller::Tenant,
        Caller::Platform,
    ] {
        for list in [caller.reads(), caller.writes(), caller.deletes_only()] {
            let all = list.allowed.iter().chain(list.but);
            with_star.extend(all.filter(|p| p.contains('*')).map(|p| (caller, *p)));
        }
    }
    assert_eq!(
        with_star,
        [
            (Caller::Platform, "iam/orgs/*/supportrequests"),
            (Caller::Platform, "tenancy/state/orgs/*/projects"),
            (Caller::Platform, "tenancy/orgs/*/infolder"),
        ]
    );
    // One segment, neither none nor two.
    let deletes = Caller::Platform.deletes_only();
    assert!(deletes.holds_key("tenancy/orgs/acme/infolder/eng/web"));
    for k in [
        "tenancy/orgs/acme/projects/web",
        "tenancy/orgs/infolder/eng/web",
        "tenancy/orgs/acme/x/infolder/eng/web",
        "tenancy/orgs/acme/infolderx/eng/web",
    ] {
        assert!(!deletes.holds_key(k), "{k}");
    }
    for (k, held) in [
        ("tenancy/state/orgs/acme/projects/web", true),
        ("tenancy/state/orgs/acme/folders/eng", false),
        ("tenancy/state/orgs/acme/projectsx/web", false),
        ("tenancy/state/orgs/projects/web", false),
        ("tenancy/state/orgs/acme/x/projects/web", false),
    ] {
        assert_eq!(writes.holds_key(k), held, "{k}");
    }
}

/// The customers' caller asks one operation that changes something, beside its own server certificate
/// and the uids of what it makes (`Uid.New`, whose place it is alone); and one that reads what a quota
/// counts, sums of what it may read (`Quota.Use`, #145). An operation is
/// added here only if it takes no evidence that the controller program does not read again itself,
/// uses no key, signs nothing and answers no secret. The two on the client secret of an organization's
/// identity provider are here against that rule, by the owner's decision (Q829 a, #558).
#[test]
fn the_tenant_caller_s_operations_are_a_pinned_list_of_one() {
    let held = operations(TENANT_CALLS);
    assert_eq!(
        held,
        BTreeSet::from([
            "ProjectEnd",
            "ProviderOpenSecret",
            "ProviderSealSecret",
            "QuotaUse",
            "ServerCertificate",
            "UidNew"
        ])
    );
    for own in ["ProviderOpenSecret", "ProviderSealSecret", "UidNew"] {
        assert!(!operations(PLATFORM_CALLS).contains(own), "{own}");
    }
}

/// What a node's request asks and what an administrator's does are two lists, with the server
/// certificate alone in both; each side of the API has the end of its own projects (#553), and reads
/// what a quota counts (#145). The serving program holds the first list and nothing of the second.
#[test]
fn the_node_facing_caller_holds_no_administrator_operation() {
    let node = BTreeSet::from(NODE_FACING);
    assert_eq!(operations(SERVING_CALLS), node);
    let (tenant, platform) = (operations(TENANT_CALLS), operations(PLATFORM_CALLS));
    let own = BTreeSet::from(["ServerCertificate"]);
    assert_eq!(&node & &platform, own);
    assert_eq!(&node & &tenant, own);
    let both = BTreeSet::from(["ProjectEnd", "QuotaUse", "ServerCertificate"]);
    assert_eq!(&tenant & &platform, both);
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
            "ProjectEnd",
            "QuotaUse",
            "SchedulerState",
        ])
    );
    assert!(operations(SCHEDULING_CALLS).is_empty());
}

/// A handle of `caller` on `store` in both forms, each given every operation's fake.
pub(super) async fn forms(
    store: &Store,
    caller: Caller,
    given: &Arc<Counted>,
) -> (Seam, crate::testing::OverSocket) {
    let here = Seam::serving(store.clone(), Some(n("n1")))
        .with_operations(given.clone())
        .with_platform_key_operations(given.clone())
        .with_provider_secret_operations(given.clone())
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
    let answers = every_operation(seam, given, ServerRole::Api).await;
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
        // Asked to wait, which the customers' caller may not. What it may:
        // `the_customers_caller_reads_the_quota_and_waits_for_nothing`.
        "quota_use",
        "remove_node",
        "renewal_token",
        "replace_admin_keys",
        "scheduler_state",
        "set_level_hold",
    ]);
    // `refused_operations` asks the certificate of `api.torngat`.
    // An organization's identity provider is the customers' API's alone.
    let platform = &node
        | &BTreeSet::from([
            "open_provider_secret",
            "seal_provider_secret",
            "server_certificate",
        ]);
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
                .volume_key(n("n1"), id, torngat_api::Scope::Platform, n("v"), id, 1)
                .await;
            assert!(matches!(
                answer.key,
                Err(OpError::Store(StoreError::Refused(_)))
            ));
            assert_eq!(given.calls(), before, "asked all the same");
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}

/// Each side of the API ends the projects it serves and no other (#553), in both forms: the
/// operators' caller those of the platform's own organization, the customers' every other one's. A
/// refusal is made before the store is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_side_of_the_api_ends_only_its_own_projects() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    for (caller, own, others) in [
        (Caller::Tenant, "acme", SYSTEM_ORGANIZATION),
        (Caller::Platform, SYSTEM_ORGANIZATION, "acme"),
    ] {
        let (here, over) = forms(&store, caller, &given).await;
        for seam in [&here, &over.seam] {
            let end = async |org: &str| {
                let at = format!("orgs/{org}/projects/web");
                let state = StateKey {
                    uid: uuid::Uuid::now_v7(),
                    state: State::Deleting(time::OffsetDateTime::UNIX_EPOCH),
                };
                let put = |k: String, value| store.put(key(&k), value, Precondition::None);
                put(format!("tenancy/{at}"), b"{}".to_vec()).await.unwrap();
                let marked = put(format!("tenancy/state/{at}"), state.encode().unwrap());
                let marked = marked.await.unwrap();
                let scope = torngat_api::Scope::Project {
                    org: n(org),
                    project: n("web"),
                };
                let ended = seam.end_project(&scope, state.uid, marked).await;
                let left = store.get(&key(&format!("tenancy/{at}"))).await.unwrap();
                (ended, left.is_some())
            };
            assert!(matches!(end(own).await, (Ok(()), false)), "{caller:?}");
            let (ended, left) = end(others).await;
            let refused = matches!(
                ended,
                Err(OpError::Store(torngat_store::StoreError::Refused(_)))
            );
            assert!(refused && left, "{caller:?}: {ended:?}");
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}

/// Each side of the API is given the certificate of its own name alone, in both forms: another's is
/// refused before the operation is asked. Of the other two, the serving program is given the nodes'
/// endpoints' and still the operators' API's, which it had before #571, not the customers' API's, and the
/// scheduling program none.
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
        (Caller::Serving, &[ServerRole::Controller]),
        (Caller::Scheduling, &[]),
    ] {
        assert_eq!(caller.server_roles(), own, "{caller:?}");
        let (here, over) = forms(&store, caller, &given).await;
        for seam in [&here, &over.seam] {
            for role in ROLES {
                let before = given.calls();
                let answer = seam.server_certificate(role, b"csr".to_vec()).await;
                let off = matches!(answer, Err(OpError::Store(StoreError::Refused(_))));
                assert_eq!(off, !own.contains(&role), "{caller:?} {role:?}: {answer:?}");
                let asked = usize::from(!off);
                assert_eq!(given.calls() - before, asked, "{caller:?} {role:?}");
            }
        }
        drop(over);
    }
    store.shutdown().await.unwrap();
}

/// The customers' caller gets an image of the platform cut to what its catalog shows, in both forms:
/// not its source URL nor its node. Every other read of one is refused, and so is a condition on one:
/// no route of theirs needs it. The operators' caller reads it whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_caller_reads_a_platform_image_cut() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let (uid, time) = (
        "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
        "2026-12-24T10:00:00Z",
    );
    let checksum = json!({"sha256": "a".repeat(64)});
    let whole = json!({
        "metadata": {
            "name": "debian", "scope": {"kind": "platform"}, "uid": uid, "generation": 3,
            "labels": {"hidden": "1"}, "create_time": time, "update_time": time, "delete_time": time,
        },
        "spec": {
            "source": {"url": "https://hidden.example/debian?signature=hidden", "checksum": checksum},
            "volume_type": "fast", "description": "Debian 13",
        },
        "status": {
            "phase": "ready", "node": "hidden", "node_uid": uid, "download_bytes": 7, "format": "qcow2",
            "size_bytes": 9, "message": "hidden", "uploaded": true, "progress_time": time,
        },
    });
    let cut = json!({
        "metadata": {
            "name": "debian", "scope": {"kind": "platform"}, "uid": uid, "generation": 0,
            "create_time": time, "delete_time": time,
        },
        "spec": {
            "source": {"checksum": checksum}, "volume_type": "fast", "description": "Debian 13",
        },
        "status": {"phase": "ready", "size_bytes": 9},
    });
    let (at, images) = (key("images/images/debian"), prefix("images/images"));
    let put = async |value: Vec<u8>| {
        let put = store.put(at.clone(), value, Precondition::None);
        put.await.unwrap()
    };
    let revision = put(serde_json::to_vec(&whole).unwrap()).await;
    let read = |v: &Versioned| {
        assert_eq!(v.revision, revision);
        serde_json::from_slice::<Value>(&v.value).unwrap()
    };
    let (here, over) = forms(&store, Caller::Tenant, &given).await;
    for seam in [&here, &over.seam] {
        assert_eq!(read(&seam.get(&at).await.unwrap().unwrap()), cut);
        let rows = seam.list(&images, None, 10).await.unwrap();
        assert_eq!((rows.len(), &rows[0].0), (1, &at));
        assert_eq!(read(&rows[0].1), cut);
        let within = seam.list_within(&images, None, 10, 1).await.unwrap();
        assert_eq!((within.rows, within.more), (rows, false));
        assert_eq!(seam.get(&key("images/images/none")).await.unwrap(), None);
        assert!(refused(seam.list(&prefix("images"), None, 10).await));
        assert!(refused(
            seam.list_within(&prefix("images"), None, 10, 1).await
        ));
        assert!(refused(seam.watch_any(vec![images.clone()]).await));
        assert!(refused(
            seam.read_prefixes(std::slice::from_ref(&images)).await
        ));
        for set in [
            ReadSet::new(vec![at.clone()], vec![]),
            ReadSet::new(vec![], vec![images.clone()]),
        ] {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            assert!(refused(seam.read_set(set.unwrap(), deadline).await));
        }
        let key = at.clone();
        let on_it = Transaction::new(vec![Condition::Revision { key, revision }], vec![]);
        assert!(refused(seam.transact(on_it).await));
    }
    let operators = here.clone().of_caller(Caller::Platform);
    assert_eq!(read(&operators.get(&at).await.unwrap().unwrap()), whole);
    // Its scope and its name are the key's, whatever the record says.
    let mut elsewhere = whole.clone();
    elsewhere["metadata"]["name"] = json!("other");
    elsewhere["metadata"]["scope"] = json!({"kind": "organization", "org": "acme"});
    put(serde_json::to_vec(&elsewhere).unwrap()).await;
    let told = here.get(&at).await.unwrap().unwrap().value;
    assert_eq!(serde_json::from_slice::<Value>(&told).unwrap(), cut);
    // Nothing of a record that does not decode is told.
    put(b"{\"spec\": \"hidden\"}".to_vec()).await;
    assert!(here.get(&at).await.unwrap().unwrap().value.is_empty());
    drop((over, operators, here));
    store.shutdown().await.unwrap();
}

/// Where a list of the platform's images ends for the customers' caller tells nothing of the size of
/// what it is not shown: the same rows and the same word on whether more follow, whatever the images'
/// source URLs, for any bounds, also once those are more than one read of the store takes. What is
/// shown is within the bounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_cut_images_does_not_tell_the_size_of_what_is_hidden() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let (images, name) = (prefix("images/images"), |i: usize| format!("image-{i}"));
    let at = |i: usize| key(&format!("images/images/{}", name(i)));
    let (here, over) = forms(&store, Caller::Tenant, &given).await;
    let mut told = Vec::new();
    for hidden in [1, 900 << 10] {
        for i in 0..6 {
            let image = json!({
                "metadata": {"name": name(i), "scope": {"kind": "platform"},
                    "uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b"},
                "spec": {
                    "source": {"url": format!("https://hidden.example/{}", "x".repeat(hidden)),
                        "checksum": {"sha256": "a".repeat(64)}},
                    "volume_type": "fast",
                },
            });
            let image = serde_json::to_vec(&image).unwrap();
            store.put(at(i), image, Precondition::None).await.unwrap();
        }
        let shown = here.get(&at(0)).await.unwrap().unwrap().value.len();
        let row = at(0).as_str().len() + shown;
        for seam in [&here, &over.seam] {
            let mut answers = Vec::new();
            for (after, limit, bytes, count, more) in [
                (None, 100, usize::MAX, 6, false),
                (None, 6, 6 * row, 6, false),
                (None, 100, 6 * row - 1, 5, true),
                (None, 100, 2 * row, 2, true),
                (None, 100, 2 * row - 1, 1, true),
                (None, 100, 0, 1, true),
                (None, 5, usize::MAX, 5, true),
                (None, 0, usize::MAX, 0, true),
                (Some(at(3)), 2, usize::MAX, 2, false),
                (Some(at(5)), 0, usize::MAX, 0, false),
            ] {
                let listed = seam.list_within(&images, after.as_ref(), limit, bytes);
                let listed = listed.await.unwrap();
                assert_eq!((listed.rows.len(), listed.more), (count, more), "{hidden}");
                let rows = listed.rows.into_iter().map(|(k, v)| (k, v.value));
                answers.push(rows.collect::<Vec<_>>());
            }
            told.push(answers);
        }
    }
    assert!(told.iter().all(|t| *t == told[0]));
    drop((over, here));
    store.shutdown().await.unwrap();
}

/// Each prefix of a caller's lists passes in both forms, and what is off them is refused for every
/// kind of read and write. The state key that a side puts only again, as it is, is refused in any
/// other write (`organization_state.rs` has the one that passes). A key of the list of deletes is deleted, alone and in a transaction, and
/// never put.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_side_of_the_api_reads_and_writes_only_its_lists() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let delete = |k: &torngat_store::Key| {
        Transaction::new(vec![], vec![Operation::Delete { key: k.clone() }])
    };
    for (caller, again, unread, read_only) in [
        (
            Caller::Tenant,
            "tenancy/state/organizations/",
            &[
                "platform/nodes/n1",
                "network/allocations/p1",
                "iam/platform/state",
                "ops/operations/platform/o1",
                "tenancy/requests/organizations/r1",
                "holds/ended/orgs/acme/f1",
                "platform/holdnotes/f1",
            ][..],
            &[
                "platform/volumetypes/fast",
                "holds/orgs/acme",
                "compute/orgs/system/projects/ops/instances/vm",
                "tenancy/organizations/system",
            ][..],
        ),
        (
            Caller::Platform,
            // Of any organization but `system`, whose own the operators' caller writes whole.
            "tenancy/state/orgs/any/projects/",
            &["platform/raft/peerkeys/1", "platform/synchistory/n1"],
            &[
                "tenancy/state/orgs/acme/folders/eng",
                "compute/orgs/acme/x",
                "storage/orgs/acme/x",
                "iam/platform/bindings/b1",
                "tenancy/orgs/acme/projects/web",
            ],
        ),
    ] {
        let (here, over) = forms(&store, caller, &given).await;
        // The store gives no uid before its lead has an entry.
        let ready = store.put(key("compute/ready"), vec![], Precondition::None);
        ready.await.unwrap();
        for seam in [&here, &over.seam] {
            for k in under(caller.writes().allowed) {
                // A customer's resource is written as what it is, on its key's state (#571).
                let keyspace =
                    |k: &torngat_store::Key| k.as_str().split('/').next().map(str::to_owned);
                let kinds = customers_write::kinds().into_iter();
                let mut kinds = kinds.filter(|_| caller == Caller::Tenant);
                if let Some(kind) = kinds.find(|r| keyspace(&r.key("a")) == keyspace(&k)) {
                    let uid = customers_write::issued(seam).await;
                    let made = Precondition::Revision(kind.make(seam, "a", uid).await.unwrap());
                    seam.delete(kind.key("a"), made).await.unwrap();
                    continue;
                }
                if k.as_str().starts_with(again) {
                    let put = seam.put(k.clone(), b"1".to_vec(), Precondition::None).await;
                    assert!(refused(put), "{caller:?} put {k}");
                    assert!(refused(seam.transact(put_txn(&k, b"1")).await), "{k}");
                    assert!(refused(seam.delete(k, Precondition::None).await));
                    continue;
                }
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

/// What went from the serving program's lists when each side of the API became a program of its own
/// (#571) is refused to its caller in both forms of the handle, call by call and write by write: every
/// operation that no node's request asks, the two reads of the API alone, and every read and write of a
/// key that the API alone needs. No operation is asked, and nothing is written. Two such keys, a
/// node's registration and the setting of new nodes, may not be named under `src/`: that they are off
/// the lists is in `the_serving_caller_s_lists_known_answer` (`crates/seam/tests/callers.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_api_took_with_it_is_refused_to_the_serving_caller() {
    // A key under each place, and whether the serving program still reads it.
    const WRITTEN: [(&str, bool); 28] = [
        ("holds/ended/orgs/acme/f1", false),
        ("holds/orgs/acme/f1", true),
        ("iam/emergency/orgs/acme", false),
        ("iam/gone/orgs/acme/providers/corp", false),
        ("iam/gone/platform/providers/corp", false),
        ("iam/orgs/acme/bindings/b1", false),
        ("iam/orgs/acme/local/users/u1", false),
        ("iam/platform/providerchange", false),
        ("iam/platform/providers/corp", false),
        ("iam/platform/state", false),
        ("network/allocations/provider/p1", true),
        ("network/orgs/acme/projects/web/networks/n", true),
        ("ops/imagerequests/orgs/acme/r1", false),
        ("ops/requests/orgs/acme/r1", false),
        ("ops/volumerequests/orgs/acme/r1", false),
        ("platform/holdnotes/f1", false),
        ("platform/hostnetworks/h1", true),
        ("platform/jointokens/t1", false),
        ("platform/providernetworks/p1", true),
        ("platform/roleremovals/n1", true),
        ("platform/settings/boot", false),
        ("platform/settings/images", true),
        ("platform/settings/nodestreams", true),
        ("platform/settings/tpm", false),
        ("platform/volumetypes/fast", true),
        ("quotas/orgs/acme", false),
        ("quotas/projects/acme/web", false),
        ("tenancy/state/orgs/acme/projects/web", false),
    ];
    // Read by the API and written by neither side's program through its lists.
    const READ: [&str; 4] = [
        "iam/platform/bindings/b1",
        "platform/bootchecks/n1",
        "platform/settings/adminkeys",
        "platform/settings/level",
    ];
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::new(Counted::default());
    let (here, over) = forms(&store, Caller::Serving, &given).await;
    for seam in [&here, &over.seam] {
        let refused_calls = refused_operations(seam, &given).await;
        assert_eq!(
            refused_calls,
            BTreeSet::from([
                "end_project",
                "make_backup",
                "member_create",
                "member_end_wait",
                "member_make_controller",
                "member_mark_removing",
                "member_renew",
                "member_set_address",
                "open_provider_secret",
                "quota_use",
                "read_set",
                "remove_node",
                "renewal_token",
                "replace_admin_keys",
                "scheduler_state",
                "seal_provider_secret",
                // `refused_operations` asks the certificate of `api.torngat`.
                "server_certificate",
                "set_level_hold",
            ])
        );
        let asked = given.calls();
        for role in [ServerRole::Api, ServerRole::Platform] {
            let answer = seam.server_certificate(role, b"csr".to_vec()).await;
            let off = matches!(answer, Err(OpError::Store(StoreError::Refused(_))));
            assert!(off, "{role:?}: {answer:?}");
        }
        assert_eq!(given.calls(), asked, "asked all the same");
        for (path, read) in WRITTEN.into_iter().chain(READ.map(|path| (path, false))) {
            let (k, p) = (key(path), prefix(path));
            store
                .put(k.clone(), b"kept".to_vec(), Precondition::None)
                .await
                .unwrap();
            // Each way to read it.
            let absent = Condition::Absent {
                key: key("compute/x"),
            };
            let condition = Condition::Revision {
                key: k.clone(),
                revision: 1,
            };
            let on_it = seam
                .transact(Transaction::new(vec![absent, condition], vec![]))
                .await;
            for (call, off) in [
                ("get", refused(seam.get(&k).await)),
                ("list", refused(seam.list(&p, None, 10).await)),
                (
                    "read_prefixes",
                    refused(seam.read_prefixes(std::slice::from_ref(&p)).await),
                ),
                ("watch", refused(seam.watch_any(vec![p.clone()]).await)),
                ("condition", refused(on_it)),
            ] {
                assert_eq!(off, !read, "{call} {path}");
            }
            assert!(refused(seam.local_get(&k).await), "{path}");
            // Each way to write it.
            let delete = Transaction::new(vec![], vec![Operation::Delete { key: k.clone() }]);
            for (call, off) in [
                (
                    "put",
                    refused(seam.put(k.clone(), b"x".to_vec(), Precondition::None).await),
                ),
                (
                    "delete",
                    refused(seam.delete(k.clone(), Precondition::None).await),
                ),
                (
                    "put in one",
                    refused(seam.transact(put_txn(&k, b"x")).await),
                ),
                ("delete in one", refused(seam.transact(delete).await)),
            ] {
                assert!(off, "{call} {path}");
            }
            let kept = store.get(&k).await.unwrap().unwrap();
            assert_eq!(kept.value, b"kept", "{path}");
        }
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// The handle the controller program serves to the customers' program ([`Seam::for_customers`]) is
/// refused a volume's key and the backup by its list, and has not been given them either: with the
/// list of the caller that may ask each it answers that there is none. What it is made of keeps both.
#[tokio::test]
async fn the_customers_program_s_handle_has_no_volume_key_and_no_backup() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::<Counted>::default();
    let (serving, over) = forms(&store, Caller::Serving, &given).await;
    let id = uuid::Uuid::now_v7();
    // The volume's key asked on `node_facing`, the backup on `operators`.
    let ask = async |node_facing: &Seam, operators: &Seam| {
        let scope = torngat_api::Scope::Platform;
        let key = node_facing.volume_key(n("n1"), id, scope, n("v"), id, 1);
        let key = key.await.key;
        [key.map(drop), operators.make_backup().await.map(drop)]
    };
    let customers = serving.for_customers();
    for answer in ask(&customers, &customers).await {
        let refused = matches!(&answer, Err(OpError::Store(StoreError::Refused(_))));
        assert!(refused, "{answer:?}");
    }
    let listed = [Caller::Serving, Caller::Platform].map(|c| customers.clone().of_caller(c));
    for answer in ask(&listed[0], &listed[1]).await {
        assert!(
            matches!(answer, Err(OpError::Unimplemented(_))),
            "{answer:?}"
        );
    }
    assert_eq!(given.calls(), 0);
    let asked = ask(&serving, &serving.for_operators()).await;
    assert_eq!((asked.len(), given.calls()), (2, 2));
    // The operations on the client secret of a provider are the customers' own: it has them.
    let provider = crate::ProviderAt {
        organization: n("acme"),
        provider: n("corp"),
        revision: 1,
    };
    let opened = customers.open_provider_secret(provider).await;
    assert!(matches!(opened, Err(OpError::Invalid(_))), "{opened:?}");
    assert_eq!(given.calls(), 3);
    drop(over);
    store.shutdown().await.unwrap();
}

/// The handle the controller program serves to the operators' program ([`Seam::for_operators`]) makes
/// the backup, and is refused a volume's key by its list; it has not been given it either: with the
/// serving caller's list it answers that there is none.
#[tokio::test]
async fn the_operators_program_s_handle_has_the_backup_and_no_volume_key() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let given = Arc::<Counted>::default();
    let (serving, over) = forms(&store, Caller::Serving, &given).await;
    let id = uuid::Uuid::now_v7();
    let ask = async |seam: &Seam| {
        let scope = torngat_api::Scope::Platform;
        let key = seam.volume_key(n("n1"), id, scope, n("v"), id, 1).await.key;
        key.map(drop)
    };
    let operators = serving.for_operators();
    let answer = ask(&operators).await;
    let refused = matches!(&answer, Err(OpError::Store(StoreError::Refused(_))));
    assert!(refused, "{answer:?}");
    let answer = ask(&operators.clone().of_caller(Caller::Serving)).await;
    let none = matches!(answer, Err(OpError::Unimplemented(_)));
    assert!(none, "{answer:?}");
    assert_eq!(given.calls(), 0);
    let _ = operators.make_backup().await;
    assert_eq!(given.calls(), 1, "the backup is asked");
    drop(over);
    store.shutdown().await.unwrap();
}
