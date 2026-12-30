//! TPM enrollment end to end, against a real (software) TPM: attested join, then mTLS with the
//! TPM-held key; and boot attestation, at join and on request. Needs `--features tpm-tests` and
//! `TORNGAT_TEST_TCTI` / `TORNGAT_TEST_EK_CA` (`out=$(scripts/swtpm.sh start) && eval "$out"`); skipped
//! without them, unless `TORNGAT_REQUIRE_TPM=1` or `CI` is set (then the test fails).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/joins.rs"]
mod joins;
#[path = "../../agent/tests/support/tpm_env.rs"]
mod tpm_env;

use common::{env, n};
use torngat_agent::inventory::DiskProtection;
use torngat_agent::join::{JoinError, join as join_as};
use torngat_agent::tpm::TpmKey;
use torngat_agent::{AgentConfig, FakeRuntime, NodeKey};
use torngat_api::node::{BootReason, BootResult};
use torngat_pki::KeyStorage;

fn anchors() -> Vec<Vec<u8>> {
    let path = std::env::var("TORNGAT_TEST_EK_CA").expect("TORNGAT_TEST_EK_CA");
    torngat_pki::pem_certs(&std::fs::read(path).unwrap()).unwrap()
}

const HOUR: time::Duration = time::Duration::hours(1);

/// A TPM without a resource manager serves one connection with few object slots: one test at a
/// time in this program (nextest runs the TPM tests one at a time, `.config/nextest.toml`).
static TPM: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Sets the cluster's boot policy.
async fn set_boot_policy(store: &torngat_store::Store, policy: &torngat_pki::BootPolicy) {
    store
        .put(
            torngat_controller::keys::boot_policy().unwrap(),
            serde_json::to_vec(policy).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
}

/// Boot attestation not required (and nothing accepted).
fn not_required() -> torngat_pki::BootPolicy {
    torngat_pki::BootPolicy::missing(&torngat_pki::TpmPolicy { required: false })
}

/// Joins from a host whose root file system is sealed (or that is not the platform image).
async fn join(
    addr: &str,
    token: &str,
    node: &torngat_api::Name,
    key: &NodeKey,
    resume: bool,
) -> Result<torngat_agent::join::Enrolled, JoinError> {
    join_as(addr, token, node, key, resume, DiskProtection::NoMarker).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tpm_join_and_mtls_with_the_tpm_key() {
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (key, _blob) = TpmKey::create(&tcti).unwrap();
    let key = NodeKey::Tpm(key);

    // Vendor anchors configured. This software TPM's boot is not what is tested here (see
    // `boot_attestation_at_join_and_on_request`): boot attestation is not required.
    let e = env(anchors(), true).await;
    set_boot_policy(&e.store, &not_required()).await;
    // TPMs are required: a node that says its root file system is not sealed is refused before
    // the challenge, and the token survives.
    let text = e.token(None, HOUR, None).await;
    for root in [DiskProtection::Provisional, DiskProtection::Unprotected] {
        let err = join_as(&e.join, &text, &n("n2"), &key, false, root)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, JoinError::Refused(m) if m.starts_with("this cluster requires TPMs, and the node's root file system ")),
            "{err}"
        );
    }
    assert!(e.token_exists(&text).await);
    // A token pinned to another TPM refuses this one, and survives.
    let wrong = e.token(None, HOUR, Some("a".repeat(64))).await;
    let err = join(&e.join, &wrong, &n("n2"), &key, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m.contains("not trusted")),
        "{err}"
    );
    assert!(e.token_exists(&wrong).await);

    let creds = join(&e.join, &text, &n("n2"), &key, false).await.unwrap();
    assert!(!e.token_exists(&text).await);
    let ident = e.identity("n2").await;
    assert_eq!(ident.key_storage, KeyStorage::Tpm);
    // #181: the TPM join gives the identity and the record one id.
    let record = e
        .store
        .get(&torngat_controller::keys::node(&n("n2")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let record: torngat_api::node::Node = serde_json::from_slice(&record.value).unwrap();
    assert_eq!(ident.node_uid, Some(record.metadata.uid));
    let ek = ident.ek_sha256.clone().unwrap();

    // Running with the TPM key: mTLS handshakes are signed inside the TPM.
    tokio::spawn(torngat_agent::run(
        AgentConfig {
            controller_url: format!("https://{}", e.control),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: creds.ca_pem.into_bytes(),
            cert_pem: creds.cert_chain_pem.into_bytes(),
            key: key.clone(),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy::AGENT,
            member: None,
            follow: None,
        },
        FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    e.wait_active("n2").await;

    // Re-running join (lost answer) gets a certificate without a new token.
    join(&e.join, &text, &n("n2"), &key, true).await.unwrap();

    // Pre-registered hardware: no vendor anchors, but the token pins this TPM's EK.
    let e2 = env(Vec::new(), true).await;
    set_boot_policy(&e2.store, &not_required()).await;
    let unpinned = e2.token(None, HOUR, None).await;
    let err = join(&e2.join, &unpinned, &n("n3"), &key, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m.contains("not trusted")),
        "{err}"
    );
    let pinned = e2.token(None, HOUR, Some(ek.clone())).await;
    join(&e2.join, &pinned, &n("n3"), &key, false)
        .await
        .unwrap();
    assert_eq!(e2.identity("n3").await.ek_sha256, Some(ek));
    e2.store.shutdown().await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// Boot attestation with a real (software) TPM whose PCR 7 holds a real boot (`test_boot_log`): while
/// required, a join without a proof is refused, and one whose boot is not accepted; one whose boot
/// is accepted joins, with its attestation key recorded and the check shown. Not required, a join
/// whose boot is not accepted goes through, its check recorded as failed. Then the controller asks
/// the running node to prove its boot again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn boot_attestation_at_join_and_on_request() {
    use torngat_proto::v1::join_client::JoinClient;
    use torngat_proto::v1::{RootDisk, TpmJoinAnswer, TpmJoinRequest};
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (tpm_key, _blob) = TpmKey::create(&tcti).unwrap();
    let log = tpm_key.test_boot_log().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("log"), &log).unwrap();
    let tpm_key = tpm_key.with_event_log(dir.path().join("log"));
    let key = NodeKey::Tpm(tpm_key.clone());
    let e = env(anchors(), true).await;
    let accepted = torngat_attest::testing::policy_of(&log);
    set_boot_policy(&e.store, &accepted).await;
    let recorded = |node: &'static str| {
        let store = e.store.clone();
        async move {
            let k = torngat_controller::keys::boot_record(&n(node)).unwrap();
            let v = store.get(&k).await.unwrap()?;
            Some(torngat_pki::BootRecord::decode(&v.value).unwrap())
        }
    };

    // A node that sends no proof (as one of an earlier release): refused, its token kept.
    let text = e.token(None, HOUR, None).await;
    let (token, _) = torngat_pki::JoinToken::parse(&text).unwrap();
    let mut client: JoinClient<_> = common::join_client(
        &e.join,
        e.ca.cert_pem().as_bytes(),
        std::net::Ipv4Addr::LOCALHOST,
    )
    .await;
    let att = tpm_key.attest().unwrap();
    let challenge = client
        .begin_tpm_join(TpmJoinRequest {
            api_version: torngat_proto::API_VERSION.into(),
            token_id: token.id().into(),
            token_secret: token.secret().to_vec(),
            node_name: "old".into(),
            csr_der: tpm_key.csr().unwrap(),
            ek_cert_der: att.ek_cert.clone(),
            ak_public: att.ak_public.clone(),
            node_key_public: tpm_key.public_marshalled().unwrap(),
            root_disk: RootDisk::NoMarker as i32,
        })
        .await
        .unwrap()
        .into_inner();
    let ans = att
        .answer(
            &challenge.id_object,
            &challenge.encrypted_secret,
            &challenge.nonce,
        )
        .unwrap();
    drop(att);
    let err = client
        .finish_tpm_join(TpmJoinAnswer {
            challenge_id: challenge.challenge_id,
            activated_secret: ans.activated_secret,
            certify_attest: ans.certify_attest,
            certify_signature: ans.certify_signature,
            boot: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
    assert!(err.message().contains("requires boot attestation"), "{err}");
    assert!(e.token_exists(&text).await);

    // Its boot is not accepted (its boot loader's signer is not a boot signer): refused, the
    // token kept.
    let mut foreign = accepted.clone();
    foreign.boot.clear();
    set_boot_policy(&e.store, &foreign).await;
    let err = join(&e.join, &text, &n("n1"), &key, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m == "boot attestation refused: a boot component was accepted by a signer this platform does not accept"),
        "{err}"
    );
    assert!(e.token_exists(&text).await);
    // Not required: the same node joins, its check recorded as failed with the PCR values the
    // TPM vouched for, its attestation key recorded.
    set_boot_policy(
        &e.store,
        &torngat_pki::BootPolicy {
            required: false,
            ..foreign
        },
    )
    .await;
    join(&e.join, &text, &n("n1"), &key, false).await.unwrap();
    let r = recorded("n1").await.unwrap();
    assert_eq!(
        (r.result, r.reason),
        (BootResult::Failed, Some(BootReason::ForeignSigner))
    );
    assert!(r.pcr7.is_some() && r.pcr11.is_some());
    assert!(e.identity("n1").await.ak_sha256.is_some());

    // Required and accepted, but on a leader just deposed (its store reads and writes, and refuses
    // the confirmation): the boot attestation passes, then the confirmation before the signature
    // refuses the join (no controller leads: run again); the token is kept, and neither the
    // identity nor a boot check is recorded.
    set_boot_policy(&e.store, &accepted).await;
    let text = e.token(None, HOUR, None).await;
    e.store.refuse_confirmations(true);
    let err = join(&e.join, &text, &n("n2"), &key, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m == "no controller leads now, or this one cannot reach it: run the command again"),
        "{err}"
    );
    assert!(e.token_exists(&text).await);
    let ikey = torngat_controller::keys::node_identity(&n("n2")).unwrap();
    assert!(e.store.get(&ikey).await.unwrap().is_none());
    assert!(recorded("n2").await.is_none());
    e.store.refuse_confirmations(false);

    // Required and accepted: joins; the record shows the TPM's PCR values.
    let creds = join(&e.join, &text, &n("n2"), &key, false).await.unwrap();
    let ident = e.identity("n2").await;
    assert_eq!(
        ident.ak_sha256.as_deref(),
        Some(torngat_attest::boot::ak_sha256(&tpm_key.quote(&[0; 32]).unwrap().ak_public).as_str())
    );
    let r = recorded("n2").await.unwrap();
    assert_eq!((r.result, r.reason), (BootResult::Passed, None));
    // The TPM's counters in the quote are kept (not judged).
    assert!(r.reset_count.is_some() && r.restart_count.is_some() && r.clock_safe.is_some());
    let log_pcr7 = tpm_key.quote(&[1; 32]).unwrap().pcr7;
    assert_eq!(r.pcr7, Some(torngat_pki::hex(&log_pcr7)));

    // On request: the running node proves its boot again, with the key of its join.
    tokio::spawn(torngat_agent::run(
        AgentConfig {
            controller_url: format!("https://{}", e.control),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: creds.ca_pem.into_bytes(),
            cert_pem: creds.cert_chain_pem.into_bytes(),
            key: key.clone(),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy::AGENT,
            member: None,
            follow: None,
        },
        FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    e.wait_active("n2").await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let check = loop {
        // Its `Requests` stream opens just after its registration.
        let c = torngat_controller::boot::prove_boot(&e.ctl, &n("n2"))
            .await
            .unwrap();
        if c.reason != Some(BootReason::NotConnected) || std::time::Instant::now() > deadline {
            break c;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    assert_eq!((check.result, check.reason), (BootResult::Passed, None));
    assert_eq!(check.pcr7, Some(torngat_pki::hex(&log_pcr7)));
    // A node joined before boot attestation has no attestation key on record: it cannot prove.
    let mut old = e.identity("n1").await;
    old.ak_sha256 = None;
    e.store
        .put(
            torngat_controller::keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&old).unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    let c = torngat_controller::boot::prove_boot(&e.ctl, &n("n1"))
        .await
        .unwrap();
    assert_eq!(
        (c.result, c.reason),
        (BootResult::CannotProve, Some(BootReason::NoAttestationKey))
    );
    e.store.shutdown().await.unwrap();
}

/// A controller member takes the keys end to end, with a real (software) TPM: a node joined with
/// its TPM key and a boot attestation, given the role `controller` (its record a controller's), is added
/// to Raft as a learner by the reconciler and catches up; its member asks for the keys as the
/// leader's peer listener hears it (`Desk::giver`, for member 2 presenting its pinned member key:
/// the transport itself is `crates/controller/tests/membership.rs`'s); the leader proves its node's
/// boot again over its `Requests` stream (a fresh quote of the TPM), checks it, marks the record
/// and sends them; the member's side checks them against
/// its CA certificate and the store's platform key id, read on its own replica behind the leader's
/// read index, writes them as the first controller keeps them, and reports their ids; the leader
/// then makes the record `ready`. Nothing votes: Raft's voters stay member 1 alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_member_proves_its_boot_and_takes_the_keys() {
    use torngat_api::node::{MemberKind, MemberState, Role};
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (tpm_key, _blob) = TpmKey::create(&tcti).unwrap();
    let log = tpm_key.test_boot_log().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("log"), &log).unwrap();
    let tpm_key = tpm_key.with_event_log(dir.path().join("log"));
    let key = NodeKey::Tpm(tpm_key.clone());
    // The controller's own passes are run here, one at a time.
    let e = common::env_with(anchors(), true, false).await;
    set_boot_policy(&e.store, &torngat_attest::testing::policy_of(&log)).await;
    let own = torngat_controller::controller_keys::own_ids(&e.ctl).unwrap();
    // As `torngatd run` records it at its first start.
    e.store
        .put(
            torngat_controller::keys::platform_key().unwrap(),
            serde_json::to_vec(&torngat_controller::volume_keys::PlatformKeyRecord {
                id: own.platform_key_id.clone(),
            })
            .unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    torngat_members::init_first(
        &e.store,
        torngat_members::NewMember {
            node: n("c1"),
            kind: MemberKind::Controller,
            address: Some("192.0.2.1:7445".parse().unwrap()),
            spki_sha256: "00".repeat(32),
        },
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();

    // Joined with its TPM key and a passed boot attestation; its agent runs (its `Requests` stream).
    let text = e.token(None, HOUR, None).await;
    let creds = join(&e.join, &text, &n("c2"), &key, false).await.unwrap();
    let cfg = AgentConfig {
        controller_url: format!("https://{}", e.control),
        controller_name: torngat_pki::CONTROLLER_NAME.into(),
        ca_pem: creds.ca_pem.clone().into_bytes(),
        cert_pem: creds.cert_chain_pem.into_bytes(),
        key: key.clone(),
        cert_path: None,
        reconnect: torngat_agent::backoff::Policy::AGENT,
        member: None,
        follow: None,
    };
    tokio::spawn(torngat_agent::run(
        cfg.clone(),
        FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    e.wait_active("c2").await;
    // The role `controller` (again if the node's registration wrote its status meanwhile), and
    // its record as the API makes it (`adding`, id 2).
    let nk = torngat_controller::keys::node(&n("c2")).unwrap();
    common::change_instance(&e.store, &nk, |v| {
        v["spec"]["roles"] = serde_json::json!([Role::Controller]);
    })
    .await;
    let id = torngat_members::create(
        &e.store,
        &torngat_members::NewMember {
            node: n("c2"),
            kind: MemberKind::Controller,
            address: Some("192.0.2.2:7445".parse().unwrap()),
            spki_sha256: e.identity("c2").await.spki_sha256,
        },
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(id, 2);
    // Its member key, pinned for it (as the first peer certificate pins it).
    let member_key = "22".repeat(32);
    torngat_members::pin(&e.store, 2, &member_key)
        .await
        .unwrap();
    // Its replica, on the store's network; the reconciler adds it as a learner, and it catches up.
    let learner_dir = tempfile::tempdir().unwrap();
    let learner = torngat_store::Store::open(
        learner_dir.path(),
        2,
        torngat_store::default_config(),
        e.net.factory(2),
    )
    .await
    .unwrap();
    e.net.register(2, learner.raft().clone());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let _ = torngat_controller::membership::reconcile_once(
            &e.store,
            time::OffsetDateTime::now_utc(),
        )
        .await;
        let m = torngat_members::read(&e.store).await.unwrap();
        let r = m.current(&n("c2")).unwrap().unwrap().2.clone();
        if r.state == MemberState::Learner {
            let g = e.store.group();
            if g.followers.get(&2).and_then(|(m, _)| *m)
                >= Some(
                    g.last_log
                        .saturating_sub(torngat_controller::controller_keys::CAUGHT_UP),
                )
            {
                break;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "never a learner: {r:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // The member asks (its node's `Requests` stream open, as it is just after its registration);
    // the leader proves the node's boot now. The node key alone (the key the node's agent holds)
    // takes nothing.
    // The link of the node's id (#181).
    let c2 = e.identity("c2").await.node_uid.unwrap();
    while e.links.stream_of(c2).is_none() {
        assert!(std::time::Instant::now() < deadline, "no Requests stream");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // (A desk of its own for each attempt: one a minute per member; open while it answers.)
    let desk = || {
        let desk = torngat_controller::controller_keys::Desk::default();
        let open = desk.open(e.ctl.clone());
        (desk.giver(), open)
    };
    let node_key = torngat_peer::auth::Caller {
        id: 2,
        spki_sha256: e.identity("c2").await.spki_sha256,
    };
    let (give, _open) = desk();
    let refused = give(node_key).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{refused:?}");
    let (give, _open) = desk();
    let answer = give(torngat_peer::auth::Caller {
        id: 2,
        spki_sha256: member_key,
    })
    .await
    .unwrap();
    let secrets = torngat_controller::key_files::Secrets::take(answer).unwrap();
    let r = torngat_members::read(&e.store).await.unwrap();
    let r = r.current(&n("c2")).unwrap().unwrap().2.clone();
    assert!(r.keys_sent.is_some(), "marked before the send");
    let check = torngat_pki::BootRecord::decode(
        &e.store
            .get(&torngat_controller::keys::boot_record(&n("c2")).unwrap())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap()
    .check();
    assert_eq!(check.result, BootResult::Passed);
    // The node's side: the platform key id from its own replica, behind the leader's read index.
    let index = e.store.read_index().await.unwrap();
    let read = learner
        .linearized(
            index,
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
    let rec: torngat_controller::volume_keys::PlatformKeyRecord = serde_json::from_slice(
        &read
            .get(&torngat_controller::keys::platform_key().unwrap())
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    let data = tempfile::tempdir().unwrap();
    torngat_controller::key_files::prepare(data.path()).unwrap();
    let ids = torngat_controller::key_files::install(data.path(), &creds.ca_pem, &secrets, &rec.id)
        .unwrap();
    assert_eq!(ids, own);
    assert_eq!(
        torngat_controller::key_files::held(data.path(), &creds.ca_pem).unwrap(),
        Some(own.clone())
    );
    // Reported in its status (as the agent sends it), then ready; nothing votes.
    torngat_agent::inventory::set_controller_keys(Some(ids.clone()));
    let status = torngat_api::node::NodeStatus {
        agent_version: Some(env!("CARGO_PKG_VERSION").into()),
        controller_keys: Some(ids),
        ..Default::default()
    };
    torngat_agent::connect(&cfg)
        .await
        .unwrap()
        .register(torngat_proto::v1::RegisterRequest {
            api_version: torngat_proto::API_VERSION.into(),
            node_status_json: serde_json::to_vec(&status).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    let ready =
        torngat_controller::controller_keys::ready_once(&e.ctl, time::OffsetDateTime::now_utc())
            .await
            .unwrap();
    assert_eq!(ready, vec![2]);
    assert_eq!(
        e.store.group().voters,
        std::collections::BTreeSet::from([1])
    );
    torngat_agent::inventory::set_controller_keys(None);
    learner.shutdown().await.unwrap();
    e.store.shutdown().await.unwrap();
}

/// Three controllers (`joins.rs`) whose store trusts this software TPM's vendor CA.
async fn three() -> joins::Joins {
    joins::Joins::form_with(joins::Options {
        anchors: anchors(),
        ..joins::Options::default()
    })
    .await
}

/// Case 2 of PR 8b: a TPM join at a controller that does not lead: both calls go down the one
/// connection passed on to the leader, which holds the challenge between them; the node is
/// enrolled once, and the controller it reached asked its store nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tpm_join_through_a_follower() {
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (key, _blob) = TpmKey::create(&tcti).unwrap();
    let key = NodeKey::Tpm(key);
    let j = three().await;
    let leader = j.leader_id().await;
    let follower = j.others(leader)[0];
    let text = j.token(None).await;
    let before = j.store(follower).op_counts();
    let creds = join(&j.addr(follower), &text, &n("n1"), &key, false)
        .await
        .unwrap();
    assert!(creds.cert_chain_pem.contains("BEGIN CERTIFICATE"));
    assert!(j.identity_revision("n1").await.is_some(), "enrolled");
    assert_eq!(j.token_revision(&text).await, None, "spent");
    assert_eq!(j.store(follower).op_counts(), before);
    j.shutdown().await;
}

/// Case 3 of PR 8b: leadership moves between the two calls of a TPM join made through a
/// follower: the second reaches the controller that holds the challenge, which no longer leads,
/// and is refused `UNAVAILABLE` before the token is touched (the same revision) and with no
/// identity written; the same token then works, through any controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_cut_by_a_leader_change_spends_nothing() {
    use torngat_proto::v1::{RootDisk, TpmJoinAnswer, TpmJoinRequest};
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (tpm_key, _blob) = TpmKey::create(&tcti).unwrap();
    let j = three().await;
    let old = j.leader_id().await;
    let [follower, next] = j.others(old)[..] else {
        panic!()
    };
    let text = j.token(None).await;
    let revision = j.token_revision(&text).await;
    let (token, _) = torngat_pki::JoinToken::parse(&text).unwrap();
    let mut client = common::join_client(
        &j.addr(follower),
        j.ca.cert_pem().as_bytes(),
        std::net::Ipv4Addr::LOCALHOST,
    )
    .await;
    let att = tpm_key.attest().unwrap();
    let challenge = client
        .begin_tpm_join(TpmJoinRequest {
            api_version: torngat_proto::API_VERSION.into(),
            token_id: token.id().into(),
            token_secret: token.secret().to_vec(),
            node_name: "n1".into(),
            csr_der: tpm_key.csr().unwrap(),
            ek_cert_der: att.ek_cert.clone(),
            ak_public: att.ak_public.clone(),
            node_key_public: tpm_key.public_marshalled().unwrap(),
            root_disk: RootDisk::NoMarker as i32,
        })
        .await
        .unwrap()
        .into_inner();
    let ans = att
        .answer(
            &challenge.id_object,
            &challenge.encrypted_secret,
            &challenge.nonce,
        )
        .unwrap();
    drop(att);
    j.hand(old, next).await;
    let err = client
        .finish_tpm_join(TpmJoinAnswer {
            challenge_id: challenge.challenge_id,
            activated_secret: ans.activated_secret,
            certify_attest: ans.certify_attest,
            certify_signature: ans.certify_signature,
            boot: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unavailable, "{err:?}");
    assert_eq!(
        j.token_revision(&text).await,
        revision,
        "the token untouched"
    );
    assert_eq!(j.identity_revision("n1").await, None, "nothing enrolled");
    drop(client);
    // The next try, through the controller that led, now a follower.
    let key = NodeKey::Tpm(tpm_key);
    join(&j.addr(old), &text, &n("n1"), &key, false)
        .await
        .unwrap();
    assert!(j.identity_revision("n1").await.is_some());
    j.shutdown().await;
}

/// One write per join (#258), for `FinishTpmJoin`: a watch on the tokens and the identities sees
/// the token's delete and the identity's put as one group of changes, at one revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tpm_join_spends_its_token_and_enrolls_the_node_in_one_write() {
    use torngat_controller::keys;
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (key, _blob) = TpmKey::create(&tcti).unwrap();
    let key = NodeKey::Tpm(key);
    let e = env(anchors(), true).await;
    set_boot_policy(&e.store, &not_required()).await;
    let text = e.token(None, HOUR, None).await;
    let mut watch = e.store.watch_any(vec![
        keys::join_tokens().unwrap(),
        keys::node_identities().unwrap(),
    ]);
    join(&e.join, &text, &n("n2"), &key, false).await.unwrap();
    let group = tokio::time::timeout(std::time::Duration::from_secs(10), watch.next_group())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.len(), 2, "{group:?}");
    let (token, _) = torngat_pki::JoinToken::parse(&text).unwrap();
    let tkey = keys::join_token(token.id()).unwrap();
    let ikey = keys::node_identity(&n("n2")).unwrap();
    let delete = group.iter().find(|ev| ev.key == tkey).unwrap();
    let put = group.iter().find(|ev| ev.key == ikey).unwrap();
    assert!(delete.value.is_none() && put.value.is_some(), "{group:?}");
    assert_eq!(delete.revision, put.revision, "one revision");
    e.store.shutdown().await.unwrap();
}

/// #167 (owner's decision Q263 a), for `FinishTpmJoin`: its one write makes the node record too,
/// with no role and `joining`, under the revision of the token's delete and the identity's put.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tpm_join_makes_the_node_record_in_its_one_write() {
    use torngat_controller::keys;
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (key, _blob) = TpmKey::create(&tcti).unwrap();
    let key = NodeKey::Tpm(key);
    let e = env(anchors(), true).await;
    set_boot_policy(&e.store, &not_required()).await;
    let text = e.token(None, HOUR, None).await;
    let mut watch = e.store.watch_any(vec![
        keys::join_tokens().unwrap(),
        keys::node_identities().unwrap(),
        keys::nodes().unwrap(),
    ]);
    join(&e.join, &text, &n("n2"), &key, false).await.unwrap();
    let group = tokio::time::timeout(std::time::Duration::from_secs(10), watch.next_group())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.len(), 3, "{group:?}");
    let (token, _) = torngat_pki::JoinToken::parse(&text).unwrap();
    let tkey = keys::join_token(token.id()).unwrap();
    let delete = group.iter().find(|ev| ev.key == tkey).unwrap();
    let nkey = keys::node(&n("n2")).unwrap();
    let put = group.iter().find(|ev| ev.key == nkey).unwrap();
    assert_eq!(delete.revision, put.revision, "one revision");
    let node: torngat_api::node::Node =
        serde_json::from_slice(put.value.as_ref().unwrap()).unwrap();
    assert_eq!(node.status.phase, torngat_api::node::NodePhase::Joining);
    assert!(node.spec.roles.is_empty(), "{:?}", node.spec.roles);
    e.store.shutdown().await.unwrap();
}

/// #167, case 12 with a TPM (owner's decision Q253 b): a registered name joins only with a token
/// bound to it; the token's TPM pin still applies as before. Bound to the name and pinned to
/// another TPM: refused, kept. Pinned to this TPM with no name: refused as any token problem,
/// kept. Bound to the name and pinned to this TPM: joins with the registration's roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registered_name_joins_with_a_bound_token_and_its_tpm_only() {
    use torngat_api::node::Role;
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (key, _blob) = TpmKey::create(&tcti).unwrap();
    let key = NodeKey::Tpm(key);
    // This TPM's endorsement key, as a first cluster records it.
    let first = env(anchors(), true).await;
    set_boot_policy(&first.store, &not_required()).await;
    let text = first.token(None, HOUR, None).await;
    join(&first.join, &text, &n("n9"), &key, false)
        .await
        .unwrap();
    let ek = first.identity("n9").await.ek_sha256.unwrap();
    first.store.shutdown().await.unwrap();

    let e = env(Vec::new(), true).await;
    set_boot_policy(&e.store, &not_required()).await;
    let r = torngat_api::registration::NodeRegistration::new(
        [Role::Compute].into(),
        Default::default(),
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    e.store
        .put(
            torngat_controller::keys::node_registration(&n("n2")).unwrap(),
            serde_json::to_vec(&r).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let other_tpm = e.token(Some("n2"), HOUR, Some("a".repeat(64))).await;
    let err = join(&e.join, &other_tpm, &n("n2"), &key, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m.contains("not trusted")),
        "{err}"
    );
    let unbound = e.token(None, HOUR, Some(ek.clone())).await;
    let err = join(&e.join, &unbound, &n("n2"), &key, false)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, JoinError::Refused(m) if m == "invalid join token"),
        "{err}"
    );
    assert!(e.token_exists(&other_tpm).await && e.token_exists(&unbound).await);
    let bound = e.token(Some("n2"), HOUR, Some(ek.clone())).await;
    join(&e.join, &bound, &n("n2"), &key, false).await.unwrap();
    assert_eq!(e.identity("n2").await.ek_sha256, Some(ek));
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n("n2")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    assert_eq!(node.spec.roles, [Role::Compute].into());
    e.store.shutdown().await.unwrap();
}

/// #144 S2-3a-2: the table of open TPM challenges is the join's operations' (the controller
/// program's memory), not the join endpoint's: a challenge begun through one `JoinService` is
/// answered through a second one made on the same handle, and enrolls the node; an unknown
/// challenge is refused; a challenge is answered once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_challenge_outlives_the_join_service_that_began_it() {
    use torngat_controller::{JoinService, Stop};
    use torngat_proto::v1::{RootDisk, TpmJoinAnswer, TpmJoinRequest};
    let _one = TPM.lock().await;
    let Some(tcti) = tpm_env::tcti_or_skip() else {
        return;
    };
    let (tpm_key, _blob) = TpmKey::create(&tcti).unwrap();
    let e = env(anchors(), true).await;
    set_boot_policy(&e.store, &not_required()).await;
    // Two join endpoints, each with a `JoinService` of its own, on the controller's handle.
    let mut addrs = Vec::new();
    for _ in 0..2 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(l.local_addr().unwrap().to_string());
        tokio::spawn(torngat_controller::serve_join(
            JoinService::new(e.ctl.seam.clone()),
            l,
            e.cert.clone(),
            None,
            Stop::never(),
        ));
    }
    let ca = e.ca.cert_pem().to_owned();
    async fn client(
        addr: &str,
        ca: &str,
    ) -> torngat_proto::v1::join_client::JoinClient<tonic::transport::Channel> {
        common::join_client(addr, ca.as_bytes(), std::net::Ipv4Addr::LOCALHOST).await
    }
    let text = e.token(None, HOUR, None).await;
    let (token, _) = torngat_pki::JoinToken::parse(&text).unwrap();
    let att = tpm_key.attest().unwrap();
    let challenge = client(&addrs[0], &ca)
        .await
        .begin_tpm_join(TpmJoinRequest {
            api_version: torngat_proto::API_VERSION.into(),
            token_id: token.id().into(),
            token_secret: token.secret().to_vec(),
            node_name: "n1".into(),
            csr_der: tpm_key.csr().unwrap(),
            ek_cert_der: att.ek_cert.clone(),
            ak_public: att.ak_public.clone(),
            node_key_public: tpm_key.public_marshalled().unwrap(),
            root_disk: RootDisk::NoMarker as i32,
        })
        .await
        .unwrap()
        .into_inner();
    let ans = att
        .answer(
            &challenge.id_object,
            &challenge.encrypted_secret,
            &challenge.nonce,
        )
        .unwrap();
    drop(att);
    let answer = |challenge_id: &str| TpmJoinAnswer {
        challenge_id: challenge_id.into(),
        activated_secret: ans.activated_secret.clone(),
        certify_attest: ans.certify_attest.clone(),
        certify_signature: ans.certify_signature.clone(),
        boot: None,
    };
    let mut second = client(&addrs[1], &ca).await;
    // A challenge neither gave.
    let err = second.finish_tpm_join(answer("unknown")).await.unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (
            tonic::Code::PermissionDenied,
            "unknown or expired challenge"
        )
    );
    // Through the other service: enrolled with the TPM's key.
    second
        .finish_tpm_join(answer(&challenge.challenge_id))
        .await
        .unwrap();
    assert!(!e.token_exists(&text).await);
    assert_eq!(e.identity("n1").await.key_storage, KeyStorage::Tpm);
    // Answered once: the challenge is gone, through either service.
    for addr in &addrs {
        let err = client(addr, &ca)
            .await
            .finish_tpm_join(answer(&challenge.challenge_id))
            .await
            .unwrap_err();
        assert_eq!(
            (err.code(), err.message()),
            (
                tonic::Code::PermissionDenied,
                "unknown or expired challenge"
            )
        );
    }
    e.store.shutdown().await.unwrap();
}
