//! The leader's side of the customers' calls that another controller passes on (#571): the answers of
//! the customers' socket, for the calls that are passed on and no other, with uids kept apart.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_proto::peer::v1::customers_reply::Answer;
use torngat_proto::peer::v1::customers_request::Call;
use torngat_proto::seam::v1;
use torngat_store::testnet::TestNet;
use torngat_store::{Condition, Key, Operation, Precondition, StoreError, Transaction};
use uuid::Uuid;

use super::api_callers::forms;
use super::customers_write::{Kind, issued, kinds};
use super::quotas::at_most;
use super::{key, n, open, scheduling};
use crate::passed_on::{Answers, Desk};
use crate::server::{TENANT_CALLS, passed_on, write_answer};
use crate::wire::Wire;
use crate::{Caller, OpError, ProviderAt, QuotaAsk, Seam};

const PUT: Precondition = Precondition::None;

fn put(key: &Key, value: &[u8], precondition: Precondition) -> Call {
    Call::Put(v1::PutRequest {
        key: key.clone().to_wire(),
        value: value.to_vec(),
        precondition: Some(precondition.to_wire()),
    })
}

fn create(key: &Key, value: &[u8]) -> Transaction {
    Transaction::new(
        vec![Condition::Absent { key: key.clone() }],
        vec![Operation::Put {
            key: key.clone(),
            value: value.to_vec(),
        }],
    )
}

fn transact(txn: Transaction) -> Call {
    Call::Transact(v1::TransactRequest {
        transaction: Some(txn.to_wire()),
    })
}

/// One of each call that is passed on.
fn one_of_each() -> [Call; 7] {
    let at = key("iam/orgs/acme/roles/a");
    let web = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let provider = ProviderAt {
        organization: n("acme"),
        provider: n("idp"),
        revision: 1,
    };
    let secret = Arc::new(torngat_keys::Text::new("a secret".to_owned().into()).unwrap());
    [
        put(&at, b"{}", PUT),
        Call::Delete(v1::DeleteRequest {
            key: at.clone().to_wire(),
            precondition: Some(PUT.to_wire()),
        }),
        transact(create(&at, b"{}")),
        Call::UidNew(v1::UidNewRequest {}),
        Call::ProjectEnd((web.clone(), Uuid::now_v7(), 1).to_wire()),
        Call::QuotaUse((web, QuotaAsk::AtOnce).to_wire()),
        Call::ProviderSealSecret(
            (
                provider,
                secret,
                "alice".to_owned(),
                crate::Proof::default(),
            )
                .to_wire(),
        ),
    ]
}

async fn uid_of(answers: &Answers, member: u64) -> Uuid {
    let asked = answers.answer(member, Call::UidNew(v1::UidNewRequest {}));
    match asked.await.unwrap() {
        Answer::Uid(v1::UidNewAnswer {
            answer: Some(v1::uid_new_answer::Answer::Uid(uid)),
        }) => Uuid::from_wire(uid).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// The calls that are passed on, written out: the seven of the customers' caller that write or that the
/// leader alone answers, each on its socket's list, and no other. What gives a provider's client secret
/// back is not among them, so that the secret never goes from one controller to another that way.
#[test]
fn only_the_seven_calls_are_passed_on() {
    let all = |lists: &'static [&'static [&'static str]]| {
        let paths = lists.iter().flat_map(|l| l.iter().copied());
        paths.collect::<BTreeSet<_>>()
    };
    let seven = BTreeSet::from([
        "/torngat.seam.v1.Operations/ProjectEnd",
        "/torngat.seam.v1.Operations/ProviderSealSecret",
        "/torngat.seam.v1.Operations/QuotaUse",
        "/torngat.seam.v1.Operations/UidNew",
        "/torngat.seam.v1.Store/Delete",
        "/torngat.seam.v1.Store/Put",
        "/torngat.seam.v1.Store/Transact",
    ]);
    assert_eq!(all(passed_on(Caller::Tenant)), seven);
    assert!(seven.is_subset(&all(TENANT_CALLS)));
    // The message between controllers has a field for each of them, and for nothing else.
    assert_eq!(
        one_of_each()
            .iter()
            .map(Call::path)
            .collect::<BTreeSet<_>>(),
        seven
    );
    let proto = include_str!("../../../proto/proto/peer.proto");
    let (_, fields) = proto.split_once("oneof call {").unwrap();
    let (fields, _) = fields.split_once('}').unwrap();
    assert_eq!(fields.matches("torngat.seam.v1.").count(), 7);
}

/// No other caller's call is passed on; and whoever's handle the leader is given, what it answers is the
/// customers' caller's: a write that the operators' API may make is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operators_caller_is_never_passed_on() {
    for caller in [Caller::Platform, Caller::Serving, Caller::Scheduling] {
        assert!(passed_on(caller).is_empty(), "{caller:?}");
    }
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let operators = Seam::serving(store.clone(), None).for_operators();
    let at = key("platform/volumetypes/fast");
    operators
        .put(at.clone(), b"{}".to_vec(), PUT)
        .await
        .unwrap();
    let before = store.op_counts().1;
    let answers = Answers::new(&operators).unwrap();
    let answer = answers.answer(2, put(&at, b"{}", PUT)).await.unwrap();
    let refused = StoreError::Refused("Tenant may not write platform/volumetypes/fast".into());
    assert_eq!(answer, Answer::Written(write_answer(Err(refused))));
    assert_eq!(store.op_counts().1, before);
    store.shutdown().await.unwrap();
}

/// A call passed on is refused what the customers' socket refuses, with the same answer, and nothing of
/// it is written: a key of the platform, one of the platform's own organization, a record with a status
/// of the caller's choosing, a uid that was not given, a write over a quota, by itself and among the
/// writes of a transaction. What the socket takes, it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_passed_on_call_is_under_the_customers_lists_and_rules() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    let answers = Answers::new(&here).unwrap();
    let limit = store.put(key("quotas/orgs/acme"), at_most(1), PUT);
    limit.await.unwrap();
    let [instance, _, _, network]: [Kind; 4] = kinds();

    // Within the rules, through the other controller.
    let uid = uid_of(&answers, 2).await;
    let (at, value) = (network.key("first"), network.new_record("first", uid));
    let made = answers.answer(2, transact(create(&at, &value))).await;
    let revision = store.get(&at).await.unwrap().unwrap().revision;
    assert_eq!(made.unwrap(), Answer::Written(write_answer(Ok(revision))));

    let with_status = |name: &str, uid| {
        let mut record: Value = serde_json::from_slice(&instance.new_record(name, uid)).unwrap();
        record["status"] = json!({"phase": "Running", "node": "n1"});
        serde_json::to_vec(&record).unwrap()
    };
    // Each with a uid that the one who asks was given, so that the uid is not why it is refused.
    let (there, on_socket) = (uid_of(&answers, 2).await, issued(&over.seam).await);
    let system = "compute/orgs/system/projects/web/instances/a";
    let refusals: [(&str, Key, [Vec<u8>; 2]); 5] = [
        (
            "a platform key",
            key("platform/nodes/n1"),
            [b"{}".to_vec(), b"{}".to_vec()],
        ),
        (
            "the platform's own organization",
            key(system),
            [b"{}".to_vec(), b"{}".to_vec()],
        ),
        (
            "a status",
            instance.key("a"),
            [there, on_socket].map(|uid| with_status("a", uid)),
        ),
        (
            "a uid of its own",
            instance.key("b"),
            [Uuid::now_v7(), Uuid::now_v7()].map(|uid| instance.new_record("b", uid)),
        ),
        (
            "over a quota",
            network.key("second"),
            [there, on_socket].map(|uid| network.new_record("second", uid)),
        ),
    ];
    for (what, at, [theirs, ours]) in &refusals {
        let absent = Precondition::Absent;
        let socket = over.seam.put(at.clone(), ours.clone(), absent).await;
        assert!(socket.is_err(), "{what}");
        let alone = answers.answer(2, put(at, theirs, absent)).await.unwrap();
        assert_eq!(alone, Answer::Written(write_answer(socket)), "{what}");

        let socket = over.seam.transact(create(at, ours)).await;
        assert!(socket.is_err(), "{what}");
        let among = transact(create(at, theirs));
        let among = answers.answer(2, among).await.unwrap();
        assert_eq!(among, Answer::Written(write_answer(socket)), "{what}");
        assert_eq!(store.get(at).await.unwrap(), None, "{what}");
    }

    // A delete off the list; a count that it would wait for; a project of the platform's own.
    let platform = key("platform/nodes/n1");
    let socket = over.seam.delete(platform.clone(), PUT).await;
    let delete = Call::Delete(v1::DeleteRequest {
        key: platform.to_wire(),
        precondition: Some(PUT.to_wire()),
    });
    let answer = answers.answer(2, delete).await.unwrap();
    assert_eq!(answer, Answer::Written(write_answer(socket)));
    let acme = torngat_api::Scope::Organization { org: n("acme") };
    let socket = over.seam.quota_use(&acme, QuotaAsk::Recount).await;
    assert!(socket.is_err());
    let asked = Call::QuotaUse((acme, QuotaAsk::Recount).to_wire());
    let answer = answers.answer(2, asked).await.unwrap();
    assert_eq!(answer, Answer::Quota(socket.to_wire()));
    let system = torngat_api::Scope::Project {
        org: n("system"),
        project: n("web"),
    };
    let socket = over.seam.end_project(&system, uid, 1).await;
    assert!(matches!(
        socket,
        Err(OpError::Store(StoreError::Refused(_)))
    ));
    let asked = Call::ProjectEnd((system, uid, 1).to_wire());
    let answer = answers.answer(2, asked).await.unwrap();
    assert_eq!(answer, Answer::Done(socket.to_wire()));
    drop(over);
    store.shutdown().await.unwrap();
}

/// A uid is good through the controller it was given through, and through no other: not through a third
/// one, nor on the leader's own socket, and the other way round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_uid_given_through_one_member_is_refused_through_another() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    // A first write: the lead is ready to give uids.
    let ready = store.put(key("compute/ready"), b"1".to_vec(), PUT);
    ready.await.unwrap();
    let own = Seam::serving(store.clone(), None).for_customers();
    let answers = Answers::new(&own).unwrap();
    let [instance, ..] = kinds();
    let at = instance.key("a");
    let make = |uid| put(&at, &instance.new_record("a", uid), Precondition::Absent);
    let none = Answer::Written(write_answer(Err(StoreError::UidNotIssued)));

    let (second, ours) = (uid_of(&answers, 2).await, issued(&own).await);
    assert_eq!(answers.answer(3, make(second)).await.unwrap(), none);
    assert_eq!(answers.answer(2, make(ours)).await.unwrap(), none);
    let on_socket = instance.make(&own, "a", second).await;
    assert!(matches!(on_socket, Err(StoreError::UidNotIssued)));
    let made = answers.answer(2, make(second)).await.unwrap();
    let revision = store.get(&at).await.unwrap().unwrap().revision;
    assert_eq!(made, Answer::Written(write_answer(Ok(revision))));
    store.shutdown().await.unwrap();
}

/// A controller that does not lead answers each of the seven that it does not lead, with the leader it
/// knows, and asks nobody: nothing is written on the leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_leader_passes_nothing_on() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let stores = scheduling::three(&net, &dirs).await;
    let leader = scheduling::ready_leader(&stores).await;
    let before = leader.export().await.unwrap();
    for s in stores.iter().filter(|s| s.id() != leader.id()) {
        let seam = Seam::serving(s.clone(), None)
            .with_provider_secret_operations(Arc::new(Reads(s.clone())));
        let answers = Answers::new(&seam).unwrap();
        for call in one_of_each() {
            let path = call.path();
            let text = format!("{:?}", answers.answer(9, call).await.unwrap());
            let named = format!("NotLeader(NotLeader {{ leader: Some({}) }})", leader.id());
            assert!(text.contains(&named), "{path}: {text}");
        }
    }
    assert_eq!(leader.export().await.unwrap(), before);
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// Seals nothing: answers what the store answers the first read of the real one.
struct Reads(torngat_store::Store);

impl crate::ProviderSecretOperations for Reads {
    fn seal_provider_secret(
        &self,
        _: ProviderAt,
        _: Arc<torngat_keys::Text>,
        _: String,
        _: crate::Proof,
    ) -> crate::OpFuture<'_, ()> {
        Box::pin(async {
            self.0.confirm_leader().await?;
            Ok(())
        })
    }

    fn open_provider_secret(&self, _: ProviderAt) -> crate::OpFuture<'_, torngat_keys::Text> {
        Box::pin(async { Err(OpError::Unimplemented("not asked".into())) })
    }
}

/// The handle over a socket checks nothing itself: it answers no controller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handle_over_the_socket_answers_no_other_controller() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (_here, over) = forms(&store, Caller::Tenant, &Default::default()).await;
    assert!(Answers::new(&over.seam).is_err());
    drop(over);
    store.shutdown().await.unwrap();
}

/// Nobody answers before the controller's services run, nor
/// once they stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_desk_is_open_only_while_it_is_held() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let desk = Desk::default();
    assert!(desk.answers().is_none());
    let seam = Seam::serving(store.clone(), None);
    let open = desk.open(Answers::new(&seam).unwrap());
    assert!(desk.clone().answers().is_some());
    drop(open);
    assert!(desk.answers().is_none());
    store.shutdown().await.unwrap();
}
