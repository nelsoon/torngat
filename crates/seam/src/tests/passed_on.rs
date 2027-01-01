//! The leader's side of the customers' calls that another controller passes on (#571): the answers of
//! the customers' socket, for the calls that are passed on and no other, with uids kept apart.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Semaphore;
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
use crate::bounds::PROJECT_ENDS;
use crate::passed_on::{Answers, Desk, MEMBERS, QUOTA_USES};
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

/// The uids of at most [`MEMBERS`] controllers are kept. For one more, those of the controllers that
/// do not vote any more are forgotten, and a voter's are kept, also one of a lower id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_uids_of_former_controllers_are_forgotten_first() {
    assert_eq!(MEMBERS, 16);
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let ready = store.put(key("compute/ready"), b"1".to_vec(), PUT);
    ready.await.unwrap();
    let answers = Answers::new(&Seam::serving(store.clone(), None)).unwrap();
    let [instance, ..] = kinds();
    let make = async |member, name: &str, uid| {
        let record = instance.new_record(name, uid);
        let call = put(&instance.key(name), &record, Precondition::Absent);
        answers.answer(member, call).await.unwrap()
    };
    let none = Answer::Written(write_answer(Err(StoreError::UidNotIssued)));
    // The one voter, and as many former ones as there is room for.
    let mut given = Vec::new();
    for member in 1..=MEMBERS as u64 {
        given.push(uid_of(&answers, member).await);
    }
    assert_ne!(make(2, "a", given[1]).await, none, "one was forgotten");
    uid_of(&answers, MEMBERS as u64 + 1).await;
    assert_ne!(make(1, "b", given[0]).await, none, "a voter's");
    for member in [3, MEMBERS as u64] {
        let uid = given[member as usize - 1];
        assert_eq!(make(member, "c", uid).await, none, "{member}");
    }
    store.shutdown().await.unwrap();
}

/// One end of a project runs at a time for all the other controllers together, and
/// [`QUOTA_USES`] of their quota reads, fewer than the customers' places of the ledger; one more is
/// answered as on the socket when its places are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_other_controllers_share_their_places() {
    assert_eq!((PROJECT_ENDS, QUOTA_USES), (1, 4));
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let answers = Answers::new(&Seam::serving(store.clone(), None)).unwrap();
    let web = torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let end = async |member| {
        let call = Call::ProjectEnd((web.clone(), Uuid::now_v7(), 1).to_wire());
        answers.answer(member, call).await.unwrap()
    };
    let busy = crate::operations::PROJECT_END_BUSY;
    let busy = Answer::Done(Err::<(), _>(OpError::Conflict(busy.into())).to_wire());
    let place = answers.project_ends.try_acquire().unwrap();
    for member in [2, 3] {
        assert_eq!(end(member).await, busy, "{member}");
    }
    drop(place);
    assert_ne!(end(2).await, busy);

    // A count, which the customers' caller is refused once a place is had.
    let asked = async |member| {
        let acme = torngat_api::Scope::Organization { org: n("acme") };
        let call = Call::QuotaUse((acme, QuotaAsk::Recount).to_wire());
        answers.answer(member, call).await.unwrap()
    };
    let unavailable = Err::<crate::Quota, OpError>(StoreError::Unavailable.into());
    let unavailable = Answer::Quota(unavailable.to_wire());
    let places = answers.quota_uses.try_acquire_many(QUOTA_USES as u32);
    let places = places.unwrap();
    for member in [2, 3] {
        assert_eq!(asked(member).await, unavailable, "{member}");
    }
    drop(places);
    assert_ne!(asked(2).await, unavailable);
    store.shutdown().await.unwrap();
}

/// A transaction of more entries than the store takes is refused with the store's own answer, and is
/// not kept whole while it is decoded: an empty entry is 2 bytes of a message and many more in memory.
/// What is kept of 1 MiB of them is some kilobytes, so what a message decodes into is bounded by its
/// own size.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_entries_of_a_transaction_are_bounded_while_it_is_decoded() {
    use prost::Message;
    use torngat_proto::peer::v1::CustomersRequest;
    use torngat_proto::seam::MAX_ENTRIES;
    assert_eq!(MAX_ENTRIES, torngat_store::MAX_CONDITIONS);
    assert_eq!(MAX_ENTRIES, torngat_store::MAX_OPERATIONS);
    let received = |call| {
        let sent = CustomersRequest {
            call: Some(call),
            ..Default::default()
        };
        let received = CustomersRequest::decode(&*sent.encode_to_vec()).unwrap();
        received.call.unwrap()
    };
    let at = |i| key(&format!("iam/orgs/acme/roles/r{i}"));
    let of = |conditions, operations| {
        let conditions = (0..conditions).map(|i| Condition::Absent { key: at(i) });
        let operations = (0..operations).map(|i| Operation::Put {
            key: at(i),
            value: b"{}".to_vec(),
        });
        Transaction::new(conditions.collect(), operations.collect())
    };
    let full = transact(of(MAX_ENTRIES, MAX_ENTRIES));
    assert_eq!(
        received(full.clone()),
        full,
        "what the store takes is whole"
    );

    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let seam = Seam::serving(store.clone(), None).for_customers();
    let answers = Answers::new(&seam).unwrap();
    for over in [of(1, 100), of(100, 1)] {
        let own = seam.transact(over.clone()).await;
        assert!(own.is_err());
        let answer = answers.answer(2, received(transact(over))).await.unwrap();
        assert_eq!(answer, Answer::Written(write_answer(own)));
    }

    let half = (1 << 20) / 4;
    let empty = v1::Transaction {
        version: 1,
        conditions: vec![v1::Condition::default(); half],
        operations: vec![v1::Operation::default(); half],
    };
    let sent = Call::Transact(v1::TransactRequest {
        transaction: Some(empty),
    });
    let Call::Transact(kept) = received(sent) else {
        panic!("another call");
    };
    let kept = kept.transaction.unwrap();
    let entries = (kept.conditions.len(), kept.operations.len());
    assert_eq!(entries, (MAX_ENTRIES + 1, MAX_ENTRIES + 1));
    let bytes = kept.conditions.capacity() * size_of::<v1::Condition>()
        + kept.operations.capacity() * size_of::<v1::Operation>();
    println!("{bytes} bytes");
    assert!(bytes <= 4 << 10, "{bytes} bytes");

    // A proof's conditions likewise.
    let proof = v1::Proof {
        conditions: vec![v1::Condition::default(); half],
    };
    let kept = v1::Proof::decode(&*proof.encode_to_vec()).unwrap();
    assert_eq!(kept.conditions.len(), MAX_ENTRIES + 1);
    store.shutdown().await.unwrap();
}

/// The close of the desk waits for the operations that other controllers' calls began, and none that
/// comes after is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_desk_waits_for_the_calls_that_run() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (began, go) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    let seam = Seam::serving(store.clone(), None)
        .with_provider_secret_operations(Arc::new(Waits(began.clone(), go.clone())));
    let desk = Desk::default();
    let open = desk.open(Answers::new(&seam).unwrap());
    let answers = desk.answers().unwrap();
    let [.., seal] = one_of_each();
    let (a, call) = (answers.clone(), seal.clone());
    let runs = tokio::spawn(async move { a.answer(2, call).await });
    began.acquire().await.unwrap().forget();

    let closed = tokio::spawn(open.close());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(desk.answers().is_none());
    assert!(!closed.is_finished(), "closed with a call running");
    let late = answers.answer(2, seal.clone()).await.unwrap_err();
    assert_eq!(late.code(), tonic::Code::FailedPrecondition);
    go.add_permits(1);
    runs.await.unwrap().unwrap();
    closed.await.unwrap();
    let late = answers.answer(2, seal).await.unwrap_err();
    assert_eq!(late.code(), tonic::Code::FailedPrecondition);
    store.shutdown().await.unwrap();
}

/// Says that it began, and ends with a permit of the second.
struct Waits(Arc<Semaphore>, Arc<Semaphore>);

impl crate::ProviderSecretOperations for Waits {
    fn seal_provider_secret(
        &self,
        _: ProviderAt,
        _: Arc<torngat_keys::Text>,
        _: String,
        _: crate::Proof,
    ) -> crate::OpFuture<'_, ()> {
        Box::pin(async {
            self.0.add_permits(1);
            self.1.acquire().await.unwrap().forget();
            Ok(())
        })
    }

    fn open_provider_secret(&self, _: ProviderAt) -> crate::OpFuture<'_, torngat_keys::Text> {
        Box::pin(async { Err(OpError::Unimplemented("not asked".into())) })
    }
}
