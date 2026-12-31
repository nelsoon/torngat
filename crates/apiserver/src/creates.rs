//! What the creates in a project share (#555): the one transaction that makes a resource in a
//! project, and the request ids (AIP-155) of the creates that take one.
//!
//! [`create_in`] writes everything a create makes on the condition that the project is still the
//! one the request saw and is not being deleted, so nothing is made in a project that is not there,
//! nor in another one that has its name since. The record of a request id is written in the same
//! transaction: an id is used exactly when what it asked for was made, and a refused create leaves
//! nothing behind.
//!
//! A create that names a volume type, in a project or of the platform ([`make`]), is also on the
//! condition that the type is as read and not being deleted (#623). What goes by the limits of its
//! organization is on the condition that these are as read too ([`crate::constraints`], #561).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use torngat_api::iam::Node;
use torngat_api::{Object, Scope};
use torngat_iam::Principal;
use torngat_seam::NewUid;
use torngat_store::{Condition, Key, Operation as Write, StoreError};
use uuid::Uuid;

use crate::constraints::{Asks, held};
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::handlers::store_key;
use crate::storage::type_as_read;
use crate::tenancy::{Resolved, transact_within};
use crate::{ApiError, AppState};

/// Why [`create_in`] made nothing.
#[derive(Debug, PartialEq)]
pub(crate) enum NotMade {
    /// An object of the kind has the name.
    NameTaken,
    /// The record of the request id is not as the request read it: [`RequestId::earlier`].
    IdUsed,
}

/// The conditions and the writes of a create, without the project's condition: the object, where
/// none has its name, its operation if it has one, the claim of its request id if it has one, and
/// last those on what was `read` for it: the volume type it names, the limits it goes by.
///
/// What this makes stays at least two conditions and two writes under the store's limits, the
/// request's proof counted ([`crate::auth::proof`]): room for a bound on what a project holds, checked and counted in
/// the create.
fn parts(
    (key, value): (Key, Vec<u8>),
    operation: Option<Write>,
    claim: Option<(Condition, Write)>,
    read: Vec<Condition>,
) -> (Vec<Condition>, Vec<Write>) {
    let mut conditions = vec![Condition::Absent { key: key.clone() }];
    let mut writes = vec![Write::Put { key, value }];
    writes.extend(operation);
    if let Some((as_read, record)) = claim {
        conditions.push(as_read);
        writes.push(record);
    }
    conditions.extend(read);
    (conditions, writes)
}

/// Makes something for `by` with a uid for it, by `attempt`, which says so with [`NewUid::used`] once
/// it is made. The controller program gives the uids of what the customers' API makes and may not know
/// this one any more (another leader, or 10 minutes): `attempt` is then run once more, with a new one.
/// Each is waited for in the share of `by` ([`crate::places::Places::wait_for_uid`]), of which
/// nothing is held while `attempt` runs.
///
/// To be run to its end ([`crate::handlers::in_own_task`]): cut while `attempt` writes, the uid would be
/// the next create's while the write uses it, and be lost to both when that is refused.
pub(crate) async fn with_new_uid<T, F>(
    st: &AppState,
    by: &Principal,
    attempt: impl Fn(NewUid) -> F,
) -> Result<T, ApiError>
where
    F: Future<Output = Result<T, ApiError>>,
{
    let (places, asks) = (&st.places, st.clone());
    let uid = places.wait_for_uid(by, async move { asks.seam.new_uid().await });
    let uid = uid.await?.map_err(no_uid)?;
    match attempt(uid.clone()).await {
        Err(ApiError::NoUid) => {
            uid.used();
            let asks = st.clone();
            let fresh = places.wait_for_uid(by, async move { asks.seam.fresh_uid().await });
            attempt(fresh.await?.map_err(no_uid)?).await
        }
        made => made,
    }
}

/// Why no uid was given. Asking for one changes nothing, so when no answer came nothing was done.
fn no_uid(e: StoreError) -> ApiError {
    match e {
        StoreError::Unavailable | StoreError::NotLeader { .. } | StoreError::Closed => {
            ApiError::NoUid
        }
        e => e.into(),
    }
}

/// Makes `object` (its key and value) in the project `within`, with its `operation` and the
/// `claim` of its request id ([`RequestId::claim`]), in one transaction, on the volume type that
/// `new`, the object itself, names and the limits it goes by. The revision it was made at. Every create in a
/// project goes through here.
pub(crate) async fn create_in<S: Asks, So>(
    st: &AppState,
    within: &Resolved,
    object: (Key, Vec<u8>),
    operation: Option<Write>,
    claim: Option<Claim<'_>>,
    new: &Object<S, So>,
) -> Result<Result<u64, NotMade>, ApiError> {
    let write = |conditions, writes| transact_within(within, conditions, writes);
    let scope = within.scope()?;
    let asked = (&scope, new);
    make(st, object, operation, claim, asked, write).await
}

/// Makes `object`, which is the one in the scope `asked`, as [`create_in`] does, by `write`, which
/// writes all of it in one transaction and answers what the store answered. The volume type it names
/// and the limits it goes by are read here and are conditions of the write: a type that is not
/// there, or is being deleted, and a limit it goes over refuse the create, unless its request id was
/// used ([`NotMade::IdUsed`]). When only these records changed since, they are read and checked
/// again, at most [`CAS_RETRIES`] times; a type made again under the name is then the one the object
/// names, and nothing of the earlier one is kept.
pub(crate) async fn make<S: Asks, So, F>(
    st: &AppState,
    object: (Key, Vec<u8>),
    operation: Option<Write>,
    claim: Option<Claim<'_>>,
    (scope, new): (&Scope, &Object<S, So>),
    write: impl Fn(Vec<Condition>, Vec<Write>) -> F,
) -> Result<Result<u64, NotMade>, ApiError>
where
    F: Future<Output = Result<Result<u64, StoreError>, ApiError>>,
{
    let read = async || {
        let mut read = Vec::new();
        if let Some(t) = new.spec.volume_type() {
            read.push(type_as_read(st, t).await?);
        }
        read.extend(held(st, scope, None, new).await?);
        Ok(read)
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let as_read = match read().await {
            Ok(as_read) => as_read,
            // What an earlier attempt of the request made is its answer, whatever became of the
            // type or the limits since.
            Err(refused) => {
                return match &claim {
                    Some(claim) if claim.request.used(st).await? => Ok(Err(NotMade::IdUsed)),
                    _ => Err(refused),
                };
            }
        };
        let made_with = claim.clone().map(|c| (c.as_read, c.record));
        let (conditions, writes) = parts(object.clone(), operation.clone(), made_with, as_read);
        match write(conditions, writes).await? {
            Ok(revision) => return Ok(Ok(revision)),
            Err(StoreError::ConditionFailed { failed }) => {
                let at = |position| failed.iter().any(|f| f.position == position);
                // The claim first: when another attempt of the same request made the object, both
                // fail.
                if claim.is_some() && at(1) {
                    return Ok(Err(NotMade::IdUsed));
                }
                if at(0) {
                    return Ok(Err(NotMade::NameTaken));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    let what = match scope {
        Scope::Platform => "the volume type",
        _ => "the volume type, or the constraints of the organization,",
    };
    Err(ApiError::Aborted(format!("{what} kept changing: retry")))
}

/// The version of [`Record`]'s format.
const RECORD_VERSION: u32 = 1;

/// The record of a request id: what its create asked and made (`T`), and the uid of the project it
/// was made in.
///
/// At-rest format, version 1: `{"v":1,<the fields of T>,"project_uid":"<uuid>"}`.
#[derive(Debug, Serialize, Deserialize)]
struct Record<T> {
    v: u32,
    #[serde(flatten)]
    made: T,
    project_uid: Uuid,
}

impl<T: DeserializeOwned> Record<T> {
    /// `None`: a record from before the format had a version and a project's uid (#555), which is
    /// of no project that is there now. One of another version or shape is an error, that repeats
    /// nothing of it.
    fn decode(value: &[u8]) -> Result<Option<Self>, ApiError> {
        let unreadable = || {
            let why = "a request record of another version, or that does not decode";
            ApiError::Internal(why.into())
        };
        let value: Value = serde_json::from_slice(value).map_err(|_| unreadable())?;
        match value.get("v") {
            None if value["target"].is_string() => return Ok(None),
            Some(v) if *v == RECORD_VERSION => {}
            _ => return Err(unreadable()),
        }
        serde_json::from_value(value)
            .ok()
            .filter(|r: &Self| !r.project_uid.is_nil())
            .map(Some)
            .ok_or_else(unreadable)
    }
}

/// The claim of a request id by a create: what the create writes with its object.
#[derive(Debug, Clone)]
pub(crate) struct Claim<'a> {
    request: &'a RequestId,
    /// What is at the record's key is as the request read it.
    as_read: Condition,
    record: Write,
}

/// The request id of a create in a project, and what the request read at its record's key.
#[derive(Debug, Clone)]
pub(crate) struct RequestId {
    /// Where the records of the kind are: `ops/<segment>`.
    segment: &'static str,
    id: Uuid,
    of: Node,
    project_uid: Uuid,
    /// The revision of the record there; `None`: none, or not read yet.
    revision: Option<u64>,
}

impl RequestId {
    /// The id `id` of a create in `within`, its record under `ops/<segment>`.
    pub(crate) fn new(segment: &'static str, within: &Resolved, id: Uuid) -> Self {
        Self {
            segment,
            id,
            of: within.of.clone(),
            project_uid: within.uid,
            revision: None,
        }
    }

    /// The key of the record: by project, so that tenants cannot observe each other's request ids.
    pub(crate) fn record_key(&self) -> Result<Key, ApiError> {
        let id = self.id.hyphenated().to_string();
        let mut segs = vec![self.segment];
        segs.extend(self.of.segments());
        segs.push(&id);
        store_key("ops", &segs)
    }

    /// The value of the record that says `made`.
    pub(crate) fn record<T: Serialize>(&self, made: &T) -> Result<Vec<u8>, ApiError> {
        Ok(serde_json::to_vec(&Record {
            v: RECORD_VERSION,
            made,
            project_uid: self.project_uid,
        })?)
    }

    /// The claim of the id for [`create_in`]: the record that says `made`, on the condition that
    /// what is at its key is as read.
    pub(crate) fn claim<T: Serialize>(&self, made: &T) -> Result<Claim<'_>, ApiError> {
        let (key, value) = (self.record_key()?, self.record(made)?);
        let as_read = match self.revision {
            Some(revision) => Condition::Revision {
                key: key.clone(),
                revision,
            },
            None => Condition::Absent { key: key.clone() },
        };
        Ok(Claim {
            request: self,
            as_read,
            record: Write::Put { key, value },
        })
    }

    /// Whether a create used the id since the request read its record: a [`Claim`] fails then.
    async fn used(&self, st: &AppState) -> Result<bool, ApiError> {
        let now = st.seam.get(&self.record_key()?).await?;
        Ok(now.map(|v| v.revision) != self.revision)
    }

    /// What an earlier create in this project made with the id, and its record's revision. `None`:
    /// nothing; the record of an earlier project of the name, if there is one, is replaced by the
    /// next [`RequestId::claim`].
    pub(crate) async fn earlier<T: DeserializeOwned>(
        &mut self,
        st: &AppState,
    ) -> Result<Option<(T, u64)>, ApiError> {
        let read = st.seam.get(&self.record_key()?).await?;
        self.revision = read.as_ref().map(|v| v.revision);
        let Some(v) = read else { return Ok(None) };
        let ours = Record::decode(&v.value)?.filter(|r| r.project_uid == self.project_uid);
        Ok(ours.map(|r| (r.made, v.revision)))
    }
}

#[cfg(all(test, feature = "test-util"))]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use serde_json::json;
    use torngat_api::Name;
    use torngat_api::network::{Network, NetworkSpec};
    use torngat_api::storage::VolumeSpec;
    use torngat_store::{MAX_CONDITIONS, MAX_OPERATIONS, Precondition, Prefix, Store};

    use super::*;
    use crate::handlers::{Asked, RequestRecord};
    use crate::images::ImageRequest;
    use crate::storage::VolumeRequest;
    use crate::tenancy::race_tests::{Meanwhile, change_state};
    use crate::tenancy::resolve;

    /// What `parts` makes of the largest create, with an operation, a request id, a volume type and
    /// limits (an instance's; their conditions are the third, #623, and the fourth and the fifth,
    /// #561), leaves two conditions and two writes of a transaction free, the seven at most of the
    /// proof of its request counted (`crate::auth::proof` adds them): room for a quota. A custom constraint
    /// that reads the project's tags goes by the organization's state key, which is one of the seven. A
    /// guest's proof has two more, of their own organization (#559): then none is left.
    #[test]
    fn the_largest_create_leaves_room_for_a_quota() {
        let key = |n: &str| Key::new("ops", [n]).unwrap();
        let put = |n| Write::Put {
            key: key(n),
            value: Vec::new(),
        };
        let claim = (Condition::Absent { key: key("c") }, put("c"));
        let read = ["d", "e", "f"].map(|k| Condition::Exists { key: key(k) });
        let (conditions, writes) = parts(
            (key("a"), Vec::new()),
            Some(put("b")),
            Some(claim),
            read.into(),
        );
        assert_eq!((conditions.len(), writes.len()), (5, 3));
        assert!(conditions.len() + 7 + 2 <= MAX_CONDITIONS);
        const OF_A_GUEST: usize = 2;
        assert_eq!(conditions.len() + 7 + 2 + OF_A_GUEST, MAX_CONDITIONS);
        assert!(writes.len() + 2 <= MAX_OPERATIONS);
    }

    /// The largest create of a folder (#559), a guest's in the third of a chain: the state keys of the
    /// organization and of the three, what the caller was checked against, a guest's two, and its own:
    /// that no record and no state is there, and the tree as it was read.
    #[test]
    fn the_largest_create_of_a_folder_known_answer() {
        use torngat_api::iam::Node;
        use torngat_api::tenancy::MAX_FOLDER_DEPTH;
        let folder = torngat_api::view::samples::folder();
        let Scope::Organization { org } = &folder.metadata.scope else {
            panic!("a folder is in an organization");
        };
        let of = Node::Folder {
            org: org.clone(),
            folder: folder.metadata.name.clone(),
        };
        let (own, writes) = crate::tenancy::write_of_new(&of, &folder).unwrap();
        let of_the_tree = 1;
        let proof = 1 + (MAX_FOLDER_DEPTH - 1) + 1 + 2;
        assert_eq!(own.len() + of_the_tree + proof, 10);
        assert_eq!(writes.len() + of_the_tree, 3);
    }

    /// The largest create of a project (#559), a guest's in the fourth folder of a chain: the state keys of
    /// the organization and of the four, what the caller was checked against, a guest's two, and its own:
    /// that no record and no state is there. Its entry in the folder's list is a write and no condition.
    #[test]
    fn the_largest_create_of_a_project_known_answer() {
        use torngat_api::iam::Node;
        use torngat_api::tenancy::MAX_FOLDER_DEPTH;
        let project = torngat_api::view::samples::project();
        assert!(project.spec.parent.is_some());
        let Scope::Organization { org } = &project.metadata.scope else {
            panic!("a project is in an organization");
        };
        let of = Node::Project {
            org: org.clone(),
            project: project.metadata.name.clone(),
        };
        let (own, writes) = crate::tenancy::writes_of_new_project(&of, &project).unwrap();
        let proof = 1 + MAX_FOLDER_DEPTH + 1 + 2;
        assert_eq!(own.len() + proof, 10);
        assert_eq!(writes.len(), 3);
    }

    /// The record `bytes`, checked to be written as it was read, byte for byte.
    fn read_and_written<T: DeserializeOwned + Serialize>(bytes: &str) -> T {
        let record = Record::<T>::decode(bytes.as_bytes()).unwrap().unwrap();
        assert_eq!(serde_json::to_string(&record).unwrap(), bytes);
        record.made
    }

    /// Version 1 of the record of an instance's and of a volume's request id, byte for byte. Added,
    /// never edited: a record stored by this release reads the same in every later one, or is
    /// refused.
    #[test]
    fn the_request_records_known_answer() {
        let instance: RequestRecord = read_and_written(concat!(
            r#"{"v":1,"target":"orgs/acme/projects/web/instances/vm-1","#,
            r#""operation":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#,
            r#""spec":{"vcpus":2,"memory_mib":2048,"capabilities":[],"power_state":"running","#,
            r#""claims":[]},"labels":{"env":"dev"},"#,
            r#""user_data_sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","#,
            r#""project_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}"#
        ));
        let spec = json!({"vcpus": 2, "memory_mib": 2048, "user_data": "abc"});
        let input = json!({"spec": spec, "labels": {"env": "dev"}});
        let input = serde_json::from_value(input).unwrap();
        let target = "orgs/acme/projects/web/instances/vm-1".to_owned();
        assert!(instance.asks_as(&RequestRecord::new(target, Uuid::now_v7(), &input)));

        read_and_written::<VolumeRequest>(concat!(
            r#"{"v":1,"target":"orgs/acme/projects/web/volumes/data","#,
            r#""spec":{"volume_type":"fast","size_gib":10,"delete_protection":false},"#,
            r#""labels":{"env":"dev"},"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#,
            r#""created":"2026-12-22T10:00:00Z","#,
            r#""project_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}"#
        ));
        // As the create itself writes it, before the volume's time is recorded.
        read_and_written::<VolumeRequest>(concat!(
            r#"{"v":1,"target":"orgs/acme/projects/web/volumes/data","#,
            r#""spec":{"volume_type":"fast","size_gib":10,"delete_protection":false},"#,
            r#""labels":{},"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","created":null,"#,
            r#""project_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}"#
        ));

        // An image's: of its URL the SHA-256, or nothing for one that is uploaded.
        let sum = "0".repeat(64);
        let text = |url: &str, description: &str| {
            format!(
                concat!(
                    r#"{{"v":1,"target":"orgs/acme/projects/web/images/debian","#,
                    r#""operation":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#,
                    r#""spec":{{"source":{{"checksum":{{"sha256":"{}"}}}},"volume_type":"fast"{}}},"#,
                    r#""labels":{{"env":"dev"}},{}"#,
                    r#""project_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}}"#
                ),
                sum, description, url
            )
        };
        let hashed =
            r#""url_sha256":"4b57d38a1962d5b7c97f7e2c9be6ea2d0e73e1aac7491fcff7e477321e3d5c6e","#;
        let url = "https://cloud.example/a.raw?signature=x";
        for (kept, url) in [(hashed, json!(url)), ("", Value::Null)] {
            let image: ImageRequest = read_and_written(&text(kept, r#","description":"""#));
            let source = json!({"url": url, "checksum": {"sha256": sum}});
            let spec = json!({"source": source, "volume_type": "fast"});
            let input = json!({"spec": spec, "labels": {"env": "dev"}});
            let input = serde_json::from_value(input).unwrap();
            let target = "orgs/acme/projects/web/images/debian".to_owned();
            let again = ImageRequest::new(target, Uuid::now_v7(), &input);
            assert!(image.asks_as(&again));
            // One written before a field that has a default asks for the same.
            let older = text(kept, "");
            let older = Record::<ImageRequest>::decode(older.as_bytes());
            assert!(older.unwrap().unwrap().made.asks_as(&again));
        }
    }

    /// A record of another version or shape is an error; one from before the versions is of no
    /// project.
    #[test]
    fn a_create_s_request_record_of_another_version_is_refused() {
        let good = json!({"v": 1, "target": "t", "project_uid": Uuid::now_v7()});
        let decode = |v: &Value| Record::<Value>::decode(v.to_string().as_bytes());
        assert!(decode(&good).unwrap().is_some());
        assert!(decode(&json!({"target": "t"})).unwrap().is_none());
        for (field, bad) in [
            ("v", json!(2)),
            ("v", json!("1")),
            ("v", Value::Null),
            ("project_uid", Value::Null),
            ("project_uid", json!(Uuid::nil())),
        ] {
            let mut record = good.clone();
            record[field] = bad;
            assert!(decode(&record).is_err(), "{record}");
        }
        for bad in [json!({}), json!([1]), json!({"target": 7}), json!({"v": 1})] {
            assert!(decode(&bad).is_err(), "{bad}");
        }
    }

    /// A store with the project `acme/web` and the volume type `fast`.
    pub(crate) struct Env {
        pub(crate) st: AppState,
        pub(crate) store: Store,
        pub(crate) web: Scope,
        _dir: tempfile::TempDir,
    }

    /// The creates in a project, each by the code its handler runs once it has the project.
    const KINDS: [&str; 5] = ["instance", "volume", "volume by id", "image", "network"];

    impl Env {
        pub(crate) async fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let store = crate::testing::open_store(dir.path()).await;
            crate::testing::write_project(&store, "acme", "web").await;
            let meta = json!({"name": "fast", "scope": Scope::Platform, "uid": Uuid::now_v7()});
            let fast =
                json!({"metadata": meta, "spec": {"pools": [], "description": ""}}).to_string();
            let key = Key::new("platform", ["volumetypes", "fast"]).unwrap();
            let put = store.put(key, fast.into_bytes(), Precondition::None);
            put.await.unwrap();
            Self {
                st: crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path()),
                store,
                web: crate::handlers::project_scope("acme", "web").unwrap(),
                _dir: dir,
            }
        }

        /// Creates an object of `kind` in `within`, with a request id where it takes one.
        pub(crate) async fn create(&self, kind: &str, within: Resolved) -> Result<(), ApiError> {
            fn input<S>(spec: Value) -> crate::crud::Input<S>
            where
                S: DeserializeOwned + Serialize,
            {
                serde_json::from_value(json!({"spec": spec})).unwrap()
            }
            let st = &self.st;
            let (n, id) = (Name::new("new").unwrap(), Uuid::now_v7());
            let new = st.seam.fresh_uid().await?;
            new.used();
            let volume = json!({"volume_type": "fast", "size_gib": 1});
            let sum = json!({"sha256": "0".repeat(64)});
            let made = match kind {
                "instance" => {
                    let spec = json!({"vcpus": 1, "memory_mib": 512, "boot_disk": volume});
                    let input = serde_json::from_value(json!({"spec": spec})).unwrap();
                    let made = crate::handlers::create(st.clone(), within, n, input, Some(id));
                    return made.await.map(drop);
                }
                "volume by id" => {
                    let request = RequestId::new("volumerequests", &within, id);
                    let input = input(volume);
                    let st = st.clone();
                    let made = crate::storage::create_requested(st, within, n, input, request);
                    return made.await.map(drop);
                }
                "volume" => crate::storage::VOLUMES
                    .create_in::<VolumeSpec, torngat_api::storage::VolumeStatus>(
                        st,
                        &within,
                        (n, new.uid()),
                        input(volume),
                        None,
                    )
                    .await?
                    .map(drop),
                "image" => {
                    let spec = json!({"source": {"checksum": sum}, "volume_type": "fast"});
                    let made = crate::images::create(st.clone(), within, n, input(spec), Some(id));
                    return made.await.map(drop);
                }
                "network" => crate::networks::NETWORKS
                    .create_in::<NetworkSpec, torngat_api::network::NetworkStatus>(
                        st,
                        &within,
                        (n, new.uid()),
                        input(json!({"private": {"cidr": "10.0.0.0/24"}})),
                        None,
                    )
                    .await?
                    .map(drop),
                other => panic!("{other}"),
            };
            made.map_err(|e| panic!("{kind}: {e:?}"))
        }

        /// The keys of every resource, operation and request record.
        pub(crate) async fn stored(&self) -> Vec<String> {
            let mut all = Vec::new();
            for keyspace in ["compute", "storage", "images", "network", "ops"] {
                let whole = Prefix::new(keyspace, []).unwrap();
                let rows = self.store.list(&whole, None, 100).await.unwrap();
                all.extend(rows.into_iter().map(|(k, _)| k.as_str().to_owned()));
            }
            all
        }

        /// Every create, sent with a project whose state changed (`change`) after the request read
        /// it: its answer, and what is stored then.
        async fn after(change: Meanwhile) -> Vec<(&'static str, String, Vec<String>)> {
            let mut answers = Vec::new();
            for kind in KINDS {
                let e = Self::new().await;
                let within = resolve(&e.st, &e.web).await.unwrap();
                change_state(&e.st, &e.web, within.uid, change).await;
                let answer = match e.create(kind, within).await {
                    Ok(()) => "made".to_owned(),
                    Err(refused) => format!("{refused:?}"),
                };
                answers.push((kind, answer, e.stored().await));
                e.store.shutdown().await.unwrap();
            }
            answers
        }
    }

    /// A create whose project's delete began, or ended, after the request read the project is
    /// refused, and leaves nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_create_racing_a_delete_never_lands_in_a_deleted_project() {
        for (change, want) in [
            (
                Meanwhile::DeleteBegan,
                r#"FailedPrecondition("orgs/acme/projects/web is being deleted")"#,
            ),
            (Meanwhile::Deleted, r#"NotFound("orgs/acme/projects/web")"#),
            (Meanwhile::Unreadable, "PermissionUnchecked"),
        ] {
            let want = KINDS.map(|kind| (kind, want.to_owned(), vec![]));
            assert_eq!(Env::after(change).await, want, "{change:?}");
        }
    }

    /// A create of a project that was deleted, and whose name another project got, after the
    /// request read it, is not made in the new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_create_sent_to_the_old_project_does_not_land_in_the_new_one() {
        let want = r#"Aborted("orgs/acme/projects/web changed: read it again")"#;
        let want = KINDS.map(|kind| (kind, want.to_owned(), vec![]));
        assert_eq!(Env::after(Meanwhile::MadeAgain).await, want);
    }

    /// A create that lost to a delete of its project which was then refused is made: the project
    /// is the same one, active again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_create_that_lost_to_a_refused_delete_is_retried() {
        for (kind, answer, stored) in Env::after(Meanwhile::PutBack).await {
            let keys = match kind {
                "instance" | "image" => 3,
                "volume by id" => 2,
                _ => 1,
            };
            assert_eq!((answer.as_str(), stored.len()), ("made", keys), "{kind}");
        }
    }

    /// A record of an earlier project is replaced only as the request read it: one that another
    /// create claimed since is that one's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_record_is_replaced_only_as_it_was_read() {
        let e = Env::new().await;
        let within = resolve(&e.st, &e.web).await.unwrap();
        let id = Uuid::now_v7();
        let mut request = RequestId::new("requests", &within, id);
        // Not a resource's key: what is put at one must be one (#571).
        let object = || (Key::new("iam", ["orgs", "x"]).unwrap(), Vec::new());
        let make = async |r: &RequestId, made: &str| {
            let claim = Some(r.claim(&json!({"made": made})).unwrap());
            let meta = json!({"name": "new", "scope": e.web, "uid": Uuid::now_v7()});
            let spec = json!({"private": {"cidr": "10.0.0.0/24"}});
            let new = json!({"metadata": meta, "spec": spec, "status": {}});
            let asks_nothing: Network = serde_json::from_value(new).unwrap();
            create_in(&e.st, &within, object(), None, claim, &asks_nothing).await
        };
        for old in [
            json!({"target": "old"}),
            json!({"v": 1, "made": "old", "project_uid": Uuid::now_v7()}),
        ] {
            let (key, any) = (request.record_key().unwrap(), Precondition::None);
            let old = old.to_string().into_bytes();
            e.store.put(key, old, any).await.unwrap();
            assert_eq!(make(&request, "new").await.unwrap(), Err(NotMade::IdUsed));
            assert_eq!(request.earlier::<Value>(&e.st).await.unwrap(), None);
        }
        // Another create of this project replaces it first.
        let mut other = RequestId::new("requests", &within, id);
        other.earlier::<Value>(&e.st).await.unwrap();
        make(&other, "other").await.unwrap().unwrap();
        assert_eq!(make(&request, "new").await.unwrap(), Err(NotMade::IdUsed));
        let (made, _) = request.earlier::<Value>(&e.st).await.unwrap().unwrap();
        assert_eq!(made, json!({"made": "other"}));
        e.store.shutdown().await.unwrap();
    }
}
