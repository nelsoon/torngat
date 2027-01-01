//! Creating, reading, changing and deleting objects of any kind.

use std::future::Future;
use std::time::Duration;

use axum::Json;
use axum::extract::Query;
use axum::extract::rejection::QueryRejection;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize};
use torngat_api::meta::Cell;
use torngat_api::operation::{OperationError, OperationVerb};
use torngat_api::{Etag, Name, Object, ObjectMeta, Scope};
use torngat_store::{
    Condition, Key, Operation, Precondition, Prefix, StoreError, Transaction, Versioned,
};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::auth::proof::one_failed;
use crate::constraints::{Asks, held};
use crate::creates::{Claim, NotMade, create_in, make, with_new_uid};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, cancelled, decode, delete_op, end_open, in_own_task,
    list, new_operation, now, op_key, query, resource_path, store_key,
};
pub(crate) use crate::merge::Input;
use crate::merge::Update;
use crate::pages::Found;
use crate::revision::{check_etag, etag};
use crate::tenancy::{Resolved, uid_now};
use crate::{ApiError, AppState};

pub(crate) const CAS_RETRIES: usize = 10;

/// The wait before the first retry of a compare-and-swap that lost; it doubles with each failure.
const RETRY_BASE: Duration = Duration::from_millis(10);
/// The doublings: from the fifth failure on the wait stops growing (160 ms), so the nine waits
/// of [`CAS_RETRIES`] attempts total at most 950 ms.
const RETRY_STEPS: u32 = 5;

/// The longest wait after the `failed`-th failure (1 for the first): [`RETRY_BASE`] doubled per
/// failure, up to [`RETRY_STEPS`] steps (as Kubernetes' `RetryOnConflict`).
fn retry_bound(failed: usize) -> Duration {
    let step =
        u32::try_from(failed.saturating_sub(1)).map_or(RETRY_STEPS, |s| s.min(RETRY_STEPS - 1));
    RETRY_BASE * 2u32.pow(step)
}

/// The wait after the `failed`-th failure for a random `jitter`: between half the bound and the
/// bound, so concurrent writers that lost together do not retry together.
fn retry_delay(failed: usize, jitter: u64) -> Duration {
    let bound = retry_bound(failed);
    let half = bound / 2;
    half + half.mul_f64(jitter as f64 / u64::MAX as f64)
}

/// Waits, with jitter, before a compare-and-swap that lost to another writer is tried again.
/// `failed` counts the failures so far (1 after the first).
pub(crate) async fn retry_wait(failed: usize) {
    tokio::time::sleep(retry_delay(failed, jitter())).await;
}

/// A random number, to spread what would happen at one moment: std's per-instance random hash seed,
/// no dependency for it.
pub(crate) fn jitter() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let seed = std::collections::hash_map::RandomState::new();
    seed.build_hasher().finish()
}
/// Objects can be large; a scan holds one page at a time.
const SCAN_PAGE: usize = 100;

pub(crate) type Params<T> = Result<Query<T>, QueryRejection>;

pub(crate) fn invalid(e: impl std::fmt::Display) -> ApiError {
    ApiError::InvalidArgument(e.to_string())
}

/// The spec in a stored record that has a version of its own: refuses fields that this version does
/// not know (stored objects may have been written by a newer one). Top level only; types must
/// serialize every field they know, and have no aliases. A request's is read by [`crate::merge`].
pub(crate) fn strict<'de, D: Deserializer<'de>, S: DeserializeOwned + Serialize>(
    d: D,
) -> Result<S, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    let s = S::deserialize(&v).map_err(D::Error::custom)?;
    let known = serde_json::to_value(&s).map_err(D::Error::custom)?;
    let fields = v.as_object();
    let fields = fields.ok_or_else(|| D::Error::custom("expected an object"))?;
    match fields.keys().find(|k| known.get(k.as_str()).is_none()) {
        Some(k) => Err(D::Error::custom(format!("unknown field {k:?}"))),
        None => Ok(s),
    }
}

/// What the check of a new spec answers of the object's status ([`update_object`]).
pub(crate) trait StatusAfter<So> {
    fn set(self, status: &mut So);
}

/// It stays as it is.
impl<So> StatusAfter<So> for () {
    fn set(self, _: &mut So) {}
}

/// It becomes this.
pub(crate) struct NewStatus<So>(pub(crate) So);

impl<So> StatusAfter<So> for NewStatus<So> {
    fn set(self, status: &mut So) {
        *status = self.0;
    }
}

/// A change of the object `O` to write: the new `value` of its `key`, if that is still at
/// the `revision` read.
pub(crate) struct Change<O> {
    pub(crate) key: Key,
    pub(crate) value: Vec<u8>,
    pub(crate) revision: u64,
    pub(crate) old: O,
    pub(crate) new: O,
}

/// Who asks for a change, and what makes of the object as stored what they read of it.
pub(crate) type Reads<'a, F> = (&'a Authorized, F);

/// Where one object lives: its key in the store, and its path for messages.
pub(crate) struct At {
    pub(crate) key: Key,
    pub(crate) path: String,
}

impl At {
    pub(crate) async fn find(&self, st: &AppState) -> Result<Versioned, ApiError> {
        let found = st.seam.get(&self.key).await?;
        found.ok_or_else(|| ApiError::NotFound(self.path.clone()))
    }

    /// The object to delete, if it is still what the client saw.
    pub(crate) async fn find_for_delete(
        &self,
        st: &AppState,
        q: DeleteQuery,
    ) -> Result<Versioned, ApiError> {
        let cur = self.find(st).await?;
        check_etag(st.cluster, q.etag.map(Etag).as_ref(), &cur)?;
        Ok(cur)
    }
}

/// Where a kind of object lives.
pub(crate) struct Kind {
    pub(crate) keyspace: &'static str,
    /// Segment in store keys.
    pub(crate) segment: &'static str,
    /// Segment in resource paths.
    pub(crate) path: &'static str,
}

/// What the delete's operation of what [`Followed::stays`] says while it waits: not on which node.
const WAITS_FOR_STORAGE: &str = "waiting for its storage to be freed";

/// The status of a kind whose delete answers an operation ([`Kind::delete_followed`]).
pub(crate) trait Followed: Serialize + DeserializeOwned + Default {
    type Spec: Serialize + DeserializeOwned;
    /// What it is, in what the operation of its create says when that is cancelled.
    const WHAT: &'static str;

    /// The operation that it names.
    fn link(&self) -> Option<Uuid>;
    /// Whether something of it is, or may be, on a node, so that the controller removes it.
    fn stays(&self) -> bool;
    /// How its create ended, if it did and its operation may still be open.
    fn create_ended(&self) -> Option<Option<OperationError>> {
        None
    }
    /// Marks it as being deleted by the operation `id`.
    fn mark(&mut self, id: Uuid);
    /// Whether its delete is refused; `goes_on` when it is being deleted already.
    async fn refuses(
        st: &AppState,
        of: &Object<Self::Spec, Self>,
        goes_on: bool,
    ) -> Result<(), ApiError>;
}

impl Kind {
    pub(crate) fn segments<'a>(&self, scope: &'a Scope) -> Vec<&'a str> {
        // The platform keyspace holds platform objects only.
        match scope {
            Scope::Platform => vec![self.segment],
            s => {
                let mut segs = s.segments();
                segs.push(self.segment);
                segs
            }
        }
    }

    pub(crate) fn key(&self, scope: &Scope, n: &Name) -> Result<Key, ApiError> {
        let mut segs = self.segments(scope);
        segs.push(n.as_str());
        store_key(self.keyspace, &segs)
    }

    pub(crate) fn prefix(&self, scope: &Scope) -> Result<Prefix, ApiError> {
        Prefix::new(self.keyspace, self.segments(scope))
            .map_err(|e| ApiError::Internal(e.to_string()))
    }

    /// Every object in the keyspace, of the platform and of every project: only for a keyspace
    /// that holds this kind alone.
    pub(crate) fn all(&self) -> Result<Prefix, ApiError> {
        debug_assert_ne!(self.keyspace, "platform");
        // `network/` holds the provider networks' allocation records beside the projects'
        // networks (#144 S2-4n): those are read under `network/orgs`, never the whole keyspace.
        if self.keyspace == "network" {
            return Err(ApiError::Internal(
                "the network keyspace is not read whole".into(),
            ));
        }
        Prefix::new(self.keyspace, []).map_err(|e| ApiError::Internal(e.to_string()))
    }

    pub(crate) fn full_name(&self, scope: &Scope, n: &Name) -> String {
        resource_path(scope, self.path, n)
    }

    pub(crate) fn at(&self, scope: &Scope, n: &Name) -> Result<At, ApiError> {
        Ok(At {
            key: self.key(scope, n)?,
            path: self.full_name(scope, n),
        })
    }

    pub(crate) async fn find(
        &self,
        st: &AppState,
        scope: &Scope,
        n: &Name,
    ) -> Result<Versioned, ApiError> {
        self.at(scope, n)?.find(st).await
    }

    pub(crate) async fn get<S, So>(
        &self,
        st: &AppState,
        scope: &Scope,
        n: &Name,
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        S: DeserializeOwned,
        So: DeserializeOwned + Default,
    {
        decode(st, self.find(st, scope, n).await?).map(Json)
    }

    pub(crate) async fn list<S, So>(
        &self,
        st: &AppState,
        scope: &Scope,
        q: Params<ListQuery>,
    ) -> Result<Json<ListResponse<Object<S, So>>>, ApiError>
    where
        S: DeserializeOwned + Serialize,
        So: DeserializeOwned + Default + Serialize,
    {
        Ok(Json(self.found(st, scope, q).await?.page()))
    }

    /// The objects of one page of them, for a list that says more, or less, of each.
    pub(crate) async fn found<S, So>(
        &self,
        st: &AppState,
        scope: &Scope,
        q: Params<ListQuery>,
    ) -> Result<Found<Object<S, So>>, ApiError>
    where
        S: DeserializeOwned,
        So: DeserializeOwned + Default,
    {
        list(st, query(q)?, &self.prefix(scope)?, |n| self.key(scope, n)).await
    }

    /// Makes an object of the project `within` ([`Kind::create_in`]), or of the platform (`None`), on
    /// the volume type it names if it names one. In a task of its own: cut halfway, it would give its
    /// uid to the next create while its write still uses it.
    pub(crate) async fn create<S, So>(
        &'static self,
        st: &AppState,
        by: &Authorized,
        n: Name,
        input: Input<S>,
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        S: Serialize + Asks + Clone + Send + Sync + 'static,
        So: Serialize + Default + Send + Sync + 'static,
    {
        let (st, by) = (st.clone(), by.clone());
        in_own_task(async move {
            with_new_uid(&st, by.principal(), |uid| {
                let (object, input) = ((n.clone(), uid.uid()), input.clone());
                let made = self.create_then(&st, &by, object, input, async || {});
                async move { made.await.inspect(|_| uid.used()) }
            })
            .await
        })
        .await
    }

    /// [`Kind::create`], with `between` run before each write of an object of the platform (a
    /// test's seam for what changes there).
    pub(crate) async fn create_then<S, So>(
        &self,
        st: &AppState,
        by: &Authorized,
        (n, uid): (Name, Uuid),
        input: Input<S>,
        between: impl AsyncFn(),
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        S: Serialize + Asks,
        So: Serialize + Default,
    {
        if !by.on_platform() {
            let within = by.within()?;
            let full_name = self.full_name(&within.scope()?, &n);
            let made = self.create_in(st, &within, (n, uid), input, None).await?;
            return made
                .map(|(obj, _)| Json(obj))
                .map_err(|_| ApiError::AlreadyExists(full_name));
        }
        self.create_on_platform(st, by, (n, uid), input, (So::default(), None), between)
            .await
    }

    /// Makes the object `n` of the platform with this status, and records its `operation` in the same
    /// write if it has one.
    pub(crate) async fn create_on_platform<S, So>(
        &self,
        st: &AppState,
        by: &Authorized,
        (n, uid): (Name, Uuid),
        input: Input<S>,
        (status, operation): (So, Option<Operation>),
        between: impl AsyncFn(),
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        S: Serialize + Asks,
        So: Serialize,
    {
        let scope = Scope::Platform;
        let full_name = self.full_name(&scope, &n);
        let key = self.key(&scope, &n)?;
        let mut obj = new_object((scope, n, uid), input, status)?;
        let object = (key, serde_json::to_vec(&obj)?);
        let between = &between;
        let write = |conditions, writes| async move {
            between().await;
            Ok(by.transact(Transaction::new(conditions, writes)).await)
        };
        let asked = (&Scope::Platform, &obj);
        let made = make(st, object, operation, None, asked, write).await?;
        let rev = made.map_err(|_| ApiError::AlreadyExists(full_name))?;
        obj.metadata.etag = Some(etag(st.cluster, rev));
        Ok(Json(obj))
    }

    /// Makes the object `n` in the project `within`, with the `claim` of its request id if it has
    /// one ([`create_in`]). The object, and the revision it was made at.
    pub(crate) async fn create_in<S, So>(
        &self,
        st: &AppState,
        within: &Resolved,
        (n, uid): (Name, Uuid),
        input: Input<S>,
        claim: Option<Claim<'_>>,
    ) -> Result<Result<(Object<S, So>, u64), NotMade>, ApiError>
    where
        S: Serialize + Asks,
        So: Serialize + Default,
    {
        let scope = within.scope()?;
        let key = self.key(&scope, &n)?;
        let mut obj = new_object((scope, n, uid), input, So::default())?;
        let object = (key, serde_json::to_vec(&obj)?);
        let made = create_in(st, within, object, None, claim, &obj).await?;
        Ok(made.map(|revision| {
            obj.metadata.etag = Some(etag(st.cluster, revision));
            (obj, revision)
        }))
    }

    /// [`Kind::create`] for an object made on the node `node` (a storage pool, a host network;
    /// #181, owner's decision Q182 a): its status is `status(id)`, `id` the node's unique id read
    /// from its record, and it is written in one store transaction on the condition that the
    /// node's record is still at the revision at which it was read fit (not being removed,
    /// `require_node`) and the object absent. So a creation and the node's removal exclude each
    /// other. When only the node's record changed (its reports write it), it is read again and
    /// tried again while it is the same node and fit, at most [`CAS_RETRIES`] times; a node
    /// removed, being removed or replaced by another of that name is refused.
    pub(crate) async fn create_on_node<S, So>(
        &self,
        st: &AppState,
        by: &Authorized,
        object: (Scope, Name, Uuid),
        input: Input<S>,
        node: &Name,
        status: impl Fn(Uuid) -> So,
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        S: Serialize,
        So: Serialize,
    {
        let read = crate::platform::nodes::require_node(st, node).await?;
        self.create_on_node_from(st, by, object, input, (node, read), status)
            .await
    }

    /// [`Kind::create_on_node`] from `read`, the node's record and revision as first read (a test
    /// gives it a reading older than a write made since).
    async fn create_on_node_from<S, So>(
        &self,
        st: &AppState,
        by: &Authorized,
        (scope, n, uid): (Scope, Name, Uuid),
        input: Input<S>,
        (node, read): (&Name, (torngat_api::node::Node, u64)),
        status: impl Fn(Uuid) -> So,
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        S: Serialize,
        So: Serialize,
    {
        let key = self.key(&scope, &n)?;
        let full_name = self.full_name(&scope, &n);
        let nkey = crate::handlers::node_key(node)?;
        let mut obj = new_object((scope, n, uid), input, status(Uuid::nil()))?;
        let first = read.0.metadata.uid;
        let mut read = Some(read);
        for failed in 0..CAS_RETRIES {
            if failed > 0 {
                retry_wait(failed).await;
            }
            let (record, revision) = match read.take() {
                Some(r) => r,
                None => crate::platform::nodes::require_node(st, node).await?,
            };
            let id = record.metadata.uid;
            if id != first {
                return Err(ApiError::FailedPrecondition(format!(
                    "node {node} was removed and joined again meanwhile: retry"
                )));
            }
            obj.status = status(id);
            let txn = Transaction::new(
                vec![
                    Condition::Revision {
                        key: nkey.clone(),
                        revision,
                    },
                    Condition::Absent { key: key.clone() },
                ],
                vec![Operation::Put {
                    key: key.clone(),
                    value: serde_json::to_vec(&obj)?,
                }],
            );
            match by.transact(txn).await {
                Ok(rev) => {
                    obj.metadata.etag = Some(etag(st.cluster, rev));
                    return Ok(Json(obj));
                }
                Err(StoreError::ConditionFailed { failed })
                    if failed.iter().any(|f| f.position == 1) =>
                {
                    return Err(ApiError::AlreadyExists(full_name));
                }
                // The node's record changed: read again.
                Err(StoreError::ConditionFailed { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(ApiError::Aborted(format!(
            "node {node} kept changing: retry"
        )))
    }

    /// `check` sees the object and its new spec; the limits of its organization are asked after it
    /// ([`put_held`]). Without an etag, a change by the platform or by another client in between is
    /// not an error: the patch is applied to the object as it is then. `V` is what the caller reads
    /// of the object.
    pub(crate) async fn update<V, S, So, F>(
        &self,
        st: &AppState,
        by: &Authorized,
        (scope, n): (&Scope, &Name),
        upd: Update<S>,
        check: impl Fn(Object<S, So>, S) -> F,
    ) -> Result<Json<Object<S, So>>, ApiError>
    where
        V: Serialize + From<Object<S, So>>,
        S: Serialize + DeserializeOwned + PartialEq + Clone + Asks,
        So: Serialize + DeserializeOwned + Default + PartialEq + Clone,
        F: Future<Output = Result<(), ApiError>>,
    {
        let by = by.changing()?;
        let show = async |o: Object<S, So>| Ok(V::from(o));
        let put = async |change: Change<Object<S, So>>| put_held(st, &by, scope, change).await;
        let read = |v| decode(st, v);
        update_object(st, self.at(scope, n)?, upd, (&by, show), read, check, put).await
    }

    /// The object to delete, if it is still what the client saw.
    pub(crate) async fn find_for_delete(
        &self,
        st: &AppState,
        scope: &Scope,
        n: &Name,
        q: DeleteQuery,
    ) -> Result<Versioned, ApiError> {
        self.at(scope, n)?.find_for_delete(st, q).await
    }

    /// Marks an object for deletion by the platform.
    pub(crate) async fn delete_later<S, So>(
        &self,
        by: &Authorized,
        scope: &Scope,
        n: &Name,
        revision: u64,
        mut obj: Object<S, So>,
    ) -> Result<(), ApiError>
    where
        S: Serialize,
        So: Serialize,
    {
        if obj.metadata.delete_time.is_none() {
            obj.metadata.delete_time = Some(now());
            obj.metadata.etag = None;
            by.put(
                self.key(scope, n)?,
                serde_json::to_vec(&obj)?,
                Precondition::Revision(revision),
            )
            .await?;
        }
        Ok(())
    }

    /// Deletes a volume or an image in two steps, like an instance. One that may have something on a node
    /// ([`Followed::stays`]) is marked and stays until that is freed; the controller then removes it.
    /// Another is removed at once. The answer is the delete's operation; a second delete answers the same
    /// one, whatever etag it has. One that the platform marked by itself has none: the first delete that
    /// is asked for makes it.
    ///
    /// The object is the one of its [`Kind`], at the key that [`Kind::key`] makes of `scope` and `n`; no
    /// key is taken from what a record says.
    ///
    /// The object's change, its operation and the end of a create still in flight are one write, on the
    /// condition that the object (and that create's operation) is as read. `between` is run in each
    /// attempt after its reads and before the write (a test's seam for what changes there).
    pub(crate) async fn delete_followed<So: Followed>(
        &self,
        st: &AppState,
        by: &Authorized,
        (scope, n): (&Scope, &Name),
        sent: Option<Etag>,
        mut between: impl AsyncFnMut(),
    ) -> Result<torngat_api::Operation, ApiError> {
        let key = self.key(scope, n)?;
        let target = self.full_name(scope, n);
        let mut attempts = CAS_RETRIES;
        let mut asked = None;
        loop {
            attempts -= 1;
            let cur = self.find(st, scope, n).await?;
            let revision = cur.revision;
            let etag = check_etag(st.cluster, sent.as_ref(), &cur);
            let mut o: Object<So::Spec, So> = decode(st, cur)?;
            // Deleted and made again under its name since the first read: not the one asked for.
            if *asked.get_or_insert(o.metadata.uid) != o.metadata.uid {
                return Err(ApiError::NotFound(target));
            }
            let marked = o.metadata.delete_time.is_some();
            if marked && let Some(id) = o.status.link() {
                return delete_op(st, scope, id, target).await;
            }
            let stays = o.status.stays();
            // A deletion that goes on is followed, whatever else is asked of a delete. A mark where
            // nothing stays is not expected, and nothing goes on there: this delete removes it, as an
            // unmarked one.
            let goes_on = marked && stays;
            if !goes_on {
                etag?;
            }
            So::refuses(st, &o, goes_on).await?;
            let now = now();
            // Read after the object, which is written on its revision: a project is deleted only once it
            // is empty, so this is the uid of the project the object is in.
            let project = match scope {
                Scope::Platform => None,
                _ => uid_now(st, scope).await?,
            };
            let (id, verb) = (Uuid::now_v7(), OperationVerb::Delete);
            let mut op = new_operation(scope, project, id, verb, &target, now);
            // The end of a create whose operation is open still.
            let created = match o.status.link() {
                Some(id) => {
                    let ended = o.status.create_ended();
                    let error = ended.unwrap_or_else(|| Some(cancelled(So::WHAT)));
                    let of = (id, OperationVerb::Create);
                    end_open(st, scope, project, of, (error, &target), now).await?
                }
                None => None,
            };
            let (mut conditions, mut writes): (Vec<_>, Vec<_>) = created.into_iter().unzip();
            conditions.push(Condition::Revision {
                key: key.clone(),
                revision,
            });
            if stays {
                op.message = Some(WAITS_FOR_STORAGE.to_owned());
                o.metadata.delete_time.get_or_insert(now);
                o.metadata.etag = None;
                o.status.mark(id);
                writes.push(Operation::Put {
                    key: key.clone(),
                    value: serde_json::to_vec(&o)?,
                });
            } else {
                op = op.ended(None, now);
                writes.push(Operation::Delete { key: key.clone() });
            }
            writes.push(Operation::Put {
                key: op_key(scope, id)?,
                value: serde_json::to_vec(&op)?,
            });
            between().await;
            let written = by.transact(Transaction::new(conditions, writes)).await;
            match written.map_err(|e| one_failed(e).into()) {
                Ok(_) => return Ok(op),
                // It, or its create's operation, changed meanwhile (placed, reported on, marked, gone):
                // read again.
                Err(ApiError::Aborted(_)) if attempts > 0 && !by.refused() => {
                    retry_wait(CAS_RETRIES - attempts).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Deletes the object unless it changed since `revision`.
    pub(crate) async fn delete(
        &self,
        by: &Authorized,
        scope: &Scope,
        n: &Name,
        revision: u64,
    ) -> Result<(), ApiError> {
        by.delete(self.key(scope, n)?, Precondition::Revision(revision))
            .await
            .map_err(|e| match e {
                StoreError::PreconditionFailed { current: None } => {
                    ApiError::NotFound(self.full_name(scope, n))
                }
                e => e.into(),
            })?;
        Ok(())
    }
}

/// Writes the `change` of an object in `scope` if it is still as read, on the limits that it
/// goes by ([`held`]). The answer is a plain compare-and-swap's: when only the limits
/// changed they are read and checked again here, as that is no change of the object.
pub(crate) async fn put_held<S: Asks, So>(
    st: &AppState,
    by: &Authorized,
    scope: &Scope,
    change: Change<Object<S, So>>,
) -> Result<Result<u64, StoreError>, ApiError> {
    let Change {
        key,
        value,
        revision,
        old,
        new,
    } = change;
    let as_read = Condition::Revision {
        key: key.clone(),
        revision,
    };
    let put = Operation::Put { key, value };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let mut conditions = vec![as_read.clone()];
        conditions.extend(held(st, scope, Some(&old), &new).await?);
        let txn = Transaction::new(conditions, vec![put.clone()]);
        match by.transact(txn).await {
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().all(|f| f.position != 0) => {}
            done => return Ok(done.map_err(one_failed)),
        }
    }
    Err(ApiError::Aborted(
        "the constraints of the organization kept changing: retry".into(),
    ))
}

/// [`Kind::update`] with its own view, read and write: the one place where a `PATCH` is applied, on every
/// attempt to the object as read for it. `reads` says who asks, and gives the object as they read
/// it: what they sent of the server's part is compared with that. `read` decodes the value found, on
/// every attempt, and may refuse it, before anything is answered from it. `check` may answer the
/// status that comes with the new spec ([`StatusAfter`]). `write`, given the [`Change`],
/// writes the value only if the key is still at the revision read
/// (a compare-and-swap, or a store transaction with that condition among others), and answers
/// what the store answered, `PreconditionFailed` for "changed: read again" (tried again as the
/// plain write is), or an error that is the request's answer.
pub(crate) async fn update_object<V, R, S, So, A, F, W>(
    st: &AppState,
    at: At,
    upd: Update<S>,
    (by, show): Reads<'_, impl Fn(Object<S, So>) -> R>,
    read: impl Fn(Versioned) -> Result<Object<S, So>, ApiError>,
    check: impl Fn(Object<S, So>, S) -> F,
    write: impl Fn(Change<Object<S, So>>) -> W,
) -> Result<Json<Object<S, So>>, ApiError>
where
    V: Serialize,
    R: Future<Output = Result<V, ApiError>>,
    S: Serialize + DeserializeOwned + PartialEq + Clone,
    So: Serialize + DeserializeOwned + Default + PartialEq + Clone,
    A: StatusAfter<So>,
    F: Future<Output = Result<A, ApiError>>,
    W: Future<Output = Result<Result<u64, StoreError>, ApiError>>,
{
    let compares = upd.compares(by).await?;
    // An object made again under the name is not the one asked for.
    let mut first: Option<Uuid> = None;
    let mut attempts = if upd.etag().is_some() { 1 } else { CAS_RETRIES };
    loop {
        attempts -= 1;
        let cur = at.find(st).await?;
        check_etag(st.cluster, upd.etag(), &cur)?;
        let rev = cur.revision;
        let old = read(cur)?;
        if *first.get_or_insert(old.metadata.uid) != old.metadata.uid {
            return Err(ApiError::Aborted("the object changed; retry".into()));
        }
        if old.metadata.delete_time.is_some() {
            return Err(ApiError::FailedPrecondition("being deleted".into()));
        }
        if compares {
            upd.compare(&show(old.clone()).await?)?;
        }
        let mut new = old.clone();
        if upd.relabel(&mut new.metadata.labels) {
            new.metadata.validate().map_err(invalid)?;
        }
        if let Some(spec) = upd.spec_on(&old.spec)?
            && spec != old.spec
        {
            let after = check(old.clone(), spec.clone()).await?;
            after.set(&mut new.status);
            new.spec = spec;
            new.metadata.generation += 1;
        }
        if new == old {
            return Ok(Json(old));
        }
        new.metadata.update_time = Some(now());
        new.metadata.etag = None;
        // Compare-and-swap on the revision we read: concurrent writers cannot be lost.
        let change = Change {
            key: at.key.clone(),
            value: serde_json::to_vec(&new)?,
            revision: rev,
            old,
            new: new.clone(),
        };
        match write(change).await? {
            Ok(rev) => {
                new.metadata.etag = Some(etag(st.cluster, rev));
                return Ok(Json(new));
            }
            Err(StoreError::PreconditionFailed { .. }) if attempts > 0 => {
                retry_wait(CAS_RETRIES - attempts).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Whether any object under `prefix` satisfies `f`.
pub(crate) async fn any<S, So>(
    st: &AppState,
    prefix: &Prefix,
    f: impl Fn(&Object<S, So>) -> bool,
) -> Result<bool, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
{
    any_keyed(st, prefix, |_, o| f(o)).await
}

/// A new object's first version, from what the client gave, its metadata checked.
pub(crate) fn new_object<S, So>(
    (scope, name, uid): (Scope, Name, Uuid),
    input: Input<S>,
    status: So,
) -> Result<Object<S, So>, ApiError> {
    let obj = Object {
        metadata: ObjectMeta {
            name,
            scope,
            uid,
            cell: Some(Cell::default_cell()),
            labels: input.labels,
            generation: 1,
            etag: None,
            create_time: Some(now()),
            update_time: Some(now()),
            delete_time: None,
        },
        spec: input.spec,
        status,
    };
    obj.metadata.validate().map_err(invalid)?;
    Ok(obj)
}

/// [`any`], `f` given each object's key too.
pub(crate) async fn any_keyed<S, So>(
    st: &AppState,
    prefix: &Prefix,
    f: impl Fn(&Key, &Object<S, So>) -> bool,
) -> Result<bool, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
{
    let mut after = None;
    loop {
        let rows = st.seam.list(prefix, after.as_ref(), SCAN_PAGE).await?;
        let full = rows.len() == SCAN_PAGE;
        after = rows.last().map(|(k, _)| k.clone());
        for (k, v) in rows {
            if f(&k, &decode(st, v)?) {
                return Ok(true);
            }
        }
        if !full {
            return Ok(false);
        }
    }
}
#[cfg(test)]
mod retry_tests {
    use super::*;

    /// The wait grows with each failure up to the cap, and every wait lies between half the bound
    /// and the bound, whatever the jitter; all the waits of one request total under a second.
    #[test]
    fn the_retry_wait_grows_and_stays_inside_its_bound() {
        let mut worst = Duration::ZERO;
        for failed in 1..CAS_RETRIES {
            let bound = retry_bound(failed);
            assert!(bound >= retry_bound(failed - 1).max(RETRY_BASE));
            for jitter in [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
                let d = retry_delay(failed, jitter);
                assert!(d >= bound / 2 && d <= bound, "{failed} {jitter}: {d:?}");
            }
            worst += bound;
        }
        assert_eq!(retry_bound(1), RETRY_BASE);
        assert_eq!(retry_bound(CAS_RETRIES), retry_bound(RETRY_STEPS as usize));
        assert_eq!(worst, Duration::from_millis(950));
        assert!(worst < Duration::from_secs(1));
    }

    /// `retry_wait` really waits (at least half the first bound), and not past the bound by much.
    #[tokio::test]
    async fn the_retry_waits_between_attempts() {
        let t = std::time::Instant::now();
        retry_wait(1).await;
        assert!(t.elapsed() >= RETRY_BASE / 2, "{:?}", t.elapsed());
        let t = std::time::Instant::now();
        retry_wait(CAS_RETRIES).await;
        assert!(
            t.elapsed() >= retry_bound(CAS_RETRIES) / 2,
            "{:?}",
            t.elapsed()
        );
        // Real time (tokio's clock cannot be paused here): the bound that matters, the longest wait,
        // is checked on `retry_delay` above; this only says the wait ends, at a size no loaded
        // machine reaches.
        assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
    }
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::collections::BTreeMap;

    use serde_json::json;
    use torngat_api::network::{HostNetworkSpec, HostNetworkStatus};
    use torngat_api::storage::{StoragePoolSpec, StoragePoolStatus};

    use super::*;
    use crate::auth::proof::let_in;
    use crate::handlers::node_key;
    use crate::platform::host_networks::HOST_NETWORKS;
    use crate::platform::nodes::require_node;
    use crate::platform::pools::POOLS;

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// The record of node `n1` with `uid`, in `phase`.
    fn record(uid: Uuid, phase: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid},
            "spec": {"roles": ["compute"]}, "status": {"phase": phase},
        }))
        .unwrap()
    }

    /// An update whose object is deleted and made again under its name, with the same spec and
    /// labels, between its read and its write is refused: the new one stays as it was made. After a
    /// status write there it is tried again and made.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_update_does_not_land_in_an_object_made_again_under_its_name() {
        use torngat_api::storage::{Volume, VolumeSpec};

        use crate::storage::VOLUMES;
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
        let scope = crate::handlers::project_scope("acme", "web").unwrap();
        let v1 = n("v1");
        let key = VOLUMES.key(&scope, &v1).unwrap();
        let volume = |uid: Uuid| {
            let meta = json!({"name": "v1", "scope": scope, "uid": uid, "generation": 1});
            let spec = json!({"volume_type": "fast", "size_gib": 1});
            serde_json::to_vec(&json!({"metadata": meta, "spec": spec, "status": {}})).unwrap()
        };
        let put = async |v| store.put(key.clone(), v, Precondition::None).await.unwrap();
        for made_again in [true, false] {
            let old = Uuid::now_v7();
            let now = if made_again { Uuid::now_v7() } else { old };
            put(volume(old)).await;
            let grown = json!({"spec": {"volume_type": "fast", "size_gib": 2}});
            let upd: Update<VolumeSpec> = serde_json::from_value(grown).unwrap();
            let tries = std::sync::atomic::AtomicUsize::new(0);
            // Runs between the read and the write of each attempt.
            let check = async |_: Volume, _: VolumeSpec| {
                if tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    put(volume(now)).await;
                }
                Ok(())
            };
            let by = let_in(&st, &scope).await.unwrap();
            let r = VOLUMES
                .update::<Volume, _, _, _>(&st, &by, (&scope, &v1), upd, check)
                .await;
            let stored = store.get(&key).await.unwrap().unwrap().value;
            let tries = tries.into_inner();
            if made_again {
                assert!(matches!(r, Err(ApiError::Aborted(_))), "{r:?}");
                assert_eq!((tries, stored), (1, volume(now)));
            } else {
                assert_eq!((tries, r.unwrap().0.metadata.uid), (2, old));
                assert_ne!(stored, volume(now));
            }
        }
        store.shutdown().await.unwrap();
    }

    /// What is written to the node's record between the creation's read and its write.
    #[derive(Debug, Clone, Copy)]
    enum Meanwhile {
        /// The node reports (its record written, the same node, still fit): tried again.
        Report,
        /// Its removal begins.
        Decommission,
        Remove,
        /// Removed and joined again: another node of that name.
        Replace,
    }

    /// A pool and a host network made on `n1` from a reading of its record older than a write
    /// made since (#181, owner's decision Q182 a): the write is refused when the node is being
    /// removed, removed or replaced meanwhile, and nothing is written; after a report only, it is
    /// tried again and made on the node, by the id read first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_creation_on_a_node_changed_since_its_read_is_refused_unless_only_reported() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let node = n("n1");
        let nkey = node_key(&node).unwrap();
        let uid = Uuid::now_v7();
        let changes = [
            Meanwhile::Report,
            Meanwhile::Decommission,
            Meanwhile::Remove,
            Meanwhile::Replace,
        ];
        for (round, change) in changes.into_iter().enumerate() {
            for pool in [true, false] {
                let what = format!("{change:?} {}", if pool { "pool" } else { "host network" });
                st.seam
                    .put(nkey.clone(), record(uid, "active"), Precondition::None)
                    .await
                    .unwrap();
                let read = require_node(&st, &node).await.unwrap();
                match change {
                    Meanwhile::Report | Meanwhile::Decommission => {
                        let phase = match change {
                            Meanwhile::Report => "active",
                            _ => "decommissioned",
                        };
                        let rev = read.1;
                        st.seam
                            .put(
                                nkey.clone(),
                                record(uid, phase),
                                Precondition::Revision(rev),
                            )
                            .await
                            .unwrap();
                    }
                    Meanwhile::Remove | Meanwhile::Replace => {
                        st.seam
                            .delete(nkey.clone(), Precondition::None)
                            .await
                            .unwrap();
                        if matches!(change, Meanwhile::Replace) {
                            let other = record(Uuid::now_v7(), "active");
                            st.seam
                                .put(nkey.clone(), other, Precondition::Absent)
                                .await
                                .unwrap();
                        }
                    }
                }
                let id = n(&format!("o{round}{}", u8::from(pool)));
                let object = (Scope::Platform, id.clone(), Uuid::now_v7());
                let at = (&node, read);
                let by = let_in(&st, &Scope::Platform).await.unwrap();
                let (made, key) = if pool {
                    let input = Input {
                        labels: BTreeMap::new(),
                        spec: serde_json::from_value::<StoragePoolSpec>(
                            json!({"node": "n1", "driver": "lvm", "source": id.as_str()}),
                        )
                        .unwrap(),
                    };
                    let status = |u| StoragePoolStatus {
                        node_uid: Some(u),
                        ..StoragePoolStatus::default()
                    };
                    let made = POOLS
                        .create_on_node_from(&st, &by, object, input, at, status)
                        .await
                        .map(|o| o.0.status.node_uid);
                    (made, POOLS.key(&Scope::Platform, &id).unwrap())
                } else {
                    let input = Input {
                        labels: BTreeMap::new(),
                        spec: serde_json::from_value::<HostNetworkSpec>(
                            json!({"node": "n1", "uplink": id.as_str(), "roles": []}),
                        )
                        .unwrap(),
                    };
                    let status = |u| HostNetworkStatus {
                        node_uid: Some(u),
                        ..HostNetworkStatus::default()
                    };
                    let made = HOST_NETWORKS
                        .create_on_node_from(&st, &by, object, input, at, status)
                        .await
                        .map(|o| o.0.status.node_uid);
                    (made, HOST_NETWORKS.key(&Scope::Platform, &id).unwrap())
                };
                let stored = st.seam.get(&key).await.unwrap();
                match (change, made) {
                    (Meanwhile::Report, Ok(on)) => {
                        assert_eq!(on, Some(uid), "{what}");
                        assert!(stored.is_some(), "{what}");
                    }
                    (Meanwhile::Decommission, Err(ApiError::FailedPrecondition(m)))
                    | (Meanwhile::Replace, Err(ApiError::FailedPrecondition(m)))
                    | (Meanwhile::Remove, Err(ApiError::InvalidArgument(m))) => {
                        assert!(m.contains("n1"), "{what}: {m}");
                        assert!(stored.is_none(), "{what}");
                    }
                    (_, other) => panic!("{what}: {other:?}"),
                }
            }
        }
        store.shutdown().await.unwrap();
    }
}
