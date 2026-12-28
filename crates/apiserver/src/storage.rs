//! Volumes (tenant API). Storage pools and volume types: [`crate::platform`].

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::operation::Operation;
use torngat_api::storage::{StorageError, Volume, VolumePhase, VolumeSpec, VolumeStatus};
use torngat_api::view::VolumeView;
use torngat_api::{Etag, Name, Object, Scope};
use torngat_seam::NewUid;
use torngat_store::{Condition, Key, Precondition, StoreError};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::creates::{NotMade, RequestId, with_new_uid};
use crate::crud::{CAS_RETRIES, Followed, Input, Kind, Params, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, decode, in_own_task, name, project_scope, query,
};
use crate::merge::Update;
use crate::tenancy::Resolved;
use crate::{ApiError, AppState};

type Body<T> = Result<Json<T>, JsonRejection>;

impl From<StorageError> for ApiError {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::NoSpace | StorageError::NotReserved | StorageError::TooManyVolumes => {
                ApiError::FailedPrecondition(e.to_string())
            }
            e => invalid(e),
        }
    }
}

pub(crate) const TYPES: Kind = Kind {
    keyspace: "platform",
    segment: "volumetypes",
    path: "volumeTypes",
};
pub(crate) const VOLUMES: Kind = Kind {
    keyspace: "storage",
    segment: "volumes",
    path: "volumes",
};

/// The condition of a create that names the volume type `t`: its record as it is now. Refuses one
/// that does not exist, or is being deleted: what is created then would name a missing type.
pub(crate) async fn type_as_read(st: &AppState, t: &Name) -> Result<Condition, ApiError> {
    let key = TYPES.key(&Scope::Platform, t)?;
    let missing = invalid(format!("there is no volume type {t}"));
    // A delete that ended would have removed it or taken its mark off.
    let deleting = ApiError::FailedPrecondition(format!(
        "volume type {t} is being deleted: if that does not end, its operator sends the delete again"
    ));
    let revision = require(st, &key, [missing, deleting]).await?;
    Ok(Condition::Revision { key, revision })
}

/// The revision of what `key` holds, for a reference to it. Refuses one that does not exist, or is
/// being deleted, with the first or the second of `refusals`.
pub(crate) async fn require(
    st: &AppState,
    key: &Key,
    [missing, deleting]: [ApiError; 2],
) -> Result<u64, ApiError> {
    let v = st.seam.get(key).await?.ok_or(missing)?;
    let revision = v.revision;
    let o: Object<serde_json::Value, serde_json::Value> = decode(st, v)?;
    match o.metadata.delete_time {
        None => Ok(revision),
        Some(_) => Err(deleting),
    }
}

// ---------- volumes ----------

/// Refuses to change a volume that belongs to an image: the image does that.
fn image_volume(v: &Volume) -> Option<ApiError> {
    v.status.owner.and_then(|o| o.image()).map(|_| {
        ApiError::FailedPrecondition(format!(
            "{} belongs to an image: delete the image instead",
            v.metadata.name
        ))
    })
}

/// Why a client may not delete this volume, if it may not. An undo keeps such a volume too.
fn delete_refusal(v: &Volume) -> Option<ApiError> {
    let n = &v.metadata.name;
    if let Some(e) = image_volume(v) {
        Some(e)
    } else if v.spec.delete_protection {
        Some(ApiError::FailedPrecondition(format!(
            "{n} is protected from deletion"
        )))
    } else if v.status.attached_to.is_some() {
        Some(ApiError::FailedPrecondition(format!(
            "{n} is used by an instance"
        )))
    } else {
        None
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateVolumeQuery {
    volume_id: String,
    request_id: Option<Uuid>,
}

/// What a request id was used for: the volume that was made with it, in the same write.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct VolumeRequest {
    target: String,
    spec: VolumeSpec,
    labels: BTreeMap<String, String>,
    uid: Uuid,
    /// When the volume was created. If that one is gone, it was deleted since.
    #[serde(default, with = "time::serde::rfc3339::option")]
    created: Option<OffsetDateTime>,
}

impl VolumeRequest {
    /// Whether both ask for the same.
    fn asks_as(&self, other: &Self) -> bool {
        (&self.target, &self.spec, &self.labels) == (&other.target, &other.spec, &other.labels)
    }
}

/// The volume of this name, if it has this uid.
async fn find_by_uid(
    st: &AppState,
    scope: &Scope,
    n: &Name,
    uid: Uuid,
) -> Result<Option<Volume>, ApiError> {
    let Some(v) = st.seam.get(&VOLUMES.key(scope, n)?).await? else {
        return Ok(None);
    };
    let v: Volume = decode(st, v)?;
    Ok((v.metadata.uid == uid).then_some(v))
}

pub async fn create_volume(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<CreateVolumeQuery>,
    b: Body<Input<VolumeSpec>>,
) -> Result<Show<VolumeView>, ApiError> {
    let q = query(q)?;
    let n = name("volume", &q.volume_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    let Some(rid) = q.request_id else {
        let made: Json<Volume> = VOLUMES.create(&st, &authorized, n, input).await?;
        return Ok(made.into());
    };
    let within = authorized.within()?;
    let request = RequestId::new("volumerequests", &within, rid);
    // In a task of its own (#157, owner's decision Q352 a): a client that goes away must not stop
    // an attempt between its create and its undo.
    in_own_task(create_requested(st, within, n, input, request))
        .await
        .map(|v| Show(v.into()))
}

/// The rest of [`create_volume`] for a request with a request id, in its project as resolved.
pub(crate) async fn create_requested(
    st: AppState,
    within: Resolved,
    n: Name,
    input: Input<VolumeSpec>,
    request: RequestId,
) -> Result<Volume, ApiError> {
    let make = |uid| create_or_find(&st, &within, &n, &input, request.clone(), uid);
    with_new_uid(&st, within.by.principal(), make).await
}

/// [`create_requested`], the volume made with `uid` if this attempt makes it.
async fn create_or_find(
    st: &AppState,
    within: &Resolved,
    n: &Name,
    input: &Input<VolumeSpec>,
    mut request: RequestId,
    uid: NewUid,
) -> Result<Volume, ApiError> {
    let scope = &within.scope()?;
    let target = VOLUMES.full_name(scope, n);
    let new = || VolumeRequest {
        target: target.clone(),
        spec: input.spec.clone(),
        labels: input.labels.clone(),
        uid: uid.uid(),
        created: None,
    };
    let mut rec = new();
    let mut tries = 0;
    let mut by = within.by.clone();
    // The volume, and the revision of its request's record.
    let (volume, revision) = loop {
        tries += 1;
        if tries > CAS_RETRIES {
            return Err(ApiError::Aborted("the request id changed; retry".into()));
        }
        let object = (n.clone(), rec.uid);
        let input = Input {
            labels: rec.labels.clone(),
            spec: rec.spec.clone(),
        };
        // The volume and the record of its request in one write (#555).
        let claim = Some(request.claim(&rec)?);
        let made = VOLUMES.create_in(st, within, object, input, claim);
        match made.await? {
            Ok(made) => {
                uid.used();
                by = by.finishing();
                break made;
            }
            Err(NotMade::NameTaken) => return Err(ApiError::AlreadyExists(target)),
            Err(NotMade::IdUsed) => {}
        }
        let Some((earlier, revision)) = request.earlier::<VolumeRequest>(st).await? else {
            rec = new();
            continue;
        };
        if !earlier.asks_as(&rec) {
            return Err(invalid(
                "request_id was already used for a different request",
            ));
        }
        // The first attempt fixed the uid, so every attempt creates or finds the same volume.
        rec = earlier;
        // The volume and the record were one write: a volume that is not there was deleted since,
        // whatever the record says of when it was made (owner's decision Q664 a).
        match find_by_uid(st, scope, n, rec.uid).await? {
            Some(v) => break (v, revision),
            None => return Err(ApiError::NotFound(target)),
        }
    };
    if rec.created.is_none() {
        // Before the client knows that the volume exists, and can delete it: later attempts must not
        // bring it back.
        rec.created = volume.metadata.create_time;
        match by
            .put(
                request.record_key()?,
                request.record(&rec)?,
                Precondition::Revision(revision),
            )
            .await
        {
            Ok(_) => return Ok(volume),
            Err(StoreError::PreconditionFailed { .. }) => {
                // Gone, or another project's: it went with its project, which was deleted once the
                // volume was.
                let now = request.earlier(st).await?;
                rec = now.ok_or_else(|| ApiError::NotFound(target.clone()))?.0;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let Some(created) = rec.created else {
        // Not expected: the record changes once, to say when its volume was created.
        return Err(ApiError::Aborted("the request changed; retry".into()));
    };
    if volume.metadata.create_time == Some(created) {
        return Ok(volume);
    }
    // The recorded volume was deleted and an attempt brought its uid back: undo. Any attempt does,
    // not only the one that brought it back, so a retry removes what a failed undo left (#157,
    // owner's decision Q355 b).
    undo(st, &by, scope, n, rec.uid, created)
        .await?
        .ok_or(ApiError::NotFound(target))
}

/// Deletes (or, if placed, marks for deletion) the volume of this uid, even if it changed
/// meanwhile, unless it is the one created at `created`: that one, the request's own, it
/// returns. The recorded time is written once, and no other volume of the uid has it. A volume a
/// client may not delete ([`delete_refusal`]) it keeps: its author finds it and deletes it like
/// any other (#157, owner's decision Q369 b).
async fn undo(
    st: &AppState,
    by: &Authorized,
    scope: &Scope,
    n: &Name,
    uid: Uuid,
    created: OffsetDateTime,
) -> Result<Option<Volume>, ApiError> {
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let Some(cur) = st.seam.get(&VOLUMES.key(scope, n)?).await? else {
            return Ok(None);
        };
        let rev = cur.revision;
        let mut v: Volume = decode(st, cur)?;
        if v.metadata.uid != uid {
            return Ok(None);
        }
        if v.metadata.create_time == Some(created) {
            return Ok(Some(v));
        }
        if delete_refusal(&v).is_some() {
            return Ok(None);
        }
        let done = if v.status.pool.is_some() {
            v.status.phase = VolumePhase::Deleting;
            VOLUMES.delete_later(by, scope, n, rev, v).await
        } else {
            VOLUMES.delete(by, scope, n, rev).await
        };
        match done {
            Ok(_) | Err(ApiError::NotFound(_)) => return Ok(None),
            Err(ApiError::Aborted(_)) if !by.refused() => continue,
            Err(e) => return Err(e),
        }
    }
    Err(ApiError::Aborted("the volume changed; retry".into()))
}

pub async fn get_volume(
    State(st): State<AppState>,
    Path((org, project, volume)): Path<(String, String, String)>,
) -> Result<Show<VolumeView>, ApiError> {
    let n = name("volume", &volume)?;
    let of = project_scope(&org, &project)?;
    let found: Json<Volume> = VOLUMES.get(&st, &of, &n).await?;
    Ok(found.into())
}

pub async fn list_volumes(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<VolumeView>>, ApiError> {
    let page: Json<ListResponse<Volume>> = VOLUMES.list(&st, &authorized.scope_there()?, q).await?;
    Ok(page.into())
}

pub async fn update_volume(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, volume)): Path<(String, String, String)>,
    b: Body<Update<VolumeSpec>>,
) -> Result<Show<VolumeView>, ApiError> {
    let n = name("volume", &volume)?;
    let scope = project_scope(&org, &project)?;
    let check = async |old: Volume, new: VolumeSpec| {
        if let Some(e) = image_volume(&old) {
            return Err(e);
        }
        Ok(old.spec.validate_update(&old.status, &new)?)
    };
    VOLUMES
        .update::<VolumeView, _, _, _>(&st, &by, (&scope, &n), body(b)?, check)
        .await
        .map(Into::into)
}

impl Followed for VolumeStatus {
    type Spec = VolumeSpec;
    const WHAT: &'static str = "volume";

    fn link(&self) -> Option<Uuid> {
        self.pending_operation
    }

    /// Its blocks, its reservation and its key go first. A pool chosen after the delete read it changes
    /// the revision, so the removal of one without a pool fails.
    fn stays(&self) -> bool {
        self.pool.is_some()
    }

    fn mark(&mut self, id: Uuid) {
        self.phase = VolumePhase::Deleting;
        self.pending_operation = Some(id);
    }

    async fn refuses(_: &AppState, of: &Volume, goes_on: bool) -> Result<(), ApiError> {
        let refusal = if goes_on {
            image_volume(of)
        } else {
            delete_refusal(of)
        };
        refusal.map_or(Ok(()), Err)
    }
}

/// [`Kind::delete_followed`]. One that the platform marked by itself is a boot disk whose instance is
/// gone.
pub async fn delete_volume(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, volume)): Path<(String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Operation>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("volume", &volume)?;
    let sent = query(q)?.etag.map(Etag);
    let deleted =
        VOLUMES.delete_followed::<VolumeStatus>(&st, &by, (&scope, &n), sent, async || {});
    deleted.await.map(Show)
}

#[cfg(all(test, feature = "test-util"))]
mod tests;
