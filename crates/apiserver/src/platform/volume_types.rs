//! Volume types (operator API).

use std::sync::OnceLock;

use axum::Json;
use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::storage::{Volume, VolumeType, VolumeTypeSpec};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name, Scope};
use torngat_store::{Precondition, Prefix, StoreError};

use super::pools::POOLS;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Input, Params, any, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, decode, in_own_task, name, now, query,
    resource_path,
};
use crate::merge::Update;
use crate::revision::check_etag;
use crate::storage::{TYPES, VOLUMES, require};
use crate::tenancy::Body;
use crate::{ApiError, AppState};

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateTypeQuery {
    volume_type_id: String,
}

/// `old` are pools that the type had already.
async fn check_type(
    st: &AppState,
    spec: &VolumeTypeSpec,
    old: &std::collections::BTreeSet<Name>,
) -> Result<(), ApiError> {
    spec.validate()?;
    for p in spec.pools.difference(old) {
        let none = || invalid(format!("there is no storage pool {p}"));
        require(st, &POOLS.key(&Scope::Platform, p)?, [none(), none()]).await?;
    }
    Ok(())
}

pub async fn create_type(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    q: Params<CreateTypeQuery>,
    b: Body<Input<VolumeTypeSpec>>,
) -> Result<Json<VolumeType>, ApiError> {
    let n = name("volume type", &query(q)?.volume_type_id)?;
    let input = body(b)?;
    check_type(&st, &input.spec, &Default::default()).await?;
    TYPES.create(&st, &by, n, input).await
}

pub async fn get_type(
    State(st): State<AppState>,
    Path(t): Path<String>,
) -> Result<Json<VolumeType>, ApiError> {
    let n = name("volume type", &t)?;
    TYPES.get(&st, &Scope::Platform, &n).await
}

pub async fn list_types(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<VolumeType>>, ApiError> {
    TYPES.list(&st, &Scope::Platform, q).await
}

pub async fn update_type(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(t): Path<String>,
    b: Body<Update<VolumeTypeSpec>>,
) -> Result<Json<VolumeType>, ApiError> {
    let n = name("volume type", &t)?;
    let check =
        async |old: VolumeType, new: VolumeTypeSpec| check_type(&st, &new, &old.spec.pools).await;
    TYPES
        .update::<VolumeType, _, _, _>(&st, &by, (&Scope::Platform, &n), body(b)?, check)
        .await
}

/// Deletes a volume type that nothing names (#623). The store has no condition on what other
/// objects say, so the type is marked first (`metadata.delete_time`), then what names it is looked
/// for, then it is deleted, or its mark taken off when something does. A create that names it is
/// made on the condition that its record is as read, without the mark ([`type_as_read`]): one made
/// before the mark is found, and one after it is refused.
///
/// A delete cut short leaves the mark. The next one goes on from it, whatever its etag. That etag may
/// be older than a change made before the mark, if the delete that set the mark had none: it ends
/// what that delete began, and nothing changes a marked type.
pub async fn delete_type(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(t): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Json<Empty>, ApiError> {
    let n = name("volume type", &t)?;
    let sent = query(q)?.etag.map(Etag);
    // In a task of its own: a client that goes away must not leave the mark.
    in_own_task(async move { delete_type_then(&st, &by, &n, sent, async |_| {}).await }).await
}

/// Where [`delete_type_then`] is, for its tests.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Step {
    /// About to mark the type, which nothing named.
    Mark,
    /// The type is marked, by this delete or another.
    Marked,
    /// Marked, and no instance or image names it; the volumes are read next.
    Volumes,
}

/// [`delete_type`] of the type `n`, with `at` run at each [`Step`] (a test's seam for what changes
/// there).
pub(crate) async fn delete_type_then(
    st: &AppState,
    by: &Authorized,
    n: &Name,
    sent: Option<Etag>,
    mut at: impl AsyncFnMut(Step),
) -> Result<Json<Empty>, ApiError> {
    let key = TYPES.key(&Scope::Platform, n)?;
    let mut asked = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let cur = TYPES.find(st, &Scope::Platform, n).await?;
        let mut revision = cur.revision;
        let etag = check_etag(st.cluster, sent.as_ref(), &cur);
        let mut t: VolumeType = decode(st, cur)?;
        // Deleted and made again under its name since the first read: not the one asked for.
        if *asked.get_or_insert(t.metadata.uid) != t.metadata.uid {
            return Err(ApiError::NotFound(TYPES.full_name(&Scope::Platform, n)));
        }
        t.metadata.etag = None;
        // What goes on from the mark of an earlier delete is proved too.
        let mut ending = by.clone();
        if t.metadata.delete_time.is_none() {
            etag?;
            // Before the mark too: a type in use is refused without holding up any create.
            refuse_named(st, n, async || {}).await?;
            at(Step::Mark).await;
            t.metadata.delete_time = Some(now());
            let as_read = Precondition::Revision(revision);
            let put = by.put(key.clone(), serde_json::to_vec(&t)?, as_read);
            match put.await {
                // What follows takes the mark off, or ends the delete.
                Ok(marked) => (revision, ending) = (marked, by.finishing()),
                Err(StoreError::PreconditionFailed { .. }) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        at(Step::Marked).await;
        // The delete and the end of the mark are both on the marked revision: of the deletes that
        // go on from one mark, one decides, and the others look again.
        let Err(refused) = refuse_named(st, n, async || at(Step::Volumes).await).await else {
            match TYPES.delete(&ending, &Scope::Platform, n, revision).await {
                Err(ApiError::Aborted(_)) if !ending.refused() => continue,
                done => return done.map(|()| Json(Empty {})),
            }
        };
        t.metadata.delete_time = None;
        let marked = Precondition::Revision(revision);
        let put = ending.put(key, serde_json::to_vec(&t)?, marked);
        return match put.await {
            Ok(_) | Err(StoreError::PreconditionFailed { .. }) => Err(refused),
            Err(e) => Err(e.into()),
        };
    }
    Err(ApiError::Aborted("the volume type changed; retry".into()))
}

/// Refuses the delete of the volume type `n` while something names it. Looks at every instance,
/// image and volume: rare, and for operators only.
///
/// Instances and images before the volumes: their volumes may not be made yet, and one made since,
/// also one kept by an instance gone since, is then among the volumes. An instance being deleted
/// gets no volume any more. `volumes_next` is run before the volumes are read.
async fn refuse_named(
    st: &AppState,
    n: &Name,
    volumes_next: impl AsyncFnOnce(),
) -> Result<(), ApiError> {
    let instances = Prefix::new("compute", ["orgs"]);
    let instances = instances.map_err(|e| ApiError::Internal(e.to_string()))?;
    let user = OnceLock::new();
    let boots = |i: &Instance| {
        let (m, boot) = (&i.metadata, i.spec.boot_disk.as_ref());
        m.delete_time.is_none()
            && boot.is_some_and(|b| b.volume_type == *n)
            && user
                .set(resource_path(&m.scope, "instances", &m.name))
                .is_ok()
    };
    any(st, &instances, boots).await?;
    let used = |by: &str| Err(ApiError::FailedPrecondition(format!("{n} is used by {by}")));
    if let Some(user) = user.into_inner() {
        return used(&format!("the boot disk of {user}"));
    }
    let images = crate::images::IMAGES.all()?;
    if any(st, &images, |i: &Image| i.spec.volume_type == *n).await? {
        return used("images");
    }
    volumes_next().await;
    if any(st, &VOLUMES.all()?, |v: &Volume| v.spec.volume_type == *n).await? {
        return used("volumes");
    }
    Ok(())
}

#[cfg(all(test, feature = "test-util"))]
mod tests;
