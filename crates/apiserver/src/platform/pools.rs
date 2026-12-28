//! Storage pools (operator API).

use axum::Json;
use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::Scope;
use torngat_api::storage::{StoragePool, StoragePoolSpec, StoragePoolStatus, Volume, VolumeType};
use torngat_api::view::Empty;
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::{Input, Kind, Params, any};
use crate::handlers::{DeleteQuery, ListQuery, ListResponse, body, decode, name, query};
use crate::merge::Update;
use crate::pages::Found;
use crate::storage::{TYPES, VOLUMES};
use crate::tenancy::Body;
use crate::{ApiError, AppState};

pub(crate) const POOLS: Kind = Kind {
    keyspace: "platform",
    segment: "storagepools",
    path: "storagePools",
};

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreatePoolQuery {
    storage_pool_id: String,
}

pub async fn create_pool(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    q: Params<CreatePoolQuery>,
    b: Body<Input<StoragePoolSpec>>,
) -> Result<Json<StoragePool>, ApiError> {
    let n = name("storage pool", &query(q)?.storage_pool_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    let node = input.spec.node.clone();
    // For a clear answer; the node itself refuses storage that another pool uses.
    let prefix = POOLS.prefix(&Scope::Platform)?;
    let spec = input.spec.clone();
    if any(&st, &prefix, |p: &StoragePool| p.spec.same_storage(&spec)).await? {
        return Err(ApiError::AlreadyExists("a pool with this storage".into()));
    }
    // On the node by its id, copied from its record, in a write conditioned on that record (#181).
    let status = |id| StoragePoolStatus {
        node_uid: Some(id),
        ..StoragePoolStatus::default()
    };
    let object = (Scope::Platform, n, Uuid::now_v7());
    POOLS
        .create_on_node(&st, &by, object, input, &node, status)
        .await
}

pub async fn get_pool(
    State(st): State<AppState>,
    Path(pool): Path<String>,
) -> Result<Json<StoragePool>, ApiError> {
    let n = name("storage pool", &pool)?;
    POOLS.get(&st, &Scope::Platform, &n).await
}

pub async fn list_pools(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<StoragePool>>, ApiError> {
    let mut found: Found<StoragePool> = POOLS.found(&st, &Scope::Platform, q).await?;
    // Long; reading one pool shows them.
    for p in found.items_mut() {
        p.status.reservations.clear();
    }
    Ok(Json(found.page()))
}

pub async fn update_pool(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(pool): Path<String>,
    b: Body<Update<StoragePoolSpec>>,
) -> Result<Json<StoragePool>, ApiError> {
    let n = name("storage pool", &pool)?;
    let check = async |old: StoragePool, new: StoragePoolSpec| {
        if old.spec.same_storage(&new) {
            Ok(new.validate()?)
        } else {
            Err(ApiError::InvalidArgument(
                "node, driver and source cannot change".into(),
            ))
        }
    };
    POOLS
        .update::<StoragePool, _, _, _>(&st, &by, (&Scope::Platform, &n), body(b)?, check)
        .await
}

pub async fn delete_pool(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(pool): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Json<Empty>, ApiError> {
    let n = name("storage pool", &pool)?;
    let cur = POOLS
        .find_for_delete(&st, &Scope::Platform, &n, query(q)?)
        .await?;
    let rev = cur.revision;
    let p: StoragePool = decode(&st, cur)?;
    // A reservation made after this read changes the revision, so the delete fails.
    if !p.status.reservations.is_empty() {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} holds {} volumes",
            p.status.reservations.len()
        )));
    }
    let types = TYPES.prefix(&Scope::Platform)?;
    if any(&st, &types, |t: &VolumeType| t.spec.pools.contains(&n)).await? {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} is in a volume type"
        )));
    }
    let uid = p.metadata.uid;
    let names = |v: &Volume| v.status.pool.as_ref().is_some_and(|r| r.uid == uid);
    if any(&st, &VOLUMES.all()?, names).await? {
        return Err(ApiError::FailedPrecondition(format!("{n} holds volumes")));
    }
    // The controller removes it, once its node removed its mark and nothing uses it: a type may
    // have been given it meanwhile.
    POOLS
        .delete_later(&by, &Scope::Platform, &n, rev, p)
        .await?;
    Ok(Json(Empty {}))
}
