//! Nodes registered in advance (`/v1/platform/nodeRegistrations`; #74, #167, owner's decisions
//! Q250 a, Q253 b). Platform administrator only. A registration names a node before it joins, with
//! the roles and labels its record receives at the join, which uses it up (the controller's
//! `join::enroll_in_one_write`). No update: delete it and register again. It never expires.

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use serde::Deserialize;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::registration::{
    CreateNodeRegistrationRequest, NodeRegistration, NodeRegistrationInfo,
};
use torngat_api::view::Empty;
use torngat_store::{Condition, Key, Operation, Precondition, Prefix, StoreError, Transaction};

use super::nodes::identity_key;
use crate::auth::Authorized;
use crate::handlers::{ListQuery, ListResponse, body, name, node_key, query};
use crate::merge::Only;
use crate::{ApiError, AppState};

/// Same layout as the controller's `keys::node_registration`, which the join reads.
fn key(n: &Name) -> Result<Key, ApiError> {
    Key::new("platform", ["noderegistrations", n.as_str()])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn not_found(n: &Name) -> ApiError {
    ApiError::NotFound(format!("platform/nodeRegistrations/{n}"))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateQuery {
    node_registration_id: String,
}

/// Position of the identity's condition in [`create_node_registration`]'s write; the node
/// record's follows, then the registration's.
const IDENTITY_CONDITION: usize = 0;
const NODE_CONDITION: usize = 1;

/// Registers a node in advance: one write, the registration's put, on condition that the name has
/// neither an identity nor a node record ("the node exists: use `torngat node set-roles`"), nor a
/// registration already (`409`). Roles as the automatic setup takes them (never a role that makes
/// a member of the store), none included; labels as every object's; the identity fields refused,
/// not in this release.
pub async fn create_node_registration(
    Extension(by): Extension<Authorized>,
    q: Result<Query<CreateQuery>, QueryRejection>,
    b: Result<Json<Only<CreateNodeRegistrationRequest>>, JsonRejection>,
) -> Result<Json<NodeRegistrationInfo>, ApiError> {
    let n = name("node", &query(q)?.node_registration_id)?;
    let r = body(b)?
        .0
        .registration(OffsetDateTime::now_utc())
        .map_err(ApiError::InvalidArgument)?;
    let rkey = key(&n)?;
    let txn = Transaction::new(
        vec![
            Condition::Absent {
                key: identity_key(&n)?,
            },
            Condition::Absent { key: node_key(&n)? },
            Condition::Absent { key: rkey.clone() },
        ],
        vec![Operation::Put {
            key: rkey,
            value: serde_json::to_vec(&r)?,
        }],
    );
    match by.transact(txn).await {
        Ok(_) => {}
        Err(StoreError::ConditionFailed { failed })
            if failed
                .iter()
                .any(|f| matches!(f.position, IDENTITY_CONDITION | NODE_CONDITION)) =>
        {
            return Err(ApiError::FailedPrecondition(format!(
                "the node {n} exists: use `torngat node set-roles`"
            )));
        }
        Err(StoreError::ConditionFailed { .. }) => {
            return Err(ApiError::AlreadyExists(format!(
                "node {n} is already registered: delete the registration and register it again"
            )));
        }
        Err(e) => return Err(e.into()),
    }
    let roles: Vec<&str> = r.roles().iter().map(|r| r.name()).collect();
    tracing::info!(node = %n, ?roles, labels = ?r.labels(), "node registered in advance");
    Ok(Json(NodeRegistrationInfo::new(n, &r)))
}

pub async fn list_node_registrations(
    State(st): State<AppState>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<ListResponse<NodeRegistrationInfo>>, ApiError> {
    let q = query(q)?;
    let size = q.page_size.unwrap_or(100).clamp(1, 1000);
    let after = match q.page_token.as_deref() {
        Some(t) => Some(key(&name("page_token", t)?)?),
        None => None,
    };
    let prefix = Prefix::new("platform", ["noderegistrations"])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let rows = st.seam.list(&prefix, after.as_ref(), size).await?;
    let last = |k: &Key| k.as_str().rsplit('/').next().unwrap_or_default().to_owned();
    let next_page_token = (rows.len() == size)
        .then(|| rows.last().map(|(k, _)| last(k)))
        .flatten();
    let items = rows
        .into_iter()
        .filter_map(|(k, v)| {
            let n = Name::new(last(&k)).ok()?;
            match NodeRegistration::decode(&v.value) {
                Ok(r) => Some(NodeRegistrationInfo::new(n, &r)),
                // Possibly written by a newer version: skipped rather than fail the whole list.
                // Its `GET` answers why; its `DELETE` removes it.
                Err(error) => {
                    tracing::warn!(key = %k, %error, "skipping a node registration that cannot be read");
                    None
                }
            }
        })
        .collect();
    Ok(Json(ListResponse {
        items,
        next_page_token,
    }))
}

/// One registration. One that cannot be read is an error (`500`), never read as a value.
pub async fn get_node_registration(
    State(st): State<AppState>,
    Path(node): Path<String>,
) -> Result<Json<NodeRegistrationInfo>, ApiError> {
    let n = name("node", &node)?;
    let v = st.seam.get(&key(&n)?).await?.ok_or_else(|| not_found(&n))?;
    let r = NodeRegistration::decode(&v.value).map_err(|e| {
        ApiError::Internal(format!("the registration of node {n} cannot be read: {e}"))
    })?;
    Ok(Json(NodeRegistrationInfo::new(n, &r)))
}

/// Deletes a registration, whether it can be read or not, as it was read.
pub async fn delete_node_registration(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(node): Path<String>,
) -> Result<Json<Empty>, ApiError> {
    let n = name("node", &node)?;
    let k = key(&n)?;
    let v = st.seam.get(&k).await?.ok_or_else(|| not_found(&n))?;
    by.delete(k, Precondition::Revision(v.revision))
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { current: None } => not_found(&n),
            e => e.into(),
        })?;
    tracing::info!(node = %n, "node registration deleted");
    Ok(Json(Empty {}))
}
