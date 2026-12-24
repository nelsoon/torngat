//! Join token administration (`/v1/platform/joinTokens`). Platform admin only.

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use torngat_api::Name;
use torngat_api::join::{CreateJoinTokenRequest, JoinTokenInfo};
use torngat_pki::{JoinToken, JoinTokenRecord};
use torngat_store::{Condition, Key, Operation, Precondition, Prefix, StoreError, Transaction};

use super::nodes::identity_key;
use crate::auth::Authorized;
use crate::handlers::{ListQuery, ListResponse, body, node_key, query};
use crate::merge::Only;
use crate::{ApiError, AppState};

fn key(id: &str) -> Result<Key, ApiError> {
    // Same layout as the controller's `keys::join_token`.
    Key::new("platform", ["jointokens", id]).map_err(|e| ApiError::Internal(e.to_string()))
}

fn info(r: JoinTokenRecord, token: Option<String>) -> JoinTokenInfo {
    JoinTokenInfo {
        name: r.id,
        node: r.node,
        description: r.description,
        create_time: r.create_time,
        expire_time: r.expire_time,
        ek_sha256: r.ek_sha256,
        token,
    }
}

fn not_found(id: &str) -> ApiError {
    ApiError::NotFound(format!("platform/joinTokens/{id}"))
}

fn prefix() -> Result<Prefix, ApiError> {
    Prefix::new("platform", ["jointokens"]).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The node a join token record names, read from its JSON alone: any other field, one this
/// release does not know included, is ignored ([`JoinTokenRecord`] refuses unknown fields).
#[derive(serde::Deserialize)]
struct NodeOf {
    #[serde(default)]
    node: Option<Name>,
}

/// Tokens read at once by [`delete_bound_to`].
const DELETE_PAGE: usize = 100;

/// Deletes every join token bound to node `n`'s name, each at the revision it was read (#181,
/// owner's decision Q185 a): called by the node's removal, before its record and identity go, so
/// that no token outlives its node to admit another node of the name. The record's `node` is read
/// from its JSON alone ([`NodeOf`]), so a record this release cannot decode (one a newer release
/// wrote, with a field this one does not know) is deleted too when it names `n`. A token with no
/// name is bound to no node and is left. A record whose `node` cannot be read (not JSON at all)
/// fails the call, naming its key (its id, never its secret): it may be bound to `n`, and an
/// administrator deletes it by its id. One gone meanwhile (redeemed, revoked, expired) is gone
/// already; one that changed fails the call. Each deletion is logged with the token's id. Returns
/// how many it deleted.
pub(crate) async fn delete_bound_to(
    st: &AppState,
    by: &Authorized,
    n: &Name,
) -> Result<usize, ApiError> {
    let prefix = prefix()?;
    let mut after = None;
    let mut deleted = 0;
    loop {
        let rows = st.seam.list(&prefix, after.as_ref(), DELETE_PAGE).await?;
        let full = rows.len() == DELETE_PAGE;
        after = rows.last().map(|(k, _)| k.clone());
        for (k, v) in rows {
            let Ok(record) = serde_json::from_slice::<NodeOf>(&v.value) else {
                return Err(ApiError::FailedPrecondition(format!(
                    "the join token record {k} cannot be read, and may be bound to {n}: the \
                     node is not removed; delete that token, then remove the node again"
                )));
            };
            if record.node.as_ref() != Some(n) {
                continue;
            }
            match by
                .delete(k.clone(), Precondition::Revision(v.revision))
                .await
            {
                Ok(_) => {
                    deleted += 1;
                    // The token's id only (the key's last segment), never its secret.
                    let id = k.as_str().rsplit('/').next().unwrap_or_default();
                    tracing::info!(node = %n, token = %id, "join token bound to the node deleted");
                }
                Err(StoreError::PreconditionFailed { current: None }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if !full {
            return Ok(deleted);
        }
    }
}

/// The positions of [`create_bound`]'s conditions on the name's node record and identity.
const NODE_CONDITION: usize = 0;
const IDENTITY_CONDITION: usize = 1;

/// Stores a token bound to node `n` (#181, owner's decision Q185 a), in one write on the condition
/// that the name has neither a node record nor an identity: a token never admits another node
/// than one made after it, and the removal of a node deletes the tokens bound to its name
/// (`handlers::remove_node`). A registration of the name is neither, and does not refuse it.
async fn create_bound(
    by: &Authorized,
    n: &Name,
    tkey: Key,
    value: Vec<u8>,
) -> Result<(), ApiError> {
    let txn = Transaction::new(
        vec![
            Condition::Absent { key: node_key(n)? },
            Condition::Absent {
                key: identity_key(n)?,
            },
            Condition::Absent { key: tkey.clone() },
        ],
        vec![Operation::Put { key: tkey, value }],
    );
    match by.transact(txn).await {
        Ok(_) => Ok(()),
        Err(StoreError::ConditionFailed { failed })
            if failed
                .iter()
                .any(|f| matches!(f.position, NODE_CONDITION | IDENTITY_CONDITION)) =>
        {
            Err(ApiError::FailedPrecondition(format!(
                "the node {n} exists: a token for its name is made once it is removed \
                 (`DELETE /v1/platform/nodes/{n}`)"
            )))
        }
        // Else the token's own key, of a random id, was taken.
        Err(e) => Err(e.into()),
    }
}

pub async fn create_join_token(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    b: Result<Json<Only<CreateJoinTokenRequest>>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Only(req) = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    let token = JoinToken::generate().map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut rec = token.record(req.node.clone(), req.ttl(), req.description.clone());
    rec.ek_sha256 = req.ek_sha256.clone();
    let tkey = key(token.id())?;
    let value = serde_json::to_vec(&rec)?;
    match &req.node {
        // Bound to no node: nothing to check.
        None => {
            by.put(tkey, value, Precondition::Absent).await?;
        }
        Some(n) => create_bound(&by, n, tkey, value).await?,
    }
    tracing::info!(id = %rec.id, node = ?rec.node, ek = ?rec.ek_sha256, "join token created");
    let text = token.encode(&st.ca_hash);
    // The secret appears in this response only: never cache it.
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(info(rec, Some(text))),
    )
        .into_response())
}

pub async fn list_join_tokens(
    State(st): State<AppState>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<ListResponse<JoinTokenInfo>>, ApiError> {
    let q = query(q)?;
    let size = q.page_size.unwrap_or(100).clamp(1, 1000);
    let after = match q.page_token.as_deref() {
        Some(t) if torngat_pki::token::valid_id(t) => Some(key(t)?),
        Some(_) => return Err(ApiError::InvalidArgument("invalid page_token".into())),
        None => None,
    };
    let rows = st.seam.list(&prefix()?, after.as_ref(), size).await?;
    let full = rows.len() == size;
    let next_page_token = full
        .then(|| {
            rows.last()
                .map(|(k, _)| k.as_str().rsplit('/').next().unwrap_or_default().to_owned())
        })
        .flatten();
    let items = rows
        .into_iter()
        .filter_map(
            |(k, v)| match serde_json::from_slice::<JoinTokenRecord>(&v.value) {
                Ok(r) => Some(info(r, None)),
                // Possibly written by a newer version: skip it rather than fail the whole list.
                Err(e) => {
                    tracing::warn!(key = %k, error = %e, "skipping undecodable join token record");
                    None
                }
            },
        )
        .collect();
    Ok(Json(ListResponse {
        items,
        next_page_token,
    }))
}

pub async fn get_join_token(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<JoinTokenInfo>, ApiError> {
    if !torngat_pki::token::valid_id(&id) {
        return Err(not_found(&id));
    }
    let v = st
        .seam
        .get(&key(&id)?)
        .await?
        .ok_or_else(|| not_found(&id))?;
    Ok(Json(info(serde_json::from_slice(&v.value)?, None)))
}

pub async fn delete_join_token(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !torngat_pki::token::valid_id(&id) {
        return Err(not_found(&id));
    }
    let k = key(&id)?;
    let v = st.seam.get(&k).await?.ok_or_else(|| not_found(&id))?;
    by.delete(k, Precondition::Revision(v.revision))
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { current: None } => not_found(&id),
            e => e.into(),
        })?;
    tracing::info!(%id, "join token revoked");
    Ok(Json(serde_json::json!({})))
}
