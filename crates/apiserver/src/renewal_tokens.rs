//! Renewal tokens (`POST /v1/platform/nodes/{node}:renewalToken`). Platform admin only, like join
//! tokens.
//!
//! A renewal token gives one enrolled node, once, a certificate for the key it is enrolled with,
//! also once its certificate has expired (`Join.RenewWithToken` on the controller). Only the
//! SHA-256 of its secret is stored, in the node's identity, so that the compare-and-swap that
//! records the certificate also spends the token. A node has at most one: a new one replaces it.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use torngat_api::join::{CreateRenewalTokenRequest, RenewalTokenInfo};
use torngat_api::node::{Node, NodePhase};
use torngat_pki::{NodeIdentity, RenewalToken};
use torngat_store::{Precondition, StoreError};

use crate::handlers::{body, decode, identity_key, name, node_key};
use crate::{ApiError, AppState};

/// The custom method on a node: `{node}:renewalToken`.
const METHOD: &str = ":renewalToken";

/// `POST /v1/platform/nodes/{node}:renewalToken`. Refused for the controller's own node (renewed by
/// `torngatd run`), and for a node that does not exist, is being removed (decommissioned) or has
/// no identity (removed, or never enrolled).
pub async fn post_node(
    State(st): State<AppState>,
    Path(path): Path<String>,
    b: Result<Json<CreateRenewalTokenRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Some(node) = path.strip_suffix(METHOD) else {
        return Err(ApiError::NotFound("resource".into()));
    };
    let n = name("node", node)?;
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    // `torngatd renew` refuses to run there: a token would only wait to expire.
    if st.controller_node.as_ref() == Some(&n) {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} runs the controller: `torngatd run` renews its certificate when it starts, also \
             once it has expired; it needs no renewal token"
        )));
    }
    let cur = st
        .store
        .get(&node_key(&n)?)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("platform/nodes/{n}")))?;
    let record: Node = decode(&st, cur)?;
    if record.status.phase == NodePhase::Decommissioned {
        return Err(ApiError::FailedPrecondition(format!(
            "node {n} is being removed"
        )));
    }
    let ikey = identity_key(&n)?;
    let Some(iv) = st.store.get(&ikey).await? else {
        return Err(ApiError::FailedPrecondition(format!(
            "node {n} has no identity: it was removed, join it again"
        )));
    };
    let mut ident: NodeIdentity = serde_json::from_slice(&iv.value)?;
    let token = RenewalToken::generate(n.clone()).map_err(|e| ApiError::Internal(e.to_string()))?;
    let rec = token.record(time::OffsetDateTime::now_utc(), req.ttl());
    let replaced = ident.renewal_token.replace(rec.clone()).is_some();
    // On the identity read: a node removed meanwhile gets no token, and one renewed meanwhile
    // keeps its new expiry.
    st.store
        .put(
            ikey,
            serde_json::to_vec(&ident)?,
            Precondition::Revision(iv.revision),
        )
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { .. } => {
                ApiError::Aborted("the node's identity changed; retry".into())
            }
            e => e.into(),
        })?;
    tracing::info!(node = %n, expire_time = %rec.expire_time, replaced, "renewal token created");
    // The secret appears in this response only: never cache it.
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(RenewalTokenInfo {
            node: n,
            create_time: rec.create_time,
            expire_time: rec.expire_time,
            token: token.encode().to_string(),
        }),
    ))
}
