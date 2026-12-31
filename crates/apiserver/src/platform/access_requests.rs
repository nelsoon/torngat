//! The platform's support asks an organization for access (#552):
//! `/v1/platform/organizations/{org}/accessRequests`. It gets nothing here: the organization approves on the
//! customers' API ([`crate::access_requests`]), and what it approved is a role binding there, for a time, that
//! every administrator's key has.
//!
//! The operators read and end what support asked for alone, and are told of the organization's people that
//! they answered, not who. A suspended organization is not asked: it could not approve.

use axum::extract::{Path, State};
use axum::{Extension, Json};
use torngat_api::access::{CreateSupportRequest, SupportRequest};
use torngat_api::{Name, Scope};
use torngat_iam::Principal;

use crate::access_requests::{How, ask_for_support, end_in, list_of_support, read_in};
use crate::auth::Authorized;
use crate::crud::Params;
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, name, query};
use crate::merge::Tagged;
use crate::routes::{Side, Target};
use crate::tenancy::{Body, path, refuse_for_the_platform_s, uid_now};
use crate::{ApiError, AppState};

/// The organization of the path, which can be asked: not the platform's own.
fn asked_of(org: &str) -> Result<Name, ApiError> {
    let org = name("organization", org)?;
    refuse_for_the_platform_s(
        &org,
        "an administrator's key does everything there without asking",
    )?;
    Ok(org)
}

/// `POST /v1/platform/organizations/{org}/accessRequests`.
pub(crate) async fn create_support_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<Tagged<CreateSupportRequest>>,
) -> Result<Json<SupportRequest>, ApiError> {
    let (org, Tagged(asked)) = (asked_of(&org)?, body(b)?);
    asked.validate()?;
    in_own_task(async move {
        let one = ask_for_support(&st, &by, &authorized, &org, asked).await?;
        Ok(Json(one.into()))
    })
    .await
}

/// `GET /v1/platform/organizations/{org}/accessRequests`.
pub(crate) async fn list_support_requests(
    State(st): State<AppState>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<SupportRequest>>, ApiError> {
    let (q, org) = (query(q)?, name("organization", &org)?);
    is_there(&st, &org).await?;
    Ok(Json(list_of_support(&st, &org, q).await?))
}

/// `GET /v1/platform/organizations/{org}/accessRequests/{request}`.
pub(crate) async fn get_support_request(
    State(st): State<AppState>,
    Path((org, id)): Path<(String, String)>,
) -> Result<Json<SupportRequest>, ApiError> {
    let org = name("organization", &org)?;
    is_there(&st, &org).await?;
    let one = read_in(&st, &org, &id, Side::Platform).await?;
    Ok(Json(one.into()))
}

async fn is_there(st: &AppState, org: &Name) -> Result<(), ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let there = uid_now(st, &of).await?;
    there.map(drop).ok_or_else(|| ApiError::NotFound(path(&of)))
}

/// `:cancel`, of one that waits for its answer, or that cannot be read.
pub(crate) async fn cancel_support_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Json<SupportRequest>, ApiError> {
    end(st, by, authorized, (&org, id), How::Cancel).await
}

/// `:revoke`, of one that was approved: its role binding goes in the same write.
pub(crate) async fn revoke_support_request(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(id)): Extension<Target>,
) -> Result<Json<SupportRequest>, ApiError> {
    end(st, by, authorized, (&org, id), How::Revoke).await
}

async fn end(
    st: AppState,
    by: Principal,
    authorized: Authorized,
    (org, id): (&str, String),
    how: How,
) -> Result<Json<SupportRequest>, ApiError> {
    let org = asked_of(org)?;
    in_own_task(async move {
        let one = end_in(&st, &by, &authorized, None, (&org, &id), how).await?;
        Ok(Json(one.into()))
    })
    .await
}
