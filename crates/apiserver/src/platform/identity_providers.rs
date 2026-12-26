//! The platform's identity providers (`/v1/platform/identityProviders`; #557, R3-8g2): those that
//! operators sign in through, once they can. The records and their rules are an organization's
//! ([`crate::identity_providers`]), at keys of the platform's own: `iam/platform/providers/<name>`,
//! `iam/gone/platform/providers/<name>` and `iam/platform/providerchange`. Every write moves the
//! platform's state key ([`super::state`]).

use axum::Extension;
use axum::extract::{Path, State};
use torngat_api::Scope;
use torngat_api::identity::{
    DisableIdentityProvider, EnableIdentityProvider, IdentityProviderSpec,
};
use torngat_api::view::{Empty, IdentityProviderView};
use torngat_iam::Principal;
use torngat_store::{Key, Prefix};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{Input, Params};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, OrEmpty, body, in_own_task, query, store_key,
};
use crate::identity_providers::{
    self as providers, CreateIdentityProviderQuery, Owner, Within, create_in, set_disabled,
    to_create, to_disable, to_enable, update_in,
};
use crate::merge::Update;
use crate::routes::Target;
use crate::tenancy::Body;
use crate::{ApiError, AppState};

/// What every write of the request but a stop's is made in.
fn within(by: Authorized) -> Within {
    Within::Platform { by, stops: false }
}

/// The keys of the platform's providers ([`Owner::new`]).
pub(crate) fn keys() -> Result<(Prefix, Prefix, Key), ApiError> {
    Ok((
        (&store_key("iam", &["platform", "providers"])?).into(),
        (&store_key("iam", &["gone", "platform", "providers"])?).into(),
        store_key("iam", &["platform", "providerchange"])?,
    ))
}

pub async fn list_platform_identity_providers(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<IdentityProviderView>>, ApiError> {
    providers::list_of(&st, &Owner::new(Scope::Platform, keys()?), query(q)?).await
}

pub async fn get_platform_identity_provider(
    State(st): State<AppState>,
    Path(provider): Path<String>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let p = Owner::new(Scope::Platform, keys()?).provider(&provider)?;
    providers::get(&st, &p).await
}

pub async fn create_platform_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    q: Params<CreateIdentityProviderQuery>,
    b: Body<Input<IdentityProviderSpec>>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let id = query(q)?.identity_provider_id;
    let p = Owner::new(Scope::Platform, keys()?).provider(&id)?;
    let input = to_create(b)?;
    let within = within(authorized);
    in_own_task(async move { create_in(&st, &by, within, p, input).await }).await
}

pub async fn update_platform_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(provider): Path<String>,
    b: Body<Update<IdentityProviderSpec>>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let p = Owner::new(Scope::Platform, keys()?).provider(&provider)?;
    let upd = body(b)?;
    let within = within(authorized);
    in_own_task(async move { update_in(&st, &by, within, p, upd).await }).await
}

/// `POST /v1/platform/identityProviders/{provider}:disable`.
pub(crate) async fn disable_platform_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Extension(Target(provider)): Extension<Target>,
    b: OrEmpty<DisableIdentityProvider>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let (p, set) = to_disable(Owner::new(Scope::Platform, keys()?), &provider, b)?;
    let within = Within::Platform {
        by: authorized,
        stops: true,
    };
    in_own_task(async move { set_disabled(&st, &by, within, p, set).await }).await
}

/// `POST /v1/platform/identityProviders/{provider}:enable`.
pub(crate) async fn enable_platform_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Extension(Target(provider)): Extension<Target>,
    b: Body<EnableIdentityProvider>,
) -> Result<Show<IdentityProviderView>, ApiError> {
    let (p, set) = to_enable(Owner::new(Scope::Platform, keys()?), &provider, b)?;
    let within = within(authorized);
    in_own_task(async move { set_disabled(&st, &by, within, p, set).await }).await
}

pub async fn delete_platform_identity_provider(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(provider): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let p = Owner::new(Scope::Platform, keys()?).provider(&provider)?;
    let q = query(q)?;
    let within = within(authorized);
    in_own_task(async move { providers::delete(&st, &by, within, p, q).await }).await
}
