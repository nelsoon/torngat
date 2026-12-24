//! The catalog (`/v1/orgs/{org}/catalog/...`): the platform's images, volume types and provider
//! networks, for whoever may read the organization, and the same in each (owner's decisions Q571 a,
//! Q718 b). What an item shows, and what is one, is in [`torngat_api::view::catalog`].
//!
//! What is no item is not there: its name is answered as one that nothing has, and a list says
//! nothing of it, in its page's length or its token either.

use axum::Extension;
use axum::extract::{Path, State};
use serde::de::DeserializeOwned;
use torngat_api::view::Shown;
use torngat_api::view::catalog::{CatalogImage, CatalogNetwork, CatalogVolumeType};
use torngat_api::{Object, Scope};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{Kind, Params};
use crate::handlers::{
    DEFAULT_PAGE, ListQuery, ListResponse, MAX_PAGE, decode, last_segment, name, query,
};
use crate::images::IMAGES;
use crate::networks::PROVIDER_NETWORKS;
use crate::storage::TYPES;
use crate::{ApiError, AppState};

/// How many objects a list reads at a time.
const CHUNK: usize = 100;

/// The object `n` of the platform's `kind`, as the item that `of` makes it, read in the organization
/// of the request.
async fn get<S, So, V>(
    st: &AppState,
    authorized: &Authorized,
    kind: &Kind,
    n: &str,
    of: impl Fn(Object<S, So>) -> Option<V>,
) -> Result<Show<V>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
    V: Shown,
{
    let n = name(kind.path, n)?;
    authorized.there()?;
    let found = kind.get(st, &Scope::Platform, &n).await?;
    let none = || ApiError::NotFound(kind.full_name(&Scope::Platform, &n));
    of(found.0).map(Show).ok_or_else(none)
}

/// One page of the platform's `kind`, each as [`get`] answers it. It reads on over what is no item,
/// so a page is full unless it is the last, and its token, the name of its last item, is there only
/// when another item follows. How much it reads is so bounded only by how many of the kind the
/// operator made; it holds one chunk of them at a time.
async fn list<S, So, V>(
    st: &AppState,
    authorized: &Authorized,
    kind: &Kind,
    q: Params<ListQuery>,
    of: impl Fn(Object<S, So>) -> Option<V>,
) -> Result<Show<ListResponse<V>>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
    V: Shown,
{
    let q = query(q)?;
    authorized.there()?;
    let size = q.page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let prefix = kind.prefix(&Scope::Platform)?;
    let key_of = |token: &str| kind.key(&Scope::Platform, &name("page_token", token)?);
    let mut after = q.page_token.as_deref().map(key_of).transpose()?;
    let mut items = Vec::new();
    let mut last = None;
    let mut more = true;
    while more {
        let rows = st.seam.list(&prefix, after.as_ref(), CHUNK).await?;
        more = rows.len() == CHUNK;
        for (key, v) in rows {
            if let Some(item) = of(decode(st, v)?) {
                if items.len() == size {
                    return Ok(Show(ListResponse {
                        items,
                        next_page_token: last,
                    }));
                }
                items.push(item);
                last = Some(last_segment(&key).to_owned());
            }
            after = Some(key);
        }
    }
    Ok(Show(ListResponse {
        items,
        next_page_token: None,
    }))
}

pub async fn list_images(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<CatalogImage>>, ApiError> {
    list(&st, &authorized, &IMAGES, q, CatalogImage::of).await
}

pub async fn get_image(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((_, image)): Path<(String, String)>,
) -> Result<Show<CatalogImage>, ApiError> {
    get(&st, &authorized, &IMAGES, &image, CatalogImage::of).await
}

pub async fn list_volume_types(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<CatalogVolumeType>>, ApiError> {
    list(&st, &authorized, &TYPES, q, CatalogVolumeType::of).await
}

pub async fn get_volume_type(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((_, t)): Path<(String, String)>,
) -> Result<Show<CatalogVolumeType>, ApiError> {
    get(&st, &authorized, &TYPES, &t, CatalogVolumeType::of).await
}

pub async fn list_networks(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<CatalogNetwork>>, ApiError> {
    list(&st, &authorized, &PROVIDER_NETWORKS, q, CatalogNetwork::of).await
}

pub async fn get_network(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((_, network)): Path<(String, String)>,
) -> Result<Show<CatalogNetwork>, ApiError> {
    get(
        &st,
        &authorized,
        &PROVIDER_NETWORKS,
        &network,
        CatalogNetwork::of,
    )
    .await
}

#[cfg(all(test, feature = "test-util"))]
mod tests;
