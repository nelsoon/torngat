//! Images of the platform (operator API). What they share with a project's: [`crate::images`].

use axum::Json;
use axum::extract::{Extension, Path, State};
use torngat_api::image::{Image, ImageSpec};
use torngat_api::view::{Upload, UploadPart};
use torngat_api::{Operation, Scope};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{Input, Params};
use crate::handlers::{DeleteQuery, ListQuery, ListResponse};
use crate::images::{
    CreatePlatformImageQuery, create_on_platform, delete, finish, get, list, put, received, update,
};
use crate::merge::Update;
use crate::tenancy::Body;
use crate::{ApiError, AppState};

pub async fn create_platform_image(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    q: Params<CreatePlatformImageQuery>,
    b: Body<Input<ImageSpec>>,
) -> Result<Show<Operation>, ApiError> {
    create_on_platform(&st, &by, q, b).await
}

pub async fn get_platform_image(
    State(st): State<AppState>,
    Path(image): Path<String>,
) -> Result<Json<Image>, ApiError> {
    get(&st, Scope::Platform, &image).await
}

pub async fn list_platform_images(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<Image>>, ApiError> {
    list(&st, &Scope::Platform, q).await
}

pub async fn update_platform_image(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(image): Path<String>,
    b: Body<Update<ImageSpec>>,
) -> Result<Json<Image>, ApiError> {
    update::<Image>(&st, &by, Scope::Platform, &image, b).await
}

pub async fn delete_platform_image(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(image): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Show<Operation>, ApiError> {
    delete(&st, &by, Scope::Platform, &image, q).await
}

pub async fn put_platform_part(
    State(st): State<AppState>,
    Path((image, part)): Path<(String, u32)>,
    body: axum::body::Body,
) -> Result<Json<UploadPart>, ApiError> {
    put(&st, Scope::Platform, &image, part, body)
        .await
        .map(Json)
}

pub async fn get_platform_upload(
    State(st): State<AppState>,
    Path(image): Path<String>,
) -> Result<Json<Upload>, ApiError> {
    received(&st, Scope::Platform, &image).await.map(Json)
}

pub async fn finish_platform_upload(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(image): Path<String>,
) -> Result<Json<Image>, ApiError> {
    finish(&st, &by, Scope::Platform, &image).await
}
