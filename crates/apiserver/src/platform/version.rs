//! The version of the server that is asked.

use axum::Json;
use torngat_api::version::VersionInfo;

pub async fn get_version() -> Json<VersionInfo> {
    Json(VersionInfo::current())
}
