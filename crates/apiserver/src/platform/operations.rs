//! The operations of the platform (`/v1/platform/operations`): what changes the platform and goes on
//! after its request was answered. A project's are under the project ([`crate::handlers`]).

use axum::extract::{Path, State};
use torngat_api::{Operation, Scope};

use crate::answer::Show;
use crate::handlers::{get_op, operation_id};
use crate::{ApiError, AppState};

pub async fn get_platform_operation(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Show<Operation>, ApiError> {
    let id = operation_id("operation id", &id)?;
    get_op(&st, &Scope::Platform, id).await.map(Show)
}
