//! `GET /v1/platform/organizations/{org}/emergency` (#552): what the platform's operator sees of an
//! organization's emergency account: whether it opens, and nothing that the organization knows of its
//! passkeys. The organization's own view is [`crate::emergency_account`].

use axum::Json;
use axum::extract::{Path, State};
use torngat_api::Scope;
use torngat_api::emergency::{EmergencyAccountStatus, EmergencyState};

use crate::auth::emergency;
use crate::emergency_account::opens;
use crate::handlers::name;
use crate::tenancy::path;
use crate::{ApiError, AppState};

pub(crate) async fn get_emergency_account_status(
    State(st): State<AppState>,
    Path(org): Path<String>,
) -> Result<Json<EmergencyAccountStatus>, ApiError> {
    let org = name("organization", &org)?;
    let found = emergency::read(&st, &org).await?;
    if found.owner().is_none() {
        return Err(ApiError::NotFound(path(&Scope::Organization { org })));
    }
    let (state, code_expire_time) = opens(&found);
    let open = found.account().filter(|_| state == EmergencyState::Open);
    let passkeys = || open.into_iter().flat_map(|a| a.labels());
    Ok(Json(EmergencyAccountStatus {
        state,
        open_since: passkeys().map(|(_, enrol_time, _)| enrol_time).min(),
        passkey_count: passkeys().map(|_| 1).sum(),
        code_expire_time,
    }))
}
