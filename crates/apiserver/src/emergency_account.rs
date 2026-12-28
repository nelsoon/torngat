//! `GET /v1/orgs/{org}/emergency` (#557): what an organization's administrator sees of its emergency
//! account: whether it opens, its passkeys by their names, and how often it was used. Where the passkeys
//! are kept is nobody else's to know, so it is not in what every viewer reads of the organization.
//! `POST /v1/orgs/{org}/emergency:removePasskey` takes one away; how it gets one is
//! [`crate::auth::emergency::enrolment`].
//!
//! `GET /v1/platform/organizations/{org}/emergency` is what the platform's operator sees: whether it
//! opens, and nothing that the organization knows of its passkeys.

use axum::Extension;
use axum::Json;
use axum::extract::{Path, State};
use torngat_api::emergency::{
    EmergencyAccount, EmergencyAccountStatus, EmergencyPasskey, EmergencyState,
    RemoveEmergencyPasskey,
};
use torngat_api::view::Empty;
use torngat_api::{Name, Scope};
use torngat_store::StoreError;

use crate::answer::Show;
use crate::auth::{Authorized, emergency};
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::handlers::{body, name, now};
use crate::tenancy::{Body, changed, path, refuse_for_the_platform_s, transact_within};
use crate::{ApiError, AppState};

pub(crate) async fn get_emergency_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
) -> Result<Show<EmergencyAccount>, ApiError> {
    let found = emergency::read(&st, the_organization(&by)?).await?;
    let account = found.account();
    let (state, code_expire_time) = opens(&found);
    let passkeys = account.into_iter().flat_map(|a| a.labels());
    let passkeys = passkeys.map(|(name, create_time, last_use_time)| EmergencyPasskey {
        name: name.to_owned(),
        create_time,
        last_use_time,
    });
    Ok(Show(EmergencyAccount {
        state,
        code_expire_time,
        passkeys: passkeys.collect(),
        uses: account.map_or(0, |a| a.uses()),
        changes: account.map_or(0, |a| a.changes()),
        counter_back_time: account.and_then(|a| a.counter_back_time()),
    }))
}

/// For the operator, of any organization there is.
pub(crate) async fn get_emergency_account_status(
    State(st): State<AppState>,
    Path(org): Path<String>,
) -> Result<Json<EmergencyAccountStatus>, ApiError> {
    let org = name("organization", &org)?;
    refuse_for_the_platform_s(&org, "its people are the platform's operators")?;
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

/// Whether the account opens, and until when a code waits that it did not answer.
fn opens(found: &emergency::Found) -> (EmergencyState, Option<time::OffsetDateTime>) {
    let code = found.code.as_ref();
    let is_open = (found.account()).is_some_and(|a| a.opened_by(code).is_ok());
    let state = match &found.account {
        torngat_accounts::Found::Nothing => EmergencyState::None,
        _ if is_open => EmergencyState::Open,
        _ => EmergencyState::Blocked,
    };
    let until = code.filter(|_| !is_open).map(|c| c.expire_time());
    (state, until.filter(|until| *until > now()))
}

pub(crate) const REMOVE: &str = "/v1/orgs/{org}/emergency:removePasskey";

/// Takes the passkey of that name from the account, and ends the account's session. Not the last, so an
/// organization does not lose the account by it. A freeze does not keep it: a stolen passkey is taken away
/// then too.
pub(crate) async fn remove_emergency_passkey(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    asked: Body<RemoveEmergencyPasskey>,
) -> Result<Show<Empty>, ApiError> {
    let name = body(asked)?.name;
    let within = by.within()?;
    let org = the_organization(&by)?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let found = emergency::read(&st, org).await?;
        let (conditions, writes, left) = emergency::removal(org, &found, &name)?;
        match transact_within(&within, conditions, writes).await? {
            Ok(_) => {
                let by = by.principal().name();
                tracing::warn!(%org, %by, left,
                    "a passkey of the emergency account of an organization was removed");
                return Ok(Show(Empty {}));
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(&Scope::Organization { org: org.clone() }))
}

fn the_organization(by: &Authorized) -> Result<&Name, ApiError> {
    match by.there()? {
        Scope::Organization { org } => Ok(org),
        _ => Err(ApiError::Internal("no organization in the path".into())),
    }
}
