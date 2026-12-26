//! `GET /v1/orgs/{org}/emergency` (#557): what an organization's administrator sees of its emergency
//! account: whether it opens, its passkeys by their names, and how often it was used. Where the passkeys
//! are kept is nobody else's to know, so it is not in what every viewer reads of the organization.

use axum::Extension;
use axum::extract::State;
use torngat_api::Scope;
use torngat_api::emergency::{EmergencyAccount, EmergencyPasskey, EmergencyState};

use crate::answer::Show;
use crate::auth::{Authorized, emergency};
use crate::handlers::now;
use crate::{ApiError, AppState};

pub(crate) async fn get_emergency_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
) -> Result<Show<EmergencyAccount>, ApiError> {
    let Scope::Organization { org } = by.there()? else {
        return Err(ApiError::Internal("no organization in the path".into()));
    };
    let found = emergency::read(&st, org).await?;
    let (account, code) = (found.account(), found.code.as_ref());
    let is_open = account.is_some_and(|a| a.opened_by(code).is_ok());
    let state = match &found.account {
        torngat_accounts::Found::Nothing => EmergencyState::None,
        _ if is_open => EmergencyState::Open,
        _ => EmergencyState::Blocked,
    };
    let until = code.filter(|_| !is_open).map(|c| c.expire_time());
    let passkeys = account.into_iter().flat_map(|a| a.labels());
    let passkeys = passkeys.map(|(name, create_time, last_use_time)| EmergencyPasskey {
        name: name.to_owned(),
        create_time,
        last_use_time,
    });
    Ok(Show(EmergencyAccount {
        state,
        code_expire_time: until.filter(|until| *until > now()),
        passkeys: passkeys.collect(),
        uses: account.map_or(0, |a| a.uses()),
        changes: account.map_or(0, |a| a.changes()),
        counter_back_time: account.and_then(|a| a.counter_back_time()),
    }))
}
