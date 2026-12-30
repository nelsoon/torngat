//! `GET /v1/orgs/{org}/superAdmin` (#557): what an organization's administrator sees of its super
//! admin: whether it opens, its passkeys by their names, and how often it was used. Where the passkeys
//! are kept is nobody else's to know, so it is not in what every viewer reads of the organization.
//! `POST /v1/orgs/{org}/superAdmin:removePasskey` takes one away; how it gets one is
//! [`crate::auth::passkey::enrolment`]. What the platform's operator sees: [`crate::platform::super_admin_status`].

use axum::Extension;
use axum::extract::State;
use torngat_api::passkey::{
    SuperAdminAccount, SuperAdminPasskey, SuperAdminState, RemoveSuperAdminPasskey,
};
use torngat_api::iam::Node;
use torngat_api::view::Empty;
use torngat_api::{Name, Scope};
use torngat_store::{Condition, StoreError};

use crate::answer::Show;
use crate::auth::{Authorized, passkey};
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::handlers::{body, now};
use crate::tenancy::{Body, changed, transact_within};
use crate::{ApiError, AppState};

pub(crate) async fn get_super_admin(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
) -> Result<Show<SuperAdminAccount>, ApiError> {
    let found = passkey::read(&st, the_organization(&by)?).await?;
    let account = found.account();
    let (state, code_expire_time) = opens(&found);
    let passkeys = account.into_iter().flat_map(|a| a.labels());
    let passkeys = passkeys.map(|(name, create_time, last_use_time)| SuperAdminPasskey {
        name: name.to_owned(),
        create_time,
        last_use_time,
    });
    Ok(Show(SuperAdminAccount {
        state,
        code_expire_time,
        passkeys: passkeys.collect(),
        uses: account.map_or(0, |a| a.uses()),
        changes: account.map_or(0, |a| a.changes()),
        counter_back_time: account.and_then(|a| a.counter_back_time()),
    }))
}

/// Whether the account opens, and until when a code can be used.
pub(crate) fn opens(found: &passkey::Found) -> (SuperAdminState, Option<time::OffsetDateTime>) {
    let code = found.code.as_ref();
    let is_open = (found.account()).is_some_and(|a| a.opened_by(code).is_ok());
    let state = match &found.account {
        torngat_accounts::Found::Nothing => SuperAdminState::None,
        _ if is_open => SuperAdminState::Open,
        _ => SuperAdminState::Blocked,
    };
    let code = code.filter(|c| c.waits(&found.account, now()));
    (state, code.map(|c| c.expire_time()))
}

/// Refuses while the super admin of `org` does not open: an organization has a way in that needs no
/// identity provider before it records one. The condition that no code was made since. The account's own
/// record is not in it: each sign-in writes that one.
pub(crate) async fn comes_first(st: &AppState, org: &Name) -> Result<Condition, ApiError> {
    let found = passkey::read(st, org).await?;
    let (state, waits) = opens(&found);
    let (has, recover) = match state {
        SuperAdminState::Open => return Ok(found.code_as_read()),
        SuperAdminState::None => (
            "no super admin yet",
            ", with --recover once the organization is in use",
        ),
        SuperAdminState::Blocked => (
            "a super admin that does not open",
            ", with --recover",
        ),
    };
    let waiting = waits.map_or("", |_| "have the waiting code used, or ");
    Err(ApiError::FailedPrecondition(format!(
        "orgs/{org} has {has}, and an identity provider is recorded only when it opens: {waiting}the \
         platform's operator makes a code for a passkey, `torngat org super-admin-code {org} --out FILE`\
         {recover}"
    )))
}

pub(crate) const REMOVE: &str = "/v1/orgs/{org}/superAdmin:removePasskey";

/// Takes the passkey of that name from the account, and ends the account's session. Not the last, so an
/// organization does not lose the account by it. A suspension does not keep it: a stolen passkey is taken away
/// then too.
pub(crate) async fn remove_super_admin_passkey(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    asked: Body<RemoveSuperAdminPasskey>,
) -> Result<Show<Empty>, ApiError> {
    let name = body(asked)?.name;
    let within = by.within()?;
    let org = the_organization(&by)?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let found = passkey::read(&st, org).await?;
        let (conditions, writes, left) = passkey::removal(org, &found, &name)?;
        match transact_within(&within, conditions, writes).await? {
            Ok(_) => {
                let by = by.principal().name();
                tracing::warn!(%org, %by, left,
                    "a passkey of the super admin of an organization was removed");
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
        Node::Organization { org } => Ok(org),
        _ => Err(ApiError::Internal("no organization in the path".into())),
    }
}
