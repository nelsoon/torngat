//! The codes with which an organization's emergency account gets a passkey (#557), made by the
//! platform's operator: `POST /v1/platform/organizations/{org}:newSetupCode` for the first one, and
//! `:recoverEmergencyAccount` for one that takes the place of all it has. Whoever has the code uses it
//! on the sign-in's pages ([`crate::auth::emergency`]).
//!
//! There is one code for an organization, the newest, and its record says whether the account is open
//! ([`torngat_accounts::Account::opened_by`]). So the write of a recovery's code is what ends every
//! passkey; it takes the account's session away too, always, as one that was let in before could still
//! be writing.
//!
//! A first code is a role's (`platform.admin`), so it is only for an organization in which there is
//! nothing, not frozen, both asked again when it is used. A recovery is the administrator's key's alone,
//! and goes through a freeze.

use axum::Extension;
use axum::extract::State;
use torngat_accounts::{CodeKind, CodeRecord, Found, Refused};
use torngat_api::emergency::{EmergencyCode, EmergencyError, NewEmergencyCode};
use torngat_api::tenancy::State as Life;
use torngat_api::{Name, Scope};
use torngat_iam::{emergency_account_path, emergency_code_path};
use torngat_store::{Operation, StoreError};

use super::administrators::EVENT;
use crate::answer::Once;
use crate::auth::Authorized;
use crate::auth::emergency::session_key;
use crate::auth::exchange::as_it_was;
use crate::crud::{CAS_RETRIES, invalid, retry_wait};
use crate::handlers::{body, in_own_task, name, now, store_key};
use crate::merge::Only;
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::empty::{refuse_frozen, refuse_in_use};
use crate::tenancy::{
    Body, changed, changed_nothing, log_change, path, refuse_for_the_platform_s, resolved,
    state_now, write_at,
};
use crate::{ApiError, AppState};

impl From<EmergencyError> for ApiError {
    fn from(e: EmergencyError) -> Self {
        invalid(e)
    }
}

/// The custom method that makes the first code: `{org}:newSetupCode`.
pub(crate) const FIRST: &str = ":newSetupCode";
/// The custom method that makes a recovery's.
pub(crate) const RECOVERY: &str = ":recoverEmergencyAccount";

/// `POST /v1/platform/organizations/{org}:newSetupCode`.
pub(crate) async fn new_setup_code(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Extension(Target(org)): Extension<Target>,
    b: Body<Only<NewEmergencyCode>>,
) -> Result<Once<EmergencyCode>, ApiError> {
    let (org, Only(b)) = (name("organization", &org)?, body(b)?);
    b.validate()?;
    in_own_task(async move { make(&st, &by, org, CodeKind::First, b.ttl()).await }).await
}

/// `POST /v1/platform/organizations/{org}:recoverEmergencyAccount`.
pub(crate) async fn recover_emergency_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Extension(Target(org)): Extension<Target>,
    b: Body<Only<NewEmergencyCode>>,
) -> Result<Once<EmergencyCode>, ApiError> {
    let (org, Only(b)) = (name("organization", &org)?, body(b)?);
    b.validate()?;
    in_own_task(async move { make(&st, &by, org, CodeKind::Recovery, b.ttl()).await }).await
}

/// Makes a code of `kind`, in the place of the newest.
async fn make(
    st: &AppState,
    by: &Authorized,
    org: Name,
    kind: CodeKind,
    lasts: time::Duration,
) -> Result<Once<EmergencyCode>, ApiError> {
    refuse_for_the_platform_s(&org, "its people are the platform's operators")?;
    let of = Scope::Organization { org: org.clone() };
    let (code_in, code_at) = emergency_code_path(&org);
    let (account_in, account_at) = emergency_account_path(&org);
    let code_key = store_key(code_in, &code_at)?;
    let account_key = store_key(account_in, &account_at)?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        // Before all else that is read of it: the write is made on this revision.
        let state = state_now(st, &of).await?;
        let (state, at) = state.ok_or_else(|| ApiError::NotFound(path(&of)))?;
        let uid = resolved(&of, Some(state))?;
        let stored = st.seam.get(&code_key).await?;
        let newest = stored.as_ref();
        let newest = newest.and_then(|v| CodeRecord::decode(uid, &v.value));
        let account = st.seam.get(&account_key).await?;
        let account = Found::decode(uid, account.as_ref().map(|v| &v.value[..]));
        let made = match kind {
            CodeKind::First => {
                refuse_in_use(st, &org).await?;
                refuse_frozen(st, &of).await?;
                CodeRecord::first(uid, lasts, now())
            }
            CodeKind::Recovery => {
                refuse_without_account(&of, newest.as_ref(), &account)?;
                CodeRecord::recovery(uid, newest.as_ref(), &account, lasts, now())
            }
        };
        let not_made = |e: Refused| ApiError::Internal(format!("no code was made: {e:?}"));
        let (code, record) = made.map_err(not_made)?;
        let writes = vec![
            Operation::Put {
                key: code_key.clone(),
                value: record.encode().map_err(not_made)?,
            },
            Operation::Delete {
                key: session_key(&org)?,
            },
            state_as(&of, uid, Life::Active)?,
        ];
        let as_read = as_it_was(code_key.clone(), stored.map(|v| v.revision));
        let done = write_at(by, &of, Some(at), [as_read], writes).await?;
        let who = by.principal();
        log_change(who, "emergency account", &path(&of), uid, said(kind), &done);
        if kind == CodeKind::Recovery && !done.as_ref().is_err_and(changed_nothing) {
            tracing::warn!(event = EVENT, object = %path(&of), %uid, by_name = %who.name(),
                known = done.is_ok(), "a recovery of the emergency account of an organization");
        }
        match done {
            Ok(_) => {
                return Ok(Once(EmergencyCode {
                    code: code.encode().to_string(),
                    expire_time: record.expire_time(),
                }));
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(&of))
}

fn said(kind: CodeKind) -> &'static str {
    match kind {
        CodeKind::First => "given a first code",
        CodeKind::Recovery => "blocked, until its new code is used",
    }
}

/// Refuses to recover what there never was: an organization that has something, and no emergency account,
/// gets none.
fn refuse_without_account(
    of: &Scope,
    newest: Option<&CodeRecord>,
    account: &Found,
) -> Result<(), ApiError> {
    let was_one = newest.is_some_and(|c| c.kind() == CodeKind::Recovery);
    match account {
        Found::Nothing if !was_one => Err(ApiError::FailedPrecondition(format!(
            "{} has no emergency account to recover: {FIRST} makes the code for one, in an \
             organization that is empty",
            path(of)
        ))),
        _ => Ok(()),
    }
}
