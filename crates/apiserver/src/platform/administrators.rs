//! What the platform's operator does for an organization that nobody can administer any more (#556,
//! R3-5h): `POST /v1/platform/organizations/{org}:recover` names an administrator. The first one is
//! named by the organization's emergency account ([`super::emergency_codes`]).
//!
//! It names a user of an identity provider of the organization, and writes the provider and the role
//! binding in one transaction, by the rules of the organization's own requests
//! ([`crate::identity_providers::to_sign_in`], [`Administrator`]). It is made on the revision of the
//! organization's state key that was read first. Every write of a provider, a role binding or a freeze
//! moves that key, so none of them comes between.
//!
//! It is the administrator's key's alone, whatever the organization has, and goes through a freeze: the
//! operator can stop everybody first, and then name somebody.

use axum::extract::State;
use axum::{Extension, Json};
use torngat_api::administrator::{
    AdministratorError, OrganizationAdministrator, RecoverOrganization,
};
use torngat_api::iam::{Identity, Node, Origin};
use torngat_api::identity::IdentityProviderSpec;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::Principal;
use torngat_store::StoreError;
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, invalid, retry_wait};
use crate::handlers::{body, in_own_task, name, now};
use crate::identity_providers::{
    Planned, Within, not_ahead, shown_changed, to_sign_in, usable, write_in,
};
use crate::merge::Only;
use crate::revision::etag;
use crate::role_bindings::Administrator;
use crate::routes::Target;
use crate::tenancy::{
    Body, changed, changed_nothing, path, refuse_for_the_platform_s, resolved, state_now,
};
use crate::{ApiError, AppState};

impl From<AdministratorError> for ApiError {
    fn from(e: AdministratorError) -> Self {
        invalid(e)
    }
}

/// The custom method that names an administrator of an organization: `{org}:recover`.
pub(crate) const RECOVER: &str = ":recover";

/// The field `event` of the line in the log of a recovery, the emergency account's too, for an alert on
/// it.
pub(super) const EVENT: &str = "operator_recovery";

/// `POST /v1/platform/organizations/{org}:recover`.
pub(crate) async fn recover_organization(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Extension(Target(org)): Extension<Target>,
    b: Body<Only<RecoverOrganization>>,
) -> Result<Json<OrganizationAdministrator>, ApiError> {
    let Only(b) = body(b)?;
    b.validate()?;
    let org = name("organization", &org)?;
    in_own_task(async move { give(&st, &authorized, org, b).await }).await
}

/// The rest of it.
async fn give(
    st: &AppState,
    by: &Authorized,
    org: Name,
    asked: RecoverOrganization,
) -> Result<Json<OrganizationAdministrator>, ApiError> {
    if let Some(spec) = &asked.identity_provider {
        usable(spec)?;
        not_ahead(spec.tokens_not_before, now())?;
    }
    refuse_for_the_platform_s(&org, "who administers it has a role on the platform")?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let plan = Plan::of(st, by, &org, &asked).await?;
        let written = match plan.write(by.principal()).await? {
            None => None,
            Some(Ok(revision)) => Some(etag(st.cluster, revision)),
            Some(Err(StoreError::ConditionFailed { .. })) => continue,
            Some(Err(e)) => return Err(e.into()),
        };
        return Ok(plan.answer(st, written).await);
    }
    Err(changed(&Scope::Organization { org }))
}

/// What a request changes in the organization as it was read.
#[derive(Debug)]
struct Plan {
    of: Scope,
    uid: Uuid,
    within: Within,
    provider: Planned,
    administrator: Administrator,
}

impl Plan {
    async fn of(
        st: &AppState,
        by: &Authorized,
        org: &Name,
        asked: &RecoverOrganization,
    ) -> Result<Self, ApiError> {
        let of = Scope::Organization { org: org.clone() };
        // Before all else that is read of it: the write is made on this revision.
        let now = state_now(st, &of).await?;
        let (state, at) = now.ok_or_else(|| ApiError::NotFound(path(&of)))?;
        let uid = resolved(&of, Some(state))?;
        let within = Within::Named {
            by: by.clone(),
            of: of.clone(),
            uid,
            at,
        };
        let there = match asked.act {
            Act::SetUp => what_is_in(st, org).await?,
            Act::Recover => None,
        };
        let origin = match asked.act {
            Act::SetUp => Origin::Setup,
            Act::Recover => Origin::Recovery,
        };
        if asked.act == Act::SetUp && there.is_none() {
            refuse_frozen(st, &of).await?;
        }
        let planned = async {
            // Where something is there, a setup makes nothing: what it asked for is compared below.
            let spec = asked.provider.as_ref().filter(|_| there.is_none());
            let named = (org, &asked.user.provider);
            let provider = to_sign_in(st, &within, named, spec, asked.etag.as_ref()).await?;
            let user = Identity {
                provider_uid: Some(provider.record.metadata.uid),
                ..asked.user.clone()
            };
            let on = (&Node::from(&of), state);
            let administrator =
                Administrator::to_name(st, by.principal(), on, &user, origin).await?;
            Ok::<_, ApiError>((provider, administrator))
        };
        let (provider, administrator) = match (there, planned.await) {
            (None, planned) => planned?,
            // The same setup sent again, whatever was added since.
            (Some(_), Ok((provider, administrator)))
                if asked.provider.as_ref() == Some(&provider.record.spec)
                    && administrator.is_there_by(origin) =>
            {
                (provider, administrator)
            }
            (Some(_), Err(e)) if e.is_the_server_s() => return Err(e),
            (Some(there), _) => {
                return Err(ApiError::NameTaken(format!(
                    "{} is not empty, it has {there}: only an empty organization is set up. With an \
                     administrator's key, {RECOVER} names an administrator of any",
                    path(&of)
                )));
            }
        };
        let administrator = Administrator::to_name(st, by.principal(), (&of, state), &user).await?;
        Ok(Self {
            of,
            uid,
            within,
            provider,
            administrator,
        })
    }

    /// Writes it. `None`: all of it is there already.
    async fn write(&self, by: &Principal) -> Result<Option<Result<u64, StoreError>>, ApiError> {
        let mut conditions = self.provider.conditions.clone();
        let mut operations = self.provider.operations.clone();
        if let Some((absent, put)) = self.administrator.write.clone() {
            conditions.push(absent);
            operations.push(put);
        }
        if operations.is_empty() {
            return Ok(None);
        }
        let done = write_in(&self.within, conditions, operations).await?;
        self.provider.log(by, &done);
        self.administrator.log(by, &done);
        if !done.as_ref().is_err_and(changed_nothing) {
            // Rare, and into what is somebody else's: somebody should look.
            tracing::warn!(event = EVENT, object = %path(&self.of), uid = %self.uid,
                by_name = %by.name(), known = done.is_ok(),
                "an administrator of an organization named by the platform's operator");
        }
        Ok(Some(done))
    }

    /// `written`: the etag of what was written.
    async fn answer(self, st: &AppState, written: Option<Etag>) -> Json<OrganizationAdministrator> {
        let mut provider = self.provider;
        if !provider.operations.is_empty() {
            provider.record.metadata.etag = written;
        }
        Json(OrganizationAdministrator {
            identity_provider: shown_changed(st, provider.record).await,
            role_binding: self.administrator.shown(),
        })
    }
}
