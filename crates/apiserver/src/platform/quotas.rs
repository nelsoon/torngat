//! `/v1/platform/quotas` (#145): what each organization holds, as a quota counts it, for the platform's
//! operator. The controller program counts ([`torngat_seam::Seam::quota_use`]); no limit is set yet.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use futures_util::{StreamExt as _, TryStreamExt as _};
use serde::Deserialize;
use tokio::time::{Instant, timeout_at};
use torngat_api::quota::{OrganizationQuota, QuotaUsage};
use torngat_api::tenancy::Organization;
use torngat_api::{Name, Scope};
use torngat_seam::{OpError, QuotaUse};
use torngat_store::StoreError;

use crate::crud::Params;
use crate::handlers::{ListQuery, ListResponse, query};
use crate::pages::{self, MAX_PAGE};
use crate::tenancy::{ORGANIZATIONS, find, list_shown, organization};
use crate::{ApiError, AppState};

/// How long a page waits for the organizations whose records are read for the first time.
const PAGE_WITHIN: Duration = Duration::from_secs(10);

/// How many organizations of a page are asked for at once: one whose records take long holds one of them.
const AT_ONCE: usize = 16;

fn shown(used: QuotaUse) -> QuotaUsage {
    let QuotaUse {
        instances,
        vcpus,
        memory_mib,
        volumes,
        storage_gib,
        images,
        networks,
        projects,
        unreadable,
    } = used;
    QuotaUsage {
        instances,
        vcpus,
        memory_mib,
        volumes,
        storage_gib,
        images,
        networks,
        projects,
        unreadable,
    }
}

fn of(org: &Name) -> Scope {
    Scope::Organization { org: org.clone() }
}

/// What `organization` holds; without it if that is not known by `until`.
async fn by(
    st: &AppState,
    organization: Name,
    until: Instant,
) -> Result<OrganizationQuota, ApiError> {
    let scope = of(&organization);
    let usage = match timeout_at(until, st.seam.quota_use(&scope, false)).await {
        Ok(Ok(used)) => Some(shown(used)),
        Err(_) | Ok(Err(OpError::Store(StoreError::Unavailable))) => None,
        Ok(Err(e)) => return Err(e.into()),
    };
    Ok(OrganizationQuota {
        organization,
        usage,
    })
}

/// Every organization and what it holds, the platform's own among them.
pub async fn list_quotas(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<OrganizationQuota>>, ApiError> {
    let found = list_shown(&st, &ORGANIZATIONS, &Scope::Platform, query(q)?, of).await?;
    let Json(page): Json<ListResponse<Organization>> = found;
    let until = Instant::now() + PAGE_WITHIN;
    let quotas = page
        .items
        .into_iter()
        .map(|o| by(&st, o.metadata.name, until));
    let quotas = futures_util::stream::iter(quotas).buffered(AT_ONCE);
    let quotas: Vec<OrganizationQuota> = quotas.try_collect().await?;
    let items = quotas.into_iter().map(|q| (q.organization.to_string(), q));
    Ok(Json(pages::of(Some(MAX_PAGE), items, page.next_page_token)))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct QuotaQuery {
    /// `true`: count the organization's records again, not only what changed since they were last counted.
    #[serde(default)]
    recount: bool,
}

/// What one organization holds.
pub async fn get_quota(
    State(st): State<AppState>,
    Path(org): Path<String>,
    q: Params<QuotaQuery>,
) -> Result<Json<OrganizationQuota>, ApiError> {
    let QuotaQuery { recount } = query(q)?;
    let scope = organization(&org)?;
    let found: Organization = find(&st, &scope).await?;
    let used = st.seam.quota_use(&scope, recount).await?;
    Ok(Json(OrganizationQuota {
        organization: found.metadata.name,
        usage: Some(shown(used)),
    }))
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::testing;

    /// An organization that is not counted in the page's time is in the page, without its use; one that
    /// is counted has it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_organization_not_counted_in_time_is_listed_without_its_use() {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        let st = testing::state(&store, dir.path());
        let acme = || Name::new("acme").unwrap();
        let late = by(&st, acme(), Instant::now()).await.unwrap();
        assert_eq!((late.organization, late.usage), (acme(), None));
        let within = Instant::now() + PAGE_WITHIN;
        let known = by(&st, acme(), within).await.unwrap();
        assert_eq!(known.usage, Some(QuotaUsage::default()));
        store.shutdown().await.unwrap();
    }
}
