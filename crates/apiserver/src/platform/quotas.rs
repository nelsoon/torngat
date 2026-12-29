//! `/v1/platform/quotas` (#145): what each organization holds, as a quota counts it, for the platform's
//! operator. The controller program counts ([`torngat_seam::Seam::quota_use`]); no limit is set yet.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use futures_util::future::try_join_all;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout_at};
use torngat_api::iam::Node;
use torngat_api::quota::{OrganizationQuota, QuotaUsage};
use torngat_api::tenancy::Organization;
use torngat_api::{Name, Scope};
use torngat_seam::{QuotaAsk, QuotaUse};

use crate::crud::Params;
use crate::handlers::{ListQuery, ListResponse, query};
use crate::pages::{self, MAX_PAGE};
use crate::tenancy::{ORGANIZATIONS, find, list_shown, organization};
use crate::{ApiError, AppState};

/// How long a page waits for the organizations whose records are read for the first time.
const PAGE_WITHIN: Duration = Duration::from_secs(10);

/// How long a page pauses at most before it asks again for those that were not counted yet.
const ASK_AGAIN: Duration = Duration::from_secs(1);

/// How many organizations are asked for at once, all pages together. A page asks without waiting for a
/// count, so each call is a short one, and most of the operators' calls stay free for others.
static ASKED: Semaphore = Semaphore::const_new(16);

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

/// What `org` holds, if it is counted; else its count is begun.
async fn counted(st: &AppState, org: &Name) -> Result<Option<QuotaUsage>, ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let _one = ASKED.acquire().await;
    match st.seam.quota_use(&of, QuotaAsk::AtOnce).await {
        Ok(used) => Ok(Some(shown(used))),
        Err(e) => match e.into() {
            ApiError::Unavailable => Ok(None),
            e => Err(e),
        },
    }
}

/// Each of `organizations` with what it holds. All are asked for, and then again those that are not
/// counted, so that one whose records take long keeps no other from being shown. What is not known
/// `within` is left out.
async fn quotas(
    st: &AppState,
    organizations: Vec<Name>,
    within: Duration,
) -> Result<Vec<OrganizationQuota>, ApiError> {
    let until = Instant::now() + within;
    let unknown = |organization| OrganizationQuota {
        organization,
        usage: None,
    };
    let mut quotas: Vec<_> = organizations.into_iter().map(unknown).collect();
    let mut pause = ASK_AGAIN / 16;
    loop {
        let missing = quotas.iter_mut().filter(|q| q.usage.is_none());
        let asked = missing.map(|q| async move {
            q.usage = counted(st, &q.organization).await?;
            Ok::<_, ApiError>(())
        });
        let Ok(asked) = timeout_at(until, try_join_all(asked)).await else {
            return Ok(quotas);
        };
        asked?;
        if quotas.iter().all(|q| q.usage.is_some()) || Instant::now() + pause >= until {
            return Ok(quotas);
        }
        sleep(pause).await;
        pause = ASK_AGAIN.min(pause * 2);
    }
}

/// Every organization and what it holds, the platform's own among them.
pub async fn list_quotas(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<OrganizationQuota>>, ApiError> {
    let of = |org: &Name| Node::Organization { org: org.clone() };
    let found = list_shown(&st, &ORGANIZATIONS, &Scope::Platform, query(q)?, of).await?;
    let Json(page): Json<ListResponse<Organization>> = found;
    let organizations = page.items.into_iter().map(|o| o.metadata.name);
    let quotas = quotas(&st, organizations.collect(), PAGE_WITHIN).await?;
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
    let ask = match query(q)? {
        QuotaQuery { recount: true } => QuotaAsk::Recount,
        QuotaQuery { recount: false } => QuotaAsk::Wait,
    };
    let scope = organization(&org)?;
    let found: Organization = find(&st, &scope).await?;
    let used = st.seam.quota_use(&scope, ask).await?;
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

    /// Organizations that are not counted in the page's time are in the page, without their use; once
    /// they are counted they have it, in the page's order.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_organization_not_counted_in_time_is_listed_without_its_use() {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        let st = testing::state(&store, dir.path());
        let names: Vec<_> = (0..40)
            .map(|i| Name::new(format!("o{i:02}")).unwrap())
            .collect();
        let listed = async |within, usage| {
            let quotas = quotas(&st, names.clone(), within).await.unwrap();
            assert!(quotas.iter().all(|q| q.usage == usage), "{quotas:?}");
            let listed: Vec<_> = quotas.into_iter().map(|q| q.organization).collect();
            assert_eq!(listed, names);
        };
        listed(Duration::ZERO, None).await;
        listed(PAGE_WITHIN, Some(QuotaUsage::default())).await;
        store.shutdown().await.unwrap();
    }
}
