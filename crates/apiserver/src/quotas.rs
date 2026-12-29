//! `GET /v1/orgs/{org}/quota` and `GET /v1/orgs/{org}/projects/{project}/quota` (#145): the limits of an
//! organization, and what it or one of its projects holds, for its own people. A project's answer says
//! nothing of what the others hold, so it tells the limits as the organization's. The operator's side, which
//! sets them: [`crate::platform::quotas`].

use std::time::Duration;

use axum::extract::{Path, State};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use torngat_api::Scope;
use torngat_api::quota::{OrganizationQuotaView, ProjectQuotaUsage, ProjectQuotaView, QuotaUsage};
use torngat_api::tenancy::{Organization, Project};
use torngat_seam::{Quota, QuotaAsk, QuotaUse};

use crate::answer::Show;
use crate::handlers::{name, project_scope};
use crate::tenancy::{find, organization};
use crate::{ApiError, AppState};

/// How long a request waits for an organization whose records are read for the first time.
const WITHIN: Duration = Duration::from_secs(10);

/// The pauses before it asks again: the first, and the longest.
const PAUSES: [Duration; 2] = [Duration::from_millis(60), Duration::from_secs(1)];

/// How many questions are asked at once, as many as the controller program lets in. None waits there for a
/// count, so an organization that takes long to count keeps no other from being answered.
static ASKED: Semaphore = Semaphore::const_new(8);

/// The quota of `scope`, asked again while it is not known.
async fn quota(st: &AppState, scope: &Scope) -> Result<Quota, ApiError> {
    let answered = async {
        let [mut pause, longest] = PAUSES;
        loop {
            let one = ASKED.acquire().await;
            let answer = st.seam.quota_use(scope, QuotaAsk::AtOnce).await;
            drop(one);
            match answer.map_err(ApiError::from) {
                Err(ApiError::Unavailable) => sleep(pause).await,
                known => return known,
            }
            pause = longest.min(pause * 2);
        }
    };
    let answered = timeout(WITHIN, answered).await;
    answered.unwrap_or(Err(ApiError::Unavailable))
}

/// What is held, as the API says it.
pub(crate) fn usage(used: QuotaUse) -> QuotaUsage {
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

/// The limits of an organization, and what it holds.
pub(crate) async fn get_organization_quota(
    State(st): State<AppState>,
    Path(org): Path<String>,
) -> Result<Show<OrganizationQuotaView>, ApiError> {
    let scope = organization(&org)?;
    let found: Organization = find(&st, &scope).await?;
    let quota = quota(&st, &scope).await?;
    let usage = usage(quota.used);
    Ok(Show(OrganizationQuotaView {
        organization: found.metadata.name,
        limits: quota.limits,
        in_force: quota.in_force,
        usage,
        over: usage.over(&quota.in_force),
    }))
}

/// What a project holds, and the limits of its organization.
pub(crate) async fn get_project_quota(
    State(st): State<AppState>,
    Path((org, project)): Path<(String, String)>,
) -> Result<Show<ProjectQuotaView>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let found: Project = find(&st, &scope).await?;
    let quota = quota(&st, &scope).await?;
    let QuotaUse {
        instances,
        vcpus,
        memory_mib,
        volumes,
        storage_gib,
        images,
        networks,
        // The project itself is one of the organization's.
        projects: _,
        unreadable,
    } = quota.used;
    Ok(Show(ProjectQuotaView {
        organization: name("organization", &org)?,
        project: found.metadata.name,
        usage: ProjectQuotaUsage {
            instances,
            vcpus,
            memory_mib,
            volumes,
            storage_gib,
            images,
            networks,
            unreadable,
        },
        organization_limits: quota.in_force,
    }))
}
