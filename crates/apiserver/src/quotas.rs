//! `/v1/orgs/{org}/quota` and `/v1/orgs/{org}/projects/{project}/quota` (#145): the limits of an organization
//! and what it or one of its projects holds, for its own people. A project's answer says nothing of what the
//! others hold, so it tells the organization's limits as such. The operator's side, which sets those:
//! [`crate::platform::quotas`].
//!
//! **A project's own limits are the organization's to set**: the permission is asked on the organization, as
//! who runs a project could otherwise lift what holds it. It is then asked on the project too, whose own
//! suspension and deny rules hold. They take from what the project may have and never add to it.

use std::time::Duration;

use axum::Extension;
use axum::extract::{Path, State};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use torngat_api::Scope;
use torngat_api::quota::{
    OrganizationQuotaView, ProjectQuotaUsage, ProjectQuotaView, PutProjectQuotaRequest,
    PutQuotaRequest, QuotaLimits, QuotaUsage,
};
use torngat_api::tenancy::{Organization, Project};
use torngat_api::{Name, ObjectMeta};
use torngat_iam::Permission;
use torngat_seam::{Quota, QuotaAsk, QuotaUse, quotas as stored};
use torngat_store::{ClusterUid, Condition, Key};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::handlers::{body, in_own_task, name, project_scope};
use crate::platform::quotas::{Record, Write, record};
use crate::revision::etag_position;
use crate::tenancy::{Body, find, organization, record_key};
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

fn limits_key(org: &Name, project: &Name) -> Result<Key, ApiError> {
    stored::project_key(org, project).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The answer on the project `project` of `org`, whose own limits are `own`. Without `quota` nothing is said
/// but these.
fn view(org: Name, project: Name, own: Record, quota: Option<Quota>) -> ProjectQuotaView {
    let limits = own.limits.unwrap_or_default();
    let used = quota.as_ref().map(|q| usage(q.used));
    ProjectQuotaView {
        organization: org,
        project,
        limits: limits.of_a_project().unwrap_or_default(),
        over: used.map_or_else(Vec::new, |used| used.over(&limits)),
        // Without `projects`: the project itself is one of the organization's.
        usage: used.map(|used| ProjectQuotaUsage {
            instances: used.instances,
            vcpus: used.vcpus,
            memory_mib: used.memory_mib,
            volumes: used.volumes,
            storage_gib: used.storage_gib,
            images: used.images,
            networks: used.networks,
            unreadable: used.unreadable,
        }),
        organization_limits: quota.map(|q| q.in_force),
        etag: own.etag,
        unreadable: own.limits.is_none(),
    }
}

/// The limits of a project, what it holds, and the limits of its organization.
pub(crate) async fn get_project_quota(
    State(st): State<AppState>,
    Path((org, project)): Path<(String, String)>,
) -> Result<Show<ProjectQuotaView>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let found: Project = find(&st, &scope).await?;
    let quota = quota(&st, &scope).await?;
    let (org, of) = (name("organization", &org)?, found.metadata);
    let key = limits_key(&org, &of.name)?;
    let mut own = record(&st, &key, st.seam.get(&key).await?.as_ref());
    if own.of.is_some_and(|uid| uid != of.uid) {
        // Those of another project, which had the name before.
        own.limits = Some(QuotaLimits::default());
    }
    Ok(Show(view(org, of.name, own, Some(quota))))
}

/// Replaces the limits of one project, on the condition that they are those the etag is of. One that is
/// below what the project holds, or above its organization's, is taken: of two the lower one decides.
pub(crate) async fn put_project_quota(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(of): Path<(String, String)>,
    b: Body<PutProjectQuotaRequest>,
) -> Result<Show<ProjectQuotaView>, ApiError> {
    let PutProjectQuotaRequest { limits, etag } = body(b)?;
    let limits = limits.into();
    change(
        st,
        by,
        of,
        Some(PutQuotaRequest { limits, etag }),
        async || {},
    )
    .await
}

/// Takes the limits of one project off, whatever they are, also when they cannot be read.
pub(crate) async fn delete_project_quota(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(of): Path<(String, String)>,
) -> Result<Show<ProjectQuotaView>, ApiError> {
    change(st, by, of, None, async || {}).await
}

/// Writes the limits of a project, or removes them, on the condition that the project's record is as it was
/// read: one that is gone is left none ([`crate::tenancy::delete`]). `between` runs after that read and
/// before the write (a test's seam for what changes there).
pub(crate) async fn change(
    st: AppState,
    by: Authorized,
    (org, project): (String, String),
    asked: Option<PutQuotaRequest>,
    between: impl AsyncFn(),
) -> Result<Show<ProjectQuotaView>, ApiError> {
    let scope = project_scope(&org, &project)?;
    by.also(Permission::TenancyProjectQuotasUpdate, &scope)
        .await?;
    let found: Project = find(&st, &scope).await?;
    let org = name("organization", &org)?;
    if stored::is_the_platform_s(&org) {
        return Err(ApiError::FailedPrecondition(
            "the projects of the platform's own organization have no limits".into(),
        ));
    }
    let of = found.metadata;
    let write = write(st.cluster, &scope, &org, &of, asked)?;
    between().await;
    let (at, writer) = (st.clone(), by.clone());
    let own = in_own_task(async move { write.made(&at, &writer).await }).await?;
    // The change is made, so what is asked now refuses nothing of it: what the caller may not read, or what
    // is not known now, is left out.
    let get = Permission::TenancyProjectQuotasGet;
    let quota = match by.also_now(get, &scope).await {
        Ok(()) => quota(&st, &scope).await.ok(),
        Err(_) => None,
    };
    Ok(Show(view(org, of.name, own, quota)))
}

/// The change of the limits of the project `of`, as that was read.
fn write(
    cluster: ClusterUid,
    scope: &Scope,
    org: &Name,
    of: &ObjectMeta,
    asked: Option<PutQuotaRequest>,
) -> Result<Write, ApiError> {
    let etag = of.etag.as_ref();
    let etag = etag.ok_or_else(|| ApiError::Internal("a project without an etag".into()))?;
    Ok(Write {
        key: limits_key(org, &of.name)?,
        of: Some(of.uid),
        more: vec![Condition::Revision {
            key: record_key(scope)?,
            revision: etag_position(cluster, etag)?,
        }],
        asked,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use torngat_store::MAX_CONDITIONS;

    use super::*;

    /// A change of a project's limits is on two records, the limits' own and the project's. With the seven
    /// conditions at most of the proof (`the_proof_takes_at_most_seven_conditions`), and the two more of a
    /// guest's, eleven of the sixteen that a transaction may have.
    #[test]
    fn a_change_of_a_project_s_limits_is_on_two_records() {
        let cluster = ClusterUid::from_bytes([7; 16]);
        let etag = |revision| crate::revision::etag(cluster, revision);
        let scope = project_scope("acme", "web").unwrap();
        let of = serde_json::json!({"name": "web", "scope": scope, "uid": uuid::Uuid::now_v7(),
            "generation": 1, "etag": etag(4)});
        let of: ObjectMeta = serde_json::from_value(of).unwrap();
        let own: Key = Key::new("quotas", ["projects", "acme", "web"]).unwrap();
        let project = Condition::Revision {
            key: Key::new("tenancy", ["orgs", "acme", "projects", "web"]).unwrap(),
            revision: 4,
        };
        let as_read = |revision| match revision {
            0 => Condition::Absent { key: own.clone() },
            revision => Condition::Revision {
                key: own.clone(),
                revision,
            },
        };
        for (asked, want) in [
            (Some(0), vec![project.clone(), as_read(0)]),
            (Some(7), vec![project.clone(), as_read(7)]),
            (None, vec![project.clone()]),
        ] {
            let asked = asked.map(|revision| PutQuotaRequest {
                limits: QuotaLimits::default(),
                etag: etag(revision),
            });
            let write = write(cluster, &scope, &Name::new("acme").unwrap(), &of, asked).unwrap();
            assert_eq!((&write.key, write.of), (&own, Some(of.uid)));
            let on = write.conditions(cluster).unwrap();
            assert_eq!(on, want);
            assert!(on.len() + 7 + 2 <= MAX_CONDITIONS);
        }
    }
}
