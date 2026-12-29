//! `/v1/platform/quotas` and `/v1/platform/settings/quotas` (#145): how much each organization may have and
//! what it holds, and the limits of those that have none of their own, for the platform's operator. The
//! controller program counts ([`torngat_seam::Seam::quota_use`]), and alone checks what customers make
//! against the records written here ([`torngat_seam::quotas`]).
//!
//! A limit below what is held is taken, and the answer says what is over: nothing is deleted or stopped,
//! and nothing more of it is made. The platform's own organization has no limit.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::{Extension, Json};
use futures_util::future::try_join_all;
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout_at};
use torngat_api::iam::Node;
use torngat_api::quota::{
    DefaultQuota, OrganizationQuota, PutQuotaRequest, QuotaLimit, QuotaLimits, QuotaName,
    QuotaUsage,
};
use torngat_api::tenancy::{Organization, SYSTEM_ORGANIZATION};
use torngat_api::{Etag, Name, Scope};
use torngat_seam::quotas::{self as stored, Limits};
use torngat_seam::{OpError, QuotaAsk, QuotaUse};
use torngat_store::{
    Condition, Key, KeyError, Operation, Prefix, StoreError, Transaction, Versioned,
};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::Params;
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, now, query};
use crate::pages::{self, MAX_PAGE};
use crate::platform::node_records::read_together;
use crate::revision::{etag, etag_position};
use crate::tenancy::{
    Body, ORGANIZATIONS, changed_nothing, find, list_shown, organization, record_key,
};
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
    known(st.seam.quota_use(&of, QuotaAsk::AtOnce).await)
}

/// The use that was `answered`; none when it is not known now.
fn known(answered: Result<QuotaUse, OpError>) -> Result<Option<QuotaUsage>, ApiError> {
    match answered.map(shown).map_err(ApiError::from) {
        Ok(used) => Ok(Some(used)),
        Err(ApiError::Unavailable) => Ok(None),
        Err(e) => Err(e),
    }
}

fn internal(e: KeyError) -> ApiError {
    ApiError::Internal(e.to_string())
}

/// A record of limits as it is stored.
struct Record {
    /// `None`: it cannot be read.
    limits: Option<QuotaLimits>,
    etag: Etag,
    time: Option<OffsetDateTime>,
}

/// What `found` at `key` says. One that cannot be read is said to be so, to be set again.
fn record(st: &AppState, key: &Key, found: Option<&Versioned>) -> Record {
    let read = found.map(|v| Limits::decode(key, &v.value));
    if let Some(Err(e)) = &read {
        tracing::error!(key = key.as_str(), error = %e, "the limits of a quota cannot be read");
    }
    let read = read.map(Result::ok);
    Record {
        limits: match &read {
            None => Some(QuotaLimits::default()),
            Some(read) => read.as_ref().map(|r| r.limits),
        },
        etag: etag(st.cluster, found.map_or(0, |v| v.revision)),
        time: read.flatten().map(|r| r.time),
    }
}

async fn defaults(st: &AppState) -> Result<Record, ApiError> {
    let key = stored::defaults_key().map_err(internal)?;
    let found = st.seam.get(&key).await?;
    Ok(record(st, &key, found.as_ref()))
}

/// The limit of each name by `records`, the nearest first.
fn in_force<const N: usize>(records: [&Record; N]) -> QuotaLimits {
    QuotaLimits::new(|name| stored::limit(records.map(|r| Some(r.limits.as_ref())), name))
}

/// The quota of `organization`, whose own limits are `own`.
fn quota(
    organization: Name,
    own: Record,
    defaults: &Record,
    usage: Option<QuotaUsage>,
) -> OrganizationQuota {
    let in_force = if is_the_platform_s(&organization) {
        QuotaLimits::new(|_| Some(QuotaLimit::UNLIMITED))
    } else {
        in_force([&own, defaults])
    };
    let is_over = |name: &QuotaName| {
        let limit = in_force.get(*name);
        limit.is_some_and(|limit| usage.is_some_and(|used| !limit.holds(used.get(*name))))
    };
    OrganizationQuota {
        organization,
        limits: own.limits.unwrap_or_default(),
        in_force,
        usage,
        over: QuotaName::ALL.into_iter().filter(is_over).collect(),
        etag: own.etag,
        update_time: own.time,
        unreadable: own.limits.is_none(),
    }
}

/// Whether `org` is the platform's own organization, which has no limit.
fn is_the_platform_s(org: &Name) -> bool {
    org.as_str() == SYSTEM_ORGANIZATION
}

/// Each of `organizations` with what it holds. All are asked for, and then again those that are not
/// counted, so that one whose records take long keeps no other from being shown. What is not known
/// `within` is left out.
async fn usages(
    st: &AppState,
    organizations: Vec<Name>,
    within: Duration,
) -> Result<Vec<(Name, Option<QuotaUsage>)>, ApiError> {
    let until = Instant::now() + within;
    let mut usages: Vec<_> = organizations.into_iter().map(|o| (o, None)).collect();
    let mut pause = ASK_AGAIN / 16;
    loop {
        let missing = usages.iter_mut().filter(|(_, usage)| usage.is_none());
        let asked = missing.map(|(org, usage)| async move {
            *usage = counted(st, org).await?;
            Ok::<_, ApiError>(())
        });
        let Ok(asked) = timeout_at(until, try_join_all(asked)).await else {
            return Ok(usages);
        };
        asked?;
        let all = usages.iter().all(|(_, usage)| usage.is_some());
        if all || Instant::now() + pause >= until {
            return Ok(usages);
        }
        sleep(pause).await;
        pause = ASK_AGAIN.min(pause * 2);
    }
}

/// Every organization, its limits and what it holds, the platform's own among them.
pub async fn list_quotas(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<OrganizationQuota>>, ApiError> {
    let of = |org: &Name| Node::Organization { org: org.clone() };
    let found = list_shown(&st, &ORGANIZATIONS, &Scope::Platform, query(q)?, of).await?;
    let Json(page): Json<ListResponse<Organization>> = found;
    let organizations = page.items.into_iter().map(|o| o.metadata.name);
    let usages = usages(&st, organizations.collect(), PAGE_WITHIN).await?;
    let keys = usages.iter().map(|(org, _)| stored::org_key(org));
    let keys = keys.collect::<Result<Vec<_>, _>>().map_err(internal)?;
    let all = Prefix::new("quotas", ["orgs"]).map_err(internal)?;
    let mut own = BTreeMap::new();
    let (_, defaults) = tokio::try_join!(
        read_together(&st, &all, keys.iter().cloned().collect(), &mut own),
        defaults(&st)
    )?;
    let items = usages.into_iter().zip(&keys).map(|((org, usage), key)| {
        let own = record(&st, key, own.get(key));
        (org.to_string(), quota(org, own, &defaults, usage))
    });
    Ok(Json(pages::of(Some(MAX_PAGE), items, page.next_page_token)))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct QuotaQuery {
    /// `true`: count the organization's records again, not only what changed since they were last counted.
    #[serde(default)]
    recount: bool,
}

/// The limits of one organization and what it holds. The limits are answered, and so can be changed, also
/// while what it holds is not known; not so to who asks for a new count.
pub async fn get_quota(
    State(st): State<AppState>,
    Path(org): Path<String>,
    q: Params<QuotaQuery>,
) -> Result<Json<OrganizationQuota>, ApiError> {
    let QuotaQuery { recount } = query(q)?;
    let scope = organization(&org)?;
    let found: Organization = find(&st, &scope).await?;
    let used = if recount {
        Some(shown(st.seam.quota_use(&scope, QuotaAsk::Recount).await?))
    } else {
        known(st.seam.quota_use(&scope, QuotaAsk::Wait).await)?
    };
    let org = found.metadata.name;
    let key = stored::org_key(&org).map_err(internal)?;
    let own = st.seam.get(&key).await?;
    let own = record(&st, &key, own.as_ref());
    Ok(Json(quota(org, own, &defaults(&st).await?, used)))
}

/// Replaces the limits of one organization, on the condition that they are those the etag is of: the one
/// of none (revision 0) while it has none of its own. One that cannot be read is replaced the same way.
pub async fn put_quota(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<PutQuotaRequest>,
) -> Result<Json<OrganizationQuota>, ApiError> {
    let asked = body(b)?;
    change(st, by, org, Some(asked)).await
}

/// Takes the limits of one organization off, whatever they are: it follows the defaults again.
pub async fn delete_quota(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
) -> Result<Json<OrganizationQuota>, ApiError> {
    change(st, by, org, None).await
}

/// Writes the limits of `org`, or removes them, on the condition that the organization is as it was read:
/// one that is gone is left none ([`crate::tenancy::delete`]).
async fn change(
    st: AppState,
    by: Authorized,
    org: String,
    asked: Option<PutQuotaRequest>,
) -> Result<Json<OrganizationQuota>, ApiError> {
    let scope = organization(&org)?;
    let found: Organization = find(&st, &scope).await?;
    let of = found.metadata;
    if is_the_platform_s(&of.name) {
        return Err(ApiError::FailedPrecondition(
            "the platform's own organization has no limits".into(),
        ));
    }
    let as_read = of.etag.as_ref();
    let as_read =
        as_read.ok_or_else(|| ApiError::Internal("an organization without an etag".into()))?;
    let write = Write {
        key: stored::org_key(&of.name).map_err(internal)?,
        of: Some(of.uid),
        more: vec![Condition::Revision {
            key: record_key(&scope)?,
            revision: etag_position(st.cluster, as_read)?,
        }],
        asked,
    };
    let at = st.clone();
    let own = in_own_task(async move { write.made(&at, &by).await }).await?;
    // The change is made: what is not known now is left out.
    let used = st.seam.quota_use(&scope, QuotaAsk::Wait).await;
    Ok(Json(quota(
        of.name,
        own,
        &defaults(&st).await?,
        used.ok().map(shown),
    )))
}

/// A change of a record of limits.
struct Write {
    key: Key,
    /// The id of the organization; none for the defaults.
    of: Option<Uuid>,
    /// What else it is on.
    more: Vec<Condition>,
    /// `None`: the record goes.
    asked: Option<PutQuotaRequest>,
}

impl Write {
    /// Makes it, on the condition that the record is the one that the etag is of. The record as it is then.
    async fn made(self, st: &AppState, by: &Authorized) -> Result<Record, ApiError> {
        let Self {
            key,
            of,
            more: mut conditions,
            asked,
        } = self;
        let (set, write) = match asked {
            None => (None, Operation::Delete { key: key.clone() }),
            Some(PutQuotaRequest { limits, etag }) => {
                let key = key.clone();
                conditions.push(match etag_position(st.cluster, &etag)? {
                    0 => Condition::Absent { key: key.clone() },
                    revision => Condition::Revision {
                        key: key.clone(),
                        revision,
                    },
                });
                let (v, by, time) = (stored::VERSION, by.principal().author(), now());
                let value = serde_json::to_vec(&Limits {
                    v,
                    of,
                    limits,
                    by,
                    time,
                })?;
                (Some((limits, time)), Operation::Put { key, value })
            }
        };
        let done = by.transact(Transaction::new(conditions, vec![write])).await;
        let (limits, time) = set.unzip();
        log(by, &key, limits, &done);
        let at = done.map_err(|e| match e {
            StoreError::ConditionFailed { .. } => ApiError::Aborted(
                "the limits or the organization changed: read them again and retry".into(),
            ),
            e => e.into(),
        })?;
        Ok(Record {
            limits: Some(limits.unwrap_or_default()),
            etag: etag(st.cluster, if limits.is_some() { at } else { 0 }),
            time,
        })
    }
}

/// Logs a change of the limits at `key`.
fn log(by: &Authorized, key: &Key, limits: Option<QuotaLimits>, done: &Result<u64, StoreError>) {
    let (key, by_name) = (key.as_str(), by.principal().name());
    let limits = limits.map(|l| serde_json::to_string(&l).unwrap_or_default());
    match done {
        Ok(_) => tracing::info!(key, limits, %by_name, "the limits of a quota were set"),
        Err(e) if changed_nothing(e) => {}
        Err(_) => {
            tracing::warn!(key, limits, %by_name, "the limits of a quota are not known to be set")
        }
    }
}

fn default_quota(defaults: Record) -> DefaultQuota {
    let unreadable = defaults.limits.is_none();
    DefaultQuota {
        in_force: in_force([&defaults]),
        limits: defaults.limits.unwrap_or_default(),
        etag: defaults.etag,
        update_time: defaults.time,
        unreadable,
    }
}

/// The limits of an organization that has none of its own.
pub async fn get_settings(State(st): State<AppState>) -> Result<Json<DefaultQuota>, ApiError> {
    Ok(Json(default_quota(defaults(&st).await?)))
}

/// Replaces them, on the condition that they are those the etag is of.
pub async fn put_settings(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    b: Body<PutQuotaRequest>,
) -> Result<Json<DefaultQuota>, ApiError> {
    let asked = body(b)?;
    let write = Write {
        key: stored::defaults_key().map_err(internal)?,
        of: None,
        more: Vec::new(),
        asked: Some(asked),
    };
    let made = in_own_task(async move { write.made(&st, &by).await }).await?;
    Ok(Json(default_quota(made)))
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::testing;

    /// A count that is not there now leaves the use out; any other failure is an answer of its own.
    #[test]
    fn only_a_count_that_is_not_there_leaves_the_use_out() {
        let used = known(Ok(QuotaUse::default())).unwrap();
        assert_eq!(used, Some(QuotaUsage::default()));
        let gone = OpError::Store(StoreError::Unavailable);
        assert_eq!(known(Err(gone)).unwrap(), None);
        assert!(known(Err(OpError::Invalid("x".into()))).is_err());
    }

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
            let usages = usages(&st, names.clone(), within).await.unwrap();
            assert!(usages.iter().all(|(_, u)| *u == usage), "{usages:?}");
            let listed: Vec<_> = usages.into_iter().map(|(org, _)| org).collect();
            assert_eq!(listed, names);
        };
        listed(Duration::ZERO, None).await;
        listed(PAGE_WITHIN, Some(QuotaUsage::default())).await;
        store.shutdown().await.unwrap();
    }
}
