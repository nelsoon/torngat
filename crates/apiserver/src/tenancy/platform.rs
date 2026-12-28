//! The platform's own organization, [`SYSTEM_ORGANIZATION`] (#553; owner's decisions Q711 b, Q713 a,
//! Q723 a): the operators' own projects. `init` and `restore` make it, and a leader that finds a
//! cluster without it ([`ensure_while_leading`]). It is empty and nobody has a role in it. Beside
//! that it is an organization like any other but for two things ([`refuse_for_the_platform_s`]): it
//! is not deleted, and it has no identity provider of its own, as its people are the platform's.

use std::collections::BTreeMap;
use std::time::Duration;

use torngat_api::iam::Node;
use torngat_api::tenancy::{
    Organization, OrganizationSpec, OrganizationStatus, SYSTEM_ORGANIZATION, State as Life,
};
use torngat_api::{Name, Scope};
use torngat_store::{Condition, Kv, StoreError, Transaction};
use uuid::Uuid;

use super::delete::state_as;
use super::{changed, path, read_state, record_key, state_key, write_of_new};
use crate::ApiError;
use crate::crud::{Input, new_object};

/// How often a leader looks again while the store does not answer, and every other replica whether
/// it leads.
pub const LOOK_EVERY: Duration = Duration::from_secs(5);

/// What [`ensure_platform_organization`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformOrganization {
    Made,
    There,
    /// It was marked for deletion and is active again.
    PutBack,
    /// What is stored under its name cannot be used, or says that it is gone: left as it is, and
    /// logged.
    Damaged,
}

/// Makes the platform's own organization where there is none: its record and its state key in one
/// write, on the condition that neither is there. Safe to repeat, and from two replicas at once.
/// `Err`: the store did not do it, or it changed meanwhile.
///
/// A controller of a release that does not refuse it can mark it for deletion. Whole, it is made
/// active again, on the condition that its state key is still the one read: a delete that goes on
/// from its mark then fails. One that ended has no way back: the name of a deleted organization is
/// never given again.
pub async fn ensure_platform_organization(kv: &impl Kv) -> Result<PlatformOrganization, ApiError> {
    let org = Name::new(SYSTEM_ORGANIZATION).map_err(|e| ApiError::Internal(e.to_string()))?;
    let of = Node::Organization { org: org.clone() };
    let (key, skey) = (record_key(&of)?, state_key(&of)?);
    if kv.get(&skey).await?.is_none() {
        let input = Input {
            labels: BTreeMap::new(),
            spec: OrganizationSpec::default(),
        };
        let status = OrganizationStatus::default();
        let new: Organization = new_object((Scope::Platform, org, Uuid::now_v7()), input, status)?;
        let (conditions, writes) = write_of_new(&of, &new)?;
        match kv.transact(Transaction::new(conditions, writes)).await {
            Ok(_) => {
                tracing::info!(object = %path(&of), uid = %new.metadata.uid,
                    "the platform's own organization is made");
                return Ok(PlatformOrganization::Made);
            }
            // Made meanwhile, or its record is there without a state key.
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    // The state key first: the two are made together, so its record is there when it is.
    let (state, record) = (kv.get(&skey).await?, kv.get(&key).await?);
    let revision = state.as_ref().map_or(0, |v| v.revision);
    let why = match (state.map(|v| read_state(&of, &v)), record) {
        (Some(Ok(state)), _) if matches!(state.state, Life::Gone(_)) => "it is deleted",
        (Some(Ok(state)), Some(v)) => match serde_json::from_slice::<Organization>(&v.value) {
            Ok(o) if o.metadata.uid == state.uid => {
                if state.state == Life::Active {
                    return Ok(PlatformOrganization::There);
                }
                let marked = vec![Condition::Revision {
                    key: skey,
                    revision,
                }];
                let active = vec![state_as(&of, state.uid, Life::Active)?];
                return match kv.transact(Transaction::new(marked, active)).await {
                    Ok(_) => {
                        tracing::warn!(object = %path(&of), uid = %state.uid,
                            "the platform's own organization was marked for deletion: active again");
                        Ok(PlatformOrganization::PutBack)
                    }
                    Err(StoreError::ConditionFailed { .. }) => Err(changed(&of)),
                    Err(e) => Err(e.into()),
                };
            }
            Ok(_) => "its state key is another object's",
            Err(_) => "its record does not decode",
        },
        (Some(Err(_)), _) => "its state key cannot be read",
        (Some(Ok(_)), None) => "it has a state key and no record",
        (None, _) => "it has a record and no state key",
    };
    tracing::error!(object = %path(&of), error = why,
        "the platform's own organization cannot be used: it is left as it is");
    Ok(PlatformOrganization::Damaged)
}

/// [`ensure_platform_organization`] on `kv` once this replica leads (`leads`), looked at every
/// `every`: for a cluster set up before there was one. Ends once it is known what is there, as no
/// delete of it is taken. While controllers are updated one can be: the lead goes to one that does
/// not refuse it and marks it, and comes back here, where nobody looks again until the next start.
pub async fn ensure_while_leading(
    kv: &impl Kv,
    leads: impl Fn() -> bool,
    every: Duration,
) -> PlatformOrganization {
    loop {
        if leads() {
            match ensure_platform_organization(kv).await {
                Ok(found) => return found,
                Err(e) => tracing::warn!(error = %e,
                    "the platform's own organization is not known to be there: tried again"),
            }
        }
        tokio::time::sleep(every).await;
    }
}

/// Refuses for the platform's own organization what no other organization is refused: `why`.
pub(crate) fn refuse_for_the_platform_s(org: &Name, why: &str) -> Result<(), ApiError> {
    if org.as_str() == SYSTEM_ORGANIZATION {
        let why = format!("orgs/{org} is the platform's own organization: {why}");
        return Err(ApiError::FailedPrecondition(why));
    }
    Ok(())
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use tempfile::TempDir;
    use torngat_api::tenancy::StateKey;
    use torngat_seam::OpError;
    use torngat_store::{Precondition, Store};

    use super::PlatformOrganization::{Damaged, Made, PutBack, There};
    use super::*;

    async fn store(dir: &TempDir) -> Store {
        crate::testing::open_store(dir.path()).await
    }

    fn of() -> Scope {
        let org = Name::new(SYSTEM_ORGANIZATION).unwrap();
        Scope::Organization { org }
    }

    /// Made once, its record with its state key, with nothing else; found from then on, also by
    /// replicas that look at the same time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_platform_organization_is_made_once() {
        let dir = TempDir::new().unwrap();
        let store = store(&dir).await;
        let look = || ensure_platform_organization(&store);
        let mut found: Vec<_> = tokio::try_join!(look(), look(), look(), look())
            .map(|(a, b, c, d)| vec![a, b, c, d])
            .unwrap();
        found.sort_by_key(|f| *f == There);
        assert_eq!(found, [Made, There, There, There]);
        let stored = store.export().await.unwrap();
        let tenancy: Vec<_> = stored
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !k.starts_with("platform/"))
            .collect();
        assert_eq!(
            tenancy,
            [
                "tenancy/organizations/system",
                "tenancy/state/organizations/system"
            ]
        );
        assert_eq!(look().await.unwrap(), There);
        assert_eq!(store.export().await.unwrap(), stored);
        store.shutdown().await.unwrap();
    }

    /// One of the two missing, unreadable, another object's, or gone; marked for deletion and not
    /// whole: nothing is written, and nothing fails.
    #[tokio::test]
    async fn a_damaged_platform_organization_is_left_as_it_is() {
        let dir = TempDir::new().unwrap();
        let store = store(&dir).await;
        assert_eq!(ensure_platform_organization(&store).await.unwrap(), Made);
        let (key, skey) = (record_key(&of()).unwrap(), state_key(&of()).unwrap());
        let record = store.get(&key).await.unwrap().unwrap().value;
        let state = store.get(&skey).await.unwrap().unwrap().value;
        let uid = read_state(&of(), &store.get(&skey).await.unwrap().unwrap())
            .unwrap()
            .uid;
        let at = time::OffsetDateTime::now_utc();
        let says = |uid, state| Some(StateKey { uid, state }.encode().unwrap());
        for (what, state, record) in [
            (
                "deleting, another",
                says(Uuid::now_v7(), Life::Deleting(at)),
                Some(&record),
            ),
            (
                "deleting, unreadable",
                says(uid, Life::Deleting(at)),
                Some(&b"{}".to_vec()),
            ),
            ("deleting, no record", says(uid, Life::Deleting(at)), None),
            ("gone", says(uid, Life::Gone(at)), None),
            ("another", says(Uuid::now_v7(), Life::Active), Some(&record)),
            ("unreadable", Some(b"{}".to_vec()), Some(&record)),
            ("no state key", None, Some(&record)),
            ("no record", Some(state.clone()), None),
            (
                "a record of nothing",
                Some(state.clone()),
                Some(&b"{}".to_vec()),
            ),
        ] {
            for (key, value) in [(&skey, state), (&key, record.cloned())] {
                store.delete(key.clone(), Precondition::None).await.unwrap();
                if let Some(value) = value {
                    let put = store.put(key.clone(), value, Precondition::None);
                    put.await.unwrap();
                }
            }
            let before = store.export().await.unwrap();
            let found = ensure_platform_organization(&store).await.unwrap();
            assert_eq!(found, Damaged, "{what}");
            assert_eq!(store.export().await.unwrap(), before, "{what}");
        }
        store.shutdown().await.unwrap();
    }

    /// Marked for deletion by a controller that does not refuse it: active again, as it was. The
    /// delete that marked it goes on, and ends nothing.
    #[tokio::test]
    async fn a_platform_organization_marked_for_deletion_is_put_back() {
        let dir = TempDir::new().unwrap();
        let store = store(&dir).await;
        assert_eq!(ensure_platform_organization(&store).await.unwrap(), Made);
        // Without the revisions, which each write moves.
        let stored = async || {
            let rows = store.export().await.unwrap().into_iter();
            rows.map(|(k, v)| (k, v.value)).collect::<Vec<_>>()
        };
        let whole = stored().await;
        let skey = state_key(&of()).unwrap();
        let state = store.get(&skey).await.unwrap().unwrap();
        let uid = read_state(&of(), &state).unwrap().uid;
        let at = time::OffsetDateTime::now_utc();
        let mark = StateKey {
            uid,
            state: Life::Deleting(at),
        };
        let mark = store.put(skey, mark.encode().unwrap(), Precondition::None);
        let marked = mark.await.unwrap();
        assert_eq!(ensure_platform_organization(&store).await.unwrap(), PutBack);
        assert_eq!(stored().await, whole);
        let st = crate::testing::state(&store, dir.path());
        let by = crate::auth::proof::let_in(&st, &Scope::Platform).await;
        let by = by.unwrap().finishing();
        let ended = crate::tenancy::delete::end(&st, &by, &(&of()).into(), uid, marked).await;
        let failed = matches!(ended, Ok(Err(OpError::Conflict(_))));
        assert!(failed, "the old delete ended it");
        assert_eq!(stored().await, whole);
        assert_eq!(ensure_platform_organization(&store).await.unwrap(), There);
        store.shutdown().await.unwrap();
    }

    /// A cluster set up before there was one gets it from its leader, and from no other replica.
    #[tokio::test]
    async fn a_leader_makes_the_platform_organization_a_cluster_lacks() {
        let dir = TempDir::new().unwrap();
        let store = store(&dir).await;
        let leads = std::sync::atomic::AtomicBool::new(false);
        let every = Duration::from_millis(20);
        let looking = ensure_while_leading(
            &store,
            || leads.load(std::sync::atomic::Ordering::Relaxed),
            every,
        );
        tokio::pin!(looking);
        let early = tokio::time::timeout(Duration::from_millis(300), &mut looking).await;
        assert!(early.is_err());
        assert!(
            store
                .get(&state_key(&of()).unwrap())
                .await
                .unwrap()
                .is_none()
        );
        leads.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(looking.await, Made);
        assert_eq!(ensure_while_leading(&store, || true, every).await, There);
        store.shutdown().await.unwrap();
    }
}
