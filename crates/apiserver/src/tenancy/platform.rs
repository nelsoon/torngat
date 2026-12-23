//! The platform's own organization, [`SYSTEM_ORGANIZATION`] (#553; owner's decisions Q711 b, Q713 a,
//! Q723 a): the operators' own projects. `init` and `restore` make it, and a leader that finds a
//! cluster without it ([`ensure_while_leading`]). It is empty and nobody has a role in it. Beside
//! that it is an organization like any other but for two things ([`refuse_for_the_platform_s`]): it
//! is not deleted, and it has no identity provider of its own, as its people are the platform's.

use std::collections::BTreeMap;
use std::time::Duration;

use torngat_api::tenancy::{
    Organization, OrganizationSpec, OrganizationStatus, SYSTEM_ORGANIZATION, State as Life,
};
use torngat_api::{Name, Scope};
use torngat_store::{Kv, StoreError, Transaction};
use uuid::Uuid;

use super::{path, read_state, record_key, state_key, write_of_new};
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
    /// What is stored under its name cannot be used, or says that it is being deleted or gone, which
    /// nothing here writes: left as it is, and logged.
    Damaged,
}

/// Makes the platform's own organization where there is none: its record and its state key in one
/// write, on the condition that neither is there. Safe to repeat, and from two replicas at once.
/// `Err`: the store did not do it.
pub async fn ensure_platform_organization(kv: &impl Kv) -> Result<PlatformOrganization, ApiError> {
    let org = Name::new(SYSTEM_ORGANIZATION).map_err(|e| ApiError::Internal(e.to_string()))?;
    let of = Scope::Organization { org: org.clone() };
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
    let why = match (state.map(|v| read_state(&of, &v)), record) {
        (Some(Ok(state)), _) if state.state != Life::Active => {
            "its state key says that it is being deleted, or gone"
        }
        (Some(Ok(state)), Some(v)) => match serde_json::from_slice::<Organization>(&v.value) {
            Ok(o) if o.metadata.uid == state.uid => return Ok(PlatformOrganization::There),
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
/// `every`: for a cluster set up before there was one. Ends once it is known what is there: no
/// delete of it is taken, so once is enough.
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
    use torngat_store::{Precondition, Store};

    use super::PlatformOrganization::{Damaged, Made, There};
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

    /// One of the two missing, unreadable, another object's, being deleted or gone: nothing is
    /// written, and nothing fails.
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
            ("deleting", says(uid, Life::Deleting(at)), Some(&record)),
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
