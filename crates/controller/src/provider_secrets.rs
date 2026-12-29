//! `Provider.SealSecret` and `Provider.OpenSecret` (#558, owner's decision Q829 a): the client secret
//! of an organization's identity provider, sealed under the platform key and given back for one request
//! to that provider.
//!
//! The customers' program asks both. Taken over, it can have the secret of every provider, one logged
//! call at a time: it can write a provider's record as it was when the secret was set. It can also set
//! one of its own, for any organization's provider and in any name (`by`), and put an older sealed secret
//! of the same provider back; without asking here it can make no record that opens.

use std::sync::Arc;

use time::OffsetDateTime;
use torngat_api::identity::IdentityProvider;
use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_api::{Name, Scope};
use torngat_keys::{PlatformKey, Purpose, Text};
use torngat_members::proved::{self, PutError};
use torngat_seam::provider_secret::{self, ProviderSecretRecord};
use torngat_seam::{
    OpError, OpFuture, Proof, ProviderAt, ProviderSecretOperations, record, tenancy_state_key,
};
use torngat_store::{Condition, Key, Store};
use uuid::Uuid;

use crate::keys;

/// What [`crate::Controller::new`] gives its handle.
#[derive(Debug)]
pub struct ProviderSecrets {
    store: Store,
    platform_key: Arc<PlatformKey>,
}

impl ProviderSecrets {
    pub fn new(store: Store, platform_key: Arc<PlatformKey>) -> Self {
        Self {
            store,
            platform_key,
        }
    }
}

impl ProviderSecretOperations for ProviderSecrets {
    fn seal_provider_secret(
        &self,
        at: ProviderAt,
        secret: Arc<Text>,
        by: String,
        proof: Proof,
    ) -> OpFuture<'_, ()> {
        Box::pin(async move { self.seal(&at, &secret, by, &proof).await })
    }

    fn open_provider_secret(&self, at: ProviderAt) -> OpFuture<'_, Text> {
        Box::pin(async move {
            let opened = self.open(&at).await;
            let ProviderAt {
                organization: org,
                provider,
                ..
            } = &at;
            match &opened {
                Ok(_) => tracing::info!(%org, %provider, "a provider's client secret was given"),
                Err(e) => {
                    tracing::warn!(%org, %provider, error = %e, "a provider's client secret was refused");
                }
            }
            opened
        })
    }
}

/// The provider asked about and its organization, as the store has them.
struct Found {
    provider: IdentityProvider,
    organization: Uuid,
    /// That both are still so.
    as_read: [Condition; 2],
}

impl Found {
    fn secret_key(&self, org: &Name) -> Result<Key, OpError> {
        Ok(provider_secret::key(org, self.provider.metadata.uid)?)
    }
}

impl ProviderSecrets {
    async fn find(&self, at: &ProviderAt) -> Result<Found, OpError> {
        let (org, name) = (&at.organization, &at.provider);
        let scope = Scope::Organization { org: org.clone() };
        let state_key = tenancy_state_key(&scope)?;
        let state = self.store.get(&state_key).await?;
        let state = state.ok_or_else(|| OpError::NotFound(format!("no organization {org}")))?;
        let read = StateKey::decode(TenancyKind::Organization, &state.value);
        let read = read.map_err(|e| OpError::Internal(format!("organization {org}: {e}")))?;
        if read.state != State::Active {
            return Err(OpError::Refused(format!(
                "organization {org} is deleted, or is being deleted"
            )));
        }
        let key = keys::provider(org, name)?;
        let what = format!("identity provider {name} of {org}");
        let stored = self.store.get(&key).await?;
        let stored = stored.ok_or_else(|| OpError::NotFound(format!("no {what}")))?;
        if stored.revision != at.revision {
            return Err(OpError::Conflict(format!("{what} changed: read it again")));
        }
        let provider = record::identity_provider(&scope, name.as_str(), &stored.value);
        let provider =
            provider.ok_or_else(|| OpError::Internal(format!("{what}: its record is damaged")))?;
        let as_read = [(state_key, state.revision), (key, stored.revision)]
            .map(|(key, revision)| Condition::Revision { key, revision });
        Ok(Found {
            provider,
            organization: read.uid,
            as_read,
        })
    }

    async fn seal(
        &self,
        at: &ProviderAt,
        secret: &Text,
        by: String,
        proof: &Proof,
    ) -> Result<(), OpError> {
        let found = self.find(at).await?;
        let binding = provider_secret::binding(&found.provider.spec).ok_or_else(|| {
            OpError::Refused(format!(
                "identity provider {} has no web_client_id: a client secret is that client's",
                at.provider
            ))
        })?;
        let sealed = self
            .platform_key
            .key()
            .seal(secret, purpose(&found, &binding))
            .map_err(|e| OpError::Internal(e.to_string()))?;
        let record = ProviderSecretRecord::new(
            self.platform_key.id(),
            sealed,
            &binding,
            OffsetDateTime::now_utc(),
            by.clone(),
        );
        let key = found.secret_key(&at.organization)?;
        let before = self.store.get(&key).await?.map(|v| v.revision);
        let record = serde_json::to_vec(&record)?;
        // A transaction has a key once among its conditions. One that the proof has at another revision
        // moved since.
        let mut conditions = Vec::from(found.as_read);
        for proved in proof.conditions() {
            match conditions.iter().find(|own| own.key() == proved.key()) {
                Some(own) if own != proved => return Err(OpError::ProofMoved),
                Some(_) => {}
                None => conditions.push(proved.clone()),
            }
        }
        match proved::put(&self.store, key, record, before, &conditions).await {
            Ok(()) => {
                let (org, provider) = (&at.organization, &at.provider);
                tracing::info!(%org, %provider, by, "a provider's client secret was sealed");
                Ok(())
            }
            // Decided again, the request is told what changed, and the next try finds the provider at the
            // revision that it has then: each write of one moves that, also a stop sent again, which leaves
            // the organization's state key as it is.
            Err(PutError::ProofMoved) => Err(OpError::ProofMoved),
            Err(PutError::Changed) => Err(OpError::Conflict(format!(
                "another client secret of identity provider {} was set or removed at the same time",
                at.provider
            ))),
            Err(PutError::Store(e)) => Err(e.into()),
        }
    }

    async fn open(&self, at: &ProviderAt) -> Result<Text, OpError> {
        let found = self.find(at).await?;
        let refused = |why: &str| {
            let provider = &at.provider;
            OpError::Refused(format!("identity provider {provider} {why}"))
        };
        if found.provider.spec.disabled {
            return Err(refused("is disabled"));
        }
        let stored = self.store.get(&found.secret_key(&at.organization)?).await?;
        let stored = stored.ok_or_else(|| {
            OpError::NotFound(format!(
                "identity provider {} has no client secret",
                at.provider
            ))
        })?;
        let damaged = || OpError::Internal("the record of a client secret is damaged".into());
        let record = ProviderSecretRecord::decode(&stored.value).ok_or_else(damaged)?;
        if record.platform_key != self.platform_key.id() {
            return Err(OpError::Internal(
                "a client secret needs another platform key: set it again".into(),
            ));
        }
        // By the provider as it is now: what the record says of itself opens nothing.
        let binding = provider_secret::binding(&found.provider.spec);
        let opened = binding.and_then(|binding| {
            let key = self.platform_key.key();
            key.open(&record.sealed, purpose(&found, &binding)).ok()
        });
        opened.ok_or_else(|| {
            if record.is_for(&found.provider.spec) {
                damaged()
            } else {
                refused("changed since its client secret was set: set it again")
            }
        })
    }
}

fn purpose<'a>(found: &Found, binding: &'a torngat_keys::ProviderBinding) -> Purpose<'a> {
    Purpose::ProviderSecret {
        organization: found.organization,
        provider: found.provider.metadata.uid,
        binding,
    }
}
