//! What a decision reads of a guest's own organization (#559): a person of one organization with a
//! session at another, a visit ([`crate::auth`]'s `visit`), or a service account of one that acts as an
//! account of another. It is read in one view with everything that is read of the organization they
//! visit, so that nothing which ended there lets them in here.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use torngat_api::tenancy::State as Life;
use torngat_api::{Name, Scope};
use torngat_iam::{
    AccountKeyRecord, Outside, Owner, Provider, ServiceVisit, StoredSession, session_path,
};
use torngat_pki::SessionId;
use torngat_seam::holds::Hold;
use torngat_store::{Key, Versioned};
use uuid::Uuid;

use super::{Stamp, frozen_by};
use crate::ApiError;
use crate::auth::{due, is_from};
use crate::freezes;
use crate::handlers::{now, store_key};
use crate::identity_providers::whole_record;
use crate::outside::{agreed_since, both};
use crate::service_accounts::fingerprint_key;
use crate::tenancy::delete::freeze_key;
use crate::tenancy::{read_state, state_key};
use crate::trusts::{says_so, says_so_at};

/// What was checked of a caller, for the decision about them to look at again: the record that says who
/// they are, and of a guest what that rests on in their own organization.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CheckedBy<'a> {
    pub(crate) record: Option<&'a Stamp>,
    pub(crate) visitor: Option<&'a Arc<Visitor>>,
}

impl<'a> From<Option<&'a Stamp>> for CheckedBy<'a> {
    fn from(record: Option<&'a Stamp>) -> Self {
        let visitor = None;
        Self { record, visitor }
    }
}

/// A guest, as their visit's record says.
pub(crate) struct Visitor {
    /// The organization that they are of.
    pub(crate) home: Name,
    pub(crate) home_uid: Uuid,
    /// The one that they visit.
    pub(crate) at: Name,
    pub(crate) at_uid: Uuid,
    /// The revision of the visit's record: what the two organizations agreed later is not what let it in.
    pub(crate) revision: u64,
    pub(crate) by: By,
}

/// What a visit rests on beside the two organizations and what they agreed.
pub(crate) enum By {
    Person {
        /// The session at home that the visit was made of.
        session: SessionId,
        provider: Name,
        provider_uid: Uuid,
        provider_generation: u64,
    },
    /// A service account, by its key.
    Service {
        visit: ServiceVisit,
        /// The caller's address, as the connection has it.
        address: Option<IpAddr>,
    },
}

/// How many keys are read for every guest, before those of [`By::keys`].
const OF_BOTH: usize = 4;

/// What was found of a guest's own organization.
pub(crate) struct AtHome {
    /// Whether all that the visit rests on is as it must be.
    pub(crate) holds: bool,
    /// What a write by the guest needs unchanged: the state key of their organization, and a person's
    /// session there. Whoever changes a provider, an agreement, a freeze, an account, a key or where an
    /// account may act puts that state key again. The account that a service acts as is of the
    /// organization it visits, whose state key is in the proof as for anybody.
    pub(crate) stamps: Vec<Stamp>,
    /// The freeze of their organization, with its record if that can be read.
    pub(crate) freeze: Option<(Scope, Option<Hold>)>,
    /// For the facts of the decision, which take it. `None` where `holds` is false.
    pub(super) outside: Option<Outside>,
}

/// The keys of what is read for a guest, in this order: their organization's state and freeze, what each
/// organization says of the other, the visited one first, and those of [`By::keys`].
pub(super) struct Keys {
    of: Arc<Visitor>,
    keys: Vec<Key>,
}

impl Keys {
    pub(super) fn new(of: &Arc<Visitor>) -> Result<Self, ApiError> {
        let home = of.scope();
        let [lets_in, lets_out] = both(&of.at, &of.home)?;
        let mut keys = vec![state_key(&home)?, freeze_key(&home)?, lets_in, lets_out];
        keys.extend(of.by.keys(&of.home)?);
        let of = of.clone();
        Ok(Self { of, keys })
    }

    pub(super) fn all(&self) -> &[Key] {
        &self.keys
    }

    /// Takes what was read of these keys off the end of `values`, or gives the key whose value refuses
    /// the decision. A session, an agreement or a record of a service that cannot be read is none, as
    /// everywhere: nobody is let in by it.
    pub(super) fn found(self, values: &mut Vec<Option<Versioned>>) -> Result<AtHome, Key> {
        let Self { of, keys } = self;
        let mut read = values.split_off(values.len().saturating_sub(keys.len()));
        read.resize_with(keys.len(), || None);
        let rests_on = match of.by {
            By::Person { .. } => &[0, OF_BOTH][..],
            By::Service { .. } => &[0],
        };
        let stamps = rests_on.iter().map(|at| Stamp {
            key: keys[*at].clone(),
            revision: read[*at].as_ref().map(|v| v.revision),
        });
        let stamps = stamps.collect();
        let mut read = read.into_iter();
        let mut next = || read.next().flatten();
        let (state, freeze, lets_in, lets_out) = (next(), next(), next(), next());

        let home = of.scope();
        let state = state.map(|v| read_state(&home, &v)).transpose();
        let state = state.map_err(|_| keys[0].clone())?;
        let is_there = state.is_some_and(|s| s.uid == of.home_uid && s.state == Life::Active);
        let since = agreed_since((&of.at, lets_in.as_ref()), (&of.home, lets_out.as_ref()));
        let is_agreed = since.is_some_and(|since| since < of.revision);
        let providers = match &of.by {
            By::Person { .. } => {
                let (session, provider) = (next(), next());
                let provider = of.provider(session.as_ref(), provider.as_ref());
                provider.map_err(|Unreadable| keys[OF_BOTH + 1].clone())?
            }
            By::Service { visit, address } => {
                let (key, allowed, account) = (next(), next(), next());
                let holds = says_so(visit, allowed.as_ref(), account.as_ref())
                    && is_good(visit, key.as_ref(), *address);
                holds.then(Vec::new)
            }
        };

        let freeze = freeze.map(|v| (home, freezes::read(&v)));
        let providers = providers.filter(|_| is_there && is_agreed);
        let outside = providers.map(|providers| Outside {
            name: of.home.clone(),
            uid: of.home_uid,
            providers,
            frozen: frozen_by(freeze.as_slice()),
        });
        Ok(AtHome {
            holds: outside.is_some(),
            stamps,
            freeze,
            outside,
        })
    }
}

impl By {
    /// Of a person of `home` their session there and their provider's record; of a service its key's
    /// record, what `home` says of it, and the account that it acts as.
    fn keys(&self, home: &Name) -> Result<Vec<Key>, ApiError> {
        match self {
            Self::Person {
                session, provider, ..
            } => {
                let (keyspace, session) = session_path(home, session);
                let (org, name) = (home.as_str(), provider.as_str());
                Ok(vec![
                    store_key(keyspace, &session)?,
                    store_key("iam", &["orgs", org, "providers", name])?,
                ])
            }
            Self::Service { visit, .. } => {
                let [allowed, account] = says_so_at(visit)?;
                Ok(vec![fingerprint_key(home, &visit.key)?, allowed, account])
            }
        }
    }
}

/// The record of a guest's provider cannot be read.
struct Unreadable;

/// Whether the service of `visit` may still use its key, whose record is `key`, and from this address.
fn is_good(visit: &ServiceVisit, key: Option<&Versioned>, address: Option<IpAddr>) -> bool {
    let key = key.and_then(|v| AccountKeyRecord::decode(&v.value));
    let (Some(key), Some(by)) = (key, &visit.account.acting_for) else {
        return false;
    };
    let is_its = (key.organization_uid, key.account_uid) == (by.organization_uid, by.account_uid);
    if !is_its || key.disabled || key.expire_time <= now() {
        return false;
    }
    let is_from_there = is_from(address, [key.usable_from.as_ref()]);
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if !is_from_there && due(&LAST) {
        tracing::warn!(org = %by.organization, account = %key.account_uid, key = %key.key, ?address,
            "a service account's session at another organization was used from an address that its key \
             does not work from");
    }
    is_from_there
}

/// Not what the visit rests on; of [`AtHome`] only whether it holds.
impl fmt::Debug for Visitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Visitor")
            .field("home", &self.home)
            .field("at", &self.at)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for AtHome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AtHome").field(&self.holds).finish()
    }
}

impl Visitor {
    fn scope(&self) -> Scope {
        let org = self.home.clone();
        Scope::Organization { org }
    }

    /// The provider that vouches for a person whose session at home, stored in `session`, goes on. `None`:
    /// that is over, or the provider has other settings than the visit was made under, or is gone.
    fn provider(
        &self,
        session: Option<&Versioned>,
        provider: Option<&Versioned>,
    ) -> Result<Option<Vec<Provider>>, Unreadable> {
        let By::Person {
            session: id,
            provider: name,
            provider_uid,
            provider_generation,
        } = &self.by
        else {
            return Ok(None);
        };
        let Some(provider) = provider else {
            return Ok(None);
        };
        let provider = whole_record(&self.scope(), name.as_str(), &provider.value);
        let provider = provider.ok_or(Unreadable)?;
        // The key's holder is the visit's own, so it is the same person's.
        let owner = Owner::Organization(self.home_uid);
        let session = session.and_then(|v| StoredSession::decode(owner, id, &v.value).ok());
        let is_signed_in = session.is_some_and(|s| !s.ended(now()));
        let uid = provider.metadata.uid;
        let is_as_it_was =
            (uid, provider.metadata.generation) == (*provider_uid, *provider_generation);
        let disabled = provider.spec.disabled;
        let vouches = is_signed_in && is_as_it_was;
        Ok(vouches.then(|| vec![Provider { uid, disabled }]))
    }
}
