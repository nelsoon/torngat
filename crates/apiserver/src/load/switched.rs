//! What a decision reads of a guest's own organization (#559): a person of one organization with a
//! session at another, a switch ([`crate::auth`]'s `switch`), or a service account of one that acts as an
//! account of another. It is read in one view with everything that is read of the organization they
//! switch, so that nothing which ended there lets them in here.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use torngat_api::identity::IdentityProvider;
use torngat_api::tenancy::State as Life;
use torngat_api::{Name, Scope};
use torngat_iam::{
    AccountKeyRecord, AccountRecord, Impersonation, Outside, Owner, Provider, StoredSession,
    session_path,
};
use torngat_pki::SessionId;
use torngat_seam::holds::Hold;
use torngat_store::{Key, Versioned};
use uuid::Uuid;

use super::{Stamp, suspended_by};
use crate::ApiError;
use crate::auth::{due, is_from};
use crate::external::{agreed_since, both};
use crate::handlers::{now, store_key};
use crate::identity_providers::whole_record;
use crate::local_users::{self, Found};
use crate::service_accounts::fingerprint_key;
use crate::suspensions;
use crate::tenancy::delete::suspension_key;
use crate::tenancy::{read_state, state_key};
use crate::trusts::{says_so, says_so_at};

/// What was checked of a caller, for the decision about them to look at again: the record that says who
/// they are, and of a guest what that rests on in their own organization.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CheckedBy<'a> {
    pub(crate) record: Option<&'a Stamp>,
    pub(crate) guest: Option<&'a Arc<Guest>>,
}

impl<'a> From<Option<&'a Stamp>> for CheckedBy<'a> {
    fn from(record: Option<&'a Stamp>) -> Self {
        let guest = None;
        Self { record, guest }
    }
}

/// A guest, as their switch's record says.
pub(crate) struct Guest {
    /// The organization that they are of.
    pub(crate) home: Name,
    pub(crate) home_uid: Uuid,
    /// The one that they switch.
    pub(crate) at: Name,
    pub(crate) at_uid: Uuid,
    /// The revision of the switch's record: what the two organizations agreed later is not what let it in.
    pub(crate) revision: u64,
    pub(crate) by: By,
}

/// What a switch rests on beside the two organizations and what they agreed.
pub(crate) enum By {
    Person {
        /// The session at home that the switch was made of.
        session: SessionId,
        provider: Name,
        provider_uid: Uuid,
        /// The provider's, or the local user's.
        provider_generation: u64,
        /// The uid of the local user of their organization that they are.
        local: Option<Uuid>,
    },
    /// A service account, by its key.
    Service {
        switch: Impersonation,
        /// The caller's address, as the connection has it.
        address: Option<IpAddr>,
    },
}

/// How many keys are read for every guest, before those of [`By::keys`].
const OF_BOTH: usize = 4;

/// What was found of a guest's own organization.
pub(crate) struct AtHome {
    /// Whether all that the switch rests on is as it must be.
    pub(crate) holds: bool,
    /// What a write by the guest needs unchanged: the state key of their organization, and a person's
    /// session there. Whoever changes a provider, an agreement, a suspension, an account, a key or where an
    /// account may act puts that state key again. The account that a service acts as is of the
    /// organization it switches, whose state key is in the proof as for anybody.
    pub(crate) stamps: Vec<Stamp>,
    /// The suspension of their organization, with its record if that can be read.
    pub(crate) suspension: Option<(Scope, Option<Hold>)>,
    /// For the facts of the decision, which take it. `None` where `holds` is false.
    pub(super) outside: Option<Outside>,
}

/// The keys of what is read for a guest, in this order: their organization's state and suspension, what each
/// organization says of the other, the switched to one first, and those of [`By::keys`].
pub(super) struct Keys {
    of: Arc<Guest>,
    keys: Vec<Key>,
}

impl Keys {
    pub(super) fn new(of: &Arc<Guest>) -> Result<Self, ApiError> {
        let home = of.scope();
        let [inbound_access, outbound_access] = both(&of.at, &of.home)?;
        let mut keys = vec![
            state_key(&home)?,
            suspension_key(&home)?,
            inbound_access,
            outbound_access,
        ];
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
        let (state, suspension, inbound_access, outbound_access) = (next(), next(), next(), next());

        let home = of.scope();
        let state = state.map(|v| read_state(&home, &v)).transpose();
        let state = state.map_err(|_| keys[0].clone())?;
        let is_there = state.is_some_and(|s| s.uid == of.home_uid && s.state == Life::Active);
        let since = agreed_since(
            (&of.at, inbound_access.as_ref()),
            (&of.home, outbound_access.as_ref()),
        );
        let is_agreed = since.is_some_and(|since| since < of.revision);
        let providers = match &of.by {
            By::Person { .. } => {
                let (session, provider) = (next(), next());
                let provider = of.provider(session.as_ref(), provider.as_ref());
                provider.map_err(|Unreadable| keys[OF_BOTH + 1].clone())?
            }
            By::Service { switch, address } => {
                let (key, allowed, account) = (next(), next(), next());
                let there = says_so(switch, allowed.as_ref(), account.as_ref());
                let both = good_key(switch, key.as_ref()).zip(there);
                let both = both.filter(|(key, there)| work_from(*address, &of.home, key, there));
                both.map(|_| Vec::new())
            }
        };

        let suspension = suspension.map(|v| (home, suspensions::read(&v)));
        let providers = providers.filter(|_| is_there && is_agreed);
        let outside = providers.map(|providers| Outside {
            name: of.home.clone(),
            uid: of.home_uid,
            providers,
            suspended: suspended_by(suspension.as_slice()),
        });
        Ok(AtHome {
            holds: outside.is_some(),
            stamps,
            suspension,
            outside,
        })
    }
}

impl By {
    /// Of a person of `home` their session there and their provider's record, or a local user's own; of
    /// a service its key's record, what `home` says of it, and the account that it acts as.
    fn keys(&self, home: &Name) -> Result<Vec<Key>, ApiError> {
        match self {
            Self::Person {
                session,
                provider,
                local,
                ..
            } => {
                let (keyspace, session) = session_path(home, session);
                let (org, name) = (home.as_str(), provider.as_str());
                let vouches = match local {
                    Some(user) => local_users::user_key(home, *user)?,
                    None => store_key("iam", &["orgs", org, "providers", name])?,
                };
                Ok(vec![store_key(keyspace, &session)?, vouches])
            }
            Self::Service { switch, .. } => {
                let [allowed, account] = says_so_at(switch)?;
                Ok(vec![fingerprint_key(home, &switch.key)?, allowed, account])
            }
        }
    }
}

/// The record of a guest's provider cannot be read.
struct Unreadable;

/// The record of the key of `switch`, while it is one that its service may use.
fn good_key(switch: &Impersonation, key: Option<&Versioned>) -> Option<AccountKeyRecord> {
    let key = AccountKeyRecord::decode(&key?.value)?;
    let by = switch.account.acting_for.as_ref()?;
    let is_its = (key.organization_uid, key.account_uid) == (by.organization_uid, by.account_uid);
    (is_its && !key.disabled && key.expire_time > now()).then_some(key)
}

/// Whether `address` is one that both accounts work from: the service's own at `home`, by the record of its
/// key, and `there`, the one that it acts as. The log says which does not; the caller is not told.
fn work_from(
    address: Option<IpAddr>,
    home: &Name,
    key: &AccountKeyRecord,
    there: &AccountRecord,
) -> bool {
    static OWN: Mutex<Option<Instant>> = Mutex::new(None);
    static THERE: Mutex<Option<Instant>> = Mutex::new(None);
    for (from, not_of, last) in [
        (&key.usable_from, "its own account", &OWN),
        (&there.usable_from, "the account that it acts as", &THERE),
    ] {
        if is_from(address, [from.as_ref()]) {
            continue;
        }
        if due(last) {
            tracing::warn!(org = %home, account = %key.account_uid, key = %key.key,
                acts_as = %there.uid, ?address, not_of,
                "a service account's session at another organization was used from an address that an \
                 account does not work from");
        }
        return false;
    }
    true
}

/// Not what the switch rests on; of [`AtHome`] only whether it holds.
impl fmt::Debug for Guest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guest")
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

impl Guest {
    fn scope(&self) -> Scope {
        let org = self.home.clone();
        Scope::Organization { org }
    }

    /// The provider that vouches for a person whose session at home, stored in `session`, goes on. `None`:
    /// that is over, or the provider has other settings than the switch was made under, or is gone. Of a
    /// local user `provider` is their own record, and one that cannot be read lets them in no more.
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
            local,
        } = &self.by
        else {
            return Ok(None);
        };
        let Some(provider) = provider else {
            return Ok(None);
        };
        let (vouches, generation) = match local {
            Some(user) => {
                let user = Found::decode(self.home_uid, *user, Some(provider));
                (local_users::provider(self.home_uid), user.generation())
            }
            None => {
                let provider = whole_record(&self.scope(), name.as_str(), &provider.value);
                let IdentityProvider { metadata, spec, .. } = provider.ok_or(Unreadable)?;
                let (uid, disabled) = (metadata.uid, spec.disabled);
                (Provider { uid, disabled }, Some(metadata.generation))
            }
        };
        // The key's holder is the switch's own, so it is the same person's.
        let owner = Owner::Organization(self.home_uid);
        let session = session.and_then(|v| StoredSession::decode(owner, id, &v.value).ok());
        let is_signed_in = session.is_some_and(|s| !s.ended(now()));
        let is_as_it_was = (vouches.uid, generation) == (*provider_uid, Some(*provider_generation));
        Ok((is_signed_in && is_as_it_was).then(|| vec![vouches]))
    }
}
