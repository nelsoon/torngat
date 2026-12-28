//! What a decision reads of a guest's own organization (#559): a person of one organization with a
//! session at another, a visit ([`crate::auth`]'s `visit`). It is read in one view with everything that
//! is read of the organization they visit, so that nothing which ended there lets them in here.

use std::fmt;
use std::sync::Arc;

use torngat_api::tenancy::State as Life;
use torngat_api::{Name, Scope};
use torngat_iam::{Outside, Owner, Provider, StoredSession, session_path};
use torngat_pki::SessionId;
use torngat_seam::holds::Hold;
use torngat_store::{Key, Versioned};
use uuid::Uuid;

use super::{Stamp, frozen_by};
use crate::ApiError;
use crate::freezes;
use crate::handlers::{now, store_key};
use crate::identity_providers::whole_record;
use crate::outside::{agreed_since, both};
use crate::tenancy::delete::freeze_key;
use crate::tenancy::{read_state, state_key};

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
    /// The session at home that the visit was made of.
    pub(crate) session: SessionId,
    pub(crate) provider: Name,
    pub(crate) provider_uid: Uuid,
    pub(crate) provider_generation: u64,
    /// The revision of the visit's record: what the two organizations agreed later is not what let it in.
    pub(crate) revision: u64,
}

/// How many keys are read for a guest more than for a person at home.
const MORE: usize = 6;

/// What was found of a guest's own organization.
pub(crate) struct AtHome {
    /// Whether all that the visit rests on is as it must be.
    pub(crate) holds: bool,
    /// What a write by the guest needs unchanged. Whoever changes a provider, an agreement or a
    /// freeze of theirs puts their organization's state key again.
    pub(crate) stamps: [Stamp; 2],
    /// The freeze of their organization, with its record if that can be read.
    pub(crate) freeze: Option<(Scope, Option<Hold>)>,
    /// For the facts of the decision, which take it. `None` where `holds` is false.
    pub(super) outside: Option<Outside>,
}

/// The keys of what is read for a guest, in this order: their organization's state, the session at home,
/// their provider's record, the freeze of their organization, and what each organization says of the
/// other, the visited one first.
pub(super) struct Keys {
    of: Arc<Visitor>,
    keys: [Key; MORE],
}

impl Keys {
    pub(super) fn new(of: &Arc<Visitor>) -> Result<Self, ApiError> {
        let home = of.scope();
        let (keyspace, session) = session_path(&of.home, &of.session);
        let (org, name) = (of.home.as_str(), of.provider.as_str());
        let [lets_in, lets_out] = both(&of.at, &of.home)?;
        let keys = [
            state_key(&home)?,
            store_key(keyspace, &session)?,
            store_key("iam", &["orgs", org, "providers", name])?,
            freeze_key(&home)?,
            lets_in,
            lets_out,
        ];
        let of = of.clone();
        Ok(Self { of, keys })
    }

    pub(super) fn all(&self) -> &[Key] {
        &self.keys
    }

    /// Takes what was read of these keys off the end of `values`, or gives the key whose value refuses
    /// the decision. A session or an agreement that cannot be read is none, as everywhere: nobody is let
    /// in by it.
    pub(super) fn found(self, values: &mut Vec<Option<Versioned>>) -> Result<AtHome, Key> {
        let mut read = values.split_off(values.len().saturating_sub(MORE));
        read.resize_with(MORE, || None);
        let mut read = read.into_iter();
        let mut next = || read.next().flatten();
        let (state, session, provider) = (next(), next(), next());
        let (freeze, lets_in, lets_out) = (next(), next(), next());
        let Self { of, keys } = self;
        let [state_key, session_key, provider_key, ..] = keys;
        let revision = |v: &Option<Versioned>| v.as_ref().map(|v| v.revision);
        let stamps = [(&state_key, &state), (&session_key, &session)].map(|(key, v)| Stamp {
            key: key.clone(),
            revision: revision(v),
        });

        let home = of.scope();
        let state = state.map(|v| read_state(&home, &v)).transpose();
        let state = state.map_err(|_| state_key)?;
        let is_there = state.is_some_and(|s| s.uid == of.home_uid && s.state == Life::Active);
        // The key's holder is the visit's own, so it is the same person's.
        let session = session.and_then(|v| {
            let owner = Owner::Organization(of.home_uid);
            StoredSession::decode(owner, &of.session, &v.value).ok()
        });
        let is_signed_in = session.is_some_and(|s| !s.ended(now()));
        let provider = provider.map(|v| whole_record(&home, of.provider.as_str(), &v.value));
        let provider = match provider {
            Some(None) => return Err(provider_key),
            Some(Some(record)) => Some(record),
            None => None,
        };
        let provider = provider.filter(|p| {
            let (is, was) = (&p.metadata, (of.provider_uid, of.provider_generation));
            (is.uid, is.generation) == was
        });
        let since = agreed_since((&of.at, lets_in.as_ref()), (&of.home, lets_out.as_ref()));
        let is_agreed = since.is_some_and(|since| since < of.revision);

        let freeze = freeze.map(|v| (home, freezes::read(&v)));
        let outside = provider.filter(|_| is_there && is_signed_in && is_agreed);
        let outside = outside.map(|p| Outside {
            name: of.home.clone(),
            uid: of.home_uid,
            providers: vec![Provider {
                uid: p.metadata.uid,
                disabled: p.spec.disabled,
            }],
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

/// Not which session at home it was made of; of [`AtHome`] only whether it holds.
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
}
