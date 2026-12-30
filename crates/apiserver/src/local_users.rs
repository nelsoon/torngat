//! An organization's local users (#557), as the gate reads one who calls and as whatever names one finds
//! them. Who they are is of `torngat-accounts`; what creates and changes one comes later.
//!
//! [`LOCAL_PROVIDER`] stands in the provider's place for them, with the uid of the organization: it is
//! resolved to that before any stored provider is looked up. No record says that it is there ([`provider`]),
//! so none can take it away.
//!
//! A user of the organization itself is there when something new names them. What names them is written on
//! the condition that the organization's state key is as it was read before the user, and every act on a
//! user puts that key again: of a delete and a naming at once, one is decided again. That key covers a
//! decision about a user who calls too. A user of another organization is not looked for: to say that there
//! is none would tell who is.

use std::collections::{BTreeMap, BTreeSet};

use tokio::time::Instant;
use torngat_accounts::User;
use torngat_api::Name;
use torngat_api::deny::{NamedUser, NamedUserState};
use torngat_api::iam::Identity;
use torngat_iam::{LOCAL_PROVIDER, Provider, Who, local_uid, local_user_path};
use torngat_store::{Key, MAX_SET_KEYS, ReadSet, StoreError, Versioned};
use uuid::Uuid;

use crate::crud::invalid;
use crate::handlers::store_key;
use crate::tenancy::{refuse_for_the_platform_s, unreadable};
use crate::{ApiError, AppState};

/// Whether `name`, in the place of a provider's, stands for the local users of an organization.
pub(crate) fn is_local(name: &Name) -> bool {
    name.as_str() == LOCAL_PROVIDER
}

/// What stands for the provider of the local users of the organization `uid`: always there.
pub(crate) fn provider(uid: Uuid) -> Provider {
    Provider {
        uid,
        disabled: false,
    }
}

pub(crate) fn user_key(org: &Name, uid: Uuid) -> Result<Key, ApiError> {
    let uid = uid.to_string();
    let (keyspace, path) = local_user_path(org, &uid);
    store_key(keyspace, &path)
}

/// What there is at a user's place.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Found {
    NotThere,
    /// Something, and not that user's record: nobody is let in by it.
    Unreadable,
    Disabled,
    /// With the generation that their sessions must have.
    Active(u64),
}

impl Found {
    /// What `stored` is, at the place of the user `uid` of the organization `org`.
    pub(crate) fn decode(org: Uuid, uid: Uuid, stored: Option<&Versioned>) -> Self {
        stored.map_or(Self::NotThere, |stored| {
            Self::of(User::decode(org, uid, &stored.value).as_ref())
        })
    }

    /// What `record`, which is at a user's place, says of them; `None`: it is not that user's.
    fn of(record: Option<&User>) -> Self {
        match record {
            None => Self::Unreadable,
            Some(user) if user.is_disabled() => Self::Disabled,
            Some(user) => Self::Active(user.generation()),
        }
    }

    /// The generation that a session of the user must have; `None`: none lets them in.
    pub(crate) fn generation(self) -> Option<u64> {
        match self {
            Self::Active(generation) => Some(generation),
            Self::NotThere | Self::Unreadable | Self::Disabled => None,
        }
    }
}

/// What there is of a user whom something names by their uid.
#[derive(Debug)]
pub(crate) struct UserRead {
    pub(crate) found: Found,
    /// The name that they have now, for who reads the answer; `None`: there is nobody, or their record
    /// cannot be read. Nothing is decided on it.
    pub(crate) name: Option<String>,
    /// The groups that they are in now.
    pub(crate) groups: Vec<Uuid>,
}

impl UserRead {
    const fn nameless(found: Found) -> Self {
        Self {
            found,
            name: None,
            groups: Vec::new(),
        }
    }

    fn of(record: Option<&User>) -> Self {
        Self {
            found: Found::of(record),
            name: record.map(|user| user.name().to_owned()),
            groups: record.map_or_else(Vec::new, |user| user.groups().to_vec()),
        }
    }
}

/// Those that were asked for, by the identifier that names them.
pub(crate) type Users = BTreeMap<String, UserRead>;

/// What there is of the users `ids` of the organization `org`, which has the `uid`, read by `by`: a few in
/// one view. Of an identifier that is no uid there is nobody.
pub(crate) async fn find(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    ids: BTreeSet<&str>,
    by: Instant,
) -> Result<Users, ApiError> {
    let not_there = || UserRead::nameless(Found::NotThere);
    let nobody = ids.iter().map(|id| ((*id).to_owned(), not_there()));
    let mut found: Users = nobody.collect();
    let users: Vec<Uuid> = ids.into_iter().filter_map(local_uid).collect();
    for some in users.chunks(MAX_SET_KEYS) {
        let keys = some.iter().map(|user| user_key(org, *user));
        let set = ReadSet::new(keys.collect::<Result<_, _>>()?, Vec::new())?;
        let read = match st.seam.read_set(set, by).await {
            // As only records that this server did not write are.
            Err(e @ StoreError::SetTooLarge(_)) => {
                unreadable("the local users that are named", e);
                None
            }
            read => Some(read?.keys),
        };
        for (n, user) in some.iter().enumerate() {
            let one = match &read {
                None => UserRead::nameless(Found::Unreadable),
                Some(read) => match read.get(n).and_then(Option::as_ref) {
                    None => not_there(),
                    Some(stored) => UserRead::of(User::decode(uid, *user, &stored.value).as_ref()),
                },
            };
            if one.found == Found::Unreadable {
                tracing::error!(%org, %user, "a local user's record cannot be read: they have nothing");
            }
            found.insert(user.to_string(), one);
        }
    }
    Ok(found)
}

/// What is shown of the users `ids` of the organization `org`, which has the `uid`, beside what names them:
/// those of whom something is known. `None`: they cannot be read, which is in the log. Nothing is decided on
/// it, so that holds up no answer.
pub(crate) async fn named(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    ids: BTreeSet<&str>,
) -> Option<Vec<NamedUser>> {
    let found = find(st, (org, uid), ids, st.loads.by()).await;
    let found = found.inspect_err(|why| {
        tracing::warn!(%org, %why, "the local users that something names were not read: it is shown without them");
    });
    let known = found.ok()?.into_iter().filter_map(|(id, read)| {
        let state = match read.found {
            Found::Active(_) => NamedUserState::Active,
            Found::Disabled => NamedUserState::Disabled,
            Found::NotThere => NamedUserState::Gone,
            Found::Unreadable => return None,
        };
        let name = read.name;
        Some(NamedUser { id, name, state })
    });
    Some(known.collect())
}

/// The name that the local user `who` has now in their own organization `org`; `None`: `who` is none, or it
/// cannot be read, which is in the log.
pub(crate) async fn name_of(st: &AppState, org: &Name, who: &Who) -> Option<String> {
    let Who::User(user) = who else {
        return None;
    };
    // What stands for the provider of a local user has their organization's uid.
    let (id, uid) = (user.local_uid()?.to_string(), user.provider_uid);
    let found = find(st, (org, uid), BTreeSet::from([&*id]), st.loads.by()).await;
    let found =
        found.inspect_err(|why| tracing::warn!(%org, %why, "a local user's name was not read"));
    found.ok()?.remove(&id)?.name
}

/// Refuses the platform's own organization, which has no local users.
pub(crate) fn refuse_without(org: &Name) -> Result<(), ApiError> {
    refuse_for_the_platform_s(org, "it has no local users")
}

/// Refuses what no request names in the local users' place, whoever is there: a group, as none can be
/// named yet (#557), anybody of the platform's own organization, and what is no user's uid. As another's, that
/// organization is refused before, whatever the provider.
pub(crate) fn check_named(org: &Name, who: &Identity, is_group: bool) -> Result<(), ApiError> {
    refuse_without(org)?;
    if is_group {
        return Err(invalid("a group of local users cannot be named yet"));
    }
    if local_uid(&who.id).is_none() {
        return Err(invalid("a local user is named by their uid"));
    }
    Ok(())
}

/// Refuses to name the user `id`, of whom `named` is there, for something new. One who is disabled can be
/// named, as a service account can: they have their roles once they are enabled.
pub(crate) fn check_there(id: &str, named: Option<&UserRead>) -> Result<(), ApiError> {
    match named.map(|named| named.found) {
        Some(Found::Active(_) | Found::Disabled) => Ok(()),
        Some(Found::Unreadable) => Err(ApiError::FailedPrecondition(format!(
            "local user {id} has a record that cannot be read"
        ))),
        None | Some(Found::NotThere) => Err(invalid(format!("there is no local user {id}"))),
    }
}
