//! An organization's local users (#557), as the gate reads one who calls and as whatever names one finds
//! them. Who they are is of `torngat-accounts`; what creates and changes one comes later.
//!
//! [`LOCAL_PROVIDER`] stands in the provider's place for them, with the uid of the organization: it is
//! resolved to that before any stored provider is looked up. No record says that it is there ([`provider`]),
//! so none can take it away.
//!
//! A user of the organization itself, or a group of them, is there when something new names them. What names
//! them is written on the condition that the organization's state key is as it was read before them, and every
//! act on a user or a group puts that key again: of a delete and a naming at once, one is decided
//! again. That key covers a decision about a user who calls too. A user of another organization is not looked
//! for: to say that there is none would tell who is.

use std::collections::{BTreeMap, BTreeSet};

use tokio::time::Instant;
use torngat_accounts::{Group, User};
use torngat_api::Name;
use torngat_api::deny::{NamedUser, NamedUserState};
use torngat_api::iam::Identity;
use torngat_iam::{LOCAL_PROVIDER, Provider, Who, local_uid, local_user_path};
use torngat_store::{Key, MAX_SET_KEYS, ReadSet, StoreError, Versioned};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::invalid;
use crate::groups::group_key;
use crate::handlers::store_key;
use crate::role_bindings::is_own_local;
use crate::tenancy::{refuse_for_the_platform_s, unreadable};
use crate::{ApiError, AppState, deny_rules, eligibilities, role_bindings};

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
    /// A group of them, which nothing disables.
    Group,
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
            Self::NotThere | Self::Unreadable | Self::Disabled | Self::Group => None,
        }
    }
}

/// What there is of a user, or of a group of them, whom something names by their uid.
#[derive(Debug)]
pub(crate) struct LocalRead {
    pub(crate) found: Found,
    /// The name that a user has now, for who reads the answer; `None`: it is a group, there is nobody, or their
    /// record cannot be read. Nothing is decided on it.
    pub(crate) name: Option<String>,
    /// The groups that a user is in now.
    pub(crate) groups: Vec<Uuid>,
}

impl LocalRead {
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

/// The users and the groups of them that were asked for, each by whether it is a group and its identifier.
#[derive(Debug, Default)]
pub(crate) struct Locals(BTreeMap<(bool, String), LocalRead>);

impl Locals {
    /// What there is of `who`, a group when `is_group`; `None`: they were not asked for.
    pub(crate) fn of(&self, who: &Identity, is_group: bool) -> Option<&LocalRead> {
        self.0.get(&(is_group, who.id.clone()))
    }
}

/// What there is of `these` of the organization `org`, which has the `uid`, each whether it is a group of users
/// and its identifier, read by `by`: a few in one view. Of an identifier that is no uid there is nobody.
pub(crate) async fn find(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    these: BTreeSet<(bool, &str)>,
    by: Instant,
) -> Result<Locals, ApiError> {
    let not_there = || LocalRead::nameless(Found::NotThere);
    let nobody = these.iter();
    let nobody = nobody.map(|(is_group, id)| ((*is_group, (*id).to_owned()), not_there()));
    let mut found: BTreeMap<_, _> = nobody.collect();
    let known = these.into_iter();
    let known = known.filter_map(|(is_group, id)| Some((is_group, local_uid(id)?)));
    let known: Vec<(bool, Uuid)> = known.collect();
    for some in known.chunks(MAX_SET_KEYS) {
        let keys = some.iter().map(|(is_group, one)| match is_group {
            true => group_key(org, *one),
            false => user_key(org, *one),
        });
        let set = ReadSet::new(keys.collect::<Result<_, _>>()?, Vec::new())?;
        let read = match st.seam.read_set(set, by).await {
            // As only records that this server did not write are.
            Err(e @ StoreError::SetTooLarge(_)) => {
                unreadable("the local users and groups that are named", e);
                None
            }
            read => Some(read?.keys),
        };
        for (n, (is_group, one)) in some.iter().enumerate() {
            let there = match &read {
                None => LocalRead::nameless(Found::Unreadable),
                Some(read) => match read.get(n).and_then(Option::as_ref) {
                    None => not_there(),
                    Some(stored) if *is_group => {
                        let group = Group::decode(uid, *one, &stored.value);
                        LocalRead::nameless(group.map_or(Found::Unreadable, |_| Found::Group))
                    }
                    Some(stored) => LocalRead::of(User::decode(uid, *one, &stored.value).as_ref()),
                },
            };
            if there.found == Found::Unreadable {
                tracing::error!(%org, uid = %one, is_group, "a local user's or group's record cannot be read: they have nothing");
            }
            found.insert((*is_group, one.to_string()), there);
        }
    }
    Ok(Locals(found))
}

/// Whether the local user `user` of the organization `org`, which has the `uid`, is in the group `group` now. A
/// session of theirs has the groups of its sign-in.
pub(crate) async fn is_in(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    user: &Identity,
    group: &Identity,
) -> Result<bool, ApiError> {
    let (Some(user), Some(group)) = (local_uid(&user.id), local_uid(&group.id)) else {
        return Ok(false);
    };
    let Some(stored) = st.seam.get(&user_key(org, user)?).await? else {
        return Ok(false);
    };
    let found = User::decode(uid, user, &stored.value).ok_or_else(|| {
        let what = format!("the local user {user} of orgs/{org}");
        unreadable(&what, "it is not a record this version writes")
    })?;
    Ok(found.groups().contains(&group))
}

/// Some of an organization's local users and of the groups of them, by their uids: to find what names one.
pub(crate) struct These {
    org: Uuid,
    users: BTreeSet<String>,
    groups: BTreeSet<String>,
}

impl These {
    pub(crate) fn new<'a>(
        org: Uuid,
        users: impl IntoIterator<Item = &'a Uuid>,
        groups: impl IntoIterator<Item = &'a Uuid>,
    ) -> Self {
        Self {
            org,
            users: users.into_iter().map(Uuid::to_string).collect(),
            groups: groups.into_iter().map(Uuid::to_string).collect(),
        }
    }

    /// Whether `who`, as something stored in the organization names them, is one of these.
    pub(crate) fn has(&self, who: &Identity, is_group: bool) -> bool {
        let of = if is_group { &self.groups } else { &self.users };
        is_own_local(who) && who.provider_uid == Some(self.org) && of.contains(&who.id)
    }
}

/// Why `these` of the organization `org`, `what`, are not deleted: what gives them a role, denies them something
/// or lets them ask for a role or approve one. It would be of nobody, and no one could tell whose it was. Which
/// each is, is said to who may list it.
///
/// The delete and what names one are both made on the organization's state key as it was read before, and put it
/// again: whichever comes second is decided again.
pub(crate) async fn named_by(
    st: &AppState,
    by: &Authorized,
    org: &Name,
    these: &These,
    what: &str,
) -> Result<Vec<String>, ApiError> {
    let found = [
        role_bindings::that_name(st, by, org, these, what).await?,
        deny_rules::that_name(st, by, org, these, what).await?,
        eligibilities::that_name(st, by, org, these, what).await?,
    ];
    Ok(found.into_iter().flatten().collect())
}

/// What is shown of the users `ids` of the organization `org`, which has the `uid`, beside what names them:
/// those of whom something is known. `None`: they cannot be read, which is in the log. Nothing is decided on
/// it, so that holds up no answer.
pub(crate) async fn named(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    ids: BTreeSet<&str>,
) -> Option<Vec<NamedUser>> {
    let ids = ids.into_iter().map(|id| (false, id)).collect();
    let found = find(st, (org, uid), ids, st.loads.by()).await;
    let found = found.inspect_err(|why| {
        tracing::warn!(%org, %why, "the local users that something names were not read: it is shown without them");
    });
    let known = found.ok()?.0.into_iter().filter_map(|((_, id), read)| {
        let state = match read.found {
            Found::Active(_) => NamedUserState::Active,
            Found::Disabled => NamedUserState::Disabled,
            Found::NotThere => NamedUserState::Gone,
            Found::Unreadable | Found::Group => return None,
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
    let found = find(
        st,
        (org, uid),
        BTreeSet::from([(false, &*id)]),
        st.loads.by(),
    )
    .await;
    let found =
        found.inspect_err(|why| tracing::warn!(%org, %why, "a local user's name was not read"));
    found.ok()?.0.remove(&(false, id))?.name
}

/// Refuses the platform's own organization, which has no local users.
pub(crate) fn refuse_without(org: &Name) -> Result<(), ApiError> {
    refuse_for_the_platform_s(org, "it has no local users")
}

/// Refuses what no request names in the local users' place, whoever is there: anybody of the platform's own
/// organization, and what is no uid. As another's, that organization is refused before, whatever the provider.
pub(crate) fn check_named(org: &Name, who: &Identity, is_group: bool) -> Result<(), ApiError> {
    refuse_without(org)?;
    match (local_uid(&who.id), is_group) {
        (Some(_), _) => Ok(()),
        (None, false) => Err(invalid("a local user is named by their uid")),
        (None, true) => Err(invalid("a group of local users is named by its uid")),
    }
}

/// Refuses to name `who`, a group when `is_group`, of whom `named` is there, for something new. A user who is
/// disabled can be named, as a service account can: they have their roles once they are enabled.
pub(crate) fn check_there(
    who: &Identity,
    is_group: bool,
    named: Option<&LocalRead>,
) -> Result<(), ApiError> {
    let kind = if is_group {
        "group of local users"
    } else {
        "local user"
    };
    let id = &who.id;
    match named.map(|named| named.found) {
        Some(Found::Active(_) | Found::Disabled | Found::Group) => Ok(()),
        Some(Found::Unreadable) => Err(ApiError::FailedPrecondition(format!(
            "{kind} {id} has a record that cannot be read"
        ))),
        None | Some(Found::NotThere) => Err(invalid(format!("there is no {kind} {id}"))),
    }
}
