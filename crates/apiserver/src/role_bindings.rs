//! The role bindings on an organization or a project (#556, R3-5e): who has which role there.
//!
//! In the keyspace `iam`, `<the node's path>/bindings/<id>` ([`BindingRecord`]). One is never
//! changed: it is made or removed, and that write puts the state key of its node again, as it is, on
//! the condition that it is the one that was read with the node's bindings and its organization's
//! identity providers, custom roles and service accounts. So what a change was decided from (how
//! many there are, whether one gives the same, whether an administrator is left) still holds when it
//! is made; and whatever was let in on a binding that is gone is decided again
//! ([`crate::auth::proof`]).
//!
//! Nobody gives a role of which they lack a permission there ([`Authorized::giving`]). A binding
//! that cannot be read gives nothing; it is listed, and removed by its id, as any other.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use time::OffsetDateTime;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use torngat_api::iam::{
    AccountOwner, AccountRef, CreateRoleBindingRequest, Identity, MAX_ROLE_BINDING_RECORD_LEN,
    MAX_ROLE_BINDINGS_PER_NODE, Node, NotApplied, Origin, Policy, Principal as Grantee,
    RoleBinding, RoleBindingError, RoleBindingMeta, RoleBindingSpec, RoleBindingStatus, RoleName,
    RoleOwner,
};
use torngat_api::identity::IdentityProvider;
use torngat_api::passkey::SuperAdminState;
use torngat_api::tenancy::{State as Life, StateKey};
use torngat_api::view::Empty;
use torngat_api::{Name, Scope};
use torngat_iam::{
    AccountRecord, BindingRecord, Catalogue, ConditionBound, Format, Formula, Gives, NodeFacts,
    Permission, Principal, Provider, Reach, StoredBinding, gives_admin, has_administrator,
    is_last_administrator, local_uid, room_for, standing,
};
use torngat_store::{
    Condition, Key, MAX_SET_KEYS, Operation, Prefix, ReadSet, Rows, StoreError, Versioned,
};
use uuid::Uuid;

use crate::access_requests::without_its_binding;
use crate::answer::Show;
use crate::auth::{Authorized, Own, no_such_role, passkey};
use crate::conditions::save::Checked;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::external::{Agreed, Others, agreed_with, not_agreed};
use crate::groups::View;
use crate::handlers::{ListResponse, body, in_own_task, last_segment, now, query, store_key};
use crate::identity_providers::{no_such_provider, uid_to_name, whole_record};
use crate::load::{NodeRead, SearchTurn, custom_roles, decoded, folders, given_on};
use crate::local_users::{self, Found, LocalRead, Locals, These, is_local};
use crate::merge::Tagged;
use crate::pages;
use crate::revision::etag;
use crate::service_accounts::{account_key, no_such_account, unreadable_account};
use crate::super_admin::opens;
use crate::tenancy::delete::state_as;
use crate::tenancy::{
    Body, changed, log_change, path, resolved, state_key, state_now, unreadable, write_at,
};
use crate::{ApiError, AppState};

impl From<RoleBindingError> for ApiError {
    fn from(e: RoleBindingError) -> Self {
        invalid(e)
    }
}

/// Written out for the scan of what the API touches
/// (`crates/torngatd/tests/store_sides.rs`).
pub(crate) fn binding_key(of: &Node, id: &str) -> Result<Key, ApiError> {
    match of {
        Node::Platform {} => Err(ApiError::Internal("no route is for the platform's".into())),
        Node::Organization { org } => store_key("iam", &["orgs", org.as_str(), "bindings", id]),
        Node::Folder { org, folder } => {
            let (org, folder) = (org.as_str(), folder.as_str());
            store_key("iam", &["orgs", org, "folders", folder, "bindings", id])
        }
        Node::Project { org, project } => {
            let (org, project) = (org.as_str(), project.as_str());
            store_key("iam", &["orgs", org, "projects", project, "bindings", id])
        }
    }
}

fn binding_path(of: &Node, id: &str) -> String {
    format!("{}/roleBindings/{id}", path(of))
}

/// An identity provider of the node's organization, as it was read.
struct ProviderRead {
    name: String,
    at: Condition,
    /// `None`: its record cannot be read.
    record: Option<IdentityProvider>,
}

/// A service account of the node's organization that was asked for.
enum AccountRead {
    There {
        at: Condition,
        uid: Uuid,
    },
    /// Its record cannot be read.
    Unreadable,
    NotThere,
}

/// The accounts that were asked for, by name.
type Accounts = BTreeMap<Name, AccountRead>;

/// The role bindings on a node, and what else a change of them is decided from.
pub(crate) struct Given {
    of: Node,
    pub(crate) state: StateKey,
    /// The revision of its state key.
    at: u64,
    pub(crate) on: NodeFacts,
    providers: Vec<ProviderRead>,
    org: Name,
    /// Of the organization's own accounts, those that were asked for: no project's and none of the
    /// platform's is recorded yet (#558). All that there can be are not read: at their largest they
    /// would leave next to no room in one read beside the rest, and with damaged records none.
    accounts: Accounts,
    /// The uid of the organization, which stands for the provider of its local users
    /// ([`crate::local_users`]). On a project or a folder it is read when one of them is asked for.
    org_uid: Option<Uuid>,
    /// Of the organization's own local users and the groups of them, those that were asked for.
    locals: Locals,
    /// Who is in which group of them, once that was asked for.
    groups: Option<View>,
    /// Of the other organizations whose people were asked for, those they may come from.
    outside: BTreeMap<Name, Agreed>,
    /// The predefined roles and the organization's own.
    catalogue: Catalogue,
    /// For each of its own, by its name, that its record is as it was read.
    roles: BTreeMap<String, Condition>,
    /// Given back with what was read ([`crate::load::Loads::given`]).
    _turn: Option<OwnedSemaphorePermit>,
}

impl Given {
    /// What is there now of the node that the request was decided on ([`still_there`]). The state
    /// key is read first: a change made on its revision is made on all that is read after it.
    ///
    /// `whole`: with no bound on how much there is, so that a node with more than one read takes can
    /// be repaired. The few such reads at once are shared with the controller program, so it is for
    /// what takes access away alone.
    pub(crate) async fn read(
        st: &AppState,
        decided: &NodeRead,
        whole: bool,
    ) -> Result<Self, ApiError> {
        Self::read_with(st, decided, whole, None).await
    }

    /// [`Given::read`] with the account that a request gives a role to, in one view. The other
    /// organization of a person or a group is read after it, in a view of its own, and so is a local user.
    async fn read_for(st: &AppState, decided: &NodeRead, to: &Grantee) -> Result<Self, ApiError> {
        let mut read = Self::read_with(st, decided, false, Some(to)).await?;
        let by = st.loads.by();
        read.outside = agreed_with(st, &read.org, &others([to]), by).await?;
        read.ask_users(st, [to], by).await?;
        Ok(read)
    }

    /// Reads those of `these` that are local users of the organization itself, after all the rest.
    pub(crate) async fn ask_users<'a>(
        &mut self,
        st: &AppState,
        these: impl IntoIterator<Item = &'a Grantee>,
        by: Instant,
    ) -> Result<(), ApiError> {
        let these = these.into_iter().filter_map(own_local);
        let these: BTreeSet<_> = these.map(|(who, is_group)| (is_group, &*who.id)).collect();
        if these.is_empty() {
            return Ok(());
        }
        if self.org_uid.is_none() {
            let org = self.org.clone();
            let now = state_now(st, Node::Organization { org }).await?;
            self.org_uid = now.map(|(state, _)| state.uid);
        }
        if let Some(uid) = self.org_uid {
            self.locals = local_users::find(st, (&self.org, uid), these, by).await?;
        }
        Ok(())
    }

    async fn read_with(
        st: &AppState,
        decided: &NodeRead,
        whole: bool,
        to: Option<&Grantee>,
    ) -> Result<Self, ApiError> {
        let of = decided.of.clone();
        let (state, at) = still_there(st, decided).await?;
        let org = of.org().cloned();
        let org = org.ok_or_else(|| ApiError::Internal("not of the platform".into()))?;
        let root = Scope::Organization { org: org.clone() };
        let of_node = given_on(&of, "bindings")?;
        let of_roles = given_on(&root, "roles")?;
        let of_providers = given_on(&root, "providers")?;
        let prefixes = vec![of_node.clone(), of_providers, of_roles.clone()];
        let mut accounts = Accounts::new();
        let (mut rows, turn): (Vec<_>, _) = if whole {
            (st.seam.read_prefixes(&prefixes).await?.0, None)
        } else {
            let names: Vec<_> = to.and_then(|to| account_of(&org, to)).into_iter().collect();
            let (turn, by) = st.loads.given(&of).await?;
            let read = read_set(st, by, &of, &org, &names, prefixes).await?;
            let (named, rows) = read.ok_or(ApiError::Unavailable)?;
            accounts = named;
            (rows.into_iter().flatten().collect(), Some(turn))
        };
        let bindings = rows.extract_if(.., |(key, _)| key.has_prefix(&of_node));
        let bindings = decoded(bindings.collect());
        let roles: Vec<_> = rows
            .extract_if(.., |(key, _)| key.has_prefix(&of_roles))
            .collect();
        let catalogue = Catalogue::predefined().with_stored(custom_roles(&root, &roles));
        let catalogue = catalogue.map_err(|e| unreadable(&path(&root), e))?;
        let as_read = |key, revision| Condition::Revision { key, revision };
        let provider = |(key, v): (Key, Versioned)| ProviderRead {
            name: last_segment(&key).to_owned(),
            record: whole_record(&root, last_segment(&key), &v.value),
            at: as_read(key, v.revision),
        };
        let role = |(key, v): (Key, Versioned)| {
            let name = last_segment(&key).to_owned();
            (name, as_read(key, v.revision))
        };
        Ok(Self {
            state,
            at,
            on: NodeFacts {
                node: of.clone(),
                parent: None,
                state: Some(state),
                bindings,
                // Not read here: only the formula of a condition reads one, and none is asked for what
                // is done with this. `standing` does not judge a condition, and one that is there never
                // counts for the last administrator. Who may give a role is decided by the gate.
                tags: None,
            },
            providers: rows.into_iter().map(provider).collect(),
            accounts,
            org_uid: matches!(of, Node::Organization { .. }).then_some(state.uid),
            locals: Locals::default(),
            groups: None,
            outside: BTreeMap::new(),
            org,
            catalogue,
            roles: roles.into_iter().map(role).collect(),
            _turn: turn,
            of,
        })
    }

    fn find(&self, id: &str) -> Result<&StoredBinding, ApiError> {
        let found = self.on.bindings.iter().find(|b| b.id == id);
        found.ok_or_else(|| ApiError::NotFound(binding_path(&self.of, id)))
    }

    /// The local users that administer the organization while they are there, and who is in the groups of them
    /// that do: whom [`Given::is_last_administrator`] asks about.
    async fn ask_administrators(&mut self, st: &AppState) -> Result<(), ApiError> {
        let stored = self.on.bindings.iter().filter_map(|b| b.binding.as_ref());
        let admins = stored.filter(|b| gives_admin(b));
        let admins: Vec<_> = admins.map(|b| b.principal.clone()).collect();
        self.ask_users(st, &admins, st.loads.by()).await?;
        let mut locals = admins.iter().filter_map(own_local);
        if let (true, Some(uid)) = (locals.any(|(_, is_group)| is_group), self.org_uid) {
            self.groups = Some(View::read(st, &self.org, uid).await?);
        }
        Ok(())
    }

    /// Whether the local user `to`, or somebody in the group of them `to`, is there and not disabled. The user of
    /// `without` counts as not there, or as not in the group that it has.
    fn signs_in(&self, to: &Grantee, without: Option<(Uuid, Option<Uuid>)>) -> bool {
        let Some((who, is_group)) = own_local(to) else {
            return false;
        };
        let Some(uid) = local_uid(&who.id) else {
            return false;
        };
        if !is_group {
            let read = self.locals.of(who, false);
            let is_active = read.is_some_and(|read| matches!(read.found, Found::Active(_)));
            return is_active && without != Some((uid, None));
        }
        let is_out = |user: Uuid| {
            without.is_some_and(|(out, of)| out == user && of.is_none_or(|group| group == uid))
        };
        let mut members = self.groups.iter().flat_map(|view| view.members(uid));
        members.any(|user| !user.is_disabled() && !is_out(user.uid()))
    }

    /// The providers whose record can be read, and what stands for the one of the local users.
    fn providers(&self) -> Vec<Provider> {
        let read = self.providers.iter().filter_map(|p| p.record.as_ref());
        read.map(|p| Provider {
            uid: p.metadata.uid,
            disabled: p.spec.disabled,
        })
        .chain(self.org_uid.map(local_users::provider))
        .collect()
    }

    /// What there is of the local user or the group of them that `who` is; the outer `None`: it is none of the
    /// organization itself.
    fn local(&self, who: &Identity, is_group: bool) -> Option<Option<&LocalRead>> {
        let is_own = is_own_local(who) && who.provider_uid == self.org_uid;
        is_own.then(|| self.locals.of(who, is_group))
    }

    /// The account that `to` is, where it is one of the organization's own that was asked for.
    fn account(&self, to: &Grantee) -> Option<&AccountRead> {
        self.accounts.get(account_of(&self.org, to)?)
    }

    /// `these` as they are answered: the accounts, the local users and the other organizations that they
    /// name are read first, after the role bindings and so not in one view with them. Nothing is decided
    /// on it. Those that are too much for one read, as only records that this server did not write are,
    /// count as ones that cannot be read: the rest of the list is still shown. The reads are made in the
    /// turn that `self` was read in, and all of them by one time.
    async fn show(
        &mut self,
        st: &AppState,
        these: &[StoredBinding],
    ) -> Result<Vec<RoleBinding>, ApiError> {
        let named = these.iter().filter_map(|b| b.binding.as_ref());
        let names = named.filter_map(|b| account_of(&self.org, &b.principal));
        let names: Vec<_> = names.collect::<BTreeSet<_>>().into_iter().collect();
        let by = st.loads.by();
        for some in names.chunks(MAX_SET_KEYS) {
            let read = read_set(st, by, &self.of, &self.org, some, Vec::new()).await?;
            let unread = || some.iter().map(|n| ((*n).clone(), AccountRead::Unreadable));
            let read = read.map_or_else(|| unread().collect(), |(accounts, _)| accounts);
            self.accounts.extend(read);
        }
        let named = these.iter().filter_map(|b| b.binding.as_ref());
        let named = named.map(|b| &b.principal);
        self.outside = agreed_with(st, &self.org, &others(named.clone()), by).await?;
        self.ask_users(st, named, by).await?;
        Ok(these.iter().map(|b| self.shown(b)).collect())
    }

    /// [`Given::show`] of all of them.
    async fn show_all(&mut self, st: &AppState) -> Result<Vec<RoleBinding>, ApiError> {
        let all = self.on.bindings.clone();
        self.show(st, &all).await
    }

    /// Whether `stored` gives its role now, and why not. Not said while it could be of a provider,
    /// an account or a local user whose record cannot be read. An account that is disabled keeps its
    /// roles. Of a local user of another organization it is not said that they are gone or disabled:
    /// that would tell who is there.
    /// Nor is it said of one that was not asked for ([`Given::show`]).
    pub(crate) fn status(&self, stored: &StoredBinding) -> RoleBindingStatus {
        self.status_on(&self.on, stored)
    }

    /// [`Given::status`] of one on `on`, which is this node or in it.
    pub(crate) fn status_on(&self, on: &NodeFacts, stored: &StoredBinding) -> RoleBindingStatus {
        let mut reason = self.standing_on(on, &self.providers(), stored);
        let to = stored.binding.as_ref().map(|b| &b.principal);
        if let (None, Some(to @ Grantee::ServiceAccount(a))) = (reason, to) {
            match self.account(to) {
                None | Some(AccountRead::Unreadable) => return RoleBindingStatus::default(),
                Some(AccountRead::There { uid, .. }) if Some(*uid) == a.account_uid => {}
                Some(_) => reason = Some(NotApplied::AccountGone),
            }
        }
        let local = to.and_then(own_local);
        let local =
            local.and_then(|(who, is_group)| Some(why_not(self.local(who, is_group)?, is_group)));
        if let (None, Some(why)) = (reason, local) {
            match why {
                None => return RoleBindingStatus::default(),
                Some(why) => reason = why,
            }
        }
        let unread = || match to.and_then(home_of) {
            Some(home) => self.outside.get(home).is_some_and(Agreed::has_unread),
            None => {
                let is_unasked = to.and_then(own_local).is_some() && self.org_uid.is_none();
                is_unasked || self.providers.iter().any(|p| p.record.is_none())
            }
        };
        if reason == Some(NotApplied::ProviderGone) && unread() {
            return RoleBindingStatus::default();
        }
        let status = status_of(reason);
        match to.and_then(own_local) {
            Some((who, is_group)) => self.with_name(who, is_group, status),
            None => status,
        }
    }

    /// `status`, of `who`, with the name that they have now where they are a local user of the organization
    /// itself who was asked for.
    fn with_name(
        &self,
        who: &Identity,
        is_group: bool,
        status: RoleBindingStatus,
    ) -> RoleBindingStatus {
        let read = self.local(who, is_group).flatten();
        RoleBindingStatus {
            user_name: read.and_then(|read| read.name.clone()),
            ..status
        }
    }

    /// Whether `who`, somebody of the organization itself, counts, as [`Given::status`] and of no role: by
    /// their provider, or a local user by themself, and a group of these while it is there.
    pub(crate) fn vouched(&self, who: &Identity, is_group: bool) -> RoleBindingStatus {
        let providers = self.providers();
        let theirs = providers.iter().filter(|p| Some(p.uid) == who.provider_uid);
        let by_provider = || match theirs.map(|p| p.disabled).max() {
            None if self.providers.iter().any(|p| p.record.is_none()) => None,
            None => Some(Some(NotApplied::ProviderGone)),
            Some(true) => Some(Some(NotApplied::ProviderDisabled)),
            Some(false) => Some(None),
        };
        let local = self.local(who, is_group);
        let reason = local.map_or_else(by_provider, |read| why_not(read, is_group));
        let status = reason.map_or_else(RoleBindingStatus::default, status_of);
        self.with_name(who, is_group, status)
    }

    /// Why `stored` gives nothing, as [`standing`] says it by what was read here.
    fn standing(&self, providers: &[Provider], stored: &StoredBinding) -> Option<NotApplied> {
        self.standing_on(&self.on, providers, stored)
    }

    fn standing_on(
        &self,
        on: &NodeFacts,
        providers: &[Provider],
        stored: &StoredBinding,
    ) -> Option<NotApplied> {
        let outside: Vec<_> = self.outside.values().map(Agreed::outside).collect();
        standing(&self.catalogue, on, providers, &outside, stored)
    }

    /// Whether nobody could administer the organization without `stored`. While the record of a
    /// provider cannot be read, one that may be of that provider counts as giving its role: it does
    /// again once the record is repaired. So does that of a local user whose own record cannot be read,
    /// and that of a group of them while anybody's cannot, who may be in it, when it is `stored`; beside it,
    /// one lets nobody in and does not count. They are asked for before ([`Given::ask_administrators`]).
    fn is_last_administrator(&self, stored: &StoredBinding) -> bool {
        let mut providers = self.providers();
        let unread = self.status(stored).applies.is_none();
        let named = stored.binding.as_ref().map(|b| &b.principal);
        if let (true, Some(Grantee::User(who) | Grantee::Group(who))) = (unread, named) {
            providers.extend(who.provider_uid.map(|uid| Provider {
                uid,
                disabled: false,
            }));
        }
        let may_sign_in = |to: &Grantee| match own_local(to) {
            Some((_, true)) => self.groups.as_ref().is_none_or(View::has_unread_user),
            Some((who, false)) => {
                let read = self.locals.of(who, false);
                read.is_none_or(|read| read.found == Found::Unreadable)
            }
            None => false,
        };
        let signs_in =
            |to: &Grantee| self.signs_in(to, None) || (named == Some(to) && may_sign_in(to));
        is_last_administrator(&self.catalogue, &self.on, &providers, signs_in, &stored.id)
    }

    /// Whether somebody administers the organization ([`has_administrator`]), and nobody would without the local
    /// user `user`, or once they are not in the group `from`. Another whose own record cannot be read does not
    /// count.
    fn is_only_administrator(&self, user: Uuid, from: Option<Uuid>) -> bool {
        let providers = self.providers();
        let has = |without| {
            let signs_in = |to: &Grantee| self.signs_in(to, without);
            has_administrator(&self.catalogue, &self.on, &providers, signs_in)
        };
        has(None) && !has(Some((user, from)))
    }

    /// `stored` as it is answered. Of one that gives nothing because it cannot be read, that alone
    /// is said, also when something in it could be. Of one with a condition it is not said that it
    /// applies: that is for the condition to say, at each request.
    fn shown(&self, stored: &StoredBinding) -> RoleBinding {
        shown_with(stored, &self.on.node, self.status(stored))
    }

    /// The uid of the role that a request gives, and the condition that its record is still the
    /// same; neither for a predefined one. On a project the proof alone does not keep a role made
    /// again out: that moves the organization's state key, on which the request is decided again
    /// and its write then sent as it was, with the uid of the first.
    pub(crate) fn role(
        &self,
        role: &RoleName,
        owner: Option<RoleOwner>,
    ) -> Result<(Option<Uuid>, Option<Condition>), ApiError> {
        let Some(found) = self.catalogue.find(role, owner) else {
            let own = self.catalogue.find(role, Some(RoleOwner::Organization));
            let own = match own {
                Some(_) => Own::There,
                None if self.roles.contains_key(role.as_str()) => Own::Unreadable,
                None => Own::None,
            };
            return Err(no_such_role(role, owner, own, path(&self.of)));
        };
        let Some(custom) = &found.custom else {
            return Ok((None, None));
        };
        let read = self.roles.get(role.as_str()).cloned();
        let read = read.ok_or_else(|| ApiError::Internal("a role without its record".into()))?;
        Ok((Some(custom.uid), Some(read)))
    }

    /// The uid that stands for the provider of `who`, somebody of the organization itself or a group of it, to
    /// name them, and the condition that its record is still the same. For a local user, who was asked for
    /// ([`Given::ask_users`]), there is no condition: the organization's state key is it ([`crate::local_users`]).
    pub(crate) fn named(
        &self,
        who: &Identity,
        is_group: bool,
    ) -> Result<(Uuid, Option<Condition>), ApiError> {
        if !is_local(&who.provider) {
            let (uid, at) = self.provider(&who.provider)?;
            return Ok((uid, Some(at)));
        }
        local_users::check_named(&self.org, who, is_group)?;
        local_users::check_there(who, is_group, self.locals.of(who, is_group))?;
        let uid = self.org_uid;
        let uid = uid.ok_or_else(|| ApiError::Internal("an organization not read".into()))?;
        Ok((uid, None))
    }

    /// The uid of the provider that has the name now, to name somebody of it, and the condition that its
    /// record is still the same.
    fn provider(&self, name: &Name) -> Result<(Uuid, Condition), ApiError> {
        let found = self.providers.iter().find(|p| p.name == name.as_str());
        let found = found.ok_or_else(|| no_such_provider(name))?;
        Ok((uid_to_name(name, found.record.as_ref())?, found.at.clone()))
    }

    /// Whom a request gives a role to, as it is stored: with the uid of the provider or the account
    /// there is now of that name, and the condition that its record is still the same; of somebody of
    /// another organization, its uid too, and the condition is on its state key. A provider
    /// that is disabled is refused: nothing new comes to depend on it, so that it can be deleted. An
    /// account that is disabled can be given its roles before it is used, and so can a local user.
    fn grantee(&self, asked: &Grantee) -> Result<(Grantee, Option<Condition>), ApiError> {
        let who = match asked {
            Grantee::User(who) | Grantee::Group(who) => who,
            // Refused before ([`RoleBindingError::PlatformSupport`]).
            Grantee::PlatformSupport {} => {
                return Err(RoleBindingError::PlatformSupport.into());
            }
            Grantee::ServiceAccount(a) => {
                let (at, uid) = match self.account(asked) {
                    Some(AccountRead::There { at, uid }) => (at.clone(), *uid),
                    Some(AccountRead::Unreadable) => return Err(unreadable_account(a)),
                    None | Some(AccountRead::NotThere) => return Err(no_such_account(a)),
                };
                let who = AccountRef {
                    account_uid: Some(uid),
                    ..a.clone()
                };
                return Ok((Grantee::ServiceAccount(who), Some(at)));
            }
        };
        let name = &who.provider;
        let is_group = matches!(asked, Grantee::Group(_));
        let grantee = |who| match is_group {
            true => Grantee::Group(who),
            false => Grantee::User(who),
        };
        if let Some(home) = &who.organization {
            if is_local(name) {
                local_users::check_named(&self.org, who, is_group)?;
            }
            let agreed = self.outside.get(home);
            let agreed = agreed.ok_or_else(|| not_agreed(&self.org, home))?;
            let who = Identity {
                organization_uid: Some(agreed.uid()),
                provider_uid: Some(agreed.provider(name)?),
                ..who.clone()
            };
            return Ok((grantee(who), Some(agreed.as_read())));
        }
        let (uid, at) = self.named(who, is_group)?;
        let who = Identity {
            provider_uid: Some(uid),
            ..who.clone()
        };
        Ok((grantee(who), at))
    }

    /// Those that approvals made and whose time is over at `now`, `most` of them, to be removed: they are not
    /// among these any more.
    pub(crate) fn without_run_out(
        &mut self,
        now: OffsetDateTime,
        most: usize,
    ) -> Vec<StoredBinding> {
        let ran_out = |b: &mut StoredBinding| b.binding.as_ref().is_some_and(|b| b.ran_out(now));
        let gone = self.on.bindings.extract_if(.., ran_out);
        gone.take(most).collect()
    }

    /// The key of the role binding `id` here.
    pub(crate) fn key_of(&self, id: &str) -> Result<Key, ApiError> {
        binding_key(&self.of, id)
    }

    /// Refuses `new` where one that gives its role gives the same, and where there are as many as
    /// a node can have. Every one that is stored counts, whatever it gives, as each is read for
    /// every decision about a user.
    pub(crate) fn takes(&self, new: &BindingRecord) -> Result<(), ApiError> {
        let providers = self.providers();
        let same = self.on.bindings.iter().find(|b| {
            b.binding.as_ref().is_some_and(|b| b.gives_as(new))
                && self.standing(&providers, b).is_none()
        });
        if let Some(same) = same {
            return Err(ApiError::AlreadyGiven {
                what: format!(
                    "the role {} of {}{}",
                    role_as(&new.role, new.role_owner),
                    shown_as(&new.principal),
                    conditional(new)
                ),
                id: Some(same.id.clone()),
            });
        }
        if self.on.bindings.len() >= MAX_ROLE_BINDINGS_PER_NODE {
            return Err(full(&self.of));
        }
        let Some(condition) = &new.condition else {
            return Ok(());
        };
        room_for(&self.on.bindings, condition).map_err(|e| match e {
            ConditionBound::Unfit => invalid(e),
            ConditionBound::Count | ConditionBound::Bytes => ApiError::FailedPrecondition(format!(
                "{e} on {}, the most there can be: remove one",
                path(&self.of)
            )),
        })
    }

    /// Writes `changes`, on `more` and on the node's state key as it was read, which is put again as
    /// it is: active, or, of a project, `deleting`. Not done (`false`): something moved, to be read again.
    /// Its turn is given back first: the request can be decided again for this, and wait for the formula
    /// program.
    pub(crate) async fn write(
        self,
        by: &Authorized,
        more: Vec<Condition>,
        changes: Vec<Operation>,
        log: impl FnOnce(&Result<u64, StoreError>),
    ) -> Result<bool, ApiError> {
        let (of, at) = (self.of.clone(), (self.state, self.at));
        drop(self);
        let done = write_on(by, &of, at, more, changes, log).await?;
        Ok(done.is_some())
    }
}

/// The state key of the organization that the folder or project `of` is in, for a condition on it: the
/// condition that it is as read here, before the tags and what the organization agreed with others are,
/// and the write that puts it again as it is. Who deletes a tag or a local user looks for what names it by
/// that key alone, and a role binding on a folder or a project does not move it.
/// `None`: `of` is the organization, whose own state key does both.
async fn root_again(st: &AppState, of: &Node) -> Result<Option<(Condition, Operation)>, ApiError> {
    let (Node::Folder { org, .. } | Node::Project { org, .. }) = of else {
        return Ok(None);
    };
    let root = Node::Organization { org: org.clone() };
    let now = state_now(st, &root).await?;
    resolved(&root, now.map(|(state, _)| state))?;
    let Some((state, revision)) = now else {
        return Ok(None);
    };
    let key = state_key(&root)?;
    let again = state_as(&root, state.uid, state.state)?;
    Ok(Some((Condition::Revision { key, revision }, again)))
}

/// The status of what gives nothing for this reason; `None`: it gives its role.
pub(crate) fn status_of(reason: Option<NotApplied>) -> RoleBindingStatus {
    RoleBindingStatus {
        applies: Some(reason.is_none()),
        reason,
        user_name: None,
    }
}

/// `stored`, on `node`, as it is answered with `status` ([`Given::shown`]).
pub(crate) fn shown_with(
    stored: &StoredBinding,
    node: &Node,
    mut status: RoleBindingStatus,
) -> RoleBinding {
    let read = stored.binding.clone();
    let read = read.filter(|_| status.reason != Some(NotApplied::Unreadable));
    let mut metadata = RoleBindingMeta {
        uid: stored.id.clone(),
        node: node.clone(),
        node_uid: None,
        create_time: None,
        created_by: None,
        origin: None,
        request: None,
    };
    let spec = read.map(|b| {
        metadata.node_uid = b.node_uid;
        metadata.create_time = Some(b.create_time);
        metadata.created_by = Some(shown_author(b.created_by));
        metadata.origin = Some(b.origin);
        metadata.request = b.request;
        if b.condition.is_some() && status.applies == Some(true) {
            status.applies = None;
        }
        RoleBindingSpec {
            role: b.role,
            role_owner: b.role_owner,
            role_uid: b.role_uid,
            principal: b.principal,
            condition: b.condition.map(torngat_iam::Condition::shown),
        }
    });
    RoleBinding {
        metadata,
        spec,
        status,
    }
}

fn full(of: &Node) -> ApiError {
    ApiError::FailedPrecondition(format!(
        "{} has {MAX_ROLE_BINDINGS_PER_NODE} role bindings, the most there can be on it: remove one, \
         or give roles to groups",
        path(of)
    ))
}

pub(crate) fn too_long() -> ApiError {
    invalid(format!(
        "the role binding is longer than {MAX_ROLE_BINDING_RECORD_LEN} bytes as stored"
    ))
}

/// The state key of the node that a request was decided on as it is now, and its revision:
/// [`changed`] when another object has its name, `NOT_FOUND` when none has.
pub(crate) async fn still_there(
    st: &AppState,
    decided: &NodeRead,
) -> Result<(StateKey, u64), ApiError> {
    let of = &decided.of;
    let there = |s: &StateKey| !matches!(s.state, Life::Gone(_));
    let now = state_now(st, of).await?.filter(|(s, _)| there(s));
    match (decided.state.filter(there), now) {
        (Some(was), Some((now, _))) if was.uid != now.uid => Err(changed(of)),
        (Some(_), Some(now)) => Ok(now),
        _ => Err(ApiError::NotFound(path(of))),
    }
}

/// Writes `changes` on `more` and on the state key of `of` as it was read at that revision, which is
/// put again as it is: what a decision reads changes with it. The revision written; `None`: something
/// moved, to be read again.
pub(crate) async fn write_on(
    by: &Authorized,
    of: &Node,
    (state, at): (StateKey, u64),
    more: Vec<Condition>,
    mut changes: Vec<Operation>,
    log: impl FnOnce(&Result<u64, StoreError>),
) -> Result<Option<u64>, ApiError> {
    changes.push(state_as(of, state.uid, state.state)?);
    let done = write_at(by, of, Some(at), more, changes).await?;
    log(&done);
    match done {
        Ok(revision) => Ok(Some(revision)),
        Err(StoreError::ConditionFailed { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether somebody administers the organization `on`, and nobody would without the local user `user`, or once
/// they are not in the group of local users `from`.
pub(crate) async fn is_only_administrator(
    st: &AppState,
    on: &NodeRead,
    user: Uuid,
    from: Option<Uuid>,
) -> Result<bool, ApiError> {
    let mut given = Given::read(st, on, true).await?;
    given.ask_administrators(st).await?;
    Ok(given.is_only_administrator(user, from))
}

/// The first role binding on `of` that has the predefined role `admin` for one of `these`, whatever its
/// condition or end, or that cannot be read and so may have it.
pub(crate) async fn may_make_admin(
    st: &AppState,
    of: &Node,
    these: &These,
) -> Result<Option<StoredBinding>, ApiError> {
    let (rows, _) = st.seam.read_prefixes(&[given_on(of, "bindings")?]).await?;
    let is_admin = |b: &BindingRecord| {
        let always = BindingRecord {
            condition: None,
            ..b.clone()
        };
        own_local(&b.principal).is_some_and(|(who, is_group)| these.has(who, is_group))
            && gives_admin(&always)
    };
    let mut bindings = decoded(rows).into_iter();
    Ok(bindings.find(|stored| stored.binding.as_ref().is_none_or(is_admin)))
}

/// The other organization that `to` is of.
fn home_of(to: &Grantee) -> Option<&Name> {
    match to {
        Grantee::User(who) | Grantee::Group(who) => who.organization.as_ref(),
        Grantee::ServiceAccount(_) | Grantee::PlatformSupport {} => None,
    }
}

/// Whether `who` is in the place of a local user of the organization itself, or of a group of them.
pub(crate) fn is_own_local(who: &Identity) -> bool {
    who.organization.is_none() && is_local(&who.provider)
}

/// `to`, if they are in the place of a local user of the organization itself or of a group of them, and whether
/// they are a group.
fn own_local(to: &Grantee) -> Option<(&Identity, bool)> {
    let (who, is_group) = match to {
        Grantee::User(who) => (who, false),
        Grantee::Group(who) => (who, true),
        Grantee::ServiceAccount(_) | Grantee::PlatformSupport {} => return None,
    };
    is_own_local(who).then_some((who, is_group))
}

/// Why a local user or a group of whom there is `found` has nothing; the inner `None`: they do. The outer one: it
/// is not known, as they were not asked for or their record cannot be read.
fn why_not(found: Option<&LocalRead>, is_group: bool) -> Option<Option<NotApplied>> {
    match found?.found {
        Found::Unreadable => None,
        Found::Active(_) | Found::Group => Some(None),
        Found::Disabled => Some(Some(NotApplied::UserDisabled)),
        Found::NotThere if is_group => Some(Some(NotApplied::GroupGone)),
        Found::NotThere => Some(Some(NotApplied::UserGone)),
    }
}

/// The other organizations that `these` are of, with their providers. Their local users have none.
fn others<'a>(these: impl IntoIterator<Item = &'a Grantee>) -> Others {
    let mut others = Others::new();
    for to in these {
        if let Grantee::User(who) | Grantee::Group(who) = to
            && let Some(home) = &who.organization
        {
            let named = others.entry(home.clone()).or_default();
            if !is_local(&who.provider) {
                named.insert(who.provider.clone());
            }
        }
    }
    others
}

/// The name of the account that `to` is, if it is one of `org`'s own.
fn account_of<'a>(org: &Name, to: &'a Grantee) -> Option<&'a Name> {
    match to {
        Grantee::ServiceAccount(AccountRef {
            owner: AccountOwner::Organization { org: of },
            account,
            ..
        }) if of == org => Some(account),
        _ => None,
    }
}

/// One view, made by the time `by`, of the accounts of these names of `org` and of the rows under
/// `prefixes`, for a request about `of`. `None`, and a line in the log: it is over the bound of one read.
async fn read_set(
    st: &AppState,
    by: Instant,
    of: &Node,
    org: &Name,
    names: &[&Name],
    prefixes: Vec<Prefix>,
) -> Result<Option<(Accounts, Vec<Rows>)>, ApiError> {
    let keys = names.iter().map(|n| account_key(org, n));
    let keys = keys.collect::<Result<Vec<_>, _>>()?;
    let set = ReadSet::new(keys.clone(), prefixes)?;
    let read = match st.seam.read_set(set, by).await {
        Err(e @ StoreError::SetTooLarge(_)) => {
            unreadable(&path(of), e);
            return Ok(None);
        }
        read => read?,
    };
    let owner = AccountOwner::Organization { org: org.clone() };
    let found = names.iter().zip(keys).zip(&read.keys);
    let accounts = found.map(|((name, key), v)| {
        let decoded = |v: &Versioned| {
            let revision = v.revision;
            let record = AccountRecord::decode(&owner, name.as_str(), &v.value);
            record.map_or(AccountRead::Unreadable, |a| AccountRead::There {
                at: Condition::Revision { key, revision },
                uid: a.uid,
            })
        };
        let read = v.as_ref().map_or(AccountRead::NotThere, decoded);
        ((*name).clone(), read)
    });
    Ok(Some((accounts.collect(), read.prefixes)))
}

/// Who made something ([`Principal::author`]), as a tenant is told it: the name of an administrator
/// key, alone without a `:`, is the operators' own.
pub(crate) fn shown_author(by: String) -> String {
    if by.contains(':') {
        by
    } else {
        "platform".to_owned()
    }
}

/// A role's name and its owner, for messages and the log: the name alone does not say which it is.
/// Nothing else prints the role of a role binding (`a_grant_s_role_is_printed_with_its_owner`).
pub(crate) fn role_as(role: &RoleName, owner: Option<RoleOwner>) -> String {
    match owner {
        None => role.to_string(),
        Some(RoleOwner::Organization) => format!("{role} of the organization"),
        Some(RoleOwner::Platform) => format!("{role} of the platform"),
        Some(RoleOwner::Other) => format!("{role} of an owner that is not known"),
    }
}

/// How many role bindings a refused delete of a provider or a custom role names, and how many
/// tagged nodes that of a tag.
pub(crate) const NAMED: usize = 10;
/// How many rows one read of the search for them has.
pub(crate) const SEARCH: usize = 500;

/// The role bindings, on `root` and in it, that `rests` on what is being deleted: their paths, one
/// more than [`NAMED`] at most. Of the platform's, only those on the platform itself: an
/// organization's role bindings name none of its providers. Nor are those of other organizations
/// looked for, which can name people of this one: they do not hold back what is deleted here.
///
/// Not among them are those that cannot be read, as nobody can say what they name: how many is
/// logged. Nor are those of an object that is gone or was made again, which give nothing.
///
/// Every place that has role bindings is searched: the organization, its folders and its projects.
async fn resting(
    st: &AppState,
    root: &Scope,
    rests: impl Fn(&BindingRecord) -> bool,
) -> Result<Vec<(Node, StoredBinding)>, ApiError> {
    let mut places = vec![given_on(root, "bindings")?];
    if let Scope::Organization { org } = root {
        for below in ["folders", "projects"] {
            let below = Prefix::new("iam", ["orgs", org.as_str(), below]);
            places.push(below.map_err(|e| ApiError::Internal(e.to_string()))?);
        }
    }
    let (mut found, mut damaged) = (Vec::new(), 0_u32);
    // The node of the last one found and, if it is there, what a role binding on it has as the
    // node's uid: the platform has none.
    let mut last: Option<(Node, Option<Option<Uuid>>)> = None;
    for prefix in places {
        let mut after = None;
        loop {
            let rows = st.seam.list(&prefix, after.as_ref(), SEARCH).await?;
            for (key, v) in &rows {
                let Some(of) = node_of(root, key) else {
                    continue;
                };
                let stored = StoredBinding::decode(last_segment(key), &v.value);
                let Some(binding) = &stored.binding else {
                    damaged += 1;
                    continue;
                };
                if !rests(binding) {
                    continue;
                }
                let there = match &last {
                    Some((node, there)) if *node == of => *there,
                    _ => node_uid_now(st, &of).await?,
                };
                if there == Some(binding.node_uid) {
                    found.push((of.clone(), stored));
                    if found.len() > NAMED {
                        return Ok(found);
                    }
                }
                last = Some((of, there));
            }
            if rows.len() < SEARCH {
                break;
            }
            after = rows.into_iter().next_back().map(|(key, _)| key);
        }
    }
    if damaged > 0 {
        tracing::warn!(owner = %path(root), damaged,
            "role bindings that cannot be read do not hold back a delete");
    }
    Ok(found)
}

/// What a role binding on `of` has as the node's uid, if that is there: the platform has none.
async fn node_uid_now(st: &AppState, of: &Node) -> Result<Option<Option<Uuid>>, ApiError> {
    if *of == (Node::Platform {}) {
        return Ok(Some(None));
    }
    let state = state_now(st, of).await?.map(|(s, _)| s);
    let there = state.filter(|s| !matches!(s.state, Life::Gone(_)));
    Ok(there.map(|s| Some(s.uid)))
}

/// The node, `root` or in it, of the role binding at `key`; `None`: it is no role binding's.
fn node_of(root: &Scope, key: &Key) -> Option<Node> {
    let segments: Vec<&str> = key.as_str().split('/').collect();
    match (root, &segments[..]) {
        // Of the platform nothing but its own role bindings is listed.
        (Scope::Platform, _) => Some(root.into()),
        (_, ["iam", "orgs", _, "bindings", _]) => Some(root.into()),
        (Scope::Organization { org }, ["iam", "orgs", _, kind, name, "bindings", _]) => {
            let (org, name) = (org.clone(), Name::new(*name).ok()?);
            match *kind {
                "folders" => Some(Node::Folder { org, folder: name }),
                "projects" => Some(Node::Project { org, project: name }),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Refuses the delete of the provider `what`, of `uid` and owned by `root`, while a role binding
/// names it: whoever has one would lose the role for good, as the uid is never another provider's.
///
/// The caller read the provider disabled before this, and deletes it on the condition that its
/// record is still the one it read. A role binding is made only for a provider that is not disabled,
/// on the same condition: so none is made after this search that the delete does not see.
///
/// One search at a time ([`crate::load::Loads::search`]), as each reads every role binding of the
/// provider's owner and goes on when its client is gone.
pub(crate) async fn none_names(
    st: &AppState,
    root: &Scope,
    uid: Uuid,
    what: &str,
) -> Result<(), ApiError> {
    let found = searched(st, root, |b| match &b.principal {
        Grantee::User(who) | Grantee::Group(who) => who.provider_uid == Some(uid),
        Grantee::ServiceAccount(_) | Grantee::PlatformSupport {} => false,
    });
    let found = found.await?;
    if found.is_empty() {
        return Ok(());
    }
    Err(ApiError::FailedPrecondition(format!(
        "{what} has users or groups with a role, remove these role bindings first: {}",
        some_of(found)
    )))
}

/// [`resting`], in its turn.
async fn searched(
    st: &AppState,
    root: &Scope,
    rests: impl Fn(&BindingRecord) -> bool,
) -> Result<Vec<String>, ApiError> {
    let _turn = turn(st, root)?;
    let found = resting(st, root, rests).await?;
    let paths = found.iter().map(|(of, b)| binding_path(of, &b.id));
    Ok(paths.collect())
}

/// What holds back the delete of `these`, `what`, of the organization `org`: the role bindings on it or in it that
/// name one ([`local_users::named_by`]).
pub(crate) async fn that_name(
    st: &AppState,
    by: &Authorized,
    org: &Name,
    these: &These,
    what: &str,
) -> Result<Option<String>, ApiError> {
    let root = Scope::Organization { org: org.clone() };
    let found = searched(st, &root, |b| {
        own_local(&b.principal).is_some_and(|(who, is_group)| these.has(who, is_group))
    });
    let found = found.await?;
    if found.is_empty() {
        return Ok(None);
    }
    let which = named_to(by, Permission::IamRoleBindingsList, org, found).await?;
    Ok(Some(format!(
        "{what} has a role, remove these role bindings first{which}"
    )))
}

/// The role binding that the approval of the request `id`, one of support when `is_support`, made: for a
/// request that cannot be read, which would say where it is, or whose word is not taken for it. One that cannot
/// be read itself gives nothing.
///
/// The one that the request says it is, `named` on its node, is looked at first, and taken only if it says the
/// same; else all of `root` is searched. That waits a little for its turn, as an access that is to end must not
/// go on for another search.
pub(crate) async fn of_request(
    st: &AppState,
    root: &Scope,
    (id, is_support): (&str, bool),
    named: Option<(&Node, Uuid)>,
) -> Result<Option<BindingRecord>, ApiError> {
    // In another form it is the key of no request.
    let Some(id) = id.parse::<Uuid>().ok().filter(|i| i.to_string() == id) else {
        return Ok(None);
    };
    let is_its = |b: &BindingRecord| {
        b.request == Some(id) && matches!(b.principal, Grantee::PlatformSupport {}) == is_support
    };
    if let Some((of, binding)) = named {
        let binding = binding.to_string();
        let there = st.seam.get(&binding_key(of, &binding)?).await?;
        let there = there.and_then(|v| StoredBinding::decode(&binding, &v.value).binding);
        if let Some(b) = there.filter(is_its)
            && node_uid_now(st, of).await? == Some(b.node_uid)
        {
            return Ok(Some(b));
        }
    }
    let mut failed = 0;
    let _turn = loop {
        failed += 1;
        match turn(st, root) {
            Err(_) if failed < CAS_RETRIES => retry_wait(failed).await,
            turn => break turn?,
        }
    };
    let found = resting(st, root, is_its).await?;
    Ok(found.into_iter().find_map(|(_, stored)| stored.binding))
}

/// The turn to search `root` for what rests on what is being deleted ([`crate::load::Loads::search`]).
pub(crate) fn turn(st: &AppState, root: &Scope) -> Result<SearchTurn, ApiError> {
    let turn = st.loads.search(root);
    turn.ok_or_else(|| ApiError::TooSoon {
        why: "another delete is looking for what rests on what it deletes".into(),
        wait: 1,
    })
}

/// `found` for a message, at most [`NAMED`] of them.
pub(crate) fn some_of(mut found: Vec<String>) -> String {
    let more = if found.len() > NAMED {
        ", and more"
    } else {
        ""
    };
    found.truncate(NAMED);
    format!("{}{more}", found.join(", "))
}

/// Refuses the delete of the organization's own role `what`, while a role binding gives it. One of an
/// earlier role of the name, by its uid, does not hold it back: it gives nothing. With no uid, the
/// role cannot be read, and every one that names it does. Which they are is said to a caller who may
/// list them all.
pub(crate) async fn none_gives(
    st: &AppState,
    by: &Authorized,
    org: &Name,
    (role, uid): (&RoleName, Option<Uuid>),
    what: &str,
) -> Result<(), ApiError> {
    let root = Scope::Organization { org: org.clone() };
    let found = searched(st, &root, |b| {
        b.role_owner == Some(RoleOwner::Organization)
            && b.role == *role
            && uid.is_none_or(|uid| b.role_uid == Some(uid))
    });
    let found = found.await?;
    if found.is_empty() {
        return Ok(());
    }
    let these = named_to(by, Permission::IamRoleBindingsList, org, found).await?;
    Err(ApiError::FailedPrecondition(format!(
        "{what} is given to someone, remove the role bindings that give it first{these}"
    )))
}

/// The role bindings of `org`, its folders and its projects with a condition whose formula `reads`, for
/// the delete of what it reads. One that cannot be read does not count, as it gives nothing.
pub(crate) async fn that_read(
    st: &AppState,
    org: &Name,
    reads: impl Fn(&Formula) -> bool,
) -> Result<Vec<String>, ApiError> {
    let root = Scope::Organization { org: org.clone() };
    searched(st, &root, |b| b.formula().is_some_and(&reads)).await
}

/// What was `found` to rest on what is therefore not deleted, for the end of the refusal: named to a
/// caller who has `permission` on `org`, and nothing to another.
pub(crate) async fn named_to(
    by: &Authorized,
    permission: Permission,
    org: &Name,
    found: Vec<String>,
) -> Result<String, ApiError> {
    let root = Scope::Organization { org: org.clone() };
    // What was found may have come after the decision: a refusal must not leave it out by chance.
    match by.also_now(permission, &root).await {
        Ok(()) => Ok(format!(": {}", some_of(found))),
        // Nor is it told while it is not known whether they may.
        Err(ApiError::PermissionDenied { .. } | ApiError::ConditionUnanswered) => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// A user, a group or an account, for messages and the log: an identifier in quotes, and escaped.
pub(crate) fn shown_as(who: &Grantee) -> String {
    let of = |who: &Identity| match &who.organization {
        Some(org) => format!("{:?} of {} of orgs/{org}", who.id, who.provider),
        None => format!("{:?} of {}", who.id, who.provider),
    };
    match who {
        Grantee::User(who) => format!("user {}", of(who)),
        Grantee::Group(who) => format!("group {}", of(who)),
        Grantee::ServiceAccount(a) => a.owner.full_name(&a.account),
        Grantee::PlatformSupport {} => "the platform's support".to_owned(),
    }
}

/// That `binding` has a condition, not what it says, for the end of a message and of a line of the log.
fn conditional(binding: &BindingRecord) -> &'static str {
    (binding.condition.as_ref()).map_or("", |_| ", with a condition")
}

/// Logs that `binding`, on `of`, was made or removed (`change`), or may have been.
pub(crate) fn log(
    by: &Principal,
    of: &Node,
    binding: &StoredBinding,
    change: &str,
    done: &Result<u64, StoreError>,
) {
    let (uid, what) = match &binding.binding {
        None => (Uuid::nil(), "one that cannot be read".to_owned()),
        Some(b) => {
            let (origin, node) = (b.origin, b.node_uid.unwrap_or_default());
            let (what, who) = (role_as(&b.role, b.role_owner), shown_as(&b.principal));
            let uid = b.role_uid.map(|u| format!(" ({u})")).unwrap_or_default();
            let when = conditional(b);
            let what = format!("{what}{uid} to {who} on {node}, {origin:?}{when}");
            (b.uid, what)
        }
    };
    let change = format!("{change}: {what}");
    let object = binding_path(of, &binding.id);
    log_change(by, "role binding", &object, uid, &change, done);
}

// ---------- the routes, the same for an organization and a project ----------

/// The id of the binding that the path names last, as it was sent.
type Named = Path<Vec<(String, String)>>;

fn binding_id(Path(params): Named) -> Result<String, ApiError> {
    let last = params.into_iter().next_back().map(|(_, id)| id);
    last.ok_or_else(|| ApiError::Internal("a path without the binding's id".into()))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct BindingsQuery {
    page_size: Option<usize>,
    page_token: Option<String>,
    /// Only those that give the role of this name and of `role_owner`: the predefined one without it.
    #[cfg_attr(feature = "describe", schemars(with = "Option<RoleName>"))]
    role: Option<String>,
    role_owner: Option<RoleOwner>,
}

pub async fn list_role_bindings(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<BindingsQuery>,
) -> Result<Show<ListResponse<RoleBinding>>, ApiError> {
    let q = query(q)?;
    let role = q.role.map(RoleName::new).transpose().map_err(invalid)?;
    if q.role_owner == Some(RoleOwner::Other) {
        return Err(invalid("role_owner is organization or platform"));
    }
    if role.is_none() && q.role_owner.is_some() {
        return Err(invalid("role_owner is given with role"));
    }
    let on = authorized.node()?;
    if let Some(t) = &q.page_token {
        binding_key(&on.of, t).map_err(|_| invalid("page_token is no id of a role binding"))?;
    }
    let mut given = Given::read(&st, on, false).await?;
    // One that cannot be read says no role.
    let asked = |b: &StoredBinding| {
        role.as_ref().is_none_or(|role| {
            let spec = given.shown(b).spec;
            spec.is_some_and(|s| (&s.role, s.role_owner) == (role, q.role_owner))
        })
    };
    // In the order of their ids, which is their keys'.
    let after = |b: &StoredBinding| q.page_token.as_ref().is_none_or(|t| b.id > *t);
    let (these, next) = {
        let all = given.on.bindings.iter();
        let mut left = all.filter(|b| after(b) && asked(b)).peekable();
        let size = pages::size(q.page_size);
        let these: Vec<_> = left.by_ref().take(size).cloned().collect();
        let next = left.peek().and(these.last()).map(|b| b.id.clone());
        (these, next)
    };
    let shown = given.show(&st, &these).await?;
    let items = these.into_iter().map(|b| b.id).zip(shown);
    Ok(Show(pages::of(q.page_size, items, next)))
}

pub async fn get_role_binding(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    params: Named,
) -> Result<Show<RoleBinding>, ApiError> {
    let id = binding_id(params)?;
    let mut given = Given::read(&st, authorized.node()?, false).await?;
    let found = [given.find(&id)?.clone()];
    let shown = given.show(&st, &found).await?.pop();
    let shown = shown.ok_or_else(|| ApiError::Internal("a role binding not shown".into()))?;
    Ok(Show(shown))
}

/// `GET .../policy`: all that counts on a node, its own role bindings and those above it, whole. Of
/// a node above, only for a caller who may list them there; anyone else is told that there is such a
/// node, which its path says already, and not whether it has any. So is a caller whose condition for that
/// has no answer. Each node's are of one moment, and not of the same one.
pub async fn get_policy(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
) -> Result<Show<Policy>, ApiError> {
    let on = authorized.node()?;
    let mut above = authorized.above().to_vec();
    // Those of a user are there with the decision.
    if above.len() == 1 {
        above.extend(folders::above(&st.loads, &st.seam, on).await?);
    }
    let mut own = Given::read(&st, on, false).await?;
    let mut policy = Policy {
        node: own.on.node.clone(),
        etag: etag(st.cluster, own.at),
        bindings: own.show_all(&st).await?,
        inherited_hidden: false,
    };
    // Gives back its turn: no request waits for one while it has another.
    drop(own);
    for above in &above {
        let list = Permission::IamRoleBindingsList;
        match authorized.also(list, &above.of).await {
            Ok(()) => {
                let mut given = Given::read(&st, above, false).await?;
                policy.bindings.extend(given.show_all(&st).await?);
            }
            // One whose list may be theirs under a condition without an answer too: the rest of the
            // policy does not wait for it.
            Err(ApiError::PermissionDenied { .. } | ApiError::ConditionUnanswered) => {
                policy.inherited_hidden = true;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Show(policy))
}

pub async fn create_role_binding(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<Tagged<CreateRoleBindingRequest>>,
) -> Result<Show<RoleBinding>, ApiError> {
    let Tagged(asked) = body(b)?;
    let on = authorized.node()?.clone();
    asked.validate_on(&on.of)?;
    let within = authorized.within()?;
    in_own_task(async move { create_in(&st, &by, &within.by, &on, asked).await }).await
}

/// The rest of [`create_role_binding`], for the node it was decided on.
async fn create_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    CreateRoleBindingRequest { mut spec }: CreateRoleBindingRequest,
) -> Result<Show<RoleBinding>, ApiError> {
    let org = on.of.org();
    let org = org.ok_or_else(|| ApiError::Internal("not of the platform".into()))?;
    let reach = Reach::of(by, org, [&spec.principal]);
    let gives = Gives::Role(spec.role.clone(), spec.role_owner, reach);
    authorized.giving(gives.clone()).await?;
    let asked = Checked::of(st, org, spec.condition.take()).await?;
    let uid = Uuid::now_v7();
    let key = binding_key(&on.of, &uid.to_string())?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        // Before the tags are read, what the organization agreed to, and its local user.
        let to = &spec.principal;
        let above = if asked.is_some() || home_of(to).is_some() || own_local(to).is_some() {
            root_again(st, &on.of).await?
        } else {
            None
        };
        let (as_read, again) = above.unzip();
        let given = Given::read_for(st, on, &spec.principal).await?;
        resolved(&on.of, Some(given.state))?;
        let (role_uid, role) = given.role(&spec.role, spec.role_owner)?;
        let (principal, there) = given.grantee(&spec.principal)?;
        let condition = match &asked {
            None => None,
            Some(asked) => Some(asked.with_uids(st, org).await?),
        };
        // Who deletes a tag or a local user looks for what names it by that key alone.
        let again = again.filter(|_| condition.is_some() || own_local(to).is_some());
        let record = BindingRecord {
            v: Format,
            uid,
            node: given.on.node.clone(),
            node_uid: Some(given.state.uid),
            role: spec.role.clone(),
            role_owner: spec.role_owner,
            role_uid,
            principal,
            create_time: now(),
            created_by: by.author(),
            origin: Origin::Direct,
            request: None,
            condition,
        };
        if let Err(mut refused) = given.takes(&record) {
            // Gives back its turn: what is asked now can wait for the formula program.
            drop(given);
            if let ApiError::AlreadyGiven { id, .. } = &mut refused {
                let list = Permission::IamRoleBindingsList;
                match authorized.also(list, &on.of).await {
                    Ok(()) => {}
                    // Nor is it told while it is not known whether they may.
                    Err(ApiError::PermissionDenied { .. } | ApiError::ConditionUnanswered) => {
                        *id = None;
                    }
                    // Not in one view with the decision, which the role binding found may have come
                    // after: both again, or the refusal would leave the id out by chance.
                    Err(ApiError::PermissionUnchecked | ApiError::PermissionUnread) => {
                        authorized.giving(gives.clone()).await?;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            return Err(refused);
        }
        let value = record.encode()?.ok_or_else(too_long)?;
        let absent = Condition::Absent { key: key.clone() };
        let conditions = [absent]
            .into_iter()
            .chain(there)
            .chain(role)
            .chain(as_read)
            .collect();
        let put = Operation::Put {
            key: key.clone(),
            value,
        };
        let changes = [put].into_iter().chain(again).collect();
        let made = StoredBinding {
            id: uid.to_string(),
            binding: Some(record),
        };
        let shown = given.shown(&made);
        let logged = |done: &_| log(by, &on.of, &made, "created", done);
        if given.write(authorized, conditions, changes, logged).await? {
            return Ok(Show(shown));
        }
    }
    Err(changed(&on.of))
}

pub async fn delete_role_binding(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    params: Named,
) -> Result<Show<Empty>, ApiError> {
    let id = binding_id(params)?;
    in_own_task(async move { delete_in(&st, &by, &authorized, &id).await }).await
}

/// Removes the binding `id`, also while its project or folder is being deleted: whoever has a role
/// there must be able to lose it. That moves the state key, and the delete then looks again
/// ([`crate::tenancy::delete`]). Not while its organization is: nothing is left in one, and its role
/// bindings go with it.
///
/// The last that gives somebody `admin` on the organization goes only while the organization's super
/// admin opens, which gives `admin` again. That is so when it is written too: a recovery meanwhile
/// changes the account's code, and all is read again.
async fn delete_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    id: &str,
) -> Result<Show<Empty>, ApiError> {
    let on = authorized.node()?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let mut given = Given::read(st, on, true).await?;
        let found = given.find(id)?.clone();
        if matches!(on.of, Node::Organization { .. }) {
            resolved(&on.of, Some(given.state))?;
            if found.binding.as_ref().is_some_and(gives_admin) {
                given.ask_administrators(st).await?;
            }
        }
        let mut as_read = Vec::new();
        if given.is_last_administrator(&found) {
            let account = passkey::read(st, &given.org).await?;
            if opens(&account).0 != SuperAdminState::Open {
                return Err(ApiError::WouldLockOut(format!(
                    "{} is the last role binding that gives someone the role admin on {}, whose \
                     super admin does not open: without it, nobody could administer the \
                     organization. Give admin to someone else first",
                    binding_path(&on.of, id),
                    path(&on.of)
                )));
            }
            as_read = account.as_read();
        }
        let key = binding_key(&on.of, id)?;
        let logged = |done: &_| log(by, &on.of, &found, "removed", done);
        // What an approval gave is over, and its request says so.
        let request = without_its_binding(st, by, &given.org, &found).await?;
        let (was, marked) = request.unzip();
        let gone = [Operation::Delete { key }].into_iter().chain(marked);
        as_read.extend(was);
        let done = given.write(authorized, as_read, gone.collect(), logged);
        if done.await? {
            return Ok(Show(Empty {}));
        }
    }
    Err(changed(&on.of))
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde_json::{Value, json};
    use torngat_api::iam::MAX_PRINCIPAL_ID_LEN;
    use torngat_store::{Precondition, Store};

    use super::*;
    use crate::auth::proof::let_in;
    use crate::tenancy::state_key;
    use crate::testing;

    fn acme() -> Scope {
        let org = Name::new("acme").unwrap();
        Scope::Organization { org }
    }

    /// Where what is stored of a folder is, and that nothing takes it for the scope of a resource.
    #[test]
    fn what_is_stored_of_a_folder() {
        let (org, folder) = (Name::new("acme").unwrap(), Name::new("eng").unwrap());
        let eng = Node::Folder { org, folder };
        let keys = [
            crate::tenancy::record_key(&eng),
            state_key(&eng),
            binding_key(&eng, "b"),
        ];
        let keys = keys.map(|k| k.unwrap().as_str().to_owned());
        let want = [
            "tenancy/orgs/acme/folders/eng",
            "tenancy/state/orgs/acme/folders/eng",
            "iam/orgs/acme/folders/eng/bindings/b",
        ];
        assert_eq!(keys, want);
        let its = binding_key(&eng, "b").unwrap();
        assert!(its.has_prefix(&given_on(&eng, "bindings").unwrap()));
        assert_eq!(path(&eng), "orgs/acme/folders/eng");
        assert!(crate::tenancy::scope_of(&eng).is_err());
        assert!(crate::tags::tags_at(&eng).is_err());
        // Its state is read as a folder's, which is never `gone`.
        let read = |state| {
            let value = StateKey {
                uid: Uuid::now_v7(),
                state,
            }
            .encode()
            .unwrap();
            crate::tenancy::read_state(&eng, &Versioned { value, revision: 1 })
        };
        assert_eq!(read(Life::Active).unwrap().state, Life::Active);
        assert!(read(Life::Gone(now())).is_err());
        let asked = Permission::TenancyProjectsGet;
        // Where nothing is stored of one, nothing is found of it or above it.
        let read = crate::load::Loads::absent(&torngat_iam::Who::Key, &eng, asked);
        let nodes = read.unwrap().nodes;
        assert!(nodes.len() == 2 && nodes[1].of == eng);
        assert!(nodes.iter().all(|n| n.state.is_none()));
    }

    fn idp() -> Key {
        store_key("iam", &["orgs", "acme", "providers", "idp"]).unwrap()
    }

    fn user(id: &str) -> Value {
        json!({"kind": "user", "provider": "idp", "id": id})
    }

    /// The API's state on a store with the organization `acme`, its provider `idp` and its project
    /// `web`.
    async fn env() -> (AppState, Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = testing::open_store(dir.path()).await;
        testing::write_project(&store, "acme", "web").await;
        let record = json!({
            "metadata": {"name": "idp", "scope": acme(), "uid": Uuid::from_u128(7)},
            "spec": {"issuer": "https://idp.example", "audiences": ["a"], "disabled": false},
        });
        let record = record.to_string().into_bytes();
        store.put(idp(), record, Precondition::None).await.unwrap();
        let st = testing::state_of(crate::routes::Side::Tenant, &store, dir.path());
        (st, store, dir)
    }

    /// A guest never reads as the organization's own person of the same identifier, in a message or in
    /// the log.
    #[test]
    fn a_guest_is_shown_with_their_organization() {
        let shown = |kind: &str, org: Option<&str>| {
            let mut who = json!({"kind": kind, "provider": "corp", "id": "ann"});
            if let Some(org) = org {
                who["organization"] = json!(org);
            }
            shown_as(&serde_json::from_value(who).unwrap())
        };
        assert_eq!(shown("user", None), r#"user "ann" of corp"#);
        assert_eq!(shown("group", None), r#"group "ann" of corp"#);
        let theirs = shown("user", Some("partner"));
        assert_eq!(theirs, r#"user "ann" of corp of orgs/partner"#);
        let theirs = shown("group", Some("partner"));
        assert_eq!(theirs, r#"group "ann" of corp of orgs/partner"#);
    }

    /// One that would be longer than a role binding is read is refused, and nothing is stored: a
    /// user whose identifier JSON escapes gives a role to another such. To anyone else it is given.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_grant_over_its_bound_is_refused() {
        let (st, store, _dir) = env().await;
        let quoted = "\"".repeat(MAX_PRINCIPAL_ID_LEN);
        let person = testing::person(7, &quoted);
        let authorized = let_in(&st, &acme()).await.unwrap();
        let on = authorized.node().unwrap();
        let give = async |id: &str| {
            let asked = json!({"spec": {"role": "viewer", "principal": user(id)}});
            let asked = serde_json::from_value(asked).unwrap();
            create_in(&st, &person, &authorized, on, asked).await
        };
        let refused = give(&quoted).await.err().unwrap();
        assert!(matches!(refused, ApiError::InvalidArgument(_)), "{refused}");
        assert!(refused.to_string().contains("1536 bytes"), "{refused}");
        let all = given_on(&acme(), "bindings").unwrap();
        assert!(store.list(&all, None, 1).await.unwrap().is_empty());
        assert!(give("ann").await.is_ok());
        store.shutdown().await.unwrap();
    }

    /// A role binding is written on what it was decided from: once the node's role bindings, or the
    /// provider it names, changed since they were read, it is not, and all is read again. On a
    /// project too, whose state key a change of a provider does not move.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_role_binding_is_made_on_what_was_read() {
        let (st, store, _dir) = env().await;
        let web = Scope::Project {
            org: Name::new("acme").unwrap(),
            project: Name::new("web").unwrap(),
        };
        let idp = idp();
        let record = store.get(&idp).await.unwrap().unwrap().value;
        let change = async |key: &Key, value: &[u8]| {
            let put = store.put(key.clone(), value.to_vec(), Precondition::None);
            put.await.unwrap();
        };
        let ann: Grantee = serde_json::from_value(user("ann")).unwrap();
        for on in [&acme(), &web] {
            let by = let_in(&st, on).await.unwrap();
            let state = state_key(on).unwrap();
            let as_it_is = store.get(&state).await.unwrap().unwrap().value;
            let new = binding_key(&on.into(), "new").unwrap();
            for (what, write) in [
                ("nothing", None),
                ("a role binding", Some((&state, &as_it_is))),
                ("the provider", Some((&idp, &record))),
            ] {
                let given = Given::read(&st, by.node().unwrap(), false).await.unwrap();
                let (_, provider) = given.grantee(&ann).unwrap();
                if let Some((key, value)) = write {
                    change(key, value).await;
                }
                let made = Operation::Put {
                    key: new.clone(),
                    value: b"{}".to_vec(),
                };
                let made = given.write(&by, vec![provider.unwrap()], vec![made], |_| ());
                let made = made.await;
                assert_eq!(made.unwrap(), what == "nothing", "{what} on {on:?}");
                let stored = store.get(&new).await.unwrap().is_some();
                assert_eq!(stored, what == "nothing", "{what} on {on:?}");
                if stored {
                    store.delete(new.clone(), Precondition::None).await.unwrap();
                }
            }
        }
        store.shutdown().await.unwrap();
    }
}
