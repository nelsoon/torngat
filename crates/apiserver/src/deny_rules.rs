//! An organization's deny rules (#560): their routes and their writes.
//!
//! In the keyspace `iam`, `orgs/<org>/denyrules/<name>` ([`DenyRuleRecord`]), those on a project of
//! it among them. A rule is made and deleted, never changed. Both put the organization's state key
//! again, as it is, on the condition that it is the one that was read before the rules were. So
//! their number is exact, and whatever was decided without a rule, or by one, is decided again
//! ([`crate::auth::proof`]), which sees a rule by that key alone.
//!
//! Who may list, read and delete the rules is decided without them ([`Permission::deniable`]), and
//! nothing that does so here needs a rule to be readable, or their number to be one there can be: the
//! organization's administrator can repair them, whatever is stored.

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::deny::{
    CreateDenyRuleRequest, DenyPrincipal, DenyRule, DenyRuleError, DenyRuleMeta, DenyRuleSpec,
    DenyRuleState, DenyRuleStatus, MAX_DENY_RULES_PER_ORGANIZATION, NamedUser, NewDenyRuleSpec,
};
use torngat_api::iam::{AccountOwner, Identity, Node};
use torngat_api::tenancy::State as Life;
use torngat_api::view::Empty;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{DenyRuleRecord, Format, Formula, Permission, Principal, StoredDenyRule};
use torngat_store::{Condition, Key, Operation, Prefix, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::conditions::save::Checked;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, in_own_task, last_segment, name, now, query,
};
use crate::identity_providers::nameable;
use crate::load::NodeRead;
use crate::local_users::{self, Found, Locals, These, is_local, is_own};
use crate::merge::Tagged;
use crate::outside::{Agreed, Others, agreed_with, not_agreed};
use crate::pages;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{is_own_local, named_to, shown_author, some_of, still_there, write_on};
use crate::tenancy::{Body, changed, log_change, path, resolved, state_key, state_now};
use crate::{ApiError, AppState, service_accounts};

impl From<DenyRuleError> for ApiError {
    fn from(e: DenyRuleError) -> Self {
        invalid(e)
    }
}

// Both written out from the keyspace on, for the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`).

/// `rule` is any that a key can have, not a [`Name`] alone: what another program stored is deleted
/// too.
fn rule_key(org: &Name, rule: &str) -> Result<Key, ApiError> {
    Key::new("iam", ["orgs", org.as_str(), "denyrules", rule])
        .map_err(|_| invalid("invalid deny rule name"))
}

fn rules_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "denyrules"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn rule_path(org: &Name, rule: &str) -> String {
    format!("orgs/{org}/denyRules/{rule}")
}

/// The project that a rule is on; `None`: it is on the organization itself. No request makes one on
/// anything else yet.
fn project_of(on: &Node) -> Result<Option<Scope>, ApiError> {
    match on.clone() {
        Node::Organization { .. } => Ok(None),
        Node::Project { org, project } => Ok(Some(Scope::Project { org, project })),
        Node::Folder { .. } | Node::Platform {} => Err(ApiError::Internal(format!(
            "what is on {on} is not judged yet"
        ))),
    }
}

const KIND: &str = "deny rule";

/// The rule stored as `v` under the name `rule` of the organization `on`, as it is answered. Of one
/// that cannot be used, that alone is said, with what deletes it. `are_read` is as [`users_named`] says.
async fn shown(
    st: &AppState,
    on: &NodeRead,
    rule: &str,
    v: &Versioned,
    are_read: &mut bool,
) -> DenyRule {
    let mut metadata = DenyRuleMeta {
        name: rule.to_owned(),
        etag: Some(etag(st.cluster, v.revision)),
        uid: None,
        node: None,
        node_uid: None,
        create_time: None,
        created_by: None,
    };
    let stored = StoredDenyRule::decode(rule, &v.value);
    let Some(read) = stored.of(&on.of, on.state.map(|s| s.uid)) else {
        let state = Some(DenyRuleState::Unreadable);
        return DenyRule {
            metadata,
            spec: None,
            status: DenyRuleStatus {
                state,
                local_users: Vec::new(),
            },
        };
    };
    let record = read.record().clone();
    let state = match project_of(&record.node) {
        Ok(None) => Some(DenyRuleState::Active),
        // Not said when it cannot be read, which is in the log: that holds up no list.
        Err(_) => None,
        Ok(Some(of)) => state_now(st, &of).await.ok().map(|now| {
            let is_it = now.is_some_and(|(s, _)| {
                s.uid == record.node_uid && !matches!(s.state, Life::Gone(_))
            });
            if is_it {
                DenyRuleState::Active
            } else {
                DenyRuleState::NodeGone
            }
        }),
    };
    let local_users = users_named(st, on, &record.spec, are_read).await;
    metadata.uid = Some(record.uid);
    metadata.node = Some(record.node);
    metadata.node_uid = Some(record.node_uid);
    metadata.create_time = Some(record.create_time);
    metadata.created_by = Some(shown_author(record.created_by));
    let condition = record.condition.map(torngat_iam::Condition::shown);
    DenyRule {
        metadata,
        spec: Some(DenyRuleSpec::new(record.spec, condition)),
        status: DenyRuleStatus { state, local_users },
    }
}

/// `p`, if they are in the place of a local user of the organization itself or of a group of them, and whether
/// they are a group.
fn own_local(p: &DenyPrincipal) -> Option<(&Identity, bool)> {
    let (who, is_group) = match p {
        DenyPrincipal::User(who) => (who, false),
        DenyPrincipal::Group(who) => (who, true),
        _ => return None,
    };
    is_own(who).then_some((who, is_group))
}

/// The local users of the organization `on` that `spec` names and of whom something is known. None when they
/// cannot be read, which is in the log: that holds up no list, and no answer to who made the rule. `are_read`
/// is then false, and they are not asked for again: a read that fails can take long.
async fn users_named(
    st: &AppState,
    on: &NodeRead,
    spec: &NewDenyRuleSpec,
    are_read: &mut bool,
) -> Vec<NamedUser> {
    let named = spec.principals.iter().chain(&spec.except);
    let named: Vec<_> = named
        .filter_map(own_local)
        .filter(|(_, is_group)| !is_group)
        .collect();
    let (Some(org), Some(state), false) = (on.of.org(), on.state, named.is_empty()) else {
        return Vec::new();
    };
    if !*are_read {
        return Vec::new();
    }
    let found = local_users::find(st, (org, state.uid), named.iter().copied(), st.loads.by()).await;
    let found = found.unwrap_or_else(|why| {
        tracing::warn!(%org, %why, "the local users that a deny rule names were not read: it is shown without them");
        *are_read = false;
        Locals::default()
    });
    let out = named.into_iter().filter_map(|(who, _)| {
        let state = match found.of(who, false)? {
            Found::Disabled => NamedUserState::Disabled,
            Found::NotThere => NamedUserState::Gone,
            Found::Active(_) | Found::Unreadable | Found::Group => return None,
        };
        Some((who.id.clone(), state))
    });
    // Each once, in the order of their uids.
    let out: BTreeMap<_, _> = out.collect();
    let out = out.into_iter();
    out.map(|(id, state)| NamedUser { id, state }).collect()
}

// ---------- the routes ----------

pub async fn list_deny_rules(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<DenyRule>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let after = q.page_token.map(|t| rule_key(&org, &t)).transpose()?;
    let read = pages::rows(
        &st,
        &rules_of(&org)?,
        after.as_ref(),
        pages::size(q.page_size),
    )
    .await?;
    let on = authorized.node()?;
    let mut items = Vec::with_capacity(read.rows.len());
    let mut are_read = true;
    for (key, v) in &read.rows {
        let id = last_segment(key);
        let rule = shown(&st, on, id, v, &mut are_read).await;
        items.push((id.to_owned(), rule));
    }
    let next = items.last().filter(|_| read.more);
    let next = next.map(|(id, _)| id.clone());
    Ok(Show(pages::of(q.page_size, items, next)))
}

pub async fn get_deny_rule(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, rule)): Path<(String, String)>,
) -> Result<Show<DenyRule>, ApiError> {
    let org = name("organization", &org)?;
    authorized.there()?;
    let found = st.seam.get(&rule_key(&org, &rule)?).await?;
    let found = found.ok_or_else(|| ApiError::NotFound(rule_path(&org, &rule)))?;
    let on = authorized.node()?;
    Ok(Show(shown(&st, on, &rule, &found, &mut true).await))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateDenyRuleQuery {
    deny_rule_id: String,
}

pub async fn create_deny_rule(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateDenyRuleQuery>,
    b: Body<Tagged<CreateDenyRuleRequest>>,
) -> Result<Show<DenyRule>, ApiError> {
    let id = name(KIND, &query(q)?.deny_rule_id)?;
    let org = name("organization", &org)?;
    let Tagged(asked) = body(b)?;
    asked.validate()?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    if asked.node.org() != Some(&org) {
        return Err(invalid("node: it is not in this organization"));
    }
    for (at, name) in asked.spec.permissions.iter().enumerate() {
        let why = match Permission::from_name(name) {
            None => "there is no such permission",
            Some(p) if !p.deniable() => "no deny rule can take this permission away",
            Some(_) => continue,
        };
        return Err(invalid(format!("permissions[{at}]: {why}")));
    }
    in_own_task(async move { create_in(&st, &by, &within.by, &on, (&org, id), asked).await }).await
}

/// The rest of [`create_deny_rule`]. Its write has at most as many conditions as the store takes
/// (`the_largest_deny_rule_is_made`).
async fn create_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, id): (&Name, Name),
    mut asked: CreateDenyRuleRequest,
) -> Result<Show<DenyRule>, ApiError> {
    let (key, what) = (rule_key(org, id.as_str())?, rule_path(org, id.as_str()));
    let project = project_of(&asked.node)?;
    let condition = Checked::of(st, org, asked.spec.condition.take()).await?;
    let mut record = DenyRuleRecord {
        v: Format,
        uid: Uuid::now_v7(),
        name: id,
        node: asked.node,
        node_uid: Uuid::nil(),
        spec: asked.spec,
        create_time: now(),
        created_by: by.author(),
        condition: None,
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        record.node_uid = resolved(&on.of, Some(at.0))?;
        // Each that is stored counts, whether it can be read or not.
        let most = MAX_DENY_RULES_PER_ORGANIZATION;
        let rows = st.seam.list(&rules_of(org)?, None, most).await?;
        if rows.iter().any(|(k, _)| *k == key) {
            return Err(ApiError::AlreadyExists(what));
        }
        if rows.len() >= most {
            return Err(ApiError::FailedPrecondition(format!(
                "{} has {most} deny rules, the most there can be: delete one",
                path(&on.of)
            )));
        }
        let mut was = vec![Condition::Absent { key: key.clone() }];
        if let Some(of) = &project {
            let now = state_now(st, of).await?;
            record.node_uid = resolved(of, now.map(|(state, _)| state))?;
            let key = state_key(of)?;
            was.extend(now.map(|(_, at)| as_read(key, at)));
        }
        was.extend(with_uids(st, (org, at.0.uid), &mut record.spec).await?);
        if let Some(condition) = &condition {
            record.condition = Some(condition.with_uids(st, org).await?);
        }
        let value = record.encode().map_err(invalid)?;
        let put = Operation::Put {
            key: key.clone(),
            value: value.clone(),
        };
        let log = |done: &_| log_change(by, KIND, &what, record.uid, "made", done);
        if let Some(revision) = write_on(authorized, &on.of, at, was, vec![put], log).await? {
            let made = Versioned { value, revision };
            return Ok(Show(
                shown(st, on, record.name.as_str(), &made, &mut true).await,
            ));
        }
    }
    Err(changed(&on.of))
}

/// Gives each principal of `spec`, an exception too, the uid of what has its name now: the conditions
/// that it still has, one for each, as the store takes no two on one key. Of another organization there is
/// one in all, on its state key, whatever is named of it. For the local users of the organization itself,
/// which has the `uid`, there is none: its state key, read before this, is the condition of the write.
async fn with_uids(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    spec: &mut NewDenyRuleSpec,
) -> Result<Vec<Condition>, ApiError> {
    let mut providers = BTreeMap::new();
    let mut accounts = BTreeMap::new();
    let mut others = Others::new();
    for p in spec.principals.iter().chain(&spec.except) {
        let who = match p {
            DenyPrincipal::User(who) | DenyPrincipal::Group(who) => Some(who),
            _ => None,
        };
        let of_local = who.filter(|who| is_local(&who.provider));
        if let Some(who) = of_local {
            local_users::check_named(org, who, matches!(p, DenyPrincipal::Group(_)))?;
        }
        if let Some(home) = p.organization() {
            let named = others.entry(home.clone()).or_default();
            let provider = who.filter(|_| of_local.is_none());
            named.extend(provider.map(|who| who.provider.clone()));
        }
    }
    let local = spec.principals.iter().chain(&spec.except);
    let local = local.filter_map(own_local);
    let locals = local_users::find(st, (org, uid), local, st.loads.by()).await?;
    let agreed = agreed_with(st, org, &others, st.loads.by()).await?;
    for p in spec.principals.iter_mut().chain(&mut spec.except) {
        let is_group = matches!(p, DenyPrincipal::Group(_));
        let home = p.organization().map(|home| {
            let agreed = agreed.get(home);
            agreed.ok_or_else(|| not_agreed(org, home))
        });
        let home = home.transpose()?;
        match p {
            DenyPrincipal::User(who) | DenyPrincipal::Group(who) => {
                if let Some(home) = home {
                    who.organization_uid = Some(home.uid());
                    who.provider_uid = Some(home.provider(&who.provider)?);
                    continue;
                }
                if is_local(&who.provider) {
                    local_users::check_there(who, is_group, locals.of(who, is_group))?;
                    who.provider_uid = Some(uid);
                    continue;
                }
                if !providers.contains_key(&who.provider) {
                    let read = nameable(st, org, &who.provider).await?;
                    providers.insert(who.provider.clone(), read);
                }
                who.provider_uid = providers.get(&who.provider).map(|(uid, _)| *uid);
            }
            DenyPrincipal::ServiceAccount(a) => {
                let name = a.owner.full_name(&a.account);
                if !accounts.contains_key(&name) {
                    let read = service_accounts::nameable(st, org, a).await?;
                    accounts.insert(name.clone(), read);
                }
                a.account_uid = accounts.get(&name).map(|(uid, _)| *uid);
            }
            DenyPrincipal::Outside(other) => other.organization_uid = home.map(Agreed::uid),
            DenyPrincipal::All {} | DenyPrincipal::Users {} | DenyPrincipal::ServiceAccounts {} => {
            }
        }
    }
    let named = providers.into_values().chain(accounts.into_values());
    let named = named.map(|(_, read)| read);
    Ok(named.chain(agreed.values().map(Agreed::as_read)).collect())
}

pub async fn delete_deny_rule(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, rule)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let org = name("organization", &org)?;
    let asked = query(q)?.etag.map(Etag);
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { delete_in(&st, &by, &within.by, &on, (&org, &rule), asked).await })
        .await
}

/// The rest of [`delete_deny_rule`]: of any that is stored, whether it can be read or not.
async fn delete_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, rule): (&Name, &str),
    asked: Option<Etag>,
) -> Result<Show<Empty>, ApiError> {
    let (key, what) = (rule_key(org, rule)?, rule_path(org, rule));
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        resolved(&on.of, Some(at.0))?;
        let old = st.seam.get(&key).await?;
        let old = old.ok_or_else(|| ApiError::NotFound(what.clone()))?;
        check_etag(st.cluster, asked.as_ref(), &old)?;
        let read = StoredDenyRule::decode(rule, &old.value);
        let uid = read.rule.map_or(Uuid::nil(), |r| r.record().uid);
        let was = vec![as_read(key.clone(), old.revision)];
        let gone = Operation::Delete { key: key.clone() };
        let log = |done: &_| log_change(by, KIND, &what, uid, "deleted", done);
        let done = write_on(authorized, &on.of, at, was, vec![gone], log).await?;
        if done.is_some() {
            return Ok(Show(Empty {}));
        }
    }
    Err(changed(&on.of))
}

/// Refuses the delete of the identity provider `name`, `what`, while a deny rule is about a user or a
/// group of it: signed in through another one, they would no longer be who the rule names. An
/// exception for one does not hold it back: it then lets nobody through. A rule that cannot be read
/// could name it, and does hold it back.
///
/// As for role bindings ([`crate::role_bindings::none_names`]), the provider was read disabled, or
/// damaged, before this, and no rule is made that names one of those: so none is made after this
/// search that the delete does not see.
pub(crate) async fn none_names(
    st: &AppState,
    org: &Name,
    name: &Name,
    what: &str,
) -> Result<(), ApiError> {
    // A provider's name is never another one's in the organization, but can be one of another's.
    let of_it = |p: &DenyPrincipal| match p {
        DenyPrincipal::User(who) | DenyPrincipal::Group(who) => {
            who.organization.is_none() && who.provider == *name
        }
        _ => false,
    };
    let names = format!("{what} has users or groups that deny rules name");
    none_is_about(st, org, of_it, &names).await
}

/// Refuses the delete of the organization's own service account `name`, `what`, while a deny rule is
/// about it: one made again under the name is another, and the rule would not hold it. By its `uid`,
/// or by its name when its record cannot be read. An exception, and a rule that cannot be read, are as
/// for a provider ([`none_names`]).
///
/// The delete and the create of a rule are both made on the organization's state key as it was read
/// before, and put it again: whichever comes second is decided again.
pub(crate) async fn none_names_account(
    st: &AppState,
    org: &Name,
    name: &Name,
    uid: Option<Uuid>,
    what: &str,
) -> Result<(), ApiError> {
    let owner = AccountOwner::Organization { org: org.clone() };
    let is_it = |p: &DenyPrincipal| match (p, uid) {
        (DenyPrincipal::ServiceAccount(a), Some(_)) => a.account_uid == uid,
        (DenyPrincipal::ServiceAccount(a), None) => a.account == *name && a.owner == owner,
        _ => false,
    };
    none_is_about(st, org, is_it, &format!("deny rules name {what}")).await
}

/// What holds back the delete of `these`, `what`, of the organization `org`: the deny rules that are about one
/// ([`local_users::named_by`]). An exception, and a rule that cannot be read, are as for a provider
/// ([`none_names`]).
pub(crate) async fn that_name(
    st: &AppState,
    by: &Authorized,
    org: &Name,
    these: &These,
    what: &str,
) -> Result<Option<String>, ApiError> {
    let is_it =
        |p: &DenyPrincipal| own_local(p).is_some_and(|(who, is_group)| these.has(who, is_group));
    let found = about(st, org, is_it).await?;
    if found.is_empty() {
        return Ok(None);
    }
    let which = named_to(by, Permission::IamDenyRulesList, org, found).await?;
    Ok(Some(format!(
        "deny rules name {what}, delete these rules first{which}"
    )))
}

/// The deny rules of `org` that are about a principal that `is_it`; refused when one cannot be read.
async fn about(
    st: &AppState,
    org: &Name,
    is_it: impl Fn(&DenyPrincipal) -> bool,
) -> Result<Vec<String>, ApiError> {
    let rules = all_of(st, org).await?;
    let rules = rules.map_err(ApiError::FailedPrecondition)?;
    let named = rules.iter().map(torngat_iam::DenyRule::record);
    let found = named.filter(|r| r.spec.principals.iter().any(&is_it));
    Ok(found.map(|r| rule_path(org, r.name.as_str())).collect())
}

/// Refuses while a deny rule of `org` is about a principal that `is_it`, which `names` says, or cannot
/// be read.
async fn none_is_about(
    st: &AppState,
    org: &Name,
    is_it: impl Fn(&DenyPrincipal) -> bool,
    names: &str,
) -> Result<(), ApiError> {
    let found = about(st, org, is_it).await?;
    if found.is_empty() {
        return Ok(());
    }
    Err(ApiError::FailedPrecondition(format!(
        "{names}, delete these rules first: {}",
        some_of(found)
    )))
}

/// The deny rules of `org` with a condition whose formula `reads`, for the delete of what it reads;
/// refused when one cannot be read, as it could too. One on a project that is gone counts, as it can
/// be deleted. The write that this is for is made on the organization's state key as it was read
/// before, as that of an account ([`none_names_account`]).
pub(crate) async fn that_read(
    st: &AppState,
    org: &Name,
    reads: impl Fn(&Formula) -> bool,
) -> Result<Vec<String>, ApiError> {
    let rules = all_of(st, org).await?;
    let rules = rules.map_err(ApiError::FailedPrecondition)?;
    let found = rules.iter().filter(|r| r.formula().is_some_and(&reads));
    let found = found.map(|r| rule_path(org, r.record().name.as_str()));
    Ok(found.collect())
}

/// Every deny rule of `org`. The inner error says why nobody can tell what they name: one cannot be
/// read, or there are more than there can be.
pub(crate) async fn all_of(
    st: &AppState,
    org: &Name,
) -> Result<Result<Vec<torngat_iam::DenyRule>, String>, ApiError> {
    let most = MAX_DENY_RULES_PER_ORGANIZATION;
    let rows = st.seam.list(&rules_of(org)?, None, most + 1).await?;
    if rows.len() > most {
        return Ok(Err(format!(
            "orgs/{org} has more than {most} deny rules: delete some first"
        )));
    }
    let read = rows.iter().map(|(key, v)| {
        let rule = last_segment(key);
        let read = StoredDenyRule::decode(rule, &v.value).rule;
        read.map_err(|_| format!("{} cannot be read: delete it first", rule_path(org, rule)))
    });
    Ok(read.collect())
}
