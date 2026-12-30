//! An organization's service accounts and their keys (#558, R3-11b1).
//!
//! In the keyspace `iam` ([`torngat_iam::AccountRecord`]): an account at
//! `orgs/<org>/serviceaccounts/<name>`, each of its keys at
//! `orgs/<org>/accountkeys/<fingerprint>` too (its 64 hex digits in two halves), and how many keys
//! the organization has at `orgs/<org>/accountkeycount`. What is stored of a key is its fingerprint:
//! it is made where it is used, and no route takes a certificate or a private key.
//!
//! Every write is one transaction on the organization's state key as it was read before all else,
//! active, and puts it again. So the writes of an organization's accounts come one after the other,
//! and what one was decided from (how many there are, whose a fingerprint is) still holds when it is
//! made. What other organizations an account may act in is written so too ([`crate::allowed`]). Which
//! accounts of others it trusts is in its own record ([`crate::trusts`]).
//!
//! The gate takes a recorded key ([`crate::auth`]) only on [`crate::customers_router`], the customers'
//! listener on the network.

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use serde_json::json;
use time::UtcOffset;
use torngat_api::iam::{
    AccountOwner, AccountRef, CreateServiceAccountKeyRequest, CreateServiceAccountRequest,
    KeyLifetimeError, MAX_ACCOUNT_KEYS, MAX_ACCOUNT_KEYS_PER_ORGANIZATION,
    MAX_ACCOUNTS_PER_ORGANIZATION, ServiceAccount, ServiceAccountKey, ServiceAccountMeta,
    ServiceAccountSpec, ServiceAccountStatus, UsableFrom,
};
use torngat_api::network::IpRange;
use torngat_api::external::{MAX_ACCOUNT_TRUSTS, TrustAccountRequest};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name};
use torngat_iam::{
    AccountKey, AccountKeyCount, AccountKeyRecord, AccountRecord, Format, Principal,
};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;

use crate::allowed::end_most;
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::deny_rules::none_names_account;
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, in_own_task, last_segment, name, now, page, query,
    store_key,
};
use crate::merge::{Only, Update};
use crate::revision::{check_etag, etag};
use crate::role_bindings::{shown_author, still_there};
use crate::tenancy::delete::state_as;
use crate::tenancy::{Body, changed, log_change, resolved, unreadable, write_at};
use crate::trusts::{self, Trusted};
use crate::{ApiError, AppState, admin_keys};

/// An account by its organization's name and its own.
#[derive(Clone)]
pub(crate) struct AccountName {
    pub(crate) org: Name,
    name: Name,
}

impl AccountName {
    pub(crate) fn parse(org: &str, account: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            name: name("service account", account)?,
        })
    }

    fn owner(&self) -> AccountOwner {
        let org = self.org.clone();
        AccountOwner::Organization { org }
    }

    /// Its full name, the only one it is shown or logged by.
    fn path(&self) -> String {
        self.owner().full_name(&self.name)
    }

    fn decode(&self, v: &Versioned) -> Option<AccountRecord> {
        AccountRecord::decode(&self.owner(), self.name.as_str(), &v.value)
    }

    /// Its record cannot be read: said in the log, and `503` to a change of it, never "none".
    fn unread(&self) -> ApiError {
        unreadable(&self.path(), "it is not a record this version writes")
    }
}

// The keys, each written out from the keyspace on: the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`) reads them here, and takes one it cannot read for the
// whole keyspace.

fn accounts(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "serviceaccounts"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

pub(crate) fn account_key(org: &Name, n: &Name) -> Result<Key, ApiError> {
    store_key(
        "iam",
        &["orgs", org.as_str(), "serviceaccounts", n.as_str()],
    )
}

/// There is no account `of` for a request to name.
pub(crate) fn no_such_account(of: &AccountRef) -> ApiError {
    let name = of.owner.full_name(&of.account);
    invalid(format!("there is no service account {name}"))
}

/// The account `of`, which a request names, is there and its uid cannot be read.
pub(crate) fn unreadable_account(of: &AccountRef) -> ApiError {
    let name = of.owner.full_name(&of.account);
    ApiError::FailedPrecondition(format!(
        "service account {name} has a record that cannot be read"
    ))
}

/// The uid of the account `account` of `org`, which a path names, as it is stored now: `NOT_FOUND` when
/// there is none, `None` when its record cannot be read.
pub(crate) async fn uid_there(
    st: &AppState,
    org: &Name,
    account: &Name,
) -> Result<Option<Uuid>, ApiError> {
    let a = AccountName {
        org: org.clone(),
        name: account.clone(),
    };
    let found = st.seam.get(&account_key(org, account)?).await?;
    let v = found.ok_or_else(|| ApiError::NotFound(a.path()))?;
    Ok(a.decode(&v).map(|read| read.uid))
}

/// The uid of the account `asked`, which a request of the organization `org` names, and the condition
/// that its record is still the same. Only the organization's own are recorded yet (#558). One that is
/// disabled can be named.
pub(crate) async fn nameable(
    st: &AppState,
    org: &Name,
    asked: &AccountRef,
) -> Result<(Uuid, Condition), ApiError> {
    let owner = AccountOwner::Organization { org: org.clone() };
    if asked.owner != owner {
        return Err(no_such_account(asked));
    }
    let key = account_key(org, &asked.account)?;
    let found = st.seam.get(&key).await?;
    let v = found.as_ref().ok_or_else(|| no_such_account(asked))?;
    let read = AccountRecord::decode(&owner, asked.account.as_str(), &v.value);
    let uid = read.ok_or_else(|| unreadable_account(asked))?.uid;
    Ok((uid, as_read(key, found.as_ref())))
}

/// The digits are in two halves, as one part of a key holds 63 at most.
pub(crate) fn fingerprint_key(org: &Name, fingerprint: &AdminFingerprint) -> Result<Key, ApiError> {
    let hex = fingerprint.hex();
    let (first, last) = hex.split_at(32);
    store_key("iam", &["orgs", org.as_str(), "accountkeys", first, last])
}

/// The key that [`fingerprint_key`] is of.
pub(crate) fn fingerprint_at(key: &Key) -> Option<AdminFingerprint> {
    let mut end = key.as_str().rsplit('/');
    let (last, first) = (end.next()?, end.next()?);
    torngat_pki::unhex(&format!("{first}{last}")).map(AdminFingerprint)
}

/// The records of all the keys in the organization.
fn all_keys(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "accountkeys"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn count_key(org: &Name) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "accountkeycount"])
}

impl From<KeyLifetimeError> for ApiError {
    fn from(e: KeyLifetimeError) -> Self {
        invalid(e)
    }
}

/// `found`, what `key` held: the condition that it still does.
pub(crate) fn as_read(key: Key, found: Option<&Versioned>) -> Condition {
    match found.map(|v| v.revision) {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    }
}

// ---------- the writes ----------

/// A change of an account.
pub(crate) enum Change {
    Create(CreateServiceAccountRequest),
    Update(Update<ServiceAccountSpec>),
    Delete(Option<Etag>),
    AddKey(CreateServiceAccountKeyRequest),
    /// With the etag of the account that it was seen in.
    RemoveKey(Name, Option<Etag>),
    /// It trusts one of another organization ([`crate::trusts`]).
    Trust(Trusted, TrustAccountRequest),
    /// With the etag of the account that it was seen in.
    EndTrust(Trusted, Option<Etag>),
}

/// A change as decided on what was read.
struct Decided {
    /// The account after it; `None`: it is deleted.
    account: Option<AccountRecord>,
    /// The account's; nil for one that cannot be read.
    uid: Uuid,
    /// What the log says of it.
    said: String,
    conditions: Vec<Condition>,
    writes: Vec<Operation>,
}

/// Makes `change` in a task of its own, and answers the account after it, `None` once deleted, with
/// the revision of its record.
pub(crate) async fn write(
    st: &AppState,
    by: Authorized,
    a: AccountName,
    change: Change,
) -> Result<(Option<AccountRecord>, u64), ApiError> {
    let st = st.clone();
    in_own_task(async move { write_in(&st, &by, &a, change).await }).await
}

/// [`write`]. When anything the change was decided from has changed meanwhile, all is read again.
async fn write_in(
    st: &AppState,
    authorized: &Authorized,
    a: &AccountName,
    change: Change,
) -> Result<(Option<AccountRecord>, u64), ApiError> {
    let within = authorized.within()?;
    let (of, by) = (&within.of, &within.by);
    let key = account_key(&a.org, &a.name)?;
    // An account made again under the name is not the one that was asked for. One that cannot be
    // read is known by its revision.
    let mut first: Option<Result<Uuid, u64>> = None;
    let compares = match &change {
        Change::Update(sent) => sent.compares(authorized).await?,
        _ => false,
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = still_there(st, authorized.node()?).await?;
        let organization = resolved(of, Some(state))?;
        let found = st.seam.get(&key).await?;
        let is = as_read(key.clone(), found.as_ref());
        // What it is allowed in other organizations, which ends with it.
        let mut ended = Vec::new();
        let decided = match (&change, &found) {
            (Change::Create(asked), None) => create(st, a, by, organization, &asked.spec).await?,
            (Change::Create(_), Some(_)) => return Err(ApiError::AlreadyExists(a.path())),
            (_, None) => return Err(ApiError::NotFound(a.path())),
            (change, Some(v)) => {
                let sent = match change {
                    Change::Update(asked) => asked.etag(),
                    Change::Delete(sent)
                    | Change::RemoveKey(_, sent)
                    | Change::EndTrust(_, sent) => sent.as_ref(),
                    Change::Trust(_, asked) => asked.etag.as_ref(),
                    Change::Create(_) | Change::AddKey(_) => None,
                };
                check_etag(st.cluster, sent, v)?;
                let old = a.decode(v);
                let which = old.as_ref().map(|old| old.uid).ok_or(v.revision);
                if *first.get_or_insert(which) != which {
                    return Err(ApiError::Aborted(format!("{} changed: retry", a.path())));
                }
                if matches!(change, Change::Delete(_)) {
                    none_names_account(st, &a.org, &a.name, which.ok(), &a.path()).await?;
                    let (which, read) = ((&a.org, &a.name), (state, at));
                    match end_most(st, authorized, which, read, &is).await? {
                        Some(last) => ended = last,
                        None => continue,
                    }
                }
                match (change, old) {
                    (Change::Delete(_), None) => delete_unread(st, a).await?,
                    (_, None) => return Err(a.unread()),
                    (change, Some(old)) => {
                        if let (Change::Update(sent), true) = (change, compares) {
                            sent.compare(&shown(st, old.clone(), v.revision))?;
                        }
                        match decide(st, a, by, old.clone(), change).await? {
                            Some(decided) => decided,
                            None => return Ok((Some(old), v.revision)),
                        }
                    }
                }
            }
        };
        let Decided {
            account,
            uid,
            said,
            mut conditions,
            mut writes,
        } = decided;
        conditions.push(is);
        writes.extend(ended);
        writes.push(match &account {
            None => Operation::Delete { key: key.clone() },
            Some(account) => put(key.clone(), account)?,
        });
        writes.push(state_as(of, organization, state.state)?);
        let done = write_at(by, of, Some(at), conditions, writes).await?;
        let kind = "service account";
        log_change(by.principal(), kind, &a.path(), uid, &said, &done);
        match done {
            Ok(revision) => return Ok((account, revision)),
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(of))
}

fn put(key: Key, value: &impl serde::Serialize) -> Result<Operation, ApiError> {
    let value = serde_json::to_vec(value)?;
    Ok(Operation::Put { key, value })
}

/// The new account `a` of the organization with the uid `organization`.
async fn create(
    st: &AppState,
    a: &AccountName,
    by: &Authorized,
    organization: Uuid,
    spec: &ServiceAccountSpec,
) -> Result<Decided, ApiError> {
    let (all, most) = (accounts(&a.org)?, MAX_ACCOUNTS_PER_ORGANIZATION);
    if st.seam.list(&all, None, most).await?.len() >= most {
        return Err(ApiError::FailedPrecondition(format!(
            "orgs/{} has {most} service accounts, the most it can have: delete one first",
            a.org
        )));
    }
    let uid = Uuid::now_v7();
    Ok(Decided {
        account: Some(AccountRecord {
            v: Format,
            uid,
            owner: a.owner(),
            owner_uid: organization,
            name: a.name.clone(),
            disabled: spec.disabled,
            keys: Vec::new(),
            create_time: now(),
            created_by: by.principal().author(),
            usable_from: spec.usable_from.clone(),
            trusts: Vec::new(),
        }),
        uid,
        said: "created".into(),
        conditions: Vec::new(),
        writes: Vec::new(),
    })
}

/// The delete of `a`, whose record cannot be read, with the keys that say they are its: it would
/// keep its place, and theirs, for ever.
async fn delete_unread(st: &AppState, a: &AccountName) -> Result<Decided, ApiError> {
    let (rows, _) = st.seam.read_prefixes(&[all_keys(&a.org)?]).await?;
    let its = rows.into_iter();
    let its = its.filter(|(_, v)| AccountKeyRecord::says_of(&v.value, &a.name));
    let mut writes: Vec<_> = its.map(|(key, _)| Operation::Delete { key }).collect();
    let keys = writes.len();
    let (as_read, count) = fewer_keys(st, a, keys).await?;
    writes.extend(count);
    Ok(Decided {
        account: None,
        uid: Uuid::nil(),
        said: format!("deleted, one that cannot be read, with {keys} keys"),
        conditions: vec![as_read],
        writes,
    })
}

/// `change` of `account`, which is there. `None`: it is so already.
async fn decide(
    st: &AppState,
    a: &AccountName,
    by: &Authorized,
    mut account: AccountRecord,
    change: &Change,
) -> Result<Option<Decided>, ApiError> {
    let key_of = |k: &AccountKey| {
        let fingerprint = AdminFingerprint::parse(&k.fingerprint).map_err(ApiError::Internal)?;
        fingerprint_key(&a.org, &fingerprint)
    };
    let gone = |k| Ok::<_, ApiError>(Operation::Delete { key: key_of(k)? });
    let uid = account.uid;
    let (said, conditions, writes) = match change {
        Change::Create(_) => return Err(ApiError::AlreadyExists(a.path())),
        Change::Update(sent) => {
            let is = spec_of(&account);
            let Some(spec) = sent.spec_on(&is)?.filter(|spec| *spec != is) else {
                return Ok(None);
            };
            spec.validate().map_err(invalid)?;
            let moved = spec.usable_from != is.usable_from;
            // What bounds its keys is not theirs to take away. By the uid: a name can be another's.
            let itself = matches!(by.principal(),
                Principal::ServiceAccount { account, .. } if account.uid == uid);
            if moved && itself {
                return Err(ApiError::FailedPrecondition(format!(
                    "{}: a service account cannot change its own usable_from",
                    a.path()
                )));
            }
            // An older copy, sent late, would make its keys work again.
            let enabled = is.disabled && !spec.disabled;
            if (enabled || moved) && sent.etag().is_none() {
                let what = if moved {
                    "a change of usable_from"
                } else {
                    "enabling it"
                };
                return Err(ApiError::FailedPrecondition(format!(
                    "{}: {what} needs the etag that it was read with",
                    a.path()
                )));
            }
            (account.disabled, account.usable_from) = (spec.disabled, spec.usable_from);
            let each = account.keys.iter();
            let each = each.map(|k| put(key_of(k)?, &account.key_record(k)));
            let writes = each.collect::<Result<_, _>>()?;
            let mut said = match (is.disabled, account.disabled) {
                (false, true) => vec!["disabled".to_owned()],
                (true, false) => vec!["enabled".to_owned()],
                _ => Vec::new(),
            };
            said.extend(moved.then(|| from_said(account.usable_from.as_ref())));
            (said.join(", "), Vec::new(), writes)
        }
        Change::Delete(_) => {
            let mut writes: Vec<_> = account.keys.iter().map(gone).collect::<Result<_, _>>()?;
            let (as_read, count) = fewer_keys(st, a, writes.len()).await?;
            writes.extend(count);
            ("deleted".to_owned(), vec![as_read], writes)
        }
        Change::RemoveKey(named, _) => {
            let at = account.keys.iter().position(|k| k.name == *named);
            let at =
                at.ok_or_else(|| ApiError::NotFound(format!("key {named} of {}", a.path())))?;
            let removed = account.keys.remove(at);
            let (as_read, count) = fewer_keys(st, a, 1).await?;
            let writes = [gone(&removed)?].into_iter().chain(count).collect();
            (key_said("removed", &removed), vec![as_read], writes)
        }
        Change::AddKey(asked) => {
            let (key, conditions, count) = new_key(st, a, by, &account, asked).await?;
            let writes = vec![put(key_of(&key)?, &account.key_record(&key))?, count];
            let said = key_said("added", &key);
            account.keys.push(key);
            (said, conditions, writes)
        }
        Change::Trust(of, asked) => {
            let at = account.trusts.iter().position(|t| of.is(t));
            if at.is_none() && account.trusts.len() >= MAX_ACCOUNT_TRUSTS {
                return Err(ApiError::FailedPrecondition(format!(
                    "{} trusts {MAX_ACCOUNT_TRUSTS} service accounts of other organizations, the \
                     most it can: take one of them back first",
                    a.path()
                )));
            }
            let (trust, as_read) = of.looked_up(st, &a.org, by, asked).await?;
            match at.map(|at| &mut account.trusts[at]) {
                Some(old) if old.is_as(&trust) => return Ok(None),
                Some(old) => *old = trust,
                None => account.trusts.push(trust),
            }
            let said = format!("changed, it trusts {}", of.path());
            (said, vec![as_read], Vec::new())
        }
        Change::EndTrust(of, _) => {
            let at = account.trusts.iter().position(|t| of.is(t));
            let none = || ApiError::NotFound(format!("the trust of {} in {}", a.path(), of.path()));
            account.trusts.remove(at.ok_or_else(none)?);
            let said = format!("changed, it no longer trusts {}", of.path());
            (said, Vec::new(), Vec::new())
        }
    };
    Ok(Some(Decided {
        account: (!matches!(change, Change::Delete(_))).then_some(account),
        uid,
        said,
        conditions,
        writes,
    }))
}

/// What a client says of `account`.
fn spec_of(account: &AccountRecord) -> ServiceAccountSpec {
    ServiceAccountSpec {
        disabled: account.disabled,
        usable_from: account.usable_from.clone(),
    }
}

fn from_said(from: Option<&UsableFrom>) -> String {
    let Some(from) = from else {
        return "usable from every address".into();
    };
    let ranges: Vec<_> = from.addresses.iter().map(IpRange::to_string).collect();
    format!("usable from {} alone", ranges.join(", "))
}

fn key_said(change: &str, key: &AccountKey) -> String {
    format!("changed, key {} {change}: {}", key.name, key.fingerprint)
}

/// The key `asked` for `account`, with what it was let in on and the write of the count. Refused: a
/// fingerprint that is an administrator key's, or that is recorded in the organization already.
async fn new_key(
    st: &AppState,
    a: &AccountName,
    by: &Authorized,
    account: &AccountRecord,
    asked: &CreateServiceAccountKeyRequest,
) -> Result<(AccountKey, Vec<Condition>, Operation), ApiError> {
    let fingerprint = AdminFingerprint::parse(&asked.fingerprint).map_err(invalid)?;
    let now = now();
    let expire_time = asked.expires(now)?.to_offset(UtcOffset::UTC);
    let (administrators, _) = admin_keys::read(by).await?;
    if (administrators.keys().iter()).any(|k| k.fingerprint == fingerprint) {
        return Err(invalid("this key cannot be used"));
    }
    let text = fingerprint.to_string();
    if let Some(same) = account.keys.iter().find(|k| k.fingerprint == text) {
        return Err(ApiError::KeyRecorded(same.name.clone()));
    }
    if account.keys.iter().any(|k| k.name == asked.name) {
        let what = format!("key {} of {}", asked.name, a.path());
        return Err(ApiError::AlreadyExists(what));
    }
    if account.keys.len() >= MAX_ACCOUNT_KEYS {
        return Err(ApiError::FailedPrecondition(format!(
            "{} has {MAX_ACCOUNT_KEYS} keys, the most it can have: remove one first, ended or \
             not",
            a.path()
        )));
    }
    let index = fingerprint_key(&a.org, &fingerprint)?;
    if st.seam.get(&index).await?.is_some() {
        return Err(ApiError::NameTaken(format!(
            "this key is another service account's of orgs/{} already",
            a.org
        )));
    }
    let count = count_key(&a.org)?;
    let found = st.seam.get(&count).await?;
    let keys = match &found {
        None => 0,
        Some(v) => read_count(&count, v)?,
    };
    if keys >= MAX_ACCOUNT_KEYS_PER_ORGANIZATION {
        return Err(ApiError::FailedPrecondition(format!(
            "the service accounts in orgs/{} have {MAX_ACCOUNT_KEYS_PER_ORGANIZATION} keys, the \
             most they can have: remove one first, ended or not",
            a.org
        )));
    }
    let conditions = vec![
        Condition::Absent { key: index },
        as_read(count.clone(), found.as_ref()),
    ];
    let more = AccountKeyCount {
        v: Format,
        keys: keys + 1,
    };
    let key = AccountKey {
        name: asked.name.clone(),
        fingerprint: text,
        create_time: now,
        expire_time,
        created_by: by.principal().author(),
    };
    Ok((key, conditions, put(count, &more)?))
}

fn read_count(key: &Key, v: &Versioned) -> Result<usize, ApiError> {
    let read = AccountKeyCount::decode(&v.value);
    let read = read.ok_or_else(|| unreadable(key.as_str(), "it is no count of keys"))?;
    Ok(read.keys)
}

/// The count of the organization's keys with `removed` fewer, and the condition that it is as it was
/// read. A count that cannot be read stays as it is, and in the log: no key is kept for it. None is
/// added until it is repaired.
async fn fewer_keys(
    st: &AppState,
    a: &AccountName,
    removed: usize,
) -> Result<(Condition, Option<Operation>), ApiError> {
    let key = count_key(&a.org)?;
    let found = st.seam.get(&key).await?;
    let condition = as_read(key.clone(), found.as_ref());
    let keys = found.as_ref().and_then(|v| read_count(&key, v).ok());
    let less = keys.map(|keys| {
        let keys = keys.saturating_sub(removed);
        put(key, &AccountKeyCount { v: Format, keys })
    });
    Ok((condition, less.transpose()?))
}

// ---------- the routes ----------

/// The account `a` in `v` as a tenant is shown it. Of one that cannot be read, that alone is said.
fn stored(st: &AppState, a: &AccountName, v: &Versioned) -> ServiceAccount {
    if let Some(account) = a.decode(v) {
        return shown(st, account, v.revision);
    }
    // For the log.
    a.unread();
    ServiceAccount {
        metadata: ServiceAccountMeta {
            name: a.name.clone(),
            owner: a.owner(),
            owner_uid: None,
            uid: None,
            etag: etag(st.cluster, v.revision),
            create_time: None,
            created_by: None,
        },
        spec: None,
        status: ServiceAccountStatus {
            keys: Vec::new(),
            trusts: Vec::new(),
            unreadable: true,
        },
    }
}

/// `account` as a tenant is shown it, its record stored at `revision`.
fn shown(st: &AppState, account: AccountRecord, revision: u64) -> ServiceAccount {
    let spec = spec_of(&account);
    let AccountRecord {
        v: _,
        uid,
        owner,
        owner_uid,
        name,
        disabled: _,
        usable_from: _,
        keys,
        trusts,
        create_time,
        created_by,
    } = account;
    ServiceAccount {
        metadata: ServiceAccountMeta {
            name,
            owner,
            owner_uid: Some(owner_uid),
            uid: Some(uid),
            etag: etag(st.cluster, revision),
            create_time: Some(create_time),
            created_by: Some(shown_author(created_by)),
        },
        spec: Some(spec),
        status: ServiceAccountStatus {
            keys: keys.into_iter().map(shown_key).collect(),
            trusts: trusts.into_iter().map(trusts::shown).collect(),
            unreadable: false,
        },
    }
}

fn shown_key(key: AccountKey) -> ServiceAccountKey {
    let AccountKey {
        name,
        fingerprint,
        create_time,
        expire_time,
        created_by,
    } = key;
    ServiceAccountKey {
        name,
        fingerprint,
        create_time,
        expire_time,
        created_by: shown_author(created_by),
    }
}

/// The account after a change that keeps it.
pub(crate) fn kept(account: Option<AccountRecord>) -> Result<AccountRecord, ApiError> {
    account.ok_or_else(|| ApiError::Internal("an account gone by a change that keeps it".into()))
}

pub async fn list_service_accounts(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<ServiceAccount>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let key = |n: &Name| account_key(&org, n);
    let found = page(&st, q, &accounts(&org)?, key).await?;
    let read = |(key, v): (Key, Versioned)| {
        let a = AccountName::parse(org.as_str(), last_segment(&key))?;
        Ok(stored(&st, &a, &v))
    };
    Ok(Show(found.map(read)?.page()))
}

pub async fn get_service_account(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
) -> Result<Show<ServiceAccount>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    authorized.there()?;
    let found = st.seam.get(&account_key(&a.org, &a.name)?).await?;
    let v = found.ok_or_else(|| ApiError::NotFound(a.path()))?;
    Ok(Show(stored(&st, &a, &v)))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateServiceAccountQuery {
    service_account_id: String,
}

pub async fn create_service_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateServiceAccountQuery>,
    b: Body<Only<CreateServiceAccountRequest>>,
) -> Result<Show<ServiceAccount>, ApiError> {
    let a = AccountName::parse(&org, &query(q)?.service_account_id)?;
    let Only(asked) = body(b)?;
    asked.spec.validate().map_err(invalid)?;
    let change = Change::Create(asked);
    let (account, revision) = write(&st, by, a, change).await?;
    Ok(Show(shown(&st, kept(account)?, revision)))
}

pub async fn update_service_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
    b: Body<Update<ServiceAccountSpec>>,
) -> Result<Show<ServiceAccount>, ApiError> {
    let sent = body(b);
    // The gate lets the route through under a suspension, for this one change (Q754).
    let turns_off = |sent: &Update<_>| sent.only_asks(&json!({"disabled": true}));
    if !sent.as_ref().is_ok_and(turns_off) {
        by.unless_suspended().await?;
    }
    let a = AccountName::parse(&org, &account)?;
    let sent = sent?;
    if sent.relabel(&mut BTreeMap::new()) {
        return Err(invalid("a service account has no labels"));
    }
    let change = Change::Update(sent);
    let (account, revision) = write(&st, by, a, change).await?;
    Ok(Show(shown(&st, kept(account)?, revision)))
}

/// Deletes an account and its keys. The roles given to it stay until they are removed, and give
/// nothing: they name its uid, which no other account gets.
pub async fn delete_service_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let change = Change::Delete(query(q)?.etag.map(Etag));
    write(&st, by, a, change).await?;
    Ok(Show(Empty {}))
}

pub async fn create_service_account_key(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
    b: Body<Only<CreateServiceAccountKeyRequest>>,
) -> Result<Show<ServiceAccountKey>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let Only(asked) = body(b)?;
    let change = Change::AddKey(asked);
    let (account, _) = write(&st, by, a, change).await?;
    let added = kept(account)?.keys.pop().map(shown_key).map(Show);
    added.ok_or_else(|| ApiError::Internal("a key added to an account that has none".into()))
}

/// Removes a key. With the account's etag, only from the account as it was seen: a request that
/// comes late then takes away no key added since under the same name.
pub async fn delete_service_account_key(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account, key)): Path<(String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let change = Change::RemoveKey(name("key", &key)?, query(q)?.etag.map(Etag));
    write(&st, by, a, change).await?;
    Ok(Show(Empty {}))
}
