//! An organization's service accounts and their keys (#558, R3-11b1).
//!
//! In the keyspace `iam` ([`torngat_iam::AccountRecord`]): an account at
//! `orgs/<org>/serviceaccounts/<name>`, each of its keys at
//! `orgs/<org>/accountkeys/<fingerprint>` too (its 64 hex digits in two halves), and how many keys the organization has at `orgs/<org>/accountkeycount`. What is stored of a
//! key is its fingerprint: it is made where it is used, and no route takes a certificate or a
//! private key.
//!
//! Every write is one transaction on the organization's state key as it was read before all else,
//! active, and puts it again. So the writes of an organization's accounts come one after the other,
//! and what one was decided from (how many there are, whose a fingerprint is) still holds when it is
//! made.
//!
//! In this version a recorded key opens nothing: the gate does not look for one yet.

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use time::UtcOffset;
use torngat_api::iam::{
    AccountOwner, CreateServiceAccountKeyRequest, CreateServiceAccountRequest, KeyLifetimeError,
    MAX_ACCOUNT_KEYS, MAX_ACCOUNT_KEYS_PER_ORGANIZATION, MAX_ACCOUNTS_PER_ORGANIZATION,
    ServiceAccount, ServiceAccountKey, ServiceAccountMeta, ServiceAccountSpec,
    ServiceAccountStatus, UpdateServiceAccountRequest,
};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name};
use torngat_iam::{AccountKeyCount, AccountRecord, Format};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, in_own_task, last_segment, name, now, page, query,
    store_key,
};
use crate::revision::{check_etag, etag};
use crate::role_bindings::shown_author;
use crate::tenancy::delete::state_as;
use crate::tenancy::{Body, changed, log_change, resolved, state_of, unreadable, write_at};
use crate::{ApiError, AppState, admin_keys};

/// An account by its organization's name and its own.
#[derive(Clone)]
struct AccountName {
    org: Name,
    name: Name,
}

impl AccountName {
    fn parse(org: &str, account: &str) -> Result<Self, ApiError> {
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

    /// The account in `v`. One that cannot be read is `503`, in the log, never "none".
    fn read(&self, v: &Versioned) -> Result<AccountRecord, ApiError> {
        let read = AccountRecord::decode(&self.owner(), self.name.as_str(), &v.value);
        read.ok_or_else(|| unreadable(&self.path(), "it is not a record this version writes"))
    }
}

// The keys, each written out from the keyspace on: the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`) reads them here, and takes one it cannot read for the
// whole keyspace.

fn accounts(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "serviceaccounts"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn account_key(org: &Name, n: &Name) -> Result<Key, ApiError> {
    store_key(
        "iam",
        &["orgs", org.as_str(), "serviceaccounts", n.as_str()],
    )
}

/// The digits are in two halves, as one part of a key holds 63 at most.
fn fingerprint_key(org: &Name, fingerprint: &AdminFingerprint) -> Result<Key, ApiError> {
    let hex = fingerprint.hex();
    let (first, last) = hex.split_at(32);
    store_key("iam", &["orgs", org.as_str(), "accountkeys", first, last])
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
fn as_read(key: Key, found: Option<&Versioned>) -> Condition {
    match found.map(|v| v.revision) {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    }
}

// ---------- the writes ----------

/// A change of an account.
enum Change {
    Create(CreateServiceAccountRequest),
    Update(UpdateServiceAccountRequest),
    Delete(Option<Etag>),
    AddKey(CreateServiceAccountKeyRequest),
    RemoveKey(Name),
}

/// A change as decided on what was read.
struct Decided {
    /// The account after it, or as it was before its delete.
    account: AccountRecord,
    /// What the log says of it.
    said: String,
    conditions: Vec<Condition>,
    writes: Vec<Operation>,
}

/// Makes `change`, and answers the account after it with the revision of its record. When anything
/// it was decided from has changed meanwhile, all is read again.
async fn write(
    st: &AppState,
    authorized: &Authorized,
    a: &AccountName,
    change: Change,
) -> Result<(AccountRecord, u64), ApiError> {
    let within = authorized.within()?;
    let (of, by) = (&within.of, &within.by);
    let key = account_key(&a.org, &a.name)?;
    // An account made again under the name is not the one that was asked for.
    let mut first: Option<Uuid> = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = state_of(st, authorized.node()?).await?;
        let organization = resolved(of, Some(state))?;
        let found = st.seam.get(&key).await?;
        let decided = match (&change, &found) {
            (Change::Create(asked), None) => create(st, a, by, organization, &asked.spec).await?,
            (Change::Create(_), Some(_)) => return Err(ApiError::AlreadyExists(a.path())),
            (_, None) => return Err(ApiError::NotFound(a.path())),
            (change, Some(v)) => {
                let sent = match change {
                    Change::Update(asked) => asked.etag.as_ref(),
                    Change::Delete(sent) => sent.as_ref(),
                    _ => None,
                };
                check_etag(st.cluster, sent, v)?;
                let old = a.read(v)?;
                if *first.get_or_insert(old.uid) != old.uid {
                    return Err(ApiError::Aborted(format!("{} changed: retry", a.path())));
                }
                match change {
                    Change::Update(asked) if asked.spec.disabled == old.disabled => {
                        return Ok((old, v.revision));
                    }
                    change => decide(st, a, by, old, change).await?,
                }
            }
        };
        let Decided {
            account,
            said,
            mut conditions,
            mut writes,
        } = decided;
        conditions.push(as_read(key.clone(), found.as_ref()));
        writes.push(match change {
            Change::Delete(_) => Operation::Delete { key: key.clone() },
            _ => put(key.clone(), &account)?,
        });
        writes.push(state_as(of, organization, state.state)?);
        let done = write_at(by, of, Some(at), conditions, writes).await?;
        let kind = "service account";
        log_change(by.principal(), kind, &a.path(), account.uid, &said, &done);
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
    Ok(Decided {
        account: AccountRecord {
            v: Format,
            uid: Uuid::now_v7(),
            owner: a.owner(),
            owner_uid: organization,
            name: a.name.clone(),
            disabled: spec.disabled,
            keys: Vec::new(),
            create_time: now(),
            created_by: by.principal().author(),
        },
        said: "created".into(),
        conditions: Vec::new(),
        writes: Vec::new(),
    })
}

/// `change` of `account`, which is there.
async fn decide(
    st: &AppState,
    a: &AccountName,
    by: &Authorized,
    mut account: AccountRecord,
    change: &Change,
) -> Result<Decided, ApiError> {
    let key_of = |k: &ServiceAccountKey| {
        let fingerprint = AdminFingerprint::parse(&k.fingerprint).map_err(ApiError::Internal)?;
        fingerprint_key(&a.org, &fingerprint)
    };
    let gone = |k| Ok::<_, ApiError>(Operation::Delete { key: key_of(k)? });
    let (said, conditions, writes) = match change {
        Change::Create(_) => return Err(ApiError::AlreadyExists(a.path())),
        Change::Update(UpdateServiceAccountRequest { etag, spec }) => {
            // An older copy, sent late, would make its keys work again.
            if !spec.disabled && etag.is_none() {
                return Err(ApiError::FailedPrecondition(format!(
                    "{}: enabling it needs the etag that it was read with",
                    a.path()
                )));
            }
            account.disabled = spec.disabled;
            let each = account.keys.iter();
            let each = each.map(|k| put(key_of(k)?, &account.key_record(k)));
            let writes = each.collect::<Result<_, _>>()?;
            let said = if spec.disabled { "disabled" } else { "enabled" };
            (said.to_owned(), Vec::new(), writes)
        }
        Change::Delete(_) => {
            let mut writes: Vec<_> = account.keys.iter().map(gone).collect::<Result<_, _>>()?;
            let (as_read, count) = fewer_keys(st, a, writes.len()).await?;
            writes.extend(count);
            ("deleted".to_owned(), vec![as_read], writes)
        }
        Change::RemoveKey(named) => {
            let at = account.keys.iter().position(|k| k.name == *named);
            let at = at.ok_or_else(|| ApiError::NotFound(format!("{}/keys/{named}", a.path())))?;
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
    };
    Ok(Decided {
        account,
        said,
        conditions,
        writes,
    })
}

fn key_said(change: &str, key: &ServiceAccountKey) -> String {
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
) -> Result<(ServiceAccountKey, Vec<Condition>, Operation), ApiError> {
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
        let what = format!("{}/keys/{}", a.path(), asked.name);
        return Err(ApiError::AlreadyExists(what));
    }
    if account.keys.len() >= MAX_ACCOUNT_KEYS {
        return Err(ApiError::FailedPrecondition(format!(
            "{} has {MAX_ACCOUNT_KEYS} keys, the most it can have: remove one first",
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
             most they can have: remove one first",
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
    let key = ServiceAccountKey {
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

/// `account` as a tenant is shown it, its record stored at `revision`.
fn shown(st: &AppState, account: AccountRecord, revision: u64) -> ServiceAccount {
    let AccountRecord {
        v: _,
        uid,
        owner,
        owner_uid,
        name,
        disabled,
        keys,
        create_time,
        created_by,
    } = account;
    ServiceAccount {
        metadata: ServiceAccountMeta {
            name,
            owner,
            owner_uid: Some(owner_uid),
            uid,
            etag: etag(st.cluster, revision),
            create_time,
            created_by: shown_author(created_by),
        },
        spec: ServiceAccountSpec { disabled },
        status: ServiceAccountStatus {
            keys: keys.into_iter().map(shown_key).collect(),
        },
    }
}

fn shown_key(key: ServiceAccountKey) -> ServiceAccountKey {
    ServiceAccountKey {
        created_by: shown_author(key.created_by),
        ..key
    }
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
    let (rows, next_page_token) = page(&st, q, &accounts(&org)?, key).await?;
    let read = |(key, v): (Key, Versioned)| {
        let a = AccountName::parse(org.as_str(), last_segment(&key))?;
        Ok(shown(&st, a.read(&v)?, v.revision))
    };
    let items = rows
        .into_iter()
        .map(read)
        .collect::<Result<_, ApiError>>()?;
    Ok(Show(ListResponse {
        items,
        next_page_token,
    }))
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
    Ok(Show(shown(&st, a.read(&v)?, v.revision)))
}

#[derive(Debug, Deserialize)]
pub struct CreateServiceAccountQuery {
    service_account_id: String,
}

pub async fn create_service_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateServiceAccountQuery>,
    b: Body<CreateServiceAccountRequest>,
) -> Result<Show<ServiceAccount>, ApiError> {
    let a = AccountName::parse(&org, &query(q)?.service_account_id)?;
    let change = Change::Create(body(b)?);
    changed_to(st, by, a, change).await
}

pub async fn update_service_account(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
    b: Body<UpdateServiceAccountRequest>,
) -> Result<Show<ServiceAccount>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let change = Change::Update(body(b)?);
    changed_to(st, by, a, change).await
}

/// Makes `change`, and answers the account after it.
async fn changed_to(
    st: AppState,
    by: Authorized,
    a: AccountName,
    change: Change,
) -> Result<Show<ServiceAccount>, ApiError> {
    in_own_task(async move {
        let (account, revision) = write(&st, &by, &a, change).await?;
        Ok(Show(shown(&st, account, revision)))
    })
    .await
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
    in_own_task(async move { write(&st, &by, &a, change).await }).await?;
    Ok(Show(Empty {}))
}

pub async fn create_service_account_key(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
    b: Body<CreateServiceAccountKeyRequest>,
) -> Result<Show<ServiceAccountKey>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let change = Change::AddKey(body(b)?);
    let (mut account, _) = in_own_task(async move { write(&st, &by, &a, change).await }).await?;
    let added = account.keys.pop().map(shown_key).map(Show);
    added.ok_or_else(|| ApiError::Internal("a key added to an account that has none".into()))
}

pub async fn delete_service_account_key(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account, key)): Path<(String, String, String)>,
) -> Result<Show<Empty>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let change = Change::RemoveKey(name("key", &key)?);
    in_own_task(async move { write(&st, &by, &a, change).await }).await?;
    Ok(Show(Empty {}))
}
