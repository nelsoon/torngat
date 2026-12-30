//! The other organizations that a service account may act in, as its own organization says (#559):
//! `iam/orgs/<org>/outsideaccounts/<account>/<other>` ([`StoredAllowed`]), written and read by that
//! organization alone. By itself it gives nothing: see [`crate::trusts`].
//!
//! Each has a reference, which this server makes and no client chooses, so that no two are the same.
//! The other organization is to trust the account with it, and the account to send it: a program that
//! acts for many customers is then not led by one of them into another one's organization. It is no
//! secret, and is shown to whoever may read the account.
//!
//! Every write is on the revision of the organization's state key that was read first, and puts it
//! again, as every write of an account is. So how many there are is exact, and none is made for an
//! account that is deleted meanwhile. One that is deleted takes its own with it ([`end_most`]), and
//! each names the account's uid: one made again under the name finds none.
//!
//! What is said of the name of an organization that is not there is taken as of any other.

use axum::extract::{Extension, Path, State};
use torngat_api::iam::Node;
use torngat_api::external::{
    AccountReference, AllowExternalRequest, AllowedExternal, MAX_ACCOUNTS_LET_OUT,
    NewReferenceRequest,
};
use torngat_api::tenancy::StateKey;
use torngat_api::view::Empty;
use torngat_api::{Etag, Name};
use torngat_iam::{Format, StoredAllowed};
use torngat_store::{Condition, Key, MAX_OPERATIONS, Operation, Prefix, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, OrEmpty, body, in_own_task, last_segment, name, now,
    page, query, store_key,
};
use crate::merge::Flat;
use crate::pages::MAX_PAGE;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{still_there, write_on};
use crate::routes::Target;
use crate::service_accounts::{as_read, uid_there};
use crate::tenancy::{Body, changed, log_change, resolved, unreadable};
use crate::{ApiError, AppState};

const KIND: &str = "allowed organization";

/// The custom method that makes a new reference: `{other}:newReference`.
pub(crate) const NEW_REFERENCE: &str = ":newReference";

/// What `org` says of its `account` and `other`, as a path names it.
struct Named {
    org: Name,
    account: Name,
    other: Name,
}

impl Named {
    fn parse(org: &str, account: &str, other: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            account: name("service account", account)?,
            other: name("other organization", other)?,
        })
    }

    fn account_path(&self) -> String {
        account_path(&self.org, &self.account)
    }

    fn path(&self) -> String {
        format!(
            "{}/externalOrganizations/{}",
            self.account_path(),
            self.other
        )
    }

    fn stored_at(&self) -> Result<Key, ApiError> {
        stored_at(&self.org, &self.account, &self.other)
    }
}

fn account_path(org: &Name, account: &Name) -> String {
    format!("orgs/{org}/serviceAccounts/{account}")
}

// Each written out from the keyspace on, for the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`).

pub(crate) fn stored_at(org: &Name, account: &Name, other: &Name) -> Result<Key, ApiError> {
    let (org, account, other) = (org.as_str(), account.as_str(), other.as_str());
    store_key("iam", &["orgs", org, "outsideaccounts", account, other])
}

/// Those of every account of `org`.
fn all_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "outsideaccounts"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// Those of one.
fn all_of_account(org: &Name, account: &Name) -> Result<Prefix, ApiError> {
    let (org, account) = (org.as_str(), account.as_str());
    Prefix::new("iam", ["orgs", org, "outsideaccounts", account])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// What `v` holds of `account`, whose uid is `of`, and `other`; `None`: it cannot be read, or is of
/// another account of that name. `of` is `None` when the account's own record cannot be read.
fn read(account: &Name, of: Option<Uuid>, other: &Name, v: &Versioned) -> Option<StoredAllowed> {
    let read = StoredAllowed::decode(account.as_str(), other.as_str(), &v.value)?;
    of.is_none_or(|uid| uid == read.account_uid).then_some(read)
}

/// What is stored in `v` of `other`, as whoever may read the account reads it: not who made the
/// reference, which can name an administrator.
fn shown(
    st: &AppState,
    account: &Name,
    of: Option<Uuid>,
    other: Name,
    v: &Versioned,
) -> AllowedExternal {
    let read = read(account, of, &other, v);
    AllowedExternal {
        name: other,
        etag: etag(st.cluster, v.revision),
        reference_time: read.as_ref().map(|r| r.reference_time),
        unreadable: read.is_none(),
        reference: read.map(|r| r.reference),
    }
}

/// The uid of `account`, which `org` allows into `other` with `reference`. `None` for whatever else there
/// is: no such account, one that cannot be read, not allowed there, or with another reference.
pub(crate) async fn allowed_with(
    st: &AppState,
    (org, account): (&Name, &Name),
    other: &Name,
    reference: &AccountReference,
) -> Result<Option<Uuid>, ApiError> {
    let of = match uid_there(st, org, account).await {
        Err(ApiError::NotFound(_)) => None,
        of => of?,
    };
    let Some(uid) = of else { return Ok(None) };
    let found = st.seam.get(&stored_at(org, account, other)?).await?;
    let allowed = found.and_then(|v| read(account, of, other, &v));
    // It is no secret, so how long this takes may tell it.
    Ok(allowed.filter(|a| a.reference == *reference).map(|_| uid))
}

// ---------- the routes ----------

pub async fn list_allowed_organizations(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, account)): Path<(String, String)>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<AllowedExternal>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    let account = name("service account", &account)?;
    authorized.there()?;
    let of = uid_there(&st, &org, &account).await?;
    let key = |other: &Name| stored_at(&org, &account, other);
    let found = page(&st, q, &all_of_account(&org, &account)?, key).await?;
    let found = found.map(|(key, v)| {
        let other = name(KIND, last_segment(&key))?;
        Ok(shown(&st, &account, of, other, &v))
    })?;
    Ok(Show(found.page()))
}

pub async fn get_allowed_organization(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, account, other)): Path<(String, String, String)>,
) -> Result<Show<AllowedExternal>, ApiError> {
    let named = Named::parse(&org, &account, &other)?;
    authorized.there()?;
    let of = uid_there(&st, &named.org, &named.account).await?;
    let found = st.seam.get(&named.stored_at()?).await?;
    let found = found.ok_or_else(|| ApiError::NotFound(named.path()))?;
    Ok(Show(shown(&st, &named.account, of, named.other, &found)))
}

/// What a request makes of the record of the other organization.
enum Change {
    /// The account may act there; when it may already, nothing changes.
    Allow {
        asked: Flat<AllowExternalRequest, AllowedExternal>,
        /// Whether what the server sets was sent too, to be compared.
        compares: bool,
    },
    NewReference(Option<Etag>),
    Delete(Option<Etag>),
}

pub async fn put_allowed_organization(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, account, other)): Path<(String, String, String)>,
    b: Body<Flat<AllowExternalRequest, AllowedExternal>>,
) -> Result<Show<AllowedExternal>, ApiError> {
    let named = Named::parse(&org, &account, &other)?;
    let asked = body(b)?;
    AllowExternalRequest::validate_between(&named.org, &named.other)?;
    let compares = asked.compares(&authorized).await?;
    kept(st, authorized, named, Change::Allow { asked, compares }).await
}

/// `POST .../externalOrganizations/{other}:newReference`. Whoever was told the reference before needs the
/// new one.
pub(crate) async fn new_allowed_reference(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, account, _)): Path<(String, String, String)>,
    Extension(Target(other)): Extension<Target>,
    OrEmpty(b): OrEmpty<NewReferenceRequest>,
) -> Result<Show<AllowedExternal>, ApiError> {
    let named = Named::parse(&org, &account, &other)?;
    let etag = body(b)?.etag;
    kept(st, authorized, named, Change::NewReference(etag)).await
}

pub async fn delete_allowed_organization(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, account, other)): Path<(String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let named = Named::parse(&org, &account, &other)?;
    let delete = Change::Delete(query(q)?.etag.map(Etag));
    in_own_task(async move {
        change(&st, &authorized, &named, delete).await?;
        Ok(Show(Empty {}))
    })
    .await
}

/// Makes `what`, which leaves a record, and answers it.
async fn kept(
    st: AppState,
    authorized: Authorized,
    named: Named,
    what: Change,
) -> Result<Show<AllowedExternal>, ApiError> {
    in_own_task(async move {
        let made = change(&st, &authorized, &named, what).await?;
        let made = made.ok_or_else(|| ApiError::Internal("nothing was stored".into()))?;
        Ok(Show(made))
    })
    .await
}

/// Makes `change`, if the record is the one that the request's etag is of; what is stored from then on.
async fn change(
    st: &AppState,
    authorized: &Authorized,
    named: &Named,
    change: Change,
) -> Result<Option<AllowedExternal>, ApiError> {
    let on = authorized.node()?;
    let by = &authorized.within()?.by;
    let key = named.stored_at()?;
    let show = |of, v: &Versioned| shown(st, &named.account, Some(of), named.other.clone(), v);
    let sent = match &change {
        Change::Allow { asked, .. } => asked.change.etag.as_ref(),
        Change::NewReference(etag) | Change::Delete(etag) => etag.as_ref(),
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        let organization = resolved(&on.of, Some(at.0))?;
        // To take one away, the account need not be one that can be read.
        let account = match change {
            Change::Delete(_) => None,
            _ => {
                let uid = uid_there(st, &named.org, &named.account).await?;
                let unread = || unreadable(&named.account_path(), "it has no uid to name");
                Some(uid.ok_or_else(unread)?)
            }
        };
        let old = st.seam.get(&key).await?;
        if let Some(old) = &old {
            check_etag(st.cluster, sent, old)?;
        }
        let how = match (&change, &old, account) {
            (Change::Allow { asked, compares }, Some(old), Some(of)) => {
                if *compares {
                    asked.compare(&show(of, old))?;
                }
                if read(&named.account, account, &named.other, old).is_some() {
                    return Ok(Some(show(of, old)));
                }
                "allowed again, in place of what could not be read"
            }
            (Change::Allow { compares, .. }, None, _) => {
                if *compares || sent.is_some() {
                    let gone = format!("{} is not there now: read it again", named.path());
                    return Err(ApiError::Aborted(gone));
                }
                has_room(st, &named.org).await?;
                "allowed"
            }
            (_, None, _) => return Err(ApiError::NotFound(named.path())),
            (Change::NewReference(_), ..) => "given a new reference",
            _ => "deleted",
        };
        let value = match account {
            Some(of) => Some(with_new_reference(named, of, by)?),
            None => None,
        };
        let was = as_read(key.clone(), old.as_ref());
        let key = key.clone();
        let write = match value.clone() {
            Some(value) => Operation::Put { key, value },
            None => Operation::Delete { key },
        };
        let object = named.path();
        let log = |done: &_| log_change(by.principal(), KIND, &object, organization, how, done);
        if let Some(revision) = write_on(by, &on.of, at, vec![was], vec![write], log).await? {
            let made = account.zip(value);
            return Ok(made.map(|(of, value)| show(of, &Versioned { value, revision })));
        }
    }
    Err(changed(&on.of))
}

/// The record that the account with the uid `of` may act in the other organization, with a reference
/// that nobody had before.
fn with_new_reference(named: &Named, of: Uuid, by: &Authorized) -> Result<Vec<u8>, ApiError> {
    let failed = |e: &dyn std::fmt::Display| ApiError::Internal(e.to_string());
    let made = torngat_pki::random::<{ AccountReference::LEN / 2 }>().map_err(|e| failed(&e))?;
    let reference = AccountReference::new(torngat_pki::hex(&made)).map_err(|e| failed(&e))?;
    let record = StoredAllowed {
        v: Format,
        account: named.account.clone(),
        organization: named.other.clone(),
        account_uid: of,
        reference,
        reference_time: now(),
        reference_by: by.principal().author(),
    };
    record.encode().map_err(|e| failed(&e))
}

/// Refuses one more than the accounts of an organization can have together. Asked after the state key
/// was read that the write is on.
async fn has_room(st: &AppState, org: &Name) -> Result<(), ApiError> {
    let (all, mut there, mut after) = (all_of(org)?, 0, None);
    loop {
        let rows = st.seam.list(&all, after.as_ref(), MAX_PAGE).await?;
        there += rows.len();
        if there >= MAX_ACCOUNTS_LET_OUT {
            return Err(ApiError::FailedPrecondition(format!(
                "the service accounts of orgs/{org} are allowed into {MAX_ACCOUNTS_LET_OUT} \
                 organizations in all, the most there can be: take one back first"
            )));
        }
        if rows.len() < MAX_PAGE {
            return Ok(());
        }
        after = rows.last().map(|(key, _)| key.clone());
    }
}

/// Most of an account's that are deleted in one write with it, beside the account, its keys, their
/// count and the state key: two keys at most (`MAX_ACCOUNT_KEYS`), so 5 of the 16 operations.
const BESIDE: usize = MAX_OPERATIONS / 2;

/// The deletes of all that `account` is allowed, for the write that deletes it, if they are few enough.
/// Else they are made here first, some at a time while the account is as `is` says, and the answer is
/// `None`, to read all again; so it is when the account changed meanwhile, or the organization did
/// before the first of them. When that is not finished, those left stay with the account, which is still
/// there, until its delete is asked again.
///
/// The first of these writes rests on the decision and on `read`, the organization's state key as it was
/// before all that the delete was checked against, and so does the account's own. Those between end what
/// the first began: a request is decided a few times only, and another change in the organization does
/// not end them.
pub(crate) async fn end_most(
    st: &AppState,
    authorized: &Authorized,
    (org, account): (&Name, &Name),
    read: (StateKey, u64),
    is: &Condition,
) -> Result<Option<Vec<Operation>>, ApiError> {
    let on = authorized.node()?;
    let all = all_of_account(org, account)?;
    let object = account_path(org, account);
    let some = async || {
        // One place is the state key's.
        let rows = st.seam.list(&all, None, MAX_OPERATIONS - 1).await?;
        let deletes = rows.into_iter().map(|(key, _)| Operation::Delete { key });
        Ok::<Vec<_>, ApiError>(deletes.collect())
    };
    let first = some().await?;
    if first.len() <= BESIDE {
        return Ok(Some(first));
    }
    let proved = authorized.within()?.by;
    if !end_some(&proved, &on.of, read, is, &object, first).await? {
        return Ok(None);
    }
    let by = proved.finishing();
    let mut failed = 0;
    loop {
        let more = some().await?;
        if more.len() <= BESIDE {
            return Ok(None);
        }
        let read = still_there(st, on).await?;
        if end_some(&by, &on.of, read, is, &object, more).await? {
            failed = 0;
            continue;
        }
        failed += 1;
        let now = st.seam.get(is.key()).await?;
        if failed == CAS_RETRIES || as_read(is.key().clone(), now.as_ref()) != *is {
            return Ok(None);
        }
        retry_wait(failed).await;
    }
}

/// Makes `deletes`, some of what the account `object` is allowed, while it is as `is` says. `false`:
/// that, or the state key of its organization `of`, is not as it was read.
async fn end_some(
    by: &Authorized,
    of: &Node,
    read: (StateKey, u64),
    is: &Condition,
    object: &str,
    deletes: Vec<Operation>,
) -> Result<bool, ApiError> {
    let organization = resolved(of, Some(read.0))?;
    let how = format!(
        "deleted, {} of an account that is being deleted",
        deletes.len()
    );
    let log = |done: &_| log_change(by.principal(), KIND, object, organization, &how, done);
    let done = write_on(by, of, read, vec![is.clone()], deletes, log).await?;
    Ok(done.is_some())
}
