//! An organization's local users, as its administrators see and change them (#557): `/v1/orgs/{org}/users`.
//! What a user's record says is of `torngat-accounts`; how the gate reads one who calls, and whoever names
//! one, is [`crate::local_users`].
//!
//! In the keyspace `iam`, below `orgs/<org>/local`: the uid at the user's name, which is how a request finds
//! them, and by the uid who they are, the account that they sign in with and the newest code for it.
//!
//! Every write is one transaction on the organization's state key as it was read before all else, active,
//! and puts it again. So the acts on an organization's users come one after the other, what one was decided
//! from still holds when it is made, and a request that was let in before a user's session ended is decided
//! again. An act that changes nothing writes nothing.
//!
//! The platform's own organization has no local users: none is made in it, so its list is empty and no name
//! is a user's.

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use time::OffsetDateTime;
use torngat_accounts::{CodeKind, CodeRecord, Found, Refused, User as Stored};
use torngat_api::user::{
    CreateUserRequest, CreateUserResponse, DisableUserRequest, EnableUserRequest,
    MAX_USERS_PER_ORGANIZATION, RevokeUserSessionsRequest, User, UserError, UserMeta, UserPasskey,
    UserSpec, UserState, UserStatus,
};
use torngat_api::view::List;
use torngat_api::{Etag, Name};
use torngat_iam::{Who, local_account_path, local_code_path, local_user_name_path};
use torngat_store::{
    Condition, Key, MAX_SET_KEYS, Operation, Prefix, ReadSet, StoreError, Versioned,
};
use uuid::Uuid;

use crate::answer::{Show, ShowOnce};
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{ListQuery, OrEmpty, body, in_own_task, name, now, page, query, store_key};
use crate::local_users::{refuse_without, user_key};
use crate::merge::Only;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{is_only_administrator, shown_author, still_there};
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::{Body, changed, log_change, path, resolved, unreadable, write_at};
use crate::{ApiError, AppState, pages};

/// The custom method that keeps a user out: `{user}:disable`.
pub(crate) const DISABLE: &str = ":disable";
/// The custom method that lets them in again.
pub(crate) const ENABLE: &str = ":enable";
/// The custom method that ends their sessions.
pub(crate) const REVOKE_SESSIONS: &str = ":revokeSessions";

const KIND: &str = "local user";

/// What is read of one user: who they are, their account and their code.
const KEYS_OF_ONE: usize = 3;

impl From<UserError> for ApiError {
    fn from(e: UserError) -> Self {
        invalid(e)
    }
}

/// A user by the names of their organization and their own.
struct UserName {
    org: Name,
    name: Name,
}

impl UserName {
    fn parse(org: &str, user: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            name: name("user", user)?,
        })
    }

    fn path(&self) -> String {
        format!("orgs/{}/users/{}", self.org, self.name)
    }

    fn not_found(&self) -> ApiError {
        ApiError::NotFound(self.path())
    }
}

/// The uid of the organization in the request's path, to read what is in it.
fn uid_there(by: &Authorized) -> Result<Uuid, ApiError> {
    let of = by.there()?;
    by.uid()?.ok_or_else(|| ApiError::NotFound(path(of)))
}

/// Where the users of the organization `org` are.
pub(crate) fn users(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "local", "users"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn names(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "local", "usernames"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn name_key(org: &Name, user: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = local_user_name_path(org, user);
    store_key(keyspace, &path)
}

fn account_key(org: &Name, uid: Uuid) -> Result<Key, ApiError> {
    let uid = uid.to_string();
    let (keyspace, path) = local_account_path(org, &uid);
    store_key(keyspace, &path)
}

fn code_key(org: &Name, uid: Uuid) -> Result<Key, ApiError> {
    let uid = uid.to_string();
    let (keyspace, path) = local_code_path(org, &uid);
    store_key(keyspace, &path)
}

/// What is stored of the user that a name is of.
struct Read {
    /// `None`: what is at the name cannot be read.
    uid: Option<Uuid>,
    /// Of what is at the user's place, or at the name where there is nothing.
    revision: u64,
    /// `None`: it is not the record of the user of that name.
    user: Option<Stored>,
    account: Found,
    code: Option<CodeRecord>,
}

impl Read {
    /// Whether the account's passkeys sign in, but for a disable of the user.
    fn is_open(&self) -> bool {
        matches!(&self.account, Found::Account(a) if a.opened_by(self.code.as_ref()).is_ok())
    }

    fn state(&self) -> UserState {
        match (&self.user, &self.account) {
            (None, _) => UserState::Unreadable,
            (Some(user), _) if user.is_disabled() => UserState::Disabled,
            (_, Found::Nothing) => UserState::Invited,
            _ if self.is_open() => UserState::Active,
            (_, Found::Account(_) | Found::Unreadable) => UserState::Reset,
        }
    }

    /// The user as an administrator is shown them, under the name `name`.
    fn shown(&self, st: &AppState, name: Name) -> User {
        let code = self.code.as_ref();
        let code = code.filter(|c| c.waits(&self.account, now()));
        let passkeys = match &self.account {
            Found::Account(a) => a.labels().map(shown_passkey).collect(),
            Found::Nothing | Found::Unreadable => Vec::new(),
        };
        let user = self.user.as_ref();
        User {
            metadata: UserMeta {
                name,
                uid: self.uid,
                etag: etag(st.cluster, self.revision),
                create_time: user.map(Stored::create_time),
                created_by: user.map(|u| shown_author(u.created_by().to_owned())),
            },
            spec: user.map(|u| UserSpec {
                display_name: u.display_name().to_owned(),
            }),
            status: UserStatus {
                state: self.state(),
                code_expire_time: code.map(CodeRecord::expire_time),
                passkeys,
            },
        }
    }
}

fn shown_passkey(
    (name, create_time, last_use_time): (&str, OffsetDateTime, Option<OffsetDateTime>),
) -> UserPasskey {
    UserPasskey {
        name: name.to_owned(),
        create_time,
        last_use_time,
    }
}

/// What is stored of the users whose names, each with what is stored at it, are `named`, in the organization
/// `org` that has the `uid`: a few in one view, and each such read in a time of its own.
async fn read(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    named: &[(Name, Versioned)],
) -> Result<Vec<Read>, ApiError> {
    let mut all = Vec::with_capacity(named.len());
    for some in named.chunks(MAX_SET_KEYS / KEYS_OF_ONE) {
        let uids = some.iter().map(|(_, at)| Stored::uid_at_name(&at.value));
        let uids: Vec<_> = uids.collect();
        let mut keys = Vec::new();
        for user in uids.iter().flatten() {
            keys.extend([
                user_key(org, *user)?,
                account_key(org, *user)?,
                code_key(org, *user)?,
            ]);
        }
        let set = ReadSet::new(keys, Vec::new())?;
        let found = match st.seam.read_set(set, st.loads.by()).await {
            // As only records that this server did not write are: each is then one that cannot be read.
            Err(e @ StoreError::SetTooLarge(_)) => {
                unreadable(&format!("orgs/{org}/users"), e);
                Vec::new()
            }
            found => found?.keys,
        };
        let mut found = found.into_iter();
        for ((name, at_name), user) in some.iter().zip(uids) {
            let mut next = || user.and_then(|_| found.next().flatten());
            let (record, account, code) = (next(), next(), next());
            let of = user.unwrap_or_default();
            let decoded = record.as_ref();
            let decoded = decoded.and_then(|v| Stored::decode(uid, of, &v.value));
            all.push(Read {
                uid: user,
                revision: record.map_or(at_name.revision, |v| v.revision),
                user: decoded.filter(|user| user.name() == name.as_str()),
                account: Found::decode_of(uid, of, account.as_ref().map(|v| &v.value[..])),
                code: code.and_then(|v| CodeRecord::decode_of(uid, of, &v.value)),
            });
        }
    }
    Ok(all)
}

/// What is stored of the user `a`: `NOT_FOUND` when nobody has the name.
async fn read_one(st: &AppState, a: &UserName, uid: Uuid) -> Result<Read, ApiError> {
    let at = st.seam.get(&name_key(&a.org, &a.name)?).await?;
    let named = [(a.name.clone(), at.ok_or_else(|| a.not_found())?)];
    let one = read(st, (&a.org, uid), &named).await?.pop();
    one.ok_or_else(|| a.not_found())
}

// ---------- the routes ----------

pub(crate) async fn list_users(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<List<User>>, ApiError> {
    let q = query(q)?;
    let size = q.page_size;
    let org = name("organization", &org)?;
    let uid = uid_there(&by)?;
    let key = |n: &Name| name_key(&org, n);
    let (rows, next) = page(&st, q, &names(&org)?, key).await?.parts();
    let named = rows.map(|(user, (_, at))| Ok((name("user", &user)?, at)));
    let named: Vec<_> = named.collect::<Result<_, ApiError>>()?;
    let found = read(&st, (&org, uid), &named).await?;
    let shown = named.into_iter().zip(found);
    let shown = shown.map(|((name, _), read)| (name.to_string(), read.shown(&st, name)));
    Ok(Show(pages::of(size, shown, next)))
}

pub(crate) async fn get_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, user)): Path<(String, String)>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let read = read_one(&st, &a, uid_there(&by)?).await?;
    Ok(Show(read.shown(&st, a.name)))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateUserQuery {
    user_id: String,
}

/// Creates a user, with a code for their first passkey. Sent again after an answer that was lost it is
/// refused, as the name is taken: the code of that answer is shown to nobody any more.
pub(crate) async fn create_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateUserQuery>,
    b: Body<Only<CreateUserRequest>>,
) -> Result<ShowOnce<CreateUserResponse>, ApiError> {
    let a = UserName::parse(&org, &query(q)?.user_id)?;
    refuse_without(&a.org)?;
    let Only(asked) = body(b)?;
    asked.validate()?;
    in_own_task(async move { create_in(&st, &by, a, &asked).await }).await
}

async fn create_in(
    st: &AppState,
    by: &Authorized,
    a: UserName,
    asked: &CreateUserRequest,
) -> Result<ShowOnce<CreateUserResponse>, ApiError> {
    let within = by.within()?;
    let (of, by) = (&within.of, &within.by);
    let at_name = name_key(&a.org, &a.name)?;
    let not_made = |e: Refused| ApiError::Internal(format!("no user was made: {e:?}"));
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = still_there(st, by.node()?).await?;
        let organization = resolved(of, Some(state))?;
        if st.seam.get(&at_name).await?.is_some() {
            return Err(ApiError::AlreadyExists(a.path()));
        }
        has_room(st, &a.org).await?;
        let (uid, now) = (Uuid::now_v7(), now());
        let shown = &asked.spec.display_name;
        let author = by.principal().author();
        let user = Stored::new(organization, uid, a.name.as_str(), shown, &author, now);
        let user = user.map_err(not_made)?;
        let ttl = asked.code_ttl();
        let code = CodeRecord::for_account(organization, uid, CodeKind::First, ttl, now);
        let (code, record) = code.map_err(not_made)?;
        let writes = vec![
            put(user_key(&a.org, uid)?, user.encode().map_err(not_made)?),
            put(at_name.clone(), user.at_name().map_err(not_made)?),
            put(code_key(&a.org, uid)?, record.encode().map_err(not_made)?),
            state_as(of, organization, state.state)?,
        ];
        let new = Condition::Absent {
            key: at_name.clone(),
        };
        let done = write_at(by, of, Some(at), [new], writes).await?;
        log_change(by.principal(), KIND, &a.path(), uid, "created", &done);
        match done {
            Ok(revision) => {
                let read = Read {
                    uid: Some(uid),
                    revision,
                    user: Some(user),
                    account: Found::Nothing,
                    code: Some(record),
                };
                return Ok(ShowOnce(CreateUserResponse {
                    user: read.shown(st, a.name),
                    code: code.encode().to_string(),
                }));
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(of))
}

fn put(key: Key, value: Vec<u8>) -> Operation {
    Operation::Put { key, value }
}

/// Refuses one more user than an organization can have. Each that is stored counts, whether it can be read
/// or not.
async fn has_room(st: &AppState, org: &Name) -> Result<(), ApiError> {
    let most = MAX_USERS_PER_ORGANIZATION;
    if st.seam.list(&users(org)?, None, most).await?.len() < most {
        return Ok(());
    }
    Err(ApiError::FailedPrecondition(format!(
        "orgs/{org} has {most} local users, the most it can have, disabled ones too"
    )))
}

/// An act on a user who is there.
enum Act {
    /// `acknowledged`: also when it is the caller, or the last who administers the organization. A code that
    /// was not used goes too: it could have leaked, and is not to work again once they are enabled.
    Disable {
        acknowledged: bool,
    },
    /// If the user is still as this names them.
    Enable(Etag),
    RevokeSessions,
}

/// `POST /v1/orgs/{org}/users/{user}:disable`.
pub(crate) async fn disable_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(user)): Extension<Target>,
    OrEmpty(b): OrEmpty<DisableUserRequest>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let acknowledged = body(b)?.acknowledge_lock_out;
    let act = Act::Disable { acknowledged };
    in_own_task(async move { act_in(&st, &by, a, &act).await }).await
}

/// `POST /v1/orgs/{org}/users/{user}:enable`.
pub(crate) async fn enable_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(user)): Extension<Target>,
    b: Body<EnableUserRequest>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let etag = body(b)?.etag.ok_or_else(|| {
        ApiError::FailedPrecondition(format!(
            "{}{ENABLE} needs the metadata.etag that the user was read with",
            a.path()
        ))
    })?;
    in_own_task(async move { act_in(&st, &by, a, &Act::Enable(etag)).await }).await
}

/// `POST /v1/orgs/{org}/users/{user}:revokeSessions`.
pub(crate) async fn revoke_user_sessions(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(user)): Extension<Target>,
    OrEmpty(b): OrEmpty<RevokeUserSessionsRequest>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let RevokeUserSessionsRequest {} = body(b)?;
    in_own_task(async move { act_in(&st, &by, a, &Act::RevokeSessions).await }).await
}

async fn act_in(
    st: &AppState,
    by: &Authorized,
    a: UserName,
    act: &Act,
) -> Result<Show<User>, ApiError> {
    let within = by.within()?;
    let (of, by) = (&within.of, &within.by);
    // Another user who has the name by now is not the one that was asked for.
    let mut first = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = still_there(st, by.node()?).await?;
        let organization = resolved(of, Some(state))?;
        let mut read = read_one(st, &a, organization).await?;
        let user = read
            .user
            .as_ref()
            .ok_or_else(|| unreadable(&a.path(), "it is not a record this version writes"))?;
        let uid = user.uid();
        if *first.get_or_insert(uid) != uid {
            return Err(ApiError::Aborted(format!("{} changed: retry", a.path())));
        }
        let (after, said) = match act {
            Act::Disable { .. } => (user.disabled(), "changed, disabled"),
            Act::Enable(sent) => {
                let now = Versioned {
                    value: Vec::new(),
                    revision: read.revision,
                };
                check_etag(st.cluster, Some(sent), &now)?;
                (user.enabled(), "changed, enabled")
            }
            Act::RevokeSessions => (Some(user.signed_out()), "changed, signed out"),
        };
        let Some(after) = after else {
            return Ok(Show(read.shown(st, a.name)));
        };
        if matches!(act, Act::Disable { acknowledged } if !acknowledged) {
            locks_nobody_out(st, by, &a, uid).await?;
        }
        let value = after.encode();
        let value = value.map_err(|e| ApiError::Internal(format!("a user: {e:?}")))?;
        let mut writes = vec![
            put(user_key(&a.org, uid)?, value),
            state_as(of, organization, state.state)?,
        ];
        // The code that the account answered stays: it is what the account is open by.
        if matches!(act, Act::Disable { .. }) && !read.is_open() {
            let key = code_key(&a.org, uid)?;
            writes.push(Operation::Delete { key });
            read.code = None;
        }
        let done = write_at(by, of, Some(at), [], writes).await?;
        log_change(by.principal(), KIND, &a.path(), uid, said, &done);
        match done {
            Ok(revision) => {
                (read.revision, read.user) = (revision, Some(after));
                return Ok(Show(read.shown(st, a.name)));
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(of))
}

/// Refuses to disable the caller, and the only one left who administers the organization.
async fn locks_nobody_out(
    st: &AppState,
    by: &Authorized,
    a: &UserName,
    uid: Uuid,
) -> Result<(), ApiError> {
    let is_caller = matches!(by.who(), Who::User(user) if user.local_uid() == Some(uid));
    let why = if is_caller {
        "this is you: disabling it locks you out"
    } else if is_only_administrator(st, by.node()?, uid).await? {
        "nobody else has the role admin on the organization, so nobody but its emergency account could \
         administer it"
    } else {
        return Ok(());
    };
    Err(ApiError::WouldLockOut(format!(
        "{}: {why}. To do it all the same, send acknowledge_lock_out",
        a.path()
    )))
}
