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

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use time::OffsetDateTime;
use torngat_accounts::{CodeKind, CodeRecord, EnrolmentCode, Found, Refused, User as Stored};
use torngat_api::user::{
    CreateUserRequest, CreateUserResponse, DisableUserRequest, EnableUserRequest,
    MAX_USERS_PER_ORGANIZATION, RemoveUserPasskeyRequest, RenameUserRequest,
    ResetUserPasskeysRequest, ResetUserPasskeysResponse, RevokeUserSessionsRequest, User,
    UserError, UserMeta, UserPasskey, UserSpec, UserState, UserStatus,
};
use torngat_api::view::{Empty, List};
use torngat_api::{Etag, Name};
use torngat_iam::{Who, local_account_path, local_code_path, local_user_name_path};
use torngat_store::{
    Condition, Key, MAX_SET_KEYS, Operation, Prefix, ReadSet, StoreError, Versioned,
};
use uuid::Uuid;

use crate::answer::{Show, ShowOnce};
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::handlers::{
    DeleteQuery, ListQuery, OrEmpty, body, in_own_task, last_segment, name, now, page, query,
    store_key,
};
use crate::local_users::{These, named_by, refuse_without, user_key};
use crate::merge::{Only, Update};
use crate::revision::{check_etag, etag};
use crate::role_bindings::{is_only_administrator, may_make_admin, shown_author, still_there};
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::{Body, changed, log_change, path, resolved, unreadable, write_at};
use crate::{ApiError, AppState, eligibilities, pages};

/// The custom method that keeps a user out: `{user}:disable`.
pub(crate) const DISABLE: &str = ":disable";
/// The custom method that lets them in again.
pub(crate) const ENABLE: &str = ":enable";
/// The custom method that ends their sessions.
pub(crate) const REVOKE_SESSIONS: &str = ":revokeSessions";
/// The custom method that gives them another name.
pub(crate) const RENAME: &str = ":rename";
/// The custom method that makes a new code, after which none of their passkeys signs in.
pub(crate) const RESET_PASSKEYS: &str = ":resetPasskeys";
/// The custom method that takes one passkey away.
pub(crate) const REMOVE_PASSKEY: &str = ":removePasskey";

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
pub(crate) fn uid_there(by: &Authorized) -> Result<Uuid, ApiError> {
    let of = by.there()?;
    by.uid()?.ok_or_else(|| ApiError::NotFound(path(of)))
}

/// Where the users of the organization `org` are.
pub(crate) fn users(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "local", "users"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// Where the names of those users are.
pub(crate) fn names(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "local", "usernames"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

pub(crate) fn name_key(org: &Name, user: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = local_user_name_path(org, user);
    store_key(keyspace, &path)
}

pub(crate) fn account_key(org: &Name, uid: Uuid) -> Result<Key, ApiError> {
    let uid = uid.to_string();
    let (keyspace, path) = local_account_path(org, &uid);
    store_key(keyspace, &path)
}

pub(crate) fn code_key(org: &Name, uid: Uuid) -> Result<Key, ApiError> {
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
    /// Of what is at the account's place; `None`: nothing is.
    account_revision: Option<u64>,
    code: Option<CodeRecord>,
}

impl Read {
    /// Whether the account's passkeys sign in, but for a disable of the user.
    fn is_open(&self) -> bool {
        matches!(&self.account, Found::Account(a) if a.opened_by(self.code.as_ref()).is_ok())
    }

    /// Refuses when `sent` is not the etag of what was read. None goes with whatever is there.
    fn is_as_sent(&self, st: &AppState, sent: Option<&Etag>) -> Result<(), ApiError> {
        let now = Versioned {
            value: Vec::new(),
            revision: self.revision,
        };
        check_etag(st.cluster, sent, &now)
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
                groups: user.map(|u| u.groups().to_vec()).unwrap_or_default(),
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
                account_revision: account.map(|v| v.revision),
                code: code.and_then(|v| CodeRecord::decode_of(uid, of, &v.value)),
            });
        }
    }
    Ok(all)
}

/// What is stored of the user `a`: `NOT_FOUND` when nobody has the name.
///
/// The name is read before the rest. After a rename or a delete between the two, what was read is no user of
/// the name: so only one that still has the name is said to be unreadable.
async fn read_one(st: &AppState, a: &UserName, uid: Uuid) -> Result<Read, ApiError> {
    let key = name_key(&a.org, &a.name)?;
    let not_there = || a.not_found();
    let mut at = st.seam.get(&key).await?.ok_or_else(not_there)?;
    for _ in 0..CAS_RETRIES {
        let named = [(a.name.clone(), at)];
        let one = read(st, (&a.org, uid), &named).await?.pop();
        let one = one.ok_or_else(not_there)?;
        if one.user.is_some() {
            return Ok(one);
        }
        let [(_, was)] = named;
        at = st.seam.get(&key).await?.ok_or_else(not_there)?;
        if at.revision == was.revision {
            return Ok(one);
        }
    }
    Err(ApiError::Aborted(format!("{} changed: retry", a.path())))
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
    let mut shown = Vec::with_capacity(found.len());
    for ((name, _), mut read) in named.into_iter().zip(found) {
        if read.user.is_none() {
            let org = org.clone();
            let a = UserName {
                org,
                name: name.clone(),
            };
            read = match read_one(&st, &a, uid).await {
                // Deleted or renamed since the page was read.
                Err(ApiError::NotFound(_)) => continue,
                read => read?,
            };
        }
        shown.push((name.to_string(), read.shown(&st, name)));
    }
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
        let user = user.map_err(not_written)?;
        let ttl = asked.code_ttl();
        let code = CodeRecord::for_account(organization, uid, CodeKind::First, ttl, now);
        let (code, record) = code.map_err(not_written)?;
        let writes = vec![
            put(user_key(&a.org, uid)?, user.encode().map_err(not_written)?),
            put(at_name.clone(), user.at_name().map_err(not_written)?),
            put(
                code_key(&a.org, uid)?,
                record.encode().map_err(not_written)?,
            ),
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
                    account_revision: None,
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

pub(crate) fn put(key: Key, value: Vec<u8>) -> Operation {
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
    Update(Update<UserSpec>),
    Rename(RenameUserRequest),
    /// A new code: the account opens again only by the passkey that is enrolled with it.
    ResetPasskeys(ResetUserPasskeysRequest),
    RemovePasskey(String),
}

impl Act {
    /// How a refusal starts to say what a caller sends who knows that it can lock somebody out; `None`: it
    /// locks nobody out, or they sent that.
    fn locks_out(&self) -> Option<&'static str> {
        let (knows, how) = match self {
            Self::Disable { acknowledged } => (*acknowledged, "To disable it"),
            Self::ResetPasskeys(asked) => (asked.acknowledge_lock_out, "To reset its passkeys"),
            _ => return None,
        };
        (!knows).then_some(how)
    }
}

/// An act as decided on what was read of a user.
struct Decided {
    /// The user after it.
    user: Stored,
    /// What the log says of it.
    said: String,
    conditions: Vec<Condition>,
    writes: Vec<Operation>,
    /// The code that it made.
    code: Option<EnrolmentCode>,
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
    act_on(st, by, a, act).await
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
    act_on(st, by, a, Act::Enable(etag)).await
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
    act_on(st, by, a, Act::RevokeSessions).await
}

/// `PATCH /v1/orgs/{org}/users/{user}`.
pub(crate) async fn update_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, user)): Path<(String, String)>,
    b: Body<Update<UserSpec>>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let sent = body(b)?;
    if sent.relabel(&mut BTreeMap::new()) {
        return Err(invalid("a local user has no labels"));
    }
    act_on(st, by, a, Act::Update(sent)).await
}

/// `POST /v1/orgs/{org}/users/{user}:rename`.
pub(crate) async fn rename_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(user)): Extension<Target>,
    b: Body<RenameUserRequest>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let act = Act::Rename(body(b)?);
    act_on(st, by, a, act).await
}

/// `POST /v1/orgs/{org}/users/{user}:resetPasskeys`. Sent again after an answer that was lost, it makes
/// another code: that of the lost answer is then good for nothing.
pub(crate) async fn reset_user_passkeys(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(user)): Extension<Target>,
    OrEmpty(b): OrEmpty<ResetUserPasskeysRequest>,
) -> Result<ShowOnce<ResetUserPasskeysResponse>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let asked = body(b)?;
    asked.validate()?;
    let act = Act::ResetPasskeys(asked);
    let done = in_own_task(async move { act_in(&st, &by, a, &act).await }).await?;
    let (user, Some(code)) = done else {
        return Err(ApiError::Internal("a reset that made no code".into()));
    };
    Ok(ShowOnce(ResetUserPasskeysResponse {
        user,
        code: code.encode().to_string(),
    }))
}

/// `POST /v1/orgs/{org}/users/{user}:removePasskey`. A freeze does not keep it, as a stolen passkey is taken
/// away then too. The last one stays, so it writes three times at most for a user.
pub(crate) async fn remove_user_passkey(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(user)): Extension<Target>,
    b: Body<RemoveUserPasskeyRequest>,
) -> Result<Show<User>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let act = Act::RemovePasskey(body(b)?.name);
    act_on(st, by, a, act).await
}

/// The user after `act`, which makes no code and is made in a task of its own.
async fn act_on(
    st: AppState,
    by: Authorized,
    a: UserName,
    act: Act,
) -> Result<Show<User>, ApiError> {
    let (user, _) = in_own_task(async move { act_in(&st, &by, a, &act).await }).await?;
    Ok(Show(user))
}

/// Makes `act`: the user after it, and the code that it made.
async fn act_in(
    st: &AppState,
    by: &Authorized,
    a: UserName,
    act: &Act,
) -> Result<(User, Option<EnrolmentCode>), ApiError> {
    let compares = match act {
        Act::Update(sent) => sent.compares(by).await?,
        _ => false,
    };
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
        if let Act::Rename(RenameUserRequest { name, .. }) = act {
            let is_taken =
                *name != a.name && st.seam.get(&name_key(&a.org, name)?).await?.is_some();
            if is_taken {
                let (org, name) = (a.org.clone(), name.clone());
                return Err(ApiError::AlreadyExists(UserName { org, name }.path()));
            }
        }
        let user = read
            .user
            .clone()
            .ok_or_else(|| unreadable(&a.path(), "it is not a record this version writes"))?;
        let uid = user.uid();
        if *first.get_or_insert(uid) != uid {
            return Err(ApiError::Aborted(format!("{} changed: retry", a.path())));
        }
        if let (Act::Update(sent), true) = (act, compares) {
            sent.compare(&read.shown(st, a.name.clone()))?;
        }
        if matches!(act, Act::ResetPasskeys(_)) {
            may_reset(st, by, &a, organization, &user).await?;
        }
        let Some(decided) = decide(st, &a, organization, &user, &mut read, act)? else {
            return Ok((read.shown(st, a.name), None));
        };
        if let Some(how) = act.locks_out() {
            locks_nobody_out(st, by, &a, uid, how).await?;
        }
        let Decided {
            user,
            said,
            conditions,
            mut writes,
            code,
        } = decided;
        writes.extend([
            put(user_key(&a.org, uid)?, user.encode().map_err(not_written)?),
            state_as(of, organization, state.state)?,
        ]);
        let done = write_at(by, of, Some(at), conditions, writes).await?;
        log_change(by.principal(), KIND, &a.path(), uid, &said, &done);
        match done {
            Ok(revision) => {
                let name = name("user", user.name())?;
                (read.revision, read.user) = (revision, Some(user));
                return Ok((read.shown(st, name), code));
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(of))
}

fn not_written(e: Refused) -> ApiError {
    ApiError::Internal(format!("a local user is not written: {e:?}"))
}

/// What `act` does to `user`, of whom `read` was read, which is then as it is after it; `None`: nothing.
fn decide(
    st: &AppState,
    a: &UserName,
    organization: Uuid,
    user: &Stored,
    read: &mut Read,
    act: &Act,
) -> Result<Option<Decided>, ApiError> {
    let uid = user.uid();
    let (mut conditions, mut writes, mut code) = (Vec::new(), Vec::new(), None);
    let (after, said) = match act {
        Act::Disable { .. } => {
            let mut after = user.disabled();
            // The code that the account answered stays: it is what the account is open by. Another goes, also
            // one that a reset made since they were disabled. One that cannot be read is not known to be there,
            // so it is taken away when they are disabled, whether there is one or not.
            if (after.is_some() || read.code.is_some()) && !read.is_open() {
                after = after.or_else(|| Some(user.clone()));
                let key = code_key(&a.org, uid)?;
                writes.push(Operation::Delete { key });
                read.code = None;
            }
            (after, "changed, disabled")
        }
        Act::Enable(sent) => {
            read.is_as_sent(st, Some(sent))?;
            (user.enabled(), "changed, enabled")
        }
        Act::RevokeSessions => (Some(user.signed_out()), "changed, signed out"),
        Act::Update(sent) => {
            read.is_as_sent(st, sent.etag())?;
            let stored = UserSpec {
                display_name: user.display_name().to_owned(),
            };
            let Some(spec) = sent.spec_on(&stored)? else {
                return Ok(None);
            };
            spec.validate()?;
            let after = user.renamed(user.name(), &spec.display_name);
            (after.map_err(not_written)?, "changed")
        }
        Act::Rename(asked) => {
            read.is_as_sent(st, asked.etag.as_ref())?;
            let after = user.renamed(asked.name.as_str(), user.display_name());
            let after = after.map_err(not_written)?;
            if let Some(after) = &after {
                let key = name_key(&a.org, &asked.name)?;
                conditions.push(Condition::Absent { key: key.clone() });
                writes.extend([
                    put(key, after.at_name().map_err(not_written)?),
                    Operation::Delete {
                        key: name_key(&a.org, &a.name)?,
                    },
                ]);
            }
            (after, "renamed")
        }
        Act::ResetPasskeys(asked) => {
            let kind = if read.account_revision.is_some() {
                CodeKind::Recovery
            } else {
                // Not for an account that is made meanwhile, with the code before this one.
                conditions.push(Condition::Absent {
                    key: account_key(&a.org, uid)?,
                });
                CodeKind::First
            };
            let made = CodeRecord::for_account(organization, uid, kind, asked.code_ttl(), now());
            let (new, record) = made.map_err(not_written)?;
            let value = record.encode().map_err(not_written)?;
            writes.push(put(code_key(&a.org, uid)?, value));
            (read.code, code) = (Some(record), Some(new));
            (Some(user.signed_out()), "changed, passkeys reset")
        }
        Act::RemovePasskey(name) => {
            let none = || ApiError::NotFound(format!("{}: the passkey", a.path()));
            let (Found::Account(account), Some(revision)) = (&read.account, read.account_revision)
            else {
                return Err(none());
            };
            let (after, _) = account.removed(name, now()).map_err(|why| match why {
                Refused::Last => ApiError::WouldLockOut(format!(
                    "{}: it is the last passkey, and nothing else signs in: {RESET_PASSKEYS} makes a code \
                     for another, {DISABLE} keeps the user out",
                    a.path()
                )),
                _ => none(),
            })?;
            let key = account_key(&a.org, uid)?;
            conditions.push(as_read(key.clone(), revision));
            writes.push(put(key, after.encode().map_err(not_written)?));
            read.account = Found::Account(after);
            (Some(user.signed_out()), "changed, a passkey removed")
        }
    };
    let said = match act {
        Act::Rename(asked) => format!("{said} to {}", asked.name),
        _ => said.to_owned(),
    };
    Ok(after.map(|user| Decided {
        user,
        said,
        conditions,
        writes,
        code,
    }))
}

/// `DELETE /v1/orgs/{org}/users/{user}`.
pub(crate) async fn delete_user(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, user)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let a = UserName::parse(&org, &user)?;
    let sent = query(q)?.etag.map(Etag);
    in_own_task(async move { delete_in(&st, &by, a, sent).await }).await
}

/// The rest of [`delete_user`]: of a user who is disabled and whom nothing names, so that nobody's session or
/// role ends by it. One whose name or record cannot be read is deleted as they are: no other act is done to them.
async fn delete_in(
    st: &AppState,
    by: &Authorized,
    a: UserName,
    sent: Option<Etag>,
) -> Result<Show<Empty>, ApiError> {
    let within = by.within()?;
    let (of, by) = (&within.of, &within.by);
    let mut first = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = still_there(st, by.node()?).await?;
        let organization = resolved(of, Some(state))?;
        let read = read_one(st, &a, organization).await?;
        if *first.get_or_insert(read.uid) != read.uid {
            return Err(ApiError::Aborted(format!("{} changed: retry", a.path())));
        }
        read.is_as_sent(st, sent.as_ref())?;
        let gone = match &read.user {
            Some(user) if user.is_disabled() => vec![user.uid()],
            Some(_) => {
                return Err(ApiError::FailedPrecondition(format!(
                    "{} is not disabled: {DISABLE} comes first",
                    a.path()
                )));
            }
            None => unreadable_at(st, &a, organization, read.uid).await?,
        };
        let (what, these) = (a.path(), These::new(organization, &gone, []));
        let named = named_by(st, by, &a.org, &these, &what).await?;
        if !named.is_empty() {
            return Err(ApiError::FailedPrecondition(named.join("; ")));
        }
        let mut keys = vec![name_key(&a.org, &a.name)?];
        for uid in &gone {
            keys.extend([
                user_key(&a.org, *uid)?,
                account_key(&a.org, *uid)?,
                code_key(&a.org, *uid)?,
            ]);
        }
        let deletes = keys.into_iter().map(|key| Operation::Delete { key });
        let mut writes: Vec<_> = deletes.collect();
        writes.push(state_as(of, organization, state.state)?);
        let done = write_at(by, of, Some(at), [], writes).await?;
        let uid = gone.first().copied().unwrap_or_default();
        log_change(by.principal(), KIND, &what, uid, "deleted", &done);
        match done {
            Ok(_) => return Ok(Show(Empty {})),
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(of))
}

/// Who goes with the name `a`, at which there is no readable user of that name: the one `at_name`, unless
/// their record is that of a user with another name, and the one whose record has this name. At most these
/// two, so the write has few operations.
async fn unreadable_at(
    st: &AppState,
    a: &UserName,
    organization: Uuid,
    at_name: Option<Uuid>,
) -> Result<Vec<Uuid>, ApiError> {
    let most = MAX_USERS_PER_ORGANIZATION;
    let rows = st.seam.list(&users(&a.org)?, None, most).await?;
    let read = rows.iter().filter_map(|(key, v)| {
        let uid = last_segment(key).parse().ok()?;
        Stored::decode(organization, uid, &v.value)
    });
    let read: Vec<_> = read.collect();
    let of_the_name = read.iter().find(|user| user.name() == a.name.as_str());
    let damaged = at_name.filter(|uid| read.iter().all(|user| user.uid() != *uid));
    Ok(damaged
        .into_iter()
        .chain(of_the_name.map(Stored::uid))
        .collect())
}

/// Whether the local user `uid` is who asks.
pub(crate) fn is_caller(by: &Authorized, uid: Uuid) -> bool {
    matches!(by.who(), Who::User(user) if user.local_uid() == Some(uid))
}

/// Refuses `by` a new code for somebody else who has the role `admin` on the organization, or whom an
/// eligibility lets ask for it or approve it, also by a group that they are in, unless it is the emergency
/// account: whoever has the code is that administrator (owner's decision Q864). Read after the organization's state key, on which the write is
/// conditioned and which whoever gives a role, makes an eligibility or adds to a group puts again.
async fn may_reset(
    st: &AppState,
    by: &Authorized,
    a: &UserName,
    organization: Uuid,
    user: &Stored,
) -> Result<(), ApiError> {
    let uid = user.uid();
    if by.principal().is_emergency() || is_caller(by, uid) {
        return Ok(());
    }
    let these = These::new(organization, [&uid], user.groups());
    let why = if let Some(found) = may_make_admin(st, &by.node()?.of, &these).await? {
        match found.binding {
            Some(_) => "has the role admin on the organization, itself or by a group",
            None => "may have the role admin, as a role binding on the organization cannot be read",
        }
    } else {
        match eligibilities::may_lead_to_admin(st, &a.org, &these).await? {
            Some(true) => {
                "may ask for the role admin on the organization, or approve it, itself or by a group"
            }
            Some(false) => {
                "may be allowed to ask for the role admin or approve it, as an eligibility cannot be read"
            }
            None => return Ok(()),
        }
    };
    Err(ApiError::EmergencyOnly(format!(
        "{} {why}: only the organization's emergency account resets the passkeys of another \
         administrator. Sign in with it",
        a.path()
    )))
}

/// Refuses an act after which a user does not sign in, on the caller and on the only one left who administers
/// the organization. `how`: [`Act::locks_out`].
async fn locks_nobody_out(
    st: &AppState,
    by: &Authorized,
    a: &UserName,
    uid: Uuid,
    how: &str,
) -> Result<(), ApiError> {
    let why = if is_caller(by, uid) {
        "this is you, and it would lock you out"
    } else if is_only_administrator(st, by.node()?, uid, None).await? {
        "nobody else has the role admin on the organization, so nobody but its emergency account could \
         administer it"
    } else {
        return Ok(());
    };
    Err(ApiError::WouldLockOut(format!(
        "{}: {why}. {how} all the same, send acknowledge_lock_out",
        a.path()
    )))
}
